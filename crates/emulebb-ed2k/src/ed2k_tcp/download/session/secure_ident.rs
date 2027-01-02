//! Download-session secure-identification handlers (OP_SECIDENTSTATE,
//! OP_PUBLICKEY, OP_SIGNATURE). These drive the eMule SUI challenge/response:
//! send our public key + signature on demand, and RSA-verify the uploader's
//! returned signature for both transfer directions.

use std::net::SocketAddr;

use anyhow::{Context, Result};

use crate::ed2k_tcp::identity::PeerSecureIdentVerificationOutcome;
use crate::ed2k_tcp::{
    ED2K_SECURE_IDENT_KEY_AND_SIGNATURE_NEEDED, ED2K_SECURE_IDENT_SIGNATURE_NEEDED,
    Ed2kSecureIdent, Ed2kTransport, OP_EMULEPROT, OP_PUBLICKEY, begin_persisted_secure_ident_probe,
    decode_public_key_payload, decode_secident_state, decode_signature_payload,
    dump_ed2k_tcp_download_meta, encode_packet, try_send_secure_ident_signature,
};

use crate::ed2k_transfer::Ed2kTransferRuntime;

use super::state::DownloadSessionState;

/// OP_SECIDENTSTATE: the peer told us which credential (key and/or signature)
/// it needs; send the public key when requested, then try to send our
/// signature, falling back to a fresh probe when the peer needs ours.
pub(super) async fn handle_secident_state(
    transport: &mut Ed2kTransport,
    peer_addr: SocketAddr,
    secure_ident: &Ed2kSecureIdent,
    session_state: &mut DownloadSessionState,
    transfer_runtime: &Ed2kTransferRuntime,
    payload: &[u8],
) -> Result<()> {
    let (state, challenge) = decode_secident_state(payload)?;
    session_state.peer_secure_ident.peer_challenge_from = Some(challenge);
    if state != 0 {
        session_state.peer_secure_ident.pending_signature = true;
    }
    if state == ED2K_SECURE_IDENT_KEY_AND_SIGNATURE_NEEDED {
        let public_key = encode_packet(
            OP_EMULEPROT,
            OP_PUBLICKEY,
            &secure_ident.public_key_payload()?,
        );
        transport
            .write_all_diagnostic("native_download", peer_addr, "public_key", &public_key)
            .await
            .with_context(|| format!("failed to send OP_PUBLICKEY to {peer_addr}"))?;
    }
    if !try_send_secure_ident_signature(
        transport,
        peer_addr,
        secure_ident,
        &mut session_state.peer_secure_ident,
        "native_download",
    )
    .await?
        && state == ED2K_SECURE_IDENT_SIGNATURE_NEEDED
        && session_state.peer_secure_ident.challenge_for.is_none()
    {
        let secure_ident_probe = begin_persisted_secure_ident_probe(
            &mut session_state.peer_secure_ident,
            transfer_runtime,
            session_state.peer_user_hash,
        );
        transport
            .write_all_diagnostic(
                "native_download",
                peer_addr,
                "secure_ident_probe",
                &secure_ident_probe,
            )
            .await
            .with_context(|| format!("failed to send fallback OP_SECIDENTSTATE to {peer_addr}"))?;
        session_state.secure_ident_started = true;
        try_send_secure_ident_signature(
            transport,
            peer_addr,
            secure_ident,
            &mut session_state.peer_secure_ident,
            "native_download",
        )
        .await?;
    }
    Ok(())
}

/// OP_PUBLICKEY: record the peer's public key and (re)attempt to send our
/// signature now that we can frame the challenge.
pub(super) async fn handle_public_key(
    transport: &mut Ed2kTransport,
    peer_addr: SocketAddr,
    secure_ident: &Ed2kSecureIdent,
    session_state: &mut DownloadSessionState,
    payload: &[u8],
) -> Result<()> {
    session_state.peer_secure_ident.peer_public_key = Some(decode_public_key_payload(payload)?);
    let _ = try_send_secure_ident_signature(
        transport,
        peer_addr,
        secure_ident,
        &mut session_state.peer_secure_ident,
        "native_download",
    )
    .await?;
    Ok(())
}

/// Return the signature verdict to the upload side of this connection.
pub(super) async fn handle_signature(
    transport: &Ed2kTransport,
    peer_addr: SocketAddr,
    secure_ident: &Ed2kSecureIdent,
    session_state: &mut DownloadSessionState,
    transfer_runtime: &Ed2kTransferRuntime,
    payload: &[u8],
) -> PeerSecureIdentVerificationOutcome {
    match decode_signature_payload(payload) {
        Ok(signature) => {
            let verification = session_state
                .peer_secure_ident
                .verify_and_bind(
                    secure_ident,
                    transfer_runtime,
                    session_state.peer_user_hash,
                    &signature,
                    peer_addr,
                    transport.stream.local_addr().ok(),
                )
                .await;
            if !verification.admitted() {
                return verification;
            }
            let verified = verification.verified();
            dump_ed2k_tcp_download_meta(
                peer_addr,
                Some(transport.mode),
                if verified {
                    "secure_ident_signature_verified"
                } else {
                    "secure_ident_signature_unverified"
                },
                || {
                    format!(
                        "signature_len={} challenge_ip_kind={} verified={verified}",
                        signature.signature_len,
                        signature
                            .challenge_ip_kind
                            .map(|kind| kind.to_string())
                            .unwrap_or_else(|| "none".to_string())
                    )
                },
            );
            verification
        }
        Err(error) => {
            dump_ed2k_tcp_download_meta(
                peer_addr,
                Some(transport.mode),
                "secure_ident_signature_invalid",
                || format!("error={error:#}"),
            );
            PeerSecureIdentVerificationOutcome::Ignored
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use emulebb_kad_proto::Ed2kHash;
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::{
        ed2k_tcp::{
            Ed2kTransportMode, PeerUploadFacet, listener::session::upload_peer_identity_from_socket,
        },
        ed2k_transfer::{
            Ed2kUploadQueueConfig, Ed2kUploadQueueSnapshotEntry, Ed2kUploadSessionStatus,
        },
    };

    const HASH: [u8; 16] = [0x49; 16];

    async fn waiter(runtime: &Ed2kTransferRuntime, at: Instant) -> Ed2kUploadQueueSnapshotEntry {
        runtime
            .upload_queue_snapshot_at(at)
            .await
            .into_iter()
            .find(|row| row.user_hash == Some(HASH))
            .unwrap()
    }

    #[tokio::test]
    async fn duplex_signature_verdict_updates_the_established_waiters_score() {
        use PeerSecureIdentVerificationOutcome::{
            AlreadyAttempted, Ignored, KeyConflict, Unverified,
        };

        let root = tempfile::tempdir().unwrap();
        let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        runtime
            .configure_upload_queue(Ed2kUploadQueueConfig {
                base_slots: 1,
                waiting_capacity: 8,
                ..Default::default()
            })
            .await;
        let file = Ed2kHash::from_bytes([0x71; 16]);
        let owner = upload_peer_identity_from_socket(SocketAddr::from(([198, 51, 100, 2], 4662)));
        let (_active, status) = runtime
            .begin_upload_session_at(owner, &file, Instant::now())
            .await;
        assert_eq!(status, Ed2kUploadSessionStatus::Granted);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let socket = TcpStream::connect(addr).await.unwrap();
        let _other = listener.accept().await.unwrap();
        let transport = Ed2kTransport::from_parts(
            socket,
            Default::default(),
            None,
            None,
            Ed2kTransportMode::Plaintext,
        );
        let mut upload = PeerUploadFacet::new(addr);
        upload.peer_upload_identity.user_hash = Some(HASH);
        upload.peer_upload_identity.is_emule_client = true;
        upload
            .upload_queue
            .start_upload_reply(&runtime, upload.peer_upload_identity.clone(), &file, None)
            .await
            .unwrap();

        // Hold wait time constant so only the identity verdict can change the score.
        let at = Instant::now() + Duration::from_secs(10);
        let before = waiter(&runtime, at).await;
        assert_eq!(before.queue_rank, Some(1));
        assert!(before.score > 0);
        let mut session = DownloadSessionState::new(true, true, false, Some(HASH), None, None);
        let us = Ed2kSecureIdent::generate().unwrap();
        let peer = Ed2kSecureIdent::generate().unwrap();
        session.peer_secure_ident.peer_public_key = Some(peer.public_key_der().to_vec());
        let mut payload = [0; 65];
        payload[0] = 64;
        for (challenge, expected, score) in [
            (None, Ignored, before.score),
            (Some(1), Unverified, before.score),
            (Some(2), KeyConflict, 0),
            (Some(2), AlreadyAttempted { verified: false }, 0),
            (None, Ignored, 0),
        ] {
            if expected == KeyConflict {
                // Another connection established the hash's key during our wait.
                runtime
                    .bind_verified_secure_ident(HASH, us.public_key_der())
                    .unwrap();
            }
            session.peer_secure_ident.challenge_for = challenge;
            let verdict =
                handle_signature(&transport, addr, &us, &mut session, &runtime, &payload).await;
            assert_eq!(verdict, expected);
            upload
                .apply_secure_ident_verdict(&runtime, None, &session.peer_secure_ident, verdict)
                .await;
            let after = waiter(&runtime, at).await;
            assert_eq!(after.id, before.id);
            assert_eq!(after.wait_time_ms, before.wait_time_ms);
            assert_eq!(after.credit_score_permille, 1000);
            assert_eq!(after.score, score, "{expected:?}");
        }
        assert_eq!(
            runtime
                .pinned_secure_ident_public_key(HASH)
                .unwrap()
                .as_deref(),
            Some(us.public_key_der())
        );
    }
}
