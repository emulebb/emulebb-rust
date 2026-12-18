//! Listener-session secure-identification handlers (OP_SECIDENTSTATE,
//! OP_PUBLICKEY, OP_SIGNATURE). These drive the eMule SUI challenge/response on
//! an inbound connection: send our public key + signature on demand, probe the
//! peer for its credential, and RSA-verify the peer's returned signature,
//! syncing the admitted verdict onto the upload identity.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use tracing::debug;

use crate::ed2k_transfer::{Ed2kTransferRuntime, Ed2kUploadPeerIdentity};

use super::super::super::dump::dump_ed2k_tcp_listener_meta;
use super::super::super::identity::{
    Ed2kPeerSecureIdentState, PeerSecureIdentVerificationOutcome,
    begin_persisted_secure_ident_probe, decode_public_key_payload, decode_secident_state,
    decode_signature_payload, try_send_secure_ident_signature, verify_peer_secure_ident_signature,
};
use super::super::super::{
    ED2K_SECURE_IDENT_KEY_AND_SIGNATURE_NEEDED, ED2K_SECURE_IDENT_SIGNATURE_NEEDED,
    Ed2kSecureIdent, Ed2kTransport, OP_EMULEPROT, OP_PUBLICKEY, encode_packet,
};

/// OP_SECIDENTSTATE: the peer told us which credential it needs; send the
/// public key when requested, then try to send our signature, falling back to
/// a fresh probe when the peer needs ours.
pub(super) async fn handle_secident_state(
    transport: &mut Ed2kTransport,
    peer_addr: SocketAddr,
    secure_ident: &Arc<Ed2kSecureIdent>,
    peer_secure_ident: &mut Ed2kPeerSecureIdentState,
    transfer_runtime: &Ed2kTransferRuntime,
    user_hash: Option<[u8; 16]>,
    payload: &[u8],
) -> Result<()> {
    let (state, challenge) = decode_secident_state(payload)?;
    debug!(
        "received eMule OP_SECIDENTSTATE from {peer_addr} transport={} state={} challenge={challenge}",
        transport.mode.as_str(),
        state
    );
    peer_secure_ident.peer_challenge_from = Some(challenge);
    if state != 0 {
        peer_secure_ident.pending_signature = true;
    }
    if state == ED2K_SECURE_IDENT_KEY_AND_SIGNATURE_NEEDED {
        let public_key = encode_packet(
            OP_EMULEPROT,
            OP_PUBLICKEY,
            &secure_ident.public_key_payload()?,
        );
        transport
            .write_all_diagnostic("listener", peer_addr, "public_key", &public_key)
            .await
            .with_context(|| format!("failed to send OP_PUBLICKEY to {peer_addr}"))?;
    }
    if !try_send_secure_ident_signature(
        transport,
        peer_addr,
        secure_ident,
        peer_secure_ident,
        "listener",
    )
    .await?
        && state == ED2K_SECURE_IDENT_SIGNATURE_NEEDED
        && peer_secure_ident.challenge_for.is_none()
    {
        let request =
            begin_persisted_secure_ident_probe(peer_secure_ident, transfer_runtime, user_hash);
        peer_secure_ident.pending_signature = true;
        transport
            .write_all_diagnostic("listener", peer_addr, "secure_ident_probe", &request)
            .await
            .with_context(|| format!("failed to send fallback OP_SECIDENTSTATE to {peer_addr}"))?;
        try_send_secure_ident_signature(
            transport,
            peer_addr,
            secure_ident,
            peer_secure_ident,
            "listener",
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
    secure_ident: &Arc<Ed2kSecureIdent>,
    peer_secure_ident: &mut Ed2kPeerSecureIdentState,
    payload: &[u8],
) -> Result<()> {
    peer_secure_ident.peer_public_key = Some(decode_public_key_payload(payload)?);
    debug!(
        "received eMule OP_PUBLICKEY from {peer_addr} transport={} key_len={}",
        transport.mode.as_str(),
        peer_secure_ident
            .peer_public_key
            .as_ref()
            .map_or(0, Vec::len)
    );
    let _ = try_send_secure_ident_signature(
        transport,
        peer_addr,
        secure_ident,
        peer_secure_ident,
        "listener",
    )
    .await?;
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum SignatureDisposition {
    Malformed,
    Ignored,
    VerdictChanged,
}

#[cfg(test)]
mod tests {
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::ed2k_tcp::Ed2kTransportMode;

    #[tokio::test]
    async fn secure_ident_queue_distinguishes_ignored_failure_and_conflict() {
        let root = tempfile::tempdir().unwrap();
        let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (socket, addr) = listener.accept().await.unwrap();
        let transport = Ed2kTransport::from_parts(
            socket,
            Default::default(),
            None,
            None,
            Ed2kTransportMode::Plaintext,
        );
        let us = Arc::new(Ed2kSecureIdent::generate().unwrap());
        let peer = Ed2kSecureIdent::generate().unwrap();
        let mut upload = super::super::upload_peer_identity_from_socket(addr);
        let user_hash = [0x49; 16];
        upload.user_hash = Some(user_hash);
        upload.ident_verified = true;
        let mut state = Ed2kPeerSecureIdentState::default();
        state.peer_ident_verified = true;
        let mut signature = [0; 65];
        signature[0] = 64;

        assert_eq!(
            handle_signature(
                &transport,
                addr,
                &us,
                &mut state,
                &mut upload,
                &runtime,
                &signature
            )
            .await,
            SignatureDisposition::Ignored
        );
        assert!(upload.ident_verified && !upload.ident_bad_guy);
        assert!(!state.peer_signature_received);

        state.challenge_for = Some(1);
        state.peer_public_key = Some(peer.public_key_der().to_vec());
        assert_eq!(
            handle_signature(
                &transport,
                addr,
                &us,
                &mut state,
                &mut upload,
                &runtime,
                &signature
            )
            .await,
            SignatureDisposition::VerdictChanged
        );
        assert!(!upload.ident_verified && !upload.ident_bad_guy);

        runtime
            .bind_verified_secure_ident(user_hash, us.public_key_der())
            .unwrap();
        state.challenge_for = Some(2);
        assert_eq!(
            handle_signature(
                &transport,
                addr,
                &us,
                &mut state,
                &mut upload,
                &runtime,
                &signature
            )
            .await,
            SignatureDisposition::VerdictChanged
        );
        assert!(!upload.ident_verified && upload.ident_bad_guy);
        assert_eq!(
            handle_signature(
                &transport,
                addr,
                &us,
                &mut state,
                &mut upload,
                &runtime,
                &signature
            )
            .await,
            SignatureDisposition::Ignored
        );
        assert!(upload.ident_bad_guy);
    }
}

/// Verify an admitted signature and return whether it changed upload queue state.
/// A decoded frame may still count as Buddy activity without affecting the queue.
pub(super) async fn handle_signature(
    transport: &Ed2kTransport,
    peer_addr: SocketAddr,
    secure_ident: &Arc<Ed2kSecureIdent>,
    peer_secure_ident: &mut Ed2kPeerSecureIdentState,
    peer_upload_identity: &mut Ed2kUploadPeerIdentity,
    transfer_runtime: &Ed2kTransferRuntime,
    payload: &[u8],
) -> SignatureDisposition {
    match decode_signature_payload(payload) {
        Ok(signature) => {
            if peer_secure_ident.challenge_for.is_none()
                || peer_secure_ident.peer_public_key.is_none()
            {
                return SignatureDisposition::Ignored;
            }
            if let Some(user_hash) = peer_upload_identity.user_hash {
                match transfer_runtime.pinned_secure_ident_public_key(user_hash) {
                    Ok(pinned_public_key) => {
                        peer_secure_ident.pinned_public_key = pinned_public_key;
                    }
                    Err(error) => {
                        debug!("failed to hydrate pinned secure-ident pubkey: {error:#}");
                        return SignatureDisposition::Ignored;
                    }
                }
            }
            let receiver_ip = peer_secure_ident
                .signature_receiver_ipv4(&signature, transport.stream.local_addr().ok())
                .await;
            let verification = verify_peer_secure_ident_signature(
                secure_ident,
                peer_secure_ident,
                &signature,
                peer_addr,
                receiver_ip,
            );
            if matches!(
                verification,
                PeerSecureIdentVerificationOutcome::Ignored
                    | PeerSecureIdentVerificationOutcome::AlreadyAttempted { .. }
            ) {
                return SignatureDisposition::Ignored;
            }
            let mut verified = verification.verified();
            let mut key_conflict = verification == PeerSecureIdentVerificationOutcome::KeyConflict;
            if verification.newly_verified()
                && let (Some(user_hash), Some(public_key)) = (
                    peer_upload_identity.user_hash,
                    peer_secure_ident.peer_public_key.as_deref(),
                )
            {
                match transfer_runtime.bind_verified_secure_ident(user_hash, public_key) {
                    Ok(bind_outcome) => {
                        peer_secure_ident.pinned_public_key =
                            Some(bind_outcome.pinned_public_key().to_vec());
                        if !bind_outcome.accepted() {
                            key_conflict = true;
                            verified = false;
                            peer_secure_ident.peer_ident_verified = false;
                            debug!("rejected mismatched secure-ident pubkey for pinned identity");
                        }
                    }
                    Err(error) => {
                        verified = false;
                        peer_secure_ident.peer_ident_verified = false;
                        debug!("failed to bind verified secure-ident pubkey: {error:#}");
                    }
                }
            }
            dump_ed2k_tcp_listener_meta(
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
            peer_upload_identity.ident_verified = verified;
            // WHY: stock gives an admitted signature failure neutral credit.
            // A conflict with a pinned identity is a separate queue verdict.
            peer_upload_identity.ident_bad_guy = key_conflict;
            if verified && verification.newly_verified() {
                peer_secure_ident.verified_user_hash = peer_upload_identity.user_hash;
            }
            SignatureDisposition::VerdictChanged
        }
        Err(error) => {
            dump_ed2k_tcp_listener_meta(
                peer_addr,
                Some(transport.mode),
                "secure_ident_signature_invalid",
                || format!("error={error:#}"),
            );
            SignatureDisposition::Malformed
        }
    }
}
