//! Download-session secure-identification handlers (OP_SECIDENTSTATE,
//! OP_PUBLICKEY, OP_SIGNATURE). These drive the eMule SUI challenge/response:
//! send our public key + signature on demand, and RSA-verify the uploader's
//! returned signature for the diagnostic dump.

use std::net::SocketAddr;

use anyhow::{Context, Result};

use crate::ed2k_tcp::identity::PeerSecureIdentVerificationOutcome;
use crate::ed2k_tcp::{
    ED2K_SECURE_IDENT_KEY_AND_SIGNATURE_NEEDED, ED2K_SECURE_IDENT_SIGNATURE_NEEDED,
    Ed2kSecureIdent, Ed2kTransport, OP_EMULEPROT, OP_PUBLICKEY, begin_persisted_secure_ident_probe,
    decode_public_key_payload, decode_secident_state, decode_signature_payload,
    dump_ed2k_tcp_download_meta, encode_packet, try_send_secure_ident_signature,
    verify_peer_secure_ident_signature,
};

use crate::ed2k_transfer::Ed2kTransferRuntime;
use tracing::debug;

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

/// OP_SIGNATURE: RSA-verify the uploader's signature against the challenge we
/// issued and record the verified/unverified verdict in the diagnostic dump.
pub(super) async fn handle_signature(
    transport: &Ed2kTransport,
    peer_addr: SocketAddr,
    secure_ident: &Ed2kSecureIdent,
    session_state: &mut DownloadSessionState,
    transfer_runtime: &Ed2kTransferRuntime,
    payload: &[u8],
) {
    match decode_signature_payload(payload) {
        Ok(signature) => {
            // A valid signature on an anonymous connection proves key
            // ownership only. It cannot bind the placeholder to that key.
            let user_hash = session_state.peer_user_hash.filter(|hash| *hash != [0; 16]);
            if let Some(user_hash) = user_hash {
                match transfer_runtime.pinned_secure_ident_public_key(user_hash) {
                    Ok(pinned_public_key) => {
                        session_state.peer_secure_ident.pinned_public_key = pinned_public_key;
                    }
                    Err(error) => {
                        debug!("failed to hydrate pinned secure-ident pubkey: {error:#}");
                        session_state.peer_secure_ident.peer_ident_verified = false;
                        return;
                    }
                }
            }
            let receiver_ip = session_state
                .peer_secure_ident
                .signature_receiver_ipv4(&signature, transport.stream.local_addr().ok())
                .await;
            let verification = verify_peer_secure_ident_signature(
                secure_ident,
                &mut session_state.peer_secure_ident,
                &signature,
                peer_addr,
                receiver_ip,
            );
            if verification == PeerSecureIdentVerificationOutcome::Ignored {
                return;
            }
            let mut verified = verification.verified();
            if verification.newly_verified()
                && let (Some(user_hash), Some(public_key)) = (
                    user_hash,
                    session_state.peer_secure_ident.peer_public_key.as_deref(),
                )
            {
                match transfer_runtime.bind_verified_secure_ident(user_hash, public_key) {
                    Ok(bind_outcome) => {
                        session_state.peer_secure_ident.pinned_public_key =
                            Some(bind_outcome.pinned_public_key().to_vec());
                        if !bind_outcome.accepted() {
                            verified = false;
                            session_state.peer_secure_ident.peer_ident_verified = false;
                            debug!("rejected mismatched secure-ident pubkey for pinned identity");
                        }
                    }
                    Err(error) => {
                        verified = false;
                        session_state.peer_secure_ident.peer_ident_verified = false;
                        debug!("failed to bind verified secure-ident pubkey: {error:#}");
                    }
                }
            }
            if verified && verification.newly_verified() {
                session_state.peer_secure_ident.verified_user_hash = user_hash;
            }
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
        }
        Err(error) => {
            dump_ed2k_tcp_download_meta(
                peer_addr,
                Some(transport.mode),
                "secure_ident_signature_invalid",
                || format!("error={error:#}"),
            );
        }
    }
}
