use std::{net::SocketAddr, time::Duration};

use anyhow::{Context, Result};
use emulebb_kad_proto::Ed2kHash;

use crate::{
    ed2k_tcp::{
        Ed2kFileIdentifier, Ed2kHashsetRequestOptions, Ed2kSecureIdent, Ed2kTransport,
        PeerSourceExchangeRequest, begin_persisted_secure_ident_probe,
        codec::{FilenameRequestExtension, encode_multipacket_source_request},
        dump_ed2k_tcp_download_meta, encode_aich_file_hash_request, encode_hashset_request,
        encode_hashset_request2, encode_multipacket_ext2_request, encode_multipacket_request,
        encode_request_filename, encode_request_sources2, encode_set_req_file_id,
        encode_start_upload_req,
    },
    ed2k_transfer::{
        ED2K_PART_SIZE, Ed2kResumeManifest, Ed2kTransferRuntime, Ed2kTransferState,
        ResidentManifest,
    },
};

use super::state::DownloadSessionState;

const HASHSET_STALL_UPLOAD_FALLBACK: Duration = Duration::from_millis(500);

pub(super) struct DownloadStartupStep<'a> {
    pub(super) transport: &'a mut Ed2kTransport,
    pub(super) peer_addr: SocketAddr,
    pub(super) secure_ident: &'a Ed2kSecureIdent,
    pub(super) transfer_runtime: &'a Ed2kTransferRuntime,
    pub(super) file_hash: &'a Ed2kHash,
    pub(super) file_hash_hex: &'a str,
    pub(super) send_initial_requests: bool,
    pub(super) manifest: &'a mut ResidentManifest,
    pub(super) request_file_identifier: &'a Ed2kFileIdentifier,
    pub(super) session_state: &'a mut DownloadSessionState,
}

pub(super) async fn advance_download_startup(step: DownloadStartupStep<'_>) -> Result<()> {
    let DownloadStartupStep {
        transport,
        peer_addr,
        secure_ident: _secure_ident,
        transfer_runtime,
        file_hash,
        file_hash_hex,
        send_initial_requests,
        manifest,
        request_file_identifier,
        session_state,
    } = step;
    if send_initial_requests
        && session_state.hello_complete
        && !session_state.secure_ident_started
        && session_state.remote_supports_secure_ident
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
            .with_context(|| format!("failed to send OP_SECIDENTSTATE to {peer_addr}"))?;
        session_state.secure_ident_started = true;
    }

    // Reserve only after HELLO has identified the peer and negotiated SX2.
    // The same permit covers standalone, bundled, prepared and callback writes.
    let source_exchange = if send_initial_requests
        && session_state.hello_complete
        && session_state.source_exchange_allowed
        && session_state.remote_supports_source_exchange2
        && !session_state.source_request_sent
    {
        let complete = session_state
            .peer_part_bitmap
            .as_deref()
            .map(|parts| !parts.is_empty() && parts.iter().all(|part| *part));
        let permit = transfer_runtime.reserve_source_exchange(
            manifest.token,
            peer_addr,
            session_state.peer_user_hash,
            session_state.source_exchange_plan.total,
            complete,
            tokio::time::Instant::now().into_std(),
        );
        session_state.source_exchange_allowed = permit.is_some();
        permit
    } else {
        None
    };

    if send_initial_requests
        && session_state.hello_complete
        && !session_state.startup_file_requests_sent
    {
        let version = session_state.extended_requests.version;
        let extension = FilenameRequestExtension {
            version,
            complete_source_count: if version >= 2 {
                transfer_runtime.known_complete_source_count(manifest.token, manifest.pieces.len())
            } else {
                0
            },
        };
        if session_state.remote_supports_file_identifiers {
            let source_exchange_request = source_exchange_request_for_peer(session_state);
            let multipacket_ext2 = encode_multipacket_ext2_request(
                request_file_identifier,
                manifest.file_size,
                extension,
                manifest
                    .pieces
                    .iter()
                    .map(|piece| piece.state == Ed2kTransferState::Verified),
                source_exchange_request,
            );
            transport
                .write_all_diagnostic(
                    "native_download",
                    peer_addr,
                    "multipacket_ext2_request",
                    &multipacket_ext2,
                )
                .await
                .with_context(|| format!("failed to send OP_MULTIPACKET_EXT2 to {peer_addr}"))?;
            session_state.source_request_sent =
                source_exchange_request != PeerSourceExchangeRequest::None;
            session_state.aich_file_hash_requested = true;
        } else if session_state.remote_supports_multipacket {
            let source_exchange_request = source_exchange_request_for_peer(session_state);
            let request_aich = session_state.remote_supports_aich;
            let multipacket = encode_multipacket_request(
                file_hash,
                manifest.file_size,
                extension,
                manifest
                    .pieces
                    .iter()
                    .map(|piece| piece.state == Ed2kTransferState::Verified),
                session_state.remote_supports_ext_multipacket,
                source_exchange_request,
                request_aich,
            );
            let label = if session_state.remote_supports_ext_multipacket {
                "multipacket_ext_request"
            } else {
                "multipacket_request"
            };
            transport
                .write_all_diagnostic("native_download", peer_addr, label, &multipacket)
                .await
                .with_context(|| format!("failed to send legacy multipacket to {peer_addr}"))?;
            session_state.source_request_sent =
                source_exchange_request != PeerSourceExchangeRequest::None;
            session_state.aich_file_hash_requested = request_aich;
        } else {
            let request_filename = encode_request_filename(
                file_hash,
                manifest.file_size,
                extension,
                manifest
                    .pieces
                    .iter()
                    .map(|piece| piece.state == Ed2kTransferState::Verified),
            );
            transport
                .write_all_diagnostic(
                    "native_download",
                    peer_addr,
                    "request_filename",
                    &request_filename,
                )
                .await
                .with_context(|| format!("failed to send OP_REQUESTFILENAME to {peer_addr}"))?;

            if manifest.file_size > ED2K_PART_SIZE {
                let set_req_file_id = encode_set_req_file_id(file_hash);
                transport
                    .write_all_diagnostic(
                        "native_download",
                        peer_addr,
                        "set_req_file_id",
                        &set_req_file_id,
                    )
                    .await
                    .with_context(|| format!("failed to send OP_SETREQFILEID to {peer_addr}"))?;
            }
        }
        session_state.last_tcp_file_request = Some(tokio::time::Instant::now().into_std());
        session_state.startup_file_requests_sent = true;
    }

    // Source exchange is SX2-only (REF-002 / the sx1-live-source-exchange
    // omission): only request sources from an SX2-capable peer via
    // OP_REQUESTSOURCES2. We never send the legacy SX1 OP_REQUESTSOURCES, so a
    // peer that advertised only SX1 is not asked for sources.
    // WHY: metadata-only preparation deliberately omits SX2. The actual sent
    // flag, not file-identifier capability, prevents a duplicate embedded or
    // standalone request while still allowing SX2 after prepared admission.
    if send_initial_requests
        && session_state.hello_complete
        && !session_state.source_request_sent
        && session_state.source_exchange_allowed
        && session_state.remote_supports_source_exchange2
    {
        // aMule 3.0.1 accepts embedded SX2 but disconnects on the valid
        // standalone length. Use the negotiated legacy multipacket after a
        // metadata probe, without repeating the filename or status requests.
        let (source_request, label) = if session_state.remote_supports_multipacket
            && !session_state.remote_supports_file_identifiers
        {
            (
                encode_multipacket_source_request(
                    file_hash,
                    manifest.file_size,
                    session_state.remote_supports_ext_multipacket,
                ),
                "multipacket_request_sources2",
            )
        } else {
            (encode_request_sources2(file_hash), "request_sources2")
        };
        transport
            .write_all_diagnostic("native_download", peer_addr, label, &source_request)
            .await
            .with_context(|| format!("failed to send OP_REQUESTSOURCES2 to {peer_addr}"))?;
        session_state.source_request_sent = true;
    }
    if let Some(permit) = source_exchange {
        debug_assert!(session_state.source_request_sent);
        permit.sent(tokio::time::Instant::now().into_std());
    }

    if send_initial_requests
        && session_state.hello_complete
        && !session_state.aich_file_hash_requested
        && !session_state.remote_supports_file_identifiers
        && session_state.remote_supports_aich
    {
        let aich_file_hash_request = encode_aich_file_hash_request(file_hash);
        transport
            .write_all_diagnostic(
                "native_download",
                peer_addr,
                "aich_file_hash_request",
                &aich_file_hash_request,
            )
            .await
            .with_context(|| format!("failed to send OP_AICHFILEHASHREQ to {peer_addr}"))?;
        session_state.aich_file_hash_requested = true;
    }

    let request_md4 = !manifest.md4_hashset_acquired && !session_state.hashset_requested;
    let request_aich = session_state.remote_supports_file_identifiers
        && manifest.file_size > ED2K_PART_SIZE
        && manifest.aich_root.is_some()
        && !manifest.aich_hashset_acquired
        && session_state.peer_advertised_aich_root.is_some()
        && session_state.aich_hashset_requested_generation.is_none();
    if send_initial_requests
        && session_state.hello_complete
        && manifest.file_size != 0
        && (request_md4 || request_aich)
        && session_state.startup_file_response_received
    {
        if manifest.file_size < ED2K_PART_SIZE {
            *manifest = transfer_runtime
                .store_md4_hashset(manifest.token, Vec::new())
                .await?;
        } else {
            let hashset_request = if session_state.remote_supports_file_identifiers {
                encode_hashset_request2(
                    request_file_identifier,
                    Ed2kHashsetRequestOptions {
                        request_md4,
                        // Stock requests part hashes for an already accepted
                        // master. A peer advertisement is evidence, not trust.
                        request_aich,
                    },
                )?
            } else {
                encode_hashset_request(file_hash)
            };
            transport
                .write_all_diagnostic(
                    "native_download",
                    peer_addr,
                    "hashset_request",
                    &hashset_request,
                )
                .await
                .with_context(|| {
                    if session_state.remote_supports_file_identifiers {
                        format!("failed to send OP_HASHSETREQUEST2 to {peer_addr}")
                    } else {
                        format!("failed to send OP_HASHSETREQUEST to {peer_addr}")
                    }
                })?;
            session_state.hashset_requested = true;
            if request_aich {
                session_state.aich_hashset_requested_generation =
                    Some(manifest.aich_trust_generation);
                session_state.aich_hashset_answer_pending = true;
            }
            session_state.hashset_requested_at = Some(tokio::time::Instant::now());
        }
    }

    if upload_request_delay(send_initial_requests, manifest, session_state) == Some(Duration::ZERO)
    {
        if !manifest.md4_hashset_acquired {
            dump_ed2k_tcp_download_meta(
                peer_addr,
                Some(transport.mode),
                "upload_request_hashset_fallback",
                || format!("file_hash={file_hash_hex}"),
            );
        }
        let start_upload = encode_start_upload_req(file_hash);
        transport
            .write_all_diagnostic("native_download", peer_addr, "start_upload", &start_upload)
            .await
            .with_context(|| format!("failed to send OP_STARTUPLOADREQ to {peer_addr}"))?;
        session_state.upload_requested = true;
        session_state.queue_rank_pending = true;
    }

    Ok(())
}

/// Time until we can join the peer's queue, or no timer while waiting for metadata.
pub(super) fn upload_request_delay(
    send_initial_requests: bool,
    manifest: &Ed2kResumeManifest,
    state: &DownloadSessionState,
) -> Option<Duration> {
    // WHY: only a single-part filename proves availability. Multipart replies must
    // pass the needed-part check first. Use this same gate for the fallback timer
    // so a stalled hashset cannot cause a zero-delay loop while status is missing.
    if !send_initial_requests
        || !state.hello_complete
        || manifest.file_size == 0
        || state.upload_requested
        || state.peer_part_bitmap.is_none()
    {
        return None;
    }
    if manifest.md4_hashset_acquired {
        return Some(Duration::ZERO);
    }
    state
        .hashset_requested_at
        .map(|requested_at| HASHSET_STALL_UPLOAD_FALLBACK.saturating_sub(requested_at.elapsed()))
}

fn source_exchange_request_for_peer(
    session_state: &DownloadSessionState,
) -> PeerSourceExchangeRequest {
    // Source exchange is SX2-only (REF-002 / the sx1-live-source-exchange
    // omission): request sources only from an SX2-capable peer. A peer that
    // advertised only the legacy SX1 is never asked (no V1 fallback).
    if session_state.source_exchange_allowed && session_state.remote_supports_source_exchange2 {
        PeerSourceExchangeRequest::V2
    } else {
        PeerSourceExchangeRequest::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(sx1: bool, sx2: bool, allowed: bool) -> DownloadSessionState {
        let mut s = DownloadSessionState::new(true, false, allowed, None, None, None);
        s.remote_supports_source_exchange = sx1;
        s.remote_supports_source_exchange2 = sx2;
        s
    }

    #[tokio::test(start_paused = true)]
    async fn multipart_startup_does_not_poll_a_stalled_hashset_without_status() {
        let (_store, job) = crate::ed2k_transfer::test_support::admit_unallocated_job(
            Ed2kHash::from_bytes([0x41; 16]),
            "Alpha.bin".into(),
            ED2K_PART_SIZE + 1,
        );
        let manifest = Ed2kResumeManifest::new(&job);
        let mut peer = state(false, false, false);
        peer.startup_file_response_received = true;
        peer.hashset_requested = true;
        peer.hashset_requested_at = Some(tokio::time::Instant::now());
        assert_eq!(upload_request_delay(true, &manifest, &peer), None);
        tokio::time::advance(HASHSET_STALL_UPLOAD_FALLBACK).await;
        assert_eq!(upload_request_delay(true, &manifest, &peer), None);
        peer.peer_part_bitmap = Some(vec![false, true].into());
        assert_eq!(
            upload_request_delay(true, &manifest, &peer),
            Some(Duration::ZERO)
        );
        peer.upload_requested = true;
        assert_eq!(upload_request_delay(true, &manifest, &peer), None);
    }

    #[test]
    fn source_exchange_request_is_sx2_only() {
        // SX2-capable peer -> request V2 (REF-002: SX2-only).
        assert_eq!(
            source_exchange_request_for_peer(&state(true, true, true)),
            PeerSourceExchangeRequest::V2
        );
        // SX1-only peer -> never asked (no V1 fallback).
        assert_eq!(
            source_exchange_request_for_peer(&state(true, false, true)),
            PeerSourceExchangeRequest::None
        );
        // No source exchange at all -> None.
        assert_eq!(
            source_exchange_request_for_peer(&state(false, false, true)),
            PeerSourceExchangeRequest::None
        );
        // Source exchange not allowed (already requested) -> None even for SX2.
        assert_eq!(
            source_exchange_request_for_peer(&state(true, true, false)),
            PeerSourceExchangeRequest::None
        );
    }

    #[test]
    fn legacy_info_keeps_negotiated_sx2_and_updates_udp_by_tag_presence() {
        use crate::ed2k_tcp::hello::decode_emule_info_profile;
        use crate::ed2k_tcp::{EMULE_PROTOCOL_VERSION, ET_UDPPORT, ET_UDPVER, TAGTYPE_UINT16};

        let mut session = state(false, true, true);
        let initial = crate::ed2k_tcp::encode_emule_info_request(41000);
        super::super::apply_emule_info_profile(
            &mut session,
            decode_emule_info_profile(&initial[6..]).unwrap(),
        );
        for (protocol, fields, expected) in [
            (EMULE_PROTOCOL_VERSION, None, (41000, 4)),
            (EMULE_PROTOCOL_VERSION, Some((42000u16, 3u16)), (42000, 3)),
            (0xff, Some((0, 0)), (42000, 3)),
            (EMULE_PROTOCOL_VERSION, Some((0, 0)), (0, 0)),
        ] {
            let mut info = vec![
                0x30,
                protocol,
                if fields.is_some() { 2 } else { 0 },
                0,
                0,
                0,
            ];
            if let Some((port, version)) = fields {
                for (tag, value) in [(ET_UDPPORT, port), (ET_UDPVER, version)] {
                    info.extend_from_slice(&[TAGTYPE_UINT16, 1, 0, tag]);
                    info.extend_from_slice(&value.to_le_bytes());
                }
            }
            super::super::apply_emule_info_profile(
                &mut session,
                decode_emule_info_profile(&info).unwrap(),
            );
            assert_eq!((session.peer_udp_port, session.peer_udp_version), expected);
            assert_eq!(
                crate::ed2k_client_udp::udp_reask_eligible(
                    session.peer_udp_port,
                    session.peer_udp_version,
                    true,
                    false,
                    false,
                    false,
                ),
                expected.0 != 0 && expected.1 != 0,
            );
            assert_eq!(
                source_exchange_request_for_peer(&session),
                PeerSourceExchangeRequest::V2
            );
        }
    }
}
