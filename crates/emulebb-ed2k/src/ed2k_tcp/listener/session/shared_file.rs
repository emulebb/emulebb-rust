use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::MetadataDownloadSourceRoute;

use crate::{
    ed2k_server::Ed2kFoundSourceKey,
    ed2k_string::Ed2kStringEncoding,
    ed2k_tcp::{
        ED2K_SOURCE_EXCHANGE2_VERSION, Ed2kFileIdentifier, Ed2kFileIdentifierError, Ed2kTransport,
        OP_AICHFILEHASHREQ, OP_MULTIPACKET_EXT, OP_REQUESTFILENAME, OP_REQUESTSOURCES,
        OP_REQUESTSOURCES2, OP_SETREQFILEID,
    },
    ed2k_transfer::{
        ED2K_LEGACY_FILE_SIZE_MAX, ED2K_PART_SIZE, Ed2kSharedEntry, Ed2kTransferRuntime,
        Ed2kUploadPeerIdentity, ShareMembershipRevision,
    },
};

use super::super::super::codec::{
    FilenamePartCountMismatch, MAX_SOURCE_EXCHANGE_ENTRIES, RequestFilenameExtInfo,
    SourceExchangePeer, decode_exact_file_hash_payload, decode_file_hash_payload,
    decode_hashset_request2, decode_multipacket_filename_ext_info,
    decode_request_filename_ext_info, decode_request_sources_payload, encode_aich_file_hash_answer,
    encode_answer_sources2, encode_file_desc, encode_file_req_ans_nofil, encode_file_status,
    encode_hashset_answer, encode_hashset_answer2, encode_multipacket_answer,
    encode_multipacket_ext2_answer, encode_request_filename_answer,
};

const SOURCE_EXCHANGE_RARE_FILE_MAX_SOURCES: usize = 50;
const SOURCE_EXCHANGE_RARE_REASK_INTERVAL: Duration = Duration::from_secs(40 * 60);
const SOURCE_EXCHANGE_COMMON_REASK_INTERVAL: Duration = Duration::from_secs(160 * 60);
const SOURCE_EXCHANGE_CONNECTION_LATENCY: Duration = Duration::from_millis(22_050);

#[derive(Debug, Default)]
pub(in crate::ed2k_tcp) struct SourceExchangeResponseThrottle {
    last_request_at: Option<Instant>,
}

impl SourceExchangeResponseThrottle {
    fn should_serve(&mut self, file_is_complete: bool, source_count: usize, now: Instant) -> bool {
        let interval = if !file_is_complete && source_count <= SOURCE_EXCHANGE_RARE_FILE_MAX_SOURCES
        {
            SOURCE_EXCHANGE_RARE_REASK_INTERVAL
        } else {
            SOURCE_EXCHANGE_COMMON_REASK_INTERVAL
        };
        let allowed = self.last_request_at.is_none_or(|last_request_at| {
            now.saturating_duration_since(last_request_at)
                .saturating_add(SOURCE_EXCHANGE_CONNECTION_LATENCY)
                > interval
        });
        if allowed {
            self.last_request_at = Some(now);
        }
        allowed
    }
}

struct SourceExchangeReplyContext<'a> {
    transfer_runtime: &'a Ed2kTransferRuntime,
    transport: &'a mut Ed2kTransport,
    requester: SourceExchangeRequester,
    throttle: &'a mut SourceExchangeResponseThrottle,
}

#[derive(Clone, Copy)]
pub(in crate::ed2k_tcp) struct SourceExchangeRequester {
    peer_addr: SocketAddr,
    direct_endpoint: Option<(Ipv4Addr, u16)>,
    user_hash: Option<[u8; 16]>,
}

impl SourceExchangeRequester {
    pub(in crate::ed2k_tcp) fn new(
        peer_addr: SocketAddr,
        identity: &Ed2kUploadPeerIdentity,
    ) -> Self {
        let direct_endpoint = match identity.ip {
            IpAddr::V4(ip)
                if identity.client_id == Some(u32::from_le_bytes(ip.octets()))
                    && identity.classic_sx2_options.is_some() =>
            {
                Some((ip, identity.tcp_port))
            }
            _ => None,
        };
        Self {
            peer_addr,
            direct_endpoint,
            user_hash: identity.user_hash.filter(|hash| *hash != [0; 16]),
        }
    }

    fn excludes(self, endpoint: (Ipv4Addr, u16), user_hash: Option<[u8; 16]>) -> bool {
        // WHY: Stock eMule skips the requester object. Recorded sources can
        // lack a hash, so match the dialable route as well as a known user hash.
        self.direct_endpoint == Some(endpoint)
            || self.user_hash.is_some_and(|hash| user_hash == Some(hash))
    }
}

/// Requester-side availability retained for the life of an upload connection.
/// Stock keeps this on the upload-client object and consults it when choosing
/// useful SX peers. The complete-source count is retained alongside the bitmap
/// because both fields belong to the same extended-request state update.
#[derive(Debug, Clone)]
pub(in crate::ed2k_tcp) struct RequesterFileState {
    pub(super) file_hash: Ed2kHash,
    pub(super) part_status: Option<Vec<bool>>,
    pub(super) complete_source_count: u16,
    pub(super) pending_observation: bool,
    pub(super) observation: Option<(Instant, ShareMembershipRevision)>,
}

/// Stamp the received request before file lookup or an upload-queue wait.
/// A later attachment cannot extend the age of these bits or move them
/// across a withdrawal. Skip this optional estimate on catalog contention.
fn requester_observation(
    runtime: &Ed2kTransferRuntime,
    file: &Ed2kHash,
    version: u8,
) -> Option<(Instant, ShareMembershipRevision)> {
    if version == 0 {
        return None;
    }
    let catalog = runtime.shared_catalog();
    let catalog = catalog.try_read().ok()?;
    catalog
        .entry_by_hash(file)
        .filter(|entry| entry.verified_complete)
        .map(|_| (Instant::now(), catalog.source_membership_revision()))
}

impl RequesterFileState {
    fn part_status_for(&self, file_hash: &Ed2kHash) -> Option<&[bool]> {
        (self.file_hash == *file_hash)
            .then_some(self.part_status.as_deref())
            .flatten()
    }
}

#[derive(Clone, Copy)]
pub(in crate::ed2k_tcp) struct PeerFileRequestCapabilities {
    pub(in crate::ed2k_tcp) string_encoding: Ed2kStringEncoding,
    pub(in crate::ed2k_tcp) supports_large_files: bool,
    pub(in crate::ed2k_tcp) extended_requests_version: u8,
    pub(in crate::ed2k_tcp) accepts_file_descriptions: bool,
}

impl PeerFileRequestCapabilities {
    fn permits_size(self, size: u64) -> bool {
        self.supports_large_files || size <= ED2K_LEGACY_FILE_SIZE_MAX
    }
}

pub(in crate::ed2k_tcp) async fn handle_multipacket_ext2_request(
    transfer_runtime: &Ed2kTransferRuntime,
    transport: &mut Ed2kTransport,
    requester: SourceExchangeRequester,
    payload: &[u8],
    peer: PeerFileRequestCapabilities,
    requester_file_state: &mut Option<RequesterFileState>,
    source_exchange_throttle: &mut SourceExchangeResponseThrottle,
) -> Result<Option<Ed2kHash>> {
    let peer_addr = requester.peer_addr;
    let (requested_identifier, mut remaining) = match Ed2kFileIdentifier::decode(payload) {
        Ok(decoded) => decoded,
        Err(
            error @ (Ed2kFileIdentifierError::UnsupportedDescriptor(_)
            | Ed2kFileIdentifierError::MissingMd4),
        ) => {
            // WHY: Stock ignores an unsupported EXT2 file identifier for this
            // request. TCP has already consumed the frame.
            tracing::debug!(%peer_addr, %error, "ignoring eD2K EXT2 request");
            return Ok(None);
        }
        Err(error) => return Err(error.into()),
    };
    let requested = requested_identifier.file_hash;
    let observation =
        requester_observation(transfer_runtime, &requested, peer.extended_requests_version);
    let Some(shared) = transfer_runtime
        .local_file_request_entry(&requested)
        .await?
        .filter(|entry| peer.permits_size(entry.file_size))
    else {
        send_nofile(transport, peer_addr, &requested, "multipacket_ext2_nofil").await?;
        return Ok(None);
    };
    let shared_identifier = Ed2kFileIdentifier::from_shared_entry(&shared)?;
    if !shared_identifier.matches_relaxed(&requested_identifier) {
        send_nofile(
            transport,
            peer_addr,
            &requested,
            "multipacket_ext2_mismatch",
        )
        .await?;
        return Ok(None);
    }

    let mut include_filename = false;
    let mut include_status = false;
    while let Some((&sub_opcode, rest)) = remaining.split_first() {
        remaining = rest;
        match sub_opcode {
            OP_REQUESTFILENAME => {
                let decoded = decode_multipacket_filename_ext_info(
                    remaining,
                    shared.file_size,
                    peer.extended_requests_version,
                );
                let Some((ext_info, rest)) = resolve_filename_ext_info(
                    decoded,
                    transport,
                    peer_addr,
                    &requested,
                    requester_file_state,
                )
                .await?
                else {
                    return Ok(None);
                };
                remaining = rest;
                *requester_file_state = Some(RequesterFileState {
                    file_hash: requested,
                    part_status: ext_info.part_status,
                    complete_source_count: ext_info.complete_source_count,
                    pending_observation: true,
                    observation: observation.clone(),
                });
                include_filename = true;
            }
            OP_SETREQFILEID => {
                include_status = true;
            }
            OP_REQUESTSOURCES => {
                // SX2-only (REF-002 / sx1-live-source-exchange omission): a legacy
                // SX1 OP_REQUESTSOURCES sub-op carries no extra payload, so it is
                // consumed but never answered with OP_ANSWERSOURCES.
            }
            OP_REQUESTSOURCES2 => {
                if remaining.len() < 3 {
                    anyhow::bail!("short OP_REQUESTSOURCES2 sub-payload in OP_MULTIPACKET_EXT2");
                }
                let requested_version = remaining[0];
                remaining = &remaining[3..];
                if requested_version == 0 {
                    continue;
                }
                if !source_exchange_request_allowed(
                    transfer_runtime,
                    &shared,
                    source_exchange_throttle,
                    Instant::now(),
                )
                .await?
                {
                    continue;
                }
                let used_version = requested_version.min(ED2K_SOURCE_EXCHANGE2_VERSION);
                let sources = source_exchange_peers(
                    transfer_runtime,
                    &requested,
                    &shared,
                    used_version,
                    requester,
                    requester_file_state.as_ref(),
                )
                .await?;
                if sources.is_empty() {
                    continue;
                }
                let reply = encode_answer_sources2(&requested, used_version, &sources)?;
                transport
                    .write_all_diagnostic("listener", peer_addr, "answer_sources", &reply)
                    .await
                    .with_context(|| {
                        format!("failed to send source exchange reply to {peer_addr}")
                    })?;
            }
            OP_AICHFILEHASHREQ => {}
            _ => {
                anyhow::bail!("unsupported OP_MULTIPACKET_EXT2 sub-op 0x{sub_opcode:02X}");
            }
        }
    }

    let status_body = include_status.then(|| shared.encode_part_status_body());
    let reply = encode_multipacket_ext2_answer(
        &shared_identifier,
        &shared.display_name,
        peer.string_encoding,
        include_filename,
        status_body.as_deref(),
    )?;
    transport
        .write_all_diagnostic("listener", peer_addr, "multipacket_ext2_answer", &reply)
        .await
        .with_context(|| format!("failed to send OP_MULTIPACKETANSWER_EXT2 to {peer_addr}"))?;
    Ok(Some(requested))
}

#[expect(
    clippy::too_many_arguments,
    reason = "wire request handler keeps peer capabilities and mutable state explicit"
)]
pub(in crate::ed2k_tcp) async fn handle_multipacket_request(
    transfer_runtime: &Ed2kTransferRuntime,
    transport: &mut Ed2kTransport,
    requester: SourceExchangeRequester,
    opcode: u8,
    payload: &[u8],
    peer_supports_aich: bool,
    peer_supports_file_identifiers: bool,
    peer: PeerFileRequestCapabilities,
    requester_file_state: &mut Option<RequesterFileState>,
    source_exchange_throttle: &mut SourceExchangeResponseThrottle,
) -> Result<Option<Ed2kHash>> {
    let peer_addr = requester.peer_addr;
    if payload.len() < 16 {
        anyhow::bail!("short OP_MULTIPACKET payload {}", payload.len());
    }
    let requested = Ed2kHash::from_bytes(payload[..16].try_into()?);
    let mut remaining = &payload[16..];
    let requested_size = if opcode == OP_MULTIPACKET_EXT {
        if remaining.len() < 8 {
            anyhow::bail!("short OP_MULTIPACKET_EXT size payload {}", payload.len());
        }
        let size = u64::from_le_bytes(remaining[..8].try_into()?);
        remaining = &remaining[8..];
        Some(size).filter(|size| *size != 0)
    } else {
        None
    };
    let observation =
        requester_observation(transfer_runtime, &requested, peer.extended_requests_version);
    let Some(shared) = transfer_runtime
        .local_file_request_entry(&requested)
        .await?
        .filter(|entry| peer.permits_size(entry.file_size))
    else {
        send_nofile(transport, peer_addr, &requested, "multipacket_nofil").await?;
        return Ok(None);
    };
    if requested_size.is_some_and(|size| size != shared.file_size) {
        send_nofile(
            transport,
            peer_addr,
            &requested,
            "multipacket_size_mismatch",
        )
        .await?;
        return Ok(None);
    }

    let mut include_filename = false;
    let mut include_status = false;
    let mut include_aich_root = None;
    while let Some((&sub_opcode, rest)) = remaining.split_first() {
        remaining = rest;
        match sub_opcode {
            OP_REQUESTFILENAME => {
                let decoded = decode_multipacket_filename_ext_info(
                    remaining,
                    shared.file_size,
                    peer.extended_requests_version,
                );
                let Some((ext_info, rest)) = resolve_filename_ext_info(
                    decoded,
                    transport,
                    peer_addr,
                    &requested,
                    requester_file_state,
                )
                .await?
                else {
                    return Ok(None);
                };
                remaining = rest;
                *requester_file_state = Some(RequesterFileState {
                    file_hash: requested,
                    part_status: ext_info.part_status,
                    complete_source_count: ext_info.complete_source_count,
                    pending_observation: true,
                    observation: observation.clone(),
                });
                include_filename = true;
            }
            OP_SETREQFILEID => {
                include_status = true;
            }
            OP_REQUESTSOURCES | OP_REQUESTSOURCES2 => {
                remaining = answer_source_request_subpacket(
                    SourceExchangeReplyContext {
                        transfer_runtime,
                        transport,
                        requester,
                        throttle: source_exchange_throttle,
                    },
                    &requested,
                    sub_opcode,
                    remaining,
                    requester_file_state.as_ref(),
                    &shared,
                )
                .await?;
            }
            OP_AICHFILEHASHREQ => {
                if !peer_supports_file_identifiers && peer_supports_aich {
                    include_aich_root = shared_aich_root(&shared);
                }
            }
            _ => {
                anyhow::bail!("unsupported OP_MULTIPACKET sub-op 0x{sub_opcode:02X}");
            }
        }
    }

    if include_filename || include_status || include_aich_root.is_some() {
        let status_body = include_status.then(|| shared.encode_part_status_body());
        let reply = encode_multipacket_answer(
            &requested,
            &shared.display_name,
            peer.string_encoding,
            include_filename,
            status_body.as_deref(),
            include_aich_root,
        )?;
        transport
            .write_all_diagnostic("listener", peer_addr, "multipacket_answer", &reply)
            .await
            .with_context(|| format!("failed to send OP_MULTIPACKETANSWER to {peer_addr}"))?;
    }
    Ok(Some(requested))
}

/// Stock keeps one dirty description for the current upload file per peer.
#[derive(Default)]
pub(in crate::ed2k_tcp) struct UploadFileDescription {
    file_hash: Option<Ed2kHash>,
    last_description: Option<(u8, String)>,
}

impl UploadFileDescription {
    pub(in crate::ed2k_tcp) fn select_file(&mut self, file_hash: Ed2kHash) {
        if self.file_hash != Some(file_hash) {
            self.file_hash = Some(file_hash);
            self.last_description = None;
        }
    }

    fn dirty_frame(
        &mut self,
        file_hash: Ed2kHash,
        shared: &Ed2kSharedEntry,
        peer: PeerFileRequestCapabilities,
    ) -> Option<Vec<u8>> {
        self.select_file(file_hash);
        if !peer.accepts_file_descriptions || !shared.is_servable() {
            return None;
        }
        if self
            .last_description
            .as_ref()
            .is_some_and(|(rating, comment)| *rating == shared.rating && *comment == shared.comment)
        {
            return None;
        }
        // WHY: Clearing the description consumes the dirty state without a
        // packet, so restoring the same nonempty value can be sent again.
        self.last_description = Some((shared.rating, shared.comment.clone()));
        (shared.rating != 0 || !shared.comment.is_empty())
            .then(|| encode_file_desc(shared.rating, &shared.comment, peer.string_encoding))
    }

    pub(in crate::ed2k_tcp) async fn send_if_dirty(
        &mut self,
        transport: &mut Ed2kTransport,
        peer_addr: SocketAddr,
        file_hash: Ed2kHash,
        shared: &Ed2kSharedEntry,
        peer: PeerFileRequestCapabilities,
    ) -> Result<()> {
        if let Some(frame) = self.dirty_frame(file_hash, shared, peer) {
            transport
                .write_all_diagnostic("listener", peer_addr, "file_desc", &frame)
                .await
                .with_context(|| format!("failed to send OP_FILEDESC to {peer_addr}"))?;
        }
        Ok(())
    }
}

pub(in crate::ed2k_tcp) async fn handle_request_filename(
    transfer_runtime: &Ed2kTransferRuntime,
    transport: &mut Ed2kTransport,
    peer_addr: SocketAddr,
    payload: &[u8],
    peer: PeerFileRequestCapabilities,
    requester_file_state: &mut Option<RequesterFileState>,
    description: &mut UploadFileDescription,
) -> Result<Option<Ed2kHash>> {
    let requested = decode_file_hash_payload(payload)?;
    let observation =
        requester_observation(transfer_runtime, &requested, peer.extended_requests_version);
    let Some(shared) = transfer_runtime
        .local_file_request_entry(&requested)
        .await?
        .filter(|entry| peer.permits_size(entry.file_size))
    else {
        // WHY: Stock ignores an unknown standalone filename request. The
        // subsequent status request owns the file-not-found response.
        return Ok(None);
    };
    let decoded = decode_request_filename_ext_info(
        &payload[16..],
        shared.file_size,
        peer.extended_requests_version,
    );
    let Some((ext_info, remaining)) = resolve_filename_ext_info(
        decoded,
        transport,
        peer_addr,
        &requested,
        requester_file_state,
    )
    .await?
    else {
        return Ok(None);
    };
    if !remaining.is_empty() {
        anyhow::bail!(
            "unexpected trailing OP_REQUESTFILENAME bytes {}",
            remaining.len()
        );
    }
    *requester_file_state = Some(RequesterFileState {
        file_hash: requested,
        part_status: ext_info.part_status,
        complete_source_count: ext_info.complete_source_count,
        pending_observation: true,
        observation,
    });
    let reply =
        encode_request_filename_answer(&requested, &shared.display_name, peer.string_encoding)?;
    transport
        .write_all_diagnostic("listener", peer_addr, "request_filename", &reply)
        .await
        .with_context(|| format!("failed to send OP_REQFILENAMEANSWER to {peer_addr}"))?;
    description
        .send_if_dirty(transport, peer_addr, requested, &shared, peer)
        .await?;
    Ok(Some(requested))
}

pub(in crate::ed2k_tcp) async fn handle_set_req_file_id(
    transfer_runtime: &Ed2kTransferRuntime,
    transport: &mut Ed2kTransport,
    peer_addr: SocketAddr,
    payload: &[u8],
    peer: PeerFileRequestCapabilities,
) -> Result<Option<Ed2kHash>> {
    let requested = decode_exact_file_hash_payload(payload, "OP_SETREQFILEID")?;
    // WHY: Stock answers status for a known multipart download before it has
    // verified data. Reporting file-not-found would discard a future source.
    // Status admits these jobs even before the filename request threshold.
    let shared = transfer_runtime
        .local_entry(&requested)
        .await?
        .filter(|entry| {
            peer.permits_size(entry.file_size)
                && (entry.is_servable() || entry.file_size > ED2K_PART_SIZE)
        });
    let reply = if let Some(shared) = &shared {
        encode_file_status(&requested, &shared.encode_part_status_body())
    } else {
        encode_file_req_ans_nofil(&requested)
    };
    transport
        .write_all_diagnostic("listener", peer_addr, "set_req_file_id", &reply)
        .await
        .with_context(|| format!("failed to send OP_SETREQFILEID response to {peer_addr}"))?;
    Ok(shared.map(|_| requested))
}

pub(in crate::ed2k_tcp) async fn handle_hashset_request(
    transfer_runtime: &Ed2kTransferRuntime,
    transport: &mut Ed2kTransport,
    peer_addr: SocketAddr,
    payload: &[u8],
) -> Result<Option<Ed2kHash>> {
    let requested = decode_exact_file_hash_payload(payload, "OP_HASHSETREQUEST")?;
    let Some(view) = transfer_runtime
        .local_upload_serving_view(&requested)
        .await?
    else {
        // A withdrawal or temporary publication fence is not evidence for
        // the remote peer's dead-source list. Leave this connection usable.
        return Ok(None);
    };
    let Some(hashset) = view.md4_parts()? else {
        return Ok(None);
    };
    let reply = encode_hashset_answer(&requested, &hashset)?;
    transport
        .write_all_diagnostic("listener", peer_addr, "hashset_request", &reply)
        .await
        .with_context(|| format!("failed to send OP_HASHSETANSWER to {peer_addr}"))?;
    Ok(Some(requested))
}

pub(in crate::ed2k_tcp) async fn handle_hashset_request2(
    transfer_runtime: &Ed2kTransferRuntime,
    transport: &mut Ed2kTransport,
    peer_addr: SocketAddr,
    payload: &[u8],
) -> Result<Option<Ed2kHash>> {
    let (requested_identifier, request_options) = decode_hashset_request2(payload)?;
    let requested = requested_identifier.file_hash;
    if !request_options.has_known_request() {
        return Ok(None);
    }
    // Resolve identifier and requested sections against one admission. A
    // competing reload cannot splice together separate views of the file.
    let Some(view) = transfer_runtime
        .local_upload_serving_view(&requested)
        .await?
    else {
        return Ok(None);
    };
    let shared_identifier =
        Ed2kFileIdentifier::from_shared_entry(&Ed2kSharedEntry::from_serving_view(&view))?;
    if !shared_identifier.matches_relaxed(&requested_identifier) {
        return Ok(None);
    }
    let md4 = if request_options.request_md4 {
        view.md4_parts()?
    } else {
        None
    };
    let aich = if request_options.request_aich {
        view.aich_parts()?
    } else {
        None
    };
    let reply = encode_hashset_answer2(&shared_identifier, md4.as_deref(), aich.as_ref())?;
    transport
        .write_all_diagnostic("listener", peer_addr, "hashset_request", &reply)
        .await
        .with_context(|| format!("failed to send OP_HASHSETANSWER2 to {peer_addr}"))?;
    Ok(Some(requested))
}

pub(in crate::ed2k_tcp) async fn handle_source_request(
    transfer_runtime: &Ed2kTransferRuntime,
    transport: &mut Ed2kTransport,
    requester: SourceExchangeRequester,
    opcode: u8,
    payload: &[u8],
    requester_file_state: Option<&RequesterFileState>,
    source_exchange_throttle: &mut SourceExchangeResponseThrottle,
) -> Result<Option<Ed2kHash>> {
    let peer_addr = requester.peer_addr;
    let (requested, requested_version) = decode_request_sources_payload(opcode, payload)?;
    // Source exchange is SX2-only (REF-002 / the sx1-live-source-exchange
    // omission): we serve OP_REQUESTSOURCES2 -> OP_ANSWERSOURCES2 only. A legacy
    // SX1 OP_REQUESTSOURCES is decoded (for the diagnostic dump) but never
    // answered with OP_ANSWERSOURCES.
    if opcode != OP_REQUESTSOURCES2 {
        return Ok(Some(requested));
    }
    if requested_version == 0 {
        return Ok(Some(requested));
    }
    if let Some(shared) = transfer_runtime.local_entry(&requested).await? {
        if !source_exchange_request_allowed(
            transfer_runtime,
            &shared,
            source_exchange_throttle,
            Instant::now(),
        )
        .await?
        {
            return Ok(Some(requested));
        }
        let used_version = requested_version.min(ED2K_SOURCE_EXCHANGE2_VERSION);
        let sources = source_exchange_peers(
            transfer_runtime,
            &requested,
            &shared,
            used_version,
            requester,
            requester_file_state,
        )
        .await?;
        if sources.is_empty() {
            return Ok(Some(requested));
        }
        let reply = encode_answer_sources2(&requested, used_version, &sources)?;
        transport
            .write_all_diagnostic("listener", peer_addr, "answer_sources", &reply)
            .await
            .with_context(|| format!("failed to send source exchange response to {peer_addr}"))?;
    }
    Ok(Some(requested))
}

async fn answer_source_request_subpacket<'a>(
    context: SourceExchangeReplyContext<'_>,
    requested: &Ed2kHash,
    opcode: u8,
    remaining: &'a [u8],
    requester_file_state: Option<&RequesterFileState>,
    shared: &Ed2kSharedEntry,
) -> Result<&'a [u8]> {
    // Source exchange is SX2-only (REF-002 / the sx1-live-source-exchange
    // omission): inside a multipacket we answer the OP_REQUESTSOURCES2 sub-op only.
    // A legacy SX1 OP_REQUESTSOURCES sub-op (which carries no extra payload) is
    // consumed but never answered with OP_ANSWERSOURCES.
    if opcode != OP_REQUESTSOURCES2 {
        return Ok(remaining);
    }
    if remaining.len() < 3 {
        anyhow::bail!("short OP_REQUESTSOURCES2 sub-payload in OP_MULTIPACKET");
    }
    let requested_version = remaining[0];
    let remaining = &remaining[3..];
    if requested_version == 0 {
        return Ok(remaining);
    }
    if !source_exchange_request_allowed(
        context.transfer_runtime,
        shared,
        context.throttle,
        Instant::now(),
    )
    .await?
    {
        return Ok(remaining);
    }
    let used_version = requested_version.min(ED2K_SOURCE_EXCHANGE2_VERSION);
    let sources = source_exchange_peers(
        context.transfer_runtime,
        requested,
        shared,
        used_version,
        context.requester,
        requester_file_state,
    )
    .await?;
    if sources.is_empty() {
        return Ok(remaining);
    }
    let reply = encode_answer_sources2(requested, used_version, &sources)?;
    let peer_addr = context.requester.peer_addr;
    context
        .transport
        .write_all_diagnostic("listener", peer_addr, "answer_sources", &reply)
        .await
        .with_context(|| format!("failed to send source exchange reply to {peer_addr}"))?;
    Ok(remaining)
}

async fn source_exchange_request_allowed(
    transfer_runtime: &Ed2kTransferRuntime,
    shared: &Ed2kSharedEntry,
    source_exchange_throttle: &mut SourceExchangeResponseThrottle,
    now: Instant,
) -> Result<bool> {
    let source_count = if shared.verified_complete {
        0
    } else {
        source_exchange_source_count(transfer_runtime, &shared.file_hash).await?
    };
    Ok(source_exchange_throttle.should_serve(shared.verified_complete, source_count, now))
}

async fn source_exchange_source_count(
    transfer_runtime: &Ed2kTransferRuntime,
    file_hash: &str,
) -> Result<usize> {
    let Some(token) = transfer_runtime.resolve_protocol_job(file_hash).await? else {
        return Ok(0);
    };
    // Stock throttle only distinguishes <=10, <=50 and >50. Read enough for
    // that decision without hydrating all persisted or live peer payloads.
    let page = transfer_runtime
        .download_source_endpoints_after(token, 0, 51)
        .await?;
    let mut endpoints = page
        .iter()
        .map(|entry| match entry.route {
            Some(MetadataDownloadSourceRoute::ServerLowId { client_id, server }) => {
                Ed2kFoundSourceKey::ServerLowId {
                    server_endpoint: server.into(),
                    client_id,
                }
            }
            _ => Ed2kFoundSourceKey::HighIdEndpoint {
                ip: entry.ip,
                tcp_port: entry.tcp_port,
            },
        })
        .collect::<HashSet<_>>();
    if endpoints.len() > 50 {
        return Ok(51);
    }
    transfer_runtime.visit_live_source_protocol(token, |endpoint, _, _, _| {
        if let IpAddr::V4(ip) = endpoint.ip() {
            endpoints.insert(Ed2kFoundSourceKey::HighIdEndpoint {
                ip,
                tcp_port: endpoint.port(),
            });
        }
        endpoints.len() <= 50
    });
    Ok(endpoints.len())
}

/// Build the SX2 list of useful sources for a shared file.
async fn source_exchange_peers(
    transfer_runtime: &Ed2kTransferRuntime,
    requested: &Ed2kHash,
    shared: &Ed2kSharedEntry,
    version: u8,
    requester: SourceExchangeRequester,
    requester_file_state: Option<&RequesterFileState>,
) -> Result<Vec<SourceExchangePeer>> {
    let requester_part_status =
        requester_file_state.and_then(|state| state.part_status_for(requested));
    let recorded = source_exchange_peers_excluding(
        transfer_runtime,
        requested,
        version,
        Some(requester),
        requester_part_status,
    )
    .await?;
    if shared.verified_complete {
        let mut peers = Vec::new();
        let mut seen = HashSet::new();
        let mut recorded_endpoints = recorded
            .iter()
            .map(|peer| (Ipv4Addr::from(peer.ip), peer.tcp_port))
            .collect::<HashSet<_>>();
        // Stock and aMule use the known file's uploading and waiting clients
        // for complete shares. A library entry need not have a download job.
        transfer_runtime
            .visit_shared_file_sources(requested, |candidate, bitmap| {
                let IpAddr::V4(ip) = candidate.ip else {
                    return true;
                };
                let Some(options) = candidate.classic_sx2_options else {
                    return true;
                };
                // The observed IPv4 must agree with the HELLO identity. This
                // also admits a real .0 endpoint for a hybrid-ID SX version.
                if candidate.client_id != Some(u32::from_le_bytes(ip.octets()))
                    || candidate.banned
                    || transfer_runtime.is_client_banned(Some(ip), candidate.user_hash.as_ref())
                    || !source_exchange_eligible(ip, candidate.tcp_port)
                    || requester.excludes((ip, candidate.tcp_port), candidate.user_hash)
                {
                    return true;
                }
                if !source_is_useful_to_requester(requester_part_status, bitmap) {
                    recorded_endpoints.remove(&(ip, candidate.tcp_port));
                    return true;
                }
                let (server_ip, server_port) = match candidate.server_endpoint {
                    Some(SocketAddr::V4(server)) => {
                        (u32::from_le_bytes(server.ip().octets()), server.port())
                    }
                    _ => (0, 0),
                };
                let peer = SourceExchangePeer {
                    ip: ip.octets(),
                    low_client_id: None,
                    tcp_port: candidate.tcp_port,
                    server_ip,
                    server_port,
                    user_hash: candidate.user_hash.filter(|hash| *hash != [0; 16]),
                    connect_options: Some(options),
                };
                if peer.can_advertise(version) && seen.insert((ip, candidate.tcp_port)) {
                    recorded_endpoints.remove(&(ip, candidate.tcp_port));
                    peers.push(peer);
                }
                peers.len() < MAX_SOURCE_EXCHANGE_ENTRIES
            })
            .await;
        // A completed download can still have usable sources from its job.
        // Give current upload observations priority over those stored routes.
        peers.extend(
            recorded
                .into_iter()
                .filter(|peer| {
                    let ip = Ipv4Addr::from(peer.ip);
                    recorded_endpoints.remove(&(ip, peer.tcp_port))
                        && !transfer_runtime.is_client_banned(Some(ip), peer.user_hash.as_ref())
                })
                .take(MAX_SOURCE_EXCHANGE_ENTRIES.saturating_sub(peers.len())),
        );
        return Ok(peers);
    }
    Ok(recorded)
}

/// Check the endpoint of a source already classified as directly reachable.
fn source_exchange_eligible(ip: Ipv4Addr, tcp_port: u16) -> bool {
    tcp_port != 0 && !ip.is_unspecified()
}

/// Stock SX usefulness filter (`CKnownFile::CreateSrcInfoPacket`). A source with
/// unknown part state remains eligible. A known source must own at least one
/// part the requester lacks; when the requester has no status, any advertised
/// source part is useful. Mismatched bitmap lengths are rejected conservatively.
fn source_is_useful_to_requester(
    requester_part_status: Option<&[bool]>,
    source_part_status: Option<&[bool]>,
) -> bool {
    let Some(source) = source_part_status else {
        return true;
    };
    let Some(requester) = requester_part_status else {
        return source.iter().any(|present| *present);
    };
    source.len() == requester.len()
        && source
            .iter()
            .zip(requester)
            .any(|(source_has, requester_has)| *source_has && !*requester_has)
}

async fn source_exchange_peers_excluding(
    transfer_runtime: &Ed2kTransferRuntime,
    requested: &Ed2kHash,
    version: u8,
    requester: Option<SourceExchangeRequester>,
    requester_part_status: Option<&[bool]>,
) -> Result<Vec<SourceExchangePeer>> {
    let requested_hex = requested.to_string();
    let Some(token) = transfer_runtime
        .resolve_protocol_job(&requested_hex)
        .await?
    else {
        return Ok(Vec::new());
    };
    let mut peers = Vec::with_capacity(MAX_SOURCE_EXCHANGE_ENTRIES);
    let mut live = HashMap::new();
    transfer_runtime.visit_live_source_protocol(token, |endpoint, user_hash, options, bitmap| {
        let IpAddr::V4(ip) = endpoint.ip() else {
            return true;
        };
        if !source_exchange_eligible(ip, endpoint.port()) {
            return true;
        }
        live.insert(
            (ip, endpoint.port()),
            source_is_useful_to_requester(requester_part_status, bitmap)
                .then_some((user_hash, options)),
        );
        true
    });
    let mut after = 0;
    while peers.len() < MAX_SOURCE_EXCHANGE_ENTRIES {
        let page = transfer_runtime
            .download_source_endpoints_after(token, after, 256)
            .await?;
        if page.is_empty() {
            break;
        }
        for entry in &page {
            after = entry.id;
            let server = match entry.route {
                Some(MetadataDownloadSourceRoute::DirectWithServer(server)) => Some(server),
                Some(MetadataDownloadSourceRoute::ServerLowId { .. }) => continue,
                None => None,
            };
            if !source_exchange_eligible(entry.ip, entry.tcp_port) {
                continue;
            }
            let (user_hash, connect_options) = match live.remove(&(entry.ip, entry.tcp_port)) {
                Some(Some((hash, options))) => {
                    (hash.or(entry.user_hash), options.or(entry.connect_options))
                }
                Some(None) => continue,
                None => (entry.user_hash, entry.connect_options),
            };
            if transfer_runtime.is_client_banned(Some(entry.ip), user_hash.as_ref())
                || requester.is_some_and(|requester| {
                    requester.excludes((entry.ip, entry.tcp_port), user_hash)
                })
            {
                continue;
            }
            let peer = SourceExchangePeer {
                ip: entry.ip.octets(),
                low_client_id: None,
                tcp_port: entry.tcp_port,
                server_ip: server.map_or(0, |addr| u32::from_le_bytes(addr.ip().octets())),
                server_port: server.map_or(0, |addr| addr.port()),
                user_hash,
                connect_options,
            };
            // WHY: a persisted endpoint may lack the identity required by
            // this SX version. Only encodable entries consume reply capacity.
            if !peer.can_advertise(version) {
                continue;
            }
            peers.push(peer);
            if peers.len() == MAX_SOURCE_EXCHANGE_ENTRIES {
                break;
            }
        }
    }
    peers.extend(
        live.into_iter()
            .filter_map(|((ip, tcp_port), status)| {
                let (user_hash, connect_options) = status?;
                if transfer_runtime.is_client_banned(Some(ip), user_hash.as_ref())
                    || requester
                        .is_some_and(|requester| requester.excludes((ip, tcp_port), user_hash))
                {
                    return None;
                }
                Some(SourceExchangePeer {
                    ip: ip.octets(),
                    low_client_id: None,
                    tcp_port,
                    server_ip: 0,
                    server_port: 0,
                    user_hash,
                    connect_options,
                })
            })
            .filter(|peer| peer.can_advertise(version))
            .take(MAX_SOURCE_EXCHANGE_ENTRIES.saturating_sub(peers.len())),
    );
    Ok(peers)
}

pub(in crate::ed2k_tcp) async fn handle_aich_file_hash_request(
    transfer_runtime: &Ed2kTransferRuntime,
    transport: &mut Ed2kTransport,
    peer_addr: SocketAddr,
    payload: &[u8],
    peer_supports_aich: bool,
) -> Result<()> {
    let requested = decode_file_hash_payload(payload)?;
    // WHY: Stock checks the shared list for standalone AICH requests. A root
    // on a pending download is not shareable until it has verified data.
    if peer_supports_aich
        && let Some(shared) = transfer_runtime.local_servable_entry(&requested).await?
        && let Some(aich_root) = shared_aich_root(&shared)
    {
        let reply = encode_aich_file_hash_answer(&requested, aich_root);
        transport
            .write_all_diagnostic("listener", peer_addr, "aich_file_hash_answer", &reply)
            .await
            .with_context(|| format!("failed to send OP_AICHFILEHASHANS to {peer_addr}"))?;
    }
    Ok(())
}

fn shared_aich_root(shared: &Ed2kSharedEntry) -> Option<[u8; 20]> {
    shared
        .aich_root
        .as_deref()
        .and_then(|root| hex::decode(root).ok())
        .and_then(|bytes| bytes.try_into().ok())
}

async fn resolve_filename_ext_info<'a>(
    decoded: Result<(RequestFilenameExtInfo, &'a [u8])>,
    transport: &mut Ed2kTransport,
    peer_addr: SocketAddr,
    requested: &Ed2kHash,
    requester_file_state: &mut Option<RequesterFileState>,
) -> Result<Option<(RequestFilenameExtInfo, &'a [u8])>> {
    match decoded {
        Ok(decoded) => Ok(Some(decoded)),
        Err(error) if error.is::<FilenamePartCountMismatch>() => {
            // WHY: stock refuses the file and discards its part status while
            // keeping the connection available for the next request.
            if requester_file_state
                .as_ref()
                .is_some_and(|state| state.file_hash == *requested)
            {
                *requester_file_state = None;
            }
            send_nofile(
                transport,
                peer_addr,
                requested,
                "filename_part_count_mismatch",
            )
            .await?;
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

async fn send_nofile(
    transport: &mut Ed2kTransport,
    peer_addr: SocketAddr,
    requested: &Ed2kHash,
    phase: &'static str,
) -> Result<()> {
    let reply = encode_file_req_ans_nofil(requested);
    transport
        .write_all_diagnostic("listener", peer_addr, phase, &reply)
        .await
        .with_context(|| format!("failed to send OP_FILEREQANSNOFIL to {peer_addr}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_exchange_throttle_matches_stock_rare_partfile_cadence() {
        let started_at = Instant::now();
        let mut throttle = SourceExchangeResponseThrottle::default();

        assert!(throttle.should_serve(false, SOURCE_EXCHANGE_RARE_FILE_MAX_SOURCES, started_at));
        let strict_boundary =
            started_at + SOURCE_EXCHANGE_RARE_REASK_INTERVAL - SOURCE_EXCHANGE_CONNECTION_LATENCY;
        assert!(!throttle.should_serve(
            false,
            SOURCE_EXCHANGE_RARE_FILE_MAX_SOURCES,
            strict_boundary
        ));
        assert!(throttle.should_serve(
            false,
            SOURCE_EXCHANGE_RARE_FILE_MAX_SOURCES,
            strict_boundary + Duration::from_millis(1)
        ));
    }

    #[test]
    fn source_exchange_throttle_uses_stock_common_cadence_for_common_or_complete_files() {
        for (file_is_complete, source_count) in [
            (false, SOURCE_EXCHANGE_RARE_FILE_MAX_SOURCES + 1),
            (true, 0),
        ] {
            let started_at = Instant::now();
            let mut throttle = SourceExchangeResponseThrottle::default();
            assert!(throttle.should_serve(file_is_complete, source_count, started_at));
            assert!(!throttle.should_serve(
                file_is_complete,
                source_count,
                started_at + SOURCE_EXCHANGE_RARE_REASK_INTERVAL
            ));
            let strict_boundary = started_at + SOURCE_EXCHANGE_COMMON_REASK_INTERVAL
                - SOURCE_EXCHANGE_CONNECTION_LATENCY;
            assert!(!throttle.should_serve(file_is_complete, source_count, strict_boundary));
            assert!(throttle.should_serve(
                file_is_complete,
                source_count,
                strict_boundary + Duration::from_millis(1)
            ));
        }
    }

    #[test]
    fn source_exchange_eligibility_requires_port_and_address() {
        let public = Ipv4Addr::new(45, 82, 80, 155);
        assert!(source_exchange_eligible(public, 4662));
        assert!(!source_exchange_eligible(public, 0));
        // A direct IPv4 endpoint can have a zero final octet.
        assert!(source_exchange_eligible(Ipv4Addr::new(7, 0, 0, 0), 4662));
        assert!(!source_exchange_eligible(Ipv4Addr::UNSPECIFIED, 4662));
    }

    #[test]
    fn source_exchange_requester_uses_admitted_hash_and_dialable_route() {
        let ip = Ipv4Addr::new(198, 51, 100, 8);
        let peer_addr = SocketAddr::from((ip, 31000));
        let mut identity = super::super::upload_peer_identity_from_socket(peer_addr);
        identity.tcp_port = 4662;
        identity.classic_sx2_options = Some(0);
        identity.client_id = Some(u32::from_le_bytes(ip.octets()));
        identity.user_hash = Some([0x24; 16]);
        let requester = SourceExchangeRequester::new(peer_addr, &identity);
        assert!(requester.excludes((ip, 4662), None));
        assert!(requester.excludes((ip, 4663), Some([0x24; 16])));
        assert!(!requester.excludes((ip, 31000), None));
        assert!(!requester.excludes((ip, 4663), Some([0x29; 16])));

        identity.client_id = Some(1234);
        let requester = SourceExchangeRequester::new(peer_addr, &identity);
        assert!(!requester.excludes((ip, 4662), None));
        assert!(requester.excludes((ip, 4663), Some([0x24; 16])));

        identity.client_id = Some(u32::from_le_bytes(ip.octets()));
        identity.classic_sx2_options = None;
        identity.user_hash = Some([0; 16]);
        let requester = SourceExchangeRequester::new(peer_addr, &identity);
        assert!(!requester.excludes((ip, 4662), Some([0; 16])));
    }

    #[tokio::test]
    async fn partial_source_exchange_omits_banned_recorded_and_live_sources() {
        use crate::ed2k_transfer::Ed2kSourceHint;
        use emulebb_metadata::{MetadataPartialShare, MetadataStore, MetadataTransferRange};

        let root = crate::paths::unique_test_dir("sx2-partial-banned-sources");
        let metadata = MetadataStore::in_memory().unwrap();
        let runtime =
            Ed2kTransferRuntime::load_or_create_with_metadata(&root, metadata.clone()).unwrap();
        let hash = Ed2kHash([0x41; 16]);
        let size = ED2K_PART_SIZE + 1;
        let job = crate::ed2k_transfer::test_support::admit_download_job(
            &runtime,
            hash,
            "Sample.bin".into(),
            size,
        );
        drop(runtime.ensure_job(&job).await.unwrap());
        let shared = Ed2kSharedEntry::from_partial_share(MetadataPartialShare {
            job_token: job.token,
            file_hash: hash.to_string(),
            display_name: "Sample.bin".into(),
            file_size: size,
            aich_root: None,
            upload_priority: "normal".into(),
            auto_upload_priority: false,
            comment: String::new(),
            rating: 0,
            ranges: vec![MetadataTransferRange {
                start: 0,
                end: ED2K_PART_SIZE,
            }],
        });
        let address = |host| Ipv4Addr::new(192, 0, 2, host);
        for (host, user_hash) in [(1, [0x41; 16]), (2, [0x42; 16]), (4, [0x44; 16])] {
            runtime
                .remember_source(
                    job.token,
                    Ed2kSourceHint {
                        ip: address(host).to_string(),
                        tcp_port: 4662,
                        user_hash: Some(hex::encode(user_hash)),
                        connect_options: Some(0x03),
                        file_comment: String::new(),
                        file_rating: 0,
                    },
                )
                .await
                .unwrap();
        }
        for (host, live_hash) in [(2, [0x52; 16]), (3, [0x53; 16])] {
            assert!(runtime.note_download_source_part_bitmap(
                job.token,
                SocketAddr::from((address(host), 4662)),
                Some(live_hash),
                Some(0x07),
                vec![true, false],
            ));
        }
        // Even with live payload, HELLO and bitmap evidence, neither
        // callback owner may enter an SX2 answer as a direct peer.
        use crate::ed2k_transfer::{DownloadActivityPeer, DownloadRouteSource};
        for (owner, id) in [
            (DownloadRouteSource::KadLowId([0x61; 16]), 0x61),
            (
                DownloadRouteSource::ServerLowId {
                    server: SocketAddr::from((address(6), 4661)),
                    client_id: 42,
                },
                0x62,
            ),
        ] {
            let socket = SocketAddr::from((address(id), 52000));
            let peer = DownloadActivityPeer::new(owner, socket);
            runtime.note_download_source_bytes(job.token, peer, Some([id; 16]), Some(3), 1024);
            assert!(runtime.note_download_source_part_bitmap_at(
                job.token,
                owner,
                Some([id; 16]),
                Some(3),
                vec![true, false],
                std::time::Instant::now()
            ));
            assert!(
                runtime
                    .queued_source_bitmap(job.token, socket, [id; 16])
                    .is_none()
            );
            runtime.with_live_download_source_stats(job.token, owner, |source| {
                let source = source.unwrap();
                assert!(source.transferring);
                assert_eq!(source.available_parts, 1);
            });
        }
        assert_eq!(runtime.live_download_source_count(job.token), 4);
        // The stale hash on a recorded endpoint cannot ban a different live peer.
        runtime.ban_client(None, Some([0x42; 16]));
        let requester = SourceExchangeRequester {
            peer_addr: SocketAddr::from((address(99), 4662)),
            direct_endpoint: None,
            user_hash: None,
        };
        for apply_bans in [false, true] {
            if apply_bans {
                runtime.ban_client(Some(address(1)), None);
                runtime.ban_client(None, Some([0x52; 16]));
                runtime.ban_client(None, Some([0x53; 16]));
            }
            let peers = source_exchange_peers(&runtime, &hash, &shared, 4, requester, None)
                .await
                .unwrap();
            let packet = encode_answer_sources2(&hash, 4, &peers).unwrap();
            let (reply_hash, reply_peers) =
                crate::ed2k_tcp::codec::decode_answer_sources2_payload(&packet[6..]).unwrap();
            assert_eq!(reply_hash, hash);
            if apply_bans {
                assert_eq!(reply_peers.len(), 1);
                assert_eq!(reply_peers[0].ip, address(4).octets());
            } else {
                assert_eq!(reply_peers.len(), 4);
                assert!(reply_peers.iter().any(|peer| {
                    peer.ip == address(2).octets() && peer.user_hash == Some([0x52; 16])
                }));
            }
        }
        let rows = metadata
            .download_job_source_endpoints_after(job.token, 0, 4)
            .unwrap();
        assert_eq!(rows.len(), 3);
        assert!(
            rows.iter()
                .any(|row| { row.ip == address(2) && row.user_hash == Some([0x42; 16]) })
        );
    }

    #[tokio::test]
    async fn source_exchange_cap_counts_only_encodable_peers() {
        use emulebb_metadata::{MetadataDownloadPeerDelta, MetadataStore, MetadataTransferSource};

        let root = crate::paths::unique_test_dir("sx2-encodable-source-cap");
        let metadata = MetadataStore::in_memory().unwrap();
        let runtime =
            Ed2kTransferRuntime::load_or_create_with_metadata(&root, metadata.clone()).unwrap();
        let hash = Ed2kHash([0x41; 16]);
        let job = crate::ed2k_transfer::test_support::admit_download_job(
            &runtime,
            hash,
            "Sample.bin".to_owned(),
            32,
        );
        for index in 0..MAX_SOURCE_EXCHANGE_ENTRIES {
            let source = MetadataTransferSource {
                ip: "198.51.100.8".to_owned(),
                tcp_port: 1000 + u16::try_from(index).unwrap(),
                user_hash: None,
                connect_options: None,
                file_comment: String::new(),
                file_rating: 0,
            };
            metadata
                .apply_download_peer_delta(
                    job.token,
                    &MetadataDownloadPeerDelta::Source {
                        source,
                        description_only: false,
                    },
                )
                .unwrap();
        }
        let server: std::net::SocketAddrV4 = "192.0.2.40:4661".parse().unwrap();
        metadata
            .apply_download_peer_delta(
                job.token,
                &MetadataDownloadPeerDelta::DiscoveredSource {
                    source: MetadataTransferSource {
                        ip: "203.0.113.9".to_owned(),
                        tcp_port: 4662,
                        user_hash: Some(hex::encode([0x22; 16])),
                        connect_options: Some(0x03),
                        file_comment: String::new(),
                        file_rating: 0,
                    },
                    route: Some(MetadataDownloadSourceRoute::DirectWithServer(server)),
                    discovery_source: Some(emulebb_metadata::DownloadDiscoverySource::ServerTcp),
                },
            )
            .unwrap();

        // SX2 version 1 can use the first page's anonymous rows, while V4
        // requires a hash and must reach the server-qualified row behind them.
        let old = source_exchange_peers_excluding(&runtime, &hash, 1, None, None)
            .await
            .unwrap();
        assert_eq!(old.len(), MAX_SOURCE_EXCHANGE_ENTRIES);
        assert!(old.iter().all(|peer| peer.user_hash.is_none()));
        let modern = source_exchange_peers_excluding(&runtime, &hash, 4, None, None)
            .await
            .unwrap();
        assert_eq!(modern.len(), 1);
        let packet = encode_answer_sources2(&hash, 4, &modern).unwrap();
        let (_, encoded) =
            crate::ed2k_tcp::codec::decode_answer_sources2_payload(&packet[6..]).unwrap();
        assert_eq!(encoded, modern);
        assert_eq!(
            encoded[0].server_ip,
            u32::from_le_bytes(server.ip().octets())
        );
        assert_eq!(encoded[0].server_port, server.port());
    }

    #[test]
    fn source_exchange_cap_matches_oracle() {
        // eMule caps at nCount > 500, i.e. up to 501 entries per reply.
        assert_eq!(MAX_SOURCE_EXCHANGE_ENTRIES, 501);
    }

    #[tokio::test]
    async fn source_exchange_returns_only_eligible_uploaders_for_a_library_share_without_a_job() {
        use crate::ed2k_transfer::{Ed2kUploadQueueConfig, Ed2kUploadSessionPhaseSnapshot};

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let runtime = Ed2kTransferRuntime::load_or_create(root).unwrap();
        runtime
            .configure_upload_queue(Ed2kUploadQueueConfig {
                base_slots: 1,
                elastic_percent: 0,
                ..Ed2kUploadQueueConfig::default()
            })
            .await;
        let path = root.join("library").join("shared.bin");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"stock SX2 complete-share fixture").unwrap();
        let local = runtime
            .ingest_local_file(&path, "shared.bin")
            .await
            .unwrap();
        crate::ed2k_transfer::test_support::admit_local_share(
            &runtime,
            path.parent().unwrap(),
            &path,
        )
        .await;
        assert!(
            runtime
                .resolve_protocol_job(&local.file_hash)
                .await
                .unwrap()
                .is_none()
        );
        let hash = local.file_hash.parse().unwrap();
        let shared = runtime.local_entry(&hash).await.unwrap().unwrap();
        assert!(shared.verified_complete);

        let requester_ip = Ipv4Addr::new(198, 51, 100, 8);
        let uploader = Ipv4Addr::new(198, 51, 100, 7);
        let hybrid = Ipv4Addr::new(198, 51, 100, 0);
        let mut connections = Vec::new();
        let mut requester = None;
        for (marker, ip, port, classic_options) in [
            (0x22, uploader, 4662, Some(0x07)),
            (0x23, hybrid, 4662, Some(0x01)),
            (0x24, requester_ip, 4662, Some(0x01)),
            (0x25, Ipv4Addr::new(198, 51, 100, 9), 4662, None),
            (0x26, Ipv4Addr::new(198, 51, 100, 10), 4662, Some(0x01)),
            (0x27, Ipv4Addr::new(198, 51, 100, 11), 4662, Some(0x01)),
            (0x28, Ipv4Addr::new(198, 51, 100, 12), 4662, Some(0x01)),
            (0x29, requester_ip, 4663, Some(0x01)),
        ] {
            let mut identity =
                super::super::upload_peer_identity_from_socket(SocketAddr::from((ip, port)));
            identity.classic_sx2_options = classic_options;
            identity.user_hash = Some([marker; 16]);
            identity.client_id = Some(if marker == 0x26 {
                11
            } else {
                u32::from_le_bytes(ip.octets())
            });
            identity.server_endpoint = Some("203.0.113.8:4661".parse().unwrap());
            if marker == 0x24 {
                requester = Some(SourceExchangeRequester::new(
                    SocketAddr::from((ip, 31000)),
                    &identity,
                ));
            }
            let mut queue = super::super::upload_queue::ListenerUploadQueue::new();
            if marker == 0x22 || marker == 0x28 {
                queue.requester_file_state = Some(RequesterFileState {
                    file_hash: hash,
                    part_status: Some(vec![marker == 0x22]),
                    complete_source_count: 0,
                    pending_observation: true,
                    observation: requester_observation(&runtime, &hash, 2),
                });
            }
            let _reply = queue
                .start_upload_reply(&runtime, identity, &hash, None)
                .await;
            assert!(queue.is_attached());
            if marker == 0x23 {
                queue.release(&runtime).await;
            }
            if marker == 0x27 {
                runtime.ban_client(Some(ip), None);
            }
            connections.push(queue);
        }
        let requester = requester.unwrap();
        let queued = runtime.upload_queue_snapshot().await;
        assert!(queued.iter().any(|entry| {
            entry.ip == IpAddr::from(uploader)
                && entry.connected
                && entry.phase == Ed2kUploadSessionPhaseSnapshot::Granted
        }));
        assert!(queued.iter().any(|entry| {
            entry.ip == IpAddr::from(hybrid)
                && !entry.connected
                && entry.phase == Ed2kUploadSessionPhaseSnapshot::Waiting
        }));

        let request = RequesterFileState {
            file_hash: hash,
            part_status: Some(vec![false]),
            complete_source_count: 0,
            pending_observation: true,
            observation: None,
        };
        let v2 = source_exchange_peers(&runtime, &hash, &shared, 2, requester, Some(&request))
            .await
            .unwrap();
        let v4 = source_exchange_peers(&runtime, &hash, &shared, 4, requester, Some(&request))
            .await
            .unwrap();
        assert_eq!(v2.len(), 2);
        assert_eq!(v4.len(), 3);
        for peers in [&v2, &v4] {
            let same_ip = peers
                .iter()
                .find(|peer| peer.ip == requester_ip.octets())
                .unwrap();
            assert_eq!(same_ip.tcp_port, 4663);
            assert_eq!(same_ip.user_hash, Some([0x29; 16]));
            assert!(peers.iter().all(|peer| peer.user_hash != Some([0x24; 16])));
        }
        assert!(v4.iter().any(|peer| peer.ip == hybrid.octets()));
        let v2_source = *v2.iter().find(|peer| peer.ip == uploader.octets()).unwrap();
        let source = *v4.iter().find(|peer| peer.ip == uploader.octets()).unwrap();
        // Stock eMule and aMule KnownFile.cpp classic entry: hybrid IPv4
        // byte order and the HELLO encryption option byte are versioned.
        let mut classic = vec![198, 51, 100, 7, 0x36, 0x12, 203, 0, 113, 8, 0x35, 0x12];
        classic.extend_from_slice(&[0x22; 16]);
        let v2_packet = encode_answer_sources2(&hash, 2, &[v2_source]).unwrap();
        assert_eq!(&v2_packet[25..], classic);
        classic[..4].reverse();
        classic.push(0x07);
        let v4_packet = encode_answer_sources2(&hash, 4, &[source]).unwrap();
        assert_eq!(&v4_packet[25..], classic);

        // The connected uploader reports the only additional complete copy.
        // The other requester's empty map cannot raise this file's estimate.
        let catalog = runtime.shared_catalog();
        let files = [(shared.file_hash.as_str(), shared.file_size)];
        {
            let view = catalog.read().await;
            assert_eq!(
                runtime.keyword_complete_sources(&view, &files).unwrap(),
                [2]
            );
        }
        runtime.ban_client(Some(uploader), None);
        let view = catalog.read().await;
        assert_eq!(
            runtime.keyword_complete_sources(&view, &files).unwrap(),
            [1]
        );
    }

    #[test]
    fn source_exchange_filters_known_sources_by_requester_needed_parts() {
        let requester = [true, false, true];

        // Unknown source state stays eligible (stock's hopeful fallback).
        assert!(source_is_useful_to_requester(Some(&requester), None));
        // The source has part 1, which the requester lacks.
        assert!(source_is_useful_to_requester(
            Some(&requester),
            Some(&[false, true, false])
        ));
        // The source offers only parts the requester already owns.
        assert!(!source_is_useful_to_requester(
            Some(&requester),
            Some(&[true, false, true])
        ));
        // Known source state with no available part is useless even when the
        // requester did not advertise a bitmap.
        assert!(!source_is_useful_to_requester(
            None,
            Some(&[false, false, false])
        ));
        assert!(source_is_useful_to_requester(
            None,
            Some(&[false, true, false])
        ));
        // Different file shapes must never be zipped partially.
        assert!(!source_is_useful_to_requester(
            Some(&requester),
            Some(&[false, true])
        ));
    }

    #[test]
    fn requester_state_is_scoped_to_its_file_and_keeps_complete_count() {
        let file_hash = Ed2kHash([0x41; 16]);
        let other_hash = Ed2kHash([0x42; 16]);
        let state = RequesterFileState {
            file_hash,
            part_status: Some(vec![true, false]),
            complete_source_count: 17,
            pending_observation: true,
            observation: None,
        };

        assert_eq!(
            state.part_status_for(&file_hash),
            Some([true, false].as_slice())
        );
        assert_eq!(state.part_status_for(&other_hash), None);
        assert_eq!(state.complete_source_count, 17);
    }

    #[test]
    fn file_desc_send_gate_matches_oracle() {
        let hash = Ed2kHash([0x41; 16]);
        let mut peer = PeerFileRequestCapabilities {
            string_encoding: Ed2kStringEncoding::Utf8,
            supports_large_files: true,
            extended_requests_version: 2,
            accepts_file_descriptions: false,
        };
        let mut shared = Ed2kSharedEntry {
            file_hash: hash.to_string(),
            display_name: "example.bin".into(),
            file_size: 100,
            verified_complete: false,
            verified_ranges: Vec::new(),
            compatibility_hint: false,
            source_count_hint: None,
            aich_root: None,
            upload_priority: "auto".into(),
            auto_upload_priority: true,
            comment: "comment only".into(),
            rating: 0,
            media: Default::default(),
            all_time_uploaded_bytes: 0,
            complete_parts: Vec::new(),
            publish: Default::default(),
        };
        let mut state = UploadFileDescription::default();
        assert!(state.dirty_frame(hash, &shared, peer).is_none());
        peer.accepts_file_descriptions = true;
        assert!(state.dirty_frame(hash, &shared, peer).is_none());
        shared.verified_complete = true;
        assert!(state.dirty_frame(hash, &shared, peer).is_some());
        assert!(state.dirty_frame(hash, &shared, peer).is_none());

        shared.comment.clear();
        shared.rating = 4;
        assert!(state.dirty_frame(hash, &shared, peer).is_some());
        shared.rating = 0;
        assert!(state.dirty_frame(hash, &shared, peer).is_none());
        shared.rating = 4;
        assert!(state.dirty_frame(hash, &shared, peer).is_some());

        state.select_file(Ed2kHash([0x42; 16]));
        assert!(state.dirty_frame(hash, &shared, peer).is_some());
    }

    #[test]
    fn file_desc_encodes_oracle_layout_and_round_trips() {
        use super::super::super::super::codec::decode_file_description_payload;
        let frame = encode_file_desc(3, "nice", Ed2kStringEncoding::Utf8);
        // Full eD2k frame: [OP_EMULEPROT][len u32 LE][OP_FILEDESC=0x61][body].
        assert_eq!(frame[0], 0xC5); // OP_EMULEPROT
        assert_eq!(frame[5], 0x61); // OP_FILEDESC
        let declared = u32::from_le_bytes(frame[1..5].try_into().unwrap()) as usize;
        let body = &frame[6..];
        assert_eq!(declared, body.len() + 1, "len counts opcode + body");
        // Body: [rating u8][u32 LE len][UTF-8 comment].
        assert_eq!(body[0], 3);
        assert_eq!(u32::from_le_bytes(body[1..5].try_into().unwrap()), 4);
        assert_eq!(&body[5..9], b"nice");
        let decoded = decode_file_description_payload(body, Ed2kStringEncoding::Utf8).unwrap();
        assert_eq!(decoded.rating, 3);
        assert_eq!(decoded.comment, "nice");
    }
}
