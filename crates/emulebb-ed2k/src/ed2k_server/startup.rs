use std::{
    collections::{HashMap, HashSet, hash_map::DefaultHasher},
    hash::{Hash, Hasher},
    net::Ipv4Addr,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use tracing::debug;

use emulebb_kad_proto::Ed2kHash;

use crate::{
    ed2k_string::Ed2kStringEncoding,
    ed2k_tcp::Ed2kHelloIdentity,
    ed2k_transfer::{
        ED2K_LEGACY_FILE_SIZE_MAX, Ed2kMediaMetadata, Ed2kSharedCatalog, Ed2kSharedEntry,
    },
    shared_publish_rank::{
        SharedPublishRankInput, compare_shared_publish_rank, shared_publish_rank,
    },
};

use super::offer_policy::OFFER_FILES_CAPABILITY_VERSION;
use super::tag_codec::{
    push_named_string_tag, push_named_u32_tag, push_short_int_tag, push_short_string_tag,
    push_short_u8_tag, push_string_tag, push_u32_tag,
};
use super::{
    CT_EMULE_VERSION, CT_NAME, CT_SERVER_FLAGS, CT_SERVER_UDPSEARCH_FLAGS, CT_VERSION,
    ED2K_FILETYPE_ANY, ED2K_FILETYPE_AUDIO, ED2K_FILETYPE_DOCUMENT, ED2K_FILETYPE_IMAGE,
    ED2K_FILETYPE_PROGRAM, ED2K_FILETYPE_VIDEO, EDONKEY_VERSION, EMULE_VERSION_MAJOR,
    EMULE_VERSION_MINOR, EMULE_VERSION_UPDATE, FT_FILENAME, FT_FILERATING, FT_FILESIZE,
    FT_FILESIZE_HI, FT_FILETYPE, FT_MEDIA_BITRATE, FT_MEDIA_CODEC, FT_MEDIA_LENGTH,
    OFFER_FILE_COMPLETE_SENTINEL_CLIENT_ID, OFFER_FILE_COMPLETE_SENTINEL_CLIENT_PORT,
    OFFER_FILE_INCOMPLETE_SENTINEL_CLIENT_ID, OFFER_FILE_INCOMPLETE_SENTINEL_CLIENT_PORT,
    OFFER_FILE_SEARCH_SETTLE_DELAY, OP_GETSERVERLIST, OP_GETSOURCES, OP_GETSOURCES_OBFU,
    OP_GLOBGETSOURCES, OP_GLOBGETSOURCES2, OP_GLOBSEARCHREQ, OP_GLOBSEARCHREQ2, OP_GLOBSEARCHREQ3,
    OP_OFFERFILES, ResolvedServerEntry, SERVER_TCP_FLAG_COMPRESSION, SERVER_TCP_FLAG_LARGEFILES,
    SERVER_TCP_FLAG_NEWTAGS, SERVER_TCP_FLAG_TCPOBFUSCATION, SERVER_TCP_FLAG_TYPETAGINTEGER,
    SERVER_UDP_FLAG_EXT_GETFILES, SERVER_UDP_FLAG_EXT_GETSOURCES, SERVER_UDP_FLAG_EXT_GETSOURCES2,
    SERVER_UDP_FLAG_LARGEFILES, SRVCAP_LARGEFILES, SRVCAP_NEWTAGS, SRVCAP_REQUESTCRYPT,
    SRVCAP_REQUIRECRYPT, SRVCAP_SUPPORTCRYPT, SRVCAP_UDP_NEWTAGS_LARGEFILES, SRVCAP_UNICODE,
    SRVCAP_ZLIB, ServerSession, ServerSessionPhase, dump_ed2k_server_meta, is_low_id,
};

const MAX_UDP_SOURCE_REQUEST_PAYLOAD_BYTES: usize = 510;
pub(super) const MAX_UDP_SOURCE_REQUESTS_PER_SERVER: usize = 35;
const MAX_OFFER_FILES_PER_ADVERTISEMENT: usize = 200;
const UDP_SOURCE_REQUEST_G1_BYTES_PER_FILE: usize = 16;
const UDP_SOURCE_REQUEST_G2_BYTES_PER_FILE: usize = 20;
const UDP_SOURCE_REQUEST_G2_LARGE_FILE_EXTRA_BYTES: usize = 8;

pub(super) type OfferedFileEntry = ([u8; 16], String, u64, u8, bool, u8, Ed2kMediaMetadata);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Ed2kUdpSourceRequestTarget {
    pub file_hash: Ed2kHash,
    pub file_size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct EncodedUdpSourceRequestBatch {
    pub opcode: u8,
    pub payload: Vec<u8>,
    pub included_hashes: Vec<Ed2kHash>,
    pub included_large_files: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ServerSessionRole {
    Publishing { offer_files_v1_enabled: bool },
    KeywordSearch,
    SourceSearch,
    Callback,
}

impl ServerSessionRole {
    pub(super) const fn advertises_offer_files_v1(self) -> bool {
        matches!(
            self,
            Self::Publishing {
                offer_files_v1_enabled: true
            }
        )
    }
}

pub(super) fn encode_login_request(
    identity: &Ed2kHelloIdentity,
    nickname: &str,
    role: ServerSessionRole,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(96);
    payload.extend_from_slice(&identity.user_hash);
    payload.extend_from_slice(&identity.client_id.to_le_bytes());
    payload.extend_from_slice(&identity.tcp_port.to_le_bytes());
    let offer_files_v1 = role.advertises_offer_files_v1();
    let tag_count = 4 + u32::from(offer_files_v1);
    payload.extend_from_slice(&tag_count.to_le_bytes());
    push_string_tag(&mut payload, CT_NAME, nickname, Ed2kStringEncoding::Legacy);
    push_u32_tag(&mut payload, CT_VERSION, EDONKEY_VERSION);
    push_u32_tag(
        &mut payload,
        CT_SERVER_FLAGS,
        server_capabilities(identity.connect_options),
    );
    push_u32_tag(&mut payload, CT_EMULE_VERSION, emule_version_tag());
    if offer_files_v1 {
        push_named_u32_tag(&mut payload, "offerfiles_v", OFFER_FILES_CAPABILITY_VERSION);
    }
    payload
}

pub(super) fn login_identity_for_server_transport(
    identity: &Ed2kHelloIdentity,
    use_server_obfuscation: bool,
) -> Ed2kHelloIdentity {
    let mut identity = identity.clone();
    if use_server_obfuscation {
        // WHY: stock eMule/eMuleBB suppresses request/require crypt flags when
        // the server TCP transport is already obfuscated; some public servers
        // close plaintext-shaped logins that ask for crypt negotiation twice.
        identity.connect_options &= 0x01;
    }
    identity
}

pub(super) fn encode_offer_files_payload(
    shared_catalog: &[Ed2kSharedEntry],
    client_id: Option<u32>,
    _bind_ip: Ipv4Addr,
    tcp_port: u16,
    server_flags: Option<u32>,
) -> Vec<u8> {
    // eMule offers a >4GB file only to a server advertising LARGEFILES TCP
    // support (SharedFileList.cpp:2649); otherwise the file is excluded from the
    // candidate set (and thus from pagination) entirely.
    let server_supports_large_files =
        server_flags.unwrap_or_default() & SERVER_TCP_FLAG_LARGEFILES != 0;
    let ranked = ranked_offer_files(shared_catalog, server_supports_large_files);
    let offered_files = ranked_offer_files_at_cursor_skipping_published(
        &ranked,
        0,
        &HashSet::new(),
        MAX_OFFER_FILES_PER_ADVERTISEMENT,
    );
    encode_offered_files_catalog(offered_files, client_id, tcp_port, server_flags).payload
}

fn encode_offered_files_catalog(
    offered_files: OfferedFilesCatalog,
    client_id: Option<u32>,
    tcp_port: u16,
    server_flags: Option<u32>,
) -> EncodedOfferFilesPayload {
    let mut payload = Vec::with_capacity(80 * offered_files.entries.len());
    payload.extend_from_slice(
        &u32::try_from(offered_files.entries.len())
            .expect("offered file count fits in u32")
            .to_le_bytes(),
    );
    let use_integer_type = server_flags.unwrap_or_default() & SERVER_TCP_FLAG_TYPETAGINTEGER != 0;
    let use_new_tags = server_flags.unwrap_or_default() & SERVER_TCP_FLAG_NEWTAGS != 0;
    let use_integer_media_length =
        server_flags.unwrap_or_default() & SERVER_TCP_FLAG_COMPRESSION != 0;
    // WHY: stock uses raw UTF-8 on server offers even without SRV_TCPFLG_UNICODE.
    let string_encoding = Ed2kStringEncoding::Utf8;
    let push_offer_string = if use_new_tags {
        push_short_string_tag
    } else {
        push_string_tag
    };
    let push_offer_int = |payload: &mut Vec<u8>, name, value| {
        if use_new_tags {
            push_short_int_tag(payload, name, u64::from(value));
        } else {
            push_u32_tag(payload, name, value);
        }
    };
    for (file_hash, file_name, file_size, file_type, verified_complete, rating, media) in
        &offered_files.entries
    {
        let (advertised_client_id, advertised_client_port) =
            advertised_client_endpoint_for_offer_file(
                client_id,
                tcp_port,
                server_flags,
                *verified_complete,
            );
        let lower_file_size = *file_size as u32;
        let upper_file_size = u32::try_from(file_size >> 32).unwrap_or(u32::MAX);
        let has_high_size_tag = *file_size > ED2K_LEGACY_FILE_SIZE_MAX;
        // FT_FILETYPE per stock (SharedFileList::CreateOfferedFilePacket): an
        // integer search-ID to TYPETAGINTEGER servers, else the string term; an
        // ANY (unknown) type publishes no FT_FILETYPE tag at all.
        let has_type_tag = *file_type != ED2K_FILETYPE_ANY;
        let mut tag_count = 2u32; // FT_FILENAME + FT_FILESIZE
        if has_high_size_tag {
            tag_count += 1;
        }
        if has_type_tag {
            tag_count += 1;
        }
        if *rating != 0 {
            tag_count += 1;
        }
        if media.length_seconds != 0 {
            tag_count += 1;
        }
        if media.bitrate_kbps != 0 {
            tag_count += 1;
        }
        if !media.codec.is_empty() {
            tag_count += 1;
        }
        payload.extend_from_slice(file_hash);
        payload.extend_from_slice(&advertised_client_id.to_le_bytes());
        payload.extend_from_slice(&advertised_client_port.to_le_bytes());
        payload.extend_from_slice(&tag_count.to_le_bytes());
        push_offer_string(&mut payload, FT_FILENAME, file_name, string_encoding);
        push_offer_int(&mut payload, FT_FILESIZE, lower_file_size);
        if has_high_size_tag {
            push_offer_int(&mut payload, FT_FILESIZE_HI, upper_file_size);
        }
        // eServer 17.6+ accepts the local 1..5 rating without a capability
        // bit. Stock writes the rating ahead of the file type.
        if *rating != 0 {
            push_offer_int(&mut payload, FT_FILERATING, u32::from((*rating).min(5)));
        }
        if has_type_tag {
            if use_integer_type {
                push_offer_int(&mut payload, FT_FILETYPE, u32::from(*file_type));
            } else if let Some(term) = ed2k_file_type_search_term(*file_type) {
                push_offer_string(&mut payload, FT_FILETYPE, term, string_encoding);
            }
        }
        // Stock server offers expose only the numeric duration/bitrate and codec
        // subset of the file's media metadata. Artist/album/title remain Kad-only.
        if media.length_seconds != 0 {
            if use_integer_media_length {
                if use_new_tags {
                    push_short_int_tag(
                        &mut payload,
                        FT_MEDIA_LENGTH,
                        u64::from(media.length_seconds),
                    );
                } else {
                    push_named_u32_tag(&mut payload, "length", media.length_seconds);
                }
            } else {
                push_named_string_tag(
                    &mut payload,
                    "length",
                    &format_media_length(media.length_seconds),
                    string_encoding,
                    use_new_tags,
                );
            }
        }
        if media.bitrate_kbps != 0 {
            if use_new_tags {
                push_short_int_tag(
                    &mut payload,
                    FT_MEDIA_BITRATE,
                    u64::from(media.bitrate_kbps),
                );
            } else {
                push_named_u32_tag(&mut payload, "bitrate", media.bitrate_kbps);
            }
        }
        if !media.codec.is_empty() {
            if use_new_tags {
                push_short_string_tag(&mut payload, FT_MEDIA_CODEC, &media.codec, string_encoding);
            } else {
                push_named_string_tag(&mut payload, "codec", &media.codec, string_encoding, false);
            }
        }
    }
    EncodedOfferFilesPayload {
        payload,
        entries: offered_files.entries,
        next_cursor: offered_files.next_cursor,
        total_entries: offered_files.total_entries,
    }
}

fn format_media_length(seconds: u32) -> String {
    let hours = seconds / 3_600;
    let minutes = (seconds % 3_600) / 60;
    let seconds = seconds % 60;
    if hours != 0 {
        format!("{hours}:{minutes:02}:{seconds:02}")
    } else {
        format!("{minutes}:{seconds:02}")
    }
}

fn advertised_client_endpoint_for_offer_file(
    client_id: Option<u32>,
    tcp_port: u16,
    server_flags: Option<u32>,
    verified_complete: bool,
) -> (u32, u16) {
    if server_flags.unwrap_or_default() & SERVER_TCP_FLAG_COMPRESSION != 0 {
        return if verified_complete {
            (
                OFFER_FILE_COMPLETE_SENTINEL_CLIENT_ID,
                OFFER_FILE_COMPLETE_SENTINEL_CLIENT_PORT,
            )
        } else {
            (
                OFFER_FILE_INCOMPLETE_SENTINEL_CLIENT_ID,
                OFFER_FILE_INCOMPLETE_SENTINEL_CLIENT_PORT,
            )
        };
    }
    match client_id {
        // WHY: this server-assigned HighID is the public endpoint identity the
        // server can route to. The local bind address may be wildcard/private
        // and is therefore wrong for old-server publishing behind NAT.
        Some(client_id) if !is_low_id(client_id) => (client_id, tcp_port),
        _ => (0, 0),
    }
}

/// Encode the ED2K local-server source request payload.
///
/// Modern eMule sends the file hash plus file size in the TCP local-server
/// source-request path. Large files use the `0` sentinel followed by a `u64`.
/// When the caller does not yet know the file size, fall back to the legacy
/// hash-only payload so hash-only live probes can still acquire sources.
pub(super) fn encode_source_request(file_hash: Ed2kHash, file_size: u64) -> Vec<u8> {
    if file_size == 0 {
        return file_hash.0.to_vec();
    }
    let mut payload = Vec::with_capacity(28);
    payload.extend_from_slice(&file_hash.0);
    if file_size > ED2K_LEGACY_FILE_SIZE_MAX {
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&file_size.to_le_bytes());
    } else {
        payload.extend_from_slice(&(file_size as u32).to_le_bytes());
    }
    payload
}

pub(super) fn encode_udp_source_request_batch(
    server: &ResolvedServerEntry,
    targets: &[Ed2kUdpSourceRequestTarget],
) -> Option<EncodedUdpSourceRequestBatch> {
    let supports_sizes = server.entry.udp_flags & SERVER_UDP_FLAG_EXT_GETSOURCES2 != 0;
    let supports_batching = server.entry.udp_flags & SERVER_UDP_FLAG_EXT_GETSOURCES != 0;
    let supports_large_files = server.entry.udp_flags & SERVER_UDP_FLAG_LARGEFILES != 0;
    let mut targets = targets
        .iter()
        .filter(|target| supports_large_files || target.file_size <= ED2K_LEGACY_FILE_SIZE_MAX)
        .peekable();
    let first_target = targets.peek()?;
    let use_getsources2 = supports_sizes && first_target.file_size != 0;
    let opcode = if use_getsources2 {
        OP_GLOBGETSOURCES2
    } else {
        OP_GLOBGETSOURCES
    };
    let mut payload = Vec::with_capacity(MAX_UDP_SOURCE_REQUEST_PAYLOAD_BYTES);
    let mut included_hashes = Vec::new();
    let mut included_large_files = 0usize;

    for target in targets {
        // WHY: Every 0x94 record needs a size. Use 0x9A for the unknown-size
        // run and leave the next run to the paced walk's next datagram.
        if supports_sizes && (target.file_size != 0) != use_getsources2 {
            break;
        }
        if is_udp_source_request_batch_full(
            use_getsources2,
            supports_batching,
            included_hashes.len(),
            included_large_files,
        ) {
            break;
        }
        let is_large_file = target.file_size > ED2K_LEGACY_FILE_SIZE_MAX;
        if use_getsources2 {
            payload.extend_from_slice(&encode_source_request(target.file_hash, target.file_size));
            if is_large_file {
                included_large_files += 1;
            }
        } else {
            payload.extend_from_slice(&target.file_hash.0);
        }
        included_hashes.push(target.file_hash);
    }

    (!included_hashes.is_empty()).then_some(EncodedUdpSourceRequestBatch {
        opcode,
        payload,
        included_hashes,
        included_large_files,
    })
}

fn is_udp_source_request_batch_full(
    use_getsources2: bool,
    supports_batching: bool,
    included_files: usize,
    included_large_files: usize,
) -> bool {
    // EXT_GETSOURCES2 selects the sized format even for a single-hash datagram.
    if !supports_batching {
        return included_files >= 1;
    }
    if !use_getsources2 {
        return included_files * UDP_SOURCE_REQUEST_G1_BYTES_PER_FILE
            >= MAX_UDP_SOURCE_REQUEST_PAYLOAD_BYTES;
    }
    included_files * UDP_SOURCE_REQUEST_G2_BYTES_PER_FILE
        + included_large_files * UDP_SOURCE_REQUEST_G2_LARGE_FILE_EXTRA_BYTES
        >= MAX_UDP_SOURCE_REQUEST_PAYLOAD_BYTES
}

pub(super) fn encode_udp_search_request(
    server: &ResolvedServerEntry,
    search_payload: &[u8],
) -> (u8, Vec<u8>) {
    if server.entry.udp_flags & SERVER_UDP_FLAG_EXT_GETFILES != 0
        && server.entry.udp_flags & SERVER_UDP_FLAG_LARGEFILES != 0
    {
        let mut payload = Vec::with_capacity(search_payload.len() + 7);
        payload.extend_from_slice(&1u32.to_le_bytes());
        // Stock encodes CT_SERVER_UDPSEARCH_FLAGS via WriteNewEd2kTag, which
        // down-sizes the value 0x01 to a compact short-name UINT8 tag (89 0E 01),
        // not the long UINT32 form (SearchResultsWnd.cpp).
        push_short_u8_tag(
            &mut payload,
            CT_SERVER_UDPSEARCH_FLAGS,
            SRVCAP_UDP_NEWTAGS_LARGEFILES as u8,
        );
        payload.extend_from_slice(search_payload);
        (OP_GLOBSEARCHREQ3, payload)
    } else if server.entry.udp_flags & SERVER_UDP_FLAG_EXT_GETFILES != 0 {
        (OP_GLOBSEARCHREQ2, search_payload.to_vec())
    } else {
        (OP_GLOBSEARCHREQ, search_payload.to_vec())
    }
}

pub(super) fn source_request_opcode(connect_options: u8, server_flags: Option<u32>) -> u8 {
    // A source-search session may still need the obfuscated reply family even
    // when the TCP session itself stayed plaintext because the configured
    // server entry lacked an obfuscation port. Once OP_IDCHANGE confirms the
    // server supports TCP obfuscation, prefer the obfuscated found-sources
    // shape so peer user-hash metadata is preserved.
    if connect_options != 0
        && server_flags.unwrap_or_default() & SERVER_TCP_FLAG_TCPOBFUSCATION != 0
    {
        OP_GETSOURCES_OBFU
    } else {
        OP_GETSOURCES
    }
}

#[derive(Debug)]
struct OfferedFilesCatalog {
    entries: Vec<OfferedFileEntry>,
    next_cursor: usize,
    total_entries: usize,
}

#[derive(Debug)]
struct EncodedOfferFilesPayload {
    payload: Vec<u8>,
    entries: Vec<OfferedFileEntry>,
    next_cursor: usize,
    total_entries: usize,
}

/// Path-free summary of one `OP_OFFERFILES` advertisement batch.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OfferFilesPublishStats {
    pub entries_sent: usize,
    pub total_entries: usize,
    pub published_entries: usize,
    pub pending_entries: usize,
    pub next_cursor: usize,
    pub wrapped: bool,
    pub skipped_duplicate_batch: bool,
    pub session_pump_active: bool,
    pub deferred: bool,
}

pub(super) fn deferred_offer_files_stats(
    session: &ServerSession,
    cursor: usize,
) -> OfferFilesPublishStats {
    let total = session.offer_files_ranked_catalog.len();
    let published = session.offer_files_published_hashes.len().min(total);
    OfferFilesPublishStats {
        total_entries: total,
        published_entries: published,
        pending_entries: total.saturating_sub(published),
        next_cursor: cursor,
        deferred: true,
        session_pump_active: session.offer_files_publish_requested,
        ..Default::default()
    }
}

fn ranked_offer_files_at_cursor_skipping_published(
    ranked: &[OfferedFileEntry],
    cursor: usize,
    already_published: &HashSet<[u8; 16]>,
    max_offer_files: usize,
) -> OfferedFilesCatalog {
    ranked_offer_files_at_cursor_with_budget(
        ranked,
        cursor,
        already_published,
        &HashSet::new(),
        max_offer_files,
        max_offer_files,
    )
}

/// An eligibility check may suppress a whole batch, or return fewer
/// results than requested. End a quiet rotation as soon as it passes the
/// start, even when the batch size does not divide the catalog size.
fn suppression_lap_complete(start: usize, cursor: usize, next: usize) -> bool {
    if next > cursor {
        cursor < start && start <= next
    } else {
        next == cursor || cursor < start || start <= next
    }
}

fn ranked_offer_files_at_cursor_with_budget(
    ranked: &[OfferedFileEntry],
    cursor: usize,
    already_published: &HashSet<[u8; 16]>,
    distinct_published: &HashSet<[u8; 16]>,
    max_offer_files: usize,
    max_new_candidates: usize,
) -> OfferedFilesCatalog {
    if ranked.is_empty() || max_offer_files == 0 {
        return OfferedFilesCatalog {
            entries: Vec::new(),
            next_cursor: 0,
            total_entries: ranked.len(),
        };
    }
    // Published hashes are reconciled with the deduplicated ranked snapshot.
    // Do not circle through a full library looking for a nonexistent last slot.
    let total_entries = ranked.len();
    let remaining = total_entries.saturating_sub(already_published.len());
    let packet_size = max_offer_files.min(MAX_OFFER_FILES_PER_ADVERTISEMENT);
    let mut max_offer_files = packet_size.min(remaining);
    if distinct_published.len() == already_published.len() {
        // All previously offered hashes are current. There are no refreshes
        // to look for beyond the remaining distinct allowance.
        max_offer_files = max_offer_files.min(max_new_candidates);
    }
    let start = cursor % total_entries;
    let mut entries = Vec::with_capacity(max_offer_files);
    let mut new_candidates = 0usize;
    let mut scanned = 0usize;
    while scanned < total_entries && entries.len() < max_offer_files {
        let index = (start + scanned) % total_entries;
        let entry = &ranked[index];
        if !already_published.contains(&entry.0) {
            let is_new_candidate = !distinct_published.contains(&entry.0);
            if !is_new_candidate || new_candidates < max_new_candidates {
                entries.push(entry.clone());
                new_candidates += usize::from(is_new_candidate);
            }
        }
        scanned += 1;
    }
    // A partially filled batch represents a full rotation. Preserve the
    // cursor that scanning the remaining published entries would produce.
    let next_cursor = if entries.len() < packet_size {
        start
    } else {
        (start + scanned) % total_entries
    };
    OfferedFilesCatalog {
        entries,
        next_cursor,
        total_entries,
    }
}

fn reconcile_offer_files_published_hashes(
    previous_ranked: &[OfferedFileEntry],
    refreshed_ranked: &[OfferedFileEntry],
    published_hashes: &mut HashSet<[u8; 16]>,
) {
    let previous_by_hash = previous_ranked
        .iter()
        .map(|entry| (entry.0, entry))
        .collect::<HashMap<_, _>>();
    let refreshed_by_hash = refreshed_ranked
        .iter()
        .map(|entry| (entry.0, entry))
        .collect::<HashMap<_, _>>();
    published_hashes.retain(|file_hash| {
        previous_by_hash
            .get(file_hash)
            .zip(refreshed_by_hash.get(file_hash))
            .is_some_and(|(previous, refreshed)| previous == refreshed)
    });
}

pub(super) fn offer_files_catalog_fingerprint(shared_catalog: &[Ed2kSharedEntry]) -> u64 {
    let mut hasher = DefaultHasher::new();
    // Change-detection hash over the full ranked share (server-independent): a
    // catalog edit must trigger a republish regardless of the connected server's
    // large-file support, so hash the unfiltered candidate set.
    ranked_offer_files(shared_catalog, true).hash(&mut hasher);
    hasher.finish()
}

fn popular_hash_offer_file(hash: &Ed2kSharedEntry) -> Option<OfferedFileEntry> {
    let file_hash = hash.parsed_hash().ok()?;
    Some((
        file_hash.0,
        hash.display_name.clone(),
        hash.file_size,
        ed2k_offer_file_type(&hash.display_name),
        hash.verified_complete,
        hash.rating,
        hash.media.clone(),
    ))
}

pub(super) fn ranked_offer_files(
    shared_catalog: &[Ed2kSharedEntry],
    server_supports_large_files: bool,
) -> Vec<OfferedFileEntry> {
    let now_unix_ms = unix_time_ms();
    let verified_hashes = shared_catalog
        .iter()
        .filter(|entry| !entry.compatibility_hint)
        .filter_map(|entry| entry.parsed_hash().ok().map(|hash| hash.0))
        .collect::<HashSet<_>>();
    let mut ranked = shared_catalog
        .iter()
        .enumerate()
        .filter_map(|(sequence, entry)| {
            // Stock SharedFileList.cpp:2649 excludes a large file (>4GB, high
            // dword != 0) from the offer candidate set entirely when the server
            // lacks large-file TCP support (`!IsLargeFile() ||
            // pCurServer->SupportsLargeFilesTCP()`). Never advertise a >4GB file
            // to a non-LARGEFILES server (the forced FT_FILESIZE=0 fallback is a
            // stock ASSERT(0) path we avoid by simply not offering the file).
            if !server_supports_large_files && entry.file_size > ED2K_LEGACY_FILE_SIZE_MAX {
                return None;
            }
            let offered = popular_hash_offer_file(entry)?;
            if entry.compatibility_hint && verified_hashes.contains(&offered.0) {
                return None;
            }
            let rank = shared_publish_rank(SharedPublishRankInput {
                file_hash: &entry.file_hash,
                file_size: entry.file_size,
                upload_priority: &entry.upload_priority,
                auto_upload_priority: entry.auto_upload_priority,
                queued_count: 0,
                session_request_count: entry.publish.session_request_count,
                session_accept_count: entry.publish.session_accept_count,
                all_time_request_count: entry.publish.all_time_request_count,
                all_time_accept_count: entry.publish.all_time_accept_count,
                all_time_uploaded_bytes: entry.all_time_uploaded_bytes,
                session_uploaded_bytes: entry.publish.session_uploaded_bytes,
                last_request_unix_ms: entry
                    .publish
                    .last_upload_requested_at_s
                    .map(|s| s.saturating_mul(1000))
                    .unwrap_or_default(),
                last_publish_unix_ms: entry.publish.last_ed2k_publish_unix_ms,
                sequence,
                now_unix_ms,
            });
            Some((rank, offered))
        })
        .collect::<Vec<_>>();
    ranked.sort_by(|(left, _), (right, _)| compare_shared_publish_rank(left, right));
    let mut seen = HashSet::new();
    ranked
        .into_iter()
        .map(|(_, offered)| offered)
        .filter(|offered| seen.insert(offered.0))
        .collect()
}

fn unix_time_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as i64)
        .unwrap_or_default()
}

/// Classify a filename to its published ED2K search-ID (`GetED2KFileTypeSearchID`).
/// Archives and CD/DVD images fold to PROGRAM ("Pro"); an unrecognized extension
/// is ANY (0), which publishes no FT_FILETYPE tag at all.
pub(crate) fn ed2k_offer_file_type(file_name: &str) -> u8 {
    match file_name
        .rsplit('.')
        .next()
        .map(|extension| extension.to_ascii_lowercase())
        .as_deref()
    {
        Some(
            "avi" | "mp4" | "mkv" | "mov" | "wmv" | "mpeg" | "mpg" | "flv" | "webm" | "m4v" | "ts"
            | "vob" | "ogm" | "divx" | "asf",
        ) => ED2K_FILETYPE_VIDEO,
        Some(
            "mp3" | "flac" | "ogg" | "wav" | "aac" | "m4a" | "wma" | "opus" | "ac3" | "mpc" | "mid",
        ) => ED2K_FILETYPE_AUDIO,
        Some("jpg" | "jpeg" | "png" | "gif" | "bmp" | "tif" | "tiff" | "webp" | "ico") => {
            ED2K_FILETYPE_IMAGE
        }
        // Archives + CD/DVD images publish as PROGRAM ("Pro") per stock's
        // GetED2KFileTypeSearchID fold, alongside actual programs.
        Some(
            "zip" | "rar" | "7z" | "tar" | "gz" | "bz2" | "xz" | "ace" | "iso" | "bin" | "nrg"
            | "img" | "cue" | "mdf" | "exe" | "msi" | "dll",
        ) => ED2K_FILETYPE_PROGRAM,
        Some("pdf" | "doc" | "docx" | "txt" | "rtf" | "epub" | "chm" | "odt") => {
            ED2K_FILETYPE_DOCUMENT
        }
        _ => ED2K_FILETYPE_ANY,
    }
}

/// The string FT_FILETYPE term (`GetED2KFileTypeSearchTerm`) for a search-ID, used
/// for servers without `SRV_TCPFLG_TYPETAGINTEGER`. ANY has no term.
pub(crate) fn ed2k_file_type_search_term(search_id: u8) -> Option<&'static str> {
    match search_id {
        ED2K_FILETYPE_AUDIO => Some("Audio"),
        ED2K_FILETYPE_VIDEO => Some("Video"),
        ED2K_FILETYPE_IMAGE => Some("Image"),
        ED2K_FILETYPE_PROGRAM => Some("Pro"),
        ED2K_FILETYPE_DOCUMENT => Some("Doc"),
        _ => None,
    }
}

pub(super) fn server_capabilities(connect_options: u8) -> u32 {
    let mut flags = SRVCAP_ZLIB | SRVCAP_NEWTAGS | SRVCAP_LARGEFILES | SRVCAP_UNICODE;
    if connect_options & 0x01 != 0 {
        flags |= SRVCAP_SUPPORTCRYPT;
    }
    if connect_options & 0x02 != 0 {
        flags |= SRVCAP_REQUESTCRYPT;
    }
    if connect_options & 0x04 != 0 {
        flags |= SRVCAP_REQUIRECRYPT;
    }
    flags
}

fn emule_version_tag() -> u32 {
    (EMULE_VERSION_MAJOR << 17) | (EMULE_VERSION_MINOR << 10) | (EMULE_VERSION_UPDATE << 7)
}

pub(super) async fn send_offer_files_advertisement(
    session: &mut ServerSession,
    shared_catalog: &Ed2kSharedCatalog,
    _bind_ip: Ipv4Addr,
    tcp_port: u16,
) -> Result<OfferFilesPublishStats> {
    if session.offer_files_refresh_catalog {
        let server_supports_large_files =
            session.server_flags.unwrap_or_default() & SERVER_TCP_FLAG_LARGEFILES != 0;
        let ranked = {
            let catalog = shared_catalog.read().await;
            ranked_offer_files(&catalog, server_supports_large_files)
        };
        let mut hasher = DefaultHasher::new();
        ranked.hash(&mut hasher);
        let fingerprint = hasher.finish();
        if session.offer_files_catalog_fingerprint != Some(fingerprint) {
            session.offer_files_catalog_cursor = 0;
            session.offer_files_suppression_start = None;
            reconcile_offer_files_published_hashes(
                &session.offer_files_ranked_catalog,
                &ranked,
                &mut session.offer_files_published_hashes,
            );
        }
        session.offer_files_catalog_fingerprint = Some(fingerprint);
        session.offer_files_ranked_catalog = ranked;
        session.offer_files_refresh_catalog = false;
    }
    let current_cursor = session.offer_files_catalog_cursor;
    let mut offered_files = ranked_offer_files_at_cursor_with_budget(
        &session.offer_files_ranked_catalog,
        current_cursor,
        &session.offer_files_published_hashes,
        &session.offer_files_distinct_published_hashes,
        session.offer_files_batch_limit(),
        session.offer_files_new_candidate_limit(),
    );
    let selected = offered_files.entries.len();
    let provider = shared_catalog.read().await.eligibility();
    let epoch = provider.as_ref().map(|provider| provider.epoch());
    let hashes = offered_files
        .entries
        .iter()
        .map(|entry| entry.0)
        .collect::<Vec<_>>();
    let stripes = match provider.as_ref() {
        Some(provider) => match provider.stripe_snapshot(&hashes) {
            Some(stripes) => stripes,
            None => {
                return Ok(deferred_offer_files_stats(session, current_cursor));
            }
        },
        None => Vec::new(),
    };
    let mut checked = None;
    if let Some(provider) = provider.as_ref()
        && provider.requires_revalidation()
    {
        let Some(batch) = provider.try_batch(&hashes).await? else {
            return Ok(deferred_offer_files_stats(session, current_cursor));
        };
        if batch.complete.len() < offered_files.entries.len() {
            let Some(last) = batch
                .complete
                .len()
                .checked_sub(1)
                .map(|index| offered_files.entries[index].0)
            else {
                return Ok(deferred_offer_files_stats(session, current_cursor));
            };
            let total = session.offer_files_ranked_catalog.len();
            let start = current_cursor % total;
            let offset = (0..total)
                .find(|offset| {
                    session.offer_files_ranked_catalog[(start + offset) % total].0 == last
                })
                .expect("selected entry belongs to ranked catalog");
            offered_files.next_cursor = (start + offset + 1) % total;
            offered_files.entries.truncate(batch.complete.len());
        }
        let mut flags = batch.complete.iter().zip(batch.partial.iter());
        offered_files.entries.retain_mut(|entry| {
            let (complete, partial) = flags.next().expect("one eligibility result per candidate");
            if !*complete {
                let Some(partial) = partial.as_ref() else {
                    return false;
                };
                entry.1.clone_from(&partial.name);
                entry.2 = partial.size;
                entry.3 = ed2k_offer_file_type(&partial.name);
                entry.4 = false;
                entry.5 = partial.rating;
                entry.6 = Ed2kMediaMetadata::default();
            }
            true
        });
        checked = Some(batch);
    }
    let encoded = encode_offered_files_catalog(
        offered_files,
        session.assigned_client_id,
        tcp_port,
        session.server_flags,
    );
    // Admit this bounded owned packet under the same short lock as root
    // mutation. Once admitted, it may finish socket IO after a later mutation.
    if let Some(epoch) = epoch {
        let catalog = shared_catalog.read().await;
        let admitted = match checked.as_ref() {
            Some(batch) => catalog.admit_eligibility_batch(batch),
            None => catalog.admit_clean_epoch(epoch, &stripes),
        };
        if !admitted
            || (checked.is_none()
                && !encoded.entries.iter().all(|entry| {
                    catalog
                        .entry_by_hash(&emulebb_kad_proto::Ed2kHash::from_bytes(entry.0))
                        .is_some_and(|current| {
                            !current.compatibility_hint
                                && current.is_servable()
                                && current.verified_complete == entry.4
                        })
                }))
        {
            return Ok(deferred_offer_files_stats(session, current_cursor));
        }
    }
    let was_checked = checked.is_some();
    drop(checked);
    let published_before = session
        .offer_files_published_hashes
        .len()
        .min(encoded.total_entries);
    let sent_new_entries = encoded
        .entries
        .iter()
        .filter(|entry| !session.offer_files_published_hashes.contains(&entry.0))
        .count();
    let published_after = published_before
        .saturating_add(sent_new_entries)
        .min(encoded.total_entries);
    let pending_after = encoded.total_entries.saturating_sub(published_after);
    let wrapped = pending_after == 0;
    if encoded.entries.is_empty() {
        session.offer_files_catalog_cursor = encoded.next_cursor;
        let deferred = if was_checked && encoded.total_entries > 0 {
            let start = *session
                .offer_files_suppression_start
                .get_or_insert(current_cursor);
            !suppression_lap_complete(start, current_cursor, encoded.next_cursor)
        } else {
            false
        };
        #[cfg(feature = "packet-diagnostics")]
        log_shared_publish_offer_batch(session, current_cursor, &encoded, true, true);
        return Ok(OfferFilesPublishStats {
            entries_sent: 0,
            total_entries: encoded.total_entries,
            published_entries: published_before,
            pending_entries: encoded.total_entries.saturating_sub(published_before),
            next_cursor: encoded.next_cursor,
            wrapped: true,
            skipped_duplicate_batch: true,
            session_pump_active: false,
            deferred,
        });
    }
    session.offer_files_suppression_start = None;
    let was_sent = session.offer_files_sent;
    let published_hashes = encoded
        .entries
        .iter()
        .map(|(file_hash, _, _, _, _, _, _)| Ed2kHash(*file_hash))
        .collect::<Vec<_>>();
    let publication = session.state.read().await.offer_files_publication.clone();
    publication.mark_publishing(&published_hashes);
    if let Err(error) = session.send_packet(OP_OFFERFILES, &encoded.payload).await {
        publication.mark_failed(&published_hashes);
        return Err(error);
    }
    publication.mark_published(&published_hashes, unix_timestamp_ms());
    session.offer_files_sent = true;
    session.offer_files_sent_at = Some(Instant::now());
    session.offer_files_catalog_cursor = encoded.next_cursor;
    for (file_hash, _, _, _, _, _, _) in &encoded.entries {
        session.offer_files_published_hashes.insert(*file_hash);
        session
            .offer_files_distinct_published_hashes
            .insert(*file_hash);
    }
    mark_offer_files_published(shared_catalog, &encoded.entries, unix_time_ms()).await;
    session.set_phase(
        ServerSessionPhase::OfferFilesSent,
        format!(
            "{} offer-files advertisement entries={} catalog={}",
            if was_sent { "refreshed" } else { "sent" },
            encoded.entries.len(),
            encoded.total_entries
        ),
    );
    debug!(
        catalog = encoded.total_entries,
        selected,
        sent = encoded.entries.len(),
        published_after,
        pending_after,
        "{} ED2K offer-files advertisement to {}",
        if was_sent { "refreshed" } else { "sent" },
        session.endpoint
    );
    #[cfg(feature = "packet-diagnostics")]
    log_shared_publish_offer_batch(session, current_cursor, &encoded, wrapped, false);
    Ok(OfferFilesPublishStats {
        entries_sent: encoded.entries.len(),
        total_entries: encoded.total_entries,
        published_entries: published_after,
        pending_entries: pending_after,
        next_cursor: encoded.next_cursor,
        wrapped,
        skipped_duplicate_batch: false,
        session_pump_active: false,
        deferred: false,
    })
}

fn unix_timestamp_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

pub(super) async fn send_due_offer_files_advertisement(
    session: &mut ServerSession,
    shared_catalog: &Ed2kSharedCatalog,
    bind_ip: Ipv4Addr,
    tcp_port: u16,
) -> Result<Option<OfferFilesPublishStats>> {
    if !session.offer_files_publish_due() {
        return Ok(None);
    }
    let mut stats =
        send_offer_files_advertisement(session, shared_catalog, bind_ip, tcp_port).await?;
    if stats.deferred {
        session.defer_offer_files_batch();
    } else {
        session.finish_offer_files_batch(
            stats.entries_sent,
            stats.pending_entries,
            stats.skipped_duplicate_batch,
        );
    }
    stats.session_pump_active = session.offer_files_publish_requested;
    session.state.write().await.offer_files_progress = stats;
    Ok(Some(stats))
}

async fn mark_offer_files_published(
    shared_catalog: &Ed2kSharedCatalog,
    entries: &[OfferedFileEntry],
    published_at_ms: i64,
) {
    let mut catalog = shared_catalog.write().await;
    for (file_hash, _, _, _, _, _, _) in entries {
        catalog.update_stats_by_hash(&Ed2kHash(*file_hash), |entry| {
            entry.publish.last_ed2k_publish_unix_ms = published_at_ms;
        });
    }
}

#[cfg(feature = "packet-diagnostics")]
fn log_shared_publish_offer_batch(
    session: &ServerSession,
    cursor_before: usize,
    encoded: &EncodedOfferFilesPayload,
    wrapped: bool,
    skipped_duplicate_batch: bool,
) {
    let file_hashes = encoded
        .entries
        .iter()
        .take(16)
        .map(|(file_hash, ..)| hex::encode(file_hash))
        .collect::<Vec<_>>();
    crate::ed2k_transfer::diag_sched::shared_publish_offer_batch(
        &session.endpoint.to_string(),
        encoded.entries.len(),
        encoded.total_entries,
        cursor_before,
        encoded.next_cursor,
        MAX_OFFER_FILES_PER_ADVERTISEMENT,
        wrapped,
        skipped_duplicate_batch,
        file_hashes,
    );
}

pub(super) async fn send_connected_server_startup(
    session: &mut ServerSession,
    shared_catalog: &Ed2kSharedCatalog,
    bind_ip: Ipv4Addr,
    tcp_port: u16,
    add_servers_from_server: bool,
) -> Result<()> {
    session.set_phase(
        ServerSessionPhase::Connected,
        "server session accepted after OP_IDCHANGE",
    );
    session.begin_offer_files_publishing().await;
    if session.trace_role != "background" {
        // Short-lived diagnostic/search sessions do not own the background
        // pacing state machine. These roles disable the capability before
        // login, so the fallback request is a no-op and publication remains
        // legacy on the current connection.
        session.request_offer_files_negotiation_fallback().await;
        let _ =
            send_due_offer_files_advertisement(session, shared_catalog, bind_ip, tcp_port).await?;
    }
    send_server_list_request(session, add_servers_from_server).await?;
    Ok(())
}

async fn send_server_list_request(
    session: &mut ServerSession,
    add_servers_from_server: bool,
) -> Result<()> {
    // eMule ServerConnect.cpp:307-313 sends OP_GETSERVERLIST only when
    // `thePrefs.GetAddServersFromServer()` is set. That preference defaults to
    // false (Preferences.cpp:3207), so a stock-config client emits no such
    // packet. Honor the same gate here.
    if !add_servers_from_server {
        return Ok(());
    }
    if session.server_list_requested {
        return Ok(());
    }
    session.send_packet(OP_GETSERVERLIST, &[]).await?;
    session.server_list_requested = true;
    dump_ed2k_server_meta(session, "requested server list after connected transition");
    Ok(())
}

pub(super) async fn wait_for_offer_files_settle(session: &ServerSession) {
    let Some(sent_at) = session.offer_files_sent_at else {
        return;
    };
    let elapsed = sent_at.elapsed();
    if elapsed < OFFER_FILE_SEARCH_SETTLE_DELAY {
        tokio::time::sleep(OFFER_FILE_SEARCH_SETTLE_DELAY - elapsed).await;
    }
}

#[cfg(test)]
mod tests;
