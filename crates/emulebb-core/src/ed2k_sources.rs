//! eD2k download-source and learned-metadata helpers.
//!
//! Pure (plus two Kad-lookup async) helpers that build/normalize/merge
//! `Ed2kFoundSource` candidates and optional download sizes learned from
//! keyword results, plus the small source-requery/callback-route decision
//! predicates that drive the download orchestration. Moved verbatim out of
//! `lib.rs` during the maintainability restructuring; they carry no behavior
//! beyond what they had inline. Re-exported `pub(crate)` from the crate root so
//! the `EmulebbCore` impl, the download runtime free fns, and the test module
//! reach them by their bare names.

use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use emulebb_ed2k::{
    config::Ed2kRuntimeConfig,
    ed2k_server::{Ed2kFoundSource, Ed2kFoundSourceKey, Ed2kSearchFile},
    ed2k_transfer::{Ed2kResumeManifest, Ed2kServerCallbackReceipt},
};
use emulebb_kad_dht::{DhtNode, RpcWorkClass, SearchResult as KadSearchResult, SourceResult};
pub(crate) use emulebb_kad_proto::kad_lowercase as kad_keyword_lowercase;
use emulebb_kad_proto::{Ed2kHash, NodeId};
use emulebb_metadata::has_usable_peer_user_hash;
use md4::{Digest, Md4};
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;

use crate::{
    ED2K_DOWNLOAD_KAD_SOURCE_CAP, ED2K_DOWNLOAD_KAD_SOURCE_QUIET_DELAY_MS,
    ED2K_DOWNLOAD_KAD_SOURCE_RETRY_DELAY_MS, ED2K_HASH_ONLY_QUERY_PREFIX,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ed2kServerCallbackRoute {
    BackgroundSession,
    GlobalUdp,
    Unavailable,
}

pub(crate) const ED2K_SERVER_CALLBACK_COOLDOWN: Duration = Duration::from_secs(20 * 60);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Ed2kServerCallbackKey {
    server_endpoint: SocketAddr,
    client_id: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Ed2kServerCallbackAttempt {
    sent_at: Instant,
    global: Option<Ed2kServerCallbackReceipt>,
}

pub(crate) type Ed2kServerCallbackCooldowns =
    HashMap<Ed2kServerCallbackKey, Ed2kServerCallbackAttempt>;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Ed2kServerCallbackCooldownPermit {
    key: Ed2kServerCallbackKey,
    claimed_at: Instant,
    previous: Option<Ed2kServerCallbackAttempt>,
}

pub(crate) fn claim_ed2k_server_callback_request(
    last_sent: &mut Ed2kServerCallbackCooldowns,
    server_endpoint: SocketAddr,
    client_id: u32,
    connected_source: Option<&Ed2kFoundSource>,
    now: Instant,
) -> Option<Ed2kServerCallbackCooldownPermit> {
    last_sent.retain(|_, attempt| {
        now.saturating_duration_since(attempt.sent_at) < ED2K_SERVER_CALLBACK_COOLDOWN
    });
    let key = Ed2kServerCallbackKey {
        server_endpoint,
        client_id,
    };
    if let Some(previous) = last_sent.get(&key) {
        // Only a silent foreign request may give way to the owning TCP
        // server. A pending join, refusal or contact cannot unlock it.
        let source = connected_source?;
        if !previous
            .global
            .as_ref()?
            .expired_without_peer(source.tcp_port, source.user_hash)
        {
            return None;
        }
    }
    let previous = last_sent.insert(
        key.clone(),
        Ed2kServerCallbackAttempt {
            sent_at: now,
            global: None,
        },
    );
    Some(Ed2kServerCallbackCooldownPermit {
        key,
        claimed_at: now,
        previous,
    })
}

/// Roll back only a proven-unsent attempt. The previous UDP send is still
/// throttled and a later connected opportunity may try again.
pub(crate) fn cancel_ed2k_server_callback_request(
    last_sent: &mut Ed2kServerCallbackCooldowns,
    permit: Ed2kServerCallbackCooldownPermit,
) -> bool {
    if last_sent.get(&permit.key).map(|attempt| attempt.sent_at) != Some(permit.claimed_at) {
        return false;
    }
    if let Some(previous) = permit.previous {
        last_sent.insert(permit.key, previous);
    } else {
        last_sent.remove(&permit.key);
    }
    true
}

/// Start the peer retry interval on a successful or ambiguous dispatch.
/// Store a receipt only for a successful local global-UDP write.
pub(crate) fn commit_ed2k_server_callback_request(
    last_sent: &mut Ed2kServerCallbackCooldowns,
    permit: Ed2kServerCallbackCooldownPermit,
    global: Option<Ed2kServerCallbackReceipt>,
    now: Instant,
) -> bool {
    if last_sent.get(&permit.key).map(|attempt| attempt.sent_at) != Some(permit.claimed_at) {
        return false;
    }
    last_sent.insert(
        permit.key,
        Ed2kServerCallbackAttempt {
            sent_at: now,
            global,
        },
    );
    true
}

pub(crate) fn source_key(source: &Ed2kFoundSource) -> Ed2kFoundSourceKey {
    source.identity_key()
}

/// Convert a fixed-size canonical endpoint without fetching descriptions or
/// execution geometry. Crypt support comes only from observed option bits.
pub(crate) fn found_source_from_endpoint(
    file_hash: Ed2kHash,
    endpoint: &emulebb_metadata::MetadataDownloadSourceEndpoint,
) -> Ed2kFoundSource {
    use emulebb_metadata::MetadataDownloadSourceRoute;
    let (client_id, low_id, source_server) = match endpoint.route {
        Some(MetadataDownloadSourceRoute::ServerLowId { client_id, server }) => {
            (client_id, true, Some(server.into()))
        }
        Some(MetadataDownloadSourceRoute::DirectWithServer(server)) => (
            u32::from_be_bytes(endpoint.ip.octets()),
            false,
            Some(server.into()),
        ),
        None => (u32::from_be_bytes(endpoint.ip.octets()), false, None),
    };
    Ed2kFoundSource {
        file_hash,
        ip: endpoint.ip,
        tcp_port: endpoint.tcp_port,
        client_id,
        low_id,
        obfuscated: endpoint
            .connect_options
            .is_some_and(|options| options & 0x01 != 0),
        obfuscation_options: endpoint.connect_options,
        user_hash: endpoint.user_hash,
        source_server,
        buddy_id: None,
        buddy_endpoint: None,
        source_udp_port: None,
    }
}

#[cfg(test)]
pub(crate) fn configured_server_attempts(config: &Ed2kRuntimeConfig) -> usize {
    config
        .server_entries
        .len()
        .max(config.server_endpoints.len())
        .max(1)
}

pub(crate) fn global_udp_source_batch_server_attempts(config: &Ed2kRuntimeConfig) -> usize {
    // WHY: MFC's UDP source walk uses the server list, not the tiny diagnostic
    // budget. Batched Rust sends selected packets before waiting for replies.
    // The wire layer merges raw endpoints with persisted directory entries
    // and skips duplicates. Neither list individually bounds that union.
    config
        .server_entries
        .len()
        .saturating_add(config.server_endpoints.len())
        .max(1)
}

pub(crate) fn exact_ed2k_hash_query_token(query: &str) -> Option<String> {
    let trimmed = query.trim();
    let candidate = trimmed
        .strip_prefix(ED2K_HASH_ONLY_QUERY_PREFIX)
        .unwrap_or(trimmed)
        .trim();
    if candidate.len() == 32 && candidate.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Some(candidate.to_ascii_lowercase())
    } else {
        None
    }
}

#[cfg(test)]
pub(crate) fn ed2k_keyword_server_attempts(config: &Ed2kRuntimeConfig, query: &str) -> usize {
    let requested_budget = if exact_ed2k_hash_query_token(query).is_some() {
        config.exact_hash_keyword_server_attempt_budget
    } else {
        config.keyword_server_attempt_budget
    };
    requested_budget
        .max(1)
        .min(configured_server_attempts(config))
}

pub(crate) fn hash_only_ed2k_search_query(file_hash: Ed2kHash) -> String {
    format!("{ED2K_HASH_ONLY_QUERY_PREFIX}{file_hash}")
}

/// Only an exact content match with a supported size can fill an unknown claim.
/// Filename observations never participate in selecting the job's chosen name.
pub(crate) fn select_ed2k_download_size(
    results: &[Ed2kSearchFile],
    file_hash: Ed2kHash,
) -> Option<u64> {
    results
        .iter()
        .filter(|result| result.file_hash == file_hash)
        .filter_map(|result| {
            result
                .file_size
                .filter(|size| (1..=emulebb_metadata::ED2K_MAX_FILE_SIZE).contains(size))
                .map(|size| (result.source_count.unwrap_or_default(), size))
        })
        .max_by_key(|(sources, _)| *sources)
        .map(|(_, size)| size)
}

pub(crate) fn select_kad_download_size(
    result: &KadSearchResult,
    file_hash: Ed2kHash,
) -> Option<u64> {
    (result.hash == file_hash)
        .then_some(result.size)
        .flatten()
        .filter(|size| (1..=emulebb_metadata::ED2K_MAX_FILE_SIZE).contains(size))
}

/// Kad keyword separators, mirroring eMuleBB-MFC's `INV_KAD_KEYWORD_CHARS`
/// (`kademlia/kademlia/SearchManager.h:35`): space, round/square/curly
/// brackets, angle brackets, comma, dot, underscore, hyphen, bang, question
/// mark, colon, semicolon, backslash, slash and double-quote. Every other
/// character (letters, digits and symbols such as `'`, `&`, `#`, `@`, `+`, `=`,
/// `~`) is kept inside a keyword, exactly as `CSearchManager::GetWords`.
pub(crate) const INV_KAD_KEYWORD_CHARS: &str = " ()[]{}<>,._-!?:;\\/\"";

pub(crate) fn significant_keyword_words(query: &str) -> Vec<String> {
    let words = kad_keyword_words(query);
    if words.is_empty() {
        vec![kad_keyword_lowercase(query)]
    } else {
        words
    }
}

/// Return the stock Kad keyword list, without a fallback for empty input.
pub(crate) fn kad_keyword_words(query: &str) -> Vec<String> {
    // Mirror `CSearchManager::GetWords` (SearchManager.cpp:260-287): split on the
    // `INV_KAD_KEYWORD_CHARS` separators only, keep tokens whose UTF-8 byte
    // length is >= 3 (the oracle's `KadGetKeywordBytes(sWord).GetLength() >= 3`
    // gate, measured before lower-casing), then lower-case them with the oracle's
    // frozen table (`KadTagStrMakeLower`, via `kad_keyword_lowercase`). All other
    // characters stay inside the word.
    //
    // De-duplicate keeping the LAST occurrence: for every surviving token the
    // oracle does `rlistWords.remove(sWord); rlistWords.push_back(sWord);`, so a
    // repeated word is moved to the end of the list (and the first word of the
    // list — the primary keyword hashed by `keyword_target`/GetWords `front()` —
    // becomes the first word that is not later repeated).
    let mut words: Vec<String> = Vec::new();
    for word in query
        .split(|character: char| INV_KAD_KEYWORD_CHARS.contains(character))
        .filter(|word| word.len() >= 3)
        .map(kad_keyword_lowercase)
    {
        words.retain(|existing| existing != &word);
        words.push(word);
    }
    // Trailing extension drop (SearchManager.cpp:284-286): when more than one
    // word survived and the query's final token is exactly 3 chars and 3 bytes
    // (a single-byte 3-char run, "in almost all cases a file's extension"), pop
    // it. The oracle keys the drop off `uChars`/`uBytes` of the last raw token
    // in the string, so a trailing separator (empty last token) never triggers
    // it. It runs AFTER the remove+push_back de-duplication, so the popped word
    // is the last word of the already-de-duplicated list (which is that surviving
    // final token).
    if words.len() > 1
        && let Some(last_token) = query
            .split(|character: char| INV_KAD_KEYWORD_CHARS.contains(character))
            .next_back()
        && last_token.len() == 3
        && last_token.chars().count() == 3
    {
        words.pop();
    }
    words
}

pub(crate) fn significant_keyword_words_unique(query: &str) -> Vec<String> {
    // `significant_keyword_words` already de-duplicates keeping the last
    // occurrence (the oracle's remove+push_back), so its result is the oracle's
    // unique keyword-word list; expose it under this name for the publish/scan
    // callers that consume it as the set of keyword terms.
    significant_keyword_words(query)
}
/// Membership in the exact publication token list. Ordinary ASCII names
/// need no allocated words, even for a keyword shared by the whole library.
pub(crate) fn contains_publish_keyword(name: &str, keyword: &str) -> bool {
    if !name.is_ascii()
        || !keyword.is_ascii()
        || keyword.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        return significant_keyword_words_unique(name)
            .iter()
            .any(|word| word == keyword);
    }
    let fields = name.split(|character: char| INV_KAD_KEYWORD_CHARS.contains(character));
    let last = fields.clone().next_back().unwrap_or_default();
    let mut matched = false;
    let mut other = false;
    for word in fields.filter(|word| word.len() >= 3) {
        if word.eq_ignore_ascii_case(keyword) {
            matched = true;
        } else {
            other = true;
        }
    }
    if !matched && !other {
        return name.eq_ignore_ascii_case(keyword);
    }
    // Repeated words keep their last occurrence. Dropping a three-byte
    // extension removes every occurrence of that term only if another survives.
    matched && !(other && last.len() == 3 && last.eq_ignore_ascii_case(keyword))
}

/// Tokenize media text for Kad's filename-redundancy check. Unlike keyword
/// extraction, the oracle keeps one- and two-byte words and does not strip a
/// trailing extension (`Search.cpp::GetMetaDataWords`).
pub(crate) fn kad_metadata_words(value: &str) -> Vec<String> {
    value
        .split(|character: char| INV_KAD_KEYWORD_CHARS.contains(character))
        .filter(|word| !word.is_empty())
        .map(kad_keyword_lowercase)
        .collect()
}

pub(crate) fn keyword_target(query: &str) -> NodeId {
    let first_word = exact_ed2k_hash_query_token(query).unwrap_or_else(|| {
        significant_keyword_words(query)
            .into_iter()
            .next()
            .unwrap_or_else(|| kad_keyword_lowercase(query))
    });
    let mut hasher = Md4::new();
    hasher.update(first_word.as_bytes());
    let digest: [u8; 16] = hasher.finalize().into();
    NodeId::from_be_bytes(digest)
}

pub(crate) fn sort_download_sources(sources: &mut [Ed2kFoundSource]) {
    sources.sort_by_key(|source| {
        (
            !source.is_direct_dialable(),
            source.user_hash.is_none(),
            source.obfuscation_options.is_none(),
        )
    });
}

pub(crate) fn source_endpoint_key(source: &Ed2kFoundSource) -> (Ipv4Addr, u16) {
    (source.ip, source.tcp_port)
}

pub(crate) fn direct_download_candidate_sources(
    sources: &[Ed2kFoundSource],
    attempted_direct_endpoints: &HashSet<(Ipv4Addr, u16)>,
) -> Vec<Ed2kFoundSource> {
    let mut seen_endpoints = HashSet::new();
    sources
        .iter()
        .filter(|source| {
            if !source.is_direct_dialable() {
                return false;
            }
            let endpoint = source_endpoint_key(source);
            !attempted_direct_endpoints.contains(&endpoint) && seen_endpoints.insert(endpoint)
        })
        .cloned()
        .collect()
}

pub(crate) fn new_direct_ed2k_source_count(
    sources: &[Ed2kFoundSource],
    attempted_direct_endpoints: &HashSet<(Ipv4Addr, u16)>,
) -> usize {
    direct_download_candidate_sources(sources, attempted_direct_endpoints).len()
}

pub(crate) fn manifest_has_ed2k_transfer_progress(manifest: &Ed2kResumeManifest) -> bool {
    manifest.completed
        || manifest.md4_hashset_acquired
        || !manifest.verified_ranges.is_empty()
        || manifest.pieces.iter().any(|piece| piece.bytes_written != 0)
}

pub(crate) fn should_skip_no_progress_source_requery(
    had_direct_sources: bool,
    manifest_has_progress: bool,
    new_direct_source_count: usize,
    completed_source_requery_rounds: usize,
) -> bool {
    had_direct_sources
        && !manifest_has_progress
        && new_direct_source_count == 0
        && completed_source_requery_rounds != 0
}

pub(crate) fn should_refresh_ed2k_server_sources(source_requery_round: usize) -> bool {
    // WHY: eMule's local ED2K server source request is per-file paced by
    // SERVERREASKTIME (15 minutes). Rust's short retry rounds are only seconds
    // apart, so they may reuse remembered/Kad sources but must not hit servers.
    source_requery_round == 0
}

pub(crate) fn should_query_server_udp_source_supplement(
    existing_source_count: usize,
    udp_source_cap: usize,
) -> bool {
    // Oracle CPartFile::Process keeps the global UDP server source walk active
    // while the file holds fewer sources than GetMaxSourcePerFileUDP()
    // (= min(maxSources * 3/4, 100)). 0 = uncapped.
    udp_source_cap == 0 || existing_source_count < udp_source_cap
}

pub(crate) fn global_udp_source_search_excluded_endpoint(
    has_background_search: bool,
    connected_endpoint: Option<SocketAddr>,
) -> Option<SocketAddr> {
    // WHY: eMule queries the connected server over its long-lived TCP session and
    // skips it during global UDP source walks. Querying it again over UDP wastes
    // scarce live-server budget and drifts from the stock source-search cadence.
    has_background_search
        .then_some(connected_endpoint)
        .flatten()
}

pub(crate) fn ed2k_server_callback_route(
    source_server: Option<SocketAddr>,
    connected_server: Option<SocketAddr>,
) -> Ed2kServerCallbackRoute {
    // The ordinary TCP OP_CALLBACKREQUEST is valid only through the connected
    // server which owns the LowID. The legacy UDP OP_GLOBCALLBACKREQ exists for
    // a LowID learned from any other server and avoids an ad-hoc TCP login.
    match (source_server, connected_server) {
        (Some(source_server), Some(connected_server)) if source_server == connected_server => {
            Ed2kServerCallbackRoute::BackgroundSession
        }
        (Some(_), _) => Ed2kServerCallbackRoute::GlobalUdp,
        _ => Ed2kServerCallbackRoute::Unavailable,
    }
}

/// Whether we may emit a server `OP_CALLBACKREQUEST` for a LowID source,
/// mirroring `CanDoCallback` (emule.cpp:2952-2969) for both the connected TCP
/// server and legacy global-UDP relay lanes. Both require us to be reachable:
/// a firewalled (LowID) node asking a server to relay a callback to another
/// LowID cannot receive the connect-back and is suppressed.
pub(crate) fn ed2k_server_callback_permitted(
    self_tcp_firewalled: bool,
    source_server: Option<SocketAddr>,
    connected_server: Option<SocketAddr>,
) -> bool {
    !self_tcp_firewalled
        && !matches!(
            ed2k_server_callback_route(source_server, connected_server),
            Ed2kServerCallbackRoute::Unavailable
        )
}

pub(crate) fn should_query_kad_source_supplement(
    existing_source_count: usize,
    udp_source_cap: usize,
) -> bool {
    // Oracle CPartFile::Process gates the Kad file-source search on the same
    // GetMaxSourcePerFileUDP() cap as the UDP server walk. 0 = uncapped.
    udp_source_cap == 0 || existing_source_count < udp_source_cap
}

pub(crate) fn kad_source_result_to_ed2k_found_source(
    result: SourceResult,
) -> Option<Ed2kFoundSource> {
    // Oracle `CDownloadQueue::KademliaSearchFile`: types 3/5 are firewalled LowID
    // sources reachable only through their Kad buddy (server-/buddy-assisted
    // callback). For those we carry the buddy id + buddy relay endpoint so the
    // source can be reasked via its buddy (OP_REASKCALLBACKUDP) rather than dialed.
    // Type 6 is firewalled and requires the direct-callback bit (0x08).
    // Only the recognized IPv4 types supply a usable route. The DHT parser
    // can still retain a source observation with a missing or reserved type.
    match result.source_type {
        6 if result
            .obfuscation_options
            .is_none_or(|options| options & 0x08 == 0) =>
        {
            tracing::debug!(
                "dropping Kad source type 6 without the direct-callback connect-options bit"
            );
            return None;
        }
        1 | 3 | 4 | 5 | 6 => {}
        _ => return None,
    }
    let direct_callback_only = result.source_type == 6;
    let firewalled_buddy = result.is_firewalled_buddy_source();
    let buddy_endpoint = match (result.buddy_ip, result.buddy_port) {
        (Some(buddy_ip), buddy_port)
            if firewalled_buddy && !buddy_ip.is_unspecified() && buddy_port != 0 =>
        {
            Some((buddy_ip, buddy_port))
        }
        _ => None,
    };
    let buddy_id = if firewalled_buddy {
        result.buddy_id
    } else {
        None
    };
    Some(Ed2kFoundSource {
        file_hash: result.file_hash,
        ip: result.ip,
        tcp_port: result.tcp_port,
        client_id: u32::from(result.ip),
        // Buddy-relayed (3/5) and direct-callback (6) sources are firewalled:
        // never direct-dial them.
        low_id: firewalled_buddy || direct_callback_only,
        obfuscated: result.obfuscation_options.is_some(),
        obfuscation_options: result.obfuscation_options,
        user_hash: has_usable_peer_user_hash(&result.source_id.0).then_some(result.source_id.0),
        source_server: None,
        buddy_id,
        buddy_endpoint,
        source_udp_port: (result.udp_port != 0).then_some(result.udp_port),
    })
}

async fn admit_kad_download_source<F: Future<Output = bool>>(
    sources: &mut Vec<Ed2kFoundSource>,
    result: SourceResult,
    admit: &mut impl FnMut(Ed2kFoundSource) -> F,
) -> bool {
    let source_type = result.source_type;
    let Some(source) = kad_source_result_to_ed2k_found_source(result) else {
        return false;
    };
    let actionable = match source_type {
        1 | 4 => source.is_direct_dialable() && !source.ip.is_unspecified(),
        3 | 5 => {
            source.has_kad_buddy_reask_target()
                || crate::kad_callback_initiator::kad_callback_key(&source).is_some()
        }
        6 => source.is_direct_callback_source() && source.user_hash.is_some(),
        _ => false,
    };
    // WHY: route deduplication and enrichment require a usable observation.
    // Merging partial or anonymous crypt-required reports can hide a later
    // usable report or combine unrelated fields into a route never reported.
    if !actionable || !admit(source.clone()).await {
        return false;
    }
    let before = sources.len();
    merge_download_sources(sources, vec![source]);
    sources.len() > before
}

pub(crate) async fn collect_kad_download_size(
    dht: &DhtNode,
    query: &str,
    file_hash: Ed2kHash,
    timeout: Duration,
    parent_cancel: &CancellationToken,
) -> Option<u64> {
    let cancel = parent_cancel.child_token();
    let _cancel_on_drop = cancel.clone().drop_guard();
    let mut stream = match dht
        .search_keywords_with_cancel_and_class(
            keyword_target(query),
            cancel.clone(),
            RpcWorkClass::Interactive,
        )
        .await
    {
        Ok(stream) => stream,
        Err(error) => {
            crate::diag_kad_event::lookup_not_dispatched(
                None,
                crate::diag_kad_event::KAD_SEARCH_KIND_KEYWORD,
                error.reason(),
            );
            return None;
        }
    };
    crate::diag_kad_event::lookup_started(
        None,
        crate::diag_kad_event::KAD_SEARCH_KIND_KEYWORD,
        None,
    );
    let sleep = tokio::time::sleep(timeout);
    tokio::pin!(sleep);
    let mut learned = None;
    let mut result_count: u32 = 0;

    loop {
        tokio::select! {
            () = cancel.cancelled() => break,
            _ = &mut sleep => break,
            result = stream.next() => {
                let Some(result) = result else {
                    break;
                };
                result_count = result_count.saturating_add(1);
                if let Some(candidate) = select_kad_download_size(&result, file_hash) {
                    learned = Some(candidate);
                    break;
                }
            }
        }
    }

    cancel.cancel();
    // kad_event lookup_complete (uniform-diagnostics-v2 §3.3): keyword lookup done.
    crate::diag_kad_event::lookup_complete(
        None,
        crate::diag_kad_event::KAD_SEARCH_KIND_KEYWORD,
        result_count,
    );
    learned
}

impl crate::EmulebbCore {
    /// Make a usable source available to the file while the rest of the
    /// responder walk is still pending. Final merged results are rechecked.
    pub(crate) async fn register_kad_source_observation(
        &self,
        network: &crate::Ed2kNetworkConfig,
        cancel: &CancellationToken,
        token: emulebb_metadata::JobToken,
        file_hash: Ed2kHash,
        source: Ed2kFoundSource,
    ) -> bool {
        if source.file_hash != file_hash
            || self.own_ed2k_source_identity(network).matches(&source)
            || !crate::source_allowed_by_policy(
                &source,
                &network.ip_filter,
                &self.ed2k_transfers.ban_store(),
            )
        {
            return false;
        }
        let mut state = self.state.lock().await;
        let now = Instant::now();
        // A queued observation can outlive the generation that asked for it.
        if cancel.is_cancelled()
            || !self.download_attempts.owns_observation(token)
            || state
                .ed2k_dead_sources
                .is_dead_source(now, file_hash, &source)
        {
            return false;
        }
        state.download_source_registry.add_candidate(
            now,
            crate::DownloadSourceCandidate {
                file_hash,
                source,
                last_seen: now,
            },
        )
    }
}

/// One acquisition can span several traversals. Only confirmed zero writes
/// across all attempts permit rolling the provisional reask clock back.
#[derive(Debug, Default)]
pub(crate) struct KadSourceLookup {
    pub(crate) sources: Vec<Ed2kFoundSource>,
    pub(crate) sent: usize,
    unconfirmed: bool,
}

impl KadSourceLookup {
    pub(crate) fn confirmed_unsent(&self) -> bool {
        self.sent == 0 && !self.unconfirmed
    }

    fn record_dispatch(&mut self, count: Option<usize>) {
        match count {
            Some(count) => self.sent = self.sent.saturating_add(count),
            None => self.unconfirmed = true,
        }
    }
}

async fn collect_source_walk<F: Future<Output = bool>>(
    stream: &mut (impl tokio_stream::Stream<Item = SourceResult> + Unpin),
    mut dispatch: tokio::sync::oneshot::Receiver<emulebb_kad_dht::traversal::Phase2DispatchStats>,
    sources: &mut Vec<Ed2kFoundSource>,
    deadline: tokio::time::Instant,
    cancel: &CancellationToken,
    admit: &mut impl FnMut(Ed2kFoundSource) -> F,
) -> Option<usize> {
    let mut sent = None;
    let mut until = deadline;
    let quiet = Duration::from_millis(ED2K_DOWNLOAD_KAD_SOURCE_QUIET_DELAY_MS);
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => break,
            () = tokio::time::sleep_until(until) => break,
            finished = &mut dispatch, if sent.is_none() => {
                let Ok(finished) = finished else { break };
                sent = Some(finished.sent);
                if finished.sent == 0 {
                    break;
                }
                // The final scheduled peer gets its own reply window, even
                // when an earlier peer answered before the next jump-start.
                if !sources.is_empty() {
                    until = deadline.min(tokio::time::Instant::now() + quiet);
                }
            }
            result = stream.next() => {
                let Some(result) = result else {break};
                let added = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    () = tokio::time::sleep_until(until) => break,
                    added = admit_kad_download_source(sources, result, admit) => added,
                };
                if !added {continue;}
                if sources.len() >= ED2K_DOWNLOAD_KAD_SOURCE_CAP {
                    break;
                }
                if sent.is_some() {
                    until = deadline.min(tokio::time::Instant::now() + quiet);
                }
            }
        }
    }
    sent
}

async fn settle_source_dispatch(
    walked: Option<usize>,
    completion: impl Future<Output = Option<emulebb_kad_dht::KadSearchCompletion>>,
) -> Option<usize> {
    let completed = tokio::time::timeout(Duration::from_millis(250), completion)
        .await
        .ok()
        .flatten()
        .map(|receipt| receipt.phase2_sent_count);
    // Both receipts describe the same attempt. Never count a send twice.
    completed.max(walked)
}

pub(crate) async fn collect_kad_ed2k_sources<F: Future<Output = bool>>(
    dht: &DhtNode,
    file_hash: Ed2kHash,
    file_size: u64,
    timeout: Duration,
    cancel: &CancellationToken,
    mut admit: impl FnMut(Ed2kFoundSource) -> F,
) -> KadSourceLookup {
    let deadline = tokio::time::Instant::now() + timeout;
    let retry_delay = Duration::from_millis(ED2K_DOWNLOAD_KAD_SOURCE_RETRY_DELAY_MS);
    let mut lookup = KadSourceLookup::default();
    let mut admitted = 0usize;
    while dht.is_running() && !cancel.is_cancelled() && tokio::time::Instant::now() < deadline {
        let attempt = cancel.child_token();
        let _cancel_on_drop = attempt.clone().drop_guard();
        let Ok(start) = tokio::time::timeout_at(
            deadline,
            dht.search_sources_with_cancel(file_hash, file_size, attempt.clone()),
        )
        .await
        else {
            break;
        };
        match start {
            Ok(mut stream) => {
                if admitted == 0 {
                    crate::diag_kad_event::lookup_started(
                        None,
                        crate::diag_kad_event::KAD_SEARCH_KIND_FILE,
                        None,
                    );
                }
                admitted += 1;
                let dispatch = stream
                    .take_source_dispatch()
                    .expect("new source walk has a dispatch receipt");
                let walked = collect_source_walk(
                    &mut stream,
                    dispatch,
                    &mut lookup.sources,
                    deadline,
                    &attempt,
                    &mut admit,
                )
                .await;
                attempt.cancel();
                // The terminal receipt covers cancellation between sends,
                // no eligible contacts, and phase-one-only work. A lost
                // receipt must neither block shutdown nor authorize a retry.
                lookup.record_dispatch(settle_source_dispatch(walked, stream.completion()).await);
                if lookup.unconfirmed || !lookup.sources.is_empty() {
                    break;
                }
            }
            Err(error) => {
                crate::diag_kad_event::lookup_not_dispatched(
                    None,
                    crate::diag_kad_event::KAD_SEARCH_KIND_FILE,
                    error.reason(),
                );
                if matches!(
                    error,
                    emulebb_kad_dht::KadSearchStartError::NoRoutingContacts
                        | emulebb_kad_dht::KadSearchStartError::SearchSemaphoreClosed
                        | emulebb_kad_dht::KadSearchStartError::Cancelled
                ) {
                    break;
                }
            }
        }
        if tokio::time::Instant::now() + retry_delay >= deadline {
            break;
        }
        tokio::select! {
            () = cancel.cancelled() => break,
            () = tokio::time::sleep(retry_delay) => {}
        }
    }
    if admitted > 0 {
        crate::diag_kad_event::lookup_complete(
            None,
            crate::diag_kad_event::KAD_SEARCH_KIND_FILE,
            lookup.sources.len() as u32,
        );
    }
    tracing::debug!(%file_hash, admitted, sent=lookup.sent, unconfirmed=lookup.unconfirmed,
        source_count=lookup.sources.len(), "ED2K Kad source lookup settled");
    lookup
}

/// Identity used to recognize and drop our own client from a learned source set
/// (eMule `CDownloadQueue::CheckAndAddSource`: a source whose user-hash equals
/// ours, or whose IP/client-id + port equals ours, is never added as a source).
#[derive(Debug, Clone)]
pub(crate) struct OwnSourceIdentity {
    /// Our advertised user hash.
    pub(crate) user_hash: [u8; 16],
    /// Our advertised public endpoints `(ip, tcp_port)` that a peer could report
    /// us as. Both the externally-advertised endpoint and the local bind endpoint
    /// are checked so a self-source is dropped regardless of which one a server or
    /// Kad reflected back.
    pub(crate) endpoints: Vec<(Ipv4Addr, u16)>,
}

impl OwnSourceIdentity {
    /// `true` when `source` is us (same user-hash, or same `(ip, tcp_port)`),
    /// mirroring eMule's self-source rejection in `CheckAndAddSource`.
    pub(crate) fn matches(&self, source: &Ed2kFoundSource) -> bool {
        self.matches_endpoint(source.ip, source.tcp_port, source.user_hash.as_ref())
    }

    pub(crate) fn matches_endpoint(
        &self,
        ip: Ipv4Addr,
        port: u16,
        user_hash: Option<&[u8; 16]>,
    ) -> bool {
        user_hash == Some(&self.user_hash) || (port != 0 && self.endpoints.contains(&(ip, port)))
    }
}

/// Drop sources that are our own client (self-source) — eMule never adds a source
/// whose user-hash or `(ip, port)` is ours. A user-hash-less source whose port is
/// zero is left untouched here (it is not a meaningful endpoint match).
pub(crate) fn drop_self_sources(
    sources: &mut Vec<Ed2kFoundSource>,
    identity: &OwnSourceIdentity,
) -> usize {
    let before = sources.len();
    sources.retain(|source| !identity.matches(source));
    before - sources.len()
}

pub(crate) fn merge_download_sources(
    target: &mut Vec<Ed2kFoundSource>,
    incoming: Vec<Ed2kFoundSource>,
) {
    // Keep peer identity separate from acquisition. A known LowID peer can
    // supply two independent Kad routes, each with its own complete offer.
    let route_key = |source: &Ed2kFoundSource| {
        let key = source_key(source);
        let direct = matches!(key, Ed2kFoundSourceKey::HashedLowId { .. })
            && source.is_direct_callback_source();
        (key, direct)
    };
    let mut seen = target
        .iter()
        .enumerate()
        .map(|(index, source)| (route_key(source), index))
        .collect::<HashMap<_, _>>();
    for source in incoming {
        let index = *seen.entry(route_key(&source)).or_insert(target.len());
        if index == target.len() {
            target.push(source);
        } else {
            target[index].merge_discovery_metadata_from(&source);
        }
    }
}

#[cfg(test)]
mod tests;
