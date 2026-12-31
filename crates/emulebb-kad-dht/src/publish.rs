//! Kad publish flows built on top of the generic lookup traversal.
//!
//! Each helper in this module first resolves the closest contacts to the target
//! and then fans the publish packet out concurrently. The returned stats are
//! intentionally contact-oriented because acceptance on the live Kad network is
//! a per-contact outcome rather than a single transaction-wide success bit.

use crate::error::DhtError;
use crate::traversal::{
    LookupPacing, MoreResultsMode, TraversalConfig, TraversalContact, TraversalKind, run_traversal,
};
use emulebb_kad_net::{NetError, RpcManager, RpcWorkClass};
use emulebb_kad_proto::constants::{
    KAD_VERSION_AICH_KEYWORD_PUBLISH, KADEMLIA_VERSION2_47A, KADEMLIA_VERSION4_47C,
    SEARCHTOLERANCE, STORE_KEYWORD_TIMEOUT_SECS, STORE_NOTES_TIMEOUT_SECS,
    STORE_SOURCE_TIMEOUT_SECS, STORE_STOP_GRACE_SECS,
};
use emulebb_kad_proto::{
    Ed2kHash, KadPacket, NodeId, Tag, TagName,
    constants::K,
    opcode,
    packet::{PublishEntry, PublishKeyReq, PublishNotesReq, PublishSourceReq},
    tag_name,
};
use std::net::IpAddr;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

mod buddy;
mod guard;

pub use buddy::BuddySourceIndexes;
pub use guard::KeywordPublishGuard;
pub(crate) use guard::while_current;

/// A single-file store can lose its share or callback route while waiting
/// for a lookup or send budget. Check again at each actual UDP dispatch.
#[derive(Clone)]
pub struct SourcePublishGuard {
    check: std::sync::Arc<dyn Fn() -> bool + Send + Sync>,
    buddy: Option<buddy::BuddyRoute>,
}

impl SourcePublishGuard {
    #[must_use]
    pub fn new(check: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        Self {
            check: std::sync::Arc::new(check),
            buddy: None,
        }
    }

    /// Carry recent STORE destinations only for a verified Buddy route.
    #[must_use]
    pub fn with_buddy_indexes(
        mut self,
        indexes: &BuddySourceIndexes,
        relay: std::net::SocketAddrV4,
    ) -> Self {
        self.buddy = Some(buddy::BuddyRoute::new(indexes, relay));
        self
    }

    #[must_use]
    pub fn is_current(&self) -> bool {
        (self.check)()
    }
}

impl std::fmt::Debug for SourcePublishGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SourcePublishGuard")
    }
}

const PUBLISH_KEYWORD_LOOKUP_TIMEOUT: Duration =
    Duration::from_secs(STORE_KEYWORD_TIMEOUT_SECS - STORE_STOP_GRACE_SECS);
const PUBLISH_SOURCE_LOOKUP_TIMEOUT: Duration =
    Duration::from_secs(STORE_SOURCE_TIMEOUT_SECS - STORE_STOP_GRACE_SECS);
const PUBLISH_NOTES_LOOKUP_TIMEOUT: Duration =
    Duration::from_secs(STORE_NOTES_TIMEOUT_SECS - STORE_STOP_GRACE_SECS);
const QUERY_TIMEOUT: Duration = Duration::from_secs(10);
const PUBLISH_RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum file entries per `KADEMLIA2_PUBLISH_KEY_REQ` packet.
///
/// Oracle `CSearch::StorePacket` STOREKEYWORD (Search.cpp:769-807) packs at
/// most 50 files per packet (`iPacketCount < 50`) and loops, re-emitting the
/// target + count header for every chunk, so a >50-entry keyword store leaves
/// as a back-to-back packet train to the same contact (up to 3 packets for the
/// 150-file per-contact cap).
const KEYWORD_PUBLISH_MAX_ENTRIES_PER_PACKET: usize = 50;

/// Summarizes the outcome of a Kad publish fanout over the closest contacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PublishAttemptStats {
    /// Number returned by the fresh traversal, before tolerance checks.
    pub closest_contacts_considered: u32,
    /// STORE destinations, including any previous Buddy index being refreshed.
    pub attempted_contacts: u32,
    pub acked_contacts: u32,
    /// Contacts that acknowledged every request in one keyword batch.
    pub fully_acked_keyword_contacts: u32,
    pub timed_out_contacts: u32,
    /// Sum of the `KADEMLIA2_PUBLISH_RES` load bytes received (oracle
    /// `CSearch::m_uTotalLoad`). Not every ack carries a load response.
    pub total_load: u32,
    /// Number of acks that carried a load byte (oracle
    /// `CSearch::m_uTotalLoadResponses`).
    pub load_responses: u32,
}

impl PublishAttemptStats {
    #[must_use]
    pub fn failed_contacts(self) -> u32 {
        self.attempted_contacts.saturating_sub(self.acked_contacts)
    }

    /// Average index load reported by the answering nodes (oracle
    /// `CSearch::GetNodeLoad`): 0 when no node returned a load byte.
    #[must_use]
    pub fn node_load(self) -> u32 {
        self.total_load
            .checked_div(self.load_responses)
            .unwrap_or(0)
    }
}

/// Captures one in-flight publish RPC so the caller can log and aggregate the
/// result after the concurrent fanout completes.
#[derive(Debug, Clone)]
struct PublishAttempt {
    rank: u32,
    total: u32,
    contact: TraversalContact,
}

/// Full keyword publish payload and scheduler settings.
#[derive(Debug, Clone)]
pub struct KeywordPublishRequest {
    pub keyword_hash: NodeId,
    pub entries: Vec<KeywordPublishEntry>,
    pub publish_contact_fanout: usize,
    pub work_class: RpcWorkClass,
}

/// One file entry inside a stock Kad keyword publish request.
#[derive(Debug, Clone)]
pub struct KeywordPublishEntry {
    pub file_hash: Ed2kHash,
    pub tags: Vec<Tag>,
    pub aich_hash: Option<[u8; 20]>,
}

/// Send the publish RPC to all selected contacts concurrently so the live wire
/// shape stays bursty while the caller can widen contact coverage for harvest.
async fn execute_publish_fanout_for_contacts(
    rpc: &RpcManager,
    contacts: &[TraversalContact],
    work_class: RpcWorkClass,
    guard: Option<SourcePublishGuard>,
    mut build_packet: impl FnMut(&TraversalContact) -> KadPacket,
) -> Vec<(PublishAttempt, Result<KadPacket, emulebb_kad_net::NetError>)> {
    let mut join_set = JoinSet::new();
    let total = contacts.len() as u32;

    for (index, contact) in contacts.iter().cloned().enumerate() {
        let rpc = rpc.clone();
        let guard = guard.clone();
        let packet = build_packet(&contact);
        let attempt = PublishAttempt {
            rank: index as u32 + 1,
            total,
            contact,
        };
        join_set.spawn(async move {
            let expected_opcode = publish_response_opcode(&packet);
            let result = rpc
                .request_with_class_and_metadata_when(
                    attempt.contact.addr,
                    &packet,
                    expected_opcode,
                    PUBLISH_RESPONSE_TIMEOUT,
                    work_class,
                    &|| guard.as_ref().is_none_or(SourcePublishGuard::is_current),
                )
                .await;
            // The rest of this fanout may be cancelled by a Buddy change.
            // Only the destination survives. Success belongs to this attempt.
            if let (Some(guard), Ok(reply)) = (&guard, &result)
                && let Some(relay) = &guard.buddy
                && guard.is_current()
            {
                relay.remember(&attempt.contact, &packet, reply.from, &reply.packet);
            }
            (
                attempt,
                acknowledge_publish_response(&rpc, work_class, result).await,
            )
        });
    }

    let mut results = Vec::with_capacity(contacts.len());
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(result) => results.push(result),
            Err(error) => {
                tracing::warn!("publish request task failed to join: {error}");
            }
        }
    }

    results
}

type KeywordReplies = Vec<(PublishAttempt, Vec<Result<KadPacket, NetError>>)>;

/// Keyword fanout: every contact receives its whole ≤50-entry packet train.
///
/// The requests for one contact are spawned in chunk order before moving to
/// the next contact, so the wire keeps the oracle's back-to-back chunk train
/// (Search.cpp:769-807 sends all chunks within one `StorePacket` call without
/// waiting for responses in between). Results are regrouped per contact; a
/// chunk whose task failed to join is dropped from that contact's result list.
async fn execute_keyword_publish_fanout(
    rpc: &RpcManager,
    contacts: &[TraversalContact],
    work_class: RpcWorkClass,
    target: NodeId,
    entries: &[KeywordPublishEntry],
    guard: Option<KeywordPublishGuard>,
) -> Result<(u32, KeywordReplies), DhtError> {
    let mut join_set = JoinSet::new();
    let mut per_contact = Vec::with_capacity(contacts.len());
    let count = keyword_publish_chunk_count(entries.len()) as usize;
    for (contact_index, contact) in contacts.iter().enumerate() {
        // A partial local refusal would leave part of the group unpublished
        // while charging every file its full refresh interval.
        let slots = match rpc.reserve_keyword_group(contact.addr, target, work_class, count) {
            Ok(slots) => slots,
            Err(NetError::RateLimited) => {
                per_contact.push(
                    std::iter::repeat_with(|| Some(Err(NetError::RateLimited)))
                        .take(count)
                        .collect::<Vec<_>>(),
                );
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        per_contact.push(std::iter::repeat_with(|| None).take(count).collect());
        let packets = build_keyword_publish_packets(target, entries, contact.version);
        for (chunk_index, (packet, slot)) in packets.into_iter().zip(slots).enumerate() {
            let rpc = rpc.clone();
            let guard = guard.clone();
            join_set.spawn(async move {
                let result =
                    guard::keyword_chunk(&rpc, slot, packet, work_class, guard.as_ref()).await;
                (contact_index, chunk_index, result)
            });
        }
    }
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((contact_index, chunk_index, result)) => {
                per_contact[contact_index][chunk_index] = Some(result);
            }
            Err(error) => {
                tracing::warn!("publish request task failed to join: {error}");
            }
        }
    }

    // Keep the original chunk positions until all sends settle. A chunk
    // containing only withdrawn entries no longer needs an acknowledgement.
    // Missing join results for live chunks must still count against completion.
    let needed = entries
        .chunks(KEYWORD_PUBLISH_MAX_ENTRIES_PER_PACKET)
        .map(|chunk| {
            guard
                .as_ref()
                .is_none_or(|guard| chunk.iter().any(|entry| guard.is_current(entry.file_hash)))
        })
        .collect::<Vec<_>>();
    let chunk_count = needed.iter().filter(|&&keep| keep).count() as u32;
    if chunk_count == 0 {
        return Err(DhtError::SearchBusy);
    }
    let total = contacts.len() as u32;
    let replies = contacts
        .iter()
        .zip(per_contact)
        .enumerate()
        .map(|(index, (contact, chunk_results))| {
            (
                PublishAttempt {
                    rank: index as u32 + 1,
                    total,
                    contact: contact.clone(),
                },
                chunk_results
                    .into_iter()
                    .zip(&needed)
                    .filter_map(|(result, &keep)| if keep { result } else { None })
                    .collect(),
            )
        })
        .collect();
    Ok((chunk_count, replies))
}

fn publish_response_opcode(packet: &KadPacket) -> u8 {
    if matches!(packet, KadPacket::LegacyPublishSourceReq(_)) {
        opcode::PUBLISH_RES_LEGACY
    } else {
        opcode::PUBLISH_RES
    }
}

fn publish_response_requests_ack(packet: &KadPacket) -> bool {
    matches!(
        packet,
        KadPacket::PublishRes(response)
            if response.options.is_some_and(|options| options & 0x01 != 0)
    )
}

async fn acknowledge_publish_response(
    rpc: &RpcManager,
    work_class: RpcWorkClass,
    result: Result<emulebb_kad_net::ReceivedKadPacket, emulebb_kad_net::NetError>,
) -> Result<KadPacket, emulebb_kad_net::NetError> {
    let response = result?;
    let addr = response.from;
    // WHY: a cached key for the requested endpoint does not make a plaintext
    // reply keyed, and the response may have arrived from a different port.
    if publish_response_requests_ack(&response.packet)
        && let Err(error) = rpc.send_publish_response_ack(&response, work_class).await
    {
        tracing::debug!("failed to send Kad publish response ACK to {addr}: {error}");
    }
    Ok(response.packet)
}

#[expect(
    clippy::too_many_arguments,
    reason = "flat protocol or runtime boundary"
)]
async fn resolve_publish_contacts(
    rpc: &RpcManager,
    routing_table: &tokio::sync::Mutex<emulebb_kad_routing::RoutingTable>,
    target: NodeId,
    publish_contact_fanout: usize,
    lookup_timeout: Duration,
    work_class: RpcWorkClass,
    ip_filter: Option<crate::traversal::KadIpFilter>,
    res_contact_sink: Option<crate::traversal::KadResContactSink>,
) -> Result<(Vec<TraversalContact>, PublishAttemptStats), DhtError> {
    let initial = {
        let table = routing_table.lock().await;
        crate::traversal::routing_seeds(
            &table,
            &target,
            publish_contact_fanout.max(crate::traversal::SEARCH_SEEDS),
        )
    };
    let traversal = run_traversal(
        rpc,
        initial,
        TraversalConfig {
            target,
            search_kind: TraversalKind::Store,
            timeout: lookup_timeout,
            response_grace: Duration::ZERO,
            query_timeout: QUERY_TIMEOUT,
            phase2_fanout: publish_contact_fanout.max(K),
            more_results: MoreResultsMode::RecoveryOnly,
            cancel: CancellationToken::new(),
            result_tx: None,
            work_class,
            ip_filter,
            res_contact_sink,
        },
    )
    .await;

    if traversal.closest.is_empty() {
        return Err(match traversal.lookup_pacing {
            LookupPacing::AllRefused => NetError::RateLimited.into(),
            LookupPacing::RefusedAndTimedOut => DhtError::PublishLookupPartiallyPaced,
            LookupPacing::Inconclusive => DhtError::PublishNoClosestContacts,
        });
    }
    let closest_contacts_considered = traversal.closest.len() as u32;

    let publish_contacts =
        select_publish_contacts(target, &traversal.closest, publish_contact_fanout);
    if publish_contacts.is_empty() {
        return Err(DhtError::PublishNoAcceptedContacts {
            closest_contacts_considered,
        });
    }
    for contact in &publish_contacts {
        register_publish_contact(rpc, contact);
    }
    let attempted_contacts = publish_contacts.len() as u32;

    Ok((
        publish_contacts,
        PublishAttemptStats {
            closest_contacts_considered,
            attempted_contacts,
            ..PublishAttemptStats::default()
        },
    ))
}

fn record_publish_result(
    stats: &mut PublishAttemptStats,
    family: &str,
    failure_label: &str,
    count_unexpected_as_ack: bool,
    attempt: PublishAttempt,
    result: Result<KadPacket, emulebb_kad_net::NetError>,
) {
    match result {
        Ok(packet) => {
            record_publish_success(stats, family, count_unexpected_as_ack, attempt, packet)
        }
        Err(error) => record_publish_failure(stats, family, failure_label, attempt, error),
    }
}

fn record_publish_success(
    stats: &mut PublishAttemptStats,
    family: &str,
    count_unexpected_as_ack: bool,
    attempt: PublishAttempt,
    packet: KadPacket,
) {
    match packet {
        KadPacket::PublishRes(response) => {
            stats.acked_contacts += 1;
            stats.total_load += u32::from(response.load);
            stats.load_responses += 1;
            log_publish_response_ack(family, &attempt, response.target, response.load);
        }
        KadPacket::LegacyPublishRes(response) => {
            stats.acked_contacts += 1;
            if let Some(load) = response.load {
                stats.total_load += u32::from(load);
                stats.load_responses += 1;
            }
            log_publish_response_ack(
                family,
                &attempt,
                response.target,
                response.load.unwrap_or_default(),
            );
        }
        other => {
            if count_unexpected_as_ack {
                stats.acked_contacts += 1;
            }
            log_publish_opcode_ack(family, &attempt, other.opcode());
        }
    }
}

fn record_publish_failure(
    stats: &mut PublishAttemptStats,
    family: &str,
    failure_label: &str,
    attempt: PublishAttempt,
    error: emulebb_kad_net::NetError,
) {
    if matches!(error, emulebb_kad_net::NetError::Timeout { .. }) {
        stats.timed_out_contacts += 1;
    }
    log_publish_failure(family, failure_label, &attempt, &error);
}

fn log_publish_failure(
    family: &str,
    failure_label: &str,
    attempt: &PublishAttempt,
    error: &emulebb_kad_net::NetError,
) {
    tracing::debug!(
        "kad publish contact family={} step={} rank={}/{} contact_addr={} contact_id={} error={}",
        family,
        publish_failure_step(error),
        attempt.rank,
        attempt.total,
        attempt.contact.addr,
        attempt.contact.id,
        error,
    );
    tracing::debug!(
        "{} ack failed from {}: {}",
        failure_label,
        attempt.contact.addr,
        error
    );
}

/// Number of `KADEMLIA2_PUBLISH_KEY_REQ` packets one keyword store emits per
/// contact (oracle chunk loop, Search.cpp:769-776).
fn keyword_publish_chunk_count(entry_count: usize) -> u32 {
    entry_count
        .div_ceil(KEYWORD_PUBLISH_MAX_ENTRIES_PER_PACKET)
        .max(1) as u32
}

// A lookup ran, but if every STORE was refused locally there was no
// publication. Preserve RateLimited so the scheduler can wait for the
// destination window. A missing result leaves dispatch uncertain.
fn check_store_admission<'a>(
    expected: usize,
    replies: impl Iterator<Item = &'a Result<KadPacket, NetError>>,
) -> Result<(), DhtError> {
    let mut deferred = 0;
    for reply in replies {
        if !matches!(reply, Err(NetError::RateLimited)) {
            return Ok(());
        }
        deferred += 1;
    }
    if deferred != 0 && deferred == expected {
        return Err(NetError::RateLimited.into());
    }
    Ok(())
}

/// Fold per-chunk publish results into contact-oriented keyword stats.
///
/// The oracle counts every `KADEMLIA2_PUBLISH_RES` individually
/// (SearchManager.cpp:422-445 `ProcessPublishResult`: `++m_uAnswers` per RES
/// and `UpdateNodeLoad` per load-carrying RES), then normalizes the raw answer
/// count by the packets-per-contact chunk count when reporting answers
/// (Search.cpp:1570-1576 `GetAnswers`). Mirror both sides: the load average
/// keeps one sample per RES, while `acked_contacts` floor-divides the raw acks
/// by the chunk count so a multi-packet train still moves the
/// answers-toward-total by at most one per contact.
fn record_keyword_publish_results(
    stats: &mut PublishAttemptStats,
    chunk_count: u32,
    results: Vec<(
        PublishAttempt,
        Vec<Result<KadPacket, emulebb_kad_net::NetError>>,
    )>,
) -> Result<(), DhtError> {
    check_store_admission(
        (stats.attempted_contacts as usize).saturating_mul(chunk_count as usize),
        results.iter().flat_map(|(_, chunks)| chunks),
    )?;
    let mut raw_acks = 0u32;
    for (attempt, chunk_results) in results {
        let chunk_total = chunk_results.len() as u32;
        let mut chunk_timeouts = 0u32;
        let mut valid_acks = 0u32;
        for result in chunk_results {
            match result {
                Ok(KadPacket::PublishRes(response)) => {
                    valid_acks += 1;
                    raw_acks += 1;
                    stats.total_load += u32::from(response.load);
                    stats.load_responses += 1;
                    log_publish_response_ack("keyword", &attempt, response.target, response.load);
                }
                Ok(KadPacket::LegacyPublishRes(response)) => {
                    valid_acks += 1;
                    raw_acks += 1;
                    if let Some(load) = response.load {
                        stats.total_load += u32::from(load);
                        stats.load_responses += 1;
                    }
                    log_publish_response_ack(
                        "keyword",
                        &attempt,
                        response.target,
                        response.load.unwrap_or_default(),
                    );
                }
                // Keyword publish keeps counting unexpected response opcodes as
                // acks (same policy as the non-chunked path).
                Ok(other) => {
                    raw_acks += 1;
                    log_publish_opcode_ack("keyword", &attempt, other.opcode());
                }
                Err(error) => {
                    if matches!(error, emulebb_kad_net::NetError::Timeout { .. }) {
                        chunk_timeouts += 1;
                    }
                    log_publish_failure("keyword", "publish_keyword", &attempt, &error);
                }
            }
        }
        // `timed_out_contacts` stays contact-oriented: only a contact whose
        // whole chunk train expired counts as timed out.
        if chunk_total > 0 && chunk_timeouts == chunk_total {
            stats.timed_out_contacts += 1;
        }
        // A missing task result or a response from another contact cannot
        // establish completion for this batch.
        if chunk_count > 0 && valid_acks == chunk_count {
            stats.fully_acked_keyword_contacts += 1;
        }
    }
    stats.acked_contacts = raw_acks / chunk_count.max(1);
    Ok(())
}

fn log_publish_response_ack(
    family: &str,
    attempt: &PublishAttempt,
    response_target: NodeId,
    response_load: u8,
) {
    tracing::debug!(
        "kad publish contact family={} step=ack rank={}/{} contact_addr={} contact_id={} response_target={} response_load={}",
        family,
        attempt.rank,
        attempt.total,
        attempt.contact.addr,
        attempt.contact.id,
        response_target,
        response_load,
    );
}

fn log_publish_opcode_ack(family: &str, attempt: &PublishAttempt, opcode: u8) {
    tracing::debug!(
        "kad publish contact family={} step=ack rank={}/{} contact_addr={} contact_id={} response_opcode=0x{:02X}",
        family,
        attempt.rank,
        attempt.total,
        attempt.contact.addr,
        attempt.contact.id,
        opcode,
    );
}

fn publish_failure_step(error: &emulebb_kad_net::NetError) -> &'static str {
    if matches!(error, emulebb_kad_net::NetError::Timeout { .. }) {
        "timeout"
    } else {
        "fail"
    }
}

fn record_publish_results(
    stats: &mut PublishAttemptStats,
    family: &str,
    failure_label: &str,
    count_unexpected_as_ack: bool,
    results: Vec<(PublishAttempt, Result<KadPacket, NetError>)>,
) -> Result<(), DhtError> {
    check_store_admission(
        stats.attempted_contacts as usize,
        results.iter().map(|(_, result)| result),
    )?;
    for (attempt, result) in results {
        record_publish_result(
            stats,
            family,
            failure_label,
            count_unexpected_as_ack,
            attempt,
            result,
        );
    }
    Ok(())
}

/// Select the traversal contacts that should receive this publish round.
///
/// A zero configuration value falls back to one contact so a misconfigured
/// runtime still emits publishes instead of silently disabling them.
///
/// Publish receivers apply a much stricter target-distance gate than Kad
/// search phase 2. We therefore filter the traversal output here so the Rust
/// client only spends publish budget on contacts that the eMule harness would
/// accept.
fn select_publish_contacts(
    target: NodeId,
    contacts: &[TraversalContact],
    publish_contact_fanout: usize,
) -> Vec<TraversalContact> {
    contacts
        .iter()
        .filter(|contact| publish_target_is_within_tolerance(target, contact))
        .take(publish_contact_fanout.max(1))
        .cloned()
        .collect()
}

/// Return whether this contact would accept a Kad publish for `target`.
///
/// The stock eMule publish handlers reject requests whose XOR distance first
/// 32-bit chunk exceeds `SEARCHTOLERANCE`, but they bypass that gate for LAN
/// peers. Our local loopback parity clusters now deliberately run in that LAN
/// mode, so publish fanout has to mirror the same exemption instead of
/// suppressing loopback contacts before the packet is sent.
fn publish_target_is_within_tolerance(target: NodeId, contact: &TraversalContact) -> bool {
    match contact.addr.ip() {
        IpAddr::V4(ip) if ip.is_private() || ip.is_loopback() || ip.is_link_local() => true,
        IpAddr::V4(_) => publish_distance_high32(target.distance(&contact.id)) <= SEARCHTOLERANCE,
        IpAddr::V6(_) => false,
    }
}

fn publish_distance_high32(distance: NodeId) -> u32 {
    u32::from_le_bytes([distance.0[0], distance.0[1], distance.0[2], distance.0[3]])
}

/// Publish a keyword→file mapping.
/// Returns the number of nodes that acknowledged.
pub async fn publish_keyword(
    rpc: &RpcManager,
    routing_table: &tokio::sync::Mutex<emulebb_kad_routing::RoutingTable>,
    request: KeywordPublishRequest,
    ip_filter: Option<crate::traversal::KadIpFilter>,
    res_contact_sink: Option<crate::traversal::KadResContactSink>,
) -> Result<PublishAttemptStats, DhtError> {
    publish_keyword_when(
        rpc,
        routing_table,
        request,
        ip_filter,
        res_contact_sink,
        None,
    )
    .await
}

pub(crate) async fn publish_keyword_when(
    rpc: &RpcManager,
    routing_table: &tokio::sync::Mutex<emulebb_kad_routing::RoutingTable>,
    request: KeywordPublishRequest,
    ip_filter: Option<crate::traversal::KadIpFilter>,
    res_contact_sink: Option<crate::traversal::KadResContactSink>,
    guard: Option<KeywordPublishGuard>,
) -> Result<PublishAttemptStats, DhtError> {
    let KeywordPublishRequest {
        keyword_hash,
        mut entries,
        publish_contact_fanout,
        work_class,
    } = request;
    if entries.is_empty() {
        return Err(DhtError::PublishFailed);
    }
    let target = keyword_hash;
    let (publish_contacts, mut stats) = resolve_publish_contacts(
        rpc,
        routing_table,
        target,
        publish_contact_fanout,
        PUBLISH_KEYWORD_LOOKUP_TIMEOUT,
        work_class,
        ip_filter,
        res_contact_sink,
    )
    .await?;
    if let Some(guard) = &guard {
        entries.retain(|entry| guard.is_current(entry.file_hash));
        if entries.is_empty() {
            return Err(DhtError::SearchBusy);
        }
    }
    let chunk_count = keyword_publish_chunk_count(entries.len());
    for (index, contact) in publish_contacts.iter().enumerate() {
        tracing::debug!(
            "kad publish contact family=keyword step=send rank={}/{} contact_addr={} contact_id={} contact_version={} target={} entry_count={} packet_count={} first_file_hash={}",
            index + 1,
            stats.attempted_contacts,
            contact.addr,
            contact.id,
            contact.version,
            target,
            entries.len(),
            chunk_count,
            entries[0].file_hash,
        );
    }
    let (chunk_count, results) =
        execute_keyword_publish_fanout(rpc, &publish_contacts, work_class, target, &entries, guard)
            .await?;
    record_keyword_publish_results(&mut stats, chunk_count, results)?;

    Ok(stats)
}

/// Build the oracle-style keyword publish packet train for one target contact.
///
/// Oracle `CSearch::StorePacket` STOREKEYWORD (Search.cpp:769-807) flushes a
/// `KADEMLIA2_PUBLISH_KEY_REQ` every 50 files and starts the next packet with a
/// fresh target + count header, so up to 3 packets cover the 150-file
/// per-contact cap. Each chunk re-runs the per-entry tag build, so the AICH
/// v9+ gating stays per contact and per entry.
fn build_keyword_publish_packets(
    target: NodeId,
    entries: &[KeywordPublishEntry],
    contact_version: u8,
) -> Vec<KadPacket> {
    entries
        .chunks(KEYWORD_PUBLISH_MAX_ENTRIES_PER_PACKET)
        .map(|chunk| build_keyword_publish_packet(target, chunk, contact_version))
        .collect()
}

/// Build the oracle-style keyword publish body for a specific target contact.
///
/// eMule appends the keyword-publish AICH tag only for Kad v9+ peers, so the
/// fanout cannot reuse a single keyword packet body across the whole contact set.
fn build_keyword_publish_packet(
    target: NodeId,
    entries: &[KeywordPublishEntry],
    contact_version: u8,
) -> KadPacket {
    KadPacket::PublishKeyReq(PublishKeyReq {
        target,
        entries: entries
            .iter()
            .map(|entry| {
                let mut tags = entry.tags.clone();
                if contact_version >= KAD_VERSION_AICH_KEYWORD_PUBLISH
                    && let Some(aich_hash) = entry.aich_hash
                {
                    tags.push(Tag::kad_aich_hash_pub(aich_hash));
                }
                PublishEntry {
                    hash: entry.file_hash,
                    tags,
                }
            })
            .collect(),
    })
}

/// Publish source availability for a file.
#[expect(
    clippy::too_many_arguments,
    reason = "flat protocol or runtime boundary"
)]
pub async fn publish_source(
    rpc: &RpcManager,
    routing_table: &tokio::sync::Mutex<emulebb_kad_routing::RoutingTable>,
    publisher_id: NodeId,
    file_hash: Ed2kHash,
    tags: Vec<Tag>,
    publish_contact_fanout: usize,
    work_class: RpcWorkClass,
    ip_filter: Option<crate::traversal::KadIpFilter>,
    res_contact_sink: Option<crate::traversal::KadResContactSink>,
    guard: Option<SourcePublishGuard>,
) -> Result<PublishAttemptStats, DhtError> {
    let target = NodeId::from_be_bytes(file_hash.0);
    let (mut publish_contacts, mut stats) = resolve_publish_contacts(
        rpc,
        routing_table,
        target,
        publish_contact_fanout,
        PUBLISH_SOURCE_LOOKUP_TIMEOUT,
        work_class,
        ip_filter.clone(),
        res_contact_sink,
    )
    .await?;
    if guard.as_ref().is_some_and(|guard| !guard.is_current()) {
        return Err(DhtError::SearchBusy);
    }

    // A paced lookup can omit the index that still advertises the retired
    // relay. Fill one vacant slot without displacing any fresh contact.
    if publish_contacts.len() < publish_contact_fanout.max(1)
        && let Some(relay) = guard.as_ref().and_then(|g| g.buddy.as_ref())
        && let Some(contact) = relay
            .previous_index(
                target,
                publisher_id,
                &publish_contacts,
                routing_table,
                ip_filter.as_ref(),
            )
            .await
    {
        tracing::debug!(
            fresh = publish_contacts.len(),
            "refreshing one recent Kad index after a Buddy endpoint change"
        );
        register_publish_contact(rpc, &contact);
        publish_contacts.push(contact);
        stats.attempted_contacts += 1;
    }

    for (index, contact) in publish_contacts.iter().enumerate() {
        tracing::debug!(
            "kad publish contact family=source step=send rank={}/{} contact_addr={} contact_id={} contact_version={} target={} file_hash={} publisher_id={}",
            index + 1,
            stats.attempted_contacts,
            contact.addr,
            contact.id,
            contact.version,
            target,
            file_hash,
            publisher_id,
        );
    }
    let results =
        execute_publish_fanout_for_contacts(rpc, &publish_contacts, work_class, guard, |contact| {
            build_source_publish_packet(target, publisher_id, &tags, contact.version)
        })
        .await;
    if results
        .iter()
        .any(|(_, result)| matches!(result, Err(emulebb_kad_net::NetError::RequestCancelled)))
    {
        // The budget wait outlived the selected route. Let the caller retry
        // against a live endpoint instead of recording a failed store.
        return Err(DhtError::SearchBusy);
    }
    record_publish_results(&mut stats, "source", "publish_source", true, results)?;

    Ok(stats)
}

/// Build the oracle-style source publish body for a specific target contact.
///
/// eMule sends the file-size tag only to contacts at `KADEMLIA_VERSION2_47a` or
/// newer. Older Kad2 peers still accept high-ID source publish without that tag.
fn build_source_publish_packet(
    target: NodeId,
    publisher_id: NodeId,
    tags: &[Tag],
    contact_version: u8,
) -> KadPacket {
    let tags = if contact_version >= KADEMLIA_VERSION2_47A {
        tags.to_vec()
    } else {
        tags.iter()
            .filter(|tag| tag.name != TagName::Short(tag_name::FILESIZE))
            .cloned()
            .collect()
    };
    let request = PublishSourceReq {
        target,
        publisher_id,
        tags,
    };
    if contact_version < KADEMLIA_VERSION4_47C {
        KadPacket::LegacyPublishSourceReq(request)
    } else {
        KadPacket::PublishSourceReq(request)
    }
}

/// Publish a note/rating for a file.
///
/// The oracle writes the publisher Kad node ID into the second 128-bit field of
/// `KADEMLIA2_PUBLISH_NOTES_REQ`. The wire width matches a file hash, but the
/// semantic meaning is publisher identity and must stay aligned across local
/// store, notes search results, and wire dumps.
#[expect(
    clippy::too_many_arguments,
    reason = "flat protocol or runtime boundary"
)]
pub async fn publish_notes(
    rpc: &RpcManager,
    routing_table: &tokio::sync::Mutex<emulebb_kad_routing::RoutingTable>,
    file_hash: Ed2kHash,
    publisher_id: NodeId,
    tags: Vec<Tag>,
    publish_contact_fanout: usize,
    work_class: RpcWorkClass,
    ip_filter: Option<crate::traversal::KadIpFilter>,
    res_contact_sink: Option<crate::traversal::KadResContactSink>,
) -> Result<PublishAttemptStats, DhtError> {
    publish_notes_when(
        rpc,
        routing_table,
        file_hash,
        publisher_id,
        tags,
        publish_contact_fanout,
        work_class,
        ip_filter,
        res_contact_sink,
        None,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "flat protocol or runtime boundary"
)]
pub(crate) async fn publish_notes_when(
    rpc: &RpcManager,
    routing_table: &tokio::sync::Mutex<emulebb_kad_routing::RoutingTable>,
    file_hash: Ed2kHash,
    publisher_id: NodeId,
    tags: Vec<Tag>,
    publish_contact_fanout: usize,
    work_class: RpcWorkClass,
    ip_filter: Option<crate::traversal::KadIpFilter>,
    res_contact_sink: Option<crate::traversal::KadResContactSink>,
    guard: Option<SourcePublishGuard>,
) -> Result<PublishAttemptStats, DhtError> {
    let target = NodeId::from_be_bytes(file_hash.0);
    let (publish_contacts, mut stats) = resolve_publish_contacts(
        rpc,
        routing_table,
        target,
        publish_contact_fanout,
        PUBLISH_NOTES_LOOKUP_TIMEOUT,
        work_class,
        ip_filter,
        res_contact_sink,
    )
    .await?;

    let results =
        execute_publish_fanout_for_contacts(rpc, &publish_contacts, work_class, guard, |contact| {
            build_notes_publish_packet(target, publisher_id, &tags, contact.version)
        })
        .await;
    record_publish_results(&mut stats, "notes", "publish_notes", false, results)?;

    Ok(stats)
}

/// Build the oracle-style notes publish body for a specific target contact.
///
/// eMule attaches the file-size tag to `KADEMLIA2_PUBLISH_NOTES_REQ` only for
/// contacts at `KADEMLIA_VERSION2_47a` or newer (`CSearch::StorePacket`
/// STORENOTES, Search.cpp:839-840); older Kad2 peers receive the note without
/// it, matching the per-contact gating already used by the source publish.
fn build_notes_publish_packet(
    target: NodeId,
    publisher_id: NodeId,
    tags: &[Tag],
    contact_version: u8,
) -> KadPacket {
    let tags = if contact_version >= KADEMLIA_VERSION2_47A {
        tags.to_vec()
    } else {
        tags.iter()
            .filter(|tag| tag.name != TagName::Short(tag_name::FILESIZE))
            .cloned()
            .collect()
    };
    KadPacket::PublishNotesReq(PublishNotesReq {
        target,
        publisher_id,
        tags,
    })
}

/// Register publish-target contact identity before sending the publish request.
///
/// Publish fanout works on traversal results directly, so these contacts may not have reached the
/// routing table yet even though their Kad IDs are already known.
fn register_publish_contact(rpc: &RpcManager, contact: &TraversalContact) {
    if contact.id != NodeId::ZERO {
        rpc.register_peer_identity(contact.addr, contact.id);
    }
    rpc.register_peer_version(contact.addr, contact.version);
}

#[cfg(test)]
mod tests;
