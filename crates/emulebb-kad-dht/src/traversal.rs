//! Kad traversal state machine for lookup, search, and publish-preparation walks.
//!
//! The traversal owns the oracle-shaped `REQ` / `RES` phase, the jump-start
//! timing for search phase 2, and the candidate-state bookkeeping that decides
//! which contacts are still eligible to query.
//!
//! The lightweight NODE-type bucket-refresh lookup (1 initial `REQ`, stop on
//! first `RES`) lives in [`refresh`]; the convergence walk here stays for
//! value/store/bootstrap lookups.

pub mod refresh;

use crate::types::KadSearchTerminalReason;
use emulebb_kad_net::{NetError, RpcManager, RpcWorkClass, SearchResponseRegistration};
use emulebb_kad_proto::{
    Ed2kHash, KadPacket, NodeId, Tag,
    constants::{
        ALPHA, K, KADEMLIA_FIND_NODE, KADEMLIA_FIND_VALUE, KADEMLIA_FIND_VALUE_MORE,
        KADEMLIA_FIND_VALUE_MORE_REASKS, KADEMLIA_STORE, KADEMLIA_VERSION2_47A,
        KADEMLIA_VERSION3_47B, KADEMLIA_VERSION5_48A, SEARCHTOLERANCE,
    },
    opcode,
    packet::{
        CallbackReq, ContactEntry, FindBuddyReq, LegacySearchKind, LegacySearchNotesReq,
        LegacySearchReq, Req, SearchKeyReq, SearchNotesReq, SearchSourceReq,
    },
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, trace, warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateState {
    /// Candidate discovered but not yet queried.
    Pending,
    /// `REQ` sent and response still pending.
    Inflight,
    /// Candidate answered with a `RES` and remains eligible for phase 2.
    Responded,
    /// Candidate timed out or failed and should not be queried again in this traversal.
    Failed,
}

/// Minimal peer identity required to query one traversal candidate.
#[derive(Debug, Clone)]
pub struct TraversalContact {
    /// Kad node ID of the candidate.
    pub id: NodeId,
    /// UDP endpoint used for Kad traffic.
    pub addr: SocketAddr,
    /// eD2k TCP port carried by the RES contact entry, `0` when the source did
    /// not advertise one. Threaded through so a lookup-learned routing contact
    /// keeps its real eD2k TCP port instead of falling back to the UDP port.
    pub tcp_port: u16,
    /// Highest Kad version known for this candidate.
    pub version: u8,
}

// CSearch::Go starts with up to 50 possible destinations. ALPHA still
// bounds outstanding queries, and phase2_fanout limits the final recipients.
pub(crate) const SEARCH_SEEDS: usize = 50;

pub(crate) fn routing_seeds(
    table: &emulebb_kad_routing::RoutingTable,
    target: &NodeId,
    n: usize,
) -> Vec<TraversalContact> {
    table
        .lookup_contacts(target, n)
        .into_iter()
        .map(|c| TraversalContact {
            id: c.id,
            addr: SocketAddr::new(IpAddr::V4(c.ip), c.udp_port),
            tcp_port: c.tcp_port,
            version: c.kad_version,
        })
        .collect()
}

/// One traversal candidate plus its current state and XOR distance.
#[derive(Debug, Clone)]
pub struct TraversalCandidate {
    /// Contact identity and endpoint.
    pub contact: TraversalContact,
    /// Current traversal state for this candidate.
    pub state: CandidateState,
    /// XOR distance from the candidate ID to the traversal target.
    pub distance: NodeId,
}

pub use emulebb_kad_net::KadIpFilter;

/// A sink fed every good `KADEMLIA2_RES` contact learned during traversal, the
/// moment it arrives — mirroring the oracle `Process_KADEMLIA2_RES` path which
/// `AddUnfiltered`s every answered contact to the routing zone regardless of
/// whether it ends up in the final closest-set (`KademliaUDPListener.cpp:849`).
///
/// The contacts have already passed the per-`RES` sanitation guards
/// (count cap, Kad1/DNS-port drop, ip-filter, per-`/24` clustering). The sink is
/// a fire-and-forget hook so it never blocks the lookup loop; the routing crate
/// cannot be referenced here, so core bridges the live routing table behind it.
pub type KadResContactSink = Arc<dyn Fn(&ContactEntry) + Send + Sync>;

/// One SEARCH_RES entry plus the identity of the contact that actually sent
/// it. The responder version comes from the queried contact, never from result
/// payload data, so version-gated consumers can make a provenance-aware choice.
#[derive(Debug, Clone)]
pub struct SearchResultObservation {
    pub entry_id: Ed2kHash,
    pub tags: Vec<Tag>,
    pub responder_addr: SocketAddr,
    pub responder_version: u8,
}

/// Phase-2 behavior that should follow once the closest contacts are known.
#[derive(Debug, Clone)]
pub enum TraversalKind {
    /// Pure node lookup — just find close nodes.
    FindNode,
    /// Store lookup — publish preparation should request the store fanout like the oracle.
    Store,
    /// Keyword search — after traversal, send SearchKeyReq to close nodes.
    Keyword { request: SearchKeyReq },
    /// Source search — after traversal, send the provided SearchSourceReq to close nodes.
    Source { request: SearchSourceReq },
    /// Notes search — after traversal, send SearchNotesReq to close nodes.
    Notes { size: u64, requester_id: NodeId },
    /// FINDBUDDY walk — after traversal, send the provided FindBuddyReq to each
    /// tolerance-passing responded contact (oracle `CSearch` type FINDBUDDY,
    /// `Search.cpp:864-896`).
    FindBuddy {
        request: FindBuddyReq,
        refused_buddy_ips: HashSet<Ipv4Addr>,
    },
    /// FINDSOURCE walk used when a LowID source's buddy ID is known but the
    /// buddy endpoint is not. Sends `KADEMLIA_CALLBACK_REQ` to close contacts.
    FindSource { request: CallbackReq },
}

impl TraversalKind {
    fn excludes_buddy_contact(&self, contact: &TraversalContact) -> bool {
        matches!(
            (self, contact.addr),
            (Self::FindBuddy { refused_buddy_ips, .. }, SocketAddr::V4(addr))
                if refused_buddy_ips.contains(addr.ip())
        )
    }
}

/// Policy for the wider `KADEMLIA_FIND_VALUE_MORE` routing reask.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MoreResultsMode {
    /// Preserve the stock stalled-lookup recovery: at most one wider reask, and
    /// only when the two closest tried contacts are dead.
    #[default]
    RecoveryOnly,
    /// Automatically ask distinct closest responders for wider contact sets,
    /// bounded by [`KADEMLIA_FIND_VALUE_MORE_REASKS`]. This is the headless
    /// equivalent of exhausting aMule's user-triggered “more results” action.
    Maximize,
}

impl MoreResultsMode {
    fn reask_limit(self) -> usize {
        match self {
            Self::RecoveryOnly => 1,
            Self::Maximize => KADEMLIA_FIND_VALUE_MORE_REASKS,
        }
    }
}

/// Inputs for one full traversal run.
pub struct TraversalConfig {
    /// Target ID being resolved or searched.
    pub target: NodeId,
    /// Traversal flavor and phase-2 behavior.
    pub search_kind: TraversalKind,
    /// Active traversal lifetime during which new requests may be sent.
    pub timeout: Duration,
    /// Result-only grace after the active lifetime. New phase-2 requests stop
    /// at `timeout`, but already-requested replies remain acceptable here.
    pub response_grace: Duration,
    /// Per-node `REQ` timeout budget.
    pub query_timeout: Duration,
    /// Maximum number of close contacts to use in phase 2.
    pub phase2_fanout: usize,
    /// Whether value lookups only recover from a dead closest set or
    /// automatically exhaust the bounded wider-contact reasks.
    pub more_results: MoreResultsMode,
    /// External cancellation token for the whole run.
    pub cancel: CancellationToken,
    /// Optional streaming hook for phase-2 SEARCH_RES entries.
    ///
    /// We keep `search_entries` in the final `TraversalResult` for callers that still
    /// want the collected batch, but the node/API path now consumes results
    /// incrementally from this channel as packets arrive.
    pub result_tx: Option<mpsc::Sender<SearchResultObservation>>,
    /// Outbound budget class used by this traversal.
    pub work_class: RpcWorkClass,
    /// Optional IP-filter hook applied to each `RES`-returned contact (drops
    /// filtered/banned IPs), bridged from the live ed2k `IpFilter` by core.
    /// `None` disables per-contact ip-filtering (e.g. unit tests / no filter).
    pub ip_filter: Option<KadIpFilter>,
    /// Optional sink fed every good `RES` contact as it arrives (oracle
    /// `AddUnfiltered`). `None` disables routing-table population from traversal
    /// (e.g. unit tests). Bridged to the live routing table by core.
    pub res_contact_sink: Option<KadResContactSink>,
}

/// Pacing evidence for phase 1, independent of any phase-2 sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupPacing {
    /// No local refusal, or a reply, another error or an unresolved query.
    Inconclusive,
    /// All launched requests were refused locally.
    AllRefused,
    /// Some requests were refused locally and every other request timed out.
    RefusedAndTimedOut,
}

impl LookupPacing {
    fn classify(launched: usize, refused: usize, timed_out: usize) -> Self {
        // WHY: Only a complete accounting can distinguish local pacing from
        // other errors, replies, or tasks lost to cancellation or a deadline.
        if refused == 0 || refused + timed_out != launched {
            Self::Inconclusive
        } else if timed_out == 0 {
            Self::AllRefused
        } else {
            Self::RefusedAndTimedOut
        }
    }
}

/// Final traversal outcome returned to the caller.
pub struct TraversalResult {
    /// Routing-table contacts supplied to phase 1.
    pub routing_seed_count: usize,
    /// Contacts that answered at least one phase-1 lookup request.
    pub responding_contact_count: usize,
    /// Local pacing evidence from the lookup phase.
    pub lookup_pacing: LookupPacing,
    /// Cost and unique-contact yield of stock-shaped FIND_VALUE_MORE reasks.
    pub more_results: MoreResultsStats,
    /// K closest nodes that responded.
    pub closest: Vec<TraversalContact>,
    /// Raw SEARCH_RES entries collected for non-streaming callers.
    ///
    /// Stream-based search APIs consume results directly from `result_tx`, so
    /// they intentionally leave this buffer empty to avoid duplicating every
    /// inbound result page in memory.
    pub search_entries: Vec<(Ed2kHash, Vec<emulebb_kad_proto::Tag>)>,
    /// Local socket-write accounting for phase-2 search packets. Callback
    /// producers use this to distinguish a traversal that actually dispatched
    /// `KADEMLIA_CALLBACK_REQ` from one that found no route or whose sends all
    /// failed.
    pub phase2_dispatch: Phase2DispatchStats,
    /// Why the traversal stopped after admission.
    pub terminal_reason: KadSearchTerminalReason,
    /// Total wall-clock duration of both traversal phases.
    pub elapsed: Duration,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MoreResultsStats {
    pub requested: usize,
    pub responded: usize,
    pub yielded_contacts: usize,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Phase2DispatchStats {
    pub attempted: usize,
    pub sent: usize,
}

struct SearchPhaseResult {
    search_entries: Vec<(Ed2kHash, Vec<emulebb_kad_proto::Tag>)>,
    dispatch: Phase2DispatchStats,
    terminal_reason: KadSearchTerminalReason,
}

fn traversal_closest_limit(search_kind: &TraversalKind, phase2_fanout: usize) -> usize {
    match search_kind {
        TraversalKind::FindNode => K,
        _ => phase2_fanout.max(K),
    }
}

/// Immutable inputs for the traversal phase-2 search pass.
struct SearchPhaseConfig<'a> {
    responded: &'a [TraversalContact],
    kind: TraversalKind,
    target: NodeId,
    query_timeout: Duration,
    /// Deadline for emitting new phase-2 requests.
    emit_deadline: Instant,
    /// Later deadline for collecting replies to already-emitted requests.
    response_deadline: Instant,
    phase2_fanout: usize,
    /// Timestamp of the last traversal `RES` response.
    ///
    /// eMule only starts `StorePacket()` once the lookup has been idle for a
    /// few seconds, so phase 2 needs this to mirror the oracle's jump-start
    /// gate instead of burst-sending immediately.
    last_lookup_response_at: Option<Instant>,
    /// Oracle-style idle grace before jump-start emits the first search packet.
    jumpstart_idle_grace: Duration,
    /// Oracle-style periodic tick for walking one closest responder at a time.
    jumpstart_tick: Duration,
    work_class: RpcWorkClass,
    cancel: &'a CancellationToken,
    result_tx: Option<mpsc::Sender<SearchResultObservation>>,
    dispatch_finished: Option<oneshot::Sender<Phase2DispatchStats>>,
}

struct LookupPhaseConfig<'a> {
    target: NodeId,
    search_kind: &'a TraversalKind,
    deadline: Instant,
    query_timeout: Duration,
    closest_limit: usize,
    req_count: u8,
    more_results: MoreResultsMode,
    work_class: RpcWorkClass,
    cancel: &'a CancellationToken,
    ip_filter: Option<&'a KadIpFilter>,
    local_endpoint: Option<SocketAddr>,
    res_contact_sink: Option<&'a KadResContactSink>,
}

struct LookupPhaseResult {
    lookup_pacing: LookupPacing,
    responded: Vec<TraversalContact>,
    closest: Vec<TraversalContact>,
    last_lookup_response_at: Option<Instant>,
    more_results: MoreResultsStats,
}

/// eMule checks stalled searches once per second.
const SEARCH_JUMPSTART_TICK: Duration = Duration::from_secs(1);
/// eMule only jump-starts once the last lookup response is at least 3 seconds old.
const SEARCH_JUMPSTART_IDLE_GRACE: Duration = Duration::from_secs(3);
/// Margin the first jump-start emit is backed off to so it still fires before
/// the phase-2 deadline check ends the loop (closest-contact 0x33 starvation).
const JUMPSTART_DEADLINE_MARGIN: Duration = Duration::from_millis(50);

/// Run one oracle-shaped Kad traversal from `REQ` fanout through optional search phase 2.
pub async fn run_traversal(
    rpc: &RpcManager,
    initial_candidates: Vec<TraversalContact>,
    config: TraversalConfig,
) -> TraversalResult {
    run_traversal_with_dispatch(rpc, initial_candidates, config, None).await
}

/// Source collectors can start their final reply window once the last
/// scheduled send has settled. The ordinary terminal receipt stays intact.
pub(crate) async fn run_traversal_with_dispatch(
    rpc: &RpcManager,
    initial_candidates: Vec<TraversalContact>,
    config: TraversalConfig,
    dispatch_finished: Option<oneshot::Sender<Phase2DispatchStats>>,
) -> TraversalResult {
    let routing_seed_count = initial_candidates.len();
    let TraversalConfig {
        target,
        search_kind,
        timeout,
        response_grace,
        query_timeout,
        phase2_fanout,
        more_results,
        cancel,
        result_tx,
        work_class,
        ip_filter,
        res_contact_sink,
    } = config;
    let started_at = Instant::now();
    let emit_deadline = started_at + timeout;
    let response_deadline = emit_deadline + response_grace;
    let closest_limit = traversal_closest_limit(&search_kind, phase2_fanout);
    let lookup_deadline = lookup_deadline_for_search(
        &search_kind,
        started_at,
        emit_deadline,
        query_timeout,
        phase2_fanout,
    );

    // ── Phase 1: Req/Res traversal to find K closest nodes ──────────────────

    let LookupPhaseResult {
        lookup_pacing,
        responded,
        closest,
        last_lookup_response_at,
        more_results,
    } = run_lookup_phase(
        rpc,
        initial_candidates,
        LookupPhaseConfig {
            target,
            search_kind: &search_kind,
            deadline: lookup_deadline,
            query_timeout,
            closest_limit,
            req_count: req_count_for_kind(&search_kind),
            more_results,
            work_class,
            cancel: &cancel,
            ip_filter: ip_filter.as_ref(),
            local_endpoint: rpc.bound_endpoint(),
            res_contact_sink: res_contact_sink.as_ref(),
        },
    )
    .await;

    // ── Phase 2: Send search packets to close nodes ──────────────────────────

    let search_phase = match search_kind {
        TraversalKind::FindNode | TraversalKind::Store => SearchPhaseResult {
            search_entries: Vec::new(),
            dispatch: Phase2DispatchStats::default(),
            terminal_reason: KadSearchTerminalReason::Completed,
        },
        kind => {
            run_search_phase(
                rpc,
                SearchPhaseConfig {
                    responded: &responded,
                    kind,
                    target,
                    query_timeout,
                    emit_deadline,
                    response_deadline,
                    phase2_fanout,
                    last_lookup_response_at,
                    jumpstart_idle_grace: SEARCH_JUMPSTART_IDLE_GRACE,
                    jumpstart_tick: SEARCH_JUMPSTART_TICK,
                    work_class,
                    cancel: &cancel,
                    result_tx,
                    dispatch_finished,
                },
            )
            .await
        }
    };

    TraversalResult {
        routing_seed_count,
        responding_contact_count: responded.len(),
        lookup_pacing,
        more_results,
        closest,
        search_entries: search_phase.search_entries,
        phase2_dispatch: search_phase.dispatch,
        terminal_reason: search_phase.terminal_reason,
        elapsed: started_at.elapsed(),
    }
}

/// Bound the sequential lookup so phase 2 can send to the selected contacts
/// and leave each one a normal response window before active search traffic
/// stops. Stock eMule interleaves lookup and value requests; allowing this
/// two-step traversal's lookup to own the whole lifetime recreates the
/// VPN-only "connected, 0 results" race.
fn lookup_deadline_for_search(
    search_kind: &TraversalKind,
    started_at: Instant,
    emit_deadline: Instant,
    query_timeout: Duration,
    phase2_fanout: usize,
) -> Instant {
    if matches!(search_kind, TraversalKind::FindNode | TraversalKind::Store) {
        return emit_deadline;
    }

    let active_lifetime = emit_deadline.saturating_duration_since(started_at);
    let selected_fanout = phase2_fanout.max(1);
    let walk_spacing = SEARCH_JUMPSTART_TICK
        .saturating_mul(u32::try_from(selected_fanout.saturating_sub(1)).unwrap_or(u32::MAX));
    let desired_reserve = query_timeout
        .saturating_add(SEARCH_JUMPSTART_IDLE_GRACE)
        .saturating_add(walk_spacing);
    // Preserve at least one lookup response window (or half of a tiny
    // synthetic lifetime) while reserving enough of normal search lifetimes to
    // walk the configured fanout. Clamping this calculation to K made a
    // configured 50-contact search reserve time for, and query, only 10 nodes.
    let lookup_floor = query_timeout.min(active_lifetime / 2);
    let reserve = desired_reserve.min(active_lifetime.saturating_sub(lookup_floor));
    emit_deadline.checked_sub(reserve).unwrap_or(started_at)
}

fn req_count_for_kind(search_kind: &TraversalKind) -> u8 {
    match search_kind {
        TraversalKind::FindNode => KADEMLIA_FIND_NODE,
        // Oracle CSearch::GetRequestContactCount (Search.cpp:1653-1657) maps
        // FINDBUDDY together with the STORE-type searches to KADEMLIA_STORE.
        TraversalKind::Store | TraversalKind::FindBuddy { .. } => KADEMLIA_STORE,
        _ => KADEMLIA_FIND_VALUE,
    }
}

async fn run_lookup_phase(
    rpc: &RpcManager,
    initial_candidates: Vec<TraversalContact>,
    config: LookupPhaseConfig<'_>,
) -> LookupPhaseResult {
    let mut candidates =
        initial_traversal_candidates(initial_candidates, config.target, config.local_endpoint);
    let mut seen: HashSet<NodeId> = candidates.iter().map(|c| c.contact.id).collect();
    let mut join_set = JoinSet::new();
    let mut last_lookup_response_at = None;
    // Distinct responders already sent the wider FIND_VALUE_MORE request. The
    // set both prevents duplicate reasks and authenticates their larger RES.
    let mut more_asked = HashSet::<NodeId>::new();
    let mut more_results = MoreResultsStats::default();
    let more_reask_limit = config.more_results.reask_limit();
    let mut launched = 0;
    let mut rate_limited = 0;
    let mut timed_out = 0;

    loop {
        if lookup_deadline_reached(config.cancel, config.deadline) {
            break;
        }
        let remaining = config.deadline - Instant::now();
        let in_flight = join_set.len();
        // Stalled value lookup with its two closest tried contacts dead: re-ask
        // the closest responded contact for MORE close nodes (count 11 instead of
        // the value-lookup 2), so a duplicate-of-dead closest set does not hide
        // the truly-closest live node (eMule Search.cpp:288-304).
        if more_asked.is_empty()
            && join_set.len() < ALPHA
            && let Some(target_id) =
                select_reask_more_target(&candidates, config.req_count, &more_asked)
            && spawn_lookup_query_by_id(
                rpc,
                &mut join_set,
                &candidates,
                target_id,
                &config,
                KADEMLIA_FIND_VALUE_MORE,
                remaining,
            )
        {
            more_asked.insert(target_id);
            more_results.requested += 1;
        }
        // A stalled walk's wider REQ shares the same ALPHA budget.
        launch_pending_queries(rpc, &mut candidates, &mut join_set, &config, remaining);
        // Public value searches have no interactive "more" button, so exhaust
        // the same bounded action automatically once the ordinary lookup has
        // converged. Keep the shared ALPHA ceiling across normal and wider REQs.
        if config.more_results == MoreResultsMode::Maximize
            && lookup_phase_done(&candidates, config.search_kind, config.closest_limit)
        {
            let available_slots = ALPHA.saturating_sub(join_set.len());
            let remaining_reasks = more_reask_limit.saturating_sub(more_asked.len());
            for target_id in select_more_results_targets(
                &candidates,
                config.req_count,
                &more_asked,
                available_slots.min(remaining_reasks),
            ) {
                if spawn_lookup_query_by_id(
                    rpc,
                    &mut join_set,
                    &candidates,
                    target_id,
                    &config,
                    KADEMLIA_FIND_VALUE_MORE,
                    remaining,
                ) {
                    more_asked.insert(target_id);
                    more_results.requested += 1;
                }
            }
        }
        // WHY: Count every launch before joining. A panic, deadline or aborted
        // query must never let a partially completed walk look locally deferred.
        launched += join_set.len() - in_flight;
        if join_set.is_empty() {
            break;
        }

        let Some((contact_id, query_result)) =
            wait_for_lookup_response(&mut join_set, config.cancel, remaining).await
        else {
            break;
        };
        match &query_result {
            Err(NetError::RateLimited) => rate_limited += 1,
            Err(NetError::Timeout { .. }) => timed_out += 1,
            _ => {}
        }
        if handle_lookup_response(
            &mut candidates,
            &mut seen,
            &config,
            contact_id,
            &more_asked,
            &mut more_results,
            query_result,
        ) {
            last_lookup_response_at = Some(Instant::now());
        }
        if join_set.is_empty()
            && lookup_phase_done(&candidates, config.search_kind, config.closest_limit)
            && (config.more_results != MoreResultsMode::Maximize
                || select_more_results_targets(&candidates, config.req_count, &more_asked, 1)
                    .is_empty())
        {
            break;
        }
    }

    join_set.abort_all();
    build_lookup_phase_result(
        candidates,
        config.closest_limit,
        last_lookup_response_at,
        more_results,
        LookupPacing::classify(launched, rate_limited, timed_out),
    )
}

/// The closest responded contact to re-ask for MORE close nodes, when a value
/// lookup has stalled with its two closest tried contacts dead — mirroring
/// eMule `CSearch::JumpStart` (`Search.cpp:288-304`). Returns `None` unless: the
/// request count is the value-lookup count (2), at least `3 * KADEMLIA_FIND_VALUE`
/// (6) contacts have been tried, and the two closest tried contacts both failed
/// (neither responded). `candidates` is kept sorted by XOR distance, so the first
/// non-`Pending` entries are the closest tried ones.
fn select_reask_more_target(
    candidates: &[TraversalCandidate],
    req_count: u8,
    more_asked: &HashSet<NodeId>,
) -> Option<NodeId> {
    if req_count != KADEMLIA_FIND_VALUE {
        return None;
    }
    let tried: Vec<&TraversalCandidate> = candidates
        .iter()
        .filter(|candidate| candidate.state != CandidateState::Pending)
        .collect();
    if tried.len() < 3 * KADEMLIA_FIND_VALUE as usize {
        return None;
    }
    let best_two_all_dead = tried
        .iter()
        .take(KADEMLIA_FIND_VALUE as usize)
        .all(|candidate| candidate.state == CandidateState::Failed);
    if !best_two_all_dead {
        return None;
    }
    tried
        .iter()
        .find(|candidate| {
            candidate.state == CandidateState::Responded
                && !more_asked.contains(&candidate.contact.id)
        })
        .map(|candidate| candidate.contact.id)
}

/// Closest distinct responders eligible for the user-visible wider-contact
/// action. The caller supplies the remaining request/ALPHA budget.
fn select_more_results_targets(
    candidates: &[TraversalCandidate],
    req_count: u8,
    more_asked: &HashSet<NodeId>,
    limit: usize,
) -> Vec<NodeId> {
    if req_count != KADEMLIA_FIND_VALUE || limit == 0 {
        return Vec::new();
    }
    candidates
        .iter()
        .filter(|candidate| {
            candidate.state == CandidateState::Responded
                && !more_asked.contains(&candidate.contact.id)
        })
        .take(limit)
        .map(|candidate| candidate.contact.id)
        .collect()
}

fn initial_traversal_candidates(
    contacts: Vec<TraversalContact>,
    target: NodeId,
    local_endpoint: Option<SocketAddr>,
) -> Vec<TraversalCandidate> {
    let mut candidates: Vec<TraversalCandidate> = contacts
        .into_iter()
        .filter(|contact| Some(contact.addr) != local_endpoint)
        .map(|contact| TraversalCandidate {
            distance: target.distance(&contact.id),
            contact,
            state: CandidateState::Pending,
        })
        .collect();
    candidates.sort_by_key(|candidate| candidate.distance);
    candidates.dedup_by(|a, b| a.contact.id == b.contact.id);
    candidates
}

fn lookup_deadline_reached(cancel: &CancellationToken, deadline: Instant) -> bool {
    cancel.is_cancelled() || Instant::now() >= deadline
}

fn launch_pending_queries(
    rpc: &RpcManager,
    candidates: &mut [TraversalCandidate],
    join_set: &mut JoinSet<(NodeId, Result<KadPacket, emulebb_kad_net::NetError>)>,
    config: &LookupPhaseConfig<'_>,
    remaining: Duration,
) {
    // WHY: A larger seed pool must not cause extra RPCs while the closest
    // candidates are already in flight. A failed slot admits the next ID.
    let pending_indexes = lookup_frontier(candidates, config.search_kind, config.closest_limit)
        .iter()
        .enumerate()
        .filter(|(_, candidate)| candidate.state == CandidateState::Pending)
        .take(ALPHA.saturating_sub(join_set.len()))
        .map(|(index, _)| index)
        .collect::<Vec<_>>();

    for index in pending_indexes {
        candidates[index].state = CandidateState::Inflight;
        spawn_lookup_query(
            rpc,
            join_set,
            candidates[index].contact.clone(),
            config,
            config.req_count,
            remaining,
        );
    }
}

/// Re-query an already-known candidate by id with an explicit request count (used
/// by the FIND_VALUE_MORE re-ask). No-op if the id is not among the candidates.
fn spawn_lookup_query_by_id(
    rpc: &RpcManager,
    join_set: &mut JoinSet<(NodeId, Result<KadPacket, emulebb_kad_net::NetError>)>,
    candidates: &[TraversalCandidate],
    contact_id: NodeId,
    config: &LookupPhaseConfig<'_>,
    req_count: u8,
    remaining: Duration,
) -> bool {
    if let Some(candidate) = candidates
        .iter()
        .find(|candidate| candidate.contact.id == contact_id)
    {
        spawn_lookup_query(
            rpc,
            join_set,
            candidate.contact.clone(),
            config,
            req_count,
            remaining,
        );
        true
    } else {
        false
    }
}

fn spawn_lookup_query(
    rpc: &RpcManager,
    join_set: &mut JoinSet<(NodeId, Result<KadPacket, emulebb_kad_net::NetError>)>,
    contact: TraversalContact,
    config: &LookupPhaseConfig<'_>,
    req_count: u8,
    remaining: Duration,
) {
    register_traversal_identity(rpc, &contact);
    let rpc = rpc.clone();
    let query_timeout = config.query_timeout.min(remaining);
    let target = config.target;
    let work_class = config.work_class;

    join_set.spawn(async move {
        let packet = KadPacket::Req(Req {
            count: req_count,
            target,
            recipient_id: contact.id,
        });
        let result = rpc
            .request_with_class(
                contact.addr,
                &packet,
                opcode::RES,
                query_timeout,
                work_class,
            )
            .await;
        (contact.id, result)
    });
}

async fn wait_for_lookup_response(
    join_set: &mut JoinSet<(NodeId, Result<KadPacket, emulebb_kad_net::NetError>)>,
    cancel: &CancellationToken,
    remaining: Duration,
) -> Option<(NodeId, Result<KadPacket, emulebb_kad_net::NetError>)> {
    loop {
        let next = tokio::select! {
            _ = cancel.cancelled() => return None,
            next = tokio::time::timeout(remaining, join_set.join_next()) => next,
        };
        match next {
            Ok(Some(Ok(result))) => return Some(result),
            Ok(Some(Err(error))) => warn!("traversal task panicked: {}", error),
            Ok(None) | Err(_) => return None,
        }
    }
}

fn handle_lookup_response(
    candidates: &mut Vec<TraversalCandidate>,
    seen: &mut HashSet<NodeId>,
    config: &LookupPhaseConfig<'_>,
    contact_id: NodeId,
    more_asked: &HashSet<NodeId>,
    more_results: &mut MoreResultsStats,
    query_result: Result<KadPacket, emulebb_kad_net::NetError>,
) -> bool {
    let candidate_idx = candidates
        .iter()
        .position(|candidate| candidate.contact.id == contact_id);
    match query_result {
        Err(error) => {
            trace!("query failed for {}: {}", contact_id, error);
            // A MORE failure does not erase the valid ordinary response that
            // made this peer eligible for the reask in the first place.
            if !more_asked.contains(&contact_id) {
                set_candidate_state(candidates, candidate_idx, CandidateState::Failed);
            }
            false
        }
        Ok(KadPacket::Res(response)) => {
            set_candidate_state(candidates, candidate_idx, CandidateState::Responded);
            let yielded_contacts = insert_response_contacts(
                candidates,
                seen,
                config,
                contact_id,
                candidate_idx,
                more_asked,
                response,
            );
            if more_asked.contains(&contact_id) {
                more_results.responded += 1;
                more_results.yielded_contacts += yielded_contacts;
            }
            true
        }
        Ok(other) => {
            trace!(
                "unexpected packet during traversal from {}: {:?}",
                contact_id,
                other.opcode()
            );
            if !more_asked.contains(&contact_id) {
                set_candidate_state(candidates, candidate_idx, CandidateState::Failed);
            }
            false
        }
    }
}

fn set_candidate_state(
    candidates: &mut [TraversalCandidate],
    candidate_idx: Option<usize>,
    state: CandidateState,
) {
    if let Some(index) = candidate_idx {
        candidates[index].state = state;
    }
}

fn insert_response_contacts(
    candidates: &mut Vec<TraversalCandidate>,
    seen: &mut HashSet<NodeId>,
    config: &LookupPhaseConfig<'_>,
    contact_id: NodeId,
    candidate_idx: Option<usize>,
    more_asked: &HashSet<NodeId>,
    response: emulebb_kad_proto::packet::Res,
) -> usize {
    let responder_addr = candidate_idx
        .and_then(|index| {
            candidates
                .get(index)
                .map(|candidate| candidate.contact.addr)
        })
        .unwrap_or_else(|| "0.0.0.0:0".parse().unwrap());
    // The FIND_VALUE_MORE re-ask target may return up to KADEMLIA_FIND_NODE (11)
    // contacts even though the lookup's normal request count is the value-lookup
    // 2; admit the wider set only from a contact we explicitly reasked (aMule's
    // `m_requestedMoreNodes` exception in `CSearch::ProcessResponse`).
    let max_contacts = if more_asked.contains(&contact_id) {
        KADEMLIA_FIND_VALUE_MORE as usize
    } else {
        config.req_count as usize
    };
    let Some(sanitized) = sanitize_res_contacts(
        &response.contacts,
        responder_addr,
        max_contacts,
        config.ip_filter,
        config.local_endpoint,
    ) else {
        trace!(
            "dropping RES from {} because it exceeds requested contact count",
            contact_id
        );
        return 0;
    };
    let mut yielded_contacts = 0;
    for entry in sanitized {
        // Oracle AddUnfiltered (KademliaUDPListener.cpp:849): feed every good RES
        // contact to the routing table as it arrives, independent of whether it
        // makes the final closest-set. The entry already passed sanitation.
        if let Some(sink) = config.res_contact_sink {
            sink(&entry);
        }
        yielded_contacts += usize::from(insert_response_contact(
            candidates,
            seen,
            config.target,
            entry,
        ));
    }
    yielded_contacts
}

fn insert_response_contact(
    candidates: &mut Vec<TraversalCandidate>,
    seen: &mut HashSet<NodeId>,
    target: NodeId,
    entry: ContactEntry,
) -> bool {
    if seen.contains(&entry.node_id) || entry.ip == 0 || entry.udp_port == 0 {
        return false;
    }
    seen.insert(entry.node_id);
    let distance = target.distance(&entry.node_id);
    let candidate = TraversalCandidate {
        contact: TraversalContact {
            id: entry.node_id,
            addr: SocketAddr::new(IpAddr::V4(entry.ip_addr()), entry.udp_port),
            tcp_port: entry.tcp_port,
            version: entry.version,
        },
        state: CandidateState::Pending,
        distance,
    };
    let position = candidates.partition_point(|existing| existing.distance < distance);
    candidates.insert(position, candidate);
    true
}

fn lookup_phase_done(
    candidates: &[TraversalCandidate],
    search_kind: &TraversalKind,
    closest_limit: usize,
) -> bool {
    if matches!(search_kind, TraversalKind::FindNode) && find_node_lookup_converged(candidates) {
        return true;
    }

    if matches!(search_kind, TraversalKind::Store)
        && store_lookup_has_publish_fanout(candidates, closest_limit)
    {
        return true;
    }

    lookup_frontier(candidates, search_kind, closest_limit)
        .iter()
        .all(|candidate| {
            matches!(
                candidate.state,
                CandidateState::Responded | CandidateState::Failed
            )
        })
        && !candidates
            .iter()
            .any(|c| c.state == CandidateState::Inflight)
}

fn lookup_frontier<'a>(
    candidates: &'a [TraversalCandidate],
    kind: &TraversalKind,
    limit: usize,
) -> &'a [TraversalCandidate] {
    // A cooled buddy can still provide referrals, but cannot fill a slot.
    let Some(last) = limit.checked_sub(1) else {
        return &[];
    };
    candidates
        .iter()
        .enumerate()
        .filter(|(_, c)| {
            c.state != CandidateState::Failed && !kind.excludes_buddy_contact(&c.contact)
        })
        .nth(last)
        .map_or(candidates, |(index, _)| &candidates[..=index])
}

fn store_lookup_has_publish_fanout(
    candidates: &[TraversalCandidate],
    closest_limit: usize,
) -> bool {
    candidates
        .iter()
        .filter(|candidate| candidate.state == CandidateState::Responded)
        .take(closest_limit)
        .count()
        >= closest_limit
}

fn build_lookup_phase_result(
    candidates: Vec<TraversalCandidate>,
    closest_limit: usize,
    last_lookup_response_at: Option<Instant>,
    more_results: MoreResultsStats,
    lookup_pacing: LookupPacing,
) -> LookupPhaseResult {
    let responded = candidates
        .iter()
        .filter(|candidate| candidate.state == CandidateState::Responded)
        .map(|candidate| candidate.contact.clone())
        .collect::<Vec<_>>();
    let closest: Vec<TraversalContact> = responded.iter().take(closest_limit).cloned().collect();
    log_lookup_phase_summary(&candidates, closest.len(), more_results);
    LookupPhaseResult {
        lookup_pacing,
        responded,
        closest,
        last_lookup_response_at,
        more_results,
    }
}

fn log_lookup_phase_summary(
    candidates: &[TraversalCandidate],
    closest_count: usize,
    more_results: MoreResultsStats,
) {
    let responded_count = candidates
        .iter()
        .filter(|candidate| candidate.state == CandidateState::Responded)
        .count();
    let failed_count = candidates
        .iter()
        .filter(|candidate| candidate.state == CandidateState::Failed)
        .count();
    debug!(
        "traversal phase1 done: {} responded, {} failed, {} total candidates, {} in closest set; widening requested={}, responded={}, yielded_contacts={}",
        responded_count,
        failed_count,
        candidates.len(),
        closest_count,
        more_results.requested,
        more_results.responded,
        more_results.yielded_contacts,
    );
}

/// Send search packets to the selected responding nodes and collect results.
async fn run_search_phase(rpc: &RpcManager, config: SearchPhaseConfig<'_>) -> SearchPhaseResult {
    let SearchPhaseConfig {
        responded,
        kind,
        target,
        query_timeout,
        emit_deadline,
        response_deadline,
        phase2_fanout,
        last_lookup_response_at,
        jumpstart_idle_grace,
        jumpstart_tick,
        work_class,
        cancel,
        result_tx,
        mut dispatch_finished,
    } = config;
    if cancel.is_cancelled() {
        return SearchPhaseResult {
            search_entries: Vec::new(),
            dispatch: Phase2DispatchStats::default(),
            terminal_reason: KadSearchTerminalReason::Cancelled,
        };
    }
    let now = Instant::now();
    if now >= response_deadline {
        return SearchPhaseResult {
            search_entries: Vec::new(),
            dispatch: Phase2DispatchStats::default(),
            terminal_reason: KadSearchTerminalReason::Phase2DeadlineElapsed,
        };
    }
    // Phase 2 must keep collecting SEARCH_RES for the FULL remaining search
    // budget, not just one per-node query window. `query_timeout` bounds an
    // individual lookup REQ/RES round-trip in phase 1; reusing it as the whole
    // phase-2 deadline starved result collection, because the jump-start walk
    // only emits one SEARCH_KEY_REQ per `jumpstart_tick` after a multi-second
    // idle grace — with a ~10s cap the furthest closest-set nodes were never
    // queried and the late ones had no window to answer, so every keyword
    // collected 0 entries even when results exist. eMule stops emitting at the
    // active SEARCH_LIFETIME but keeps the stopped search registered so delayed
    // replies can land. Keep those two deadlines distinct here as well.
    let qt = response_deadline.saturating_duration_since(now);

    let send_to = select_phase2_contacts(responded, &kind, target, phase2_fanout);

    debug!(
        "traversal phase2: walking search packets across {} nodes, qt={:.1}s",
        send_to.len(),
        qt.as_secs_f32()
    );
    if send_to.is_empty() {
        return SearchPhaseResult {
            search_entries: Vec::new(),
            dispatch: Phase2DispatchStats::default(),
            terminal_reason: if responded.is_empty() {
                KadSearchTerminalReason::NoRespondingContacts
            } else {
                KadSearchTerminalReason::NoEligibleSearchContacts
            },
        };
    }

    let mut unsolicited = rpc.subscribe();
    let mut queried_addrs = HashMap::new();
    let mut pending_contacts = send_to.into_iter().collect::<VecDeque<_>>();
    let mut search_entries = Vec::new();
    let mut dispatch = Phase2DispatchStats::default();
    let mut search_response_registrations = Vec::new();
    let should_collect_search_entries = result_tx.is_none();
    let result_tx = result_tx;
    // Normal REQ slots already refill immediately up to ALPHA. Only the
    // value-search jump-start can be idle here. Keep the one-second walk,
    // MORE selection, response grace, store timing and all deadlines intact.
    let eligible = matches!(
        work_class,
        RpcWorkClass::Interactive | RpcWorkClass::Harvest
    ) && matches!(
        kind,
        TraversalKind::Keyword { .. } | TraversalKind::Source { .. } | TraversalKind::Notes { .. }
    );
    let epoch = rpc.udp_probe_epoch();
    let initial_wait = || {
        if eligible && epoch == rpc.udp_probe_epoch() {
            rpc.lookup_progress_wait()
                .unwrap_or(jumpstart_idle_grace)
                .min(jumpstart_idle_grace)
        } else {
            jumpstart_idle_grace
        }
    };
    let wait = initial_wait();
    let mut next_emit_at = compute_initial_jumpstart_emit_at(
        last_lookup_response_at,
        Instant::now(),
        wait,
        emit_deadline,
    );

    loop {
        if cancel.is_cancelled() {
            break;
        }
        let now = Instant::now();
        if now >= response_deadline {
            break;
        }
        if now >= emit_deadline {
            pending_contacts.clear();
        }
        // Never infer dispatch from removal from the queue. emit_next_search_packet
        // can still be waiting for the outbound budget or fail at the socket.
        if pending_contacts.is_empty()
            && let Some(finished) = dispatch_finished.take()
        {
            let _ = finished.send(dispatch);
        }
        let receive_until = if pending_contacts.is_empty() {
            // All closest nodes have been walked (or active sending stopped):
            // keep draining through the result grace, but wake at least every
            // `query_timeout` so cancellation stays responsive.
            (now + query_timeout).min(response_deadline)
        } else {
            next_emit_at.min(emit_deadline).min(response_deadline)
        };
        collect_search_results_until(SearchResultDrain {
            unsolicited: &mut unsolicited,
            cancel,
            receive_until,
            target,
            queried_addrs: &queried_addrs,
            result_tx: &result_tx,
            collect_search_entries: should_collect_search_entries,
            search_entries: &mut search_entries,
        })
        .await;

        let now = Instant::now();
        if cancel.is_cancelled() || now >= response_deadline {
            break;
        }
        if now >= emit_deadline {
            pending_contacts.clear();
            continue;
        }
        if pending_contacts.is_empty() || now < next_emit_at {
            continue;
        }
        if dispatch.attempted == 0 && wait < jumpstart_idle_grace {
            // A rebind or stale sample while asleep invalidates the shorter
            // grace. Never let re-evaluation move the fixed search deadline.
            next_emit_at = compute_initial_jumpstart_emit_at(
                last_lookup_response_at,
                now,
                initial_wait(),
                emit_deadline,
            );
            if next_emit_at > now {
                continue;
            }
        }

        if let Some((next, sent)) = emit_next_search_packet(
            rpc,
            &kind,
            target,
            work_class,
            jumpstart_tick,
            &mut pending_contacts,
            &mut queried_addrs,
            &mut search_response_registrations,
            &|| !lookup_deadline_reached(cancel, emit_deadline),
        )
        .await
        {
            dispatch.attempted += 1;
            dispatch.sent += usize::from(sent);
            next_emit_at = next;
        }
    }

    debug!(
        "traversal phase2 done: {} total search entries collected",
        search_entries.len()
    );

    let terminal_reason = if cancel.is_cancelled() {
        KadSearchTerminalReason::Cancelled
    } else if dispatch.attempted != 0 && dispatch.sent == 0 {
        KadSearchTerminalReason::Phase2SendFailed
    } else if dispatch.sent == 0 {
        KadSearchTerminalReason::Phase2DeadlineElapsed
    } else {
        KadSearchTerminalReason::Completed
    };
    SearchPhaseResult {
        search_entries,
        dispatch,
        terminal_reason,
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "flat phase-2 dispatch state boundary"
)]
async fn emit_next_search_packet(
    rpc: &RpcManager,
    kind: &TraversalKind,
    target: NodeId,
    work_class: RpcWorkClass,
    jumpstart_tick: Duration,
    pending_contacts: &mut VecDeque<&TraversalContact>,
    queried_addrs: &mut HashMap<SocketAddr, u8>,
    search_response_registrations: &mut Vec<SearchResponseRegistration>,
    may_dispatch: &(dyn Fn() -> bool + Send + Sync),
) -> Option<(Instant, bool)> {
    let contact = pending_contacts.pop_front()?;
    register_traversal_identity(rpc, contact);
    let packet = search_phase_packet(kind, target, contact.version);
    let response_registration = rpc.register_search_response(target, contact.addr);
    queried_addrs
        .entry(contact.addr)
        .and_modify(|version| *version = (*version).max(contact.version))
        .or_insert(contact.version);

    debug!(
        "traversal phase2: jump-start send to {} remaining_contacts={}",
        contact.addr,
        pending_contacts.len()
    );
    // The outbound budget can delay a ready packet past cancellation.
    let sent = match rpc
        .send_with_class_when(contact.addr, &packet, work_class, may_dispatch)
        .await
    {
        Ok(()) => true,
        Err(error) => {
            trace!("search phase send failed for {}: {}", contact.id, error);
            false
        }
    };
    if sent {
        search_response_registrations.push(response_registration);
    }
    Some((Instant::now() + jumpstart_tick, sent))
}

fn search_phase_packet(kind: &TraversalKind, target: NodeId, contact_version: u8) -> KadPacket {
    match kind {
        TraversalKind::Keyword { request } if contact_version < KADEMLIA_VERSION3_47B => {
            KadPacket::LegacySearchReq(LegacySearchReq {
                target,
                kind: LegacySearchKind::Keyword {
                    restrictive_payload: request.restrictive_payload.clone(),
                },
            })
        }
        TraversalKind::Keyword { request } => KadPacket::SearchKeyReq(request.clone()),
        TraversalKind::Source { .. } if contact_version < KADEMLIA_VERSION3_47B => {
            KadPacket::LegacySearchReq(LegacySearchReq {
                target,
                kind: LegacySearchKind::Source,
            })
        }
        TraversalKind::Source { request } => KadPacket::SearchSourceReq(request.clone()),
        TraversalKind::Notes { requester_id, .. } if contact_version < KADEMLIA_VERSION3_47B => {
            KadPacket::LegacySearchNotesReq(LegacySearchNotesReq {
                target,
                requester_id: *requester_id,
            })
        }
        TraversalKind::Notes { size, .. } => KadPacket::SearchNotesReq(SearchNotesReq {
            target,
            size: *size,
        }),
        // Oracle CSearch::StorePacket FINDBUDDY (Search.cpp:864-896): buddy
        // target id + own client hash + own TCP port, sent to each
        // tolerance-passing responded contact as the walk progresses.
        TraversalKind::FindBuddy { request, .. } => KadPacket::FindBuddyReq(request.clone()),
        // FINDSOURCE queries multiple candidates. Only the known relay
        // may see our requester identity.
        TraversalKind::FindSource { request } => KadPacket::CallbackReq(CallbackReq {
            crypt: None,
            ..request.clone()
        }),
        TraversalKind::FindNode | TraversalKind::Store => unreachable!(),
    }
}

/// Compute when the first phase-2 search packet is allowed to be emitted.
///
/// The jump-start idle grace (`CSearch::JumpStart`) is a stall detector and must
/// never suppress the first `SEARCH_KEY_REQ`. When phase 1 ate almost the whole
/// shared `SEARCH_TIMEOUT` (slow rate-limited 0x21 walk), the unclamped grace
/// pushed the first emit to/past `phase_deadline`, so the loop broke having sent
/// zero 0x33 — the live "0 results, no 0x33 on the wire" bug. Clamp the first
/// emit before the deadline so the closest responders are always queried.
fn compute_initial_jumpstart_emit_at(
    last_lookup_response_at: Option<Instant>,
    now: Instant,
    jumpstart_idle_grace: Duration,
    phase_deadline: Instant,
) -> Instant {
    let Some(last_lookup_response_at) = last_lookup_response_at else {
        return now;
    };
    let stalled_at = (last_lookup_response_at + jumpstart_idle_grace).max(now);
    match phase_deadline.checked_sub(JUMPSTART_DEADLINE_MARGIN) {
        Some(slot) => stalled_at.min(slot).max(now),
        None => now,
    }
}

struct SearchResultDrain<'a> {
    unsolicited: &'a mut tokio::sync::broadcast::Receiver<emulebb_kad_net::ReceivedKadPacket>,
    cancel: &'a CancellationToken,
    receive_until: Instant,
    target: NodeId,
    queried_addrs: &'a HashMap<SocketAddr, u8>,
    result_tx: &'a Option<mpsc::Sender<SearchResultObservation>>,
    collect_search_entries: bool,
    search_entries: &'a mut Vec<(Ed2kHash, Vec<Tag>)>,
}

/// Drain unsolicited packets until the next jump-start emit slot or overall deadline.
async fn collect_search_results_until(drain: SearchResultDrain<'_>) {
    let SearchResultDrain {
        unsolicited,
        cancel,
        receive_until,
        target,
        queried_addrs,
        result_tx,
        collect_search_entries,
        search_entries,
    } = drain;
    loop {
        if cancel.is_cancelled() {
            break;
        }
        let now = Instant::now();
        if now >= receive_until {
            break;
        }
        let remaining = receive_until - now;
        match tokio::select! {
            _ = cancel.cancelled() => break,
            result = tokio::time::timeout(remaining, unsolicited.recv()) => result,
        } {
            Ok(Ok(packet)) => {
                handle_search_phase_packet(
                    packet,
                    target,
                    queried_addrs,
                    result_tx,
                    collect_search_entries,
                    search_entries,
                )
                .await;
            }
            Ok(Err(error)) => {
                if search_phase_receiver_closed(error) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

async fn handle_search_phase_packet(
    packet: emulebb_kad_net::ReceivedKadPacket,
    target: NodeId,
    queried_addrs: &HashMap<SocketAddr, u8>,
    result_tx: &Option<mpsc::Sender<SearchResultObservation>>,
    collect_search_entries: bool,
    search_entries: &mut Vec<(Ed2kHash, Vec<Tag>)>,
) {
    let emulebb_kad_net::ReceivedKadPacket { packet, from, .. } = packet;
    match packet {
        KadPacket::SearchRes(response) => {
            handle_search_response(
                response,
                from,
                target,
                queried_addrs,
                result_tx,
                collect_search_entries,
                search_entries,
            )
            .await;
        }
        KadPacket::LegacySearchRes(response) | KadPacket::LegacySearchNotesRes(response) => {
            handle_search_response_entries(
                response.target,
                response.results,
                from,
                target,
                queried_addrs,
                result_tx,
                collect_search_entries,
                search_entries,
            )
            .await;
        }
        other if queried_addrs.contains_key(&from) => {
            trace!(
                "search phase unexpected packet opcode=0x{:02X} from {}",
                other.opcode(),
                from
            );
        }
        _ => {}
    }
}

async fn handle_search_response(
    response: emulebb_kad_proto::packet::SearchRes,
    from: SocketAddr,
    target: NodeId,
    queried_addrs: &HashMap<SocketAddr, u8>,
    result_tx: &Option<mpsc::Sender<SearchResultObservation>>,
    collect_search_entries: bool,
    search_entries: &mut Vec<(Ed2kHash, Vec<Tag>)>,
) {
    debug!(
        "search phase got SearchRes: {} results from sender {}",
        response.results.len(),
        response.sender_id
    );
    handle_search_response_entries(
        response.target,
        response.results,
        from,
        target,
        queried_addrs,
        result_tx,
        collect_search_entries,
        search_entries,
    )
    .await;
}

#[expect(
    clippy::too_many_arguments,
    reason = "flat protocol or runtime boundary"
)]
async fn handle_search_response_entries(
    response_target: NodeId,
    results: Vec<emulebb_kad_proto::SearchResultEntry>,
    from: SocketAddr,
    target: NodeId,
    queried_addrs: &HashMap<SocketAddr, u8>,
    result_tx: &Option<mpsc::Sender<SearchResultObservation>>,
    collect_search_entries: bool,
    search_entries: &mut Vec<(Ed2kHash, Vec<Tag>)>,
) {
    if !search_response_matches(response_target, from, target, queried_addrs) {
        return;
    }
    let responder_version = queried_addrs.get(&from).copied().unwrap_or_default();
    for entry in results {
        forward_search_result_entry(
            entry,
            from,
            responder_version,
            result_tx,
            collect_search_entries,
            search_entries,
        )
        .await;
    }
}

fn search_response_matches(
    response_target: NodeId,
    from: SocketAddr,
    target: NodeId,
    queried_addrs: &HashMap<SocketAddr, u8>,
) -> bool {
    if !queried_addrs.contains_key(&from) {
        trace!("ignoring SEARCH_RES from unqueried sender {}", from);
        return false;
    }
    if response_target != target {
        trace!(
            "ignoring SEARCH_RES from {} for mismatched target {}",
            from, response_target
        );
        return false;
    }
    true
}

async fn forward_search_result_entry(
    entry: emulebb_kad_proto::packet::SearchResultEntry,
    responder_addr: SocketAddr,
    responder_version: u8,
    result_tx: &Option<mpsc::Sender<SearchResultObservation>>,
    collect_search_entries: bool,
    search_entries: &mut Vec<(Ed2kHash, Vec<Tag>)>,
) {
    if let Some(tx) = result_tx.as_ref() {
        let _ = tx
            .send(SearchResultObservation {
                entry_id: entry.entry_id,
                tags: entry.tags.clone(),
                responder_addr,
                responder_version,
            })
            .await;
    }
    if collect_search_entries {
        search_entries.push((entry.entry_id, entry.tags));
    }
}

fn search_phase_receiver_closed(error: tokio::sync::broadcast::error::RecvError) -> bool {
    match error {
        tokio::sync::broadcast::error::RecvError::Lagged(skipped) => {
            warn!(
                "search phase broadcast receiver lagged; skipped {} packets",
                skipped
            );
            false
        }
        tokio::sync::broadcast::error::RecvError::Closed => true,
    }
}

/// Register traversal contact metadata with the RPC layer before sending.
///
/// Traversal frequently queries freshly discovered contacts before they are persisted in the
/// routing table, so the traversal itself must seed the RPC obfuscation cache with their Kad IDs.
pub(crate) fn register_traversal_identity(rpc: &RpcManager, contact: &TraversalContact) {
    if contact.id != NodeId::ZERO {
        rpc.register_peer_identity_if_absent(contact.addr, contact.id);
    }
    rpc.register_peer_version_if_higher(contact.addr, contact.version);
}

fn select_phase2_contacts<'a>(
    responded: &'a [TraversalContact],
    kind: &TraversalKind,
    target: NodeId,
    phase2_fanout: usize,
) -> Vec<&'a TraversalContact> {
    // MFC starts with up to 50 possible contacts and walks each closest
    // responder after the lookup stalls. The configured fanout is the explicit
    // ceiling; K is a routing-table bucket size, not a search-result fanout.
    responded
        .iter()
        .filter(|contact| {
            passes_search_tolerance(target, contact) && !kind.excludes_buddy_contact(contact)
        })
        .take(phase2_fanout)
        .collect()
}

/// Returns true once a pure node lookup has already locked in its closest `K` responders.
fn find_node_lookup_converged(candidates: &[TraversalCandidate]) -> bool {
    let closest_responded = candidates
        .iter()
        .filter(|candidate| candidate.state == CandidateState::Responded)
        .take(K)
        .collect::<Vec<_>>();
    let Some(threshold) = closest_responded.last().map(|candidate| candidate.distance) else {
        return false;
    };
    if closest_responded.len() < K {
        return false;
    }

    !candidates.iter().any(|candidate| {
        matches!(
            candidate.state,
            CandidateState::Pending | CandidateState::Inflight
        ) && candidate.distance <= threshold
    })
}

fn sanitize_res_contacts(
    contacts: &[ContactEntry],
    responder_addr: SocketAddr,
    max_contacts: usize,
    ip_filter: Option<&KadIpFilter>,
    local_endpoint: Option<SocketAddr>,
) -> Option<Vec<ContactEntry>> {
    if contacts.len() > max_contacts {
        return None;
    }

    let mut seen_ips = HashSet::new();
    let mut prefix_counts = HashMap::<u32, usize>::new();

    if let IpAddr::V4(ip) = responder_addr.ip() {
        seen_ips.insert(ip);
        *prefix_counts.entry(ipv4_prefix_24(ip)).or_insert(0) += 1;
    }

    let mut sanitized = Vec::with_capacity(contacts.len());
    for entry in contacts {
        if entry.node_id == NodeId::ZERO
            || local_endpoint == Some(SocketAddr::from((entry.ip_addr(), entry.udp_port)))
            || !contact_endpoint_allowed(entry.ip_addr(), entry.udp_port, entry.version, ip_filter)
        {
            continue;
        }

        let ip = entry.ip_addr();
        if !seen_ips.insert(ip) {
            continue;
        }

        // eMule rejects overly clustered RES answers by capping each /24 to two
        // contacts in one response and by treating the responder IP as already seen.
        // Reference: srchybrid/kademlia/kademlia/Search.cpp ProcessResponse.
        let prefix = ipv4_prefix_24(ip);
        let count = prefix_counts.entry(prefix).or_insert(0);
        if *count >= 2 {
            continue;
        }
        *count += 1;
        sanitized.push(entry.clone());
    }

    Some(sanitized)
}

/// Endpoint admission shared by lookup and bootstrap. Stock excludes Kad1
/// contacts and reserves UDP port 53 for peers that support obfuscation.
pub(crate) fn contact_endpoint_allowed(
    ip: Ipv4Addr,
    udp_port: u16,
    version: u8,
    ip_filter: Option<&KadIpFilter>,
) -> bool {
    !ip.is_unspecified()
        && udp_port != 0
        && version >= KADEMLIA_VERSION2_47A
        && (udp_port != 53 || version > KADEMLIA_VERSION5_48A)
        && ip_filter.is_none_or(|filter| !filter(ip))
}

pub(crate) fn passes_search_tolerance(target: NodeId, contact: &TraversalContact) -> bool {
    match contact.addr.ip() {
        IpAddr::V4(ip) if is_lan_ip(ip) => true,
        IpAddr::V4(_) => distance_high32(target.distance(&contact.id)) <= SEARCHTOLERANCE,
        IpAddr::V6(_) => false,
    }
}

fn distance_high32(distance: NodeId) -> u32 {
    // eMule compares SEARCHTOLERANCE against CUInt128::Get32BitChunk(0), and
    // our NodeId bytes are stored in the same little-endian-per-u32 chunk order
    // that goes on the wire. So the first chunk needs little-endian decoding.
    u32::from_le_bytes([distance.0[0], distance.0[1], distance.0[2], distance.0[3]])
}

fn is_lan_ip(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_loopback() || ip.is_link_local()
}

fn ipv4_prefix_24(ip: Ipv4Addr) -> u32 {
    u32::from_be_bytes(ip.octets()) & 0xFFFF_FF00
}

#[test]
fn incomplete_lookup_cannot_prove_pacing() {
    // A missing join disqualifies both otherwise conclusive outcomes.
    assert_eq!(LookupPacing::classify(2, 1, 0), LookupPacing::Inconclusive);
    assert_eq!(LookupPacing::classify(3, 1, 1), LookupPacing::Inconclusive);
}

#[cfg(test)]
mod tests;
