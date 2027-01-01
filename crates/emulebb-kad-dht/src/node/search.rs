use super::{DhtNode, contact_helpers::add_referred_contact};
use crate::error::DhtError;
use crate::node::concurrency::{SearchAcquireError, SearchPermit};
use crate::traversal::refresh::{NodeRefreshConfig, NodeRefreshOutcome, run_node_refresh_lookup};
use crate::traversal::{
    MoreResultsMode, TraversalConfig, TraversalContact, TraversalKind, run_traversal,
};
use crate::types::{
    FirewallCheckHelper, KadCallbackSearchDispatchOutcome, KadCallbackSearchNotDispatchedReason,
    KadSearchStartError, NoteResult, SearchResult, SourceResult,
};
use emulebb_kad_net::RpcWorkClass;
use emulebb_kad_proto::packet::{CallbackReq, FindBuddyReq};
use emulebb_kad_proto::{
    Ed2kHash, NodeId, SearchKeyReq, SearchSourceReq,
    constants::{
        K, SEARCHFINDBUDDY_LIFETIME_SECS, SEARCHFINDBUDDY_TOTAL, SEARCHFINDSOURCE_LIFETIME_SECS,
        SEARCHFINDSOURCE_TOTAL, STORE_STOP_GRACE_SECS,
    },
};
use emulebb_kad_routing::Contact;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

/// FINDBUDDY walk budget: the oracle lifetime (`SEARCHFINDBUDDY_LIFETIME` =
/// 100 s) minus the shared 20 s stop grace the search manager applies before
/// deletion (`SearchManager.cpp:322-325`). The trailing grace only drains late
/// replies in MFC; our `FINDBUDDY_RES` handling lives in the unsolicited
/// dispatch, so the walk itself ends at the stop mark.
const FIND_BUDDY_LOOKUP_TIMEOUT: Duration =
    Duration::from_secs(SEARCHFINDBUDDY_LIFETIME_SECS - STORE_STOP_GRACE_SECS);
const FIND_SOURCE_LOOKUP_TIMEOUT: Duration =
    Duration::from_secs(SEARCHFINDSOURCE_LIFETIME_SECS - STORE_STOP_GRACE_SECS);
type KeywordSearchStream = crate::search::KadSearchStream<SearchResult>;
type SourceSearchStream = crate::search::KadSearchStream<SourceResult>;
type NotesSearchStream = crate::search::KadSearchStream<NoteResult>;

impl DhtNode {
    /// Iterative node lookup. Returns up to K contacts closest to target.
    pub async fn lookup_nodes(&self, target: &NodeId) -> Result<Vec<TraversalContact>, DhtError> {
        self.lookup_nodes_with_class(target, RpcWorkClass::Interactive)
            .await
    }

    /// Iterative node lookup. Returns up to K contacts closest to target.
    pub async fn lookup_nodes_with_class(
        &self,
        target: &NodeId,
        work_class: RpcWorkClass,
    ) -> Result<Vec<TraversalContact>, DhtError> {
        // Oracle CSearchManager: drop a duplicate same-target lookup and cap the
        // number of concurrent traversals. The permit is held until the lookup
        // returns (or unwinds), releasing the slot + target on drop.
        let Ok(_permit) = self.try_acquire_search_permit(*target) else {
            return Ok(Vec::new());
        };
        let initial = self.closest_traversal_seed(target).await;

        let config = TraversalConfig {
            target: *target,
            search_kind: TraversalKind::FindNode,
            timeout: Duration::from_secs(45),
            response_grace: Duration::ZERO,
            query_timeout: Duration::from_secs(10),
            phase2_fanout: self.inner.config.search_phase2_fanout,
            more_results: MoreResultsMode::RecoveryOnly,
            cancel: CancellationToken::new(),
            result_tx: None,
            work_class,
            ip_filter: self.ip_filter(),
            res_contact_sink: Some(self.res_contact_sink()),
        };

        let result = run_traversal(&self.inner.rpc, initial, config).await;

        // Add discovered contacts to routing table
        {
            let mut rt = self.inner.routing_table.lock().await;
            for contact in &result.closest {
                let ip = match contact.addr.ip() {
                    IpAddr::V4(ip) => ip,
                    _ => continue,
                };
                // Prefer the real eD2k TCP port carried by the RES contact entry;
                // fall back to the UDP port only when the source advertised none
                // (tcp_port == 0), so a lookup-learned contact keeps the correct
                // eD2k endpoint instead of the UDP port.
                let tcp_port = if contact.tcp_port != 0 {
                    contact.tcp_port
                } else {
                    contact.addr.port()
                };
                let c = Contact::new(
                    contact.id,
                    ip,
                    contact.addr.port(),
                    tcp_port,
                    contact.version,
                );
                add_referred_contact(&mut rt, &self.inner.rpc, c);
            }
        }

        Ok(result.closest)
    }

    /// Bucket-refresh NODE lookup (oracle `CSearchManager::FindNode(target,
    /// false)` -> `CSearch` type NODE): one initial `KADEMLIA2_REQ` to the
    /// closest known contact, jump-start retries while silent, stop on the
    /// first `RES` (Search.cpp:194,373-387). Answered contacts reach the
    /// routing table through the RES-contact sink (oracle `AddUnfiltered`);
    /// there is no convergence walk. Only for the hourly zone refresh —
    /// value/store/bootstrap lookups keep [`Self::lookup_nodes_with_class`].
    pub async fn refresh_node_lookup(
        &self,
        target: &NodeId,
        work_class: RpcWorkClass,
    ) -> NodeRefreshOutcome {
        // Oracle CSearchManager::StartSearch drops a duplicate same-target
        // search (AlreadySearchingFor); the permit also caps concurrency.
        let Ok(_permit) = self.try_acquire_search_permit(*target) else {
            return NodeRefreshOutcome::default();
        };
        let initial = self.closest_traversal_seed(target).await;
        let mut config = NodeRefreshConfig::new(*target, work_class);
        config.ip_filter = self.ip_filter();
        config.res_contact_sink = Some(self.res_contact_sink());
        run_node_refresh_lookup(&self.inner.rpc, initial, config).await
    }

    /// Run NODEFWCHECKUDP. Its first valid reply supplies candidates to the
    /// firewall tester only, so a referral never becomes a UDP contact here.
    pub async fn discover_udp_firewall_helpers(&self) -> Vec<FirewallCheckHelper> {
        let target = NodeId::from_bytes(rand::random());
        let Ok(_permit) = self.try_acquire_search_permit(target) else {
            return Vec::new();
        };
        let initial = self.closest_traversal_seed(&target).await;
        let own_id = self.own_id();
        let bind_ip = self.bind_addr().ok().map(|addr| addr.ip());
        let public_ip = self.public_ip_for_udp_keys();
        let helpers = std::sync::Arc::new(parking_lot::Mutex::new(Vec::new()));
        let sink = std::sync::Arc::clone(&helpers);
        let mut config = NodeRefreshConfig::new(target, RpcWorkClass::Maintenance);
        config.ip_filter = self.ip_filter();
        config.res_contact_sink = Some(std::sync::Arc::new(move |entry| {
            let ip = entry.ip_addr();
            if entry.version >= 6
                && entry.tcp_port != 0
                && entry.node_id != own_id
                && bind_ip != Some(IpAddr::V4(ip))
                && public_ip != Some(ip)
            {
                sink.lock().push(FirewallCheckHelper {
                    id: entry.node_id,
                    ip,
                    udp_port: entry.udp_port,
                    tcp_port: entry.tcp_port,
                    kad_version: entry.version,
                });
            }
        }));
        run_node_refresh_lookup(&self.inner.rpc, initial, config).await;
        std::mem::take(&mut *helpers.lock())
    }

    /// Whether routing already knows this IPv4, regardless of port or node ID.
    pub async fn is_known_kad_ip(&self, ip: std::net::Ipv4Addr) -> bool {
        self.inner
            .routing_table
            .lock()
            .await
            .all_contacts()
            .iter()
            .any(|contact| contact.ip == ip)
    }

    /// Exclude ordinary UDP to a selected firewall tester until the round ends.
    pub fn reserve_fresh_udp_probe(
        &self,
        ip: IpAddr,
    ) -> Option<emulebb_kad_net::KadUdpProbeReservation> {
        self.inner.rpc.reserve_fresh_udp_probe(ip)
    }

    /// Identity for firewall operations that cannot span a lifecycle or IP change.
    #[must_use]
    pub fn udp_probe_binding(&self) -> (Option<std::net::Ipv4Addr>, u64) {
        (
            self.public_ip_for_udp_keys(),
            self.inner.rpc.udp_probe_epoch(),
        )
    }

    /// NODECOMPLETE self-lookup (oracle `CSearchManager::FindNode(GetKadID(),
    /// true)` -> `CSearch` type NODECOMPLETE, fired every 4 hours by
    /// `CKademlia::Process`, Kademlia.cpp:261-264). Unlike the feather-weight
    /// NODE refresh above, NODECOMPLETE is a full convergence walk:
    /// `CSearch::Go` fans out `ALPHA_QUERY` initial `KADEMLIA2_REQ`s
    /// (`iCount = (m_uType == NODE) ? 1 : min(ALPHA_QUERY, ...)`,
    /// Search.cpp:194), every `REQ` carries the NODE-family contact-count byte
    /// `KADEMLIA_FIND_NODE` (0x0B, Search.cpp:1643-1647), and a `RES` feeds
    /// closer candidates back into the walk instead of ending it (the
    /// stop-on-first-response path at Search.cpp:369-387 covers NODE and
    /// NODEFWCHECKUDP only; NODECOMPLETE runs the full response processing and
    /// counts answers, Search.cpp:515-518). That is exactly the
    /// [`Self::lookup_nodes_with_class`] traversal, whose 45 s budget matches
    /// the NODECOMPLETE hard lifetime (`SEARCHNODE_LIFETIME`, Defines.h:53).
    /// The oracle may delete the search earlier — 10 s old with >= 10 answers
    /// (`SEARCHNODECOMP_LIFETIME`/`SEARCHNODECOMP_TOTAL`,
    /// SearchManager.cpp:339-345, which also flips `SetPublish(true)`; our
    /// publish gating keys off bootstrap state instead) — while our walk ends
    /// on convergence, so the tail bookkeeping differs without changing which
    /// contacts get queried.
    pub async fn self_node_complete_lookup(
        &self,
        work_class: RpcWorkClass,
    ) -> Result<Vec<TraversalContact>, DhtError> {
        let own_id = self.inner.own_id;
        self.lookup_nodes_with_class(&own_id, work_class).await
    }

    /// FINDBUDDY buddy-acquisition walk (oracle `CSearchManager::FindBuddy` ->
    /// `CSearch` type FINDBUDDY): a full convergence lookup whose every
    /// `KADEMLIA2_REQ` requests the STORE contact count (`KADEMLIA_STORE` =
    /// 0x04, `Search.cpp:1653-1657`), followed by the jump-start action walk
    /// that sends the provided `KADEMLIA_FINDBUDDY_REQ` to each
    /// SEARCHTOLERANCE-passing responded contact (`Search.cpp:536,864-896`)
    /// up to `SEARCHFINDBUDDY_TOTAL` answers, all inside the oracle search
    /// lifetime minus its stop grace. `FINDBUDDY_RES` replies are consumed by
    /// the caller's unsolicited-packet dispatch, not collected here.
    ///
    /// Reserve the target before the caller starts the Buddy retry clock. The
    /// returned walk owns the slot, even if cancelled before its first poll.
    pub fn try_find_buddy_search(
        &self,
        request: FindBuddyReq,
        work_class: RpcWorkClass,
        refused_buddy_ips: HashSet<Ipv4Addr>,
    ) -> Result<impl Future<Output = ()> + Send + use<>, KadSearchStartError> {
        let walk = self.try_find_buddy_search_with_hints(
            request,
            work_class,
            refused_buddy_ips,
            Vec::new(),
            |_| false,
        )?;
        Ok(async move {
            let _ = walk.await;
        })
    }

    /// Keep half of the ordinary FINDBUDDY budget available to fresh contacts.
    pub const MAX_BUDDY_HINT_PROBES: usize = SEARCHFINDBUDDY_TOTAL / 2;

    /// A previous verified link may give an existing routing seed an early
    /// FINDBUDDY turn. The caller owns its identity and current route checks.
    /// Only actual sends consume turns or count toward unanswered history.
    pub fn try_find_buddy_search_with_hints<F>(
        &self,
        request: FindBuddyReq,
        work_class: RpcWorkClass,
        mut refused_buddy_ips: HashSet<Ipv4Addr>,
        hints: Vec<(SocketAddrV4, u16)>,
        may_dispatch: F,
    ) -> Result<impl Future<Output = Vec<SocketAddrV4>> + Send + use<F>, KadSearchStartError>
    where
        F: Fn(SocketAddrV4) -> bool + Send + Sync + 'static,
    {
        let target = request.buddy_id;
        let permit = self
            .try_acquire_search_permit(target)
            .map_err(|error| match error {
                SearchAcquireError::Duplicate => KadSearchStartError::DuplicateTarget,
                SearchAcquireError::Busy => KadSearchStartError::SearchCapacityBusy,
                SearchAcquireError::Closed => KadSearchStartError::SearchSemaphoreClosed,
            })?;
        let node = self.clone();
        Ok(async move {
            let _permit = permit;
            // A cooled IP can still answer routing queries. Include enough seed
            // contacts to leave room for replacement buddies beyond the closest K.
            let initial = node
                .closest_search_contacts(target, K.saturating_add(refused_buddy_ips.len()))
                .await;
            let started = tokio::time::Instant::now();
            let mut sent = Vec::new();
            if !hints.is_empty() {
                let deadline = started + Duration::from_secs(1);
                let filter = node.ip_filter();
                let packet = emulebb_kad_proto::KadPacket::FindBuddyReq(request.clone());
                for (endpoint, tcp_port) in hints {
                    if sent.len() >= Self::MAX_BUDDY_HINT_PROBES
                        || tokio::time::Instant::now() >= deadline
                    {
                        break;
                    }
                    let Some(contact) = initial.iter().find(|contact| {
                        contact.addr == std::net::SocketAddr::V4(endpoint)
                            && contact.tcp_port == tcp_port
                            && contact.id != NodeId::ZERO
                    }) else {
                        continue;
                    };
                    let ip = *endpoint.ip();
                    let allowed = || {
                        node.is_running()
                            && crate::traversal::contact_endpoint_allowed(
                                ip,
                                endpoint.port(),
                                contact.version,
                                filter.as_ref(),
                            )
                            && may_dispatch(endpoint)
                    };
                    if refused_buddy_ips.contains(&ip)
                        || !crate::traversal::passes_search_tolerance(target, contact)
                        || !allowed()
                    {
                        continue;
                    }
                    crate::traversal::register_traversal_identity(&node.inner.rpc, contact);
                    let send = node.inner.rpc.send_with_class_when(
                        contact.addr,
                        &packet,
                        work_class,
                        &allowed,
                    );
                    match tokio::time::timeout_at(deadline, send).await {
                        Ok(Ok(())) => {
                            refused_buddy_ips.insert(ip);
                            sent.push(endpoint);
                        }
                        Ok(Err(_)) => continue,
                        Err(_) => break,
                    }
                }
                tracing::debug!(sent = sent.len(), "Kad Buddy early candidate requests");
                if !sent.is_empty() {
                    // A prompt verified connection cancels the search. Silent
                    // candidates must never consume the normal lookup window.
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
            let config = TraversalConfig {
                target,
                search_kind: TraversalKind::FindBuddy {
                    request,
                    refused_buddy_ips,
                },
                timeout: FIND_BUDDY_LOOKUP_TIMEOUT.saturating_sub(started.elapsed()),
                response_grace: Duration::ZERO,
                query_timeout: Duration::from_secs(10),
                phase2_fanout: SEARCHFINDBUDDY_TOTAL - sent.len(),
                more_results: MoreResultsMode::RecoveryOnly,
                cancel: CancellationToken::new(),
                result_tx: None,
                work_class,
                ip_filter: node.ip_filter(),
                res_contact_sink: Some(node.res_contact_sink()),
            };
            let _ = run_traversal(&node.inner.rpc, initial, config).await;
            sent
        })
    }

    /// Locate an unknown buddy endpoint and send the source callback request to
    /// close contacts, matching MFC's `CSearch::FINDSOURCE` fallback.
    pub async fn find_source_search(&self, request: CallbackReq, work_class: RpcWorkClass) {
        let cancel = CancellationToken::new();
        let deadline = Instant::now() + FIND_SOURCE_LOOKUP_TIMEOUT;
        let _ = self
            .find_source_search_until(request, work_class, deadline, &cancel)
            .await;
    }

    /// Run FINDSOURCE under the caller's callback-ticket deadline and report
    /// whether any `KADEMLIA_CALLBACK_REQ` reached the local UDP socket.
    pub async fn find_source_search_until(
        &self,
        request: CallbackReq,
        work_class: RpcWorkClass,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> KadCallbackSearchDispatchOutcome {
        if cancel.is_cancelled() {
            return KadCallbackSearchDispatchOutcome::NotDispatched {
                reason: KadCallbackSearchNotDispatchedReason::Cancelled,
            };
        }
        let now = Instant::now();
        if now >= deadline {
            return KadCallbackSearchDispatchOutcome::NotDispatched {
                reason: KadCallbackSearchNotDispatchedReason::DeadlineElapsed,
            };
        }
        let target = request.buddy_id;
        let _permit = match self.try_acquire_search_permit(target) {
            Ok(permit) => permit,
            Err(error) => {
                let reason = match error {
                    SearchAcquireError::Duplicate => {
                        KadCallbackSearchNotDispatchedReason::DuplicateTarget
                    }
                    SearchAcquireError::Busy => {
                        KadCallbackSearchNotDispatchedReason::SearchCapacityBusy
                    }
                    SearchAcquireError::Closed => {
                        KadCallbackSearchNotDispatchedReason::SearchSemaphoreClosed
                    }
                };
                return KadCallbackSearchDispatchOutcome::NotDispatched { reason };
            }
        };
        let initial = self
            .closest_search_contacts(target, SEARCHFINDSOURCE_TOTAL)
            .await;
        if cancel.is_cancelled() {
            return KadCallbackSearchDispatchOutcome::NotDispatched {
                reason: KadCallbackSearchNotDispatchedReason::Cancelled,
            };
        }
        let now = Instant::now();
        if now >= deadline {
            return KadCallbackSearchDispatchOutcome::NotDispatched {
                reason: KadCallbackSearchNotDispatchedReason::DeadlineElapsed,
            };
        }
        let config = TraversalConfig {
            target,
            search_kind: TraversalKind::FindSource { request },
            timeout: FIND_SOURCE_LOOKUP_TIMEOUT.min(deadline.saturating_duration_since(now)),
            response_grace: Duration::ZERO,
            query_timeout: Duration::from_secs(10),
            phase2_fanout: SEARCHFINDSOURCE_TOTAL,
            more_results: MoreResultsMode::RecoveryOnly,
            cancel: cancel.clone(),
            result_tx: None,
            work_class,
            ip_filter: self.ip_filter(),
            res_contact_sink: Some(self.res_contact_sink()),
        };
        let result = run_traversal(&self.inner.rpc, initial, config).await;
        if result.phase2_dispatch.sent != 0 {
            return KadCallbackSearchDispatchOutcome::Dispatched {
                request_count: result.phase2_dispatch.sent,
            };
        }
        let reason = if cancel.is_cancelled() {
            KadCallbackSearchNotDispatchedReason::Cancelled
        } else if Instant::now() >= deadline {
            KadCallbackSearchNotDispatchedReason::DeadlineElapsed
        } else if result.phase2_dispatch.attempted != 0 {
            KadCallbackSearchNotDispatchedReason::SendFailed
        } else {
            KadCallbackSearchNotDispatchedReason::NoRespondingContacts
        };
        KadCallbackSearchDispatchOutcome::NotDispatched { reason }
    }

    /// Maintenance and direct node lookups retain their K-entry seed.
    async fn closest_traversal_seed(&self, target: &NodeId) -> Vec<TraversalContact> {
        let rt = self.inner.routing_table.lock().await;
        crate::traversal::routing_seeds(&rt, target, K)
    }

    /// Search by keyword hash. Returns a Stream of results.
    pub async fn search_keywords(
        &self,
        target: NodeId,
    ) -> Result<KeywordSearchStream, KadSearchStartError> {
        self.search_keywords_with_cancel(target, CancellationToken::new())
            .await
    }

    pub async fn search_keywords_with_cancel(
        &self,
        target: NodeId,
        cancel: CancellationToken,
    ) -> Result<KeywordSearchStream, KadSearchStartError> {
        self.search_keywords_with_cancel_and_class(target, cancel, RpcWorkClass::Interactive)
            .await
    }

    pub async fn search_keywords_with_cancel_and_class(
        &self,
        target: NodeId,
        cancel: CancellationToken,
        work_class: RpcWorkClass,
    ) -> Result<KeywordSearchStream, KadSearchStartError> {
        self.search_keyword_request_with_cancel_and_class(
            SearchKeyReq {
                target,
                start_position: 0,
                restrictive_payload: Vec::new(),
            },
            cancel,
            work_class,
        )
        .await
    }

    /// Replay a full Kad keyword request shape harvested from the network.
    pub async fn search_keyword_request(
        &self,
        request: SearchKeyReq,
    ) -> Result<KeywordSearchStream, KadSearchStartError> {
        self.search_keyword_request_with_cancel_and_class(
            request,
            CancellationToken::new(),
            RpcWorkClass::Interactive,
        )
        .await
    }

    pub async fn search_keyword_request_with_cancel(
        &self,
        request: SearchKeyReq,
        cancel: CancellationToken,
    ) -> Result<KeywordSearchStream, KadSearchStartError> {
        self.search_keyword_request_with_cancel_and_class(
            request,
            cancel,
            RpcWorkClass::Interactive,
        )
        .await
    }

    pub async fn search_keyword_request_with_cancel_and_class(
        &self,
        request: SearchKeyReq,
        cancel: CancellationToken,
        work_class: RpcWorkClass,
    ) -> Result<KeywordSearchStream, KadSearchStartError> {
        self.search_keyword_request_with_phase2_fanout_and_cancel_and_class(
            request,
            self.inner.config.search_phase2_fanout,
            cancel,
            work_class,
        )
        .await
    }

    /// Replay a harvested Kad keyword request shape with an explicit phase-2
    /// responder ceiling.
    pub async fn search_keyword_request_with_phase2_fanout_and_cancel(
        &self,
        request: SearchKeyReq,
        phase2_fanout: usize,
        cancel: CancellationToken,
    ) -> Result<KeywordSearchStream, KadSearchStartError> {
        self.search_keyword_request_with_phase2_fanout_and_cancel_and_class(
            request,
            phase2_fanout,
            cancel,
            RpcWorkClass::Interactive,
        )
        .await
    }

    /// Replay a harvested Kad keyword request shape with an explicit phase-2
    /// responder ceiling and outbound work class.
    pub async fn search_keyword_request_with_phase2_fanout_and_cancel_and_class(
        &self,
        request: SearchKeyReq,
        phase2_fanout: usize,
        cancel: CancellationToken,
        work_class: RpcWorkClass,
    ) -> Result<KeywordSearchStream, KadSearchStartError> {
        self.start_keyword_search(request, None, phase2_fanout, cancel, work_class)
            .await
    }

    /// Interactive searches know their primary filename word. Keep it off the
    /// wire and check it before allocating a result slot. A replay knows only
    /// the target hash and must not invent a primary word.
    pub async fn search_keyword_request_with_primary(
        &self,
        request: SearchKeyReq,
        primary: String,
        cancel: CancellationToken,
    ) -> Result<KeywordSearchStream, KadSearchStartError> {
        self.start_keyword_search(
            request,
            Some(primary),
            self.inner.config.search_phase2_fanout,
            cancel,
            RpcWorkClass::Interactive,
        )
        .await
    }

    async fn start_keyword_search(
        &self,
        request: SearchKeyReq,
        primary: Option<String>,
        phase2_fanout: usize,
        cancel: CancellationToken,
        work_class: RpcWorkClass,
    ) -> Result<KeywordSearchStream, KadSearchStartError> {
        let target = request.target;
        let (initial, permit) = self
            .prepare_search_start(target, phase2_fanout, &cancel)
            .await?;
        Ok(crate::search::search_keywords_by_request(
            self.inner.rpc.clone(),
            initial,
            request,
            primary,
            self.inner.config.keyword_search_timeout,
            self.inner.config.keyword_result_cap,
            phase2_fanout,
            cancel,
            work_class,
            self.ip_filter(),
            Some(self.res_contact_sink()),
            permit,
        ))
    }

    /// Search for file sources. Returns a Stream of results.
    pub async fn search_sources(
        &self,
        file_hash: Ed2kHash,
        file_size: u64,
    ) -> Result<SourceSearchStream, KadSearchStartError> {
        self.search_sources_with_cancel(file_hash, file_size, CancellationToken::new())
            .await
    }

    pub async fn search_sources_with_cancel(
        &self,
        file_hash: Ed2kHash,
        file_size: u64,
        cancel: CancellationToken,
    ) -> Result<SourceSearchStream, KadSearchStartError> {
        self.search_sources_with_cancel_and_class(
            file_hash,
            file_size,
            cancel,
            RpcWorkClass::Interactive,
        )
        .await
    }

    pub async fn search_sources_with_cancel_and_class(
        &self,
        file_hash: Ed2kHash,
        file_size: u64,
        cancel: CancellationToken,
        work_class: RpcWorkClass,
    ) -> Result<SourceSearchStream, KadSearchStartError> {
        self.search_source_request_with_phase2_fanout_and_cancel_and_class(
            SearchSourceReq {
                target: NodeId::from_be_bytes(file_hash.0),
                start_position: 0,
                size: file_size,
            },
            self.inner.config.search_phase2_fanout,
            cancel,
            work_class,
        )
        .await
    }

    /// Replay a full Kad source request shape harvested from the network.
    pub async fn search_source_request(
        &self,
        request: SearchSourceReq,
    ) -> Result<SourceSearchStream, KadSearchStartError> {
        self.search_source_request_with_cancel_and_class(
            request,
            CancellationToken::new(),
            RpcWorkClass::Interactive,
        )
        .await
    }

    pub async fn search_source_request_with_cancel(
        &self,
        request: SearchSourceReq,
        cancel: CancellationToken,
    ) -> Result<SourceSearchStream, KadSearchStartError> {
        self.search_source_request_with_cancel_and_class(request, cancel, RpcWorkClass::Interactive)
            .await
    }

    pub async fn search_source_request_with_cancel_and_class(
        &self,
        request: SearchSourceReq,
        cancel: CancellationToken,
        work_class: RpcWorkClass,
    ) -> Result<SourceSearchStream, KadSearchStartError> {
        self.search_source_request_with_phase2_fanout_and_cancel_and_class(
            request,
            self.inner.config.search_phase2_fanout,
            cancel,
            work_class,
        )
        .await
    }

    /// Search for file sources with an explicit phase-2 responder ceiling while
    /// preserving the full request shape.
    pub async fn search_source_request_with_phase2_fanout_and_cancel(
        &self,
        request: SearchSourceReq,
        phase2_fanout: usize,
        cancel: CancellationToken,
    ) -> Result<SourceSearchStream, KadSearchStartError> {
        self.search_source_request_with_phase2_fanout_and_cancel_and_class(
            request,
            phase2_fanout,
            cancel,
            RpcWorkClass::Interactive,
        )
        .await
    }

    /// Search for file sources with an explicit phase-2 responder ceiling while
    /// preserving the full request shape and work class.
    pub async fn search_source_request_with_phase2_fanout_and_cancel_and_class(
        &self,
        request: SearchSourceReq,
        phase2_fanout: usize,
        cancel: CancellationToken,
        work_class: RpcWorkClass,
    ) -> Result<SourceSearchStream, KadSearchStartError> {
        let target = request.target;
        let (initial, permit) = self
            .prepare_search_start(target, phase2_fanout, &cancel)
            .await?;
        Ok(crate::search::search_sources_by_request(
            self.inner.rpc.clone(),
            initial,
            request,
            self.inner.config.source_search_timeout,
            self.inner.config.source_result_cap,
            phase2_fanout,
            cancel,
            work_class,
            self.ip_filter(),
            Some(self.res_contact_sink()),
            permit,
        ))
    }

    /// Search for file sources with an explicit phase-2 responder ceiling.
    pub async fn search_sources_with_phase2_fanout_and_cancel(
        &self,
        file_hash: Ed2kHash,
        file_size: u64,
        phase2_fanout: usize,
        cancel: CancellationToken,
    ) -> Result<SourceSearchStream, KadSearchStartError> {
        self.search_source_request_with_phase2_fanout_and_cancel(
            SearchSourceReq {
                target: NodeId::from_be_bytes(file_hash.0),
                start_position: 0,
                size: file_size,
            },
            phase2_fanout,
            cancel,
        )
        .await
    }

    /// Search for notes/ratings. Returns a Stream of results.
    pub async fn search_notes(
        &self,
        file_hash: Ed2kHash,
        file_size: u64,
    ) -> Result<NotesSearchStream, KadSearchStartError> {
        self.search_notes_with_cancel(file_hash, file_size, CancellationToken::new())
            .await
    }

    pub async fn search_notes_with_cancel(
        &self,
        file_hash: Ed2kHash,
        file_size: u64,
        cancel: CancellationToken,
    ) -> Result<NotesSearchStream, KadSearchStartError> {
        self.search_notes_with_cancel_and_class(
            file_hash,
            file_size,
            cancel,
            RpcWorkClass::Interactive,
        )
        .await
    }

    pub async fn search_notes_with_cancel_and_class(
        &self,
        file_hash: Ed2kHash,
        file_size: u64,
        cancel: CancellationToken,
        work_class: RpcWorkClass,
    ) -> Result<NotesSearchStream, KadSearchStartError> {
        self.search_notes_with_phase2_fanout_and_cancel_and_class(
            file_hash,
            file_size,
            self.inner.config.search_phase2_fanout,
            cancel,
            work_class,
        )
        .await
    }

    /// Search for notes/ratings with an explicit phase-2 responder ceiling.
    pub async fn search_notes_with_phase2_fanout_and_cancel(
        &self,
        file_hash: Ed2kHash,
        file_size: u64,
        phase2_fanout: usize,
        cancel: CancellationToken,
    ) -> Result<NotesSearchStream, KadSearchStartError> {
        self.search_notes_with_phase2_fanout_and_cancel_and_class(
            file_hash,
            file_size,
            phase2_fanout,
            cancel,
            RpcWorkClass::Interactive,
        )
        .await
    }

    /// Search for notes/ratings with an explicit phase-2 responder ceiling and work class.
    pub async fn search_notes_with_phase2_fanout_and_cancel_and_class(
        &self,
        file_hash: Ed2kHash,
        file_size: u64,
        phase2_fanout: usize,
        cancel: CancellationToken,
        work_class: RpcWorkClass,
    ) -> Result<NotesSearchStream, KadSearchStartError> {
        let target = NodeId::from_be_bytes(file_hash.0);
        let (initial, permit) = self
            .prepare_search_start(target, phase2_fanout, &cancel)
            .await?;
        Ok(crate::search::search_notes(
            self.inner.rpc.clone(),
            initial,
            crate::search::NotesSearchRequest {
                file_hash,
                file_size,
                requester_id: self.inner.own_id,
            },
            self.inner.config.notes_search_timeout,
            self.inner.config.notes_result_cap,
            phase2_fanout,
            cancel,
            work_class,
            self.ip_filter(),
            Some(self.res_contact_sink()),
            permit,
        ))
    }

    /// Validate one search start before constructing its result stream.
    async fn prepare_search_start(
        &self,
        target: NodeId,
        phase2_fanout: usize,
        cancel: &CancellationToken,
    ) -> Result<(Vec<TraversalContact>, SearchPermit), KadSearchStartError> {
        if cancel.is_cancelled() {
            return Err(KadSearchStartError::Cancelled);
        }
        let initial = tokio::select! {
            _ = cancel.cancelled() => return Err(KadSearchStartError::Cancelled),
            initial = self.closest_search_contacts(target, phase2_fanout) => initial,
        };
        if initial.is_empty() {
            return Err(KadSearchStartError::NoRoutingContacts);
        }
        let permit = self
            .try_acquire_search_permit(target)
            .map_err(|error| match error {
                SearchAcquireError::Duplicate => KadSearchStartError::DuplicateTarget,
                SearchAcquireError::Busy => KadSearchStartError::SearchCapacityBusy,
                SearchAcquireError::Closed => KadSearchStartError::SearchSemaphoreClosed,
            })?;
        if cancel.is_cancelled() {
            return Err(KadSearchStartError::Cancelled);
        }
        Ok((initial, permit))
    }

    /// Returns the routing-table contacts used to seed one Kad search walk.
    async fn closest_search_contacts(
        &self,
        target: NodeId,
        phase2_fanout: usize,
    ) -> Vec<TraversalContact> {
        let rt = self.inner.routing_table.lock().await;
        crate::traversal::routing_seeds(
            &rt,
            &target,
            phase2_fanout.max(crate::traversal::SEARCH_SEEDS),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{FIND_BUDDY_LOOKUP_TIMEOUT, FIND_SOURCE_LOOKUP_TIMEOUT};
    use crate::{
        DhtConfig, DhtNode, KadCallbackSearchDispatchOutcome, KadCallbackSearchNotDispatchedReason,
        KadSearchStartError,
    };
    use emulebb_kad_net::RpcWorkClass;
    use emulebb_kad_proto::{
        CallbackReq, Ed2kHash, KadPacket, NodeId, constants::KADEMLIA_FIND_NODE,
        packet::Res as KadRes,
    };
    use emulebb_kad_routing::Contact;
    use std::net::{IpAddr, SocketAddr};
    use std::time::{Duration, Instant};
    use tokio_util::sync::CancellationToken;

    /// FINDBUDDY honors the oracle 100 s search lifetime with the shared 20 s
    /// stop grace (`SEARCHFINDBUDDY_LIFETIME - SEC(20)`,
    /// `SearchManager.cpp:322-325`): the walk budget is exactly 80 s.
    #[test]
    fn find_buddy_walk_budget_is_lifetime_minus_stop_grace() {
        assert_eq!(FIND_BUDDY_LOOKUP_TIMEOUT.as_secs(), 80);
    }

    #[test]
    fn find_source_walk_budget_is_lifetime_minus_stop_grace() {
        assert_eq!(FIND_SOURCE_LOOKUP_TIMEOUT.as_secs(), 25);
    }

    async fn empty_test_dht() -> DhtNode {
        DhtNode::new(DhtConfig {
            bind_addr: Some(SocketAddr::new(IpAddr::V4(crate::test_bind_ip()), 0)),
            obfuscation_enabled: false,
            ..DhtConfig::default()
        })
        .await
        .unwrap()
    }

    fn callback_request(target: NodeId) -> CallbackReq {
        CallbackReq {
            buddy_id: target,
            file_hash: Ed2kHash::from_bytes([0x44; 16]),
            tcp_port: 4662,
            crypt: None,
        }
    }

    #[tokio::test]
    async fn every_public_search_kind_reports_no_routing_contacts() {
        let dht = empty_test_dht().await;
        let keyword_error = dht
            .search_keywords(NodeId::from_bytes([0x31; 16]))
            .await
            .err();
        assert_eq!(keyword_error, Some(KadSearchStartError::NoRoutingContacts));
        let source_error = dht
            .search_sources(Ed2kHash::from_bytes([0x32; 16]), 1024)
            .await
            .err();
        assert_eq!(source_error, Some(KadSearchStartError::NoRoutingContacts));
        let notes_error = dht
            .search_notes(Ed2kHash::from_bytes([0x33; 16]), 1024)
            .await
            .err();
        assert_eq!(notes_error, Some(KadSearchStartError::NoRoutingContacts));
    }

    #[tokio::test]
    async fn search_start_cancels_while_waiting_for_routing_authority() {
        let dht = empty_test_dht().await;
        let target = NodeId::from_bytes([0x35; 16]);
        dht.add_contact(Contact::new(
            NodeId::from_bytes([0x42; 16]),
            crate::test_bind_ip(),
            42002,
            42003,
            9,
        ))
        .await
        .unwrap();

        let guard = dht.inner.routing_table.lock().await;
        let cancel = CancellationToken::new();
        let start_task = tokio::spawn({
            let dht = dht.clone();
            let cancel = cancel.clone();
            async move { dht.prepare_search_start(target, 50, &cancel).await.err() }
        });
        tokio::task::yield_now().await;
        cancel.cancel();
        let error = tokio::time::timeout(Duration::from_secs(1), start_task)
            .await
            .expect("cancelled start exits without routing lock release")
            .unwrap();
        assert_eq!(error, Some(KadSearchStartError::Cancelled));
        drop(guard);
    }

    #[tokio::test]
    async fn search_seed_waits_for_routing_lock_instead_of_becoming_empty() {
        let dht = empty_test_dht().await;
        let target = NodeId::from_bytes([0x32; 16]);
        dht.add_contact(Contact::new(
            NodeId::from_bytes([0x41; 16]),
            crate::test_bind_ip(),
            42000,
            42001,
            9,
        ))
        .await
        .unwrap();

        let guard = dht.inner.routing_table.lock().await;
        let seed_task = tokio::spawn({
            let dht = dht.clone();
            async move { dht.closest_search_contacts(target, 50).await }
        });
        tokio::task::yield_now().await;
        assert!(
            !seed_task.is_finished(),
            "routing contention must wait, not synthesize an empty seed"
        );

        drop(guard);
        let seed = tokio::time::timeout(Duration::from_secs(1), seed_task)
            .await
            .expect("seed acquisition resumes after routing lock release")
            .unwrap();
        assert_eq!(seed.len(), 1);
    }

    #[tokio::test]
    async fn public_search_start_preserves_duplicate_and_capacity_rejections() {
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(SocketAddr::new(IpAddr::V4(crate::test_bind_ip()), 0)),
            obfuscation_enabled: false,
            max_concurrent_searches: 2,
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        dht.add_contact(Contact::new(
            NodeId::from_bytes([0x41; 16]),
            crate::test_bind_ip(),
            42000,
            42001,
            9,
        ))
        .await
        .unwrap();

        let first_target = NodeId::from_bytes([0x33; 16]);
        let _first_permit = dht
            .try_acquire_search_permit(first_target)
            .expect("reserve first search slot");
        let duplicate = dht.search_keywords(first_target).await.err();
        assert_eq!(duplicate, Some(KadSearchStartError::DuplicateTarget));

        let other_target = NodeId::from_bytes([0x34; 16]);
        let _second_permit = dht
            .try_acquire_search_permit(other_target)
            .expect("reserve second search slot");
        let busy = dht
            .search_keywords(NodeId::from_bytes([0x36; 16]))
            .await
            .err();
        assert_eq!(busy, Some(KadSearchStartError::SearchCapacityBusy));
    }

    #[tokio::test]
    async fn public_search_start_reports_closed_scheduler() {
        let dht = empty_test_dht().await;
        dht.add_contact(Contact::new(
            NodeId::from_bytes([0x43; 16]),
            crate::test_bind_ip(),
            42004,
            42005,
            9,
        ))
        .await
        .unwrap();
        dht.inner.search_concurrency.close();

        let error = dht
            .search_keywords(NodeId::from_bytes([0x37; 16]))
            .await
            .err();
        assert_eq!(error, Some(KadSearchStartError::SearchSemaphoreClosed));
    }

    #[tokio::test]
    async fn find_source_dispatch_reports_preflight_stops_and_no_route() {
        let dht = empty_test_dht().await;
        let target = NodeId::from_bytes([0x52; 16]);
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        assert_eq!(
            dht.find_source_search_until(
                callback_request(target),
                RpcWorkClass::Interactive,
                Instant::now() + Duration::from_secs(5),
                &cancelled,
            )
            .await,
            KadCallbackSearchDispatchOutcome::NotDispatched {
                reason: KadCallbackSearchNotDispatchedReason::Cancelled,
            }
        );

        assert_eq!(
            dht.find_source_search_until(
                callback_request(target),
                RpcWorkClass::Interactive,
                Instant::now()
                    .checked_sub(Duration::from_secs(1))
                    .expect("representable past instant"),
                &CancellationToken::new(),
            )
            .await,
            KadCallbackSearchDispatchOutcome::NotDispatched {
                reason: KadCallbackSearchNotDispatchedReason::DeadlineElapsed,
            }
        );

        assert_eq!(
            dht.find_source_search_until(
                callback_request(target),
                RpcWorkClass::Interactive,
                Instant::now() + Duration::from_secs(5),
                &CancellationToken::new(),
            )
            .await,
            KadCallbackSearchDispatchOutcome::NotDispatched {
                reason: KadCallbackSearchNotDispatchedReason::NoRespondingContacts,
            }
        );
    }

    #[tokio::test]
    async fn find_source_dispatch_counts_callback_sent_before_cancellation() {
        let bind_ip = crate::test_bind_ip();
        let peer = tokio::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(bind_ip), 0))
            .await
            .unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let dht = empty_test_dht().await;
        let _handle = dht.start();
        let target = NodeId::from_bytes([0x52; 16]);
        dht.add_contact(Contact::new(
            NodeId::from_bytes([0x42; 16]),
            bind_ip,
            peer_addr.port(),
            4662,
            9,
        ))
        .await
        .unwrap();
        let cancel = CancellationToken::new();
        let task = tokio::spawn({
            let dht = dht.clone();
            let cancel = cancel.clone();
            async move {
                dht.find_source_search_until(
                    callback_request(target),
                    RpcWorkClass::Interactive,
                    Instant::now() + Duration::from_secs(10),
                    &cancel,
                )
                .await
            }
        });

        let mut buf = [0u8; 512];
        let (len, from) = tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buf))
            .await
            .expect("FINDSOURCE lookup request")
            .unwrap();
        let KadPacket::Req(req) = KadPacket::decode(&buf[..len]).unwrap() else {
            panic!("FINDSOURCE must begin with a Kad lookup request")
        };
        assert_eq!(req.target, target);
        peer.send_to(
            &KadPacket::Res(KadRes {
                target,
                contacts: Vec::new(),
            })
            .encode()
            .unwrap(),
            from,
        )
        .await
        .unwrap();

        let (len, _) = tokio::time::timeout(Duration::from_secs(6), peer.recv_from(&mut buf))
            .await
            .expect("KADEMLIA_CALLBACK_REQ dispatch")
            .unwrap();
        assert!(matches!(
            KadPacket::decode(&buf[..len]).unwrap(),
            KadPacket::CallbackReq(_)
        ));
        cancel.cancel();
        assert_eq!(
            task.await.unwrap(),
            KadCallbackSearchDispatchOutcome::Dispatched { request_count: 1 }
        );
    }

    #[tokio::test]
    async fn firewall_lookup_keeps_referrals_out_of_routing() {
        let bind_ip = crate::test_bind_ip();
        let peer = tokio::net::UdpSocket::bind((bind_ip, 0)).await.unwrap();
        let dht = empty_test_dht().await;
        let receiver = dht.start();
        dht.add_contact(Contact::new(
            NodeId::from_bytes([0x42; 16]),
            bind_ip,
            peer.local_addr().unwrap().port(),
            4662,
            9,
        ))
        .await
        .unwrap();
        let lookup = tokio::spawn({
            let dht = dht.clone();
            async move { dht.discover_udp_firewall_helpers().await }
        });
        let mut data = [0; 512];
        let (size, from) = tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut data))
            .await
            .unwrap()
            .unwrap();
        let KadPacket::Req(request) = KadPacket::decode(&data[..size]).unwrap() else {
            panic!("firewall discovery must send a NODE lookup");
        };
        let candidate = std::net::Ipv4Addr::new(192, 0, 2, 15);
        let reply = KadPacket::Res(KadRes {
            target: request.target,
            contacts: vec![emulebb_kad_proto::ContactEntry {
                node_id: NodeId::from_bytes([0x43; 16]),
                ip: u32::from(candidate),
                udp_port: 4672,
                tcp_port: 4662,
                version: 9,
            }],
        });
        peer.send_to(&reply.encode().unwrap(), from).await.unwrap();
        let helpers = tokio::time::timeout(Duration::from_secs(3), lookup)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(helpers.len(), 1);
        assert_eq!(helpers[0].ip, candidate);
        assert_eq!(helpers[0].tcp_port, 4662);
        assert!(!dht.is_known_kad_ip(candidate).await);
        assert!(dht.reserve_fresh_udp_probe(candidate.into()).is_some());
        receiver.abort();
    }

    /// The 4-hour NODECOMPLETE self-lookup targets our own KadID with the
    /// NODE-family contact-count byte (`KADEMLIA_FIND_NODE`).
    #[tokio::test]
    async fn self_node_complete_lookup_sends_find_node_req_for_own_id() {
        let bind_ip = crate::test_bind_ip();
        let peer = tokio::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(bind_ip), 0))
            .await
            .unwrap();
        let peer_addr = peer.local_addr().unwrap();

        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(SocketAddr::new(IpAddr::V4(bind_ip), 0)),
            obfuscation_enabled: false,
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let _handle = dht.start();
        dht.add_contact(Contact::new(
            NodeId::from_bytes([0x42; 16]),
            bind_ip,
            peer_addr.port(),
            4662,
            9,
        ))
        .await
        .unwrap();

        let own_id = dht.own_id();
        let lookup = tokio::spawn({
            let dht = dht.clone();
            async move {
                dht.self_node_complete_lookup(RpcWorkClass::Maintenance)
                    .await
            }
        });

        let mut buf = [0u8; 512];
        let (len, from) = tokio::time::timeout(Duration::from_secs(10), peer.recv_from(&mut buf))
            .await
            .expect("self-lookup REQ should arrive")
            .unwrap();
        let KadPacket::Req(req) = KadPacket::decode(&buf[..len]).unwrap() else {
            panic!("self-lookup must send a KADEMLIA2_REQ");
        };
        assert_eq!(req.count, KADEMLIA_FIND_NODE, "NODECOMPLETE count byte");
        assert_eq!(req.target, own_id, "self-lookup targets our own KadID");

        // Answer with an empty RES so the walk converges and returns.
        let res = KadPacket::Res(KadRes {
            target: own_id,
            contacts: Vec::new(),
        })
        .encode()
        .unwrap();
        peer.send_to(&res, from).await.unwrap();
        let closest = tokio::time::timeout(Duration::from_secs(30), lookup)
            .await
            .expect("self-lookup should finish once the pool is exhausted")
            .unwrap()
            .unwrap();
        assert_eq!(closest.len(), 1, "the sole responder is the closest set");
    }
}
