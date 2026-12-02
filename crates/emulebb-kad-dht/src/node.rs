//! Stateful Kad node runtime built on top of routing, transport, and traversal.
//!
//! `DhtNode` owns the local node identity, the routing table, and the RPC
//! manager. Public methods here represent observable protocol operations such as
//! bootstrap, lookup, search, and publish, so their docs should explain the
//! wire-facing role of each call rather than only the local implementation.

mod bootstrap;
pub(crate) mod concurrency;
mod config;
mod contact_helpers;
mod legacy_challenge;
mod persistence;
mod publish;
mod routing;
mod search;
mod transport;

use concurrency::SearchConcurrency;
use legacy_challenge::LegacyChallengeTracker;

pub use config::DhtConfig;
use contact_helpers::expire_contact_for_massive_flood;
pub use persistence::{
    RoutingKeyProjection, RoutingProjection, RoutingProjectionToken, RoutingRestoreOutcome,
    RoutingSnapshotContact,
};
pub use routing::{HelloRoutingMutation, HelloRoutingOutcome, HelloRoutingUnchangedReason};

use crate::error::DhtError;
use emulebb_kad_net::{
    ForeignDatagramHandler, ObfuscationLayer, ReceivedKadPacket, RpcConfig, RpcManager,
    RpcObservabilitySnapshot, UdpTransport,
};
use emulebb_kad_proto::{KadUdpKey, NodeId};
use emulebb_kad_routing::{Contact, RoutingTable};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::SystemTime;
use tokio::sync::Mutex;
use tokio::sync::broadcast;
use tokio::sync::mpsc;

struct DhtInner {
    own_id: NodeId,
    routing_table: Arc<Mutex<RoutingTable>>,
    rpc: RpcManager,
    transport: UdpTransport,
    /// Our current public IPv4 as a network-order numeric value (`0` =
    /// unknown). Peer UDP keys loaded from disk are exposed to the RPC layer
    /// only when their saved binding matches this value.
    current_public_ip: Arc<AtomicU32>,
    /// Serializes public-address/key-map transitions with durable snapshots.
    key_binding_gate: Mutex<()>,
    persistence_sealed: std::sync::atomic::AtomicBool,
    config: DhtConfig,
    /// Per-target dedup + bounded concurrency for search/publish traversals
    /// (oracle `CSearchManager::AlreadySearchingFor` + the concurrent-search
    /// cap). Acquired around every `run_traversal` invocation.
    search_concurrency: SearchConcurrency,
    bootstrapped: std::sync::atomic::AtomicBool,
    bootstrap_sweep: StdMutex<bootstrap::BootstrapSweep>,
    /// Pending pre-v8 contact-verification challenges (oracle
    /// `CPacketTracking::listChallengeRequests`).
    legacy_challenges: Mutex<LegacyChallengeTracker>,
    /// Optional per-`RES`-contact ip-filter hook, bridged from the live ed2k
    /// `IpFilter` by core at startup (set once). Applied in traversal's
    /// `sanitize_res_contacts` (oracle KademliaUDPListener.cpp:830-857).
    ip_filter: std::sync::OnceLock<crate::traversal::KadIpFilter>,
    /// Sender side of the RES-contact ingestion channel (oracle `AddUnfiltered`):
    /// every good RES contact learned during any traversal is forwarded here and
    /// drained into the routing table by the node's ingestion task.
    res_contact_tx: mpsc::UnboundedSender<LearnedResContact>,
    res_contact_drain: tokio::task::AbortHandle,
}

/// Non-owning identity for fencing operations against a retired runtime.
pub struct DhtInstance(std::sync::Weak<DhtInner>);

impl DhtInstance {
    pub fn matches(&self, node: &DhtNode) -> bool {
        self.0.ptr_eq(&Arc::downgrade(&node.inner))
    }
}

/// A good `KADEMLIA2_RES` contact learned during traversal, carried over the
/// ingestion channel to the routing-table drain task (oracle `AddUnfiltered`).
#[derive(Debug, Clone, Copy)]
struct LearnedResContact {
    id: NodeId,
    ip: Ipv4Addr,
    udp_port: u16,
    tcp_port: u16,
    version: u8,
}

/// Routing-table contact counts for the `kad_event` `routing_summary`
/// diagnostic. Mirrors the oracle `SKadContactSummary` `total` / `verified` /
/// `with_udp_key` fields used by the master's `LogRoutingSummary`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KadRoutingSummaryCounts {
    /// Total routing-table contacts (oracle `total`).
    pub total: usize,
    /// Contacts that completed the verified path (oracle `verified`).
    pub verified: usize,
    /// Contacts carrying a non-zero peer UDP anti-spoofing key (oracle
    /// `with_udp_key`).
    pub with_udp_key: usize,
}

/// A read-only routing contact snapshot for operator-facing network views.
#[derive(Debug, Clone)]
pub struct KadRoutingContactSnapshot {
    pub node_id: String,
    pub ip: Ipv4Addr,
    pub udp_port: u16,
    pub tcp_port: u16,
    pub kad_version: u8,
    pub verified: bool,
    pub contact_type: &'static str,
    pub probe_type: u8,
    pub udp_key_known: bool,
    pub hello_source_udp_port: Option<u16>,
    pub udp_firewalled: bool,
    pub tcp_firewalled: bool,
    pub received_hello_packet: bool,
    pub bootstrap: bool,
    pub created_at: SystemTime,
    pub last_seen: SystemTime,
}

/// The top-level DHT node. Clone-able (backed by Arc).
pub struct DhtNode {
    inner: Arc<DhtInner>,
}

impl Clone for DhtNode {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl DhtNode {
    pub fn instance(&self) -> DhtInstance {
        DhtInstance(Arc::downgrade(&self.inner))
    }
    /// Whether two handles refer to the same live routing instance.
    pub fn same_instance(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }
    /// Bind a node's UDP socket and initialize its routing state.
    /// Call `start()` to begin receiving datagrams.
    pub async fn new(mut config: DhtConfig) -> Result<Self, DhtError> {
        use rand::RngExt;

        // Generate random node ID if not set
        if config.node_id == NodeId::ZERO {
            let bytes: [u8; 16] = rand::rng().random();
            config.node_id = NodeId::from_bytes(bytes);
        }

        // Generate random UDP key if not set
        if config.udp_key == 0 {
            config.udp_key = rand::rng().random();
        }

        let bind_addr = config.bind_addr.ok_or(DhtError::MissingBindAddr)?;
        // Pin the Kad UDP socket's egress to the VPN tunnel interface when known
        // (IP_UNICAST_IF) so split-tunnel routing cannot leak Kad/reask onto LAN.
        let transport = UdpTransport::bind_pinned(bind_addr, config.bind_if_index).await?;
        let obfuscation =
            ObfuscationLayer::new(config.node_id, config.udp_key, config.obfuscation_enabled);
        // Until core supplies a public IPv4, no receiver key can be assigned a
        // valid local binding and therefore none may be learned or exposed.
        obfuscation.reset_peer_keys(false);
        let routing_table = Arc::new(Mutex::new(RoutingTable::with_max_size(
            config.node_id,
            config.max_routing_table_size,
        )));
        let flood_routing_table = Arc::clone(&routing_table);
        let rpc = RpcManager::new(
            transport.clone(),
            obfuscation,
            RpcConfig {
                max_outbound_pps: config.max_outbound_pps,
                class_budgets: config.class_budgets,
                massive_flood_handler: Some(Arc::new(move |addr| {
                    let flood_routing_table = Arc::clone(&flood_routing_table);
                    tokio::spawn(async move {
                        expire_contact_for_massive_flood(&flood_routing_table, addr).await;
                    });
                })),
                ..RpcConfig::default()
            },
        );

        let search_concurrency = SearchConcurrency::new(config.max_concurrent_searches);
        let current_public_ip = Arc::new(AtomicU32::new(0));

        // RES-contact ingestion channel (oracle AddUnfiltered): a dedicated drain
        // task owns the routing-table add-path so traversal can fire-and-forget
        // every good RES contact without blocking the lookup loop on the lock.
        let (res_contact_tx, res_contact_rx) = mpsc::unbounded_channel::<LearnedResContact>();
        let res_contact_drain = spawn_res_contact_drain(
            Arc::clone(&routing_table),
            rpc.clone(),
            Arc::clone(&current_public_ip),
            res_contact_rx,
        )
        .abort_handle();

        let node = Self {
            inner: Arc::new(DhtInner {
                own_id: config.node_id,
                routing_table,
                rpc,
                transport,
                current_public_ip,
                key_binding_gate: Mutex::new(()),
                persistence_sealed: std::sync::atomic::AtomicBool::new(false),
                config,
                search_concurrency,
                bootstrapped: std::sync::atomic::AtomicBool::new(false),
                bootstrap_sweep: StdMutex::new(bootstrap::BootstrapSweep::default()),
                legacy_challenges: Mutex::new(LegacyChallengeTracker::default()),
                ip_filter: std::sync::OnceLock::new(),
                res_contact_tx,
                res_contact_drain,
            }),
        };

        Ok(node)
    }

    /// Start the receive loop. Must be called before any DHT operations.
    /// Returns the JoinHandle for the background task.
    pub fn start(&self) -> tokio::task::JoinHandle<()> {
        self.inner.rpc.start()
    }

    /// Permanently close the shared UDP endpoint for all handles to this node.
    /// Routing state remains available for a final snapshot.
    pub fn close_transport(&self) {
        self.inner.transport.close();
        self.set_running(false);
        self.inner.res_contact_drain.abort();
    }

    /// Pause or resume Kad protocol traffic while retaining the shared UDP
    /// socket for eD2K client-UDP packets.
    pub fn set_running(&self, running: bool) {
        let mut sweep = self.bootstrap_sweep();
        let running = running && !self.inner.transport.is_closed();
        if self.is_running() != running {
            sweep.restart();
        }
        self.inner.rpc.set_kad_enabled(running);
    }

    /// Whether Kad protocol traffic is enabled on this node.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.inner.rpc.kad_enabled()
    }

    /// Whether Kad has observed a decoded packet within the stock twenty-minute
    /// connection window. This is intentionally distinct from bootstrap state.
    #[must_use]
    pub fn has_had_contact(&self) -> bool {
        self.inner.rpc.has_had_contact()
    }

    /// Our node ID.
    pub fn own_id(&self) -> NodeId {
        self.inner.own_id
    }

    /// Maximum number of concurrent search/publish traversals this node runs.
    pub fn max_concurrent_searches(&self) -> usize {
        self.inner.search_concurrency.max_concurrent()
    }

    /// Currently free traversal slots in the shared search/publish scheduler.
    pub fn available_search_permits(&self) -> usize {
        self.inner.search_concurrency.available_permits()
    }

    /// Our UDP anti-spoofing key.
    pub fn udp_key(&self) -> u32 {
        self.inner.config.udp_key
    }

    /// Derive the Kad UDP verify key we should announce to a specific peer IP.
    pub fn verify_key_for_ip(&self, ip: Ipv4Addr) -> u32 {
        self.inner.rpc.verify_key_for_ip(ip)
    }

    /// Return the latest peer UDP key learned for this endpoint's IP, when available.
    pub fn known_peer_key(&self, addr: SocketAddr) -> Option<KadUdpKey> {
        self.inner.rpc.known_peer_key(addr).map(KadUdpKey::new)
    }

    /// Current public IPv4 used to validate persisted peer UDP keys.
    #[must_use]
    pub fn public_ip_for_udp_keys(&self) -> Option<Ipv4Addr> {
        public_ip_from_bits(self.inner.current_public_ip.load(Ordering::Relaxed))
    }

    /// Update the public IPv4 binding used by stock `CKadUDPKey` semantics.
    /// Every live receiver key is invalidated on a change; only persisted keys
    /// whose saved binding matches the new address are re-exposed.
    pub async fn set_public_ip_for_udp_keys(&self, public_ip: Option<Ipv4Addr>) {
        let _binding = self.inner.key_binding_gate.lock().await;
        if self.inner.persistence_sealed.load(Ordering::Acquire) {
            return;
        }
        let bits = public_ip.map_or(0, u32::from);
        let previous = self.inner.current_public_ip.swap(bits, Ordering::Relaxed);
        if previous == bits {
            return;
        }

        self.inner.rpc.reset_peer_keys(public_ip.is_some());
        let Some(public_ip) = public_ip else {
            return;
        };
        for contact in self.inner.routing_table.lock().await.all_contacts() {
            if contact.udp_key != KadUdpKey::ZERO && contact.udp_key_ip == Some(public_ip) {
                self.inner.rpc.register_peer_key(
                    SocketAddr::new(IpAddr::V4(contact.ip), contact.udp_port),
                    contact.udp_key.value(),
                );
            }
        }
    }

    /// Stop routing and key mutations before final snapshot capture.
    pub async fn seal_persistence(&self) {
        let _binding = self.inner.key_binding_gate.lock().await;
        let mut table = self.inner.routing_table.lock().await;
        table.seal();
        self.inner.rpc.seal_peer_keys();
        self.inner.persistence_sealed.store(true, Ordering::Release);
    }

    pub(crate) fn udp_key_matches_public_ip(
        &self,
        udp_key: KadUdpKey,
        binding: Option<Ipv4Addr>,
    ) -> bool {
        udp_key != KadUdpKey::ZERO
            && self
                .public_ip_for_udp_keys()
                .is_some_and(|public_ip| binding == Some(public_ip))
    }

    /// Actual UDP bind address.
    pub fn bind_addr(&self) -> Result<SocketAddr, DhtError> {
        Ok(self.inner.rpc.local_addr()?)
    }

    /// Current routing table size.
    pub fn routing_table_size(&self) -> usize {
        match self.inner.routing_table.try_lock() {
            Ok(rt) => rt.len(),
            Err(_) => 0,
        }
    }

    /// Routing-table contact counts for the `kad_event` `routing_summary`
    /// diagnostic (uniform-diagnostics-v2): total contacts, the verified subset,
    /// and the subset carrying a non-zero peer UDP anti-spoofing key. Mirrors the
    /// oracle `SKadContactSummary` `total` / `verified` / `with_udp_key` fields.
    pub async fn routing_summary_counts(&self) -> KadRoutingSummaryCounts {
        let rt = self.inner.routing_table.lock().await;
        let mut counts = KadRoutingSummaryCounts {
            total: rt.len(),
            verified: 0,
            with_udp_key: 0,
        };
        for contact in rt.all_contacts() {
            if contact.verified {
                counts.verified += 1;
            }
            if contact.udp_key != KadUdpKey::ZERO {
                counts.with_udp_key += 1;
            }
        }
        counts
    }

    /// Snapshot all routing contacts for the power-user Kad node view. The mutex
    /// is held only while cloning contacts out of the routing table.
    pub async fn routing_contacts_snapshot(&self) -> Vec<KadRoutingContactSnapshot> {
        let rt = self.inner.routing_table.lock().await;
        rt.all_contacts()
            .into_iter()
            .map(|contact| KadRoutingContactSnapshot {
                node_id: contact.id.to_string(),
                ip: contact.ip,
                udp_port: contact.udp_port,
                tcp_port: contact.tcp_port,
                kad_version: contact.kad_version,
                verified: contact.verified,
                contact_type: match contact.contact_type {
                    emulebb_kad_routing::ContactType::Active => "active",
                    emulebb_kad_routing::ContactType::Inactive => "inactive",
                    emulebb_kad_routing::ContactType::Dead => "dead",
                },
                probe_type: contact.probe_type,
                udp_key_known: contact.udp_key != KadUdpKey::ZERO,
                hello_source_udp_port: contact.hello_source_udp_port,
                udp_firewalled: contact.udp_firewalled,
                tcp_firewalled: contact.tcp_firewalled,
                received_hello_packet: contact.received_hello_packet,
                bootstrap: contact.bootstrap,
                created_at: contact.created_at,
                last_seen: contact.last_seen,
            })
            .collect()
    }

    /// Estimated Kad DHT user population (oracle `CKademlia::GetKademliaUsers` via
    /// `CRoutingZone::EstimateCount`), derived from local routing-tree density.
    /// `udp_firewalled` selects the oracle firewalled modifier (1.40 vs 1.20).
    pub async fn estimate_kad_users(&self, udp_firewalled: bool) -> u32 {
        self.inner
            .routing_table
            .lock()
            .await
            .estimate_network_size(udp_firewalled)
    }

    /// True if the routing table has enough contacts to operate.
    pub fn is_bootstrapped(&self) -> bool {
        self.inner
            .bootstrapped
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Subscribe to unsolicited incoming Kad packets.
    pub fn subscribe_packets(&self) -> broadcast::Receiver<ReceivedKadPacket> {
        self.inner.rpc.subscribe()
    }

    /// Snapshot Kad RPC tracker behavior for operator-facing observability.
    #[must_use]
    pub fn rpc_observability(&self) -> RpcObservabilitySnapshot {
        self.inner.rpc.observability()
    }

    /// Prune expired inbound flood-tracking buckets and lapsed flood bans. The
    /// inbound packet tracker ages entries only lazily on access, so idle
    /// buckets and expired bans must be swept periodically (driven by the Kad
    /// routing-maintenance small timer) to keep its memory bounded.
    pub fn prune_packet_tracker(&self) {
        self.inner.rpc.prune_packet_tracker();
    }

    /// Register a handler for inbound UDP datagrams that are not Kad packets —
    /// e.g. eD2k client UDP reask sharing the Kad port. Pass-through to the inner
    /// RPC manager; at-most-once, `None` until set (no foreign handling). See
    /// `RpcManager::set_foreign_datagram_handler`.
    pub fn set_foreign_datagram_handler(&self, handler: ForeignDatagramHandler) -> bool {
        self.inner.rpc.set_foreign_datagram_handler(handler)
    }

    /// Install the per-`RES`-contact ip-filter hook (bridged from the live ed2k
    /// `IpFilter` by core). Set-once at startup; a later call is a no-op (returns
    /// `false`). Traversal applies it in `sanitize_res_contacts` to drop
    /// filtered/banned IPs from `RES` answers (oracle KademliaUDPListener.cpp
    /// per-contact `IsFiltered` drop).
    pub fn set_ip_filter(&self, filter: crate::traversal::KadIpFilter) -> bool {
        self.inner.ip_filter.set(filter).is_ok()
    }

    /// The installed ip-filter hook, if any, cloned for a traversal config.
    pub(crate) fn ip_filter(&self) -> Option<crate::traversal::KadIpFilter> {
        self.inner.ip_filter.get().cloned()
    }

    /// A RES-contact sink bound to this node's routing-table ingestion channel
    /// (oracle `AddUnfiltered`). Threaded into every traversal config the node
    /// builds so good RES contacts populate the routing table as they arrive.
    pub(crate) fn res_contact_sink(&self) -> crate::traversal::KadResContactSink {
        let tx = self.inner.res_contact_tx.clone();
        Arc::new(move |entry: &emulebb_kad_proto::packet::ContactEntry| {
            // Skip obviously unusable entries (the traversal sanitizer already
            // dropped Kad1/filtered/clustered ones, but guard the basics).
            if entry.ip == 0 || entry.udp_port == 0 {
                return;
            }
            let tcp_port = if entry.tcp_port != 0 {
                entry.tcp_port
            } else {
                entry.udp_port
            };
            // Fire-and-forget: a closed channel just means the node is shutting
            // down, so a dropped contact is harmless.
            let _ = tx.send(LearnedResContact {
                id: entry.node_id,
                ip: entry.ip_addr(),
                udp_port: entry.udp_port,
                tcp_port,
                version: entry.version,
            });
        })
    }

    /// Try to acquire a per-target search/publish concurrency permit (oracle
    /// `CSearchManager::AlreadySearchingFor` + concurrent-search cap).
    ///
    /// Returns immediately when a traversal for the same target is already in
    /// flight or the cap is full, so callers retry on their own cadence instead
    /// of accumulating a hidden async wait queue.
    pub(crate) fn try_acquire_search_permit(
        &self,
        target: NodeId,
    ) -> Result<concurrency::SearchPermit, concurrency::SearchAcquireError> {
        self.inner.search_concurrency.try_acquire(target)
    }

    /// Send an already-framed datagram on the shared Kad UDP socket without Kad
    /// encoding — for eD2k reask replies + the per-transfer ticker. Pass-through
    /// to `RpcManager::send_raw_datagram`.
    pub async fn send_raw_datagram(&self, addr: SocketAddr, data: &[u8]) -> Result<(), DhtError> {
        self.inner.rpc.send_raw_datagram(addr, data).await?;
        Ok(())
    }
}

/// Drain learned `RES` contacts into the routing table (oracle `AddUnfiltered`).
///
/// Runs until the transport closes or every sender is dropped. Each
/// contact passes through the same routing-table guards as any other add (IP /
/// `/24` limits, anti-hijack UDP-key update rule in `RoutingBin::try_add`, and
/// the full+unsplittable weak-replacement path), so the only difference from the
/// final-closest-set add is that *every* answered contact is offered, not just
/// the ones that survive into the lookup result.
fn spawn_res_contact_drain(
    routing_table: Arc<Mutex<RoutingTable>>,
    rpc: RpcManager,
    current_public_ip: Arc<AtomicU32>,
    mut rx: mpsc::UnboundedReceiver<LearnedResContact>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while let Some(learned) = rx.recv().await {
            let addr = SocketAddr::new(IpAddr::V4(learned.ip), learned.udp_port);
            // Register the peer identity/version so subsequent sends carry the
            // right id/version, mirroring DhtNode::add_contact.
            rpc.register_peer_identity(addr, learned.id);
            rpc.register_peer_version(addr, learned.version);
            let mut contact = Contact::new(
                learned.id,
                learned.ip,
                learned.udp_port,
                learned.tcp_port,
                learned.version,
            );
            // Carry the latest known anti-spoof key for this IP, if any, so the
            // anti-hijack update guard is satisfied on a refresh.
            if let Some(key) = rpc.known_peer_key(addr)
                && let Some(public_ip) =
                    public_ip_from_bits(current_public_ip.load(Ordering::Relaxed))
            {
                contact.udp_key = KadUdpKey::new(key);
                contact.udp_key_ip = Some(public_ip);
            }
            let _ = routing_table.lock().await.add_contact(contact);
        }
    })
}

fn public_ip_from_bits(bits: u32) -> Option<Ipv4Addr> {
    (bits != 0).then(|| Ipv4Addr::from(bits))
}
