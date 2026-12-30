//! Kad RPC manager and runtime observability surface.
//!
//! `RpcManager` is the stateful boundary where raw datagrams become typed Kad
//! packets, obfuscation state is updated, pending requests are matched, and the
//! oracle-shaped packet tracker decides whether unsolicited traffic should be
//! accepted or dropped.

mod config;
mod destination;
mod fresh_probe;
mod observability;
mod outbound;
mod packet_info;
mod peer_state;
mod progress;
mod receive_loop;
mod search_response_registry;

pub use config::{MassiveFloodHandler, RpcClassBudgetConfig, RpcConfig, RpcWorkClass};
pub use destination::{DESTINATION_WINDOW, PUBLICATION_WINDOW_PPS};
pub use fresh_probe::KadUdpProbeReservation;
use observability::RpcObservabilityState;
pub use observability::{
    RpcObservabilitySnapshot, RpcResponseOpcodeSnapshot, RpcTrackerBucketSnapshot,
    RpcWorkClassSnapshot,
};
pub use outbound::KeywordSlot;
pub use search_response_registry::SearchResponseRegistration;

use crate::obfuscation::ObfuscationLayer;
use crate::rate_limit::RateLimiter;
use crate::tracker::{OutboundRequestTracker, PacketTracker};
use crate::transport::Transport;
use emulebb_kad_proto::{KadPacket, NodeId};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, oneshot};

struct PendingEntry {
    remote_addr: SocketAddr,
    request_opcode: u8,
    expected_opcode: u8,
    work_class: RpcWorkClass,
    timeout_duration: Duration,
    response_target: Option<NodeId>,
    dispatched_at: Option<Instant>,
    /// A detached send such as a legacy challenge uses the unsolicited receiver.
    tx: Option<oneshot::Sender<(ReceivedKadPacket, tokio::time::Instant)>>,
    created_at: std::time::Instant,
}

impl PendingEntry {
    fn is_live(&self) -> bool {
        self.tx.is_some() || self.created_at.elapsed() < self.timeout_duration
    }
}

/// Stock Kad considers itself connected for twenty minutes after any decoded
/// Kad packet reaches its enabled receive path (`KADEMLIADISCONNECTDELAY`).
const KAD_CONTACT_LIVENESS: Duration = Duration::from_secs(20 * 60);

/// Unsolicited Kad packet plus the transport metadata the oracle uses for
/// HELLO verification and reply shaping.
#[derive(Debug, Clone)]
pub struct ReceivedKadPacket {
    /// Decoded Kad payload.
    pub packet: KadPacket,
    /// Remote endpoint that sent the packet.
    pub from: SocketAddr,
    /// Whether the packet arrived through Kad UDP obfuscation.
    pub was_obfuscated: bool,
    /// Sender verify key recovered from the encrypted trailer, when present.
    pub sender_verify_key: Option<u32>,
    /// Whether the sender proved our receiver verify key instead of using
    /// NodeID-mode request obfuscation.
    pub receiver_verify_key_valid: bool,
    pub(crate) key_epoch: u64,
}

/// Destination and crypt evidence for a reply to one admitted Kad packet.
#[derive(Debug, Clone, Copy)]
pub struct KadReplyTarget {
    addr: SocketAddr,
    receiver_key: Option<u32>,
    node_id: Option<NodeId>,
    key_epoch: Option<u64>,
}

impl KadReplyTarget {
    /// Use the observed destination without a crypt target.
    #[must_use]
    pub fn plaintext(addr: SocketAddr) -> Self {
        Self {
            addr,
            receiver_key: None,
            node_id: None,
            key_epoch: None,
        }
    }

    #[must_use]
    pub fn addr(self) -> SocketAddr {
        self.addr
    }

    /// Peer key observed in the datagram, independent of the outbound cache.
    #[must_use]
    pub fn receiver_key(self) -> Option<u32> {
        self.receiver_key
    }

    /// Use a nonzero return port from the HELLO payload.
    #[must_use]
    pub fn with_port(mut self, port: Option<u16>) -> Self {
        if let Some(port) = port.filter(|&port| port != 0) {
            self.addr.set_port(port);
        }
        self
    }

    /// HELLO_RES may address a v6+ requester using its packet's node ID.
    #[must_use]
    pub fn for_hello_response(mut self, node_id: NodeId, version: u8) -> Self {
        if version < 6 {
            return Self::plaintext(self.addr);
        }
        self.node_id = (node_id != NodeId::ZERO).then_some(node_id);
        self
    }
}

impl ReceivedKadPacket {
    /// Use this datagram's sender key without inheriting cached peer state.
    #[must_use]
    pub fn reply_target(&self) -> KadReplyTarget {
        KadReplyTarget {
            addr: self.from,
            receiver_key: self.sender_verify_key.filter(|&key| key != 0),
            node_id: None,
            key_epoch: Some(self.key_epoch),
        }
    }
}

/// Handler for inbound datagrams that fail Kad decode — e.g. eD2k client UDP
/// reask packets that share the Kad UDP port. Returns `true` if it consumed the
/// datagram (the recv loop then skips the Kad decode-failure path). Registered
/// post-construction by the eD2k layer via
/// [`RpcManager::set_foreign_datagram_handler`]; unset means no foreign handling
/// (exactly the prior behaviour).
pub type ForeignDatagramHandler = Arc<dyn Fn(&[u8], SocketAddr) -> bool + Send + Sync>;

/// Live IPv4 admission policy. Returns true for blocked source or referral IPs.
pub type KadIpFilter = Arc<dyn Fn(std::net::Ipv4Addr) -> bool + Send + Sync>;

struct RpcInner {
    transport: Arc<dyn Transport>,
    // A new transport owns each binding. Capture the actual port (including
    // ephemeral binds) once, without querying the socket on every referral.
    bound_endpoint: Option<SocketAddr>,
    obfuscation: ObfuscationLayer,
    /// Optional handler for non-Kad inbound datagrams (e.g. eD2k reask on the
    /// shared port). Late-bound and at-most-once; `None` until the eD2k layer
    /// registers it.
    foreign_datagram_handler: OnceLock<ForeignDatagramHandler>,
    ip_filter: OnceLock<KadIpFilter>,
    /// Operator Kad lifecycle gate. The socket must stay bound because eD2K
    /// client-UDP packets share it, but decoded Kad traffic is ignored and Kad
    /// sends are rejected while this is false.
    kad_enabled: AtomicBool,
    /// Most recent decoded Kad packet observed while the Kad runtime was
    /// enabled. This is the stock `CPrefs::m_tLastContact` connection signal;
    /// it is deliberately independent from routing-table bootstrap state.
    last_contact_at: Mutex<Option<Instant>>,
    progress: Mutex<progress::Progress>,
    destinations: Arc<Mutex<destination::Destinations>>,
    global_rate_limiter: RateLimiter,
    interactive_rate_limiter: RateLimiter,
    harvest_rate_limiter: RateLimiter,
    maintenance_rate_limiter: RateLimiter,
    publish_rate_limiter: RateLimiter,
    class_budgets: RpcClassBudgetConfig,
    tracker: Mutex<PacketTracker>,
    outbound_tracker: Mutex<OutboundRequestTracker>,
    recent_udp: Mutex<fresh_probe::RecentUdp>,
    pending: Mutex<HashMap<u64, PendingEntry>>,
    udp_probe_epoch: AtomicU64,
    matched_reply: Mutex<Option<(u64, tokio::time::Instant)>>,
    search_response_registry: search_response_registry::SearchResponseRegistry,
    next_id: AtomicU64,
    unsolicited_tx: broadcast::Sender<ReceivedKadPacket>,
    observability: Mutex<RpcObservabilityState>,
    massive_flood_handler: Option<MassiveFloodHandler>,
}

pub struct RpcManager {
    inner: Arc<RpcInner>,
}

impl Clone for RpcManager {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl RpcManager {
    /// Create a new RpcManager. Call `start()` to begin receiving.
    pub fn new(
        transport: impl Transport,
        obfuscation: ObfuscationLayer,
        config: RpcConfig,
    ) -> Self {
        let (unsolicited_tx, _) = broadcast::channel(config.broadcast_capacity);
        let inner = Arc::new(RpcInner {
            bound_endpoint: transport
                .local_addr()
                .ok()
                .filter(|addr| !addr.ip().is_unspecified() && addr.port() != 0),
            transport: Arc::new(transport),
            obfuscation,
            foreign_datagram_handler: OnceLock::new(),
            ip_filter: OnceLock::new(),
            kad_enabled: AtomicBool::new(true),
            last_contact_at: Mutex::new(None),
            progress: Mutex::default(),
            destinations: Arc::default(),
            global_rate_limiter: RateLimiter::new(config.max_outbound_pps),
            interactive_rate_limiter: RateLimiter::new(
                config
                    .class_budgets
                    .max_outbound_pps_for(RpcWorkClass::Interactive),
            ),
            harvest_rate_limiter: RateLimiter::new(
                config
                    .class_budgets
                    .max_outbound_pps_for(RpcWorkClass::Harvest),
            ),
            maintenance_rate_limiter: RateLimiter::new(
                config
                    .class_budgets
                    .max_outbound_pps_for(RpcWorkClass::Maintenance),
            ),
            publish_rate_limiter: RateLimiter::new(
                config
                    .class_budgets
                    .max_outbound_pps_for(RpcWorkClass::Publish),
            ),
            class_budgets: config.class_budgets,
            tracker: Mutex::new(PacketTracker::new(
                config.max_inbound_per_ip,
                config.max_inbound_search_res_per_ip,
                config.flood_window,
                config.request_tracking_window,
            )),
            outbound_tracker: Mutex::new(OutboundRequestTracker::new(Duration::from_secs(180))),
            recent_udp: Mutex::new(fresh_probe::RecentUdp::default()),
            pending: Mutex::new(HashMap::new()),
            udp_probe_epoch: AtomicU64::new(0),
            matched_reply: Mutex::new(None),
            search_response_registry: search_response_registry::SearchResponseRegistry::default(),
            next_id: AtomicU64::new(0),
            unsolicited_tx,
            observability: Mutex::new(RpcObservabilityState::default()),
            massive_flood_handler: config.massive_flood_handler,
        });
        Self { inner }
    }

    /// Register a handler for inbound datagrams that are not Kad packets (e.g.
    /// eD2k client UDP reask sharing the Kad port). Late-bound and at-most-once;
    /// returns `false` if a handler was already set. Until set, such datagrams
    /// follow the unchanged Kad decode-failure path.
    pub fn set_foreign_datagram_handler(&self, handler: ForeignDatagramHandler) -> bool {
        self.inner.foreign_datagram_handler.set(handler).is_ok()
    }

    /// Install the live IP policy before starting the shared UDP receive loop.
    pub fn set_ip_filter(&self, filter: KadIpFilter) -> bool {
        self.inner.ip_filter.set(filter).is_ok()
    }

    /// Share the same policy with callers that admit referred addresses.
    #[must_use]
    pub fn ip_filter(&self) -> Option<KadIpFilter> {
        self.inner.ip_filter.get().cloned()
    }

    /// Pause or resume Kad traffic without closing the shared UDP transport.
    pub fn set_kad_enabled(&self, enabled: bool) {
        let previous = self.inner.kad_enabled.swap(enabled, Ordering::SeqCst);
        if previous != enabled {
            self.inner.udp_probe_epoch.fetch_add(1, Ordering::SeqCst);
        }
        if !enabled {
            // Wake in-flight request futures immediately instead of leaving
            // them blocked until their network timeout expires.
            self.inner.pending.lock().clear();
            self.inner.last_contact_at.lock().take();
        }
    }

    /// Whether Kad packet handling is currently enabled.
    #[must_use]
    pub fn kad_enabled(&self) -> bool {
        self.inner.kad_enabled.load(Ordering::SeqCst)
    }

    /// Identity of the current Kad lifecycle and UDP key binding.
    #[must_use]
    pub fn udp_probe_epoch(&self) -> u64 {
        self.inner.udp_probe_epoch.load(Ordering::SeqCst)
    }

    /// Latest admitted reply to a pending or tracked request on this route.
    /// Unsolicited traffic cannot establish that outbound UDP works.
    #[must_use]
    pub fn last_matched_reply(&self) -> Option<tokio::time::Instant> {
        let (epoch, at) = (*self.inner.matched_reply.lock())?;
        (self.kad_enabled() && epoch == self.udp_probe_epoch()).then_some(at)
    }

    /// Whether the enabled Kad runtime has observed a decoded packet within the
    /// stock twenty-minute connection window.
    #[must_use]
    pub fn has_had_contact(&self) -> bool {
        self.kad_enabled()
            && self
                .inner
                .last_contact_at
                .lock()
                .is_some_and(|last_contact| last_contact.elapsed() < KAD_CONTACT_LIVENESS)
    }

    /// Send an already-framed datagram on the shared UDP socket. For eD2k client
    /// UDP reask sharing the Kad port: the bytes are framed + obfuscated by the
    /// eD2k layer and must NOT be Kad-encoded, so this bypasses Kad packet
    /// construction and the caller owns all framing. Pairs with
    /// [`Self::set_foreign_datagram_handler`] for the reply/ticker send path.
    pub async fn send_raw_datagram(
        &self,
        addr: SocketAddr,
        data: &[u8],
    ) -> Result<(), crate::error::NetError> {
        self.inner.recent_udp.lock().record_send(addr.ip())?;
        self.inner.transport.send_raw(addr, data).await
    }

    /// Prune expired inbound flood-tracking buckets and lapsed flood bans. The
    /// inbound `PacketTracker` only ages entries lazily on access, so idle
    /// (IP, bucket) buckets and expired bans accumulate forever without this
    /// sweep. Call periodically from the Kad maintenance loop.
    pub fn prune_packet_tracker(&self) {
        self.inner.tracker.lock().prune();
        self.inner.pending.lock().retain(|_, entry| entry.is_live());
        self.inner.recent_udp.lock().prune();
    }

    /// Number of in-flight pending request entries. Test-only window onto the
    /// pending map used to assert the RAII pending guard cleans up after an
    /// aborted (dropped) request future.
    #[cfg(test)]
    pub(crate) fn pending_len(&self) -> usize {
        self.inner.pending.lock().len()
    }
}

#[cfg(test)]
mod tests;
