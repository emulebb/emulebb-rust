//! `ExternalReachability` — the single per-instance source of truth for how this
//! client is reachable from the outside: our public IPv4 and the externally-mapped
//! eD2k TCP + UDP ports. Read at send time by every hello/login-encode site, so a
//! value learned after startup (server `OP_IDCHANGE`, a STUN probe, a UPnP mapping
//! appearing or being remapped on lease renewal) is reflected in subsequent
//! advertisements without snapshotting it at startup.
//!
//! This consolidates the previously-scattered state (`SharedPublicIp` + the
//! process-wide advertised-port statics) that let the reask/HighID reachability
//! bugs slip in: a site could advertise an internal/stale value while the truth
//! lived elsewhere. One cheaply-clonable `Arc` cell, threaded where needed, owns
//! an atomically replaced state value so readers can take a coherent snapshot.
//!
//! Semantics mirror eMule:
//! - **Public IP** (`Emule.cpp` `GetPublicIP`/`SetPublicIP`): the obfuscation key
//!   material for client UDP (`EncryptSendClient`). Server and fallback probes
//!   own independent evidence slots. The server slot wins while present. The
//!   STUN fallback expires unless an outbound probe refreshes it.
//! - **Ports**: a NAT/UPnP gateway may grant external ports different from the
//!   internal sockets; advertise the external port so peers/servers can reach us
//!   for incoming TCP + HighID callback (TCP) and locate us for UDP source-reask
//!   by `(ip, udp_port)` (UDP). [`advertised_tcp_port`]/[`advertised_udp_port`]
//!   return the learned external port when known, else the given internal port.

mod peer_assignment;
mod tcp_recheck;

pub(crate) use peer_assignment::PeerAssignment;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::num::NonZeroU16;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
pub(crate) use tcp_recheck::TcpRecheckObservation;

use crate::nat::{MappingDeadline, MappingLease};
use parking_lot::RwLock;
use tokio::time::Instant;

// The normal refresh runs every twenty minutes. Allow time for transient failures
// while bounding how long a previous route can supply the fallback address.
const STUN_PUBLIC_IP_TTL: Duration = Duration::from_secs(30 * 60);

/// Public IPv4 observed during the current accepted eD2K server session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServerPublicIpObservation {
    pub address: Ipv4Addr,
    pub observed_at_unix_secs: Option<u64>,
}

/// Latest unexpired outbound STUN address observation for the runtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StunPublicIpObservation {
    pub address: Ipv4Addr,
    pub observed_at_unix_secs: Option<u64>,
    expires_at: Instant,
}

/// A renewal from another gateway or a restarted gateway is a new assignment
/// even when the external port happens to be unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GrantSource {
    backend: crate::nat::NatBackend,
    gateway: Option<Ipv4Addr>,
    generation: u64,
    reported_ip: Ipv4Addr,
}

/// Gateway-confirmed external port and the validity of that confirmation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NatPortGrant {
    port: NonZeroU16,
    source: Option<GrantSource>,
    lease: MappingLease,
}

impl NatPortGrant {
    #[must_use]
    pub fn new(port: u16, valid_until: Option<Instant>) -> Option<Self> {
        let now = Instant::now();
        let lease = valid_until.map_or(MappingLease::Permanent, |at| {
            MappingLease::Finite(MappingDeadline::after(
                now,
                at.saturating_duration_since(now),
            ))
        });
        Some(Self {
            port: NonZeroU16::new(port)?,
            lease,
            source: None,
        })
    }

    pub(crate) fn from_mapping(
        mapping: &crate::nat::MappedEndpoint,
        gateway: Option<Ipv4Addr>,
        generation: u64,
    ) -> Option<Self> {
        let std::net::SocketAddr::V4(external) = mapping.external_addr else {
            return None;
        };
        Some(Self {
            port: NonZeroU16::new(external.port())?,
            lease: mapping.lease,
            source: Some(GrantSource {
                backend: mapping.backend,
                gateway,
                generation,
                reported_ip: *external.ip(),
            }),
        })
    }

    // A reported private or contradictory WAN address is useful diagnostics,
    // but cannot by itself prompt a server to test an upstream NAT.
    fn supports_inbound_check(self, observed: Option<Ipv4Addr>) -> bool {
        let Some(source) = self.source else {
            return true;
        };
        let ip = source.reported_ip;
        ip.is_unspecified()
            || observed == Some(ip)
            || (observed.is_none()
                && emulebb_settings::product::is_public_ipv4_range_only(&ip.into()))
    }

    fn is_current_at(self, now: Instant, wall: SystemTime) -> bool {
        self.lease.is_current_at(now, wall)
    }

    fn port(self) -> u16 {
        self.port.get()
    }
}

/// A single successful UDP round can be applied by the packet handler and
/// by the round driver. Keep its original deadline through both paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PeerUdpConfirmation {
    port: u16,
    completed_at: time::OffsetDateTime,
    expires_at: Instant,
}

impl PeerUdpConfirmation {
    fn from_round(port: u16, completed_at: time::OffsetDateTime, now: Instant) -> Option<Self> {
        let ttl = time::SignedDuration::seconds(crate::kad_firewall::UDP_VERIFICATION_MAX_AGE_SECS);
        let elapsed = time::OffsetDateTime::now_utc() - completed_at;
        if port == 0 || elapsed < time::SignedDuration::ZERO || elapsed >= ttl {
            return None;
        }
        let remaining = Duration::try_from(ttl - elapsed).ok()?;
        Some(Self {
            port,
            completed_at,
            expires_at: now + remaining,
        })
    }

    fn is_current_at(self, now: Instant) -> bool {
        // Monotonic time bounds clock adjustments. Wall time also advances
        // during suspend on platforms whose monotonic clock pauses.
        now < self.expires_at
            && crate::kad_firewall::udp_proof_is_current(
                self.completed_at,
                time::OffsetDateTime::now_utc(),
            )
    }
}

/// Immutable point-in-time view of all external reachability evidence.
///
/// Copy this once when one protocol message depends on more than one field. The
/// copy remains stable even if another task publishes a newer state.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReachabilitySnapshot {
    server_public_ip: Option<ServerPublicIpObservation>,
    fallback_public_ip: Option<StunPublicIpObservation>,
    nat_mapped_tcp_port: Option<NatPortGrant>,
    nat_mapped_udp_port: Option<NatPortGrant>,
    /// Kept separately so expiring stale peer verification reveals, rather than
    /// destroys, a concurrently refreshed NAT mapping.
    peer_confirmed_udp_port: Option<PeerUdpConfirmation>,
    gateway_generation: u64,
}

/// Effective external ports derived from one [`ReachabilitySnapshot`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdvertisedPorts {
    pub tcp: u16,
    pub udp: u16,
}

impl ReachabilitySnapshot {
    /// Current public IPv4, preferring live server evidence over fallback probes.
    pub fn public_ip(self) -> Option<Ipv4Addr> {
        self.server_public_ip
            .map(|observation| observation.address)
            .or_else(|| {
                self.stun_public_ip_observation()
                    .map(|observation| observation.address)
            })
    }

    /// Server observation scoped to the current accepted eD2K server session.
    pub fn server_public_ip_observation(self) -> Option<ServerPublicIpObservation> {
        self.server_public_ip
    }

    /// The fresh STUN observation, including its time, even while a server
    /// supplies the effective public address.
    pub fn stun_public_ip_observation(self) -> Option<StunPublicIpObservation> {
        self.fallback_public_ip
    }

    /// Octets `a.b.c.d` for obfuscation key material; `[0,0,0,0]` when unknown.
    pub fn octets(self) -> [u8; 4] {
        self.public_ip().map_or([0, 0, 0, 0], |ip| ip.octets())
    }

    fn address_expiry(&self) -> Option<Instant> {
        if self.server_public_ip.is_some() {
            return None;
        }
        self.fallback_public_ip
            .map(|observation| observation.expires_at)
    }

    /// Whether a current server or STUN observation provides a public IP.
    pub fn is_known(self) -> bool {
        self.public_ip().is_some()
    }

    /// Whether the external UDP port has been confirmed by a remote peer.
    pub fn udp_port_is_peer_confirmed(self) -> bool {
        self.peer_confirmed_udp_port.is_some()
    }

    /// A still-current peer observation must identify this exact UDP
    /// endpoint. A matching local port or gateway grant alone is insufficient.
    #[must_use]
    pub fn peer_confirms_udp_endpoint(self, endpoint: SocketAddrV4) -> bool {
        self.public_ip() == Some(*endpoint.ip())
            && self
                .peer_confirmed_udp_port
                .is_some_and(|proof| proof.port == endpoint.port())
    }

    /// The eD2k TCP port to advertise: the learned external port when known, else
    /// the given internal socket port (hello `tcp_port` / server login port).
    pub fn advertised_tcp_port(self, internal_port: u16) -> u16 {
        self.nat_mapped_tcp_port
            .map_or(internal_port, NatPortGrant::port)
    }

    /// The eD2k UDP port to advertise: the learned external port when known, else
    /// the given internal socket port (`CT_EMULE_UDPPORTS` / `ET_UDPPORT`).
    pub fn advertised_udp_port(self, internal_port: u16) -> u16 {
        self.peer_confirmed_udp_port
            .map_or_else(|| self.gateway_udp_port(internal_port), |proof| proof.port)
    }

    /// Use the current gateway grant, falling back to the bound UDP port.
    pub fn gateway_udp_port(self, internal_port: u16) -> u16 {
        self.nat_mapped_udp_port
            .map_or(internal_port, NatPortGrant::port)
    }

    /// Derive both advertised ports from this one point-in-time view.
    pub fn advertised_ports(
        self,
        internal_tcp_port: u16,
        internal_udp_port: u16,
    ) -> AdvertisedPorts {
        AdvertisedPorts {
            tcp: self.advertised_tcp_port(internal_tcp_port),
            udp: self.advertised_udp_port(internal_udp_port),
        }
    }
}

/// Cheaply-clonable handle to this client's external reachability facts.
#[derive(Clone, Debug)]
pub struct ExternalReachability {
    inner: Arc<RwLock<ReachabilityState>>,
}

/// One gateway assignment. Continuous renewal of the same TCP number
/// changes only the deadline. A withdrawal and return starts a new assignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TcpGrantCursor {
    mapped: Option<u16>,
    revision: u64,
}

/// Local endpoint owned by one callback attempt or Kad TCP check.
#[derive(Clone, Debug)]
pub struct CallbackEndpoint {
    reader: ExternalReachability,
    address: PublicIpCursor,
    bound: u16,
    grant: TcpGrantCursor,
}

impl PartialEq for CallbackEndpoint {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.reader.inner, &other.reader.inner)
            && self.address == other.address
            && self.bound == other.bound
            && self.grant == other.grant
    }
}

impl Eq for CallbackEndpoint {}

impl CallbackEndpoint {
    pub fn public_ip(&self) -> Option<Ipv4Addr> {
        self.address.address
    }

    pub fn tcp_port(&self) -> u16 {
        self.grant.mapped.unwrap_or(self.bound)
    }

    pub fn is_current(&self) -> bool {
        self.current_snapshot().is_some()
    }

    /// Read the live UDP assignment with the same address and TCP revision
    /// check as the callback ticket. A UDP renewal alone keeps the ticket valid.
    pub(crate) fn current_snapshot(&self) -> Option<ReachabilitySnapshot> {
        let (address, grant, snapshot) = self.reader.callback_binding();
        ((address, grant) == (self.address, self.grant)).then_some(snapshot)
    }

    /// The server supplies its own public IP during login. Only a change
    /// in the TCP assignment can invalidate the callback port it tested.
    pub(crate) fn tcp_assignment_current(&self) -> bool {
        self.reader.snapshot_for_server_login(Some(self)).1
    }

    /// Wake on address or runtime replacement, TCP translation or quiet
    /// expiry. A UDP-only renewal cannot withdraw the TCP listener.
    pub async fn changed(&self) {
        tokio::select! {
            _ = self.reader.wait_for_public_ip_update(self.address) => {}
            _ = ReachabilityState::wait_for_callback_port(&self.reader.inner, None, self, None) => {}
        }
    }
}

/// Root capability that creates runtime-scoped publication generations.
///
/// Keep this authority with the lifecycle owner. Data-plane consumers should
/// receive only [`ExternalReachability`] readers or generation-fenced writers.
#[derive(Debug, Default)]
pub struct ReachabilityRuntimeAuthority {
    inner: Arc<RwLock<ReachabilityState>>,
}

/// Optional lifecycle observer. Check each accepted exit independently, even
/// when a server address masks a different UDP observation for advertisements.
pub trait PublicIpObserver: Send + Sync {
    fn observed(&self, ip: Ipv4Addr);
}

/// Last effective public address and its incarnation. The revision also
/// captures a loss followed by restoration of the same address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublicIpCursor {
    pub address: Option<Ipv4Addr>,
    revision: u64,
}

#[derive(Default, Debug)]
struct ReachabilityState {
    peer_assignments: peer_assignment::Assignments,
    observer: Option<std::sync::Weak<dyn PublicIpObserver>>,
    port_hints: Option<Arc<crate::nat::AutomaticPortHints>>,
    port_scopes: crate::nat::PortScopes,
    address_changed: Arc<tokio::sync::Notify>,
    callback_changed: Arc<tokio::sync::Notify>,
    address_revision: u64,
    tcp_revision: u64,
    tcp_proof: Option<tcp_recheck::TcpProof>,
    udp_retired_at: Option<time::OffsetDateTime>,
    udp_assigned_at: Option<time::OffsetDateTime>,
    snapshot: ReachabilitySnapshot,
    active_runtime_generation: Option<u64>,
    active_server_generation: Option<u64>,
    next_runtime_generation: u64,
    next_server_generation: u64,
}

impl ReachabilityState {
    // Called only from completed, route-owned Kad checks. The gateway's
    // claimed WAN address and the independently tested address must agree.
    fn remember_verified_port(
        &self,
        protocol: crate::nat::TransportProtocol,
        port: u16,
        verified_at_s: i64,
    ) {
        let Some(hints) = &self.port_hints else {
            return;
        };
        let Some(scope) = self.port_scopes.get(protocol) else {
            return;
        };
        let Some(grant) = (match protocol {
            crate::nat::TransportProtocol::Tcp => self.snapshot.nat_mapped_tcp_port,
            crate::nat::TransportProtocol::Udp => self.snapshot.nat_mapped_udp_port,
        }) else {
            return;
        };
        if grant.port() == port
            && grant.is_current_at(Instant::now(), SystemTime::now())
            && grant.source.is_some_and(|source| {
                source.backend == crate::nat::NatBackend::Upnp
                    && Some(source.reported_ip) == self.snapshot.public_ip()
                    && emulebb_settings::product::is_public_ipv4_range_only(
                        &source.reported_ip.into(),
                    )
            })
        {
            hints.verified(emulebb_metadata::NatPortHint {
                transport: protocol.into(),
                scope,
                external_port: port,
                verified_at_s,
            });
        }
    }

    // Gateway leases belong to the local route. Peer proof belongs to a
    // particular public endpoint and cannot survive its replacement.
    fn address_updated(&mut self, previous: ReachabilitySnapshot) {
        let changed = previous.public_ip() != self.snapshot.public_ip();
        if changed {
            self.address_revision = self.address_revision.wrapping_add(1);
            self.tcp_proof = None;
            self.snapshot.peer_confirmed_udp_port = None;
        }
        // A server-to-STUN handover can arm an expiry for the same IP.
        // Shadowed STUN updates do not change an active server's lifetime.
        if changed || previous.address_expiry() != self.snapshot.address_expiry() {
            self.address_changed.notify_waiters();
        }
    }

    fn expire_fallback(&mut self, now: Instant) {
        if self
            .snapshot
            .fallback_public_ip
            .is_some_and(|ip| now >= ip.expires_at)
        {
            let previous = self.snapshot;
            self.snapshot.fallback_public_ip = None;
            self.address_updated(previous);
        }
    }

    // The server login observes its own session and relogin budget.
    // A pending one-shot callback must stop at the first port change.
    async fn wait_for_callback_port(
        inner: &RwLock<Self>,
        session: Option<&ServerReachabilityWriter>,
        target: &CallbackEndpoint,
        relogin_after: Option<Instant>,
    ) -> Option<u16> {
        let signal = Arc::clone(&inner.read().callback_changed);
        loop {
            // Register before reading the grant to avoid losing a renewal.
            let notified = signal.notified();
            let (grant, revision) = {
                let state = inner.read();
                if session.is_some_and(|owner| !owner.owns_session(&state)) {
                    return None;
                }
                (state.snapshot.nat_mapped_tcp_port, state.tcp_revision)
            };
            let now = Instant::now();
            let wall = SystemTime::now();
            let grant = grant.filter(|grant| grant.is_current_at(now, wall));
            let mapped = grant.map(NatPortGrant::port);
            let current = mapped.unwrap_or(target.bound);
            let observed = TcpGrantCursor { mapped, revision };
            let wake = if observed != target.grant {
                let Some(after) = relogin_after.filter(|after| *after > now) else {
                    return Some(current);
                };
                Some(after)
            } else {
                grant
                    .and_then(|grant| grant.lease.deadline())
                    .map(|deadline| deadline.next_check(now, wall))
            };
            if let Some(deadline) = wake {
                tokio::select! {
                    () = notified => {},
                    () = tokio::time::sleep_until(deadline) => {},
                }
            } else {
                notified.await;
            }
        }
    }
}

/// Outcome of a generation-fenced reachability mutation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReachabilityUpdate {
    Changed,
    Unchanged,
    RejectedStale,
}

/// Non-clonable ownership token for one installed network runtime.
#[derive(Debug)]
pub struct ReachabilityRuntimeLease {
    inner: Arc<RwLock<ReachabilityState>>,
    generation: Option<u64>,
}

/// Cloneable, generation-fenced writer for runtime-level NAT, STUN, and Kad facts.
#[derive(Clone, Debug)]
pub struct RuntimeReachabilityWriter {
    inner: Arc<RwLock<ReachabilityState>>,
    runtime_generation: u64,
}

/// Non-clonable ownership token for one pending or active server session.
#[derive(Debug)]
pub struct ServerReachabilityLease {
    inner: Arc<RwLock<ReachabilityState>>,
    runtime_generation: u64,
    server_generation: Option<u64>,
}

/// Cloneable writer that can publish only while its server session is active.
#[derive(Clone, Debug)]
pub struct ServerReachabilityWriter {
    inner: Arc<RwLock<ReachabilityState>>,
    runtime_generation: u64,
    server_generation: u64,
}

impl ExternalReachability {
    /// Copy one coherent point-in-time view of every reachability fact.
    pub fn snapshot(&self) -> ReachabilitySnapshot {
        self.snapshot_with_revisions().0
    }

    /// Sample advertised ports and the validity of a retained TCP login
    /// under one read. The server supplies its own address during login, so
    /// only the TCP assignment can invalidate the port it checked. Without
    /// a retained login there is no obsolete callback port to refresh.
    #[must_use]
    pub fn snapshot_for_server_login(
        &self,
        login: Option<&CallbackEndpoint>,
    ) -> (ReachabilitySnapshot, bool) {
        let (_, grant, snapshot) = self.callback_binding();
        let current = login.is_none_or(|login| {
            Arc::ptr_eq(&self.inner, &login.reader.inner) && grant == login.grant
        });
        (snapshot, current)
    }

    fn snapshot_with_revisions(&self) -> (ReachabilitySnapshot, u64, u64) {
        let (mut snapshot, address_revision, tcp_revision) = {
            let state = self.inner.read();
            (state.snapshot, state.address_revision, state.tcp_revision)
        };
        let now = Instant::now();
        if snapshot
            .fallback_public_ip
            .is_some_and(|observation| now >= observation.expires_at)
        {
            snapshot.fallback_public_ip = None;
            if snapshot.server_public_ip.is_none() {
                snapshot.peer_confirmed_udp_port = None;
            }
        }
        snapshot.peer_confirmed_udp_port = snapshot
            .peer_confirmed_udp_port
            .filter(|proof| proof.is_current_at(now));
        let wall = SystemTime::now();
        snapshot.nat_mapped_tcp_port = snapshot
            .nat_mapped_tcp_port
            .filter(|grant| grant.is_current_at(now, wall));
        snapshot.nat_mapped_udp_port = snapshot
            .nat_mapped_udp_port
            .filter(|grant| grant.is_current_at(now, wall));
        (snapshot, address_revision, tcp_revision)
    }

    /// Current public IPv4, preferring live server evidence over fallback probes.
    pub fn get(&self) -> Option<Ipv4Addr> {
        self.snapshot().public_ip()
    }

    fn address_observation(&self) -> (PublicIpCursor, Option<Instant>) {
        let state = self.inner.read();
        let deadline = state.snapshot.address_expiry();
        let expired = deadline.is_some_and(|at| Instant::now() >= at);
        let address = if expired {
            None
        } else {
            state.snapshot.public_ip()
        };
        (
            PublicIpCursor {
                address,
                revision: state.address_revision,
            },
            if expired { None } else { deadline },
        )
    }

    pub fn public_ip_cursor(&self) -> PublicIpCursor {
        self.address_observation().0
    }

    /// Wait without polling for a change or a quiet STUN expiry.
    pub async fn wait_for_public_ip_change(&self, observed: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
        let mut cursor = self.public_ip_cursor();
        cursor.address = observed;
        self.wait_for_public_ip_update(cursor).await.address
    }

    /// Consumers holding derived state must retain the cursor across awaits
    /// so coalescing an address round trip still invalidates their old proof.
    pub async fn wait_for_public_ip_update(&self, observed: PublicIpCursor) -> PublicIpCursor {
        let signal = Arc::clone(&self.inner.read().address_changed);
        loop {
            let notified = signal.notified();
            let (current, deadline) = self.address_observation();
            if current != observed {
                return current;
            }
            if let Some(deadline) = deadline {
                tokio::select! {
                    () = notified => {},
                    () = tokio::time::sleep_until(deadline) => {},
                }
            } else {
                notified.await;
            }
        }
    }

    /// Octets `a.b.c.d` for obfuscation key material; `[0,0,0,0]` when unknown.
    pub fn octets(&self) -> [u8; 4] {
        self.snapshot().octets()
    }

    /// Whether a current server or STUN observation provides a public IP.
    pub fn is_known(&self) -> bool {
        self.snapshot().is_known()
    }

    /// Whether the external UDP port has been confirmed by a remote peer.
    #[must_use]
    pub fn udp_port_is_peer_confirmed(&self) -> bool {
        self.snapshot().udp_port_is_peer_confirmed()
    }

    /// The eD2k TCP port to advertise: the learned external port when known, else
    /// the given internal socket port (hello `tcp_port` / server login port).
    pub fn advertised_tcp_port(&self, internal_port: u16) -> u16 {
        self.snapshot().advertised_tcp_port(internal_port)
    }

    /// The eD2k UDP port to advertise: the learned external port when known, else
    /// the given internal socket port (`CT_EMULE_UDPPORTS` / `ET_UDPPORT`).
    pub fn advertised_udp_port(&self, internal_port: u16) -> u16 {
        self.snapshot().advertised_udp_port(internal_port)
    }

    fn callback_binding(&self) -> (PublicIpCursor, TcpGrantCursor, ReachabilitySnapshot) {
        let (snapshot, revision, tcp_revision) = self.snapshot_with_revisions();
        let address = PublicIpCursor {
            address: snapshot.public_ip(),
            revision,
        };
        let grant = TcpGrantCursor {
            mapped: snapshot.nat_mapped_tcp_port.map(NatPortGrant::port),
            revision: tcp_revision,
        };
        (address, grant, snapshot)
    }

    /// Retain one public address incarnation and TCP grant before waiting
    /// for a callback ticket, relay or discovery result.
    pub fn callback_endpoint(&self, bound: u16) -> CallbackEndpoint {
        self.callback_endpoint_and_snapshot(bound).0
    }

    /// OP_LOGINREQUEST takes both ports from the same snapshot. Retain
    /// the original TCP assignment while the handshake is in flight.
    pub(crate) fn callback_endpoint_and_snapshot(
        &self,
        bound: u16,
    ) -> (CallbackEndpoint, ReachabilitySnapshot) {
        let (address, grant, snapshot) = self.callback_binding();
        let endpoint = CallbackEndpoint {
            reader: self.clone(),
            address,
            bound,
            grant,
        };
        (endpoint, snapshot)
    }
}

impl ReachabilityRuntimeAuthority {
    pub fn new() -> Self {
        Self::default()
    }

    /// Issues a read-only handle for data-plane consumers.
    pub fn reader(&self) -> ExternalReachability {
        ExternalReachability {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Starts a fresh ownership generation and atomically revokes older facts.
    pub fn begin_runtime(&self) -> ReachabilityRuntimeLease {
        let mut state = self.inner.write();
        state.next_runtime_generation = state
            .next_runtime_generation
            .checked_add(1)
            .expect("reachability runtime generation exhausted");
        let generation = state.next_runtime_generation;
        state.observer = None;
        state.port_hints = None;
        state.port_scopes = crate::nat::PortScopes::default();
        state.peer_assignments.clear();
        state.active_runtime_generation = Some(generation);
        state.tcp_proof = None;
        state.udp_retired_at = None;
        state.udp_assigned_at = None;
        state.active_server_generation = None;
        state.address_revision = state.address_revision.wrapping_add(1);
        state.tcp_revision = state.tcp_revision.wrapping_add(1);
        state.snapshot = ReachabilitySnapshot::default();
        state.address_changed.notify_waiters();
        state.callback_changed.notify_waiters();
        ReachabilityRuntimeLease {
            inner: Arc::clone(&self.inner),
            generation: Some(generation),
        }
    }
}

impl ReachabilityRuntimeLease {
    /// A weak link prevents stale writers from keeping a runtime registered.
    pub fn observe_public_ips(&self, observer: &Arc<dyn PublicIpObserver>) {
        let mut state = self.inner.write();
        if self.generation.is_some() && state.active_runtime_generation == self.generation {
            state.observer = Some(Arc::downgrade(observer));
        }
    }

    /// Retire this association with the rest of the admitted route.
    pub fn observe_port_hints(&self, hints: Arc<crate::nat::AutomaticPortHints>) {
        let mut state = self.inner.write();
        if self.generation.is_some() && state.active_runtime_generation == self.generation {
            state.port_hints = Some(hints);
        }
    }

    /// Issues a cloneable writer bound to this runtime generation.
    pub fn writer(&self) -> RuntimeReachabilityWriter {
        RuntimeReachabilityWriter {
            inner: Arc::clone(&self.inner),
            runtime_generation: self
                .generation
                .expect("retired reachability runtime lease cannot issue writers"),
        }
    }

    /// Invalidates this runtime before its tasks begin retirement.
    pub fn retire(&mut self) -> ReachabilityUpdate {
        let Some(generation) = self.generation.take() else {
            return ReachabilityUpdate::Unchanged;
        };
        let mut state = self.inner.write();
        if state.active_runtime_generation != Some(generation) {
            return ReachabilityUpdate::RejectedStale;
        }
        let changed = state.snapshot != ReachabilitySnapshot::default();
        state.observer = None;
        state.port_hints = None;
        state.port_scopes = crate::nat::PortScopes::default();
        state.peer_assignments.clear();
        state.active_runtime_generation = None;
        state.tcp_proof = None;
        state.active_server_generation = None;
        state.address_revision = state.address_revision.wrapping_add(1);
        state.tcp_revision = state.tcp_revision.wrapping_add(1);
        state.snapshot = ReachabilitySnapshot::default();
        state.address_changed.notify_waiters();
        state.callback_changed.notify_waiters();
        update_outcome(changed)
    }
}

impl Drop for ReachabilityRuntimeLease {
    fn drop(&mut self) {
        self.retire();
    }
}

impl RuntimeReachabilityWriter {
    /// Allocates a pending server generation owned by this runtime.
    pub fn begin_server_session(&self) -> Option<ServerReachabilityLease> {
        let mut state = self.inner.write();
        if state.active_runtime_generation != Some(self.runtime_generation) {
            return None;
        }
        state.next_server_generation = state
            .next_server_generation
            .checked_add(1)
            .expect("reachability server generation exhausted");
        Some(ServerReachabilityLease {
            inner: Arc::clone(&self.inner),
            runtime_generation: self.runtime_generation,
            server_generation: Some(state.next_server_generation),
        })
    }

    /// Records a successful STUN observation in this runtime. Refreshing the
    /// same still-current address extends its lifetime without changing its
    /// value for callers that react only to address changes.
    pub fn set_fallback_public_ip(&self, ip: Ipv4Addr) -> ReachabilityUpdate {
        self.set_fallback_public_ip_at(ip, Instant::now())
    }

    /// Adopt a bound STUN observation without extending its lifetime on reuse.
    pub fn set_fallback_public_ip_at(
        &self,
        ip: Ipv4Addr,
        observed_at: Instant,
    ) -> ReachabilityUpdate {
        let mut state = self.inner.write();
        if state.active_runtime_generation != Some(self.runtime_generation) {
            return ReachabilityUpdate::RejectedStale;
        }
        let now = Instant::now();
        let previous = state.snapshot.fallback_public_ip;
        let Some(age) = now.checked_duration_since(observed_at) else {
            return ReachabilityUpdate::RejectedStale;
        };
        let expires_at = observed_at + STUN_PUBLIC_IP_TTL;
        if now >= expires_at || previous.is_some_and(|prior| prior.expires_at > expires_at) {
            return ReachabilityUpdate::RejectedStale;
        }
        state.expire_fallback(now);
        let previous_ip = state.snapshot;
        state.snapshot.fallback_public_ip = Some(StunPublicIpObservation {
            address: ip,
            observed_at_unix_secs: observed_at_unix_secs(age),
            expires_at,
        });
        state.address_updated(previous_ip);
        let observer = state.observer.clone();
        drop(state);
        // Revocation may retire this lease, so never call back under the lock.
        if let Some(observer) = observer.and_then(|weak| weak.upgrade()) {
            observer.observed(ip);
        }
        let same_current_address = previous
            .is_some_and(|observation| observation.address == ip && now < observation.expires_at);
        update_outcome(!same_current_address)
    }

    pub fn set_nat_mapped_ports(
        &self,
        tcp_port: Option<NatPortGrant>,
        udp_port: Option<NatPortGrant>,
    ) -> ReachabilityUpdate {
        let generation = tcp_port
            .or(udp_port)
            .and_then(|grant| grant.source)
            .map_or(0, |source| source.generation);
        self.publish_gateway_grants(tcp_port, udp_port, generation)
    }

    pub(crate) fn publish_gateway_grants(
        &self,
        tcp_port: Option<NatPortGrant>,
        udp_port: Option<NatPortGrant>,
        generation: u64,
    ) -> ReachabilityUpdate {
        self.publish_scoped_grants(
            tcp_port,
            udp_port,
            generation,
            crate::nat::PortScopes::default(),
        )
    }

    pub(crate) fn publish_scoped_grants(
        &self,
        tcp_port: Option<NatPortGrant>,
        udp_port: Option<NatPortGrant>,
        generation: u64,
        scopes: crate::nat::PortScopes,
    ) -> ReachabilityUpdate {
        self.update_state(|state| {
            // Delayed proof of a previous assignment cannot qualify a new
            // preference, even if the gateway later hands out the same number.
            if state.port_hints.is_some() {
                let identity = |grant: NatPortGrant| (grant.port, grant.source);
                let prior = state.snapshot.nat_mapped_udp_port;
                if prior.map(identity) != udp_port.map(identity)
                    || prior.is_some_and(|p| !p.is_current_at(Instant::now(), SystemTime::now()))
                    || state.port_scopes.get(crate::nat::TransportProtocol::Udp)
                        != scopes.get(crate::nat::TransportProtocol::Udp)
                {
                    state.udp_assigned_at = udp_port.map(|_| time::OffsetDateTime::now_utc());
                }
            }
            state.snapshot.gateway_generation = generation;
            state.snapshot.nat_mapped_tcp_port = tcp_port;
            state.snapshot.nat_mapped_udp_port = udp_port;
            state.port_scopes = scopes;
            if let Some(hints) = &state.port_hints {
                hints.retain_current(
                    scopes,
                    [
                        tcp_port.map(NatPortGrant::port),
                        udp_port.map(NatPortGrant::port),
                    ],
                );
            }
        })
    }

    pub fn set_peer_confirmed_udp_port(&self, port: u16) -> ReachabilityUpdate {
        self.update(|snapshot| {
            if let Some(proof) = PeerUdpConfirmation::from_round(
                port,
                time::OffsetDateTime::now_utc(),
                Instant::now(),
            ) {
                snapshot.peer_confirmed_udp_port = Some(proof);
            }
        })
    }

    /// Publish only if the address tested by this round is still current.
    pub fn set_peer_confirmed_udp_port_for_ip(
        &self,
        port: u16,
        expected_ip: Option<Ipv4Addr>,
    ) -> ReachabilityUpdate {
        self.set_peer_confirmed_udp_port_for_ip_at(
            port,
            expected_ip,
            time::OffsetDateTime::now_utc(),
        )
    }

    /// Store the tester's completion time, including when a result is
    /// delivered later or refined to prefer a reachable internal port.
    pub fn set_peer_confirmed_udp_port_for_ip_at(
        &self,
        port: u16,
        expected_ip: Option<Ipv4Addr>,
        completed_at: time::OffsetDateTime,
    ) -> ReachabilityUpdate {
        let mut state = self.inner.write();
        if state.active_runtime_generation != Some(self.runtime_generation) {
            return ReachabilityUpdate::RejectedStale;
        }
        let now = Instant::now();
        state.expire_fallback(now);
        if state.snapshot.public_ip() != expected_ip
            || state
                .udp_retired_at
                .is_some_and(|cutoff| completed_at <= cutoff)
        {
            return ReachabilityUpdate::RejectedStale;
        }
        if port == 0 {
            return ReachabilityUpdate::Unchanged;
        }
        let Some(mut proof) = PeerUdpConfirmation::from_round(port, completed_at, now) else {
            return ReachabilityUpdate::RejectedStale;
        };
        let before = state.snapshot.peer_confirmed_udp_port;
        if let Some(prior) = before {
            if prior.completed_at > completed_at {
                return ReachabilityUpdate::RejectedStale;
            }
            if prior.completed_at == completed_at {
                if !prior.is_current_at(now) {
                    return ReachabilityUpdate::RejectedStale;
                }
                proof.expires_at = prior.expires_at;
            }
        }
        state.snapshot.peer_confirmed_udp_port = Some(proof);
        if state
            .udp_assigned_at
            .is_some_and(|start| completed_at > start)
        {
            state.remember_verified_port(
                crate::nat::TransportProtocol::Udp,
                port,
                completed_at.unix_timestamp(),
            );
        }
        update_outcome(before.is_none_or(|prior| prior.port != port || !prior.is_current_at(now)))
    }

    /// Withdraw only the translated peer proof that lost confirmation. A later
    /// check can verify the same port again, independently of any gateway grant.
    pub fn retire_udp_peer_verification(
        &self,
        expected: crate::kad_firewall::UdpPeerVerification,
    ) -> ReachabilityUpdate {
        self.update(|snapshot| {
            if snapshot.public_ip() == Some(*expected.external_address.ip())
                && snapshot.peer_confirmed_udp_port.is_some_and(|peer| {
                    peer.port == expected.external_address.port()
                        && peer.completed_at == expected.observed_at
                })
            {
                snapshot.peer_confirmed_udp_port = None;
            }
        })
    }

    pub fn clear_peer_confirmed_udp_port(&self) -> ReachabilityUpdate {
        self.update(|snapshot| snapshot.peer_confirmed_udp_port = None)
    }

    fn update(&self, apply: impl FnOnce(&mut ReachabilitySnapshot)) -> ReachabilityUpdate {
        self.update_state(|state| apply(&mut state.snapshot))
    }

    fn update_state(&self, apply: impl FnOnce(&mut ReachabilityState)) -> ReachabilityUpdate {
        let mut state = self.inner.write();
        if state.active_runtime_generation != Some(self.runtime_generation) {
            return ReachabilityUpdate::RejectedStale;
        }
        let before = state.snapshot;
        apply(&mut state);
        let restarted = before.gateway_generation != state.snapshot.gateway_generation;
        if restarted
            || before
                .nat_mapped_udp_port
                .and_then(|g| g.source)
                .zip(state.snapshot.nat_mapped_udp_port.and_then(|g| g.source))
                .is_some_and(|(old, new)| old != new)
        {
            state.snapshot.peer_confirmed_udp_port = None;
            state.udp_retired_at = Some(time::OffsetDateTime::now_utc());
        }
        if restarted || state.snapshot.nat_mapped_tcp_port != before.nat_mapped_tcp_port {
            // A lease can lapse and return on the same port before the
            // observer runs. Compare at one instant, including suspend time.
            let now = Instant::now();
            let wall = SystemTime::now();
            let active = |snapshot: ReachabilitySnapshot| {
                snapshot
                    .nat_mapped_tcp_port
                    .filter(|grant| grant.is_current_at(now, wall))
                    .map(|grant| (grant.port, grant.source))
            };
            if restarted || active(before) != active(state.snapshot) {
                state.tcp_proof = None;
                state.tcp_revision = state.tcp_revision.wrapping_add(1);
            }
            // A continuous renewal still moves the observer's next wakeup.
            state.callback_changed.notify_waiters();
        }
        update_outcome(state.snapshot != before)
    }
}

impl ServerReachabilityLease {
    /// Issues the writer carried by this server attempt.
    pub fn writer(&self) -> ServerReachabilityWriter {
        ServerReachabilityWriter {
            inner: Arc::clone(&self.inner),
            runtime_generation: self.runtime_generation,
            server_generation: self
                .server_generation
                .expect("retired server reachability lease cannot issue writers"),
        }
    }

    /// Activates this session and atomically revokes prior server evidence.
    pub fn activate(&mut self) -> ReachabilityUpdate {
        let Some(server_generation) = self.server_generation else {
            return ReachabilityUpdate::RejectedStale;
        };
        let mut state = self.inner.write();
        if state.active_runtime_generation != Some(self.runtime_generation) {
            return ReachabilityUpdate::RejectedStale;
        }
        let changed = state.active_server_generation != Some(server_generation)
            || state.snapshot.server_public_ip.is_some();
        state.expire_fallback(Instant::now());
        let previous = state.snapshot;
        state.peer_assignments.clear();
        state.active_server_generation = Some(server_generation);
        state.snapshot.server_public_ip = None;
        state.callback_changed.notify_waiters();
        state.address_updated(previous);
        update_outcome(changed)
    }

    /// Retires this session without disturbing a newer active generation.
    pub fn retire(&mut self) -> ReachabilityUpdate {
        let Some(server_generation) = self.server_generation.take() else {
            return ReachabilityUpdate::Unchanged;
        };
        let mut state = self.inner.write();
        if state.active_runtime_generation != Some(self.runtime_generation)
            || state.active_server_generation != Some(server_generation)
        {
            return ReachabilityUpdate::RejectedStale;
        }
        state.expire_fallback(Instant::now());
        let previous = state.snapshot;
        let changed = state.snapshot.server_public_ip.take().is_some();
        state.address_updated(previous);
        state.peer_assignments.clear();
        state.active_server_generation = None;
        state.callback_changed.notify_waiters();
        update_outcome(changed)
    }
}

impl Drop for ServerReachabilityLease {
    fn drop(&mut self) {
        self.retire();
    }
}

impl ServerReachabilityWriter {
    pub fn set_server_public_ip(&self, ip: Ipv4Addr) -> ReachabilityUpdate {
        self.update(|snapshot| {
            if snapshot
                .server_public_ip
                .is_none_or(|observation| observation.address != ip)
            {
                snapshot.server_public_ip = Some(ServerPublicIpObservation {
                    address: ip,
                    observed_at_unix_secs: observed_at_unix_secs(Duration::ZERO),
                });
            }
        })
    }

    pub fn clear_server_public_ip(&self) -> ReachabilityUpdate {
        self.update(|snapshot| snapshot.server_public_ip = None)
    }

    fn owns_session(&self, state: &ReachabilityState) -> bool {
        state.active_runtime_generation == Some(self.runtime_generation)
            && state.active_server_generation == Some(self.server_generation)
    }

    /// The selected login alone may refresh its advertised port. Revocation
    /// wins even during the cooldown. A quiet grant can expire without a write.
    #[cfg(test)]
    pub(crate) async fn wait_for_callback_port_change(
        &self,
        target: &CallbackEndpoint,
        relogin_after: Option<Instant>,
    ) -> Option<u16> {
        if !Arc::ptr_eq(&self.inner, &target.reader.inner) {
            return None;
        }
        ReachabilityState::wait_for_callback_port(&self.inner, Some(self), target, relogin_after)
            .await
    }

    fn update(&self, apply: impl FnOnce(&mut ReachabilitySnapshot)) -> ReachabilityUpdate {
        let mut state = self.inner.write();
        if !self.owns_session(&state) {
            return ReachabilityUpdate::RejectedStale;
        }
        state.expire_fallback(Instant::now());
        let before = state.snapshot;
        apply(&mut state.snapshot);
        state.address_updated(before);
        let outcome = update_outcome(state.snapshot != before);
        let observed = state.snapshot.server_public_ip;
        let observer = state.observer.clone();
        drop(state);
        if let Some(observation) = observed
            && let Some(observer) = observer.and_then(|weak| weak.upgrade())
        {
            observer.observed(observation.address);
        }
        outcome
    }
}

fn observed_at_unix_secs(age: Duration) -> Option<u64> {
    SystemTime::now()
        .checked_sub(age)?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|elapsed| elapsed.as_secs())
}

fn update_outcome(changed: bool) -> ReachabilityUpdate {
    if changed {
        ReachabilityUpdate::Changed
    } else {
        ReachabilityUpdate::Unchanged
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reachability_fixture() -> (ReachabilityRuntimeAuthority, ExternalReachability) {
        let authority = ReachabilityRuntimeAuthority::new();
        let reachability = authority.reader();
        (authority, reachability)
    }

    fn runtime_writer(
        authority: &ReachabilityRuntimeAuthority,
    ) -> (ReachabilityRuntimeLease, RuntimeReachabilityWriter) {
        let lease = authority.begin_runtime();
        let writer = lease.writer();
        (lease, writer)
    }

    fn active_server_writer(
        runtime_writer: &RuntimeReachabilityWriter,
    ) -> (ServerReachabilityLease, ServerReachabilityWriter) {
        let mut lease = runtime_writer.begin_server_session().unwrap();
        assert_eq!(lease.activate(), ReachabilityUpdate::Changed);
        let writer = lease.writer();
        (lease, writer)
    }

    #[tokio::test(start_paused = true)]
    async fn coalesced_address_round_trip_still_invalidates_the_previous_route() {
        let (authority, reader) = reachability_fixture();
        let (_runtime, writer) = runtime_writer(&authority);
        let (_lease, server) = active_server_writer(&writer);
        let ip = Ipv4Addr::new(203, 0, 113, 1);
        server.set_server_public_ip(ip);
        let seen = reader.public_ip_cursor();
        writer.set_peer_confirmed_udp_port(53000);
        server.set_server_public_ip(Ipv4Addr::new(203, 0, 113, 2));
        server.set_server_public_ip(ip);
        let next = tokio::time::timeout(
            Duration::from_secs(1),
            reader.wait_for_public_ip_update(seen),
        )
        .await
        .unwrap();
        assert_ne!(next, seen);
        assert_eq!(next.address, seen.address);
        assert!(!reader.udp_port_is_peer_confirmed());
    }

    #[tokio::test(start_paused = true)]
    async fn idle_address_watcher_only_wakes_for_the_effective_ip_or_its_expiry() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Context, Poll, Wake, Waker};

        #[derive(Default)]
        struct Counter(AtomicUsize);
        impl Wake for Counter {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let (authority, reader) = reachability_fixture();
        let (mut runtime, writer) = runtime_writer(&authority);
        let (mut session, server) = active_server_writer(&writer);
        let ip = Ipv4Addr::new(203, 0, 113, 2);
        server.set_server_public_ip(ip);
        assert_eq!(reader.wait_for_public_ip_change(None).await, Some(ip));
        let counter = Arc::new(Counter::default());
        let waker = Waker::from(Arc::clone(&counter));
        let mut watcher = std::pin::pin!(reader.wait_for_public_ip_change(Some(ip)));
        let mut poll = || watcher.as_mut().poll(&mut Context::from_waker(&waker));
        assert_eq!(poll(), Poll::Pending);
        // The former 250 ms loop woke 240 times a minute. Neither an idle
        // minute nor redundant server or shadowed STUN evidence needs a poll.
        tokio::time::advance(Duration::from_secs(60)).await;
        for _ in 0..10 {
            server.set_server_public_ip(ip);
            writer.set_fallback_public_ip(ip);
        }
        assert_eq!(counter.0.load(Ordering::Relaxed), 0);
        session.retire();
        assert_eq!(counter.0.load(Ordering::Relaxed), 1);
        assert_eq!(poll(), Poll::Pending);
        tokio::time::advance(STUN_PUBLIC_IP_TTL).await;
        assert_eq!(poll(), Poll::Ready(None));

        let stopped = tokio::spawn({
            let reader = reader.clone();
            async move { reader.wait_for_public_ip_change(None).await }
        });
        tokio::task::yield_now().await;
        stopped.abort();
        assert!(stopped.await.unwrap_err().is_cancelled());
        runtime.retire();
        assert_eq!(
            writer.set_fallback_public_ip(ip),
            ReachabilityUpdate::RejectedStale
        );
    }

    #[tokio::test(start_paused = true)]
    async fn address_change_retires_old_udp_proof_and_preserves_local_grants() {
        let (authority, reader) = reachability_fixture();
        let (_runtime, writer) = runtime_writer(&authority);
        let (mut session, server) = active_server_writer(&writer);
        let old = Ipv4Addr::new(203, 0, 113, 1);
        let new = Ipv4Addr::new(203, 0, 113, 2);
        server.set_server_public_ip(old);
        writer.set_nat_mapped_ports(None, NatPortGrant::new(45000, None));
        writer.set_peer_confirmed_udp_port_for_ip(51000, Some(old));
        let change = tokio::spawn({
            let reader = reader.clone();
            async move { reader.wait_for_public_ip_change(Some(old)).await }
        });
        tokio::task::yield_now().await;
        writer.set_fallback_public_ip(new);
        tokio::task::yield_now().await;
        assert!(!change.is_finished());
        assert_eq!(reader.advertised_udp_port(4665), 51000);
        session.retire();
        assert_eq!(change.await.unwrap(), Some(new));
        assert_eq!(reader.advertised_udp_port(4665), 45000);
        assert_eq!(
            writer.set_peer_confirmed_udp_port_for_ip(51000, Some(old)),
            ReachabilityUpdate::RejectedStale
        );
        writer.set_peer_confirmed_udp_port_for_ip(52000, Some(new));
        let changed = reader.wait_for_public_ip_change(Some(new));
        tokio::pin!(changed);
        tokio::select! {
            _ = &mut changed => panic!("expired before refresh"),
            () = tokio::time::sleep(STUN_PUBLIC_IP_TTL / 2) => {}
        }
        writer.set_fallback_public_ip(new);
        tokio::time::advance(STUN_PUBLIC_IP_TTL / 2).await;
        assert!(reader.udp_port_is_peer_confirmed());
        assert_eq!(changed.await, None);
        assert_eq!(reader.advertised_udp_port(4665), 45000);
        writer.set_fallback_public_ip(new);
        assert!(!reader.udp_port_is_peer_confirmed());
    }

    #[test]
    fn public_ip_unknown_before_runtime_publication() {
        let r = ReachabilityRuntimeAuthority::new().reader();
        assert!(!r.is_known());
        assert_eq!(r.get(), None);
        assert_eq!(r.octets(), [0, 0, 0, 0]);
    }

    #[tokio::test(start_paused = true)]
    async fn reused_stun_observation_preserves_age_and_runtime_ownership() {
        let (authority, reader) = reachability_fixture();
        let (mut lease, writer) = runtime_writer(&authority);
        let ip = Ipv4Addr::new(198, 51, 100, 2);
        let at = Instant::now();
        tokio::time::advance(STUN_PUBLIC_IP_TTL / 2).await;
        let (mut session, server) = active_server_writer(&writer);
        let live = Ipv4Addr::new(203, 0, 113, 2);
        server.set_server_public_ip(live);
        assert_eq!(
            writer.set_fallback_public_ip_at(ip, at),
            ReachabilityUpdate::Changed
        );
        assert_eq!(reader.get(), Some(live));
        session.retire();
        assert_eq!(reader.get(), Some(ip));
        tokio::time::advance(STUN_PUBLIC_IP_TTL / 2).await;
        assert_eq!(reader.get(), None);
        assert_eq!(
            writer.set_fallback_public_ip_at(ip, at),
            ReachabilityUpdate::RejectedStale
        );

        let earlier = Instant::now();
        tokio::time::advance(Duration::from_secs(1)).await;
        writer.set_fallback_public_ip(live);
        assert_eq!(
            writer.set_fallback_public_ip_at(ip, earlier),
            ReachabilityUpdate::RejectedStale
        );
        assert_eq!(reader.get(), Some(live));
        lease.retire();
        assert_eq!(
            writer.set_fallback_public_ip_at(ip, Instant::now()),
            ReachabilityUpdate::RejectedStale
        );
        assert_eq!(reader.get(), None);
    }

    #[test]
    fn server_evidence_overrides_independently_refreshed_fallback() {
        let (authority, r) = reachability_fixture();
        let (_runtime, runtime_writer) = runtime_writer(&authority);
        assert_eq!(
            runtime_writer.set_fallback_public_ip(Ipv4Addr::new(198, 51, 100, 1)),
            ReachabilityUpdate::Changed
        );
        assert_eq!(
            runtime_writer.set_fallback_public_ip(Ipv4Addr::new(198, 51, 100, 1)),
            ReachabilityUpdate::Unchanged
        );
        assert_eq!(r.get(), Some(Ipv4Addr::new(198, 51, 100, 1)));
        let (mut server, server_writer) = active_server_writer(&runtime_writer);
        server_writer.set_server_public_ip(Ipv4Addr::new(203, 0, 113, 9));
        assert_eq!(r.octets(), [203, 0, 113, 9]);
        runtime_writer.set_fallback_public_ip(Ipv4Addr::new(198, 51, 100, 2));
        assert_eq!(r.octets(), [203, 0, 113, 9]);
        assert_eq!(server.retire(), ReachabilityUpdate::Changed);
        assert_eq!(r.get(), Some(Ipv4Addr::new(198, 51, 100, 2)));
        assert_eq!(server.retire(), ReachabilityUpdate::Unchanged);
    }

    #[tokio::test(start_paused = true)]
    async fn wire_reads_discard_stun_at_its_deadline() {
        let (authority, reachability) = reachability_fixture();
        let (_runtime, runtime_writer) = runtime_writer(&authority);
        let fallback = Ipv4Addr::new(198, 51, 100, 1);
        runtime_writer.set_fallback_public_ip(fallback);

        let second = Duration::from_secs(1);
        tokio::time::advance(Duration::from_secs(30 * 60) - second).await;
        assert_eq!(reachability.get(), Some(fallback));
        assert_eq!(reachability.octets(), fallback.octets());

        tokio::time::advance(second).await;
        let snapshot = reachability.snapshot();
        assert_eq!(snapshot.public_ip(), None);
        assert!(snapshot.stun_public_ip_observation().is_none());
        assert!(!reachability.is_known());
        assert_eq!(reachability.octets(), [0; 4]);
        assert_eq!(
            runtime_writer.set_fallback_public_ip(fallback),
            ReachabilityUpdate::Changed
        );
        assert_eq!(reachability.get(), Some(fallback));
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_success_extends_stun_lifetime_without_an_address_change() {
        let (authority, reachability) = reachability_fixture();
        let (_runtime, runtime_writer) = runtime_writer(&authority);
        let fallback = Ipv4Addr::new(198, 51, 100, 1);
        runtime_writer.set_fallback_public_ip(fallback);
        let original = reachability
            .snapshot()
            .stun_public_ip_observation()
            .unwrap();

        let elapsed = STUN_PUBLIC_IP_TTL / 2;
        tokio::time::advance(elapsed).await;
        assert_eq!(
            runtime_writer.set_fallback_public_ip(fallback),
            ReachabilityUpdate::Unchanged
        );
        let refreshed = reachability
            .snapshot()
            .stun_public_ip_observation()
            .unwrap();
        assert_eq!(refreshed.expires_at, original.expires_at + elapsed);

        tokio::time::advance(STUN_PUBLIC_IP_TTL - elapsed).await;
        assert_eq!(reachability.get(), Some(fallback));
        tokio::time::advance(elapsed).await;
        assert_eq!(reachability.get(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn live_server_address_outlives_stun_without_revealing_expired_fallback() {
        let (authority, reachability) = reachability_fixture();
        let (_runtime, runtime_writer) = runtime_writer(&authority);
        let (mut server, server_writer) = active_server_writer(&runtime_writer);
        let live = Ipv4Addr::new(203, 0, 113, 9);
        server_writer.set_server_public_ip(live);
        runtime_writer.set_fallback_public_ip(Ipv4Addr::new(198, 51, 100, 1));

        tokio::time::advance(STUN_PUBLIC_IP_TTL).await;
        assert_eq!(reachability.get(), Some(live));
        assert!(
            reachability
                .snapshot()
                .stun_public_ip_observation()
                .is_none()
        );
        assert_eq!(server.retire(), ReachabilityUpdate::Changed);
        assert_eq!(reachability.get(), None);
    }

    #[test]
    fn ports_fall_back_to_internal_until_learned() {
        let (authority, r) = reachability_fixture();
        let (_runtime, writer) = runtime_writer(&authority);
        assert_eq!(r.advertised_tcp_port(4662), 4662);
        assert_eq!(r.advertised_udp_port(4672), 4672);
        writer.set_nat_mapped_ports(
            NatPortGrant::new(45000, None),
            NatPortGrant::new(51000, None),
        );
        assert_eq!(r.advertised_tcp_port(4662), 45000);
        assert_eq!(r.advertised_udp_port(4672), 51000);
        writer.set_nat_mapped_ports(NatPortGrant::new(45000, None), None);
        assert_eq!(r.advertised_udp_port(4672), 4672);
    }

    #[tokio::test(start_paused = true)]
    async fn callback_port_watch_tracks_renewals_expiry_and_replacement() {
        let (authority, _) = reachability_fixture();
        let (_runtime, writer) = runtime_writer(&authority);
        let (_lease, server) = active_server_writer(&writer);
        let start = Instant::now();
        let grant = |secs| NatPortGrant::new(45000, Some(start + Duration::from_secs(secs)));
        writer.set_nat_mapped_ports(grant(30), None);
        let login = authority.reader().callback_endpoint(4662);
        let change = server.wait_for_callback_port_change(&login, None);
        tokio::pin!(change);
        let second = Duration::from_secs(1);
        assert!(tokio::time::timeout(second, &mut change).await.is_err());
        writer.set_nat_mapped_ports(grant(4), None);
        assert!(tokio::time::timeout(second, &mut change).await.is_err());
        writer.set_nat_mapped_ports(grant(6), NatPortGrant::new(46000, None));
        // A renewal of the same port must neither reconnect nor leave the
        // old timer armed, even when its first deadline was much later.
        assert!(tokio::time::timeout(3 * second, &mut change).await.is_err());
        assert_eq!(
            tokio::time::timeout(2 * second, change).await.unwrap(),
            Some(4662)
        );

        let fallback = authority.reader().callback_endpoint(4662);
        let changed = server.wait_for_callback_port_change(&fallback, None);
        tokio::pin!(changed);
        assert!(tokio::time::timeout(second, &mut changed).await.is_err());
        let (_next_lease, next) = active_server_writer(&writer);
        assert_eq!(tokio::time::timeout(second, changed).await.unwrap(), None);

        writer.set_nat_mapped_ports(NatPortGrant::new(42000, None), None);
        let delayed = next.wait_for_callback_port_change(&fallback, Some(start + 300 * second));
        tokio::pin!(delayed);
        assert!(tokio::time::timeout(second, &mut delayed).await.is_err());
        let _replacement = authority.begin_runtime();
        assert_eq!(tokio::time::timeout(second, delayed).await.unwrap(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn pending_global_callback_tracks_its_address_and_tcp_lease_only() {
        let (authority, reader) = reachability_fixture();
        let (_runtime, writer) = runtime_writer(&authority);
        let address = Ipv4Addr::new(198, 51, 100, 10);
        writer.set_fallback_public_ip(address);
        let second = Duration::from_secs(1);
        let tcp = |ttl| NatPortGrant::new(45000, Some(Instant::now() + second * ttl));
        writer.set_nat_mapped_ports(tcp(3), None);
        let pending = reader.callback_endpoint(4662);
        assert_eq!(pending.tcp_port(), 45000);
        assert_eq!(pending.public_ip(), Some(address));
        assert!(pending.is_current());
        let watch = pending.changed();
        tokio::pin!(watch);
        assert!(tokio::time::timeout(second, &mut watch).await.is_err());
        writer.set_nat_mapped_ports(tcp(5), NatPortGrant::new(44000, None));
        assert!(tokio::time::timeout(3 * second, &mut watch).await.is_err());
        // No write or unrelated UDP renewal is needed to wake a quiet expiry.
        tokio::time::timeout(3 * second, watch).await.unwrap();

        assert!(!pending.is_current());
        let restored = reader.callback_endpoint(4662);
        assert_eq!(restored.tcp_port(), 4662);
        writer.set_fallback_public_ip(Ipv4Addr::new(198, 51, 100, 11));
        writer.set_fallback_public_ip(address);
        assert!(!restored.is_current());
        assert!(restored.tcp_assignment_current());
        assert!(reader.snapshot_for_server_login(Some(&restored)).1);
        let other = ReachabilityRuntimeAuthority::new();
        assert!(!other.reader().snapshot_for_server_login(Some(&restored)).1);
        assert!(other.reader().snapshot_for_server_login(None).1);
        tokio::time::timeout(second, restored.changed())
            .await
            .unwrap();
        let restored = reader.callback_endpoint(4662);
        let replacement = authority.begin_runtime();
        replacement.writer().set_fallback_public_ip(address);
        assert!(!restored.is_current());
        assert!(!restored.tcp_assignment_current());
        assert!(!reader.snapshot_for_server_login(Some(&restored)).1);
        tokio::time::timeout(second, restored.changed())
            .await
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_assignment_tracks_reuse_and_quiet_expiry_even_on_the_bound_number() {
        let (authority, reader) = reachability_fixture();
        let (_runtime, writer) = runtime_writer(&authority);
        let second = Duration::from_secs(1);
        let map = |port| {
            writer.set_nat_mapped_ports(
                NatPortGrant::new(port, Some(Instant::now() + 5 * second)),
                None,
            );
        };
        map(4662);
        let original = reader.callback_endpoint(4662);
        map(4900);
        map(4662);
        let next = reader.callback_endpoint(4662);
        assert!(!original.is_current());
        assert_ne!(original, next);
        tokio::time::timeout(second, original.changed())
            .await
            .unwrap();
        tokio::time::timeout(6 * second, next.changed())
            .await
            .unwrap();
        assert!(!next.is_current());
        let fallback = reader.callback_endpoint(4662);
        assert_eq!(fallback.tcp_port(), next.tcp_port());
        map(4662);
        assert!(!fallback.is_current());
        assert!(!next.is_current());
        assert!(reader.callback_endpoint(4662).is_current());
    }

    #[tokio::test(start_paused = true)]
    async fn wire_snapshot_discards_nat_grants_at_their_deadlines() {
        let (authority, reachability) = reachability_fixture();
        let (_runtime, writer) = runtime_writer(&authority);
        let start = Instant::now();
        writer.set_nat_mapped_ports(
            NatPortGrant::new(45000, Some(start + Duration::from_secs(5))),
            NatPortGrant::new(46000, Some(start + Duration::from_secs(9))),
        );

        assert_eq!(
            reachability.snapshot().advertised_ports(4662, 4672),
            AdvertisedPorts {
                tcp: 45000,
                udp: 46000
            }
        );
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(
            reachability.snapshot().advertised_ports(4662, 4672),
            AdvertisedPorts {
                tcp: 4662,
                udp: 46000
            }
        );

        writer.set_peer_confirmed_udp_port(51000);
        tokio::time::advance(Duration::from_secs(4)).await;
        assert_eq!(reachability.advertised_udp_port(4672), 51000);
        assert!(reachability.udp_port_is_peer_confirmed());
        writer.clear_peer_confirmed_udp_port();
        assert_eq!(reachability.advertised_udp_port(4672), 4672);
    }

    #[tokio::test(start_paused = true)]
    async fn quiet_peer_proof_expires_without_another_round_and_exposes_the_latest_gateway_port() {
        let (authority, reader) = reachability_fixture();
        let (_runtime, writer) = runtime_writer(&authority);
        let (_server_lease, server) = active_server_writer(&writer);
        let ip = Ipv4Addr::new(203, 0, 113, 1);
        server.set_server_public_ip(ip);
        writer.set_nat_mapped_ports(None, NatPortGrant::new(45000, None));
        let completed = time::OffsetDateTime::now_utc() - time::SignedDuration::seconds(1);
        let repeat = |port| writer.set_peer_confirmed_udp_port_for_ip_at(port, Some(ip), completed);
        assert_eq!(repeat(51000), ReachabilityUpdate::Changed);
        let before = reader.snapshot();
        tokio::time::advance(Duration::from_secs(60 * 60)).await;
        writer.set_nat_mapped_ports(None, NatPortGrant::new(46000, None));
        assert_eq!(repeat(51000), ReachabilityUpdate::Unchanged);
        // A second reply can prefer the internal port without renewing its age.
        assert_eq!(repeat(4672), ReachabilityUpdate::Changed);
        assert_eq!(reader.advertised_udp_port(4672), 4672);
        tokio::time::advance(Duration::from_secs(66 * 60)).await;
        assert_eq!(reader.get(), Some(ip));
        assert!(!reader.udp_port_is_peer_confirmed());
        assert_eq!(reader.advertised_udp_port(4672), 46000);
        assert_eq!(before.advertised_udp_port(4672), 51000);
        assert_eq!(repeat(51000), ReachabilityUpdate::RejectedStale);
        writer.set_peer_confirmed_udp_port_for_ip(52000, Some(ip));
        assert_eq!(reader.advertised_udp_port(4672), 52000);
        assert_eq!(repeat(51000), ReachabilityUpdate::RejectedStale);
        assert_eq!(reader.advertised_udp_port(4672), 52000);
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_udp_proof_only_gets_its_remaining_lifetime() {
        let (authority, reader) = reachability_fixture();
        let (_runtime, writer) = runtime_writer(&authority);
        let now = time::OffsetDateTime::now_utc();
        for age in [-60, 126 * 60] {
            let completed = now - time::SignedDuration::seconds(age);
            assert_eq!(
                writer.set_peer_confirmed_udp_port_for_ip_at(50000, None, completed),
                ReachabilityUpdate::RejectedStale
            );
        }
        let completed = now - time::SignedDuration::minutes(125);
        writer.set_peer_confirmed_udp_port_for_ip_at(51000, None, completed);
        assert!(reader.udp_port_is_peer_confirmed());
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(reader.advertised_udp_port(4672), 4672);
        writer.set_peer_confirmed_udp_port_for_ip_at(52000, None, now);
        tokio::time::advance(Duration::from_secs(125 * 60)).await;
        assert_eq!(reader.advertised_udp_port(4672), 52000);
    }

    #[test]
    fn peer_confirmed_udp_port_takes_precedence_over_upnp() {
        let (authority, r) = reachability_fixture();
        let (_runtime, writer) = runtime_writer(&authority);
        // UPnP-derived value applies while no peer confirmation is in force.
        writer.set_nat_mapped_ports(None, NatPortGrant::new(45000, None));
        assert_eq!(r.advertised_udp_port(4672), 45000);
        assert!(!r.udp_port_is_peer_confirmed());
        // A peer-confirmed port pins the value.
        writer.set_peer_confirmed_udp_port(51000);
        assert!(r.udp_port_is_peer_confirmed());
        assert_eq!(r.advertised_udp_port(4672), 51000);
        // Subsequent UPnP syncs are retained but cannot supersede it.
        writer.set_nat_mapped_ports(None, NatPortGrant::new(46000, None));
        assert_eq!(r.advertised_udp_port(4672), 51000);
        // A zero peer confirmation is a no-op.
        writer.set_peer_confirmed_udp_port(0);
        assert_eq!(r.advertised_udp_port(4672), 51000);
        // Expiring the peer evidence reveals the latest UPnP mapping.
        assert_eq!(
            writer.clear_peer_confirmed_udp_port(),
            ReachabilityUpdate::Changed
        );
        assert!(!r.udp_port_is_peer_confirmed());
        assert_eq!(r.advertised_udp_port(4672), 46000);
        assert_eq!(
            writer.clear_peer_confirmed_udp_port(),
            ReachabilityUpdate::Unchanged
        );
    }

    #[test]
    fn runtime_retirement_revokes_every_owned_fact() {
        let (authority, r) = reachability_fixture();
        let (mut runtime, runtime_writer) = runtime_writer(&authority);
        let (_server, server_writer) = active_server_writer(&runtime_writer);
        server_writer.set_server_public_ip(Ipv4Addr::new(203, 0, 113, 9));
        runtime_writer.set_fallback_public_ip(Ipv4Addr::new(198, 51, 100, 2));
        runtime_writer.set_nat_mapped_ports(
            NatPortGrant::new(45000, None),
            NatPortGrant::new(46000, None),
        );
        runtime_writer.set_peer_confirmed_udp_port(51000);

        assert_eq!(runtime.retire(), ReachabilityUpdate::Changed);

        assert_eq!(r.get(), None);
        assert_eq!(r.advertised_tcp_port(4662), 4662);
        assert_eq!(r.advertised_udp_port(4672), 4672);
        assert!(!r.udp_port_is_peer_confirmed());
    }

    #[test]
    fn clones_share_one_cell() {
        let (authority, a) = reachability_fixture();
        let b = a.clone();
        let (_runtime, runtime_writer) = runtime_writer(&authority);
        let (_server, server_writer) = active_server_writer(&runtime_writer);
        server_writer.set_server_public_ip(Ipv4Addr::new(192, 0, 2, 5));
        runtime_writer.set_nat_mapped_ports(None, NatPortGrant::new(40000, None));
        assert_eq!(b.get(), Some(Ipv4Addr::new(192, 0, 2, 5)));
        assert_eq!(b.advertised_udp_port(4672), 40000);
    }

    #[test]
    fn snapshots_remain_stable_after_new_evidence_is_published() {
        let (authority, reachability) = reachability_fixture();
        let (_runtime, runtime_writer) = runtime_writer(&authority);
        runtime_writer.set_fallback_public_ip(Ipv4Addr::new(192, 0, 2, 5));
        runtime_writer.set_nat_mapped_ports(
            NatPortGrant::new(45000, None),
            NatPortGrant::new(46000, None),
        );
        let before = reachability.snapshot();

        let (_server, server_writer) = active_server_writer(&runtime_writer);
        server_writer.set_server_public_ip(Ipv4Addr::new(198, 51, 100, 9));
        runtime_writer.set_nat_mapped_ports(
            NatPortGrant::new(55000, None),
            NatPortGrant::new(56000, None),
        );

        assert_eq!(before.public_ip(), Some(Ipv4Addr::new(192, 0, 2, 5)));
        assert_eq!(before.advertised_tcp_port(4662), 45000);
        assert_eq!(before.advertised_udp_port(4672), 46000);
        let after = reachability.snapshot();
        assert_eq!(after.public_ip(), Some(Ipv4Addr::new(198, 51, 100, 9)));
        assert_eq!(after.advertised_tcp_port(4662), 55000);
        assert_eq!(after.advertised_udp_port(4672), 56000);
    }

    #[test]
    fn advertised_port_pairs_come_from_one_snapshot() {
        let (authority, reachability) = reachability_fixture();
        let (_runtime, writer) = runtime_writer(&authority);
        writer.set_nat_mapped_ports(
            NatPortGrant::new(45000, None),
            NatPortGrant::new(46000, None),
        );
        let before = reachability.snapshot();

        writer.set_nat_mapped_ports(NatPortGrant::new(55000, None), None);

        assert_eq!(
            before.advertised_ports(4662, 4672),
            AdvertisedPorts {
                tcp: 45000,
                udp: 46000,
            }
        );
        assert_eq!(
            reachability.snapshot().advertised_ports(4662, 4672),
            AdvertisedPorts {
                tcp: 55000,
                udp: 4672,
            }
        );
    }

    #[test]
    fn retired_runtime_writer_cannot_mutate_or_clear_new_generation() {
        let (authority, reachability) = reachability_fixture();
        let first_lease = authority.begin_runtime();
        let first_writer = first_lease.writer();
        assert_eq!(
            first_writer.set_fallback_public_ip(Ipv4Addr::new(192, 0, 2, 1)),
            ReachabilityUpdate::Changed
        );

        let mut second_lease = authority.begin_runtime();
        let second_writer = second_lease.writer();
        assert_eq!(
            second_writer.set_nat_mapped_ports(
                NatPortGrant::new(45_000, None),
                NatPortGrant::new(46_000, None)
            ),
            ReachabilityUpdate::Changed
        );
        assert_eq!(
            first_writer.set_fallback_public_ip(Ipv4Addr::new(192, 0, 2, 2)),
            ReachabilityUpdate::RejectedStale
        );
        assert_eq!(
            first_writer.clear_peer_confirmed_udp_port(),
            ReachabilityUpdate::RejectedStale
        );

        drop(first_lease);
        assert_eq!(reachability.advertised_tcp_port(4662), 45_000);
        assert_eq!(reachability.advertised_udp_port(4672), 46_000);
        assert_eq!(second_lease.retire(), ReachabilityUpdate::Changed);
        assert_eq!(reachability.snapshot(), ReachabilitySnapshot::default());
    }

    #[test]
    fn stale_server_writer_cannot_overwrite_or_clear_new_session() {
        let (authority, reachability) = reachability_fixture();
        let runtime_lease = authority.begin_runtime();
        let runtime_writer = runtime_lease.writer();
        let mut first_server = runtime_writer.begin_server_session().unwrap();
        let first_writer = first_server.writer();
        assert_eq!(
            first_writer.set_server_public_ip(Ipv4Addr::new(192, 0, 2, 1)),
            ReachabilityUpdate::RejectedStale
        );
        assert_eq!(first_server.activate(), ReachabilityUpdate::Changed);
        assert_eq!(
            first_writer.set_server_public_ip(Ipv4Addr::new(192, 0, 2, 1)),
            ReachabilityUpdate::Changed
        );

        let mut second_server = runtime_writer.begin_server_session().unwrap();
        let second_writer = second_server.writer();
        assert_eq!(second_server.activate(), ReachabilityUpdate::Changed);
        assert_eq!(
            second_writer.set_server_public_ip(Ipv4Addr::new(198, 51, 100, 2)),
            ReachabilityUpdate::Changed
        );
        assert_eq!(
            first_writer.set_server_public_ip(Ipv4Addr::new(203, 0, 113, 3)),
            ReachabilityUpdate::RejectedStale
        );
        assert_eq!(
            first_writer.clear_server_public_ip(),
            ReachabilityUpdate::RejectedStale
        );
        assert_eq!(first_server.retire(), ReachabilityUpdate::RejectedStale);
        assert_eq!(reachability.get(), Some(Ipv4Addr::new(198, 51, 100, 2)));

        drop(second_server);
        assert_eq!(reachability.get(), None);
    }
}
