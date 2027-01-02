use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering},
    },
    time::Duration,
};

use tokio::sync::{Mutex, RwLock, watch};
use tokio_util::sync::CancellationToken;

use crate::NatManager;
use emulebb_kad_proto::Ed2kHash;

use crate::{
    config::Ed2kRuntimeConfig,
    ed2k_tcp::{EMULE_CRYPT_REQUIRES, Ed2kHelloIdentity},
    ed2k_transfer::Ed2kSharedCatalog,
    kad_firewall::KadFirewallState,
};

use super::server_events::Ed2kServerListEventSender;
use super::{Ed2kServerSearchInbox, is_low_id};

#[derive(Clone, Debug, Default)]
pub struct Ed2kOfferFilesPublication {
    entries: Arc<StdMutex<HashMap<Ed2kHash, Ed2kOfferFilePublishStatus>>>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Ed2kOfferFilePublishPhase {
    #[default]
    Queued,
    Publishing,
    Published,
    Failed,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Ed2kOfferFilePublishStatus {
    pub phase: Ed2kOfferFilePublishPhase,
    pub last_success_at_ms: Option<i64>,
    // Successful writes before the first IDENT have no server ACK. Keep
    // two counts per existing hash instead of retaining a packet history.
    smallest_batch: u16,
    last_batch: u16,
}

impl Ed2kOfferFilesPublication {
    #[must_use]
    pub fn status(&self, file_hash: &Ed2kHash) -> Option<Ed2kOfferFilePublishStatus> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(file_hash)
            .cloned()
    }

    pub(super) fn reset(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }

    pub fn mark_queued(&self, file_hash: Ed2kHash) {
        self.set_phase(&[file_hash], Ed2kOfferFilePublishPhase::Queued);
    }

    pub(super) fn mark_publishing(&self, file_hashes: &[Ed2kHash]) {
        self.set_phase(file_hashes, Ed2kOfferFilePublishPhase::Publishing);
    }

    pub(super) fn mark_failed(&self, file_hashes: &[Ed2kHash]) {
        self.set_phase(file_hashes, Ed2kOfferFilePublishPhase::Failed);
    }

    fn set_phase(&self, hashes: &[Ed2kHash], phase: Ed2kOfferFilePublishPhase) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for &hash in hashes {
            entries.entry(hash).or_default().phase = phase;
        }
    }

    pub(super) fn mark_published(&self, file_hashes: &[Ed2kHash], published_at_ms: i64) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let count = u16::try_from(file_hashes.len()).expect("stock offer packet is bounded to 200");
        for &hash in file_hashes {
            let entry = entries.entry(hash).or_default();
            entry.phase = Ed2kOfferFilePublishPhase::Published;
            entry.last_success_at_ms = Some(published_at_ms);
            entry.last_batch = count;
            if entry.smallest_batch == 0 || count < entry.smallest_batch {
                entry.smallest_batch = count;
            }
        }
    }

    /// A first late IDENT can invalidate a successful socket write. A previous
    /// smaller offer of the same hash may still occupy a distinct-file slot.
    pub(super) fn requeue_oversized(
        &self,
        limit: usize,
        mut requeue: impl FnMut(Ed2kHash, bool),
    ) -> usize {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut rejected = 0;
        for (&hash, status) in entries.iter_mut() {
            if usize::from(status.last_batch) > limit {
                requeue(hash, usize::from(status.smallest_batch) > limit);
                *status = Ed2kOfferFilePublishStatus::default();
                rejected += 1;
            }
        }
        rejected
    }
}

#[derive(Clone)]
pub(super) struct ServerSessionActivation {
    state: watch::Receiver<ServerSessionActivationState>,
}

pub(super) struct ServerSessionActivator {
    state: watch::Sender<ServerSessionActivationState>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ServerSessionActivationState {
    Pending,
    Active,
    Retired,
}

impl ServerSessionActivation {
    pub(super) fn active() -> Self {
        let (_, state) = watch::channel(ServerSessionActivationState::Active);
        Self { state }
    }

    pub(super) fn pending() -> (Self, ServerSessionActivator) {
        let (sender, state) = watch::channel(ServerSessionActivationState::Pending);
        (Self { state }, ServerSessionActivator { state: sender })
    }

    pub(super) fn is_active(&self) -> bool {
        *self.state.borrow() == ServerSessionActivationState::Active
    }

    pub(super) async fn wait_until_active(&self) -> bool {
        let mut state = self.state.clone();
        loop {
            match *state.borrow_and_update() {
                ServerSessionActivationState::Active => return true,
                ServerSessionActivationState::Retired => return false,
                ServerSessionActivationState::Pending => {}
            }
            if state.changed().await.is_err() {
                return false;
            }
        }
    }
}

impl ServerSessionActivator {
    pub(super) fn activate(&self) {
        if *self.state.borrow() != ServerSessionActivationState::Retired {
            self.state
                .send_replace(ServerSessionActivationState::Active);
        }
    }

    pub(super) fn retire(&self) {
        self.state
            .send_replace(ServerSessionActivationState::Retired);
    }
}

/// Live ED2K server session view used by the Rust client to decide whether TCP is
/// still effectively firewalled from the network's point of view.
#[derive(Debug, Clone, Default)]
pub struct Ed2kServerState {
    /// Currently connected server endpoint, if any.
    pub endpoint: Option<SocketAddr>,
    /// Configured directory identity, independent of DNS and the transport port.
    pub directory_key: Option<Arc<str>>,
    /// Server-assigned client ID from `OP_IDCHANGE`.
    pub client_id: Option<u32>,
    /// The TCP assignment of the winning OP_LOGINREQUEST or its latest
    /// attributable, verified in-session update.
    pub login_callback: Option<crate::reachability::CallbackEndpoint>,
    /// Last reported TCP capability flags from the server.
    pub server_flags: Option<u32>,
    /// Last reported server user count.
    pub server_users: Option<u32>,
    /// Last reported server file count.
    pub server_files: Option<u32>,
    /// Extended UDP status totals and measured status round-trip latency.
    pub server_max_users: Option<u32>,
    pub server_low_id_users: Option<u32>,
    pub server_ping_ms: Option<u32>,
    /// Last reported live UDP capability flags from `OP_GLOBSERVSTATRES`
    /// (offset 24); refreshed each time a challenge-validated status reply
    /// includes them (eMule `CServer::SetUDPFlags`).
    pub server_udp_flags: Option<u32>,
    /// Server-reported soft/hard publish limits.
    pub server_soft_files: Option<u32>,
    pub server_hard_files: Option<u32>,
    /// Connection-scoped offer-files negotiation and effective pacing.
    pub offer_files_mode: Option<String>,
    pub offer_files_batch_max: Option<u32>,
    pub offer_files_min_interval_ms: Option<u32>,
    pub offer_files_fallback_reason: Option<String>,
    /// Last tick on this connection, including autonomous paced sends.
    pub offer_files_progress: super::OfferFilesPublishStats,
    /// Per-file status for the current accepted server session only.
    pub offer_files_publication: Ed2kOfferFilesPublication,
    /// Server UDP obfuscation metadata learned from a challenge-validated
    /// status reply. The key is usable only while `server_udp_key_ip` matches
    /// the current public IPv4 identity.
    pub server_obfuscation_port_tcp: Option<u16>,
    pub server_obfuscation_port_udp: Option<u16>,
    pub server_udp_key: Option<u32>,
    pub server_udp_key_ip: Option<u32>,
    /// Last advertised server name, when known.
    pub server_name: Option<String>,
    /// Last advertised server description, when known.
    pub server_description: Option<String>,
    /// Dynamic DNS host and version advertised by the connected server.
    pub server_dynamic_host: Option<String>,
    pub server_version: Option<String>,
    /// Alternate TCP ports advertised in a server-description response.
    pub server_auxiliary_ports: Vec<u16>,
    /// Whether a server TCP connection attempt is in progress.
    pub connecting: bool,
    /// Whether the current session is established.
    pub connected: bool,
    /// Monotonic identity for the accepted server login. It changes on every
    /// successful login even when reconnecting to the same endpoint, so
    /// server-local LowIDs cannot leak across assignment epochs.
    pub session_generation: u64,
}

impl Ed2kServerState {
    /// Reset the live view under the same lock that selects the next server.
    /// Invalidate copies held by publication readers. A retired handle must
    /// never refer to the new session's files.
    pub(super) fn retire_session(&mut self) {
        self.offer_files_publication.reset();
        *self = Self {
            session_generation: self.session_generation,
            ..Self::default()
        };
    }

    /// The ID assigned by the connected server remains valid for identity
    /// and status reporting during the bounded listener refresh delay.
    #[must_use]
    pub fn assigned_low_id(&self) -> Option<bool> {
        self.client_id.map(is_low_id)
    }

    /// A previous login cannot establish reachability of a new TCP grant.
    #[must_use]
    pub fn tcp_firewalled(&self) -> Option<bool> {
        self.assigned_low_id().filter(|_| {
            self.login_callback
                .as_ref()
                .is_none_or(|login| login.tcp_assignment_current())
        })
    }
}

pub(super) const SMART_ID_MAX_ALTERNATIVES: u8 = 2;

/// Stock prefers a different server up to twice after a successful HighID.
/// Private login candidates share the allowance but only an active session
/// records a successful assignment.
#[derive(Default)]
pub(super) struct SmartServerId(AtomicU8);

impl SmartServerId {
    pub(super) fn record_assignment(&self, client_id: u32) {
        self.0.store(
            if is_low_id(client_id) {
                0
            } else {
                SMART_ID_MAX_ALTERNATIVES
            },
            Ordering::Relaxed,
        );
    }

    pub(super) fn prefers_high_id(&self) -> bool {
        self.0.load(Ordering::Relaxed) != 0
    }

    pub(super) fn defer_low_id(&self) -> bool {
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                left.checked_sub(1)
            })
            .is_ok()
    }
}

#[derive(Clone)]
pub(super) struct ServerSessionContext {
    pub(super) bind_ip: Ipv4Addr,
    pub(super) egress_route: crate::networking::EgressRoute,
    pub(super) probes: Arc<super::probe_admission::ServerProbes>,
    pub(super) nat: Arc<NatManager>,
    pub(super) hello_identity: Ed2kHelloIdentity,
    pub(super) nickname: String,
    /// Last ID assigned by any successful server login. Stock reuses this
    /// process-wide value in subsequent OP_LOGINREQUEST packets.
    pub(super) last_client_id: Arc<AtomicU32>,
    pub(super) smart_id: Arc<SmartServerId>,
    pub(super) tcp_history: Arc<super::obfuscation::ServerTcpHistory>,
    pub(super) probe_search_term: Option<String>,
    pub(super) shared_catalog: Ed2kSharedCatalog,
    pub(super) state: Arc<RwLock<Ed2kServerState>>,
    pub(super) kad_firewall: Arc<Mutex<KadFirewallState>>,
    /// Idle TCP keepalive interval (empty OP_OFFERFILES ping). `None` disables
    /// the keepalive entirely, mirroring eMule's `ServerKeepAliveTimeout == 0`
    /// (ServerConnect.cpp:672-674). When enabled it is a minutes-scale value.
    pub(super) keepalive_interval: Option<Duration>,
    pub(super) connect_timeout: Duration,
    pub(super) rotation_interval: Option<Duration>,
    /// Armed only by a mapping-triggered reconnect. The selected replacement
    /// records its deadline, which subsequent sessions share.
    pub(super) callback_relogin_after: Option<Arc<std::sync::OnceLock<tokio::time::Instant>>>,
    /// Directory refreshes can disable automatic reconnect on a live session.
    pub(super) reconnect_plan: Option<watch::Receiver<Ed2kServerConnectPlan>>,
    pub(super) shutdown: Arc<AtomicBool>,
    /// Cancels only this connection attempt/session when its live plan is
    /// superseded; distinct from whole-runtime shutdown.
    pub(super) session_cancel: CancellationToken,
    /// Learned public IP (eMule `theApp.SetPublicIP`): set from the HighID
    /// `OP_IDCHANGE` client_id, cleared on disconnect/LowID.
    pub(super) public_ip: crate::reachability::ExternalReachability,
    pub(super) udp_poll_schedule: Arc<super::server_status::ServerUdpPollSchedule>,
    pub(super) poll_sessions: watch::Sender<Option<super::server_description_poll::PollSession>>,
    pub(super) udp_status_interval: Duration,
    /// Serial sessions are active immediately. Parallel attempts remain private
    /// until the loop selects exactly one winner and opens this gate.
    pub(super) activation: ServerSessionActivation,
    /// Optional feedback channel to the core's server store for discovered
    /// servers (`OP_SERVERLIST`) and connect/ping outcomes (fail-count / dead
    /// server drop). `None` when the loop is run without a core store wired.
    pub(super) server_list_events: Option<Ed2kServerListEventSender>,
    /// eMule `thePrefs.GetAddServersFromServer()` (default false): gates sending
    /// OP_GETSERVERLIST on connect and accepting servers from OP_SERVERLIST.
    pub(super) add_servers_from_server: bool,
    pub(super) offer_files_capability_enabled: bool,
    pub(super) callback_sessions: crate::ed2k_tcp::Ed2kCallbackSessionHandle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CallbackRequest {
    pub(super) peer_addr: SocketAddr,
    pub(super) connect_options: Option<u8>,
    pub(super) user_hash: Option<[u8; 16]>,
}

#[derive(Debug)]
pub(super) struct ServerUdpPacket {
    pub(super) opcode: u8,
    pub(super) payload: Vec<u8>,
    pub(super) evidence: Ed2kServerUdpEvidence,
}

/// Actual wire transport used by one accepted ED2K server UDP reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ed2kServerUdpTransport {
    Plaintext,
    Obfuscated,
}

impl Ed2kServerUdpTransport {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plaintext => "plaintext",
            Self::Obfuscated => "obfuscated",
        }
    }

    #[must_use]
    pub const fn obfuscated(self) -> bool {
        matches!(self, Self::Obfuscated)
    }
}

/// Causal evidence carried from an accepted server UDP reply to the
/// authoritative server-store mutation that applies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed2kServerUdpEvidence {
    trace_id: u64,
    transport: Ed2kServerUdpTransport,
    peer: SocketAddr,
}

impl Ed2kServerUdpEvidence {
    #[must_use]
    pub fn new(trace_id: u64, transport: Ed2kServerUdpTransport, peer: SocketAddr) -> Self {
        assert!(
            trace_id > 0,
            "server UDP receive trace IDs must be positive"
        );
        Self {
            trace_id,
            transport,
            peer,
        }
    }

    #[must_use]
    pub const fn trace_id(self) -> u64 {
        self.trace_id
    }

    #[must_use]
    pub const fn transport(self) -> Ed2kServerUdpTransport {
        self.transport
    }

    #[must_use]
    pub const fn peer(self) -> SocketAddr {
        self.peer
    }
}

/// Wire shape used by an accepted `OP_SERVER_DESC_RES` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ed2kServerDescriptionResponseFormat {
    Tagged,
    Legacy,
}

impl Ed2kServerDescriptionResponseFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tagged => "tagged",
            Self::Legacy => "legacy",
        }
    }
}

/// Validated receive evidence for one applied `OP_GLOBSERVSTATRES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed2kServerUdpStatusEvidence {
    receive: Ed2kServerUdpEvidence,
    challenge: u32,
}

impl Ed2kServerUdpStatusEvidence {
    #[must_use]
    pub const fn new(receive: Ed2kServerUdpEvidence, challenge: u32) -> Self {
        Self { receive, challenge }
    }

    #[must_use]
    pub const fn receive(self) -> Ed2kServerUdpEvidence {
        self.receive
    }

    #[must_use]
    pub const fn challenge(self) -> u32 {
        self.challenge
    }
}

/// Validated receive evidence for one applied `OP_SERVER_DESC_RES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed2kServerUdpDescriptionEvidence {
    receive: Ed2kServerUdpEvidence,
    challenge: u32,
    response_format: Ed2kServerDescriptionResponseFormat,
}

impl Ed2kServerUdpDescriptionEvidence {
    #[must_use]
    pub const fn new(
        receive: Ed2kServerUdpEvidence,
        challenge: u32,
        response_format: Ed2kServerDescriptionResponseFormat,
    ) -> Self {
        Self {
            receive,
            challenge,
            response_format,
        }
    }

    #[must_use]
    pub const fn receive(self) -> Ed2kServerUdpEvidence {
        self.receive
    }

    /// Echoed challenge for tagged responses; zero for the legacy format,
    /// which carries no challenge field on the wire.
    #[must_use]
    pub const fn challenge(self) -> u32 {
        self.challenge
    }

    #[must_use]
    pub const fn response_format(self) -> Ed2kServerDescriptionResponseFormat {
        self.response_format
    }
}

/// One decoded ED2K server search result entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed2kSearchFile {
    /// File hash reported by the ED2K server.
    pub file_hash: Ed2kHash,
    /// Source client ID embedded in the server result entry.
    pub client_id: u32,
    /// Source TCP port embedded in the server result entry.
    pub client_port: u16,
    /// File name tag, when present.
    pub file_name: Option<String>,
    /// File size tag, when present.
    pub file_size: Option<u64>,
    /// ED2K file-type tag, when present.
    pub file_type: Option<String>,
    /// Media artist from the stock `FT_MEDIA_ARTIST` tag.
    pub media_artist: Option<String>,
    /// Media album from the stock `FT_MEDIA_ALBUM` tag.
    pub media_album: Option<String>,
    /// Media title from the stock `FT_MEDIA_TITLE` tag.
    pub media_title: Option<String>,
    /// Media duration from the stock `FT_MEDIA_LENGTH` tag, in seconds.
    pub media_length_seconds: Option<u32>,
    /// Media bitrate from the stock `FT_MEDIA_BITRATE` tag, in kbit/s.
    pub media_bitrate_kbps: Option<u32>,
    /// Media codec from the stock `FT_MEDIA_CODEC` tag.
    pub media_codec: Option<String>,
    /// Server-reported source availability, when present.
    pub source_count: Option<u32>,
    /// Server-reported complete-source availability, when present.
    pub complete_source_count: Option<u32>,
    /// Stock packed server rating converted to the local 0..=5 scale.
    pub rating: Option<u8>,
    /// Valid 20-byte AICH root rendered as canonical upper-case Base32.
    pub aich_hash: Option<String>,
    /// Optional server-side result directory/folder tag.
    pub directory: Option<String>,
}

/// One decoded global-search result together with the server that observed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed2kServerSearchObservation {
    /// Configured base TCP endpoint identifying the responding server. The UDP
    /// reply itself normally arrives from the server's derived UDP port.
    pub server_endpoint: SocketAddr,
    pub file: Ed2kSearchFile,
}

/// One decoded ED2K server source-search entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed2kFoundSource {
    /// File hash referenced by the source reply.
    pub file_hash: Ed2kHash,
    /// Source IPv4 address reported by the ED2K server when the source is a
    /// direct-dial HighID peer. For LowID peers this is the server-reported
    /// client-id rendered as IPv4, which is not directly dialable.
    pub ip: Ipv4Addr,
    /// Source TCP port reported by the ED2K server.
    pub tcp_port: u16,
    /// Raw client-id token reported by the ED2K server.
    pub client_id: u32,
    /// Whether the server source entry refers to a LowID peer that requires a
    /// callback path instead of direct TCP dialing.
    pub low_id: bool,
    /// Whether the server used the obfuscated `OP_FOUNDSOURCES_OBFU` family.
    pub obfuscated: bool,
    /// Optional per-source obfuscation settings byte from the oracle wire shape.
    pub obfuscation_options: Option<u8>,
    /// Optional user hash present when the source advertises it in the obfuscated shape.
    pub user_hash: Option<[u8; 16]>,
    /// ED2K server endpoint that reported this source, when known.
    pub source_server: Option<SocketAddr>,
    /// Buddy Kad-id of a firewalled LowID Kad source (oracle `SetBuddyID`), present
    /// only for Kad source types 3/5. Gates buddy-relayed `OP_REASKCALLBACKUDP`.
    pub buddy_id: Option<[u8; 16]>,
    /// Buddy relay UDP endpoint of a firewalled LowID Kad source (oracle
    /// `SetBuddyIP`/`SetBuddyPort`), present only for Kad source types 3/5.
    pub buddy_endpoint: Option<(Ipv4Addr, u16)>,
    /// Source's own eD2k UDP port from a Kad source result (`FT_SOURCEUPORT`).
    /// For a firewalled buddy source this is the endpoint the source UDP-answers
    /// the downloader from after the buddy relays our callback, so it keys the
    /// reask pending gate. `None` for server sources (no Kad UDP port).
    pub source_udp_port: Option<u16>,
}

/// Stable in-memory identity for one discovered ED2K source.
///
/// A HighID source is globally addressable, so reports from multiple servers
/// identify the same peer. A LowID client-id is meaningful only within the
/// reporting server's namespace and must retain that server provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ed2kFoundSourceKey {
    /// Publicly reachable peer, identified by its dialable TCP endpoint.
    HighIdEndpoint { ip: Ipv4Addr, tcp_port: u16 },
    /// Server-firewalled peer, identified in one server's client-id namespace.
    ServerLowId {
        server_endpoint: SocketAddr,
        client_id: u32,
    },
    /// Kad-discovered firewalled peer with a protocol user hash.
    HashedLowId { user_hash: [u8; 16] },
    /// Anonymous Kad buddy route, identified by its legacy reask reply endpoint.
    AnonymousKadBuddy { reply_endpoint: (Ipv4Addr, u16) },
    /// Legacy firewalled peer without server or hash provenance.
    UnscopedLowId { client_id: u32, tcp_port: u16 },
}

impl Ed2kFoundSource {
    /// Return the route-aware identity used for source deduplication.
    #[must_use]
    pub fn identity_key(&self) -> Ed2kFoundSourceKey {
        if !self.low_id {
            return Ed2kFoundSourceKey::HighIdEndpoint {
                ip: self.ip,
                tcp_port: self.tcp_port,
            };
        }
        if let Some(server_endpoint) = self.source_server {
            return Ed2kFoundSourceKey::ServerLowId {
                server_endpoint,
                client_id: self.client_id,
            };
        }
        if let Some(user_hash) = self.user_hash {
            return Ed2kFoundSourceKey::HashedLowId { user_hash };
        }
        if let Some(reply_endpoint) = self.kad_buddy_reask_reply_endpoint() {
            return Ed2kFoundSourceKey::AnonymousKadBuddy { reply_endpoint };
        }
        Ed2kFoundSourceKey::UnscopedLowId {
            client_id: self.client_id,
            tcp_port: self.tcp_port,
        }
    }

    /// Enrich an already-known route with optional data learned from another
    /// observation of the same source without replacing established values.
    pub fn merge_discovery_metadata_from(&mut self, incoming: &Self) {
        let key = self.identity_key();
        debug_assert_eq!(key, incoming.identity_key());
        if matches!(key, Ed2kFoundSourceKey::HashedLowId { .. }) {
            // An entry hash identifies a peer, not a route. IP, UDP port,
            // crypt flags and relay must all come from one advertisement.
            // A complete offer for the same Buddy can replace FINDSOURCE.
            if self.file_hash == incoming.file_hash
                && self.buddy_endpoint.is_none()
                && self.buddy_id == incoming.buddy_id
                && incoming.has_kad_buddy_reask_target()
            {
                self.clone_from(incoming);
            }
            return;
        }
        // An anonymous endpoint can represent several peers. Keep the first
        // whole offer, including any buddy tuple and its flags.
        if matches!(
            key,
            Ed2kFoundSourceKey::AnonymousKadBuddy { .. } | Ed2kFoundSourceKey::UnscopedLowId { .. }
        ) {
            return;
        }
        // A direct address or a server's LowID can be reused by a different
        // peer. Never attach that peer's crypt options or route to this offer.
        if let (Some(known), Some(reported)) = (self.user_hash, incoming.user_hash)
            && known != reported
        {
            return;
        }
        self.obfuscated |= incoming.obfuscated;
        self.obfuscation_options = self.obfuscation_options.or(incoming.obfuscation_options);
        self.user_hash = self.user_hash.or(incoming.user_hash);
        self.source_server = self.source_server.or(incoming.source_server);
        self.buddy_id = self.buddy_id.or(incoming.buddy_id);
        self.buddy_endpoint = self.buddy_endpoint.or(incoming.buddy_endpoint);
        self.source_udp_port = self.source_udp_port.or(incoming.source_udp_port);
    }

    /// Returns `true` when this source can be dialed directly over TCP.
    #[must_use]
    pub fn is_direct_dialable(&self) -> bool {
        Self::can_dial_directly(self.low_id, self.obfuscation_options, self.user_hash)
    }

    /// Apply the same direct TCP admission rule to persisted source metadata.
    #[must_use]
    pub fn can_dial_directly(
        low_id: bool,
        obfuscation_options: Option<u8>,
        user_hash: Option<[u8; 16]>,
    ) -> bool {
        !low_id
            && !obfuscation_options
                .is_some_and(|options| options & EMULE_CRYPT_REQUIRES != 0 && user_hash.is_none())
    }

    /// Returns `true` when this is a firewalled LowID Kad source whose Kad buddy
    /// (id + relay endpoint) is known, so it can be reasked via its buddy with an
    /// `OP_REASKCALLBACKUDP` instead of being direct-dialed (oracle Kad source
    /// types 3/5).
    #[must_use]
    pub fn has_kad_buddy_reask_target(&self) -> bool {
        self.low_id
            && self.buddy_id.is_some_and(|id| id != [0; 16])
            && self
                .buddy_endpoint
                .is_some_and(|(ip, port)| !ip.is_unspecified() && port != 0)
    }

    /// Endpoint from which a buddy reask reply is expected.
    #[must_use]
    pub fn kad_buddy_reask_reply_endpoint(&self) -> Option<(Ipv4Addr, u16)> {
        self.has_kad_buddy_reask_target()
            .then_some((self.ip, self.source_udp_port.unwrap_or(self.tcp_port)))
    }

    /// Returns `true` when this is a firewalled Kad source reachable only via a
    /// direct UDP callback (oracle Kad source type 6): firewalled, no buddy,
    /// direct-callback connect-options bit set, and a known Kad UDP endpoint to
    /// send `OP_DIRECTCALLBACKREQ` to.
    #[must_use]
    pub fn is_direct_callback_source(&self) -> bool {
        self.low_id
            && self.buddy_id.is_none()
            && self.buddy_endpoint.is_none()
            && self.source_udp_port.is_some_and(|port| port != 0)
            && self
                .obfuscation_options
                .is_some_and(|options| options & 0x08 != 0)
    }
}

/// Selection mode for the long-lived ED2K server connection scheduler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ed2kServerConnectMode {
    /// Application startup auto-connect. Stock's static-server-only preference
    /// applies only in this mode.
    Automatic,
    /// Operator-requested connection to any eligible server.
    Manual,
    /// Operator-requested connection to one enabled server.
    Directed(String),
}

impl Ed2kServerConnectMode {
    #[must_use]
    pub fn directed_endpoint(&self) -> Option<&str> {
        match self {
            Self::Directed(endpoint) => Some(endpoint),
            Self::Automatic | Self::Manual => None,
        }
    }

    #[must_use]
    pub fn is_automatic(&self) -> bool {
        matches!(self, Self::Automatic)
    }
}

/// Current ED2K server directory and selection policy.
///
/// The core publishes replacements through a Tokio watch channel. The server
/// scheduler therefore observes one coherent generation for directory entries,
/// Safe Server Connect, reconnect policy, static-only policy, and selection mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed2kServerConnectPlan {
    config: Arc<Ed2kRuntimeConfig>,
    request: Arc<Ed2kServerConnectMode>,
}

impl Ed2kServerConnectPlan {
    /// Starts a new selection request, even when the mode is unchanged.
    #[must_use]
    pub fn new(config: Ed2kRuntimeConfig, mode: Ed2kServerConnectMode) -> Self {
        Self {
            config: Arc::new(config),
            request: Arc::new(mode),
        }
    }

    /// Refreshes directory and policy data without asking for a new session.
    #[must_use]
    pub fn with_updated_config(&self, config: Ed2kRuntimeConfig) -> Self {
        Self {
            config: Arc::new(config),
            request: Arc::clone(&self.request),
        }
    }

    // Watch can coalesce a retry and a later directory refresh. Retain the
    // request identity through refreshes while keeping plan equality by value.
    pub(super) fn same_request(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.request, &other.request)
    }

    #[must_use]
    pub fn config(&self) -> &Ed2kRuntimeConfig {
        &self.config
    }

    #[must_use]
    pub fn mode(&self) -> &Ed2kServerConnectMode {
        &self.request
    }
}

/// Inputs for the long-lived ED2K server session loop.
pub struct Ed2kServerLoopOptions {
    pub bind_ip: Ipv4Addr,
    pub nat: Arc<NatManager>,
    /// Live server directory, policy, and operator selection mode.
    pub server_connect_plan: watch::Receiver<Ed2kServerConnectPlan>,
    pub hello_identity: Ed2kHelloIdentity,
    pub shared_catalog: Ed2kSharedCatalog,
    pub state: Arc<RwLock<Ed2kServerState>>,
    pub search_inbox: Ed2kServerSearchInbox,
    pub kad_firewall: Arc<Mutex<KadFirewallState>>,
    pub shutdown: Arc<AtomicBool>,
    /// Operator server lifecycle gate with an explicit retirement acknowledgment.
    pub server_control: super::Ed2kServerControlReceiver,
    /// Learned public-IP cell (eMule `theApp` public IP), set from the HighID
    /// `OP_IDCHANGE`. Created by core and shared with the UDP reask loop.
    pub public_ip: crate::reachability::ExternalReachability,
    /// Daemon-owned probe history retained when this P2P runtime is replaced.
    pub udp_poll_schedule: Arc<super::ServerUdpPollSchedule>,
    /// Runtime-scoped authority used to issue one pending reachability lease per
    /// server attempt. Only the selected session's lease is activated.
    pub reachability_writer: crate::reachability::RuntimeReachabilityWriter,
    /// Optional feedback channel to the core's server store (server discovery +
    /// connect/ping outcome). `None` disables server-list feedback.
    pub server_list_events: Option<Ed2kServerListEventSender>,
    /// Nonblocking dispatcher for peer sessions requested by the server.
    pub callback_sessions: crate::ed2k_tcp::Ed2kCallbackSessionHandle,
}

#[cfg(test)]
mod offer_files_publication_tests {
    use emulebb_kad_proto::Ed2kHash;

    use super::{Ed2kOfferFilePublishPhase, Ed2kOfferFilesPublication};

    #[test]
    fn a_rejected_refresh_keeps_an_earlier_distinct_slot() {
        let publication = Ed2kOfferFilesPublication::default();
        let first = Ed2kHash([1; 16]);
        let second = Ed2kHash([2; 16]);
        let third = Ed2kHash([3; 16]);
        publication.mark_published(&[first], 1);
        publication.mark_published(&[first, second, third], 2);
        publication.mark_published(&[third], 3);
        publication.mark_queued(second);
        let mut retries = Vec::new();
        assert_eq!(
            publication.requeue_oversized(1, |hash, release| retries.push((hash, release))),
            2
        );
        assert!(retries.contains(&(first, false)));
        assert!(retries.contains(&(second, true)));
        assert_eq!(publication.status(&first).unwrap().last_success_at_ms, None);
        assert_eq!(
            publication.status(&second).unwrap().phase,
            Ed2kOfferFilePublishPhase::Queued
        );
        assert_eq!(
            publication.status(&third).unwrap().last_success_at_ms,
            Some(3)
        );
        assert_eq!(
            publication.requeue_oversized(1, |_, _| panic!("duplicate")),
            0
        );
    }

    #[test]
    fn failed_retry_preserves_last_success_until_session_reset() {
        let publication = Ed2kOfferFilesPublication::default();
        let hash = Ed2kHash([0x11; 16]);

        publication.mark_publishing(&[hash]);
        assert_eq!(
            publication.status(&hash).expect("status").phase,
            Ed2kOfferFilePublishPhase::Publishing
        );

        publication.mark_published(&[hash], 42);
        publication.mark_queued(hash);
        let queued = publication.status(&hash).expect("status");
        assert_eq!(queued.phase, Ed2kOfferFilePublishPhase::Queued);
        assert_eq!(queued.last_success_at_ms, Some(42));
        publication.mark_publishing(&[hash]);
        publication.mark_failed(&[hash]);
        let failed = publication.status(&hash).expect("status");
        assert_eq!(failed.phase, Ed2kOfferFilePublishPhase::Failed);
        assert_eq!(failed.last_success_at_ms, Some(42));

        publication.reset();
        assert!(publication.status(&hash).is_none());
    }
}
