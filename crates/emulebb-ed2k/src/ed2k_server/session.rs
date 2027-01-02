use std::{
    collections::HashSet,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use num_bigint::BigUint;
use rand::{Rng, RngExt};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream},
    sync::RwLock,
    time::Instant as TokioInstant,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::ed2k_tcp::MAX_ED2K_PACKET_LEN;
use crate::ed2k_transfer::Ed2kSharedCatalog;

use super::Ed2kServerFailure;
use super::background::BackgroundCallbackRequests;
#[cfg(feature = "packet-diagnostics")]
use super::diagnostics::{Ed2kServerPacketCapture, Ed2kServerSendAttempt};
use super::offer_policy::{
    LiveOfferLimits, OFFER_FILES_LEGACY_MIN_INTERVAL, OFFER_FILES_LOCAL_BATCH_MAX,
    OFFER_FILES_NEGOTIATION_WAIT, OfferFilesCapabilityAdvertisement, OfferFilesPolicy,
};
use super::packet_handler::{
    DecodedServerIdent, PendingServerMetadata, decode_id_change_payload,
    log_uncorrelated_server_reject,
};
use super::startup::OfferedFileEntry;
use super::{
    EMULE_ENCRYPTION_METHOD_OBFUSCATION, EMULE_TCP_CRYPT_MAGIC_REQUESTER,
    EMULE_TCP_CRYPT_MAGIC_SERVER, EMULE_TCP_CRYPT_MAGIC_SYNC, Ed2kServerState, OP_EDONKEYPROT,
    OP_IDCHANGE, OP_LOGINREQUEST, OP_PACKEDPROT, OP_REJECT, Rc4KeyStream,
    SERVER_OBFUSCATION_MAX_PADDING_LEN, SERVER_OBFUSCATION_PRIME_BYTES,
    SERVER_OBFUSCATION_PUBLIC_KEY_LEN, SERVER_OBFUSCATION_RANDOM_EXPONENT_LEN,
    SERVER_TCP_FLAG_COMPRESSION, TCP_PACKET_HEADER_LEN, biguint_to_fixed_be, decode_server_payload,
    derive_server_cipher, dump_ed2k_server_meta, dump_ed2k_server_packet, encode_packet,
    random_non_protocol_marker, random_nonzero_biguint, server_opcode_allows_compression,
};

static NEXT_SERVER_SESSION_TRACE_ID: AtomicU64 = AtomicU64::new(1);

fn server_dh_public_value(bytes: &[u8], prime: &BigUint) -> Result<BigUint> {
    let public = BigUint::from_bytes_be(bytes);
    // WHY: the endpoint values can reduce the shared secret to a fixed or
    // two-element value. Valid stock peers retain the same fixed-width wire.
    anyhow::ensure!(
        public > BigUint::from(1u8) && public < prime - 1u8,
        "invalid eD2K server obfuscation public value"
    );
    Ok(public)
}

#[derive(Debug)]
pub(super) struct Ed2kPacket {
    pub(super) opcode: u8,
    pub(super) payload: Vec<u8>,
}

pub(super) enum OneShotLoginOutcome {
    Accepted,
    Closed,
    Cancelled,
}

enum ServerPacketRead {
    Packet(Ed2kPacket),
    Eof,
    DroppedPackedFrame,
}

/// Retain frame progress when a session timer cancels its current read future.
#[derive(Debug, Default)]
struct ServerFrameRead {
    header: [u8; TCP_PACKET_HEADER_LEN],
    header_read: usize,
    header_decoded: bool,
    payload: Vec<u8>,
    payload_read: usize,
    #[cfg(feature = "packet-diagnostics")]
    raw_header: [u8; TCP_PACKET_HEADER_LEN],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ServerSessionPhase {
    Connecting,
    AwaitingIdChange,
    Connected,
    OfferFilesSent,
    SearchActive,
    AwaitingMore,
    TimedOut,
    Completed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProbeSearchState {
    /// No probe request has claimed the server's untagged search-result stream.
    NotStarted,
    /// The probe owns incoming `OP_SEARCHRESULT` pages up to its page cap.
    Active { received_pages: u32 },
    /// The final page was observed; later search results are uncorrelated.
    Completed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum OfferFilesPacingMode {
    AwaitingCapability,
    Legacy { reason: String },
    Negotiated(OfferFilesPolicy),
}

/// Why the offer-files pump is waiting. Diagnostics use this to distinguish a
/// deliberate pacing wait from an idle pump that lost its wakeup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum OfferFilesWaitReason {
    /// A batch is due now; the connection loop should publish it immediately.
    Due,
    /// The negotiated or legacy minimum interval has not elapsed yet.
    Pacing,
    /// A paced probe for candidates added to the live catalog (bounded refill).
    CandidateRefill,
    /// The connection is not publishable yet (login or capability negotiation).
    Connection,
    /// The pump owns no batch and no eligible candidates remain to schedule.
    CaughtUp,
    /// A batch is requested but there is no bounded wakeup for it.
    IdleUnbounded,
}

impl OfferFilesWaitReason {
    pub(super) const fn label(self) -> &'static str {
        match self {
            Self::Due => "due",
            Self::Pacing => "pacing",
            Self::CandidateRefill => "candidateRefill",
            Self::Connection => "connectionWait",
            Self::CaughtUp => "caughtUp",
            Self::IdleUnbounded => "idleUnbounded",
        }
    }
}

impl ServerSessionPhase {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Connecting => "connecting",
            Self::AwaitingIdChange => "awaiting_idchange",
            Self::Connected => "connected",
            Self::OfferFilesSent => "offer_files_sent",
            Self::SearchActive => "search_active",
            Self::AwaitingMore => "awaiting_more",
            Self::TimedOut => "timed_out",
            Self::Completed => "completed",
        }
    }
}

#[derive(Debug)]
pub(super) struct ServerSessionTarget {
    pub(super) transport: SocketAddr,
    pub(super) base: SocketAddr,
    pub(super) directory_key: String,
    pub(super) tcp_probe: Option<Arc<super::obfuscation::ServerTcpHistory>>,
    pub(super) connect_deadline: Instant,
}

#[derive(Debug)]
pub(super) struct ServerSession {
    stream: TcpStream,
    /// Installed by the long-lived server driver after login dispatch.
    pub(super) write_budget: Option<(CancellationToken, Duration)>,
    receive_frame: ServerFrameRead,
    pub(super) endpoint: SocketAddr,
    pub(super) directory_key: String,
    pub(super) state: Arc<RwLock<Ed2kServerState>>,
    pub(super) trace_id: u64,
    pub(super) trace_role: &'static str,
    pub(super) transport_mode: &'static str,
    diagnostic_connection_state: &'static str,
    pub(super) last_tcp_activity: TokioInstant,
    pub(super) receive_cipher: Option<Rc4KeyStream>,
    pub(super) send_cipher: Option<Rc4KeyStream>,
    /// Absolute stock `CONSERVTIMEOUT` deadline for this pending transport
    /// attempt. It starts before TCP connect and is cleared only after a valid,
    /// non-zero `OP_IDCHANGE` accepts the login.
    pub(super) pending_login_deadline: Option<Instant>,
    /// Owned by this transport through the login or recheck assignment.
    pub(super) inbound_probe: Option<super::probe_admission::ProbeLease>,
    pub(super) login_accepted: bool,
    pub(super) pending_metadata: PendingServerMetadata,
    pub(super) probe_search_state: ProbeSearchState,
    next_keyword_at: TokioInstant,
    pub(super) callback_requests: BackgroundCallbackRequests,
    /// Present only after this background transport wins login selection.
    pub(super) firewall_recheck: Option<super::firewall_recheck::FirewallRecheck>,
    pub(super) offer_files_sent: bool,
    pub(super) offer_files_sent_at: Option<Instant>,
    pub(super) offer_files_catalog_fingerprint: Option<u64>,
    pub(super) offer_files_catalog_cursor: usize,
    pub(super) offer_files_suppression_start: Option<usize>,
    pub(super) offer_files_published_hashes: HashSet<[u8; 16]>,
    pub(super) offer_files_distinct_published_hashes: HashSet<[u8; 16]>,
    pub(super) offer_files_ranked_catalog: Vec<OfferedFileEntry>,
    pub(super) offer_files_refresh_catalog: bool,
    pub(super) offer_files_pacing: OfferFilesPacingMode,
    pub(super) offer_files_capability_enabled: bool,
    pub(super) offer_files_capability_snapshot: Option<OfferFilesCapabilityAdvertisement>,
    pub(super) offer_files_negotiation_deadline: Option<Instant>,
    pub(super) offer_files_next_publish_at: Option<Instant>,
    pub(super) offer_files_publish_requested: bool,
    pub(super) offer_files_last_batch_entries: usize,
    pub(super) assigned_client_id: Option<u32>,
    pub(super) server_flags: Option<u32>,
    /// Soft file limit of the connected server (from the resolved entry); 0 when
    /// unknown. In legacy mode this is the cumulative distinct-candidate budget
    /// for the connection, not an `OP_OFFERFILES` packet-size limit.
    pub(super) server_soft_files: u32,
    pub(super) server_hard_files: u32,
    live_offer_limits: LiveOfferLimits,
    pub(super) server_list_requested: bool,
    pub(super) phase: ServerSessionPhase,
}

fn server_connection_event_parts(
    endpoint: SocketAddr,
    trace_id: u64,
    transport_mode: &'static str,
    previous_state: &'static str,
    state: &'static str,
    outcome: &'static str,
    error: Option<&str>,
) -> (&'static str, Value, Value) {
    let peer = endpoint.to_string();
    let severity = if outcome == "connection_failed" {
        "warning"
    } else {
        "info"
    };
    (
        severity,
        json!({
            "peer": peer,
            "flow": "server",
            "traceId": trace_id,
        }),
        json!({
            "flow": "server",
            "phase": "connection",
            "traceKey": format!("server:tcp:{endpoint}"),
            "traceId": trace_id,
            "previousState": previous_state,
            "state": state,
            "outcome": outcome,
            "transportMode": transport_mode,
            "obfuscated": transport_mode == "obfuscated",
            "error": error,
        }),
    )
}

fn emit_server_connection_state(
    endpoint: SocketAddr,
    trace_id: u64,
    transport_mode: &'static str,
    previous_state: &'static str,
    state: &'static str,
    outcome: &'static str,
    error: Option<&str>,
) {
    let (severity, keys, body) = server_connection_event_parts(
        endpoint,
        trace_id,
        transport_mode,
        previous_state,
        state,
        outcome,
        error,
    );
    crate::diag_event::emit("ed2k_tcp", "connection_state", severity, keys, body);
}

impl Drop for ServerSession {
    fn drop(&mut self) {
        self.transition_connection_state("disconnected", "connection_closed", None);
    }
}

impl ServerSession {
    /// Some classic servers answer a second search in the same clock second
    /// with an empty page. Queue admission can precede the actual write by
    /// seconds, so use a validated answer on this stream as the time anchor.
    pub(super) fn note_keyword_page(&mut self) {
        self.next_keyword_at = TokioInstant::now() + Duration::from_secs(1);
    }

    pub(super) fn keyword_wait_until(&self) -> Option<TokioInstant> {
        (self.next_keyword_at > TokioInstant::now()).then_some(self.next_keyword_at)
    }

    /// Detect a lost TCP path even when the server has no application
    /// traffic. Independent of the optional empty OP_OFFERFILES timer.
    pub(super) fn enable_dead_peer_detection(&self) {
        let probes = socket2::TcpKeepalive::new().with_time(Duration::from_secs(300));
        // On targets without per-socket tuning socket2 still enables
        // SO_KEEPALIVE and leaves any unsupported intervals to the OS.
        #[cfg(any(
            windows,
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        let probes = probes
            .with_interval(Duration::from_secs(30))
            .with_retries(4);
        if let Err(error) = socket2::SockRef::from(&self.stream).set_tcp_keepalive(&probes) {
            // Some kernels accept only a subset. A local tuning failure is
            // not evidence against a server that just accepted our login.
            debug!(%error, endpoint = %self.endpoint, "could not apply all server TCP keepalive options");
        }
    }

    pub(super) async fn connect(
        binding: crate::networking::EgressBinding,
        endpoint: SocketAddr,
        state: Arc<RwLock<Ed2kServerState>>,
        trace_role: &'static str,
        timeout: Duration,
    ) -> Result<Self> {
        Self::connect_until(
            binding,
            endpoint,
            state,
            trace_role,
            "plaintext",
            Instant::now() + timeout,
        )
        .await
    }

    pub(super) async fn connect_until(
        binding: crate::networking::EgressBinding,
        endpoint: SocketAddr,
        state: Arc<RwLock<Ed2kServerState>>,
        trace_role: &'static str,
        transport_mode: &'static str,
        pending_login_deadline: Instant,
    ) -> Result<Self> {
        let trace_id = Self::next_trace_id();
        Self::connect_until_with_trace_id(
            binding,
            ServerSessionTarget {
                transport: endpoint,
                base: endpoint,
                directory_key: endpoint.to_string(),
                tcp_probe: None,
                connect_deadline: pending_login_deadline,
            },
            state,
            trace_role,
            transport_mode,
            pending_login_deadline,
            trace_id,
        )
        .await
    }

    pub(super) fn next_trace_id() -> u64 {
        NEXT_SERVER_SESSION_TRACE_ID.fetch_add(1, Ordering::Relaxed)
    }

    pub(super) fn accepted_server_flags(&self, advertised: Option<u32>) -> Option<u32> {
        // WHY: an accepted obfuscated login proves stock's TCP crypt bit
        // even when OP_IDCHANGE omits it.
        if self.receive_cipher.is_some() {
            Some(advertised.unwrap_or_default() | super::SERVER_TCP_FLAG_TCPOBFUSCATION)
        } else {
            advertised
        }
    }

    /// Finish a one-shot login under the same deadline as its TCP connect.
    pub(super) async fn finish_one_shot_login(
        &mut self,
        payload: &[u8],
        obfuscated: bool,
        cancel: &CancellationToken,
    ) -> Result<OneShotLoginOutcome> {
        let deadline = self
            .pending_login_deadline
            .context("missing pending eD2K login deadline")?;
        tokio::select! {
            biased;
            () = cancel.cancelled() => Ok(OneShotLoginOutcome::Cancelled),
            () = tokio::time::sleep_until(TokioInstant::from_std(deadline)) => {
                self.set_phase(ServerSessionPhase::TimedOut, "awaiting one-shot OP_IDCHANGE");
                anyhow::bail!("timed out waiting for OP_IDCHANGE from ED2K server {}", self.endpoint)
            }
            result = self.exchange_one_shot_login(payload, obfuscated) => result,
        }
    }

    async fn exchange_one_shot_login(
        &mut self,
        payload: &[u8],
        obfuscated: bool,
    ) -> Result<OneShotLoginOutcome> {
        if obfuscated {
            self.negotiate_obfuscation_and_send(OP_LOGINREQUEST, payload, || None)
                .await
                .with_context(|| {
                    format!(
                        "failed to negotiate ED2K server obfuscation with {}",
                        self.endpoint
                    )
                })?;
        } else {
            self.send_packet(OP_LOGINREQUEST, payload).await?;
        }
        self.set_phase(
            ServerSessionPhase::AwaitingIdChange,
            "login request sent; awaiting OP_IDCHANGE",
        );
        while let Some(packet) = self.read_packet().await? {
            match packet.opcode {
                OP_IDCHANGE => {
                    let assignment = decode_id_change_payload(&packet.payload)
                        .with_context(|| format!("invalid OP_IDCHANGE from {}", self.endpoint))?;
                    // WHY: Stock stays in CS_WAITFORLOGIN after a zero ID.
                    if assignment.client_id == 0 {
                        continue;
                    }
                    self.assigned_client_id = Some(assignment.client_id);
                    self.server_flags = self.accepted_server_flags(assignment.server_flags);
                    // One-shot requests never activate the background publication pump.
                    self.pending_login_deadline = None;
                    return Ok(OneShotLoginOutcome::Accepted);
                }
                OP_REJECT => log_uncorrelated_server_reject(self.endpoint, packet.payload.len()),
                _ => {}
            }
        }
        Ok(OneShotLoginOutcome::Closed)
    }

    pub(super) async fn connect_until_with_trace_id(
        binding: crate::networking::EgressBinding,
        target: ServerSessionTarget,
        state: Arc<RwLock<Ed2kServerState>>,
        trace_role: &'static str,
        transport_mode: &'static str,
        pending_login_deadline: Instant,
        trace_id: u64,
    ) -> Result<Self> {
        let ServerSessionTarget {
            transport: endpoint,
            base,
            directory_key,
            tcp_probe,
            connect_deadline,
        } = target;
        let bind_ip = binding.address;
        emit_server_connection_state(
            endpoint,
            trace_id,
            transport_mode,
            "not_connected",
            "connecting",
            "attempt_started",
            None,
        );
        {
            let mut guard = state.write().await;
            guard.retire_session();
            guard.connecting = true;
            guard.endpoint = Some(base);
            guard.directory_key = Some(Arc::from(directory_key.as_str()));
        }
        let stream = match async {
            let socket = TcpSocket::new_v4().map_err(|error| {
                Ed2kServerFailure::local_socket(format!(
                    "failed to create ED2K server TCP socket: {error}"
                ))
            })?;
            socket
                .bind(SocketAddr::new(IpAddr::V4(bind_ip), 0))
                .map_err(|error| {
                    Ed2kServerFailure::local_socket(format!(
                        "failed to bind ED2K server socket to {bind_ip}: {error}"
                    ))
                })?;
            let bind_if_index = binding
                .interface_index("ED2K server TCP")
                .map_err(|error| {
                    Ed2kServerFailure::local_socket(format!(
                        "failed to resolve ED2K server bind interface for {bind_ip}: {error}"
                    ))
                })?;
            // Egress-pin to the VPN tunnel interface (IP_UNICAST_IF) before connect
            // so the server session leaves via the tunnel — solid VPN binding.
            emulebb_kad_dht::socket_opts::pin_egress_to_interface(
                socket2::SockRef::from(&socket),
                bind_if_index,
            )
            .map_err(|error| {
                Ed2kServerFailure::local_socket(format!(
                    "failed to pin ED2K server egress for {bind_ip}: {error}"
                ))
            })?;
            // DNS, binding and interface admission can all fail locally.
            // Charge a speculative probe only when the TCP dial is polled.
            if let Some(history) = tcp_probe {
                history.record_dial(&directory_key);
            }
            let stream = match tokio::time::timeout_at(
                tokio::time::Instant::from_std(connect_deadline),
                socket.connect(endpoint),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    return Err(anyhow::Error::new(Ed2kServerFailure::connect_io(
                        endpoint, &error,
                    )));
                }
                Err(error) => {
                    return Err(anyhow::Error::new(Ed2kServerFailure::connect_timeout(
                        format!("timed out connecting to ED2K server {endpoint}: {error}"),
                    )));
                }
            };
            stream.set_nodelay(true).map_err(|error| {
                Ed2kServerFailure::local_socket(format!(
                    "failed to enable TCP_NODELAY for ED2K server {endpoint}: {error}"
                ))
            })?;
            Ok::<TcpStream, anyhow::Error>(stream)
        }
        .await
        {
            Ok(stream) => stream,
            Err(error) => {
                emit_server_connection_state(
                    endpoint,
                    trace_id,
                    transport_mode,
                    "connecting",
                    "server_dead",
                    "connection_failed",
                    Some(&error.to_string()),
                );
                let mut guard = state.write().await;
                if guard.connecting && guard.endpoint == Some(base) {
                    guard.retire_session();
                }
                return Err(error);
            }
        };
        Ok(Self {
            stream,
            endpoint,
            directory_key,
            state,
            trace_id,
            trace_role,
            transport_mode,
            diagnostic_connection_state: "connecting",
            last_tcp_activity: TokioInstant::now(),
            receive_cipher: None,
            receive_frame: ServerFrameRead::default(),
            write_budget: None,
            send_cipher: None,
            pending_login_deadline: Some(pending_login_deadline),
            inbound_probe: None,
            login_accepted: false,
            pending_metadata: PendingServerMetadata::default(),
            probe_search_state: ProbeSearchState::NotStarted,
            next_keyword_at: TokioInstant::now(),
            callback_requests: BackgroundCallbackRequests::default(),
            firewall_recheck: None,
            offer_files_sent: false,
            offer_files_sent_at: None,
            offer_files_catalog_fingerprint: None,
            offer_files_catalog_cursor: 0,
            offer_files_suppression_start: None,
            offer_files_published_hashes: HashSet::new(),
            offer_files_distinct_published_hashes: HashSet::new(),
            offer_files_ranked_catalog: Vec::new(),
            offer_files_refresh_catalog: true,
            offer_files_pacing: OfferFilesPacingMode::AwaitingCapability,
            offer_files_capability_enabled: true,
            offer_files_capability_snapshot: None,
            offer_files_negotiation_deadline: None,
            offer_files_next_publish_at: None,
            offer_files_publish_requested: false,
            offer_files_last_batch_entries: 0,
            assigned_client_id: None,
            server_flags: None,
            server_soft_files: 0,
            server_hard_files: 0,
            live_offer_limits: LiveOfferLimits::default(),
            server_list_requested: false,
            phase: ServerSessionPhase::Connecting,
        })
    }

    #[cfg(test)]
    pub(super) fn socket_for_test(&self) -> socket2::SockRef<'_> {
        socket2::SockRef::from(&self.stream)
    }

    #[cfg(test)]
    pub(super) fn from_stream_for_test(stream: TcpStream, endpoint: SocketAddr) -> Self {
        let trace_id = NEXT_SERVER_SESSION_TRACE_ID.fetch_add(1, Ordering::Relaxed);
        Self {
            stream,
            endpoint,
            directory_key: endpoint.to_string(),
            state: Arc::new(RwLock::new(Ed2kServerState::default())),
            trace_id,
            trace_role: "test",
            transport_mode: "plaintext",
            diagnostic_connection_state: "connecting",
            last_tcp_activity: TokioInstant::now(),
            receive_cipher: None,
            receive_frame: ServerFrameRead::default(),
            write_budget: None,
            send_cipher: None,
            pending_login_deadline: None,
            inbound_probe: None,
            login_accepted: false,
            pending_metadata: PendingServerMetadata::default(),
            probe_search_state: ProbeSearchState::NotStarted,
            next_keyword_at: TokioInstant::now(),
            callback_requests: BackgroundCallbackRequests::default(),
            firewall_recheck: None,
            offer_files_sent: false,
            offer_files_sent_at: None,
            offer_files_catalog_fingerprint: None,
            offer_files_catalog_cursor: 0,
            offer_files_suppression_start: None,
            offer_files_published_hashes: HashSet::new(),
            offer_files_distinct_published_hashes: HashSet::new(),
            offer_files_ranked_catalog: Vec::new(),
            offer_files_refresh_catalog: true,
            offer_files_pacing: OfferFilesPacingMode::AwaitingCapability,
            offer_files_capability_enabled: true,
            offer_files_capability_snapshot: None,
            offer_files_negotiation_deadline: None,
            offer_files_next_publish_at: None,
            offer_files_publish_requested: false,
            offer_files_last_batch_entries: 0,
            assigned_client_id: None,
            server_flags: None,
            server_soft_files: 0,
            server_hard_files: 0,
            live_offer_limits: LiveOfferLimits::default(),
            server_list_requested: false,
            phase: ServerSessionPhase::Connecting,
        }
    }

    pub(super) fn set_phase(&mut self, phase: ServerSessionPhase, note: impl Into<String>) {
        self.phase = phase;
        match phase {
            ServerSessionPhase::AwaitingIdChange => {
                self.transition_connection_state("awaiting_idchange", "transport_connected", None)
            }
            ServerSessionPhase::Connected => {
                self.transition_connection_state("connected", "login_accepted", None);
            }
            _ => {}
        }
        dump_ed2k_server_meta(self, note);
    }

    pub(super) fn fail_connection(&mut self, error: &str) {
        self.transition_connection_state("server_dead", "connection_failed", Some(error));
    }

    fn transition_connection_state(
        &mut self,
        state: &'static str,
        outcome: &'static str,
        error: Option<&str>,
    ) {
        let previous_state = self.diagnostic_connection_state;
        if previous_state == state {
            return;
        }
        emit_server_connection_state(
            self.endpoint,
            self.trace_id,
            self.transport_mode,
            previous_state,
            state,
            outcome,
            error,
        );
        self.diagnostic_connection_state = state;
    }

    pub(super) fn configure_offer_files_capability(&mut self, enabled: bool) {
        self.offer_files_capability_enabled = enabled;
        if !enabled {
            self.configure_offer_files_legacy("disabled by client setting");
        }
    }

    pub(super) fn configure_offer_files_legacy(&mut self, reason: impl Into<String>) {
        self.offer_files_capability_enabled = false;
        self.offer_files_pacing = OfferFilesPacingMode::Legacy {
            reason: reason.into(),
        };
        self.offer_files_negotiation_deadline = None;
    }

    pub(super) async fn begin_offer_files_publishing(&mut self) {
        // An ID reassignment republishes the catalog on this TCP connection.
        // Its distinct budget, wire clock and negotiation decision survive.
        // A reconnect constructs a new ServerSession with fresh state.
        self.offer_files_suppression_start = None;
        self.offer_files_sent = false;
        self.offer_files_catalog_fingerprint = None;
        self.offer_files_catalog_cursor = 0;
        self.offer_files_published_hashes.clear();
        self.offer_files_ranked_catalog.clear();
        self.offer_files_refresh_catalog = true;
        self.offer_files_publish_requested = true;
        if self.offer_files_pacing_allows_publication() {
            if self.trace_role == "background" {
                self.schedule_offer_files_after_pacing_resolution();
            } else {
                // One-shot roles have no periodic pump.
                self.offer_files_next_publish_at = Some(Instant::now());
            }
        } else {
            self.offer_files_negotiation_deadline
                .get_or_insert_with(|| Instant::now() + OFFER_FILES_NEGOTIATION_WAIT);
            // A client that requested v1 is bound by the server's advertised
            // limits. Wait briefly for the first OP_SERVERIDENT so a queued
            // welcome frame cannot lose a race with an immediate publication.
            self.offer_files_next_publish_at = None;
        }
        self.publish_offer_files_pacing_state().await;
    }

    pub(super) async fn observe_offer_files_ident(
        &mut self,
        ident: &DecodedServerIdent,
        catalog: &Ed2kSharedCatalog,
    ) {
        if self.offer_files_capability_snapshot.is_some() {
            debug!(
                "ignoring repeated ED2K offer-files capability from {} after the connection snapshot was fixed",
                self.endpoint
            );
            return;
        }
        // The timer and the socket can be ready in the same select poll.
        if self.offer_files_negotiation_timeout_due() {
            self.request_offer_files_negotiation_fallback().await;
        }
        let advertisement = &ident.offer_files_capability;
        self.offer_files_capability_snapshot = Some(advertisement.clone());
        let late_policy = self.late_offer_policy();
        if late_policy.is_some() {
            // A timing fallback is final. A late valid limit cannot enlarge
            // an already known classic budget.
            self.live_offer_limits
                .observe(self.server_soft_files, self.server_hard_files);
        }
        self.apply_legacy_server_offer_limits(ident.soft_files, ident.hard_files);
        if self.offer_files_capability_enabled
            && matches!(
                self.offer_files_pacing,
                OfferFilesPacingMode::AwaitingCapability
            )
        {
            self.lock_offer_files_capability(advertisement.clone());
            if self.login_accepted
                && self.offer_files_publish_requested
                && self.offer_files_pacing_allows_publication()
            {
                self.schedule_offer_files_after_pacing_resolution();
            }
        } else if let Some(policy) = late_policy {
            // Even an accepted first packet may have scheduled the next one
            // before the server's minimum. Leave an idle pump asleep.
            if self.offer_files_publish_requested {
                self.extend_offer_files_deadline();
            }
            self.reconcile_early_offers(catalog, policy.packet_max())
                .await;
        } else if self.login_accepted {
            debug!(
                "ignoring late ED2K offer-files capability from {} after pacing mode was locked",
                self.endpoint
            );
        }
        self.publish_offer_files_pacing_state().await;
    }

    /// A late first snapshot may shrink packets or increase the minimum
    /// interval. It cannot accelerate legacy mode or affect one-shot sessions.
    fn late_offer_policy(&self) -> Option<OfferFilesPolicy> {
        if self.trace_role == "background"
            && self.login_accepted
            && self.offer_files_capability_enabled
            && matches!(self.offer_files_pacing, OfferFilesPacingMode::Legacy { .. })
            && let Some(OfferFilesCapabilityAdvertisement::Supported(policy)) =
                &self.offer_files_capability_snapshot
        {
            return Some(*policy);
        }
        None
    }

    async fn reconcile_early_offers(&mut self, catalog: &Ed2kSharedCatalog, limit: usize) {
        if self.offer_files_sent_at.is_none() || limit >= OFFER_FILES_LOCAL_BATCH_MAX as usize {
            return;
        }

        // Keep only the original publication ledger. Reconcile it once when
        // the first complete advert arrives, even if the pump is now idle.
        let publication = self.state.read().await.offer_files_publication.clone();
        let rejected = {
            let mut catalog = catalog.write().await;
            publication.requeue_oversized(limit, |hash, release_slot| {
                self.offer_files_published_hashes.remove(&hash.0);
                if release_slot {
                    self.offer_files_distinct_published_hashes.remove(&hash.0);
                }
                catalog.update_stats_by_hash(&hash, |entry| {
                    entry.publish.last_ed2k_publish_unix_ms = 0;
                });
            })
        };
        if rejected == 0 {
            return;
        }
        self.offer_files_catalog_cursor = 0;
        self.offer_files_suppression_start = None;
        self.request_offer_files_publish();
        let mut state = self.state.write().await;
        let progress = &mut state.offer_files_progress;
        progress.published_entries = self.offer_files_published_hashes.len();
        progress.pending_entries = progress
            .total_entries
            .saturating_sub(progress.published_entries);
        progress.next_cursor = 0;
        progress.wrapped = false;
        progress.session_pump_active = self.offer_files_publish_requested;
        debug!(
            rejected,
            limit, "requeued oversized classic offers after late ED2K server identification"
        );
    }

    pub(super) fn has_server_ident_snapshot(&self) -> bool {
        self.offer_files_capability_snapshot.is_some()
    }

    pub(super) fn apply_legacy_server_offer_limits(
        &mut self,
        soft_files: Option<u32>,
        hard_files: Option<u32>,
    ) {
        if soft_files.is_none() && hard_files.is_none() {
            return;
        }
        // A zero or absent limit cannot waive a positive ceiling already
        // known for this server. A late positive IDENT can supply the first
        // real budget after an initial, packet-limited classic offer.
        if let Some(limit) = soft_files.filter(|&value| value > 0) {
            self.server_soft_files = limit;
        }
        if let Some(limit) = hard_files.filter(|&value| value > 0) {
            self.server_hard_files = limit;
        }
        if self.login_accepted
            && matches!(self.offer_files_pacing, OfferFilesPacingMode::Legacy { .. })
            && !self.offer_files_publish_requested
            && self.offer_files_batch_limit() > 0
            && self.has_publishable_offer_files()
        {
            self.request_offer_files_publish();
        }
    }

    pub(super) async fn observe_live_offer_limits(&mut self, soft: u32, hard: u32) {
        self.live_offer_limits.observe(soft, hard);
        self.publish_offer_files_pacing_state().await;
    }

    fn lock_offer_files_capability(&mut self, advertisement: OfferFilesCapabilityAdvertisement) {
        self.offer_files_negotiation_deadline = None;
        self.offer_files_pacing = match advertisement {
            OfferFilesCapabilityAdvertisement::Supported(policy) => {
                OfferFilesPacingMode::Negotiated(policy)
            }
            OfferFilesCapabilityAdvertisement::Absent => OfferFilesPacingMode::Legacy {
                reason: "capability absent".to_string(),
            },
            OfferFilesCapabilityAdvertisement::Invalid(reason) => OfferFilesPacingMode::Legacy {
                reason: format!("invalid capability: {reason}"),
            },
        };
    }

    fn offer_files_pacing_allows_publication(&self) -> bool {
        matches!(
            self.offer_files_pacing,
            OfferFilesPacingMode::Legacy { .. } | OfferFilesPacingMode::Negotiated(_)
        )
    }

    fn legacy_offer_interval(&self) -> Duration {
        let floor = OFFER_FILES_LEGACY_MIN_INTERVAL;
        self.late_offer_policy().map_or(floor, |policy| {
            floor.max(Duration::from_millis(u64::from(policy.min_interval_ms)))
        })
    }

    fn offer_files_pacing_delay(&self, entries: usize) -> Duration {
        match self.offer_files_pacing {
            OfferFilesPacingMode::Negotiated(policy) => policy.next_batch_delay(entries.max(1)),
            OfferFilesPacingMode::Legacy { .. } => self.legacy_offer_interval(),
            OfferFilesPacingMode::AwaitingCapability => Duration::ZERO,
        }
    }

    /// Earliest instant at which the next offer batch may be published.
    ///
    /// WHY: The negotiated interval starts when the previous `OP_OFFERFILES`
    /// packet reached the wire. Anchoring on `Instant::now()` would silently
    /// add every post-send catalog update and bookkeeping step to the
    /// advertised cadence, stretching a large publication far past its pacing
    /// floor even though the wire interval already elapsed.
    fn offer_files_next_deadline(&self, entries: usize, now: Instant) -> Instant {
        self.offer_files_sent_at
            .map_or(now, |sent_at| {
                sent_at + self.offer_files_pacing_delay(entries)
            })
            .max(now)
    }

    fn schedule_offer_files_after_pacing_resolution(&mut self) {
        if !self.offer_files_publish_requested {
            self.offer_files_next_publish_at = None;
            return;
        }
        let now = Instant::now();
        self.offer_files_next_publish_at =
            Some(self.offer_files_next_deadline(self.offer_files_last_batch_entries.max(1), now));
    }

    pub(super) fn offer_files_negotiation_timeout_due(&self) -> bool {
        matches!(
            self.offer_files_pacing,
            OfferFilesPacingMode::AwaitingCapability
        ) && self
            .offer_files_negotiation_deadline
            .is_some_and(|deadline| deadline <= Instant::now())
    }

    pub(super) async fn request_offer_files_negotiation_fallback(&mut self) {
        if matches!(
            self.offer_files_pacing,
            OfferFilesPacingMode::AwaitingCapability
        ) {
            self.offer_files_pacing = OfferFilesPacingMode::Legacy {
                reason: "OP_SERVERIDENT capability timeout".to_string(),
            };
            self.offer_files_negotiation_deadline = None;
            self.schedule_offer_files_after_pacing_resolution();
            self.publish_offer_files_pacing_state().await;
        }
    }

    /// Only classic literal offers encode the old ID or TCP port. Keep the
    /// public ledger, distinct-file allowance, cursor and wire clock intact.
    pub(super) fn refresh_listener_offers(&mut self) {
        if self.server_supports_compression() || self.offer_files_published_hashes.is_empty() {
            return;
        }
        self.offer_files_published_hashes.clear();
        self.offer_files_suppression_start = None;
        self.request_offer_files_publish();
    }

    pub(super) fn request_offer_files_publish(&mut self) {
        self.offer_files_publish_requested = true;
        self.offer_files_refresh_catalog = true;
        if !self.offer_files_pacing_allows_publication() {
            return;
        }
        self.extend_offer_files_deadline();
    }

    fn extend_offer_files_deadline(&mut self) {
        let due = self
            .offer_files_next_deadline(self.offer_files_last_batch_entries.max(1), Instant::now());
        self.offer_files_next_publish_at = Some(
            self.offer_files_next_publish_at
                .map_or(due, |current| current.max(due)),
        );
    }

    pub(super) fn offer_files_wakeup_at(&self) -> Option<Instant> {
        let publish_deadline = self
            .offer_files_publish_requested
            .then_some(self.offer_files_next_publish_at)
            .flatten();
        match self.offer_files_pacing {
            OfferFilesPacingMode::AwaitingCapability => {
                match (publish_deadline, self.offer_files_negotiation_deadline) {
                    (Some(publish), Some(negotiation)) => Some(publish.min(negotiation)),
                    (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
                    (None, None) => None,
                }
            }
            OfferFilesPacingMode::Legacy { .. } | OfferFilesPacingMode::Negotiated(_) => {
                publish_deadline
            }
        }
    }

    pub(super) fn offer_files_publish_due(&self) -> bool {
        self.login_accepted
            && self.offer_files_publish_requested
            && self.offer_files_pacing_allows_publication()
            && self
                .offer_files_next_publish_at
                .is_some_and(|due| due <= Instant::now())
    }

    /// Classify the current pump wait so diagnostics can separate deliberate
    /// pacing from a requested batch that lost its wakeup.
    pub(super) fn offer_files_wait_reason(&self, now: Instant) -> OfferFilesWaitReason {
        match self.offer_files_pacing {
            OfferFilesPacingMode::AwaitingCapability => OfferFilesWaitReason::Connection,
            OfferFilesPacingMode::Legacy { .. } | OfferFilesPacingMode::Negotiated(_) => {
                if !self.login_accepted {
                    return OfferFilesWaitReason::Connection;
                }
                if !self.offer_files_publish_requested {
                    return OfferFilesWaitReason::CaughtUp;
                }
                match self.offer_files_next_publish_at {
                    Some(deadline) if deadline > now => {
                        if self.offer_files_refresh_catalog {
                            OfferFilesWaitReason::CandidateRefill
                        } else {
                            OfferFilesWaitReason::Pacing
                        }
                    }
                    Some(_) => OfferFilesWaitReason::Due,
                    None => OfferFilesWaitReason::IdleUnbounded,
                }
            }
        }
    }

    pub(super) fn offer_files_batch_limit(&self) -> usize {
        match self.offer_files_pacing {
            OfferFilesPacingMode::Negotiated(policy) => {
                self.live_offer_limits.restrict(policy).packet_max()
            }
            OfferFilesPacingMode::Legacy { .. } => {
                // WHY: `ST_SOFTFILES` is a connection budget; using it as a
                // per-packet cap lets the legacy pump exceed the advertised
                // limit across successive packets. `ST_HARDFILES` is the
                // independent exclusive boundary for every packet.
                let classic = super::server_entry::server_offer_file_packet_limit(
                    self.live_offer_limits.hard(self.server_hard_files),
                );
                self.late_offer_policy()
                    .map_or(classic, |policy| classic.min(policy.packet_max()))
            }
            OfferFilesPacingMode::AwaitingCapability => 0,
        }
    }

    pub(super) fn offer_files_new_candidate_limit(&self) -> usize {
        match self.offer_files_pacing {
            OfferFilesPacingMode::Negotiated(policy) => self
                .live_offer_limits
                .restrict(policy)
                .effective_batch_max(self.offer_files_distinct_published_hashes.len()),
            OfferFilesPacingMode::Legacy { .. } => {
                let soft = self.live_offer_limits.soft(self.server_soft_files);
                super::server_entry::server_offer_file_candidate_limit(soft).map_or_else(
                    || self.offer_files_batch_limit(),
                    |limit| limit.saturating_sub(self.offer_files_distinct_published_hashes.len()),
                )
            }
            OfferFilesPacingMode::AwaitingCapability => 0,
        }
    }

    fn has_publishable_offer_files(&self) -> bool {
        // The ranked snapshot is deduplicated and the published set is
        // reconciled against it. Ordinary ticks need only the two lengths.
        let published = &self.offer_files_published_hashes;
        if published.len() >= self.offer_files_ranked_catalog.len() {
            return false;
        }
        if self.offer_files_new_candidate_limit() > 0 {
            return true;
        }
        // At a cumulative ceiling only previously offered, changed hashes
        // can still block exhaustion. Withdrawals do not refund the budget.
        let distinct = &self.offer_files_distinct_published_hashes;
        distinct.len() > published.len()
            && self.offer_files_ranked_catalog.iter().any(|entry| {
                distinct.contains(&entry.file_hash) && !published.contains(&entry.file_hash)
            })
    }

    pub(super) fn finish_offer_files_batch(
        &mut self,
        entries_sent: usize,
        pending_entries: usize,
        skipped_duplicate_batch: bool,
    ) {
        if entries_sent > 0 {
            self.offer_files_last_batch_entries = entries_sent;
        }
        let has_budgeted_pending = self.has_publishable_offer_files();
        let continued_work = pending_entries > 0
            && has_budgeted_pending
            && self.offer_files_batch_limit() > 0
            && !skipped_duplicate_batch
            && entries_sent > 0;
        // WHY: The ranked catalog is a snapshot. After publishing all of it,
        // issue one paced probe so candidates hashed while the batch was in
        // flight are picked up without waiting for the out-of-band publisher's
        // slower minimum interval. An empty probe ends the pump.
        let refill_after_exhaustion = pending_entries == 0
            && entries_sent > 0
            && !skipped_duplicate_batch
            && matches!(self.offer_files_pacing, OfferFilesPacingMode::Negotiated(_));
        if refill_after_exhaustion {
            self.offer_files_refresh_catalog = true;
        }
        let continue_pump = continued_work || refill_after_exhaustion;
        self.offer_files_publish_requested = continue_pump;
        self.offer_files_next_publish_at =
            if continue_pump && self.offer_files_pacing_allows_publication() {
                Some(self.offer_files_next_deadline(entries_sent, Instant::now()))
            } else {
                None
            };
    }

    pub(super) fn defer_offer_files_batch(&mut self) {
        self.offer_files_publish_requested = true;
        // No packet was sent, so this retry does not consume wire pacing.
        self.offer_files_next_publish_at = Some(Instant::now() + Duration::from_millis(100));
    }

    async fn publish_offer_files_pacing_state(&self) {
        let (mode, batch_max, min_interval_ms, fallback_reason) = match &self.offer_files_pacing {
            OfferFilesPacingMode::AwaitingCapability => ("awaitingCapability", None, None, None),
            OfferFilesPacingMode::Legacy { reason } => (
                "legacy",
                Some(self.offer_files_batch_limit() as u32),
                Some(self.legacy_offer_interval().as_millis() as u32),
                Some(reason.clone()),
            ),
            OfferFilesPacingMode::Negotiated(policy) => (
                "negotiatedV1",
                Some(self.offer_files_batch_limit() as u32),
                Some(policy.min_interval_ms),
                None,
            ),
        };
        let mut state = self.state.write().await;
        state.offer_files_mode = Some(mode.to_string());
        state.offer_files_batch_max = batch_max;
        state.offer_files_min_interval_ms = min_interval_ms;
        state.offer_files_fallback_reason = fallback_reason;
        let (soft, hard) = match self.offer_files_pacing {
            OfferFilesPacingMode::Negotiated(policy) => (policy.soft_files, policy.hard_files),
            OfferFilesPacingMode::Legacy { .. } => (self.server_soft_files, self.server_hard_files),
            OfferFilesPacingMode::AwaitingCapability => return,
        };
        state.server_soft_files = Some(self.live_offer_limits.soft(soft));
        state.server_hard_files = Some(self.live_offer_limits.hard(hard));
    }

    pub(super) async fn send_packet(&mut self, opcode: u8, payload: &[u8]) -> Result<()> {
        self.send_packet_with_ticket(opcode, payload, None).await
    }

    /// A command may impose an earlier deadline than the session write budget.
    /// Any error retires the stream, since a prefix may already be on the wire.
    pub(super) async fn send_packet_with_ticket(
        &mut self,
        opcode: u8,
        payload: &[u8],
        ticket: Option<(TokioInstant, &CancellationToken)>,
    ) -> Result<()> {
        // Only OP_OFFERFILES is packed on the server-TCP path, and only when the
        // server advertised SRV_TCPFLG_COMPRESSION; every other server-bound opcode
        // (OP_SEARCHREQUEST, OP_GETSOURCES, OP_GETSERVERLIST, OP_QUERY_MORE_RESULT,
        // OP_CALLBACKREQUEST, OP_LOGINREQUEST, keepalive) is sent uncompressed as
        // OP_EDONKEYPROT (0xE3). Matches CSharedFileList::SendListToServer
        // (SharedFileList.cpp:2723-2725), the sole server-bound PackPacket() call.
        let use_compression =
            server_opcode_allows_compression(opcode) && self.server_supports_compression();
        let mut packet = encode_packet(opcode, payload, use_compression)?;
        #[cfg(feature = "packet-diagnostics")]
        let clear_frame = packet.clone();
        // The wire may still be OP_EDONKEYPROT even when compression was permitted
        // (keep-if-smaller left the packet raw): report the actual protocol byte.
        let packed = packet[0] == OP_PACKEDPROT;
        debug!(
            "ED2K trace id={} role={} phase={} dir=tx endpoint={} opcode=0x{:02X} payload_len={} wire_len={} compressed={}",
            self.trace_id,
            self.trace_role,
            self.phase.as_str(),
            self.endpoint,
            opcode,
            payload.len(),
            packet.len(),
            packed
        );
        let protocol_marker = packet[0];
        #[cfg(feature = "packet-diagnostics")]
        let transport_mode = if self.send_cipher.is_some() {
            "obfuscated"
        } else {
            "plaintext"
        };
        if let Some(cipher) = self.send_cipher.as_mut() {
            cipher.apply(&mut packet);
        }
        #[cfg(feature = "packet-diagnostics")]
        let send_attempt = Ed2kServerSendAttempt::tcp(
            self,
            Ed2kServerPacketCapture {
                direction: "tx",
                transport_mode,
                obfuscated: Some(transport_mode == "obfuscated"),
                protocol_marker: Some(protocol_marker),
                opcode: Some(opcode),
                raw: &packet,
                clear_frame: Some(&clear_frame),
                payload: Some(payload),
                outcome: "attempted",
                note: None,
            },
        );
        #[cfg(not(feature = "packet-diagnostics"))]
        dump_ed2k_server_packet(self, "tx", protocol_marker, opcode, payload);
        let send_result = write_server_frame(
            &mut self.stream,
            &packet,
            self.write_budget.as_ref(),
            ticket,
        )
        .await
        .with_context(|| format!("failed to send opcode=0x{opcode:02X} to {}", self.endpoint));
        match send_result {
            Ok(()) => {
                #[cfg(feature = "packet-diagnostics")]
                send_attempt.succeeded();
                self.last_tcp_activity = TokioInstant::now();
                Ok(())
            }
            Err(error) => {
                #[cfg(feature = "packet-diagnostics")]
                send_attempt.failed(format!("{error:#}"));
                Err(error)
            }
        }
    }

    fn server_supports_compression(&self) -> bool {
        self.server_flags.unwrap_or_default() & SERVER_TCP_FLAG_COMPRESSION != 0
    }

    pub(super) async fn negotiate_obfuscation_and_send(
        &mut self,
        opcode: u8,
        payload: &[u8],
        expect_probe: impl FnOnce() -> Option<super::probe_admission::ProbeLease>,
    ) -> Result<()> {
        let first_packet = encode_packet(opcode, payload, false)?;
        let prime = BigUint::from_bytes_be(&SERVER_OBFUSCATION_PRIME_BYTES);
        let generator = BigUint::from(2u8);
        let secret = random_nonzero_biguint(SERVER_OBFUSCATION_RANDOM_EXPONENT_LEN);
        let public = generator.modpow(&secret, &prime);
        let public_bytes = biguint_to_fixed_be(&public, SERVER_OBFUSCATION_PUBLIC_KEY_LEN)?;

        let mut request = Vec::with_capacity(1 + SERVER_OBFUSCATION_PUBLIC_KEY_LEN + 16);
        request.push(random_non_protocol_marker());
        request.extend_from_slice(&public_bytes);
        let initial_padding_len = rand::rng().random_range(0..=SERVER_OBFUSCATION_MAX_PADDING_LEN);
        request.push(u8::try_from(initial_padding_len).expect("padding length fits in u8"));
        let mut initial_padding = vec![0u8; initial_padding_len];
        rand::rng().fill_bytes(&mut initial_padding);
        request.extend_from_slice(&initial_padding);
        self.stream.write_all(&request).await.with_context(|| {
            format!(
                "failed to send ED2K server obfuscation request to {}",
                self.endpoint
            )
        })?;

        let mut remote_public_bytes = [0u8; SERVER_OBFUSCATION_PUBLIC_KEY_LEN];
        self.stream
            .read_exact(&mut remote_public_bytes)
            .await
            .with_context(|| {
                format!(
                    "failed to read ED2K server obfuscation DH answer from {}",
                    self.endpoint
                )
            })?;
        let remote_public = server_dh_public_value(&remote_public_bytes, &prime)?;
        let shared_secret = remote_public.modpow(&secret, &prime);
        let shared_secret_bytes =
            biguint_to_fixed_be(&shared_secret, SERVER_OBFUSCATION_PUBLIC_KEY_LEN)?;
        let mut send_cipher =
            derive_server_cipher(&shared_secret_bytes, EMULE_TCP_CRYPT_MAGIC_REQUESTER);
        let mut receive_cipher =
            derive_server_cipher(&shared_secret_bytes, EMULE_TCP_CRYPT_MAGIC_SERVER);

        let mut encrypted_header = [0u8; 7];
        self.stream
            .read_exact(&mut encrypted_header)
            .await
            .with_context(|| {
                format!(
                    "failed to read ED2K server obfuscation header from {}",
                    self.endpoint
                )
            })?;
        receive_cipher.apply(&mut encrypted_header);
        let magic = u32::from_le_bytes(encrypted_header[..4].try_into().unwrap());
        if magic != EMULE_TCP_CRYPT_MAGIC_SYNC {
            anyhow::bail!(
                "unexpected ED2K server obfuscation magic 0x{magic:08X} from {}",
                self.endpoint
            );
        }
        let server_preferred = encrypted_header[5];
        if server_preferred != EMULE_ENCRYPTION_METHOD_OBFUSCATION {
            debug!(
                "ED2K server {} preferred unsupported obfuscation method {}",
                self.endpoint, server_preferred
            );
        }
        let server_padding_len = usize::from(encrypted_header[6]);
        if server_padding_len > SERVER_OBFUSCATION_MAX_PADDING_LEN {
            debug!(
                "ED2K server {} sent {} obfuscation padding bytes",
                self.endpoint, server_padding_len
            );
        }
        if server_padding_len > 0 {
            let mut encrypted_padding = vec![0u8; server_padding_len];
            self.stream
                .read_exact(&mut encrypted_padding)
                .await
                .with_context(|| {
                    format!(
                        "failed to read ED2K server obfuscation padding from {}",
                        self.endpoint
                    )
                })?;
            receive_cipher.apply(&mut encrypted_padding);
        }

        let response_padding_len = rand::rng().random_range(0..=SERVER_OBFUSCATION_MAX_PADDING_LEN);
        let mut response = Vec::with_capacity(6 + response_padding_len + first_packet.len());
        response.extend_from_slice(&EMULE_TCP_CRYPT_MAGIC_SYNC.to_le_bytes());
        response.push(EMULE_ENCRYPTION_METHOD_OBFUSCATION);
        response.push(u8::try_from(response_padding_len).expect("padding length fits in u8"));
        let mut response_padding = vec![0u8; response_padding_len];
        rand::rng().fill_bytes(&mut response_padding);
        response.extend_from_slice(&response_padding);
        #[cfg(feature = "packet-diagnostics")]
        let first_packet_offset = response.len();
        response.extend_from_slice(&first_packet);
        send_cipher.apply(&mut response);
        #[cfg(feature = "packet-diagnostics")]
        let send_attempt = Ed2kServerSendAttempt::tcp(
            self,
            Ed2kServerPacketCapture {
                direction: "tx",
                transport_mode: "obfuscated",
                obfuscated: Some(true),
                protocol_marker: Some(first_packet[0]),
                opcode: Some(opcode),
                raw: &response[first_packet_offset..],
                clear_frame: Some(&first_packet),
                payload: Some(payload),
                outcome: "attempted",
                note: None,
            },
        );
        #[cfg(not(feature = "packet-diagnostics"))]
        dump_ed2k_server_packet(self, "tx", first_packet[0], opcode, payload);
        self.inbound_probe = expect_probe();
        let send_result = self.stream.write_all(&response).await.with_context(|| {
            format!(
                "failed to send ED2K server obfuscation response to {}",
                self.endpoint
            )
        });
        match send_result {
            Ok(()) => {
                #[cfg(feature = "packet-diagnostics")]
                send_attempt.succeeded();
            }
            Err(error) => {
                #[cfg(feature = "packet-diagnostics")]
                send_attempt.failed(format!("{error:#}"));
                return Err(error);
            }
        }

        self.receive_cipher = Some(receive_cipher);
        self.send_cipher = Some(send_cipher);
        self.last_tcp_activity = TokioInstant::now();
        dump_ed2k_server_meta(self, "server obfuscation negotiated");
        Ok(())
    }

    pub(super) async fn read_packet(&mut self) -> Result<Option<Ed2kPacket>> {
        loop {
            match self.read_framed_packet().await? {
                ServerPacketRead::Packet(packet) => {
                    self.last_tcp_activity = TokioInstant::now();
                    return Ok(Some(packet));
                }
                ServerPacketRead::Eof => return Ok(None),
                ServerPacketRead::DroppedPackedFrame => {}
            }
        }
    }

    /// Decode and bound one complete header before awaiting its payload.
    fn prepare_frame_payload(&mut self) -> Result<()> {
        #[cfg(feature = "packet-diagnostics")]
        let transport_mode = if self.receive_cipher.is_some() {
            "obfuscated"
        } else {
            "plaintext"
        };
        let mut header = self.receive_frame.header;
        #[cfg(feature = "packet-diagnostics")]
        let raw_header = header;
        if let Some(cipher) = self.receive_cipher.as_mut() {
            cipher.apply(&mut header);
        }

        if !matches!(header[0], OP_EDONKEYPROT | OP_PACKEDPROT) {
            let note = format!(
                "server session drop reason=read_error detail=unsupported_protocol_0x{:02X}",
                header[0]
            );
            #[cfg(feature = "packet-diagnostics")]
            dump_ed2k_server_packet(
                self,
                Ed2kServerPacketCapture {
                    direction: "rx",
                    transport_mode,
                    obfuscated: Some(transport_mode == "obfuscated"),
                    protocol_marker: Some(header[0]),
                    opcode: Some(header[5]),
                    raw: &raw_header,
                    clear_frame: Some(&header),
                    payload: None,
                    outcome: "dropped",
                    note: Some(note),
                },
            );
            #[cfg(not(feature = "packet-diagnostics"))]
            dump_ed2k_server_meta(self, note);
            anyhow::bail!(
                "unsupported ED2K server protocol 0x{:02X} from {}",
                header[0],
                self.endpoint
            );
        }

        let packet_length = u32::from_le_bytes([header[1], header[2], header[3], header[4]]);
        if packet_length == 0 {
            let note = "server session drop reason=read_error detail=invalid_packet_length_0";
            #[cfg(feature = "packet-diagnostics")]
            dump_ed2k_server_packet(
                self,
                Ed2kServerPacketCapture {
                    direction: "rx",
                    transport_mode,
                    obfuscated: Some(transport_mode == "obfuscated"),
                    protocol_marker: Some(header[0]),
                    opcode: Some(header[5]),
                    raw: &raw_header,
                    clear_frame: Some(&header),
                    payload: None,
                    outcome: "dropped",
                    note: Some(note.to_string()),
                },
            );
            #[cfg(not(feature = "packet-diagnostics"))]
            dump_ed2k_server_meta(self, note);
            anyhow::bail!("invalid ED2K server packet length 0");
        }
        let payload_len = match usize::try_from(packet_length - 1) {
            Ok(payload_len) => payload_len,
            Err(error) => {
                let note =
                    format!("server session drop reason=read_error detail=length_overflow {error}");
                #[cfg(feature = "packet-diagnostics")]
                dump_ed2k_server_packet(
                    self,
                    Ed2kServerPacketCapture {
                        direction: "rx",
                        transport_mode,
                        obfuscated: Some(transport_mode == "obfuscated"),
                        protocol_marker: Some(header[0]),
                        opcode: Some(header[5]),
                        raw: &raw_header,
                        clear_frame: Some(&header),
                        payload: None,
                        outcome: "dropped",
                        note: Some(note),
                    },
                );
                #[cfg(not(feature = "packet-diagnostics"))]
                dump_ed2k_server_meta(self, note);
                anyhow::bail!("server packet length overflow");
            }
        };
        if payload_len > MAX_ED2K_PACKET_LEN {
            let note = format!(
                "server session drop reason=read_error detail=oversized_packet payload_len={payload_len} max={MAX_ED2K_PACKET_LEN}"
            );
            #[cfg(feature = "packet-diagnostics")]
            dump_ed2k_server_packet(
                self,
                Ed2kServerPacketCapture {
                    direction: "rx",
                    transport_mode,
                    obfuscated: Some(transport_mode == "obfuscated"),
                    protocol_marker: Some(header[0]),
                    opcode: Some(header[5]),
                    raw: &raw_header,
                    clear_frame: Some(&header),
                    payload: None,
                    outcome: "dropped",
                    note: Some(note),
                },
            );
            #[cfg(not(feature = "packet-diagnostics"))]
            dump_ed2k_server_meta(self, note);
            anyhow::bail!(
                "oversized ED2K server packet length {} exceeds {} from {}",
                payload_len,
                MAX_ED2K_PACKET_LEN,
                self.endpoint
            );
        }
        self.receive_frame.header = header;
        self.receive_frame.header_decoded = true;
        self.receive_frame.payload = vec![0u8; payload_len];
        #[cfg(feature = "packet-diagnostics")]
        {
            self.receive_frame.raw_header = raw_header;
        }
        Ok(())
    }

    async fn read_framed_packet(&mut self) -> Result<ServerPacketRead> {
        // WHY: select! cancels this future for publication and search timers.
        // Keep every consumed byte and its decode phase on the session, and use
        // cancellation-safe read() so a cancelled await cannot discard progress.
        while self.receive_frame.header_read < TCP_PACKET_HEADER_LEN {
            let received = self
                .stream
                .read(&mut self.receive_frame.header[self.receive_frame.header_read..])
                .await
                .and_then(|received| {
                    if received == 0 {
                        Err(io::Error::from(io::ErrorKind::UnexpectedEof))
                    } else {
                        Ok(received)
                    }
                });
            match received {
                Ok(received) => self.receive_frame.header_read += received,
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    debug!(
                        "ED2K trace id={} role={} phase={} dir=rx endpoint={} eof=true",
                        self.trace_id,
                        self.trace_role,
                        self.phase.as_str(),
                        self.endpoint
                    );
                    dump_ed2k_server_meta(self, "server session drop reason=eof");
                    return Ok(ServerPacketRead::Eof);
                }
                Err(error) => {
                    dump_ed2k_server_meta(
                        self,
                        format!("server session drop reason=read_error detail={error}"),
                    );
                    return Err(error.into());
                }
            }
        }
        #[cfg(feature = "packet-diagnostics")]
        let transport_mode = if self.receive_cipher.is_some() {
            "obfuscated"
        } else {
            "plaintext"
        };
        if !self.receive_frame.header_decoded {
            self.prepare_frame_payload()?;
        }
        while self.receive_frame.payload_read < self.receive_frame.payload.len() {
            let received = self
                .stream
                .read(&mut self.receive_frame.payload[self.receive_frame.payload_read..])
                .await;
            match received {
                Ok(0) => {
                    let error = io::Error::from(io::ErrorKind::UnexpectedEof);
                    dump_ed2k_server_meta(
                        self,
                        format!(
                            "server session drop reason=read_error detail=payload_read {error}"
                        ),
                    );
                    return Err(error.into());
                }
                Ok(received) => self.receive_frame.payload_read += received,
                Err(error) => {
                    dump_ed2k_server_meta(
                        self,
                        format!(
                            "server session drop reason=read_error detail=payload_read {error}"
                        ),
                    );
                    return Err(error.into());
                }
            }
        }
        let completed = std::mem::take(&mut self.receive_frame);
        let header = completed.header;
        #[cfg(feature = "packet-diagnostics")]
        let raw_header = completed.raw_header;
        let mut payload = completed.payload;
        let payload_len = payload.len();
        #[cfg(feature = "packet-diagnostics")]
        let raw_payload = payload.clone();
        if let Some(cipher) = self.receive_cipher.as_mut() {
            cipher.apply(&mut payload);
        }
        #[cfg(feature = "packet-diagnostics")]
        let clear_payload = payload.clone();
        #[cfg(feature = "packet-diagnostics")]
        let (raw_frame, clear_frame) = {
            let mut raw_frame = Vec::with_capacity(TCP_PACKET_HEADER_LEN + raw_payload.len());
            raw_frame.extend_from_slice(&raw_header);
            raw_frame.extend_from_slice(&raw_payload);
            let mut clear_frame = Vec::with_capacity(TCP_PACKET_HEADER_LEN + clear_payload.len());
            clear_frame.extend_from_slice(&header);
            clear_frame.extend_from_slice(&clear_payload);
            (raw_frame, clear_frame)
        };
        let payload = match decode_server_payload(header[0], payload) {
            Ok(payload) => payload,
            Err(error) if header[0] == OP_PACKEDPROT => {
                warn!(
                    "dropping malformed bounded ED2K packed frame from {} opcode=0x{:02X} compressed_len={}: {error}",
                    self.endpoint, header[5], payload_len
                );
                let note = format!(
                    "server packet drop reason=packed_decode opcode=0x{:02X} compressed_len={} detail={error}",
                    header[5], payload_len
                );
                #[cfg(feature = "packet-diagnostics")]
                dump_ed2k_server_packet(
                    self,
                    Ed2kServerPacketCapture {
                        direction: "rx",
                        transport_mode,
                        obfuscated: Some(transport_mode == "obfuscated"),
                        protocol_marker: Some(header[0]),
                        opcode: Some(header[5]),
                        raw: &raw_frame,
                        clear_frame: Some(&clear_frame),
                        payload: None,
                        outcome: "dropped",
                        note: Some(note),
                    },
                );
                #[cfg(not(feature = "packet-diagnostics"))]
                dump_ed2k_server_meta(self, note);
                return Ok(ServerPacketRead::DroppedPackedFrame);
            }
            Err(error) => {
                let note = format!("server session drop reason=read_error detail=decode {error}");
                #[cfg(feature = "packet-diagnostics")]
                dump_ed2k_server_packet(
                    self,
                    Ed2kServerPacketCapture {
                        direction: "rx",
                        transport_mode,
                        obfuscated: Some(transport_mode == "obfuscated"),
                        protocol_marker: Some(header[0]),
                        opcode: Some(header[5]),
                        raw: &raw_frame,
                        clear_frame: Some(&clear_frame),
                        payload: None,
                        outcome: "dropped",
                        note: Some(note),
                    },
                );
                #[cfg(not(feature = "packet-diagnostics"))]
                dump_ed2k_server_meta(self, note);
                return Err(error).with_context(|| {
                    format!("failed to decode ED2K server packet from {}", self.endpoint)
                });
            }
        };
        debug!(
            "ED2K trace id={} role={} phase={} dir=rx endpoint={} prot=0x{:02X} opcode=0x{:02X} payload_len={}",
            self.trace_id,
            self.trace_role,
            self.phase.as_str(),
            self.endpoint,
            header[0],
            header[5],
            payload.len()
        );
        #[cfg(feature = "packet-diagnostics")]
        {
            dump_ed2k_server_packet(
                self,
                Ed2kServerPacketCapture {
                    direction: "rx",
                    transport_mode,
                    obfuscated: Some(transport_mode == "obfuscated"),
                    protocol_marker: Some(header[0]),
                    opcode: Some(header[5]),
                    raw: &raw_frame,
                    clear_frame: Some(&clear_frame),
                    payload: Some(&payload),
                    outcome: "accepted",
                    note: None,
                },
            );
        }
        #[cfg(not(feature = "packet-diagnostics"))]
        dump_ed2k_server_packet(self, "rx", header[0], header[5], &payload);
        Ok(ServerPacketRead::Packet(Ed2kPacket {
            opcode: header[5],
            payload,
        }))
    }
}

// WHY: the session driver cannot poll its retirement signal or search timers
// while writing a frame. A peer that stops reading must not hold the sole
// socket owner indefinitely. The caller discards the stream on any error.
async fn write_server_frame(
    stream: &mut (impl tokio::io::AsyncWrite + Unpin),
    packet: &[u8],
    budget: Option<&(CancellationToken, Duration)>,
    ticket: Option<(TokioInstant, &CancellationToken)>,
) -> io::Result<()> {
    let (deadline, cancel) = match (budget, ticket) {
        (Some((cancel, timeout)), ticket) => {
            let limit = TokioInstant::now() + *timeout;
            (ticket.map_or(limit, |(end, _)| end.min(limit)), cancel)
        }
        (None, Some(command)) => command,
        (None, None) => return stream.write_all(packet).await,
    };
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(io::ErrorKind::Interrupted.into()),
        () = async {
            if let Some((_, owner)) = ticket {
                owner.cancelled().await;
            }
        }, if ticket.is_some() => Err(io::ErrorKind::Interrupted.into()),
        () = tokio::time::sleep_until(deadline) => Err(io::ErrorKind::TimedOut.into()),
        result = stream.write_all(packet) => result,
    }
}

#[cfg(test)]
#[path = "session/write_tests.rs"]
mod write_tests;

#[cfg(test)]
#[path = "session/receive_tests.rs"]
mod receive_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn server_obfuscation_rejects_degenerate_public_values() {
        let prime = BigUint::from_bytes_be(&SERVER_OBFUSCATION_PRIME_BYTES);
        for value in [
            BigUint::from(0u8),
            BigUint::from(1u8),
            &prime - 1u8,
            prime.clone(),
            &prime + 1u8,
        ] {
            let bytes = biguint_to_fixed_be(&value, SERVER_OBFUSCATION_PUBLIC_KEY_LEN).unwrap();
            assert!(server_dh_public_value(&bytes, &prime).is_err());
        }
        for value in [BigUint::from(2u8), &prime - 2u8] {
            let bytes = biguint_to_fixed_be(&value, SERVER_OBFUSCATION_PUBLIC_KEY_LEN).unwrap();
            assert_eq!(server_dh_public_value(&bytes, &prime).unwrap(), value);
        }
    }

    #[test]
    fn server_connection_event_matches_the_converged_lifecycle_contract() {
        let endpoint: SocketAddr = "176.103.56.98:2442".parse().unwrap();

        let (severity, keys, body) = server_connection_event_parts(
            endpoint,
            17,
            "obfuscated",
            "connecting",
            "server_dead",
            "connection_failed",
            Some("connection timed out"),
        );

        assert_eq!(severity, "warning");
        assert_eq!(
            keys,
            serde_json::json!({
                "peer": "176.103.56.98:2442",
                "flow": "server",
                "traceId": 17,
            })
        );
        assert_eq!(
            body,
            serde_json::json!({
                "flow": "server",
                "phase": "connection",
                "traceKey": "server:tcp:176.103.56.98:2442",
                "traceId": 17,
                "previousState": "connecting",
                "state": "server_dead",
                "outcome": "connection_failed",
                "transportMode": "obfuscated",
                "obfuscated": true,
                "error": "connection timed out",
            })
        );
    }

    /// A peer that declares an oversized server packet length must be dropped
    /// before the payload buffer is allocated (raw-length cap mirroring
    /// `sizeof GlobalReadBuffer`), preventing an OOM denial of service.
    #[tokio::test]
    async fn server_read_rejects_oversized_declared_length() {
        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let writer = tokio::spawn(async move {
            let mut peer = TcpStream::connect(addr).await.unwrap();
            // OP_EDONKEYPROT header declaring packet_length = 0xFFFFFFFF (~4GB).
            let mut header = vec![OP_EDONKEYPROT];
            header.extend_from_slice(&u32::MAX.to_le_bytes());
            header.push(OP_EDONKEYPROT); // opcode byte (value irrelevant)
            peer.write_all(&header).await.unwrap();
            // Keep the peer alive so the server reads the header, not EOF.
            peer
        });
        let (stream, peer_addr) = listener.accept().await.unwrap();
        let _peer = writer.await.unwrap();
        let mut session = ServerSession::from_stream_for_test(stream, peer_addr);
        let err = session
            .read_packet()
            .await
            .expect_err("oversized server packet length must be rejected");
        assert!(
            err.to_string()
                .contains("oversized ED2K server packet length"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn server_read_drops_malformed_packed_frame_and_keeps_stream_aligned() {
        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let writer = tokio::spawn(async move {
            let mut peer = TcpStream::connect(addr).await.unwrap();
            let malformed_payload = [0x01, 0x02, 0x03];
            let mut wire = vec![OP_PACKEDPROT];
            wire.extend_from_slice(
                &u32::try_from(malformed_payload.len() + 1)
                    .unwrap()
                    .to_le_bytes(),
            );
            wire.push(super::super::OP_SEARCHRESULT);
            wire.extend_from_slice(&malformed_payload);

            let mut status_payload = 123u32.to_le_bytes().to_vec();
            status_payload.extend_from_slice(&456u32.to_le_bytes());
            wire.extend_from_slice(
                &encode_packet(super::super::OP_SERVERSTATUS, &status_payload, false).unwrap(),
            );
            peer.write_all(&wire).await.unwrap();
            peer
        });
        let (stream, peer_addr) = listener.accept().await.unwrap();
        let _peer = writer.await.unwrap();
        let mut session = ServerSession::from_stream_for_test(stream, peer_addr);

        let packet = session
            .read_packet()
            .await
            .unwrap()
            .expect("valid frame after malformed packed frame must remain readable");

        assert_eq!(packet.opcode, super::super::OP_SERVERSTATUS);
        assert_eq!(packet.payload[..4], 123u32.to_le_bytes());
        assert_eq!(packet.payload[4..], 456u32.to_le_bytes());
    }

    #[tokio::test]
    async fn server_read_keeps_invalid_raw_marker_transport_fatal() {
        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let writer = tokio::spawn(async move {
            let mut peer = TcpStream::connect(addr).await.unwrap();
            peer.write_all(&[0x01, 1, 0, 0, 0, 0x42]).await.unwrap();
            peer
        });
        let (stream, peer_addr) = listener.accept().await.unwrap();
        let _peer = writer.await.unwrap();
        let mut session = ServerSession::from_stream_for_test(stream, peer_addr);

        let error = session
            .read_packet()
            .await
            .expect_err("invalid raw protocol marker must remain transport-fatal");

        assert!(
            error
                .to_string()
                .contains("unsupported ED2K server protocol")
        );
    }

    #[tokio::test]
    async fn direct_server_tcp_uses_source_address_without_interface_pin() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let endpoint = listener.local_addr().unwrap();
        let binding = crate::networking::EgressBinding::new(
            Ipv4Addr::LOCALHOST,
            crate::networking::EgressRoute::DirectSystemRoute,
        );
        let session = ServerSession::connect(
            binding,
            endpoint,
            Arc::new(RwLock::new(Ed2kServerState::default())),
            "test",
            Duration::from_secs(2),
        )
        .await
        .unwrap();
        let (_stream, from) = listener.accept().await.unwrap();
        assert_eq!(from.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        drop(session);
    }

    #[tokio::test]
    async fn server_connect_rolls_back_connecting_state_on_setup_failure() {
        let state = Arc::new(RwLock::new(Ed2kServerState {
            server_name: Some("previous".into()),
            server_udp_key: Some(1),
            server_obfuscation_port_udp: Some(4665),
            server_auxiliary_ports: vec![4662],
            server_soft_files: Some(75),
            session_generation: 42,
            ..Default::default()
        }));
        let previous = state.read().await.offer_files_publication.clone();
        let file = emulebb_kad_proto::Ed2kHash([1; 16]);
        previous.mark_queued(file);
        let endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4661);

        let err = ServerSession::connect(
            crate::networking::EgressBinding::new(
                Ipv4Addr::new(203, 0, 113, 200),
                crate::networking::EgressRoute::StrictInterface,
            ),
            endpoint,
            Arc::clone(&state),
            "test",
            Duration::from_millis(10),
        )
        .await
        .expect_err("non-local bind IP should fail before a session is established");

        let failure = err
            .chain()
            .find_map(|cause| cause.downcast_ref::<Ed2kServerFailure>())
            .expect("setup failure should retain its classification");
        assert_eq!(
            failure.phase,
            crate::ed2k_server::Ed2kServerFailurePhase::SocketSetup
        );
        assert_eq!(
            failure.reason,
            crate::ed2k_server::Ed2kServerFailureReason::LocalBindInterface
        );
        assert!(!failure.counts_toward_dead_server());

        let guard = state.read().await;
        assert!(
            !guard.connecting,
            "failed setup left server state connecting after {err}"
        );
        assert!(!guard.connected);
        assert!(guard.endpoint.is_none());
        assert!(guard.directory_key.is_none());
        assert!(guard.server_name.is_none());
        assert!(guard.server_udp_key.is_none());
        assert!(guard.server_obfuscation_port_udp.is_none());
        assert!(guard.server_auxiliary_ports.is_empty());
        assert!(guard.server_soft_files.is_none());
        assert_eq!(guard.session_generation, 42);
        assert!(previous.status(&file).is_none());
        previous.mark_queued(file);
        assert!(guard.offer_files_publication.status(&file).is_none());
    }

    #[tokio::test]
    async fn server_connect_classifies_closed_local_port_without_string_matching() {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let endpoint = listener.local_addr().unwrap();
        drop(listener);
        let state = Arc::new(RwLock::new(Ed2kServerState::default()));

        let error = ServerSession::connect(
            crate::networking::EgressBinding::new(
                Ipv4Addr::LOCALHOST,
                crate::networking::EgressRoute::StrictInterface,
            ),
            endpoint,
            state,
            "test",
            Duration::from_secs(1),
        )
        .await
        .expect_err("closed listener should refuse the connection");
        let failure = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<Ed2kServerFailure>())
            .expect("connect failure should retain its classification");
        assert_eq!(
            failure.phase,
            crate::ed2k_server::Ed2kServerFailurePhase::Connect
        );
        assert!(matches!(
            failure.reason,
            crate::ed2k_server::Ed2kServerFailureReason::ConnectionRefused
                | crate::ed2k_server::Ed2kServerFailureReason::TimeoutUnreachable
        ));
        assert_eq!(
            failure.counts_toward_dead_server(),
            failure.reason == crate::ed2k_server::Ed2kServerFailureReason::ConnectionRefused
        );
    }

    /// Establish a connected `ServerSession` (from the accepted end of a local
    /// pair) plus the remote peer stream that receives whatever the session sends.
    pub(super) async fn connected_test_session_with_peer() -> (ServerSession, TcpStream) {
        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = TcpStream::connect(addr).await.unwrap();
        let (stream, peer_addr) = listener.accept().await.unwrap();
        (ServerSession::from_stream_for_test(stream, peer_addr), peer)
    }

    #[tokio::test]
    async fn one_shot_login_times_out_despite_repeated_zero_assignments() {
        let (mut session, mut peer) = connected_test_session_with_peer().await;
        let login_timeout = Duration::from_millis(300);
        session.pending_login_deadline = Some(Instant::now() + login_timeout);
        let cancel = CancellationToken::new();
        let zero = encode_packet(OP_IDCHANGE, &[0; 4], false).unwrap();
        let send_assignments = async {
            loop {
                peer.write_all(&zero).await.unwrap();
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        };
        let error = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                result = session.finish_one_shot_login(&[], false, &cancel) => result.err().unwrap(),
                () = send_assignments => unreachable!(),
            }
        })
        .await
        .expect("zero IDs must not extend the login deadline");
        assert!(
            error
                .to_string()
                .contains("timed out waiting for OP_IDCHANGE")
        );
        assert!(session.assigned_client_id.is_none());
    }

    #[tokio::test]
    async fn one_shot_login_can_be_cancelled_while_awaiting_assignment() {
        let (mut session, mut peer) = connected_test_session_with_peer().await;
        session.pending_login_deadline = Some(Instant::now() + Duration::from_secs(30));
        let cancel = CancellationToken::new();
        let stop_after_zero = async {
            let mut login = [0; TCP_PACKET_HEADER_LEN];
            peer.read_exact(&mut login).await.unwrap();
            assert_eq!(login[5], OP_LOGINREQUEST);
            let zero = encode_packet(OP_IDCHANGE, &[0; 4], false).unwrap();
            peer.write_all(&zero).await.unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(25), peer.read_u8())
                    .await
                    .is_err()
            );
            cancel.cancel();
        };
        let (outcome, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(
                session.finish_one_shot_login(&[], false, &cancel),
                stop_after_zero
            )
        })
        .await
        .expect("cancellation must interrupt the pending socket read");
        assert!(matches!(outcome.unwrap(), OneShotLoginOutcome::Cancelled));
        assert!(session.assigned_client_id.is_none());
    }

    fn distinct_offer_hash(index: usize) -> [u8; 16] {
        let mut hash = [0u8; 16];
        hash[..8].copy_from_slice(&u64::try_from(index).unwrap().to_le_bytes());
        hash
    }

    fn set_distinct_offer_count(session: &mut ServerSession, count: usize) {
        session.offer_files_distinct_published_hashes =
            (0..count).map(distinct_offer_hash).collect();
    }

    #[tokio::test]
    async fn legacy_offer_limits_apply_hard_per_packet_and_soft_per_connection() {
        let (mut session, _peer) = connected_test_session_with_peer().await;
        session.configure_offer_files_legacy("test");

        session.server_soft_files = 350;
        session.server_hard_files = 5_000;
        assert_eq!(session.offer_files_batch_limit(), 200);
        assert_eq!(session.offer_files_new_candidate_limit(), 350);
        set_distinct_offer_count(&mut session, 200);
        assert_eq!(session.offer_files_new_candidate_limit(), 150);

        session.server_soft_files = 1_000;
        session.server_hard_files = 150;
        assert_eq!(session.offer_files_batch_limit(), 149);
        set_distinct_offer_count(&mut session, 894);
        assert_eq!(session.offer_files_new_candidate_limit(), 106);

        session.server_soft_files = 0;
        assert_eq!(session.offer_files_batch_limit(), 149);
        set_distinct_offer_count(&mut session, 149);
        assert_eq!(session.offer_files_new_candidate_limit(), 149);

        session.server_soft_files = 350;
        session.server_hard_files = 0;
        assert_eq!(session.offer_files_batch_limit(), 200);
        set_distinct_offer_count(&mut session, 0);
        assert_eq!(session.offer_files_new_candidate_limit(), 350);

        session.server_hard_files = 1;
        assert_eq!(session.offer_files_batch_limit(), 0);
        assert_eq!(session.offer_files_new_candidate_limit(), 350);

        set_distinct_offer_count(&mut session, 350);
        session.begin_offer_files_publishing().await;
        assert_eq!(session.offer_files_new_candidate_limit(), 0);
    }

    #[tokio::test]
    async fn legacy_soft_exhaustion_still_allows_a_changed_existing_hash() {
        let (mut session, _peer) = connected_test_session_with_peer().await;
        session.configure_offer_files_legacy("test");
        session.server_soft_files = 1;
        session.server_hard_files = 150;
        let existing_hash = distinct_offer_hash(1);
        session
            .offer_files_distinct_published_hashes
            .insert(existing_hash);
        assert_eq!(session.offer_files_new_candidate_limit(), 0);

        // Catalog reconciliation removes a materially changed hash from the
        // current-epoch published set but retains it in the distinct set. It is
        // therefore a refresh, not another soft-budget candidate.
        session.offer_files_ranked_catalog = vec![OfferedFileEntry {
            file_hash: existing_hash,
            file_name: "changed.bin".to_string(),
            file_size: 2,
            verified_complete: true,
            rating: 0,
            media: Default::default(),
        }];
        assert!(session.has_publishable_offer_files());

        session.offer_files_ranked_catalog[0].file_hash = distinct_offer_hash(2);
        assert!(
            !session.has_publishable_offer_files(),
            "a new hash must remain blocked after the soft budget is exhausted"
        );
    }

    impl ServerSession {
        async fn observe_offer_files_capability(
            &mut self,
            advertisement: OfferFilesCapabilityAdvertisement,
        ) {
            let ident = DecodedServerIdent {
                name: None,
                description: None,
                soft_files: None,
                hard_files: None,
                offer_files_capability: advertisement,
            };
            self.observe_offer_files_ident(&ident, &Ed2kSharedCatalog::default())
                .await;
        }
    }

    #[tokio::test]
    async fn capability_discovery_holds_first_offer_until_server_ident() {
        let (mut session, _peer) = connected_test_session_with_peer().await;
        session.login_accepted = true;
        session.configure_offer_files_capability(true);

        session.begin_offer_files_publishing().await;

        assert!(matches!(
            session.offer_files_pacing,
            OfferFilesPacingMode::AwaitingCapability
        ));
        assert!(!session.offer_files_publish_due());
        assert_eq!(session.offer_files_next_publish_at, None);
        assert_eq!(
            session.offer_files_wakeup_at(),
            session.offer_files_negotiation_deadline
        );

        session
            .observe_offer_files_capability(OfferFilesCapabilityAdvertisement::Supported(
                OfferFilesPolicy::validate(1, 200, 1, 1_000, 201).unwrap(),
            ))
            .await;

        assert!(matches!(
            session.offer_files_pacing,
            OfferFilesPacingMode::Negotiated(_)
        ));
        assert!(session.offer_files_publish_due());
    }

    #[tokio::test]
    async fn capability_timeout_uses_legacy_publication_on_current_connection() {
        let (mut session, _peer) = connected_test_session_with_peer().await;
        session.login_accepted = true;
        session.configure_offer_files_capability(true);
        session.begin_offer_files_publishing().await;

        session.request_offer_files_negotiation_fallback().await;

        assert!(matches!(
            session.offer_files_pacing,
            OfferFilesPacingMode::Legacy { .. }
        ));
        assert!(session.offer_files_publish_due());
        assert!(session.offer_files_wakeup_at().is_some());
    }

    #[tokio::test]
    async fn explicit_absence_uses_legacy_publication_on_current_connection() {
        let (mut session, _peer) = connected_test_session_with_peer().await;
        session.login_accepted = true;
        session.configure_offer_files_capability(true);
        session.begin_offer_files_publishing().await;

        session
            .observe_offer_files_capability(OfferFilesCapabilityAdvertisement::Absent)
            .await;

        assert!(matches!(
            session.offer_files_pacing,
            OfferFilesPacingMode::Legacy { .. }
        ));
        assert!(session.offer_files_publish_due());
    }

    #[tokio::test]
    async fn late_identity_and_reassignment_cannot_reopen_the_negotiation_window() {
        let (mut session, _peer) = connected_test_session_with_peer().await;
        session.trace_role = "background";
        session.login_accepted = true;
        session.begin_offer_files_publishing().await;
        let deadline = session.offer_files_negotiation_deadline.unwrap();
        session.begin_offer_files_publishing().await;
        assert_eq!(session.offer_files_negotiation_deadline, Some(deadline));

        // Simulate both branches of the session select being ready together.
        session.offer_files_negotiation_deadline = Some(Instant::now());
        let policy = OfferFilesPolicy::validate(1, 200, 500, 1_000, 201).unwrap();
        session
            .observe_offer_files_capability(OfferFilesCapabilityAdvertisement::Supported(policy))
            .await;
        assert!(matches!(
            session.offer_files_pacing,
            OfferFilesPacingMode::Legacy { .. }
        ));
        let sent = Instant::now();
        session.offer_files_sent_at = Some(sent);
        session.begin_offer_files_publishing().await;
        assert!(matches!(
            session.offer_files_pacing,
            OfferFilesPacingMode::Legacy { .. }
        ));
        assert_eq!(
            session.offer_files_wakeup_at(),
            Some(sent + OFFER_FILES_LEGACY_MIN_INTERVAL)
        );
        assert!(!session.offer_files_publish_due());
    }

    #[tokio::test]
    async fn only_tighter_live_limits_affect_the_offer_snapshot_for_this_connection() {
        let (mut session, _peer) = connected_test_session_with_peer().await;
        session.login_accepted = true;
        session.server_soft_files = 2;
        session.server_hard_files = 3;
        session.begin_offer_files_publishing().await;
        let policy = OfferFilesPolicy::validate(1, 200, 500, 1_000, 201).unwrap();
        session
            .observe_offer_files_capability(OfferFilesCapabilityAdvertisement::Supported(policy))
            .await;
        // The cached row does not override the new login snapshot.
        assert_eq!(session.offer_files_batch_limit(), 200);
        set_distinct_offer_count(&mut session, 200);
        session.observe_live_offer_limits(350, 101).await;
        assert_eq!(session.offer_files_batch_limit(), 100);
        assert_eq!(session.offer_files_new_candidate_limit(), 100);
        session.observe_live_offer_limits(150, 0).await;
        session.observe_live_offer_limits(0, 0).await;
        session.observe_live_offer_limits(2_000, 901).await;
        session.begin_offer_files_publishing().await;
        assert_eq!(session.offer_files_batch_limit(), 100);
        assert_eq!(session.offer_files_new_candidate_limit(), 0);
        assert!(
            matches!(session.offer_files_pacing, OfferFilesPacingMode::Negotiated(p) if p == policy)
        );
        assert_eq!(
            session.offer_files_capability_snapshot,
            Some(OfferFilesCapabilityAdvertisement::Supported(policy))
        );
        let state = session.state.read().await;
        assert_eq!(state.offer_files_batch_max, Some(100));
        assert_eq!(state.server_soft_files, Some(150));
        assert_eq!(state.server_hard_files, Some(101));
        drop(state);

        let (mut fresh, _other_peer) = connected_test_session_with_peer().await;
        fresh.login_accepted = true;
        fresh.begin_offer_files_publishing().await;
        fresh
            .observe_offer_files_capability(OfferFilesCapabilityAdvertisement::Supported(policy))
            .await;
        assert_eq!(fresh.offer_files_batch_limit(), 200);
        assert_eq!(fresh.offer_files_new_candidate_limit(), 200);
    }

    #[tokio::test]
    async fn first_server_ident_snapshot_cannot_be_replaced() {
        let (mut session, _peer) = connected_test_session_with_peer().await;
        session.login_accepted = true;
        session.configure_offer_files_capability(true);
        session.begin_offer_files_publishing().await;
        let first =
            OfferFilesCapabilityAdvertisement::Invalid("malformed OP_SERVERIDENT".to_string());

        session.observe_offer_files_capability(first.clone()).await;
        session
            .observe_offer_files_capability(OfferFilesCapabilityAdvertisement::Supported(
                OfferFilesPolicy::validate(1, 25, 250, 1_000, 201).unwrap(),
            ))
            .await;

        assert_eq!(session.offer_files_capability_snapshot, Some(first));
        assert!(matches!(
            session.offer_files_pacing,
            OfferFilesPacingMode::Legacy { .. }
        ));
        assert!(session.offer_files_publish_due());
    }

    #[tokio::test]
    async fn publish_request_never_shortens_negotiated_local_rate_limit() {
        let (mut session, _peer) = connected_test_session_with_peer().await;
        session.offer_files_pacing = OfferFilesPacingMode::Negotiated(
            OfferFilesPolicy::validate(1, 200, 1, 1_000, 201).unwrap(),
        );
        let sent_at = Instant::now();
        session.offer_files_sent_at = Some(sent_at);
        session.offer_files_last_batch_entries = 200;

        session.request_offer_files_publish();
        assert!(
            session.offer_files_next_publish_at.unwrap() >= sent_at + Duration::from_millis(500)
        );

        let existing_deadline = sent_at + Duration::from_millis(750);
        session.offer_files_next_publish_at = Some(existing_deadline);
        session.request_offer_files_publish();
        assert_eq!(
            session.offer_files_next_publish_at,
            Some(existing_deadline),
            "a re-trigger must preserve a later in-flight pacing deadline"
        );
    }

    async fn negotiated_session_with_one_candidate(hash_byte: u8) -> ServerSession {
        let (mut session, _peer) = connected_test_session_with_peer().await;
        session.login_accepted = true;
        session.offer_files_pacing = OfferFilesPacingMode::Negotiated(
            OfferFilesPolicy::validate(1, 200, 500, 1_000, 201).unwrap(),
        );
        session.offer_files_last_batch_entries = 200;
        session.offer_files_ranked_catalog = vec![OfferedFileEntry {
            file_hash: [hash_byte; 16],
            file_name: "sample.bin".to_string(),
            file_size: 1,
            verified_complete: true,
            rating: 0,
            media: Default::default(),
        }];
        session
    }

    #[tokio::test]
    async fn batch_deadline_is_anchored_to_the_last_send_not_post_send_work() {
        let mut session = negotiated_session_with_one_candidate(0x42).await;
        // The packet reached the wire two seconds ago. Catalog bookkeeping then
        // consumed the intervening time, so the 500 ms envelope already elapsed.
        session.offer_files_sent_at = Some(Instant::now() - Duration::from_secs(2));

        session.finish_offer_files_batch(200, 1, false);

        assert!(session.offer_files_publish_requested);
        assert!(
            session.offer_files_next_publish_at.unwrap() <= Instant::now(),
            "post-send work must not be added to the negotiated interval",
        );
        assert!(
            session.offer_files_publish_due(),
            "the next batch is due as soon as the wire interval has elapsed",
        );
    }

    #[tokio::test]
    async fn pending_batch_never_loses_its_bounded_wakeup() {
        let mut session = negotiated_session_with_one_candidate(0x43).await;
        session.offer_files_sent_at = Some(Instant::now());

        session.finish_offer_files_batch(200, 1, false);

        assert!(session.offer_files_publish_requested);
        assert!(session.offer_files_wakeup_at().is_some());
        assert_ne!(
            session.offer_files_wait_reason(Instant::now()),
            OfferFilesWaitReason::IdleUnbounded,
        );
    }

    #[tokio::test]
    async fn exhausted_negotiated_snapshot_keeps_one_bounded_refill_probe() {
        let mut session = negotiated_session_with_one_candidate(0x44).await;
        session.offer_files_sent_at = Some(Instant::now());
        session.offer_files_published_hashes.insert([0x44; 16]);

        session.finish_offer_files_batch(200, 0, false);

        assert!(session.offer_files_publish_requested);
        assert!(session.offer_files_refresh_catalog);
        assert!(session.offer_files_wakeup_at().is_some());

        // The paced probe found no newly hashed candidates and ends the pump.
        session.finish_offer_files_batch(0, 0, true);
        assert!(!session.offer_files_publish_requested);
        assert!(session.offer_files_next_publish_at.is_none());
    }

    #[tokio::test]
    async fn wait_reason_separates_pacing_from_an_unbounded_idle_pump() {
        let (mut session, _peer) = connected_test_session_with_peer().await;
        session.login_accepted = true;
        session.offer_files_pacing = OfferFilesPacingMode::Negotiated(
            OfferFilesPolicy::validate(1, 200, 500, 1_000, 201).unwrap(),
        );
        let now = Instant::now();

        assert_eq!(
            session.offer_files_wait_reason(now),
            OfferFilesWaitReason::CaughtUp,
        );

        session.offer_files_publish_requested = true;
        session.offer_files_refresh_catalog = false;
        session.offer_files_next_publish_at = Some(now + Duration::from_millis(500));
        assert_eq!(
            session.offer_files_wait_reason(now),
            OfferFilesWaitReason::Pacing,
        );

        session.offer_files_refresh_catalog = true;
        assert_eq!(
            session.offer_files_wait_reason(now),
            OfferFilesWaitReason::CandidateRefill,
        );

        session.offer_files_next_publish_at = Some(now);
        assert_eq!(
            session.offer_files_wait_reason(now),
            OfferFilesWaitReason::Due,
        );

        session.offer_files_next_publish_at = None;
        assert_eq!(
            session.offer_files_wait_reason(now),
            OfferFilesWaitReason::IdleUnbounded,
        );

        session.offer_files_pacing = OfferFilesPacingMode::AwaitingCapability;
        assert_eq!(
            session.offer_files_wait_reason(now),
            OfferFilesWaitReason::Connection,
        );
    }

    /// Read just the eD2k packet header (protocol + length + opcode) the session
    /// wrote to the wire.
    async fn read_wire_header(peer: &mut TcpStream) -> [u8; TCP_PACKET_HEADER_LEN] {
        let mut header = [0u8; TCP_PACKET_HEADER_LEN];
        peer.read_exact(&mut header).await.unwrap();
        header
    }

    /// RUST-PAR-019 R19-3: every server-bound opcode except OP_OFFERFILES is sent
    /// uncompressed (OP_EDONKEYPROT / 0xE3) even when the server advertised
    /// SRV_TCPFLG_COMPRESSION — eMule packs only OP_OFFERFILES toward the server
    /// (SharedFileList.cpp:2723-2725). The 512-zero payload is highly compressible,
    /// so a 0xE3 here proves the opcode gate rather than keep-if-smaller.
    #[tokio::test]
    async fn server_bound_non_offer_packets_stay_uncompressed_with_compression_flag() {
        use super::super::{OP_GETSOURCES, OP_SEARCHREQUEST};

        for opcode in [OP_SEARCHREQUEST, OP_GETSOURCES] {
            let (mut session, mut peer) = connected_test_session_with_peer().await;
            session.server_flags = Some(SERVER_TCP_FLAG_COMPRESSION);
            session.send_packet(opcode, &vec![0u8; 512]).await.unwrap();
            let header = read_wire_header(&mut peer).await;
            assert_eq!(
                header[0], OP_EDONKEYPROT,
                "opcode 0x{opcode:02X} must be sent as 0xE3, not packed",
            );
            assert_eq!(header[5], opcode);
        }
    }

    /// RUST-PAR-019 R19-3: OP_OFFERFILES is packed (0xD4) when the server supports
    /// compression and the packed form is strictly smaller (keep-if-smaller,
    /// Packets.cpp:259). A 512-zero payload compresses well below its raw size.
    #[tokio::test]
    async fn offer_files_is_packed_when_smaller_on_compression_server() {
        use super::super::OP_OFFERFILES;

        let (mut session, mut peer) = connected_test_session_with_peer().await;
        session.server_flags = Some(SERVER_TCP_FLAG_COMPRESSION);
        session
            .send_packet(OP_OFFERFILES, &vec![0u8; 512])
            .await
            .unwrap();
        let header = read_wire_header(&mut peer).await;
        assert_eq!(
            header[0], OP_PACKEDPROT,
            "compressible OP_OFFERFILES must pack"
        );
        assert_eq!(header[5], OP_OFFERFILES);
    }

    /// RUST-PAR-019 R19-3: the empty-share OP_OFFERFILES keepalive (a 4-byte
    /// zero-count payload) is NOT emitted as a larger packed packet — zlib expands
    /// it, so keep-if-smaller leaves it as OP_EDONKEYPROT (0xE3).
    #[tokio::test]
    async fn empty_offer_files_keepalive_is_not_packed() {
        use super::super::OP_OFFERFILES;

        let (mut session, mut peer) = connected_test_session_with_peer().await;
        session.server_flags = Some(SERVER_TCP_FLAG_COMPRESSION);
        session
            .send_packet(OP_OFFERFILES, &0u32.to_le_bytes())
            .await
            .unwrap();
        let header = read_wire_header(&mut peer).await;
        assert_eq!(
            header[0], OP_EDONKEYPROT,
            "0-file OP_OFFERFILES keepalive must stay uncompressed",
        );
        assert_eq!(header[5], OP_OFFERFILES);
    }
}
