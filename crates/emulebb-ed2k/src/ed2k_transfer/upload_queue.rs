use std::{
    collections::{HashMap, VecDeque},
    hash::{Hash, Hasher},
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use tokio_util::sync::CancellationToken;

use super::callback::SharedCallback;
use super::{upload::Ed2kUploadTcpAsk, upload_cooldown::UploadCooldownTracker};
use crate::ban_store::BanStore;

const DEFAULT_FILE_PRIORITY_SCORE: i128 = 7;
const VERY_LOW_FILE_PRIORITY_SCORE: i128 = 2;
const LOW_FILE_PRIORITY_SCORE: i128 = 6;
const HIGH_FILE_PRIORITY_SCORE: i128 = 9;
const RELEASE_FILE_PRIORITY_SCORE: i128 = 18;
const FRIEND_SLOT_SCORE_BONUS: i128 = 1_000_000_000;
const UPLOAD_SESSION_SERVED_RANGE_HISTORY: usize = 128;
pub(super) const DEFAULT_CREDIT_SCORE_PERMILLE: i128 = 1_000;

/// Sentinel all-time upload ratio (permille) used for an unknown requested file:
/// at/above the low-ratio threshold so the low-ratio score bonus is NOT applied,
/// mirroring eMule's `GetScoreBreakdown` early return for `pRequestedFile ==
/// NULL` (an unknown file never reaches the bonus).
pub(super) const LOW_RATIO_BONUS_DISABLED_RATIO_PERMILLE: i128 = 1_000;

/// eMule default soft queue size (`PreferenceValidationSeams::kDefaultQueueSize`),
/// the threshold the reask QUEUEFULL margin compares against.
pub(crate) const DEFAULT_SOFT_QUEUE_SIZE: u32 = 10_000;
/// eMule `MAX_PURGEQUEUETIME` (`Opcodes.h`) for stale waiting upload clients.
const DEFAULT_WAITING_TIMEOUT_SECS: u64 = 60 * 60;
/// Oracle default per-session transfer cap: 90% of the requested file
/// (`PreferenceValidationSeams::kDefaultSessionTransferPercent`, percent-of-file
/// session-transfer mode).
const DEFAULT_SESSION_TRANSFER_PERCENT: u32 = 90;
/// Oracle default per-session slot time cap: 7200 s
/// (`PreferenceValidationSeams::kDefaultSessionTimeLimitSeconds`).
const DEFAULT_SESSION_TIME_LIMIT_SECS: u64 = 7_200;

/// Minimum concurrent upload slots that always open immediately, regardless of
/// the slot-open pacing gate (oracle `MIN_UP_CLIENTS_ALLOWED`, Opcodes.h:107):
/// `ForceNewClient` returns true below this count before it reaches the 1/sec
/// gate (UploadQueue.cpp:969-970), so the base slots fill without pacing.
const MIN_UP_CLIENTS_ALLOWED: usize = 2;
/// Absolute number of active upload clients permitted by the stock protocol
/// policy (oracle `MAX_UP_CLIENTS_ALLOWED`, Opcodes.h:108).
const MAX_UP_CLIENTS_ALLOWED: usize = 128;
/// Minimum interval between opening successive upload slots while the aggregate
/// upload datarate is below the busy-pipe threshold (oracle `m_nLastStartUpload
/// + SEC2MS(1)` gate, UploadQueue.cpp:972): at most one new slot per second.
const UPLOAD_SLOT_OPEN_MIN_INTERVAL: Duration = Duration::from_secs(1);
/// Aggregate upload datarate (bytes/sec) at/above which the 1/sec slot-open
/// pacing gate is bypassed and new slots may burst open (oracle `datarate <
/// 102400` short-circuit, UploadQueue.cpp:972): once the pipe is already busy the
/// fork stops throttling slot opens.
const UPLOAD_SLOT_OPEN_BURST_DATARATE_BYTES_PER_SEC: u64 = 102_400;
/// Sustained-underfill window before a slow/idle active upload slot is RECYCLED
/// (oracle `HasSustainedBroadbandUnderfill` = `m_ullBroadbandUnderfillSince +
/// SEC2MS(2)`, UploadQueue.cpp:1047-1050): the slow/idle recycle path
/// (`ShouldTrackSlowUploadSlots`, UploadQueue.cpp:1114) fires at 2 s. This is a
/// FIXED constant matching the fork's `SEC2MS(2)`, distinct from the config-driven
/// 10 s elastic slot-OPEN window (`HasSustainedElasticBroadbandUnderfill`,
/// UploadQueue.cpp:1052-1055; the `elastic_underfill` config).
const SLOW_RECYCLE_UNDERFILL_WINDOW: Duration = Duration::from_secs(2);
/// Fresh slots are allowed to stabilize before accumulated slow-rate policy is
/// applied. Drained, unproductive no-request slots use their shorter dedicated
/// grace and do not need to consume the whole warm-up.
const SLOW_UPLOAD_WARMUP: Duration = Duration::from_secs(30);

/// Short-failed upload-slot churn thresholds (oracle
/// `ShouldCooldownShortFailedUploadSlot`, UploadQueueSeams.h:644-659 with
/// `kShortFailedUploadCooldownMaxAgeMs` = 30000 and
/// `kShortFailedUploadCooldownMaxPayloadBytes` = 1 MiB): an ACTIVE upload slot
/// removed by a disconnect that was aged <= 30 s AND had served <= 1 MB is the
/// "grabbed a slot then bailed" churn signal, and its IP is put on the churn
/// retry cooldown. The 90 s `kRemoteCancelledUploadCooldownMaxAgeMs` age variant
/// only extends the window for a distinct "remote client cancelled transfer"
/// removal; rust's connection-per-op teardown surfaces every disconnect through
/// the same path with no separate cancel signal, so we apply the base 30 s
/// short-failed criteria only (a stricter subset -- it never over-cools).
const SHORT_FAILED_UPLOAD_COOLDOWN_MAX_AGE: Duration = Duration::from_secs(30);
const SHORT_FAILED_UPLOAD_COOLDOWN_MAX_PAYLOAD_BYTES: u64 = 1024 * 1024;

/// Upload-slot and waiting-queue policy used by the inbound ED2K listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ed2kUploadQueueConfig {
    /// Baseline number of concurrently granted upload sessions.
    pub base_slots: usize,
    /// Apply verified peer credit at each scoring decision.
    pub credit_system_enabled: bool,
    /// Percent of additional elastic slots allowed above the baseline.
    pub elastic_percent: u32,
    /// Global upload payload budget. Zero disables rate-aware elasticity.
    pub upload_limit_bytes_per_sec: u64,
    /// Required spare upload budget before opening elastic slots.
    pub elastic_underfill_bytes_per_sec: u64,
    /// Sustained underfill window before elastic slots may open.
    pub elastic_underfill: Duration,
    /// Derived hard queue bound (`soft + max(soft, 800) / 4`). This is a
    /// structural safety bound, not a second operator-configured queue size.
    pub waiting_capacity: usize,
    /// Configured soft queue size (`thePrefs.GetQueueSize()`, eMule default
    /// 10000): the threshold the reask QUEUEFULL margin compares against
    /// (`GetWaitingUserCount() + 50 > GetQueueSize()`). Distinct from the
    /// structural `waiting_capacity`, which is derived from this value.
    pub soft_queue_size: u32,
    /// Maximum idle time for a queued waiter before it is discarded.
    pub waiting_timeout: Duration,
    /// Drained-slot no-request and accumulated zero-rate grace.
    pub granted_timeout: Duration,
    /// Accumulated slow-rate grace after the fixed warm-up.
    pub upload_timeout: Duration,
    /// Per-session transferred-bytes cap as a percent of the requested file's
    /// size (oracle session-transfer limit, percent-of-file mode,
    /// `ResolveSessionTransferLimitBytes`, UploadQueue.cpp:137-149). A capped
    /// session rotates back to the waiting queue (`CheckForTimeOver`,
    /// UploadQueue.cpp:2407-2438). 0 disables the byte cap.
    pub session_transfer_percent: u32,
    /// Per-session wall-clock slot time cap (oracle session time limit,
    /// `CheckForTimeOver`, UploadQueue.cpp:2440-2467). Zero disables the cap.
    pub session_time_limit: Duration,
}

impl Default for Ed2kUploadQueueConfig {
    fn default() -> Self {
        Self {
            base_slots: 12,
            credit_system_enabled: true,
            elastic_percent: 80,
            upload_limit_bytes_per_sec: 6_200 * 1024,
            elastic_underfill_bytes_per_sec: 32 * 1024,
            elastic_underfill: Duration::from_secs(10),
            waiting_capacity: 12_500,
            soft_queue_size: DEFAULT_SOFT_QUEUE_SIZE,
            waiting_timeout: Duration::from_secs(DEFAULT_WAITING_TIMEOUT_SECS),
            granted_timeout: Duration::from_secs(5),
            upload_timeout: Duration::from_secs(30),
            session_transfer_percent: DEFAULT_SESSION_TRANSFER_PERCENT,
            session_time_limit: Duration::from_secs(DEFAULT_SESSION_TIME_LIMIT_SECS),
        }
    }
}

/// Stable peer identity used to keep uploader queue decisions deterministic.
#[derive(Debug, Clone)]
pub(crate) struct Ed2kUploadPeerIdentity {
    /// Remote peer IP address.
    pub ip: IpAddr,
    /// Remote peer TCP port advertised in hello or observed on the socket.
    pub tcp_port: u16,
    /// Classic SX2 option bits from a HELLO that advertised a nonzero listen
    /// port. With this evidence, tcp_port is the listen port from that HELLO.
    pub classic_sx2_options: Option<u8>,
    /// Peer eD2k client UDP port (low 16 of `CT_EMULE_UDPPORTS`), when advertised:
    /// correlates inbound reask by `(ip, udp_port)` (eMule `GetWaitingClientByIP_UDP`).
    pub udp_port: Option<u16>,
    /// Peer eD2k UDP version (`OP_EMULEINFO` ET_UDPVER); gates reask-ack partstatus.
    pub udp_version: u8,
    /// HELLO connect options retained for callbacks after this peer disconnects.
    pub connect_options: u8,
    /// Obfuscate UDP reasks to this peer (its TCP session was obfuscated).
    pub should_crypt: bool,
    /// Remote peer user hash when known.
    pub user_hash: Option<[u8; 16]>,
    /// Remote peer client-id when known.
    pub client_id: Option<u32>,
    /// Server endpoint advertised by the peer in HELLO. This is route
    /// provenance, not stable client identity: a LowID waiter can be asked to
    /// connect back through our live server only while both clients share this
    /// exact endpoint. Excluded from identity eq/hash.
    pub server_endpoint: Option<SocketAddr>,
    /// A HELLO may corroborate a Kad route but cannot supply the Buddy ID.
    /// This mutable route evidence never participates in identity equality.
    pub buddy_endpoint: Option<SocketAddr>,
    /// Whether local policy has granted this peer the stock friend-slot fast path.
    pub friend_slot: bool,
    /// Whether the peer's secure-ident signature was RSA-verified (eMule
    /// `IS_IDENTIFIED`); only a verified peer's credit ratio benefits its score
    /// (`GetScoreRatio` neutral 1.0 otherwise). Excluded from identity eq/hash.
    pub ident_verified: bool,
    /// A conflict with the pinned key zeroes the score (`IS_IDBADGUY`).
    /// An admitted verification failure alone leaves the credit ratio neutral.
    /// Excluded from identity eq/hash.
    pub ident_bad_guy: bool,
    /// Whether the peer's advertised mod-version matches the known GPL-breaker
    /// blacklist (eMule `m_bGPLEvildoer`, `CheckForGPLEvilDoer`): its upload
    /// score is zeroed. Excluded from identity eq/hash.
    pub gpl_evildoer: bool,
    /// Whether the peer is on the local ban list (eMule `IsBanned()`): its upload
    /// score is zeroed. Excluded from identity eq/hash.
    pub banned: bool,
    /// Peer eMule compatibility version byte (eMule `m_byEmuleVersion`, from the
    /// OP_EMULEINFO leading byte; `0x99` for a CT_EMULE_VERSION-only mule hello,
    /// `0` for a non-mule client). Feeds the old-client score penalty. Excluded
    /// from identity eq/hash.
    pub emule_version: u8,
    /// Whether the peer negotiated eMule wire extensions via HELLO or INFO.
    /// Excluded from identity eq/hash.
    pub is_emule_client: bool,
    /// Stock software classification evidence used only for upload scoring.
    pub stock_software: crate::ed2k_tcp::client_software::StockUploadSoftware,
    /// Peer's Kad UDP port (eMule `GetKadPort()`, high 16 of CT_EMULE_UDPPORTS);
    /// `0` when not Kad-reachable. A Kad-reachable peer is exempt from the
    /// firewalled-LowID callback admission guard. Excluded from identity eq/hash.
    pub kad_port: u16,
    /// Whether the peer advertised MISCOPTIONS2 bit 12 (eMule
    /// `SupportsDirectUDPCallback()`): a firewalled peer whose UDP is open+verified,
    /// reachable via `OP_DIRECTCALLBACKREQ`. Lets the upload-promote driver hand a
    /// slot to a LowID waiter by asking it to TCP-connect back (master
    /// `TryToConnect` CCS_DIRECTCALLBACK, BaseClient.cpp:1478). Excluded from
    /// identity eq/hash.
    pub supports_direct_udp_callback: bool,
    /// Our-side firewalled-LowID callback admission context, set per-connection by
    /// the listener from the live server/Kad firewall state (master
    /// `AddClientToQueue` opening guard). Transient; excluded from identity
    /// eq/hash. Defaults to a non-firewalled state, so the guard never fires until
    /// the listener supplies real state.
    pub firewall_context: Ed2kUploadFirewallContext,
    /// Peer software string from the HELLO CT_EMULE_VERSION tag (e.g.
    /// `eMule v0.60.0`); display-only, excluded from identity eq/hash.
    pub client_software: Option<String>,
}

impl PartialEq for Ed2kUploadPeerIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.ip == other.ip
            && self.tcp_port == other.tcp_port
            && self.user_hash == other.user_hash
            && self.client_id == other.client_id
    }
}

impl Eq for Ed2kUploadPeerIdentity {}

impl Hash for Ed2kUploadPeerIdentity {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.ip.hash(state);
        self.tcp_port.hash(state);
        self.user_hash.hash(state);
        self.client_id.hash(state);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Ed2kUploadSessionKey {
    peer: Ed2kUploadPeerIdentity,
    file_hash: String,
}

/// Opaque handle bound to one live uploader transport session.
#[derive(Debug, Default)]
struct Ed2kUploadLeaseActivity {
    accepted_payload: AtomicBool,
    in_flight_work: AtomicUsize,
    wire_progress_bytes: AtomicU64,
}

#[derive(Debug, Clone)]
pub(crate) struct Ed2kUploadSessionHandle {
    key: Ed2kUploadSessionKey,
    connection_id: u64,
    cancel: CancellationToken,
    activity: Arc<Ed2kUploadLeaseActivity>,
}

impl PartialEq for Ed2kUploadSessionHandle {
    fn eq(&self, other: &Self) -> bool {
        self.key == other.key && self.connection_id == other.connection_id
    }
}

impl Eq for Ed2kUploadSessionHandle {}

impl Ed2kUploadSessionHandle {
    pub(super) fn new(peer: Ed2kUploadPeerIdentity, file_hash: String, connection_id: u64) -> Self {
        Self {
            key: Ed2kUploadSessionKey { peer, file_hash },
            connection_id,
            cancel: CancellationToken::new(),
            activity: Arc::new(Ed2kUploadLeaseActivity::default()),
        }
    }

    fn from_session(
        key: Ed2kUploadSessionKey,
        connection_id: u64,
        cancel: CancellationToken,
        activity: Arc<Ed2kUploadLeaseActivity>,
    ) -> Self {
        Self {
            key,
            connection_id,
            cancel,
            activity,
        }
    }

    pub(super) const fn key(&self) -> &Ed2kUploadSessionKey {
        &self.key
    }

    pub(crate) const fn connection_id(&self) -> u64 {
        self.connection_id
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub(crate) async fn cancelled(&self) {
        self.cancel.cancelled().await;
    }

    pub(crate) fn note_wire_progress(&self, byte_count: u64) {
        self.activity
            .wire_progress_bytes
            .fetch_add(byte_count, Ordering::Release);
    }

    /// Hex file-hash this session's slot/waiter is keyed on. Used at session
    /// release to drain any parked shared-catalog demand-upload bytes for the
    /// served file (RUST-PAR-025 Note-1).
    pub(super) fn file_hash_hex(&self) -> &str {
        &self.key.file_hash
    }
}

/// RAII marker for one accepted upload request whose disk/network pipeline may
/// still be active. Queue maintenance treats the owning slot as non-recyclable
/// until this guard is dropped on every success and error path.
#[derive(Debug)]
pub(crate) struct Ed2kUploadWorkGuard {
    activity: Arc<Ed2kUploadLeaseActivity>,
    cancel: CancellationToken,
}

impl Ed2kUploadWorkGuard {
    /// Count the first admitted payload request in this upload stint once,
    /// across cloned handles and repeated request packets.
    pub(crate) fn claim_payload_acceptance(&self) -> bool {
        !self.is_cancelled() && !self.activity.accepted_payload.swap(true, Ordering::Relaxed)
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// A retired slot may race an immediately ready read, permit or socket.
    /// Poll cancellation first, including when resuming a partial frame.
    pub(crate) async fn while_active<F: Future>(&self, work: F) -> Option<F::Output> {
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => None,
            value = work => Some(value),
        }
    }

    pub(crate) fn note_wire_progress(&self, byte_count: u64) {
        self.activity
            .wire_progress_bytes
            .fetch_add(byte_count, Ordering::Release);
    }
}

impl Drop for Ed2kUploadWorkGuard {
    fn drop(&mut self) {
        let previous = self.activity.in_flight_work.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0, "upload work guard underflow");
    }
}

/// Callback route armed for a disconnected LowID waiter. The route is recorded
/// before wire dispatch so a connect-back can atomically claim the entitlement
/// even when it wins the race with the sender acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ed2kUploadCallbackRoute {
    DirectUdp {
        endpoint: SocketAddr,
    },
    KadBuddy {
        endpoint: SocketAddr,
        user_hash: [u8; 16],
    },
    Server {
        endpoint: SocketAddr,
        session_generation: u64,
        client_id: u32,
    },
}

/// A HighID waiter that already owns an active upload slot while Rust dials its
/// advertised endpoint.
#[derive(Debug, Clone)]
pub(crate) struct Ed2kUploadGrantedPromotion {
    pub(crate) peer: Ed2kUploadPeerIdentity,
    pub(crate) file_hash: String,
    pub(crate) handle: Ed2kUploadSessionHandle,
    pub(crate) expires_at: Instant,
}

/// A LowID callback entitlement. It deliberately has no upload-session handle:
/// the peer remains a waiting client and consumes no active slot until a
/// matching inbound HELLO atomically claims this exact generation.
#[derive(Debug)]
pub(crate) struct Ed2kUploadCallbackPermit {
    key: Ed2kUploadSessionKey,
    pub(crate) peer: Ed2kUploadPeerIdentity,
    pub(crate) file_hash: String,
    pub(crate) generation: u64,
    pub(crate) expires_at: Instant,
    cancel: CancellationToken,
}

impl Ed2kUploadCallbackPermit {
    pub(crate) fn cancellation_token(&self) -> CancellationToken {
        self.cancel.clone()
    }
}

/// One disconnected waiter selected for connection establishment. The enum
/// keeps real slot ownership (HighID direct dial) disjoint from a revocable
/// LowID callback entitlement.
#[derive(Debug)]
pub(crate) enum Ed2kUploadPendingPromotion {
    DirectDial(Ed2kUploadGrantedPromotion),
    Callback(Ed2kUploadCallbackPermit),
}

#[derive(Debug)]
pub(crate) enum Ed2kUploadCallbackClaim {
    Granted(Box<Ed2kUploadGrantedPromotion>),
    /// The HELLO matched a missed turn, but the slot or IP limit is full.
    MatchedButFull,
    NotMatched,
}

/// Queue-visible state of one inbound upload session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ed2kUploadSessionStatus {
    /// The peer is queued and should see a rank.
    Waiting { rank: u16 },
    /// The peer currently owns an upload slot.
    Granted,
    /// The session expired, was cancelled, or was replaced by a reconnect.
    Stale,
    /// Admission was refused (queue full at the hard limit, a low-score
    /// candidate past the soft limit, or too many waiters from the same IP),
    /// mirroring the master `CUploadQueue::AddClientToQueue` early returns. The
    /// listener treats this like `Stale` and closes the session.
    Rejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ed2kUploadRangeAdmission {
    Accepted,
    DuplicateQueued,
    DuplicateDone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ed2kUploadSessionPhase {
    Waiting,
    Granted,
    Uploading,
}

/// Queue-visible upload session phase for management surfaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ed2kUploadSessionPhaseSnapshot {
    Waiting,
    Granted,
    Uploading,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ed2kUploadServedRange {
    start: u64,
    end: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ed2kUploadQueuedRange {
    start: u64,
    end: u64,
    request_generation: u64,
}

/// Read-only snapshot of one inbound upload queue session.
#[derive(Debug, Clone, Copy)]
pub struct Ed2kUploadClientIdentity {
    pub ip: IpAddr,
    pub tcp_port: u16,
    pub user_hash: Option<[u8; 16]>,
    pub phase: Ed2kUploadSessionPhaseSnapshot,
}

/// Selected management facts, independent of control identity lookups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed2kUploadQueueSnapshotEntry {
    /// Ephemeral management identity retained for this queue entry's lifetime.
    pub id: uuid::Uuid,
    pub ip: IpAddr,
    pub tcp_port: u16,
    /// Reask correlation/framing mirrored from the peer identity (see that struct).
    pub udp_port: Option<u16>,
    pub udp_version: u8,
    pub should_crypt: bool,
    pub user_hash: Option<[u8; 16]>,
    pub client_id: Option<u32>,
    pub friend_slot: bool,
    pub file_hash: String,
    /// Whether a live connection currently owns this entry: a disconnected
    /// waiter is kept on the queue (BaseClient.cpp:1229) with `connected: false`
    /// until it re-asks or is dialed for a slot grant.
    pub connected: bool,
    pub phase: Ed2kUploadSessionPhaseSnapshot,
    pub queue_rank: Option<u16>,
    /// Full management rank; the wire protocol's rank remains limited to u16.
    pub management_rank: Option<usize>,
    pub wait_time_ms: u64,
    /// Waiting ends when the first accepted payload starts its upload stint.
    pub wait_duration_seconds: u64,
    pub upload_duration_seconds: Option<u64>,
    pub uploaded_bytes: u64,
    pub upload_speed_bytes_per_sec: u64,
    /// Computed upload-queue score for this peer.
    pub score: i128,
    /// File-priority component of the score.
    pub file_priority_score: i128,
    /// Credit-ratio component, in permille (1000 == neutral 1.0x).
    pub credit_score_permille: i128,
    pub low_ratio_applied: bool,
    pub low_ratio_bonus: u32,
    pub low_id_penalty_applied: bool,
    pub low_id_divisor: u32,
    pub old_client_penalty_applied: bool,
    /// Peer software string (HELLO CT_EMULE_VERSION), display-only.
    pub client_software: Option<String>,
    /// Last requester part bitmap received through direct/client-UDP reask
    /// state. Retained on a disconnected waiter like the stock upload client.
    pub requester_part_status: Option<Vec<bool>>,
    /// Last requester complete-source count, when its UDP version carried one.
    pub requester_complete_source_count: Option<u16>,
}

/// Waiting uploader selected for a client-UDP reask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Ed2kWaitingReaskClient {
    key: Ed2kUploadSessionKey,
    pub(super) file_hash: String,
    pub(super) queue_rank: u16,
    pub(super) udp_version: u8,
    pub(super) should_crypt: bool,
    pub(super) user_hash: Option<[u8; 16]>,
}

/// Typed result of stock `GetWaitingClientByIP_UDP(..., true)` matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Ed2kWaitingReaskLookup {
    /// A single waiting client matched both source IP and advertised UDP port.
    Exact(Ed2kWaitingReaskClient),
    /// No port matched, but exactly one waiting client has the source IP.
    UniqueIpFallback(Ed2kWaitingReaskClient),
    /// Multiple waiting clients share the source IP and no exact port identifies one.
    Ambiguous,
    /// No waiting client has the source IP.
    Missing,
}

impl Ed2kWaitingReaskLookup {
    pub(super) fn client(&self) -> Option<&Ed2kWaitingReaskClient> {
        match self {
            Self::Exact(client) | Self::UniqueIpFallback(client) => Some(client),
            Self::Ambiguous | Self::Missing => None,
        }
    }
}

#[derive(Debug)]
struct Ed2kUploadSessionEntry {
    // Retain the live client after the waiting socket closes. Dormant
    // wait-time checkpoints do not create sessions or reserve an endpoint.
    known_client: super::Ed2kPeerEndpointGuard,
    public_id: uuid::Uuid,
    phase: Ed2kUploadSessionPhase,
    connection_id: u64,
    /// Whether a live connection currently owns this session. A waiter whose
    /// connection dropped keeps its queue entry (master `Disconnected` keeps
    /// US_ONUPLOADQUEUE clients, BaseClient.cpp:1229) but is `connected = false`
    /// until it re-asks or the promote-connect driver dials it for a slot grant.
    connected: bool,
    /// LowID callback entitlement. It stays on the waiting queue and is
    /// therefore excluded from active-slot accounting until a matching HELLO
    /// atomically claims it.
    callback_promotion: Option<Ed2kUploadCallbackPromotion>,
    /// Prevent repeated callback traffic after a proven failure or timeout.
    /// A fresh live reask clears this marker.
    callback_promotion_suppressed: bool,
    promotion_deadline: Option<Instant>,
    cancel: CancellationToken,
    activity: Arc<Ed2kUploadLeaseActivity>,
    queued_at: Instant,
    wait_before_grant: Duration,
    /// The current file/identity can have a shorter wait than the live queue
    /// entry, which retains its local age when a peer changes files.
    file_wait_started_at: Instant,
    waiting_evidence: Option<WaitingCheckpointEvidence>,
    last_activity: Instant,
    last_request_at: Option<Instant>,
    observed_wire_progress_bytes: u64,
    /// Hysteresis-backed weak-slot accounting. Slow and zero-rate time grows
    /// only while the queue is full and materially underfilled, and decays by
    /// the same elapsed amount once throughput recovers.
    accumulated_slow_upload: Duration,
    accumulated_zero_upload: Duration,
    last_slow_upload_sample_at: Option<Instant>,
    waiting_sequence: u64,
    file_priority_score: i128,
    credit_score_permille: i128,
    /// Per-session upload-score modifiers (LowID, bad-guy/banned/GPL zeroing,
    /// old-client penalty, low-ratio bonus), captured at admission.
    score_modifiers: UploadScoreModifiers,
    /// Size of the requested file, feeding the per-session transfer cap
    /// (oracle `ResolveSessionTransferLimitBytes` reads
    /// `CKnownFile::GetFileSize`, UploadQueue.cpp:137-149). 0 = unknown file,
    /// which disables the byte cap like the oracle's NULL-file early return.
    file_size: u64,
    uploaded_bytes: u64,
    upload_started_at: Option<Instant>,
    /// Pending requests span this and the preceding OP_REQUESTPARTS packet.
    /// Once a range is fully sent, the served history owns it, even if the
    /// next request arrives before that generation expires.
    queued_ranges: Vec<Ed2kUploadQueuedRange>,
    request_generation: u64,
    served_ranges: VecDeque<Ed2kUploadServedRange>,
    /// Per-slot sliding-window upload datarate meter (RUST-PAR-024 GAP-1): the
    /// 10 s per-client window (oracle `m_AverageUDR_hist`,
    /// UploadClient.cpp:860-878). Reset on recycle so a re-promoted slot starts a
    /// fresh window.
    rate_meter: WindowedRateMeter,
    requester_part_status: Option<Vec<bool>>,
    requester_complete_source_count: Option<u16>,
    // Only peer-supplied availability refreshes the estimate. Slot traffic
    // and reattaching a cached filename request must not keep it alive.
    requester_observation: Option<(Instant, super::ShareMembershipRevision)>,
}

impl Ed2kUploadSessionEntry {
    fn clear_requester(&mut self) {
        self.requester_part_status = None;
        self.requester_complete_source_count = None;
        self.requester_observation = None;
    }

    fn has_current_requester(&self, now: Instant, waiting_timeout: Duration) -> bool {
        !self.cancel.is_cancelled()
            && match self.phase {
                Ed2kUploadSessionPhase::Waiting => {
                    now.saturating_duration_since(self.last_activity) <= waiting_timeout
                }
                Ed2kUploadSessionPhase::Granted | Ed2kUploadSessionPhase::Uploading => {
                    self.connected
                }
            }
    }

    fn start_granted_stint(&mut self, now: Instant) {
        self.wait_before_grant = self.waiting_age_at(now);
        self.phase = Ed2kUploadSessionPhase::Granted;
        self.queued_at = now;
        self.reset_wait_evidence(now);
    }
}

#[derive(Debug, Clone)]
struct Ed2kUploadCallbackPromotion {
    generation: u64,
    deadline: Option<Instant>,
    cancel: CancellationToken,
    route: Option<Ed2kUploadCallbackRoute>,
    shared: Option<SharedCallback>,
}

impl Ed2kUploadCallbackPromotion {
    fn rejected(&self) -> bool {
        self.shared.as_ref().is_some_and(SharedCallback::rejected)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ed2kUploadRecycleDiagnostics {
    reason: &'static str,
    slot_age_ms: u64,
    idle_ms: u64,
    uploaded_bytes: u64,
    slot_rate_bytes_per_sec: u64,
}

/// Rate-aware upload slot capacity state for diagnostics and policy tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed2kUploadQueueCapacitySnapshot {
    pub base_slots: usize,
    pub elastic_slots: usize,
    pub active_slots: usize,
    pub active_sessions: usize,
    pub waiting_sessions: usize,
    pub active_granted_sessions: usize,
    pub active_uploading_sessions: usize,
    pub active_never_uploaded_sessions: usize,
    pub active_productive_sessions: usize,
    pub upload_rate_bytes_per_sec: u64,
    pub upload_limit_bytes_per_sec: u64,
    pub elastic_underfill_bytes_per_sec: u64,
    pub elastic_underfill: bool,
    pub underfill_since_ms: Option<u64>,
}

/// Global upload-rate reservation result for listener payload writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed2kUploadThrottleReservation {
    pub delay: Duration,
}

/// Our-side network state for the firewalled-LowID callback admission guard
/// (master `AddClientToQueue` opening check). Plumbed from the listener: whether
/// we are connected to any network, whether we are TCP-firewalled (LowID), and
/// whether the candidate peer is on the same server we are connected to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Ed2kUploadFirewallContext {
    pub we_are_connected: bool,
    pub we_are_firewalled: bool,
    pub peer_on_same_server: bool,
}

#[derive(Debug)]
pub(super) struct Ed2kUploadQueueState {
    pub(super) peer_connections: super::Ed2kPeerConnectionRegistry,
    config: Ed2kUploadQueueConfig,
    shared_catalog: Option<std::sync::Weak<tokio::sync::RwLock<super::IndexedSharedCatalog>>>,
    /// None after the owning listener stops. Snapshots and policy edits
    /// must not issue promotions while a replacement is pending.
    listener: Option<CancellationToken>,
    sessions: HashMap<Ed2kUploadSessionKey, Ed2kUploadSessionEntry>,
    waiting_order: Vec<Ed2kUploadSessionKey>,
    wait_checkpoints: UploadWaitCheckpointState,
    /// Slots granted to waiters with no live connection, awaiting the
    /// promote-connect driver's outbound connect + OP_ACCEPTUPLOADREQ (master
    /// AddUpNextClient connect-out, UploadQueue.cpp:327-361).
    pending_promotions: Vec<Ed2kUploadSessionKey>,
    next_waiting_sequence: u64,
    next_promotion_generation: u64,
    // The spare bandwidth clock also serves cooldown probes, productive
    // retention and the separate two-second slow-slot recycling rule.
    underfill_since: Option<Instant>,
    // Only the overlap of spare bandwidth and full base occupancy qualifies.
    elastic_since: Option<Instant>,
    /// Wall-clock instant of the most recent slot open (grant or promotion): the
    /// analog of the oracle `m_nLastStartUpload` stamped on every AddUpNextClient
    /// (UploadQueue.cpp:370). Drives the 1/sec slot-open pacing gate.
    last_slot_open: Option<Instant>,
    throttle_next_send_at: Option<Instant>,
    /// Peer upload retry cooldown + no-request repeat-offender strike
    /// tracker (RUST-PAR-020 U-GAP3). Gates slot promotion and drives the
    /// repeat-offender ban.
    cooldown: UploadCooldownTracker,
    /// Shared client ban list the no-request repeat-offender ban is wired to
    /// (`client->Ban(...)` -> `CClientList::AddBannedClient`, UploadQueue.cpp:1640).
    /// `None` in the queue-state unit tests that do not exercise banning.
    ban_store: Option<Arc<BanStore>>,
    /// Aggregate sliding-window upload datarate meter (RUST-PAR-024 GAP-1): the
    /// 30 s whole-queue window (oracle `average_ur_hist` + `datarate`,
    /// UploadQueue.cpp:923-931/2761-2764). Fed on every payload note across all
    /// slots; read by the slot-open pace gate and the elastic-underfill gate.
    aggregate_rate_meter: WindowedRateMeter,
}

impl Ed2kUploadQueueState {
    pub(super) fn new(config: Ed2kUploadQueueConfig) -> Self {
        Self {
            peer_connections: super::Ed2kPeerConnectionRegistry::default(),
            config,
            shared_catalog: None,
            listener: Some(CancellationToken::new()),
            sessions: HashMap::new(),
            waiting_order: Vec::new(),
            wait_checkpoints: UploadWaitCheckpointState::default(),
            pending_promotions: Vec::new(),
            next_waiting_sequence: 1,
            next_promotion_generation: 1,
            underfill_since: None,
            elastic_since: None,
            last_slot_open: None,
            throttle_next_send_at: None,
            cooldown: UploadCooldownTracker::new(),
            ban_store: None,
            aggregate_rate_meter: WindowedRateMeter::new(AGGREGATE_RATE_WINDOW),
        }
    }

    // The listener and every child use the same cancellation tree. Even
    // when cleanup order is reversed, the queue sees local retirement
    // before interpreting a slot release as a peer failure. The next
    // listener starts only after the previous owner has drained.
    pub(super) fn attach_listener(&mut self, cancel: CancellationToken) {
        self.detach_cancelled_listener();
        self.listener = Some(cancel);
    }

    /// Revoke wire ownership at most once per cancelled listener. A local
    /// shutdown is neither a missed request nor a reason to advance rank.
    pub(super) fn detach_cancelled_listener(&mut self) -> bool {
        let Some(listener) = &self.listener else {
            return true;
        };
        if !listener.is_cancelled() {
            return false;
        }
        self.listener = None;
        self.elastic_since = None;
        self.pending_promotions.clear();
        self.sessions.retain(|_, session| {
            if let Some(promotion) = session.callback_promotion.as_mut() {
                promotion.cancel.cancel();
                if promotion.route.take().is_some() || session.callback_promotion_suppressed {
                    // Keep the earned missed turn for an ordinary reask,
                    // never permission to claim the previous route's HELLO.
                    promotion.deadline = None;
                    session.callback_promotion_suppressed = true;
                } else {
                    // The old listener never dispatched this callback.
                    session.callback_promotion = None;
                }
            }
            if session.phase != Ed2kUploadSessionPhase::Waiting {
                session.cancel.cancel();
                return false;
            }
            session.connected = false;
            session.promotion_deadline = None;
            true
        });
        // Active entries have already left waiting_order. Keep each
        // waiter's identity, clock, known routes and stable tie-breaker.
        true
    }

    pub(super) fn set_shared_catalog(&mut self, catalog: &super::Ed2kSharedCatalog) {
        self.shared_catalog = Some(Arc::downgrade(catalog));
    }

    /// Attach the shared ban store so a no-request repeat offender that crosses
    /// the strike threshold is added to the client ban list.
    pub(super) fn set_ban_store(&mut self, ban_store: Arc<BanStore>) {
        self.ban_store = Some(ban_store);
    }

    fn peer_is_banned(&self, peer: &Ed2kUploadPeerIdentity, now: Instant) -> bool {
        peer.banned
            || self.ban_store.as_ref().is_some_and(|store| {
                let ip = if let IpAddr::V4(ip) = peer.ip {
                    Some(ip)
                } else {
                    None
                };
                store.is_banned_at(ip, peer.user_hash.as_ref(), now)
            })
    }

    pub(super) fn configure(&mut self, config: Ed2kUploadQueueConfig) {
        if self.config.base_slots != config.base_slots
            || self.config.elastic_percent != config.elastic_percent
            || self.config.elastic_underfill != config.elastic_underfill
            || self.config.upload_limit_bytes_per_sec != config.upload_limit_bytes_per_sec
            || self.config.elastic_underfill_bytes_per_sec != config.elastic_underfill_bytes_per_sec
        {
            self.elastic_since = None;
        }
        self.config = config;
        self.throttle_next_send_at = None;
        let now = Instant::now();
        self.reap_expired_sessions(now);
        self.trim_waiting_queue(now);
        self.promote_waiters(now);
    }

    pub(super) const fn config(&self) -> Ed2kUploadQueueConfig {
        self.config
    }

    // Like the management pages, status projects visible sessions without
    // driving expiry, promotion, ranking or either scheduler clock.
    pub(super) fn capacity_snapshot(&self, now: Instant) -> Ed2kUploadQueueCapacitySnapshot {
        let mut waiting = 0;
        let mut granted = 0;
        let mut uploading = 0;
        let mut productive = 0;
        let listening = self
            .listener
            .as_ref()
            .is_some_and(|token| !token.is_cancelled());
        for session in self.sessions.values() {
            if session.phase == Ed2kUploadSessionPhase::Waiting {
                if now.saturating_duration_since(session.last_activity)
                    <= self.config.waiting_timeout
                {
                    waiting += 1;
                }
                continue;
            }
            if !listening
                || session
                    .promotion_deadline
                    .is_some_and(|deadline| deadline <= now)
            {
                continue;
            }
            if session.phase == Ed2kUploadSessionPhase::Granted {
                granted += 1;
            } else {
                uploading += 1;
            }
            productive += usize::from(session.uploaded_bytes != 0);
        }
        let active = granted + uploading;
        let rate = self.upload_rate_bytes_per_sec(now);
        let base = self.base_slot_limit();
        let eligible = active >= base
            && self.config.upload_limit_bytes_per_sec != 0
            && self.has_spare_bandwidth(rate);
        let snapshot = Ed2kUploadQueueCapacitySnapshot {
            base_slots: base,
            elastic_slots: self.elastic_slot_allowance(),
            active_slots: if eligible {
                self.effective_active_slot_limit(now)
            } else {
                base
            },
            active_sessions: active,
            waiting_sessions: waiting,
            active_granted_sessions: granted,
            active_uploading_sessions: uploading,
            active_never_uploaded_sessions: active - productive,
            active_productive_sessions: productive,
            upload_rate_bytes_per_sec: rate,
            upload_limit_bytes_per_sec: self.config.upload_limit_bytes_per_sec,
            elastic_underfill_bytes_per_sec: self.config.elastic_underfill_bytes_per_sec,
            elastic_underfill: eligible && self.elastic_underfill_ready(now),
            underfill_since_ms: self.elastic_since.filter(|_| eligible).map(|since| {
                now.saturating_duration_since(since)
                    .as_millis()
                    .try_into()
                    .unwrap_or(u64::MAX)
            }),
        };
        super::diag_sched::capacity_snapshot(
            snapshot.base_slots,
            snapshot.elastic_slots,
            snapshot.active_slots,
            snapshot.active_sessions,
            snapshot.waiting_sessions,
            snapshot.active_granted_sessions,
            snapshot.active_uploading_sessions,
            snapshot.active_never_uploaded_sessions,
            snapshot.active_productive_sessions,
            snapshot.upload_rate_bytes_per_sec,
            snapshot.upload_limit_bytes_per_sec,
            snapshot.elastic_underfill_bytes_per_sec,
            snapshot.elastic_underfill,
            snapshot.underfill_since_ms,
        );
        snapshot
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "flat protocol or runtime boundary"
    )] // flat per-admission inputs, mirroring the oracle call
    pub(super) fn begin_session(
        &mut self,
        key: Ed2kUploadSessionKey,
        connection_id: u64,
        now: Instant,
        file_priority_score: i128,
        credit_score_permille: i128,
        all_time_upload_ratio_permille: i128,
        file_size: u64,
    ) -> Ed2kUploadSessionStatus {
        self.begin_session_with_live_connections(
            key,
            connection_id,
            now,
            file_priority_score,
            credit_score_permille,
            all_time_upload_ratio_permille,
            file_size,
            0,
            None,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "flat protocol or runtime boundary"
    )]
    pub(super) fn begin_session_with_live_connections(
        &mut self,
        key: Ed2kUploadSessionKey,
        connection_id: u64,
        now: Instant,
        file_priority_score: i128,
        credit_score_permille: i128,
        all_time_upload_ratio_permille: i128,
        file_size: u64,
        live_same_ip_connections: usize,
        tcp_ask: Option<Ed2kUploadTcpAsk>,
    ) -> Ed2kUploadSessionStatus {
        if self.detach_cancelled_listener() {
            return Ed2kUploadSessionStatus::Rejected;
        }
        self.reap_expired_sessions(now);
        // Banned-peer admission gate (master `AddClientToQueue`, UploadQueue.cpp:1854
        // `if (client->IsBanned()) return;`): a banned client is refused BEFORE any
        // queue entry is created or ranking reply is emitted -- the master returns
        // silently ahead of the duplicate/re-ask loop. Rejected keeps the listener
        // silent and retains no session. This is the earlier admission gate; the
        // round-17 banned-recycle path (d83c02b) separately suppresses
        // OP_OUTOFPARTREQS for a banned peer already holding a slot.
        if self.peer_is_banned(&key.peer, now) {
            return Ed2kUploadSessionStatus::Rejected;
        }
        let low_id = key.peer.client_id.is_some_and(is_low_id_client_id);
        let score_modifiers =
            UploadScoreModifiers::from_peer(&key.peer, low_id, all_time_upload_ratio_permille);
        let expected_wait = tcp_ask.as_ref().and_then(|ask| ask.expected_wait);
        if let Some(existing_key) = self.session_key_for_peer(&key.peer) {
            let existing = self
                .sessions
                .get(&existing_key)
                .expect("existing peer queue key missing from session map");
            let attaching_disconnected_session = !existing.connected
                && match existing.phase {
                    Ed2kUploadSessionPhase::Waiting => {
                        existing.callback_promotion.is_some()
                            || self.accepts_verified_reask(
                                existing,
                                &existing_key,
                                &key,
                                tcp_ask.as_ref(),
                                now,
                            )
                    }
                    Ed2kUploadSessionPhase::Granted => {
                        existing_key.peer.ip == key.peer.ip
                            && existing_key.peer.tcp_port == key.peer.tcp_port
                    }
                    Ed2kUploadSessionPhase::Uploading => false,
                };
            if let Some(id) = expected_wait
                && (existing.public_id != id
                    || existing.phase != Ed2kUploadSessionPhase::Waiting
                    || existing.callback_promotion.is_some()
                    || !attaching_disconnected_session)
            {
                return Ed2kUploadSessionStatus::Rejected;
            }
            if existing.connection_id != connection_id && !attaching_disconnected_session {
                // A matching hash or fallback endpoint on another TCP connection
                // is an identity collision, not a reconnect permission. Match the
                // maintained MFC trust matrix: a verified incumbent wins; a
                // verified newcomer may replace an unverified incumbent but starts
                // from a fresh admission; two unverified claimants invalidate one
                // another so neither inherits queue time or an active grant.
                if existing_key.peer.ident_verified {
                    return Ed2kUploadSessionStatus::Rejected;
                }
                self.retire_session_key(&existing_key);
                if !key.peer.ident_verified {
                    self.promote_waiters(now);
                    return Ed2kUploadSessionStatus::Rejected;
                }
            } else {
                // A detached waiter can reattach from a new IP via an ordinary
                // file reask, even when its callback HELLO was denied a slot.
                if attaching_disconnected_session
                    && self.reject_per_ip_session_admission(
                        key.peer.ip,
                        live_same_ip_connections,
                        Some(&existing_key),
                    )
                {
                    return Ed2kUploadSessionStatus::Rejected;
                }
                let Some(mut session) = self.sessions.remove(&existing_key) else {
                    unreachable!("existing peer queue key missing from session map");
                };
                let consume_callback_entitlement = session.callback_promotion.is_some()
                    && self.active_session_count()
                        < self.effective_active_slot_limit(now).saturating_add(1);
                if session.phase == Ed2kUploadSessionPhase::Waiting && !consume_callback_entitlement
                {
                    self.replace_waiting_key(&existing_key, &key);
                } else if session.phase == Ed2kUploadSessionPhase::Waiting {
                    self.waiting_order.retain(|queued| queued != &existing_key);
                }
                if existing_key.file_hash != key.file_hash
                    || existing_key.peer.user_hash != key.peer.user_hash
                    || (existing_key.peer.ident_verified && !key.peer.ident_verified)
                {
                    session.reset_wait_evidence(wait_origin(now, tcp_ask.as_ref()));
                    session.clear_requester();
                }
                if existing_key.file_hash != key.file_hash {
                    session
                        .activity
                        .accepted_payload
                        .store(false, Ordering::Relaxed);
                    session.queued_ranges.clear();
                    session.request_generation = 0;
                    session.served_ranges.clear();
                }
                session.connection_id = connection_id;
                // Re-ask on a persisted entry: rebind the live connection and refresh
                // the last-request time, but keep `queued_at` (wait-start) so the
                // accumulated waiting score survives a reconnect (master re-ask on the
                // same queue entry, UploadQueue.cpp:1865-1869).
                session.connected = true;
                if let Some(promotion) = session.callback_promotion.as_mut() {
                    promotion.cancel.cancel();
                    if consume_callback_entitlement {
                        session.callback_promotion = None;
                        session.callback_promotion_suppressed = false;
                        session.start_granted_stint(now);
                        session.last_request_at = None;
                        session.accumulated_slow_upload = Duration::ZERO;
                        session.accumulated_zero_upload = Duration::ZERO;
                        session.last_slow_upload_sample_at = Some(now);
                    } else {
                        promotion.deadline = None;
                        promotion.route = None;
                        session.callback_promotion_suppressed = true;
                    }
                } else {
                    session.callback_promotion_suppressed = false;
                }
                session.promotion_deadline = None;
                session.last_activity = now;
                session.file_priority_score = file_priority_score;
                session.credit_score_permille = credit_score_permille;
                session.score_modifiers = score_modifiers;
                session.file_size = file_size;
                self.refresh_client_endpoint(&mut session, &key);
                self.sessions.insert(key.clone(), session);
                if consume_callback_entitlement {
                    self.note_slot_open(now);
                }
                self.observe_authenticated_tcp_ask(&key, tcp_ask, now);
                return self.status_for_key(&key, now);
            }
        }
        // A delayed verdict cannot become fresh admission after expiry or replacement.
        if expected_wait.is_some() {
            return Ed2kUploadSessionStatus::Rejected;
        }

        // The oracle's per-IP guard is a client-list guard, not a waiting-list
        // guard. Count all live ED2K transports from this IP plus queued clients
        // whose socket is currently detached. This also applies to an inline
        // grant, so a free slot cannot bypass the abuse limit.
        if self.reject_per_ip_session_admission(key.peer.ip, live_same_ip_connections, None) {
            return Ed2kUploadSessionStatus::Rejected;
        }

        self.refresh_elastic_underfill(now);
        // RUST-PAR-020 U-GAP3: a cooled-down peer is NOT granted a slot inline
        // even when one is free -- the fork routes every requester through the
        // waiting list and `FindBestClientInQueue` skips a cooled client
        // (UploadQueue.cpp:228), so a reconnecting abuser cannot bypass its
        // cooldown by racing a free slot. It joins the queue and is gated by the
        // same cooldown (or re-promoted via the cooldown probe) until it expires.
        let slot_free = self.active_session_count() < self.effective_active_slot_limit(now);
        let cooled = self
            .cooldown
            .is_cooled((&key.peer).into(), key.peer.friend_slot, now);
        // RUST-PAR-021 GAP1 (corrects the round-20 U-GAP1 residual): the inline
        // grant to a just-connecting peer must respect BOTH the 1/sec slot-open
        // pace AND the ranked waiting queue, exactly like the oracle's paced+ranked
        // `ForceNewClient` -> `AddUpNextClient` in `Process`
        // (UploadQueue.cpp:811-823,960-979), which opens ONE slot per tick for the
        // BEST waiting client (`FindBestClientInQueue`). The fork never inline-grants
        // a just-connected client ahead of the queue and never opens faster than the
        // pace. So a free slot is granted inline only when the pace allows a new open
        // now (`slot_open_paced`) AND no higher-ranked admissible waiter is already
        // queued (`best_admissible_waiting_key` is empty). Otherwise this peer is
        // admitted to the waiting queue at its ranked position and the paced
        // `promote_waiters` picks the best candidate -- so a pace-deferred slot can
        // never be opened early by an arrival, and a low-ranked newcomer can never
        // jump a higher-ranked paced waiter.
        let inline_grant = slot_free
            && !cooled
            && self.slot_open_paced(now)
            && self.best_admissible_waiting_key(now, false).is_none();
        let phase = if inline_grant {
            Ed2kUploadSessionPhase::Granted
        } else {
            // No inline grant: this peer joins the waiting queue, so apply the master
            // AddClientToQueue admission gates. First the firewalled-LowID
            // callback guard (opening check), then the per-IP cap + soft/hard
            // combined-score limit.
            if self.reject_firewalled_callback_admission(&key) {
                return Ed2kUploadSessionStatus::Rejected;
            }
            if self.reject_queue_admission(&key, file_priority_score, credit_score_permille, now) {
                return Ed2kUploadSessionStatus::Rejected;
            }
            self.waiting_order.push(key.clone());
            Ed2kUploadSessionPhase::Waiting
        };
        let waiting_sequence = self.take_waiting_sequence();
        self.sessions.insert(
            key.clone(),
            Ed2kUploadSessionEntry {
                known_client: self
                    .peer_connections
                    .known_client(SocketAddr::new(key.peer.ip, key.peer.tcp_port)),
                public_id: uuid::Uuid::new_v4(),
                phase,
                connection_id,
                connected: true,
                callback_promotion: None,
                callback_promotion_suppressed: false,
                promotion_deadline: None,
                cancel: CancellationToken::new(),
                activity: Arc::new(Ed2kUploadLeaseActivity::default()),
                queued_at: now,
                wait_before_grant: Duration::ZERO,
                file_wait_started_at: wait_origin(now, tcp_ask.as_ref()),
                waiting_evidence: None,
                last_activity: now,
                last_request_at: None,
                observed_wire_progress_bytes: 0,
                accumulated_slow_upload: Duration::ZERO,
                accumulated_zero_upload: Duration::ZERO,
                last_slow_upload_sample_at: Some(now),
                waiting_sequence,
                file_priority_score,
                credit_score_permille,
                score_modifiers,
                file_size,
                uploaded_bytes: 0,
                upload_started_at: None,
                queued_ranges: Vec::new(),
                request_generation: 0,
                served_ranges: VecDeque::new(),
                rate_meter: WindowedRateMeter::new(PER_SLOT_RATE_WINDOW),
                requester_part_status: None,
                requester_complete_source_count: None,
                requester_observation: None,
            },
        );
        self.observe_authenticated_tcp_ask(&key, tcp_ask, now);
        // Stamp the slot-open pacing clock on the inline grant, mirroring the
        // oracle stamping `m_nLastStartUpload` on every slot open
        // (UploadQueue.cpp:370): a fresh grant paces the next slot open.
        if phase == Ed2kUploadSessionPhase::Granted {
            self.note_slot_open(now);
        }
        self.trim_waiting_queue(now);
        // A newcomer admitted to the waiting queue may have left a free slot that
        // the BEST existing waiter should take now, not this arrival (oracle
        // Process promotes via the paced+ranked path, never inline for the
        // newcomer). Run the paced promote so a free slot goes to the best
        // candidate -- which is this peer only when it genuinely outranks every
        // queued waiter (RUST-PAR-021 GAP1).
        if phase == Ed2kUploadSessionPhase::Waiting {
            self.promote_waiters(now);
        }
        self.status_for_key(&key, now)
    }

    pub(super) fn bind_session_handle(&self, handle: &mut Ed2kUploadSessionHandle) {
        let Some(session) = self.sessions.get(&handle.key) else {
            return;
        };
        if session.connection_id != handle.connection_id {
            return;
        }
        handle.cancel = session.cancel.clone();
        handle.activity = Arc::clone(&session.activity);
    }

    pub(super) fn begin_upload_work(
        &mut self,
        handle: &Ed2kUploadSessionHandle,
        now: Instant,
    ) -> Option<Ed2kUploadWorkGuard> {
        if handle.is_cancelled() || self.peer_is_banned(&handle.key.peer, now) {
            return None;
        }
        let session = self.sessions.get_mut(&handle.key)?;
        if session.connection_id != handle.connection_id
            || session.cancel.is_cancelled()
            || !matches!(
                session.phase,
                Ed2kUploadSessionPhase::Granted | Ed2kUploadSessionPhase::Uploading
            )
        {
            return None;
        }
        session.phase = Ed2kUploadSessionPhase::Uploading;
        session.last_activity = now;
        session.last_request_at = Some(now);
        session
            .activity
            .in_flight_work
            .fetch_add(1, Ordering::AcqRel);
        Some(Ed2kUploadWorkGuard {
            activity: Arc::clone(&session.activity),
            cancel: session.cancel.clone(),
        })
    }

    pub(super) fn poll_session(
        &mut self,
        handle: &Ed2kUploadSessionHandle,
        now: Instant,
        refresh_activity: bool,
    ) -> Ed2kUploadSessionStatus {
        self.reap_expired_sessions(now);
        let banned = self.peer_is_banned(&handle.key.peer, now);
        if handle.is_cancelled() {
            return Ed2kUploadSessionStatus::Stale;
        }
        let Some(session) = self.sessions.get_mut(&handle.key) else {
            return Ed2kUploadSessionStatus::Stale;
        };
        if session.connection_id != handle.connection_id {
            return Ed2kUploadSessionStatus::Stale;
        }
        // Automatic cooldowns keep their wait position without promotion.
        // Operator bans have already cancelled and retired matching rows.
        if banned && session.phase != Ed2kUploadSessionPhase::Waiting {
            return Ed2kUploadSessionStatus::Rejected;
        }
        if refresh_activity {
            session.connected = true;
            if let Some(promotion) = session.callback_promotion.as_mut() {
                promotion.cancel.cancel();
                promotion.deadline = None;
                promotion.route = None;
                session.callback_promotion_suppressed = true;
            }
            session.promotion_deadline = None;
            session.last_activity = now;
        }
        self.status_for_key(&handle.key, now)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "flat mutable peer snapshot at the transfer-runtime boundary"
    )]
    pub(super) fn refresh_session_peer(
        &mut self,
        handle: &mut Ed2kUploadSessionHandle,
        peer: Ed2kUploadPeerIdentity,
        now: Instant,
        file_priority_score: i128,
        credit_score_permille: i128,
        all_time_upload_ratio_permille: i128,
        file_size: u64,
        tcp_ask: Option<Ed2kUploadTcpAsk>,
    ) -> Ed2kUploadSessionStatus {
        self.reap_expired_sessions(now);
        let Some(current) = self.sessions.get(&handle.key) else {
            return Ed2kUploadSessionStatus::Stale;
        };
        if handle.is_cancelled()
            || current.connection_id != handle.connection_id
            || (tcp_ask.is_some() && !Arc::ptr_eq(&current.activity, &handle.activity))
        {
            return Ed2kUploadSessionStatus::Stale;
        }

        if self.peer_is_banned(&handle.key.peer, now) || self.peer_is_banned(&peer, now) {
            self.retire_session_key(&handle.key);
            self.promote_waiters(now);
            return Ed2kUploadSessionStatus::Rejected;
        }

        if let Some(collision) = self
            .sessions
            .keys()
            .find(|candidate| {
                **candidate != handle.key && same_upload_client(&candidate.peer, &peer)
            })
            .cloned()
        {
            if collision.peer.ident_verified {
                self.retire_session_key(&handle.key);
                self.promote_waiters(now);
                return Ed2kUploadSessionStatus::Rejected;
            }
            if peer.ident_verified {
                self.retire_session_key(&collision);
            } else {
                self.retire_session_key(&collision);
                self.retire_session_key(&handle.key);
                self.promote_waiters(now);
                return Ed2kUploadSessionStatus::Rejected;
            }
        }

        let old_key = handle.key.clone();
        let Some(mut session) = self.sessions.remove(&old_key) else {
            return Ed2kUploadSessionStatus::Stale;
        };
        if old_key.peer.user_hash != peer.user_hash
            || (old_key.peer.ident_verified && !peer.ident_verified)
        {
            session.reset_wait_evidence(now);
            session.clear_requester();
        }
        let low_id = peer.client_id.is_some_and(is_low_id_client_id);
        session.file_priority_score = file_priority_score;
        session.credit_score_permille = credit_score_permille;
        session.score_modifiers =
            UploadScoreModifiers::from_peer(&peer, low_id, all_time_upload_ratio_permille);
        session.file_size = file_size;
        session.last_activity = now;

        let new_key = Ed2kUploadSessionKey {
            peer,
            file_hash: old_key.file_hash.clone(),
        };
        if session.phase == Ed2kUploadSessionPhase::Waiting {
            self.replace_waiting_key(&old_key, &new_key);
        }
        for pending in &mut self.pending_promotions {
            if *pending == old_key {
                *pending = new_key.clone();
            }
        }
        self.refresh_client_endpoint(&mut session, &new_key);
        self.sessions.insert(new_key.clone(), session);
        handle.key = new_key.clone();
        self.observe_authenticated_tcp_ask(&new_key, tcp_ask, now);
        self.status_for_key(&new_key, now)
    }

    pub(super) fn note_request_parts(
        &mut self,
        handle: &Ed2kUploadSessionHandle,
        now: Instant,
    ) -> Ed2kUploadSessionStatus {
        self.reap_expired_sessions(now);
        if self.peer_is_banned(&handle.key.peer, now) {
            return Ed2kUploadSessionStatus::Rejected;
        }
        let Some(session) = self.sessions.get_mut(&handle.key) else {
            return Ed2kUploadSessionStatus::Stale;
        };
        if session.connection_id != handle.connection_id {
            return Ed2kUploadSessionStatus::Stale;
        }
        session.last_activity = now;
        if matches!(
            session.phase,
            Ed2kUploadSessionPhase::Granted | Ed2kUploadSessionPhase::Uploading
        ) {
            session.phase = Ed2kUploadSessionPhase::Uploading;
            session.request_generation = session.request_generation.saturating_add(1);
            return Ed2kUploadSessionStatus::Granted;
        }
        self.status_for_key(&handle.key, now)
    }

    /// RUST-PAR-021 GAP4: a cooled WAITING peer that sends a valid OP_REQUESTPARTS
    /// block request clears its retry / slow / no-request cooldown once per window,
    /// proving genuine renewed demand (oracle `ClearUploadRetryCooldown` invoked
    /// from `AddReqBlock` for a US_ONUPLOADQUEUE client with a valid range,
    /// UploadQueue.cpp:1348-1424, UploadClient.cpp:613-627). Only a peer currently
    /// on the waiting queue attempts the clear; an already-granted peer has no
    /// cooldown to escape. Returns whether a cooldown was cleared; a cleared waiter
    /// is then eligible for the paced promote. Repeat-offender bans are untouched.
    pub(super) fn note_queued_block_request(
        &mut self,
        peer: &Ed2kUploadPeerIdentity,
        now: Instant,
    ) -> bool {
        let is_waiting = self.sessions.iter().any(|(key, session)| {
            session.phase == Ed2kUploadSessionPhase::Waiting && same_upload_client(&key.peer, peer)
        });
        if !is_waiting {
            return false;
        }
        let open_base_slot_underfill = self.open_base_slot_underfill();
        let cleared = self.cooldown.clear_retry_cooldown_on_queued_request(
            peer.into(),
            open_base_slot_underfill,
            now,
        );
        if cleared {
            self.promote_waiters(now);
        }
        cleared
    }

    pub(super) fn note_requested_range(
        &mut self,
        handle: &Ed2kUploadSessionHandle,
        start: u64,
        end: u64,
        now: Instant,
    ) -> (Ed2kUploadSessionStatus, Ed2kUploadRangeAdmission) {
        self.reap_expired_sessions(now);
        if self.peer_is_banned(&handle.key.peer, now) {
            return (
                Ed2kUploadSessionStatus::Rejected,
                Ed2kUploadRangeAdmission::Accepted,
            );
        }
        let Some(session) = self.sessions.get_mut(&handle.key) else {
            return (
                Ed2kUploadSessionStatus::Stale,
                Ed2kUploadRangeAdmission::Accepted,
            );
        };
        if session.connection_id != handle.connection_id {
            return (
                Ed2kUploadSessionStatus::Stale,
                Ed2kUploadRangeAdmission::Accepted,
            );
        }
        session.last_activity = now;
        if !matches!(
            session.phase,
            Ed2kUploadSessionPhase::Granted | Ed2kUploadSessionPhase::Uploading
        ) {
            return (
                self.status_for_key(&handle.key, now),
                Ed2kUploadRangeAdmission::Accepted,
            );
        }
        let request_generation = session.request_generation;
        session
            .queued_ranges
            .retain(|range| request_generation.saturating_sub(range.request_generation) <= 1);
        if session
            .queued_ranges
            .iter()
            .any(|range| range.start == start && range.end == end)
        {
            return (
                Ed2kUploadSessionStatus::Granted,
                Ed2kUploadRangeAdmission::DuplicateQueued,
            );
        }
        if session
            .served_ranges
            .iter()
            .any(|range| range.start == start && range.end == end)
        {
            return (
                Ed2kUploadSessionStatus::Granted,
                Ed2kUploadRangeAdmission::DuplicateDone,
            );
        }
        session.queued_ranges.push(Ed2kUploadQueuedRange {
            start,
            end,
            request_generation,
        });
        (
            Ed2kUploadSessionStatus::Granted,
            Ed2kUploadRangeAdmission::Accepted,
        )
    }

    pub(super) fn note_served_range(
        &mut self,
        handle: &Ed2kUploadSessionHandle,
        start: u64,
        end: u64,
        now: Instant,
    ) -> Ed2kUploadSessionStatus {
        self.reap_expired_sessions(now);
        let Some(session) = self.sessions.get_mut(&handle.key) else {
            return Ed2kUploadSessionStatus::Stale;
        };
        if session.connection_id != handle.connection_id {
            return Ed2kUploadSessionStatus::Stale;
        }
        session.last_activity = now;
        session
            .queued_ranges
            .retain(|range| range.start != start || range.end != end);
        if start < end
            && !session
                .served_ranges
                .iter()
                .any(|range| range.start == start && range.end == end)
        {
            if session.served_ranges.len() == UPLOAD_SESSION_SERVED_RANGE_HISTORY {
                session.served_ranges.pop_front();
            }
            session
                .served_ranges
                .push_back(Ed2kUploadServedRange { start, end });
        }
        self.status_for_key(&handle.key, now)
    }

    pub(super) fn note_uploaded_bytes(
        &mut self,
        handle: &Ed2kUploadSessionHandle,
        byte_count: u64,
        now: Instant,
    ) -> Ed2kUploadSessionStatus {
        self.reap_expired_sessions(now);
        let Some(session) = self.sessions.get_mut(&handle.key) else {
            return Ed2kUploadSessionStatus::Stale;
        };
        if session.connection_id != handle.connection_id {
            return Ed2kUploadSessionStatus::Stale;
        }
        session.last_activity = now;
        if byte_count != 0 {
            session.upload_started_at.get_or_insert(now);
        }
        session.uploaded_bytes = session.uploaded_bytes.saturating_add(byte_count);
        // Feed both sliding-window datarate meters (RUST-PAR-024 GAP-1): the
        // per-slot 10 s window (oracle m_AverageUDR_hist, UploadClient.cpp:864) and
        // the aggregate 30 s window (oracle average_ur_hist, UploadQueue.cpp:924-926).
        session.rate_meter.record(byte_count, now);
        self.aggregate_rate_meter.record(byte_count, now);
        self.refresh_elastic_underfill(now);
        self.promote_waiters(now);
        self.status_for_key(&handle.key, now)
    }

    /// Handle a connection teardown (or explicit cancel) for one session.
    /// Mirrors the master disconnect split: only an ACTIVE upload slot is
    /// removed from the queue (`CUpDownClient::Disconnected` removes
    /// US_UPLOADING/US_CONNECTING clients, BaseClient.cpp:1172-1175), while a
    /// US_ONUPLOADQUEUE waiter KEEPS its queue entry with its wait-start time
    /// (BaseClient.cpp:1229 `bDelete = (m_eUploadState != US_ONUPLOADQUEUE)`)
    /// and ages out via the waiting timeout (MAX_PURGEQUEUETIME,
    /// UploadQueue.cpp:223) unless the peer re-asks first.
    pub(super) fn release_session(&mut self, handle: &Ed2kUploadSessionHandle, now: Instant) {
        self.end_session(handle, now, false);
    }

    /// The local connection owner retired. Free the slot and promote a waiter
    /// as on disconnect, but do not attribute a failed upload to the peer.
    pub(super) fn retire_local_session(&mut self, handle: &Ed2kUploadSessionHandle, now: Instant) {
        self.end_session(handle, now, true);
    }

    fn end_session(
        &mut self,
        handle: &Ed2kUploadSessionHandle,
        now: Instant,
        local_retirement: bool,
    ) {
        if self.detach_cancelled_listener() {
            return;
        }
        let Some(session) = self.sessions.get_mut(&handle.key) else {
            return;
        };
        if session.connection_id != handle.connection_id {
            return;
        }
        if session.phase == Ed2kUploadSessionPhase::Waiting {
            // Waiter: keep the queue entry, drop only the connection binding. A
            // waiter never held a slot, so there is no short-failed slot to cool.
            session.connected = false;
            session.promotion_deadline = None;
        } else {
            // RUST-PAR-021 GAP2: an ACTIVE upload slot torn down by a disconnect
            // that was young AND had served little payload is the "grabbed a slot
            // then bailed" churn signal (oracle ShouldCooldownShortFailedUploadSlot
            // in RemoveFromUploadQueue, UploadQueue.cpp:2170-2192,
            // UploadQueueSeams.h:644-659). Seed the peer's churn retry cooldown
            // so the peer stops re-winning slot selection. U-GAP3 folded the
            // short-failed cooldown onto the failed-promote-connect path only; this
            // is the genuine inbound-disconnect churn path it left open. Scoped
            // narrowly to the short-failed criteria (aged <= 30 s AND <= 1 MB
            // served) exactly like the oracle, so a normal, long, or productive
            // session ending never cools. `queued_at` is
            // the slot-grant time for an active session (reset on promotion), the
            // analog of the oracle's GetUpStartTimeDelay.
            let short_failed = !local_retirement
                && !handle.key.peer.friend_slot
                && now.saturating_duration_since(session.queued_at)
                    <= SHORT_FAILED_UPLOAD_COOLDOWN_MAX_AGE
                && session.uploaded_bytes <= SHORT_FAILED_UPLOAD_COOLDOWN_MAX_PAYLOAD_BYTES;
            self.retire_session_key(&handle.key);
            // Replacement-pressure gate: the short-failed cooldown exists so a
            // churner "cannot keep winning queue selection and consume replacement
            // attempts" (oracle WHY, UploadQueue.cpp:2182-2187). With no waiter it
            // denied no one -- and a lone peer that simply reconnects or resumes is
            // not churn -- so cool only when a replacement waiter is actually
            // present. This never over-cools relative to the oracle and keeps a
            // lone disconnect/reconnect (and a stale-entry drop) from being gated.
            if short_failed && self.unbanned_waiters(now).next().is_some() {
                let budget = self.config.upload_limit_bytes_per_sec;
                self.cooldown
                    .set_churn_cooldown((&handle.key.peer).into(), false, budget, now);
            }
        }
        self.reap_expired_sessions(now);
        self.promote_waiters(now);
    }

    /// Seed the churn cooldown for a promoted waiter whose outbound
    /// promote-connect could NOT be established (RUST-PAR-020 U-GAP3): the fork's
    /// failed-admission (`AddUpNextClient` `TryToConnect` failure,
    /// UploadQueue.cpp:330-339) and no-socket (`Process`, :841-856) removals both
    /// seed a churn cooldown so a peer that consumes slot-open
    /// attempts without ever accepting an upload connection stops winning
    /// selection. The outbound connection failure supplies this signal.
    pub(super) fn note_failed_promotion(&mut self, peer: &Ed2kUploadPeerIdentity, now: Instant) {
        if self.detach_cancelled_listener() || peer.friend_slot {
            return;
        }
        let budget = self.config.upload_limit_bytes_per_sec;
        self.cooldown
            .set_churn_cooldown(peer.into(), false, budget, now);
    }

    pub(super) fn promote_after_unban(&mut self, now: Instant) {
        self.promote_waiters(now);
    }

    pub(super) fn change_upload_ban(
        &mut self,
        id: &str,
        waiting: bool,
        scope: crate::ban_store::BanScope,
        ban: bool,
        now: Instant,
    ) -> anyhow::Result<Option<crate::ban_store::BanOutcome>> {
        use crate::ban_store::{BanKeys, BanOrigin};
        let Ok(row) = uuid::Uuid::try_parse(id) else {
            return Ok(None);
        };
        let live = match self.client_identity(id, now) {
            Some(peer) => {
                if (peer.phase == Ed2kUploadSessionPhaseSnapshot::Waiting) != waiting {
                    return Ok(None);
                }
                let ip = if let IpAddr::V4(ip) = peer.ip {
                    Some(ip)
                } else {
                    None
                };
                Some(BanKeys::new(ip, peer.user_hash))
            }
            None => None,
        };
        let origin = if waiting {
            BanOrigin::UploadQueue
        } else {
            BanOrigin::Upload
        };
        self.change_ban(live, origin, Some(row), scope, ban, now)
    }

    pub(super) fn change_ban(
        &mut self,
        live: Option<crate::ban_store::BanKeys>,
        origin: crate::ban_store::BanOrigin,
        row: Option<uuid::Uuid>,
        scope: crate::ban_store::BanScope,
        ban: bool,
        now: Instant,
    ) -> anyhow::Result<Option<crate::ban_store::BanOutcome>> {
        let store = self
            .ban_store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("upload ban store unavailable"))?;
        let Some((selected, mut outcome)) = store.operator(live, origin, row, scope, ban, now)?
        else {
            return Ok(None);
        };
        if ban {
            // Retire a whole address in one pass. Disconnecting a session
            // normally preserves its wait time, which a banned row forfeits.
            let matches = |key: &Ed2kUploadSessionKey| {
                selected.ip.is_some_and(|ip| key.peer.ip == IpAddr::V4(ip))
                    || selected
                        .peer
                        .is_some_and(|hash| key.peer.user_hash == Some(hash))
            };
            let before = self.sessions.len();
            self.sessions.retain(|key, session| {
                if !matches(key) {
                    return true;
                }
                if let Some(promotion) = &session.callback_promotion {
                    promotion.cancel.cancel();
                }
                session.cancel.cancel();
                false
            });
            self.waiting_order.retain(|key| !matches(key));
            self.pending_promotions.retain(|key| !matches(key));
            outcome.retired_uploads = before - self.sessions.len();
            self.reset_elastic_if_vacant();
        }
        if outcome.changed {
            self.promote_waiters(now);
        }
        tracing::info!(?origin, scope = ?outcome.scope, ban, changed = outcome.changed, banned = outcome.banned,
            retired_uploads = outcome.retired_uploads, "applied operator client ban control");
        Ok(Some(outcome))
    }

    pub(super) fn release_client(
        &mut self,
        client_id: &str,
        waiting_queue: bool,
        now: Instant,
    ) -> bool {
        let Ok(id) = uuid::Uuid::try_parse(client_id) else {
            return false;
        };
        self.reap_expired_sessions(now);
        let Some(key) = self
            .sessions
            .iter()
            .find(|(_, session)| {
                let is_waiting = session.phase == Ed2kUploadSessionPhase::Waiting;
                is_waiting == waiting_queue && session.public_id == id
            })
            .map(|(key, _session)| key.clone())
        else {
            return false;
        };
        let Some(phase) = self.sessions.get(&key).map(|session| session.phase) else {
            return false;
        };
        self.retire_session_key(&key);
        if phase == Ed2kUploadSessionPhase::Waiting {
            self.waiting_order.retain(|queued| queued != &key);
        }
        self.reap_expired_sessions(now);
        self.promote_waiters(now);
        true
    }

    /// Only an unambiguous live HELLO at this exact TCP endpoint can
    /// supply the identity omitted by a legacy callback. Never use an
    /// IP-only match or a LowID number. Admission still checks bans.
    pub(super) fn callback_identity(
        &self,
        endpoint: SocketAddr,
        now: Instant,
    ) -> Option<([u8; 16], u8)> {
        let mut peers = self.sessions.iter().filter_map(|(key, session)| {
            let peer = &key.peer;
            (peer.ip == endpoint.ip()
                && peer.tcp_port == endpoint.port()
                && session.has_current_requester(now, self.config.waiting_timeout))
            .then_some(peer)
        });
        let peer = peers.next()?;
        let hash = peer
            .user_hash
            .filter(emulebb_metadata::has_usable_peer_user_hash)?;
        let options = peer.connect_options;
        peers
            .all(|other| other.user_hash == Some(hash) && other.connect_options == options)
            .then_some((hash, options))
    }

    /// Locate a waiting client with stock `GetWaitingClientByIP_UDP(..., true)`
    /// semantics: prefer an exact `(IP, UDP port)` match, otherwise accept the
    /// sole waiter on that IP, and report ambiguity when multiple candidates
    /// remain so the caller can force a TCP refresh.
    pub(super) fn lookup_waiting_reask_client(
        &mut self,
        ip: IpAddr,
        udp_port: u16,
        now: Instant,
    ) -> Ed2kWaitingReaskLookup {
        self.reap_expired_sessions(now);
        let same_ip = self
            .sessions
            .iter()
            .filter(|(key, session)| {
                session.phase == Ed2kUploadSessionPhase::Waiting && key.peer.ip == ip
            })
            .map(|(key, _session)| key.clone())
            .collect::<Vec<_>>();
        let exact = same_ip
            .iter()
            .filter(|key| key.peer.udp_port == Some(udp_port))
            .collect::<Vec<_>>();

        if exact.len() == 1 {
            return self.waiting_reask_client(exact[0], now).map_or(
                Ed2kWaitingReaskLookup::Missing,
                Ed2kWaitingReaskLookup::Exact,
            );
        }
        if exact.len() > 1 {
            return Ed2kWaitingReaskLookup::Ambiguous;
        }
        match same_ip.as_slice() {
            [] => Ed2kWaitingReaskLookup::Missing,
            [key] => self.waiting_reask_client(key, now).map_or(
                Ed2kWaitingReaskLookup::Missing,
                Ed2kWaitingReaskLookup::UniqueIpFallback,
            ),
            _ => Ed2kWaitingReaskLookup::Ambiguous,
        }
    }

    fn waiting_reask_client(
        &self,
        key: &Ed2kUploadSessionKey,
        now: Instant,
    ) -> Option<Ed2kWaitingReaskClient> {
        let session = self.sessions.get(key)?;
        (session.phase == Ed2kUploadSessionPhase::Waiting).then(|| Ed2kWaitingReaskClient {
            key: key.clone(),
            file_hash: key.file_hash.clone(),
            queue_rank: self.rank_for_key(key, now),
            udp_version: key.peer.udp_version,
            should_crypt: key.peer.should_crypt,
            user_hash: key.peer.user_hash,
        })
    }

    pub(super) fn waiting_user_count(&self) -> u32 {
        self.sessions
            .values()
            .filter(|session| session.phase == Ed2kUploadSessionPhase::Waiting)
            .count()
            .try_into()
            .unwrap_or(u32::MAX)
    }

    /// Project only the selected completed keyword files. Queue admission
    /// already keeps one session per peer (user hash, else IP and TCP port).
    /// Borrow the current bitmaps and discard scratch after this packet.
    pub(super) fn keyword_complete_sources(
        &self,
        catalog: &super::IndexedSharedCatalog,
        files: &[(&str, u64)],
        now: Instant,
    ) -> Vec<u32> {
        let selected = files
            .iter()
            .enumerate()
            .map(|(index, &(hash, _))| (hash, index))
            .collect::<HashMap<_, _>>();
        let mut by_file = vec![Vec::new(); files.len()];
        let max_age = self
            .config
            .waiting_timeout
            .min(Duration::from_secs(DEFAULT_WAITING_TIMEOUT_SECS));
        let mut is_current = catalog.current_source_observations();
        for (key, session) in &self.sessions {
            let Some(&index) = selected.get(key.file_hash.as_str()) else {
                continue;
            };
            let Some((seen, revision)) = &session.requester_observation else {
                continue;
            };
            let Some(parts) = session.requester_part_status.as_deref() else {
                continue;
            };
            if session.file_size != files[index].1
                || parts.is_empty()
                || parts.len() as u64 != session.file_size.div_ceil(super::ED2K_PART_SIZE)
                || now.saturating_duration_since(*seen) > max_age
                || !session.has_current_requester(now, self.config.waiting_timeout)
                || self.peer_is_banned(&key.peer, now)
            {
                continue;
            }
            // A withdrawal, replacement or lost journal invalidates an old
            // report. Catalog accounting updates leave the identity intact.
            if !is_current(revision, &key.file_hash) {
                continue;
            }
            by_file[index].push((parts, session.requester_complete_source_count.unwrap_or(0)));
        }
        // Bound work even if every waiting peer supplied a maximum-size
        // bitmap. Never estimate from an arbitrary subset of a file's peers.
        let mut remaining_parts = 1_048_576;
        by_file
            .into_iter()
            .map(|observations| estimate_complete_sources(&observations, &mut remaining_parts))
            .collect()
    }

    pub(super) fn visit_shared_file_sources(
        &self,
        file_hash: &str,
        now: Instant,
        mut visit: impl FnMut(&Ed2kUploadPeerIdentity, Option<&[bool]>) -> bool,
    ) {
        for (key, session) in &self.sessions {
            if key.file_hash == file_hash
                && session.has_current_requester(now, self.config.waiting_timeout)
                && !visit(&key.peer, session.requester_part_status.as_deref())
            {
                break;
            }
        }
    }

    pub(super) fn observe_tcp_requester_file_state(
        &mut self,
        handle: &Ed2kUploadSessionHandle,
        part_status: Option<&[bool]>,
        complete_source_count: u16,
        observation: Option<(Instant, super::ShareMembershipRevision)>,
    ) {
        if let Some(session) = self.sessions.get_mut(&handle.key)
            && session.connected
            && session.connection_id == handle.connection_id
            && !session.cancel.is_cancelled()
        {
            // A reattached TCP cache may trail a newer UDP reask.
            if let (Some((previous, _)), Some((received, _))) =
                (&session.requester_observation, &observation)
                && previous > received
            {
                return;
            }
            if session.requester_part_status.as_deref() != part_status {
                session.requester_part_status = part_status.map(<[bool]>::to_vec);
            }
            session.requester_complete_source_count = Some(complete_source_count);
            session.requester_observation = observation;
        }
    }

    /// Refresh the exact WAITING entry selected by [`Self::lookup_waiting_reask_client`].
    /// This avoids re-resolving a unique-IP fallback through the incoming port.
    pub(super) fn refresh_waiting_reask_state(
        &mut self,
        client: &Ed2kWaitingReaskClient,
        requester_part_status: Option<Vec<bool>>,
        requester_complete_source_count: Option<u16>,
        revision: Option<super::ShareMembershipRevision>,
        now: Instant,
    ) -> bool {
        let Some(session) = self.sessions.get_mut(&client.key) else {
            return false;
        };
        if session.phase != Ed2kUploadSessionPhase::Waiting {
            return false;
        }
        session.last_activity = now;
        session.requester_part_status = requester_part_status;
        session.requester_complete_source_count = requester_complete_source_count;
        session.requester_observation = revision.map(|revision| (now, revision));
        true
    }

    /// Drain queued connection-establishment work. HighID waiters already own a
    /// granted slot and are rebound to a fresh connection id for direct dial.
    /// LowID waiters stay queued and receive a separate callback permit whose
    /// epoch must be claimed by a matching inbound HELLO.
    pub(super) fn take_pending_promotions(
        &mut self,
        now: Instant,
        connect_timeout: Duration,
        mut next_connection_id: impl FnMut() -> u64,
    ) -> Vec<Ed2kUploadPendingPromotion> {
        if self.detach_cancelled_listener() || self.pending_promotions.is_empty() {
            return Vec::new();
        }
        let keys = std::mem::take(&mut self.pending_promotions);
        let mut promotions = Vec::new();
        for key in keys {
            // Operator controls already removed their rows under this lock.
            // An automatic ban may also arrive between promotion and dispatch.
            if self.peer_is_banned(&key.peer, now) {
                if let Some(session) = self.sessions.get_mut(&key) {
                    if session.phase == Ed2kUploadSessionPhase::Waiting {
                        if let Some(promotion) = session.callback_promotion.take() {
                            promotion.cancel.cancel();
                        }
                    } else if !session.connected {
                        self.retire_session_key(&key);
                    }
                }
                continue;
            }
            let Some(session) = self.sessions.get_mut(&key) else {
                continue;
            };
            let expires_at = now + connect_timeout;
            if session.phase == Ed2kUploadSessionPhase::Waiting {
                let Some(promotion) = session.callback_promotion.as_mut() else {
                    continue;
                };
                if session.connected || promotion.deadline.is_some() {
                    continue;
                }
                promotion.deadline = Some(expires_at);
                promotions.push(Ed2kUploadPendingPromotion::Callback(
                    Ed2kUploadCallbackPermit {
                        key: key.clone(),
                        peer: key.peer.clone(),
                        file_hash: key.file_hash.clone(),
                        generation: promotion.generation,
                        expires_at,
                        cancel: promotion.cancel.clone(),
                    },
                ));
                continue;
            }
            if session.phase != Ed2kUploadSessionPhase::Granted || session.connected {
                continue;
            }
            let connection_id = next_connection_id();
            session.connection_id = connection_id;
            session.promotion_deadline = Some(expires_at);
            promotions.push(Ed2kUploadPendingPromotion::DirectDial(
                Ed2kUploadGrantedPromotion {
                    peer: key.peer.clone(),
                    file_hash: key.file_hash.clone(),
                    handle: Ed2kUploadSessionHandle::from_session(
                        key,
                        connection_id,
                        session.cancel.clone(),
                        Arc::clone(&session.activity),
                    ),
                    expires_at,
                },
            ));
        }
        promotions
    }

    /// Arm the exact callback route before any wire send. This makes an inbound
    /// HELLO claimable even when it races ahead of the sender acknowledgement.
    pub(super) fn begin_callback_dispatch(
        &mut self,
        permit: &Ed2kUploadCallbackPermit,
        route: Ed2kUploadCallbackRoute,
        now: Instant,
    ) -> bool {
        self.reap_expired_sessions(now);
        if self.peer_is_banned(&permit.peer, now)
            || !callback_route_is_valid_for_peer(route, &permit.peer)
        {
            return false;
        }
        let Some(session) = self.sessions.get_mut(&permit.key) else {
            return false;
        };
        if session.phase != Ed2kUploadSessionPhase::Waiting || session.connected {
            return false;
        }
        let Some(promotion) = session.callback_promotion.as_mut() else {
            return false;
        };
        if promotion.generation != permit.generation
            || promotion.deadline != Some(permit.expires_at)
            || promotion.cancel.is_cancelled()
            || promotion.route.is_some()
        {
            return false;
        }
        promotion.route = Some(route);
        true
    }

    /// Bind only the original wait to the result of the shared send.
    pub(super) fn share_callback(
        &mut self,
        permit: &Ed2kUploadCallbackPermit,
        shared: SharedCallback,
    ) {
        if let Some(promotion) = self
            .sessions
            .get_mut(&permit.key)
            .and_then(|session| session.callback_promotion.as_mut())
            && promotion.generation == permit.generation
            && promotion.route.is_some()
        {
            promotion.shared = Some(shared);
        }
    }

    /// Settle a callback that was proven unsent or refused by the server.
    /// A timed-out callback keeps its route for a possible late HELLO.
    /// Remove that authority if the sender subsequently proves non-delivery,
    /// but leave an earned turn available for an ordinary reask.
    pub(super) fn cancel_callback_known_not_sent(
        &mut self,
        permit: &Ed2kUploadCallbackPermit,
        now: Instant,
    ) -> bool {
        self.reap_expired_sessions(now);
        let Some(session) = self.sessions.get_mut(&permit.key) else {
            return false;
        };
        let Some(promotion) = session.callback_promotion.as_mut() else {
            return false;
        };
        let pending = match promotion.deadline {
            Some(deadline) => deadline == permit.expires_at && !promotion.cancel.is_cancelled(),
            None => now >= permit.expires_at && promotion.route.is_some(),
        };
        if session.phase != Ed2kUploadSessionPhase::Waiting
            || promotion.generation != permit.generation
            || !pending
        {
            return false;
        }
        promotion.cancel.cancel();
        promotion.deadline = None;
        promotion.route = None;
        session.callback_promotion_suppressed = true;
        self.promote_waiters(now);
        true
    }

    /// Atomically convert a matching callback HELLO into a real active grant.
    /// One temporary overflow slot mirrors stock's missed-turn admission: the
    /// queue may already have filled the base slot while the callback was in
    /// flight, but concurrent callback returns cannot grow without bound.
    pub(super) fn claim_callback_promotion(
        &mut self,
        observed_peer: Ed2kUploadPeerIdentity,
        now: Instant,
        connection_id: u64,
        live_same_ip_connections: usize,
    ) -> Ed2kUploadCallbackClaim {
        self.reap_expired_sessions(now);
        let Some(old_key) = self.sessions.iter().find_map(|(key, session)| {
            let promotion = session.callback_promotion.as_ref()?;
            (session.phase == Ed2kUploadSessionPhase::Waiting
                && !promotion.rejected()
                && promotion.route.is_some_and(|route| {
                    callback_route_matches_hello(route, &key.peer, &observed_peer)
                }))
            .then(|| key.clone())
        }) else {
            return Ed2kUploadCallbackClaim::NotMatched;
        };
        // A hash can still match after the peer changes networks. Check its
        // current address before consuming the retained callback entitlement.
        if self.peer_is_banned(&observed_peer, now) {
            return Ed2kUploadCallbackClaim::NotMatched;
        }
        if self.active_session_count() >= self.effective_active_slot_limit(now).saturating_add(1)
            || self.reject_per_ip_session_admission(
                observed_peer.ip,
                live_same_ip_connections,
                Some(&old_key),
            )
        {
            return Ed2kUploadCallbackClaim::MatchedButFull;
        }
        if self
            .session_key_for_peer(&observed_peer)
            .is_some_and(|key| key != old_key)
        {
            return Ed2kUploadCallbackClaim::NotMatched;
        }

        let Some(mut session) = self.sessions.remove(&old_key) else {
            return Ed2kUploadCallbackClaim::NotMatched;
        };
        let Some(promotion) = session.callback_promotion.take() else {
            self.sessions.insert(old_key, session);
            return Ed2kUploadCallbackClaim::NotMatched;
        };
        promotion.cancel.cancel();
        self.waiting_order.retain(|queued| queued != &old_key);
        self.pending_promotions
            .retain(|pending| pending != &old_key);

        session.start_granted_stint(now);
        session.connection_id = connection_id;
        session.connected = true;
        session.callback_promotion_suppressed = false;
        session.promotion_deadline = None;
        session.last_activity = now;
        session.last_request_at = None;
        session.accumulated_slow_upload = Duration::ZERO;
        session.accumulated_zero_upload = Duration::ZERO;
        session.last_slow_upload_sample_at = Some(now);

        let new_key = Ed2kUploadSessionKey {
            peer: observed_peer.clone(),
            file_hash: old_key.file_hash.clone(),
        };
        let handle = Ed2kUploadSessionHandle::from_session(
            new_key.clone(),
            connection_id,
            session.cancel.clone(),
            Arc::clone(&session.activity),
        );
        self.refresh_client_endpoint(&mut session, &new_key);
        self.sessions.insert(new_key, session);
        self.note_slot_open(now);
        Ed2kUploadCallbackClaim::Granted(Box::new(Ed2kUploadGrantedPromotion {
            peer: observed_peer,
            file_hash: old_key.file_hash,
            handle,
            expires_at: now,
        }))
    }

    fn refresh_client_endpoint(
        &self,
        session: &mut Ed2kUploadSessionEntry,
        key: &Ed2kUploadSessionKey,
    ) {
        let current = SocketAddr::new(key.peer.ip, key.peer.tcp_port);
        if session.known_client.endpoint() != current {
            session.known_client = self.peer_connections.known_client(current);
        }
    }

    pub(super) fn snapshot(&mut self, now: Instant) -> Vec<Ed2kUploadQueueSnapshotEntry> {
        self.snapshot_matching(now, |_| true)
    }

    pub(super) fn peer_ipv4_addresses(&self) -> Vec<std::net::Ipv4Addr> {
        self.sessions
            .keys()
            .filter_map(|key| {
                if let IpAddr::V4(ip) = key.peer.ip {
                    Some(ip)
                } else {
                    None
                }
            })
            .collect()
    }

    fn snapshot_matching(
        &mut self,
        now: Instant,
        include: impl Fn(&Ed2kUploadSessionEntry) -> bool,
    ) -> Vec<Ed2kUploadQueueSnapshotEntry> {
        self.reap_expired_sessions(now);
        let mut entries = self
            .sessions
            .iter()
            .filter(|(_, session)| include(session))
            .map(|(key, session)| self.snapshot_entry(key, session, now))
            .collect::<Vec<_>>();
        entries.sort_by(Self::compare_snapshot_entries);
        entries
    }

    pub(super) fn client_snapshot(
        &self,
        client_id: &str,
        waiting_queue: bool,
        now: Instant,
    ) -> Result<Option<Ed2kUploadQueueSnapshotEntry>, Ed2kUploadQueuePageError> {
        let Ok(id) = uuid::Uuid::try_parse(client_id) else {
            return Ok(None);
        };
        // WHY: detail reads select one lifetime identity before cloning state
        // or hydrating a file view, keeping unrelated queue data out of the read.
        let entry = self.sessions.iter().find(|(_, session)| {
            (session.phase == Ed2kUploadSessionPhase::Waiting) == waiting_queue
                && session.public_id == id
                && (!waiting_queue
                    || now.saturating_duration_since(session.last_activity)
                        <= self.config.waiting_timeout)
        });
        let Some((key, session)) = entry else {
            return Ok(None);
        };
        if key.file_hash.len()
            + key.peer.client_software.as_ref().map_or(0, String::len)
            + std::mem::size_of::<Ed2kUploadQueueSnapshotEntry>()
            > 512 * 1024
        {
            return Err(Ed2kUploadQueuePageError::RowTooLarge);
        }
        Ok(Some({
            let rank = waiting_queue
                .then(|| self.visible_waiting_rank(key, session, now))
                .flatten();
            let mut entry = self.project_snapshot_entry(
                key,
                session,
                now,
                rank.map(|rank| u16::try_from(rank).unwrap_or(u16::MAX)),
                false,
            );
            entry.management_rank = rank;
            entry
        }))
    }

    pub(super) fn client_identity(
        &self,
        id: &str,
        now: Instant,
    ) -> Option<Ed2kUploadClientIdentity> {
        let id = uuid::Uuid::try_parse(id).ok()?;
        self.sessions
            .iter()
            .find(|(_, session)| {
                session.public_id == id
                    && (session.phase != Ed2kUploadSessionPhase::Waiting
                        || now.saturating_duration_since(session.last_activity)
                            <= self.config.waiting_timeout)
            })
            .map(|(key, session)| Ed2kUploadClientIdentity {
                ip: key.peer.ip,
                tcp_port: key.peer.tcp_port,
                user_hash: key.peer.user_hash,
                phase: phase_snapshot(session.phase),
            })
    }

    fn snapshot_entry(
        &self,
        key: &Ed2kUploadSessionKey,
        session: &Ed2kUploadSessionEntry,
        now: Instant,
    ) -> Ed2kUploadQueueSnapshotEntry {
        let rank =
            (session.phase == Ed2kUploadSessionPhase::Waiting).then(|| self.rank_for_key(key, now));
        self.project_snapshot_entry(key, session, now, rank, true)
    }

    fn project_snapshot_entry(
        &self,
        key: &Ed2kUploadSessionKey,
        session: &Ed2kUploadSessionEntry,
        now: Instant,
        queue_rank: Option<u16>,
        include_part_status: bool,
    ) -> Ed2kUploadQueueSnapshotEntry {
        let reported_wait = match session.phase {
            Ed2kUploadSessionPhase::Waiting => session.waiting_age_at(now),
            Ed2kUploadSessionPhase::Granted | Ed2kUploadSessionPhase::Uploading => {
                session.wait_before_grant
            }
        };
        Ed2kUploadQueueSnapshotEntry {
            id: session.public_id,
            ip: key.peer.ip,
            tcp_port: key.peer.tcp_port,
            udp_port: key.peer.udp_port,
            udp_version: key.peer.udp_version,
            should_crypt: key.peer.should_crypt,
            user_hash: key.peer.user_hash,
            client_id: key.peer.client_id,
            friend_slot: key.peer.friend_slot,
            file_hash: key.file_hash.clone(),
            connected: session.connected,
            phase: phase_snapshot(session.phase),
            queue_rank,
            management_rank: None,
            wait_time_ms: reported_wait.as_millis().try_into().unwrap_or(u64::MAX),
            wait_duration_seconds: reported_wait.as_secs(),
            upload_duration_seconds: session
                .upload_started_at
                .map(|started| now.saturating_duration_since(started).as_secs()),
            uploaded_bytes: session.uploaded_bytes,
            upload_speed_bytes_per_sec: upload_speed_bytes_per_sec(session, now),
            score: self.waiting_score(key, session, now),
            file_priority_score: session.file_priority_score,
            credit_score_permille: self.effective_credit_score(session.credit_score_permille),
            low_ratio_applied: session.score_modifiers.low_ratio_bonus,
            low_ratio_bonus: score::low_ratio_bonus_value(session.score_modifiers.low_ratio_bonus),
            low_id_penalty_applied: session.score_modifiers.low_id,
            low_id_divisor: score::low_id_divisor_value(session.score_modifiers.low_id),
            old_client_penalty_applied: session.score_modifiers.old_client,
            client_software: key.peer.client_software.clone(),
            requester_part_status: if include_part_status {
                session.requester_part_status.clone()
            } else {
                None
            },
            requester_complete_source_count: session.requester_complete_source_count,
        }
    }

    fn compare_snapshot_entries(
        left: &Ed2kUploadQueueSnapshotEntry,
        right: &Ed2kUploadQueueSnapshotEntry,
    ) -> std::cmp::Ordering {
        upload_snapshot_sort_key(left)
            .cmp(&upload_snapshot_sort_key(right))
            .then_with(|| left.client_id.cmp(&right.client_id))
            .then_with(|| left.ip.cmp(&right.ip))
            .then_with(|| left.tcp_port.cmp(&right.tcp_port))
            .then_with(|| left.file_hash.cmp(&right.file_hash))
    }

    pub(super) fn update_file_priority(&mut self, file_hash: &str, file_priority_score: i128) {
        for (key, session) in &mut self.sessions {
            if key.file_hash == file_hash {
                session.file_priority_score = file_priority_score;
            }
        }
    }

    /// Advise the dispatcher when to revisit the next uncommitted frame.
    /// This does not claim capacity. Actual chunks still reserve globally.
    pub(super) fn next_upload_send_at(&self) -> Option<Instant> {
        if self.config.upload_limit_bytes_per_sec == 0 {
            None
        } else {
            self.throttle_next_send_at
        }
    }

    pub(super) fn reserve_upload_payload(
        &mut self,
        byte_count: u64,
        now: Instant,
    ) -> Ed2kUploadThrottleReservation {
        if byte_count == 0 || self.config.upload_limit_bytes_per_sec == 0 {
            return Ed2kUploadThrottleReservation {
                delay: Duration::ZERO,
            };
        }
        let interval = upload_payload_interval(byte_count, self.config.upload_limit_bytes_per_sec);
        let scheduled_at = self
            .throttle_next_send_at
            .filter(|next_send_at| *next_send_at > now)
            .unwrap_or(now);
        self.throttle_next_send_at = Some(scheduled_at + interval);
        Ed2kUploadThrottleReservation {
            delay: scheduled_at.saturating_duration_since(now),
        }
    }

    pub(super) fn upload_payload_send_chunk_len(&self, packet_len: usize) -> usize {
        upload_payload_send_chunk_len(packet_len, self.config.upload_limit_bytes_per_sec)
    }

    fn status_for_key(&self, key: &Ed2kUploadSessionKey, now: Instant) -> Ed2kUploadSessionStatus {
        match self.sessions.get(key).map(|session| session.phase) {
            Some(Ed2kUploadSessionPhase::Waiting) => Ed2kUploadSessionStatus::Waiting {
                rank: self.rank_for_key(key, now),
            },
            Some(Ed2kUploadSessionPhase::Granted | Ed2kUploadSessionPhase::Uploading) => {
                Ed2kUploadSessionStatus::Granted
            }
            None => Ed2kUploadSessionStatus::Stale,
        }
    }

    fn rank_for_key(&self, key: &Ed2kUploadSessionKey, now: Instant) -> u16 {
        let Some(session) = self
            .sessions
            .get(key)
            .filter(|session| session.phase == Ed2kUploadSessionPhase::Waiting)
        else {
            return 0;
        };
        let target = self.waiting_sort_key(key, session, now);
        let mut found = false;
        let mut ahead = 0usize;
        // WHY: a rank reply needs a count, not a sorted copy of the queue.
        // Preserve stable waiting-order ties even at sequence saturation.
        for queued in &self.waiting_order {
            if queued == key {
                found = true;
                continue;
            }
            let Some(other) = self
                .sessions
                .get(queued)
                .filter(|session| session.phase == Ed2kUploadSessionPhase::Waiting)
            else {
                continue;
            };
            let order = self.waiting_sort_key(queued, other, now).cmp(&target);
            if order.is_lt() || (order.is_eq() && !found) {
                ahead += 1;
            }
        }
        if found {
            u16::try_from(ahead.saturating_add(1)).unwrap_or(u16::MAX)
        } else {
            0
        }
    }

    fn active_session_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|session| {
                matches!(
                    session.phase,
                    Ed2kUploadSessionPhase::Granted | Ed2kUploadSessionPhase::Uploading
                )
            })
            .count()
    }

    /// Resolve the queue entry of a (possibly reconnecting) peer the way the
    /// oracle resolves the same client (`CUpDownClient::Compare`,
    /// DownloadClient.cpp:275): when both sides know a user hash, the hash alone
    /// decides; otherwise fall back to the endpoint (IP + advertised TCP port).
    /// A returning peer may present a new server-assigned client id or connect
    /// from a new source port and must still re-attach to its persisted waiting
    /// entry (re-ask on the same queue entry, UploadQueue.cpp:1865-1869).
    fn session_key_for_peer(&self, peer: &Ed2kUploadPeerIdentity) -> Option<Ed2kUploadSessionKey> {
        self.sessions
            .keys()
            .find(|existing_key| same_upload_client(&existing_key.peer, peer))
            .cloned()
    }

    fn replace_waiting_key(
        &mut self,
        existing_key: &Ed2kUploadSessionKey,
        new_key: &Ed2kUploadSessionKey,
    ) {
        for queued in &mut self.waiting_order {
            if *queued == *existing_key {
                *queued = new_key.clone();
                return;
            }
        }
    }

    fn retire_session_key(&mut self, key: &Ed2kUploadSessionKey) {
        if let Some(session) = self.sessions.remove(key) {
            if let Some(promotion) = session.callback_promotion {
                promotion.cancel.cancel();
            }
            session.cancel.cancel();
        }
        self.waiting_order.retain(|queued| queued != key);
        self.pending_promotions.retain(|queued| queued != key);
        self.reset_elastic_if_vacant();
    }

    /// Apply the master `AddClientToQueue` firewalled-LowID callback guard
    /// (`UploadQueue.cpp:1815-1825`): when we are connected and firewalled, reject
    /// a non-Kad, non-downloading, non-friend, different-server candidate once the
    /// waiting queue already exceeds 50, to limit LowID-callback abuse.
    fn reject_firewalled_callback_admission(&self, key: &Ed2kUploadSessionKey) -> bool {
        let firewall_context = key.peer.firewall_context;
        admission::reject_firewalled_callback(admission::FirewalledCallbackAdmission {
            we_are_connected: firewall_context.we_are_connected,
            we_are_firewalled: firewall_context.we_are_firewalled,
            peer_has_kad_port: key.peer.kad_port != 0,
            // An inbound queued uploader is requesting from us, not downloading
            // from us, so it is never DS_NONE-exempt here (master DS_NONE check).
            peer_is_downloading_from_us: false,
            peer_is_friend: key.peer.friend_slot,
            peer_on_same_server: firewall_context.peer_on_same_server,
            waiting_count: self.waiting_session_count() as u64,
        })
    }

    /// Apply the master `AddClientToQueue` soft/hard combined-score queue limit.
    /// Returns `true` when the candidate must be refused.
    fn reject_queue_admission(
        &self,
        key: &Ed2kUploadSessionKey,
        file_priority_score: i128,
        credit_score_permille: i128,
        now: Instant,
    ) -> bool {
        let candidate_combined = admission::combined_file_prio_and_credit(
            file_priority_score,
            self.effective_credit_score(credit_score_permille),
        );
        admission::reject_soft_queue_candidate(admission::SoftQueueAdmission {
            waiting_count: self.waiting_session_count() as u64,
            soft_queue_size: self.config.soft_queue_size,
            has_friend_slot: key.peer.friend_slot,
            candidate_combined_score: candidate_combined,
            average_combined_score: self.average_combined_waiting_score(now),
        })
    }

    fn reject_per_ip_session_admission(
        &self,
        candidate_ip: IpAddr,
        live_same_ip_connections: usize,
        replacing: Option<&Ed2kUploadSessionKey>,
    ) -> bool {
        let mut connected_upload_sessions = 0usize;
        let mut disconnected_upload_sessions = 0usize;
        for (queued_key, session) in &self.sessions {
            if queued_key.peer.ip != candidate_ip || Some(queued_key) == replacing {
                continue;
            }
            if session.connected {
                connected_upload_sessions += 1;
            } else {
                disconnected_upload_sessions += 1;
            }
        }

        // Production callers register the candidate transport before it can
        // request a file, so remove that one connection. The max keeps direct
        // queue tests and non-socket harnesses honest without double-counting
        // connected upload sessions already represented by the registry.
        let other_live_connections = live_same_ip_connections.saturating_sub(1);
        let existing_same_ip_clients = other_live_connections
            .max(connected_upload_sessions)
            .saturating_add(disconnected_upload_sessions);
        admission::reject_per_ip_cap(existing_same_ip_clients)
    }

    /// Average combined file-priority-and-credit score across current waiters
    /// (master `GetAverageCombinedFilePrioAndCredit`). Returns 0 with no waiters.
    fn average_combined_waiting_score(&self, now: Instant) -> i128 {
        let _ = now;
        let mut sum: i128 = 0;
        let mut count: i128 = 0;
        for queued in &self.waiting_order {
            let Some(session) = self.sessions.get(queued) else {
                continue;
            };
            if session.phase != Ed2kUploadSessionPhase::Waiting {
                continue;
            }
            sum = sum.saturating_add(admission::combined_file_prio_and_credit(
                session.file_priority_score,
                self.effective_credit_score(session.credit_score_permille),
            ));
            count += 1;
        }
        if count == 0 { 0 } else { sum / count }
    }

    /// Drop waiting entries whose requested file is no longer shared (master
    /// `FindBestClientInQueue` waiting-list walk, UploadQueue.cpp:223: the purge
    /// condition also fires on `!GetFileByID(client->GetUploadFileID())`). Only
    /// the waiting queue is walked — the master never purges an active
    /// (`uploadinglist`) slot here — and the drop emits no slot event, mirroring
    /// the plain `RemoveFromWaitingQueue`. `shared_file_hashes` holds the
    /// lowercase-hex hashes we currently serve. Returns the purged waiter count.
    pub(super) fn purge_waiters_for_unshared_files(
        &mut self,
        shared_file_hashes: &std::collections::HashSet<String>,
    ) -> usize {
        let stale: Vec<Ed2kUploadSessionKey> = self
            .waiting_order
            .iter()
            .filter(|key| {
                self.sessions
                    .get(*key)
                    .is_some_and(|session| session.phase == Ed2kUploadSessionPhase::Waiting)
                    && !shared_file_hashes.contains(&key.file_hash.to_ascii_lowercase())
            })
            .cloned()
            .collect();
        for key in &stale {
            self.retire_session_key(key);
        }
        if !stale.is_empty() {
            self.waiting_order.retain(|key| !stale.contains(key));
        }
        stale.len()
    }

    pub(super) fn maintain(
        &mut self,
        shared_file_hashes: &std::collections::HashSet<String>,
        now: Instant,
    ) {
        self.purge_waiters_for_unshared_files(shared_file_hashes);
        self.reap_expired_sessions(now);
        self.promote_waiters(now);
    }

    fn trim_waiting_queue(&mut self, now: Instant) {
        while self.waiting_order.len() > self.config.waiting_capacity {
            let Some(evicted) = self.worst_waiting_key(now) else {
                return;
            };
            self.remove_waiting_key(&evicted);
        }
    }

    fn reap_expired_sessions(&mut self, now: Instant) {
        // Retire active slots before evaluating idle, churn or strike
        // penalties. The normal waiting timeout still applies offline.
        self.detach_cancelled_listener();
        self.observe_wire_progress(now);
        self.refresh_elastic_underfill(now);
        let replacement_waiting = self.unbanned_waiters(now).next().is_some();
        self.update_slow_upload_tracking(now, replacement_waiting);
        self.cooldown.purge_expired(now);
        // A callback timeout revokes only the wire attempt. The LowID client
        // never owned an active slot, so retain both its waiting score and its
        // missed-turn entitlement (stock `m_bAddNextConnect`). A late connect-
        // back may still claim an armed route, while a fresh ordinary reask may
        // consume the entitlement without losing queue position. Suppression
        // prevents blind callback retransmission.
        let expired_callback_keys = self
            .sessions
            .iter()
            .filter(|(_key, session)| {
                session.phase == Ed2kUploadSessionPhase::Waiting
                    && session
                        .callback_promotion
                        .as_ref()
                        .is_some_and(|promotion| {
                            promotion.rejected()
                                || promotion.deadline.is_some_and(|deadline| deadline <= now)
                        })
            })
            .map(|(key, _session)| key.clone())
            .collect::<Vec<_>>();
        for key in expired_callback_keys {
            let Some(session) = self.sessions.get_mut(&key) else {
                continue;
            };
            let Some(promotion) = session.callback_promotion.as_mut() else {
                continue;
            };
            if promotion.rejected() {
                promotion.route = None;
                promotion.shared = None;
            }
            promotion.cancel.cancel();
            promotion.deadline = None;
            session.callback_promotion_suppressed = true;
        }
        let active_before = self.active_session_count();
        let waiting_before = self.waiting_session_count();
        let expired = self
            .sessions
            .iter()
            .filter_map(|(key, session)| {
                // Active slots (Granted/Uploading) are reaped ONLY by the sustained-
                // underfill idle/slow recycle (MFC ShouldRecycleIdleUploadSlot), never
                // on a plain last-activity timer: the master keeps a live-but-idle
                // active client granted and drops a dead one via socket teardown (the
                // rust listener does the same via its connection idle timeout ->
                // release_session). Waiting entries are reaped on the waiting timeout.
                match session.phase {
                    Ed2kUploadSessionPhase::Waiting => (now
                        .saturating_duration_since(session.last_activity)
                        > self.config.waiting_timeout)
                        .then(|| (key.clone(), None)),
                    Ed2kUploadSessionPhase::Granted | Ed2kUploadSessionPhase::Uploading => session
                        .promotion_deadline
                        .is_some_and(|deadline| deadline <= now)
                        .then(|| self.recycle_diagnostics(session, now, "promotionTimeout"))
                        .or_else(|| {
                            self.underfilled_active_recycle_diagnostics(
                                session,
                                now,
                                replacement_waiting,
                            )
                        })
                        .or_else(|| self.session_cap_rotation_diagnostics(key, session, now))
                        .map(|diag| (key.clone(), Some(diag))),
                }
            })
            .collect::<Vec<_>>();
        for (key, recycle) in expired {
            let Some(recycle) = recycle else {
                // Waiting entry past the waiting timeout: a plain queue purge with no
                // slot event (mirrors MFC RemoveFromWaitingQueue).
                self.retire_session_key(&key);
                continue;
            };
            // An idle/slow active slot reclaimed under sustained underfill (MFC
            // activeNoRequestRecycle* / CheckForTimeOver): emit the recycle, then
            // requeue the peer -- unless it is banned (master bRequeue=false) or no
            // longer passes the queue-admission gates (AddClientToQueue re-gating),
            // which the master drops instead of re-queuing.
            super::diag_sched::upload_slot_recycled(
                &super::diag_sched::peer_label(key.peer.ip, key.peer.tcp_port),
                key.peer.user_hash,
                &key.file_hash,
                recycle.reason,
                recycle.slot_age_ms,
                recycle.idle_ms,
                recycle.uploaded_bytes,
                recycle.slot_rate_bytes_per_sec,
                active_before,
                waiting_before,
            );
            // Only the underfill recycles are bad-peer-shaped; a session-cap
            // rotation is fair scheduling of a productive slot (MFC logs those as
            // plain UlDl events, UploadQueue.cpp:2422/2452, with no bad-peer emit).
            if matches!(
                recycle.reason,
                "noRequestUnderfill" | "slowUnderfill" | "zeroUnderfill"
            ) {
                super::diag_bad_peer::upload_recycle(
                    &super::diag_sched::peer_label(key.peer.ip, key.peer.tcp_port),
                    key.peer.user_hash,
                    &key.file_hash,
                    recycle.reason,
                );
            }
            // Seed upload anti-abuse cooldowns for reclaimed weak slots. A
            // drained no-request peer gets a short productive cooldown after a
            // useful burst, or strike escalation/ban when it never reached the
            // productive payload floor. Slow and zero-rate slots get the normal
            // slow-upload cooldown. Session-cap rotation is fair scheduling and
            // is never penalised.
            let budget = self.config.upload_limit_bytes_per_sec;
            let mut force_drop = false;
            match recycle.reason {
                "promotionTimeout" => {
                    self.cooldown.set_churn_cooldown(
                        (&key.peer).into(),
                        key.peer.friend_slot,
                        budget,
                        now,
                    );
                    force_drop = true;
                }
                "noRequestUnderfill" => {
                    let productive =
                        recycle.uploaded_bytes >= self.productive_no_request_payload_bytes();
                    let outcome = self.cooldown.register_no_request_recycle(
                        (&key.peer).into(),
                        key.peer.friend_slot,
                        budget,
                        now,
                        productive,
                    );
                    if let Some(hash) = outcome.ban_user_hash {
                        if let Some(store) = self.ban_store.as_ref() {
                            store.ban_at(None, Some(hash), now);
                        }
                        force_drop = true;
                    }
                }
                "slowUnderfill" | "zeroUnderfill" => {
                    self.cooldown.set_slow_cooldown(
                        (&key.peer).into(),
                        key.peer.friend_slot,
                        budget,
                        now,
                    );
                }
                _ => {}
            }
            let (file_priority_score, credit_score_permille) = self
                .sessions
                .get(&key)
                .map(|session| (session.file_priority_score, session.credit_score_permille))
                .unwrap_or_default();
            // A banned offender is dropped, not requeued (oracle bRequeue=false
            // for `client->Ban(...); return true;`). The cooldown itself does NOT
            // drop the peer: it stays on the waiting list, just skipped for
            // promotion until the cooldown expires.
            let requeue = !force_drop
                && !self.peer_is_banned(&key.peer, now)
                && !self.reject_queue_admission(
                    &key,
                    file_priority_score,
                    credit_score_permille,
                    now,
                )
                && !self.reject_firewalled_callback_admission(&key);
            if !requeue {
                self.retire_session_key(&key);
                continue;
            }
            // Demote to the BACK of the waiting queue (mirroring MFC
            // SendOutOfPartReqsAndAddToWaitingQueue): the slot is freed for a waiter,
            // but the peer keeps its queue entry + open connection (the listener sees
            // Waiting, not Stale, so it sends OP_OUTOFPARTREQS + queue rankings rather
            // than closing and shedding upload demand). upload_slot_closed(reason =
            // slot_recycled) mirrors the master's per-recycle RemoveFromUploadQueue
            // close. queued_at/last_activity reset so a re-promotion earns a fresh
            // granted window and the waiting timeout counts from the requeue; a fresh
            // sequence orders it after existing waiters; the finished upload stint is
            // cleared so it does not skew the active upload-rate accounting.
            super::diag_sched::upload_slot_closed(
                &super::diag_sched::peer_label(key.peer.ip, key.peer.tcp_port),
                key.peer.user_hash,
                &key.file_hash,
                "slot_recycled",
            );
            let waiting_sequence = self.take_waiting_sequence();
            if let Some(session) = self.sessions.get_mut(&key) {
                session.phase = Ed2kUploadSessionPhase::Waiting;
                // WHY: re-promotion starts a fresh upload stint. In-flight work
                // prevents recycling, so an accepted request cannot cross reset.
                session
                    .activity
                    .accepted_payload
                    .store(false, Ordering::Relaxed);
                session.promotion_deadline = None;
                session.queued_at = now;
                session.reset_wait_evidence(now);
                session.last_activity = now;
                session.last_request_at = None;
                session.upload_started_at = None;
                session.uploaded_bytes = 0;
                session.queued_ranges.clear();
                session.request_generation = 0;
                session.served_ranges.clear();
                session.rate_meter.reset();
                session.accumulated_slow_upload = Duration::ZERO;
                session.accumulated_zero_upload = Duration::ZERO;
                session.last_slow_upload_sample_at = Some(now);
                session.waiting_sequence = waiting_sequence;
            }
            self.waiting_order.push(key);
        }
        self.trim_waiting_queue(now);
        self.promote_waiters(now);
    }

    fn underfilled_active_recycle_diagnostics(
        &self,
        session: &Ed2kUploadSessionEntry,
        now: Instant,
        replacement_waiting: bool,
    ) -> Option<Ed2kUploadRecycleDiagnostics> {
        if !matches!(
            session.phase,
            Ed2kUploadSessionPhase::Granted | Ed2kUploadSessionPhase::Uploading
        ) {
            return None;
        }
        if session.activity.in_flight_work.load(Ordering::Acquire) != 0 {
            return None;
        }
        if !session.connected {
            // A disconnected grant is waiting for the promote dial/callback
            // deadline, not for payload requests on a socket it does not have.
            return None;
        }
        // The slow/idle recycle path keys off the 2 s sustained-underfill window
        // (oracle HasSustainedBroadbandUnderfill, UploadQueue.cpp:1047-1050 via
        // ShouldTrackSlowUploadSlots, :1114), NOT the 10 s elastic-open window: a
        // slow/idle uploader is recycled + sent OP_OUTOFPARTREQS ~8 s sooner.
        //
        // RUST-PAR-021 Upload-GAP6: the recycle signal is SLOT scarcity, not
        // merely a spare byte budget. The oracle always derives from a finite
        // GetConfiguredUploadBudgetBytesPerSec = GetMaxUpload()*1024
        // (UploadQueue.cpp:981-986, which explicitly notes "no ... unlimited
        // upload mode left in slot control"), so ShouldRecycleIdleUploadSlot's
        // HasSustainedBroadbandUnderfill gate is effectively always satisfied
        // under sparse public demand and the decision falls to the waiter/slot
        // scarcity of HasNoRequestUploadReplacementPressure (:1570). This fork DOES
        // have an unlimited mode (upload_limit == 0); there the byte-budget
        // underfill can never be computed, so `recycle_underfill_signal_ready`
        // treats infinite bandwidth as PERMANENTLY underfilled -- the faithful
        // reading of the oracle's underfill line when the budget is unbounded --
        // and the anti-abuse keys purely on slot occupancy (an active slot-holder,
        // guaranteed by the phase above) plus unbanned waiter presence (the guard
        // below). This restores the no-request/slow recycle + strike/cooldown/ban
        // path under unlimited upload without touching the bandwidth-limited case.
        if !replacement_waiting || !self.recycle_underfill_signal_ready(now) {
            return None;
        }
        let rate = upload_speed_bytes_per_sec(session, now);
        let request_idle_for = session.last_request_at.map_or_else(
            || now.saturating_duration_since(session.queued_at),
            |last_request| now.saturating_duration_since(last_request),
        );
        let drained_no_request = rate <= self.slow_upload_threshold_bytes_per_sec()
            && request_idle_for >= self.config.granted_timeout
            && now.saturating_duration_since(session.queued_at) >= self.config.granted_timeout;
        if drained_no_request {
            // A productive burst is allowed the normal warm-up before its
            // drained pipeline is recycled. An unproductive grab-and-idle slot
            // uses the shorter no-request grace immediately.
            let productive = session.uploaded_bytes >= self.productive_no_request_payload_bytes();
            if productive && now.saturating_duration_since(session.queued_at) < SLOW_UPLOAD_WARMUP {
                return None;
            }
            if !self.has_no_request_replacement_pressure(now) {
                return None;
            }
            return Some(self.recycle_diagnostics(session, now, "noRequestUnderfill"));
        }

        if now.saturating_duration_since(session.queued_at) < SLOW_UPLOAD_WARMUP {
            return None;
        }
        if session.accumulated_zero_upload >= self.config.granted_timeout {
            return Some(self.recycle_diagnostics(session, now, "zeroUnderfill"));
        }
        (session.accumulated_slow_upload >= self.config.upload_timeout)
            .then(|| self.recycle_diagnostics(session, now, "slowUnderfill"))
    }

    /// Whether a drained no-request slot has a concrete replacement to recycle
    /// toward (oracle `HasNoRequestUploadReplacementPressure`, UploadQueue.cpp:1570
    /// / UploadQueueSeams.h:162): a non-cooled ADMISSIBLE waiter, OR a cooldown-
    /// PROBE candidate (a waiter under an active probeable no-request cooldown).
    /// When every waiter carries only a hard churn/slow cooldown (never probeable)
    /// and none is admissible -- or the queue is empty -- there is no replacement
    /// pressure and the caller retains the idle holder unstricken. The probe
    /// existence is checked with `open_base_slot_underfill = true` because a
    /// no-request recycle frees exactly the slot the probe would fill, so the
    /// candidate's existence must not be gated on the slot the recycle is about to
    /// open.
    fn has_no_request_replacement_pressure(&self, now: Instant) -> bool {
        self.unbanned_waiters(now).any(|key| {
            let peer = (&key.peer).into();
            !self.cooldown.is_cooled(peer, key.peer.friend_slot, now)
                || self.cooldown.can_probe(peer, now, true)
        })
    }

    /// Session rotation caps (oracle `CheckForTimeOver`, UploadQueue.cpp:2407-2467):
    /// a slot past its per-session transferred-bytes cap (default 90% of the file)
    /// or wall-clock time cap (default 7200 s) is recycled through the shared
    /// OUTOFPARTREQS + requeue-at-tail path. Gating mirrors the fork's broadband
    /// slot controller: rotate only when a queued replacement is available, and
    /// retain a productive slot while the upload line is underfilled
    /// (`ShouldRotateBroadbandLimitedUploadSession`, UploadQueueSeams.h:677-685).
    fn session_cap_rotation_diagnostics(
        &self,
        key: &Ed2kUploadSessionKey,
        session: &Ed2kUploadSessionEntry,
        now: Instant,
    ) -> Option<Ed2kUploadRecycleDiagnostics> {
        if session.activity.in_flight_work.load(Ordering::Acquire) != 0 {
            return None;
        }
        // Friend slots are exempt from every session rotation (oracle
        // CheckForTimeOver early return, UploadQueue.cpp:2303-2304).
        if key.peer.friend_slot {
            return None;
        }
        // Byte cap: one session may transfer up to the configured percent of the
        // file (trigger `GetQueueSessionPayloadUp() > limit`, UploadQueue.cpp:2411).
        let over_transfer = self
            .session_transfer_limit_bytes(session)
            .is_some_and(|limit| session.uploaded_bytes > limit);
        // Time cap: rotate a slot session past the configured wall-clock age
        // (`GetUpStartTimeDelay() > SEC2MS(limit)`, UploadQueue.cpp:2441).
        // `queued_at` is the slot-grant time for an active session (reset on
        // promotion), the analog of the oracle's per-session UpStartTime.
        let over_time = !self.config.session_time_limit.is_zero()
            && now.saturating_duration_since(session.queued_at) > self.config.session_time_limit;
        if !over_transfer && !over_time {
            return None;
        }
        // Oracle bNeedsReplacement is `ForceNewClient()` (a waiting admission
        // candidate exists and slot policy would start another upload,
        // UploadQueue.cpp:2412/2442). Under this queue's eager `promote_waiters`
        // model the capacity half is saturated by construction (active == the
        // effective limit whenever a waiter exists), so the surviving condition
        // is replacement availability. A cooled-only waiting queue is NOT a
        // replacement -- rotating a productive capped slot for a peer that cannot
        // be promoted (all cooled, no probe) would idle the slot -- so the
        // admissible selection gates the rotation (RUST-PAR-020 U-GAP3).
        self.best_admissible_waiting_key(now, false)?;
        // Retain a productive capped slot while the upload line is underfilled:
        // rotating known throughput for an unknown replacement would widen the
        // underfill (UploadQueueSeams.h:683-684). `underfill_since` is refreshed
        // by the caller, so `is_some` is the instantaneous underfill state
        // (oracle IsBroadbandUploadUnderfilled).
        if self.underfill_since.is_some()
            && upload_speed_bytes_per_sec(session, now)
                >= self.productive_upload_threshold_bytes_per_sec()
        {
            return None;
        }
        Some(self.recycle_diagnostics(
            session,
            now,
            if over_transfer {
                "sessionTransferLimit"
            } else {
                "sessionTimeLimit"
            },
        ))
    }

    /// Per-session transferred-bytes cap (oracle
    /// `ResolveSessionTransferLimitBytes` percent-of-file mode,
    /// UploadQueue.cpp:137-149): `ceil(file_size * percent / 100)`. `None` when
    /// the cap is disabled or the file size is unknown (the oracle's NULL-file
    /// early return).
    fn session_transfer_limit_bytes(&self, session: &Ed2kUploadSessionEntry) -> Option<u64> {
        let percent = u64::from(self.config.session_transfer_percent.min(100));
        if percent == 0 || session.file_size == 0 {
            return None;
        }
        Some(session.file_size.saturating_mul(percent).saturating_add(99) / 100)
    }

    /// Productive-rate bar a capped session must beat to be retained while the
    /// upload line is underfilled (oracle `GetSlowUploadRateThreshold`,
    /// UploadQueue.cpp:1070-1078: target-per-slot x the default slow-upload
    /// threshold factor 0.75, floored at 1 KiB/s).
    fn productive_upload_threshold_bytes_per_sec(&self) -> u64 {
        self.slow_upload_threshold_bytes_per_sec()
    }

    fn timeout_recycle_diagnostics(
        &self,
        session: &Ed2kUploadSessionEntry,
        now: Instant,
    ) -> Ed2kUploadRecycleDiagnostics {
        let reason = match session.phase {
            Ed2kUploadSessionPhase::Waiting => "waitingTimeout",
            Ed2kUploadSessionPhase::Granted => "grantedTimeout",
            Ed2kUploadSessionPhase::Uploading => "uploadTimeout",
        };
        self.recycle_diagnostics(session, now, reason)
    }

    fn recycle_diagnostics(
        &self,
        session: &Ed2kUploadSessionEntry,
        now: Instant,
        reason: &'static str,
    ) -> Ed2kUploadRecycleDiagnostics {
        Ed2kUploadRecycleDiagnostics {
            reason,
            slot_age_ms: now
                .saturating_duration_since(session.queued_at)
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX),
            idle_ms: now
                .saturating_duration_since(session.last_activity)
                .as_millis()
                .try_into()
                .unwrap_or(u64::MAX),
            uploaded_bytes: session.uploaded_bytes,
            slot_rate_bytes_per_sec: upload_speed_bytes_per_sec(session, now),
        }
    }

    fn promote_waiters(&mut self, now: Instant) {
        if self.detach_cancelled_listener() {
            return;
        }
        self.refresh_elastic_underfill(now);
        // Bound each maintenance pass to one new callback attempt. Retained
        // missed-turn entitlements do not block later passes from selecting a
        // different detached LowID waiter; HELLO claim independently caps the
        // temporary active-slot overflow to one.
        let mut armed_callback_this_pass = false;
        while self.active_session_count() < self.effective_active_slot_limit(now) {
            // Slot-open pacing: below the busy-pipe datarate the fork opens at most
            // one new slot per second (oracle Process opens ONE client per tick via
            // ForceNewClient, UploadQueue.cpp:821-823/972). Defer the remaining free
            // slots to a later tick instead of bursting the whole backlog at once.
            if !self.slot_open_paced(now) {
                break;
            }
            let Some(next_key) = self.best_admissible_waiting_key(now, !armed_callback_this_pass)
            else {
                break;
            };
            let detached_low_id = self.sessions.get(&next_key).is_some_and(|session| {
                !session.connected && next_key.peer.client_id.is_some_and(is_low_id_client_id)
            });
            if detached_low_id {
                let generation = self.next_promotion_generation;
                self.next_promotion_generation =
                    self.next_promotion_generation.wrapping_add(1).max(1);
                let Some(session) = self.sessions.get_mut(&next_key) else {
                    continue;
                };
                session.callback_promotion = Some(Ed2kUploadCallbackPromotion {
                    generation,
                    deadline: None,
                    cancel: CancellationToken::new(),
                    route: None,
                    shared: None,
                });
                if !self.pending_promotions.contains(&next_key) {
                    self.pending_promotions.push(next_key);
                }
                armed_callback_this_pass = true;
                // The callback entitlement does not consume or pace a base slot.
                // Continue so a connected (or directly dialable HighID) waiter
                // can use the open slot in the same maintenance pass.
                continue;
            }
            self.waiting_order.retain(|queued| queued != &next_key);
            let Some(next_session) = self.sessions.get_mut(&next_key) else {
                continue;
            };
            if let Some(promotion) = next_session.callback_promotion.take() {
                promotion.cancel.cancel();
            }
            next_session.callback_promotion_suppressed = false;
            next_session.promotion_deadline = None;
            next_session.last_activity = now;
            // Fresh granted window on promotion: without this a waiter promoted long
            // after it queued is immediately eligible for the no-request recycle
            // (which keys off queued_at), which — now that a recycled peer is demoted
            // back to the queue rather than dropped — would thrash promote/recycle
            // between the two peers.
            next_session.start_granted_stint(now);
            next_session.last_request_at = None;
            next_session.accumulated_slow_upload = Duration::ZERO;
            next_session.accumulated_zero_upload = Duration::ZERO;
            next_session.last_slow_upload_sample_at = Some(now);
            if !next_session.connected && !self.pending_promotions.contains(&next_key) {
                // Slot granted to a waiter with no live connection: it needs an
                // OUTBOUND connect + OP_ACCEPTUPLOADREQ (master AddUpNextClient
                // US_CONNECTING -> TryToConnect, UploadQueue.cpp:327-361). Queue
                // it for the promote-connect driver; a failed connect drops the
                // grant like the master's failed TryToConnect path.
                self.pending_promotions.push(next_key);
            }
            // Stamp the slot-open pacing clock (oracle m_nLastStartUpload,
            // UploadQueue.cpp:370): stamped for the connect-out grant too, so the
            // disconnected-waiter promotions stagger 1/sec just like inline grants.
            self.note_slot_open(now);
        }
    }

    /// One-slot-per-second slot-open pacing (oracle `ForceNewClient` gate,
    /// UploadQueue.cpp:969-972). Returns whether a NEW upload slot may open now:
    /// - always while below `MIN_UP_CLIENTS_ALLOWED` base slots (the fork fills the
    ///   minimum immediately, before the 1/sec gate);
    /// - always once the aggregate upload datarate is at/above the busy-pipe
    ///   threshold (the fork bypasses the 1/sec cap and lets slots burst);
    /// - otherwise only once at least one second has elapsed since the last grant
    ///   (`m_nLastStartUpload + SEC2MS(1)`).
    fn slot_open_paced(&self, now: Instant) -> bool {
        if self.active_session_count() < MIN_UP_CLIENTS_ALLOWED {
            return true;
        }
        if self.upload_rate_bytes_per_sec(now) >= UPLOAD_SLOT_OPEN_BURST_DATARATE_BYTES_PER_SEC {
            return true;
        }
        match self.last_slot_open {
            None => true,
            Some(last) => now.saturating_duration_since(last) >= UPLOAD_SLOT_OPEN_MIN_INTERVAL,
        }
    }

    fn ranked_waiting_keys(&self, now: Instant) -> Vec<&Ed2kUploadSessionKey> {
        let mut ranked = self
            .waiting_order
            .iter()
            .filter(|key| {
                self.sessions
                    .get(*key)
                    .is_some_and(|session| session.phase == Ed2kUploadSessionPhase::Waiting)
            })
            .collect::<Vec<_>>();
        ranked.sort_by_key(|key| {
            let session = self
                .sessions
                .get(*key)
                .expect("ranked waiter must exist in session map");
            self.waiting_sort_key(key, session, now)
        });
        ranked
    }

    fn waiting_sort_key(
        &self,
        key: &Ed2kUploadSessionKey,
        session: &Ed2kUploadSessionEntry,
        now: Instant,
    ) -> (std::cmp::Reverse<i128>, u64) {
        (
            std::cmp::Reverse(self.waiting_score(key, session, now)),
            session.waiting_sequence,
        )
    }

    /// Best waiter eligible for a slot grant, applying the RUST-PAR-020 U-GAP3
    /// cooldown gate (oracle `FindBestClientInQueue`, UploadQueue.cpp:201-257):
    /// the highest-score waiter without an active upload cooldown.
    /// When every eligible waiter is cooled down, fall back to the cooldown
    /// PROBE -- the best probeable no-request-cooldown waiter -- but only while a
    /// base slot would otherwise idle behind the cooled-only queue
    /// (`cooldownProbeClient`, :235-243,257). Rank display is unaffected: a
    /// cooled waiter keeps its queue rank, it is only skipped for promotion.
    fn best_admissible_waiting_key(
        &self,
        now: Instant,
        allow_detached_low_id: bool,
    ) -> Option<Ed2kUploadSessionKey> {
        // Counting active sessions scans the session map. Do it at most once,
        // and only if a cooldown probe could win.
        let allow_probe = std::cell::LazyCell::new(|| self.open_base_slot_underfill());
        let mut best = None;
        for key in &self.waiting_order {
            let Some(session) = self.sessions.get(key) else {
                continue;
            };
            if session.phase != Ed2kUploadSessionPhase::Waiting {
                continue;
            }
            let peer = (&key.peer).into();
            let remaining = if key.peer.friend_slot {
                None
            } else {
                self.cooldown.cooldown_remaining(peer, now)
            };
            // None (ordinary) precedes every probe. Break equal cooldowns by
            // queue rank and keep the first exact tie if sequence numbers saturate.
            let priority = (remaining, self.waiting_sort_key(key, session, now));
            if best.is_some_and(|(current, _)| priority >= current) {
                continue;
            }
            if remaining.is_some() && !self.cooldown.can_probe(peer, now, *allow_probe) {
                continue;
            }
            // Only a potential winner needs the live ban and catalog checks.
            if self.waiter_is_selectable(key, session, allow_detached_low_id, now) {
                best = Some((priority, key));
            }
        }
        best.map(|(_, key)| key.clone())
    }

    fn waiter_is_selectable(
        &self,
        key: &Ed2kUploadSessionKey,
        session: &Ed2kUploadSessionEntry,
        allow_detached_low_id: bool,
        now: Instant,
    ) -> bool {
        // WHY: an operator ban can arrive after HELLO. Leave the waiter visible
        // to the existing Unban action while excluding it from promotion.
        if self.peer_is_banned(&key.peer, now) || !self.catalog_allows_waiting_file(key) {
            return false;
        }
        if session.connected {
            return true;
        }
        if session.callback_promotion.is_some() || session.callback_promotion_suppressed {
            return false;
        }
        allow_detached_low_id || !key.peer.client_id.is_some_and(is_low_id_client_id)
    }

    fn catalog_allows_waiting_file(&self, key: &Ed2kUploadSessionKey) -> bool {
        if let Some(catalog) = &self.shared_catalog {
            let Some(catalog) = catalog.upgrade() else {
                return false;
            };
            let Ok(catalog) = catalog.try_read() else {
                return false;
            };
            let Ok(hash) = key.file_hash.parse::<emulebb_kad_proto::Ed2kHash>() else {
                return false;
            };
            // WHY: promotion also runs outside maintenance. Borrow the current
            // projection without blocking or retaining another eligibility set.
            if !catalog
                .entry_by_hash(&hash)
                .is_some_and(|entry| entry.is_servable())
                || catalog.eligibility().is_some_and(|provider| {
                    provider.publication_is_faulted()
                        || provider.stripe_snapshot(&[hash.0]).is_none()
                })
            {
                return false;
            }
        }
        true
    }

    /// Whether a base upload slot would idle behind an all-cooled waiting queue,
    /// gating the cooldown probe (oracle
    /// `HasOpenBaseUploadSlotDuringBroadbandUnderfill`, UploadQueueSeams.h:129).
    /// Requires spare room below the base slot target AND an underfilled pipe;
    /// with no configured budget any idle base slot qualifies, so an all-cooled
    /// queue never permanently starves an open slot.
    fn open_base_slot_underfill(&self) -> bool {
        let base_slots = self.base_slot_limit();
        if self.active_session_count() >= base_slots {
            return false;
        }
        self.config.upload_limit_bytes_per_sec == 0 || self.underfill_since.is_some()
    }

    fn worst_waiting_key(&self, now: Instant) -> Option<Ed2kUploadSessionKey> {
        self.ranked_waiting_keys(now)
            .last()
            .map(|key| (*key).clone())
    }

    fn remove_waiting_key(&mut self, key: &Ed2kUploadSessionKey) {
        self.retire_session_key(key);
    }

    fn effective_credit_score(&self, verified_credit: i128) -> i128 {
        if self.config.credit_system_enabled {
            verified_credit
        } else {
            DEFAULT_CREDIT_SCORE_PERMILLE
        }
    }

    fn waiting_score(
        &self,
        key: &Ed2kUploadSessionKey,
        session: &Ed2kUploadSessionEntry,
        now: Instant,
    ) -> i128 {
        let low_id = key.peer.client_id.is_some_and(is_low_id_client_id);
        score::waiting_score(score::UploadScoreInputs {
            waiting_seconds: session.waiting_age_at(now).as_secs() as i128,
            // Master friend-slot fast path excludes LowID; the friend-slot bonus
            // is added by the score function, the zeroing modifiers take priority.
            friend_slot: key.peer.friend_slot && !low_id,
            file_priority_score: session.file_priority_score,
            credit_score_permille: self.effective_credit_score(session.credit_score_permille),
            modifiers: session.score_modifiers,
        })
    }

    fn take_waiting_sequence(&mut self) -> u64 {
        let sequence = self.next_waiting_sequence;
        self.next_waiting_sequence = self.next_waiting_sequence.saturating_add(1);
        sequence
    }

    // WHY: banned waiters stay visible for Unban but cannot take a slot.
    // Counting them as demand can repeatedly recycle and ban the only uploader.
    fn unbanned_waiters(&self, now: Instant) -> impl Iterator<Item = &Ed2kUploadSessionKey> {
        self.waiting_order.iter().filter(move |key| {
            self.sessions
                .get(*key)
                .is_some_and(|session| session.phase == Ed2kUploadSessionPhase::Waiting)
                && !self.peer_is_banned(&key.peer, now)
        })
    }

    fn waiting_session_count(&self) -> usize {
        self.sessions
            .values()
            .filter(|session| session.phase == Ed2kUploadSessionPhase::Waiting)
            .count()
    }

    /// The number of clients associated with a shared file's upload set, the
    /// oracle's `CKnownFile::GetQueuedCount()` = `m_ClientUploadList.GetCount()`
    /// (KnownFile.h:77). Every peer that has requested this file is on that list
    /// (`SetUploadFileID` -> `AddUploadingClient`, UploadClient.cpp:583-585),
    /// whether waiting for a slot or actively uploading, so we count all sessions
    /// for the hash regardless of phase. Feeds the auto-upload-priority dynamic
    /// tier (`UpdateAutoUpPriority`, KnownFile.cpp:1377-1392).
    pub(super) fn upload_client_count_for_file(&self, file_hash: &str) -> u64 {
        self.sessions
            .keys()
            .filter(|key| key.file_hash == file_hash)
            .count() as u64
    }

    fn base_slot_limit(&self) -> usize {
        self.config.base_slots.clamp(1, MAX_UP_CLIENTS_ALLOWED)
    }

    fn elastic_slot_allowance(&self) -> usize {
        let percent = self.config.elastic_percent.min(100) as usize;
        let base_slots = self.base_slot_limit();
        base_slots
            .saturating_mul(percent)
            .div_ceil(100)
            .min(MAX_UP_CLIENTS_ALLOWED - base_slots)
    }

    fn effective_active_slot_limit(&self, now: Instant) -> usize {
        let base_slots = self.base_slot_limit();
        if self.elastic_underfill_ready(now) {
            base_slots.saturating_add(self.elastic_slot_allowance())
        } else {
            base_slots
        }
    }

    fn elastic_underfill_ready(&self, now: Instant) -> bool {
        self.elastic_slot_allowance() != 0
            && self.elastic_since.is_some_and(|since| {
                now.saturating_duration_since(since) >= self.config.elastic_underfill
            })
    }

    /// Slow-slot recycling measures only spare bandwidth. Occupancy and
    /// replacement pressure are checked separately by the recycling path.
    fn sustained_recycle_underfill_ready(&self, now: Instant) -> bool {
        self.config.upload_limit_bytes_per_sec != 0
            && self.underfill_since.is_some_and(|underfill_since| {
                now.saturating_duration_since(underfill_since) >= SLOW_RECYCLE_UNDERFILL_WINDOW
            })
    }

    /// Whether the slow/idle active-slot RECYCLE signal is ready (RUST-PAR-021
    /// Upload-GAP6). Under a configured upload budget this is exactly the oracle's
    /// 2 s sustained bandwidth underfill (`sustained_recycle_underfill_ready`,
    /// `HasSustainedBroadbandUnderfill`, UploadQueue.cpp:1047-1050) -- the
    /// bandwidth-limited case is unchanged. Under this fork's unlimited upload
    /// mode (`upload_limit == 0`, which the oracle never has: it always derives
    /// from a finite `GetConfiguredUploadBudgetBytesPerSec`, UploadQueue.cpp:981-986)
    /// the spare byte budget cannot be computed, so infinite bandwidth is treated
    /// as permanently underfilled. The real scarcity is then the finite slot count
    /// (`GetSoftMaxUploadSlots`): an idle/no-request holder occupying a slot a
    /// waiter wants is always replacement-pressured. The caller has already
    /// established the active (slot-holding) phase and the non-empty waiting queue,
    /// so returning `true` here confines the unlimited-mode recycle to precisely
    /// the slot-scarcity case (a waiter denied a slot by an idle holder), matching
    /// the oracle's waiter-driven `HasNoRequestUploadReplacementPressure` (:1570).
    fn recycle_underfill_signal_ready(&self, now: Instant) -> bool {
        if self.config.upload_limit_bytes_per_sec == 0 {
            return true;
        }
        self.sustained_recycle_underfill_ready(now)
    }

    fn has_spare_bandwidth(&self, rate: u64) -> bool {
        self.config.upload_limit_bytes_per_sec.saturating_sub(rate)
            >= self.config.elastic_underfill_bytes_per_sec
    }

    // At these mutation boundaries every waiter has exactly one ordered
    // key, including detached LowID callback candidates. Avoid another scan
    // through the whole waiting list on every payload sample.
    fn base_is_full(&self) -> bool {
        self.sessions.len().saturating_sub(self.waiting_order.len()) >= self.base_slot_limit()
    }

    fn reset_elastic_if_vacant(&mut self) {
        if !self.base_is_full() {
            self.elastic_since = None;
        }
    }

    fn note_slot_open(&mut self, now: Instant) {
        self.last_slot_open = Some(now);
        if self.underfill_since.is_some() && self.base_is_full() {
            self.elastic_since.get_or_insert(now);
        }
    }

    fn refresh_elastic_underfill(&mut self, now: Instant) {
        if self.config.upload_limit_bytes_per_sec != 0
            && self.has_spare_bandwidth(self.upload_rate_bytes_per_sec(now))
        {
            self.underfill_since.get_or_insert(now);
            // aMule 64aeed6c: a fresh set of base uploaders needs the
            // full configured interval to reach speed before adding slots.
            if self.base_is_full() {
                self.elastic_since.get_or_insert(now);
            } else {
                self.elastic_since = None;
            }
        } else {
            self.underfill_since = None;
            self.elastic_since = None;
        }
    }

    /// Aggregate upload datarate: the 30 s sliding-window meter (oracle
    /// `CUploadQueue::datarate` computed from `average_ur_hist`,
    /// UploadQueue.cpp:2761-2764). This is the value the oracle's `ForceNewClient`
    /// pace gate (`datarate < 102400`, UploadQueue.cpp:972) and
    /// `IsBroadbandUploadUnderfilled` (via `GetToNetworkDatarate`,
    /// UploadQueue.cpp:1034) read -- NOT a lifetime cumulative average.
    fn upload_rate_bytes_per_sec(&self, now: Instant) -> u64 {
        self.aggregate_rate_meter.rate_bytes_per_sec(now)
    }

    fn observe_wire_progress(&mut self, now: Instant) {
        for session in self.sessions.values_mut() {
            let current = session.activity.wire_progress_bytes.load(Ordering::Acquire);
            if current != session.observed_wire_progress_bytes {
                session.observed_wire_progress_bytes = current;
                session.last_activity = now;
            }
        }
    }

    fn update_slow_upload_tracking(&mut self, now: Instant, replacement_waiting: bool) {
        let should_track = replacement_waiting
            && self.recycle_underfill_signal_ready(now)
            && self.active_session_count() >= self.effective_active_slot_limit(now);
        let threshold = self.slow_upload_threshold_bytes_per_sec();

        for session in self.sessions.values_mut() {
            if !matches!(
                session.phase,
                Ed2kUploadSessionPhase::Granted | Ed2kUploadSessionPhase::Uploading
            ) || !should_track
            {
                session.accumulated_slow_upload = Duration::ZERO;
                session.accumulated_zero_upload = Duration::ZERO;
                session.last_slow_upload_sample_at = Some(now);
                continue;
            }

            let warmup_ends = session.queued_at + SLOW_UPLOAD_WARMUP;
            if now < warmup_ends {
                session.accumulated_slow_upload = Duration::ZERO;
                session.accumulated_zero_upload = Duration::ZERO;
                session.last_slow_upload_sample_at = Some(now);
                continue;
            }

            let sample_from = session
                .last_slow_upload_sample_at
                .unwrap_or(now)
                .max(warmup_ends);
            session.last_slow_upload_sample_at = Some(now);
            let elapsed = now.saturating_duration_since(sample_from);
            if elapsed.is_zero() {
                continue;
            }

            let rate = upload_speed_bytes_per_sec(session, now);
            if rate == 0 {
                session.accumulated_zero_upload =
                    session.accumulated_zero_upload.saturating_add(elapsed);
                session.accumulated_slow_upload =
                    session.accumulated_slow_upload.saturating_add(elapsed);
            } else if rate < threshold {
                session.accumulated_slow_upload =
                    session.accumulated_slow_upload.saturating_add(elapsed);
                session.accumulated_zero_upload =
                    session.accumulated_zero_upload.saturating_sub(elapsed);
            } else {
                session.accumulated_slow_upload =
                    session.accumulated_slow_upload.saturating_sub(elapsed);
                session.accumulated_zero_upload =
                    session.accumulated_zero_upload.saturating_sub(elapsed);
            }
        }
    }

    fn slow_upload_threshold_bytes_per_sec(&self) -> u64 {
        let target_per_slot = self.config.elastic_underfill_bytes_per_sec;
        if target_per_slot == 0 {
            return 3 * 1024;
        }
        target_per_slot
            .saturating_mul(3)
            .saturating_div(4)
            .max(1024)
    }

    fn productive_no_request_payload_bytes(&self) -> u64 {
        super::ED2K_EMBLOCK_SIZE.max(self.config.elastic_underfill_bytes_per_sec)
    }
}

/// KnownFile.cpp::UpdatePartsInfo uses the rarest part frequency plus
/// ourselves as one sample, then the upper median (<20 reports) or the
/// 75th percentile. Keep a zero report as a sample, like stock. Count
/// physical part zero and exclude the exact-multiple protocol padding bit.
fn estimate_complete_sources(observations: &[(&[bool], u16)], remaining_parts: &mut usize) -> u32 {
    let Some((first, _)) = observations.first() else {
        return 1;
    };
    let parts = first.len();
    let cost = parts.saturating_mul(observations.len());
    if parts == 0 || parts > usize::from(u16::MAX) || cost > *remaining_parts {
        return 1;
    }
    *remaining_parts -= cost;
    let mut availability = vec![0_u16; parts];
    let mut reports = Vec::with_capacity(observations.len() + 1);
    for &(bitmap, report) in observations {
        for (count, &present) in availability.iter_mut().zip(bitmap) {
            *count = count.saturating_add(u16::from(present));
        }
        // Both stock and aMule discard larger Kad availability values.
        // Keep the bitmap evidence even when the peer reports an invalid count.
        reports.push(
            if u32::from(report) <= emulebb_kad_dht::types::MAX_KAD_KEYWORD_AVAILABILITY {
                report
            } else {
                0
            },
        );
    }
    let local = availability
        .into_iter()
        .min()
        .unwrap_or(0)
        .saturating_add(1);
    reports.push(local);
    let n = reports.len();
    let rank = if n < 20 { n / 2 } else { 3 * n / 4 };
    let (_, estimate, _) = reports.select_nth_unstable(rank);
    u32::from(local.max(*estimate)).min(emulebb_kad_dht::types::MAX_KAD_KEYWORD_AVAILABILITY)
}

/// Oracle same-client resolution (`CUpDownClient::Compare`,
/// DownloadClient.cpp:275): when both peers present a user hash, the hash alone
/// decides (two same-endpoint clients with different hashes stay distinct);
/// otherwise the connection endpoint (IP + advertised TCP port) identifies the
/// client.
fn same_upload_client(left: &Ed2kUploadPeerIdentity, right: &Ed2kUploadPeerIdentity) -> bool {
    if let (Some(left_hash), Some(right_hash)) = (left.user_hash, right.user_hash) {
        return left_hash == right_hash;
    }
    left.ip == right.ip && left.tcp_port == right.tcp_port
}

fn callback_route_is_valid_for_peer(
    route: Ed2kUploadCallbackRoute,
    peer: &Ed2kUploadPeerIdentity,
) -> bool {
    if !peer.client_id.is_some_and(is_low_id_client_id) {
        return false;
    }
    match route {
        Ed2kUploadCallbackRoute::DirectUdp { endpoint } => {
            peer.supports_direct_udp_callback
                && peer.udp_port == Some(endpoint.port())
                && peer.ip == endpoint.ip()
                && !endpoint.ip().is_unspecified()
                && endpoint.port() != 0
        }
        Ed2kUploadCallbackRoute::KadBuddy {
            endpoint,
            user_hash,
        } => {
            emulebb_metadata::has_usable_peer_user_hash(&user_hash)
                && peer.user_hash == Some(user_hash)
                && endpoint == SocketAddr::new(peer.ip, peer.tcp_port)
                && endpoint.port() != 0
                && !endpoint.ip().is_unspecified()
        }
        Ed2kUploadCallbackRoute::Server {
            endpoint,
            client_id,
            ..
        } => {
            peer.server_endpoint == Some(endpoint)
                && peer.client_id == Some(client_id)
                && is_low_id_client_id(client_id)
        }
    }
}

fn callback_route_matches_hello(
    route: Ed2kUploadCallbackRoute,
    expected: &Ed2kUploadPeerIdentity,
    observed: &Ed2kUploadPeerIdentity,
) -> bool {
    if let Ed2kUploadCallbackRoute::KadBuddy {
        endpoint,
        user_hash,
    } = route
    {
        return observed.user_hash == Some(user_hash)
            && SocketAddr::new(observed.ip, observed.tcp_port) == endpoint;
    }
    if let Some(expected_hash) = expected.user_hash.filter(|hash| *hash != [0; 16]) {
        return observed.user_hash == Some(expected_hash);
    }
    match route {
        Ed2kUploadCallbackRoute::DirectUdp { endpoint } => {
            observed.ip == endpoint.ip() && observed.tcp_port == expected.tcp_port
        }
        Ed2kUploadCallbackRoute::KadBuddy { .. } => false,
        Ed2kUploadCallbackRoute::Server {
            endpoint,
            client_id,
            ..
        } => observed.server_endpoint == Some(endpoint) && observed.client_id == Some(client_id),
    }
}

fn upload_payload_interval(byte_count: u64, limit_bytes_per_sec: u64) -> Duration {
    let nanos = (u128::from(byte_count) * 1_000_000_000u128)
        .div_ceil(u128::from(limit_bytes_per_sec.max(1)));
    Duration::from_nanos(nanos.min(u128::from(u64::MAX)) as u64)
}

/// Match the maintained fork's throttled socket-send granularity
/// (`UploadBandwidthThrottler.cpp`: `doubleSendSize`). Unlimited uploads do not
/// need artificial transport fragmentation; rate-limited traffic uses one TCP
/// payload chunk (536 bytes) below 6 KiB/s and two MTU-friendly chunks (2600
/// bytes) at or above it. Splitting the byte stream here does not alter ED2K
/// framing: packet headers and payload remain contiguous on the TCP stream.
fn upload_payload_send_chunk_len(packet_len: usize, limit_bytes_per_sec: u64) -> usize {
    const LOW_SPEED_THRESHOLD_BYTES_PER_SEC: u64 = 6 * 1024;
    const LOW_SPEED_SEND_BYTES: usize = 536;
    const NORMAL_SEND_BYTES: usize = 2_600;

    if limit_bytes_per_sec == 0 {
        packet_len.max(1)
    } else if limit_bytes_per_sec < LOW_SPEED_THRESHOLD_BYTES_PER_SEC {
        packet_len.clamp(1, LOW_SPEED_SEND_BYTES)
    } else {
        packet_len.clamp(1, NORMAL_SEND_BYTES)
    }
}

mod admission;
#[cfg(test)]
mod grant_tests;
mod page;
pub(super) use admission::hard_queue_limit;
pub use page::{Ed2kUploadQueuePage, Ed2kUploadQueuePageError};
mod helpers;
mod rate_meter;
mod score;
mod wait_checkpoint;
pub(crate) use helpers::is_low_id_client_id;
pub(super) use helpers::{credit_score_permille, upload_priority_score};
use helpers::{phase_snapshot, upload_snapshot_sort_key, upload_speed_bytes_per_sec};
use rate_meter::{AGGREGATE_RATE_WINDOW, PER_SLOT_RATE_WINDOW, WindowedRateMeter};
use score::UploadScoreModifiers;
use wait_checkpoint::{UploadWaitCheckpointState, WaitingCheckpointEvidence, wait_origin};

/// Construct a minimal default upload peer identity for the score module's unit
/// tests (all flags false / zero, no LowID).
#[cfg(test)]
pub(super) fn test_support_peer() -> Ed2kUploadPeerIdentity {
    use std::net::Ipv4Addr;
    Ed2kUploadPeerIdentity {
        ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        tcp_port: 4662,
        classic_sx2_options: None,
        udp_port: None,
        udp_version: 0,
        connect_options: 0,
        should_crypt: false,
        user_hash: Some([1; 16]),
        client_id: Some(0x0102_0304),
        server_endpoint: None,
        buddy_endpoint: None,
        friend_slot: false,
        ident_verified: false,
        ident_bad_guy: false,
        gpl_evildoer: false,
        banned: false,
        emule_version: 0,
        is_emule_client: false,
        kad_port: 0,
        supports_direct_udp_callback: false,
        firewall_context: Ed2kUploadFirewallContext::default(),
        client_software: None,
        stock_software: Default::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyword_estimate_uses_rarest_physical_part_reports_and_packet_budget() {
        let mut budget = 200;
        assert_eq!(estimate_complete_sources(&[], &mut budget), 1);
        let left: &[bool] = &[true, false];
        let right: &[bool] = &[false, true];
        assert_eq!(estimate_complete_sources(&[(right, 0); 3], &mut budget), 1);
        assert_eq!(
            estimate_complete_sources(&[(left, 0), (right, 0)], &mut budget),
            2
        );
        assert_eq!(
            estimate_complete_sources(&[(left, 2), (left, 3), (left, 99)], &mut budget),
            3
        );
        assert_eq!(
            estimate_complete_sources(&[(right, 65_500)], &mut budget),
            65_500
        );
        assert_eq!(
            estimate_complete_sources(&[(right, 65_501)], &mut budget),
            1
        );
        assert_eq!(
            estimate_complete_sources(&[(left, u16::MAX), (right, 0)], &mut budget),
            2
        );
        // Discarding zero reports gives one outlier an artificial majority.
        assert_eq!(
            estimate_complete_sources(&[(right, 0), (right, 0), (right, 65_500)], &mut budget),
            1
        );
        let mut reports = (1..=19).map(|n| (right, n)).collect::<Vec<_>>();
        assert_eq!(estimate_complete_sources(&reports, &mut budget), 15);
        reports.pop();
        assert_eq!(estimate_complete_sources(&reports, &mut budget), 9);
        let whole: &[bool] = &[true, true];
        assert_eq!(estimate_complete_sources(&[(whole, 1); 3], &mut budget), 4);
        let mut budget = 3;
        assert_eq!(estimate_complete_sources(&[(whole, 1); 2], &mut budget), 1);
        assert_eq!(budget, 3);
        assert_eq!(estimate_complete_sources(&[(whole, 1)], &mut budget), 2);
        assert_eq!(budget, 1);
    }

    #[test]
    fn keyword_observations_replace_expire_and_never_follow_a_queue_file_switch() {
        let mut queue = Ed2kUploadQueueState::new(Ed2kUploadQueueConfig::default());
        let now = Instant::now();
        let mut catalog = super::super::IndexedSharedCatalog::default();
        let peer = test_support_peer();
        let first = "45".repeat(16);
        let second = "46".repeat(16);
        let size = super::super::ED2K_PART_SIZE * 2;
        let files = [(first.as_str(), size), (second.as_str(), size)];
        let key = |file_hash: &String| Ed2kUploadSessionKey {
            peer: peer.clone(),
            file_hash: file_hash.clone(),
        };
        let handle = Ed2kUploadSessionHandle::new(peer.clone(), first.clone(), 1);
        queue.begin_session(key(&first), 1, now, 1, 1000, 1000, size);
        assert_eq!(
            queue.keyword_complete_sources(&catalog, &files, now),
            [1, 1]
        );
        let observe = |queue: &mut Ed2kUploadQueueState, bitmap: &[bool], report, revision| {
            queue.observe_tcp_requester_file_state(&handle, Some(bitmap), report, revision);
        };
        let fresh = || Some((now, catalog.source_membership_revision()));
        observe(&mut queue, &[false, true], 0, fresh());
        assert_eq!(
            queue.keyword_complete_sources(&catalog, &files, now),
            [1, 1]
        );
        for _ in 0..2 {
            observe(&mut queue, &[true, true], 0, fresh());
            assert_eq!(
                queue.keyword_complete_sources(&catalog, &files, now),
                [2, 1]
            );
        }
        observe(&mut queue, &[true, true], 10, None);
        assert_eq!(
            queue.keyword_complete_sources(&catalog, &files, now),
            [1, 1]
        );
        observe(&mut queue, &[true], 10, fresh());
        assert_eq!(
            queue.keyword_complete_sources(&catalog, &files, now),
            [1, 1]
        );
        observe(&mut queue, &[true, true], 3, fresh());
        assert_eq!(
            queue.keyword_complete_sources(&catalog, &files, now),
            [3, 1]
        );
        assert_eq!(
            queue.keyword_complete_sources(
                &catalog,
                &files,
                now + Duration::from_secs(DEFAULT_WAITING_TIMEOUT_SECS + 1)
            ),
            [1, 1]
        );
        catalog.replace_with(Vec::new());
        assert_eq!(
            queue.keyword_complete_sources(&catalog, &files, now),
            [1, 1]
        );
        observe(
            &mut queue,
            &[true, true],
            3,
            Some((now, catalog.source_membership_revision())),
        );
        queue.begin_session(key(&second), 1, now, 1, 1000, 1000, size);
        let rebound = queue.sessions.get(&key(&second)).unwrap();
        assert!(rebound.requester_part_status.is_none());
        assert!(rebound.requester_complete_source_count.is_none());
        assert_eq!(
            queue.keyword_complete_sources(&catalog, &files, now),
            [1, 1]
        );
    }

    #[test]
    fn counted_ranks_match_scheduler_order_and_preserve_saturated_sequence_ties() {
        let mut queue = Ed2kUploadQueueState::new(Ed2kUploadQueueConfig {
            base_slots: 1,
            elastic_percent: 0,
            ..Ed2kUploadQueueConfig::default()
        });
        let now = Instant::now();
        for id in 1..=16u16 {
            let mut peer = test_support_peer();
            peer.ip = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, id as u8));
            peer.tcp_port += id;
            peer.user_hash = Some([id as u8; 16]);
            queue.begin_session(
                Ed2kUploadSessionKey {
                    peer,
                    file_hash: "45".repeat(16),
                },
                u64::from(id),
                now,
                i128::from(2 + id % 5),
                i128::from(1000 + id * 25),
                1000,
                1000,
            );
        }
        assert!(queue.waiting_order.len() > 2);
        for seconds in [0, 10, 100] {
            let time = now + Duration::from_secs(seconds);
            for (index, key) in queue.ranked_waiting_keys(time).iter().enumerate() {
                assert_eq!(usize::from(queue.rank_for_key(key, time)), index + 1);
            }
        }
        for session in queue.sessions.values_mut() {
            session.waiting_sequence = u64::MAX;
            session.file_priority_score = 7;
            session.credit_score_permille = 1000;
        }
        for (index, key) in queue.waiting_order.iter().enumerate() {
            assert_eq!(
                usize::from(queue.rank_for_key(key, now + Duration::from_secs(10))),
                index + 1
            );
        }
        let unknown = Ed2kUploadSessionKey {
            peer: test_support_peer(),
            file_hash: "46".repeat(16),
        };
        assert_eq!(queue.rank_for_key(&unknown, now), 0);
    }

    #[tokio::test]
    async fn waiting_client_blocks_incoming_buddy_until_purged_but_not_a_fresh_tcp_check() {
        let transfers = crate::ed2k_transfer::Ed2kTransferRuntime::load_or_create(
            &crate::paths::unique_test_dir("kad-upload-queue-owner"),
        )
        .unwrap();
        let mut queue = transfers.upload_queue.lock().await;
        queue.config.base_slots = 1;
        queue.config.elastic_percent = 0;
        let now = Instant::now();
        let file = "45".repeat(16);
        let mut owner = test_support_peer();
        owner.user_hash = Some([1; 16]);
        let mut waiter = owner.clone();
        waiter.ip = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 27));
        waiter.user_hash = Some([2; 16]);
        let endpoint = SocketAddr::new(waiter.ip, waiter.tcp_port);
        let handle = Ed2kUploadSessionHandle::new(waiter.clone(), file.clone(), 2);
        for (id, peer) in [(1, owner), (2, waiter)] {
            let key = Ed2kUploadSessionKey {
                peer,
                file_hash: file.clone(),
            };
            queue.begin_session(key, id, now, 1, 1000, 1000, 4096);
        }
        queue.release_session(&handle, now);
        assert!(!queue.sessions[&handle.key].connected);
        assert!(transfers.try_reserve_inbound_buddy(endpoint).is_none());
        assert!(transfers.try_reserve_kad_tcp_helper(endpoint).is_some());
        assert_eq!(
            queue.purge_waiters_for_unshared_files(&Default::default()),
            1
        );
        assert!(transfers.try_reserve_inbound_buddy(endpoint).is_some());
    }

    #[test]
    fn default_waiting_timeout_matches_emule_purge_window() {
        assert_eq!(
            Ed2kUploadQueueConfig::default().waiting_timeout.as_secs(),
            DEFAULT_WAITING_TIMEOUT_SECS
        );
    }

    #[test]
    fn default_session_caps_match_oracle_rotation_defaults() {
        // Oracle defaults: rotate a slot session after 90% of the file
        // (PreferenceValidationSeams.h:48) or 7200 s (:53).
        let config = Ed2kUploadQueueConfig::default();
        assert_eq!(config.session_transfer_percent, 90);
        assert_eq!(config.session_time_limit.as_secs(), 7_200);
    }

    #[test]
    fn upload_slot_limits_cap_at_mfc_hard_ceiling() {
        let cases = [
            (0, 100, 1, 1),
            (12, 80, 12, 10),
            (64, 100, 64, 64),
            (100, 100, 100, 28),
            (128, 100, 128, 0),
            (usize::MAX, u32::MAX, 128, 0),
        ];

        for (configured_base, elastic_percent, expected_base, expected_elastic) in cases {
            let mut queue = Ed2kUploadQueueState::new(Ed2kUploadQueueConfig {
                base_slots: configured_base,
                elastic_percent,
                elastic_underfill: Duration::ZERO,
                ..Ed2kUploadQueueConfig::default()
            });
            let now = Instant::now();
            queue.elastic_since = Some(now);

            assert_eq!(queue.base_slot_limit(), expected_base);
            assert_eq!(queue.elastic_slot_allowance(), expected_elastic);
            assert_eq!(
                queue.effective_active_slot_limit(now),
                expected_base + expected_elastic
            );
            assert!(queue.effective_active_slot_limit(now) <= MAX_UP_CLIENTS_ALLOWED);
        }
    }

    #[test]
    fn default_upload_slot_policy_preserves_beta_two_behavior() {
        let config = Ed2kUploadQueueConfig::default();
        assert_eq!(config.base_slots, 12);
        assert_eq!(config.elastic_percent, 80);
    }

    #[test]
    fn slow_rate_policy_uses_client_target_and_master_defaults() {
        let config = Ed2kUploadQueueConfig {
            elastic_underfill_bytes_per_sec: 40 * 1024,
            ..Ed2kUploadQueueConfig::default()
        };
        let queue = Ed2kUploadQueueState::new(config);
        assert_eq!(queue.slow_upload_threshold_bytes_per_sec(), 30 * 1024);
        assert_eq!(
            queue.productive_no_request_payload_bytes(),
            super::super::ED2K_EMBLOCK_SIZE
        );

        let defaults = Ed2kUploadQueueConfig::default();
        assert_eq!(defaults.granted_timeout, Duration::from_secs(5));
        assert_eq!(defaults.upload_timeout, Duration::from_secs(30));
    }

    #[test]
    fn upload_priority_score_resolves_auto_like_publish_ranker() {
        // Explicit tiers = CUpDownClient::GetFilePrioAsNumber (UploadClient.cpp
        // :401-425): VERYLOW->2, LOW->6, NORMAL->7, HIGH->9, VERYHIGH->18.
        assert_eq!(upload_priority_score("verylow", false, 0), 2);
        assert_eq!(upload_priority_score("low", false, 0), 6);
        assert_eq!(upload_priority_score("normal", false, 0), 7);
        assert_eq!(upload_priority_score("high", false, 0), 9);
        assert_eq!(upload_priority_score("release", false, 0), 18);
        // Auto empty/short queue -> HIGH (9), matching the publish ranker's HIGH
        // resolution, NOT the NORMAL (7) it used to collapse to.
        assert_eq!(upload_priority_score("normal", true, 0), 9);
        assert_eq!(upload_priority_score("auto", false, 1), 9);
        // GetQueuedCount() > 1 -> NORMAL (7); > 20 -> LOW (6).
        assert_eq!(upload_priority_score("normal", true, 2), 7);
        assert_eq!(upload_priority_score("normal", true, 21), 6);
    }

    #[test]
    fn upload_client_count_for_file_counts_sessions_per_hash() {
        let mut queue = Ed2kUploadQueueState::new(Ed2kUploadQueueConfig::default());
        let now = Instant::now();
        let mut peer_a = test_support_peer();
        peer_a.client_id = Some(0x0102_0304);
        peer_a.user_hash = Some([1; 16]);
        let mut peer_b = test_support_peer();
        peer_b.client_id = Some(0x0102_0305);
        peer_b.user_hash = Some([2; 16]);
        peer_b.tcp_port = 4663;
        let hash_x = "aa".repeat(16);
        let hash_y = "bb".repeat(16);
        queue.begin_session(
            Ed2kUploadSessionKey {
                peer: peer_a,
                file_hash: hash_x.clone(),
            },
            1,
            now,
            7,
            1_000,
            5_000,
            1_000,
        );
        queue.begin_session(
            Ed2kUploadSessionKey {
                peer: peer_b,
                file_hash: hash_x.clone(),
            },
            2,
            now,
            7,
            1_000,
            5_000,
            1_000,
        );
        assert_eq!(queue.upload_client_count_for_file(&hash_x), 2);
        assert_eq!(queue.upload_client_count_for_file(&hash_y), 0);
    }
}
