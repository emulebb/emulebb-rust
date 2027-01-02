//! Native ED2K transfer runtime state for piece-store persistence and
//! transfer-backed shared-file serving.
//!
//! This module does not yet implement the full downloader scheduler, but it
//! establishes the durable storage and shared-catalog boundary the rest of the
//! runtime can build on:
//! - resumable per-download manifests
//! - deterministic piece-store payload paths
//! - transfer job bookkeeping
//! - verified local file exposure for upload serving
//! - compatibility catalog hints for server-side `OP_OFFERFILES`

#[cfg(test)]
use std::sync::atomic::AtomicUsize;
use std::{
    collections::{HashMap, HashSet, VecDeque},
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use emulebb_metadata::{JobId, JobToken, MetadataStore};
use emulebb_settings::product::SharedFilesVisibility;
use tokio::sync::{Mutex, Notify, RwLock};

use crate::config::{Ed2kRuntimeConfig, Ed2kUploadQueueRuntimeConfig};

mod aich_answer_cache;
mod aich_cache;
mod aich_demand;
pub(crate) use aich_demand::{AichRecoverySource, AichSourceEvidence};
mod aich_recovery;
mod aich_request;
pub use aich_cache::validate_aich_recovery_set;
pub(crate) use aich_request::AichRecoveryPermit;
pub use emulebb_metadata::Ed2kAichRootOrigin;
pub use hashset::{expected_md4_hash_count, validate_aich_part_hashes, validate_md4_hashset};
mod aich_tree;
mod aich_trust;
mod block_bitmap;
mod block_lease;
pub use block_lease::Ed2kRarePartOpportunity;
pub(crate) use block_lease::{DownloadPiecePreference, ED2K_RARE_PART_EVIDENCE_MAX_AGE};
mod callback;
mod direct_callback;
pub use direct_callback::Ed2kDirectCallbackPermit;
mod kad_callback;
pub use kad_callback::{
    KadCallbackDestination, KadCallbackDispatch, KadCallbackSender, build_kad_callback_req,
};
mod buddy_source;
pub(crate) use buddy_source::UploadBuddySource;
mod catalog;
mod category_cache;
pub use category_cache::{
    CategoryCacheFence, CategoryCacheMutation, DownloadPatchFence, PreparedCategoryCacheMutation,
    PreparedDownloadPatch,
};
mod completion_rehash;
pub use completion_rehash::PayloadRecheck;
mod delivered_verification;
pub use delivered_verification::DeliveredOutputVerification;
mod corruption_blackbox;
mod credit_ledger;
pub(crate) use credit_ledger::PeerCreditIdentity;
mod file_accounting;
mod file_statistics_publication;
pub use file_accounting::Ed2kFileUploadStatistics;
mod deliver;
mod delivery_leaf;
pub use delivery_leaf::sanitize_file_name as sanitized_delivery_name;
mod delivery_tombstone;
pub(crate) mod diag_bad_peer;
pub(crate) mod diag_sched;
pub(crate) mod download_abuse;
mod download_activity;
mod empty_grants;
pub use empty_grants::DownloadSourcePreferences;
mod download_coordinator;
mod download_pick;
mod download_scheduling;
pub use download_scheduling::DownloadSchedulingState;
mod download_storage_exclusion;
pub use download_storage_exclusion::{
    DownloadStorageExclusions, InternalDownloadFile, is_internal_download_file,
};
mod download_throttle;
mod duplicate;
mod fs_durability;
pub use fs_durability::sync_directory;
mod hashset;
mod ich_salvage;
mod inbound_admission;
mod ingest;
mod local_mutation;
/// Called by the native owner after a durable change, before releasing its
/// job or content guard.
/// The callback must not reenter the transfer owner.
pub type DownloadJobChangeObserver = Arc<dyn Fn(emulebb_metadata::JobId) + Send + Sync>;

struct DownloadProgressObserver(DownloadJobChangeObserver);

impl std::fmt::Debug for DownloadProgressObserver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DownloadProgressObserver")
            .finish_non_exhaustive()
    }
}

/// A previously established job allocation is unavailable. Fresh allocation
/// and checkpoint failures retain their separate durable failure semantics.
#[derive(Debug)]
pub struct OwnedStorageUnavailable(anyhow::Error);

impl std::fmt::Display for OwnedStorageUnavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for OwnedStorageUnavailable {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.0.source()
    }
}

pub use local_mutation::StorageSpaceReservation;
pub use local_mutation::capacity::{TransferPersistenceLimits, UploadReadPermit};
pub use local_mutation::{
    LocalMutationError, MAX_DOWNLOAD_NAME_BYTES,
    read_result::{RetainedRead, bounded_json_len, encode_bounded_json},
};
mod manifest;
mod media_metadata;
mod metadata;
pub use metadata::{DownloadExecutionProjection, DownloadSourcePermit};
mod model;
mod outbound_admission;
mod payload_reconcile;
mod peer_connections;
pub use peer_connections::Ed2kPeerEndpointGuard;
pub(crate) use peer_connections::{Ed2kPeerConnectionGuard, Ed2kPeerConnectionRegistry};
mod piece_store;
mod reask_reciprocity;
mod reload_index;
mod requested_block;
mod resident;
mod resident_table;
mod resource_admission;
pub use resource_admission::DownloadResourceSnapshot;
mod salvage;
mod shared_catalog;
pub use shared_catalog::{CategoryCatalogDecision, CategoryRootMutation, category_copy_matches};
mod dirty_pieces;
mod source_exchange;
mod store;
pub use store::DownloadCheckpointFailures;
mod store_publication;

pub use resident::{ResidentDraft, ResidentManifest};
mod transfer_sql;
mod upload;
mod upload_cooldown;
mod upload_queue;

pub(crate) use block_lease::{DownloadBlockSelection, Ed2kDownloadBlockLease};
pub use callback::{Ed2kCallbackDispatchGuard, Ed2kServerCallbackReceipt};
mod callback_preparation;
pub use callback_preparation::{
    Ed2kCallbackPreparation, Ed2kCallbackPreparationId, Ed2kCallbackPreparationOutcome,
};
pub use catalog::{
    Advertisement, AdvertisementKind, Ed2kMediaMetadata, Ed2kSharedCatalog, Ed2kSharedEntry,
    Ed2kSharedRange, IndexedSharedCatalog, ShareMembershipRevision, SharedFileMutation,
};
pub(crate) use completion_rehash::mark_final_rehash_pending;
pub use deliver::{
    DeliveryPreflightError, DeliverySpace, DeliverySpacePending, DisplacedDelivery,
    Ed2kDeliveryOutcome,
};
pub(crate) use download_activity::DownloadActivityPeer;
use download_activity::{Ed2kDownloadActivity, Ed2kSourceActivity};
pub use download_activity::{Ed2kLiveSource, Ed2kLiveSourceStats, Ed2kObservedSourceCounts};
mod download_route;
use download_coordinator::{
    DEFAULT_CONNECTION_WINDOW, DEFAULT_REASK_PACING_INTERVAL, Ed2kDownloadCoordinator,
};
pub use download_coordinator::{
    Ed2kDownloadCoordinatorConfig, MAX_SOURCES_FILE_UDP, ReaskSelection,
};
pub use download_route::{DownloadConnectionRoute, DownloadRouteSource};
use download_throttle::Ed2kDownloadThrottle;
pub use download_throttle::Ed2kDownloadThrottleReservation;
pub use duplicate::{
    Ed2kActiveDownloadEvidence, Ed2kCurrentLocalFileEvidence, Ed2kCurrentLocalFileKind,
    Ed2kDownloadEvidence, Ed2kPreviouslyCompletedEvidence,
};
pub(crate) use hashset::decode_aich_hash_hex;
#[cfg(test)]
use hashset::{
    build_aich_hashset_from_payload, build_md4_and_aich_hashsets_from_payload_with_progress,
    build_md4_hashset_from_payload,
};
pub use inbound_admission::Ed2kInboundConnectionGuard;
pub use ingest::{
    LocalIngestProgressEvent, LocalIngestProgressObserver, LocalIngestProgressStage,
    NativeDirectoryScanIdentity, native_directory_scan_identity,
};
use manifest::Ed2kManifestCheckpointState;
pub(crate) use manifest::expected_piece_length;
pub use manifest::new_transfer_job;
pub use model::{
    ED2K_CALLBACK_TICKET_MAX_LIFETIME, Ed2kCallbackDispatchOutcome, Ed2kCallbackDispatchPermit,
    Ed2kCallbackDownload, Ed2kCallbackReservation, Ed2kCallbackRoute, Ed2kCallbackTicketError,
    Ed2kCallbackTicketId, Ed2kCallbackTicketRequest, Ed2kDeliveryOwnership, Ed2kDeliveryState,
    Ed2kFileServingView, Ed2kLocalIngestSummary, Ed2kPieceState, Ed2kResumeManifest,
    Ed2kSourceHint, Ed2kTransferJob, Ed2kTransferState,
};
pub(crate) use model::{
    Ed2kAichHashset, Ed2kCallbackClaim, Ed2kCallbackClaimError, Ed2kCallbackClaimToken,
    Ed2kCallbackHelloIdentity, Ed2kCallbackPeer, PieceWriteOutcome,
};
pub use outbound_admission::{Ed2kSourceConnectionAdmission, Ed2kSourceConnectionPermit};
pub(crate) use piece_store::Ed2kVerifiedRangeReader;
#[cfg(feature = "packet-diagnostics")]
pub use reask_reciprocity::{
    DiagnosticClientUdpQueuePressureError, DiagnosticClientUdpQueuePressureErrorKind,
    DiagnosticClientUdpQueuePressureReceipt,
};
use source_exchange::{SourceExchangeCounts, SourceExchangeRequest, SourceExchangeState};
/// Snapshot of the selected file and the next live same-peer A4AF choice.
/// Checked again at the UDP window and at the actual TCP write.
#[derive(Debug, Clone, Copy, Default)]
pub struct SourceExchangePlan {
    pub(crate) total: usize,
    pub(crate) alternate: Option<(JobToken, emulebb_kad_proto::Ed2kHash, usize)>,
}

pub(crate) use upload::Ed2kUploadTcpAsk;
use upload_queue::Ed2kUploadQueueState;
pub(crate) use upload_queue::is_low_id_client_id;
pub(crate) use upload_queue::{
    Ed2kUploadCallbackClaim, Ed2kUploadCallbackPermit, Ed2kUploadCallbackRoute,
    Ed2kUploadFirewallContext, Ed2kUploadGrantedPromotion, Ed2kUploadPeerIdentity,
    Ed2kUploadPendingPromotion, Ed2kUploadQueueConfig, Ed2kUploadRangeAdmission,
    Ed2kUploadSessionHandle, Ed2kUploadSessionStatus, Ed2kUploadWorkGuard,
};
pub use upload_queue::{
    Ed2kUploadClientIdentity, Ed2kUploadQueueSnapshotEntry, Ed2kUploadSessionPhaseSnapshot,
};
pub use upload_queue::{Ed2kUploadQueueCapacitySnapshot, Ed2kUploadThrottleReservation};
pub use upload_queue::{Ed2kUploadQueuePage, Ed2kUploadQueuePageError};

/// Outcome of a global connection-budget acquisition attempt, carrying the
/// occupancy + binding cap so the caller can emit the `conn_budget`
/// `diag_event_v2` event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed2kConnectionBudgetDecision {
    /// Whether a budget slot was granted (`outcome` admit vs deny).
    pub admitted: bool,
    /// Live concurrent source-connection count after the decision.
    pub active_connections: usize,
    /// Configured concurrent-connection cap (0 = unlimited).
    pub connection_cap: usize,
    /// Which cap denied the slot, when `admitted` is false.
    pub deny_reason: Option<Ed2kConnectionBudgetDenyReason>,
}

/// Why a connection-budget slot was denied (`denyReason`, schema §3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ed2kConnectionBudgetDenyReason {
    /// The concurrent-connection cap was full (`concurrent_cap`).
    ConcurrentCap,
    /// The per-window new-connection rate was exhausted (`window_cap`).
    WindowCap,
}

impl Ed2kConnectionBudgetDenyReason {
    /// Stable wire token for the `denyReason` field.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConcurrentCap => "concurrent_cap",
            Self::WindowCap => "window_cap",
        }
    }
}

/// Canonical ED2K part size used by eMule-compatible file hashing.
pub const ED2K_PART_SIZE: u64 = 9_728_000;
/// Largest file supported by the stock pre-large-file protocol.
pub const ED2K_LEGACY_FILE_SIZE_MAX: u64 = (u32::MAX as u64 / ED2K_PART_SIZE) * ED2K_PART_SIZE;

/// Returns whether a display name is a synthetic placeholder for an unresolved
/// hash-only ED2K link rather than peer- or index-provided metadata.
#[must_use]
pub fn is_unresolved_ed2k_display_name(file_hash: &str, display_name: &str) -> bool {
    let display_name = display_name.trim();
    display_name.is_empty()
        || display_name.eq_ignore_ascii_case(file_hash)
        || display_name.eq_ignore_ascii_case(&format!("ed2k-{file_hash}.bin"))
}

/// Part count used by OP_FILESTATUS / the OP_REQUESTFILENAME ext-info
/// partstatus, i.e. eMule's `CKnownFile::m_iED2KPartCount`. This is
/// `size / PARTSIZE + 1` for non-empty files (KnownFile.cpp:769), one MORE
/// than the data-part count at exact PARTSIZE multiples: the trailing extra
/// part is the zero-length EOF slice eMule always treats complete. Empty files
/// map to 0 (the complete-file sentinel domain). NOTE: this is NOT the data /
/// MD4-hashing part count (`size.div_ceil(PARTSIZE)`); use `div_ceil` for piece
/// geometry and hashing, and this for every wire partstatus count/length.
#[must_use]
pub fn ed2k_part_count(file_size: u64) -> u16 {
    if file_size == 0 {
        return 0;
    }
    u16::try_from(file_size / ED2K_PART_SIZE + 1).unwrap_or(u16::MAX)
}
/// Canonical eMule upload block size used inside one ED2K part request.
pub(crate) const ED2K_EMBLOCK_SIZE: u64 = 184_320;
const PAYLOAD_FILE_NAME: &str = "pieces.bin";
/// One legacy ED2K offer packet's worth of persisted shares is enough to begin
/// useful publishing while the rest of a very large catalog hydrates.
const STARTUP_SHARED_CATALOG_BATCH: usize = 200;

/// Cross-connection same-file upload-churn ledger: `(peer key, file hash) ->
/// (repeat count, first-seen)`, bounded and window-pruned for MFC
/// `repeat_file_request` parity (observe-only).
type UploadFileChurnLedger = Arc<StdMutex<HashMap<(String, String), (u32, Instant)>>>;

#[derive(Debug, Default)]
struct ServableSharedHashCache {
    generation: u64,
    hashes: Option<Arc<HashSet<String>>>,
}

/// Startup reconciliation summary for canonical hash paths beneath the
/// internal transfer root which have no owning download metadata row.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ed2kTransferRootReconciliation {
    /// Empty unowned directories safely removed.
    pub reclaimed_paths: usize,
    /// Non-empty, non-directory, or unreadable paths preserved for repair.
    pub preserved_collisions: usize,
}

/// Startup reconciliation summary for every internally managed download and
/// its canonical `pieces.bin` authority.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Ed2kDownloadStorageReconciliation {
    /// Persisted managed download rows inspected under their lifecycle lock.
    pub inspected_downloads: usize,
    /// Missing canonical hash directories recreated for resumable downloads.
    pub recreated_directories: usize,
    /// Completed canonical payloads restored from verified delivered output.
    pub restored_payloads: usize,
    /// Manifests whose completion or progress claims were demoted.
    pub demoted_downloads: usize,
    /// Invalid canonical payload occupants preserved under quarantine names.
    pub quarantined_payloads: usize,
    /// Piece rows reset because their claimed bytes were no longer present.
    pub reset_pieces: usize,
}

/// Result of one bounded destructive-deletion recovery sweep.
///
/// Failure to enumerate durable intents remains an error. Failures tied to one
/// transfer are reported here so callers can keep the already-hidden transfer
/// unavailable, finish startup, and retry cleanup later.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ed2kTransferDeletionRecoveryReport {
    /// Durable deletion intents fully finalized by this sweep.
    pub recovered: usize,
    /// Journal entries deferred by temporary local admission pressure.
    pub deferred_due_to_capacity: usize,
    /// Per-transfer cleanup failures retained for a later retry.
    pub failures: Vec<String>,
}

/// Result of one durable completed-download retirement sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ed2kTransferRetirementRecoveryReport {
    /// Internal download directories reclaimed and transfer rows finalized.
    pub recovered: usize,
    /// Journal entries deferred by temporary local admission pressure.
    pub deferred_due_to_capacity: usize,
    /// Per-download cleanup failures retained for a later retry.
    pub failures: Vec<String>,
}

/// Runtime owner for ED2K transfer manifests, piece-store payloads, and the
/// transfer-backed shared catalog.
#[derive(Debug)]
pub struct Ed2kTransferRuntime {
    root_dir: PathBuf,
    metadata: MetadataStore,
    shared_catalog: Ed2kSharedCatalog,
    share_eligibility: Arc<catalog::SharedEligibility>,
    local_mutations: Arc<local_mutation::LocalMutationRegistry>,
    source_probe_slots: Arc<tokio::sync::Semaphore>,
    source_discovery_session: [u8; 16],
    shared_catalog_generation: Arc<AtomicU64>,
    shared_files_visibility: AtomicU8,
    peer_browse: crate::ed2k_tcp::PeerBrowseRegistry,
    /// Read-only peer-routing view of the profile's known eD2K server list.
    known_server_ports: parking_lot::RwLock<HashMap<Ipv4Addr, Option<u16>>>,
    browse_catalog_reads: tokio::sync::Semaphore,
    /// Keyset cursor for a persisted catalog intentionally loaded only through
    /// the first publishable startup cohort. Serialize page owners separately
    /// from readiness: an in-flight or cancelled pass cannot prove absence.
    catalog_hydration_owner: Mutex<()>,
    shared_catalog_hydration_cursor: StdMutex<Option<String>>,
    shared_payload_hydration_cursor: StdMutex<Option<emulebb_metadata::JobId>>,
    shared_local_hydration_done: AtomicBool,
    shared_catalog_hydration_pending: AtomicBool,
    servable_shared_hash_cache: Arc<StdMutex<ServableSharedHashCache>>,
    callback_tickets: Arc<StdMutex<callback::CallbackTicketStore>>,
    direct_callbacks: direct_callback::DirectCallbacks,
    kad_callbacks: KadCallbackSender,
    buddy_sources: Arc<parking_lot::Mutex<buddy_source::BuddySources>>,
    callback_preparations: Arc<callback_preparation::CallbackPreparations>,
    /// Exact job I/O locks. Generations of one job drain before physical reuse;
    /// a removed job's slow cleanup never locks a newer same-content job.
    manifest_locks: Arc<StdMutex<HashMap<JobId, std::sync::Weak<Mutex<()>>>>>,
    /// Short content publication serialization, independent of job I/O/lifecycle.
    content_locks: Arc<StdMutex<HashMap<String, std::sync::Weak<Mutex<()>>>>>,
    /// Only selected executions are resident; historical cleanup owns its snapshot.
    job_storage: Arc<StdMutex<store::JobStorageSessions>>,
    /// Serializes category selection against compound category deletion. The
    /// delete path takes this gate before locking every affected manifest, so
    /// no assignment can be resolved against one category snapshot and commit
    /// against another.
    category_assignment_gate: Arc<RwLock<()>>,
    /// Orders download selection's durable generation handoff against the root
    /// transaction that would invalidate its required catalog projection.
    category_root_selection: Arc<RwLock<()>>,
    category_root_epoch: Arc<AtomicU64>,
    category_root_dirty: Arc<AtomicBool>,
    share_publication_failed: Arc<AtomicBool>,
    category_root_epoch_ready: Arc<Notify>,
    #[cfg(test)]
    file_request_eligibility_waiting: StdMutex<Option<tokio::sync::oneshot::Sender<()>>>,
    /// Per-transfer lifecycle serialization for delivery, row removal, and
    /// destructive deletion. Unlike the manifest IO lock this may be held
    /// across slow filesystem work without delaying unrelated manifest reads.
    lifecycle_locks: Arc<StdMutex<HashMap<JobId, std::sync::Weak<Mutex<()>>>>>,
    direct_copy_waits: Arc<StdMutex<deliver::DirectCopyWaits>>,
    manifest_cache: Arc<Mutex<resident_table::ResidentCache>>,
    manifest_checkpoint_state:
        Arc<Mutex<resident_table::ResidentTable<JobToken, Ed2kManifestCheckpointState>>>,
    download_progress_observer: Option<DownloadProgressObserver>,
    /// Process-local download block reservations. Durable manifests describe
    /// bytes which reached the piece store; they never own network work. This
    /// registry therefore disappears on restart and its lease guards release
    /// synchronously on cancellation or task drop.
    download_block_leases: block_lease::DownloadBlockLeaseRegistry,
    aich_requests: aich_request::AichRequestRegistry,
    verification_workers: piece_store::VerificationWorkers,
    /// Each salvage worker owns up to one full eD2K part of retained bytes.
    aich_salvage_workers: Arc<tokio::sync::Semaphore>,
    #[cfg(test)]
    aich_salvage_worker_gate: StdMutex<Option<salvage::SalvageWorkerGate>>,
    next_download_block_lease_id: Arc<AtomicU64>,
    /// Cached read+write payload handles, one per transfer with active piece
    /// writes, so the per-block download path does not re-open the piece
    /// store (a CreateFileW + blocking-pool hop) for every received block.
    /// Take/store runs under the transfer's manifest IO lock, so a handle
    /// never has two concurrent users; the entry is dropped before payload
    /// deletion so a pending handle cannot leave the transfer directory
    /// undeletable on Windows. A `std` Mutex held only for instant map ops,
    /// never across an `.await`.
    payload_handles: Arc<StdMutex<HashMap<JobToken, tokio::fs::File>>>,
    source_exchange: SourceExchangeState,
    /// Per-file accumulator of network-proposed AICH roots and their distinct
    /// proposing IPs. A network-learned root is only promoted to the
    /// salvage-authorizing `manifest.aich_root` once it clears the master's
    /// `MINUNIQUEIPS_TOTRUST`/`MINPERCENTAGE_TOTRUST` corroboration gate. The
    /// signer set lives here (in-memory, live session state, never persisted);
    /// the durable trust decision is the promoted `manifest.aich_root`.
    aich_root_corroboration: Arc<StdMutex<HashMap<JobToken, aich_trust::AichRootCorroboration>>>,
    #[cfg(test)]
    aich_persist_barrier: Arc<StdMutex<Option<Arc<aich_trust::AichPersistBarrier>>>>,
    download_activity: Arc<StdMutex<HashMap<JobToken, Ed2kDownloadActivity>>>,
    empty_grants: Arc<parking_lot::Mutex<empty_grants::EmptyGrants>>,
    /// One activity entry per execution and admitted owner, including
    /// firewalled clients that return on temporary TCP ports.
    download_sources:
        Arc<StdMutex<HashMap<JobToken, HashMap<DownloadRouteSource, Ed2kSourceActivity>>>>,
    download_routes: download_route::DownloadRoutes,
    pub(crate) queued_grants: crate::ed2k_client_udp::runtime::grant::GrantInbox,
    /// Cross-connection download-source anti-abuse counters (queue-rank flood
    /// bad requests plus OP_OUTOFPARTREQS cooldown/quarantine state). MFC keeps
    /// these on its long-lived client object; Rust keeps the equivalent bounded
    /// process-scoped ledger here so reconnects and A4AF file switches do not
    /// reset it.
    download_abuse: Arc<parking_lot::Mutex<download_abuse::DownloadAbuseTracker>>,
    /// Cross-connection same-file upload-churn ledger keyed by (peer key, file
    /// hash) -> (count, first-seen) for MFC repeat_file_request parity. Bounded and
    /// window-pruned; observe-only.
    upload_file_churn: UploadFileChurnLedger,
    /// Parked peer-credit / file all-time-uploaded deltas awaiting the batched
    /// SQLite flush (see `credit_ledger`): the per-fragment/per-block credit
    /// commits (each a WAL fsync) are parked here instead, matching eMule's
    /// in-memory CClientCredits/CKnownFile counters with periodic
    /// clients.met/known.met saves. Queue-scoring reads go read-through over
    /// this ledger, so scores never lag the parking.
    parked_credit: Arc<parking_lot::Mutex<credit_ledger::ParkedCreditLedger>>,
    /// Serializes ledger drain+commit with credit writes needing a settled
    /// ledger (secure-ident wipe, absolute totals seed) — see `credit_ledger`.
    credit_flush_gate: Arc<parking_lot::Mutex<()>>,
    upload_queue: Arc<Mutex<Ed2kUploadQueueState>>,
    upload_wait_checkpoint_writer: Arc<Mutex<upload::UploadWaitCheckpointWriter>>,
    #[cfg(feature = "packet-diagnostics")]
    client_udp_queue_pressure:
        Arc<StdMutex<reask_reciprocity::DiagnosticClientUdpQueuePressureState>>,
    /// Shared cross-transfer download-rate limiter (token bucket). One per
    /// runtime, consulted by every download task before it consumes a received
    /// block so the aggregate inbound payload respects the global cap (eMule
    /// `CDownloadQueue::Process` `downspeed` budget). The symmetric counterpart
    /// to the upload-side `reserve_upload_payload` limiter. Unlimited by default.
    download_throttle: Arc<Mutex<Ed2kDownloadThrottle>>,
    /// Shared cross-transfer download coordinator enforcing the global controls
    /// the per-transfer task model lacks: the connection budget (concurrent cap
    /// + new-connection per-window rate, eMule `CListenSocket::TooManySockets`),
    ///   the per-file soft/UDP source caps (eMule
    ///   `GetMaxSourcePerFileSoft`/`GetMaxSourcePerFileUDP`), and global UDP reask
    ///   round-robin pacing (eMule `CDownloadQueue::Process` `m_udcounter`). One
    ///   per runtime, consulted by the per-transfer driver and the reask loop. A
    ///   `parking_lot::Mutex` because every decision is instant (no await held), so
    ///   the download closure / reask path can consult it without `.await`.
    download_coordinator: Arc<parking_lot::Mutex<Ed2kDownloadCoordinator>>,
    /// Live count of inbound (accepted) eD2k peer connections currently being
    /// handled. The listener admits a new inbound connection only while this is
    /// under the concurrent-connection cap (eMule `CListenSocket::OnAccept`
    /// refuses/stops accepting when `TooManySockets()`), then decrements it on
    /// every handler exit path. An `AtomicUsize` so the listener's accept loop
    /// can check/bump it without holding the coordinator mutex across an await.
    inbound_connections: Arc<inbound_admission::InboundConnections>,
    served_buddy_policy: parking_lot::Mutex<inbound_admission::ServedBuddyPolicy>,
    /// Every established ED2K peer TCP connection, inbound or outbound and
    /// independent of its current upload/download role. Upload per-IP admission
    /// consults this registry instead of looking only at upload waiters.
    peer_connections: peer_connections::Ed2kPeerConnectionRegistry,
    next_upload_connection_id: AtomicU64,
    /// Monotonic payload bytes received/sent since the runtime started, for the
    /// REST `sessionDownloadedBytes`/`sessionUploadedBytes` stats (oracle
    /// `theStats.sessionReceivedBytes`/`sessionSentBytes`). In-memory only.
    session_downloaded_bytes: AtomicU64,
    session_uploaded_bytes: AtomicU64,
    /// Monotonic shared-file demand revision. Upload serving bumps this when
    /// requests/accepts alter publish rank inputs, and core listens for changes
    /// to queue the existing ED2K OP_OFFERFILES refresh worker.
    shared_publish_demand_revision: Arc<AtomicU64>,
    shared_publish_demand_notify: Arc<Notify>,
    shared_source_invalidations: Ed2kSharedSourceInvalidationSignal,
    /// Whether the credit system weights upload scoring (eMule
    /// `thePrefs.GetCreditSystem()`). When false, every peer gets the neutral 1.0
    /// credit ratio (`DEFAULT_CREDIT_SCORE_PERMILLE`) so stored bytes never alter
    /// the queue order. Set from the upload-queue policy at startup and on every
    /// settings update; an atomic so the lock-free credit-score path reads it.
    /// Whether MD4-only ICH salvage of corrupted parts is enabled (eMule
    /// `thePrefs.IsICHEnabled()`; ini default true, Preferences.cpp:3187).
    /// When false a corrupted part is fully re-downloaded, never re-hashed
    /// early against its retained stale bytes.
    ich_enabled: AtomicBool,
    /// Per-runtime test probe, incremented before attempting to open a raw part.
    #[cfg(test)]
    raw_part_read_attempts: Arc<AtomicUsize>,
    /// In-memory client ban store (eMule `CClientList` ban lists), keyed by IP +
    /// user hash with a 4h `CLIENTBANTIME` TTL. Shared with the inbound listener,
    /// the download driver, the UDP reask runtime, and core via this runtime's
    /// `Arc`. Not persisted across restart, matching the master.
    ban_store: Arc<crate::ban_store::BanStore>,
    /// Per-transfer corruption blackbox (eMule `CCorruptionBlackBox`), keyed by
    /// file hash: which sender IP wrote which byte ranges, credited/debited by
    /// AICH block verdicts, evaluated for the 32%-corrupt-share ban. In-memory
    /// only (live per part file at runtime, never persisted), matching the
    /// master.
    corruption_blackbox:
        Arc<StdMutex<HashMap<emulebb_metadata::JobToken, corruption_blackbox::CorruptionBlackBox>>>,
}

/// Lightweight notification handle for shared-file demand changes that can
/// affect ED2K/Kad publish ranking.
#[derive(Debug, Clone)]
pub struct Ed2kSharedPublishDemandSignal {
    revision: Arc<AtomicU64>,
    notify: Arc<Notify>,
}

const SHARED_SOURCE_INVALIDATION_CAPACITY: usize = 256;

/// One locally confirmed share-in-place authority failure.
///
/// The path is already normalized for platform-native access. Core owns the
/// recovery policy; the transfer runtime only reports the source identity that
/// it withdrew before serving any bytes under the stale hash.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ed2kSharedSourceInvalidation {
    pub file_hash: String,
    pub source_path: PathBuf,
}

/// One native backing allocation shared with the coalescing key. The charge
/// follows the reservation, queue and consumer, and drops after the value.
#[derive(Debug)]
struct OwnedSharedSourceInvalidation {
    value: Arc<Ed2kSharedSourceInvalidation>,
    _charge: local_mutation::capacity::CapacityLease,
}
impl Ed2kSharedSourceInvalidation {
    fn backing_bytes(&self) -> anyhow::Result<usize> {
        self.source_path
            .capacity()
            .checked_add(self.file_hash.capacity())
            .and_then(|bytes| bytes.checked_add(std::mem::size_of::<Self>()))
            .and_then(|bytes| bytes.checked_add(2 * std::mem::size_of::<usize>()))
            .ok_or_else(|| anyhow::anyhow!("invalidation backing exceeds capacity"))
    }
}
#[derive(Debug, Default)]
struct Ed2kSharedSourceInvalidationState {
    // Drop coalescing references before queued values and their byte leases.
    scheduled: HashSet<Arc<Ed2kSharedSourceInvalidation>>,
    pending: VecDeque<OwnedSharedSourceInvalidation>,
}

/// Bounded, path-coalesced local invalidation signal consumed by core.
#[derive(Debug, Clone)]
pub struct Ed2kSharedSourceInvalidationSignal {
    state: Arc<StdMutex<Ed2kSharedSourceInvalidationState>>,
    notify: Arc<Notify>,
}

impl Default for Ed2kSharedSourceInvalidationSignal {
    fn default() -> Self {
        Self {
            state: Arc::new(StdMutex::new(Ed2kSharedSourceInvalidationState::default())),
            notify: Arc::new(Notify::new()),
        }
    }
}

impl Ed2kSharedSourceInvalidationSignal {
    fn reserve(
        &self,
        invalidation: Ed2kSharedSourceInvalidation,
        lease: &mut local_mutation::capacity::CapacityLease,
    ) -> anyhow::Result<Ed2kSharedSourceInvalidationReservation> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("shared invalidation queue failed"))?;
        anyhow::ensure!(
            !state.scheduled.contains(&invalidation),
            "shared invalidation is already pending"
        );
        anyhow::ensure!(
            state.scheduled.len() < SHARED_SOURCE_INVALIDATION_CAPACITY,
            "shared invalidation queue is busy"
        );
        // Reuse the already admitted ordinary allowance; there is no queue pool.
        // The fixed 256-entry containers retain their existing bounded baseline.
        let charge = lease.split_retained_bytes(invalidation.backing_bytes()?)?;
        let value = Arc::new(invalidation);
        state.scheduled.insert(Arc::clone(&value));
        Ok(Ed2kSharedSourceInvalidationReservation {
            signal: self.clone(),
            invalidation: Some(OwnedSharedSourceInvalidation {
                value,
                _charge: charge,
            }),
        })
    }
    /// Wait for the next distinct invalidated path.
    ///
    /// The returned lease keeps the path coalesced while reconciliation is in
    /// flight. Acknowledging it completes the item; dropping it without an ack
    /// requeues the item so task cancellation cannot lose local recovery work.
    pub async fn recv(&self) -> Ed2kSharedSourceInvalidationLease {
        loop {
            let notified = self.notify.notified();
            if let Some(lease) = self.try_recv() {
                return lease;
            }
            notified.await;
        }
    }

    #[must_use]
    pub fn try_recv(&self) -> Option<Ed2kSharedSourceInvalidationLease> {
        let invalidation = self.state.lock().unwrap().pending.pop_front()?;
        Some(Ed2kSharedSourceInvalidationLease {
            signal: self.clone(),
            invalidation: Some(invalidation),
        })
    }

    fn acknowledge(&self, invalidation: &Ed2kSharedSourceInvalidation) {
        // Borrow the exact key: no temporary native-path clone at acknowledgement.
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .scheduled
            .remove(invalidation);
    }
    fn requeue(&self, invalidation: OwnedSharedSourceInvalidation) {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .pending
            .push_front(invalidation);
        self.notify.notify_one();
    }
}

struct Ed2kSharedSourceInvalidationReservation {
    signal: Ed2kSharedSourceInvalidationSignal,
    invalidation: Option<OwnedSharedSourceInvalidation>,
}
impl Ed2kSharedSourceInvalidationReservation {
    fn commit(mut self) -> anyhow::Result<()> {
        let mut state = self
            .signal
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("shared invalidation queue failed"))?;
        if let Some(invalidation) = self.invalidation.take() {
            state.pending.push_back(invalidation);
            drop(state);
            self.signal.notify.notify_one();
        }
        Ok(())
    }
}
impl Drop for Ed2kSharedSourceInvalidationReservation {
    fn drop(&mut self) {
        if let Some(invalidation) = self.invalidation.take() {
            self.signal.acknowledge(&invalidation.value);
        }
    }
}

/// In-flight ownership of one coalesced invalidation path.
#[derive(Debug)]
pub struct Ed2kSharedSourceInvalidationLease {
    signal: Ed2kSharedSourceInvalidationSignal,
    invalidation: Option<OwnedSharedSourceInvalidation>,
}

impl Ed2kSharedSourceInvalidationLease {
    #[must_use]
    pub fn invalidation(&self) -> &Ed2kSharedSourceInvalidation {
        self.invalidation
            .as_ref()
            .expect("invalidation lease must remain populated until acknowledgement")
            .value
            .as_ref()
    }

    pub fn acknowledge(mut self) {
        let invalidation = self
            .invalidation
            .take()
            .expect("invalidation lease must remain populated until acknowledgement");
        self.signal.acknowledge(&invalidation.value);
    }
}

impl Drop for Ed2kSharedSourceInvalidationLease {
    fn drop(&mut self) {
        if let Some(invalidation) = self.invalidation.take() {
            self.signal.requeue(invalidation);
        }
    }
}

impl Ed2kSharedPublishDemandSignal {
    pub(super) fn publish(&self) {
        self.revision.fetch_add(1, Ordering::AcqRel);
        self.notify.notify_waiters();
    }

    #[must_use]
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    pub async fn notified(&self) {
        self.notify.notified().await;
    }
}

impl Ed2kTransferRuntime {
    /// Apply the admitted share visibility to new and established peers.
    pub fn set_shared_files_visibility(&self, visibility: SharedFilesVisibility) {
        self.shared_files_visibility
            .store(visibility as u8, Ordering::Release);
    }

    pub(crate) fn shared_files_visibility(&self) -> SharedFilesVisibility {
        match self.shared_files_visibility.load(Ordering::Acquire) {
            value if value == SharedFilesVisibility::Everyone as u8 => {
                SharedFilesVisibility::Everyone
            }
            value if value == SharedFilesVisibility::Friends as u8 => {
                SharedFilesVisibility::Friends
            }
            _ => SharedFilesVisibility::Off,
        }
    }

    pub(crate) fn advertises_shared_files(&self) -> bool {
        self.shared_files_visibility() != SharedFilesVisibility::Off
    }

    /// Access the daemon's live peer browse operations and retained results.
    pub fn peer_browse_registry(&self) -> &crate::ed2k_tcp::PeerBrowseRegistry {
        &self.peer_browse
    }

    /// Publish the current numeric eD2K server directory for established peers.
    pub fn replace_known_server_endpoints(
        &self,
        endpoints: impl IntoIterator<Item = SocketAddrV4>,
    ) {
        let mut ports = HashMap::new();
        for endpoint in endpoints {
            let port = Some(endpoint.port());
            ports
                .entry(*endpoint.ip())
                .and_modify(|known| {
                    if *known != port {
                        *known = None;
                    }
                })
                .or_insert(port);
        }
        *self.known_server_ports.write() = ports;
    }

    /// Return a canonical base endpoint only when the server IP is unambiguous.
    pub fn known_server_endpoint(&self, ip: Ipv4Addr) -> Option<SocketAddr> {
        let port = self.known_server_ports.read().get(&ip).copied().flatten()?;
        Some(SocketAddrV4::new(ip, port).into())
    }

    pub(crate) fn try_browse_catalog_read(&self) -> Option<tokio::sync::SemaphorePermit<'_>> {
        self.browse_catalog_reads.try_acquire().ok()
    }

    pub(crate) async fn authorizes_friend_browse(
        &self,
        identity: [u8; 16],
        fingerprint: [u8; 32],
    ) -> bool {
        let metadata = self.metadata.clone();
        tokio::task::spawn_blocking(move || metadata.has_friend_browse_key(&identity, &fingerprint))
            .await
            .is_ok_and(|result| result.unwrap_or(false))
    }

    /// Load any persisted transfer manifests and create the runtime root if it
    /// does not exist yet.
    pub fn load_or_create(root_dir: &Path) -> Result<Self> {
        fs::create_dir_all(root_dir).with_context(|| {
            format!("failed to create ED2K transfer root {}", root_dir.display())
        })?;
        let metadata = MetadataStore::open(root_dir.join("metadata.sqlite"))?;
        Self::load_or_create_with_metadata(root_dir, metadata)
    }

    pub fn load_or_create_with_metadata(root_dir: &Path, metadata: MetadataStore) -> Result<Self> {
        Self::load_or_create_with_metadata_and_upload_queue(
            root_dir,
            metadata,
            Ed2kUploadQueueConfig::default(),
            0,
            Ed2kDownloadCoordinatorConfig::default(),
        )
    }

    /// Load transfer state using the ED2K runtime policy supplied by the daemon/core config.
    pub fn load_or_create_with_metadata_and_config(
        root_dir: &Path,
        metadata: MetadataStore,
        config: &Ed2kRuntimeConfig,
    ) -> Result<Self> {
        Self::load_or_create_with_metadata_and_config_catalog_mode(
            root_dir, metadata, config, false,
        )
    }

    /// Defer persisted completed-catalog exposure during synchronous daemon
    /// construction. Startup must first reconcile filesystem authority, then
    /// call [`Self::hydrate_initial_shared_catalog`] before binding REST or
    /// starting ED2K/Kad. The remaining pages can hydrate in the background.
    pub fn load_or_create_with_metadata_and_config_progressive_catalog(
        root_dir: &Path,
        metadata: MetadataStore,
        config: &Ed2kRuntimeConfig,
    ) -> Result<Self> {
        Self::load_or_create_with_metadata_and_config_catalog_mode(root_dir, metadata, config, true)
    }

    fn load_or_create_with_metadata_and_config_catalog_mode(
        root_dir: &Path,
        metadata: MetadataStore,
        config: &Ed2kRuntimeConfig,
        defer_completed_catalog: bool,
    ) -> Result<Self> {
        Self::load_or_create_with_metadata_and_upload_queue_catalog_mode(
            root_dir,
            metadata,
            upload_queue_config_from_policy(&config.upload_queue),
            config.download_limit_bytes_per_sec,
            (
                download_coordinator_config_from_policy(config),
                config.persistence_limits,
            ),
            defer_completed_catalog,
        )
    }

    /// Load any persisted transfer manifests with an explicit inbound upload
    /// queue policy and create the runtime root if it does not exist yet.
    pub(crate) fn load_or_create_with_upload_queue(
        root_dir: &Path,
        upload_queue_config: Ed2kUploadQueueConfig,
    ) -> Result<Self> {
        fs::create_dir_all(root_dir).with_context(|| {
            format!("failed to create ED2K transfer root {}", root_dir.display())
        })?;
        let metadata = MetadataStore::open(root_dir.join("metadata.sqlite"))?;
        Self::load_or_create_with_metadata_and_upload_queue(
            root_dir,
            metadata,
            upload_queue_config,
            0,
            Ed2kDownloadCoordinatorConfig::default(),
        )
    }

    pub(crate) fn load_or_create_with_metadata_and_upload_queue(
        root_dir: &Path,
        metadata: MetadataStore,
        upload_queue_config: Ed2kUploadQueueConfig,
        download_limit_bytes_per_sec: u64,
        coordinator_config: Ed2kDownloadCoordinatorConfig,
    ) -> Result<Self> {
        Self::load_or_create_with_metadata_and_upload_queue_catalog_mode(
            root_dir,
            metadata,
            upload_queue_config,
            download_limit_bytes_per_sec,
            (coordinator_config, TransferPersistenceLimits::default()),
            false,
        )
    }

    fn load_or_create_with_metadata_and_upload_queue_catalog_mode(
        root_dir: &Path,
        metadata: MetadataStore,
        upload_queue_config: Ed2kUploadQueueConfig,
        download_limit_bytes_per_sec: u64,
        (coordinator_config, persistence_limits): (
            Ed2kDownloadCoordinatorConfig,
            TransferPersistenceLimits,
        ),
        defer_completed_catalog: bool,
    ) -> Result<Self> {
        fs::create_dir_all(root_dir).with_context(|| {
            format!("failed to create ED2K transfer root {}", root_dir.display())
        })?;
        let (initial_catalog, hydration_pending) = if defer_completed_catalog {
            (IndexedSharedCatalog::default(), true)
        } else {
            (
                transfer_sql::completed_catalog_from_metadata_store(&metadata, &|| true)?
                    .expect("initial catalog construction is not cancelled")
                    .catalog,
                false,
            )
        };
        let category_root_epoch = Arc::new(AtomicU64::new(0));
        let category_root_dirty = Arc::new(AtomicBool::new(false));
        let share_publication_failed = Arc::new(AtomicBool::new(false));
        let stripes = Arc::new(std::sync::Mutex::new(catalog::ShareStripes::default()));
        let local_mutations = Arc::new(local_mutation::LocalMutationRegistry::new(
            persistence_limits,
        ));
        let manifest_cache = Arc::new(Mutex::new(resident_table::ResidentCache::new(Arc::clone(
            &local_mutations.residents,
        ))?));
        let checkpoint_state = Arc::new(Mutex::new(resident_table::ResidentTable::new(
            Arc::clone(&local_mutations.residents),
        )?));
        let share_eligibility = Arc::new(catalog::SharedEligibility::new(
            metadata.clone(),
            Arc::clone(&category_root_epoch),
            Arc::clone(&category_root_dirty),
            Arc::clone(&share_publication_failed),
            stripes,
            Arc::clone(&manifest_cache),
            Arc::clone(&local_mutations),
        ));
        let mut initial_catalog = initial_catalog;
        initial_catalog.set_eligibility(Arc::clone(&share_eligibility));
        let parked_credit = Arc::new(parking_lot::Mutex::new(
            credit_ledger::ParkedCreditLedger::new(),
        ));
        initial_catalog.set_accounting(file_accounting::SharedFileAccounting(Arc::clone(
            &parked_credit,
        )));
        let shared_catalog = Arc::new(RwLock::new(initial_catalog));
        // The ban store is built before the upload queue so the queue state can
        // hand a no-request repeat-offender straight to the shared ban list
        // (RUST-PAR-020 U-GAP3, mirroring `client->Ban(...)`, UploadQueue.cpp:1640).
        let ban_store = Arc::new(crate::ban_store::BanStore::new());
        let mut upload_queue_state = Ed2kUploadQueueState::new(upload_queue_config);
        let peer_connections = upload_queue_state.peer_connections.clone();
        upload_queue_state.hydrate_upload_wait_observations(&metadata, upload::unix_time_s())?;
        let peer_browse = crate::ed2k_tcp::PeerBrowseRegistry::with_store(
            metadata.clone(),
            Arc::clone(&ban_store),
        );
        upload_queue_state.set_ban_store(Arc::clone(&ban_store));
        upload_queue_state.set_shared_catalog(&shared_catalog);
        let runtime = Self {
            root_dir: root_dir.to_path_buf(),
            metadata,
            shared_catalog,
            share_eligibility,
            local_mutations,
            source_probe_slots: Arc::new(tokio::sync::Semaphore::new(2)),
            source_discovery_session: uuid::Uuid::new_v4().into_bytes(),
            shared_catalog_generation: Arc::new(AtomicU64::new(0)),
            shared_catalog_hydration_cursor: StdMutex::new(None),
            shared_payload_hydration_cursor: StdMutex::new(None),
            shared_local_hydration_done: AtomicBool::new(false),
            catalog_hydration_owner: Mutex::new(()),
            shared_catalog_hydration_pending: AtomicBool::new(hydration_pending),
            servable_shared_hash_cache: Arc::new(StdMutex::new(ServableSharedHashCache::default())),
            callback_tickets: Arc::new(StdMutex::new(callback::CallbackTicketStore::default())),
            direct_callbacks: direct_callback::DirectCallbacks::default(),
            kad_callbacks: KadCallbackSender::default(),
            buddy_sources: Arc::default(),
            callback_preparations: Arc::new(callback_preparation::CallbackPreparations::default()),
            manifest_locks: Arc::new(StdMutex::new(HashMap::new())),
            content_locks: Arc::new(StdMutex::new(HashMap::new())),
            job_storage: Arc::default(),
            category_assignment_gate: Arc::new(RwLock::new(())),
            category_root_selection: Arc::new(RwLock::new(())),
            category_root_epoch,
            category_root_dirty,
            share_publication_failed,
            category_root_epoch_ready: Arc::new(Notify::new()),
            #[cfg(test)]
            file_request_eligibility_waiting: StdMutex::new(None),
            lifecycle_locks: Arc::new(StdMutex::new(HashMap::new())),
            direct_copy_waits: Default::default(),
            manifest_cache,
            manifest_checkpoint_state: checkpoint_state,
            download_progress_observer: None,
            download_block_leases: block_lease::DownloadBlockLeaseRegistry::default(),
            aich_requests: aich_request::AichRequestRegistry::default(),
            verification_workers: Default::default(),
            aich_salvage_workers: Arc::new(tokio::sync::Semaphore::new(2)),
            #[cfg(test)]
            aich_salvage_worker_gate: StdMutex::new(None),
            next_download_block_lease_id: Arc::new(AtomicU64::new(1)),
            payload_handles: Arc::new(StdMutex::new(HashMap::new())),
            source_exchange: SourceExchangeState::default(),
            aich_root_corroboration: Arc::new(StdMutex::new(HashMap::new())),
            #[cfg(test)]
            aich_persist_barrier: Arc::new(StdMutex::new(None)),
            download_activity: Arc::new(StdMutex::new(HashMap::new())),
            empty_grants: Arc::default(),
            download_sources: Arc::new(StdMutex::new(HashMap::new())),
            download_routes: download_route::DownloadRoutes::default(),
            queued_grants: Default::default(),
            download_abuse: Arc::new(parking_lot::Mutex::new(
                download_abuse::DownloadAbuseTracker::default(),
            )),
            upload_file_churn: Arc::new(StdMutex::new(HashMap::new())),
            parked_credit,
            credit_flush_gate: Arc::new(parking_lot::Mutex::new(())),
            upload_queue: Arc::new(Mutex::new(upload_queue_state)),
            upload_wait_checkpoint_writer: Arc::new(Mutex::new(
                upload::UploadWaitCheckpointWriter::default(),
            )),
            #[cfg(feature = "packet-diagnostics")]
            client_udp_queue_pressure: Arc::new(StdMutex::new(
                reask_reciprocity::DiagnosticClientUdpQueuePressureState::default(),
            )),
            download_throttle: Arc::new(Mutex::new(Ed2kDownloadThrottle::new(
                download_limit_bytes_per_sec,
            ))),
            download_coordinator: Arc::new(parking_lot::Mutex::new(Ed2kDownloadCoordinator::new(
                coordinator_config,
            ))),
            inbound_connections: Arc::default(),
            served_buddy_policy: parking_lot::Mutex::new(
                inbound_admission::ServedBuddyPolicy::new(
                    upload_queue_config.upload_limit_bytes_per_sec,
                ),
            ),
            peer_connections,
            next_upload_connection_id: AtomicU64::new(1),
            session_downloaded_bytes: AtomicU64::new(0),
            session_uploaded_bytes: AtomicU64::new(0),
            shared_publish_demand_revision: Arc::new(AtomicU64::new(0)),
            shared_publish_demand_notify: Arc::new(Notify::new()),
            shared_source_invalidations: Ed2kSharedSourceInvalidationSignal::default(),
            shared_files_visibility: AtomicU8::new(SharedFilesVisibility::Everyone as u8),
            peer_browse,
            known_server_ports: parking_lot::RwLock::default(),
            browse_catalog_reads: tokio::sync::Semaphore::new(2),
            ich_enabled: AtomicBool::new(true),
            #[cfg(test)]
            raw_part_read_attempts: Arc::new(AtomicUsize::new(0)),
            ban_store,
            corruption_blackbox: Arc::new(StdMutex::new(HashMap::new())),
        };
        // Credit aging on startup: drop peer credit rows last seen > 150 days ago
        // (eMule CClientCreditsList::LoadList, ClientCredits.cpp:240-251). The
        // ban list itself is intentionally NOT persisted, matching the master.
        if let Err(error) = runtime.prune_aged_peer_credits() {
            tracing::warn!("failed to prune aged peer credits on startup: {error:#}");
        }
        Ok(runtime)
    }

    /// Shared client ban store handle (eMule `CClientList` ban lists). Cloning
    /// the `Arc` lets the listener / download driver / reask runtime / core
    /// consult and mutate the same in-memory, TTL'd ban set.
    #[must_use]
    pub fn ban_store(&self) -> Arc<crate::ban_store::BanStore> {
        Arc::clone(&self.ban_store)
    }

    /// Hold one live ED2K peer connection in the per-IP registry. The returned
    /// guard releases the count on every normal, error, and cancellation exit.
    pub(crate) fn register_peer_connection(
        &self,
        ip: IpAddr,
    ) -> peer_connections::Ed2kPeerConnectionGuard {
        self.peer_connections.register(ip)
    }

    pub(crate) fn live_peer_connections_from(&self, ip: IpAddr) -> usize {
        self.peer_connections.count(ip)
    }

    /// Return a cloneable signal that fires when upload demand changes the
    /// shared-file publish rank inputs.
    #[must_use]
    pub fn shared_publish_demand_signal(&self) -> Ed2kSharedPublishDemandSignal {
        Ed2kSharedPublishDemandSignal {
            revision: Arc::clone(&self.shared_publish_demand_revision),
            notify: Arc::clone(&self.shared_publish_demand_notify),
        }
    }

    /// Return the process-local stream of share-in-place authority failures.
    #[must_use]
    pub fn shared_source_invalidation_signal(&self) -> Ed2kSharedSourceInvalidationSignal {
        self.shared_source_invalidations.clone()
    }

    pub(crate) fn notify_shared_publish_demand_changed(&self) {
        self.shared_publish_demand_revision
            .fetch_add(1, Ordering::AcqRel);
        self.shared_publish_demand_notify.notify_waiters();
    }

    /// Ban a client by IP and/or user hash for `CLIENTBANTIME` (4h), mirroring
    /// `CClientList::AddBannedClient(pClient, clientBanScopeBoth)`.
    pub fn ban_client(&self, ip: Option<Ipv4Addr>, user_hash: Option<[u8; 16]>) {
        self.ban_store.ban(ip, user_hash);
    }

    /// Whether the client identified by `ip` and/or `user_hash` is currently
    /// banned by either key (`CClientList::IsBannedClient`).
    #[must_use]
    pub fn is_client_banned(&self, ip: Option<Ipv4Addr>, user_hash: Option<&[u8; 16]>) -> bool {
        self.ban_store.is_banned(ip, user_hash)
    }

    pub(crate) fn note_download_out_of_part(
        &self,
        peer: SocketAddr,
        user_hash: Option<[u8; 16]>,
    ) -> download_abuse::OutOfPartRecord {
        self.download_abuse
            .lock()
            .note_out_of_part(peer, user_hash, Instant::now())
    }

    pub(crate) fn download_out_of_part_accept_guard(
        &self,
        peer: SocketAddr,
        user_hash: Option<[u8; 16]>,
    ) -> download_abuse::OutOfPartAcceptGuard {
        self.download_abuse
            .lock()
            .accept_guard(peer, user_hash, Instant::now())
    }

    pub(crate) fn note_download_out_of_part_suppression(
        &self,
        peer: SocketAddr,
        user_hash: Option<[u8; 16]>,
    ) -> download_abuse::OutOfPartSuppressionRecord {
        self.download_abuse
            .lock()
            .note_out_of_part_suppression(peer, user_hash, Instant::now())
    }

    pub(crate) fn note_download_queue_rank(
        &self,
        peer: SocketAddr,
        user_hash: Option<[u8; 16]>,
        expected: bool,
        downloading: bool,
    ) -> download_abuse::QueueRankDecision {
        self.download_abuse.lock().note_queue_rank(
            peer,
            user_hash,
            expected,
            downloading,
            Instant::now(),
        )
    }

    /// Reserve global download budget for `byte_count` inbound payload bytes,
    /// returning the delay the download task must await before consuming them.
    ///
    /// The symmetric counterpart to `reserve_upload_payload_budget`: every
    /// transfer task draws from one shared token bucket, so the SUM of all
    /// concurrent transfers' inbound payload respects the configured cap. A
    /// no-op (instant) when the limit is 0 (unlimited).
    pub(crate) async fn reserve_download_payload_budget(
        &self,
        byte_count: u64,
    ) -> Ed2kDownloadThrottleReservation {
        self.reserve_download_payload_budget_at(byte_count, Instant::now())
            .await
    }

    pub(crate) async fn reserve_download_payload_budget_at(
        &self,
        byte_count: u64,
        now: Instant,
    ) -> Ed2kDownloadThrottleReservation {
        let (reservation, limit_bytes_per_sec) = {
            let mut throttle = self.download_throttle.lock().await;
            let reservation = throttle.reserve_download_payload(byte_count, now);
            (reservation, throttle.limit_bytes_per_sec())
        };
        // `throttle_applied` (uniform-diagnostics-v2 schema §3.5): the shared
        // inbound rate limiter delayed this read. `delayMs` is S (exact timing
        // differs per client); `limitBytesPerSec` is C (the configured limit).
        if !reservation.delay.is_zero() {
            crate::diag_event::emit(
                "sched",
                "throttle_applied",
                "info",
                serde_json::json!({}),
                serde_json::json!({
                    "outcome": "applied",
                    "delayMs": u64::try_from(reservation.delay.as_millis()).unwrap_or(u64::MAX),
                    "limitBytesPerSec": limit_bytes_per_sec,
                }),
            );
        }
        reservation
    }

    /// Exercise real download pacing at a fixed instant in profile qualification.
    #[cfg(feature = "persistence-qualification")]
    pub async fn qualification_download_pacing_delay(
        &self,
        byte_count: u64,
        now: Instant,
    ) -> Duration {
        self.reserve_download_payload_budget_at(byte_count, now)
            .await
            .delay
    }

    /// Replace the active global download rate limit (0 = unlimited). Threaded
    /// from the daemon/REST settings like the upload limit.
    pub async fn apply_download_limit(&self, limit_bytes_per_sec: u64) {
        self.download_throttle
            .lock()
            .await
            .set_limit(limit_bytes_per_sec);
    }

    /// Return the active global download rate limit in bytes per second
    /// (0 = unlimited).
    pub async fn download_limit_bytes_per_sec(&self) -> u64 {
        self.download_throttle.lock().await.limit_bytes_per_sec()
    }

    /// Signal that a granted outgoing source connection has completed its TCP
    /// connect + hello handshake, transitioning it from half-open to established
    /// (eMule `m_nHalfOpen` decrement). Frees a half-open budget slot for a new
    /// connect. Called by the download driver once the peer session reaches the
    /// connected/hello-done point. Saturating: a no-op when nothing is half-open.
    pub fn mark_connection_established(&self) {
        self.download_coordinator
            .lock()
            .mark_connection_established();
    }

    /// Whether one more source may be engaged over TCP for a file already
    /// holding `current_source_count` sources (eMule `GetMaxSourcePerFileSoft`).
    pub fn can_engage_file_source(&self, current_source_count: usize) -> bool {
        self.download_coordinator
            .lock()
            .can_engage_source(current_source_count)
    }

    /// The active Server UDP and Kad source-supplementation cap for each file.
    pub fn source_supplement_cap(&self) -> usize {
        self.download_coordinator
            .lock()
            .config()
            .max_source_per_file_udp()
    }

    /// Whether a file holding `current_source_count` sources may issue a UDP
    /// source reask (eMule `GetMaxSourcePerFileUDP`).
    pub fn can_reask_file_via_udp(&self, current_source_count: usize) -> bool {
        self.download_coordinator
            .lock()
            .can_reask_via_udp(current_source_count)
    }

    /// Whether a No-Needed-Parts source of a file already holding
    /// `current_source_count` sources should be purged instead of held for the
    /// doubled reask cycle (eMule `CPartFile::Process` `DS_NONEEDEDPARTS` purge,
    /// PartFile.cpp:3059: `GetSourceCount() >= GetMaxSources() * 4 / 5`).
    pub fn should_purge_nnp_source(&self, current_source_count: usize) -> bool {
        self.download_coordinator
            .lock()
            .should_purge_nnp_source(current_source_count)
    }

    /// Round-robin the next file index due for a global UDP source reask,
    /// enforcing the minimum global inter-reask interval (eMule
    /// `CDownloadQueue::Process` `m_udcounter` rotation + `SendNextUDPPacket`).
    /// `None` means the pacing floor has not elapsed or nothing is eligible.
    pub fn next_reask_file_slot(&self, file_count: usize) -> Option<usize> {
        self.download_coordinator
            .lock()
            .next_reask_slot(file_count, Instant::now())
    }

    /// Replace the active download coordinator configuration (live settings
    /// update). Counters are preserved; the new caps apply on the next decision.
    pub fn apply_download_coordinator_config(&self, config: Ed2kDownloadCoordinatorConfig) {
        self.download_coordinator.lock().set_config(config);
        self.inbound_connections.changed.notify_waiters();
    }

    pub(crate) fn reserve_source_exchange(
        &self,
        token: JobToken,
        endpoint: SocketAddr,
        user_hash: Option<[u8; 16]>,
        total: usize,
        complete: Option<bool>,
        now: Instant,
    ) -> Option<source_exchange::SourceExchangePermit> {
        let _session = self.active_job_session(token)?;
        let mut counts = self.source_exchange_counts(token, endpoint, user_hash, total, now);
        if !self.can_engage_file_source(counts.total) {
            return None;
        }
        if let Some(complete) = complete {
            counts.complete = complete;
        }
        self.source_exchange.reserve(
            SourceExchangeRequest {
                token,
                endpoint,
                user_hash,
                counts,
            },
            now,
        )
    }

    /// Read-only preference in the direct UDP window. Only the eventual TCP
    /// writer may reserve and charge a request. Buddy routes have no such gate.
    pub(crate) fn source_exchange_preference(
        &self,
        token: JobToken,
        endpoint: SocketAddr,
        user_hash: Option<[u8; 16]>,
        plan: SourceExchangePlan,
        now: Instant,
    ) -> Option<JobToken> {
        let sessions = self.active_job_session(token)?;
        let counts = self.source_exchange_counts(token, endpoint, user_hash, plan.total, now);
        let current = SourceExchangeRequest {
            token,
            endpoint,
            user_hash,
            counts,
        };
        if self.can_engage_file_source(counts.total)
            && self.source_exchange.can_request(current, now, None)
        {
            return Some(token);
        }
        let (other, _, total) = plan.alternate?;
        // Both jobs share one storage registry. Check the second generation
        // under the guard we already hold. Locking it again would deadlock
        // the single UDP worker precisely when A4AF wins over the current file.
        if sessions.get(&other.job_id)?.token != other {
            return None;
        }
        let mut alternate = self.source_exchange_counts(other, endpoint, user_hash, total, now);
        alternate.total = alternate.total.saturating_add(1);
        alternate.valid = alternate.valid.saturating_add(1);
        let request = SourceExchangeRequest {
            token: other,
            counts: alternate,
            ..current
        };
        (self.can_engage_file_source(alternate.total)
            && self
                .source_exchange
                .can_request(request, now, Some(counts.valid)))
        .then_some(other)
    }

    pub(crate) async fn note_source_exchange_answer(&self, token: JobToken, now: Instant) {
        let Some(_session) = self.active_job_session(token) else {
            return;
        };
        self.source_exchange.note_answer(token, now);
    }
}

/// Build the shared download-coordinator config from the daemon/core
/// `Ed2kRuntimeConfig`, mirroring the eMule defaults
/// (`GetMaxConnections`/`GetMaxConperFive`/`GetDefaultMaxSourcesPerFile`).
pub fn download_coordinator_config_from_policy(
    config: &Ed2kRuntimeConfig,
) -> Ed2kDownloadCoordinatorConfig {
    Ed2kDownloadCoordinatorConfig {
        max_connections: config.max_connections,
        max_connections_per_window: config.max_new_connections_per_five_seconds,
        connection_window: DEFAULT_CONNECTION_WINDOW,
        max_half_open_connections: config.max_half_open_connections,
        max_sources_per_file: config.max_sources_per_file,
        reask_pacing_interval: DEFAULT_REASK_PACING_INTERVAL,
    }
}

pub(super) fn upload_queue_config_from_policy(
    policy: &Ed2kUploadQueueRuntimeConfig,
) -> Ed2kUploadQueueConfig {
    let soft_queue_size = u32::try_from(policy.waiting_capacity).unwrap_or(u32::MAX);
    Ed2kUploadQueueConfig {
        base_slots: policy.base_slots.max(1),
        credit_system_enabled: policy.credit_system_enabled,
        elastic_percent: policy.elastic_percent.min(100),
        upload_limit_bytes_per_sec: policy.upload_limit_bytes_per_sec,
        elastic_underfill_bytes_per_sec: policy.elastic_underfill_bytes_per_sec,
        elastic_underfill: Duration::from_secs(policy.elastic_underfill_secs.max(1)),
        waiting_capacity: usize::try_from(upload_queue::hard_queue_limit(soft_queue_size))
            .unwrap_or(usize::MAX),
        soft_queue_size,
        waiting_timeout: Duration::from_secs(policy.waiting_timeout_secs.max(1)),
        granted_timeout: Duration::from_secs(policy.granted_timeout_secs.max(1)),
        upload_timeout: Duration::from_secs(policy.upload_timeout_secs.max(1)),
        // Session rotation caps: 0 stays 0 (cap disabled), mirroring the oracle
        // disabled session-transfer mode / zero time limit.
        session_transfer_percent: policy.session_transfer_percent.min(100),
        session_time_limit: Duration::from_secs(policy.session_time_limit_secs),
    }
}

pub(super) fn upload_queue_policy_from_config(
    config: Ed2kUploadQueueConfig,
) -> Ed2kUploadQueueRuntimeConfig {
    Ed2kUploadQueueRuntimeConfig {
        base_slots: config.base_slots,
        credit_system_enabled: config.credit_system_enabled,
        elastic_percent: config.elastic_percent,
        upload_limit_bytes_per_sec: config.upload_limit_bytes_per_sec,
        elastic_underfill_bytes_per_sec: config.elastic_underfill_bytes_per_sec,
        elastic_underfill_secs: config.elastic_underfill.as_secs(),
        waiting_capacity: config.soft_queue_size as usize,
        waiting_timeout_secs: config.waiting_timeout.as_secs(),
        granted_timeout_secs: config.granted_timeout.as_secs(),
        upload_timeout_secs: config.upload_timeout.as_secs(),
        session_transfer_percent: config.session_transfer_percent,
        session_time_limit_secs: config.session_time_limit.as_secs(),
    }
}

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
