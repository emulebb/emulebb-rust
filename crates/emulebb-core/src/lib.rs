use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fmt, fs,
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
pub use discovery_fetch::{
    DiscoveryRouteInterrupted, DiscoveryUrlPolicy, NODES_DAT_MAX_BYTES, SERVER_MET_MAX_BYTES,
    discovery_client_builder, fetch_discovery_bytes,
};
pub use emulebb_ed2k::ban_store::{
    BanKey, BanOrigin, BanOutcome, BanScope, ClientBan, ClientBanPage,
};
#[cfg(test)]
use emulebb_ed2k::config::Ed2kUploadQueueRuntimeConfig;
#[cfg(test)]
use emulebb_ed2k::ed2k_server::Ed2kSearchFile;
pub use emulebb_ed2k::ed2k_tcp::{PeerBrowsePage, PeerBrowseQuery, PeerBrowseStatus};
pub use emulebb_ed2k::ed2k_transfer::LocalMutationError;
pub use emulebb_ed2k::ed2k_transfer::RetainedRead;
pub use emulebb_ed2k::long_path::{long_path, normal_path_display};
use emulebb_ed2k::{
    DirectCallbackArgs, DirectCallbackDispatchOutcome, DirectCallbackSender, NatManager,
    NatManagerBuilder, PortTestRegistry, ReaskSourceHandle,
    buddy_socket::{BuddyEligibility, BuddyRefusal, BuddySocketRegistry},
    config::{Ed2kRuntimeConfig, parse_server_endpoint},
    configure_local_client_udp_version,
    ed2k_server::{
        Ed2kBackgroundCallbackDispatchOutcome, Ed2kBackgroundKeywordSearchOutcome,
        Ed2kBackgroundSearchInterrupted, Ed2kFoundSource, Ed2kServerConnectMode,
        Ed2kServerConnectPlan, Ed2kServerControlHandle, Ed2kServerLoopOptions,
        Ed2kServerSearchHandle, Ed2kServerState, Ed2kUdpCallbackRequestOptions,
        Ed2kUdpKeywordSearchOptions, Ed2kUdpSourceBatchSearchOptions, OfferFilesPublishStats,
        SearchCriteria, ServerUdpPollSchedule, ed2k_server_control_channel,
        ed2k_server_list_event_channel, new_ed2k_server_search_channel,
        publish_shared_catalog_via_background_session, request_callback_via_background_session,
        request_callback_via_udp_server, run_ed2k_server_loop,
        search_keyword_via_background_session,
    },
    ed2k_tcp::{
        BuddyLinkEnd, Ed2kCallbackSessionHandle, Ed2kEstablishedPeerContext, Ed2kHelloIdentity,
        Ed2kListenerOptions, Ed2kPeerDownloadFile, Ed2kPeerDownloadOptions,
        Ed2kPeerDownloadOutcome, Ed2kPeerDownloadReport, Ed2kPeerUploadContext, Ed2kSecureIdent,
        HelloBuddySnapshot, OutboundBuddyLinkOptions, PeerHelloUdpReachability,
        download_files_from_peer_with_selector, ed2k_callback_session_channel,
        emule_connect_options, run_ed2k_listener, run_outbound_buddy_link,
        set_live_hello_buddy_snapshot,
    },
    ed2k_transfer::{
        ED2K_CALLBACK_TICKET_MAX_LIFETIME, ED2K_PART_SIZE, Ed2kCallbackReservation,
        Ed2kCallbackTicketRequest, Ed2kMediaMetadata, Ed2kResumeManifest, Ed2kSharedEntry,
        Ed2kSharedPublishDemandSignal, Ed2kSourceConnectionAdmission, Ed2kSourceHint,
        Ed2kTransferRuntime,
    },
    kad_firewall::{FirewallUdpPacketOutcome, FirewalledResponseOutcome, KadFirewallState},
    reachability::{
        ExternalReachability, ReachabilityRuntimeAuthority, ReachabilityRuntimeLease,
        RuntimeReachabilityWriter,
    },
    reask_command_channel, reask_event_channel, run_ed2k_udp_reask_loop,
    shared_publish_rank::{
        SharedPublishRank, SharedPublishRankInput, compare_shared_publish_rank, shared_publish_rank,
    },
};
#[cfg(test)]
use emulebb_ed2k::{MappingExposure, TransportProtocol};
use emulebb_index::{
    FileIndex, IndexedFile, KadFilePublishOutcome, KadLocalStore, SnoopEntry, SnoopQueue,
    publish_snapshot_from_metadata,
};
#[cfg(test)]
use emulebb_index::{KadLocalStoreConfig, SnoopQueueConfig, SnoopQueueFamilyCounts};
use emulebb_kad_dht::{
    DhtConfig, DhtError, DhtNode, HelloRoutingMutation, KadReplyTarget, KeywordPublishEntry,
    PublishAttemptStats, ReceivedKadPacket, RpcClassBudgetConfig, RpcWorkClass,
};
#[cfg(test)]
use emulebb_kad_dht::{SearchResult as KadSearchResult, SourceResult};
use emulebb_kad_proto::tag_name;
use emulebb_kad_proto::{
    CallbackReq, Ed2kHash, FindBuddyReq, FindBuddyRes, HelloResAck, KAD_VERSION, KadPacket, NodeId,
    PublishRes, Tag, TagValue, constants::KADEMLIA_VERSION2_47A, packet::ContactEntry,
};
#[cfg(test)]
use emulebb_kad_proto::{
    SearchKeyReq, SearchNotesReq, SearchRes, SearchResultEntry, SearchSourceReq,
};
pub use emulebb_metadata::DownloadSourceId;
use emulebb_metadata::{
    MetadataKadOutboundKeyword, MetadataKadOutboundPublish, MetadataKadOutboundPublishKey,
    MetadataKadSourceRoute, MetadataLocalShareEntry, MetadataStore, MetadataTransferPublishEntry,
};
pub use http_client::http_client_builder;
pub use persistence_owner::{PersistenceDiagnostics, PersistenceError, PersistenceLatency};
use time::OffsetDateTime;
use tokio::{
    net::TcpListener,
    sync::{Mutex, RwLock},
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

mod app_api;
mod build_identity;
mod callback_tracker;
mod categories;
mod category_api;
pub use category_api::{CATEGORY_PAGE_MAX_ROWS, CATEGORY_PAGE_WIRE_BYTES, CategoryPage};
mod core_settings;
mod settings;
pub use settings::{SettingsMutationError, SettingsSnapshot, SettingsWriteReply};
mod core_state;
mod delivery;
mod diag_ed2k_server_udp;
mod diag_kad_event;
mod diag_sched;
#[cfg(feature = "packet-diagnostics")]
mod diagnostic_protocol_fixture;
mod direct_download_runtime;
mod direct_file_selector;
mod discovery_fetch;
mod discovery_fetch_bound;
mod disk_guard;
mod storage_paths;
pub use storage_paths::{StorageCapacity, StoragePaths};
mod download_admission;
#[cfg(feature = "persistence-qualification")]
#[doc(hidden)]
pub use download_admission::PersistenceQualification;
mod download_attempts;
mod download_callback;
mod download_controls;
mod library_files;
mod library_locations;
pub use library_files::{
    LIBRARY_FILE_DETAIL_BYTES, LIBRARY_FILE_PAGE_BYTES, LibraryFile, LibraryFileDetail,
    LibraryFilePage, LibraryFileQuery, LibraryFileSort, LibraryFileView,
    MetadataLibraryCursorExpired,
};
mod library_policy;
pub use library_locations::{LIBRARY_LOCATION_PAGE_BYTES, LibraryLocation, LibraryLocationPage};
mod library_roots;
pub use library_policy::{LibraryReply, parse_canonical_md4};
pub use library_roots::{
    LibraryRoot, LibraryRootPage, LibraryRootWatchState, LibraryRootWriteReply, LibraryScan,
};
mod library_sharing;
pub use library_sharing::{
    LibraryFileChange, LibrarySharingOutcome, LibrarySharingReply, LibrarySharingRequest,
};
mod library_tags;
pub use library_tags::{
    LibraryTag, LibraryTagAssignment, LibraryTagChange, LibraryTagPage, LibraryTagReply,
    LibraryTagRequest, LibraryTagValue,
};
mod download_events;
pub use download_events::{
    DownloadChanges, DownloadContentBootstrap, DownloadContentChanges, DownloadEvent,
    DownloadEventDiagnostics, DownloadEventPosition, DownloadEventResetReason,
    DownloadEventSubscription,
};
mod download_patch_api;
pub use emulebb_metadata::{
    CurrentDownloadContent, DownloadContentHead, DownloadContentPage, DownloadJobQuery,
    DownloadJobView, DownloadPatchError, JobId, LocalContentAvailability, MetadataContentConflict,
    MetadataLocalContentChoiceRequired,
};
mod download_maintenance;
mod download_preparation;
mod download_scheduler;
mod download_selection;
pub use download_controls::{
    DownloadAction, DownloadChange, DownloadControlBatch, DownloadControlError,
    DownloadControlResult, DownloadVerification,
};
mod downloads;
use download_attempts::DownloadAttemptControl;
pub use downloads::{
    DownloadCommentPage, DownloadCounts, DownloadDelivery, DownloadDeliveryOwnership,
    DownloadDeliveryRetry, DownloadDeliveryState, DownloadDetail, DownloadFailure, DownloadPage,
    DownloadPart, DownloadPartPage, DownloadSourcePage, DownloadState, DownloadSummary,
    DownloadWaitingCode, DownloadWaitingDetail, DownloadWaitingReason,
};
mod download_source_registry;
mod download_task_supervisor;
mod ed2k_buddy_reask;
mod ed2k_dead_source_list;
mod ed2k_direct_download_types;
mod ed2k_download_retry;
mod ed2k_file_link_sources;
mod ed2k_file_type;
mod ed2k_net_drivers;
mod ed2k_publish_diagnostics;
mod ed2k_source_batch;
mod ed2k_sources;
mod friend_api;
mod hostname_lookup;
mod http_client;
mod kad_buddy;
mod kad_callback_initiator;
mod kad_control;
mod kad_firewall_schedule;
mod kad_hello;
mod kad_passive_replay;
mod kad_persistence;
mod kad_public_search;
mod kad_publish_cache;
mod kad_publish_capacity;
mod kad_publish_diagnostics;
mod kad_publish_schedule;
mod kad_routing_maintenance;
mod kad_snoop_entry;
mod kad_tcp_firewall_check;
mod kad_udp_firewall_check;
mod lifecycle;
mod local_search_response;
mod nat_port_hints;
mod network_api;
pub use network_api::{
    AutomaticStartupRouteInterrupted, DiscoveryImportReport, InitialMappingUnavailable,
};
mod network_binding;
mod network_diagnostics;
mod persistence_owner;
pub use emulebb_metadata::{LibraryTagError, valid_category_name};
pub use persistence_owner::CategoryNameConflict;
mod physical_disk;
mod profile_state;
mod search_api;
mod search_observations;
mod search_query;
mod search_queue;
mod search_queue_runtime;
mod search_state;
mod server_api;
mod server_list;
mod server_read;
pub use server_read::{ServerConnectionSummary, ServerResource, ServerResourcePage};
mod peer_browse_api;
mod shared_catalog_publisher;
mod shared_dir_monitor;
mod shared_directories;
mod shared_file_api;
mod shared_file_publication;
mod source_publish;
mod transfer_control_api;
pub use peer_browse_api::{
    KnownPeerView, PEER_BROWSE_MAX_OFFSET, PeerBrowseFileView, SavedBrowsePage,
};
mod transfer_create_api;
pub use transfer_create_api::DownloadCreateReply;
mod transfer_state_api;
mod upload_api;
pub use emulebb_ed2k::ed2k_transfer::Ed2kUploadQueuePageError;
pub use upload_api::{UPLOAD_PAGE_BYTES, UploadPage};
mod upload_view;
mod views;
pub mod vpn_guard;
use core_settings::{ed2k_download_coordinator_config, ed2k_upload_queue_policy};
pub(crate) use core_state::{CoreState, KadAichSearchVotes};
#[cfg(feature = "packet-diagnostics")]
pub use diagnostic_protocol_fixture::{
    BuddyRelayEligibilityFixtureError, BuddyRelayEligibilityFixtureErrorKind,
    BuddyRelayEligibilityFixtureState, ClientUdpQueuePressureFixture,
    ClientUdpQueuePressureFixtureError, ClientUdpQueuePressureFixtureErrorKind,
    ClientUdpQueuePressureFixtureState, QueuedLowIdSourceFixture, QueuedLowIdSourceFixtureError,
    QueuedLowIdSourceFixtureErrorKind, QueuedSourceReaskControl, QueuedSourceReaskControlError,
    QueuedSourceReaskControlErrorKind,
};
use direct_download_runtime::run_ed2k_direct_downloads;

use download_source_registry::DownloadSourceCandidate;
use ed2k_buddy_reask::detach_kad_buddy_sources_for_reask;
use ed2k_direct_download_types::{
    DirectDownloadAlternateOutcome, DirectDownloadJoin, DirectDownloadOptions,
    DirectDownloadOutcome, DirectDownloadSpawnContext,
};
use ed2k_file_type::ed2k_file_type_search_term;
use ed2k_net_drivers::{
    ed2k_nat_mappings, run_ed2k_public_ip_probe, run_ed2k_reask_reengage,
    run_ed2k_server_list_events, run_ed2k_stun_mapping_sample,
};
pub use ed2k_publish_diagnostics::Ed2kPublishDiagnostics;
use ed2k_source_batch::{
    ConnectedSourceWalk, Ed2kUdpSourceWalk, SourceDelivery, UdpSourceRequest,
    claim_kad_source_refresh, select_ed2k_udp_source_batch,
};
use ed2k_sources::{
    Ed2kServerCallbackRoute, OwnSourceIdentity, cancel_ed2k_server_callback_request,
    claim_ed2k_server_callback_request, collect_kad_download_size, collect_kad_ed2k_sources,
    commit_ed2k_server_callback_request, direct_download_candidate_sources, drop_self_sources,
    ed2k_server_callback_permitted, ed2k_server_callback_route, found_source_from_endpoint,
    global_udp_source_batch_server_attempts, global_udp_source_search_excluded_endpoint,
    hash_only_ed2k_search_query, kad_metadata_words, kad_source_result_to_ed2k_found_source,
    keyword_target, manifest_has_ed2k_transfer_progress, merge_download_sources,
    new_direct_ed2k_source_count, select_ed2k_download_size, should_query_kad_source_supplement,
    should_query_server_udp_source_supplement, should_refresh_ed2k_server_sources,
    should_skip_no_progress_source_requery, significant_keyword_words_unique,
    sort_download_sources, source_endpoint_key, source_key,
};
#[cfg(test)]
use ed2k_sources::{
    ed2k_keyword_server_attempts, exact_ed2k_hash_query_token, kad_keyword_lowercase,
    select_kad_download_size, significant_keyword_words,
};
use kad_buddy::{
    BuddyNeedInput, KadBuddyState, OutgoingBuddy, OutgoingBuddyBinding, buddy_search_target,
    find_buddy_res_matches, synchronized_outgoing_buddy_binding,
};
use kad_hello::{
    answer_kad_firewalled_request, answer_modern_kad_firewalled_request, build_kad_hello_response,
    kad_publish_within_tolerance, kad_req_masked_count, should_request_hello_res_ack,
};
#[cfg(test)]
use kad_hello::{
    build_kad_hello_request_tags, build_kad_hello_response_tags, firewalled_response_ip_for_sender,
};
#[cfg(test)]
use kad_passive_replay::{
    PassiveReplayFamily, index_passive_keyword_result, preferred_passive_replay_families,
    remember_passive_source_results,
};
use kad_passive_replay::{PassiveReplayRuntime, PassiveReplayWorker, run_kad_passive_replay_loop};
pub use kad_publish_diagnostics::{KadPublishCoverage, KadPublishDiagnostics};
use kad_snoop_entry::{
    build_keyword_snoop_entry, build_notes_snoop_entry, build_source_snoop_entry,
};
use local_search_response::send_local_search_response;
#[cfg(test)]
use local_search_response::split_stock_search_responses;
pub use network_binding::NetworkBindingStatus;
pub use network_diagnostics::{
    AssignmentStatus, Ed2kServerVerdict, EndpointDiagnostics, EndpointRole,
    ForwardedPortDiagnostics, GatewayGrantDiagnostics, InboundDiagnostics, KadFirewallVerdict,
    KadRecoveryDiagnostics, NetworkDiagnostics, NetworkEgressDiagnostics, NetworkReadiness,
    PublicIpObservation, PublicIpObservationSource,
};
use network_status_defaults::{ed2k_starting_status, ed2k_stopped_status, kad_starting_status};
use search_query::{SearchNetworkMethod, search_criteria_from_request};
use search_queue::{SearchQueue, SearchQueueLane};
use search_queue_runtime::Ed2kServerSearchOutcome;
use source_publish::{
    SourcePublishReachability, SourcePublishSettings, build_source_publish_tags,
    source_publish_client_hash,
};
use upload_view::{upload_from_snapshot, upload_policy_metrics_from_capacity};

use shared_dir_monitor::SharedDirMonitor;
pub use shared_directories::{
    SharedDirectories, SharedDirectoryHashActiveFile, SharedDirectoryHashDiskProgress,
    SharedDirectoryHashQueuedFile, SharedDirectoryHashRecentFile, SharedDirectoryReloadProgress,
    SharedDirectoryRoot, SharedFileIgnorePattern, SharedFileIgnorePatternUpdate,
    SharedFileIgnoreRule, SharedFileIgnoreRuleUpdate, SharedFileIgnores,
    consolidate_shared_directory_roots,
};
use shared_directories::{
    is_shared_file_ignore_rule, load_shared_file_ignore_policy, reload_progress_snapshot,
};
pub use shared_file_api::SharedFileIgnoresReply;

mod network_status_defaults;
mod rest_model;
mod rest_model_serde;
pub use build_identity::{
    BUILD_ARCHITECTURE, BUILD_CHANNEL, BUILD_FLAVOR, BUILD_SOURCE_REVISION, BUILD_VERSION,
    build_version_description,
};
use download_task_supervisor::DownloadTaskSupervisor;
pub use emulebb_ed2k::NatStatusSnapshot;
pub use emulebb_ed2k::{ed2k_file_extension, normalize_ed2k_file_name};
pub use rest_model::{
    AppInfo, AppLifecycle, Category, CategoryCreate, CategoryUpdate, DownloadConcurrency,
    DownloadConcurrencyMode, DownloadCreate, DownloadCreateSource, DownloadFileNameObservation,
    DownloadResidentMemory, DownloadResources, DownloadSource, DownloadSourceMetrics,
    DownloadUpdate, Ed2kNetworkConfig, Friend, FriendCreate, HostNameResolution, IndexingStatus,
    IpFilterStatus, KadNode, LibraryFileUpdate, LocalShare, LocalShareCreate, NetworkStatus,
    SEARCH_SIZE_VALUE_DESCRIPTION, Search, SearchCreate, SearchProgress, SearchResult,
    SearchResultDownloadCreate, SearchResultMedia, SearchResultObservation, SearchSpec, ServerInfo,
    SharedFileKadKeywordPublish, SharedFilePublicationStatus, SharedFilePublishLane,
    SharedFilePublishState, Status, Transfer, TransferComment, TransferStats,
    TransferThroughputStats, Upload, UploadPolicyMetrics, UploadScoreBreakdown, VpnGuardConfig,
    VpnGuardProbeStatus, VpnGuardStatus, normalize_search_input, parse_search_size,
    validate_normalized_search_query,
};
use views::{
    ServerLiveDetails, apply_download_source_stats, download_source_from_record,
    format_ed2k_file_link, kad_status_from_running, server_info_from_parts, source_friend_name,
    transfer_from_manifest, validate_url_import,
};

const LOCAL_KEYWORD_SEARCH_RESPONSE_LIMIT: usize = 300;
const LOCAL_SOURCE_SEARCH_RESPONSE_LIMIT: usize = 300;
const LOCAL_NOTES_SEARCH_RESPONSE_LIMIT: usize = 150;
const KAD_SHARED_FILE_PUBLISH_RETRY_SECS: u64 = 5;
const ED2K_LOCAL_SERVER_SEARCH_TIMEOUT_SECS: u64 = 50;
/// Max oracle freshness type returned to a KADEMLIA2_REQ (oracle passes 2 to
/// `GetClosestTo`), filtering out contacts staler than two age buckets.
const KAD_REQ_MAX_TYPE: u8 = 2;
const ED2K_HASH_ONLY_QUERY_PREFIX: &str = "ed2k::";
/// Upper bound on awaiting the initial UPnP reconcile before the first eD2k server
/// login (connection ordering: bind -> VPN guard -> UPnP await -> connect). Covers
/// SSDP discovery + AddPortMapping for both eD2k TCP and Kad UDP with headroom over
/// the 5s default discovery timeout, while bounding startup if the gateway is slow
/// or absent.
const ED2K_NAT_INITIAL_RECONCILE_TIMEOUT: Duration = Duration::from_secs(20);
const ED2K_SERVER_RETIRE_TIMEOUT: Duration = Duration::from_secs(2);

struct Ed2kRuntime {
    buddy_registry: BuddySocketRegistry,
    local_endpoints: Option<network_diagnostics::NetworkLocalEndpoints>,
    search_handle: Ed2kServerSearchHandle,
    server_state: Arc<RwLock<Ed2kServerState>>,
    /// Operator-facing server connection gate. This is deliberately separate
    /// from `shutdown`, which tears down the complete shared server/Kad stack.
    server_control: Ed2kServerControlHandle,
    dht: DhtNode,
    callback_sessions: Ed2kCallbackSessionHandle,
    /// Final Kad snapshot has completed before network teardown.
    kad_persistence_finished: bool,
    kad_publish_cache_checkpoint: Option<Arc<kad_publish_cache::KadPublishCacheCheckpoint>>,
    /// Shared Kad firewall verification state, read by `kad_status` to report the
    /// real UDP-firewall verdict (oracle `CUDPFirewallTester::IsFirewalledUDP`).
    kad_firewall: Arc<Mutex<KadFirewallState>>,
    /// Exclusive ownership of reachability facts published by this runtime.
    /// Retired before shutdown begins so late task writes are generation-fenced.
    reachability: Arc<parking_lot::Mutex<ReachabilityRuntimeLease>>,
    nat: Arc<NatManager>,
    shutdown: Arc<AtomicBool>,
    listener_task: Option<(CancellationToken, JoinHandle<()>)>,
    vpn_registration: Option<Arc<network_binding::VpnP2pRegistration>>,
    server_connect_plan: tokio::sync::watch::Sender<Ed2kServerConnectPlan>,
    /// Top-level server supervisor. It owns and drains all description/session
    /// descendants before completing.
    server_task: JoinHandle<()>,
    /// One coalescing request stream for the enabled TCP and UDP drivers.
    kad_firewall_recheck: Option<tokio::sync::watch::Sender<u64>>,
    tasks: Vec<JoinHandle<()>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Ed2kSharedCatalogPublishOutcome {
    Published(OfferFilesPublishStats),
    NoNetwork,
    NotConnected,
}

#[cfg(test)]
type TestWorkerGate = Arc<
    std::sync::Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            std::sync::mpsc::Receiver<()>,
        )>,
    >,
>;

#[cfg(test)]
type TestAsyncWorkerGate = Arc<
    tokio::sync::Mutex<
        Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    >,
>;

type CategoryProbeTask = JoinHandle<(
    emulebb_metadata::MetadataSharedCopyCandidate,
    bool,
    persistence_owner::ByteLease,
)>;

#[derive(Clone)]
pub struct EmulebbCore {
    started_at: Instant,
    instance_id: Arc<str>,
    version: String,
    metadata_store: MetadataStore,
    index: Arc<Mutex<FileIndex>>,
    ed2k_transfers: Arc<Ed2kTransferRuntime>,
    download_attempts: Arc<DownloadAttemptControl>,
    category_mutation_gate: Arc<Mutex<()>>,
    transfer_root: PathBuf,
    /// Profile/config directory whose volume must retain the MFC-compatible
    /// config free-space floor. Defaults to the transfer root's parent; the
    /// daemon supplies the exact profile directory via `with_profile_dir`.
    profile_dir: PathBuf,
    /// Default destination for finished-file delivery: a completed transfer
    /// without a category path is materialized by name into this directory
    /// (eMule global Incoming folder). Defaults next to the transfer root; the
    /// daemon overrides it from `incomingDir` config via [`with_incoming_dir`].
    incoming_dir: PathBuf,
    category_incoming_dir: Arc<PathBuf>,
    /// Retry/backoff and operator-facing error state for verified downloads
    /// whose finished-file materialization has not succeeded yet.
    delivery_cursor: Arc<Mutex<Option<emulebb_metadata::JobId>>>,
    cleanup_cursors: Arc<
        Mutex<(
            Option<emulebb_metadata::JobId>,
            Option<emulebb_metadata::JobId>,
        )>,
    >,
    /// Process lifecycle state surfaced by `GET /api/v1/app` (the `lifecycle`
    /// module maps it to the REST token). Starts `running`; the daemon flips it
    /// to `stopping` when graceful teardown begins so a polling controller sees
    /// the shutdown instead of a hardcoded `running`.
    lifecycle: Arc<std::sync::atomic::AtomicU8>,
    server_mutation_gate: Arc<Mutex<()>>,
    ed2k_network: Option<Arc<Ed2kNetworkConfig>>,
    ip_filter_reload: Arc<Mutex<()>>,
    /// Both enable flags take effect at startup. Network status must not wait on
    /// unrelated persistence holding the mutable core state.
    p2p_enabled_at_startup: bool,
    kad_local_store: Option<Arc<Mutex<KadLocalStore>>>,
    kad_publish_cache_writer: Arc<kad_publish_cache::KadPublishCacheWriter>,
    kad_snoop_queue: Option<Arc<Mutex<SnoopQueue>>>,
    ed2k_runtime: Arc<Mutex<Option<Ed2kRuntime>>>,
    /// Serializes final Kad snapshots with removal of the owning runtime.
    /// Persistence writers may need the runtime slot while applying live settings.
    kad_finalization: Arc<Mutex<()>>,
    ed2k_server_udp_poll_schedule: Arc<ServerUdpPollSchedule>,
    ed2k_startup_serial: Arc<Mutex<()>>,
    ed2k_connected_source_walk: Arc<Mutex<ConnectedSourceWalk>>,
    // One walk owns the pacing and charges its successful sends before it can be cancelled.
    ed2k_udp_source_walk: Arc<Mutex<Ed2kUdpSourceWalk>>,
    ed2k_stop_generation: Arc<std::sync::atomic::AtomicU64>,
    ed2k_startup: Arc<parking_lot::Mutex<Option<network_api::PendingEd2kStartup>>>,
    /// Handle for detaching queued download sources onto the UDP reask loop.
    /// `Some` only while connected with `enable_udp_reask`; read by the direct
    /// download driver to detach queued sources. `std::sync::Mutex` so the
    /// download closure can read it without `.await`.
    ed2k_reask_handle: Arc<std::sync::Mutex<Option<ReaskSourceHandle>>>,
    /// Single source of truth for our external reachability (public IP + advertised
    /// external eD2k TCP/UDP ports), read at hello/login-encode time. Fed by the
    /// server (OP_IDCHANGE), the STUN fallback, and the NAT-mapping sync.
    ed2k_reachability: ExternalReachability,
    /// Sole capability for replacing the active runtime reachability generation.
    /// Kept private to core lifecycle code; consumers receive readers or writers.
    ed2k_reachability_authority: Arc<ReachabilityRuntimeAuthority>,
    /// Latest route-bound probe evidence and the generation that may publish it.
    vpn_guard_egress: tokio::sync::watch::Sender<vpn_guard::EgressProbeState>,
    /// Tracks the detached per-transfer background download tasks for the current
    /// connected session, so `disconnect_ed2k` can abort them (they are otherwise
    /// untracked detached tasks that survive disconnect and orphan on shutdown).
    /// Tracked per-transfer download tasks. Connect and disconnect abort and
    /// drain this set before the next session may engage sources.
    ed2k_download_tasks: Arc<DownloadTaskSupervisor>,
    /// Live shared-directory auto-pickup monitor (eMule directory auto-monitor
    /// parity); rebuilt on reconfigure, torn down on `disconnect_ed2k`. See the
    /// `shared_dir_monitor` module.
    shared_dir_monitor: Arc<Mutex<Option<SharedDirMonitor>>>,
    /// Serial bounded re-hash worker for upload-time share-in-place authority
    /// invalidations. It is lifecycle-coupled to the directory monitor because
    /// both reconcile local source paths through the same ingest authority.
    shared_source_reconcile_worker: Arc<Mutex<Option<JoinHandle<()>>>>,
    shared_root_health_worker: Arc<Mutex<Option<JoinHandle<()>>>>,
    shared_monitor_lifecycle: Arc<Mutex<()>>,
    shared_watcher_gate: Arc<Mutex<()>>,
    shared_monitor_stopped: Arc<AtomicBool>,
    shared_monitor_fault: Arc<AtomicBool>,
    shared_root_snapshot:
        Arc<Mutex<Option<JoinHandle<anyhow::Result<shared_dir_monitor::RootIoResult>>>>>,
    shared_root_sql:
        Arc<Mutex<Option<JoinHandle<anyhow::Result<shared_dir_monitor::RootSqlResult>>>>>,
    shared_root_unpublished: Arc<AtomicBool>,
    shared_root_fault: Arc<AtomicBool>,
    #[cfg(test)]
    shared_root_sql_gate: TestWorkerGate,
    #[cfg(test)]
    shared_root_io_gate: TestWorkerGate,
    #[cfg(test)]
    shared_implicit_sql_gate: TestWorkerGate,
    #[cfg(test)]
    category_probe_gate: TestWorkerGate,
    #[cfg(test)]
    download_hydration_busy: Arc<AtomicBool>,
    #[cfg(test)]
    download_ready_count: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    download_delivery_gate: TestAsyncWorkerGate,
    #[cfg(test)]
    category_probe_waiting: Arc<std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
    shared_root_change: Arc<shared_dir_monitor::RootChangeSignal>,
    category_probe_sender: Arc<
        std::sync::Mutex<
            Option<tokio::sync::mpsc::Sender<persistence_owner::category::CategoryProbeJob>>,
        >,
    >,
    category_probe_slot: Arc<Mutex<Option<CategoryProbeTask>>>,
    /// Files still pending the initial hash in the detached background reload
    /// worker; surfaced as `hashingCount` on `GET /library/scan`. Await-free
    /// atomic shared by the sync primitive and the worker (see `shared_directories`).
    shared_hashing_count: Arc<std::sync::atomic::AtomicI64>,
    /// Path-free live counters for the latest shared-directory reload plan.
    /// This is deliberately separate from tracing so REST can report why hashing
    /// is active without exposing operator file paths or names.
    shared_directory_reload_progress: Arc<std::sync::Mutex<SharedDirectoryReloadProgress>>,
    shared_file_ignore_cache: Arc<shared_directories::SharedFileIgnoreCache>,
    /// Serializes synchronous and detached shared-directory reload execution.
    /// Detached requests still coalesce through the running/pending flags below,
    /// while this gate prevents either API from overlapping catalog persistence.
    shared_reload_gate: Arc<Mutex<()>>,
    shared_reload_running: Arc<AtomicBool>,
    shared_reload_pending: Arc<AtomicBool>,
    shared_reload_control: Arc<shared_directories::ReloadControl>,
    shared_reload_task: Arc<shared_directories::ReloadTaskSlot>,
    /// Coalesces ED2K server shared-catalog refreshes caused by share/hash
    /// completion. Large startup reloads can complete many files quickly; waiting
    /// for a server publish per file would serialize hashing behind network I/O.
    shared_catalog_publish_dirty: Arc<AtomicBool>,
    shared_catalog_publish_worker: Arc<AtomicBool>,
    shared_catalog_publish_last: Arc<Mutex<Option<Instant>>>,
    /// Files whose Kad NOTES clock must be reset on the next publish tick because
    /// their comment/rating was just edited (oracle `SetLastPublishTimeKadNotes(0)`).
    /// Drained by the Kad publisher. Uses `std::sync::Mutex` since it
    /// is only ever held for a brief insert/drain, never across an `.await`.
    kad_notes_dirty: Arc<std::sync::Mutex<HashSet<String>>>,
    kad_publish_schedule: Arc<KadPublishScheduleSlot>,
    kad_buddy_candidates: kad_buddy::SharedCandidates,
    nat_port_hints: Option<Arc<nat_port_hints::Checkpoint>>,
    kad_file_publication: shared_file_publication::SharedKadFilePublication,
    ed2k_publish_diagnostics: ed2k_publish_diagnostics::SharedEd2kPublishDiagnostics,
    kad_publish_diagnostics: kad_publish_diagnostics::SharedKadPublishDiagnostics,
    kad_publish_ceiling: Arc<std::sync::Mutex<u32>>,
    hostname_lookup_cache: Arc<hostname_lookup::HostNameLookupCache>,
    /// Connection-aware queue for network searches (`search_queue.rs` state
    /// machine + `search_queue_runtime.rs` drain task). `std::sync::Mutex` by
    /// design: guards are held for short sync sections only — never across an
    /// `.await` and never while acquiring the `state` lock — so the create
    /// path (state → queue) cannot deadlock against the drain path.
    search_queue: Arc<parking_lot::Mutex<SearchQueue>>,
    download_events: Arc<download_events::DownloadEvents>,
    /// Orders settings commit and runtime publication, including canceled waiters.
    persistence_owner: Arc<persistence_owner::PersistenceSlot>,
    #[cfg(test)]
    kad_startup_gate: Arc<std::sync::Mutex<Option<Arc<network_api::KadStartupGate>>>>,
    state: Arc<Mutex<CoreState>>,
}

impl EmulebbCore {
    pub fn new(
        version: impl Into<String>,
        index: FileIndex,
        transfer_root: impl AsRef<Path>,
    ) -> Result<Self> {
        Self::new_with_network(version, index, transfer_root, None)
    }

    pub fn new_with_network(
        version: impl Into<String>,
        index: FileIndex,
        transfer_root: impl AsRef<Path>,
        ed2k_network: Option<Ed2kNetworkConfig>,
    ) -> Result<Self> {
        Self::new_with_network_catalog_mode(version, index, transfer_root, ed2k_network, None)
    }

    /// Construct the daemon-facing core without exposing persisted completed
    /// catalog entries. The daemon must validate persisted storage, hydrate one
    /// initial cohort, and only then bind REST or start ED2K/Kad.
    pub fn new_with_network_progressive_catalog(
        version: impl Into<String>,
        index: FileIndex,
        transfer_root: impl AsRef<Path>,
        ed2k_network: Option<Ed2kNetworkConfig>,
    ) -> Result<Self> {
        Self::new_with_network_catalog_mode(
            version,
            index,
            transfer_root,
            ed2k_network,
            Some(download_admission::PersistenceQualification::Adaptive),
        )
    }

    #[cfg(feature = "persistence-qualification")]
    #[doc(hidden)]
    pub fn new_with_network_persistence_qualification(
        version: impl Into<String>,
        index: FileIndex,
        transfer_root: impl AsRef<Path>,
        ed2k_network: Option<Ed2kNetworkConfig>,
        policy: PersistenceQualification,
    ) -> Result<Self> {
        Self::new_with_network_catalog_mode(
            version,
            index,
            transfer_root,
            ed2k_network,
            Some(policy),
        )
    }

    fn new_with_network_catalog_mode(
        version: impl Into<String>,
        index: FileIndex,
        transfer_root: impl AsRef<Path>,
        ed2k_network: Option<Ed2kNetworkConfig>,
        progressive_policy: Option<download_admission::PersistenceQualification>,
    ) -> Result<Self> {
        if let Some(network) = ed2k_network.as_ref()
            && network.egress_route == emulebb_ed2k::networking::EgressRoute::DirectSystemRoute
        {
            // WHY: public runtime constructors must not accept a direct route
            // alongside an explicit interface or VPN guard. The bind IP here may
            // be auto-resolved, so only the original profile can classify it.
            anyhow::ensure!(
                !network.vpn_guard.mode.is_blocking()
                    && network
                        .p2p_bind_interface
                        .as_deref()
                        .is_none_or(|name| name.trim().is_empty()),
                "direct route conflicts with configured interface or VPN guard"
            );
        }
        let transfer_root = transfer_root.as_ref().to_path_buf();
        let metadata_store = index.metadata_store();
        let shared_directories = metadata_store
            .shared_directory_roots()?
            .into_iter()
            .map(|mut root| {
                root.monitor_owned = false;
                // Persisted intent is not a fresh filesystem health observation.
                root.accessible = false;
                root
            })
            .collect::<Vec<_>>();
        let core_state = profile_state::load_core_state(&metadata_store, shared_directories)?;
        let network_settings = &core_state.settings.values().network;
        let nat_port_hints = nat_port_hints::Checkpoint::open(
            &metadata_store,
            ed2k_network.as_ref(),
            network_settings.p2p.forwarded_port_source.is_external(),
        );
        let kad_buddy_candidates = if network_settings.kad_enabled
            && network_settings.remember_kad_buddies
            && ed2k_network
                .as_ref()
                .is_some_and(|network| network.kad_buddy_enabled)
        {
            kad_buddy::load_candidates(&metadata_store)
        } else {
            Default::default()
        };
        let p2p_enabled_at_startup = network_settings.ed2k_enabled || network_settings.kad_enabled;
        let ordinary_download_limit = core_state
            .settings
            .values()
            .transfers
            .max_concurrent_downloads;
        let passive_replay_enabled = ed2k_network
            .as_ref()
            .is_some_and(|network| network.kad_passive_replay_enabled);
        let upload_queue_policy = ed2k_upload_queue_policy(
            ed2k_network
                .as_ref()
                .map(|network| &network.ed2k.upload_queue),
            core_state.settings.values(),
        );
        let download_limit_bytes_per_sec = core_state
            .settings
            .values()
            .transfers
            .download_limit_bytes_per_second;
        let transfer_config = Ed2kRuntimeConfig {
            upload_queue: upload_queue_policy,
            persistence_limits: progressive_policy
                .map(download_admission::persistence_limits)
                .unwrap_or_default(),
            download_limit_bytes_per_sec,
            ..Ed2kRuntimeConfig::default()
        };
        let ed2k_transfers = if progressive_policy.is_some() {
            Ed2kTransferRuntime::load_or_create_with_metadata_and_config_progressive_catalog(
                &transfer_root,
                metadata_store.clone(),
                &transfer_config,
            )?
        } else {
            Ed2kTransferRuntime::load_or_create_with_metadata_and_config(
                &transfer_root,
                metadata_store.clone(),
                &transfer_config,
            )?
        };
        let download_events = Arc::new(download_events::DownloadEvents::default());
        let progress_events = Arc::clone(&download_events);
        let ed2k_transfers = ed2k_transfers.with_download_progress_observer(Arc::new(move |id| {
            progress_events.changed(id);
        }));
        if let Some(network) = &ed2k_network {
            server_list::publish_known_server_endpoints(
                &ed2k_transfers,
                &network.ed2k,
                &core_state,
            );
        }
        let kad_publish_ceiling = Arc::new(std::sync::Mutex::new(
            core_state
                .settings
                .values()
                .sharing
                .kad_publish_max_packets_per_second,
        ));
        ed2k_transfers
            .apply_kad_buddy_max_slots(core_state.settings.values().sharing.kad_buddy_max_slots);
        // Connection budgets and source caps use the same admitted settings capture.
        ed2k_transfers.apply_download_coordinator_config(ed2k_download_coordinator_config(
            core_state.settings.values(),
        ));
        ed2k_transfers.set_shared_files_visibility(
            core_state
                .settings
                .values()
                .transfers
                .upload
                .shared_files_visibility,
        );
        let peer_browsing = &core_state.settings.values().network.peer_browsing;
        ed2k_transfers.peer_browse_registry().set_auto_browse(
            peer_browsing.auto_browse_enabled,
            peer_browsing.auto_browse_interval_days,
        );
        let kad_local_store = ed2k_network.as_ref().map(|network| {
            let mut store = KadLocalStore::new(network.kad_local_store);
            match metadata_store
                .load_kad_publish_cache()
                .and_then(publish_snapshot_from_metadata)
            {
                Ok(mut snapshot) => {
                    // WHY: persisted offers were admitted under an earlier
                    // filter. Apply the current policy before serving them.
                    let loaded_source_count = snapshot.source_publishes.len();
                    snapshot.source_publishes.retain(|source| {
                        !kad_buddy::source_publish_buddy_ips(&source.tags)
                            .any(|ip| network.ip_filter.is_filtered(ip))
                    });
                    if snapshot.source_publishes.len() != loaded_source_count {
                        store.reconcile_publish_cache();
                    }
                    store.merge_publish_snapshot(snapshot, OffsetDateTime::now_utc());
                }
                Err(error) => {
                    tracing::warn!("failed to hydrate Kad publish cache from metadata: {error:#}");
                }
            }
            Arc::new(Mutex::new(store))
        });
        let kad_snoop_queue = ed2k_network
            .as_ref()
            .filter(|_| passive_replay_enabled)
            .map(|network| Arc::new(Mutex::new(SnoopQueue::new(network.kad_snoop_queue.clone()))));
        // Default incoming directory: a sibling of the transfer root (i.e.
        // `<runtime_dir>/incoming` when the transfer root is `<runtime_dir>/
        // transfers`). The daemon overrides this from `incomingDir` config.
        let incoming_dir = transfer_root
            .parent()
            .map(|parent| parent.join("incoming"))
            .unwrap_or_else(|| transfer_root.join("incoming"));
        let profile_dir = transfer_root
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| transfer_root.clone());
        let ed2k_reachability_authority = Arc::new(ReachabilityRuntimeAuthority::new());
        let ed2k_reachability = ed2k_reachability_authority.reader();
        let mut egress_state = vpn_guard::EgressProbeState::with_hostname_lookup(
            ed2k_network.as_ref(),
            core_state.settings.values().network.hostname_lookup.clone(),
        );
        let source = core_state
            .settings
            .values()
            .network
            .p2p
            .forwarded_port_source;
        if source.is_external() {
            if let Some(configured) = ed2k_network.as_ref() {
                anyhow::ensure!(
                    !configured.nat_config.enabled
                        && !configured.nat_config.require_initial_mapping
                        && configured.nat_config.external_ip_override.is_none()
                        && configured.vpn_guard.mode.is_blocking()
                        && configured
                            .p2p_bind_interface
                            .as_deref()
                            .is_some_and(|name| !name.trim().is_empty()),
                    "externally assigned P2P ports require an exclusive guarded interface"
                );
                if let Some(bound) = configured.vpn_interface_bound_runtime.as_ref() {
                    bound.store(false, std::sync::atomic::Ordering::SeqCst);
                }
            }
            // Even an already available tunnel must wait for a fresh assignment.
            egress_state.binding = network_binding::CurrentP2pBinding::Waiting;
            egress_state.forwarded_port.source = source;
            egress_state.forwarded_port.status = AssignmentStatus::Waiting;
        }
        Ok(Self {
            started_at: Instant::now(),
            instance_id: uuid::Uuid::new_v4().simple().to_string().into(),
            version: version.into(),
            metadata_store,
            index: Arc::new(Mutex::new(index)),
            ed2k_transfers: Arc::new(ed2k_transfers),
            category_mutation_gate: Arc::new(Mutex::new(())),
            transfer_root,
            profile_dir,
            category_incoming_dir: Arc::new(incoming_dir.clone()),
            incoming_dir,
            delivery_cursor: Arc::new(Mutex::new(None)),
            cleanup_cursors: Arc::new(Mutex::new((None, None))),
            lifecycle: Arc::new(std::sync::atomic::AtomicU8::new(0)),
            server_mutation_gate: Arc::new(Mutex::new(())),
            ed2k_network: ed2k_network.map(Arc::new),
            ip_filter_reload: Arc::default(),
            p2p_enabled_at_startup,
            kad_local_store,
            kad_publish_cache_writer: Arc::default(),
            kad_snoop_queue,
            ed2k_runtime: Arc::new(Mutex::new(None)),
            kad_finalization: Arc::new(Mutex::new(())),
            ed2k_server_udp_poll_schedule: Arc::default(),
            ed2k_startup_serial: Arc::new(Mutex::new(())),
            ed2k_connected_source_walk: Arc::default(),
            ed2k_udp_source_walk: Arc::new(Mutex::new(Ed2kUdpSourceWalk::default())),
            ed2k_stop_generation: Arc::default(),
            ed2k_startup: Arc::new(parking_lot::Mutex::new(None)),
            ed2k_reask_handle: Arc::new(std::sync::Mutex::new(None)),
            ed2k_reachability,
            ed2k_reachability_authority,
            vpn_guard_egress: tokio::sync::watch::Sender::new(egress_state),
            ed2k_download_tasks: Arc::new(DownloadTaskSupervisor::new()),
            shared_dir_monitor: Arc::new(Mutex::new(None)),
            shared_source_reconcile_worker: Arc::new(Mutex::new(None)),
            shared_root_health_worker: Arc::new(Mutex::new(None)),
            shared_monitor_lifecycle: Arc::new(Mutex::new(())),
            shared_watcher_gate: Arc::new(Mutex::new(())),
            shared_monitor_stopped: Arc::new(AtomicBool::new(true)),
            shared_monitor_fault: Arc::new(AtomicBool::new(false)),
            shared_root_snapshot: Arc::new(Mutex::new(None)),
            shared_root_sql: Arc::new(Mutex::new(None)),
            shared_root_unpublished: Arc::new(AtomicBool::new(false)),
            shared_root_fault: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            shared_root_sql_gate: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(test)]
            shared_root_io_gate: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(test)]
            shared_implicit_sql_gate: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(test)]
            category_probe_gate: Arc::new(std::sync::Mutex::new(None)),
            #[cfg(test)]
            download_hydration_busy: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            download_ready_count: Arc::default(),
            #[cfg(test)]
            download_delivery_gate: Arc::default(),
            #[cfg(test)]
            category_probe_waiting: Arc::new(std::sync::Mutex::new(None)),
            shared_root_change: Arc::default(),
            category_probe_sender: Arc::new(std::sync::Mutex::new(None)),
            category_probe_slot: Arc::new(tokio::sync::Mutex::new(None)),
            shared_hashing_count: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            shared_directory_reload_progress: Arc::new(std::sync::Mutex::new(
                SharedDirectoryReloadProgress::default(),
            )),
            shared_file_ignore_cache: Arc::default(),
            shared_reload_gate: Arc::new(Mutex::new(())),
            shared_reload_running: Arc::new(AtomicBool::new(false)),
            shared_reload_pending: Arc::new(AtomicBool::new(false)),
            shared_reload_control: Arc::new(shared_directories::ReloadControl::default()),
            shared_reload_task: Arc::new(shared_directories::ReloadTaskSlot::default()),
            shared_catalog_publish_dirty: Arc::new(AtomicBool::new(false)),
            shared_catalog_publish_worker: Arc::new(AtomicBool::new(false)),
            shared_catalog_publish_last: Arc::new(Mutex::new(None)),
            kad_notes_dirty: Arc::new(std::sync::Mutex::new(HashSet::new())),
            kad_publish_schedule: Arc::default(),
            kad_buddy_candidates,
            nat_port_hints,
            kad_file_publication: shared_file_publication::SharedKadFilePublication::default(),
            ed2k_publish_diagnostics: ed2k_publish_diagnostics::new_shared(),
            kad_publish_diagnostics: kad_publish_diagnostics::new_shared(),
            kad_publish_ceiling,
            hostname_lookup_cache: Arc::new(hostname_lookup::HostNameLookupCache::default()),
            search_queue: Arc::new(parking_lot::Mutex::new(SearchQueue::new())),
            download_events,
            persistence_owner: Arc::new(persistence_owner::PersistenceSlot::default()),
            #[cfg(test)]
            kad_startup_gate: Arc::new(std::sync::Mutex::new(None)),
            download_attempts: Arc::new(DownloadAttemptControl::with_limit(
                ordinary_download_limit,
            )),
            state: Arc::new(Mutex::new(core_state)),
        })
    }

    pub fn new_in_memory(version: impl Into<String>, index: FileIndex) -> Result<Self> {
        // The default incoming directory is a sibling of the transfer store.
        // Reserve the parent so two in-memory clients never share completions.
        let profile = reserve_runtime_dir("core")?;
        Self::new(version, index, profile.join("transfers"))
    }

    async fn upload_client_for_control(
        &self,
        client_id: &str,
    ) -> Option<emulebb_ed2k::ed2k_transfer::Ed2kUploadClientIdentity> {
        self.ed2k_transfers.upload_client_identity(client_id).await
    }

    pub async fn index_file(&self, file: IndexedFile) -> Result<()> {
        self.index
            .lock()
            .await
            .upsert_file(&file, emulebb_index::IndexedFileOrigin::Transfer)
    }

    pub fn ip_filter_status(&self) -> IpFilterStatus {
        match self.ed2k_network.as_ref() {
            Some(network) => {
                let path = network
                    .ip_filter_path
                    .as_ref()
                    .map(|path| path.display().to_string());
                let (range_count, loaded_sha256) = network.ip_filter.loaded_snapshot();
                IpFilterStatus {
                    configured: path.is_some(),
                    reloadable: path.is_some(),
                    path,
                    level: network.ip_filter_level,
                    range_count,
                    loaded_sha256,
                }
            }
            None => IpFilterStatus {
                configured: false,
                reloadable: false,
                path: None,
                level: emulebb_ed2k::ipfilter::DEFAULT_FILTER_LEVEL,
                range_count: 0,
                loaded_sha256: None,
            },
        }
    }

    /// Admit one file reload per daemon and report the installed snapshot.
    pub async fn reload_ip_filter_status(self: &Arc<Self>) -> Result<IpFilterStatus> {
        if self
            .ed2k_network
            .as_ref()
            .is_none_or(|network| network.ip_filter_path.is_none())
        {
            return Ok(self.ip_filter_status());
        }
        // WHY: cancelling a request cannot stop blocking work. Reserve before
        // enqueueing and let the worker hold the slot through publication.
        let permit = Arc::clone(&self.ip_filter_reload).try_lock_owned()?;
        let core = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            core.reload_ip_filter_file()?;
            Ok(core.ip_filter_status())
        })
        .await?
    }

    /// Current externally observed IPv4 for the running peer network.
    pub fn observed_public_ipv4(&self) -> Option<std::net::Ipv4Addr> {
        self.ed2k_reachability.get()
    }

    pub async fn nat_status(&self) -> NatStatusSnapshot {
        let nat = self.running_nat_manager().await.or_else(|| {
            self.ed2k_startup
                .lock()
                .as_ref()
                .and_then(network_api::PendingEd2kStartup::nat)
        });
        if let Some(nat) = nat {
            return nat.status().await.snapshot();
        }
        let mut status = emulebb_ed2k::NatStatus::default();
        if let Some(network) = self.ed2k_network.as_ref() {
            status.enabled = network.nat_config.enabled;
            status.bind_ip = self
                .admitted_ed2k_network()
                .and_then(|network| network.nat_config.bind_ip.clone());
            status.pcp_server_ip = network.nat_config.pcp_server_ip.clone();
            status.igd_ip = network.nat_config.igd_ip.clone();
            status.minissdpd_socket = network.nat_config.minissdpd_socket.clone();
            status.ssdp_local_port = network.nat_config.ssdp_local_port;
            status.external_ip_override = network.nat_config.external_ip_override.clone();
        }
        status.snapshot()
    }

    async fn running_nat_manager(&self) -> Option<Arc<NatManager>> {
        self.ed2k_runtime
            .lock()
            .await
            .as_ref()
            .map(|runtime| Arc::clone(&runtime.nat))
    }

    pub async fn refresh_nat_status(&self) -> NatStatusSnapshot {
        let Some(nat) = self.running_nat_manager().await else {
            self.vpn_guard_egress.send_if_modified(|state| {
                state.p2p.is_none() && state.nat_history.allow_manual_retry()
            });
            return self.nat_status().await;
        };
        nat.refresh_now().await;
        self.nat_status().await
    }

    async fn search_ed2k_servers(
        &self,
        search_id: &str,
        request: &SearchCreate,
        network_method: Option<SearchNetworkMethod>,
        cancel: &CancellationToken,
        incremental_results: Option<
            &tokio::sync::mpsc::Sender<search_queue_runtime::SearchLiveUpdate>,
        >,
    ) -> Result<Ed2kServerSearchOutcome> {
        const GLOBAL_SEARCH_PURPOSE: &str = "Global eD2k search";
        if !matches!(
            network_method,
            Some(SearchNetworkMethod::Ed2kServer | SearchNetworkMethod::Ed2kGlobal)
        ) {
            return Ok(Ed2kServerSearchOutcome::Unavailable);
        }
        if self.ed2k_network.is_none() {
            return Ok(Ed2kServerSearchOutcome::Unavailable);
        }
        let (network, global_egress) =
            if matches!(network_method, Some(SearchNetworkMethod::Ed2kGlobal)) {
                match self.standalone_p2p_egress(GLOBAL_SEARCH_PURPOSE) {
                    Ok((network, egress)) => (network, Some(egress)),
                    Err(reason) => return Ok(Ed2kServerSearchOutcome::GlobalUdpBlocked(reason)),
                }
            } else {
                let Some(network) = self.admitted_ed2k_network() else {
                    return Ok(Ed2kServerSearchOutcome::Unavailable);
                };
                (network, None)
            };
        let mut config = self.effective_ed2k_config(&network.ed2k).await;
        if global_egress.is_some() {
            // Keep the route coupled to its source and verdict as server data loads.
            config.egress_route = network.egress_route.clone();
        }
        if config.server_entries.is_empty() && config.server_endpoints.is_empty() {
            return Ok(Ed2kServerSearchOutcome::Unavailable);
        }

        // WHY: stock eMule/eMuleBB sends keyword searches through the current
        // server connection; opening ad-hoc TCP logins here creates non-stock
        // public-server traffic and repeats the source-search storm pattern.
        let Some(handle) = self.connected_ed2k_search_handle().await else {
            // WHY: distinct from Unavailable so the queued path can retry when
            // a session comes back — the old Ok(None) here is exactly what let
            // a search "complete" in <100ms with zero wire traffic.
            return Ok(Ed2kServerSearchOutcome::NotConnected);
        };
        let connected_server_endpoint = self.connected_ed2k_server_endpoint().await;
        if global_egress
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            return Ok(Ed2kServerSearchOutcome::GlobalUdpBlocked(
                "p2p-egress-interrupted",
            ));
        }
        let timeout = connected_server_keyword_search_timeout(&config);
        let criteria = search_criteria_from_request(request);
        let mut status_reason = None;
        let (raw_tx, raw_rx) = tokio::sync::mpsc::channel(16);
        let operation = search_keyword_via_background_session(
            &handle,
            &request.query,
            criteria.clone(),
            timeout,
            cancel,
            Some(raw_tx),
        );
        match search_observations::forward_ed2k(
            search_id,
            request,
            emulebb_metadata::MetadataObservationOrigin::Server,
            incremental_results,
            raw_rx,
            operation,
        )
        .await
        {
            Ok(Ed2kBackgroundKeywordSearchOutcome::Replied(background_files)) => {
                if background_files.is_empty() {
                    tracing::warn!(
                        "ED2K background keyword search received an empty result page query={:?}",
                        request.query
                    );
                }
            }
            // Results have already been observed. Preserve the reason through
            // the optional global UDP phase without replaying rows or requeuing.
            Ok(Ed2kBackgroundKeywordSearchOutcome::ContinuationTimedOut(_)) => {
                status_reason = Some("server-continuation-timeout");
            }
            Ok(Ed2kBackgroundKeywordSearchOutcome::PageLimitReached(_)) => {
                status_reason = Some("server-page-limit");
            }
            Ok(Ed2kBackgroundKeywordSearchOutcome::TimedOut) => {
                status_reason = Some("server-timeout");
                tracing::warn!(
                    "ED2K background keyword search timed out without OP_SEARCHRESULT query={:?}",
                    request.query
                );
            }
            // WHY: an interrupted send (stale handle / session dropped before
            // answering) must PROPAGATE so the queue re-queues the search; the
            // old warn-and-continue path reported it completed-empty instead.
            Err(error)
                if error
                    .downcast_ref::<Ed2kBackgroundSearchInterrupted>()
                    .is_some() =>
            {
                return Err(error);
            }
            Err(error) => tracing::warn!(
                "ED2K background keyword search failed query={:?} error={error}",
                request.query
            ),
        }
        if let Some(incremental_results) = incremental_results {
            let _ = incremental_results.try_send(search_queue_runtime::SearchLiveUpdate::Progress(
                SearchProgress::new("connected-server", 1, Some(1), "servers"),
            ));
        }
        if let Some(egress) = global_egress {
            let (global_result_sink, raw_rx) = tokio::sync::mpsc::channel(16);
            let global_progress_sink = |completed: usize, total: usize| {
                if let Some(incremental_results) = incremental_results {
                    let _ = incremental_results.try_send(
                        search_queue_runtime::SearchLiveUpdate::Progress(SearchProgress::new(
                            "global-server-sweep",
                            completed,
                            Some(total),
                            "servers",
                        )),
                    );
                }
            };
            let dead_server_endpoints = self
                .ed2k_dead_server_endpoints(config.dead_server_retries)
                .await;
            let operation = Ed2kUdpKeywordSearchOptions {
                bind_ip: network.bind_ip,
                config: &config,
                excluded_endpoint: connected_server_endpoint,
                dead_server_endpoints: &dead_server_endpoints,
                query: &request.query,
                criteria: &criteria,
                result_sink: Some(global_result_sink),
                progress_sink: incremental_results
                    .is_some()
                    .then_some(&global_progress_sink),
                cancel,
            }
            .stream();
            let Some(result) = search_queue_runtime::until_vpn_guard_revokes(
                &egress,
                search_observations::forward_ed2k(
                    search_id,
                    request,
                    emulebb_metadata::MetadataObservationOrigin::Global,
                    incremental_results,
                    raw_rx,
                    operation,
                ),
            )
            .await
            else {
                return Ok(Ed2kServerSearchOutcome::GlobalUdpBlocked(
                    "p2p-egress-interrupted",
                ));
            };
            if !cancel.is_cancelled() {
                if !result
                    .as_ref()
                    .is_ok_and(|report| report.failed == 0 && !report.receive_interrupted)
                    && network
                        .egress_route
                        .interface_index(network.bind_ip, GLOBAL_SEARCH_PURPOSE)
                        .is_err()
                {
                    return Ok(Ed2kServerSearchOutcome::GlobalUdpBlocked(
                        "p2p-route-unavailable",
                    ));
                }
                if let Err(error) = &result {
                    tracing::warn!(
                        "ED2K global UDP keyword search failed query={:?} error={error}",
                        request.query
                    );
                }
                return Ok(Ed2kServerSearchOutcome::Completed {
                    status_reason: search_queue_runtime::global_status_reason(
                        status_reason,
                        &result,
                    ),
                });
            }
        }
        Ok(Ed2kServerSearchOutcome::Completed {
            status_reason: status_reason.map(str::to_owned),
        })
    }

    async fn run_ed2k_download_attempt(
        &self,
        transfer: &Transfer,
        job_token: emulebb_metadata::JobToken,
        cancel: &CancellationToken,
        prepared: Option<download_preparation::PreparedDownloadSource>,
        reask: Option<&ReaskSourceHandle>,
    ) -> Result<Option<&'static str>> {
        let mut unused = prepared.as_ref().map(|ready| ready.reservation.clone());
        let result = self
            .run_ed2k_download_attempt_inner(
                transfer,
                job_token,
                cancel,
                prepared,
                &mut unused,
                reask,
            )
            .await;
        // WHY: early storage/config/cancellation exits must not strand the
        // already-probed source. The inner future drops its socket first.
        if let Some(reservation) = unused {
            self.settle_source_reservation(&reservation, true, None)
                .await;
        }
        result
    }

    #[expect(
        clippy::cognitive_complexity,
        reason = "linear protocol orchestration flow"
    )]
    async fn run_ed2k_download_attempt_inner(
        &self,
        transfer: &Transfer,
        job_token: emulebb_metadata::JobToken,
        cancel: &CancellationToken,
        mut prepared: Option<download_preparation::PreparedDownloadSource>,
        unused: &mut Option<download_preparation::PreparedSourceReservation>,
        reask: Option<&ReaskSourceHandle>,
    ) -> Result<Option<&'static str>> {
        // Already cancelled before any work started (delete/pause raced the
        // queue): do nothing, don't touch state, don't retry.
        if cancel.is_cancelled()
            || prepared
                .as_ref()
                .is_some_and(|ready| tokio::time::Instant::now() >= ready.admission_deadline)
        {
            return Ok(None);
        }
        let Some(admitted) = self.admitted_ed2k_network() else {
            return Ok(Some("queued"));
        };
        let network = admitted.as_ref();
        let config = self.effective_ed2k_config(&network.ed2k).await;
        let file_hash: Ed2kHash = transfer
            .hash
            .parse()
            .with_context(|| format!("invalid ED2K transfer hash {}", transfer.hash))?;
        let transfer = transfer.clone();
        let callback_target = download_callback::CallbackDownloadTarget {
            token: job_token,
            hash: file_hash,
            name: transfer.name.clone(),
            size_bytes: transfer.size_bytes,
            preparation_id: None,
        };
        let discover = || async {
            let found = self
                .acquire_ed2k_sources(
                    network,
                    &ed2k_source_batch::DownloadSourceTarget::from(&transfer),
                    file_hash,
                    cancel,
                    should_refresh_ed2k_server_sources(0),
                    SourceDelivery::Merged,
                )
                .await?;
            self.register_download_source_candidates(file_hash, &found)
                .await;
            Ok::<_, anyhow::Error>(found)
        };
        let mut sources = if let Some(ready) = prepared.as_ref() {
            vec![ready.reservation.source.clone()]
        } else {
            self.state
                .lock()
                .await
                .download_source_registry
                .ready_reask_sources(job_token, file_hash, tokio::time::Instant::now().into_std())
        };
        // Only a newly observed source can extend a registry entry's TTL.
        // Revalidate cached and prepared peers against current policy first.
        let ban_store = self.ed2k_transfers.ban_store();
        sources.retain(|source| source_allowed_by_policy(source, &network.ip_filter, &ban_store));
        drop_self_sources(&mut sources, &self.own_ed2k_source_identity(network));
        let mut ready_only = prepared.is_none() && !sources.is_empty();
        if sources.is_empty() && prepared.is_none() {
            sources = discover().await?;
        }
        if sources.is_empty() {
            return Ok(Some(ed2k_download_state_without_sources(
                transfer.size_bytes,
            )));
        }
        let hello_identity = self.ed2k_hello_identity(network);
        // Direct peer connect stays conservative (~15s); the LowID callback wait
        // gets eMule's full reach (ClientList.cpp:1059 SEC2MS(45)) so a firewalled
        // source has time to connect back.
        let timeout = Duration::from_secs(network.ed2k.connect_timeout_secs.max(10));
        let callback_window =
            Duration::from_secs(network.ed2k.callback_timeout_secs.max(timeout.as_secs()))
                .min(ED2K_CALLBACK_TICKET_MAX_LIFETIME);
        let max_peers = network.ed2k.max_parallel_download_peers.max(1);

        let mut attempted_direct_endpoints = HashSet::new();
        let mut requested_callback_sources = HashSet::new();
        let mut paired_direct_attempts = HashSet::new();
        let mut had_direct_sources = false;
        let mut accepted_incomplete_peers = 0u32;
        let mut last_direct_error: Option<anyhow::Error> = None;
        let mut deferred_active_direct_sources = false;
        let mut source_requery_round = 0usize;
        // FINDSOURCE callback traversals outlive one source-routing call, but
        // remain supervised by this download attempt. They run beside faster
        // direct/server callback and TCP routes, then settle before a retryable
        // attempt returns so the retry cadence cannot abandon them.
        let mut kad_findsource_tasks = JoinSet::new();
        loop {
            // Per-hash cancel check at the top of each requery round: delete /
            // pause / stop / recheck signal this token to stop the in-flight
            // attempt promptly (rather than running to the end of the current
            // round and only suppressing the next retry). Return Ok(None) so the
            // queued-attempt wrapper neither rewrites the transfer state nor
            // re-queues a retry; the attempt's own per-endpoint lease release on
            // exit is idempotent with any release the cancelling caller did.
            if cancel.is_cancelled() {
                return Ok(None);
            }
            sort_download_sources(&mut sources);
            // For two independent Kad advertisements, try the direct route
            // once in this attempt. The ticket owns the actual reply window.
            self.send_ed2k_direct_callbacks(
                network,
                &callback_target,
                &sources,
                Some(&paired_direct_attempts),
                callback_window,
                cancel,
            )
            .await;
            if cancel.is_cancelled() {
                return Ok(None);
            }
            let mut pending_direct = HashSet::new();
            if sources
                .iter()
                .any(|s| s.buddy_id.is_some() && s.user_hash.is_some())
            {
                pending_direct = self
                    .ed2k_transfers
                    .pending_direct_callback_hashes(job_token, file_hash);
                for source in &sources {
                    if source.buddy_id.is_some()
                        && let Some(hash) = source.user_hash
                        && pending_direct.contains(&hash)
                    {
                        paired_direct_attempts.insert(hash);
                    }
                }
            }
            // Register the usual reask only when no direct request owns the
            // peer. The callback reservation below rechecks ownership atomically.
            detach_kad_buddy_sources_for_reask(
                reask,
                job_token,
                file_hash,
                sources.iter().filter(|s| {
                    s.user_hash
                        .is_none_or(|peer| !pending_direct.contains(&peer))
                }),
                &mut requested_callback_sources,
            );
            // Originate the outbound Kad callback for firewalled buddy sources,
            // directly when the buddy endpoint is known and through FINDSOURCE
            // otherwise (oracle BaseClient.cpp CCS_KADCALLBACK). The buddy relays
            // an OP_CALLBACK so the source connects back to us. This is the
            // connection-establishing counterpart to the reask detach above
            // (which only keeps polling source availability over UDP). Its own
            // per-peer/route cooldown map dedups it independently of the
            // requested_callback_sources set the reask/server-callback paths share.
            self.send_kad_buddy_callbacks(
                network,
                &callback_target,
                &sources,
                callback_window,
                cancel,
                &mut kad_findsource_tasks,
            )
            .await;
            if cancel.is_cancelled() {
                return Ok(None);
            }
            for source in sources.iter().filter(|source| {
                source.low_id
                    && !source.has_kad_buddy_reask_target()
                    && !source.is_direct_callback_source()
            }) {
                if !requested_callback_sources.insert(source_key(source)) {
                    continue;
                }
                self.send_ed2k_server_callback(
                    network,
                    &callback_target,
                    source,
                    callback_window,
                    cancel,
                    &config,
                )
                .await;
                if cancel.is_cancelled() {
                    return Ok(None);
                }
            }

            let mut candidate_direct_sources =
                direct_download_candidate_sources(&sources, &attempted_direct_endpoints);
            if let Some(ready) = prepared.as_ref() {
                candidate_direct_sources.retain(|source| {
                    source_endpoint_key(source) != source_endpoint_key(&ready.reservation.source)
                });
            }
            if candidate_direct_sources.len() > 1 {
                self.ed2k_transfers
                    .download_source_preferences(job_token.job_id)
                    .prefer_alternatives(&mut candidate_direct_sources);
            }
            had_direct_sources |= !candidate_direct_sources.is_empty();
            let (mut direct_sources, deferred_count, deferred_retry_delay) = self
                .acquire_direct_download_source_leases(
                    job_token,
                    file_hash,
                    &candidate_direct_sources,
                )
                .await;
            // A busy endpoint or an expired lease must not hide other
            // sources. Fall through to ordinary discovery once per round.
            if std::mem::take(&mut ready_only) && direct_sources.is_empty() {
                sources = discover().await?;
                if sources.is_empty() {
                    break;
                }
                continue;
            }
            if let Some(ready) = prepared.as_ref() {
                direct_sources.insert(0, ready.reservation.source.clone());
            }
            let acquired_direct_source_count = direct_sources.len();
            deferred_active_direct_sources |= deferred_count != 0;
            for source in &direct_sources {
                attempted_direct_endpoints.insert(source_endpoint_key(source));
            }

            if acquired_direct_source_count != 0 {
                let (upload_context, established_context, hello_udp_reachability) = {
                    let runtime = self.ed2k_runtime.lock().await;
                    runtime.as_ref().map_or((None, None, None), |runtime| {
                        (
                            Some(Ed2kPeerUploadContext {
                                server_state: Arc::clone(&runtime.server_state),
                                kad_firewall: Arc::clone(&runtime.kad_firewall),
                            }),
                            Some(Ed2kEstablishedPeerContext {
                                dht: runtime.dht.clone(),
                                kad_firewall: Arc::clone(&runtime.kad_firewall),
                                callback_sessions: runtime.callback_sessions.clone(),
                                server_state: Arc::clone(&runtime.server_state),
                            }),
                            Some(self.peer_hello_udp_reachability(
                                runtime,
                                network.kad_bind_addr.port(),
                            )),
                        )
                    })
                };
                let source_exchange_source_count = {
                    let mut state = self.state.lock().await;
                    let now = Instant::now();
                    state.download_source_registry.prune_stale_candidates(now);
                    state
                        .download_source_registry
                        .candidate_count_for_file(now, file_hash)
                };
                let leased_endpoints = direct_sources
                    .iter()
                    .map(source_endpoint_key)
                    .collect::<Vec<_>>();
                // Capture each ordinary lease before spawning its peer. Only
                // that reservation may clear its cooldown after local refusal.
                let ordinary_leases = {
                    let state = self.state.lock().await;
                    candidate_direct_sources
                        .iter()
                        .filter_map(|source| {
                            let endpoint = source_endpoint_key(source);
                            if state.active_download_peer_endpoints.get(&endpoint)
                                != Some(&job_token)
                            {
                                return None;
                            }
                            let lease = state
                                .download_source_registry
                                .source_lease_id(source, file_hash)?;
                            Some((source, lease))
                        })
                        .collect::<Vec<_>>()
                };
                let a4af_alternates = Arc::new(
                    self.a4af_alternate_download_files(
                        file_hash,
                        &direct_sources,
                        prepared.as_ref(),
                    )
                    .await,
                );
                // Captured per-call into each peer attempt so a queued + UDP-eligible
                // source can detach onto the reask loop (None when reask is off).
                let reask_register = reask.cloned();
                let selector = Arc::new(direct_file_selector::DirectFileSelector {
                    core: self.clone(),
                    network: Arc::clone(&admitted),
                    primary: job_token,
                    file: file_hash,
                    leases: ordinary_leases
                        .iter()
                        .map(|(source, lease)| (source_endpoint_key(source), *lease))
                        .chain(prepared.as_ref().map(|ready| {
                            (
                                source_endpoint_key(&ready.reservation.source),
                                ready.reservation.lease,
                            )
                        }))
                        .collect(),
                });
                let egress_route = network.egress_route.clone();
                if prepared
                    .as_ref()
                    .is_some_and(|ready| tokio::time::Instant::now() >= ready.admission_deadline)
                {
                    return Ok(None);
                }
                let prepared_execution = prepared.take().map(|ready| {
                    let selector = Arc::clone(&selector);
                    let alternate_files = a4af_alternates
                        .get(&source_endpoint_key(&ready.reservation.source))
                        .cloned()
                        .unwrap_or_default();
                    let options = emulebb_ed2k::ed2k_tcp::Ed2kPreparedDownloadOptions {
                        job_token,
                        timeout,
                        current_source_count: source_exchange_source_count,
                        upload_context: upload_context.clone(),
                        established_context: established_context.clone(),
                        reask_register: reask_register.as_ref().map(|handle| {
                            handle.for_direct_lease(
                                job_token,
                                file_hash,
                                source_endpoint_key(&ready.reservation.source),
                                ready.reservation.lease.0,
                            )
                        }),
                    };
                    let reservation = ready.reservation.clone();
                    let core = self.clone();
                    ed2k_direct_download_types::PreparedDirectDownload {
                        source: ready.reservation.source,
                        download: Box::pin(async move {
                            core.run_prepared_source(&reservation, async move {
                                ready.peer.remember_availability(job_token).await?;
                                ready
                                    .peer
                                    .download_files_with_selector(
                                        options,
                                        alternate_files,
                                        Some(selector.as_ref()),
                                    )
                                    .await
                            })
                            .await
                        }),
                    }
                });
                let prepared_reservation = if prepared_execution.is_some() {
                    unused.take()
                } else {
                    None
                };
                let outcome = run_ed2k_direct_downloads(
                    DirectDownloadOptions {
                        #[cfg(test)]
                        completion_read_busy: false,
                        prepared: prepared_execution,
                        job_token,
                        bind_ip: network.bind_ip,
                        hello_identity: hello_identity.clone(),
                        secure_ident: Arc::clone(&network.secure_ident),
                        transfer_runtime: Arc::clone(&self.ed2k_transfers),
                        file_hash_hex: transfer.hash.clone(),
                        file_name: transfer.name.clone(),
                        file_size: transfer.size_bytes,
                        sources: direct_sources,
                        connect_timeout: timeout,
                        max_parallel_download_peers: max_peers,
                    },
                    move |bind_ip,
                          source,
                          hello_identity,
                          secure_ident,
                          transfer_runtime,
                          job_token,
                          file_name,
                          file_size,
                          connect_timeout| {
                        let endpoint = source_endpoint_key(&source);
                        let reask_register = reask_register.as_ref().and_then(|handle| {
                            let lease = selector.leases.get(&endpoint)?.0;
                            Some(handle.for_direct_lease(job_token, file_hash, endpoint, lease))
                        });
                        let selector = Arc::clone(&selector);
                        let a4af_alternates = Arc::clone(&a4af_alternates);
                        let upload_context = upload_context.clone();
                        let established_context = established_context.clone();
                        let egress_route = egress_route.clone();
                        let hello_udp_reachability = hello_udp_reachability.clone();
                        async move {
                            let alternate_files = a4af_alternates
                                .get(&source_endpoint_key(&source))
                                .cloned()
                                .unwrap_or_default();
                            download_files_from_peer_with_selector(
                                Ed2kPeerDownloadOptions {
                                    job_token,
                                    bind_ip,
                                    egress_route,
                                    peer: &source,
                                    hello_identity,
                                    hello_udp_reachability,
                                    secure_ident: &secure_ident,
                                    transfer_runtime: transfer_runtime.as_ref(),
                                    display_name: file_name,
                                    file_size,
                                    current_source_count: source_exchange_source_count,
                                    timeout: connect_timeout,
                                    upload_context,
                                    established_context,
                                    reask_register,
                                },
                                alternate_files,
                                Some(selector.as_ref()),
                            )
                            .await
                        }
                    },
                )
                .await;
                // Release every leased endpoint EXCEPT those that detached onto the
                // UDP reask loop: the loop now owns re-engagement for them, so
                // releasing the lease would let the next cycle re-connect them over
                // TCP (the reask churn). On error, detached is empty -> release all.
                let detached_endpoints: std::collections::HashSet<(Ipv4Addr, u16)> = match &outcome
                {
                    Ok(outcome) => outcome.detached_reask_endpoints.iter().copied().collect(),
                    Err(_) => std::collections::HashSet::new(),
                };
                if let Ok(outcome) = &outcome {
                    for (source, lease) in ordinary_leases {
                        if outcome
                            .local_retry_endpoints
                            .contains(&source_endpoint_key(source))
                        {
                            tracing::trace!(target: "emulebb_core::download_preparation", job_id = %job_token.job_id, "settling locally deferred direct source lease");
                            self.finish_download_probe_lease(
                                job_token, source, file_hash, lease, true,
                            )
                            .await;
                        }
                    }
                }
                let endpoints_to_release: Vec<(Ipv4Addr, u16)> = leased_endpoints
                    .iter()
                    .copied()
                    .filter(|endpoint| !detached_endpoints.contains(endpoint))
                    .filter(|endpoint| {
                        !outcome
                            .as_ref()
                            .is_ok_and(|outcome| outcome.local_retry_endpoints.contains(endpoint))
                    })
                    .filter(|endpoint| {
                        prepared_reservation.as_ref().is_none_or(|reservation| {
                            source_endpoint_key(&reservation.source) != *endpoint
                        })
                    })
                    .collect();
                self.release_direct_download_source_leases(job_token, &endpoints_to_release)
                    .await;
                if let Some(reservation) = prepared_reservation
                    && !detached_endpoints.contains(&source_endpoint_key(&reservation.source))
                {
                    // Keep prepared settlement exact even when its future failed,
                    // was not polled, or an old same-token result arrives late.
                    self.settle_prepared_round(&reservation, &outcome).await;
                }
                let outcome = outcome?;
                // A4AF NNP swap (eMuleBB CUpDownClient::SwapToAnotherFile):
                // a source that has No Needed Parts for THIS file but serves
                // another wanted file in the registry is moved to that file
                // (its transfer is re-driven so leg-1 selection reuses the peer).
                // Every NNP source is then HELD on THIS file for the doubled
                // 58-minute reask cycle (oracle DS_NONEEDEDPARTS: the source
                // stays in the srclist, DownloadClient.cpp:848-852, and is
                // re-asked after FILEREASKTIME*2, DownloadClient.cpp:2425-2431)
                // instead of being dropped — the swap moves the peer's activity,
                // the hold keeps the NNP relation to this file re-askable.
                if !outcome.no_needed_parts_sources.is_empty() {
                    self.swap_no_needed_parts_sources(file_hash, &outcome.no_needed_parts_sources)
                        .await;
                    self.hold_no_needed_parts_sources(
                        job_token,
                        file_hash,
                        &outcome.no_needed_parts_sources,
                    )
                    .await;
                }
                // FNF dead-listing + A4AF swap-or-remove (oracle
                // ListenSocket.cpp:645-661 + UDPReaskFNF):
                // a source that answered OP_FILEREQANSNOFIL (or an AICH-root
                // mismatch treated like FNF) is blocked from re-admission for 45
                // minutes, removed from this file and re-driven on its best other
                // wanted file when its source set has one.
                if !outcome.file_not_found_sources.is_empty() {
                    self.dead_list_file_not_found_sources(
                        job_token,
                        file_hash,
                        &outcome.file_not_found_sources,
                    )
                    .await;
                }
                for alternate in outcome.alternate_file_outcomes {
                    match alternate.outcome {
                        Ed2kPeerDownloadOutcome::NoNeededParts => {
                            self.swap_no_needed_parts_sources(
                                alternate.file_hash,
                                std::slice::from_ref(&alternate.source),
                            )
                            .await;
                            self.hold_no_needed_parts_sources(
                                alternate.job_token,
                                alternate.file_hash,
                                std::slice::from_ref(&alternate.source),
                            )
                            .await;
                        }
                        Ed2kPeerDownloadOutcome::FileNotFound => {
                            self.dead_list_file_not_found_sources(
                                alternate.job_token,
                                alternate.file_hash,
                                std::slice::from_ref(&alternate.source),
                            )
                            .await;
                        }
                        Ed2kPeerDownloadOutcome::Completed
                        | Ed2kPeerDownloadOutcome::AcceptedButIncomplete => {
                            if let Some(target) =
                                self.selected_transfer(alternate.job_token).await?
                                && should_retry_download_attempt_state(&target.state)
                            {
                                self.queue_ed2k_download_attempt(target);
                            }
                        }
                        Ed2kPeerDownloadOutcome::QueuedDetachedForUdpReask => {}
                    }
                }
                // A completed primary may share its final live TCP connection
                // with additional A4AF file negotiations. Apply every per-file
                // result above before ending this primary transfer driver.
                if outcome.completed {
                    let completed = self
                        .ed2k_transfers
                        .finalize_pending_transfer(job_token)
                        .await?;
                    return Ok(Some(if completed {
                        "completed"
                    } else {
                        "downloading"
                    }));
                }
                accepted_incomplete_peers =
                    accepted_incomplete_peers.saturating_add(outcome.accepted_incomplete_peers);
                if let Some(error) = outcome.last_error {
                    last_direct_error = Some(error);
                }
            }

            // Mid-round cancel check (after the direct-download leg, before the
            // requery sleep): stop promptly on delete/pause/stop/recheck instead
            // of sleeping then requerying for a transfer that is going away.
            if cancel.is_cancelled() || self.ed2k_transfers.download_yield_requested(job_token) {
                return Ok(None);
            }
            if ed2k_download_retry::should_wait_for_deferred_direct_sources(
                acquired_direct_source_count,
                deferred_count,
            ) {
                if let Some(delay) = deferred_retry_delay {
                    // A detached owner must let the scheduler observe pressure
                    // on its shared clock, even if a second candidate is cooling.
                    if self
                        .state
                        .lock()
                        .await
                        .active_download_peer_endpoints
                        .values()
                        .any(|owner| *owner == job_token)
                    {
                        break;
                    }
                    tracing::debug!(
                        "ED2K direct source retry deferred file_hash={} deferred_direct_sources={} retry_delay_ms={}",
                        transfer.hash,
                        deferred_count,
                        delay.as_millis()
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        () = self.download_attempts.retry_notified(job_token) => {
                            // Refresh from the exact generation's ready list.
                            self.download_attempts.wake(job_token);
                            break;
                        },
                        _ = cancel.cancelled() => return Ok(None),
                        () = self.ed2k_transfers.download_yield_notified(job_token) => return Ok(None),
                    }
                    continue;
                }
                break;
            }
            let manifest = self.ed2k_transfers.manifest(job_token).await?;
            if manifest.completed {
                return Ok(Some("completed"));
            }
            if manifest.final_rehash_pending {
                let completed = self
                    .ed2k_transfers
                    .finalize_pending_transfer(job_token)
                    .await?;
                return Ok(Some(if completed {
                    "completed"
                } else {
                    "downloading"
                }));
            }
            if source_requery_round < ED2K_DOWNLOAD_SOURCE_REQUERY_ROUNDS {
                let known_new_direct_source_count =
                    new_direct_ed2k_source_count(&sources, &attempted_direct_endpoints);
                if should_skip_no_progress_source_requery(
                    had_direct_sources,
                    manifest_has_ed2k_transfer_progress(&manifest),
                    known_new_direct_source_count,
                    source_requery_round,
                ) {
                    tracing::debug!(
                        "ED2K source refresh skipped file_hash={} reason=no_progress_repeated_endpoints attempted_direct_endpoints={} known_new_direct_source_count={}",
                        transfer.hash,
                        attempted_direct_endpoints.len(),
                        known_new_direct_source_count
                    );
                    break;
                }

                source_requery_round += 1;
                tracing::debug!(
                    "ED2K source refresh starting file_hash={} requery_round={} attempted_direct_endpoints={}",
                    transfer.hash,
                    source_requery_round,
                    attempted_direct_endpoints.len()
                );
                if source_requery_round > 1 {
                    tokio::select! {
                        () = tokio::time::sleep(Duration::from_secs(ED2K_DOWNLOAD_SOURCE_REQUERY_DELAY_SECS)) => {},
                        () = cancel.cancelled() => return Ok(None),
                        () = self.ed2k_transfers.download_yield_notified(job_token) => return Ok(None),
                        () = self.download_attempts.retry_notified(job_token) => {
                            self.download_attempts.wake(job_token);
                            break;
                        },
                    }
                }

                match self
                    .acquire_ed2k_sources(
                        network,
                        &ed2k_source_batch::DownloadSourceTarget::from(&transfer),
                        file_hash,
                        cancel,
                        should_refresh_ed2k_server_sources(source_requery_round),
                        SourceDelivery::Merged,
                    )
                    .await
                {
                    Ok(refreshed_sources) => {
                        let refreshed_source_count = refreshed_sources.len();
                        let previous_source_count = sources.len();
                        self.register_download_source_candidates(file_hash, &refreshed_sources)
                            .await;
                        merge_download_sources(&mut sources, refreshed_sources);
                        let added_source_count =
                            sources.len().saturating_sub(previous_source_count);
                        let new_direct_source_count =
                            new_direct_ed2k_source_count(&sources, &attempted_direct_endpoints);
                        tracing::debug!(
                            "ED2K source refresh completed file_hash={} requery_round={} refreshed_source_count={} added_source_count={} aggregated_source_count={} new_direct_source_count={}",
                            transfer.hash,
                            source_requery_round,
                            refreshed_source_count,
                            added_source_count,
                            sources.len(),
                            new_direct_source_count
                        );
                        let manifest = self.ed2k_transfers.manifest(job_token).await?;
                        if manifest_has_ed2k_transfer_progress(&manifest)
                            || new_direct_source_count != 0
                            || (!had_direct_sources
                                && source_requery_round < ED2K_DOWNLOAD_SOURCE_REQUERY_ROUNDS)
                        {
                            continue;
                        }
                    }
                    Err(error) => {
                        tracing::warn!(
                            "ED2K source refresh failed file_hash={} requery_round={}: {error}",
                            transfer.hash,
                            source_requery_round
                        );
                        if source_requery_round < ED2K_DOWNLOAD_SOURCE_REQUERY_ROUNDS {
                            continue;
                        }
                    }
                }
            }
            break;
        }

        while let Some(result) = kad_findsource_tasks.join_next().await {
            if let Err(error) = result {
                tracing::warn!("Kad FINDSOURCE callback task failed: {error}");
            }
        }
        if cancel.is_cancelled() {
            return Ok(None);
        }

        let manifest = self.ed2k_transfers.manifest(job_token).await?;
        let has_progress = manifest_has_ed2k_transfer_progress(&manifest);
        let retry_on_error = last_direct_error.is_some()
            && ed2k_download_retry::should_retry_after_exhausted_direct_sources(
                had_direct_sources,
                true,
            );
        // Evidence instrumentation: record WHY this attempt ended before returning,
        // so the persistent-reask behaviour is judged from the diag stream, not
        // inferred. The state string mirrors the return ladder below exactly.
        let outcome_state = if manifest.completed {
            "completed"
        } else if has_progress
            || !requested_callback_sources.is_empty()
            || deferred_active_direct_sources
            || accepted_incomplete_peers != 0
            || retry_on_error
        {
            "downloading"
        } else if last_direct_error.is_some() {
            "error"
        } else {
            "queued"
        };
        crate::diag_sched::download_attempt_outcome(
            &transfer.hash,
            outcome_state,
            sources.len(),
            had_direct_sources,
            accepted_incomplete_peers,
            requested_callback_sources.len(),
            deferred_active_direct_sources,
            has_progress,
            source_requery_round,
        );
        if manifest.completed {
            return Ok(Some("completed"));
        }
        if has_progress {
            return Ok(Some("downloading"));
        }
        if !requested_callback_sources.is_empty() {
            return Ok(Some("downloading"));
        }
        if deferred_active_direct_sources {
            return Ok(Some("downloading"));
        }
        if accepted_incomplete_peers != 0 {
            return Ok(Some("downloading"));
        }
        if let Some(error) = last_direct_error {
            if retry_on_error {
                return Ok(Some("downloading"));
            }
            return Err(error).context("ED2K direct download did not complete");
        }
        Ok(Some("queued"))
    }

    async fn acquire_direct_download_source_leases(
        &self,
        token: emulebb_metadata::JobToken,
        file_hash: Ed2kHash,
        sources: &[Ed2kFoundSource],
    ) -> (Vec<Ed2kFoundSource>, usize, Option<Duration>) {
        let mut state = self.state.lock().await;
        let mut acquired = Vec::new();
        let mut deferred = 0usize;
        let mut deferred_retry_delay: Option<Duration> = None;
        let now = tokio::time::Instant::now().into_std();
        use download_source_registry::DirectSourceAdmission;
        state
            .download_source_registry
            .begin_lease_pass(now, ed2k_download_retry::ED2K_DIRECT_SOURCE_RETRY_COOLDOWN);
        let candidates = state
            .download_source_registry
            .lease_order(token, file_hash, sources, now);
        for source in candidates {
            match self.try_direct_source_locked(&mut state, token, file_hash, source, now) {
                DirectSourceAdmission::Granted(_) => acquired.push(source.clone()),
                DirectSourceAdmission::Dead => {}
                DirectSourceAdmission::Deferred(delay) => {
                    deferred = deferred.saturating_add(1);
                    if let Some(delay) = delay {
                        deferred_retry_delay =
                            Some(deferred_retry_delay.map_or(delay, |current| current.min(delay)));
                    }
                }
            }
        }
        Self::emit_source_count_if_due(&mut state, now);
        (acquired, deferred, deferred_retry_delay)
    }

    /// Apply the same admission gates to a single remembered probe and a full
    /// discovery round. Capture the exact grant while the endpoint is locked.
    fn try_direct_source_locked(
        &self,
        state: &mut CoreState,
        token: emulebb_metadata::JobToken,
        file_hash: Ed2kHash,
        source: &Ed2kFoundSource,
        now: Instant,
    ) -> download_source_registry::DirectSourceAdmission {
        use download_source_registry::DirectSourceAdmission;
        // Dead-source gate (oracle IsDeadSource admission checks,
        // DownloadQueue.cpp:1420/:1530): an FNF-dead (source, file) pair
        // must not be re-attempted while its 45-minute block runs. Not a
        // deferral — the transfer must not wait on a dead source — and not
        // a drop event (its removal was already surfaced when dead-listed).
        if state
            .ed2k_dead_sources
            .is_dead_source(now, file_hash, source)
        {
            return DirectSourceAdmission::Dead;
        }
        let endpoint = source_endpoint_key(source);
        if state.active_download_peer_endpoints.contains_key(&endpoint)
            || self.has_download_route(token, endpoint)
        {
            // Candidate already engaged this round: a dedup skip, NOT a source
            // drop. The MFC oracle emits source_dropped only on genuine srclist
            // removal, so these skips are not surfaced (they inflated the count).
            #[cfg(feature = "packet-diagnostics")]
            crate::diag_sched::peer_lease(token, endpoint, "busy");
            return DirectSourceAdmission::Deferred(None);
        }
        let registry = &mut state.download_source_registry;
        // Only existing grants occupy slots, including earlier grants in this round.
        if !self
            .ed2k_transfers
            .can_engage_file_source(registry.leased_peer_count_for_file(file_hash))
        {
            return DirectSourceAdmission::Deferred(None);
        }
        let cooldown = ed2k_download_retry::ED2K_DIRECT_SOURCE_RETRY_COOLDOWN;
        let Some(lease) =
            registry.lease_best_for_file(now, cooldown, source, file_hash, token.job_id)
        else {
            return DirectSourceAdmission::Deferred(registry.endpoint_retry_delay(
                now,
                cooldown,
                source,
                file_hash,
                token.job_id,
            ));
        };
        // Keep client ownership through the transfer to UDP without extending socket lifetime.
        let id = lease.track_client(
            self.ed2k_transfers
                .track_download_client(SocketAddr::from(endpoint)),
        );
        state.active_download_peer_endpoints.insert(endpoint, token);
        crate::diag_sched::source_engaged(file_hash, source);
        #[cfg(feature = "packet-diagnostics")]
        crate::diag_sched::peer_lease(token, endpoint, "acquired");
        DirectSourceAdmission::Granted(id)
    }

    fn emit_source_count_if_due(state: &mut CoreState, now: Instant) {
        // Periodic download-source snapshot (MFC sched:source_count parity),
        // throttled to roughly the master snapshot cadence rather than firing on
        // every acquisition round. Field mapping is documented on the emitter.
        const SOURCE_COUNT_EMIT_INTERVAL: Duration = Duration::from_secs(8);
        if state
            .last_source_count_emit_at
            .is_none_or(|last| now.duration_since(last) >= SOURCE_COUNT_EMIT_INTERVAL)
        {
            let source_count = state.download_source_registry.candidate_count();
            let valid_source_count = state.download_source_registry.leased_peer_count();
            let nnp_source_count = state.download_source_registry.nnp_source_count(now);
            let a4af_file_count = state.download_source_registry.a4af_file_count();
            let transferring_source_count = state.active_download_peer_endpoints.len();
            crate::diag_sched::source_count(
                source_count,
                valid_source_count,
                nnp_source_count,
                a4af_file_count,
                transferring_source_count,
            );
            state.last_source_count_emit_at = Some(now);
        }
    }

    #[cfg(test)]
    async fn capture_download_probe_lease(
        &self,
        token: emulebb_metadata::JobToken,
        source: &Ed2kFoundSource,
        hash: Ed2kHash,
    ) -> Option<download_source_registry::DownloadSourceLeaseId> {
        let state = self.state.lock().await;
        if state
            .active_download_peer_endpoints
            .get(&source_endpoint_key(source))
            != Some(&token)
        {
            return None;
        }
        state.download_source_registry.source_lease_id(source, hash)
    }

    async fn finish_download_probe_lease(
        &self,
        token: emulebb_metadata::JobToken,
        source: &Ed2kFoundSource,
        hash: Ed2kHash,
        lease: download_source_registry::DownloadSourceLeaseId,
        not_started: bool,
    ) {
        let mut state = self.state.lock().await;
        let endpoint = source_endpoint_key(source);
        if state.active_download_peer_endpoints.get(&endpoint) == Some(&token)
            && state
                .download_source_registry
                .finish_probe_lease(source, hash, lease, not_started)
        {
            state.active_download_peer_endpoints.remove(&endpoint);
            #[cfg(feature = "packet-diagnostics")]
            crate::diag_sched::peer_lease(token, endpoint, "released-preparation");
        }
    }

    fn has_download_route(
        &self,
        token: emulebb_metadata::JobToken,
        endpoint: (Ipv4Addr, u16),
    ) -> bool {
        use emulebb_ed2k::ed2k_transfer::{DownloadConnectionRoute, DownloadRouteSource};
        self.ed2k_transfers.download_connection_route(
            token,
            DownloadRouteSource::Endpoint(std::net::SocketAddr::from(endpoint)),
        ) != DownloadConnectionRoute::Idle
    }

    async fn settle_reask_release(
        &self,
        token: emulebb_metadata::JobToken,
        endpoint: (Ipv4Addr, u16),
        lease_id: u64,
        retry: Option<Ed2kHash>,
    ) -> bool {
        let mut state = self.state.lock().await;
        if state.active_download_peer_endpoints.get(&endpoint) != Some(&token)
            || !state.download_source_registry.finish_reask(
                token,
                endpoint,
                lease_id,
                retry,
                tokio::time::Instant::now().into_std(),
            )
        {
            return false;
        }
        state.active_download_peer_endpoints.remove(&endpoint);
        #[cfg(feature = "packet-diagnostics")]
        crate::diag_sched::peer_lease(token, endpoint, "released-reask");
        true
    }

    /// A queued A4AF suggestion is only a preference. Revalidate both
    /// generations and all ordinary dial gates under the coordinator lock.
    async fn queued_swap_target(
        &self,
        token: emulebb_metadata::JobToken,
        endpoint: (Ipv4Addr, u16),
        file: Ed2kHash,
        (other, hash): (emulebb_metadata::JobToken, Ed2kHash),
    ) -> Option<Transfer> {
        let mut state = self.state.lock().await;
        let now = Instant::now();
        if state.active_download_peer_endpoints.contains_key(&endpoint)
            || self.has_download_route(token, endpoint)
            || self.has_download_route(other, endpoint)
            || state.transfers.get(&file)?.job_token() != token
        {
            return None;
        }
        let target = state.transfers.get(&hash)?;
        if target.job_token() != other || target.state != "downloading" {
            return None;
        }
        let target = target.clone();
        let registry = &state.download_source_registry;
        let source = registry.ready_swap_source(token, endpoint, file, hash, now)?;
        if !self
            .ed2k_transfers
            .can_engage_file_source(registry.candidate_count_for_file(now, hash))
            || registry
                .endpoint_retry_delay(
                    now,
                    ed2k_download_retry::ED2K_DIRECT_SOURCE_RETRY_COOLDOWN,
                    &source,
                    hash,
                    other.job_id,
                )
                .is_some()
            || state.ed2k_dead_sources.is_dead_source(now, hash, &source)
        {
            return None;
        }
        state
            .download_source_registry
            .move_ready_reask(&source, file, other, hash);
        Some(target)
    }

    async fn release_direct_download_source_leases(
        &self,
        token: emulebb_metadata::JobToken,
        endpoints: &[(Ipv4Addr, u16)],
    ) {
        let mut state = self.state.lock().await;
        for endpoint in endpoints {
            if state.active_download_peer_endpoints.get(endpoint) == Some(&token) {
                state.active_download_peer_endpoints.remove(endpoint);
                state.download_source_registry.release_endpoint(*endpoint);
                #[cfg(feature = "packet-diagnostics")]
                crate::diag_sched::peer_lease(token, *endpoint, "released-round");
            }
        }
    }

    async fn release_download_source_file(
        &self,
        token: emulebb_metadata::JobToken,
        hash: Ed2kHash,
    ) {
        let mut state = self.state.lock().await;
        let endpoints: Vec<_> = state
            .active_download_peer_endpoints
            .iter()
            .filter(|(_, owner)| **owner == token)
            .map(|(endpoint, _)| *endpoint)
            .collect();
        for endpoint in endpoints {
            state.active_download_peer_endpoints.remove(&endpoint);
            state.download_source_registry.release_endpoint(endpoint);
            #[cfg(feature = "packet-diagnostics")]
            crate::diag_sched::peer_lease(token, endpoint, "released-file");
        }
        state.download_source_registry.retire_file(hash);
    }

    /// Dead-list every FNF-answering source for `file_hash` for the oracle
    /// 45-minute block and drop its registry candidate. Mirrors the oracle
    /// OP_FILEREQANSNOFIL handler (`ListenSocket.cpp:645-661`:
    /// `m_DeadSourceList.AddDeadSource` then swap-or-`RemoveSource`) and the
    /// identical AICH-mismatch path (`DownloadClient.cpp:2971-3004`). After the
    /// dead relation is removed, re-drive the best other still-wanted file for
    /// that peer, preserving its A4AF source set instead of discarding it.
    async fn dead_list_file_not_found_sources(
        &self,
        token: emulebb_metadata::JobToken,
        file_hash: Ed2kHash,
        sources: &[Ed2kFoundSource],
    ) -> usize {
        let swap_targets = {
            let mut state = self.state.lock().await;
            if !self.download_attempts.owns_observation(token) {
                return 0;
            }
            let now = tokio::time::Instant::now().into_std();
            let mut seen_targets = HashSet::new();
            let mut swap_targets = Vec::new();
            for source in sources {
                if state
                    .ed2k_dead_sources
                    .add_dead_source(now, file_hash, source)
                {
                    crate::diag_sched::source_dead_listed(file_hash, source, "fnf");
                }
                state
                    .download_source_registry
                    .remove_candidate(source, file_hash, token.job_id);
                if let Some(target) = wanted_a4af_swap_target(&state, source, file_hash)
                    && seen_targets.insert(target.hash.clone())
                {
                    swap_targets.push(target);
                }
            }
            swap_targets
        };
        for source in sources {
            self.remove_persisted_download_source(token, file_hash, source)
                .await;
        }
        let swapped = swap_targets.len();
        for target in swap_targets {
            self.queue_ed2k_download_attempt(target);
        }
        swapped
    }

    /// Dead-list a source that UDP-answered `OP_FILENOTFOUND` on the reask loop
    /// (oracle `CUpDownClient::UDPReaskFNF`, `DownloadClient.cpp:1774-1795`:
    /// `AddDeadSource` + swap-or-`RemoveSource`), unifying the UDP FNF drop with
    /// the TCP FNF dead list. The reask loop carries the source's TCP lease
    /// endpoint and learned user hash, so the full oracle identity is recovered
    /// without conflating peers behind one IP. An already-forgotten or ambiguous
    /// source is left unlisted.
    async fn dead_list_udp_fnf_source(
        &self,
        token: emulebb_metadata::JobToken,
        file_hash: Ed2kHash,
        source_tcp_endpoint: (Ipv4Addr, u16),
        source_user_hash: Option<[u8; 16]>,
        lease_id: Option<u64>,
    ) -> bool {
        let (swap_target, source) = {
            let mut state = self.state.lock().await;
            if state
                .active_download_peer_endpoints
                .get(&source_tcp_endpoint)
                != Some(&token)
                || lease_id.is_some_and(|id| {
                    !state
                        .download_source_registry
                        .owns_reask(source_tcp_endpoint, id, file_hash)
                })
            {
                return false;
            }
            let now = Instant::now();
            let Some(source) = state
                .download_source_registry
                .sole_candidate_source_by_endpoint(
                    source_tcp_endpoint,
                    source_user_hash,
                    file_hash,
                )
            else {
                return false;
            };
            if state
                .ed2k_dead_sources
                .add_dead_source(now, file_hash, &source)
            {
                crate::diag_sched::source_dead_listed(file_hash, &source, "udp_fnf");
            }
            state
                .download_source_registry
                .remove_candidate(&source, file_hash, token.job_id);
            // SourceReleased follows SourceDead, but the swap-target task may run
            // first. Release the old lease atomically; the later event is
            // idempotent.
            let endpoint = source_endpoint_key(&source);
            state.active_download_peer_endpoints.remove(&endpoint);
            state.download_source_registry.release_endpoint(endpoint);
            (wanted_a4af_swap_target(&state, &source, file_hash), source)
        };
        // SourceDead already settled this exact lease. The following
        // SourceReleased is stale and cannot wake the selection for us.
        self.download_attempts.wake(token);
        self.remove_persisted_download_source(token, file_hash, &source)
            .await;
        if let Some(target) = swap_target {
            self.queue_ed2k_download_attempt(target);
            true
        } else {
            false
        }
    }

    async fn remove_persisted_download_source(
        &self,
        token: emulebb_metadata::JobToken,
        file_hash: Ed2kHash,
        source: &Ed2kFoundSource,
    ) {
        if let Err(error) = self
            .ed2k_transfers
            .remove_discovered_source(token, source)
            .await
        {
            tracing::warn!(
                %file_hash,
                source_ip = %source.ip,
                source_tcp_port = source.tcp_port,
                "failed to remove dead-listed source from persisted transfer state: {error:#}"
            );
        }
    }

    async fn register_download_source_candidates(
        &self,
        file_hash: Ed2kHash,
        sources: &[Ed2kFoundSource],
    ) -> (usize, usize) {
        let mut state = self.state.lock().await;
        Self::register_source_candidates_locked(&mut state, file_hash, sources)
    }

    fn register_source_candidates_locked(
        state: &mut CoreState,
        file_hash: Ed2kHash,
        sources: &[Ed2kFoundSource],
    ) -> (usize, usize) {
        let now = Instant::now();
        let source_count_before = state
            .download_source_registry
            .candidate_count_for_file(now, file_hash);
        for source in sources {
            Self::observe_source_locked(state, now, file_hash, source);
        }
        let source_count_after = state
            .download_source_registry
            .candidate_count_for_file(now, file_hash);
        (source_count_before, source_count_after)
    }

    fn observe_source_locked(
        state: &mut CoreState,
        now: Instant,
        file_hash: Ed2kHash,
        source: &Ed2kFoundSource,
    ) {
        // Admission gate (oracle DownloadQueue.cpp:1420/:1530 CheckAndAdd*
        // paths): a dead-listed (source, file) pair is not re-admitted to
        // the source registry while its 45-minute block runs.
        if state
            .ed2k_dead_sources
            .is_dead_source(now, file_hash, source)
        {
            return;
        }
        state.download_source_registry.add_candidate(
            now,
            DownloadSourceCandidate {
                file_hash,
                source: source.clone(),
                last_seen: now,
            },
        );
    }

    /// Build the ordered other-file plans a leased peer may visit on the same
    /// physical connection. Borrow the peer source set, filter authoritative
    /// lifecycle, then release state before reading measured reporter scarcity.
    async fn a4af_alternate_download_files(
        &self,
        current_file_hash: Ed2kHash,
        sources: &[Ed2kFoundSource],
        prepared: Option<&crate::download_preparation::PreparedDownloadSource>,
    ) -> HashMap<(Ipv4Addr, u16), Vec<Ed2kPeerDownloadFile>> {
        let candidates = {
            let state = self.state.lock().await;
            let now = tokio::time::Instant::now().into_std();
            let mut by_endpoint = HashMap::new();
            for source in sources {
                let alternates = state
                    .download_source_registry
                    .swap_targets_for_peer(source, current_file_hash)
                    .filter_map(|candidate| {
                        let target =
                            eligible_a4af_target(&state, source, candidate.file_hash, now)?;
                        Some((
                            true,
                            target.size_bytes.saturating_sub(target.completed_bytes),
                            target.id,
                            Ed2kPeerDownloadFile {
                                job_token: target.job_token(),
                                file_hash: candidate.file_hash,
                                display_name: target.name.clone(),
                                file_size: target.size_bytes,
                                current_source_count: state
                                    .download_source_registry
                                    .candidate_count_for_file(now, candidate.file_hash),
                            },
                        ))
                    })
                    .collect::<Vec<_>>();
                if !alternates.is_empty() {
                    let endpoint = source_endpoint_key(source);
                    let reporter = prepared
                        .filter(|ready| source_endpoint_key(&ready.reservation.source) == endpoint)
                        .map(|ready| ready.peer.availability().user_hash)
                        .or(source.user_hash);
                    by_endpoint.insert(endpoint, (reporter, alternates));
                }
            }
            by_endpoint
        };
        let mut by_endpoint = HashMap::new();
        for (endpoint, (reporter, mut alternates)) in candidates {
            if let Some(user_hash) = reporter {
                for (ordinary, _, _, file) in &mut alternates {
                    match self
                        .ed2k_transfers
                        .download_source_has_rare_part(file.job_token, user_hash)
                        .await
                    {
                        Ok(rare) => *ordinary = !rare,
                        Err(error) => {
                            tracing::debug!(job_id = %file.job_token.job_id, %error, "shared-peer scarcity observation unavailable")
                        }
                    }
                }
            }
            alternates.sort_by_key(|(ordinary, remaining, id, _)| (*ordinary, *remaining, *id));
            by_endpoint.insert(
                endpoint,
                alternates.into_iter().map(|(_, _, _, file)| file).collect(),
            );
        }
        by_endpoint
    }

    /// A4AF NNP swap (eMuleBB `CUpDownClient::SwapToAnotherFile`). For each
    /// source that reported No Needed Parts on `current_file_hash`, consult the
    /// cross-transfer registry for the best OTHER wanted file the same peer
    /// serves. When such a file exists and is still an active (non-terminal)
    /// transfer, re-drive that transfer's download attempt so the registry-driven
    /// source selection (leg 1) re-engages this peer on the swap-target file
    /// instead of dropping it. Sources whose only registered file was the current
    /// one (no swap target) fall through to the NNP hold
    /// ([`Self::hold_no_needed_parts_sources`]) instead of a drop. Returns the
    /// number of sources actually swapped (target queued).
    async fn swap_no_needed_parts_sources(
        &self,
        current_file_hash: Ed2kHash,
        sources: &[Ed2kFoundSource],
    ) -> usize {
        // Collect distinct swap-target transfers under the state lock, then queue
        // their attempts after releasing it (queue_ed2k_download_attempt also
        // takes the lock).
        let mut swap_targets: Vec<Transfer> = Vec::new();
        {
            let state = self.state.lock().await;
            let mut seen_targets: HashSet<String> = HashSet::new();
            for source in sources {
                let Some(target) = wanted_a4af_swap_target(&state, source, current_file_hash)
                else {
                    continue;
                };
                crate::diag_sched::source_swapped(current_file_hash, &target.hash, source);
                if !seen_targets.insert(target.hash.clone()) {
                    continue;
                }
                swap_targets.push(target);
            }
        }
        let swapped = swap_targets.len();
        for target in swap_targets {
            tracing::debug!(
                "ED2K A4AF swap source from file_hash={} to wanted file_hash={}",
                current_file_hash,
                target.hash
            );
            // Spawn the target attempt rather than awaiting it inline: the swap is
            // reached from within a download attempt, so awaiting the recursive
            // attempt future here would make the spawned driver task's future
            // self-referential (non-`Send`). Detaching also matches the master,
            // where SwapToAnotherFile only re-files the source and the swap target
            // is driven by its own download loop.
            // The swap target is driven by its own download loop (master
            // SwapToAnotherFile only re-files the source); queue_ed2k_download_attempt
            // spawns the attempt and dedups against any already running for that file.
            self.queue_ed2k_download_attempt(target);
        }
        swapped
    }

    /// Hold every No-Needed-Parts source for the doubled reask cycle instead of
    /// dropping it (RUST-PAR-017 DL-3). Oracle: an NNP source goes to
    /// `DS_NONEEDEDPARTS` but STAYS in the file's source list with
    /// `SetLastAskedTime` stamped (DownloadClient.cpp:848-852) and is re-asked
    /// after `FILEREASKTIME * 2` = 58 minutes because it may have acquired
    /// needed parts since (DownloadClient.cpp:2425-2431 + PartFile.cpp:3064-3068
    /// — which also resets to `DS_ONQUEUE` at reask time, mirrored by the
    /// expired-hold prune in [`DownloadSourceRegistry::lease_best_for_file`]).
    /// Retention mirrors the oracle NNP purge (PartFile.cpp:3056-3062): once the
    /// file already holds `maxSources * 4/5` live sources, at most one NNP
    /// source per 40-second window is dropped instead of held. A source that
    /// also sits on the UDP reask loop (a Kad buddy-registered source keeps its
    /// loop entry across a TCP session) is flagged there too, so the loop's own
    /// cadence doubles. Returns the number of sources held.
    async fn hold_no_needed_parts_sources(
        &self,
        token: emulebb_metadata::JobToken,
        file_hash: Ed2kHash,
        sources: &[Ed2kFoundSource],
    ) -> usize {
        let reask_handle = self.ed2k_reask_handle.lock().unwrap().clone();
        let mut state = self.state.lock().await;
        // A removal may have cancelled this observation while we waited for Core.
        if !self.download_attempts.owns_observation(token) {
            return 0;
        }
        let now = tokio::time::Instant::now().into_std();
        let mut held = 0usize;
        for source in sources {
            let live_count = state
                .download_source_registry
                .candidate_count_for_file(now, file_hash);
            if self.ed2k_transfers.should_purge_nnp_source(live_count)
                && state
                    .download_source_registry
                    .try_nnp_purge(now, token.job_id)
            {
                // Oracle NNP retention purge (PartFile.cpp:3056-3062): under
                // source-cap pressure the NNP source is removed to make room
                // for a potentially better one (RemoveSource; emits
                // source_dropped like every genuine registry removal).
                state
                    .download_source_registry
                    .remove_candidate(source, file_hash, token.job_id);
                continue;
            }
            if state.download_source_registry.mark_no_needed_parts(
                now,
                source,
                file_hash,
                token.job_id,
            ) {
                held += 1;
                crate::diag_sched::source_nnp_held(file_hash, source);
                // Double the UDP reask cadence too when the source has a loop
                // entry (keyed by its client-UDP endpoint; unknown = no-op).
                if let (Some(handle), Some(udp_port)) = (&reask_handle, source.source_udp_port) {
                    handle.mark_no_needed_parts(token, (source.ip, udp_port));
                }
            }
        }
        held
    }

    #[expect(
        clippy::cognitive_complexity,
        reason = "linear protocol orchestration flow"
    )]
    async fn resolve_download_size(
        &self,
        network: &Ed2kNetworkConfig,
        file_hash: Ed2kHash,
        cancel: &CancellationToken,
    ) -> Result<Option<u64>> {
        if cancel.is_cancelled() {
            return Ok(None);
        }
        let timeout = Duration::from_secs(network.ed2k.connect_timeout_secs.max(15));
        let query = hash_only_ed2k_search_query(file_hash);
        let mut learned = None;
        let background_search = self.connected_ed2k_search_handle().await;

        // WHY: hash-only metadata resolution shares the same keyword-search
        // server path; do not create extra one-shot TCP logins when the stock
        // client would use the connected server and then fall back to Kad data.
        if let Some(handle) = background_search {
            match search_keyword_via_background_session(
                &handle,
                &query,
                SearchCriteria::default(),
                timeout,
                cancel,
                None,
            )
            .await
            {
                Ok(
                    Ed2kBackgroundKeywordSearchOutcome::Replied(results)
                    | Ed2kBackgroundKeywordSearchOutcome::ContinuationTimedOut(results)
                    | Ed2kBackgroundKeywordSearchOutcome::PageLimitReached(results),
                ) => {
                    if let Some(candidate) = select_ed2k_download_size(&results, file_hash) {
                        learned = Some(candidate);
                        tracing::debug!(
                            "ED2K hash-only metadata learned from background search file_hash={} file_size={}",
                            file_hash,
                            learned.unwrap_or_default()
                        );
                    }
                }
                Ok(Ed2kBackgroundKeywordSearchOutcome::TimedOut) => tracing::debug!(
                    "ED2K background metadata search timed out file_hash={}",
                    file_hash
                ),
                Err(error) => tracing::warn!(
                    "ED2K background metadata search failed file_hash={} error={error}",
                    file_hash
                ),
            }
        }

        if learned.is_none()
            && let Some(dht) = self.ed2k_dht_node().await
            && let Some(candidate) =
                collect_kad_download_size(&dht, &query, file_hash, timeout, cancel).await
        {
            learned = Some(candidate);
            tracing::debug!(
                "ED2K hash-only metadata learned from Kad search file_hash={} file_size={}",
                file_hash,
                learned.unwrap_or_default()
            );
        }

        Ok(learned)
    }

    async fn acquire_ed2k_sources(
        &self,
        network: &Ed2kNetworkConfig,
        transfer: &ed2k_source_batch::DownloadSourceTarget,
        file_hash: Ed2kHash,
        cancel: &CancellationToken,
        allow_server_source_refresh: bool,
        mut delivery: SourceDelivery,
    ) -> Result<Vec<Ed2kFoundSource>> {
        let file_size = transfer.size_bytes;
        let include_remembered = matches!(delivery, SourceDelivery::Merged);
        let connect_timeout_secs = network.ed2k.connect_timeout_secs;
        tokio::select! {
            biased;
            () = cancel.cancelled() => return Ok(Vec::new()),
            result = self.resolve_download_hostname_hints(network, transfer.token) => result?,
        }
        let mut sources = Vec::new();
        let mut discovery = HashMap::new();
        let mut remember_discovery = |reported: &[Ed2kFoundSource], mechanism| {
            for source in reported {
                discovery.entry(source.identity_key()).or_insert(mechanism);
            }
        };
        let background_search = self.connected_ed2k_search_session().await;
        let preferred_endpoint = background_search
            .as_ref()
            .and_then(|(_, endpoint, ..)| *endpoint);
        let has_background_search = background_search.is_some();
        if allow_server_source_refresh
            && let Some((handle, _, server_flags, generation)) = background_search
        {
            let found = self
                .connected_source_results(
                    handle.source_batch(generation),
                    server_flags,
                    transfer,
                    file_hash,
                    Duration::from_secs(connect_timeout_secs.max(15)),
                    cancel,
                )
                .await?;
            if cancel.is_cancelled() {
                return Ok(Vec::new());
            }
            let origin = emulebb_metadata::DownloadDiscoverySource::ServerTcp;
            delivery
                .retain_for_probe(self, transfer, file_hash, &found, origin, cancel)
                .await?;
            if include_remembered {
                remember_discovery(&found, origin);
            }
            merge_download_sources(&mut sources, found);
        }
        // Stock eMule obtains server sources through the connected server TCP
        // session and global UDP walks. Do not open fresh TCP server login
        // sessions for ordinary source refreshes: live packet captures showed
        // hundreds of OP_LOGINREQUEST attempts and server closes before
        // OP_IDCHANGE, which is both non-stock and hostile to public servers.
        let udp_source_cap = self.ed2k_transfers.source_supplement_cap();
        if allow_server_source_refresh
            && !cancel.is_cancelled()
            && has_background_search
            && let Ok(mut walk) = Arc::clone(&self.ed2k_udp_source_walk).try_lock_owned()
        {
            let batch = {
                let state = self.state.lock().await;
                select_ed2k_udp_source_batch(
                    &mut walk,
                    &state,
                    transfer,
                    file_hash,
                    udp_source_cap,
                    Instant::now(),
                )
            };
            if !batch.targets.is_empty() {
                // Capability and hostname status can change during TCP discovery.
                let config = self.effective_ed2k_config(&network.ed2k).await;
                let request = UdpSourceRequest {
                    hash: file_hash,
                    cancel: cancel.clone(),
                    delivery,
                };
                let found = self
                    .udp_source_results(config, preferred_endpoint, walk, batch, request)
                    .await?;
                if include_remembered {
                    remember_discovery(
                        &found,
                        emulebb_metadata::DownloadDiscoverySource::ServerUdp,
                    );
                }
                merge_download_sources(&mut sources, found);
            }
        }
        if cancel.is_cancelled() {
            return Ok(Vec::new());
        }
        let kad_source_cap = self.ed2k_transfers.source_supplement_cap();
        if !include_remembered {
            // The cold job already committed each server reply. Only Kad
            // observations still need the final write and callback handoff.
            sources.clear();
        }
        if file_size != 0
            && let Some(dht) = self.ed2k_dht_node().await
            && dht.is_running()
            && let Some((reservation, existing_source_count)) = {
                let mut state = self.state.lock().await;
                // The UDP walk can last several seconds. Decide against
                // the live registry at the instant we claim the Kad clock.
                let now = Instant::now();
                let count = state
                    .download_source_registry
                    .candidate_count_for_file(now, file_hash);
                if should_query_kad_source_supplement(count, kad_source_cap) {
                    claim_kad_source_refresh(&mut state, file_hash, now).map(|claim| (claim, count))
                } else {
                    None
                }
            }
        {
            let timeout = Duration::from_secs(
                connect_timeout_secs.max(ED2K_DOWNLOAD_KAD_SOURCE_TIMEOUT_FLOOR_SECS),
            );
            let started = Instant::now();
            tracing::debug!(
                target: "emulebb_core::download_source_preparation",
                job_id = transfer.token.job_id.get(),
                generation = transfer.token.generation,
                timeout_seconds = timeout.as_secs(),
                "Kad source supplement started"
            );
            #[cfg(feature = "packet-diagnostics")]
            crate::diag_sched::kad_download_lookup(transfer.token, file_hash, None);
            let lookup =
                collect_kad_ed2k_sources(&dht, file_hash, file_size, timeout, cancel, |source| {
                    self.register_kad_source_observation(
                        network,
                        cancel,
                        transfer.token,
                        file_hash,
                        source,
                    )
                })
                .await;
            if lookup.confirmed_unsent() {
                let mut state = self.state.lock().await;
                reservation.release_unsent(&mut state, Instant::now());
            }
            let kad_sources = lookup.sources;
            let kad_source_count = kad_sources.len();
            #[cfg(feature = "packet-diagnostics")]
            crate::diag_sched::kad_download_lookup(
                transfer.token,
                file_hash,
                Some(kad_source_count),
            );
            tracing::debug!(
                target: "emulebb_core::download_source_preparation",
                job_id = transfer.token.job_id.get(),
                generation = transfer.token.generation,
                elapsed_seconds = started.elapsed().as_secs_f64(),
                source_count = kad_source_count,
                "Kad source supplement finished"
            );
            remember_discovery(&kad_sources, emulebb_metadata::DownloadDiscoverySource::Kad);
            merge_download_sources(&mut sources, kad_sources);
            tracing::debug!(
                "ED2K Kad source supplement completed file_hash={} existing_source_count={} kad_source_count={} aggregated_source_count={}",
                file_hash,
                existing_source_count,
                kad_source_count,
                sources.len()
            );
        }
        // MFC keeps sources attached to the part file across later source
        // searches, so fresh non-empty lookups must not hide older direct
        // endpoints that remain valid candidates for the same file.
        if cancel.is_cancelled() {
            return Ok(Vec::new());
        }
        if include_remembered {
            self.merge_remembered_ed2k_sources(transfer.token, file_hash, &mut sources)
                .await?;
        }
        // Self-source exclusion (eMule `CDownloadQueue::CheckAndAddSource`): never
        // treat our own client as a download source. A server or Kad lookup can
        // reflect our own (ip, tcp_port) or user-hash back to us, which would
        // otherwise waste a connect slot dialing ourselves.
        let own_identity = self.own_ed2k_source_identity(network);
        let dropped = drop_self_sources(&mut sources, &own_identity);
        if dropped > 0 {
            tracing::debug!(
                "ED2K dropped {dropped} self-source(s) for file_hash={file_hash} (own user-hash or endpoint)"
            );
        }
        // Check the merged set again. Remembered peers and Kad hints may
        // have joined after the server packet's own ban and IP filtering.
        let bans = self.ed2k_transfers.ban_store();
        sources.retain(|source| source_allowed_by_policy(source, &network.ip_filter, &bans));
        if !self
            .ed2k_transfers
            .remember_discovered_sources(
                transfer.token,
                file_hash,
                &sources,
                |source| discovery.get(&source.identity_key()).copied(),
                cancel,
            )
            .await?
        {
            return Ok(Vec::new());
        }
        Ok(sources)
    }

    async fn merge_remembered_ed2k_sources(
        &self,
        token: emulebb_metadata::JobToken,
        file_hash: Ed2kHash,
        sources: &mut Vec<Ed2kFoundSource>,
    ) -> Result<()> {
        // WHY: discovery needs endpoint scalars, not piece geometry or source
        // descriptions. Keyset pages keep each database read bounded and the
        // captured generation prevents a delayed lookup observing a later job.
        let mut after = 0;
        loop {
            let page = self
                .ed2k_transfers
                .download_source_endpoints_after(token, after, 256)
                .await?;
            if page.is_empty() {
                return Ok(());
            }
            after = page.last().expect("nonempty endpoint page").id;
            merge_download_sources(
                sources,
                page.iter()
                    .map(|endpoint| found_source_from_endpoint(file_hash, endpoint))
                    .collect(),
            );
        }
    }

    fn ed2k_hello_identity(&self, network: &Ed2kNetworkConfig) -> Ed2kHelloIdentity {
        let reachability = self.ed2k_reachability.snapshot();
        Ed2kHelloIdentity {
            tcp_port: reachability.advertised_tcp_port(network.listen_port),
            udp_port: reachability.gateway_udp_port(network.kad_bind_addr.port()),
            ..Self::ed2k_local_hello_identity(network)
        }
    }

    fn peer_hello_udp_reachability(
        &self,
        runtime: &Ed2kRuntime,
        fallback_port: u16,
    ) -> PeerHelloUdpReachability {
        let bound_port = runtime
            .local_endpoints
            .as_ref()
            .map(|endpoints| endpoints.kad_udp.port())
            .or_else(|| runtime.dht.bind_addr().ok().map(|addr| addr.port()))
            .unwrap_or(fallback_port);
        PeerHelloUdpReachability::new(
            runtime.dht.clone(),
            self.ed2k_reachability.clone(),
            Arc::clone(&runtime.kad_firewall),
            bound_port,
        )
    }

    fn ed2k_local_hello_identity(network: &Ed2kNetworkConfig) -> Ed2kHelloIdentity {
        Ed2kHelloIdentity {
            advertisement: Arc::clone(&network.ed2k.advertisement),
            user_hash: network.user_hash,
            client_id: 0,
            tcp_port: network.listen_port,
            udp_port: network.kad_bind_addr.port(),
            server_ip: 0,
            server_port: 0,
            connect_options: emule_connect_options(network.ed2k.obfuscation_enabled),
            direct_udp_callback: false,
        }
    }

    async fn connected_ed2k_search_handle(&self) -> Option<Ed2kServerSearchHandle> {
        self.connected_ed2k_search_session()
            .await
            .map(|(handle, ..)| handle)
    }

    async fn connected_ed2k_search_session(
        &self,
    ) -> Option<(Ed2kServerSearchHandle, Option<SocketAddr>, Option<u32>, u64)> {
        let (handle, server_state) = {
            let runtime_guard = self.ed2k_runtime.lock().await;
            let runtime = runtime_guard.as_ref()?;
            if !runtime.server_control.is_enabled() {
                return None;
            }
            (
                runtime.search_handle.clone(),
                Arc::clone(&runtime.server_state),
            )
        };
        let state = server_state.read().await;
        state.connected.then_some((
            handle,
            state.endpoint,
            state.server_flags,
            state.session_generation,
        ))
    }

    async fn ed2k_dht_node(&self) -> Option<DhtNode> {
        if !self
            .state
            .lock()
            .await
            .settings
            .values()
            .network
            .kad_enabled
        {
            return None;
        }
        self.ed2k_runtime
            .lock()
            .await
            .as_ref()
            .map(|runtime| runtime.dht.clone())
    }

    #[cfg(test)]
    async fn kad_local_store_config_for_tests(&self) -> Option<KadLocalStoreConfig> {
        Some(self.kad_local_store.as_ref()?.lock().await.config())
    }

    #[cfg(test)]
    async fn kad_snoop_queue_config_for_tests(&self) -> Option<SnoopQueueConfig> {
        Some(self.kad_snoop_queue.as_ref()?.lock().await.config().clone())
    }

    #[cfg(test)]
    async fn kad_snoop_queue_snapshot_for_tests(&self) -> Option<Vec<SnoopEntry>> {
        Some(self.kad_snoop_queue.as_ref()?.lock().await.snapshot())
    }

    #[cfg(test)]
    async fn kad_publish_cache_snapshot_for_tests(
        &self,
    ) -> Option<emulebb_index::KadPublishCacheSnapshot> {
        Some(
            self.kad_local_store
                .as_ref()?
                .lock()
                .await
                .publish_snapshot(OffsetDateTime::now_utc()),
        )
    }

    async fn connected_ed2k_server_endpoint(&self) -> Option<SocketAddr> {
        self.connected_ed2k_server_route()
            .await
            .map(|(endpoint, _)| endpoint)
    }

    async fn connected_ed2k_server_route(&self) -> Option<(SocketAddr, u64)> {
        let server_state = {
            let runtime_guard = self.ed2k_runtime.lock().await;
            Arc::clone(&runtime_guard.as_ref()?.server_state)
        };
        let state = server_state.read().await;
        state
            .connected
            .then_some(state.endpoint)
            .flatten()
            .map(|endpoint| (endpoint, state.session_generation))
    }

    /// Our own TCP-firewalled (LowID) verdict from the live session state, in the
    /// oracle priority order (server authoritative flag, then Kad TCP recheck).
    /// Used to gate the outbound Kad callback: a firewalled requester cannot accept
    /// the source's connect-back (oracle `CanDoCallback` lowid2lowid). When neither
    /// signal is known we assume reachable (permissive), matching the common HighID
    /// case where no LowID flag was ever set.
    async fn ed2k_self_tcp_firewalled(&self) -> bool {
        let (server_state, kad_firewall) = {
            let runtime_guard = self.ed2k_runtime.lock().await;
            let Some(runtime) = runtime_guard.as_ref() else {
                return false;
            };
            (
                Arc::clone(&runtime.server_state),
                Arc::clone(&runtime.kad_firewall),
            )
        };
        if let Some(tcp_firewalled) = server_state.read().await.tcp_firewalled() {
            return tcp_firewalled;
        }
        if let Some(tcp_firewalled) = kad_firewall.lock().await.tcp_firewalled() {
            return tcp_firewalled;
        }
        false
    }

    /// Originate `OP_DIRECTCALLBACKREQ` to firewalled type-6 Kad sources (oracle
    /// `BaseClient.cpp` `CCS_DIRECTCALLBACK`): send our TCP port + userhash +
    /// connect options to the source's Kad UDP endpoint so it TCP-connects back
    /// to us. This is the first-core setting LowID connect path, ahead of the
    /// server/Kad-buddy callbacks. A firewalled requester cannot receive the
    /// connect-back, so it is skipped exactly like the Kad-buddy path.
    async fn send_ed2k_direct_callbacks(
        &self,
        network: &Ed2kNetworkConfig,
        target: &download_callback::CallbackDownloadTarget,
        sources: &[Ed2kFoundSource],
        tried: Option<&HashSet<[u8; 16]>>,
        callback_window: Duration,
        cancel: &CancellationToken,
    ) -> bool {
        if !sources
            .iter()
            .any(Ed2kFoundSource::is_direct_callback_source)
        {
            return false;
        }
        let callback = self
            .ed2k_reachability
            .callback_endpoint(network.listen_port);
        if self.ed2k_self_tcp_firewalled().await {
            return false;
        }
        let Some(dht) = self
            .ed2k_dht_node()
            .await
            .filter(emulebb_kad_dht::DhtNode::is_running)
        else {
            return false;
        };
        let our_tcp_port = callback.tcp_port();
        let direct_callback = DirectCallbackSender::new(dht, callback);
        let our_user_hash = network.user_hash;
        let our_connect_options = emule_connect_options(network.ed2k.obfuscation_enabled);
        let mut pending = false;
        for source in sources {
            if cancel.is_cancelled() {
                return pending;
            }
            if !source.is_direct_callback_source() {
                continue;
            }
            let Some(source_udp_port) = source.source_udp_port else {
                continue;
            };
            let Some(source_user_hash) = source.user_hash else {
                tracing::warn!(
                    "direct UDP callback source lacks a user hash file_hash={} source={}:{}",
                    target.hash,
                    source.ip,
                    source.tcp_port,
                );
                continue;
            };
            if tried.is_some_and(|attempts| attempts.contains(&source_user_hash)) {
                continue;
            }
            let dest = SocketAddr::new(IpAddr::V4(source.ip), source_udp_port);
            // Leave the independent Buddy route eligible without reserving
            // a direct ticket or charging the peer's callback cooldown.
            if !direct_callback.can_target(dest)
                || !self.admit_callback_source(target, source).await
            {
                continue;
            }
            let callback_download = target.download_for_source(source);
            let callback_ticket = match Ed2kCallbackTicketRequest::direct_udp(
                dest,
                source.client_id,
                source_user_hash,
                source.tcp_port,
                callback_download,
                callback_window,
            ) {
                Ok(ticket) => ticket,
                Err(error) => {
                    tracing::warn!(
                        "direct UDP callback ticket rejected file_hash={} source={dest}: {error}",
                        target.hash,
                    );
                    continue;
                }
            };
            let callback_dispatch_permit = match self
                .ed2k_transfers
                .reserve_callback_ticket(callback_ticket)
                .await
            {
                Ok(Ed2kCallbackReservation::Dispatch(permit)) => permit,
                Ok(Ed2kCallbackReservation::Joined { .. }) => {
                    pending = true;
                    tracing::debug!(
                        "direct UDP callback joined pending peer session file_hash={} source={dest}",
                        target.hash,
                    );
                    continue;
                }
                Err(error) => {
                    tracing::warn!(
                        "direct UDP callback reservation failed file_hash={} source={dest}: {error}",
                        target.hash,
                    );
                    continue;
                }
            };
            let callback_cooldown_permit = self
                .ed2k_transfers
                .claim_direct_callback(dest, source_user_hash);
            let Some(callback_cooldown_permit) = callback_cooldown_permit else {
                let _ = self
                    .ed2k_transfers
                    .cancel_callback_ticket(callback_dispatch_permit)
                    .await;
                tracing::debug!(
                    "direct UDP callback suppressed by cooldown file_hash={} source={dest}",
                    target.hash,
                );
                continue;
            };
            let Some(callback_dispatch_guard) = self
                .ed2k_transfers
                .begin_callback_ticket_dispatch(callback_dispatch_permit)
            else {
                let cooldown_cancelled = callback_cooldown_permit.cancel();
                tracing::debug!(
                    "direct UDP callback settled before dispatch file_hash={} source={dest} cooldown_cancelled={cooldown_cancelled}",
                    target.hash,
                );
                // A fast inbound claim may already own this request. Its
                // availability/settlement receipt decides whether it is usable.
                pending = true;
                continue;
            };
            let callback_deadline = callback_dispatch_guard.expires_at();
            let dispatch = direct_callback
                .dispatch(
                    DirectCallbackArgs {
                        dest,
                        our_user_hash,
                        connect_options: our_connect_options,
                        dest_user_hash: Some(source_user_hash),
                        peer_connect_options: source.obfuscation_options.unwrap_or_default(),
                    },
                    callback_deadline,
                    cancel,
                )
                .await;
            match dispatch {
                Ok(DirectCallbackDispatchOutcome::Sent) => {
                    pending = true;
                    let ticket_outcome = callback_dispatch_guard.mark_dispatched();
                    let cooldown_committed = callback_cooldown_permit.commit();
                    tracing::debug!(
                        "sent OP_DIRECTCALLBACKREQ file_hash={} source={dest} our_tcp_port={our_tcp_port} ticket_outcome={ticket_outcome:?} cooldown_committed={cooldown_committed}",
                        target.hash,
                    );
                }
                Ok(DirectCallbackDispatchOutcome::NotSent { reason }) => {
                    let ticket_cancelled = callback_dispatch_guard.cancel();
                    let cooldown_cancelled = callback_cooldown_permit.cancel();
                    tracing::warn!(
                        "OP_DIRECTCALLBACKREQ not sent file_hash={} source={dest} ticket_cancelled={ticket_cancelled} cooldown_cancelled={cooldown_cancelled}: {reason}",
                        target.hash,
                    );
                }
                Err(error) => {
                    pending = true;
                    // Queue admission is the ambiguity boundary. Preserve both
                    // admission and cooldown when cancellation, expiry, or worker
                    // loss cannot prove whether the datagram write started.
                    let ticket_outcome = callback_dispatch_guard.mark_dispatched();
                    let cooldown_committed = callback_cooldown_permit.commit();
                    tracing::warn!(
                        "OP_DIRECTCALLBACKREQ delivery unknown file_hash={} source={dest} ticket_outcome={ticket_outcome:?} cooldown_committed={cooldown_committed}: {error}",
                        target.hash,
                    );
                }
            }
        }
        pending
    }

    fn queue_ed2k_shared_catalog_publish(&self) {
        shared_catalog_publisher::SharedCatalogPublisher::new(self).queue();
    }

    async fn run_ed2k_shared_catalog_demand_publish_loop(
        core: EmulebbCore,
        signal: Ed2kSharedPublishDemandSignal,
        shutdown: Arc<AtomicBool>,
    ) {
        let mut observed_revision = signal.revision();
        while !shutdown.load(Ordering::SeqCst) {
            let revision = signal.revision();
            if revision != observed_revision {
                observed_revision = revision;
                core.queue_ed2k_shared_catalog_publish();
                continue;
            }
            if tokio::time::timeout(Duration::from_secs(1), signal.notified())
                .await
                .is_err()
            {
                continue;
            }
        }
    }

    async fn ed2k_server_connection_view(
        &self,
    ) -> (Option<String>, Option<String>, ServerLiveDetails) {
        let server_state = {
            let Ok(runtime_guard) = self.ed2k_runtime.try_lock() else {
                return (None, None, ServerLiveDetails::default());
            };
            let Some(runtime) = runtime_guard.as_ref() else {
                return (None, None, ServerLiveDetails::default());
            };
            Arc::clone(&runtime.server_state)
        };
        let state = server_state.read().await;
        // A hostname and a separate numeric row can resolve to the same socket.
        // Only the configured row owns the live presentation.
        let endpoint = state.endpoint.map(|socket| {
            state
                .directory_key
                .as_deref()
                .map_or_else(|| socket.to_string(), str::to_owned)
        });
        let connected = state.connected.then(|| endpoint.clone()).flatten();
        let connecting = state.connecting.then_some(endpoint).flatten();
        let live = ServerLiveDetails {
            name: state.server_name.clone(),
            description: state.server_description.clone(),
            dynamic_host: state.server_dynamic_host.clone(),
            version: state.server_version.clone(),
            auxiliary_ports: state.server_auxiliary_ports.clone(),
            users: state.server_users,
            files: state.server_files,
            max_users: state.server_max_users,
            low_id_users: state.server_low_id_users,
            ping_ms: state.server_ping_ms,
            udp_flags: state.server_udp_flags,
            soft_files: state.server_soft_files,
            hard_files: state.server_hard_files,
            offer_files_mode: state.offer_files_mode.clone(),
            offer_files_batch_max: state.offer_files_batch_max,
            offer_files_min_interval_ms: state.offer_files_min_interval_ms,
            offer_files_fallback_reason: state.offer_files_fallback_reason.clone(),
            offer_files_published_entries: state.offer_files_progress.published_entries,
            offer_files_pending_entries: state.offer_files_progress.pending_entries,
            obfuscation_tcp_port: state.server_obfuscation_port_tcp,
            obfuscation_udp_port: state.server_obfuscation_port_udp,
            udp_key: state.server_udp_key,
            udp_key_ip: state.server_udp_key_ip,
        };
        (connected, connecting, live)
    }

    fn p2p_start_is_pending(&self) -> bool {
        self.ed2k_startup
            .lock()
            .as_ref()
            .is_some_and(network_api::PendingEd2kStartup::is_active)
    }

    async fn ed2k_status(&self) -> NetworkStatus {
        let server_state = {
            let Ok(runtime_guard) = self.ed2k_runtime.try_lock() else {
                return ed2k_starting_status();
            };
            let Some(runtime) = runtime_guard.as_ref() else {
                return if self.p2p_start_is_pending() {
                    ed2k_starting_status()
                } else {
                    ed2k_stopped_status()
                };
            };
            if !runtime.server_control.is_enabled() {
                return ed2k_stopped_status();
            }
            Arc::clone(&runtime.server_state)
        };
        let state = server_state.read().await;
        NetworkStatus {
            running: true,
            connected: state.connected,
            peer_count: u32::from(state.connected),
            firewalled: state.connected.then(|| state.assigned_low_id()).flatten(),
            bootstrapping: None,
            bootstrap_progress: None,
            contact_count: None,
            lan_mode: None,
            users: None,
            files: None,
            indexed_sources: None,
            indexed_keywords: None,
            operation_queued: None,
            already_running: None,
        }
    }

    async fn kad_status(&self, requested: bool) -> NetworkStatus {
        if !self
            .state
            .lock()
            .await
            .settings
            .values()
            .network
            .kad_enabled
        {
            return kad_status_from_running(false);
        }
        if !requested
            || (self.ed2k_network.is_some()
                && (self.admitted_ed2k_network().is_none()
                    || self.vpn_guard_status().startup_blocked))
        {
            return kad_status_from_running(false);
        }
        let runtime_snapshot = {
            let Ok(runtime_guard) = self.ed2k_runtime.try_lock() else {
                return kad_starting_status(requested);
            };
            runtime_guard
                .as_ref()
                .map(|runtime| (runtime.dht.clone(), Arc::clone(&runtime.kad_firewall)))
        };
        let Some((dht, kad_firewall)) = runtime_snapshot else {
            return if self.p2p_start_is_pending() {
                kad_starting_status(requested)
            } else {
                kad_status_from_running(self.ed2k_network.is_none() && requested)
            };
        };
        let contact_count = dht.routing_table_size() as u32;
        let connected = dht.is_bootstrapped();
        let firewalled = {
            let state = kad_firewall.lock().await;
            kad_hello::current_kad_udp_verdict(&dht, &self.ed2k_reachability, &state)
                .map(|verdict| !verdict.open)
        };
        // Kad DHT population estimate (oracle `CKademlia::GetKademliaUsers` via
        // `CRoutingZone::EstimateCount`) and the derived file estimate (oracle
        // `CPrefs::SetKademliaFiles`, using its ~108 files-per-user floor since rust
        // does not track the live ed2k-server file average). Only meaningful once the
        // routing tree is populated, so gate on `connected` like the oracle.
        let kad_users = if connected {
            u64::from(dht.estimate_kad_users(firewalled.unwrap_or(false)).await)
        } else {
            0
        };
        let kad_files = kad_users.saturating_mul(KAD_ESTIMATED_FILES_PER_USER);
        // The bootstrap driver always runs while Kad is up, re-driving the
        // self-lookup until connected, so we are "bootstrapping" whenever we have
        // contacts to bootstrap from and are not yet connected.
        let bootstrapping = !connected && contact_count > 0;
        // Local Kad index sizes (oracle m_uTotalIndexSource / m_uTotalIndexKeyword).
        let (indexed_sources, indexed_keywords) = match self.kad_local_store.as_ref() {
            Some(store) => {
                let store = store.lock().await;
                (
                    store.source_entry_count() as u64,
                    store.keyword_entry_count() as u64,
                )
            }
            None => (0, 0),
        };
        NetworkStatus {
            running: true,
            connected,
            peer_count: contact_count,
            firewalled,
            bootstrapping: Some(bootstrapping),
            // Joining a changing network has no measurable completion fraction.
            bootstrap_progress: connected.then_some(1.0),
            contact_count: Some(contact_count),
            lan_mode: Some(false),
            users: connected.then_some(kad_users),
            files: connected.then_some(kad_files),
            indexed_sources: Some(indexed_sources),
            indexed_keywords: Some(indexed_keywords),
            operation_queued: None,
            already_running: None,
        }
    }
}

impl fmt::Debug for EmulebbCore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmulebbCore")
            .field("started_at", &self.started_at)
            .field("version", &self.version)
            .field("ed2k_network_configured", &self.ed2k_network.is_some())
            .field(
                "kad_local_store_configured",
                &self.kad_local_store.is_some(),
            )
            .field(
                "kad_snoop_queue_configured",
                &self.kad_snoop_queue.is_some(),
            )
            .finish_non_exhaustive()
    }
}

/// Initial delay before the first bootstrap attempt, giving any nodes.dat import
/// / configured seeds time to land in the routing table after start.
const KAD_BOOTSTRAP_INITIAL_DELAY_SECS: u64 = 2;
/// Retry cadence while Kad is not yet bootstrapped (oracle `CKademlia::Process`
/// re-drives the bootstrap self-lookup until the node is connected). Gentle by
/// design so a node sitting on a stale `nodes.dat` keeps trying without flooding.
const KAD_BOOTSTRAP_RETRY_SECS: u64 = 30;
/// Max contacts returned in a `KADEMLIA2_BOOTSTRAP_RES` (oracle
/// `Process_KADEMLIA2_BOOTSTRAP_REQ` -> `GetBootstrapContacts(contacts, 20)`).
const KAD_BOOTSTRAP_RESPONSE_CONTACTS: usize = 20;

/// Drive the Kad bootstrap self-lookup until the node reaches the bootstrapped
/// (connected) state, then keep idling so a later table-collapse can re-trigger
/// it. eMule promotes Kad to connected only after the bootstrap self-lookup
/// against live peers succeeds; this loop is the rust analogue of
/// `CKademlia::Process` re-running `m_pRoutingZone->Bootstrap()` while not yet
/// connected. It seeds from configured `nodes_text`, the hardcoded fallback, and
/// (critically) the live routing table, so a node restored from an imported
/// `nodes.dat` alone — with no configured bootstrap nodes — still bootstraps.
async fn run_configured_kad_bootstrap(dht: DhtNode, shutdown: Arc<AtomicBool>) {
    tokio::time::sleep(Duration::from_secs(KAD_BOOTSTRAP_INITIAL_DELAY_SECS)).await;

    while !shutdown.load(Ordering::SeqCst) {
        if !dht.is_running() || dht.is_bootstrapped() {
            // Check again on the retry cadence after resume or loss of routes.
            tokio::time::sleep(Duration::from_secs(KAD_BOOTSTRAP_RETRY_SECS)).await;
            continue;
        }

        match dht.bootstrap().await {
            Ok(()) => tracing::info!(
                "Kad bootstrap completed bootstrapped={} contacts={}",
                dht.is_bootstrapped(),
                dht.routing_table_size()
            ),
            Err(emulebb_kad_dht::DhtError::BootstrapSweepExhausted) => {}
            Err(error) => {
                if !shutdown.load(Ordering::SeqCst) {
                    tracing::warn!("Kad bootstrap attempt failed (will retry): {error}");
                }
            }
        }

        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_secs(KAD_BOOTSTRAP_RETRY_SECS)).await;
    }
}

/// Shared inputs for the Kad shared-file (re)publish loop. Carries the
/// firewall/buddy state so the loop can apply the master
/// `CSharedFileList::Publish` gate (see [`kad_publish_schedule::kad_publish_allowed`]).
struct KadPublishLoopRuntime {
    ceiling: Arc<std::sync::Mutex<u32>>,
    dht: DhtNode,
    reachability: ExternalReachability,
    transfer_runtime: Arc<Ed2kTransferRuntime>,
    metadata_store: MetadataStore,
    diagnostics: kad_publish_diagnostics::SharedKadPublishDiagnostics,
    ed2k_listener: Arc<TcpListener>,
    server_state: Arc<RwLock<Ed2kServerState>>,
    kad_firewall: Arc<Mutex<KadFirewallState>>,
    kad_buddy: Arc<Mutex<KadBuddyState>>,
    network: Ed2kNetworkConfig,
    /// Shared queue of files whose NOTES clock must be reset (comment/rating
    /// edited); drained each tick into the daemon's publish schedule.
    kad_notes_dirty: Arc<std::sync::Mutex<HashSet<String>>>,
    file_publication: shared_file_publication::SharedKadFilePublication,
}

impl KadPublishLoopRuntime {
    fn pause_capacity(
        &self,
        capacity: &mut kad_publish_capacity::Capacity,
        demand: kad_publish_schedule::PublishDemand,
    ) {
        let ceiling = self.ceiling.lock().unwrap();
        capacity.pause(Instant::now(), *ceiling, demand);
        let rate = self.dht.set_publish_rate(KAD_PUBLISH_MAX_OUTBOUND_PPS);
        capacity.coverage.publish_packets_per_second = rate;
        capacity.coverage.effective_max_packets_per_second = rate;
    }
}

/// Re-scan cadence for the shared-file publish loop. The master `Publish()` runs
/// off its 1s heartbeat gated by `KADEMLIAPUBLISHTIME` (2s); the actual
/// (re)publish rate is bounded per-file by the 24h keyword / 5h source intervals,
/// so this only controls how often we re-evaluate which files are due.
/// Files-per-user used to derive the Kad file-population estimate from the user
/// estimate, mirroring the oracle `CPrefs::SetKademliaFiles` floor (108) applied
/// when no live ed2k-server file average is available.
const KAD_ESTIMATED_FILES_PER_USER: u64 = 108;
const KAD_SHARED_FILE_PUBLISH_TICK_SECS: u64 = 2;
/// Cadence of the periodic `kad_publish_snapshot` diag_event (A5), kept well above
/// the fast publish tick so the log time-series is sampled, not flooded.
const KAD_PUBLISH_SNAPSHOT_INTERVAL_SECS: u64 = 30;
const KAD_KEYWORD_LOAD_DEFERRAL_PRUNE_INTERVAL: Duration = Duration::from_secs(60);
/// Upper bound on files inspected in one Kad publish cycle. A large library may
/// need several rounds to drain; this keeps each async loop slice bounded while
/// the rotating cursor prevents first-file starvation.
const KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET: usize = 256;
/// Stock one-per-class start cadence and 3/4/1 slots remain the baseline
/// for small libraries and constrained hosts. Larger lanes still use stock
/// request shapes, per-destination pacing and the same expiry clocks.
const KAD_KEYWORD_PUBLISH_BUDGET: usize = 1;
/// Master caps one STOREKEYWORD request to 150 file IDs for the selected keyword.
const KAD_KEYWORD_PUBLISH_FILE_LIMIT: usize = 150;
const KAD_SOURCE_PUBLISH_BUDGET: usize = 1;
const KAD_NOTES_PUBLISH_BUDGET: usize = 1;
const KAD_KEYWORD_PUBLISH_IN_FLIGHT_CAP: usize = 3;
const KAD_SOURCE_PUBLISH_IN_FLIGHT_CAP: usize = 4;
const KAD_NOTES_PUBLISH_IN_FLIGHT_CAP: usize = 1;
const KAD_SHARED_FILE_PUBLISH_KIND_CAP_TOTAL: usize = KAD_KEYWORD_PUBLISH_IN_FLIGHT_CAP
    + KAD_SOURCE_PUBLISH_IN_FLIGHT_CAP
    + KAD_NOTES_PUBLISH_IN_FLIGHT_CAP;
/// Smallest normal pool reserves one search. Larger pools reserve four.
const KAD_SHARED_FILE_PUBLISH_RESERVED_SEARCH_PERMITS: usize = 1;
const KAD_SHARED_FILE_PUBLISH_DHT_SEARCH_CAP: usize =
    KAD_SHARED_FILE_PUBLISH_KIND_CAP_TOTAL + KAD_SHARED_FILE_PUBLISH_RESERVED_SEARCH_PERMITS;
/// Store traversals need enough lookup packets to converge before the stock
/// 140s store timeout. One packet/sec across several concurrent store lookups
/// self-throttles large-library publishing without changing wire semantics.
const KAD_PUBLISH_MAX_OUTBOUND_PPS: u32 = 2;

fn kad_rpc_class_budgets() -> RpcClassBudgetConfig {
    RpcClassBudgetConfig {
        publish_max_outbound_pps: KAD_PUBLISH_MAX_OUTBOUND_PPS,
        ..RpcClassBudgetConfig::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KadSharedPublishKind {
    Keyword,
    Source,
    Notes,
}

impl KadSharedPublishKind {
    /// Count contacts with a complete batch. Normalized keyword answers can
    /// combine replies from different contacts that each missed a chunk.
    fn acknowledged_contacts(self, stats: PublishAttemptStats) -> u32 {
        match self {
            Self::Keyword => stats.fully_acked_keyword_contacts,
            Self::Source | Self::Notes => stats.acked_contacts,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Keyword => "keyword",
            Self::Source => "source",
            Self::Notes => "notes",
        }
    }
}

use emulebb_ed2k::ed2k_transfer::{Advertisement, AdvertisementKind};

type KadAdvertisementSet = Arc<HashMap<[u8; 16], Advertisement>>;

#[derive(Debug)]
struct KadSharedPublishOutcome {
    // SOURCE keeps its advertisement with the route proof. KEYWORD and
    // NOTES must check each original row at completion as well as dispatch.
    advertisements: KadAdvertisementSet,
    kind: KadSharedPublishKind,
    file_hashes: Vec<String>,
    /// Keyword term and the canonical target used by the completed store request.
    keyword: Option<(String, NodeId)>,
    source: Option<KadSourcePublishCompletion>,
    started_at: Instant,
    result: Result<PublishAttemptStats, KadSharedPublishError>,
}

#[derive(Debug)]
struct KadSourcePublishCompletion {
    attempt: kad_publish_schedule::SourcePublishAttempt,
    guard: emulebb_kad_dht::publish::SourcePublishGuard,
}

#[derive(Debug)]
enum KadSharedPublishError {
    Busy,
    TimedOut,
    DestinationDeferred,
    Failed(DhtError),
}

impl From<DhtError> for KadSharedPublishError {
    fn from(error: DhtError) -> Self {
        match error {
            DhtError::SearchBusy => Self::Busy,
            DhtError::SearchTimeout => Self::TimedOut,
            err if err.is_rate_limited() => Self::DestinationDeferred,
            err => Self::Failed(err),
        }
    }
}

#[derive(Clone, Copy)]
enum KadPublishRollback {
    Busy { started_at: Instant },
    Withdrawn,
    Paced { now: Instant },
}

#[derive(Debug, Default)]
struct KadSharedPublishActiveCounts {
    capacity: kad_publish_capacity::Capacity,
    buddy_indexes: emulebb_kad_dht::publish::BuddySourceIndexes,
    keyword: usize,
    source: usize,
    notes: usize,
}

impl KadSharedPublishActiveCounts {
    fn count(&self, kind: KadSharedPublishKind) -> usize {
        match kind {
            KadSharedPublishKind::Keyword => self.keyword,
            KadSharedPublishKind::Source => self.source,
            KadSharedPublishKind::Notes => self.notes,
        }
    }

    fn can_start(&self, kind: KadSharedPublishKind) -> bool {
        self.count(kind) < self.capacity.slots(kind)
    }

    fn started(&mut self, kind: KadSharedPublishKind) {
        match kind {
            KadSharedPublishKind::Keyword => self.keyword += 1,
            KadSharedPublishKind::Source => self.source += 1,
            KadSharedPublishKind::Notes => self.notes += 1,
        }
    }

    fn finished(&mut self, kind: KadSharedPublishKind) {
        match kind {
            KadSharedPublishKind::Keyword => self.keyword = self.keyword.saturating_sub(1),
            KadSharedPublishKind::Source => self.source = self.source.saturating_sub(1),
            KadSharedPublishKind::Notes => self.notes = self.notes.saturating_sub(1),
        }
    }

    fn write_diagnostics(
        &self,
        diagnostics: &mut KadPublishDiagnostics,
        available_search_permits: usize,
    ) {
        diagnostics.coverage = self.capacity.snapshot();
        diagnostics.active_keyword_publishes = self.keyword;
        diagnostics.active_source_publishes = self.source;
        diagnostics.active_notes_publishes = self.notes;
        diagnostics.available_search_permits = available_search_permits;
    }
}

fn unix_time_millis() -> i64 {
    let nanos = OffsetDateTime::now_utc().unix_timestamp_nanos();
    i64::try_from(nanos.div_euclid(1_000_000)).expect("time's date range fits signed milliseconds")
}

#[cfg(test)]
fn kad_shared_publish_kind_cap(kind: KadSharedPublishKind) -> usize {
    match kind {
        KadSharedPublishKind::Keyword => KAD_KEYWORD_PUBLISH_IN_FLIGHT_CAP,
        KadSharedPublishKind::Source => KAD_SOURCE_PUBLISH_IN_FLIGHT_CAP,
        KadSharedPublishKind::Notes => KAD_NOTES_PUBLISH_IN_FLIGHT_CAP,
    }
}

fn kad_shared_file_publish_in_flight_budget(runtime: &KadPublishLoopRuntime) -> usize {
    kad_shared_file_publish_in_flight_budget_for(runtime.dht.max_concurrent_searches())
}

fn kad_shared_file_publish_in_flight_budget_for(max_concurrent_searches: usize) -> usize {
    max_concurrent_searches
        .saturating_sub(kad_publish_capacity::reserved(max_concurrent_searches))
        .max(1)
}

// WHY: the persisted clocks have no WAN address. Keep the last observed IP
// and scan cursor through rebinds so a changed IP retires old source clocks
// in constant time, including files still waiting for their turn in the scan.
#[derive(Default)]
struct KadPublishScheduleSlot(Mutex<Option<kad_publish_schedule::KadPublishSchedule>>);

impl KadPublishScheduleSlot {
    async fn acquire(
        &self,
        store: &MetadataStore,
    ) -> tokio::sync::MappedMutexGuard<'_, kad_publish_schedule::KadPublishSchedule> {
        tokio::sync::MutexGuard::map(self.0.lock().await, |slot| {
            slot.get_or_insert_with(|| load_kad_publish_schedule(store))
        })
    }
}

fn load_kad_publish_schedule(store: &MetadataStore) -> kad_publish_schedule::KadPublishSchedule {
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    hydrate_kad_outbound_publish_schedule(store, &mut schedule);
    if let Err(error) = restore_kad_keyword_load_deferrals(
        store,
        &mut schedule,
        Instant::now(),
        OffsetDateTime::now_utc().unix_timestamp(),
    ) {
        tracing::warn!("failed to restore Kad keyword load deferrals: {error:#}");
    }
    schedule
}

async fn run_kad_shared_file_publish_loop(
    runtime: KadPublishLoopRuntime,
    schedules: Arc<KadPublishScheduleSlot>,
    shutdown: Arc<AtomicBool>,
) {
    // Only a publisher owns this guard. Aborting the old loop drops its
    // tasks and releases the same schedule to the replacement runtime.
    let mut schedule = schedules.acquire(&runtime.metadata_store).await;
    let mut publish_tasks = JoinSet::new();
    let mut active_counts = KadSharedPublishActiveCounts::default();
    let mut last_publish_snapshot = std::time::Instant::now();
    let mut capacity_log = kad_publish_diagnostics::CapacityLog::default();
    let mut last_load_deferral_prune = Instant::now();
    let mut tick = Instant::now();
    while !shutdown.load(Ordering::SeqCst) {
        if last_load_deferral_prune.elapsed() >= KAD_KEYWORD_LOAD_DEFERRAL_PRUNE_INTERVAL {
            last_load_deferral_prune = Instant::now();
            schedule.prune_keyword_load_deferrals(last_load_deferral_prune);
            if let Err(error) = runtime
                .metadata_store
                .prune_kad_keyword_load_deferrals(OffsetDateTime::now_utc().unix_timestamp())
            {
                tracing::warn!("failed to prune Kad keyword load deferrals: {error:#}");
            }
        }
        if !runtime.dht.is_bootstrapped() {
            runtime.pause_capacity(&mut active_counts.capacity, Default::default());
            let in_flight_budget = kad_shared_file_publish_in_flight_budget(&runtime)
                .min(active_counts.capacity.budget());
            let available_search_permits = runtime.dht.available_search_permits();
            kad_publish_diagnostics::record(&runtime.diagnostics, |diagnostics| {
                diagnostics.phase = "waitingBootstrap".to_string();
                diagnostics.running = true;
                diagnostics.bootstrapped = false;
                diagnostics.gate_allowed = false;
                diagnostics.gate_block_reason = "kadNotBootstrapped".to_string();
                diagnostics.tick_secs = KAD_SHARED_FILE_PUBLISH_TICK_SECS;
                diagnostics.file_budget = KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET;
                diagnostics.in_flight_count = publish_tasks.len();
                diagnostics.in_flight_budget = in_flight_budget;
                active_counts.write_diagnostics(diagnostics, available_search_permits);
                diagnostics.keyword_budget = active_counts.capacity.keyword_starts;
                diagnostics.source_budget = active_counts.capacity.source_starts;
                diagnostics.notes_budget = KAD_NOTES_PUBLISH_BUDGET;
            });
            tokio::time::sleep(Duration::from_secs(KAD_SHARED_FILE_PUBLISH_RETRY_SECS)).await;
            tick = Instant::now();
            continue;
        }

        // G1: republish edited notes promptly. A comment/rating PATCH enqueues
        // the file hash here; reset its in-memory NOTES clock so `notes_due`
        // becomes true this tick (analog of `SetLastPublishTimeKadNotes(0)`,
        // KnownFile.cpp:1340,1360). The persisted notes row is cleared at edit
        // time, so a restart cannot restore the stale clock either.
        drain_kad_notes_dirty(&runtime.kad_notes_dirty, &mut schedule);

        if let Err(error) = publish_kad_due_shared_files(
            &runtime,
            &mut schedule,
            &mut publish_tasks,
            &mut active_counts,
        )
        .await
        {
            tracing::debug!("Kad shared-file publish cycle failed: {error:#}");
        }

        // A5: periodic diag_event snapshot of the publish-loop gate state so the
        // in-flight/permit/due-vs-skipped picture is analysable from the log
        // time-series, not only the live /api/v1/status kadPublish snapshot.
        if last_publish_snapshot.elapsed()
            >= Duration::from_secs(KAD_PUBLISH_SNAPSHOT_INTERVAL_SECS)
        {
            let snapshot = kad_publish_diagnostics::snapshot(&runtime.diagnostics);
            capacity_log.observe(&snapshot.coverage);
            diag_kad_event::kad_publish_snapshot(&snapshot);
            last_publish_snapshot = std::time::Instant::now();
        }

        tick = kad_publish_capacity::next_tick(tick, Instant::now());
        while !shutdown.load(Ordering::SeqCst) {
            let now = Instant::now();
            if now >= tick {
                break;
            }
            tokio::time::sleep_until(tick.min(now + Duration::from_secs(1)).into()).await;
        }
    }
    kad_publish_diagnostics::record(&runtime.diagnostics, |diagnostics| {
        diagnostics.phase = "stopped".to_string();
        diagnostics.running = false;
    });
}

/// Drain the pending NOTES-reset queue into the publish schedule, resetting
/// each file's notes clock so an edited comment/rating republishes this tick
/// (oracle `SetLastPublishTimeKadNotes(0)`).
fn drain_kad_notes_dirty(
    kad_notes_dirty: &Arc<std::sync::Mutex<HashSet<String>>>,
    schedule: &mut kad_publish_schedule::KadPublishSchedule,
) {
    let dirty: Vec<String> = match kad_notes_dirty.lock() {
        Ok(mut guard) => guard.drain().collect(),
        Err(poisoned) => poisoned.into_inner().drain().collect(),
    };
    for file_hash in dirty {
        schedule.reset_notes(&file_hash, None);
    }
}

fn hydrate_kad_outbound_publish_schedule(
    metadata_store: &MetadataStore,
    schedule: &mut kad_publish_schedule::KadPublishSchedule,
) {
    let wall_now_s = OffsetDateTime::now_utc().unix_timestamp();
    let instant_now = Instant::now();
    let persisted = match metadata_store.load_kad_outbound_publish_schedule() {
        Ok(persisted) => persisted,
        Err(error) => {
            tracing::warn!("failed to load Kad outbound publish schedule: {error:#}");
            return;
        }
    };
    for publish in persisted.publishes {
        schedule.hydrate_published(publish, wall_now_s, instant_now);
    }
}

fn restore_kad_keyword_load_deferrals(
    store: &MetadataStore,
    schedule: &mut kad_publish_schedule::KadPublishSchedule,
    now: Instant,
    wall_now_s: i64,
) -> Result<()> {
    for deferral in store.load_kad_keyword_load_deferrals(wall_now_s)? {
        schedule.hydrate_keyword_load_deferral(deferral, now, wall_now_s);
    }
    Ok(())
}

fn apply_kad_keyword_load_feedback(
    store: &MetadataStore,
    schedule: &mut kad_publish_schedule::KadPublishSchedule,
    target: NodeId,
    stats: PublishAttemptStats,
    now: Instant,
    wall_now_s: i64,
) -> Result<bool> {
    // Load samples count individual valid STORE replies. The contact total
    // rounds down partial multi-packet keyword stores.
    if stats.load_responses == 0 {
        return Ok(false);
    }
    let Some(deferral) = schedule.defer_keyword_by_load(target, stats.node_load(), now, wall_now_s)
    else {
        return Ok(false);
    };
    // WHY: A storage failure must not allow this process to republish a hot target.
    store.record_kad_keyword_load_deferral(deferral, wall_now_s)?;
    Ok(true)
}

fn persist_kad_outbound_publish(
    metadata_store: &MetadataStore,
    file_hash: &str,
    key: &MetadataKadOutboundPublishKey,
    published_at_ms: i64,
    source_route: Option<MetadataKadSourceRoute>,
) {
    if let Err(error) = metadata_store.upsert_kad_outbound_publish(
        &MetadataKadOutboundPublish {
            file_hash: file_hash.to_string(),
            key: key.clone(),
            published_at_s: published_at_ms / 1000,
            source_route,
        },
        OffsetDateTime::now_utc().unix_timestamp(),
    ) {
        tracing::warn!(
            file_hash,
            publish_kind = key.kind(),
            "failed to persist Kad outbound publish schedule: {error:#}"
        );
    }
}

fn mark_kad_keyword_publish_started(
    metadata_store: &MetadataStore,
    schedule: &mut kad_publish_schedule::KadPublishSchedule,
    file_hashes: &[String],
    keyword: &str,
    started_at: Instant,
    published_at_ms: i64,
) {
    let term = MetadataKadOutboundKeyword::new(keyword).expect("derived Kad keyword is nonempty");
    schedule.pace_keyword(keyword_target(keyword), started_at);
    for file_hash in file_hashes {
        schedule.mark_keyword_published(file_hash, keyword, started_at);
    }
    if let Err(error) = metadata_store.upsert_kad_keyword_batch(
        file_hashes,
        &term,
        published_at_ms / 1000,
        OffsetDateTime::now_utc().unix_timestamp(),
    ) {
        tracing::warn!(
            files = file_hashes.len(),
            "failed to persist Kad keyword batch: {error:#}"
        );
    }
}

/// MFC advances Kad publish timers when the store search starts, not when ACKs
/// arrive. Marking at admission avoids timeout-heavy targets being retried every
/// publish tick and starving the rotating scan.
fn mark_kad_source_publish_started(
    metadata_store: &MetadataStore,
    schedule: &mut kad_publish_schedule::KadPublishSchedule,
    file_hash: &str,
    started_at: Instant,
    published_at_ms: i64,
    buddy_endpoint: Option<SocketAddrV4>,
) -> kad_publish_schedule::SourcePublishAttempt {
    let attempt = schedule.mark_source_published(file_hash, started_at, buddy_endpoint);
    persist_kad_outbound_publish(
        metadata_store,
        file_hash,
        &MetadataKadOutboundPublishKey::Source,
        published_at_ms,
        schedule.source_snapshot(),
    );
    attempt
}

fn mark_kad_notes_publish_started(
    metadata_store: &MetadataStore,
    schedule: &mut kad_publish_schedule::KadPublishSchedule,
    file_hash: &str,
    started_at: Instant,
    published_at_ms: i64,
) {
    schedule.mark_notes_published(file_hash, started_at);
    persist_kad_outbound_publish(
        metadata_store,
        file_hash,
        &MetadataKadOutboundPublishKey::Notes,
        published_at_ms,
        None,
    );
}

/// A search that ran keeps its admission clock even if it times out.
/// Rewind only the rows the task still owns when a permit was unavailable,
/// the advertisement was withdrawn or no STORE could leave the host.
fn rewind_kad_publish_admission(
    metadata_store: &MetadataStore,
    schedule: &mut kad_publish_schedule::KadPublishSchedule,
    kind: KadSharedPublishKind,
    file_hashes: &[String],
    keyword: Option<&str>,
    reason: KadPublishRollback,
) {
    let key = match kind {
        KadSharedPublishKind::Keyword => {
            let term = keyword
                .and_then(MetadataKadOutboundKeyword::new)
                .expect("keyword publication carries its nonempty term");
            let target = keyword_target(term.as_str());
            match reason {
                KadPublishRollback::Busy { started_at } => {
                    schedule.cancel_keyword_pacing(target, started_at);
                }
                KadPublishRollback::Paced { now } => schedule.pace_keyword(target, now),
                KadPublishRollback::Withdrawn => {}
            }
            for hash in file_hashes {
                schedule.reset_keyword(hash, term.as_str());
            }
            if let Err(error) = metadata_store.delete_kad_keyword_batch(file_hashes, &term) {
                tracing::warn!(
                    files = file_hashes.len(),
                    "failed to clear Kad keyword batch: {error:#}"
                );
            }
            return;
        }
        KadSharedPublishKind::Source => MetadataKadOutboundPublishKey::Source,
        KadSharedPublishKind::Notes => MetadataKadOutboundPublishKey::Notes,
    };
    let retry_at = match reason {
        KadPublishRollback::Paced { now } => Some(now + emulebb_kad_dht::DESTINATION_WINDOW),
        KadPublishRollback::Busy { .. } | KadPublishRollback::Withdrawn => None,
    };
    for file_hash in file_hashes {
        if kind == KadSharedPublishKind::Source {
            schedule.reset_source(file_hash, retry_at);
        } else {
            schedule.reset_notes(file_hash, retry_at);
        }
        if let Err(error) = metadata_store.delete_kad_outbound_publish(file_hash, &key) {
            tracing::warn!(
                file_hash = %file_hash,
                publish_kind = kind.label(),
                "failed to clear Kad publish row after rollback: {error:#}"
            );
        }
    }
}

/// Only a current HighID or the independent Kad connect-backs can establish
/// TCP for a source advertisement. A negative verdict cannot veto the other
/// network's positive proof (stock CemuleApp::IsFirewalled).
fn source_tcp_open(server: Option<bool>, kad: Option<bool>) -> bool {
    server == Some(false) || kad == Some(false)
}

/// Evidence that makes this particular source record usable. Every form
/// carries SOURCEPORT, including both types of LowID callback.
#[derive(Clone)]
enum SourceRouteProof {
    Open { verified_udp_port: Option<u16> },
    DirectUdp(kad_hello::CurrentKadUdpVerdict),
    Buddy(CancellationToken),
}

/// A lookup or an outbound budget wait may outlive the address, TCP grant
/// or callback path. Check all three before dispatch and when settling an ACK.
/// A busy lock defers the attempt without blocking the UDP sender.
fn source_publish_guard(
    runtime: &KadPublishLoopRuntime,
    endpoint: emulebb_ed2k::reachability::CallbackEndpoint,
    proof: SourceRouteProof,
) -> emulebb_kad_dht::publish::SourcePublishGuard {
    let dht = runtime.dht.clone();
    let server = Arc::clone(&runtime.server_state);
    let firewall = Arc::clone(&runtime.kad_firewall);
    let reachability = runtime.reachability.clone();
    emulebb_kad_dht::publish::SourcePublishGuard::new(move || {
        if !endpoint.is_current() {
            return false;
        }
        let Ok(state) = firewall.try_lock() else {
            return false;
        };
        let current = kad_hello::current_kad_udp_verdict(&dht, &reachability, &state);
        match &proof {
            SourceRouteProof::Open { verified_udp_port } => {
                let server = server.try_read().ok().and_then(|s| s.tcp_firewalled());
                source_tcp_open(server, state.tcp_firewalled())
                    && current.and_then(|v| v.verified_port) == *verified_udp_port
            }
            SourceRouteProof::DirectUdp(admitted) => admitted.open && current == Some(*admitted),
            SourceRouteProof::Buddy(lease) => {
                !lease.is_cancelled() && !current.is_some_and(|v| v.open)
            }
        }
    })
}

/// Build the master `CSharedFileList::Publish` firewall/buddy gate input from the
/// current firewall + buddy state.
async fn kad_publish_gate_input(
    runtime: &KadPublishLoopRuntime,
) -> (
    kad_publish_schedule::KadPublishGateInput,
    Option<kad_hello::CurrentKadUdpVerdict>,
) {
    let kad_connected = runtime.dht.is_bootstrapped();
    let server = runtime.server_state.read().await.tcp_firewalled();
    let (tcp_firewalled, verified_open) = {
        let firewall = runtime.kad_firewall.lock().await;
        let open =
            kad_hello::current_kad_udp_verdict(&runtime.dht, &runtime.reachability, &firewall)
                .filter(|verdict| verdict.open);
        (!source_tcp_open(server, firewall.tcp_firewalled()), open)
    };
    let buddy_connected = runtime.kad_buddy.lock().await.has_outgoing_buddy();
    (
        kad_publish_schedule::KadPublishGateInput {
            kad_connected,
            tcp_firewalled,
            buddy_connected,
            udp_open: verified_open.is_some(),
        },
        verified_open,
    )
}

/// One publish cycle: republish only the shared files whose per-file, per-kind
/// master interval is due (keyword 24h / source 5h), and only while the master
/// `CSharedFileList::Publish` firewall/buddy gate permits publishing.
#[expect(
    clippy::cognitive_complexity,
    reason = "linear protocol orchestration flow"
)]
async fn publish_kad_due_shared_files(
    runtime: &KadPublishLoopRuntime,
    schedule: &mut kad_publish_schedule::KadPublishSchedule,
    publish_tasks: &mut JoinSet<KadSharedPublishOutcome>,
    active_counts: &mut KadSharedPublishActiveCounts,
) -> Result<usize> {
    let in_flight_budget =
        kad_shared_file_publish_in_flight_budget(runtime).min(active_counts.capacity.budget());
    let available_search_permits = runtime.dht.available_search_permits();
    // Gated ticks still forget withdrawals. A matching snapshot is O(1).
    let item_count = {
        let catalog = runtime.transfer_runtime.shared_catalog();
        let guard = catalog.read().await;
        schedule.reconcile_catalog(&guard, &runtime.file_publication)
    };
    kad_publish_diagnostics::record(&runtime.diagnostics, |diagnostics| {
        diagnostics.phase = "scanning".to_string();
        diagnostics.running = true;
        diagnostics.bootstrapped = true;
        diagnostics.tick_secs = KAD_SHARED_FILE_PUBLISH_TICK_SECS;
        diagnostics.file_budget = KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET;
        diagnostics.in_flight_count = publish_tasks.len();
        diagnostics.in_flight_budget = in_flight_budget;
        active_counts.write_diagnostics(diagnostics, available_search_permits);
        diagnostics.keyword_budget = active_counts.capacity.keyword_starts;
        diagnostics.source_budget = active_counts.capacity.source_starts;
        diagnostics.notes_budget = KAD_NOTES_PUBLISH_BUDGET;
        diagnostics.item_count = item_count;
    });
    if item_count == 0 {
        runtime.pause_capacity(
            &mut active_counts.capacity,
            kad_publish_schedule::PublishDemand {
                complete: true,
                ..Default::default()
            },
        );
        kad_publish_diagnostics::record(&runtime.diagnostics, |diagnostics| {
            diagnostics.phase = "idle".to_string();
            diagnostics.running = true;
            diagnostics.bootstrapped = true;
            diagnostics.gate_allowed = true;
            diagnostics.gate_block_reason.clear();
            diagnostics.item_count = 0;
            diagnostics.inspected_count = 0;
            diagnostics.attempted_files = 0;
            diagnostics.file_budget = KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET;
            diagnostics.in_flight_count = publish_tasks.len();
            diagnostics.in_flight_budget = in_flight_budget;
            active_counts.write_diagnostics(diagnostics, available_search_permits);
            diagnostics.keyword_budget = active_counts.capacity.keyword_starts;
            diagnostics.source_budget = active_counts.capacity.source_starts;
            diagnostics.notes_budget = KAD_NOTES_PUBLISH_BUDGET;
            diagnostics.budget_exhausted = false;
            diagnostics.keyword_due_count = 0;
            diagnostics.source_due_count = 0;
            diagnostics.notes_due_count = 0;
            diagnostics.keyword_attempted = 0;
            diagnostics.source_attempted = 0;
            diagnostics.notes_attempted = 0;
            diagnostics.keyword_skipped_by_budget = 0;
            diagnostics.source_skipped_by_budget = 0;
            diagnostics.notes_skipped_by_budget = 0;
            diagnostics.keyword_published = 0;
            diagnostics.source_published = 0;
            diagnostics.notes_published = 0;
            diagnostics.keyword_acked_contacts = 0;
            diagnostics.source_acked_contacts = 0;
            diagnostics.notes_acked_contacts = 0;
        });
        return Ok(0);
    }

    // Master CSharedFileList::Publish gate (SharedFileList.cpp:3066-3076): do not
    // emit PUBLISH_*_REQ while firewalled-and-unreachable (no buddy, UDP closed).
    let (gate, verified_open) = kad_publish_gate_input(runtime).await;
    if !kad_publish_schedule::kad_publish_allowed(gate) {
        runtime.pause_capacity(&mut active_counts.capacity, schedule.demand(Instant::now()));
        let gate_block_reason = if !gate.kad_connected {
            "kadNotConnected"
        } else if gate.tcp_firewalled && !gate.buddy_connected && !gate.udp_open {
            "firewalledWithoutBuddyOrUdp"
        } else {
            "blocked"
        };
        kad_publish_diagnostics::record(&runtime.diagnostics, |diagnostics| {
            diagnostics.phase = "blocked".to_string();
            diagnostics.running = true;
            diagnostics.bootstrapped = true;
            diagnostics.gate_allowed = false;
            diagnostics.gate_block_reason = gate_block_reason.to_string();
            diagnostics.item_count = item_count;
            diagnostics.inspected_count = 0;
            diagnostics.attempted_files = 0;
            diagnostics.file_budget = KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET;
            diagnostics.in_flight_count = publish_tasks.len();
            diagnostics.in_flight_budget = in_flight_budget;
            active_counts.write_diagnostics(diagnostics, available_search_permits);
            diagnostics.keyword_budget = active_counts.capacity.keyword_starts;
            diagnostics.source_budget = active_counts.capacity.source_starts;
            diagnostics.notes_budget = KAD_NOTES_PUBLISH_BUDGET;
            diagnostics.budget_exhausted = false;
            diagnostics.keyword_attempted = 0;
            diagnostics.source_attempted = 0;
            diagnostics.notes_attempted = 0;
            diagnostics.keyword_skipped_by_budget = 0;
            diagnostics.source_skipped_by_budget = 0;
            diagnostics.notes_skipped_by_budget = 0;
        });
        tracing::debug!(
            "Kad shared-file publish skipped: firewalled without buddy and UDP not verified-open"
        );
        return Ok(0);
    }

    let network = &runtime.network;
    let internal_udp_port = runtime.dht.bind_addr()?.port();
    let internal_tcp_port = runtime.ed2k_listener.local_addr()?.port();
    let source_endpoint = runtime.reachability.callback_endpoint(internal_tcp_port);
    let source_publish_identity = source_publish_client_hash(network.user_hash);
    let source_publish_settings = SourcePublishSettings {
        tcp_port: source_endpoint.tcp_port(),
        obfuscation_enabled: network.ed2k.obfuscation_enabled,
    };
    // Select the oracle STOREFILE publish branch from the live firewall/buddy
    // state (Search.cpp:700-745): open → direct UDP callback → buddy relay.
    // `None` = firewalled with neither relay path usable right now (e.g. the
    // buddy dropped after the gate check); source publishes skip this cycle,
    // mirroring the oracle's PrepareToStop for that state.
    let source_route = if !gate.tcp_firewalled {
        Some((
            SourcePublishReachability::Open,
            SourceRouteProof::Open {
                verified_udp_port: verified_open.and_then(|v| v.verified_port),
            },
        ))
    } else if let Some(udp) = verified_open {
        Some((
            SourcePublishReachability::DirectUdpCallback,
            SourceRouteProof::DirectUdp(udp),
        ))
    } else {
        let buddy = runtime.kad_buddy.lock().await;
        buddy
            .outgoing_buddy_udp_endpoint()
            .zip(buddy.outgoing_publication_lease())
            .map(|((buddy_ip, buddy_kad_port), lease)| {
                (
                    SourcePublishReachability::BuddyRelay {
                        buddy_ip,
                        buddy_kad_port,
                    },
                    SourceRouteProof::Buddy(lease),
                )
            })
    };
    let source_publish_reachability = source_route.as_ref().map(|(route, _)| *route);
    if let Some(route) = source_publish_reachability {
        schedule.observe_source_advertisement(
            route,
            source_endpoint.public_ip(),
            source_publish_settings.tcp_port,
            internal_udp_port,
            verified_open.and_then(|verdict| verdict.verified_port),
        );
    } else {
        schedule.observe_source_ip(source_endpoint.public_ip());
    }
    let source_publish_buddy_endpoint = match source_publish_reachability {
        Some(SourcePublishReachability::BuddyRelay {
            buddy_ip,
            buddy_kad_port,
        }) => Some(SocketAddrV4::new(buddy_ip, buddy_kad_port)),
        _ => None,
    };
    let own_kad_id = runtime.dht.own_id();
    let mut keyword_totals = PublishAttemptStats::default();
    let mut source_totals = PublishAttemptStats::default();
    let mut notes_totals = PublishAttemptStats::default();
    let mut keyword_published = 0usize;
    let mut source_published = 0usize;
    let mut notes_published = 0usize;
    drain_completed_kad_publish_tasks(
        runtime,
        schedule,
        publish_tasks,
        &mut keyword_totals,
        &mut source_totals,
        &mut notes_totals,
        &mut keyword_published,
        &mut source_published,
        &mut notes_published,
        active_counts,
    )
    .await;
    let pool = runtime.dht.max_concurrent_searches();
    let now = Instant::now();
    let demand = schedule.demand(now);
    let upload = runtime
        .transfer_runtime
        .upload_queue_capacity_snapshot()
        .await;
    let mut pressure = kad_publish_capacity::Network {
        operator_pps: KAD_PUBLISH_MAX_OUTBOUND_PPS,
        contacts: runtime.dht.routing_table_size(),
        pool,
        fanout: network.kad_publish_contact_fanout,
        upload_limit: upload.upload_limit_bytes_per_sec,
        upload_rate: upload.upload_rate_bytes_per_sec,
        traffic: kad_publish_capacity::Traffic::from(&runtime.dht.rpc_observability()),
    };
    {
        // Serialize a live reduction with this send-budget update. No lock
        // spans a catalog read, an upload observation, or an await.
        let ceiling = runtime.ceiling.lock().unwrap();
        pressure.operator_pps = *ceiling;
        let requested =
            active_counts
                .capacity
                .adjust(now, demand, pressure, !publish_tasks.is_empty());
        active_counts.capacity.coverage.publish_packets_per_second =
            runtime.dht.set_publish_rate(requested);
    }
    let in_flight_budget =
        kad_shared_file_publish_in_flight_budget_for(pool).min(active_counts.capacity.budget());
    let mut available_publish_starts = runtime
        .dht
        .available_search_permits()
        .saturating_sub(kad_publish_capacity::reserved(pool));
    if available_publish_starts == 0 && publish_tasks.is_empty() {
        kad_publish_diagnostics::record(&runtime.diagnostics, |diagnostics| {
            diagnostics.phase = "dhtSearchBusy".to_string();
            diagnostics.running = true;
            diagnostics.bootstrapped = true;
            diagnostics.gate_allowed = false;
            diagnostics.gate_block_reason = "dhtSearchBusy".to_string();
            diagnostics.item_count = item_count;
            diagnostics.inspected_count = 0;
            diagnostics.attempted_files = 0;
            diagnostics.file_budget = KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET;
            diagnostics.in_flight_count = publish_tasks.len();
            diagnostics.in_flight_budget = in_flight_budget;
            active_counts.write_diagnostics(diagnostics, available_publish_starts);
            diagnostics.keyword_budget = active_counts.capacity.keyword_starts;
            diagnostics.source_budget = active_counts.capacity.source_starts;
            diagnostics.notes_budget = KAD_NOTES_PUBLISH_BUDGET;
            diagnostics.budget_exhausted = true;
            diagnostics.keyword_attempted = 0;
            diagnostics.source_attempted = 0;
            diagnostics.notes_attempted = 0;
            diagnostics.keyword_skipped_by_budget = 0;
            diagnostics.source_skipped_by_budget = 0;
            diagnostics.notes_skipped_by_budget = 0;
            diagnostics.tick_secs = KAD_SHARED_FILE_PUBLISH_TICK_SECS;
        });
        return Ok(item_count);
    }
    if publish_tasks.len() >= in_flight_budget {
        kad_publish_diagnostics::record(&runtime.diagnostics, |diagnostics| {
            diagnostics.phase = "publishing".to_string();
            diagnostics.running = true;
            diagnostics.bootstrapped = true;
            diagnostics.gate_allowed = true;
            diagnostics.gate_block_reason.clear();
            diagnostics.item_count = item_count;
            diagnostics.inspected_count = 0;
            diagnostics.attempted_files = 0;
            diagnostics.file_budget = KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET;
            diagnostics.in_flight_count = publish_tasks.len();
            diagnostics.in_flight_budget = in_flight_budget;
            active_counts.write_diagnostics(diagnostics, available_publish_starts);
            diagnostics.keyword_budget = active_counts.capacity.keyword_starts;
            diagnostics.source_budget = active_counts.capacity.source_starts;
            diagnostics.notes_budget = KAD_NOTES_PUBLISH_BUDGET;
            diagnostics.budget_exhausted = true;
            diagnostics.keyword_published = keyword_published;
            diagnostics.source_published = source_published;
            diagnostics.notes_published = notes_published;
            diagnostics.keyword_due_count = 0;
            diagnostics.source_due_count = 0;
            diagnostics.notes_due_count = 0;
            diagnostics.keyword_attempted = 0;
            diagnostics.source_attempted = 0;
            diagnostics.notes_attempted = 0;
            diagnostics.keyword_skipped_by_budget = 0;
            diagnostics.source_skipped_by_budget = 0;
            diagnostics.notes_skipped_by_budget = 0;
            diagnostics.keyword_acked_contacts = keyword_totals.fully_acked_keyword_contacts;
            diagnostics.source_acked_contacts = source_totals.acked_contacts;
            diagnostics.notes_acked_contacts = notes_totals.acked_contacts;
            diagnostics.tick_secs = KAD_SHARED_FILE_PUBLISH_TICK_SECS;
        });
        return Ok(item_count);
    }
    // Ranking is only needed once the gate, search capacity and in-flight
    // limits all admit publication.
    let now_unix_ms = unix_time_millis();
    let KadPublishCandidateSets {
        source_scan,
        source_item_count,
        source_cursor_start,
        best_notes_hash,
    } = kad_publishable_shared_files_at(
        &runtime.transfer_runtime,
        schedule,
        &runtime.file_publication,
        source_publish_buddy_endpoint,
        now_unix_ms,
    )
    .await?;
    let mut keyword_due_count = 0usize;
    let mut source_due_count = 0usize;
    let mut notes_due_count = 0usize;
    let mut keyword_attempted = 0usize;
    let mut source_attempted = 0usize;
    let mut skipped_partial = None;
    let mut notes_attempted = 0usize;
    let mut keyword_skipped_by_budget = 0usize;
    let mut source_skipped_by_budget = 0usize;
    let mut notes_skipped_by_budget = 0usize;
    // Our Kad node id is the notes publisher identity (master STORENOTES writes
    // GetKadID() into the second 128-bit field of KADEMLIA2_PUBLISH_NOTES_REQ).
    let notes_publisher_id = runtime.dht.own_id();
    // `item_count` is the full ranked SOURCE population; `shared_files` is only the
    // cursor scan window drawn from it (ranked order, starting at `start`), so the
    // loop walks the window directly while the cursor advances over the full count.
    // The single best-ranked notes-due file (oracle notes budget 1,
    // SharedFileList.cpp:3412-3435) was picked over the FULL source set during the
    // candidate build so it stays global despite the windowed scan.
    let item_count = source_item_count;
    let start = source_cursor_start;
    let mut inspected = 0usize;
    let mut attempted_files = 0usize;

    for (offset, source_candidate) in source_scan.iter().enumerate() {
        let entry = &source_candidate.entry;
        let now = Instant::now();
        // Part files never trigger keyword publication.
        let due_keyword = source_candidate
            .keyword_terms
            .as_deref()
            .unwrap_or_default()
            .iter()
            .find(|keyword| {
                !keyword.is_empty() && schedule.keyword_due(&entry.file_hash, keyword, now)
            })
            .cloned();
        let keyword_due = due_keyword.is_some();
        let source_due = source_candidate.source_selected
            && source_publish_reachability.is_some()
            && schedule.source_due(&entry.file_hash, now, source_publish_buddy_endpoint);
        let notes_due =
            kad_publish_schedule::file_has_publishable_note(&entry.comment, entry.rating)
                && schedule.notes_due(&entry.file_hash, now);
        // Only the single best-ranked notes-due file publishes this tick (oracle
        // notes budget 1, ranked on the notes clock); `notes_due` still counts
        // every due file for diagnostics parity.
        let notes_selected =
            notes_due && best_notes_hash.as_deref() == Some(entry.file_hash.as_str());
        keyword_due_count += usize::from(keyword_due);
        source_due_count += usize::from(source_due);
        notes_due_count += usize::from(notes_due);
        inspected = offset + 1;
        if !keyword_due && !source_due && !notes_selected {
            continue;
        }
        let Some(file_hash) = source_candidate.parsed_hash() else {
            continue;
        };
        let mut attempted_this_file = false;

        // MFC can start keyword and source store searches independently in one
        // Publish() tick. Rust has an additional global DHT start budget, so let
        // source publish claim the first available start to avoid keyword work
        // starving source visibility after a large-library restart.
        if source_due {
            if source_attempted >= active_counts.capacity.source_starts
                || (!source_candidate.completed
                    && (skipped_partial.is_some() || !schedule.partial_probe_due(file_hash.0, now)))
                || available_publish_starts == 0
                || publish_tasks.len() >= in_flight_budget
                || !active_counts.can_start(KadSharedPublishKind::Source)
            {
                source_skipped_by_budget += 1;
            } else if !source_candidate.completed
                && !runtime
                    .transfer_runtime
                    .partial_source_storage_available(&entry.file_hash)
                    .await?
            {
                // One physical check per available SOURCE start. A detached
                // part file must not consume its five-hour publish deadline
                // or force a probe of every other part file on this tick.
                schedule.defer_unavailable_partial(file_hash.0, now);
                skipped_partial = Some(inspected);
            } else {
                let Some(advertisement) = runtime
                    .transfer_runtime
                    .shared_catalog()
                    .read()
                    .await
                    .watch_advertisement(file_hash, AdvertisementKind::Source)
                else {
                    continue;
                };
                // Validate the exact row after any partial-file I/O. A subsequent
                // withdrawal invalidates this specific lookup even after re-share.
                if !source_candidate
                    .admit(&runtime.transfer_runtime, file_hash)
                    .await?
                {
                    continue;
                }
                source_attempted += 1;
                attempted_this_file = true;
                let (source_reachability, proof) = source_route
                    .clone()
                    .expect("source_due implies a usable publish reachability");
                let file_size = entry.file_size;
                let dht = runtime.dht.clone();
                let file_hash_text = entry.file_hash.clone();
                let fanout = network.kad_publish_contact_fanout;
                // Candidate selection can await I/O across a reporting boundary.
                let started_at = Instant::now();
                active_counts.capacity.admitted(
                    KadSharedPublishKind::Source,
                    file_hash,
                    started_at,
                    schedule.has_source_clock(&file_hash_text),
                );
                let attempt = mark_kad_source_publish_started(
                    &runtime.metadata_store,
                    schedule,
                    &file_hash_text,
                    started_at,
                    unix_time_millis(),
                    source_publish_buddy_endpoint,
                );
                runtime.file_publication.source_started(&file_hash_text);
                available_publish_starts = available_publish_starts.saturating_sub(1);
                active_counts.started(KadSharedPublishKind::Source);
                let buddy_lease = match &proof {
                    SourceRouteProof::Buddy(lease) => Some(lease.clone()),
                    _ => None,
                };
                let route = source_publish_guard(runtime, source_endpoint.clone(), proof);
                let guard = emulebb_kad_dht::publish::SourcePublishGuard::new(move || {
                    advertisement.is_current() && route.is_current()
                });
                let guard = match source_publish_buddy_endpoint {
                    Some(relay) => guard.with_buddy_indexes(&active_counts.buddy_indexes, relay),
                    None => guard,
                };
                let explicit_udp_port =
                    kad_hello::explicit_source_udp_port(verified_open, internal_udp_port);
                publish_tasks.spawn(async move {
                    let source_tags = build_source_publish_tags(
                        explicit_udp_port,
                        source_publish_settings,
                        file_size,
                        source_reachability,
                        own_kad_id,
                    );
                    let publish = dht.publish_source_while_route_is_current(
                        file_hash,
                        source_publish_identity,
                        source_tags,
                        RpcWorkClass::Publish,
                        fanout,
                        Some(guard.clone()),
                    );
                    let result = if !guard.is_current() {
                        // No store was sent. Retry against a usable route on a later tick.
                        Err(DhtError::SearchBusy)
                    } else if let Some(lease) = buddy_lease.as_ref() {
                        tokio::select! {
                            biased;
                            () = lease.cancelled() => Err(DhtError::SearchBusy),
                            result = publish => result,
                        }
                    } else {
                        publish.await
                    };
                    KadSharedPublishOutcome {
                        advertisements: Default::default(),
                        kind: KadSharedPublishKind::Source,
                        file_hashes: vec![file_hash_text],
                        keyword: None,
                        source: Some(KadSourcePublishCompletion { attempt, guard }),
                        started_at,
                        result: result.map_err(KadSharedPublishError::from),
                    }
                });
            }
        }

        if let Some(keyword) = due_keyword.as_deref() {
            if keyword_attempted >= active_counts.capacity.keyword_starts
                || available_publish_starts == 0
                || publish_tasks.len() >= in_flight_budget
                || !active_counts.can_start(KadSharedPublishKind::Keyword)
            {
                keyword_skipped_by_budget += 1;
            } else {
                let keyword_hash = keyword_target(keyword);
                let keyword = keyword.to_string();
                // The keyword batch is drawn from the completed-only keyword set,
                // starting at the triggering file's position within it and
                // wrapping (matching the >150-file cap rotation).
                let keyword_entries = kad_keyword_publish_entries_for_shared_catalog_keyword(
                    &runtime.transfer_runtime,
                    schedule,
                    now_unix_ms,
                    &entry.file_hash,
                    &keyword,
                    KAD_KEYWORD_PUBLISH_FILE_LIMIT,
                )
                .await?;
                if keyword_entries.is_empty() {
                    keyword_skipped_by_budget += 1;
                } else {
                    keyword_attempted += 1;
                    attempted_this_file = true;
                    let started_at = Instant::now();
                    let count = keyword_entries.len();
                    let mut keyword_file_hashes = Vec::with_capacity(count);
                    let mut packet = Vec::with_capacity(count);
                    let mut pending = HashMap::with_capacity(count);
                    for (hash, entry, ticket) in keyword_entries {
                        active_counts.capacity.admitted(
                            KadSharedPublishKind::Keyword,
                            entry.file_hash,
                            started_at,
                            schedule.has_keyword_clock(&hash, &keyword),
                        );
                        pending.insert(entry.file_hash.0, ticket);
                        packet.push(entry);
                        keyword_file_hashes.push(hash);
                    }
                    let advertisements = Arc::new(pending);
                    let guard = {
                        let pending = Arc::clone(&advertisements);
                        emulebb_kad_dht::publish::KeywordPublishGuard::new(move |hash| {
                            pending.get(&hash.0).is_some_and(Advertisement::is_current)
                        })
                    };
                    let dht = runtime.dht.clone();
                    let fanout = network.kad_publish_contact_fanout;
                    mark_kad_keyword_publish_started(
                        &runtime.metadata_store,
                        schedule,
                        &keyword_file_hashes,
                        &keyword,
                        started_at,
                        unix_time_millis(),
                    );
                    runtime
                        .file_publication
                        .keyword_started(&keyword_file_hashes, &keyword);
                    available_publish_starts = available_publish_starts.saturating_sub(1);
                    active_counts.started(KadSharedPublishKind::Keyword);
                    publish_tasks.spawn(async move {
                        let result = dht
                            .publish_keyword_entries_while_current(
                                keyword_hash,
                                packet,
                                RpcWorkClass::Publish,
                                fanout,
                                guard,
                            )
                            .await;
                        KadSharedPublishOutcome {
                            advertisements,
                            kind: KadSharedPublishKind::Keyword,
                            file_hashes: keyword_file_hashes,
                            keyword: Some((keyword, keyword_hash)),
                            source: None,
                            started_at,
                            result: result.map_err(KadSharedPublishError::from),
                        }
                    });
                }
            }
        }

        // Notes (comment/rating) publish: only for files that actually carry a
        // user-set comment/rating, on the 24h notes interval (master
        // CKnownFile::PublishNotes + STORENOTES tags). Per-file gated like keyword
        // and source so an un-annotated file never emits a notes publish, and
        // restricted to the single best-ranked notes candidate this tick.
        if notes_selected {
            if notes_attempted >= KAD_NOTES_PUBLISH_BUDGET
                || available_publish_starts == 0
                || publish_tasks.len() >= in_flight_budget
                || !active_counts.can_start(KadSharedPublishKind::Notes)
            {
                notes_skipped_by_budget += 1;
            } else {
                let Some(advertisement) = runtime
                    .transfer_runtime
                    .shared_catalog()
                    .read()
                    .await
                    .watch_advertisement(file_hash, AdvertisementKind::Notes)
                else {
                    continue;
                };
                if !source_candidate
                    .admit(&runtime.transfer_runtime, file_hash)
                    .await?
                {
                    continue;
                }
                let advertisements =
                    Arc::new(HashMap::from([(file_hash.0, advertisement.clone())]));
                let guard = emulebb_kad_dht::publish::SourcePublishGuard::new(move || {
                    advertisement.is_current()
                });
                notes_attempted += 1;
                attempted_this_file = true;
                // Master STORENOTES taglist: FILENAME, FILERATING (>0 only),
                // DESCRIPTION (non-empty only), FILESIZE.
                let mut notes_tags = vec![Tag::filename(entry.display_name.clone())];
                if entry.rating > 0 {
                    notes_tags.push(Tag::new_short(
                        emulebb_kad_proto::tag_name::FILERATING,
                        emulebb_kad_proto::TagValue::UInt(u64::from(entry.rating)),
                    ));
                }
                if !entry.comment.is_empty() {
                    notes_tags.push(Tag::new_short(
                        emulebb_kad_proto::tag_name::DESCRIPTION,
                        emulebb_kad_proto::TagValue::String(entry.comment.clone()),
                    ));
                }
                notes_tags.push(Tag::filesize(entry.file_size));
                let dht = runtime.dht.clone();
                let file_hash_text = entry.file_hash.clone();
                let fanout = network.kad_publish_contact_fanout;
                let started_at = now;
                mark_kad_notes_publish_started(
                    &runtime.metadata_store,
                    schedule,
                    &file_hash_text,
                    started_at,
                    unix_time_millis(),
                );
                available_publish_starts = available_publish_starts.saturating_sub(1);
                active_counts.started(KadSharedPublishKind::Notes);
                publish_tasks.spawn(async move {
                    let result = dht
                        .publish_notes_while_current(
                            file_hash,
                            notes_publisher_id,
                            notes_tags,
                            RpcWorkClass::Publish,
                            fanout,
                            guard,
                        )
                        .await;
                    KadSharedPublishOutcome {
                        advertisements,
                        kind: KadSharedPublishKind::Notes,
                        file_hashes: vec![file_hash_text],
                        keyword: None,
                        source: None,
                        started_at,
                        result: result.map_err(KadSharedPublishError::from),
                    }
                });
            }
        }
        if attempted_this_file {
            attempted_files += 1;
        }
    }
    // Resume past an unavailable part file even if the entire scan fits
    // this window. Otherwise a small catalog can retry the same file forever.
    // An empty window over a nonempty catalog means every clock is held.
    // Rotate as on an ordinary tick without reporting unsent rows as inspected.
    let advanced = if source_scan.is_empty() {
        item_count.min(KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET)
    } else {
        skipped_partial.unwrap_or(inspected)
    };
    schedule.advance_cursor(start, advanced, item_count);
    let budget_exhausted = (inspected >= KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET
        && inspected < item_count)
        || publish_tasks.len() >= in_flight_budget
        || keyword_skipped_by_budget > 0
        || source_skipped_by_budget > 0
        || notes_skipped_by_budget > 0;
    if keyword_attempted > 0 || source_attempted > 0 || notes_attempted > 0 {
        kad_publish_diagnostics::record(&runtime.diagnostics, |diagnostics| {
            diagnostics.phase = "publishing".to_string();
            diagnostics.running = true;
            diagnostics.bootstrapped = true;
            diagnostics.gate_allowed = true;
            diagnostics.gate_block_reason.clear();
            diagnostics.item_count = item_count;
            diagnostics.inspected_count = inspected;
            diagnostics.attempted_files = attempted_files;
            diagnostics.file_budget = KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET;
            diagnostics.in_flight_count = publish_tasks.len();
            diagnostics.in_flight_budget = in_flight_budget;
            active_counts.write_diagnostics(diagnostics, available_publish_starts);
            diagnostics.keyword_budget = active_counts.capacity.keyword_starts;
            diagnostics.source_budget = active_counts.capacity.source_starts;
            diagnostics.notes_budget = KAD_NOTES_PUBLISH_BUDGET;
            diagnostics.budget_exhausted = budget_exhausted;
            diagnostics.keyword_due_count = keyword_due_count;
            diagnostics.source_due_count = source_due_count;
            diagnostics.notes_due_count = notes_due_count;
            diagnostics.keyword_attempted = keyword_attempted;
            diagnostics.source_attempted = source_attempted;
            diagnostics.notes_attempted = notes_attempted;
            diagnostics.keyword_skipped_by_budget = keyword_skipped_by_budget;
            diagnostics.source_skipped_by_budget = source_skipped_by_budget;
            diagnostics.notes_skipped_by_budget = notes_skipped_by_budget;
            diagnostics.tick_secs = KAD_SHARED_FILE_PUBLISH_TICK_SECS;
        });
    }

    kad_publish_diagnostics::record(&runtime.diagnostics, |diagnostics| {
        diagnostics.phase = if publish_tasks.is_empty() {
            "idle".to_string()
        } else {
            "publishing".to_string()
        };
        diagnostics.running = true;
        diagnostics.bootstrapped = true;
        diagnostics.gate_allowed = true;
        diagnostics.gate_block_reason.clear();
        diagnostics.item_count = item_count;
        diagnostics.inspected_count = inspected;
        diagnostics.attempted_files = attempted_files;
        diagnostics.file_budget = KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET;
        diagnostics.in_flight_count = publish_tasks.len();
        diagnostics.in_flight_budget = in_flight_budget;
        active_counts.write_diagnostics(diagnostics, available_publish_starts);
        diagnostics.keyword_budget = active_counts.capacity.keyword_starts;
        diagnostics.source_budget = active_counts.capacity.source_starts;
        diagnostics.notes_budget = KAD_NOTES_PUBLISH_BUDGET;
        diagnostics.budget_exhausted = budget_exhausted;
        diagnostics.keyword_due_count = keyword_due_count;
        diagnostics.source_due_count = source_due_count;
        diagnostics.notes_due_count = notes_due_count;
        diagnostics.keyword_attempted = keyword_attempted;
        diagnostics.source_attempted = source_attempted;
        diagnostics.notes_attempted = notes_attempted;
        diagnostics.keyword_skipped_by_budget = keyword_skipped_by_budget;
        diagnostics.source_skipped_by_budget = source_skipped_by_budget;
        diagnostics.notes_skipped_by_budget = notes_skipped_by_budget;
        diagnostics.keyword_published = keyword_published;
        diagnostics.source_published = source_published;
        diagnostics.notes_published = notes_published;
        diagnostics.keyword_acked_contacts = keyword_totals.fully_acked_keyword_contacts;
        diagnostics.source_acked_contacts = source_totals.acked_contacts;
        diagnostics.notes_acked_contacts = notes_totals.acked_contacts;
        diagnostics.tick_secs = KAD_SHARED_FILE_PUBLISH_TICK_SECS;
    });

    if keyword_published > 0 || source_published > 0 || notes_published > 0 {
        tracing::debug!(
            "Kad shared-file publish cycle items={} inspected={} attempted_files={} keyword_published={} keyword_acked={} source_published={} source_acked={} notes_published={} notes_acked={}",
            item_count,
            inspected,
            attempted_files,
            keyword_published,
            keyword_totals.fully_acked_keyword_contacts,
            source_published,
            source_totals.acked_contacts,
            notes_published,
            notes_totals.acked_contacts,
        );
        // Per-round outbound-publish rollup milestone (no-op without
        // EMULEBB_RUST_LOG_DIR): one diag line summarizing how many files'
        // keywords/sources/notes we stored to Kad this cycle.
        diag_kad_event::publish_round(
            item_count,
            keyword_published,
            keyword_totals.fully_acked_keyword_contacts,
            source_published,
            source_totals.acked_contacts,
            notes_published,
            notes_totals.acked_contacts,
        );
    }

    Ok(item_count)
}

#[expect(
    clippy::too_many_arguments,
    reason = "flat protocol or runtime boundary"
)]
async fn drain_completed_kad_publish_tasks(
    runtime: &KadPublishLoopRuntime,
    schedule: &mut kad_publish_schedule::KadPublishSchedule,
    publish_tasks: &mut JoinSet<KadSharedPublishOutcome>,
    keyword_totals: &mut PublishAttemptStats,
    source_totals: &mut PublishAttemptStats,
    notes_totals: &mut PublishAttemptStats,
    keyword_published: &mut usize,
    source_published: &mut usize,
    notes_published: &mut usize,
    active_counts: &mut KadSharedPublishActiveCounts,
) {
    loop {
        let joined =
            match tokio::time::timeout(Duration::from_millis(1), publish_tasks.join_next()).await {
                Ok(Some(joined)) => joined,
                Ok(None) | Err(_) => break,
            };
        let mut outcome = match joined {
            Ok(outcome) => outcome,
            Err(error) => {
                tracing::warn!("Kad shared-file publish task failed to join: {error}");
                continue;
            }
        };
        let finished_at = Instant::now();
        let elapsed_ms = finished_at
            .saturating_duration_since(outcome.started_at)
            .as_millis() as u64;
        active_counts.finished(outcome.kind);
        let keyword = outcome.keyword.as_ref().map(|(term, _)| term.as_str());
        // Reconcile per file. An old batch can still own some of its rows.
        outcome.file_hashes.retain(|hash| match outcome.kind {
            KadSharedPublishKind::Keyword => keyword
                .is_some_and(|term| schedule.owns_keyword_attempt(hash, term, outcome.started_at)),
            KadSharedPublishKind::Notes => schedule.owns_notes_attempt(hash, outcome.started_at),
            KadSharedPublishKind::Source => true,
        });
        if !outcome.advertisements.is_empty() {
            // Never apply a late ACK to a replacement row. Only rewind the
            // clocks this task still owns, preserving siblings in the batch.
            let mut withdrawn = Vec::new();
            outcome.file_hashes.retain(|hash| {
                let valid = hash
                    .parse::<Ed2kHash>()
                    .ok()
                    .and_then(|id| outcome.advertisements.get(&id.0))
                    .is_some_and(Advertisement::is_current);
                if !valid {
                    withdrawn.push(hash.clone());
                }
                valid
            });
            if !withdrawn.is_empty() {
                if let Some(term) = keyword {
                    runtime.file_publication.keyword_busy(&withdrawn, term);
                }
                rewind_kad_publish_admission(
                    &runtime.metadata_store,
                    schedule,
                    outcome.kind,
                    &withdrawn,
                    keyword,
                    KadPublishRollback::Withdrawn,
                );
            }
        }
        let Some(primary_file_hash) = outcome.file_hashes.first().cloned() else {
            continue;
        };
        let result = if outcome.kind == KadSharedPublishKind::Source {
            let Some(source) = outcome.source else {
                continue;
            };
            let retired = !schedule.owns_source_attempt(&primary_file_hash, source.attempt);
            if retired && !schedule.is_latest_source_attempt(&primary_file_hash, source.attempt) {
                // A later attempt or a withdrawal owns this row now.
                continue;
            }
            // WHY: A verified route can supersede the old attempt before the
            // relay disconnects. Roll back only its own pending clock and UI.
            if retired || !source.guard.is_current() {
                Err(KadSharedPublishError::Busy)
            } else {
                outcome.result
            }
        } else {
            outcome.result
        };
        let acknowledged = result
            .as_ref()
            .is_ok_and(|stats| outcome.kind.acknowledged_contacts(*stats) > 0);
        active_counts.capacity.completed(
            outcome.kind,
            &outcome.file_hashes,
            outcome.started_at,
            finished_at,
            acknowledged,
        );
        match result {
            Ok(stats) => {
                let file_count = outcome.file_hashes.len();
                let published_count =
                    record_kad_publish_completion(runtime, outcome.kind, file_count, stats);
                diag_kad_event::publish(outcome.kind, &primary_file_hash, file_count, stats);
                match outcome.kind {
                    KadSharedPublishKind::Keyword => {
                        if let Some(keyword) = keyword {
                            runtime.file_publication.keyword_finished(
                                &outcome.file_hashes,
                                keyword,
                                acknowledged.then(|| OffsetDateTime::now_utc().unix_timestamp()),
                            );
                        }
                        // Oracle load feedback (Search.cpp:166-167): a hot keyword
                        // (average answering-node load > 20) is deferred up to 7
                        // days instead of republishing on the base interval.
                        if let Some((term, target)) = &outcome.keyword {
                            // Measure from completion so slow lookups cannot spend
                            // the next batch's destination permits before the STOREs.
                            schedule.pace_keyword(*target, Instant::now());
                            match apply_kad_keyword_load_feedback(
                                &runtime.metadata_store,
                                schedule,
                                *target,
                                stats,
                                Instant::now(),
                                OffsetDateTime::now_utc().unix_timestamp(),
                            ) {
                                Ok(true) => tracing::debug!(
                                    keyword = term.as_str(),
                                    node_load = stats.node_load(),
                                    "Kad keyword republish load-deferred (oracle AddLoad)"
                                ),
                                Ok(false) => {}
                                Err(error) => tracing::warn!(
                                    "failed to persist Kad keyword load deferral: {error:#}"
                                ),
                            }
                        }
                        accumulate_publish_stats(keyword_totals, stats);
                        *keyword_published += published_count;
                    }
                    KadSharedPublishKind::Source => {
                        runtime.file_publication.source_finished(
                            &primary_file_hash,
                            acknowledged.then(|| OffsetDateTime::now_utc().unix_timestamp()),
                        );
                        accumulate_publish_stats(source_totals, stats);
                        *source_published += published_count;
                    }
                    KadSharedPublishKind::Notes => {
                        accumulate_publish_stats(notes_totals, stats);
                        *notes_published += published_count;
                    }
                }
            }
            Err(
                failure
                @ (KadSharedPublishError::Busy | KadSharedPublishError::DestinationDeferred),
            ) => {
                let busy = matches!(failure, KadSharedPublishError::Busy);
                match outcome.kind {
                    KadSharedPublishKind::Keyword => {
                        if let Some(keyword) = keyword {
                            runtime
                                .file_publication
                                .keyword_busy(&outcome.file_hashes, keyword);
                        }
                    }
                    KadSharedPublishKind::Source => {
                        runtime.file_publication.source_busy(&primary_file_hash);
                    }
                    KadSharedPublishKind::Notes => {}
                }
                let (class, reason) = if busy {
                    (KadPublishFailureClass::Busy, "busy")
                } else {
                    (KadPublishFailureClass::Other, "destinationDeferred")
                };
                record_kad_publish_failure(runtime, outcome.kind, class);
                rewind_kad_publish_admission(
                    &runtime.metadata_store,
                    schedule,
                    outcome.kind,
                    &outcome.file_hashes,
                    keyword,
                    if busy {
                        KadPublishRollback::Busy {
                            started_at: outcome.started_at,
                        }
                    } else {
                        KadPublishRollback::Paced {
                            now: Instant::now(),
                        }
                    },
                );
                diag_kad_event::publish_failure(
                    outcome.kind,
                    &primary_file_hash,
                    outcome.file_hashes.len(),
                    reason,
                    elapsed_ms,
                    "",
                );
                tracing::debug!(
                    file_hash = %primary_file_hash,
                    kind = outcome.kind.label(),
                    elapsed_ms,
                    reason,
                    "Kad shared-file publish deferred before STORE"
                );
            }
            Err(KadSharedPublishError::TimedOut) => {
                record_kad_file_publication_failure(
                    runtime,
                    outcome.kind,
                    &outcome.file_hashes,
                    keyword,
                    &primary_file_hash,
                );
                record_kad_publish_failure(runtime, outcome.kind, KadPublishFailureClass::TimedOut);
                diag_kad_event::publish_failure(
                    outcome.kind,
                    &primary_file_hash,
                    outcome.file_hashes.len(),
                    "timedOut",
                    elapsed_ms,
                    "",
                );
                tracing::debug!(
                    file_hash = %primary_file_hash,
                    kind = outcome.kind.label(),
                    elapsed_ms,
                    "Kad shared-file publish attempt timed out"
                );
            }
            Err(KadSharedPublishError::Failed(error)) => {
                // A silent contact (such as the retired Buddy) must not cost
                // five hours when the other indexes were locally unreachable.
                // Keep the failure visible. No STORE was sent in this case.
                let retry = outcome.kind == KadSharedPublishKind::Source
                    && matches!(error, DhtError::PublishLookupPartiallyPaced)
                    && schedule.take_source_lookup_retry(&primary_file_hash);
                if retry {
                    rewind_kad_publish_admission(
                        &runtime.metadata_store,
                        schedule,
                        outcome.kind,
                        &outcome.file_hashes,
                        keyword,
                        KadPublishRollback::Paced {
                            now: Instant::now(),
                        },
                    );
                }
                record_kad_file_publication_failure(
                    runtime,
                    outcome.kind,
                    &outcome.file_hashes,
                    keyword,
                    &primary_file_hash,
                );
                record_kad_publish_failure(runtime, outcome.kind, KadPublishFailureClass::Other);
                diag_kad_event::publish_failure(
                    outcome.kind,
                    &primary_file_hash,
                    outcome.file_hashes.len(),
                    if retry { "lookupRetry" } else { "failed" },
                    elapsed_ms,
                    &error.to_string(),
                );
                tracing::debug!(
                    file_hash = %primary_file_hash,
                    kind = outcome.kind.label(),
                    elapsed_ms,
                    retry_after_pacing = retry,
                    "Kad shared-file publish attempt failed: {error}"
                );
            }
        }
    }
}

fn record_kad_file_publication_failure(
    runtime: &KadPublishLoopRuntime,
    kind: KadSharedPublishKind,
    file_hashes: &[String],
    keyword: Option<&str>,
    primary_file_hash: &str,
) {
    match kind {
        KadSharedPublishKind::Keyword => {
            if let Some(keyword) = keyword {
                runtime
                    .file_publication
                    .keyword_finished(file_hashes, keyword, None);
            }
        }
        KadSharedPublishKind::Source => {
            runtime
                .file_publication
                .source_finished(primary_file_hash, None);
        }
        KadSharedPublishKind::Notes => {}
    }
}

#[derive(Debug, Clone, Copy)]
enum KadPublishFailureClass {
    Busy,
    TimedOut,
    Other,
}

fn record_kad_publish_completion(
    runtime: &KadPublishLoopRuntime,
    kind: KadSharedPublishKind,
    file_count: usize,
    stats: PublishAttemptStats,
) -> usize {
    let acknowledged = kind.acknowledged_contacts(stats);
    let published_count = if acknowledged > 0 { file_count } else { 0 };
    kad_publish_diagnostics::record(&runtime.diagnostics, |diagnostics| {
        diagnostics.completed_count = diagnostics.completed_count.saturating_add(1);
        match kind {
            KadSharedPublishKind::Keyword => {
                diagnostics.keyword_published_total = diagnostics
                    .keyword_published_total
                    .saturating_add(published_count);
                diagnostics.keyword_contacts_considered_total = diagnostics
                    .keyword_contacts_considered_total
                    .saturating_add(stats.closest_contacts_considered);
                diagnostics.keyword_attempted_contacts_total = diagnostics
                    .keyword_attempted_contacts_total
                    .saturating_add(stats.attempted_contacts);
                diagnostics.keyword_acked_contacts_total = diagnostics
                    .keyword_acked_contacts_total
                    .saturating_add(acknowledged);
                diagnostics.keyword_contact_timeouts_total = diagnostics
                    .keyword_contact_timeouts_total
                    .saturating_add(stats.timed_out_contacts);
            }
            KadSharedPublishKind::Source => {
                diagnostics.source_published_total = diagnostics
                    .source_published_total
                    .saturating_add(published_count);
                diagnostics.source_contacts_considered_total = diagnostics
                    .source_contacts_considered_total
                    .saturating_add(stats.closest_contacts_considered);
                diagnostics.source_attempted_contacts_total = diagnostics
                    .source_attempted_contacts_total
                    .saturating_add(stats.attempted_contacts);
                diagnostics.source_acked_contacts_total = diagnostics
                    .source_acked_contacts_total
                    .saturating_add(acknowledged);
                diagnostics.source_contact_timeouts_total = diagnostics
                    .source_contact_timeouts_total
                    .saturating_add(stats.timed_out_contacts);
            }
            KadSharedPublishKind::Notes => {
                diagnostics.notes_published_total = diagnostics
                    .notes_published_total
                    .saturating_add(published_count);
                diagnostics.notes_contacts_considered_total = diagnostics
                    .notes_contacts_considered_total
                    .saturating_add(stats.closest_contacts_considered);
                diagnostics.notes_attempted_contacts_total = diagnostics
                    .notes_attempted_contacts_total
                    .saturating_add(stats.attempted_contacts);
                diagnostics.notes_acked_contacts_total = diagnostics
                    .notes_acked_contacts_total
                    .saturating_add(acknowledged);
                diagnostics.notes_contact_timeouts_total = diagnostics
                    .notes_contact_timeouts_total
                    .saturating_add(stats.timed_out_contacts);
            }
        }
    });
    published_count
}

fn record_kad_publish_failure(
    runtime: &KadPublishLoopRuntime,
    kind: KadSharedPublishKind,
    failure_class: KadPublishFailureClass,
) {
    kad_publish_diagnostics::record(&runtime.diagnostics, |diagnostics| {
        diagnostics.failed_count = diagnostics.failed_count.saturating_add(1);
        match failure_class {
            KadPublishFailureClass::Busy => {
                diagnostics.busy_count = diagnostics.busy_count.saturating_add(1);
            }
            KadPublishFailureClass::TimedOut => {
                diagnostics.timed_out_count = diagnostics.timed_out_count.saturating_add(1);
            }
            KadPublishFailureClass::Other => {}
        }
        match kind {
            KadSharedPublishKind::Keyword => {
                diagnostics.keyword_failed = diagnostics.keyword_failed.saturating_add(1);
            }
            KadSharedPublishKind::Source => {
                diagnostics.source_failed = diagnostics.source_failed.saturating_add(1);
            }
            KadSharedPublishKind::Notes => {
                diagnostics.notes_failed = diagnostics.notes_failed.saturating_add(1);
            }
        }
    });
}

/// Candidate file sets for one Kad publish cycle, split by lane to match the
/// oracle. The SOURCE and KEYWORD lanes advertise different file populations:
/// the source lane advertises any servable file (including in-progress
/// partfiles), the keyword lane only completed files.
struct KadPublishCandidateSets {
    /// SOURCE-lane scan list: our own files (not compatibility hints) that are
    /// servable right now — a fully verified file OR an in-progress partfile
    /// holding ≥1 complete ED2K part. Ordered by the SOURCE last-publish clock
    /// (the scan is driven by the source lane). Mirrors the oracle SOURCE loop
    /// iterating all of `m_Files_map` with no `IsPartFile()` filter
    /// (SharedFileList.cpp:3371-3388); `PublishSrc()` is inherited unchanged by
    /// `CPartFile` (KnownFile.cpp:1818).
    ///
    /// This holds ONLY the cursor scan window (≤ `KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET`
    /// entries, in ranked order starting at `source_cursor_start`) — the source
    /// lane is ranked over borrowed catalog entries and only the window the tick
    /// inspects is cloned. `source_item_count` carries the full ranked population.
    source_scan: Vec<KadSourcePublishCandidate>,
    /// Full count of SOURCE-eligible files (the ranked population the window is
    /// drawn from), used for the cursor rotation math and diagnostics.
    source_item_count: usize,
    /// Rotating cursor position the `source_scan` window starts at, so the loop
    /// advances the schedule cursor with the same `start` the window was cut with.
    source_cursor_start: usize,
    /// Single best-ranked notes-due file this tick (ranked on the NOTES clock over
    /// the FULL source-eligible set, in the source-sorted order), or `None` when no
    /// annotated file is notes-due. Computed here so the notes lane still selects
    /// the global best even though `source_scan` is only the window.
    best_notes_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KadSourcePublishCandidate {
    source_selected: bool,
    completed: bool,
    entry: MetadataTransferPublishEntry,
    keyword_terms: Option<Vec<String>>,
}

impl KadSourcePublishCandidate {
    // A row may change or be unshared after ranking. Only hand the scheduler
    // a hash for a current selection, before it spends a start or sets a deadline.
    #[cfg(test)]
    async fn admitted_hash(&self, runtime: &Ed2kTransferRuntime) -> Result<Option<Ed2kHash>> {
        let Some(hash) = self.parsed_hash() else {
            return Ok(None);
        };
        Ok(self.admit(runtime, hash).await?.then_some(hash))
    }

    fn parsed_hash(&self) -> Option<Ed2kHash> {
        match self.entry.file_hash.parse() {
            Ok(hash) => Some(hash),
            Err(error) => {
                tracing::warn!(
                    file_hash = %self.entry.file_hash,
                    error = %error,
                    "skipping invalid shared-file hash during Kad publish cycle"
                );
                None
            }
        }
    }

    async fn admit(&self, runtime: &Ed2kTransferRuntime, hash: Ed2kHash) -> Result<bool> {
        let admitted = runtime
            .admit_shared_selection(&[hash.0], self.completed, |_, current| {
                current.is_some_and(|row| {
                    kad_source_publish_eligible(row)
                        && row.verified_complete == self.completed
                        && row.file_hash == self.entry.file_hash
                        && row.file_size == self.entry.file_size
                        && row.display_name == self.entry.display_name
                        && row.rating == self.entry.rating
                        && row.comment == self.entry.comment
                })
            })
            .await?;
        Ok(admitted.is_some_and(|allowed| allowed[0]))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KadKeywordPublishCandidate {
    file_hash: String,
    file_hash_bytes: Ed2kHash,
    display_name: String,
    keyword_terms: Vec<String>,
    file_size: u64,
    aich_root: Option<String>,
    media: Ed2kMediaMetadata,
    complete_sources: u32,
}

impl KadKeywordPublishCandidate {
    fn new(
        file_hash: String,
        display_name: String,
        file_size: u64,
        aich_root: Option<String>,
    ) -> Result<Self> {
        let file_hash_bytes = file_hash.parse()?;
        let keyword_terms = significant_keyword_words_unique(&display_name);
        Ok(Self {
            file_hash,
            file_hash_bytes,
            display_name,
            keyword_terms,
            file_size,
            aich_root,
            media: Ed2kMediaMetadata::default(),
            complete_sources: 1,
        })
    }

    fn with_media(mut self, media: Ed2kMediaMetadata) -> Self {
        self.media = media;
        self
    }
}

fn kad_keyword_publish_candidate_from_shared_entry(
    entry: &Ed2kSharedEntry,
) -> Result<KadKeywordPublishCandidate> {
    Ok(KadKeywordPublishCandidate::new(
        entry.file_hash.clone(),
        entry.display_name.clone(),
        entry.file_size,
        entry.aich_root.clone(),
    )?
    .with_media(entry.media.clone()))
}

/// Whether a shared-catalog entry may be published as a Kad SOURCE: one of our
/// own files (not a compatibility hint) that is servable right now. A fully
/// verified file or an in-progress partfile with ≥1 complete ED2K part
/// qualifies; a partfile with no complete part yet has nothing to serve and is
/// excluded. Mirrors the oracle SOURCE loop admitting partfiles (no
/// `IsPartFile()` filter, SharedFileList.cpp:3371-3388).
fn kad_source_publish_eligible(entry: &Ed2kSharedEntry) -> bool {
    entry.is_share_source()
}

/// Whether a shared-catalog entry may be published under a Kad KEYWORD: a
/// completed file only (oracle `!IsPartFile()`, SharedFileList.cpp:3313), never
/// an in-progress partfile.
fn kad_keyword_publish_eligible(entry: &Ed2kSharedEntry) -> bool {
    !entry.compatibility_hint && entry.verified_complete
}

async fn kad_publishable_shared_files_at(
    runtime: &Ed2kTransferRuntime,
    schedule: &mut kad_publish_schedule::KadPublishSchedule,
    publication: &shared_file_publication::SharedKadFilePublication,
    buddy: Option<SocketAddrV4>,
    now_unix_ms: i64,
) -> Result<KadPublishCandidateSets> {
    let now_instant = Instant::now();
    let shared_catalog = runtime.shared_catalog();
    let guard = shared_catalog.read().await;
    Ok(schedule.candidates(
        &guard,
        publication,
        buddy,
        now_instant,
        now_unix_ms,
        KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET,
    ))
}

async fn kad_keyword_publish_entries_for_shared_catalog_keyword(
    runtime: &Ed2kTransferRuntime,
    schedule: &mut kad_publish_schedule::KadPublishSchedule,
    now_unix_ms: i64,
    triggering_file_hash: &str,
    keyword: &str,
    limit: usize,
) -> Result<Vec<(String, KeywordPublishEntry, Advertisement)>> {
    let shared_catalog = runtime.shared_catalog();
    let guard = shared_catalog.read().await;
    let mut selected = schedule.keyword_files(
        &guard,
        Instant::now(),
        now_unix_ms,
        triggering_file_hash,
        keyword,
        limit,
    );
    let files = selected
        .iter()
        .map(|entry| (entry.file_hash.as_str(), entry.file_size))
        .collect::<Vec<_>>();
    let estimates = runtime.keyword_complete_sources(&guard, &files)?;
    drop(guard);
    for (entry, count) in selected.iter_mut().zip(estimates) {
        entry.complete_sources = count;
    }
    admit_kad_keyword_files(runtime, selected, triggering_file_hash, keyword, limit).await
}

async fn admit_kad_keyword_files(
    runtime: &Ed2kTransferRuntime,
    mut selected: Vec<KadKeywordPublishCandidate>,
    triggering_file_hash: &str,
    keyword: &str,
    limit: usize,
) -> Result<Vec<(String, KeywordPublishEntry, Advertisement)>> {
    if selected
        .first()
        .is_none_or(|entry| entry.file_hash != triggering_file_hash)
    {
        return Ok(Vec::new());
    }
    let hashes = selected
        .iter()
        .map(|entry| entry.file_hash_bytes.0)
        .collect::<Vec<_>>();
    let mut watches: HashMap<_, _> = {
        let catalog = runtime.shared_catalog();
        let guard = catalog.read().await;
        hashes
            .iter()
            .filter_map(|&hash| {
                guard
                    .watch_advertisement(Ed2kHash(hash), AdvertisementKind::Keyword)
                    .map(|watch| (hash, watch))
            })
            .collect()
    };
    let Some(allowed) = runtime
        .admit_shared_selection(&hashes, true, |i, current| {
            current.is_some_and(|row| {
                let entry = &selected[i];
                kad_keyword_publish_eligible(row)
                    && row.file_hash == entry.file_hash
                    && row.display_name == entry.display_name
                    && row.file_size == entry.file_size
                    && row.aich_root == entry.aich_root
                    && row.media == entry.media
            })
        })
        .await?
    else {
        return Ok(Vec::new());
    };
    // Without the triggering row the circular order no longer has a start.
    if !allowed[0]
        || !watches
            .get(&hashes[0])
            .is_some_and(Advertisement::is_current)
    {
        return Ok(Vec::new());
    }
    let mut allowed = allowed.into_iter();
    selected.retain(|_| {
        allowed
            .next()
            .expect("one eligibility result per candidate")
    });
    Ok(
        kad_keyword_publish_entries_for_keyword(&selected, keyword, limit, 0)
            .into_iter()
            .filter_map(|(hash, entry)| {
                let ticket = watches
                    .remove(&entry.file_hash.0)
                    .filter(Advertisement::is_current)?;
                Some((hash, entry, ticket))
            })
            .collect(),
    )
}

#[cfg(test)]
fn kad_keyword_publish_entries_for_catalog_keyword(
    entries: &[Ed2kSharedEntry],
    now_unix_ms: i64,
    triggering_file_hash: &str,
    keyword: &str,
    limit: usize,
) -> Vec<(String, KeywordPublishEntry)> {
    let selected = select_kad_keyword_files(
        entries,
        now_unix_ms,
        triggering_file_hash,
        keyword,
        limit,
        |_| true,
    );
    kad_keyword_publish_entries_for_keyword(&selected, keyword, limit, 0)
}

fn select_kad_keyword_files(
    entries: &[Ed2kSharedEntry],
    now_unix_ms: i64,
    triggering_file_hash: &str,
    keyword: &str,
    limit: usize,
    due: impl Fn(&Ed2kSharedEntry) -> bool,
) -> Vec<KadKeywordPublishCandidate> {
    if limit == 0 {
        return Vec::new();
    }
    // Keep the original eligible sequence even for files lacking this term.
    // The triggering file is the circular start in the complete keyword order.
    let eligible = entries
        .iter()
        .filter(|entry| kad_keyword_publish_eligible(entry))
        .enumerate();
    let trigger = eligible
        .clone()
        .filter(|(_, entry)| entry.file_hash == triggering_file_hash && entry.parsed_hash().is_ok())
        .map(|(sequence, entry)| shared_entry_publish_rank(entry, sequence, 0, now_unix_ms))
        .min_by(compare_shared_publish_rank);
    let wrapped = |row: &RankedShare<'_>| {
        trigger
            .as_ref()
            .is_some_and(|start| compare_shared_publish_rank(&row.rank, start).is_lt())
    };
    let order = |left: &RankedShare<'_>, right: &RankedShare<'_>| {
        wrapped(left)
            .cmp(&wrapped(right))
            .then_with(|| compare_ranked_shares(left, right))
    };

    // Bound candidates to twice the packet budget. Only selected records
    // need owned names, metadata and keyword vectors.
    let mut ranked = Vec::with_capacity(limit.saturating_mul(2).min(entries.len()));
    for (sequence, entry) in eligible {
        if !due(entry)
            || !ed2k_sources::contains_publish_keyword(&entry.display_name, keyword)
            || entry.parsed_hash().is_err()
        {
            continue;
        }
        ranked.push(RankedShare {
            rank: shared_entry_publish_rank(entry, sequence, 0, now_unix_ms),
            entry,
        });
        if ranked.len() >= limit.saturating_mul(2) {
            ranked.select_nth_unstable_by(limit, order);
            ranked.truncate(limit);
        }
    }
    ranked.sort_unstable_by(order);
    ranked
        .into_iter()
        .take(limit)
        .filter_map(|row| kad_keyword_publish_candidate_from_shared_entry(row.entry).ok())
        .collect()
}

/// Compute the balanced publish rank directly over a borrowed shared-catalog
/// entry, without cloning it into a `MetadataTransferPublishEntry` first. The
/// field mapping mirrors `kad_publish_entry_from_shared_entry` exactly, and
/// `shared_publish_rank` is a pure function of these fields, so the resulting
/// rank (and thus the sort order) is byte-identical to ranking the clone.
fn shared_entry_publish_rank(
    entry: &Ed2kSharedEntry,
    sequence: usize,
    last_publish_unix_ms: i64,
    now_unix_ms: i64,
) -> SharedPublishRank {
    shared_publish_rank(SharedPublishRankInput {
        file_hash: &entry.file_hash,
        file_size: entry.file_size,
        upload_priority: &entry.upload_priority,
        auto_upload_priority: entry.auto_upload_priority,
        queued_count: 0,
        session_request_count: entry.publish.session_request_count,
        session_accept_count: entry.publish.session_accept_count,
        all_time_request_count: entry.publish.all_time_request_count,
        all_time_accept_count: entry.publish.all_time_accept_count,
        all_time_uploaded_bytes: entry.all_time_uploaded_bytes,
        session_uploaded_bytes: entry.publish.session_uploaded_bytes,
        last_request_unix_ms: entry
            .publish
            .last_upload_requested_at_s
            .map(|s| s.saturating_mul(1000))
            .unwrap_or_default(),
        last_publish_unix_ms,
        sequence,
        now_unix_ms,
    })
}

struct RankedShare<'a> {
    rank: SharedPublishRank,
    entry: &'a Ed2kSharedEntry,
}

fn compare_ranked_shares(left: &RankedShare<'_>, right: &RankedShare<'_>) -> std::cmp::Ordering {
    compare_shared_publish_rank(&left.rank, &right.rank)
}

/// Partition once at the cursor, then sort only the consumed prefixes.
/// Ranking includes the original sequence, so there are no unstable ties.
fn order_source_window(ranked: &mut [RankedShare<'_>], start: usize, width: usize) {
    if width == 0 {
        return;
    }
    if start > 0 {
        ranked.select_nth_unstable_by(start, compare_ranked_shares);
    }
    let (head, tail) = ranked.split_at_mut(start);
    let first_len = width.min(tail.len());
    for (part, count) in [(tail, first_len), (head, width - first_len)] {
        if count == 0 {
            continue;
        }
        if count < part.len() {
            part.select_nth_unstable_by(count, compare_ranked_shares);
        }
        part[..count].sort_unstable_by(compare_ranked_shares);
    }
}

/// Rank against current activity. Clone only the circular source window.
fn compute_kad_publish_candidates(
    entries: &[Ed2kSharedEntry],
    schedule: &kad_publish_schedule::KadPublishSchedule,
    now_instant: Instant,
    now_unix_ms: i64,
    scan_budget: usize,
) -> KadPublishCandidateSets {
    // The jitter term depends on this tick and original eligible sequence.
    // Score every eligible entry once, then partition instead of sorting the
    // entire source population. No file names or media are copied here.
    let mut ranked = Vec::with_capacity(schedule.source_count_hint().min(entries.len()));
    ranked.extend(
        entries
            .iter()
            .filter(|entry| kad_source_publish_eligible(entry))
            .enumerate()
            .map(|(sequence, entry)| RankedShare {
                rank: shared_entry_publish_rank(
                    entry,
                    sequence,
                    schedule.source_last_publish_unix_ms(
                        &entry.file_hash,
                        now_instant,
                        now_unix_ms,
                    ),
                    now_unix_ms,
                ),
                entry,
            }),
    );
    let source_item_count = ranked.len();
    let source_cursor_start = schedule.cursor(source_item_count);
    let window_len = source_item_count.min(scan_budget);

    // The notes tie-break counts only notes-due files in SOURCE order.
    // Their relative order is independent of the other rows.
    let best_notes_hash = {
        let mut notes: Vec<_> = ranked
            .iter()
            .filter(|row| {
                kad_publish_schedule::file_has_publishable_note(
                    &row.entry.comment,
                    row.entry.rating,
                ) && schedule.notes_due(&row.entry.file_hash, now_instant)
            })
            .collect();
        notes.sort_unstable_by(|left, right| compare_ranked_shares(left, right));
        select_best_notes_publish_candidate_from_shared_entries(
            notes.into_iter().map(|row| row.entry),
            schedule,
            now_instant,
            now_unix_ms,
        )
    };
    order_source_window(&mut ranked, source_cursor_start, window_len);
    let source_scan = (0..window_len)
        .map(|offset| {
            let ranked_pos = (source_cursor_start + offset) % source_item_count;
            let entry = ranked[ranked_pos].entry;
            KadSourcePublishCandidate {
                source_selected: true,
                completed: entry.verified_complete,
                entry: kad_publish_entry_from_shared_entry(entry),
                keyword_terms: kad_keyword_publish_eligible(entry)
                    .then(|| significant_keyword_words_unique(&entry.display_name)),
            }
        })
        .collect::<Vec<_>>();
    KadPublishCandidateSets {
        source_scan,
        source_item_count,
        source_cursor_start,
        best_notes_hash,
    }
}

fn kad_publish_entry_from_shared_entry(entry: &Ed2kSharedEntry) -> MetadataTransferPublishEntry {
    MetadataTransferPublishEntry {
        file_hash: entry.file_hash.clone(),
        display_name: entry.display_name.clone(),
        file_size: entry.file_size,
        aich_root: entry.aich_root.clone(),
        upload_priority: entry.upload_priority.clone(),
        auto_upload_priority: entry.auto_upload_priority,
        session_uploaded_bytes: entry.publish.session_uploaded_bytes,
        session_request_count: entry.publish.session_request_count,
        session_accept_count: entry.publish.session_accept_count,
        all_time_uploaded_bytes: entry.all_time_uploaded_bytes,
        all_time_upload_requests: entry.publish.all_time_request_count,
        all_time_upload_accepts: entry.publish.all_time_accept_count,
        last_upload_requested_at_s: entry.publish.last_upload_requested_at_s,
        comment: entry.comment.clone(),
        rating: entry.rating,
    }
}

/// Rank the publishable shared files by the balanced publish rank, ordered best
/// first. `last_publish_unix_ms` supplies the per-file last-publish wall time for
/// the age/staleness term, keyed by file hash — the caller passes the SOURCE or
/// NOTES Kad clock (or a constant for lanes whose oracle age term is constant),
/// so the longest-unpublished file wins within its priority tier
/// (SharedFileList.cpp:3374-3379,3421-3426, `GetPublishAgeScore`).
#[cfg(test)]
fn kad_publishable_shared_file_entries(
    entries: Vec<MetadataTransferPublishEntry>,
    now_unix_ms: i64,
    last_publish_unix_ms: impl Fn(&str) -> i64,
) -> Vec<MetadataTransferPublishEntry> {
    let mut ranked = entries
        .into_iter()
        .enumerate()
        .map(|(sequence, entry)| {
            let rank = shared_publish_rank(SharedPublishRankInput {
                file_hash: &entry.file_hash,
                file_size: entry.file_size,
                upload_priority: &entry.upload_priority,
                auto_upload_priority: entry.auto_upload_priority,
                queued_count: 0,
                session_request_count: entry.session_request_count,
                session_accept_count: entry.session_accept_count,
                all_time_request_count: entry.all_time_upload_requests,
                all_time_accept_count: entry.all_time_upload_accepts,
                all_time_uploaded_bytes: entry.all_time_uploaded_bytes,
                session_uploaded_bytes: entry.session_uploaded_bytes,
                last_request_unix_ms: entry
                    .last_upload_requested_at_s
                    .map(|s| s.saturating_mul(1000))
                    .unwrap_or_default(),
                last_publish_unix_ms: last_publish_unix_ms(&entry.file_hash),
                sequence,
                now_unix_ms,
            });
            (rank, entry)
        })
        .collect::<Vec<_>>();
    ranked.sort_by(|(left, _), (right, _)| compare_shared_publish_rank(left, right));
    ranked.into_iter().map(|(_, entry)| entry).collect()
}

/// Select the single best-ranked notes-due file for this publish tick, mirroring
/// the oracle notes selection loop (SharedFileList.cpp:3412-3435): among files
/// carrying a user comment/rating whose 24h notes interval is due, pick the
/// best-ranked hash using the NOTES last-publish clock
/// (`GetLastPublishTimeKadNotes`) so the longest-unpublished note wins within its
/// priority tier. Returns `None` when no annotated file is notes-due.
#[cfg(test)]
fn select_best_notes_publish_candidate(
    shared_files: &[MetadataTransferPublishEntry],
    schedule: &kad_publish_schedule::KadPublishSchedule,
    now_instant: Instant,
    now_unix_ms: i64,
) -> Option<String> {
    shared_files
        .iter()
        .filter(|entry| {
            kad_publish_schedule::file_has_publishable_note(&entry.comment, entry.rating)
                && schedule.notes_due(&entry.file_hash, now_instant)
        })
        .enumerate()
        .map(|(sequence, entry)| {
            let rank = shared_publish_rank(SharedPublishRankInput {
                file_hash: &entry.file_hash,
                file_size: entry.file_size,
                upload_priority: &entry.upload_priority,
                auto_upload_priority: entry.auto_upload_priority,
                queued_count: 0,
                session_request_count: entry.session_request_count,
                session_accept_count: entry.session_accept_count,
                all_time_request_count: entry.all_time_upload_requests,
                all_time_accept_count: entry.all_time_upload_accepts,
                all_time_uploaded_bytes: entry.all_time_uploaded_bytes,
                session_uploaded_bytes: entry.session_uploaded_bytes,
                last_request_unix_ms: entry
                    .last_upload_requested_at_s
                    .map(|s| s.saturating_mul(1000))
                    .unwrap_or_default(),
                last_publish_unix_ms: schedule.notes_last_publish_unix_ms(
                    &entry.file_hash,
                    now_instant,
                    now_unix_ms,
                ),
                sequence,
                now_unix_ms,
            });
            (rank, entry)
        })
        .min_by(|(left, _), (right, _)| compare_shared_publish_rank(left, right))
        .map(|(_, entry)| entry.file_hash.clone())
}

fn select_best_notes_publish_candidate_from_shared_entries<'a>(
    shared_files: impl IntoIterator<Item = &'a Ed2kSharedEntry>,
    schedule: &kad_publish_schedule::KadPublishSchedule,
    now_instant: Instant,
    now_unix_ms: i64,
) -> Option<String> {
    shared_files
        .into_iter()
        .filter(|entry| {
            kad_publish_schedule::file_has_publishable_note(&entry.comment, entry.rating)
                && schedule.notes_due(&entry.file_hash, now_instant)
        })
        .enumerate()
        .map(|(sequence, entry)| {
            let rank = shared_entry_publish_rank(
                entry,
                sequence,
                schedule.notes_last_publish_unix_ms(&entry.file_hash, now_instant, now_unix_ms),
                now_unix_ms,
            );
            (rank, entry)
        })
        .min_by(|(left, _), (right, _)| compare_shared_publish_rank(left, right))
        .map(|(_, entry)| entry.file_hash.clone())
}

/// Self-inclusive complete-source count published as the Kad keyword
/// `TAG_SOURCES` value.
///
/// Completed files supply one local source. Upload queue estimates already
/// include this copy and must never be combined with incoming Kad tag counts.
fn kad_keyword_publish_entries_for_keyword(
    shared_files: &[KadKeywordPublishCandidate],
    keyword: &str,
    limit: usize,
    start_index: usize,
) -> Vec<(String, KeywordPublishEntry)> {
    let mut entries = Vec::new();
    if shared_files.is_empty() || limit == 0 {
        return entries;
    }
    let start_index = start_index % shared_files.len();
    for offset in 0..shared_files.len() {
        if entries.len() >= limit {
            break;
        }
        let entry = &shared_files[(start_index + offset) % shared_files.len()];
        if !entry.keyword_terms.iter().any(|term| term == keyword) {
            continue;
        }
        let mut tags = vec![
            Tag::filename(entry.display_name.clone()),
            Tag::filesize(entry.file_size),
            Tag::sources(match entry.complete_sources {
                1..=emulebb_kad_dht::types::MAX_KAD_KEYWORD_AVAILABILITY => entry.complete_sources,
                _ => 1,
            }),
        ];
        if let Some(file_type) = ed2k_file_type_search_term(&entry.display_name) {
            tags.push(Tag::filetype(file_type));
        }
        push_kad_media_tags(&mut tags, &entry.display_name, &entry.media);
        entries.push((
            entry.file_hash.clone(),
            KeywordPublishEntry {
                file_hash: entry.file_hash_bytes,
                tags,
                aich_hash: entry
                    .aich_root
                    .as_deref()
                    .and_then(decode_aich_root_hex_for_publish),
            },
        ));
    }
    entries
}

fn push_kad_media_tags(tags: &mut Vec<Tag>, file_name: &str, media: &Ed2kMediaMetadata) {
    for (name, value) in [
        (tag_name::MEDIA_ARTIST, media.artist.as_str()),
        (tag_name::MEDIA_ALBUM, media.album.as_str()),
        (tag_name::MEDIA_TITLE, media.title.as_str()),
    ] {
        if !value.is_empty() && !media_text_redundant_with_filename(file_name, value) {
            tags.push(Tag::new_short(name, TagValue::String(value.to_string())));
        }
    }
    if media.length_seconds != 0 {
        tags.push(Tag::new_short(
            tag_name::MEDIA_LENGTH,
            TagValue::UInt(u64::from(media.length_seconds)),
        ));
    }
    if media.bitrate_kbps != 0 {
        tags.push(Tag::new_short(
            tag_name::MEDIA_BITRATE,
            TagValue::UInt(u64::from(media.bitrate_kbps)),
        ));
    }
    if !media.codec.is_empty() {
        tags.push(Tag::new_short(
            tag_name::MEDIA_CODEC,
            TagValue::String(media.codec.clone()),
        ));
    }
}

fn media_text_redundant_with_filename(file_name: &str, value: &str) -> bool {
    let file_words = kad_metadata_words(file_name)
        .into_iter()
        .collect::<HashSet<_>>();
    kad_metadata_words(value)
        .into_iter()
        .all(|word| file_words.contains(&word))
}

fn decode_aich_root_hex_for_publish(value: &str) -> Option<[u8; 20]> {
    let bytes = hex::decode(value).ok()?;
    bytes.try_into().ok()
}

fn accumulate_publish_stats(total: &mut PublishAttemptStats, stats: PublishAttemptStats) {
    total.closest_contacts_considered += stats.closest_contacts_considered;
    total.attempted_contacts += stats.attempted_contacts;
    total.acked_contacts += stats.acked_contacts;
    total.fully_acked_keyword_contacts += stats.fully_acked_keyword_contacts;
    total.timed_out_contacts += stats.timed_out_contacts;
    total.total_load += stats.total_load;
    total.load_responses += stats.load_responses;
}

fn configured_kad_bootstrap_endpoints_text(endpoints: &[String]) -> Option<String> {
    let valid_endpoints = endpoints
        .iter()
        .filter_map(|endpoint| match endpoint.trim().parse::<SocketAddr>() {
            Ok(addr) if matches!(addr.ip(), IpAddr::V4(_)) && addr.port() != 0 => {
                Some(addr.to_string())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    if valid_endpoints.is_empty() {
        None
    } else {
        Some(valid_endpoints.join("\n"))
    }
}

#[derive(Clone)]
struct KadLocalStoreRuntime {
    dht: DhtNode,
    local_store: Arc<Mutex<KadLocalStore>>,
    publish_cache_checkpoint: Arc<kad_publish_cache::KadPublishCacheCheckpoint>,
    snoop_queue: Option<Arc<Mutex<SnoopQueue>>>,
    ed2k_listener: Arc<TcpListener>,
    server_state: Arc<RwLock<Ed2kServerState>>,
    kad_firewall: Arc<Mutex<KadFirewallState>>,
    reachability: ExternalReachability,
    reachability_writer: RuntimeReachabilityWriter,
    kad_buddy: Arc<Mutex<KadBuddyState>>,
    buddy_registry: BuddySocketRegistry,
    /// Cancellation handle for the spawned outbound buddy link (LOWID-G8), shared
    /// with the buddy-management loop so it can tear the link down on a state
    /// change.
    buddy_link_cancel: Arc<std::sync::Mutex<Option<CancellationToken>>>,
    buddy_manager_wake: Arc<tokio::sync::Notify>,
    transfer_runtime: Arc<Ed2kTransferRuntime>,
    callback_sessions: Ed2kCallbackSessionHandle,
    /// Lazily-read handle to the UDP reask loop, so a buddy link established here
    /// can answer buddy-relayed `OP_REASKCALLBACKTCP` over UDP (source side). Read
    /// at buddy-link spawn time because the reask loop starts after this task.
    reask_handle: Arc<std::sync::Mutex<Option<ReaskSourceHandle>>>,
    network: Ed2kNetworkConfig,
}

// Unsolicited packets can otherwise each hold a separate TCP connect for 20s.
// Leave buddy establishment independent of the responder admission limit.
const KAD_FIREWALL_RESPONDER_LIMIT: usize = 32;

async fn run_kad_local_store_loop(runtime: KadLocalStoreRuntime, shutdown: Arc<AtomicBool>) {
    let _cancel_links = CancelBuddyLinkOnDrop(Arc::clone(&runtime.buddy_link_cancel));
    let mut links = tokio::task::JoinSet::new();
    let mut packets = runtime.dht.subscribe_packets();
    let mut metrics = KadLocalStoreLoopMetrics::new(Instant::now());
    while !shutdown.load(Ordering::SeqCst) {
        while links.try_join_next().is_some() {}
        match tokio::time::timeout(Duration::from_millis(250), packets.recv()).await {
            Ok(Ok(received)) => {
                let packet_kind = kad_packet_kind(&received.packet);
                let started = Instant::now();
                let result = handle_kad_local_store_packet(&runtime, received, &mut links).await;
                metrics.record(packet_kind, started.elapsed(), result.is_err());
                metrics.emit_if_due(Instant::now());
                if let Err(error) = result {
                    tracing::warn!("failed to handle unsolicited Kad packet: {error:#}");
                }
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped))) => {
                tracing::warn!("Kad local-store packet receiver lagged; skipped {skipped} packets");
            }
            Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
            Err(_) => {}
        }
    }
    links.shutdown().await;
    metrics.emit(Instant::now());
}

struct CancelBuddyLinkOnDrop(Arc<std::sync::Mutex<Option<CancellationToken>>>);

impl Drop for CancelBuddyLinkOnDrop {
    fn drop(&mut self) {
        if let Some(cancel) = self.0.lock().unwrap().take() {
            cancel.cancel();
        }
    }
}

/// Shared inputs for the buddy-management task.
#[derive(Clone)]
struct KadBuddyRuntime {
    dht: DhtNode,
    reachability: ExternalReachability,
    ed2k_listener: Arc<TcpListener>,
    server_state: Arc<RwLock<Ed2kServerState>>,
    kad_firewall: Arc<Mutex<KadFirewallState>>,
    kad_buddy: Arc<Mutex<KadBuddyState>>,
    buddy_registry: BuddySocketRegistry,
    /// Cancellation handle for the spawned outbound buddy link (LOWID-G8).
    buddy_link_cancel: Arc<std::sync::Mutex<Option<CancellationToken>>>,
    buddy_manager_wake: Arc<tokio::sync::Notify>,
    network: Ed2kNetworkConfig,
}

/// Poll cadence for the buddy-management task. The actual search rate is gated by
/// the oracle-style cooldown inside [`KadBuddyState::should_search`]; this only
/// bounds how often we re-evaluate the firewall/bootstrap conditions.
const KAD_BUDDY_TICK_SECS: u64 = 30;

/// Connect/IO timeout for the persistent outbound buddy TCP link.
const KAD_BUDDY_LINK_TIMEOUT: Duration = Duration::from_secs(10);

/// Buddy-management driver (oracle `ClientList` buddy upkeep + `Kademlia`
/// find-buddy timer): when we are TCP-firewalled (LowID) and UDP has been
/// verified closed or stayed unverified, search Kad near our derived buddy
/// target and ask a reachable candidate to be our buddy
/// (`KADEMLIA_FINDBUDDY_REQ`). The `FINDBUDDY_RES` reply is recorded by the
/// inbound dispatch. Re-search resumes automatically after a buddy is lost.
async fn run_kad_buddy_loop(
    runtime: KadBuddyRuntime,
    transfers: Arc<Ed2kTransferRuntime>,
    shutdown: Arc<AtomicBool>,
) {
    let mut searches = tokio::task::JoinSet::<()>::new();
    let mut periodic_tick = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(KAD_BUDDY_TICK_SECS),
        Duration::from_secs(KAD_BUDDY_TICK_SECS),
    );
    periodic_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    while !shutdown.load(Ordering::SeqCst) {
        let periodic = tokio::select! {
            _ = periodic_tick.tick() => true,
            () = runtime.buddy_manager_wake.notified() => false,
            result = searches.join_next(), if !searches.is_empty() => {
                if let Some(Err(error)) = result
                    && !error.is_cancelled()
                {
                    tracing::warn!("Kad buddy search task failed: {error}");
                }
                false
            }
        };
        if shutdown.load(Ordering::SeqCst) {
            break;
        }

        let (need, binding) = current_buddy_need(&runtime).await;
        if !need.needs_buddy() {
            searches.abort_all();
        }

        // kad_event routing_summary (uniform-diagnostics-v2 §3.3): emit the
        // routing-table + connection gauge from this periodic maintenance tick
        // (the 30s cadence matches the master's LogRoutingSummary interval). A
        // no-op when EMULEBB_RUST_LOG_DIR is unset.
        let connected = runtime.dht.is_bootstrapped();
        let counts = runtime.dht.routing_summary_counts().await;
        crate::diag_kad_event::routing_summary(
            connected,
            !connected,
            need.tcp_firewalled,
            false,
            counts,
        );

        let now = OffsetDateTime::now_utc();
        runtime.buddy_registry.reconcile_served();
        // Search completions and manager wakes can arrive in bursts. Only
        // sample the serving role on the fixed maintenance interval.
        if periodic {
            let eligibility = binding.map(|binding| {
                buddy_eligibility(
                    &runtime.dht,
                    &runtime.reachability,
                    &runtime.server_state,
                    &runtime.kad_firewall,
                    binding,
                )
            });
            // Lock contention conveys no change in reachability.
            if eligibility != Some(BuddyEligibility::Busy) {
                let served = runtime
                    .buddy_registry
                    .serving_status(&transfers, eligibility == Some(BuddyEligibility::Current));
                diag_kad_event::buddy_serving_snapshot(&served);
            }
        }
        let walk = {
            let mut state = runtime.kad_buddy.lock().await;
            state.age_hints(need, binding, now);
            if state.release_buddies_if_unneeded(need) {
                tracing::debug!("released a Kad buddy relationship (conditions changed)");
                if !need.needs_buddy() {
                    runtime.buddy_registry.evict_outbound();
                    // LOWID-G8: tear down the persistent outbound buddy link (and
                    // its OP_BUDDYPING keepalive) now that we no longer need a
                    // buddy, instead of leaving it running until the socket dies
                    // and holding the remote helper's single buddy slot (oracle
                    // drops the buddy socket on HighID / Kad-disconnect,
                    // ClientList.cpp:770-780).
                    if let Some(cancel) = runtime.buddy_link_cancel.lock().unwrap().take() {
                        cancel.cancel();
                    }
                }
            }
            let Some(binding) = binding else {
                continue;
            };
            if !searches.is_empty() {
                continue;
            }
            match try_start_kad_buddy_search(&runtime, &mut state, need, binding, now) {
                Ok(Some(walk)) => walk,
                Ok(None) => continue,
                Err(error) => {
                    tracing::debug!("Kad buddy search deferred: {error:#}");
                    continue;
                }
            }
        };
        searches.spawn(walk);
    }
    let mut state = runtime.kad_buddy.lock().await;
    runtime.buddy_registry.clear_inbound();
    state.clear_outgoing_buddy();
    if let Some(cancel) = runtime.buddy_link_cancel.lock().unwrap().take() {
        cancel.cancel();
    }
}

/// Evaluate the current "do we need a buddy?" inputs from live state.
async fn current_buddy_need(
    runtime: &KadBuddyRuntime,
) -> (BuddyNeedInput, Option<OutgoingBuddyBinding>) {
    read_buddy_need(
        &runtime.dht,
        &runtime.reachability,
        &runtime.ed2k_listener,
        &runtime.server_state,
        &runtime.kad_firewall,
        &runtime.kad_buddy,
    )
    .await
}

fn outgoing_buddy_binding(
    dht: &DhtNode,
    reachability: &ExternalReachability,
) -> Option<OutgoingBuddyBinding> {
    let binding = dht.udp_probe_binding();
    // The live address can change before the Kad key binding is refreshed.
    synchronized_outgoing_buddy_binding(binding, reachability.get())
}

async fn read_buddy_need(
    dht: &DhtNode,
    reachability: &ExternalReachability,
    listener: &TcpListener,
    server_state: &Arc<RwLock<Ed2kServerState>>,
    kad_firewall: &Arc<Mutex<KadFirewallState>>,
    kad_buddy: &Arc<Mutex<KadBuddyState>>,
) -> (BuddyNeedInput, Option<OutgoingBuddyBinding>) {
    let tcp_firewalled = current_kad_tcp_firewalled(listener, server_state, kad_firewall).await;
    let udp_verdict = {
        let firewall = kad_firewall.lock().await;
        outgoing_buddy_binding(dht, reachability).and_then(|binding| {
            firewall
                .current_udp_verdict(binding, OffsetDateTime::now_utc())
                .map(|open| (binding, open))
        })
    };
    let mut state = kad_buddy.lock().await;
    let binding = outgoing_buddy_binding(dht, reachability);
    let udp_open = udp_verdict
        .and_then(|(verdict_binding, open)| (binding == Some(verdict_binding)).then_some(open));
    let need = state.observe_outgoing_buddy_need(
        Instant::now(),
        binding,
        tcp_firewalled,
        dht.is_running() && dht.is_bootstrapped(),
        udp_open,
    );
    (need, binding)
}

/// Admit one buddy search (oracle `CSearchManager::FindBuddy` -> `CSearch` type
/// FINDBUDDY): a full Kad walk near our derived buddy target whose routing
/// `KADEMLIA2_REQ`s carry the STORE contact count, sending
/// `KADEMLIA_FINDBUDDY_REQ` to each tolerance-passing responded contact up to
/// the oracle answer target within the FINDBUDDY search lifetime
/// (Search.cpp:864-896,1653-1657). Each `FINDBUDDY_RES` reply is recorded by
/// the unsolicited inbound dispatch into [`KadBuddyState`].
fn try_start_kad_buddy_search(
    runtime: &KadBuddyRuntime,
    state: &mut KadBuddyState,
    need: BuddyNeedInput,
    binding: OutgoingBuddyBinding,
    now: OffsetDateTime,
) -> Result<Option<impl Future<Output = ()> + Send + use<>>> {
    if !state.should_search(need, now)
        || outgoing_buddy_binding(&runtime.dht, &runtime.reachability) != Some(binding)
    {
        return Ok(None);
    }
    let request = build_kad_find_buddy_request(
        runtime.dht.own_id(),
        runtime.network.user_hash,
        &runtime.ed2k_listener,
        &runtime.reachability,
    )?;
    let hints = state.eligible_hints(&runtime.network, runtime.dht.own_id(), binding, now);
    let guarded = runtime.clone();
    // WHY: admission is synchronous under the Buddy lock. Refused starts
    // cannot authorize replies, spend the retry interval or create a task
    // whose completion would immediately wake the manager for another try.
    let walk = runtime.dht.try_find_buddy_search_with_hints(
        request,
        RpcWorkClass::Interactive,
        state.refused_outgoing_buddy_ips(binding, Instant::now()),
        hints
            .iter()
            .map(|candidate| (candidate.endpoint, candidate.tcp_port))
            .collect(),
        move |endpoint| kad_buddy::allow_hint(&guarded, now, binding, endpoint),
    )?;
    state.mark_search_started(now, binding);
    let cancel = state.begin_hint_round(hints);
    let state = Arc::clone(&runtime.kad_buddy);
    let dht = runtime.dht.clone();
    let reachability = runtime.reachability.clone();
    Ok(Some(async move {
        if outgoing_buddy_binding(&dht, &reachability) == Some(binding) {
            tracing::debug!("starting Kad FINDBUDDY walk");
            tokio::select! {
                biased;
                () = cancel.cancelled() => {},
                sent = walk => state.lock().await.note_hint_dispatch(now, binding, &sent),
            }
        }
    }))
}

fn build_kad_find_buddy_request(
    own_id: NodeId,
    user_hash: [u8; 16],
    listener: &TcpListener,
    reachability: &ExternalReachability,
) -> Result<FindBuddyReq> {
    let internal_tcp_port = listener
        .local_addr()
        .context("failed to read eD2K listener address for Kad buddy request")?
        .port();
    Ok(FindBuddyReq {
        buddy_id: buddy_search_target(own_id),
        client_hash: Ed2kHash::from_bytes(user_hash),
        tcp_port: reachability.advertised_tcp_port(internal_tcp_port),
        // The local peer has no NAT traversal transport to advertise.
        connect_options: None,
        extensions: Vec::new(),
    })
}

/// Resolves TCP reachability for a Kad operation, where Kad's own firewall
/// recheck is authoritative independently of an eD2K server assignment.
pub(crate) fn resolve_kad_tcp_firewalled(
    kad_verdict: Option<bool>,
    server_verdict: Option<bool>,
    listener_unusable: bool,
) -> bool {
    kad_verdict.or(server_verdict).unwrap_or(listener_unusable)
}

async fn current_kad_tcp_firewalled(
    ed2k_listener: &TcpListener,
    server_state: &Arc<RwLock<Ed2kServerState>>,
    kad_firewall: &Arc<Mutex<KadFirewallState>>,
) -> bool {
    let kad_verdict = kad_firewall.lock().await.tcp_firewalled();
    let server_verdict = server_state.read().await.tcp_firewalled();
    let listener_unusable = ed2k_listener
        .local_addr()
        .map(|addr| addr.port() == 0)
        .unwrap_or(true);
    resolve_kad_tcp_firewalled(kad_verdict, server_verdict, listener_unusable)
}

/// Kad version at/above which a contact supports the receiver-key three-way
/// handshake (oracle `KADEMLIA_VERSION8_49b` = 8). Below this a contact must be
/// IP-verified with a legacy challenge instead.
const LEGACY_VERIFY_VERSION_THRESHOLD: u8 = 8;
/// Kad version 7 (oracle `KADEMLIA_VERSION7_49a`): supports sender/receiver keys
/// but not `HELLO_RES_ACK`, so on a HELLO_REQ it is verified with a PING
/// challenge, and it is not challenged at all on the HELLO_RES leg.
const KAD_VERSION_7: u8 = 7;
const KAD_LOCAL_STORE_DIAG_INTERVAL_SECS: u64 = 30;

#[derive(Clone, Copy, Debug, Default)]
struct KadLocalStorePacketMetrics {
    count: u64,
    error_count: u64,
    elapsed_us: u64,
    max_elapsed_us: u64,
}

struct KadLocalStoreLoopMetrics {
    last_emit: Instant,
    packets: BTreeMap<&'static str, KadLocalStorePacketMetrics>,
}

impl KadLocalStoreLoopMetrics {
    fn new(now: Instant) -> Self {
        Self {
            last_emit: now,
            packets: BTreeMap::new(),
        }
    }

    fn record(&mut self, packet_kind: &'static str, elapsed: Duration, failed: bool) {
        let elapsed_us = elapsed.as_micros().min(u128::from(u64::MAX)) as u64;
        let metrics = self.packets.entry(packet_kind).or_default();
        metrics.count = metrics.count.saturating_add(1);
        metrics.error_count = metrics.error_count.saturating_add(u64::from(failed));
        metrics.elapsed_us = metrics.elapsed_us.saturating_add(elapsed_us);
        metrics.max_elapsed_us = metrics.max_elapsed_us.max(elapsed_us);
    }

    fn emit_if_due(&mut self, now: Instant) {
        if now.duration_since(self.last_emit)
            < Duration::from_secs(KAD_LOCAL_STORE_DIAG_INTERVAL_SECS)
        {
            return;
        }
        self.emit(now);
    }

    fn emit(&mut self, now: Instant) {
        let elapsed_secs = now.duration_since(self.last_emit).as_secs();
        self.last_emit = now;
        if self.packets.is_empty() {
            return;
        }
        let summaries = self
            .packets
            .iter()
            .map(
                |(&packet_kind, metrics)| diag_kad_event::KadLocalStorePacketSummary {
                    packet_kind,
                    count: metrics.count,
                    error_count: metrics.error_count,
                    elapsed_us: metrics.elapsed_us,
                    max_elapsed_us: metrics.max_elapsed_us,
                },
            )
            .collect::<Vec<_>>();
        self.packets.clear();
        diag_kad_event::local_store_summary(elapsed_secs, &summaries);
    }
}

fn kad_packet_kind(packet: &KadPacket) -> &'static str {
    match packet {
        KadPacket::BootstrapReq => "BootstrapReq",
        KadPacket::BootstrapRes(_) => "BootstrapRes",
        KadPacket::HelloReq(_) => "HelloReq",
        KadPacket::HelloRes(_) => "HelloRes",
        KadPacket::HelloResAck(_) => "HelloResAck",
        KadPacket::Req(_) => "Req",
        KadPacket::Res(_) => "Res",
        KadPacket::SearchKeyReq(_) => "SearchKeyReq",
        KadPacket::SearchSourceReq(_) => "SearchSourceReq",
        KadPacket::SearchNotesReq(_) => "SearchNotesReq",
        KadPacket::LegacySearchReq(_) => "LegacySearchReq",
        KadPacket::LegacySearchNotesReq(_) => "LegacySearchNotesReq",
        KadPacket::SearchRes(_) => "SearchRes",
        KadPacket::LegacySearchRes(_) => "LegacySearchRes",
        KadPacket::LegacySearchNotesRes(_) => "LegacySearchNotesRes",
        KadPacket::PublishKeyReq(_) => "PublishKeyReq",
        KadPacket::PublishSourceReq(_) => "PublishSourceReq",
        KadPacket::LegacyPublishSourceReq(_) => "LegacyPublishSourceReq",
        KadPacket::PublishNotesReq(_) => "PublishNotesReq",
        KadPacket::PublishRes(_) => "PublishRes",
        KadPacket::LegacyPublishRes(_) => "LegacyPublishRes",
        KadPacket::PublishResAck => "PublishResAck",
        KadPacket::FirewalledReq(_) => "FirewalledReq",
        KadPacket::Firewalled2Req(_) => "Firewalled2Req",
        KadPacket::FirewalledRes(_) => "FirewalledRes",
        KadPacket::FirewalledAckRes => "FirewalledAckRes",
        KadPacket::FirewallUdp(_) => "FirewallUdp",
        KadPacket::FindBuddyReq(_) => "FindBuddyReq",
        KadPacket::FindBuddyRes(_) => "FindBuddyRes",
        KadPacket::CallbackReq(_) => "CallbackReq",
        KadPacket::Ping => "Ping",
        KadPacket::Pong(_) => "Pong",
        KadPacket::Unknown { .. } => "Unknown",
    }
}

/// Claim the observed IP and advertised TCP port before scheduling either
/// response. Dropping a link (including on shutdown) releases the claim.
fn spawn_kad_firewall_answer(
    runtime: &KadLocalStoreRuntime,
    links: &mut tokio::task::JoinSet<()>,
    endpoint: SocketAddr,
    answer: impl std::future::Future<Output = ()> + Send + 'static,
) {
    let Some(reservation) = runtime
        .transfer_runtime
        .try_reserve_kad_tcp_helper(endpoint)
    else {
        tracing::debug!("declining Kad TCP check for active peer {endpoint}");
        return;
    };
    links.spawn(async move {
        tokio::select! {
            biased;
            () = reservation.cancelled() => {}
            () = answer => {}
        }
    });
}

#[expect(
    clippy::cognitive_complexity,
    reason = "linear protocol orchestration flow"
)]
async fn handle_kad_local_store_packet(
    runtime: &KadLocalStoreRuntime,
    received: ReceivedKadPacket,
    links: &mut tokio::task::JoinSet<()>,
) -> Result<()> {
    let dht = &runtime.dht;
    let local_store = &runtime.local_store;
    let snoop_queue = runtime.snoop_queue.as_ref();
    let ed2k_listener = &runtime.ed2k_listener;
    let server_state = &runtime.server_state;
    let kad_firewall = &runtime.kad_firewall;
    let buddy_registry = &runtime.buddy_registry;
    let network = &runtime.network;
    let reply = received.reply_target();
    let ReceivedKadPacket {
        packet,
        from,
        receiver_verify_key_valid,
        sender_verify_key,
        ..
    } = received;
    if let IpAddr::V4(ip) = from.ip()
        && network.ip_filter.is_filtered(ip)
    {
        tracing::trace!("dropping Kad packet from IP-filtered peer {from}");
        return Ok(());
    }
    match packet {
        KadPacket::HelloReq(ref req) if req.version < KADEMLIA_VERSION2_47A => return Ok(()),
        KadPacket::HelloRes(ref res) if res.version < KADEMLIA_VERSION2_47A => return Ok(()),
        KadPacket::HelloReq(req) => {
            // Oracle Process_KADEMLIA2_HELLO_REQ: request the ACK (three-way
            // handshake to verify the remote's IP) only when the contact was
            // added/updated and the peer did not already prove a valid receiver
            // key. Mirrors SendMyDetails(..., bAddedOrUpdated && !bValidReceiverKey).
            let routing_outcome = dht
                .add_contact_from_hello(
                    reply,
                    req.node_id,
                    req.tcp_port,
                    req.version,
                    &req.tags,
                    receiver_verify_key_valid,
                )
                .await;
            if let HelloRoutingMutation::Rejected(error) = &routing_outcome.mutation {
                tracing::debug!("failed to record Kad HELLO_REQ contact from {from}: {error:#}");
            }
            let added_or_updated = routing_outcome.added_or_updated();
            let request_ack =
                should_request_hello_res_ack(added_or_updated, routing_outcome.contact_verified);
            let response = build_kad_hello_response(
                dht,
                ed2k_listener,
                server_state,
                kad_firewall,
                &runtime.reachability,
                request_ack,
                // The requester's version gates the KADMISCOPTIONS tag (v8+ only),
                // matching SendMyDetails(..., byContactVersion, ...).
                req.version,
            )
            .await?;
            let target = reply.with_port(routing_outcome.metadata.hello_source_udp_port);
            dht.send_reply(
                target.for_hello_response(req.node_id, req.version),
                &KadPacket::HelloRes(response),
            )
            .await?;
            // Oracle Process_KADEMLIA2_HELLO_REQ: a pre-v8 contact that was
            // added/updated without a valid receiver key supports no three-way
            // handshake, so verify its source IP with a legacy challenge
            // (v7 -> PING, <v7 -> REQ). send_legacy_challenge enforces the
            // one-challenge-per-IP guard and picks the opcode by version.
            if added_or_updated
                && !routing_outcome.contact_verified
                && req.version < LEGACY_VERIFY_VERSION_THRESHOLD
                && let Err(error) = dht
                    .send_legacy_challenge(req.node_id, req.version, target)
                    .await
            {
                tracing::debug!("failed to send legacy Kad challenge to {from}: {error:#}");
            }
        }
        KadPacket::HelloRes(res) => {
            let routing_outcome = dht
                .add_contact_from_hello(
                    reply,
                    res.node_id,
                    res.tcp_port,
                    res.version,
                    &res.tags,
                    receiver_verify_key_valid,
                )
                .await;
            if let HelloRoutingMutation::Rejected(error) = &routing_outcome.mutation {
                tracing::debug!("failed to record Kad HELLO_RES contact from {from}: {error:#}");
            }
            let target = reply.with_port(routing_outcome.metadata.hello_source_udp_port);
            if routing_outcome.metadata.requests_hello_res_ack
                && sender_verify_key.is_some_and(|key| key != 0)
            {
                dht.send_reply(
                    target,
                    &KadPacket::HelloResAck(HelloResAck {
                        node_id: dht.own_id(),
                        tags: Vec::new(),
                    }),
                )
                .await?;
            }
            let added_or_updated = routing_outcome.added_or_updated();
            // Oracle Process_KADEMLIA2_HELLO_RES: a pre-0.49a (version < 7)
            // contact answered our HELLO_REQ but supports no keys, and the
            // response could still be spoofed, so verify it with a legacy REQ
            // challenge. (Version 7 relies on receiver keys here and is not
            // challenged on the HELLO_RES leg.)
            if added_or_updated
                && !routing_outcome.contact_verified
                && res.version < KAD_VERSION_7
                && let Err(error) = dht
                    .send_legacy_challenge(res.node_id, res.version, target)
                    .await
            {
                tracing::debug!("failed to send legacy Kad challenge to {from}: {error:#}");
            }
        }
        KadPacket::HelloResAck(ack) => {
            // Final leg of the three-way handshake (oracle
            // Process_KADEMLIA2_HELLO_RES_ACK -> VerifyContact). The remote
            // returns its Kad ID inside a packet that only a node actually
            // reachable at the source IP could have produced, so the receiver
            // key must be valid. We then mark the contact verified, proving its
            // source IP is not spoofed. The receive loop already enforced that we
            // had sent a HELLO_RES to this IP (HELLO_RES is out-tracked).
            if !receiver_verify_key_valid {
                tracing::debug!("ignoring Kad HELLO_RES_ACK from {from}: receiver key is invalid");
            } else if let IpAddr::V4(ip) = from.ip() {
                if dht.verify_contact(&ack.node_id, ip).await {
                    tracing::debug!("verified Kad contact {} via HELLO_RES_ACK", ack.node_id);
                } else {
                    tracing::debug!("Kad HELLO_RES_ACK from {from}: no matching contact to verify");
                }
            }
        }
        KadPacket::Ping => {
            dht.send_reply(
                reply,
                &KadPacket::Pong(emulebb_kad_proto::Pong {
                    udp_port: from.port(),
                }),
            )
            .await?;
        }
        KadPacket::FirewalledReq(_) | KadPacket::Firewalled2Req(_)
            if links.len() >= KAD_FIREWALL_RESPONDER_LIMIT =>
        {
            tracing::debug!("Kad firewall responders busy, skipping request from {from}");
        }
        KadPacket::FirewalledReq(req) => {
            let our_tcp_port = ed2k_listener
                .local_addr()
                .context("failed to read eD2K listener address while handling Kad FIREWALLED_REQ")?
                .port();
            spawn_kad_firewall_answer(
                runtime,
                links,
                SocketAddr::new(from.ip(), req.tcp_port),
                answer_kad_firewalled_request(
                    dht.clone(),
                    emulebb_ed2k::networking::EgressBinding::new(
                        network.bind_ip,
                        network.egress_route.clone(),
                    ),
                    runtime.reachability.clone(),
                    Arc::clone(kad_firewall),
                    our_tcp_port,
                    reply,
                    req.tcp_port,
                ),
            );
        }
        KadPacket::Firewalled2Req(req) => {
            if !receiver_verify_key_valid {
                tracing::debug!(
                    "ignoring Kad FIREWALLED2_REQ from {from}: receiver key is invalid"
                );
                return Ok(());
            }
            spawn_kad_firewall_answer(
                runtime,
                links,
                SocketAddr::new(from.ip(), req.tcp_port),
                answer_modern_kad_firewalled_request(
                    dht.clone(),
                    ed2k_listener.local_addr().context(
                        "failed to read eD2K listener address while handling Kad FIREWALLED2_REQ",
                    )?,
                    Arc::clone(server_state),
                    Arc::clone(kad_firewall),
                    runtime.reachability.clone(),
                    network.clone(),
                    reply,
                    req,
                ),
            );
        }
        KadPacket::FirewalledRes(res) => {
            // A helper we probed in our TCP firewall recheck reports our
            // externally observed IP (oracle Process_KADEMLIA_FIREWALLED_RES).
            // Accept it only from an IP we actually probed (IsKadFirewallCheckIP)
            // and record it against the active recheck round.
            let now = OffsetDateTime::now_utc();
            let reported_ip = IpAddr::V4(Ipv4Addr::from(res.ip.to_be_bytes()));
            let outcome = {
                let mut firewall = kad_firewall.lock().await;
                if !firewall.is_tcp_firewall_check_ip(from.ip(), now) {
                    tracing::debug!("ignoring unrequested Kad FIREWALLED_RES from {from}");
                    FirewalledResponseOutcome::Ignored
                } else {
                    firewall.record_firewalled_response(from.ip(), reported_ip, now)
                }
            };
            match outcome {
                FirewalledResponseOutcome::Completed => tracing::debug!(
                    "Kad TCP firewall recheck IP window completed (external IP {reported_ip})"
                ),
                FirewalledResponseOutcome::Recorded => tracing::debug!(
                    "recorded Kad FIREWALLED_RES from {from} (external IP {reported_ip})"
                ),
                FirewalledResponseOutcome::Ignored => {}
            }
        }
        KadPacket::FirewalledAckRes => {
            // WHY: this legacy UDP acknowledgement proves no accepted
            // inbound TCP connection for the modern callback gate.
            tracing::debug!("ignored Kad legacy UDP firewall acknowledgement from {from}");
        }
        KadPacket::FirewallUdp(packet) => {
            let mut state = kad_firewall.lock().await;
            let binding = dht.udp_probe_binding();
            if !dht.is_running()
                || !state.accepts_udp_check_binding(binding)
                || binding.0 != runtime.reachability.get()
            {
                state.cancel_udp_check();
                return Ok(());
            }
            let outcome = state.record_firewall_udp_packet(
                from.ip(),
                packet.error_code,
                packet.udp_port,
                OffsetDateTime::now_utc(),
            );
            match outcome {
                FirewallUdpPacketOutcome::Open(summary) => {
                    crate::diag_kad_event::firewall(false);
                    // An open result that discovered a distinct external UDP port
                    // is the most authoritative reachability fact; pin it over the
                    // UPnP mapping. (The driver loop also applies this on finish;
                    // doing it here too means a fast inbound completion is reflected
                    // immediately.)
                    if let Some(verified_udp_port) = summary.verified_udp_port {
                        runtime
                            .reachability_writer
                            .set_peer_confirmed_udp_port_for_ip_at(
                                verified_udp_port,
                                binding.0,
                                summary.completed_at,
                            );
                    } else {
                        runtime.reachability_writer.clear_peer_confirmed_udp_port();
                    }
                    tracing::info!(
                        helpers_selected = summary.helpers_selected,
                        helpers_requested = summary.helpers_requested,
                        helpers_succeeded = summary.helpers_succeeded,
                        external_udp_port = summary.external_udp_port.unwrap_or_default(),
                        "Kad UDP firewall check completed from {from}"
                    );
                }
                FirewallUdpPacketOutcome::Recorded => tracing::debug!(
                    error_code = packet.error_code,
                    udp_port = packet.udp_port,
                    "recorded Kad UDP firewall packet from {from}"
                ),
                FirewallUdpPacketOutcome::Ignored => tracing::debug!(
                    error_code = packet.error_code,
                    udp_port = packet.udp_port,
                    "ignored unrelated Kad UDP firewall packet from {from}"
                ),
            }
        }
        KadPacket::BootstrapReq => {
            let tcp_port = runtime
                .reachability
                .snapshot()
                .advertised_tcp_port(ed2k_listener.local_addr()?.port());
            // Oracle GetBootstrapContacts(20): a keyspace-spread sample capped at
            // 20, NOT the K contacts nearest our own id, so a bootstrapping node
            // receives a spread of the keyspace to seed its buckets.
            let contacts = dht
                .bootstrap_contacts(KAD_BOOTSTRAP_RESPONSE_CONTACTS)
                .await
                .into_iter()
                .map(|contact| ContactEntry {
                    node_id: contact.id,
                    ip: u32::from_be_bytes(contact.ip.octets()),
                    udp_port: contact.udp_port,
                    tcp_port: contact.tcp_port,
                    version: contact.kad_version,
                })
                .collect();
            dht.send_reply(
                reply,
                &KadPacket::BootstrapRes(emulebb_kad_proto::BootstrapRes {
                    sender_id: dht.own_id(),
                    sender_tcp_port: tcp_port,
                    sender_version: KAD_VERSION,
                    contacts,
                }),
            )
            .await?;
        }
        KadPacket::Req(req) => {
            // Oracle Process_KADEMLIA2_REQ (KademliaUDPListener.cpp:706-755):
            // mask the type to its low 5 bits, reject type 0 as malformed, and
            // only respond when the recipient-ID sanity check matches our own
            // Kad ID (the requester proves it is talking to the node it thinks
            // it is, not a stale/recycled ID). The masked type doubles as the
            // max number of contacts to return.
            let Some(max_required) = kad_req_masked_count(req.count) else {
                tracing::debug!("dropping malformed Kad REQ (type 0) from {from}");
                return Ok(());
            };
            if req.recipient_id != dht.own_id() {
                tracing::debug!(
                    "dropping Kad REQ from {from}: recipient-id mismatch (mistaken identity)"
                );
            } else {
                let contacts = dht
                    .closest_contacts_max_type(&req.target, max_required as usize, KAD_REQ_MAX_TYPE)
                    .await
                    .into_iter()
                    .map(|contact| ContactEntry {
                        node_id: contact.id,
                        ip: u32::from_be_bytes(contact.ip.octets()),
                        udp_port: contact.udp_port,
                        tcp_port: contact.tcp_port,
                        version: contact.kad_version,
                    })
                    .collect();
                dht.send_reply(
                    reply,
                    &KadPacket::Res(emulebb_kad_proto::Res {
                        target: req.target,
                        contacts,
                    }),
                )
                .await?;
            }
        }
        KadPacket::SearchKeyReq(req) => {
            let now = OffsetDateTime::now_utc();
            if let Some(snoop_queue) = snoop_queue {
                record_kad_snoop_entry(snoop_queue, build_keyword_snoop_entry(&req, now)).await;
            }
            let response = {
                let mut store = local_store.lock().await;
                if !runtime.publish_cache_checkpoint.accepts_publications() {
                    return Ok(());
                }
                store.keyword_search_response(
                    dht.own_id(),
                    &req,
                    LOCAL_KEYWORD_SEARCH_RESPONSE_LIMIT,
                    now,
                )
            };
            send_local_search_response(dht, reply, response).await;
        }
        KadPacket::SearchSourceReq(req) => {
            let now = OffsetDateTime::now_utc();
            if let Some(snoop_queue) = snoop_queue {
                record_kad_snoop_entry(snoop_queue, build_source_snoop_entry(&req, now)).await;
            }
            let response = {
                let mut store = local_store.lock().await;
                if !runtime.publish_cache_checkpoint.accepts_publications() {
                    return Ok(());
                }
                store.source_search_response(
                    dht.own_id(),
                    &req,
                    LOCAL_SOURCE_SEARCH_RESPONSE_LIMIT,
                    now,
                )
            };
            send_local_search_response(dht, reply, response).await;
        }
        KadPacket::SearchNotesReq(req) => {
            let now = OffsetDateTime::now_utc();
            if let Some(snoop_queue) = snoop_queue {
                record_kad_snoop_entry(snoop_queue, build_notes_snoop_entry(&req, now)).await;
            }
            let response = {
                let mut store = local_store.lock().await;
                if !runtime.publish_cache_checkpoint.accepts_publications() {
                    return Ok(());
                }
                store.notes_search_response(
                    dht.own_id(),
                    &req,
                    LOCAL_NOTES_SEARCH_RESPONSE_LIMIT,
                    now,
                )
            };
            send_local_search_response(dht, reply, response).await;
        }
        KadPacket::PublishKeyReq(req) => {
            // Oracle Process_KADEMLIA2_PUBLISH_KEY_REQ: do not index (and do not
            // give the publisher a false ack) while we are UDP firewalled, and
            // drop publishes whose XOR distance exceeds SEARCHTOLERANCE unless on
            // a LAN IP.
            if kad_firewall.lock().await.is_udp_firewalled() {
                tracing::debug!("dropping Kad PUBLISH_KEY_REQ from {from}: locally UDP firewalled");
                return Ok(());
            }
            if !kad_publish_within_tolerance(dht.own_id(), req.target, from.ip()) {
                tracing::debug!(
                    "dropping Kad PUBLISH_KEY_REQ from {from}: target beyond SEARCHTOLERANCE"
                );
                return Ok(());
            }
            let load = {
                let mut store = local_store.lock().await;
                if !runtime.publish_cache_checkpoint.accepts_publications() {
                    return Ok(());
                }
                // The publisher IP feeds the FT_PUBLISHINFO publish-diversity /
                // anti-spam trust accounting (oracle CKeyEntry m_uIP tracking).
                let publisher_ip = match from.ip() {
                    IpAddr::V4(ip) => ip,
                    IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
                };
                store.record_keyword_publish_batch(
                    req.target,
                    &req.entries,
                    publisher_ip,
                    OffsetDateTime::now_utc(),
                )
            };
            let _ = dht
                .send_reply(
                    reply,
                    &KadPacket::PublishRes(PublishRes {
                        target: req.target,
                        load,
                        options: None,
                    }),
                )
                .await;
        }
        KadPacket::PublishSourceReq(req) => {
            if kad_firewall.lock().await.is_udp_firewalled() {
                tracing::debug!(
                    "dropping Kad PUBLISH_SOURCE_REQ from {from}: locally UDP firewalled"
                );
                return Ok(());
            }
            if !kad_publish_within_tolerance(dht.own_id(), req.target, from.ip()) {
                tracing::debug!(
                    "dropping Kad PUBLISH_SOURCE_REQ from {from}: target beyond SEARCHTOLERANCE"
                );
                return Ok(());
            }
            // WHY: A source backed only by an excluded relay is unusable.
            // Stock checks the relay at admission, before indexing or replying.
            let bans = runtime.transfer_runtime.ban_store();
            if kad_buddy::source_publish_buddy_ips(&req.tags)
                .any(|ip| network.ip_filter.is_filtered(ip) || bans.is_banned(Some(ip), None))
            {
                tracing::debug!("dropping Kad PUBLISH_SOURCE_REQ from {from}: relay excluded");
                return Ok(());
            }
            let IpAddr::V4(source_ip) = from.ip() else {
                return Ok(());
            };
            let outcome = {
                let mut store = local_store.lock().await;
                if !runtime.publish_cache_checkpoint.accepts_publications() {
                    return Ok(());
                }
                store.record_source_publish(
                    req.target,
                    req.publisher_id,
                    source_ip,
                    from.port(),
                    &req.tags,
                    OffsetDateTime::now_utc(),
                )
            };
            send_file_publish_response(dht, reply, req.target, outcome).await;
        }
        KadPacket::PublishNotesReq(req) => {
            if kad_firewall.lock().await.is_udp_firewalled() {
                tracing::debug!(
                    "dropping Kad PUBLISH_NOTES_REQ from {from}: locally UDP firewalled"
                );
                return Ok(());
            }
            if !kad_publish_within_tolerance(dht.own_id(), req.target, from.ip()) {
                tracing::debug!(
                    "dropping Kad PUBLISH_NOTES_REQ from {from}: target beyond SEARCHTOLERANCE"
                );
                return Ok(());
            }
            let IpAddr::V4(publisher_ip) = from.ip() else {
                return Ok(());
            };
            let outcome = {
                let mut store = local_store.lock().await;
                if !runtime.publish_cache_checkpoint.accepts_publications() {
                    return Ok(());
                }
                store.record_notes_publish(
                    req.target,
                    req.publisher_id,
                    publisher_ip,
                    &req.tags,
                    OffsetDateTime::now_utc(),
                )
            };
            send_file_publish_response(dht, reply, req.target, outcome).await;
        }
        KadPacket::FindBuddyReq(req) if network.kad_buddy_enabled => {
            if let SocketAddr::V4(address) = from
                && buddy_registry
                    .refresh_served_endpoint(dht, &req, address, receiver_verify_key_valid)
                    .await
            {
                return Ok(());
            }
            handle_kad_find_buddy_req(
                runtime,
                reply,
                req,
                // LOWID-G11: the oracle appends the connect-options byte only when
                // the requester carried a UDP key (senderUDPKey non-empty); the
                // recovered sender verify key is that signal.
                sender_verify_key.is_some_and(|key| key != 0),
            )
            .await?;
        }
        KadPacket::FindBuddyRes(res) if network.kad_buddy_enabled => {
            handle_kad_find_buddy_res(runtime, from, res, links).await;
        }
        KadPacket::CallbackReq(req) if network.kad_buddy_enabled => {
            if let IpAddr::V4(ip) = from.ip()
                && runtime.transfer_runtime.is_client_banned(Some(ip), None)
            {
                return Ok(());
            }
            handle_kad_callback_req(buddy_registry, from, &req);
        }
        KadPacket::Res(res) => {
            // Oracle Process_KADEMLIA2_RES top check: a KADEMLIA2_RES whose target
            // echoes one of our pending legacy challenges verifies that pre-v8
            // contact (its source IP is not spoofed). Other RES packets are
            // search/lookup responses consumed by the traversal layer, so a
            // non-match here is a no-op.
            if let IpAddr::V4(ip) = from.ip()
                && dht
                    .resolve_legacy_challenge(res.target, ip, emulebb_kad_proto::opcode::RES)
                    .await
            {
                tracing::debug!(
                    "verified Kad contact via legacy challenge (KADEMLIA2_RES) from {from}"
                );
            }
        }
        KadPacket::Pong(_) => {
            // Oracle Process_KADEMLIA2_PONG top check: a PONG answering one of our
            // pending legacy PING challenges verifies that version-7 contact.
            if let IpAddr::V4(ip) = from.ip()
                && dht
                    .resolve_legacy_challenge(
                        emulebb_kad_proto::NodeId::ZERO,
                        ip,
                        emulebb_kad_proto::opcode::PONG,
                    )
                    .await
            {
                tracing::debug!(
                    "verified Kad contact via legacy challenge (KADEMLIA2_PONG) from {from}"
                );
            }
        }
        _ => {}
    }
    Ok(())
}

async fn send_file_publish_response(
    dht: &DhtNode,
    reply: KadReplyTarget,
    target: NodeId,
    outcome: KadFilePublishOutcome,
) {
    // WHY: A successful refresh or replacement can report load 100.
    // Publishers count a reply as a replica, so only admission permits one.
    let Some(load) = outcome.reply_load() else {
        return;
    };
    let _ = dht
        .send_reply(
            reply,
            &KadPacket::PublishRes(PublishRes {
                target,
                load,
                options: None,
            }),
        )
        .await;
}

/// Inbound `KADEMLIA_FINDBUDDY_REQ` (a firewalled peer asks us to be its buddy).
///
/// Mirrors `Process_KADEMLIA_FINDBUDDY_REQ`: only answer when we are reachable
/// (not TCP- or UDP-firewalled) and do not already serve a buddy. On acceptance
/// we register the requester and reply `FINDBUDDY_RES` echoing its `buddy_id`,
/// our eD2k client hash, and our TCP port (plus our connect options).
/// LOWID-G12 self-endpoint pre-check: refuse a `FINDBUDDY_REQ` whose `(IP, TCP
/// port)` is our own advertised endpoint (oracle `ClientList.cpp:906`,
/// `serverconnect->GetLocalIP() == nContactIP && thePrefs.GetPort() == TCPPort`).
/// IPv4-only; a non-IPv4 source or an unknown public IP can never be us.
fn find_buddy_req_is_self_endpoint(
    from_ip: IpAddr,
    req_tcp_port: u16,
    our_public_ip: Option<Ipv4Addr>,
    our_tcp_port: u16,
) -> bool {
    matches!(
        (from_ip, our_public_ip),
        (IpAddr::V4(from), Some(ours)) if from == ours
    ) && req_tcp_port == our_tcp_port
}

/// LOWID-G11 `FINDBUDDY_RES` connect-options byte: present only when the requester
/// carried a UDP key (oracle `if (!senderUDPKey.IsEmpty())`,
/// `KademliaUDPListener.cpp:1757-1758`), so a keyless legacy requester receives
/// the 34-byte response with no trailing byte.
fn find_buddy_res_connect_options(
    requester_has_udp_key: bool,
    obfuscation_enabled: bool,
) -> Option<u8> {
    requester_has_udp_key.then(|| emule_connect_options(obfuscation_enabled))
}

/// A Kad TCP verdict takes precedence over the current eD2K server. Serving
/// needs positive proof for both transports. The more permissive heuristic
/// used to decide whether to seek our own Buddy remains separate.
fn buddy_eligibility(
    dht: &DhtNode,
    reachability: &ExternalReachability,
    server: &RwLock<Ed2kServerState>,
    firewall: &Mutex<KadFirewallState>,
    binding: OutgoingBuddyBinding,
) -> BuddyEligibility {
    if !dht.is_running() || outgoing_buddy_binding(dht, reachability) != Some(binding) {
        return BuddyEligibility::Revoked;
    }
    let tcp = {
        let Ok(state) = firewall.try_lock() else {
            return BuddyEligibility::Busy;
        };
        if state.current_udp_verdict(binding, OffsetDateTime::now_utc()) != Some(true) {
            return BuddyEligibility::Revoked;
        }
        state.tcp_firewalled()
    };
    let tcp = match tcp {
        Some(value) => Some(value),
        None => {
            let Ok(state) = server.try_read() else {
                return BuddyEligibility::Busy;
            };
            state.tcp_firewalled().filter(|_| state.connected)
        }
    };
    if tcp == Some(false) {
        BuddyEligibility::Current
    } else {
        BuddyEligibility::Revoked
    }
}

async fn handle_kad_find_buddy_req(
    runtime: &KadLocalStoreRuntime,
    reply: KadReplyTarget,
    req: FindBuddyReq,
    requester_has_udp_key: bool,
) -> Result<()> {
    let KadLocalStoreRuntime {
        dht,
        ed2k_listener,
        server_state,
        kad_firewall,
        buddy_registry,
        reachability,
        network,
        transfer_runtime,
        ..
    } = runtime;
    let from = reply.addr();
    let IpAddr::V4(buddy_ip) = from.ip() else {
        return Ok(());
    };
    // We cannot relay for others while firewalled ourselves (oracle refuses with
    // GetFirewalled() || IsFirewalledUDP(true) || !IsVerified()). IsFirewalledUDP
    // is "verified AND not open"; an unverified UDP status is also a refusal.
    let tcp_firewalled =
        current_kad_tcp_firewalled(ed2k_listener, server_state, kad_firewall).await;
    let binding = outgoing_buddy_binding(dht, reachability);
    let verdict = {
        let firewall = kad_firewall.lock().await;
        binding.and_then(|key| firewall.current_udp_verdict(key, OffsetDateTime::now_utc()))
    };
    let (udp_verified, udp_open) = (verdict.is_some(), verdict == Some(true));
    let self_firewalled = tcp_firewalled || !udp_verified || !udp_open;
    let tcp_port = reachability.advertised_tcp_port(
        ed2k_listener
            .local_addr()
            .context("failed to read eD2K listener address while handling Kad FINDBUDDY_REQ")?
            .port(),
    );
    let diagnostic_state = diag_kad_event::KadBuddyRequestState {
        buddy_id: req.buddy_id,
        client_hash: req.client_hash.0,
        tcp_firewalled,
        udp_verified,
        udp_open,
        requester_has_udp_key,
        requester_tcp_port: req.tcp_port,
        local_tcp_port: tcp_port,
    };

    // LOWID-G12: oracle IncomingBuddy pre-checks (ClientList.cpp:895-907), each a
    // silent abort before accepting a new incoming buddy.
    //   - Kad-fwcheck collision (ClientList.cpp:902): we are mid TCP firewall
    //     check with this IP; RequestTCP owns the client, so refuse.
    //   - self-endpoint (ClientList.cpp:906): never buddy with ourselves.
    // The peer registry separately checks sockets, callbacks and active
    // Kad roles at the observed IPv4 plus advertised TCP port.
    {
        let firewall = kad_firewall.lock().await;
        if firewall.is_tcp_firewall_check_ip(from.ip(), OffsetDateTime::now_utc()) {
            diag_kad_event::buddy_request(
                diag_kad_event::KadBuddyRequestDecision::TcpFirewallCheckCollision,
                from,
                diagnostic_state,
            );
            tracing::debug!(
                "ignoring Kad FINDBUDDY_REQ from {from}: Kad TCP firewall-check collision"
            );
            return Ok(());
        }
    }
    if find_buddy_req_is_self_endpoint(from.ip(), req.tcp_port, reachability.get(), tcp_port) {
        diag_kad_event::buddy_request(
            diag_kad_event::KadBuddyRequestDecision::SelfEndpoint,
            from,
            diagnostic_state,
        );
        tracing::debug!("ignoring Kad FINDBUDDY_REQ from {from}: self endpoint");
        return Ok(());
    }

    let Some(binding) = binding.filter(|_| !self_firewalled) else {
        diag_kad_event::buddy_request(
            diag_kad_event::KadBuddyRequestDecision::SelfFirewalled,
            from,
            diagnostic_state,
        );
        return Ok(());
    };
    if req.client_hash.0 == network.user_hash || req.tcp_port == 0 {
        return Ok(());
    }
    let guard = {
        let dht = dht.clone();
        let reachability = reachability.clone();
        let server = Arc::clone(server_state);
        let firewall = Arc::clone(kad_firewall);
        let filter = network.ip_filter.clone();
        let bans = transfer_runtime.ban_store();
        let hash = req.client_hash.0;
        move || {
            if filter.is_filtered(buddy_ip) || bans.is_banned(Some(buddy_ip), Some(&hash)) {
                return BuddyEligibility::Revoked;
            }
            buddy_eligibility(&dht, &reachability, &server, &firewall, binding)
        }
    };
    let reservation = match buddy_registry.reserve_served_client(
        &req,
        SocketAddrV4::new(buddy_ip, from.port()),
        network
            .ed2k
            .enable_udp_reask
            .then(|| emule_connect_options(network.ed2k.obfuscation_enabled)),
        &network.ip_filter,
        transfer_runtime,
        guard,
    ) {
        Ok(reservation) => reservation,
        Err(reason) => {
            use diag_kad_event::KadBuddyRequestDecision as Decision;
            let decision = match reason {
                BuddyRefusal::Capacity => Decision::Capacity,
                BuddyRefusal::Conflict => Decision::ActivePeer,
                BuddyRefusal::Ineligible => Decision::SelfFirewalled,
            };
            diag_kad_event::buddy_request(decision, from, diagnostic_state);
            return Ok(());
        }
    };

    let response = FindBuddyRes {
        // Echo the requester's buddy-search id so it can verify the response
        // against its own Kad id (it XORs with all-ones).
        buddy_id: req.buddy_id,
        client_hash: Ed2kHash::from_bytes(network.user_hash),
        tcp_port,
        // LOWID-G11: the oracle appends the connect-options byte only when the
        // requester carried a UDP key (KademliaUDPListener.cpp:1757-1758). A
        // keyless legacy requester gets the 34-byte response with no trailing byte.
        connect_options: find_buddy_res_connect_options(
            requester_has_udp_key,
            network.ed2k.obfuscation_enabled,
        ),
    };
    // Sending and cancellation require no state lock. The reservation rolls
    // back its own generation on every failure, including a fast attachment.
    if let Err(error) = dht
        .send_reply_when(reply, &KadPacket::FindBuddyRes(response), &|| {
            reservation.is_current()
        })
        .await
    {
        diag_kad_event::buddy_request(
            diag_kad_event::KadBuddyRequestDecision::ResponseSendFailed,
            from,
            diagnostic_state,
        );
        return Err(error).with_context(|| format!("failed to send Kad FINDBUDDY_RES to {from}"));
    }

    if !reservation.commit() {
        return Ok(());
    }
    diag_kad_event::buddy_request(
        diag_kad_event::KadBuddyRequestDecision::Accepted,
        from,
        diagnostic_state,
    );
    tracing::info!("accepted Kad buddy request from {from}; replied FINDBUDDY_RES");
    Ok(())
}

/// Inbound `KADEMLIA_FINDBUDDY_RES` (a candidate accepted our buddy request).
///
/// A UDP offer is a candidate until the TCP handshake proves the identity.
async fn handle_kad_find_buddy_res(
    runtime: &KadLocalStoreRuntime,
    from: SocketAddr,
    res: FindBuddyRes,
    links: &mut tokio::task::JoinSet<()>,
) {
    if !find_buddy_res_matches(runtime.dht.own_id(), res.buddy_id) {
        tracing::debug!("dropping Kad FINDBUDDY_RES from {from}: buddy_id echo mismatch");
        return;
    }
    let SocketAddr::V4(endpoint) = from else {
        return;
    };
    if res.tcp_port == 0
        || !runtime.dht.is_running()
        || runtime.network.ip_filter.is_filtered(*endpoint.ip())
        || runtime
            .transfer_runtime
            .ban_store()
            .is_banned(Some(*endpoint.ip()), Some(&res.client_hash.0))
    {
        return;
    }
    let (need, binding) = read_buddy_need(
        &runtime.dht,
        &runtime.reachability,
        &runtime.ed2k_listener,
        &runtime.server_state,
        &runtime.kad_firewall,
        &runtime.kad_buddy,
    )
    .await;
    let Some(binding) = binding.filter(|_| need.needs_buddy()) else {
        return;
    };
    let buddy = OutgoingBuddy {
        client_hash: res.client_hash,
        tcp_addr: SocketAddr::new(from.ip(), res.tcp_port),
        udp_addr: from,
        connect_options: res.connect_options.unwrap_or(0),
        acquired_at: OffsetDateTime::now_utc(),
    };
    let cancel = CancellationToken::new();
    {
        let mut state = runtime.kad_buddy.lock().await;
        if outgoing_buddy_binding(&runtime.dht, &runtime.reachability) != Some(binding)
            || !state.offer_outgoing_buddy(&buddy, binding, Instant::now())
        {
            return;
        }
        if let Some(previous) = runtime
            .buddy_link_cancel
            .lock()
            .unwrap()
            .replace(cancel.clone())
        {
            previous.cancel();
        }
    }
    links.spawn(run_outgoing_buddy_offers(
        runtime.clone(),
        buddy,
        cancel,
        binding,
    ));
}

async fn run_outgoing_buddy_offers(
    runtime: KadLocalStoreRuntime,
    mut buddy: OutgoingBuddy,
    cancel: CancellationToken,
    kad_binding: OutgoingBuddyBinding,
) {
    let network = &runtime.network;
    let binding =
        emulebb_ed2k::networking::EgressBinding::new(network.bind_ip, network.egress_route.clone());
    loop {
        let reask_handle = runtime.reask_handle.lock().unwrap().clone();
        let result = {
            let link = run_outbound_buddy_link(
                OutboundBuddyLinkOptions {
                    binding: binding.clone(),
                    buddy_addr: buddy.tcp_addr,
                    buddy_user_hash: buddy.client_hash.0,
                    buddy_connect_options: buddy.connect_options,
                    hello_identity: buddy_hello_identity(network, &runtime.reachability),
                    hello_udp_reachability: Some(PeerHelloUdpReachability::new(
                        runtime.dht.clone(),
                        runtime.reachability.clone(),
                        Arc::clone(&runtime.kad_firewall),
                        runtime
                            .dht
                            .bind_addr()
                            .map_or(network.kad_bind_addr.port(), |addr| addr.port()),
                    )),
                    dht: runtime.dht.clone(),
                    transfer_runtime: Arc::clone(&runtime.transfer_runtime),
                    callback_sessions: runtime.callback_sessions.clone(),
                    registry: runtime.buddy_registry.clone(),
                    reask_handle,
                    timeout: KAD_BUDDY_LINK_TIMEOUT,
                    cancel: cancel.clone(),
                },
                authorize_outgoing_buddy(&runtime, &buddy, &cancel, kad_binding),
            );
            tokio::pin!(link);
            tokio::select! {
                biased;
                () = wait_for_buddy_binding_change(&runtime, kad_binding) => {
                    cancel.cancel();
                    link.await
                }
                result = &mut link => result,
            }
        };
        let refused = matches!(&result, Ok(BuddyLinkEnd::CandidateRefused));
        let failed_before_end = refused || result.is_err();
        if let Err(error) = result {
            tracing::debug!(peer = %buddy.tcp_addr, "outbound Kad buddy link failed: {error:#}");
        }
        if complete_outgoing_buddy_link(
            &runtime.kad_buddy,
            &runtime.buddy_link_cancel,
            &runtime.buddy_manager_wake,
            &buddy,
            &cancel,
        )
        .await
        {
            return;
        }
        let mut state = runtime.kad_buddy.lock().await;
        let mut current_cancel = runtime.buddy_link_cancel.lock().unwrap();
        if current_cancel.as_ref() != Some(&cancel) {
            return;
        }
        if !failed_before_end
            || cancel.is_cancelled()
            || outgoing_buddy_binding(&runtime.dht, &runtime.reachability) != Some(kad_binding)
        {
            state.clear_outgoing_buddy();
            current_cancel.take();
            return;
        }
        let now = Instant::now();
        state.forget_failed_link(&buddy);
        if refused && runtime.dht.is_running() {
            state.record_outgoing_buddy_refusal(buddy.tcp_addr, kad_binding, now);
        }
        let Some(next) = state.next_outgoing_buddy_offer(
            buddy.tcp_addr,
            OffsetDateTime::now_utc(),
            kad_binding,
            now,
        ) else {
            current_cancel.take();
            return;
        };
        buddy = next;
    }
}

async fn wait_for_buddy_binding_change(
    runtime: &KadLocalStoreRuntime,
    binding: OutgoingBuddyBinding,
) {
    loop {
        let (need, current_binding) = read_buddy_need(
            &runtime.dht,
            &runtime.reachability,
            &runtime.ed2k_listener,
            &runtime.server_state,
            &runtime.kad_firewall,
            &runtime.kad_buddy,
        )
        .await;
        if current_binding != Some(binding) || !need.needs_buddy() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn authorize_outgoing_buddy(
    runtime: &KadLocalStoreRuntime,
    buddy: &OutgoingBuddy,
    cancel: &CancellationToken,
    binding: OutgoingBuddyBinding,
) -> Option<emulebb_ed2k::buddy_socket::OutboundBuddyToken> {
    let (need, current_binding) = read_buddy_need(
        &runtime.dht,
        &runtime.reachability,
        &runtime.ed2k_listener,
        &runtime.server_state,
        &runtime.kad_firewall,
        &runtime.kad_buddy,
    )
    .await;
    if current_binding != Some(binding) || !need.needs_buddy() {
        return None;
    }
    let IpAddr::V4(ip) = buddy.udp_addr.ip() else {
        return None;
    };
    let mut state = runtime.kad_buddy.lock().await;
    let current = runtime.buddy_link_cancel.lock().unwrap();
    if cancel.is_cancelled()
        || current.as_ref() != Some(cancel)
        || !runtime.dht.is_running()
        || outgoing_buddy_binding(&runtime.dht, &runtime.reachability) != Some(binding)
        || runtime.network.ip_filter.is_filtered(ip)
        || runtime
            .transfer_runtime
            .ban_store()
            .is_banned(Some(ip), Some(&buddy.client_hash.0))
        || !state.can_establish_outgoing_buddy(OffsetDateTime::now_utc(), binding)
    {
        return None;
    }
    let registry_token = runtime
        .buddy_registry
        .register_outbound(ip, buddy.client_hash.0);
    state.set_outgoing_buddy_with_lease(buddy.clone(), cancel.clone());
    state.remember_verified_link(&runtime.network, runtime.dht.own_id(), binding, buddy);
    set_live_hello_buddy_snapshot(
        HelloBuddySnapshot {
            ip,
            udp_port: buddy.udp_addr.port(),
        },
        cancel.clone(),
    );
    crate::diag_kad_event::buddy(true, buddy.udp_addr);
    Some(registry_token)
}

async fn complete_outgoing_buddy_link(
    kad_buddy: &Arc<Mutex<KadBuddyState>>,
    buddy_link_cancel: &Arc<std::sync::Mutex<Option<CancellationToken>>>,
    buddy_manager_wake: &Arc<tokio::sync::Notify>,
    buddy: &OutgoingBuddy,
    cancel: &CancellationToken,
) -> bool {
    {
        let mut state = kad_buddy.lock().await;
        let mut current_cancel = buddy_link_cancel.lock().unwrap();
        if current_cancel.as_ref() != Some(cancel) || !state.clear_outgoing_buddy_if(buddy) {
            return false;
        }
        current_cancel.take();
    }
    crate::diag_kad_event::buddy(false, buddy.tcp_addr);
    buddy_manager_wake.notify_one();
    true
}

/// Build the hello identity used by buddy links / callback completion, mirroring
/// the listener/server hello (advertised external ports + obfuscation options).
fn buddy_hello_identity(
    network: &Ed2kNetworkConfig,
    reachability: &ExternalReachability,
) -> Ed2kHelloIdentity {
    let reachability = reachability.snapshot();
    Ed2kHelloIdentity {
        advertisement: Arc::clone(&network.ed2k.advertisement),
        user_hash: network.user_hash,
        client_id: 0,
        tcp_port: reachability.advertised_tcp_port(network.listen_port),
        udp_port: reachability.gateway_udp_port(network.kad_bind_addr.port()),
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(network.ed2k.obfuscation_enabled),
        direct_udp_callback: false,
    }
}

/// Route a classic Kad callback to the current owner. The registry rechecks
/// the reservation, limiter and live destination before it queues any bytes.
fn handle_kad_callback_req(registry: &BuddySocketRegistry, from: SocketAddr, req: &CallbackReq) {
    use diag_kad_event::KadBuddyCallbackDecision as Decision;
    let (decision, target) = match from.ip() {
        IpAddr::V6(_) => (Decision::NonIpv4Requester, None),
        IpAddr::V4(ip) => match registry.relay_callback(req, ip) {
            Some(target) => (Decision::Relayed, Some(target)),
            None if registry.knows_inbound(req.buddy_id) => (Decision::HeldSocketUnavailable, None),
            None => (Decision::NoMatchingBuddy, None),
        },
    };
    diag_kad_event::buddy_callback(
        decision,
        from,
        req.buddy_id,
        &req.file_hash.to_string(),
        req.tcp_port,
        target,
    );
}

async fn record_kad_snoop_entry(snoop_queue: &Arc<Mutex<SnoopQueue>>, entry: SnoopEntry) {
    let logical_key = entry.logical_key().to_string();
    let outcome = snoop_queue.lock().await.record(entry);
    if outcome.is_new || outcome.hit_count <= 3 || outcome.hit_count % 10 == 0 {
        tracing::debug!(
            logical_key,
            hit_count = outcome.hit_count,
            queue_depth = outcome.queue_depth,
            family_queue_depth = outcome.family_queue_depth,
            "recorded Kad search demand"
        );
    }
}

fn local_share_from_summary(
    summary: emulebb_ed2k::ed2k_transfer::Ed2kLocalIngestSummary,
) -> LocalShare {
    LocalShare {
        ed2k_link: format_ed2k_file_link(
            &summary.display_name,
            summary.file_size,
            &summary.file_hash,
            Some(&summary.aich_root),
        ),
        hash: summary.file_hash,
        name: summary.display_name,
        size_bytes: summary.file_size,
        part_count: ed2k_part_count(summary.file_size),
        aich_root: summary.aich_root,
        path: summary.path,
        priority: "normal".to_string(),
        auto_upload_priority: false,
        all_time_uploaded_bytes: 0,
        all_time_upload_requests: 0,
        all_time_upload_accepts: 0,
        comment: String::new(),
        rating: 0,
    }
}

const ED2K_DOWNLOAD_KAD_SOURCE_CAP: usize = 64;
const ED2K_DOWNLOAD_KAD_SOURCE_TIMEOUT_FLOOR_SECS: u64 = 45;
const ED2K_DOWNLOAD_KAD_SOURCE_RETRY_DELAY_MS: u64 = 500;
const ED2K_DOWNLOAD_KAD_SOURCE_QUIET_DELAY_MS: u64 = 750;
const ED2K_DOWNLOAD_SOURCE_REQUERY_ROUNDS: usize = 2;
const ED2K_DOWNLOAD_SOURCE_REQUERY_DELAY_SECS: u64 = 5;

/// A server LowID carries a client number in the address field. Filter the
/// actual callback socket on admission. Kad routes can carry a real peer IP.
fn source_allowed_by_policy(
    source: &Ed2kFoundSource,
    filter: &emulebb_ed2k::ipfilter::IpFilter,
    bans: &emulebb_ed2k::ban_store::BanStore,
) -> bool {
    let ip = (!source.low_id || source.source_server.is_none()).then_some(source.ip);
    !ip.is_some_and(|ip| filter.is_filtered(ip)) && !bans.is_banned(ip, source.user_hash.as_ref())
}

fn ed2k_download_state_without_sources(file_size: u64) -> &'static str {
    if file_size == 0 {
        "queued"
    } else {
        "downloading"
    }
}

/// Startup download hydration pacing. Let the post-connect startup burst (large
/// shared-library reload, publish) settle before adding download load, then stagger
/// each resumed download so a big backlog does not thunder-herd the state lock /
/// source coordinator and starve REST (a 39-download all-at-once resume wedged the
/// control plane in a live test).
/// Parse a REST-surface IP string (the `Upload.address` / `DownloadSource.ip`
/// fields) into an `Ipv4Addr` for the ban store. Returns `None` when the value
/// is empty or not a dialable IPv4 (e.g. a LowID client-id), so the ban falls
/// back to the user-hash key alone.
fn parse_ban_ip(ip: &str) -> Option<Ipv4Addr> {
    ip.trim()
        .parse::<Ipv4Addr>()
        .ok()
        .filter(|ip| !ip.is_unspecified())
}

/// Parse a 32-char lowercase-hex user-hash string into the 16-byte key used by
/// the ban store. Returns `None` for a missing/malformed hash so the ban falls
/// back to the IP key alone.
fn parse_ban_hash(user_hash: Option<&str>) -> Option<[u8; 16]> {
    let hash = user_hash?;
    let bytes = hex::decode(hash).ok()?;
    <[u8; 16]>::try_from(bytes.as_slice()).ok()
}

fn normalize_user_hash(user_hash: &str) -> Result<String> {
    ensure!(
        user_hash.len() == 32
            && user_hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "userHash must be a 32-character lowercase hex string"
    );
    Ok(user_hash.to_string())
}

fn normalize_friend_name(name: Option<&str>) -> Result<String> {
    let name = name.unwrap_or_default();
    ensure!(
        !name.chars().any(char::is_control),
        "name must be valid UTF-8 without control characters"
    );
    ensure!(
        name.encode_utf16().count() <= 128,
        "name must be at most 128 characters"
    );
    Ok(name.to_string())
}

fn ed2k_part_count(size_bytes: u64) -> u32 {
    if size_bytes == 0 {
        0
    } else {
        size_bytes.div_ceil(ED2K_PART_SIZE) as u32
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedEd2kLink {
    file_hash: String,
    name: String,
    size_bytes: Option<u64>,
    aich_root: Option<[u8; 20]>,
    md4_part_hashes: Vec<[u8; 16]>,
    sources: Vec<emulebb_ed2k::Ed2kFileLinkSourceHint>,
}

/// Validate an external file-link handoff without opening a profile or queuing work.
/// Transfer creation remains an explicit, separately authenticated operation.
pub fn validate_ed2k_file_link(link: &str) -> Result<()> {
    parse_ed2k_link(link).map(|_| ())
}

const MAX_ED2K_LINK_CHARACTERS: usize = 2048;

/// Recognize a file URI prefix before any field validation.
fn ed2k_file_link_body(link: &str) -> Option<&str> {
    let (_, rest) = link
        .split_once("://")
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("ed2k"))?;
    rest.strip_prefix("|file|")
}

fn parse_ed2k_link(link: &str) -> Result<ParsedEd2kLink> {
    ensure!(
        link.chars().take(MAX_ED2K_LINK_CHARACTERS + 1).count() <= MAX_ED2K_LINK_CHARACTERS
            && !link
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '\u{feff}'),
        "ED2K file link must be bounded and contain no whitespace or controls"
    );
    let parts = ed2k_file_link_body(link)
        .and_then(|rest| rest.strip_suffix("|/"))
        .ok_or_else(|| anyhow::anyhow!("invalid ED2K link"))?
        .split('|')
        .collect::<Vec<_>>();
    ensure!(parts.len() >= 3, "invalid ED2K file link");
    let name = percent_encoding::percent_decode_str(parts[0])
        .decode_utf8()
        .context("ED2K file name is not valid UTF-8")?;
    ensure!(
        !name.trim().is_empty() && !name.chars().any(char::is_control),
        "invalid ED2K file name"
    );
    let file_hash: Ed2kHash = parts[2].parse().context("invalid ED2K file hash")?;
    let size_bytes = if parts[1].is_empty() {
        None
    } else {
        let size = parts[1].parse::<u64>().context("invalid ED2K file size")?;
        ensure!(
            (1..=emulebb_metadata::ED2K_MAX_FILE_SIZE).contains(&size),
            "unsupported ED2K download size"
        );
        Some(size)
    };
    let sections = &parts[3..];
    let file_hash = file_hash.to_string();
    let md4_part_hashes = size_bytes
        .and_then(|size| parse_ed2k_link_md4_hashset(sections, &file_hash, size))
        .unwrap_or_default();
    Ok(ParsedEd2kLink {
        file_hash,
        name: name.into_owned(),
        size_bytes,
        aich_root: parse_ed2k_link_aich_root(sections.iter().copied())?,
        md4_part_hashes,
        sources: parse_ed2k_link_sources(sections.iter().copied()),
    })
}

fn parse_ed2k_link_md4_hashset(
    sections: &[&str],
    file_hash: &str,
    size: u64,
) -> Option<Vec<[u8; 16]>> {
    use emulebb_ed2k::ed2k_transfer::{expected_md4_hash_count, validate_md4_hashset};

    let mut hints = sections
        .iter()
        .filter_map(|section| section.strip_prefix("p="));
    let encoded = hints.next()?;
    if hints.next().is_some() {
        return None;
    }
    let count = usize::from(expected_md4_hash_count(size).ok()?);
    let hashes = encoded.split(':');
    if count == 0 || hashes.clone().count() != count {
        return None;
    }
    let mut part_hashes = Vec::with_capacity(count);
    for hash in hashes {
        let mut digest = [0; 16];
        hex::decode_to_slice(hash, &mut digest).ok()?;
        part_hashes.push(digest);
    }
    validate_md4_hashset(file_hash, &part_hashes).ok()?;
    Some(part_hashes)
}

fn parse_ed2k_link_aich_root<'a>(
    sections: impl Iterator<Item = &'a str>,
) -> Result<Option<[u8; 20]>> {
    let mut root = None;
    for section in sections {
        let Some(encoded) = section.strip_prefix("h=") else {
            continue;
        };
        anyhow::ensure!(root.is_none(), "duplicate ED2K AICH root section");
        let encoded = encoded.to_ascii_uppercase();
        let decoded = data_encoding::BASE32_NOPAD
            .decode(encoded.as_bytes())
            .context("invalid ED2K AICH root")?;
        root = Some(
            decoded
                .try_into()
                .map_err(|_| anyhow::anyhow!("ED2K AICH root must decode to 20 bytes"))?,
        );
    }
    Ok(root)
}

fn parse_ed2k_link_sources<'a>(
    sections: impl Iterator<Item = &'a str>,
) -> Vec<emulebb_ed2k::Ed2kFileLinkSourceHint> {
    use emulebb_ed2k::{Ed2kFileLinkSourceHint, parse_ed2k_file_link_source_hint};

    let mut sources: Vec<Ed2kFileLinkSourceHint> = Vec::new();
    for section in sections {
        let Some(rest) = section.strip_prefix("sources,") else {
            continue;
        };
        for item in rest.split(',') {
            let Some(hint) = parse_ed2k_file_link_source_hint(item) else {
                continue;
            };
            if let Some(existing) = sources
                .iter_mut()
                .find(|source| source.host == hint.host && source.tcp_port == hint.tcp_port)
            {
                if existing.user_hash.is_none() && hint.user_hash.is_some() {
                    existing.user_hash = hint.user_hash;
                    existing.connect_options = hint.connect_options;
                } else if existing.connect_options.is_none() {
                    existing.connect_options = hint.connect_options;
                }
            } else {
                sources.push(hint);
            }
        }
    }
    sources
}

fn should_retry_download_attempt_state(state: &str) -> bool {
    matches!(state, "downloading" | "queued")
}

/// Reusing a live TCP connection must respect the target job's NNP hold.
fn eligible_a4af_target<'a>(
    state: &'a CoreState,
    source: &Ed2kFoundSource,
    hash: Ed2kHash,
    now: Instant,
) -> Option<&'a Transfer> {
    let target = state.transfers.get(&hash)?;
    (should_retry_download_attempt_state(&target.state)
        && state
            .download_source_registry
            .nnp_hold_remaining(now, source, target.id)
            .is_none())
    .then_some(target)
}

/// Select ordinary wanted work by remaining bytes, then creation order. Borrow
/// candidates and reject stopped/terminal jobs before choosing or copying one.
fn wanted_a4af_swap_target(
    state: &CoreState,
    source: &Ed2kFoundSource,
    current_file_hash: Ed2kHash,
) -> Option<Transfer> {
    let now = tokio::time::Instant::now().into_std();
    state
        .download_source_registry
        .swap_targets_for_peer(source, current_file_hash)
        .filter_map(|candidate| eligible_a4af_target(state, source, candidate.file_hash, now))
        .min_by_key(|target| {
            (
                target.size_bytes.saturating_sub(target.completed_bytes),
                target.id,
            )
        })
        .cloned()
}

/// Case-insensitive check that `path` resides within `dir`, tolerating the
/// `\\?\` verbatim long-path prefix and `/` vs `\` separators that share/ingest
/// paths carry on Windows. Used to classify a transfer as a download (its file
/// is in the incoming dir) vs a pure share.
fn path_is_within(path: &str, dir: &std::path::Path) -> bool {
    fn norm(s: &str) -> String {
        s.strip_prefix(r"\\?\")
            .unwrap_or(s)
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    }
    let base = norm(&dir.display().to_string());
    if base.is_empty() {
        return false;
    }
    let candidate = norm(path);
    candidate == base || candidate.starts_with(&format!("{base}\\"))
}

#[cfg(test)]
fn unique_runtime_dir(name: &str) -> PathBuf {
    reserve_runtime_dir(name).expect("reserve a private runtime directory")
}

fn reserve_runtime_dir(name: &str) -> std::io::Result<PathBuf> {
    let root = rust_test_tmp_root();
    if !root.is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "runtime scratch must be absolute",
        ));
    }
    std::fs::create_dir_all(&root)?;
    let id = uuid::Uuid::new_v4().simple();
    let path = root.join(format!("emulebb-rust-{name}-{id}"));
    // A collision never authorizes cleanup of an existing profile.
    std::fs::create_dir(&path)?;
    Ok(path)
}

fn rust_test_tmp_root() -> std::path::PathBuf {
    if let Some(root) = std::env::var_os("EMULEBB_RUST_TEST_SCRATCH") {
        return std::path::PathBuf::from(root);
    }
    std::env::var_os("EMULEBB_WORKSPACE_OUTPUT_ROOT")
        .map(std::path::PathBuf::from)
        .map(|root| root.join("tmp").join("emulebb-rust-tests"))
        .unwrap_or_else(|| std::env::temp_dir().join("emulebb-rust-tests"))
}

fn connected_server_keyword_search_timeout(config: &Ed2kRuntimeConfig) -> Duration {
    // WHY: eMuleBB MFC arms `TimerServerTimeout` for 50 seconds before a silent
    // connected server search falls through to the global UDP walk.
    Duration::from_secs(
        config
            .connect_timeout_secs
            .max(ED2K_LOCAL_SERVER_SEARCH_TIMEOUT_SECS),
    )
}

#[cfg(test)]
mod tests;
