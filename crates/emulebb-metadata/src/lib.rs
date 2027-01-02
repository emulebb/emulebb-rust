#![forbid(unsafe_code)]

//! SQLite metadata store for the Rust eMuleBB client.

/// Maximum file size accepted by the stock eMule client (256 GiB).
pub const ED2K_MAX_FILE_SIZE: u64 = 1 << 38;

mod aich_recovery_store;
mod app_settings_store;
pub use app_settings_store::{
    MetadataAppSettings, MetadataSettingsWriteError, PreparedAppSettings,
    validate_settings_storage_paths,
};
mod content_identity;
mod content_observation_model;
mod content_observation_store;
pub use content_observation_model::{
    CONTENT_OBSERVATION_BATCH_BYTES, CONTENT_OBSERVATION_BATCH_ITEMS, MetadataContentClaim,
    MetadataContentMetadata, MetadataContentObservation, MetadataContentObservationEvent,
    MetadataContentObservationPage, MetadataContentObservationReceipt,
    MetadataObservationCommitUncertain, MetadataObservationOrigin,
};
mod download_availability;
pub use download_availability::{
    AvailabilitySource, DownloadAdmissionEvidence, DownloadAichClaim,
    DownloadAvailabilityAdmission, LocalContentAvailability, MetadataAvailabilityCandidate,
    MetadataAvailabilityChanged, MetadataAvailabilityCut, MetadataAvailabilityStep,
    MetadataLocalContentChoiceRequired,
};
mod delivery_exclusion_store;
mod discovery_store;
mod download_cleanup_store;
pub use download_cleanup_store::MetadataDownloadCleanupSnapshot;
mod download_evidence_model;
mod download_evidence_store;
mod download_execution_store;
mod download_hash_store;
mod download_job_model;
mod download_job_query;
pub use download_job_query::{
    CurrentDownloadContent, DOWNLOAD_CHANGE_BATCH_LIMIT, DOWNLOAD_CONTENT_PAGE_LIMIT,
    DownloadContentHead, DownloadContentPage, DownloadJobCounts, DownloadJobPage, DownloadJobQuery,
    DownloadJobView, RememberedDownloadPage,
};
mod download_browse_store;
mod download_job_store;
mod file_upload_statistics;
pub use file_upload_statistics::{
    FILE_UPLOAD_CAPTURE_BATCH, MetadataFileUploadCapture, MetadataFileUploadStatistics,
};
mod download_patch_store;
pub use download_browse_store::{
    MetadataDownloadDetail, MetadataDownloadPart, MetadataDownloadPartPage,
    MetadataDownloadVerifiedParts,
};
pub use download_patch_store::{
    DownloadPatchError, MetadataDownloadPatch, MetadataDownloadPatched,
};
mod download_payload_store;
mod download_peer_store;
pub use download_payload_store::{MetadataDownloadPayload, MetadataDownloadPayloadPage};
mod download_progress_store;
mod download_storage_exclusion;
pub use download_execution_store::{
    MetadataDownloadExecutionHeader, MetadataDownloadExecutionRow, MetadataDownloadGeometry,
};
pub use download_job_model::{
    DownloadIntent, DownloadJobAdmission, DownloadJobRecord, DownloadJobRequest,
    DownloadJobStorage, DownloadJobStorageFailure, DownloadJobStorageFailureOutcome,
    DownloadSourceId, JobId, JobToken,
};
pub use download_peer_store::hostname::{
    MAX_DOWNLOAD_HOSTNAME_HINTS, MetadataDownloadHostnameHint,
};
pub use download_peer_store::{
    DownloadDiscoverySource, DownloadRouteSource, MetadataDiscoveredSource,
    MetadataDownloadAvailabilityQuery, MetadataDownloadCommentEntry, MetadataDownloadCommentPage,
    MetadataDownloadInitialPeers, MetadataDownloadNameEntry, MetadataDownloadPeerChange,
    MetadataDownloadPeerDelta, MetadataDownloadScarcityQuery, MetadataDownloadSourceAvailability,
    MetadataDownloadSourceEndpoint, MetadataDownloadSourceEntry, MetadataDownloadSourcePage,
    MetadataDownloadSourceRoute,
};
mod identity_model;
mod identity_store;
mod kad_buddy_store;
mod kad_publish_model;
mod kad_publish_store;
mod kad_routing_store;
mod library_policy_store;
mod peer_browse_store;
pub use peer_browse_store::{
    KnownPeer, PeerBrowseAttempt, PeerBrowseMetadata, PeerBrowseSnapshot, PeerBrowseSnapshotRow,
    PeerBrowseStatus, SavedPeerBrowse, SavedPeerFile,
};
mod library_projection;
pub use library_projection::MetadataShareCatalogRevision;
mod library_query;
pub use library_query::{
    LibraryFileQuery, LibraryFileSort, LibraryFileView, MetadataLibraryCursorExpired,
    MetadataLibraryFile, MetadataLibraryFileDetail, MetadataLibraryFilePage,
};
mod library_read_store;
pub use library_policy_store::{
    LibraryPolicyCommitUncertain, LibraryTagError, MetadataLibraryTag, MetadataLibraryTagPage,
};
pub use library_read_store::{
    LIBRARY_READ_MAX_BYTES, MetadataLibraryLocation, MetadataLibraryLocationPage,
};
mod local_catalog;
pub use local_catalog::{
    MetadataPartialOffer, MetadataPeerBrowseFile, MetadataPeerBrowseView,
    MetadataVerifiedShareBatch, normalize_library_search,
};
mod upload_read_store;
pub use upload_read_store::{
    MetadataUploadFileBatch, MetadataUploadFileSummary, UPLOAD_FILE_BATCH_BYTES,
};
mod local_file_store;
mod local_ingest_store;
pub use local_ingest_store::{
    MetadataIngestCommit, MetadataIngestCommitUncertain, MetadataIngestJob,
    MetadataIngestJobChanged, MetadataIngestPathChanged, MetadataIngestProjection,
    MetadataIngestRoot, MetadataLocalIngestContent, MetadataLocalShareIntent,
};
mod library_scan_store;
mod model;
mod nat_port_hint_store;
mod native_file;
mod native_path;
mod peer_model;
mod peer_store;
mod profile_import;
mod profile_model;
mod profile_ownership;
mod profile_store;
mod server_mutation;
mod server_query;
pub use server_mutation::{
    MetadataServerCreate, MetadataServerImport, MetadataServerUpdate, ServerEndpointConflict,
};
pub use server_query::{
    MetadataServerPage, MetadataServerQuery, MetadataServerReadError, MetadataServerRecord,
    MetadataServerSummary, SERVER_READ_MAX_BYTES,
};
mod schema;
mod schema_validation;
mod search_model;
mod search_store;
mod shared_membership_store;
pub use library_scan_store::{MetadataRootScanWatermark, RootScanSuperseded};
pub use shared_membership_store::{MetadataScanFile, MetadataScanInventory};
mod snapshot;
mod sql_value;
mod store;
mod text;
mod transfer_model;
mod transfer_store;
mod transfer_validation;
mod upload_priority;
mod upload_wait_store;

pub use aich_recovery_store::MetadataAichRecoverySet;
pub use delivery_exclusion_store::DeliveryReservationScan;
pub use discovery_store::{DiscoveryDomain, DiscoveryInitializationStatus};
pub use download_evidence_model::{
    MetadataCurrentSharedFile, MetadataDownloadContentVerification, MetadataSharedCopyCandidate,
};
pub use download_job_store::{
    DownloadJobCommitUncertain, MetadataCategoryStorage, MetadataStorageInventory,
    MetadataStorageInventoryTooLarge,
};
pub use identity_model::MetadataLocalIdentity;
pub use identity_store::KadNodeId;
pub use kad_buddy_store::KadBuddyCandidate;
pub use kad_publish_model::{
    KAD_KEYWORD_LOAD_DEFERRAL_LIMIT, MetadataKadKeywordLoadDeferral, MetadataKadKeywordPublish,
    MetadataKadNotePublish, MetadataKadOutboundKeyword, MetadataKadOutboundPublish,
    MetadataKadOutboundPublishKey, MetadataKadOutboundPublishSchedule, MetadataKadPublishCache,
    MetadataKadPublishChange, MetadataKadPublishFamily, MetadataKadPublishKey,
    MetadataKadSourcePublish, MetadataKadSourceReachability, MetadataKadSourceRoute,
};
pub use kad_routing_store::{
    KAD_ROUTING_MAX_CONTACTS, KadRoutingContact, KadRoutingContactType, KadRoutingSnapshot,
};
pub use local_file_store::{
    MetadataCatalogRebuildRow, MetadataContentConflict, MetadataContentEdit,
    MetadataLocalFileInstance, MetadataLocalReloadEntry, MetadataLocalShareEntry,
    MetadataSharedFileCursor, MetadataSharedFilePage, MetadataSharedFileQuery,
    MetadataVerifiedLocalContent,
};
pub use model::{
    MetadataIndexedFile, MetadataIndexedFileOrigin, MetadataLibraryRoot, MetadataLibraryRootDelete,
    MetadataLibraryRootPage, MetadataSharedDirectoryRoot,
};
pub use nat_port_hint_store::{NatHintTransport, NatPortHint};
pub use native_file::{
    NativeFileFingerprint, NativeFileIdentity, NativeFileIdentityEvidence, NativeFileTimestamp,
};
pub use native_path::NativePath;
pub use peer_model::{
    MetadataPeerCredit, MetadataPeerCreditDelta, has_usable_peer_user_hash,
    normalize_peer_file_rating,
};
pub use peer_store::{
    MetadataFileUploadDelta, MetadataFileUploadSnapshot, MetadataFileUploadTotals,
};
pub use profile_model::{MetadataCategory, MetadataFriend, MetadataServer};
pub use profile_ownership::ProfileLeaseGuard;
pub use profile_store::{FriendWriteTiming, MetadataCategoryDeletion, valid_category_name};
pub use schema::{SCHEMA_ID, SCHEMA_SQL, SCHEMA_VERSION};
pub use search_model::{
    MetadataResolvedSearchMethod, MetadataSearchData, MetadataSearchDownloadSeed,
    MetadataSearchHeader, MetadataSearchLocalEvidence, MetadataSearchNameQuality,
    MetadataSearchNameVote, MetadataSearchObservationScope, MetadataSearchPage,
    MetadataSearchProjection, MetadataSearchPublication, MetadataSearchResultFields,
    MetadataSearchResultHeader, MetadataSearchResultObservation, MetadataSearchResultSort,
    MetadataSearchResultSummary, MetadataSearchResultsQuery, MetadataSearchSortOrder,
    MetadataSearchSpec, MetadataSearchStatus, MetadataSearchTransition,
    MetadataSearchTransitionReceipt, MetadataSortedSearchResults, MetadataTitleConflict,
    MissingSearchParent,
};
pub use search_store::{MetadataSearchCommitUncertain, normalized_search_query};
pub use shared_membership_store::ObservedRootChanged;
pub use store::{
    InitialProfileStorage, MetadataStore, SharedIgnoreCommitUncertain, SharedIgnoreEdit,
    SharedIgnorePolicyChanged, SharedIgnoreSnapshot,
};
pub use text::{canonical_profile_filename, normalize_search_text};
pub use transfer_model::{
    Ed2kAichRootOrigin, MetadataDeliveryOutputReservation, MetadataDownloadJobPublication,
    MetadataDownloadRetirement, MetadataFileImportRecord, MetadataPartialShare,
    MetadataSharedSourceFailure, MetadataTransferAichIdentity, MetadataTransferCatalogEntry,
    MetadataTransferCounts, MetadataTransferDeletionTombstone,
    MetadataTransferDeletionTombstonePhase, MetadataTransferDeliveryAttempt,
    MetadataTransferDeliveryAttemptPhase, MetadataTransferDeliveryOwnership,
    MetadataTransferDeliveryState, MetadataTransferDirectoryDeletionAuthority,
    MetadataTransferFileNameObservation, MetadataTransferManifest, MetadataTransferMediaMetadata,
    MetadataTransferPiece, MetadataTransferPublishEntry, MetadataTransferRange,
    MetadataTransferSource, TransferDeletionRequestOutcome, TransferRetirementRequestOutcome,
};
pub use transfer_store::{DownloadDeliveryDestination, DownloadDeliveryDestinationChanged};

pub use download_hash_store::MetadataDownloadAichState;
pub use upload_priority::UploadPriority;
pub use upload_wait_store::{MAX_UPLOAD_WAIT_OBSERVATIONS, MetadataUploadWaitObservation};
