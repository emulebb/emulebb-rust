use std::path::PathBuf;

use crate::{DownloadIntent, JobId, JobToken, NativeFileFingerprint, NativeFileIdentity};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataTransferDeliveryState {
    Pending,
    Delivered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataTransferDeliveryAttemptPhase {
    Prepared,
    Staged,
    Published,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataTransferDeliveryOwnership {
    None,
    Owned,
    Unowned,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataTransferDeliveryAttempt {
    pub job_id: JobId,
    pub file_hash: String,
    pub attempt_id: Uuid,
    pub phase: MetadataTransferDeliveryAttemptPhase,
    pub target_path: PathBuf,
    pub staging_path: PathBuf,
    pub staging_fingerprint: Option<NativeFileFingerprint>,
    pub published_fingerprint: Option<NativeFileFingerprint>,
    pub created_at_s: i64,
    pub updated_at_s: i64,
}

/// Immutable exclusion authority; retain this exact snapshot across cleanup I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataDeliveryOutputReservation {
    pub originating_job_id: JobId,
    pub reservation_id: Uuid,
    pub path: PathBuf,
    pub parent_identity: NativeFileIdentity,
    /// Exclusion only; never grants permission to delete the output.
    pub output_identity: Option<NativeFileIdentity>,
    pub secondary_identity: Option<NativeFileIdentity>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataTransferDeletionTombstonePhase {
    Prepared,
    Moved,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataTransferDeletionTombstone {
    pub job_id: JobId,
    pub file_hash: String,
    pub tombstone_id: Uuid,
    pub phase: MetadataTransferDeletionTombstonePhase,
    pub original_path: PathBuf,
    pub tombstone_path: PathBuf,
    pub source_fingerprint: NativeFileFingerprint,
    pub moved_fingerprint: Option<NativeFileFingerprint>,
    pub created_at_s: i64,
    pub updated_at_s: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataTransferDirectoryDeletionAuthority {
    pub identity: NativeFileIdentity,
    pub marker_id: Uuid,
}

/// Exact persisted internal cleanup intent. Paths alone never grant deletion
/// authority; an unestablished allocation must preserve any existing objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataDownloadRetirement {
    pub job_id: JobId,
    pub source_path: Option<PathBuf>,
    pub target_path: Option<PathBuf>,
    pub authority: Option<MetadataTransferDirectoryDeletionAuthority>,
}

/// Provenance of a transfer's AICH root, including job-scoped network consensus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ed2kAichRootOrigin {
    LocalComputed,
    OperatorLink,
    StockImport,
    NetworkConsensus,
}

/// Origins that can be stored with accepted content identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AcceptedAichRootOrigin {
    LocalComputed,
    OperatorLink,
    StockImport,
}

impl Ed2kAichRootOrigin {
    pub(crate) const fn accepted(self) -> Option<AcceptedAichRootOrigin> {
        match self {
            Self::LocalComputed => Some(AcceptedAichRootOrigin::LocalComputed),
            Self::OperatorLink => Some(AcceptedAichRootOrigin::OperatorLink),
            Self::StockImport => Some(AcceptedAichRootOrigin::StockImport),
            Self::NetworkConsensus => None,
        }
    }

    const fn sql_token(self) -> &'static str {
        match self {
            Self::LocalComputed => "local_computed",
            Self::OperatorLink => "operator_link",
            Self::StockImport => "stock_import",
            Self::NetworkConsensus => "network_consensus",
        }
    }
}

impl rusqlite::ToSql for Ed2kAichRootOrigin {
    fn to_sql(&self, assignment: rusqlite::types::Assign<'_>) -> rusqlite::Result<()> {
        assignment.assign_transient_text(self.sql_token())
    }
}

impl rusqlite::types::FromSql for Ed2kAichRootOrigin {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        let token = value.as_str()?;
        match token {
            "local_computed" => Ok(Self::LocalComputed),
            "operator_link" => Ok(Self::OperatorLink),
            "stock_import" => Ok(Self::StockImport),
            "network_consensus" => Ok(Self::NetworkConsensus),
            _ => Err(rusqlite::types::FromSqlError::other(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid AICH origin {token:?}"),
            ))),
        }
    }
}

impl From<AcceptedAichRootOrigin> for Ed2kAichRootOrigin {
    fn from(origin: AcceptedAichRootOrigin) -> Self {
        match origin {
            AcceptedAichRootOrigin::LocalComputed => Self::LocalComputed,
            AcceptedAichRootOrigin::OperatorLink => Self::OperatorLink,
            AcceptedAichRootOrigin::StockImport => Self::StockImport,
        }
    }
}

impl rusqlite::ToSql for AcceptedAichRootOrigin {
    fn to_sql(&self, assignment: rusqlite::types::Assign<'_>) -> rusqlite::Result<()> {
        Ed2kAichRootOrigin::from(*self).to_sql(assignment)
    }
}

impl rusqlite::types::FromSql for AcceptedAichRootOrigin {
    fn column_result(value: rusqlite::types::ValueRef<'_>) -> rusqlite::types::FromSqlResult<Self> {
        <Ed2kAichRootOrigin as rusqlite::types::FromSql>::column_result(value)?
            .accepted()
            .ok_or_else(|| {
                rusqlite::types::FromSqlError::other(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "AICH origin is job-scoped",
                ))
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataTransferAichIdentity {
    pub root: Option<String>,
    pub origin: Option<Ed2kAichRootOrigin>,
    pub generation: u64,
}

/// Durable output-deletion authorization and its effect on job visibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDeletionRequestOutcome {
    Ineligible,
    NewlyRemoved,
    AlreadyRemoved,
}

impl TransferDeletionRequestOutcome {
    pub fn accepted(self) -> bool {
        self != Self::Ineligible
    }
}

/// SQL result of a generation-fenced request to finalize delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferRetirementRequestOutcome {
    Ineligible,
    Finalized,
    AlreadyFinalized,
}

impl TransferRetirementRequestOutcome {
    pub fn accepted(self) -> bool {
        self != Self::Ineligible
    }
}

/// Small canonical state needed when publishing a transfer's shared entry.
/// Progress geometry remains owned by the exact execution's I/O fence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataDownloadJobPublication {
    pub identity: MetadataTransferAichIdentity,
    pub sharing_enabled: bool,
    pub display_name: String,
    pub upload_priority: String,
    pub auto_upload_priority: bool,
    pub comment: String,
    pub rating: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataTransferManifest {
    pub token: JobToken,
    pub file_hash: String,
    pub display_name: String,
    pub expected_size_bytes: Option<u64>,
    pub piece_size: u64,
    pub completed: bool,
    pub final_rehash_pending: bool,
    pub md4_hashset_acquired: bool,
    pub md4_hashset: Vec<String>,
    pub aich_hashset_acquired: bool,
    pub aich_root: Option<String>,
    pub aich_root_origin: Option<Ed2kAichRootOrigin>,
    pub aich_trust_generation: u64,
    pub aich_hashset: Vec<String>,
    pub verified_ranges: Vec<MetadataTransferRange>,
    pub pieces: Vec<MetadataTransferPiece>,
    pub upload_priority: String,
    pub auto_upload_priority: bool,
    pub comment: String,
    pub rating: u8,
    pub category_id: Option<i64>,
    pub intent: DownloadIntent,
    pub transfer_row_removed: bool,
    /// Explicit lifecycle for materializing a download outside the internal
    /// piece store. This is independent from temporary completion/rehash state.
    pub delivery_state: MetadataTransferDeliveryState,
    pub delivery_ownership: MetadataTransferDeliveryOwnership,
    /// Absolute path the completed payload was materialized to by its canonical
    /// name, or `None` until the transfer is delivered. Persisted on the
    /// `download_jobs` row to make finished-file delivery idempotent across restarts.
    pub delivered_path: Option<PathBuf>,
    /// Native file identity, size, and timestamps captured at delivery.
    pub source_fingerprint: Option<NativeFileFingerprint>,
    /// Native identity baseline for the canonical internal payload after a
    /// successful whole-file ED2K verification.
    pub payload_fingerprint: Option<NativeFileFingerprint>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataTransferFileNameObservation {
    pub source_ip: Option<String>,
    pub source_tcp_port: Option<u16>,
    pub user_hash: Option<String>,
    pub client_software: String,
    pub origin: String,
    pub reporter_endpoint: Option<String>,
    pub raw_name: String,
    pub normalized_name: String,
    pub observed_at_s: i64,
}

/// Compact bounded transfer state used to preserve partial exchange.
#[derive(Debug, Clone)]
pub struct MetadataPartialShare {
    pub job_token: JobToken,
    pub file_hash: String,
    pub display_name: String,
    pub file_size: u64,
    pub aich_root: Option<String>,
    pub upload_priority: String,
    pub auto_upload_priority: bool,
    pub comment: String,
    pub rating: u8,
    pub ranges: Vec<MetadataTransferRange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataTransferCatalogEntry {
    pub file_hash: String,
    pub display_name: String,
    pub file_size: u64,
    pub part_count: u32,
    pub aich_root: Option<String>,
    pub upload_priority: String,
    pub auto_upload_priority: bool,
    pub comment: String,
    pub rating: u8,
    pub all_time_uploaded_bytes: u64,
    pub all_time_upload_requests: u64,
    pub all_time_upload_accepts: u64,
    pub last_upload_requested_at_s: Option<i64>,
    /// Best persisted payload path for rebuilding non-durable derived metadata.
    pub media_path: Option<PathBuf>,
    pub media: MetadataTransferMediaMetadata,
}

/// Persisted derived media tags for a completed shared payload.
///
/// The file hash is the content identity, so a non-zero extractor version makes
/// even an all-empty result a valid cache hit. This prevents warm startup from
/// reopening every shared payload merely to rediscover that it is not a media
/// file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetadataTransferMediaMetadata {
    pub artist: String,
    pub album: String,
    pub title: String,
    pub length_seconds: u32,
    pub bitrate_kbps: u32,
    pub codec: String,
    pub extractor_version: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MetadataTransferCounts {
    pub completed: usize,
    pub total: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataTransferPublishEntry {
    pub file_hash: String,
    pub display_name: String,
    pub file_size: u64,
    pub aich_root: Option<String>,
    pub upload_priority: String,
    pub auto_upload_priority: bool,
    pub session_uploaded_bytes: u64,
    pub session_request_count: u64,
    pub session_accept_count: u64,
    pub all_time_uploaded_bytes: u64,
    pub all_time_upload_requests: u64,
    pub all_time_upload_accepts: u64,
    pub last_upload_requested_at_s: Option<i64>,
    pub comment: String,
    pub rating: u8,
}

/// A parsed stock hash record passed to an explicit live import operation.
/// This is an input value, never a persistent staging row or runtime lookup.
/// The caller must verify its file metadata and capture a native fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataFileImportRecord {
    pub file_hash: String,
    pub display_name: String,
    pub file_size: u64,
    pub modified_s: i64,
    pub md4_hashset: Vec<String>,
    pub aich_root: Option<String>,
    pub aich_hashset: Vec<String>,
    pub upload_priority: String,
    pub auto_upload_priority: bool,
    pub all_time_uploaded_bytes: u64,
    pub all_time_upload_requests: u64,
    pub all_time_upload_accepts: u64,
    pub last_upload_requested_at_s: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataSharedSourceFailure {
    pub source_path: PathBuf,
    pub file_size: u64,
    pub source_fingerprint: Option<NativeFileFingerprint>,
    pub reason: String,
    pub created_at_s: i64,
    pub updated_at_s: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataTransferPiece {
    pub piece_index: u32,
    pub state: String,
    pub prefix_bytes: u64,
    /// Unique bytes present, including noncontiguous bitmap blocks. Derived by
    /// the protocol owner and persisted for constant-cost job aggregation.
    pub present_bytes: u64,
    /// Lowercase-hex packed per-part block presence bitmap, or `None` when the
    /// part's present blocks are simply the contiguous prefix up to
    /// `prefix_bytes` (contiguous fast path).
    pub block_bitmap: Option<String>,
    /// Whether the part previously failed its MD4 flush check and is pending
    /// MD4-only ICH salvage: the stale on-disk bytes are retained so the part
    /// can re-verify early during re-download (the rust analog of eMule's
    /// persisted `FT_CORRUPTEDPARTS` corrupted-parts list).
    pub ich_corrupted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataTransferRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataTransferSource {
    pub ip: String,
    pub tcp_port: u16,
    pub user_hash: Option<String>,
    pub connect_options: Option<u8>,
    pub file_comment: String,
    pub file_rating: u8,
}
