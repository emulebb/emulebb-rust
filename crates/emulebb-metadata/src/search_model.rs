/// Search attributes at creation and in saved headers. SQLite allocates identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataSearchData {
    pub parent_search_id: Option<i64>,
    pub normalized_query: String,
    pub spec: MetadataSearchSpec,
    pub resolved_method: Option<String>,
    pub status: String,
    pub status_reason: Option<String>,
    pub created_at_s: i64,
    pub updated_at_s: i64,
    pub completed_at_s: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataSearchStatus {
    Queued,
    Running,
    Completed,
    Error,
    Stopped,
}

impl MetadataSearchStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Error => "error",
            Self::Stopped => "stopped",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [
            Self::Queued,
            Self::Running,
            Self::Completed,
            Self::Error,
            Self::Stopped,
        ]
        .into_iter()
        .find(|status| status.as_str() == value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataResolvedSearchMethod {
    Server,
    Global,
    Kad,
}

impl MetadataResolvedSearchMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Global => "global",
            Self::Kad => "kad",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [Self::Server, Self::Global, Self::Kad]
            .into_iter()
            .find(|method| method.as_str() == value)
    }
}

/// Mutable session fields. Criteria and result membership have separate writers.
#[derive(Debug)]
pub struct MetadataSearchTransition {
    pub status: MetadataSearchStatus,
    pub status_reason: Option<String>,
    pub resolved_method: Option<MetadataResolvedSearchMethod>,
    pub updated_at_s: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataSearchSpec {
    pub query: String,
    pub method: String,
    pub file_type: String,
    pub extension: String,
    pub min_size_bytes: Option<u64>,
    pub max_size_bytes: Option<u64>,
    pub min_availability: Option<u32>,
    pub min_complete_sources: Option<u32>,
    pub min_bitrate_kbps: Option<u32>,
    pub min_length_seconds: Option<u32>,
    pub codec: String,
    pub title: String,
    pub album: String,
    pub artist: String,
}

/// Materialized presentation for one immutable hash/size claim in a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataSearchResultSummary {
    pub name: String,
    pub source_count: u32,
    pub complete_source_count: u32,
    pub source_client_id: Option<u32>,
    pub source_client_port: Option<u16>,
    pub file_type: String,
    pub media_artist: String,
    pub media_album: String,
    pub media_title: String,
    pub media_length_seconds: u32,
    pub media_bitrate_kbps: u32,
    pub media_codec: String,
    pub rating: Option<u8>,
    pub aich_hash: String,
    pub complete: bool,
    pub directory: String,
}

/// Presentation fields supplied by ingress; the database selects name and counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataSearchResultFields {
    pub quality: MetadataSearchNameQuality,
    pub source_client_id: Option<u32>,
    pub source_client_port: Option<u16>,
    pub file_type: String,
    pub media_artist: String,
    pub media_album: String,
    pub media_title: String,
    pub media_length_seconds: u32,
    pub media_bitrate_kbps: u32,
    pub media_codec: String,
    pub rating: Option<u8>,
    pub aich_hash: String,
    pub complete: bool,
    pub directory: String,
}

impl MetadataSearchResultFields {
    pub fn payload_bytes(&self) -> Option<usize> {
        [
            &self.file_type,
            &self.media_artist,
            &self.media_album,
            &self.media_title,
            &self.media_codec,
            &self.aich_hash,
            &self.directory,
        ]
        .into_iter()
        .try_fold(256usize, |bytes, value| {
            bytes.checked_add(value.len().checked_mul(6)?)
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MetadataSearchNameQuality {
    pub useful: bool,
    pub sources: u32,
    pub complete_sources: u32,
    pub rating: u8,
}

/// A bounded, filtered presentation name; raw metadata remains independent.
#[derive(Debug, Clone)]
pub struct MetadataSearchNameVote {
    pub normalized_name: String,
    /// Canonical fallback for this spelling only. A specific field always wins.
    pub inferred_file_type: Option<&'static str>,
    pub reporter_endpoint: Option<std::net::SocketAddrV4>,
    pub origin: crate::MetadataObservationOrigin,
    pub quality: MetadataSearchNameQuality,
}
impl MetadataSearchNameVote {
    pub fn payload_bytes(&self) -> Option<usize> {
        self.normalized_name.len().checked_mul(6)?.checked_add(256)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataSearchPublication {
    pub claim_id: i64,
    pub summary: MetadataSearchResultSummary,
}

/// Optional session projection attached to newly decoded network occurrences.
/// The transaction checks the session's collecting state before writing it.
#[derive(Debug, Clone)]
pub struct MetadataSearchProjection {
    pub session_id: i64,
    pub fields: Vec<MetadataSearchResultFields>,
    pub name_votes: Vec<MetadataSearchNameVote>,
}

/// Select session membership or retained corpus notes for one exact result claim.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetadataSearchObservationScope {
    #[default]
    Membership,
    Notes,
}

/// An immutable observation with occurrence accounting for the selected scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataSearchResultObservation {
    pub observation: crate::MetadataContentObservation,
    pub first_seen_at_s: i64,
    pub last_seen_at_s: i64,
    pub observation_count: i64,
}

/// Session metadata for browsing; it never owns a result/provenance snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataSearchHeader {
    pub id: i64,
    pub data: MetadataSearchData,
    pub result_count: u64,
}

/// One materialized claim summary without observation hydration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataSearchResultHeader {
    pub claim_id: i64,
    pub file_hash: String,
    pub size_bytes: Option<u64>,
    pub summary: MetadataSearchResultSummary,
    pub local: MetadataSearchLocalEvidence,
    pub reported_source_counts: Option<MetadataSearchReportedSourceCounts>,
    pub title_conflict: Option<MetadataTitleConflict>,
}

/// Bounded name evidence for operators. Reporting networks are not source counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataTitleConflict {
    pub titles: usize,
    pub reporting_networks: usize,
    pub observations_reviewed: usize,
    pub truncated: bool,
}

/// Paired counts from one search observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataSearchReportedSourceCounts {
    pub complete_sources: u32,
    pub partial_sources: u32,
}

/// Current catalog facts and durable outcomes for the exact local identity.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MetadataSearchLocalEvidence {
    pub in_library: bool,
    pub on_disk: bool,
    pub shared: bool,
    pub download_id: Option<crate::JobId>,
    pub last_completed_at_s: Option<i64>,
    pub last_cancellation: Option<(crate::JobId, i64)>,
}

#[derive(Debug)]
pub struct MetadataSearchPage<T> {
    pub items: Vec<T>,
    pub has_more: bool,
}

#[derive(Debug)]
pub enum MetadataSortedSearchResults {
    Page(MetadataSearchPage<MetadataSearchResultHeader>),
    MissingSession,
    MissingAnchor,
}

/// Bounded initial peer/name evidence for one selected claim, not full provenance.
#[derive(Debug)]
pub struct MetadataSearchDownloadSeed {
    pub claim_id: i64,
    pub file_hash: String,
    pub size_bytes: Option<u64>,
    pub aich_root: Option<[u8; 20]>,
    pub name: String,
    pub source_client_id: Option<u32>,
    pub source_client_port: Option<u16>,
    pub observations: Vec<MetadataSearchResultObservation>,
}

/// The fixed native global result sorts. Text uses binary ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MetadataSearchResultSort {
    #[serde(rename = "displayName")]
    Name,
    SizeBytes,
    Sources,
    CompleteSources,
    Rating,
    FileType,
    Artist,
    Album,
    Title,
    LengthSeconds,
    BitrateKbps,
    Codec,
}
impl MetadataSearchResultSort {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Name => "displayName",
            Self::SizeBytes => "sizeBytes",
            Self::Sources => "sources",
            Self::CompleteSources => "completeSources",
            Self::Rating => "rating",
            Self::FileType => "fileType",
            Self::Artist => "artist",
            Self::Album => "album",
            Self::Title => "title",
            Self::LengthSeconds => "lengthSeconds",
            Self::BitrateKbps => "bitrateKbps",
            Self::Codec => "codec",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MetadataSearchSortOrder {
    Asc,
    Desc,
}
impl MetadataSearchSortOrder {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Asc => "asc",
            Self::Desc => "desc",
        }
    }
}
/// The anchor is a membership identity, never an unbounded text sort key.
#[derive(Debug, Clone, Copy)]
pub struct MetadataSearchResultsQuery {
    pub session_id: i64,
    pub after_claim_id: Option<i64>,
    pub sort: MetadataSearchResultSort,
    pub order: MetadataSearchSortOrder,
    pub limit: usize,
}

/// A committed header transition and its session-local incoming vote membership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataSearchTransitionReceipt {
    pub result_count: u64,
    pub accepted_hashes: Vec<String>,
}

/// A linked creation referenced a parent absent from its write transaction.
#[derive(Debug, Clone, Copy)]
pub struct MissingSearchParent;
impl std::fmt::Display for MissingSearchParent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("parent search not found")
    }
}
impl std::error::Error for MissingSearchParent {}
