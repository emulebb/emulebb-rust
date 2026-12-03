#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MetadataKadPublishCache {
    pub keyword_publishes: Vec<MetadataKadKeywordPublish>,
    pub source_publishes: Vec<MetadataKadSourcePublish>,
    pub note_publishes: Vec<MetadataKadNotePublish>,
}

/// Seven days at one keyword start per two seconds, plus the boundary start
/// and up to three earlier keyword publishes already in flight.
pub const KAD_KEYWORD_LOAD_DEFERRAL_LIMIT: usize = 302_404;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataKadKeywordLoadDeferral {
    /// Canonical big-endian Kad target bytes.
    pub target_node_id: [u8; 16],
    pub deferred_until_s: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MetadataKadOutboundPublishSchedule {
    pub publishes: Vec<MetadataKadOutboundPublish>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataKadOutboundPublish {
    pub file_hash: String,
    pub key: MetadataKadOutboundPublishKey,
    pub published_at_s: i64,
}

/// Nonempty keyword text within an outbound publication key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataKadOutboundKeyword(String);

impl MetadataKadOutboundKeyword {
    pub fn new(value: impl Into<String>) -> Option<Self> {
        let value = value.into();
        (!value.is_empty()).then_some(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The publication clock identity within a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetadataKadOutboundPublishKey {
    Keyword(MetadataKadOutboundKeyword),
    Source,
    Notes,
}

impl MetadataKadOutboundPublishKey {
    const KEYWORD: &'static str = "keyword";
    const SOURCE: &'static str = "source";
    const NOTES: &'static str = "notes";

    pub fn kind(&self) -> &'static str {
        self.storage_parts().0
    }

    pub(crate) fn storage_parts(&self) -> (&'static str, &str) {
        match self {
            Self::Keyword(keyword) => (Self::KEYWORD, keyword.as_str()),
            Self::Source => (Self::SOURCE, ""),
            Self::Notes => (Self::NOTES, ""),
        }
    }

    pub(crate) fn from_storage_parts(kind: &str, keyword: String) -> Option<Self> {
        match kind {
            Self::KEYWORD => MetadataKadOutboundKeyword::new(keyword).map(Self::Keyword),
            Self::SOURCE if keyword.is_empty() => Some(Self::Source),
            Self::NOTES if keyword.is_empty() => Some(Self::Notes),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataKadKeywordPublish {
    /// Full unsigned size from the observed wire tags; zero denotes unavailable.
    pub size_bytes: u64,
    pub target_node_id: String,
    pub file_hash: String,
    pub raw_tags: Vec<u8>,
    pub publisher_observations: Vec<u8>,
    pub load: Option<u8>,
    pub observed_at_s: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataKadSourcePublish {
    pub target_node_id: String,
    pub publisher_id: String,
    pub file_hash: String,
    pub source_ip: String,
    pub source_tcp_port: u16,
    pub source_udp_port: u16,
    pub raw_tags: Vec<u8>,
    pub load: Option<u8>,
    pub observed_at_s: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataKadNotePublish {
    pub target_node_id: String,
    pub publisher_id: String,
    pub publisher_ip: String,
    pub file_hash: Option<String>,
    pub raw_tags: Vec<u8>,
    pub load: Option<u8>,
    pub observed_at_s: i64,
}
