use std::net::Ipv4Addr;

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
    /// Only for source clocks written since schema 154.
    pub source_route: Option<MetadataKadSourceRoute>,
}

/// Per-file advertisement history. Never a proof of current reachability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataKadSourceRoute {
    pub public_ip: Option<Ipv4Addr>,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub reachability: MetadataKadSourceReachability,
}

/// STOREFILE route selected from the live firewall and Buddy state at admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataKadSourceReachability {
    /// Not TCP-firewalled: direct-connect source (`SOURCETYPE` 1, or 4 for
    /// large files).
    Open,
    /// TCP-firewalled but Kad UDP verified-open: direct-UDP-callback source
    /// (`SOURCETYPE` 6, connect options carry the direct-callback bit).
    DirectUdpCallback,
    /// TCP-firewalled with an outgoing buddy: buddy-relayed source
    /// (`SOURCETYPE` 3, or 5 for large files). The relay endpoint is the
    /// buddy's Kad UDP address (`FINDBUDDY_RES` source), published as
    /// `SERVERIP`/`SERVERPORT`.
    BuddyRelay {
        buddy_ip: Ipv4Addr,
        buddy_kad_port: u16,
    },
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

/// An inbound Kad publication table reconciled independently by row ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataKadPublishFamily {
    Keyword,
    Source,
    Note,
}

/// Exact SQLite row identity for an inbound Kad publication.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MetadataKadPublishKey {
    Keyword {
        target_node_id: String,
        file_hash: String,
        size_bytes: u64,
    },
    Source {
        target_node_id: String,
        source_ip: String,
        source_tcp_port: u16,
        source_udp_port: u16,
    },
    Note {
        target_node_id: String,
        publisher_id: String,
        publisher_ip: String,
    },
}

impl MetadataKadPublishKey {
    fn allocated_bytes(&self) -> usize {
        match self {
            Self::Keyword {
                target_node_id,
                file_hash,
                ..
            } => target_node_id.capacity() + file_hash.capacity(),
            Self::Source {
                target_node_id,
                source_ip,
                ..
            } => target_node_id.capacity() + source_ip.capacity(),
            Self::Note {
                target_node_id,
                publisher_id,
                publisher_ip,
            } => target_node_id.capacity() + publisher_id.capacity() + publisher_ip.capacity(),
        }
    }
}

/// An ordered cache mutation, including the prior physical key of a replacement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetadataKadPublishChange {
    UpsertKeyword(MetadataKadKeywordPublish),
    UpsertSource(MetadataKadSourcePublish),
    UpsertNote(MetadataKadNotePublish),
    Delete(MetadataKadPublishKey),
    ReplaceSource {
        previous: MetadataKadPublishKey,
        publish: MetadataKadSourcePublish,
    },
    ReplaceNote {
        previous: MetadataKadPublishKey,
        publish: MetadataKadNotePublish,
    },
}

impl MetadataKadPublishChange {
    /// Retained bytes for this change, including its inline size and owned capacity.
    pub fn payload_bytes(&self) -> usize {
        let allocated = match self {
            Self::UpsertKeyword(publish) => {
                publish.target_node_id.capacity()
                    + publish.file_hash.capacity()
                    + publish.raw_tags.capacity()
                    + publish.publisher_observations.capacity()
            }
            Self::UpsertSource(publish) => publish.allocated_bytes(),
            Self::UpsertNote(publish) => publish.allocated_bytes(),
            Self::Delete(key) => key.allocated_bytes(),
            Self::ReplaceSource { previous, publish } => {
                previous.allocated_bytes() + publish.allocated_bytes()
            }
            Self::ReplaceNote { previous, publish } => {
                previous.allocated_bytes() + publish.allocated_bytes()
            }
        };
        std::mem::size_of::<Self>() + allocated
    }
}

impl MetadataKadSourcePublish {
    fn allocated_bytes(&self) -> usize {
        self.target_node_id.capacity()
            + self.publisher_id.capacity()
            + self.file_hash.capacity()
            + self.source_ip.capacity()
            + self.raw_tags.capacity()
    }
}

impl MetadataKadNotePublish {
    fn allocated_bytes(&self) -> usize {
        self.target_node_id.capacity()
            + self.publisher_id.capacity()
            + self.publisher_ip.capacity()
            + self.file_hash.as_ref().map_or(0, String::capacity)
            + self.raw_tags.capacity()
    }
}
