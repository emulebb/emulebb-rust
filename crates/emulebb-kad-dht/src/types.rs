use emulebb_kad_proto::{
    Ed2kHash, NodeId, Tag, TagName, TagValue, constants::KAD_VERSION_AICH_KEYWORD_PUBLISH, tag_name,
};
use std::net::{Ipv4Addr, SocketAddrV4};

/// Highest plausible Kad keyword availability accepted by stock eMule.
/// Larger values are discarded as invalid availability evidence.
const MAX_KAD_KEYWORD_AVAILABILITY: u32 = 65_500;

/// Why a Kad keyword/source/notes search could not start a traversal.
///
/// A rejected start is not a completed search with zero results. Callers use
/// this typed outcome to retry transient scheduler/routing conditions and to
/// report an exact diagnostic reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KadSearchStartError {
    #[error("Kad search was cancelled before dispatch")]
    Cancelled,
    #[error("Kad search target is already in flight")]
    DuplicateTarget,
    #[error("Kad search capacity is busy")]
    SearchCapacityBusy,
    #[error("Kad search semaphore is closed")]
    SearchSemaphoreClosed,
    #[error("Kad search has no routing contacts")]
    NoRoutingContacts,
}

/// Authoritative terminal state of a Kad search traversal after admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KadSearchTerminalReason {
    Completed,
    Cancelled,
    NoRespondingContacts,
    NoEligibleSearchContacts,
    Phase2DeadlineElapsed,
    Phase2SendFailed,
}

impl KadSearchTerminalReason {
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Cancelled => "kad-search-cancelled",
            Self::NoRespondingContacts => "kad-search-no-responding-contacts",
            Self::NoEligibleSearchContacts => "kad-search-no-eligible-contacts",
            Self::Phase2DeadlineElapsed => "kad-search-phase2-deadline-elapsed",
            Self::Phase2SendFailed => "kad-search-phase2-send-failed",
        }
    }

    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::NoRespondingContacts
                | Self::NoEligibleSearchContacts
                | Self::Phase2DeadlineElapsed
                | Self::Phase2SendFailed
        )
    }
}

impl KadSearchStartError {
    /// Stable machine-readable reason used by queue state and diagnostics.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Cancelled => "kad-search-cancelled",
            Self::DuplicateTarget => "kad-search-duplicate-target",
            Self::SearchCapacityBusy => "kad-search-capacity-busy",
            Self::SearchSemaphoreClosed => "kad-search-semaphore-closed",
            Self::NoRoutingContacts => "kad-search-no-routing-contacts",
        }
    }

    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::DuplicateTarget | Self::SearchCapacityBusy | Self::NoRoutingContacts
        )
    }
}

/// Local wire-dispatch result of a FINDSOURCE-assisted Kad callback walk.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KadCallbackSearchDispatchOutcome {
    /// At least one close Kad contact accepted the callback datagram locally.
    Dispatched { request_count: usize },
    /// No `KADEMLIA_CALLBACK_REQ` reached the local UDP socket.
    NotDispatched {
        reason: KadCallbackSearchNotDispatchedReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KadCallbackSearchNotDispatchedReason {
    Cancelled,
    DeadlineElapsed,
    DuplicateTarget,
    SearchCapacityBusy,
    SearchSemaphoreClosed,
    NoRespondingContacts,
    SendFailed,
}

/// One peer chosen to run an outbound Kad UDP firewall check against us.
///
/// The oracle (`CUDPFirewallTester::QueryNextClient`) only asks contacts that
/// support the UDP firewall check (Kad version > 5 / `>` `KADEMLIA_VERSION5_48a`)
/// and that are not themselves UDP firewalled, then opens an eD2k TCP session to
/// each and sends `OP_FWCHECKUDPREQ`. This struct carries exactly the endpoints
/// and identity that outbound path needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirewallCheckHelper {
    /// Peer Kad node id.
    pub id: NodeId,
    /// Peer IPv4 address.
    pub ip: Ipv4Addr,
    /// Peer Kad UDP port (where its firewall reply originates).
    pub udp_port: u16,
    /// Peer eD2k TCP port (where we open the firewall-check session).
    pub tcp_port: u16,
    /// Highest Kad version observed for the peer.
    pub kad_version: u8,
}

fn read_u16_tag_value(value: &TagValue) -> Option<u16> {
    match value {
        TagValue::U16(port) => Some(*port),
        TagValue::U32(port) => u16::try_from(*port).ok(),
        TagValue::U8(port) => Some(u16::from(*port)),
        TagValue::UInt(port) => u16::try_from(*port).ok(),
        _ => None,
    }
}

fn read_u8_tag_value(value: &TagValue) -> Option<u8> {
    match value {
        TagValue::U8(bits) => Some(*bits),
        TagValue::U16(bits) => u8::try_from(*bits).ok(),
        TagValue::U32(bits) => u8::try_from(*bits).ok(),
        TagValue::UInt(bits) => u8::try_from(*bits).ok(),
        _ => None,
    }
}

/// Kad HELLO metadata carried in oracle `SOURCEUPORT` and `KADMISCOPTIONS` tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HelloPeerMetadata {
    pub hello_source_udp_port: Option<u16>,
    pub udp_firewalled: bool,
    pub tcp_firewalled: bool,
    pub requests_hello_res_ack: bool,
}

pub fn parse_hello_peer_metadata(tags: &[Tag]) -> HelloPeerMetadata {
    let mut metadata = HelloPeerMetadata::default();

    for tag in tags {
        match &tag.name {
            TagName::Short(name) if *name == tag_name::SOURCEUPORT => {
                metadata.hello_source_udp_port =
                    read_u16_tag_value(&tag.value).filter(|port| *port != 0);
            }
            TagName::Short(name) if *name == tag_name::KADMISCOPTIONS => {
                let Some(bits) = read_u8_tag_value(&tag.value) else {
                    continue;
                };
                metadata.udp_firewalled = (bits & 0x01) != 0;
                metadata.tcp_firewalled = (bits & 0x02) != 0;
                metadata.requests_hello_res_ack = (bits & 0x04) != 0;
            }
            _ => {}
        }
    }

    metadata
}

/// One plausible AICH root observation from the Kad storage contact that
/// returned a keyword result. Reported publisher popularity is deliberately
/// not retained as votes: the responder itself contributes exactly one
/// observation to the transfer-time corroboration layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KadAichCandidate {
    pub root: [u8; 20],
    pub responder_ip: Ipv4Addr,
}

/// A file entry found by keyword search.
#[derive(Debug, Clone)]
pub struct SearchResult {
    pub hash: Ed2kHash,
    /// Actual queried contact that reported this entry; not a download peer.
    pub reporter_endpoint: Option<SocketAddrV4>,
    pub names: Vec<String>,
    pub size: Option<u64>,
    pub file_type: Option<String>,
    /// Valid remote availability from `TAG_SOURCES`, including explicit zero.
    pub source_count: Option<u32>,
    pub media_artist: Option<String>,
    pub media_album: Option<String>,
    pub media_title: Option<String>,
    pub media_length_seconds: Option<u32>,
    pub media_bitrate_kbps: Option<u32>,
    pub media_codec: Option<String>,
    pub aich_candidate: Option<KadAichCandidate>,
    pub tags: Vec<Tag>,
}

impl SearchResult {
    pub fn from_tags(hash: Ed2kHash, tags: Vec<Tag>) -> Self {
        let mut names = Vec::new();
        let mut size: Option<u64> = None;
        let mut size_low: Option<u32> = None;
        let mut size_high = Some(0);
        let mut file_type = None;
        let mut source_count: Option<u32> = None;
        let mut media_artist = None;
        let mut media_album = None;
        let mut media_title = None;
        let mut media_length_seconds = None;
        let mut media_bitrate_kbps = None;
        let mut media_codec = None;

        for tag in &tags {
            match &tag.name {
                TagName::Short(n) if *n == tag_name::FILENAME => {
                    if let TagValue::String(s) = &tag.value {
                        names.push(s.clone());
                    }
                }
                TagName::Short(n) if *n == tag_name::FILESIZE => match &tag.value {
                    TagValue::U64(v) => size = Some(*v),
                    TagValue::UInt(v) if *v > u64::from(u32::MAX) => size = Some(*v),
                    TagValue::SmallBlob(bytes) => {
                        // Stock accepts an exact 64-bit little-endian BSOB size.
                        if let Ok(bytes) = bytes.as_slice().try_into() {
                            size = Some(u64::from_le_bytes(bytes));
                        }
                    }
                    value => {
                        if let Some(low) = unsigned_u32(value) {
                            size_low = Some(low);
                        }
                    }
                },
                TagName::Short(n) if *n == tag_name::FILESIZE_HI => {
                    size_high = unsigned_u32(&tag.value);
                }
                TagName::Short(n) if *n == tag_name::FILETYPE && file_type.is_none() => {
                    file_type = nonempty_string(&tag.value);
                }
                TagName::Short(n) if *n == tag_name::SOURCES => {
                    if let Some(value) = unsigned_u32(&tag.value)
                        .filter(|value| *value <= MAX_KAD_KEYWORD_AVAILABILITY)
                    {
                        source_count = Some(value);
                    }
                }
                TagName::Short(n) if *n == tag_name::MEDIA_ARTIST && media_artist.is_none() => {
                    media_artist = nonempty_string(&tag.value);
                }
                TagName::Short(n) if *n == tag_name::MEDIA_ALBUM && media_album.is_none() => {
                    media_album = nonempty_string(&tag.value);
                }
                TagName::Short(n) if *n == tag_name::MEDIA_TITLE && media_title.is_none() => {
                    media_title = nonempty_string(&tag.value);
                }
                TagName::Short(n)
                    if *n == tag_name::MEDIA_LENGTH && media_length_seconds.is_none() =>
                {
                    media_length_seconds = unsigned_u32(&tag.value);
                }
                TagName::Short(n)
                    if *n == tag_name::MEDIA_BITRATE && media_bitrate_kbps.is_none() =>
                {
                    media_bitrate_kbps = unsigned_u32(&tag.value);
                }
                TagName::Short(n) if *n == tag_name::MEDIA_CODEC && media_codec.is_none() => {
                    media_codec = nonempty_string(&tag.value);
                }
                _ => {}
            }
        }

        // WHY: Zero is the default only when no high word appeared. A
        // malformed high word must not promote the low word into an exact size.
        let size = size.or_else(|| {
            let (low, high) = (size_low?, size_high?);
            Some((u64::from(high) << 32) | u64::from(low))
        });

        SearchResult {
            hash,
            reporter_endpoint: None,
            names,
            size,
            file_type,
            source_count,
            media_artist,
            media_album,
            media_title,
            media_length_seconds,
            media_bitrate_kbps,
            media_codec,
            aich_candidate: None,
            tags,
        }
    }

    pub(crate) fn from_observation(
        hash: Ed2kHash,
        tags: Vec<Tag>,
        reporter_endpoint: SocketAddrV4,
        responder_version: u8,
    ) -> Self {
        let candidate = kad_aich_candidate(&tags, *reporter_endpoint.ip(), responder_version);
        let mut result = Self::from_tags(hash, tags);
        result.reporter_endpoint = Some(reporter_endpoint);
        result.aich_candidate = candidate;
        result
    }
}

const MAX_AICH_RESULT_HASHES: usize = 11;

fn kad_aich_candidate(
    tags: &[Tag],
    responder_ip: Ipv4Addr,
    responder_version: u8,
) -> Option<KadAichCandidate> {
    if responder_version < KAD_VERSION_AICH_KEYWORD_PUBLISH {
        return None;
    }

    let publishers_known = tags.iter().find_map(|tag| {
        if tag.name != TagName::Short(tag_name::PUBLISHINFO) {
            return None;
        }
        unsigned_u32(&tag.value).map(|value| ((value >> 16) & 0xFF) as u8)
    })?;

    let mut result_payload = None;
    for tag in tags {
        if tag.name != TagName::Short(tag_name::KADAICHHASHRESULT) {
            continue;
        }
        if result_payload.is_some() {
            return None;
        }
        let TagValue::SmallBlob(payload) = &tag.value else {
            return None;
        };
        result_payload = Some(payload.as_slice());
    }
    let roots = decode_aich_result_payload(result_payload?)?;
    let [(popularity, root)] = roots.as_slice() else {
        return None;
    };

    // These unauthenticated counts are only a plausibility filter. They never
    // become signer votes; this response is one observation from responder_ip.
    if publishers_known < 2 || *popularity < 2 {
        return None;
    }
    if publishers_known / *popularity > 3 {
        return None;
    }

    Some(KadAichCandidate {
        root: *root,
        responder_ip,
    })
}

fn unsigned_u32(value: &TagValue) -> Option<u32> {
    u32::try_from(unsigned_u64(value)?).ok()
}

fn unsigned_u64(value: &TagValue) -> Option<u64> {
    match value {
        TagValue::U8(value) => Some(u64::from(*value)),
        TagValue::U16(value) => Some(u64::from(*value)),
        TagValue::U32(value) => Some(u64::from(*value)),
        TagValue::UInt(value) | TagValue::U64(value) => Some(*value),
        _ => None,
    }
}

fn nonempty_string(value: &TagValue) -> Option<String> {
    let TagValue::String(value) = value else {
        return None;
    };
    (!value.trim().is_empty()).then(|| value.clone())
}

fn decode_aich_result_payload(payload: &[u8]) -> Option<Vec<(u8, [u8; 20])>> {
    let (&count, body) = payload.split_first()?;
    let count = usize::from(count);
    if count > MAX_AICH_RESULT_HASHES || body.len() < count * 21 {
        return None;
    }

    let mut roots = Vec::with_capacity(count);
    for record in body[..count * 21].as_chunks::<21>().0 {
        let popularity = record[0];
        if popularity == 0 {
            continue;
        }
        let root = record[1..].try_into().ok()?;
        roots.push((popularity, root));
    }
    Some(roots)
}

/// A peer known to have a specific file (from source search).
#[derive(Debug, Clone)]
pub struct SourceResult {
    pub file_hash: Ed2kHash,
    pub source_id: Ed2kHash,
    pub ip: Ipv4Addr,
    pub tcp_port: u16,
    pub udp_port: u16,
    pub obfuscation_options: Option<u8>,
    /// Kad `FT_SOURCETYPE`: 1/4 = HighID/non-firewalled (direct TCP); 3/5 =
    /// firewalled LowID reachable only via its Kad buddy (server-/buddy-assisted
    /// callback); 6 = firewalled with direct-UDP-callback support; 2 = ignored.
    /// Oracle `CSearch::ProcessResultFile` / `CDownloadQueue::KademliaSearchFile`.
    pub source_type: u8,
    /// Buddy's Kad id (`FT_BUDDYHASH`), present only for firewalled types 3/5.
    pub buddy_id: Option<[u8; 16]>,
    /// Buddy relay endpoint (`FT_SERVERIP`/`FT_SERVERPORT`) for types 3/5.
    pub buddy_ip: Option<Ipv4Addr>,
    pub buddy_port: u16,
}

/// Parse an `FT_BUDDYHASH` 32-char hex string into a 16-byte MD4 buddy id,
/// mirroring oracle `strmd4`. Returns `None` on a malformed/short string.
fn parse_buddy_hash(value: &str) -> Option<[u8; 16]> {
    if value.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (index, byte) in out.iter_mut().enumerate() {
        let hex = value.get(index * 2..index * 2 + 2)?;
        *byte = u8::from_str_radix(hex, 16).ok()?;
    }
    Some(out)
}

impl SourceResult {
    /// Whether this Kad source is a firewalled LowID peer reachable only through
    /// its Kad buddy (oracle source types 3 and 5).
    #[must_use]
    pub fn is_firewalled_buddy_source(&self) -> bool {
        matches!(self.source_type, 3 | 5)
    }
}

impl SourceResult {
    pub fn from_tags(file_hash: Ed2kHash, source_id: Ed2kHash, tags: Vec<Tag>) -> Option<Self> {
        let mut ip: Option<Ipv4Addr> = None;
        let mut tcp_port: u16 = 0;
        let mut udp_port: u16 = 0;
        let mut obfuscation_options = None;
        let mut source_type = None;
        let mut buddy_id: Option<[u8; 16]> = None;
        let mut buddy_ip: Option<Ipv4Addr> = None;
        let mut buddy_port: u16 = 0;

        for tag in &tags {
            match &tag.name {
                TagName::Short(tag_name::SOURCEIP) => {
                    // A second address makes the route ambiguous even if both values agree.
                    if ip.is_some() {
                        return None;
                    }
                    let value = match tag.value {
                        TagValue::UInt(value) => u32::try_from(value).ok()?,
                        TagValue::U32(value) => value,
                        _ => return None,
                    };
                    ip = Some(Ipv4Addr::from(value.to_be_bytes()));
                }
                TagName::Short(tag_name::SOURCEPORT) if tcp_port == 0 => {
                    tcp_port = source_tag_port(&tag.value).unwrap_or_default();
                }
                TagName::Short(tag_name::SOURCEUPORT) if udp_port == 0 => {
                    udp_port = source_tag_port(&tag.value).unwrap_or_default();
                }
                TagName::Short(tag_name::ENCRYPTION) if obfuscation_options.is_none() => {
                    match &tag.value {
                        TagValue::UInt(v) if u8::try_from(*v).is_ok() => {
                            obfuscation_options = Some(*v as u8)
                        }
                        TagValue::U32(v) if u8::try_from(*v).is_ok() => {
                            obfuscation_options = Some(*v as u8)
                        }
                        TagValue::U16(v) if u8::try_from(*v).is_ok() => {
                            obfuscation_options = Some(*v as u8)
                        }
                        TagValue::U8(v) => obfuscation_options = Some(*v),
                        _ => {}
                    }
                }
                TagName::Short(tag_name::SOURCETYPE) if source_type.is_none() => match &tag.value {
                    TagValue::UInt(v) if u8::try_from(*v).is_ok() => source_type = Some(*v as u8),
                    TagValue::U32(v) if u8::try_from(*v).is_ok() => source_type = Some(*v as u8),
                    TagValue::U16(v) if u8::try_from(*v).is_ok() => source_type = Some(*v as u8),
                    TagValue::U8(v) => source_type = Some(*v),
                    _ => {}
                },
                // For a firewalled buddy source (types 3/5) the buddy relay
                // endpoint is carried in FT_SERVERIP/FT_SERVERPORT (oracle
                // CSearch::ProcessResultFile maps these to uBuddyIP/uBuddyPort).
                // Unlike FT_SOURCEIP (Kad host order, `htonl`-ed on consume),
                // FT_SERVERIP carries the publisher's `GetBuddy()->GetIP()`
                // in_addr DWORD verbatim (first octet in the low byte): the
                // oracle feeds it straight to `ipstr`/`IsFiltered` with no
                // byte swap (DownloadQueue.cpp KademliaSearchFile).
                TagName::Short(tag_name::SERVERIP) if buddy_ip.is_none() => match &tag.value {
                    TagValue::UInt(v) if u32::try_from(*v).is_ok() => {
                        buddy_ip = Some(Ipv4Addr::from((*v as u32).to_le_bytes()));
                    }
                    TagValue::U32(v) => buddy_ip = Some(Ipv4Addr::from(v.to_le_bytes())),
                    _ => {}
                },
                TagName::Short(tag_name::SERVERPORT) if buddy_port == 0 => {
                    buddy_port = source_tag_port(&tag.value).unwrap_or_default();
                }
                // FT_BUDDYHASH is a 32-char hex MD4 string (oracle strmd4).
                TagName::Short(tag_name::BUDDYHASH)
                    if buddy_id.is_none()
                        && let TagValue::String(s) = &tag.value =>
                {
                    buddy_id = parse_buddy_hash(s);
                }
                _ => {}
            }
        }

        let ip = ip?;
        if tcp_port == 0 {
            return None;
        }
        // If udp_port is 0, fall back to tcp_port
        if udp_port == 0 {
            udp_port = tcp_port;
        }

        Some(SourceResult {
            file_hash,
            source_id,
            ip,
            tcp_port,
            udp_port,
            obfuscation_options,
            source_type: source_type.unwrap_or_default(),
            buddy_id,
            buddy_ip,
            buddy_port,
        })
    }
}

fn source_tag_port(value: &TagValue) -> Option<u16> {
    match *value {
        TagValue::UInt(value) | TagValue::U64(value) => u16::try_from(value).ok(),
        TagValue::U32(value) => u16::try_from(value).ok(),
        TagValue::U16(value) => Some(value),
        TagValue::U8(value) => Some(value.into()),
        _ => None,
    }
    .filter(|port| *port != 0)
}

const KAD_NOTE_BLOCKED_SUBSTRINGS: [&str; 5] = ["http://", "https://", "ftp://", "www.", "ftp."];
const KAD_NOTE_DESCRIPTION_MAX_UTF16_UNITS: usize = 128;
const KAD_NOTE_MAX_RATING: u8 = 5;

/// A note/rating for a file (from notes search).
#[derive(Debug, Clone)]
pub struct NoteResult {
    pub file_hash: Ed2kHash,
    /// Claimed publisher from the `SEARCH_RES` entry ID slot.
    pub publisher_id: Ed2kHash,
    /// The queried peer that returned the note, which can differ from its publisher.
    pub reporter_endpoint: SocketAddrV4,
    pub reported_file_name: Option<String>,
    /// Size from the note's own tag. The requested size only filters replies.
    pub reported_size_bytes: Option<u64>,
    pub rating: Option<u8>,
    pub comment: Option<String>,
}

impl NoteResult {
    pub(crate) fn from_tags(
        file_hash: Ed2kHash,
        publisher_id: Ed2kHash,
        reporter_endpoint: SocketAddrV4,
        tags: &[Tag],
    ) -> Option<Self> {
        let mut reported_file_name = None;
        let mut reported_size_bytes = None;
        let mut rating = None;
        let mut comment = None;

        for tag in tags {
            match (&tag.name, &tag.value) {
                (TagName::Short(name), TagValue::String(text))
                    if matches!(*name, tag_name::FILENAME | tag_name::DESCRIPTION) =>
                {
                    // WHY: stock checks every original tag before truncation, even
                    // when another tag supplied the name or a rating is present.
                    let folded = text.to_ascii_lowercase();
                    if KAD_NOTE_BLOCKED_SUBSTRINGS
                        .iter()
                        .any(|part| folded.contains(*part))
                    {
                        return None;
                    }
                    if *name == tag_name::FILENAME {
                        reported_file_name.get_or_insert(text.as_str());
                    } else {
                        comment = Some(text.as_str());
                    }
                }
                (TagName::Short(name), value) if *name == tag_name::FILERATING => {
                    if let Some(value) = unsigned_u64(value)
                        .and_then(|value| u8::try_from(value).ok())
                        .filter(|value| *value <= KAD_NOTE_MAX_RATING)
                    {
                        rating.get_or_insert(value);
                    }
                }
                (TagName::Short(name), value) if *name == tag_name::FILESIZE => {
                    // Contradictory size tags cannot identify one exact content claim.
                    if let Some(size) = unsigned_u64(value).filter(|size| *size > 0)
                        && *reported_size_bytes.get_or_insert(size) != size
                    {
                        return None;
                    }
                }
                _ => {}
            }
        }

        let comment = comment
            .map(truncate_note_description)
            .map(str::trim)
            .filter(|text| !text.is_empty());

        // eMule notes are only meaningful if they carry a non-empty comment or
        // a rating. Empty payloads are ignored. Reference:
        // srchybrid/kademlia/kademlia/Search.cpp CSearch::ProcessResultNotes.
        if rating.is_none() && comment.is_none() {
            return None;
        }

        Some(NoteResult {
            file_hash,
            publisher_id,
            reporter_endpoint,
            reported_file_name: reported_file_name.map(str::to_owned),
            reported_size_bytes,
            rating,
            comment: comment.map(str::to_owned),
        })
    }
}

fn truncate_note_description(text: &str) -> &str {
    let mut units = 0;
    for (index, character) in text.char_indices() {
        units += character.len_utf16();
        if units > KAD_NOTE_DESCRIPTION_MAX_UTF16_UNITS {
            // UTF-8 text cannot retain a lone surrogate from a split pair.
            return &text[..index];
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulebb_kad_proto::{Ed2kHash, Tag};

    fn aich_result_tags(publishers: u8, records: &[(u8, [u8; 20])]) -> Vec<Tag> {
        let mut payload = vec![records.len() as u8];
        for (popularity, root) in records {
            payload.push(*popularity);
            payload.extend_from_slice(root);
        }
        vec![
            Tag::filename("candidate.iso"),
            Tag::filesize(123),
            Tag::new_short(
                tag_name::PUBLISHINFO,
                TagValue::U32((1 << 24) | (u32::from(publishers) << 16) | 1000),
            ),
            Tag::new_short(tag_name::KADAICHHASHRESULT, TagValue::SmallBlob(payload)),
        ]
    }

    #[test]
    fn hello_metadata_parses_source_udp_port_and_misc_bits() {
        let metadata = parse_hello_peer_metadata(&[
            Tag::new_short(tag_name::SOURCEUPORT, TagValue::UInt(41_000)),
            Tag::new_short(tag_name::KADMISCOPTIONS, TagValue::U8(0x07)),
        ]);

        assert_eq!(metadata.hello_source_udp_port, Some(41_000));
        assert!(metadata.udp_firewalled);
        assert!(metadata.tcp_firewalled);
        assert!(metadata.requests_hello_res_ack);
    }

    #[test]
    fn hello_metadata_ignores_zero_source_udp_port() {
        let metadata =
            parse_hello_peer_metadata(&[Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(0))]);

        assert_eq!(metadata.hello_source_udp_port, None);
        assert!(!metadata.udp_firewalled);
        assert!(!metadata.tcp_firewalled);
        assert!(!metadata.requests_hello_res_ack);
    }

    #[test]
    fn test_search_result_from_tags() {
        let hash = Ed2kHash::from_bytes([1u8; 16]);
        let tags = vec![
            Tag::filename("test.mp3"),
            Tag::filesize(1_000_000),
            Tag::filetype("Audio"),
            Tag::sources(5),
            Tag::new_short(
                tag_name::MEDIA_ARTIST,
                TagValue::String("Example Artist".to_string()),
            ),
            Tag::new_short(
                tag_name::MEDIA_ALBUM,
                TagValue::String("Example Album".to_string()),
            ),
            Tag::new_short(
                tag_name::MEDIA_TITLE,
                TagValue::String("Example Title".to_string()),
            ),
            Tag::new_short(tag_name::MEDIA_LENGTH, TagValue::UInt(321)),
            Tag::new_short(tag_name::MEDIA_BITRATE, TagValue::UInt(192)),
            Tag::new_short(tag_name::MEDIA_CODEC, TagValue::String("MP3".to_string())),
        ];
        let result = SearchResult::from_tags(hash, tags);
        assert_eq!(result.names, vec!["test.mp3".to_string()]);
        assert_eq!(result.size, Some(1_000_000));
        assert_eq!(result.file_type.as_deref(), Some("Audio"));
        assert_eq!(result.source_count, Some(5));
        assert_eq!(result.media_artist.as_deref(), Some("Example Artist"));
        assert_eq!(result.media_album.as_deref(), Some("Example Album"));
        assert_eq!(result.media_title.as_deref(), Some("Example Title"));
        assert_eq!(result.media_length_seconds, Some(321));
        assert_eq!(result.media_bitrate_kbps, Some(192));
        assert_eq!(result.media_codec.as_deref(), Some("MP3"));
    }

    #[test]
    fn kad_keyword_availability_rejects_implausible_values() {
        let hash = Ed2kHash::from_bytes([0x31; 16]);

        let boundary = SearchResult::from_tags(
            hash,
            vec![Tag::new_short(
                tag_name::SOURCES,
                TagValue::U32(MAX_KAD_KEYWORD_AVAILABILITY),
            )],
        );
        assert_eq!(boundary.source_count, Some(MAX_KAD_KEYWORD_AVAILABILITY));

        let poisoned = SearchResult::from_tags(
            hash,
            vec![Tag::new_short(
                tag_name::SOURCES,
                TagValue::U32(MAX_KAD_KEYWORD_AVAILABILITY + 1),
            )],
        );
        assert_eq!(poisoned.source_count, None);
        assert_eq!(SearchResult::from_tags(hash, Vec::new()).source_count, None);

        for (value, expected) in [
            (TagValue::U64(0), Some(0)),
            (TagValue::U64(u64::from(u32::MAX) + 1), None),
            (TagValue::String("0".into()), None),
        ] {
            let result =
                SearchResult::from_tags(hash, vec![Tag::new_short(tag_name::SOURCES, value)]);
            assert_eq!(result.source_count, expected);
        }
    }

    #[test]
    fn test_search_result_no_filename() {
        let hash = Ed2kHash::from_bytes([2u8; 16]);
        let tags = vec![Tag::filesize(999)];
        let result = SearchResult::from_tags(hash, tags);
        assert!(result.names.is_empty());
        assert_eq!(result.size, Some(999));
    }

    #[test]
    fn test_search_result_combines_filesize_hi() {
        let hash = Ed2kHash::from_bytes([3u8; 16]);
        let tags = vec![
            Tag::new_short(tag_name::FILESIZE, TagValue::U32(1)),
            Tag::new_short(tag_name::FILESIZE_HI, TagValue::U32(2)),
        ];
        let result = SearchResult::from_tags(hash, tags);
        assert_eq!(result.size, Some((2u64 << 32) | 1));
    }

    #[test]
    fn test_search_result_overwide_high_word_does_not_make_an_exact_size() {
        let hash = Ed2kHash::from_bytes([4; 16]);
        let overwide = u64::from(u32::MAX) + 1;
        for invalid in [TagValue::UInt(overwide), TagValue::U64(overwide)] {
            let high = Tag::new_short(tag_name::FILESIZE_HI, invalid);
            let omitted_low = SearchResult::from_tags(hash, vec![high.clone()]);
            assert_eq!(omitted_low.size, None);
            let split = SearchResult::from_tags(
                hash,
                vec![Tag::filesize(7), high.clone(), Tag::filename("Sample.bin")],
            );
            assert_eq!(split.size, None);
            assert_eq!(split.names, ["Sample.bin"]);
            let full = SearchResult::from_tags(hash, vec![Tag::filesize(u64::MAX), high]);
            assert_eq!(full.size, Some(u64::MAX));
        }
    }

    #[test]
    fn kad_aich_candidate_requires_supported_responder_and_preserves_provenance() {
        let hash = Ed2kHash::from_bytes([4u8; 16]);
        let responder = Ipv4Addr::new(203, 0, 113, 9);
        let root = [0xAB; 20];
        let mut tags = aich_result_tags(3, &[(2, root)]);
        let TagValue::SmallBlob(payload) = &mut tags[3].value else {
            unreachable!();
        };
        payload.extend_from_slice(&[0xFE, 0xED]);

        let result = SearchResult::from_observation(
            hash,
            tags.clone(),
            SocketAddrV4::new(responder, 4665),
            9,
        );
        assert_eq!(
            result.reporter_endpoint,
            Some(SocketAddrV4::new(responder, 4665))
        );
        assert_eq!(
            result.aich_candidate,
            Some(KadAichCandidate {
                root,
                responder_ip: responder,
            })
        );
        assert_eq!(
            SearchResult::from_observation(
                hash,
                tags.clone(),
                SocketAddrV4::new(responder, 4665),
                8
            )
            .aich_candidate,
            None
        );
        assert_eq!(
            SearchResult::from_observation(hash, tags, SocketAddrV4::new(responder, 4665), 0)
                .aich_candidate,
            None
        );
    }

    #[test]
    fn keyword_reporter_is_retained_without_aich_metadata() {
        let hash = Ed2kHash::from_bytes([4; 16]);
        let endpoint = "192.0.2.7:4672".parse().unwrap();
        let result = SearchResult::from_observation(
            hash,
            vec![Tag::filename("sample.bin"), Tag::filesize(123)],
            endpoint,
            0,
        );
        assert_eq!(result.reporter_endpoint, Some(endpoint));
        assert!(result.aich_candidate.is_none());
        assert!(
            SearchResult::from_tags(hash, Vec::new())
                .reporter_endpoint
                .is_none()
        );
    }

    #[test]
    fn kad_aich_candidate_rejects_conflicts_and_implausible_counts() {
        let hash = Ed2kHash::from_bytes([4u8; 16]);
        let responder = Ipv4Addr::new(203, 0, 113, 9);
        assert!(
            SearchResult::from_observation(
                hash,
                aich_result_tags(4, &[(2, [0xAA; 20]), (2, [0xBB; 20])]),
                SocketAddrV4::new(responder, 4665),
                9,
            )
            .aich_candidate
            .is_none()
        );
        for (publishers, popularity) in [(1, 1), (2, 1), (8, 2), (0, 2)] {
            assert!(
                SearchResult::from_observation(
                    hash,
                    aich_result_tags(publishers, &[(popularity, [0xAA; 20])]),
                    SocketAddrV4::new(responder, 4665),
                    9,
                )
                .aich_candidate
                .is_none(),
                "publishers={publishers} popularity={popularity}"
            );
        }
        assert!(
            SearchResult::from_observation(
                hash,
                aich_result_tags(7, &[(2, [0xAA; 20])]),
                SocketAddrV4::new(responder, 4665),
                9,
            )
            .aich_candidate
            .is_some(),
            "integer ratio 7/2 matches current aMule"
        );
    }

    #[test]
    fn malformed_kad_aich_data_does_not_reject_the_search_result() {
        let hash = Ed2kHash::from_bytes([4u8; 16]);
        let responder = Ipv4Addr::new(203, 0, 113, 9);
        let malformed_payloads = vec![Vec::new(), vec![12], vec![1, 2, 0xAA], {
            let mut payload = vec![2, 2];
            payload.extend_from_slice(&[0xAA; 20]);
            payload
        }];
        for payload in malformed_payloads {
            let tags = vec![
                Tag::filename("still-usable.iso"),
                Tag::filesize(123),
                Tag::new_short(tag_name::PUBLISHINFO, TagValue::U32(0x0102_03E8)),
                Tag::new_short(tag_name::KADAICHHASHRESULT, TagValue::SmallBlob(payload)),
            ];
            let result =
                SearchResult::from_observation(hash, tags, SocketAddrV4::new(responder, 4665), 9);
            assert_eq!(result.names, vec!["still-usable.iso"]);
            assert_eq!(result.size, Some(123));
            assert!(result.aich_candidate.is_none());
        }
    }

    #[test]
    fn source_result_uses_the_first_valid_advertised_udp_port() {
        let file = Ed2kHash([1; 16]);
        let peer = Ed2kHash([2; 16]);
        let mut tags = vec![
            Tag::new_short(tag_name::SOURCEIP, TagValue::U32(0xc000_0201)),
            Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
            Tag::new_short(tag_name::SOURCEUPORT, TagValue::U64(65_537)),
            Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(0)),
        ];
        assert_eq!(
            SourceResult::from_tags(file, peer, tags.clone())
                .unwrap()
                .udp_port,
            4662
        );
        tags.push(Tag::new_short(tag_name::SOURCEUPORT, TagValue::U32(4672)));
        tags.push(Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(9999)));
        assert_eq!(
            SourceResult::from_tags(file, peer, tags).unwrap().udp_port,
            4672
        );
    }

    #[test]
    fn test_source_result_from_emule_source_tags() {
        let hash = Ed2kHash::from_bytes([4u8; 16]);
        let source_id = Ed2kHash::from_bytes([5u8; 16]);
        let tags = vec![
            Tag::new_short(tag_name::SOURCEIP, TagValue::U32(0x01020304)),
            Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
            Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(4672)),
            Tag::new_short(tag_name::SOURCETYPE, TagValue::U8(1)),
            Tag::new_short(tag_name::ENCRYPTION, TagValue::U8(0x03)),
        ];
        let result = SourceResult::from_tags(hash, source_id, tags).expect("source result");
        assert_eq!(result.source_id, source_id);
        assert_eq!(result.ip, Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(result.tcp_port, 4662);
        assert_eq!(result.udp_port, 4672);
        assert_eq!(result.obfuscation_options, Some(0x03));
    }

    #[test]
    fn source_result_rejects_duplicate_ipv4_tags() {
        let file = Ed2kHash([1; 16]);
        let peer = Ed2kHash([2; 16]);
        for duplicate in [
            TagValue::U32(0xc000_0201),
            TagValue::U32(0xc000_0202),
            TagValue::U8(1),
        ] {
            let tags = vec![
                Tag::new_short(tag_name::SOURCEIP, TagValue::U32(0xc000_0201)),
                Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
                Tag::new_short(tag_name::SOURCEIP, duplicate),
            ];
            assert!(SourceResult::from_tags(file, peer, tags).is_none());
        }
    }

    #[test]
    fn test_source_result_parses_firewalled_buddy_fields() {
        // A master-shaped firewalled LowID source entry (CSearch::ProcessResultFile
        // type 3): FT_SOURCETYPE + buddy id (FT_BUDDYHASH) + buddy relay endpoint
        // (FT_SERVERIP/FT_SERVERPORT). FT_SERVERIP is an in_addr DWORD (low
        // byte = first octet), NOT the Kad host order FT_SOURCEIP uses.
        let hash = Ed2kHash::from_bytes([9u8; 16]);
        let source_id = Ed2kHash::from_bytes([10u8; 16]);
        let tags = vec![
            Tag::new_short(tag_name::SOURCEIP, TagValue::U32(0x0A0B0C0D)),
            Tag::new_short(tag_name::SOURCEPORT, TagValue::U32(65537)),
            Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
            Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4663)),
            Tag::new_short(tag_name::SOURCETYPE, TagValue::U8(3)),
            Tag::new_short(tag_name::SERVERIP, TagValue::U32(0x886433C6)),
            Tag::new_short(tag_name::SERVERIP, TagValue::U32(0x896433C6)),
            Tag::new_short(tag_name::SERVERPORT, TagValue::U32(65537)),
            Tag::new_short(tag_name::SERVERPORT, TagValue::U64(5000)),
            Tag::new_short(tag_name::SERVERPORT, TagValue::U16(5001)),
            Tag::new_short(
                tag_name::BUDDYHASH,
                TagValue::String("0123456789abcdef0123456789abcdef".to_string()),
            ),
        ];
        let result = SourceResult::from_tags(hash, source_id, tags).expect("buddy source result");
        assert_eq!(result.source_type, 3);
        assert!(result.is_firewalled_buddy_source());
        assert_eq!(
            result.buddy_id,
            Some([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef
            ])
        );
        assert_eq!(result.buddy_ip, Some(Ipv4Addr::new(198, 51, 100, 136)));
        assert_eq!(result.buddy_port, 5000);
        assert_eq!(result.ip, Ipv4Addr::new(10, 11, 12, 13));
        assert_eq!(result.tcp_port, 4662);
    }

    #[test]
    fn test_source_result_accepts_unknown_source_type_when_endpoint_is_valid() {
        let hash = Ed2kHash::from_bytes([7u8; 16]);
        let source_id = Ed2kHash::from_bytes([8u8; 16]);
        let tags = vec![
            Tag::new_short(tag_name::SOURCEIP, TagValue::U32(0x01020304)),
            Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
            Tag::new_short(tag_name::SOURCETYPE, TagValue::U8(2)),
        ];
        let result = SourceResult::from_tags(hash, source_id, tags).expect("harvest source result");
        assert_eq!(result.ip, Ipv4Addr::new(1, 2, 3, 4));
        assert_eq!(result.udp_port, 4662);
        assert_eq!(result.obfuscation_options, None);
    }

    const NOTE_REPORTER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 4665);

    #[test]
    fn test_note_result_from_emule_note_tags() {
        let file_hash = Ed2kHash::from_bytes([5u8; 16]);
        let publisher_id = Ed2kHash::from_bytes([6u8; 16]);
        let tags = vec![
            Tag::filename("  Sample.bin  "),
            Tag::filesize(u64::from(u32::MAX) + 4096),
            Tag::new_short(
                tag_name::DESCRIPTION,
                TagValue::String("  nice  ".to_string()),
            ),
            Tag::new_short(tag_name::FILERATING, TagValue::U8(4)),
        ];
        let result = NoteResult::from_tags(file_hash, publisher_id, NOTE_REPORTER, &tags)
            .expect("note result");
        assert_eq!(result.file_hash, file_hash);
        assert_eq!(result.publisher_id, publisher_id);
        assert_eq!(result.reporter_endpoint, NOTE_REPORTER);
        assert_eq!(result.reported_file_name.as_deref(), Some("  Sample.bin  "));
        assert_eq!(result.reported_size_bytes, Some(u64::from(u32::MAX) + 4096));
        assert_eq!(result.rating, Some(4));
        assert_eq!(result.comment.as_deref(), Some("nice"));
    }

    #[test]
    fn test_note_result_rejects_empty_payload() {
        let file_hash = Ed2kHash::from_bytes([8u8; 16]);
        let publisher_id = Ed2kHash::from_bytes([9u8; 16]);
        let tags = vec![Tag::new_short(
            tag_name::DESCRIPTION,
            TagValue::String("   ".to_string()),
        )];
        assert!(NoteResult::from_tags(file_hash, publisher_id, NOTE_REPORTER, &tags).is_none());
    }

    #[test]
    fn test_note_result_filters_every_original_tag_before_the_description_cap() {
        let hash = Ed2kHash::from_bytes([5; 16]);
        let publisher = Ed2kHash::from_bytes([6; 16]);
        for token in ["HTTP://", "HTTPS://", "FTP://", "WWW.", "FTP."] {
            for field in [tag_name::FILENAME, tag_name::DESCRIPTION] {
                let tags = vec![
                    Tag::filename("Sample.bin"),
                    Tag::new_short(tag_name::DESCRIPTION, TagValue::String("Clean note".into())),
                    Tag::new_short(tag_name::FILERATING, TagValue::U8(4)),
                    Tag::new_short(
                        field,
                        TagValue::String(format!("{}{token}sample", "a".repeat(129))),
                    ),
                ];
                assert!(NoteResult::from_tags(hash, publisher, NOTE_REPORTER, &tags).is_none());
            }
        }
    }

    #[test]
    fn test_note_result_caps_utf16_without_splitting_supplementary_characters() {
        let hash = Ed2kHash::from_bytes([5; 16]);
        let publisher = Ed2kHash::from_bytes([6; 16]);
        for (prefix_len, keep_symbol) in [(126, true), (127, false)] {
            let prefix = "a".repeat(prefix_len);
            let tags = vec![Tag::new_short(
                tag_name::DESCRIPTION,
                TagValue::String(format!("{prefix}🛰tail")),
            )];
            let note = NoteResult::from_tags(hash, publisher, NOTE_REPORTER, &tags).unwrap();
            let expected = if keep_symbol {
                format!("{prefix}🛰")
            } else {
                prefix
            };
            assert_eq!(note.comment.as_deref(), Some(expected.as_str()));
        }
    }

    #[test]
    fn test_note_result_keeps_valid_zero_rating_and_ignores_malformed_numbers() {
        let hash = Ed2kHash::from_bytes([5; 16]);
        let publisher = Ed2kHash::from_bytes([6; 16]);
        for invalid in [
            TagValue::U8(6),
            TagValue::U16(260),
            TagValue::U32(261),
            TagValue::U64(u64::MAX),
            TagValue::UInt(256),
            TagValue::Float(4.0),
        ] {
            let tags = vec![
                Tag::new_short(tag_name::FILERATING, invalid),
                Tag::new_short(tag_name::FILESIZE, TagValue::String("4096".into())),
                Tag::filesize(0),
                Tag::new_short(tag_name::DESCRIPTION, TagValue::String("Note".into())),
            ];
            let note = NoteResult::from_tags(hash, publisher, NOTE_REPORTER, &tags).unwrap();
            assert_eq!((note.rating, note.reported_size_bytes), (None, None));
        }
        let rating = Tag::new_short(tag_name::FILERATING, TagValue::U64(0));
        assert_eq!(
            NoteResult::from_tags(
                hash,
                publisher,
                NOTE_REPORTER,
                std::slice::from_ref(&rating)
            )
            .unwrap()
            .rating,
            Some(0)
        );
        assert!(
            NoteResult::from_tags(
                hash,
                publisher,
                NOTE_REPORTER,
                &[rating, Tag::filesize(4096), Tag::filesize(8192)]
            )
            .is_none()
        );
    }
}
