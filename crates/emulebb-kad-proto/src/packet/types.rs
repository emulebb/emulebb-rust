use std::io::{Read, Seek, SeekFrom};

use binrw::{BinRead, BinResult, BinWrite, binrw};

use crate::error::{ProtoError, wire_count_u8, wire_count_u16};
use crate::hash::Ed2kHash;
use crate::node_id::NodeId;
use crate::tag::Tag;

const CONTACT_ENTRY_MIN_PACKET_SIZE: usize = 25;
pub(super) const TAG_MIN_PACKET_SIZE: usize = 4;
const SEARCH_RESULT_ENTRY_MIN_PACKET_SIZE: usize = 17;
const PUBLISH_ENTRY_MIN_PACKET_SIZE: usize = 17;

pub(super) fn ensure_counted_vector_fits<R: Read + Seek>(
    reader: &mut R,
    count: usize,
    minimum_element_size: usize,
) -> Result<(), ProtoError> {
    let position = reader.stream_position()?;
    let end = reader.seek(SeekFrom::End(0))?;
    reader.seek(SeekFrom::Start(position))?;

    let remaining = usize::try_from(end.saturating_sub(position)).unwrap_or(usize::MAX);
    let minimum_required = count.saturating_mul(minimum_element_size);
    if minimum_required > remaining {
        return Err(ProtoError::InvalidCountedVector {
            count,
            minimum_element_size,
            remaining,
        });
    }

    Ok(())
}

#[binrw::parser(reader, endian)]
fn read_counted_vector<T>(count: usize, minimum_element_size: usize) -> BinResult<Vec<T>>
where
    for<'a> T: BinRead<Args<'a> = ()>,
{
    if let Err(error) = ensure_counted_vector_fits(reader, count, minimum_element_size) {
        return Err(binrw::Error::Custom {
            pos: reader.stream_position().unwrap_or(0),
            err: Box::new(error),
        });
    }

    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        values.push(T::read_options(reader, endian, ())?);
    }
    Ok(values)
}

// ── ContactEntry ──────────────────────────────────────────────────────────────

#[derive(BinRead, BinWrite, Debug, Clone, PartialEq)]
#[brw(little)]
pub struct ContactEntry {
    pub node_id: NodeId,
    /// IPv4 as little-endian u32 (eMule host byte order)
    pub ip: u32,
    pub udp_port: u16,
    pub tcp_port: u16,
    pub version: u8,
}

impl ContactEntry {
    #[must_use]
    pub fn ip_addr(&self) -> std::net::Ipv4Addr {
        std::net::Ipv4Addr::from(self.ip.to_be_bytes())
    }
}

// ── BootstrapReq ─────────────────────────────────────────────────────────────

#[derive(BinRead, BinWrite, Debug, Clone, PartialEq)]
#[brw(little)]
pub struct BootstrapReq;

// ── BootstrapRes ─────────────────────────────────────────────────────────────

/// Real on-wire format (from eMule source
/// `CKademliaUDPListener::ProcessBootstrapRequest`):
///   `sender_id` (`NodeId`, 16 bytes)
///   `tcp_port` (`u16`, 2 bytes)
///   `version` (`u8`, 1 byte)
///   `count` (`u16`, 2 bytes)
///   `contacts` (`count × 25` bytes each)
#[binrw]
#[brw(little)]
#[derive(Debug, Clone, PartialEq)]
pub struct BootstrapRes {
    pub sender_id: NodeId,
    pub sender_tcp_port: u16,
    pub sender_version: u8,
    #[br(temp)]
    #[bw(try_calc = wire_count_u16("BootstrapRes.contacts", contacts.len()))]
    count: u16,
    #[br(
        parse_with = read_counted_vector,
        args(count as usize, CONTACT_ENTRY_MIN_PACKET_SIZE)
    )]
    pub contacts: Vec<ContactEntry>,
}

// ── HelloReq ─────────────────────────────────────────────────────────────────

/// Real on-wire format (from eMule source `CKademliaUDPListener::SendMyDetails`):
///   `node_id` (`NodeId`, 16 bytes)
///   `tcp_port` (`u16`, 2 bytes)
///   `version` (`u8`, 1 byte)
///   `tag_count` (`u8`, 1 byte)
///   `tags` (`tag_count × variable`)
///
/// Kad2 HELLO packets do not carry an explicit TCP IP nor a UDP verify key in
/// the payload. The sender verify key is recovered from the Kad UDP
/// obfuscation trailer instead.
#[binrw]
#[brw(little)]
#[derive(Debug, Clone, PartialEq)]
pub struct HelloReq {
    pub node_id: NodeId,
    pub tcp_port: u16,
    pub version: u8,
    #[br(temp)]
    #[bw(try_calc = wire_count_u8("HelloReq.tags", tags.len()))]
    tag_count: u8,
    #[br(
        parse_with = read_counted_vector,
        args(tag_count as usize, TAG_MIN_PACKET_SIZE)
    )]
    pub tags: Vec<Tag>,
}

// ── HelloRes ─────────────────────────────────────────────────────────────────

/// Real on-wire format matches [`HelloReq`].
#[binrw]
#[brw(little)]
#[derive(Debug, Clone, PartialEq)]
pub struct HelloRes {
    pub node_id: NodeId,
    pub tcp_port: u16,
    pub version: u8,
    #[br(temp)]
    #[bw(try_calc = wire_count_u8("HelloRes.tags", tags.len()))]
    tag_count: u8,
    #[br(
        parse_with = read_counted_vector,
        args(tag_count as usize, TAG_MIN_PACKET_SIZE)
    )]
    pub tags: Vec<Tag>,
}

// ── HelloResAck ──────────────────────────────────────────────────────────────

/// Kad hello acknowledgment payload used by the three-way hello handshake.
#[binrw]
#[brw(little)]
#[derive(Debug, Clone, PartialEq)]
pub struct HelloResAck {
    /// Node ID that confirms the ACK sender's identity.
    pub node_id: NodeId,
    #[br(temp)]
    #[bw(try_calc = wire_count_u8("HelloResAck.tags", tags.len()))]
    tag_count: u8,
    /// Reserved tag list. eMule currently sends an empty list here.
    #[br(
        parse_with = read_counted_vector,
        args(tag_count as usize, TAG_MIN_PACKET_SIZE)
    )]
    pub tags: Vec<Tag>,
}

// ── Req ──────────────────────────────────────────────────────────────────────
//
// eMule wire format (KADEMLIA2_REQ):
//   count_to_return: u8   — KADEMLIA_FIND_VALUE(2), KADEMLIA_FIND_NODE(0x0B), KADEMLIA_STORE(4)
//   target:          NodeId (16 bytes)
//   recipient_id:    NodeId (16 bytes) — the ID we believe the recipient has (sanity check)

#[derive(BinRead, BinWrite, Debug, Clone, PartialEq)]
#[brw(little)]
pub struct Req {
    /// How many closest contacts to return (`KADEMLIA_FIND_VALUE/FIND_NODE/STORE`).
    pub count: u8,
    pub target: NodeId,
    /// The `NodeId` we believe the recipient has. Recipient drops packet if mismatch.
    pub recipient_id: NodeId,
}

// ── Res ──────────────────────────────────────────────────────────────────────

#[binrw]
#[brw(little)]
#[derive(Debug, Clone, PartialEq)]
pub struct Res {
    pub target: NodeId,
    #[br(temp)]
    #[bw(try_calc = wire_count_u8("Res.contacts", contacts.len()))]
    count: u8,
    #[br(
        parse_with = read_counted_vector,
        args(count as usize, CONTACT_ENTRY_MIN_PACKET_SIZE)
    )]
    pub contacts: Vec<ContactEntry>,
}

// ── SearchKeyReq ─────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchKeyReq {
    pub target: NodeId,
    pub start_position: u16,
    /// Raw trailing bytes preserved for restrictive keyword searches.
    ///
    /// eMule/aMule append the serialized search expression tree here when the
    /// high bit of `start_position` is set. We keep the payload opaque so the
    /// runtime can harvest and replay the exact wire shape without attempting
    /// to parse it yet.
    pub restrictive_payload: Vec<u8>,
}

// ── SearchSourceReq ──────────────────────────────────────────────────────────

#[derive(BinRead, BinWrite, Debug, Clone, PartialEq)]
#[brw(little)]
pub struct SearchSourceReq {
    pub target: NodeId,
    /// Legacy source-page offset that still remains on the classic eMule wire.
    ///
    /// The oracle expects `KADEMLIA2_SEARCH_SOURCE_REQ` to carry this `u16`
    /// field immediately before the 64-bit file size.
    pub start_position: u16,
    pub size: u64,
}

// ── SearchNotesReq ───────────────────────────────────────────────────────────

#[derive(BinRead, BinWrite, Debug, Clone, PartialEq)]
#[brw(little)]
pub struct SearchNotesReq {
    pub target: NodeId,
    pub size: u64,
}

/// Query selector carried by the legacy v2 `KADEMLIA_SEARCH_REQ` opcode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegacySearchKind {
    /// Keyword search. An empty expression writes stock's two-byte `0, 0`
    /// large-file-capable marker; a non-empty expression writes marker `2`
    /// followed by the serialized search tree.
    Keyword { restrictive_payload: Vec<u8> },
    /// Source search. Legacy v2 carries only marker `1`, with no file size.
    Source,
}

/// Legacy v2 keyword/source search request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacySearchReq {
    pub target: NodeId,
    pub kind: LegacySearchKind,
}

/// Legacy v2 notes request. Stock appends its own Kad ID after the target.
#[derive(BinRead, BinWrite, Debug, Clone, PartialEq, Eq)]
#[brw(little)]
pub struct LegacySearchNotesReq {
    pub target: NodeId,
    pub requester_id: NodeId,
}

// ── SearchResultEntry ────────────────────────────────────────────────────────
//
// eMule CEntry::WriteTagListInc writes: [tag_count:u8][tags...]
// So each result in SearchRes is: [entry_id:16][tag_count:u8][tags...]

#[binrw]
#[brw(little)]
#[derive(Debug, Clone, PartialEq)]
pub struct SearchResultEntry {
    /// Generic per-entry identity from the oracle `SEARCH_RES` layout.
    ///
    /// Keyword results carry the file hash here. Source results carry the
    /// source/client identity. Notes results carry the note author/source
    /// identity.
    pub entry_id: Ed2kHash,
    #[br(temp)]
    #[bw(try_calc = wire_count_u8("SearchResultEntry.tags", tags.len()))]
    tag_count: u8,
    #[br(
        parse_with = read_counted_vector,
        args(tag_count as usize, TAG_MIN_PACKET_SIZE)
    )]
    pub tags: Vec<Tag>,
}

// ── SearchRes ────────────────────────────────────────────────────────────────
//
// eMule Indexed.cpp SendValidKeywordResult wire format:
//   sender_id: NodeId (16 bytes) — the responder's Kad ID
//   target:    NodeId (16 bytes) — echoed request target
//   count:     u16               — number of results in this packet
//   count × SearchResultEntry

#[binrw]
#[brw(little)]
#[derive(Debug, Clone, PartialEq)]
pub struct SearchRes {
    /// The Kad ID of the node sending this response.
    pub sender_id: NodeId,
    /// Echoed search target from the request.
    ///
    /// Keyword searches echo the keyword hash here, while source and notes
    /// searches echo the searched file hash in the same 16-byte slot.
    pub target: NodeId,
    #[br(temp)]
    #[bw(try_calc = wire_count_u16("SearchRes.results", results.len()))]
    count: u16,
    #[br(
        parse_with = read_counted_vector,
        args(count as usize, SEARCH_RESULT_ENTRY_MIN_PACKET_SIZE)
    )]
    pub results: Vec<SearchResultEntry>,
}

/// Legacy v2 search response. Unlike Kad2 `SEARCH_RES`, this layout has no
/// sender-ID prefix; the datagram endpoint is the responder identity.
#[derive(Debug, Clone, PartialEq)]
pub struct LegacySearchRes {
    pub target: NodeId,
    pub results: Vec<SearchResultEntry>,
}

// ── PublishEntry ─────────────────────────────────────────────────────────────

#[binrw]
#[brw(little)]
#[derive(Debug, Clone, PartialEq)]
pub struct PublishEntry {
    // WHY: eMule and aMule write each keyword file ID as CUInt128.
    // The index and transfer owner require canonical eD2K bytes.
    #[br(map = Ed2kHash::from_kad_uint128_wire_bytes)]
    #[bw(map = |hash: &Ed2kHash| hash.to_kad_uint128_wire_bytes())]
    pub hash: Ed2kHash,
    #[br(temp)]
    #[bw(try_calc = wire_count_u8("PublishEntry.tags", tags.len()))]
    tag_count: u8,
    #[br(
        parse_with = read_counted_vector,
        args(tag_count as usize, TAG_MIN_PACKET_SIZE)
    )]
    pub tags: Vec<Tag>,
}

// ── PublishKeyReq ────────────────────────────────────────────────────────────

#[binrw]
#[brw(little)]
#[derive(Debug, Clone, PartialEq)]
pub struct PublishKeyReq {
    pub target: NodeId,
    #[br(temp)]
    #[bw(try_calc = wire_count_u16("PublishKeyReq.entries", entries.len()))]
    count: u16,
    #[br(
        parse_with = read_counted_vector,
        args(count as usize, PUBLISH_ENTRY_MIN_PACKET_SIZE)
    )]
    pub entries: Vec<PublishEntry>,
}

// ── PublishSourceReq ─────────────────────────────────────────────────────────

#[binrw]
#[brw(little)]
#[derive(Debug, Clone, PartialEq)]
pub struct PublishSourceReq {
    /// File-hash target being published.
    pub target: NodeId,
    /// Publisher/source identity carried in the second 16-byte slot.
    ///
    /// eMule uses a source-publish client identity here rather than another
    /// file hash. The Rust type stays `NodeId` because the wire slot is just 16
    /// opaque bytes.
    pub publisher_id: NodeId,
    #[br(temp)]
    #[bw(try_calc = wire_count_u8("PublishSourceReq.tags", tags.len()))]
    tag_count: u8,
    #[br(
        parse_with = read_counted_vector,
        args(tag_count as usize, TAG_MIN_PACKET_SIZE)
    )]
    pub tags: Vec<Tag>,
}

// ── PublishNotesReq ──────────────────────────────────────────────────────────

#[binrw]
#[brw(little)]
#[derive(Debug, Clone, PartialEq)]
pub struct PublishNotesReq {
    /// File hash target of the notes publish operation.
    pub target: NodeId,
    /// Publisher Kad node identity written into the second 128-bit field.
    ///
    /// The wire width is still 16 bytes, but the semantic meaning is publisher
    /// identity rather than a note-specific hash.
    pub publisher_id: NodeId,
    #[br(temp)]
    #[bw(try_calc = wire_count_u8("PublishNotesReq.tags", tags.len()))]
    tag_count: u8,
    /// Note payload tags such as filename, filesize, rating, and description.
    #[br(
        parse_with = read_counted_vector,
        args(tag_count as usize, TAG_MIN_PACKET_SIZE)
    )]
    pub tags: Vec<Tag>,
}

// ── PublishRes ───────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub struct PublishRes {
    pub target: NodeId,
    pub load: u8,
    /// Optional future-use byte. eMule currently treats bit 0 as a request for
    /// an empty `KADEMLIA2_PUBLISH_RES_ACK` when the response used a UDP key.
    pub options: Option<u8>,
}

/// Legacy v2/v3 publish response. The load byte is optional on this wire
/// family and there is no ACK-request option byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyPublishRes {
    pub target: NodeId,
    pub load: Option<u8>,
}

// ── PublishResAck ────────────────────────────────────────────────────────────

#[derive(BinRead, BinWrite, Debug, Clone, PartialEq)]
#[brw(little)]
pub struct PublishResAck;

// ── FirewalledReq ────────────────────────────────────────────────────────────

#[derive(BinRead, BinWrite, Debug, Clone, PartialEq)]
#[brw(little)]
pub struct FirewalledReq {
    pub tcp_port: u16,
}

// ── Firewalled2Req ───────────────────────────────────────────────────────────

/// Extended TCP firewall-check request used by Kad version 7+ peers.
#[derive(BinRead, BinWrite, Debug, Clone, PartialEq)]
#[brw(little)]
pub struct Firewalled2Req {
    pub tcp_port: u16,
    // WHY: FirewalledCheck writes GetClientHash() as CUInt128. RequestTCP
    // needs the canonical eD2K user hash for the return connection.
    #[br(map = Ed2kHash::from_kad_uint128_wire_bytes)]
    #[bw(map = |hash: &Ed2kHash| hash.to_kad_uint128_wire_bytes())]
    pub user_hash: Ed2kHash,
    pub connect_options: u8,
}

// ── FirewalledRes ────────────────────────────────────────────────────────────

#[derive(BinRead, BinWrite, Debug, Clone, PartialEq)]
#[brw(little)]
pub struct FirewalledRes {
    pub ip: u32,
}

// ── FirewalledAckRes ─────────────────────────────────────────────────────────

#[derive(BinRead, BinWrite, Debug, Clone, PartialEq)]
#[brw(little)]
pub struct FirewalledAckRes;

// ── FirewallUdp ──────────────────────────────────────────────────────────────

#[derive(BinRead, BinWrite, Debug, Clone, PartialEq)]
#[brw(little)]
pub struct FirewallUdp {
    pub error_code: u8,
    pub udp_port: u16,
}

// ── FindBuddyReq / FindBuddyRes / CallbackReq ───────────────────────────────

/// Buddy-discovery request sent by a firewalled Kad node.
///
/// Oracle semantics from eMule `Search.cpp` and `KademliaUDPListener.cpp`:
/// `buddy_id` is the Kad search target used to find a relay node, while
/// `client_hash` is the requester's eD2k client hash used for later TCP
/// callback routing.
#[derive(Debug, Clone, PartialEq)]
pub struct FindBuddyReq {
    pub buddy_id: NodeId,
    pub client_hash: Ed2kHash,
    pub tcp_port: u16,
    /// aMule's optional 35th byte, including requester NAT transport bits.
    pub connect_options: Option<u8>,
    /// Bounded, untrusted extension block on keyed served-client refreshes.
    pub extensions: Vec<u8>,
}

impl FindBuddyReq {
    /// Maximum trailing extension data aMule will pass to a hint reader.
    pub const MAX_EXTENSIONS: usize = 128;
}

/// Buddy-discovery response returned by the selected relay candidate.
///
/// The optional `connect_options` byte is appended by newer oracle versions so
/// the requester can decide whether future buddy traffic should prefer an
/// obfuscated TCP connection.
#[derive(Debug, Clone, PartialEq)]
pub struct FindBuddyRes {
    pub buddy_id: NodeId,
    pub client_hash: Ed2kHash,
    pub tcp_port: u16,
    pub connect_options: Option<u8>,
}

/// Buddy callback request asking the relay node to initiate a TCP callback.
///
/// `buddy_id` is the buddy-search target originally used by the remote low-ID
/// client, while `file_hash` identifies the shared file that motivated the
/// callback in the common source-search flow.
#[derive(Debug, Clone, PartialEq)]
pub struct CallbackReq {
    pub buddy_id: NodeId,
    pub file_hash: Ed2kHash,
    pub tcp_port: u16,
    pub crypt: Option<CallbackCrypt>,
}

/// Optional callback credentials carried by aMule and compatible Buddies.
/// Only the two endpoints interpret the raw user hash and connect options.
/// A relay copies the bounded suffix without interpreting future TLVs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallbackCrypt {
    pub connect_options: u8,
    pub user_hash: [u8; 16],
    tail: Vec<u8>,
}

impl CallbackCrypt {
    const MAX_TAIL: usize = 256;

    pub fn new(connect_options: u8, user_hash: [u8; 16]) -> Self {
        Self {
            connect_options,
            user_hash,
            tail: Vec::new(),
        }
    }

    /// Starts at the options byte, after the four reserved request bytes
    /// (absent in the relayed TCP body). Partial suffixes are legacy.
    pub fn from_suffix(bytes: &[u8]) -> Option<Self> {
        let (fields, tail) = bytes.split_at_checked(17)?;
        let mut result = Self::new(fields[0], fields[1..].try_into().ok()?);
        if tail.len() <= Self::MAX_TAIL {
            result.tail.extend_from_slice(tail);
        }
        Some(result)
    }

    pub(super) fn tail(&self) -> &[u8] {
        &self.tail
    }

    pub fn append_to(&self, bytes: &mut Vec<u8>) {
        bytes.push(self.connect_options);
        bytes.extend_from_slice(&self.user_hash);
        bytes.extend_from_slice(&self.tail);
    }
}

// ── Ping / Pong ──────────────────────────────────────────────────────────────

#[derive(BinRead, BinWrite, Debug, Clone, PartialEq)]
#[brw(little)]
pub struct Ping;

/// Kad liveness response carrying the UDP source port observed by the responder.
///
/// eMule uses this packet not only as a reply-to-ping marker, but also as an
/// external-port hint for Kad firewall probing.
#[derive(BinRead, BinWrite, Debug, Clone, PartialEq)]
#[brw(little)]
pub struct Pong {
    pub udp_port: u16,
}
