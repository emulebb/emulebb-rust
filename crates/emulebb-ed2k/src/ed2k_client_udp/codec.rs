//! Wire codec for the client-to-client eD2k UDP reask opcodes
//! (`OP_REASKFILEPING` family), framed exactly as `emulebb-main` does (see
//! `docs/design/udp-source-reask.md`). All four are `OP_EMULEPROT` opcodes on the
//! *client UDP* socket, disambiguated from the same numeric opcodes on other
//! sockets purely by socket + protocol byte.
//!
//! Wire bodies (after the `[OP_EMULEPROT][opcode]` UDP header, pre-obfuscation):
//! - `OP_REASKFILEPING` (downloader -> source):
//!   `hash16` + (sender udp_version > 3: partstatus) + (sender udp_version > 2:
//!   `u16` complete-source count).
//! - `OP_REASKACK` (source -> downloader): (source udp_version > 3: partstatus)
//!   + `u16` queue position.
//! - `OP_QUEUEFULL`, `OP_FILENOTFOUND`: empty body.
//!
//! `partstatus` is `u16 part_count` + a `ceil(part_count / 8)` bitfield, LSB-first
//! within each byte (the same layout as OP_FILESTATUS). A `part_count` of 0 means
//! "no partfile" (request) or "complete file" (answer).

use anyhow::{Result, bail};
use emulebb_kad_proto::Ed2kHash;

/// `OP_EMULEPROT` reask opcodes on the client UDP socket.
pub(crate) const OP_REASKFILEPING: u8 = 0x90;
pub(crate) const OP_REASKACK: u8 = 0x91;
pub(crate) const OP_FILENOTFOUND: u8 = 0x92;
pub(crate) const OP_QUEUEFULL: u8 = 0x93;
/// LowID buddy-relayed reask (`OP_REASKCALLBACKUDP`): sent to the source's Kad
/// buddy when the source is LowID. Phase 2 — codec only; the transport that
/// relays it (and which eMule sends *unencrypted*, since the buddy's Kad version
/// is unknown) is deferred with the rest of the reask transport.
pub(crate) const OP_REASKCALLBACKUDP: u8 = 0x94;
/// Direct-UDP-callback request (`OP_DIRECTCALLBACKREQ`): a peer that cannot reach
/// us over TCP (we are the firewalled LowID side that advertised MISCOPTIONS2 bit
/// 12) asks us to connect out to it. Body
/// `<TCPPort u16 LE><Userhash 16><ConnectOptions u8>` (oracle `Opcodes.h` /
/// `BaseClient.cpp:1481` `OP_DIRECTCALLBACKREQ`).
pub(crate) const OP_DIRECTCALLBACKREQ: u8 = 0x95;

/// Decoded `OP_REASKFILEPING` request (uploader/reciprocity side).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReaskFilePing {
    pub file_hash: Ed2kHash,
    /// Sender's part availability, when it advertised one (udp_version > 3 and it
    /// holds a partfile). `None` means no partfile / not advertised.
    pub part_status: Option<Vec<bool>>,
    /// Sender's reported complete-source count (udp_version > 2), else `None`.
    pub complete_source_count: Option<u16>,
}

/// Version-gated source availability carried by `OP_REASKACK`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ReaskAckPartStatus {
    /// UDP versions 1-3 do not carry a part-status field.
    NotIncluded,
    /// A zero part count is stock's complete-source representation.
    CompleteSource,
    /// Per-part source availability from a version-4 ACK.
    Bitmap(Vec<bool>),
    /// A version-4 bitmap whose virtual EOF byte was omitted.
    CompactBitmap(Vec<bool>),
}

impl ReaskAckPartStatus {
    pub(crate) const fn wire_part_count(&self) -> Option<usize> {
        match self {
            Self::NotIncluded => None,
            Self::CompleteSource => Some(0),
            Self::Bitmap(parts) => Some(parts.len()),
            Self::CompactBitmap(parts) => Some(parts.len() + 1),
        }
    }
}

/// Decoded `OP_REASKACK` reply (downloader side).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReaskAck {
    /// Uploader's version-gated part availability.
    pub part_status: ReaskAckPartStatus,
    /// Our position in the uploader's queue.
    pub queue_position: u16,
}

/// Decoded `OP_REASKCALLBACKUDP` request (LowID buddy-relayed reask). Same as
/// `OP_REASKFILEPING` with the source's buddy Kad id prepended.
///
/// The buddy relays this by stripping the 16-byte buddy-id and forwarding
/// everything after it (`file_hash` + the version-gated reask tail) verbatim to
/// the firewalled source it serves — the oracle never re-parses or re-encodes the
/// tail (`ClientUDPSocket.cpp` `memcpy(response->pBuffer + 6, packet + 16, ...)`).
/// So we keep the raw post-buddy-id bytes in `forwarded_tail` rather than
/// round-tripping them through the version-gated codec (which would misparse or
/// drop a legacy udp_version <= 3 sender's tail).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReaskCallbackUdp {
    /// The source's buddy Kad id (`GetBuddyID`), which relays the reask.
    pub buddy_id: Ed2kHash,
    pub file_hash: Ed2kHash,
    /// The raw bytes after the 16-byte buddy-id (`file_hash` + version-gated
    /// tail), forwarded verbatim by the buddy relay.
    pub forwarded_tail: Vec<u8>,
}

/// Decoded `OP_DIRECTCALLBACKREQ` request (we are the firewalled LowID source the
/// requester cannot reach over TCP; we connect out to it). The requester's IP is
/// the UDP sender IP (not in the body); the TCP port to connect to is `tcp_port`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DirectCallbackReq {
    /// The requester's listen TCP port to connect back to.
    pub tcp_port: u16,
    /// The requester's user hash (passed to the outbound hello for secure ident).
    pub user_hash: [u8; 16],
    /// The requester's advertised connect options byte (`GetMyConnectOptions`).
    pub connect_options: u8,
}

/// Decodes an `OP_DIRECTCALLBACKREQ` body
/// `<TCPPort u16 LE><Userhash 16><ConnectOptions u8>` (oracle
/// `ClientUDPSocket.cpp:438-442` + `ProtocolGuards.h HasUdpDirectCallbackRequest`
/// which requires `>= 19` bytes).
pub(crate) fn decode_direct_callback_req(body: &[u8]) -> Result<DirectCallbackReq> {
    if body.len() < 19 {
        bail!("short OP_DIRECTCALLBACKREQ body ({})", body.len());
    }
    let tcp_port = u16::from_le_bytes([body[0], body[1]]);
    let user_hash: [u8; 16] = body[2..18].try_into()?;
    let connect_options = body[18];
    Ok(DirectCallbackReq {
        tcp_port,
        user_hash,
        connect_options,
    })
}

/// Encodes a `partstatus` field: `u16 count` + LSB-first bitfield. `None` (no
/// partfile / complete file) encodes as `u16 0`.
fn encode_part_status(part_status: Option<&[bool]>, file_size: Option<u64>) -> Vec<u8> {
    let Some(parts) = part_status else {
        return 0u16.to_le_bytes().to_vec();
    };
    let count = file_size.map_or_else(
        || u16::try_from(parts.len()).unwrap_or(u16::MAX),
        crate::ed2k_transfer::ed2k_part_count,
    );
    let data_parts = file_size
        .map(|size| size.div_ceil(crate::ed2k_transfer::ED2K_PART_SIZE))
        .unwrap_or(u64::from(count))
        .min(u64::from(count)) as usize;
    // Stock reads only enough bytes for physical parts before reading the
    // suffix. Set the virtual EOF bit if it fits in that same bitmap.
    let bitmap_bits = usize::from(count).min(data_parts.div_ceil(8) * 8);
    let mut out = count.to_le_bytes().to_vec();
    let mut current = 0u8;
    for index in 0..bitmap_bits {
        if index >= data_parts || parts.get(index).copied().unwrap_or(false) {
            current |= 1 << (index % 8);
        }
        if index % 8 == 7 {
            out.push(current);
            current = 0;
        }
    }
    if !bitmap_bits.is_multiple_of(8) {
        out.push(current);
    }
    out
}

struct DecodedPartStatus<'a> {
    bitmap: Option<Vec<bool>>,
    tail: &'a [u8],
    compact: bool,
}

/// Decodes the bitmap, its layout, and the remaining bytes.
fn decode_part_status(buf: &[u8], suffix_len: usize) -> Result<DecodedPartStatus<'_>> {
    if buf.len() < 2 {
        bail!("short reask partstatus header");
    }
    let count = usize::from(u16::from_le_bytes([buf[0], buf[1]]));
    if count == 0 {
        return Ok(DecodedPartStatus {
            bitmap: None,
            tail: &buf[2..],
            compact: false,
        });
    }
    let mut bitfield_len = count.div_ceil(8);
    // A virtual EOF bit may require a separate byte in the wide stock
    // writer layout. Some peers omit that byte and retain the declared count.
    let compact = count > 1 && count % 8 == 1 && buf.len() == 1 + bitfield_len + suffix_len;
    if compact {
        bitfield_len -= 1;
    }
    let end = 2 + bitfield_len;
    if buf.len() < end {
        bail!("short reask partstatus bitfield ({count} parts)");
    }
    let bitfield = &buf[2..end];
    let bitmap = (0..count.min(bitfield_len * 8))
        .map(|index| (bitfield[index / 8] >> (index % 8)) & 1 == 1)
        .collect();
    Ok(DecodedPartStatus {
        bitmap: Some(bitmap),
        tail: &buf[end..],
        compact,
    })
}

/// Encodes the `OP_DIRECTCALLBACKREQ` body
/// `<TCPPort u16 LE><Userhash 16><ConnectOptions u8>` — the request WE send to a
/// firewalled type-6 source so it TCP-connects back to us (oracle
/// `BaseClient.cpp` `CCS_DIRECTCALLBACK`: our port, our userhash,
/// `GetMyConnectOptions(true, false)`).
pub(crate) fn encode_direct_callback_req(
    our_tcp_port: u16,
    our_user_hash: &[u8; 16],
    connect_options: u8,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(19);
    body.extend_from_slice(&our_tcp_port.to_le_bytes());
    body.extend_from_slice(our_user_hash);
    body.push(connect_options);
    body
}

/// Encodes the `OP_REASKFILEPING` body. `sender_udp_version` is the TARGET
/// peer's advertised UDP version: eMule's `UDPReaskForDownload` gates the
/// optional tails on the remote client's `GetUDPVersion()` (`>3` part status,
/// `>2` complete-source count) so an old peer never receives bytes it cannot
/// parse.
pub(crate) fn encode_reask_file_ping(
    file_size: Option<u64>,
    file_hash: &Ed2kHash,
    part_status: Option<&[bool]>,
    complete_source_count: u16,
    sender_udp_version: u8,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(16 + 4);
    body.extend_from_slice(&file_hash.0);
    if sender_udp_version > 3 {
        body.extend_from_slice(&encode_part_status(part_status, file_size));
    }
    if sender_udp_version > 2 {
        body.extend_from_slice(&complete_source_count.to_le_bytes());
    }
    body
}

/// Decodes an `OP_REASKFILEPING` body. `sender_udp_version` is the *peer's*
/// advertised UDP version (learned at hello time).
pub(crate) fn decode_reask_file_ping(body: &[u8], sender_udp_version: u8) -> Result<ReaskFilePing> {
    let (file_hash, tail) = split_reask_file_ping(body)?;
    let (part_status, complete_source_count) =
        decode_reask_file_ping_state(tail, sender_udp_version, None)?;
    Ok(ReaskFilePing {
        file_hash,
        part_status,
        complete_source_count,
    })
}

pub(crate) fn decode_reask_file_ping_state(
    mut rest: &[u8],
    sender_udp_version: u8,
    file_size: Option<u64>,
) -> Result<(Option<Vec<bool>>, Option<u16>)> {
    let mut part_status = None;
    if sender_udp_version > 3 {
        if let Some(file_size) = file_size {
            let Some(count) = rest.first_chunk::<2>() else {
                bail!("short reask partstatus header");
            };
            let count = u16::from_le_bytes(*count);
            // Stock clears the old requester state and stops reading extended
            // info on a count mismatch, but still refreshes the queue and ACKs.
            if count != 0 && count != crate::ed2k_transfer::ed2k_part_count(file_size) {
                return Ok((None, None));
            }
        }
        let decoded = decode_part_status(rest, size_of::<u16>())?;
        part_status = decoded.bitmap;
        if let (Some(parts), Some(file_size)) = (&mut part_status, file_size) {
            let physical_parts = file_size.div_ceil(crate::ed2k_transfer::ED2K_PART_SIZE);
            if let Ok(physical_parts) = usize::try_from(physical_parts) {
                parts.truncate(physical_parts);
            }
        }
        rest = decoded.tail;
    }
    let mut complete_source_count = None;
    if sender_udp_version > 2 {
        if rest.len() < 2 {
            bail!("short OP_REASKFILEPING complete-source count");
        }
        complete_source_count = Some(u16::from_le_bytes([rest[0], rest[1]]));
    }
    Ok((part_status, complete_source_count))
}

pub(crate) fn split_reask_file_ping(body: &[u8]) -> Result<(Ed2kHash, &[u8])> {
    let Some((hash, tail)) = body.split_first_chunk() else {
        bail!("short OP_REASKFILEPING body ({})", body.len());
    };
    Ok((Ed2kHash::from_bytes(*hash), tail))
}

/// Encodes the `OP_REASKACK` body. `peer_udp_version` is the *downloader's*
/// version (we are the uploader answering): it gates the leading partstatus.
pub(crate) fn encode_reask_ack(
    file_size: Option<u64>,
    part_status: Option<&[bool]>,
    queue_position: u16,
    peer_udp_version: u8,
) -> Vec<u8> {
    let mut body = Vec::new();
    if peer_udp_version > 3 {
        body.extend_from_slice(&encode_part_status(part_status, file_size));
    }
    body.extend_from_slice(&queue_position.to_le_bytes());
    body
}

/// Decodes an `OP_REASKACK` body using the replying peer's UDP version.
pub(crate) fn decode_reask_ack(body: &[u8], peer_udp_version: u8) -> Result<ReaskAck> {
    let mut rest = body;
    let part_status = if peer_udp_version > 3 {
        let decoded = decode_part_status(rest, size_of::<u16>())?;
        rest = decoded.tail;
        match decoded.bitmap {
            None => ReaskAckPartStatus::CompleteSource,
            Some(parts) if decoded.compact => ReaskAckPartStatus::CompactBitmap(parts),
            Some(parts) => ReaskAckPartStatus::Bitmap(parts),
        }
    } else {
        ReaskAckPartStatus::NotIncluded
    };
    if rest.len() < 2 {
        bail!("short OP_REASKACK queue position");
    }
    let queue_position = u16::from_le_bytes([rest[0], rest[1]]);
    Ok(ReaskAck {
        part_status,
        queue_position,
    })
}

/// Encodes the `OP_REASKCALLBACKUDP` body: `buddy_id16` + `file_hash16` + the same
/// `sender_udp_version`-gated partstatus/complete-count tail as `OP_REASKFILEPING`.
pub(crate) fn encode_reask_callback_udp(
    file_size: Option<u64>,
    buddy_id: &Ed2kHash,
    file_hash: &Ed2kHash,
    part_status: Option<&[bool]>,
    complete_source_count: u16,
    sender_udp_version: u8,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(16 + 16 + 4);
    body.extend_from_slice(&buddy_id.0);
    body.extend_from_slice(&file_hash.0);
    if sender_udp_version > 3 {
        body.extend_from_slice(&encode_part_status(part_status, file_size));
    }
    if sender_udp_version > 2 {
        body.extend_from_slice(&complete_source_count.to_le_bytes());
    }
    body
}

/// Decodes an `OP_REASKCALLBACKUDP` body for buddy relaying. The buddy forwards
/// everything after the 16-byte buddy-id verbatim (oracle `ClientUDPSocket.cpp`
/// forwards `packet + 16` without parsing the version-gated tail), so this only
/// splits off the buddy-id and keeps the remaining bytes untouched rather than
/// interpreting the partstatus / complete-source-count tail (which would misparse
/// or drop a legacy udp_version <= 3 sender). We still require a full file hash so
/// the relayed `OP_REASKCALLBACKTCP` carries a decodable hash.
pub(crate) fn decode_reask_callback_udp(body: &[u8]) -> Result<ReaskCallbackUdp> {
    // Two hashes, the 16-bit part count and its largest bitfield, then
    // the source count. Bound the copy before allocating a held relay.
    if body.len() > 32 + 2 + 8192 + 2 {
        bail!("oversized OP_REASKCALLBACKUDP body ({})", body.len());
    }
    if body.len() < 32 {
        bail!("short OP_REASKCALLBACKUDP body ({})", body.len());
    }
    let buddy_id = Ed2kHash::from_bytes(body[..16].try_into()?);
    let file_hash = Ed2kHash::from_bytes(body[16..32].try_into()?);
    let forwarded_tail = body[16..].to_vec();
    Ok(ReaskCallbackUdp {
        buddy_id,
        file_hash,
        forwarded_tail,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash() -> Ed2kHash {
        Ed2kHash::from_bytes([
            0x9e, 0xce, 0xd4, 0x7d, 0xf2, 0xed, 0xfb, 0xd7, 0x2f, 0x29, 0xf9, 0x34, 0x47, 0xd6,
            0x0b, 0x7b,
        ])
    }

    #[test]
    fn direct_callback_req_decodes_oracle_layout() {
        // <TCPPort u16 LE><Userhash 16><ConnectOptions u8> (oracle BaseClient.cpp:1481).
        let mut body = Vec::new();
        body.extend_from_slice(&4662u16.to_le_bytes());
        let user_hash = [0x5Au8; 16];
        body.extend_from_slice(&user_hash);
        body.push(0x03);
        let decoded = decode_direct_callback_req(&body).unwrap();
        assert_eq!(decoded.tcp_port, 4662);
        assert_eq!(decoded.user_hash, user_hash);
        assert_eq!(decoded.connect_options, 0x03);
    }

    #[test]
    fn direct_callback_req_rejects_short_body() {
        // 18 bytes is one short of the oracle HasUdpDirectCallbackRequest >= 19 gate.
        assert!(decode_direct_callback_req(&[0u8; 18]).is_err());
        assert!(decode_direct_callback_req(&[]).is_err());
    }

    #[test]
    fn direct_callback_req_encode_decode_roundtrips() {
        let user_hash = [0xA7u8; 16];
        let body = encode_direct_callback_req(4662, &user_hash, 0x0B);
        assert_eq!(body.len(), 19);
        let decoded = decode_direct_callback_req(&body).unwrap();
        assert_eq!(decoded.tcp_port, 4662);
        assert_eq!(decoded.user_hash, user_hash);
        assert_eq!(decoded.connect_options, 0x0B);
    }

    #[test]
    fn part_status_round_trip_lsb_first() {
        // 10 parts: have 0,1,3,9 -> byte0 = 0b0000_1011, byte1 = 0b0000_0010.
        let parts = [
            true, true, false, true, false, false, false, false, false, true,
        ];
        let encoded = encode_part_status(Some(&parts), None);
        assert_eq!(encoded[0..2], 10u16.to_le_bytes());
        assert_eq!(encoded[2], 0b0000_1011);
        assert_eq!(encoded[3], 0b0000_0010);
        let decoded = decode_part_status(&encoded, 0).unwrap();
        assert!(!decoded.compact);
        assert_eq!(decoded.bitmap.unwrap(), parts);
        assert!(decoded.tail.is_empty());
    }

    #[test]
    fn part_status_none_is_u16_zero() {
        assert_eq!(encode_part_status(None, None), vec![0, 0]);
        let decoded = decode_part_status(&[0, 0, 0xAB], 0).unwrap();
        assert!(!decoded.compact);
        assert!(decoded.bitmap.is_none());
        assert_eq!(decoded.tail, &[0xAB]);
    }

    #[test]
    fn reask_file_ping_v4_round_trip_with_partstatus_and_count() {
        let parts = [true, false, true];
        let body = encode_reask_file_ping(None, &hash(), Some(&parts), 7, 4);
        let decoded = decode_reask_file_ping(&body, 4).unwrap();
        assert_eq!(decoded.file_hash, hash());
        assert_eq!(decoded.part_status.unwrap(), parts);
        assert_eq!(decoded.complete_source_count, Some(7));
    }

    #[test]
    fn version_four_exact_part_geometry_keeps_reask_and_ack_suffixes_aligned() {
        use crate::ed2k_transfer::ED2K_PART_SIZE;

        for (data_parts, wire_bits) in [(2, 0b101), (8, 0b001)] {
            let file_size = Some(data_parts as u64 * ED2K_PART_SIZE);
            let mut parts = vec![false; data_parts];
            parts[0] = true;
            let expected_tail = [data_parts as u8 + 1, 0, wire_bits, 0x34, 0x12];
            let ping = encode_reask_file_ping(file_size, &hash(), Some(&parts), 0x1234, 4);
            let relay =
                encode_reask_callback_udp(file_size, &buddy(), &hash(), Some(&parts), 0x1234, 4);
            let ack = encode_reask_ack(file_size, Some(&parts), 0x1234, 4);
            assert_eq!(&ping[16..], &expected_tail);
            assert_eq!(
                decode_reask_callback_udp(&relay).unwrap().forwarded_tail,
                ping
            );
            assert_eq!(ack, expected_tail);

            let mut formats = vec![(ping.clone(), ack.clone(), data_parts == 8)];
            if data_parts == 8 {
                let mut wide_ping = ping;
                wide_ping.insert(19, 1);
                let mut wide_ack = ack;
                wide_ack.insert(3, 1);
                formats.push((wide_ping, wide_ack, false));
            }
            parts.push(true);
            for (ping, ack, compact) in formats {
                let expected_parts = if compact {
                    &parts[..data_parts]
                } else {
                    &parts
                };
                let ping = decode_reask_file_ping(&ping, 4).unwrap();
                assert_eq!(ping.complete_source_count, Some(0x1234));
                assert_eq!(ping.part_status.as_deref(), Some(expected_parts));
                let ack = decode_reask_ack(&ack, 4).unwrap();
                assert_eq!(ack.queue_position, 0x1234);
                assert_eq!(ack.part_status.wire_part_count(), Some(data_parts + 1));
                let expected = if compact {
                    ReaskAckPartStatus::CompactBitmap(expected_parts.to_vec())
                } else {
                    ReaskAckPartStatus::Bitmap(expected_parts.to_vec())
                };
                assert_eq!(ack.part_status, expected);
            }
        }
    }

    #[test]
    fn reask_file_ping_v3_has_count_but_no_partstatus() {
        let body = encode_reask_file_ping(None, &hash(), Some(&[true]), 2, 3);
        assert_eq!(body.len(), 16 + 2); // hash + u16 count only
        let decoded = decode_reask_file_ping(&body, 3).unwrap();
        assert!(decoded.part_status.is_none());
        assert_eq!(decoded.complete_source_count, Some(2));
    }

    #[test]
    fn reask_file_ping_v2_is_hash_only() {
        let body = encode_reask_file_ping(None, &hash(), Some(&[true]), 9, 2);
        assert_eq!(body, hash().0);
        let decoded = decode_reask_file_ping(&body, 2).unwrap();
        assert_eq!(decoded.file_hash, hash());
        assert!(decoded.part_status.is_none());
        assert!(decoded.complete_source_count.is_none());
    }

    #[test]
    fn reask_file_ping_v1_is_hash_only() {
        let body = encode_reask_file_ping(None, &hash(), Some(&[true]), 9, 1);
        assert_eq!(body, hash().0);
        let decoded = decode_reask_file_ping(&body, 1).unwrap();
        assert_eq!(decoded.file_hash, hash());
        assert!(decoded.part_status.is_none());
        assert!(decoded.complete_source_count.is_none());
    }

    #[test]
    fn reask_ack_v4_round_trip() {
        let parts = [false, true, true, false, true];
        let body = encode_reask_ack(None, Some(&parts), 42, 4);
        let decoded = decode_reask_ack(&body, 4).unwrap();
        assert_eq!(
            decoded.part_status,
            ReaskAckPartStatus::Bitmap(parts.to_vec())
        );
        assert_eq!(decoded.queue_position, 42);
    }

    #[test]
    fn reask_ack_v2_is_position_only() {
        let body = encode_reask_ack(None, Some(&[true]), 5, 2);
        assert_eq!(body, 5u16.to_le_bytes());
        let decoded = decode_reask_ack(&body, 2).unwrap();
        assert_eq!(decoded.part_status, ReaskAckPartStatus::NotIncluded);
        assert_eq!(decoded.queue_position, 5);
    }

    #[test]
    fn reask_ack_v1_is_position_only() {
        let body = encode_reask_ack(None, Some(&[true]), 5, 1);
        assert_eq!(body, 5u16.to_le_bytes());
        let decoded = decode_reask_ack(&body, 1).unwrap();
        assert_eq!(decoded.part_status, ReaskAckPartStatus::NotIncluded);
        assert_eq!(decoded.queue_position, 5);
    }

    #[test]
    fn reask_ack_v4_zero_part_count_is_complete_source() {
        let body = encode_reask_ack(None, None, 7, 4);
        let decoded = decode_reask_ack(&body, 4).unwrap();
        assert_eq!(decoded.part_status, ReaskAckPartStatus::CompleteSource);
        assert_eq!(decoded.part_status.wire_part_count(), Some(0));
        assert_eq!(decoded.queue_position, 7);
    }

    #[test]
    fn short_bodies_are_rejected() {
        assert!(decode_reask_file_ping(&[0u8; 4], 4).is_err());
        assert!(decode_reask_ack(&[], 2).is_err());
        assert!(decode_part_status(&[1], 0).is_err());
        assert!(decode_reask_callback_udp(&[0u8; 20]).is_err()); // < 32 (two hashes)
        assert!(decode_reask_callback_udp(&[1; 8228]).is_ok());
        assert!(decode_reask_callback_udp(&[1; 8229]).is_err());
    }

    fn buddy() -> Ed2kHash {
        Ed2kHash::from_bytes([
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x00,
        ])
    }

    #[test]
    fn reask_callback_udp_v4_round_trip_prepends_buddy_id() {
        let parts = [true, false, false, true];
        let body = encode_reask_callback_udp(None, &buddy(), &hash(), Some(&parts), 5, 4);
        // buddy(16) + file(16) + partstatus(u16 count + 1 byte) + count(u16).
        assert_eq!(&body[..16], &buddy().0);
        assert_eq!(&body[16..32], &hash().0);
        let decoded = decode_reask_callback_udp(&body).unwrap();
        assert_eq!(decoded.buddy_id, buddy());
        assert_eq!(decoded.file_hash, hash());
        // The buddy relay forwards everything after the buddy-id verbatim.
        assert_eq!(decoded.forwarded_tail, &body[16..]);
    }

    #[test]
    fn reask_callback_udp_low_version_is_two_hashes_only() {
        let body = encode_reask_callback_udp(None, &buddy(), &hash(), Some(&[true]), 9, 2);
        assert_eq!(body.len(), 32); // udp_version 2: no tail
        let decoded = decode_reask_callback_udp(&body).unwrap();
        assert_eq!(decoded.buddy_id, buddy());
        assert_eq!(decoded.file_hash, hash());
        // No tail after the two hashes: the forwarded tail is the file hash only.
        assert_eq!(decoded.forwarded_tail, &hash().0);
    }

    #[test]
    fn reask_callback_udp_forwards_arbitrary_tail_verbatim() {
        // The relay forwards the post-buddy-id bytes untouched, even a tail whose
        // shape does not match our udp_version's gating (oracle memcpy(packet+16)).
        let mut body = Vec::new();
        body.extend_from_slice(&buddy().0);
        body.extend_from_slice(&hash().0);
        // An opaque, deliberately non-conforming trailer.
        let opaque = [0xDE, 0xAD, 0xBE, 0xEF, 0x01];
        body.extend_from_slice(&opaque);
        let decoded = decode_reask_callback_udp(&body).unwrap();
        assert_eq!(decoded.buddy_id, buddy());
        assert_eq!(decoded.file_hash, hash());
        let mut expected_tail = hash().0.to_vec();
        expected_tail.extend_from_slice(&opaque);
        assert_eq!(decoded.forwarded_tail, expected_tail);
    }
}
