use binrw::{BinReaderExt, BinWriterExt};
use std::io::{Cursor, Read, Write};

use crate::error::{ProtoError, wire_count_u8, wire_count_u16};
use crate::hash::Ed2kHash;
use crate::node_id::NodeId;
use crate::tag::{StringDecodeMode, Tag};

use super::types::{
    CallbackCrypt, CallbackReq, FindBuddyReq, FindBuddyRes, LegacyPublishRes, LegacySearchKind,
    LegacySearchReq, LegacySearchRes, PublishRes, PublishSourceReq, SearchKeyReq, SearchRes,
    SearchResultEntry, SearchSourceReq, TAG_MIN_PACKET_SIZE, ensure_counted_vector_fits,
};

const SEARCH_RESULT_ENTRY_MIN_PACKET_SIZE: usize = 17;

fn read_kad_uint128_hash(cursor: &mut Cursor<&[u8]>) -> Result<Ed2kHash, ProtoError> {
    let wire = BinReaderExt::read_le::<NodeId>(cursor)?;
    Ok(Ed2kHash::from_kad_uint128_wire_bytes(wire.0))
}

fn write_kad_uint128_hash(cursor: &mut Cursor<Vec<u8>>, hash: &Ed2kHash) -> Result<(), ProtoError> {
    cursor.write_le(&NodeId::from_bytes(hash.to_kad_uint128_wire_bytes()))?;
    Ok(())
}

pub(super) fn read_search_res(cursor: &mut Cursor<&[u8]>) -> Result<SearchRes, ProtoError> {
    // SEARCH_RES is the one Kad path where eMule/aMule allow non-UTF-8 strings to
    // fall back to the local ANSI code page for backward-compatible display.
    // Reference:
    // - eMule srchybrid/kademlia/net/KademliaUDPListener.cpp Process_KADEMLIA2_SEARCH_RES
    // - eMule srchybrid/kademlia/io/DataIO.cpp CDataIO::ReadStringUTF8(bool bOptACP)
    // - aMule src/kademlia/net/KademliaUDPListener.cpp ProcessSearchResponse
    let sender_id = BinReaderExt::read_le::<NodeId>(cursor)?;
    let target = BinReaderExt::read_le::<NodeId>(cursor)?;
    let count = BinReaderExt::read_le::<u16>(cursor)?;
    let results = read_search_result_entries(cursor, count)?;

    Ok(SearchRes {
        sender_id,
        target,
        results,
    })
}

pub(super) fn read_legacy_search_res(
    cursor: &mut Cursor<&[u8]>,
) -> Result<LegacySearchRes, ProtoError> {
    let target = BinReaderExt::read_le::<NodeId>(cursor)?;
    let count = BinReaderExt::read_le::<u16>(cursor)?;
    let results = read_search_result_entries(cursor, count)?;
    Ok(LegacySearchRes { target, results })
}

fn read_search_result_entries(
    cursor: &mut Cursor<&[u8]>,
    count: u16,
) -> Result<Vec<SearchResultEntry>, ProtoError> {
    ensure_counted_vector_fits(cursor, count as usize, SEARCH_RESULT_ENTRY_MIN_PACKET_SIZE)?;
    let mut results = Vec::with_capacity(count as usize);

    for _ in 0..count {
        let entry_id = read_kad_uint128_hash(cursor)?;
        let tag_count = BinReaderExt::read_le::<u8>(cursor)?;
        ensure_counted_vector_fits(cursor, tag_count as usize, TAG_MIN_PACKET_SIZE)?;
        let mut tags = Vec::with_capacity(tag_count as usize);
        for _ in 0..tag_count {
            tags.push(Tag::read_with_mode(
                cursor,
                binrw::Endian::Little,
                StringDecodeMode::SearchResult,
            )?);
        }
        results.push(SearchResultEntry { entry_id, tags });
    }

    Ok(results)
}

pub(super) fn write_search_res(
    cursor: &mut Cursor<Vec<u8>>,
    packet: &SearchRes,
) -> Result<(), ProtoError> {
    cursor.write_le(&packet.sender_id)?;
    cursor.write_le(&packet.target)?;
    cursor.write_le(&wire_count_u16("SearchRes.results", packet.results.len())?)?;
    for result in &packet.results {
        write_kad_uint128_hash(cursor, &result.entry_id)?;
        cursor.write_le(&wire_count_u8("SearchResultEntry.tags", result.tags.len())?)?;
        for tag in &result.tags {
            cursor.write_le(tag)?;
        }
    }
    Ok(())
}

pub(super) fn write_legacy_search_res(
    cursor: &mut Cursor<Vec<u8>>,
    packet: &LegacySearchRes,
) -> Result<(), ProtoError> {
    cursor.write_le(&packet.target)?;
    cursor.write_le(&wire_count_u16(
        "LegacySearchRes.results",
        packet.results.len(),
    )?)?;
    for result in &packet.results {
        write_kad_uint128_hash(cursor, &result.entry_id)?;
        cursor.write_le(&wire_count_u8("SearchResultEntry.tags", result.tags.len())?)?;
        for tag in &result.tags {
            cursor.write_le(tag)?;
        }
    }
    Ok(())
}

pub(super) fn read_find_buddy_req(cursor: &mut Cursor<&[u8]>) -> Result<FindBuddyReq, ProtoError> {
    let buddy_id = BinReaderExt::read_le::<NodeId>(cursor)?;
    let client_hash = read_kad_uint128_hash(cursor)?;
    let tcp_port = BinReaderExt::read_le::<u16>(cursor)?;
    let mut tail = &cursor.get_ref()[cursor.position() as usize..];
    let connect_options = tail.split_off_first().copied();
    // Oversized optional data must never allocate a packet-sized slot.
    let extensions = if tail.len() <= FindBuddyReq::MAX_EXTENSIONS {
        tail.to_vec()
    } else {
        Vec::new()
    };
    cursor.set_position(cursor.get_ref().len() as u64);
    Ok(FindBuddyReq {
        buddy_id,
        client_hash,
        tcp_port,
        connect_options,
        extensions,
    })
}

pub(super) fn write_find_buddy_req(
    cursor: &mut Cursor<Vec<u8>>,
    packet: &FindBuddyReq,
) -> Result<(), ProtoError> {
    cursor.write_le(&packet.buddy_id)?;
    write_kad_uint128_hash(cursor, &packet.client_hash)?;
    cursor.write_le(&packet.tcp_port)?;
    if packet.extensions.len() > FindBuddyReq::MAX_EXTENSIONS
        || (packet.connect_options.is_none() && !packet.extensions.is_empty())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid FINDBUDDY request extensions",
        )
        .into());
    }
    if let Some(options) = packet.connect_options {
        cursor.write_le(&options)?;
        cursor.write_all(&packet.extensions)?;
    }
    Ok(())
}

pub(super) fn read_find_buddy_res(cursor: &mut Cursor<&[u8]>) -> Result<FindBuddyRes, ProtoError> {
    let buddy_id = BinReaderExt::read_le::<NodeId>(cursor)?;
    let client_hash = read_kad_uint128_hash(cursor)?;
    let tcp_port = BinReaderExt::read_le::<u16>(cursor)?;
    let connect_options = if cursor.position() < cursor.get_ref().len() as u64 {
        Some(BinReaderExt::read_le::<u8>(cursor)?)
    } else {
        None
    };

    Ok(FindBuddyRes {
        buddy_id,
        client_hash,
        tcp_port,
        connect_options,
    })
}

pub(super) fn write_find_buddy_res(
    cursor: &mut Cursor<Vec<u8>>,
    packet: &FindBuddyRes,
) -> Result<(), ProtoError> {
    cursor.write_le(&packet.buddy_id)?;
    write_kad_uint128_hash(cursor, &packet.client_hash)?;
    cursor.write_le(&packet.tcp_port)?;
    if let Some(connect_options) = packet.connect_options {
        cursor.write_le(&connect_options)?;
    }
    Ok(())
}

pub(super) fn read_callback_req(cursor: &mut Cursor<&[u8]>) -> Result<CallbackReq, ProtoError> {
    Ok(CallbackReq {
        buddy_id: BinReaderExt::read_le::<NodeId>(cursor)?,
        file_hash: read_kad_uint128_hash(cursor)?,
        tcp_port: BinReaderExt::read_le::<u16>(cursor)?,
        crypt: cursor
            .get_ref()
            .get(cursor.position() as usize + 4..)
            .and_then(CallbackCrypt::from_suffix),
    })
}

pub(super) fn write_callback_req(
    cursor: &mut Cursor<Vec<u8>>,
    packet: &CallbackReq,
) -> Result<(), ProtoError> {
    cursor.write_le(&packet.buddy_id)?;
    write_kad_uint128_hash(cursor, &packet.file_hash)?;
    cursor.write_le(&packet.tcp_port)?;
    if let Some(crypt) = &packet.crypt {
        cursor.write_le(&0u32)?;
        cursor.write_all(&[crypt.connect_options])?;
        cursor.write_all(&crypt.user_hash)?;
        cursor.write_all(crypt.tail())?;
    }
    Ok(())
}

pub(super) fn read_publish_res(cursor: &mut Cursor<&[u8]>) -> Result<PublishRes, ProtoError> {
    let target = BinReaderExt::read_le::<NodeId>(cursor)?;
    let load = BinReaderExt::read_le::<u8>(cursor)?;
    let options = if cursor.position() < cursor.get_ref().len() as u64 {
        Some(BinReaderExt::read_le::<u8>(cursor)?)
    } else {
        None
    };

    Ok(PublishRes {
        target,
        load,
        options,
    })
}

pub(super) fn write_publish_res(
    cursor: &mut Cursor<Vec<u8>>,
    packet: &PublishRes,
) -> Result<(), ProtoError> {
    cursor.write_le(&packet.target)?;
    cursor.write_le(&packet.load)?;
    if let Some(options) = packet.options {
        cursor.write_le(&options)?;
    }
    Ok(())
}

pub(super) fn read_legacy_publish_res(
    cursor: &mut Cursor<&[u8]>,
) -> Result<LegacyPublishRes, ProtoError> {
    let target = BinReaderExt::read_le::<NodeId>(cursor)?;
    let load = if cursor.position() < cursor.get_ref().len() as u64 {
        Some(BinReaderExt::read_le::<u8>(cursor)?)
    } else {
        None
    };
    Ok(LegacyPublishRes { target, load })
}

pub(super) fn write_legacy_publish_res(
    cursor: &mut Cursor<Vec<u8>>,
    packet: &LegacyPublishRes,
) -> Result<(), ProtoError> {
    cursor.write_le(&packet.target)?;
    if let Some(load) = packet.load {
        cursor.write_le(&load)?;
    }
    Ok(())
}

pub(super) fn write_legacy_publish_source_req(
    cursor: &mut Cursor<Vec<u8>>,
    packet: &PublishSourceReq,
) -> Result<(), ProtoError> {
    cursor.write_le(&packet.target)?;
    cursor.write_le(&1u16)?;
    cursor.write_le(&packet.publisher_id)?;
    cursor.write_le(&wire_count_u8(
        "LegacyPublishSourceReq.tags",
        packet.tags.len(),
    )?)?;
    for tag in &packet.tags {
        cursor.write_le(tag)?;
    }
    Ok(())
}

pub(super) fn write_legacy_search_req(
    cursor: &mut Cursor<Vec<u8>>,
    packet: &LegacySearchReq,
) -> Result<(), ProtoError> {
    cursor.write_le(&packet.target)?;
    match &packet.kind {
        LegacySearchKind::Keyword {
            restrictive_payload,
        } if restrictive_payload.is_empty() => {
            cursor.write_le(&0u8)?;
            cursor.write_le(&0u8)?;
        }
        LegacySearchKind::Keyword {
            restrictive_payload,
        } => {
            cursor.write_le(&2u8)?;
            cursor
                .write_all(restrictive_payload)
                .map_err(ProtoError::Io)?;
        }
        LegacySearchKind::Source => cursor.write_le(&1u8)?,
    }
    Ok(())
}

pub(super) fn read_search_key_req(cursor: &mut Cursor<&[u8]>) -> Result<SearchKeyReq, ProtoError> {
    let target = BinReaderExt::read_le::<NodeId>(cursor)?;
    let start_position = BinReaderExt::read_le::<u16>(cursor)?;
    let mut restrictive_payload = Vec::new();
    cursor
        .read_to_end(&mut restrictive_payload)
        .map_err(ProtoError::Io)?;
    Ok(SearchKeyReq {
        target,
        start_position,
        restrictive_payload,
    })
}

pub(super) fn write_search_key_req(
    buf: &mut Cursor<Vec<u8>>,
    packet: &SearchKeyReq,
) -> Result<(), ProtoError> {
    buf.write_le(&packet.target)?;
    buf.write_le(&packet.start_position)?;
    buf.write_all(&packet.restrictive_payload)
        .map_err(ProtoError::Io)?;
    Ok(())
}

pub(super) fn read_search_source_req(
    cursor: &mut Cursor<&[u8]>,
) -> Result<SearchSourceReq, ProtoError> {
    let target = BinReaderExt::read_le::<NodeId>(cursor)?;
    let remaining = cursor
        .get_ref()
        .len()
        .saturating_sub(cursor.position() as usize);
    let (start_position, size) = match remaining {
        4 => (0, u64::from(BinReaderExt::read_le::<u32>(cursor)?)),
        8 => (0, BinReaderExt::read_le::<u64>(cursor)?),
        10 => {
            let start_position = BinReaderExt::read_le::<u16>(cursor)? & 0x7FFF;
            (start_position, BinReaderExt::read_le::<u64>(cursor)?)
        }
        _ => return Err(ProtoError::BufferTooShort),
    };
    Ok(SearchSourceReq {
        target,
        start_position,
        size,
    })
}

pub(super) fn write_search_source_req(
    buf: &mut Cursor<Vec<u8>>,
    packet: &SearchSourceReq,
) -> Result<(), ProtoError> {
    buf.write_le(&packet.target)?;
    buf.write_le(&packet.start_position)?;
    buf.write_le(&packet.size)?;
    Ok(())
}
