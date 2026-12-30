//! eD2K peer shared-list records and opaque directory labels.
use anyhow::{Context, Result, ensure};
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::PeerBrowseMetadata;

use crate::{
    Ed2kFileType,
    ed2k_server::{
        FT_FILENAME, FT_FILERATING, FT_FILESIZE, FT_FILETYPE, FT_MEDIA_ALBUM, FT_MEDIA_ARTIST,
        FT_MEDIA_BITRATE, FT_MEDIA_CODEC, FT_MEDIA_LENGTH, FT_MEDIA_TITLE, TAGTYPE_UINT64,
        decode_media_length, decode_media_u32, format_media_length,
        tag_codec::{
            DecodedTagName, DecodedTagValue, decode_tag_details, push_named_int_tag,
            push_named_string_tag, push_named_u32_tag, push_short_int_tag, push_short_string_tag,
            push_string_tag, push_u32_tag,
        },
    },
    ed2k_string::Ed2kStringEncoding,
    ed2k_tcp::{
        MAX_ED2K_PACKET_LEN, OP_ASKSHAREDDIRSANS, OP_ASKSHAREDFILESANSWER, OP_ASKSHAREDFILESDIR,
        OP_ASKSHAREDFILESDIRANS, OP_EDONKEYPROT,
    },
    ed2k_transfer::{ED2K_LEGACY_FILE_SIZE_MAX, is_low_id_client_id},
};

use super::encode_packet;

pub(in crate::ed2k_tcp) const BROWSE_MAX_PAYLOAD: usize = MAX_ED2K_PACKET_LEN;
const OFFER_HEADER_SIZE: usize = 16 + 4 + 2 + 4;
const FT_FILEFORMAT: u8 = 0x04;

/// Public metadata in an offered peer file record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerBrowseFile {
    pub file_hash: Ed2kHash,
    pub display_name: String,
    pub file_size: u64,
    /// Only verified local media is offered. Received values remain peer assertions.
    pub metadata: Option<Box<PeerBrowseMetadata>>,
}

/// Negotiated wire capabilities and this client's reachable HighID endpoint.
#[derive(Clone, Copy, Debug)]
pub(in crate::ed2k_tcp) struct PeerBrowseEncoding {
    pub strings: Ed2kStringEncoding,
    pub compact_tags: bool,
    /// eMule accepts integer durations from 0.42.4 and compact tags from 0.42.7.
    pub integer_media_length: bool,
    /// aMule uses numeric media IDs and integer durations.
    pub numeric_media_tags: bool,
    pub emule_family: bool,
    pub supports_large_files: bool,
    pub local_endpoint: Option<(u32, u16)>,
}

#[derive(Debug)]
pub(in crate::ed2k_tcp) struct BrowseReplyTooLarge;

impl std::fmt::Display for BrowseReplyTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("complete shared-file browse reply exceeds the peer packet limit")
    }
}

impl std::error::Error for BrowseReplyTooLarge {}

fn check_size(size: usize) -> Result<()> {
    if size > BROWSE_MAX_PAYLOAD {
        return Err(BrowseReplyTooLarge.into());
    }
    Ok(())
}

fn check_display_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && !name.contains(['/', '\\', '\0']) && name != "." && name != "..",
        "expected a shared-file display name"
    );
    Ok(())
}

// Stock 0.72a SharedFileList.cpp:CreateOfferedFilePacket uses textual media
// names even with WriteNewEd2kTag. aMule's KnownFile.cpp uses numeric IDs.
type MediaField = (u8, &'static str);
const ARTIST: MediaField = (FT_MEDIA_ARTIST, "Artist");
const ALBUM: MediaField = (FT_MEDIA_ALBUM, "Album");
const TITLE: MediaField = (FT_MEDIA_TITLE, "Title");
const LENGTH: MediaField = (FT_MEDIA_LENGTH, "length");
const BITRATE: MediaField = (FT_MEDIA_BITRATE, "bitrate");
const CODEC: MediaField = (FT_MEDIA_CODEC, "codec");

fn field_id(name: DecodedTagName) -> Option<u8> {
    match name {
        DecodedTagName::Numeric(id) => Some(id),
        DecodedTagName::Text(label) => [ARTIST, ALBUM, TITLE, LENGTH, BITRATE, CODEC]
            .into_iter()
            .find_map(|(id, name)| name.eq_ignore_ascii_case(&label).then_some(id)),
    }
}

fn valid_text(value: &str) -> bool {
    value.len() <= PeerBrowseMetadata::MAX_TEXT_BYTES
        && !value.trim().is_empty()
        && !value.contains('\0')
}

fn write_numeric_tag(payload: &mut Vec<u8>, id: u8, value: u32, peer: PeerBrowseEncoding) {
    if peer.compact_tags {
        push_short_int_tag(payload, id, u64::from(value));
    } else {
        push_u32_tag(payload, id, value);
    }
}

fn write_media_string(
    payload: &mut Vec<u8>,
    peer: PeerBrowseEncoding,
    (id, name): MediaField,
    value: &str,
) -> u32 {
    if !valid_text(value) {
        return 0;
    }
    if !peer.numeric_media_tags {
        push_named_string_tag(payload, name, value, peer.strings, peer.compact_tags);
    } else if peer.compact_tags {
        push_short_string_tag(payload, id, value, peer.strings);
    } else {
        push_string_tag(payload, id, value, peer.strings);
    }
    1
}

fn write_media_int(
    payload: &mut Vec<u8>,
    peer: PeerBrowseEncoding,
    (id, name): MediaField,
    value: u32,
) -> u32 {
    if value == 0 {
        return 0;
    }
    if peer.numeric_media_tags {
        write_numeric_tag(payload, id, value, peer);
    } else if peer.compact_tags {
        push_named_int_tag(payload, name, u64::from(value));
    } else {
        push_named_u32_tag(payload, name, value);
    }
    1
}

fn write_media(
    payload: &mut Vec<u8>,
    peer: PeerBrowseEncoding,
    metadata: &PeerBrowseMetadata,
) -> u32 {
    let mut count = write_media_string(payload, peer, ARTIST, &metadata.artist);
    count += write_media_string(payload, peer, ALBUM, &metadata.album);
    count += write_media_string(payload, peer, TITLE, &metadata.title);
    let seconds = metadata.length_seconds;
    if seconds != 0 && !peer.numeric_media_tags && !peer.integer_media_length {
        count += write_media_string(payload, peer, LENGTH, &format_media_length(seconds));
    } else {
        count += write_media_int(payload, peer, LENGTH, seconds);
    }
    count += write_media_int(payload, peer, BITRATE, metadata.bitrate_kbps);
    count + write_media_string(payload, peer, CODEC, &metadata.codec)
}

// Optional peer assertions are independent. Keep the first valid value across
// both naming styles and ignore malformed values with a known wire length.
fn read_metadata(metadata: &mut PeerBrowseMetadata, id: u8, value: DecodedTagValue) {
    if let DecodedTagValue::String(text) = &value
        && !valid_text(text)
    {
        return;
    }
    match (id, value) {
        (FT_FILERATING, DecodedTagValue::Unsigned(packed)) if metadata.rating == 0 => {
            // SearchFile.cpp uses the low byte. The high byte is a percentage.
            if let Ok(rating) = u16::try_from(packed) {
                metadata.rating = rating.to_le_bytes()[0] / 51;
            }
        }
        (FT_MEDIA_ARTIST, DecodedTagValue::String(text)) if metadata.artist.is_empty() => {
            metadata.artist = text;
        }
        (FT_MEDIA_ALBUM, DecodedTagValue::String(text)) if metadata.album.is_empty() => {
            metadata.album = text;
        }
        (FT_MEDIA_TITLE, DecodedTagValue::String(text)) if metadata.title.is_empty() => {
            metadata.title = text;
        }
        (FT_MEDIA_LENGTH, value) if metadata.length_seconds == 0 => {
            metadata.length_seconds = decode_media_length(&value).unwrap_or_default();
        }
        (FT_MEDIA_BITRATE, value) if metadata.bitrate_kbps == 0 => {
            metadata.bitrate_kbps = decode_media_u32(&value).unwrap_or_default();
        }
        (FT_MEDIA_CODEC, DecodedTagValue::String(text)) if metadata.codec.is_empty() => {
            metadata.codec = text;
        }
        _ => {}
    }
}

fn write_file(
    payload: &mut Vec<u8>,
    file: &PeerBrowseFile,
    peer: PeerBrowseEncoding,
) -> Result<bool> {
    let large = file.file_size > ED2K_LEGACY_FILE_SIZE_MAX;
    if large && !peer.supports_large_files {
        return Ok(false);
    }
    check_display_name(&file.display_name)?;
    // A display name is a wire string. Validate before calling the shared tag writers.
    ensure!(
        u16::try_from(peer.strings.encode(&file.display_name).len()).is_ok(),
        "shared filename exceeds u16 wire length"
    );
    let (id, port) = peer
        .local_endpoint
        .filter(|(id, port)| *id != 0 && !is_low_id_client_id(*id) && *port != 0)
        .unwrap_or_default();
    let file_type = Ed2kFileType::from_file_name(&file.display_name).map(Ed2kFileType::search_term);
    let file_format = (!peer.emule_family)
        .then(|| file.display_name.rsplit_once('.'))
        .flatten()
        .map(|(_, suffix)| suffix)
        .filter(|suffix| !suffix.is_empty());
    let mut count = 2 + u32::from(file_type.is_some()) + u32::from(file_format.is_some());
    payload.extend_from_slice(&file.file_hash.0);
    payload.extend_from_slice(&id.to_le_bytes());
    payload.extend_from_slice(&port.to_le_bytes());
    let tag_count_offset = payload.len();
    payload.extend_from_slice(&[0; 4]);
    let write_string = if peer.compact_tags {
        push_short_string_tag
    } else {
        push_string_tag
    };
    write_string(payload, FT_FILENAME, &file.display_name, peer.strings);
    if peer.compact_tags {
        push_short_int_tag(payload, FT_FILESIZE, file.file_size);
    } else if large {
        payload.extend_from_slice(&[TAGTYPE_UINT64, 1, 0, FT_FILESIZE]);
        payload.extend_from_slice(&file.file_size.to_le_bytes());
    } else {
        push_u32_tag(payload, FT_FILESIZE, u32::try_from(file.file_size)?);
    }
    if let Some(meta) = file.metadata.as_deref()
        && (1..=5).contains(&meta.rating)
    {
        write_numeric_tag(payload, FT_FILERATING, u32::from(meta.rating) * 51, peer);
        count += 1;
    }
    if let Some(term) = file_type {
        write_string(payload, FT_FILETYPE, term, peer.strings);
    }
    if let Some(extension) = file_format {
        write_string(
            payload,
            FT_FILEFORMAT,
            &extension.to_ascii_lowercase(),
            peer.strings,
        );
    }
    if let Some(meta) = file.metadata.as_deref() {
        count += write_media(payload, peer, meta);
    }
    payload[tag_count_offset..tag_count_offset + 4].copy_from_slice(&count.to_le_bytes());
    Ok(true)
}

/// Exact catalog preflight cost. A file excluded by the large-file gate occupies zero bytes.
pub(in crate::ed2k_tcp) fn browse_file_entry_len(
    file: &PeerBrowseFile,
    peer: PeerBrowseEncoding,
) -> Result<usize> {
    let mut entry = Vec::new();
    write_file(&mut entry, file, peer)?;
    Ok(entry.len())
}

/// Encode one complete flat or per-directory reply. A directory is its original wire label.
pub(in crate::ed2k_tcp) fn encode_browse_files(
    files: &[PeerBrowseFile],
    directory: Option<&[u8]>,
    peer: PeerBrowseEncoding,
) -> Result<Vec<u8>> {
    let mut payload = Vec::new();
    if let Some(label) = directory {
        write_directory(&mut payload, label)?;
    }
    let count_offset = payload.len();
    payload.extend_from_slice(&0u32.to_le_bytes());
    let mut count = 0u32;
    for file in files {
        if write_file(&mut payload, file, peer)? {
            check_size(payload.len())?;
            count += 1;
        }
    }
    payload[count_offset..count_offset + 4].copy_from_slice(&count.to_le_bytes());
    let opcode = if directory.is_some() {
        OP_ASKSHAREDFILESDIRANS
    } else {
        OP_ASKSHAREDFILESANSWER
    };
    Ok(encode_packet(OP_EDONKEYPROT, opcode, &payload))
}

/// Parse the files after the optional directory prefix. Validate before reserving output storage.
pub(in crate::ed2k_tcp) fn decode_browse_files(
    payload: &[u8],
    strings: Ed2kStringEncoding,
    max_files: usize,
) -> Result<Vec<PeerBrowseFile>> {
    let (count, mut rest) = read_count(payload, max_files, OFFER_HEADER_SIZE)?;
    let mut files = Vec::new();
    for _ in 0..count {
        let (header, mut tags) = rest
            .split_at_checked(OFFER_HEADER_SIZE)
            .context("short offered file header")?;
        let file_hash = Ed2kHash::from_bytes(header[..16].try_into()?);
        let tag_count = u32::from_le_bytes(header[22..26].try_into()?);
        let mut name = None;
        let mut size = None;
        let mut metadata = PeerBrowseMetadata::default();
        for _ in 0..tag_count {
            let (tag, next) = decode_tag_details(tags, strings)?;
            match (field_id(tag.name), tag.value) {
                (Some(FT_FILENAME), Some(DecodedTagValue::String(value))) => {
                    ensure!(name.is_none(), "duplicate offered filename");
                    // A Unix peer can share a literal backslash in a basename.
                    // Use the same path-free fallback as our catalog without
                    // discarding unrelated records or passing a path to a client.
                    name = Some(if value.contains('\\') && !value.contains(['/', '\0']) {
                        hex::encode(file_hash.0)
                    } else {
                        check_display_name(&value)?;
                        value
                    });
                }
                (Some(FT_FILESIZE), Some(DecodedTagValue::Unsigned(value))) => {
                    ensure!(size.replace(value).is_none(), "duplicate offered filesize");
                }
                (Some(id), Some(value)) => read_metadata(&mut metadata, id, value),
                _ => {}
            }
            tags = next;
        }
        files.push(PeerBrowseFile {
            file_hash,
            display_name: name.context("missing offered filename")?,
            file_size: size.context("missing offered filesize")?,
            metadata: (!metadata.is_empty()).then(|| Box::new(metadata)),
        });
        rest = tags;
    }
    // Stock and aMule ignore extensions after the declared records, including
    // the optional one-byte search continuation marker. Never decode them as files.
    Ok(files)
}

fn read_count(payload: &[u8], limit: usize, minimum_size: usize) -> Result<(usize, &[u8])> {
    check_size(payload.len())?;
    let (prefix, rest) = payload
        .split_at_checked(4)
        .context("short shared-list count")?;
    let count = usize::try_from(u32::from_le_bytes(prefix.try_into()?))?;
    ensure!(
        count <= limit && count <= rest.len() / minimum_size,
        "shared-list count exceeds available records or browse limit"
    );
    Ok((count, rest))
}

fn write_directory(payload: &mut Vec<u8>, label: &[u8]) -> Result<()> {
    let len = u16::try_from(label.len()).context("browse directory exceeds u16 wire length")?;
    check_size(payload.len() + 2 + label.len())?;
    payload.extend_from_slice(&len.to_le_bytes());
    payload.extend_from_slice(label);
    Ok(())
}

/// Preserve the exact directory bytes, including legacy strings that decode ambiguously.
pub(in crate::ed2k_tcp) fn split_browse_directory(payload: &[u8]) -> Result<(&[u8], &[u8])> {
    check_size(payload.len())?;
    let (prefix, rest) = payload
        .split_at_checked(2)
        .context("short directory length")?;
    let len = usize::from(u16::from_le_bytes(prefix.try_into()?));
    rest.split_at_checked(len).context("short directory label")
}

pub(in crate::ed2k_tcp) fn encode_browse_dir_request(raw: &[u8]) -> Result<Vec<u8>> {
    let mut payload = Vec::new();
    write_directory(&mut payload, raw)?;
    Ok(encode_packet(
        OP_EDONKEYPROT,
        OP_ASKSHAREDFILESDIR,
        &payload,
    ))
}

pub(in crate::ed2k_tcp) fn encode_browse_dirs(labels: &[Vec<u8>]) -> Result<Vec<u8>> {
    let count = u32::try_from(labels.len()).map_err(|_| BrowseReplyTooLarge)?;
    let mut payload = count.to_le_bytes().to_vec();
    for label in labels {
        write_directory(&mut payload, label)?;
    }
    Ok(encode_packet(OP_EDONKEYPROT, OP_ASKSHAREDDIRSANS, &payload))
}

pub(in crate::ed2k_tcp) fn decode_browse_dirs(
    payload: &[u8],
    max_dirs: usize,
) -> Result<Vec<Vec<u8>>> {
    let (count, mut rest) = read_count(payload, max_dirs, 2)?;
    let mut dirs = Vec::new();
    for _ in 0..count {
        let (label, next) = split_browse_directory(rest)?;
        dirs.push(label.to_vec());
        rest = next;
    }
    // A directory extension cannot add another label or trigger an extra request.
    Ok(dirs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed2k_server::tag_codec::decode_tag_value;

    mod metadata;

    fn peer() -> PeerBrowseEncoding {
        PeerBrowseEncoding {
            strings: Ed2kStringEncoding::Utf8,
            compact_tags: true,
            integer_media_length: true,
            numeric_media_tags: false,
            emule_family: true,
            supports_large_files: true,
            local_endpoint: Some((0x1234_5678, 4662)),
        }
    }

    fn file(size: u64) -> PeerBrowseFile {
        PeerBrowseFile {
            file_hash: Ed2kHash([0x45; 16]),
            display_name: "A".into(),
            file_size: size,
            metadata: None,
        }
    }

    #[test]
    fn unix_backslash_in_one_offer_does_not_hide_its_siblings() {
        let mut unix = file(123);
        unix.display_name = "head-tail.bin".into();
        let mut sibling = file(42);
        sibling.file_hash = Ed2kHash([0x72; 16]);
        for compact in [true, false] {
            let caps = PeerBrowseEncoding {
                compact_tags: compact,
                ..peer()
            };
            let mut frame =
                encode_browse_files(&[unix.clone(), sibling.clone()], None, caps).unwrap();
            let index = frame.windows(9).position(|w| w == b"head-tail").unwrap();
            frame[index + 4] = b'\\';
            let files = decode_browse_files(&frame[6..], caps.strings, 2).unwrap();
            assert_eq!(files.len(), 2);
            assert_eq!(files[0].display_name, hex::encode(unix.file_hash.0));
            assert_eq!(files[0].file_hash, unix.file_hash);
            assert_eq!(files[1], sibling);
            for invalid in [0, b'/'] {
                frame[index + 4] = invalid;
                assert!(decode_browse_files(&frame[6..], caps.strings, 2).is_err());
            }
        }
    }

    #[test]
    fn compact_peer_entry_matches_known_bytes() {
        let offered = file(254);
        let frame = encode_browse_files(std::slice::from_ref(&offered), None, peer()).unwrap();
        let mut expected = vec![1, 0, 0, 0];
        expected.extend_from_slice(&[0x45; 16]);
        expected.extend_from_slice(&[
            0x78, 0x56, 0x34, 0x12, 0x36, 0x12, 2, 0, 0, 0, 0x91, 1, b'A', 0x89, 2, 254,
        ]);
        assert_eq!(frame[5], OP_ASKSHAREDFILESANSWER);
        assert_eq!(frame[6..], expected);
        assert_eq!(
            browse_file_entry_len(&offered, peer()).unwrap(),
            expected.len() - 4
        );
        assert_eq!(
            decode_browse_files(&expected, peer().strings, 1).unwrap(),
            vec![offered]
        );
    }

    #[test]
    fn peer_file_size_is_one_tag_and_large_file_capability_controls_inclusion() {
        for (size, legacy_type, compact_type) in [
            (ED2K_LEGACY_FILE_SIZE_MAX, 0x03, 0x83),
            (ED2K_LEGACY_FILE_SIZE_MAX + 1, 0x0B, 0x83),
            (u64::from(u32::MAX) + 1, 0x0B, 0x8B),
        ] {
            let offered = file(size);
            for compact in [false, true] {
                let wire = PeerBrowseEncoding {
                    compact_tags: compact,
                    ..peer()
                };
                let encoded =
                    encode_browse_files(std::slice::from_ref(&offered), None, wire).unwrap();
                let tags = &encoded[6 + 4 + OFFER_HEADER_SIZE..];
                let (_, _, size_tag) = decode_tag_value(tags, wire.strings).unwrap();
                assert_eq!(
                    size_tag[0],
                    if compact { compact_type } else { legacy_type }
                );
                let (key, value, rest) = decode_tag_value(size_tag, wire.strings).unwrap();
                assert_eq!(key, Some(FT_FILESIZE));
                assert_eq!(value, Some(DecodedTagValue::Unsigned(size)));
                assert!(rest.is_empty());
            }
            let legacy = PeerBrowseEncoding {
                supports_large_files: false,
                ..peer()
            };
            let frame = encode_browse_files(std::slice::from_ref(&offered), None, legacy).unwrap();
            let decoded = decode_browse_files(&frame[6..], legacy.strings, 1).unwrap();
            assert_eq!(
                decoded.len(),
                usize::from(size <= ED2K_LEGACY_FILE_SIZE_MAX)
            );
        }
    }

    #[test]
    fn only_reachable_high_id_has_an_endpoint() {
        for endpoint in [
            None,
            Some((0, 4662)),
            Some((0xFF_FFFF, 4662)),
            Some((0x100_0000, 0)),
        ] {
            let wire = PeerBrowseEncoding {
                local_endpoint: endpoint,
                ..peer()
            };
            let frame = encode_browse_files(&[file(1)], None, wire).unwrap();
            assert_eq!(frame[26..32], [0; 6]);
        }
    }

    #[test]
    fn directory_labels_are_echoed_byte_for_byte() {
        let raw = vec![0xE9, 0x81, 0xEF, 0xBB, 0xBF];
        let list = encode_browse_dirs(std::slice::from_ref(&raw)).unwrap();
        let decoded = decode_browse_dirs(&list[6..], 1).unwrap();
        assert_eq!(decoded, vec![raw.clone()]);
        let request = encode_browse_dir_request(&decoded[0]).unwrap();
        assert_eq!(
            split_browse_directory(&request[6..]).unwrap(),
            (raw.as_slice(), &[][..])
        );
        let frame = encode_browse_files(&[file(12)], Some(&raw), peer()).unwrap();
        let (label, body) = split_browse_directory(&frame[6..]).unwrap();
        assert_eq!(label, raw);
        assert_eq!(
            decode_browse_files(body, peer().strings, 1).unwrap(),
            vec![file(12)]
        );
    }

    #[test]
    fn full_directory_reply_fits_at_payload_limit() {
        let mut labels = vec![vec![b'a'; 62_498]; 32];
        labels[0].truncate(62_494);
        let frame = encode_browse_dirs(&labels).unwrap();
        assert_eq!(frame.len() - 6, BROWSE_MAX_PAYLOAD);
        labels[0].push(b'b');
        assert!(
            encode_browse_dirs(&labels)
                .unwrap_err()
                .is::<BrowseReplyTooLarge>()
        );
    }

    #[test]
    fn filename_uses_negotiated_legacy_encoding() {
        let wire = PeerBrowseEncoding {
            compact_tags: false,
            strings: Ed2kStringEncoding::Legacy,
            ..peer()
        };
        let mut offered = file(1);
        offered.display_name = "Café".into();
        let frame = encode_browse_files(std::slice::from_ref(&offered), None, wire).unwrap();
        let expected = wire.strings.encode(&offered.display_name);
        let name_start = 6 + 4 + OFFER_HEADER_SIZE + 6;
        assert_eq!(&frame[name_start..name_start + expected.len()], expected);
        let decoded = decode_browse_files(&frame[6..], wire.strings, 1).unwrap();
        assert_eq!(decoded[0].display_name, wire.strings.decode(&expected));
    }

    #[test]
    fn browse_stock_publication_types_are_strings_in_flat_and_directory_replies() {
        let cases = [
            ("a.m2ts", Some("Video")),
            ("a.M4B", Some("Audio")),
            ("a.xlsx", Some("Doc")),
            ("a.cbz", Some("Pro")),
            ("a.iso", Some("Pro")),
            ("a.emulecollection", Some("EmuleCollection")),
            ("a.unrecognized", None),
            ("mp3", None),
        ];
        let files = cases.map(|(name, _)| PeerBrowseFile {
            display_name: name.into(),
            ..file(1234)
        });
        for compact_tags in [false, true] {
            let wire = PeerBrowseEncoding {
                compact_tags,
                ..peer()
            };
            for directory in [None, Some(&b"books"[..])] {
                let frame = encode_browse_files(&files, directory, wire).unwrap();
                assert_eq!(
                    u32::from_le_bytes(frame[1..5].try_into().unwrap()) as usize,
                    frame.len() - 5
                );
                let mut payload = &frame[6..];
                if let Some(label) = directory {
                    let (echo, rest) = split_browse_directory(payload).unwrap();
                    assert_eq!(echo, label);
                    payload = rest;
                }
                assert_eq!(
                    decode_browse_files(payload, wire.strings, files.len()).unwrap(),
                    files
                );
                let mut rest = &payload[4..];
                for (offered, (name, expected)) in files.iter().zip(cases) {
                    let count = 2 + u32::from(expected.is_some());
                    assert_eq!(&rest[22..26], &count.to_le_bytes(), "{name}");
                    let before = rest.len();
                    rest = &rest[OFFER_HEADER_SIZE..];
                    let mut found = None;
                    for _ in 0..count {
                        let (key, value, tail) = decode_tag_value(rest, wire.strings).unwrap();
                        if key == Some(FT_FILETYPE) {
                            assert!(found.is_none());
                            found = value;
                        }
                        rest = tail;
                    }
                    assert_eq!(
                        found,
                        expected.map(|s| DecodedTagValue::String(s.into())),
                        "{name}"
                    );
                    assert_eq!(
                        before - rest.len(),
                        browse_file_entry_len(offered, wire).unwrap()
                    );
                }
                assert!(rest.is_empty());
            }
        }
    }

    #[test]
    fn legacy_peer_receives_type_and_lowercase_format_tags() {
        let wire = PeerBrowseEncoding {
            compact_tags: false,
            strings: Ed2kStringEncoding::Legacy,
            emule_family: false,
            ..peer()
        };
        let mut offered = file(1);
        offered.display_name = "Alpha.PDF".into();
        let frame = encode_browse_files(std::slice::from_ref(&offered), None, wire).unwrap();
        let mut tags = &frame[6 + 4 + OFFER_HEADER_SIZE..];
        let mut values = Vec::new();
        while !tags.is_empty() {
            let (name, value, rest) = decode_tag_value(tags, wire.strings).unwrap();
            values.push((name, value));
            tags = rest;
        }
        assert_eq!(
            values[2],
            (
                Some(FT_FILETYPE),
                Some(DecodedTagValue::String("Doc".into()))
            )
        );
        assert_eq!(
            values[3],
            (
                Some(FT_FILEFORMAT),
                Some(DecodedTagValue::String("pdf".into()))
            )
        );
        assert_eq!(
            decode_browse_files(&frame[6..], wire.strings, 1).unwrap(),
            vec![offered]
        );
    }

    #[test]
    fn reject_truncated_and_overbudget_replies() {
        let mut payload = encode_browse_files(&[file(1)], None, peer())
            .unwrap()
            .split_off(6);
        assert!(decode_browse_files(&payload, peer().strings, 0).is_err());
        payload.pop();
        assert!(decode_browse_files(&payload, peer().strings, 1).is_err());
        assert!(decode_browse_dirs(&[1, 0, 0, 0, 2, 0, 1], 1).is_err());
        let labels = vec![vec![b'x'; 62_500]; 32];
        assert!(
            encode_browse_dirs(&labels)
                .unwrap_err()
                .is::<BrowseReplyTooLarge>()
        );
        let mut entry = file(1);
        entry.display_name = "A".repeat(62_500);
        let oversized = vec![entry; 32];
        assert!(
            encode_browse_files(&oversized, None, peer())
                .unwrap_err()
                .is::<BrowseReplyTooLarge>()
        );
    }
}
