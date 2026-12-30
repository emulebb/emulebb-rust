//! Peer offer tags and counted reply extensions.
use super::*;

fn described_file(size: u64) -> PeerBrowseFile {
    PeerBrowseFile {
        metadata: Some(Box::new(PeerBrowseMetadata {
            rating: 4,
            artist: "A".into(),
            album: "LP".into(),
            title: "ä".into(),
            length_seconds: 3_723,
            bitrate_kbps: 192,
            codec: "mp3".into(),
        })),
        ..file(size)
    }
}

fn round_trip(
    file: &PeerBrowseFile,
    wire: PeerBrowseEncoding,
    directory: Option<&[u8]>,
) -> Vec<u8> {
    let frame = encode_browse_files(std::slice::from_ref(file), directory, wire).unwrap();
    assert_eq!(
        u32::from_le_bytes(frame[1..5].try_into().unwrap()) as usize,
        frame.len() - 5
    );
    let body = if let Some(dir) = directory {
        let (actual, rest) = split_browse_directory(&frame[6..]).unwrap();
        assert_eq!(actual, dir);
        rest
    } else {
        &frame[6..]
    };
    assert_eq!(body.len(), 4 + browse_file_entry_len(file, wire).unwrap());
    assert_eq!(
        decode_browse_files(body, wire.strings, 1).unwrap(),
        std::slice::from_ref(file)
    );
    // The four-byte list count cancels the four-byte tag count in the header.
    body[OFFER_HEADER_SIZE..].to_vec()
}

#[test]
fn compact_emule_peer_keeps_stock_named_media_and_packed_rating() {
    // Stock 0.72a SharedFileList.cpp:956-1067, Opcodes.h:481-486.
    let expected = b"\x09\0\0\0\x91\x01A\x89\x02\xfe\x89\xf7\xcc\
                     \x11\x06\0ArtistA\x12\x05\0AlbumLP\x12\x05\0Title\xc3\xa4\
                     \x08\x06\0length\x8b\x0e\x09\x07\0bitrate\xc0\x13\x05\0codecmp3";
    for directory in [None, Some(&b"audio"[..])] {
        assert_eq!(
            round_trip(&described_file(254), peer(), directory),
            expected.as_slice()
        );
    }
}

#[test]
fn amule_numeric_media_use_peer_widths_and_large_file_gate() {
    for compact_tags in [false, true] {
        let wire = PeerBrowseEncoding {
            compact_tags,
            numeric_media_tags: true,
            integer_media_length: false,
            emule_family: false,
            ..peer()
        };
        let offer = described_file(u64::from(u32::MAX) + 1);
        let encoded = round_trip(&offer, wire, Some(b"music"));
        assert_eq!(encoded[..4], 9u32.to_le_bytes());
        let mut tags = &encoded[4..];
        for id in [0x01, 0x02, 0xf7, 0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5] {
            let (tag, next) = decode_tag_details(tags, wire.strings).unwrap();
            assert_eq!(tag.name, DecodedTagName::Numeric(id));
            assert_eq!(tags[0] & 0x80 != 0, compact_tags);
            if id == FT_MEDIA_LENGTH {
                assert_eq!(tag.value, Some(DecodedTagValue::Unsigned(3723)));
            }
            tags = next;
        }
        assert!(tags.is_empty());
        let small = PeerBrowseEncoding {
            supports_large_files: false,
            ..wire
        };
        assert_eq!(browse_file_entry_len(&offer, small).unwrap(), 0);
        assert_eq!(
            &encode_browse_files(&[offer], None, small).unwrap()[6..],
            &[0; 4]
        );
    }
}

#[test]
fn legacy_text_and_integer_duration_are_negotiated_separately() {
    for (seconds, duration) in [(130, "2:10"), (3_723, "1:02:03")] {
        for integer_media_length in [false, true] {
            let wire = PeerBrowseEncoding {
                strings: Ed2kStringEncoding::Legacy,
                compact_tags: false,
                integer_media_length,
                ..peer()
            };
            let mut offered = file(5);
            let title = wire.strings.decode(&wire.strings.encode("Café"));
            offered.metadata = Some(Box::new(PeerBrowseMetadata {
                title,
                length_seconds: seconds,
                ..Default::default()
            }));
            let bytes = round_trip(&offered, wire, None);
            assert_eq!(bytes[..4], 4u32.to_le_bytes());
            let mut tags = &bytes[4..];
            for _ in 0..3 {
                tags = decode_tag_details(tags, wire.strings).unwrap().1;
            }
            let (tag, tail) = decode_tag_details(tags, wire.strings).unwrap();
            assert!(tail.is_empty());
            assert_eq!(tag.name, DecodedTagName::Text("length".into()));
            if integer_media_length {
                assert_eq!(tags[0], 0x03);
                assert_eq!(
                    tag.value,
                    Some(DecodedTagValue::Unsigned(u64::from(seconds)))
                );
            } else {
                assert_eq!(tag.value, Some(DecodedTagValue::String(duration.into())));
            }
        }
    }
}

fn with_extra_tags(tags: &[&[u8]]) -> Result<PeerBrowseFile> {
    let mut payload = encode_browse_files(&[file(1)], None, peer())?.split_off(6);
    let count = 2 + u32::try_from(tags.len())?;
    payload[OFFER_HEADER_SIZE..OFFER_HEADER_SIZE + 4].copy_from_slice(&count.to_le_bytes());
    for extra in tags {
        payload.extend_from_slice(extra);
    }
    Ok(decode_browse_files(&payload, peer().strings, 1)?.remove(0))
}

#[test]
fn optional_tags_use_first_valid_value_without_overwriting_required_fields() {
    let invalid: &[&[u8]] = &[
        b"\x89\xf7\x04",           // unscaled
        b"\x83\xf7\xff\xff\x01\0", // over-wide packed rating
        b"\x89\xd0\x42",           // integer artist
        b"\x92\xd1\0x",            // embedded NUL
        b"\x91\xd2 ",              // blank title
        b"\x94\xd31:99",
        b"\x8b\xd4\0\0\0\0\x01\0\0\0",
        b"\x89\xe0\x01", // unrelated extension
    ];
    assert_eq!(with_extra_tags(invalid).unwrap(), file(1));
    let mut tags = invalid.to_vec();
    tags.extend_from_slice(&[
        b"\x88\xf7\xcc\x64",
        b"\x89\xf7\xff",
        b"\x11\x06\0aRtIsTA",
        b"\x91\xd0B",
        b"\x94\xd31:01",
        b"\x89\xd3\x99",
    ]);
    let parsed = with_extra_tags(&tags).unwrap();
    assert_eq!(
        parsed.metadata.as_deref(),
        Some(&PeerBrowseMetadata {
            rating: 4,
            artist: "A".into(),
            length_seconds: 61,
            ..Default::default()
        })
    );
    assert!(with_extra_tags(&[b"\x91\x01B"]).is_err());
    assert!(with_extra_tags(&[b"\x89\x02\x01"]).is_err());
    assert!(with_extra_tags(&[b"\x92\xd0X"]).is_err());
}

#[test]
fn optional_text_budget_uses_decoded_utf8_bytes_and_never_truncates() {
    let exact = "é".repeat(PeerBrowseMetadata::MAX_TEXT_BYTES / 2);
    let over = format!("{exact}a");
    let mut offered = file(1);
    offered.metadata = Some(Box::new(PeerBrowseMetadata {
        artist: exact.clone(),
        ..Default::default()
    }));
    round_trip(&offered, peer(), None);
    let mut extra = Vec::new();
    push_named_string_tag(&mut extra, "Title", &over, peer().strings, true);
    assert_eq!(with_extra_tags(&[&extra]).unwrap(), file(1));
    offered.metadata = Some(Box::new(PeerBrowseMetadata {
        rating: 6,
        artist: over,
        title: "bad\0title".into(),
        ..Default::default()
    }));
    assert_eq!(
        encode_browse_files(&[offered], None, peer()).unwrap(),
        encode_browse_files(&[file(1)], None, peer()).unwrap()
    );
}

#[test]
fn surplus_bytes_cannot_add_entries_or_relax_count_and_packet_limits() {
    let mut body = encode_browse_files(&[file(1)], None, peer())
        .unwrap()
        .split_off(6);
    body.extend_from_within(4..);
    assert_eq!(
        decode_browse_files(&body, peer().strings, 1).unwrap(),
        [file(1)]
    );
    body.resize(BROWSE_MAX_PAYLOAD + 1, 0);
    assert!(decode_browse_files(&body, peer().strings, 1).is_err());
    let dirs = [1, 0, 0, 0, 1, 0, b'a', 1, 0, b'b'];
    assert_eq!(decode_browse_dirs(&dirs, 1).unwrap(), vec![vec![b'a']]);
    assert!(decode_browse_dirs(&dirs, 0).is_err());
    assert!(decode_browse_dirs(&dirs[..6], 1).is_err());
}

#[test]
fn metadata_is_included_in_exact_payload_limit() {
    let mut entry = described_file(1);
    entry.display_name = "a".repeat(32);
    let mut files = vec![entry; 32];
    let extra =
        BROWSE_MAX_PAYLOAD - 4 - files.len() * browse_file_entry_len(&files[0], peer()).unwrap();
    let count = files.len();
    for (i, file) in files.iter_mut().enumerate() {
        file.display_name
            .push_str(&"b".repeat(extra / count + usize::from(i < extra % count)));
    }
    let packet = encode_browse_files(&files, None, peer()).unwrap();
    assert_eq!(packet.len() - 6, BROWSE_MAX_PAYLOAD);
    files[0].metadata.as_mut().unwrap().codec.push('x');
    assert!(
        encode_browse_files(&files, None, peer())
            .unwrap_err()
            .is::<BrowseReplyTooLarge>()
    );
}
