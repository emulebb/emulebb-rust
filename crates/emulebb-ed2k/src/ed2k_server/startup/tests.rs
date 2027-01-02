use std::net::Ipv4Addr;

use super::super::SERVER_TCP_FLAG_UNICODE;
use super::super::tag_codec::{DecodedTagValue, decode_tag_value};
use crate::{ed2k_string::Ed2kStringEncoding, ed2k_transfer::Ed2kSharedEntry};

use super::*;

fn one_entry() -> Ed2kSharedEntry {
    Ed2kSharedEntry {
        file_hash: "00112233445566778899aabbccddeeff".to_string(),
        display_name: "lan-bind-source.bin".to_string(),
        file_size: 1234,
        verified_complete: true,
        verified_ranges: Vec::new(),
        compatibility_hint: false,
        source_count_hint: None,
        aich_root: None,
        upload_priority: "normal".to_string(),
        auto_upload_priority: false,
        comment: String::new(),
        rating: 0,
        media: Default::default(),
        all_time_uploaded_bytes: 0,
        complete_parts: Vec::new(),
        publish: Default::default(),
    }
}

fn shared_entry(index: usize) -> Ed2kSharedEntry {
    let mut hash = [0u8; 16];
    hash[0..8].copy_from_slice(&(index as u64).to_le_bytes());
    hash[8..16].copy_from_slice(&(!(index as u64)).to_le_bytes());
    Ed2kSharedEntry {
        file_hash: hex::encode(hash),
        display_name: format!("sample-file-{index:03}.bin"),
        file_size: 1_000 + index as u64,
        verified_complete: true,
        verified_ranges: Vec::new(),
        compatibility_hint: false,
        source_count_hint: None,
        aich_root: None,
        upload_priority: "normal".to_string(),
        auto_upload_priority: false,
        comment: String::new(),
        rating: 0,
        media: Default::default(),
        all_time_uploaded_bytes: 0,
        complete_parts: Vec::new(),
        publish: Default::default(),
    }
}

#[tokio::test]
async fn server_list_request_gated_on_add_servers_from_server() {
    use std::time::Duration;

    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer_task = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
    let (server_stream, peer_addr) = listener.accept().await.unwrap();
    let mut peer = peer_task.await.unwrap();
    let mut session = super::ServerSession::from_stream_for_test(server_stream, peer_addr);

    // Stock default (AddServersFromServer off): no OP_GETSERVERLIST is sent.
    send_server_list_request(&mut session, false).await.unwrap();
    assert!(!session.server_list_requested);
    let mut probe = [0u8; 1];
    let idle = tokio::time::timeout(Duration::from_millis(150), peer.read(&mut probe)).await;
    assert!(
        idle.is_err(),
        "no packet must be sent when AddServersFromServer is off"
    );

    // Preference enabled: exactly one OP_GETSERVERLIST (empty payload).
    send_server_list_request(&mut session, true).await.unwrap();
    assert!(session.server_list_requested);
    let mut header = [0u8; 6];
    peer.read_exact(&mut header).await.unwrap();
    assert_eq!(header[0], super::super::OP_EDONKEYPROT);
    // Length field covers the opcode byte only (empty body).
    assert_eq!(u32::from_le_bytes(header[1..5].try_into().unwrap()), 1);
    assert_eq!(header[5], OP_GETSERVERLIST);

    // A second call is idempotent (already requested this session).
    send_server_list_request(&mut session, true).await.unwrap();
    let idle_again = tokio::time::timeout(Duration::from_millis(150), peer.read(&mut probe)).await;
    assert!(
        idle_again.is_err(),
        "server list must be requested at most once"
    );
    drop(peer);
}

#[test]
fn old_server_offer_files_use_assigned_high_id_behind_nat() {
    let bind_ip = Ipv4Addr::new(192, 168, 1, 210);
    let assigned_high_id = u32::from_le_bytes([203, 0, 113, 42]);
    let payload =
        encode_offer_files_payload(&[one_entry()], Some(assigned_high_id), bind_ip, 4662, None);

    assert_eq!(u32::from_le_bytes(payload[0..4].try_into().unwrap()), 1);
    assert_eq!(
        u32::from_le_bytes(payload[20..24].try_into().unwrap()),
        assigned_high_id
    );
    assert_eq!(
        u16::from_le_bytes(payload[24..26].try_into().unwrap()),
        4662
    );
}

#[test]
fn old_server_offer_files_hide_endpoint_for_low_id_client() {
    let payload = encode_offer_files_payload(
        &[one_entry()],
        Some(42),
        Ipv4Addr::new(192, 168, 1, 210),
        4662,
        None,
    );

    assert_eq!(u32::from_le_bytes(payload[20..24].try_into().unwrap()), 0);
    assert_eq!(u16::from_le_bytes(payload[24..26].try_into().unwrap()), 0);
}

#[test]
fn offer_files_preserves_complete_sentinel_for_compression_servers() {
    let bind_ip = Ipv4Addr::new(192, 168, 1, 210);
    let payload = encode_offer_files_payload(
        &[one_entry()],
        Some(u32::from_le_bytes([192, 168, 1, 210])),
        bind_ip,
        4662,
        Some(SERVER_TCP_FLAG_COMPRESSION),
    );

    assert_eq!(
        u32::from_le_bytes(payload[20..24].try_into().unwrap()),
        OFFER_FILE_COMPLETE_SENTINEL_CLIENT_ID
    );
    assert_eq!(
        u16::from_le_bytes(payload[24..26].try_into().unwrap()),
        OFFER_FILE_COMPLETE_SENTINEL_CLIENT_PORT
    );
}

#[test]
fn old_server_offer_files_use_long_media_names_and_string_length() {
    let mut entry = one_entry();
    entry.media.length_seconds = 3_661;
    entry.media.bitrate_kbps = 128;
    entry.media.codec = "PCM".to_string();
    for (flags, duration_tag) in [
        (0, b"\x02\x06\x00length\x07\x001:01:01".as_slice()),
        (
            SERVER_TCP_FLAG_COMPRESSION,
            b"\x03\x06\x00length\x4d\x0e\x00\x00".as_slice(),
        ),
    ] {
        let payload = encode_offer_files_payload(
            std::slice::from_ref(&entry),
            Some(u32::from_le_bytes([192, 168, 1, 210])),
            Ipv4Addr::new(192, 168, 1, 210),
            4662,
            Some(flags),
        );
        let media_tags = [
            duration_tag,
            b"\x03\x07\x00bitrate\x80\x00\x00\x00",
            b"\x02\x05\x00codec\x03\x00PCM",
        ]
        .concat();
        assert!(payload.ends_with(&media_tags));
    }
}

#[test]
fn offer_files_uses_incomplete_sentinel_for_part_files() {
    let mut entry = one_entry();
    entry.verified_complete = false;
    entry.complete_parts = vec![true, false];
    let payload = encode_offer_files_payload(
        &[entry],
        Some(u32::from_le_bytes([192, 168, 1, 210])),
        Ipv4Addr::new(192, 168, 1, 210),
        4662,
        Some(SERVER_TCP_FLAG_COMPRESSION),
    );

    assert_eq!(
        u32::from_le_bytes(payload[20..24].try_into().unwrap()),
        OFFER_FILE_INCOMPLETE_SENTINEL_CLIENT_ID
    );
    assert_eq!(
        u16::from_le_bytes(payload[24..26].try_into().unwrap()),
        OFFER_FILE_INCOMPLETE_SENTINEL_CLIENT_PORT
    );
}

#[test]
fn offer_files_stock_publication_types_follow_the_final_name_and_flags() {
    for (name, term, id) in [
        ("a.m2ts", Some("Video"), Some(2)),
        ("a.M4B", Some("Audio"), Some(1)),
        ("a.cr2", Some("Image"), Some(3)),
        ("a.msi", Some("Pro"), Some(4)),
        ("a.xpi", Some("Pro"), Some(4)),
        ("a.xlsx", Some("Doc"), Some(5)),
        ("a.cbz", Some("Pro"), Some(4)),
        ("a.iso", Some("Pro"), Some(4)),
        ("a.emulecollection", Some("EmuleCollection"), None),
        ("a.unrecognized", None, None),
        ("a.raw", None, None),
        ("a.run", None, None),
        ("mp3", None, None),
        (".mp3", None, None),
        ("folder.mp3/noext", None, None),
    ] {
        for complete in [false, true] {
            let mut entry = one_entry();
            entry.display_name = name.into();
            entry.verified_complete = complete;
            if !complete {
                entry.complete_parts = vec![true, false];
            }
            for compact in [false, true] {
                for integers in [false, true] {
                    let mut flags = SERVER_TCP_FLAG_COMPRESSION;
                    if compact {
                        flags |= SERVER_TCP_FLAG_NEWTAGS;
                    }
                    if integers {
                        flags |= SERVER_TCP_FLAG_TYPETAGINTEGER;
                    }
                    let bytes = encode_offer_files_payload(
                        std::slice::from_ref(&entry),
                        None,
                        Ipv4Addr::LOCALHOST,
                        4662,
                        Some(flags),
                    );
                    assert_eq!(&bytes[..4], &1u32.to_le_bytes());
                    let sentinel = if complete { 0xfb } else { 0xfc };
                    assert_eq!(&bytes[20..26], &[sentinel; 6]);
                    let count = 2 + u32::from(term.is_some());
                    assert_eq!(&bytes[26..30], &count.to_le_bytes(), "{name}");
                    let mut rest = &bytes[30..];
                    let mut next_tag = || {
                        let (key, value, tail) =
                            decode_tag_value(rest, Ed2kStringEncoding::Utf8).unwrap();
                        rest = tail;
                        (key.unwrap(), value.unwrap())
                    };
                    assert_eq!(
                        next_tag(),
                        (FT_FILENAME, DecodedTagValue::String(name.into()))
                    );
                    assert_eq!(next_tag(), (FT_FILESIZE, DecodedTagValue::Unsigned(1234)));
                    let string_len = |s: &str| {
                        s.len()
                            + if !compact {
                                6
                            } else if s.len() <= 16 {
                                2
                            } else {
                                4
                            }
                    };
                    let mut len = 30 + string_len(name) + if compact { 4 } else { 8 };
                    if let Some(term) = term {
                        let expected = if let Some(id) = id.filter(|_| integers) {
                            len += if compact { 3 } else { 8 };
                            DecodedTagValue::Unsigned(id)
                        } else {
                            len += string_len(term);
                            DecodedTagValue::String(term.into())
                        };
                        assert_eq!(next_tag(), (FT_FILETYPE, expected), "{name}");
                    }
                    assert!(rest.is_empty());
                    assert_eq!(bytes.len(), len, "{name} {compact} {integers}");
                }
            }
        }
    }
}

#[test]
fn offer_files_uses_raw_utf8_with_either_tag_format_without_unicode_capability() {
    let mut entry = one_entry();
    entry.display_name = "漢.bin".to_string();
    for (flags, header) in [
        (0, [0x02, 0x01, 0x00, FT_FILENAME, 0x07, 0x00].as_slice()),
        (SERVER_TCP_FLAG_NEWTAGS, [0x97, FT_FILENAME].as_slice()),
    ] {
        let payload = encode_offer_files_payload(
            std::slice::from_ref(&entry),
            Some(u32::from_le_bytes([192, 168, 1, 210])),
            Ipv4Addr::new(192, 168, 1, 210),
            4662,
            Some(flags),
        );
        let first_tag = [header, entry.display_name.as_bytes()].concat();
        assert!(payload[30..].starts_with(&first_tag));
    }
}

#[test]
fn offer_files_publishes_nonzero_rating() {
    let mut entry = one_entry();
    entry.rating = 4;
    let payload = encode_offer_files_payload(
        &[entry],
        Some(u32::from_le_bytes([192, 168, 1, 210])),
        Ipv4Addr::new(192, 168, 1, 210),
        4662,
        Some(SERVER_TCP_FLAG_COMPRESSION),
    );

    let tag_count_offset = 26;
    let tag_count = u32::from_le_bytes(
        payload[tag_count_offset..tag_count_offset + 4]
            .try_into()
            .unwrap(),
    );
    assert_eq!(tag_count, 4);
    let mut tags = &payload[tag_count_offset + 4..];
    let mut rating = None;
    for _ in 0..tag_count {
        let (name, value, rest) = decode_tag_value(tags, Ed2kStringEncoding::Utf8).unwrap();
        if name == Some(FT_FILERATING) {
            rating = value;
        }
        tags = rest;
    }
    assert_eq!(rating, Some(DecodedTagValue::Unsigned(4)));
}

#[test]
fn same_file_reoffers_replace_then_omit_rating_in_both_tag_formats() {
    for flags in [0, SERVER_TCP_FLAG_NEWTAGS] {
        let mut entry = one_entry();
        entry.display_name = "Sample".into();
        let hash = entry.parsed_hash().unwrap().0;
        let mut previous = Vec::new();
        let mut published = HashSet::new();
        for (rating, count) in [(4, 3u32), (5, 3), (0, 2)] {
            entry.rating = rating;
            let ranked = ranked_offer_files(std::slice::from_ref(&entry), false);
            reconcile_offer_files_published_hashes(&previous, &ranked, &mut published);
            let batch = ranked_offer_files_at_cursor_skipping_published(&ranked, 0, &published, 1);
            let payload = encode_offered_files_catalog(batch, None, 4662, Some(flags)).payload;
            assert_eq!(&payload[..4], &1u32.to_le_bytes());
            assert_eq!(&payload[4..20], &hash);
            assert_eq!(&payload[26..30], &count.to_le_bytes());

            let mut tags = &payload[30..];
            for expected in [FT_FILENAME, FT_FILESIZE] {
                let (name, _, rest) = decode_tag_value(tags, Ed2kStringEncoding::Utf8).unwrap();
                assert_eq!(name, Some(expected));
                tags = rest;
            }
            // ed2k-server #89: only omission retracts a vote. A zero tag preserves it.
            if rating == 0 {
                assert!(tags.is_empty());
            } else if flags == SERVER_TCP_FLAG_NEWTAGS {
                assert_eq!(tags, &[0x89, FT_FILERATING, rating]);
            } else {
                assert_eq!(tags, &[0x03, 1, 0, FT_FILERATING, rating, 0, 0, 0]);
            }
            published.insert(hash);
            previous = ranked;
        }
    }
}

#[test]
fn offer_files_publish_stock_media_subset() {
    let mut entry = one_entry();
    entry.media = crate::ed2k_transfer::Ed2kMediaMetadata {
        artist: "Artist stays Kad-only".to_string(),
        album: "Album stays Kad-only".to_string(),
        title: "Title stays Kad-only".to_string(),
        length_seconds: 321,
        bitrate_kbps: 192,
        codec: "XVID".to_string(),
    };
    let payload = encode_offer_files_payload(
        &[entry],
        Some(u32::from_le_bytes([192, 168, 1, 210])),
        Ipv4Addr::new(192, 168, 1, 210),
        4662,
        Some(SERVER_TCP_FLAG_COMPRESSION | SERVER_TCP_FLAG_NEWTAGS),
    );

    let tag_count_offset = 26;
    let tag_count = u32::from_le_bytes(
        payload[tag_count_offset..tag_count_offset + 4]
            .try_into()
            .unwrap(),
    );
    assert_eq!(tag_count, 6);
    let mut tags = &payload[tag_count_offset + 4..];
    let mut decoded = Vec::new();
    for _ in 0..tag_count {
        let (name, value, rest) = decode_tag_value(tags, Ed2kStringEncoding::Utf8).unwrap();
        decoded.push((name, value));
        tags = rest;
    }
    assert!(decoded.contains(&(Some(FT_MEDIA_LENGTH), Some(DecodedTagValue::Unsigned(321)))));
    assert!(decoded.contains(&(Some(FT_MEDIA_BITRATE), Some(DecodedTagValue::Unsigned(192)))));
    assert!(decoded.contains(&(
        Some(FT_MEDIA_CODEC),
        Some(DecodedTagValue::String("XVID".to_string()))
    )));
    assert!(
        !decoded
            .iter()
            .any(|(name, _)| matches!(name, Some(0xD0..=0xD2)))
    );
}

#[test]
fn offer_files_preserves_unicode_filename_tag() {
    let mut entry = one_entry();
    entry.display_name = "unicode-\u{00e9}-\u{6f22}.bin".to_string();
    let payload = encode_offer_files_payload(
        &[entry],
        Some(u32::from_le_bytes([192, 168, 1, 210])),
        Ipv4Addr::new(192, 168, 1, 210),
        4662,
        Some(SERVER_TCP_FLAG_UNICODE),
    );

    let tag_count_offset = 26;
    assert_eq!(
        u32::from_le_bytes(
            payload[tag_count_offset..tag_count_offset + 4]
                .try_into()
                .unwrap()
        ),
        3
    );
    let (tag_name, tag_value, _rest) =
        decode_tag_value(&payload[tag_count_offset + 4..], Ed2kStringEncoding::Utf8).unwrap();

    assert_eq!(tag_name, Some(FT_FILENAME));
    assert_eq!(
        tag_value,
        Some(DecodedTagValue::String(
            "unicode-\u{00e9}-\u{6f22}.bin".to_string()
        ))
    );
}

#[test]
fn server_offer_file_limits_keep_packet_and_connection_budgets_independent() {
    use super::super::server_entry::{
        server_offer_file_candidate_limit, server_offer_file_packet_limit,
    };

    assert_eq!(server_offer_file_candidate_limit(0), None);
    for known in [50, 200, 350, 1_000] {
        assert_eq!(
            server_offer_file_candidate_limit(known),
            Some(known as usize)
        );
    }

    // The hard limit is an exclusive packet boundary and never clamps the
    // connection-scoped candidate budget above.
    assert_eq!(server_offer_file_packet_limit(0), 200);
    assert_eq!(server_offer_file_packet_limit(5_000), 200);
    assert_eq!(server_offer_file_packet_limit(200), 199);
    assert_eq!(server_offer_file_packet_limit(150), 149);
    assert_eq!(server_offer_file_packet_limit(1), 0);
}

#[test]
fn offered_files_catalog_honors_server_soft_limit() {
    let shared_catalog = (0..450).map(shared_entry).collect::<Vec<_>>();
    let ranked = ranked_offer_files(&shared_catalog, true);
    let published = HashSet::new();
    // A soft limit below 200 caps the batch at the soft limit and advances
    // the cursor by that amount (so the next batch continues the rotation).
    let limited = ranked_offer_files_at_cursor_skipping_published(&ranked, 0, &published, 50);
    assert_eq!(limited.entries.len(), 50);
    assert_eq!(limited.total_entries, 450);
    assert_eq!(limited.next_cursor, 50);
    // The production helper returns no entries for a zero batch request and
    // clamps oversized batches to MAX_OFFER_FILES_PER_ADVERTISEMENT.
    assert_eq!(
        ranked_offer_files_at_cursor_skipping_published(&ranked, 0, &published, 0)
            .entries
            .len(),
        0
    );
    assert_eq!(
        ranked_offer_files_at_cursor_skipping_published(&ranked, 0, &published, 10_000)
            .entries
            .len(),
        MAX_OFFER_FILES_PER_ADVERTISEMENT
    );
}

#[test]
fn large_file_offered_only_to_largefiles_server() {
    let mut small = shared_entry(1);
    small.file_size = ED2K_LEGACY_FILE_SIZE_MAX;
    let mut large = shared_entry(2);
    large.file_size = ED2K_LEGACY_FILE_SIZE_MAX + 1;
    let catalog = vec![small.clone(), large.clone()];
    let small_hash = popular_hash_offer_file(&small).unwrap().file_hash;

    // Non-LARGEFILES server: the >4GB file is excluded from the candidate
    // set entirely (SharedFileList.cpp:2649), so only the small file remains.
    let without = ranked_offer_files(&catalog, false);
    assert_eq!(without.len(), 1);
    assert_eq!(without[0].file_hash, small_hash);

    // LARGEFILES server: both files are offered.
    let with = ranked_offer_files(&catalog, true);
    assert_eq!(with.len(), 2);

    // Wire path: server_flags without LARGEFILES advertises one file; with
    // the LARGEFILES bit set it advertises both.
    let no_largefiles = encode_offer_files_payload(
        &catalog,
        Some(u32::from_le_bytes([192, 168, 1, 5])),
        Ipv4Addr::new(192, 168, 1, 5),
        4662,
        None,
    );
    assert_eq!(
        u32::from_le_bytes(no_largefiles[0..4].try_into().unwrap()),
        1
    );
    let with_largefiles = encode_offer_files_payload(
        &catalog,
        Some(u32::from_le_bytes([192, 168, 1, 5])),
        Ipv4Addr::new(192, 168, 1, 5),
        4662,
        Some(SERVER_TCP_FLAG_LARGEFILES),
    );
    assert_eq!(
        u32::from_le_bytes(with_largefiles[0..4].try_into().unwrap()),
        2
    );

    let large_offer = encode_offer_files_payload(
        &[large],
        Some(u32::from_le_bytes([192, 168, 1, 5])),
        Ipv4Addr::new(192, 168, 1, 5),
        4662,
        Some(SERVER_TCP_FLAG_LARGEFILES),
    );
    let tag_count = u32::from_le_bytes(large_offer[26..30].try_into().unwrap());
    let mut tags = &large_offer[30..];
    let mut high_size = None;
    for _ in 0..tag_count {
        let (name, value, rest) = decode_tag_value(tags, Ed2kStringEncoding::Legacy).unwrap();
        if name == Some(FT_FILESIZE_HI) {
            high_size = value;
        }
        tags = rest;
    }
    assert_eq!(high_size, Some(DecodedTagValue::Unsigned(0)));
}

#[test]
fn verified_share_suppresses_same_hash_compatibility_hint() {
    let verified = shared_entry(1);
    let mut hint = verified.clone();
    hint.compatibility_hint = true;
    hint.verified_complete = false;
    hint.display_name = "compatibility-hint.bin".to_string();

    let ranked = ranked_offer_files(&[hint, verified.clone()], true);

    assert_eq!(ranked.len(), 1);
    assert_eq!(ranked[0], popular_hash_offer_file(&verified).unwrap());
}

#[test]
fn empty_share_advertises_zero_files_without_a_placeholder() {
    // Stock parity: an empty share sends a 0-file OP_OFFERFILES, not a
    // fabricated sample entry.
    let ranked = ranked_offer_files(&[], true);
    let catalog = ranked_offer_files_at_cursor_skipping_published(
        &ranked,
        0,
        &HashSet::new(),
        MAX_OFFER_FILES_PER_ADVERTISEMENT,
    );
    assert_eq!(catalog.entries.len(), 0);
    assert_eq!(catalog.total_entries, 0);
    let payload = encode_offer_files_payload(&[], Some(0), Ipv4Addr::LOCALHOST, 4662, None);
    assert_eq!(&payload[..4], &0u32.to_le_bytes(), "0 offered files");
    assert_eq!(payload.len(), 4, "no file entries follow the count");
}

#[test]
fn offered_files_catalog_rotates_large_libraries() {
    let shared_catalog = (0..450).map(shared_entry).collect::<Vec<_>>();
    let ranked = ranked_offer_files(&shared_catalog, true);
    let published = HashSet::new();

    let first = ranked_offer_files_at_cursor_skipping_published(
        &ranked,
        0,
        &published,
        MAX_OFFER_FILES_PER_ADVERTISEMENT,
    );
    let second = ranked_offer_files_at_cursor_skipping_published(
        &ranked,
        first.next_cursor,
        &published,
        MAX_OFFER_FILES_PER_ADVERTISEMENT,
    );
    let third = ranked_offer_files_at_cursor_skipping_published(
        &ranked,
        second.next_cursor,
        &published,
        MAX_OFFER_FILES_PER_ADVERTISEMENT,
    );

    assert_eq!(first.entries.len(), MAX_OFFER_FILES_PER_ADVERTISEMENT);
    assert_eq!(first.total_entries, 450);
    assert_eq!(first.next_cursor, 200);
    assert_eq!(second.next_cursor, 400);
    assert_eq!(third.next_cursor, 150);
    assert_ne!(first.entries[0].file_hash, second.entries[0].file_hash);
    assert_ne!(second.entries[0].file_hash, third.entries[0].file_hash);
    assert_eq!(third.entries[0].file_hash, ranked[400].file_hash);
    assert_eq!(third.entries[50].file_hash, ranked[0].file_hash);
}

#[test]
fn offered_files_catalog_small_libraries_do_not_rotate() {
    let shared_catalog = (0..3).map(shared_entry).collect::<Vec<_>>();
    let ranked = ranked_offer_files(&shared_catalog, true);

    let offered = ranked_offer_files_at_cursor_skipping_published(
        &ranked,
        0,
        &HashSet::new(),
        MAX_OFFER_FILES_PER_ADVERTISEMENT,
    );

    assert_eq!(offered.entries.len(), 3);
    assert_eq!(offered.next_cursor, 0);
    assert_eq!(offered.total_entries, 3);
}

#[test]
fn offered_files_catalog_prioritizes_unpublished_hashes() {
    let shared_catalog = (0..450).map(shared_entry).collect::<Vec<_>>();
    let ranked = ranked_offer_files(&shared_catalog, true);
    let mut already_published = HashSet::new();
    for entry in ranked.iter().take(200) {
        already_published.insert(entry.file_hash);
    }

    let offered = ranked_offer_files_at_cursor_skipping_published(
        &ranked,
        0,
        &already_published,
        MAX_OFFER_FILES_PER_ADVERTISEMENT,
    );

    assert_eq!(offered.entries.len(), MAX_OFFER_FILES_PER_ADVERTISEMENT);
    assert_eq!(offered.next_cursor, 400);
    assert_eq!(offered.entries[0].file_hash, ranked[200].file_hash);
}

#[test]
fn offered_files_catalog_scans_to_late_new_hash() {
    let shared_catalog = (0..450).map(shared_entry).collect::<Vec<_>>();
    let ranked = ranked_offer_files(&shared_catalog, true);
    let last_hash = popular_hash_offer_file(&shared_catalog[449])
        .unwrap()
        .file_hash;
    let mut already_published = HashSet::new();
    for entry in &ranked {
        if entry.file_hash != last_hash {
            already_published.insert(entry.file_hash);
        }
    }

    let offered = ranked_offer_files_at_cursor_skipping_published(
        &ranked,
        0,
        &already_published,
        MAX_OFFER_FILES_PER_ADVERTISEMENT,
    );

    assert_eq!(offered.entries.len(), 1);
    assert_eq!(offered.next_cursor, 0);
    assert_eq!(offered.entries[0].file_hash, last_hash);
}

#[test]
fn offered_files_catalog_stops_when_every_hash_was_published() {
    let shared_catalog = (0..3).map(shared_entry).collect::<Vec<_>>();
    let ranked = ranked_offer_files(&shared_catalog, true);
    let already_published = shared_catalog
        .iter()
        .map(|entry| popular_hash_offer_file(entry).unwrap().file_hash)
        .collect::<HashSet<_>>();

    let offered = ranked_offer_files_at_cursor_skipping_published(
        &ranked,
        0,
        &already_published,
        MAX_OFFER_FILES_PER_ADVERTISEMENT,
    );

    assert!(offered.entries.is_empty());
    assert_eq!(offered.next_cursor, 0);
    assert_eq!(offered.total_entries, 3);
}

#[test]
fn catalog_refresh_only_republishes_new_or_changed_offers() {
    let previous_catalog = (0..3).map(shared_entry).collect::<Vec<_>>();
    let previous_ranked = ranked_offer_files(&previous_catalog, true);
    let unchanged_hash = popular_hash_offer_file(&previous_catalog[0])
        .unwrap()
        .file_hash;
    let changed_hash = popular_hash_offer_file(&previous_catalog[1])
        .unwrap()
        .file_hash;
    let removed_hash = popular_hash_offer_file(&previous_catalog[2])
        .unwrap()
        .file_hash;
    let mut published_hashes = previous_ranked
        .iter()
        .map(|entry| entry.file_hash)
        .collect::<HashSet<_>>();

    let mut changed_entry = previous_catalog[1].clone();
    changed_entry.display_name = "renamed-file.bin".to_string();
    let new_entry = shared_entry(3);
    let new_hash = popular_hash_offer_file(&new_entry).unwrap().file_hash;
    let refreshed_catalog = vec![previous_catalog[0].clone(), changed_entry, new_entry];
    let refreshed_ranked = ranked_offer_files(&refreshed_catalog, true);

    reconcile_offer_files_published_hashes(
        &previous_ranked,
        &refreshed_ranked,
        &mut published_hashes,
    );

    assert_eq!(published_hashes, HashSet::from([unchanged_hash]));
    assert!(!published_hashes.contains(&changed_hash));
    assert!(!published_hashes.contains(&removed_hash));

    let offered = ranked_offer_files_at_cursor_skipping_published(
        &refreshed_ranked,
        0,
        &published_hashes,
        MAX_OFFER_FILES_PER_ADVERTISEMENT,
    );
    let offered_hashes = offered
        .entries
        .iter()
        .map(|entry| entry.file_hash)
        .collect::<HashSet<_>>();
    assert_eq!(offered_hashes, HashSet::from([changed_hash, new_hash]));
}

#[tokio::test]
async fn session_catalog_refresh_sends_only_the_new_offer() {
    use std::sync::Arc;

    use tokio::{
        net::{TcpListener, TcpStream},
        sync::RwLock,
    };

    use crate::ed2k_transfer::IndexedSharedCatalog;

    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer_task = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
    let (server_stream, peer_addr) = listener.accept().await.unwrap();
    let _peer = peer_task.await.unwrap();
    let mut session = super::ServerSession::from_stream_for_test(server_stream, peer_addr);
    session.configure_offer_files_capability(false);
    session.server_soft_files = MAX_OFFER_FILES_PER_ADVERTISEMENT as u32;
    let shared_catalog = Arc::new(RwLock::new(IndexedSharedCatalog::from_entries(vec![
        shared_entry(0),
    ])));

    let first =
        send_offer_files_advertisement(&mut session, &shared_catalog, crate::test_bind_ip(), 4662)
            .await
            .unwrap();
    assert_eq!(first.entries_sent, 1);

    shared_catalog.write().await.push(shared_entry(1));
    session.offer_files_refresh_catalog = true;

    let second =
        send_offer_files_advertisement(&mut session, &shared_catalog, crate::test_bind_ip(), 4662)
            .await
            .unwrap();
    assert_eq!(second.entries_sent, 1);
    assert_eq!(second.published_entries, 2);
    assert_eq!(second.pending_entries, 0);
    assert_eq!(session.offer_files_published_hashes.len(), 2);
}

#[tokio::test]
async fn classic_offers_continue_in_ranked_pages_until_the_known_limit_or_exhaustion() {
    use crate::ed2k_transfer::IndexedSharedCatalog;
    use std::time::{Duration, Instant};
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    for total in [199_usize, 200, 201, 250, 1_000] {
        for (soft, hard, packet, ceiling) in [
            (None, None, 200, total),
            (Some(0), Some(0), 200, total),
            (Some(100), Some(150), 149, 100),
            (Some(150), None, 200, 150),
            (Some(350), Some(5_000), 200, total.min(350)),
            (None, Some(101), 100, total),
            (Some(350), Some(101), 100, total.min(350)),
        ] {
            let (peer, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
            let _peer = peer.unwrap();
            let (stream, remote) = accepted.unwrap();
            let mut session = super::ServerSession::from_stream_for_test(stream, remote);
            session.trace_role = "background";
            session.configure_offer_files_capability(false);
            session.login_accepted = true;
            session.apply_legacy_server_offer_limits(soft, hard);
            session.begin_offer_files_publishing().await;
            let catalog = std::sync::Arc::new(tokio::sync::RwLock::new(
                IndexedSharedCatalog::from_entries(
                    (0..total)
                        .map(|i| {
                            let mut entry = shared_entry(i);
                            let ext = ["m4b", "iso", "emulecollection", "xlsx", "unknown"][i % 5];
                            entry.display_name = format!("sample-{i:03}.{ext}");
                            entry
                        })
                        .collect(),
                ),
            ));
            let mut sent = 0;
            while sent < ceiling {
                let batch = send_due_offer_files_advertisement(
                    &mut session,
                    &catalog,
                    crate::test_bind_ip(),
                    4662,
                )
                .await
                .unwrap()
                .expect("one classic batch per due tick");
                assert_eq!(batch.entries_sent, packet.min(ceiling - sent));
                sent += batch.entries_sent;
                assert_eq!(
                    (batch.published_entries, batch.pending_entries),
                    (sent, total - sent)
                );
                assert_eq!(session.offer_files_distinct_published_hashes.len(), sent);
                assert!(
                    session.offer_files_ranked_catalog[..sent]
                        .iter()
                        .all(|entry| session
                            .offer_files_published_hashes
                            .contains(&entry.file_hash))
                );
                assert!(!session.offer_files_publish_due());
                assert_eq!(batch.session_pump_active, sent < ceiling);
                if sent < ceiling {
                    let deadline = session.offer_files_sent_at.unwrap() + Duration::from_secs(60);
                    assert_eq!(session.offer_files_wakeup_at(), Some(deadline));
                    // Advance just the scheduled wakeup after inspecting its real wire anchor.
                    session.offer_files_next_publish_at = Some(Instant::now());
                }
            }
            assert!(session.offer_files_wakeup_at().is_none());
            assert!(
                send_due_offer_files_advertisement(
                    &mut session,
                    &catalog,
                    crate::test_bind_ip(),
                    4662
                )
                .await
                .unwrap()
                .is_none()
            );
        }
    }
}

#[test]
fn suppressed_eligibility_stops_when_a_batch_crosses_the_original_cursor() {
    assert!(!suppression_lap_complete(0, 0, 200));
    assert!(suppression_lap_complete(0, 200, 199));
    assert!(!suppression_lap_complete(27, 220, 20));
    assert!(suppression_lap_complete(27, 20, 27));
    assert!(suppression_lap_complete(27, 20, 100));
    assert!(suppression_lap_complete(27, 120, 120));
}

#[tokio::test]
async fn classic_live_restriction_and_withdrawal_preserve_the_wire_budget() {
    use crate::ed2k_transfer::IndexedSharedCatalog;
    use std::time::{Duration, Instant};
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let (peer, accepted) = tokio::join!(
        TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept()
    );
    let _peer = peer.unwrap();
    let (stream, remote) = accepted.unwrap();
    let mut session = super::ServerSession::from_stream_for_test(stream, remote);
    session.trace_role = "background";
    session.configure_offer_files_capability(false);
    session.login_accepted = true;
    session.begin_offer_files_publishing().await;
    let original = (0..401).map(shared_entry).collect::<Vec<_>>();
    let catalog = std::sync::Arc::new(tokio::sync::RwLock::new(
        IndexedSharedCatalog::from_entries(original.clone()),
    ));
    let first =
        send_due_offer_files_advertisement(&mut session, &catalog, crate::test_bind_ip(), 4662)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(first.entries_sent, 200);
    let deadline = session.offer_files_sent_at.unwrap() + Duration::from_secs(60);
    session.apply_legacy_server_offer_limits(Some(350), Some(201));
    session.apply_legacy_server_offer_limits(Some(0), Some(0));
    session.observe_live_offer_limits(0, 101).await;
    assert_eq!(session.offer_files_new_candidate_limit(), 150);
    assert_eq!(session.offer_files_batch_limit(), 100);

    // Remove an already sent file and the first unsent candidate while paced.
    let withdrawn = [
        session.offer_files_ranked_catalog[0].file_hash,
        session.offer_files_ranked_catalog[200].file_hash,
    ];
    let refreshed = original
        .into_iter()
        .filter(|entry| !withdrawn.contains(&entry.parsed_hash().unwrap().0))
        .collect();
    catalog.write().await.replace_with(refreshed);
    session.request_offer_files_publish();
    assert_eq!(session.offer_files_wakeup_at(), Some(deadline));
    assert!(
        send_due_offer_files_advertisement(&mut session, &catalog, crate::test_bind_ip(), 4662)
            .await
            .unwrap()
            .is_none()
    );
    let waiting = deferred_offer_files_stats(&session, session.offer_files_catalog_cursor);
    assert_eq!((waiting.total_entries, waiting.pending_entries), (401, 201));
    assert!(waiting.session_pump_active);
    session.offer_files_next_publish_at = Some(Instant::now());
    let second =
        send_due_offer_files_advertisement(&mut session, &catalog, crate::test_bind_ip(), 4662)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(
        (
            second.entries_sent,
            second.published_entries,
            second.pending_entries
        ),
        (100, 299, 100)
    );
    assert_eq!(session.offer_files_new_candidate_limit(), 50);
    assert!(
        withdrawn
            .iter()
            .all(|hash| !session.offer_files_published_hashes.contains(hash))
    );
    assert!(
        session
            .offer_files_distinct_published_hashes
            .contains(&withdrawn[0])
    );
    assert!(
        !session
            .offer_files_distinct_published_hashes
            .contains(&withdrawn[1])
    );
    session.observe_live_offer_limits(150, 0).await;
    assert_eq!(session.offer_files_new_candidate_limit(), 0);
    session.offer_files_next_publish_at = Some(Instant::now());
    let stopped =
        send_due_offer_files_advertisement(&mut session, &catalog, crate::test_bind_ip(), 4662)
            .await
            .unwrap()
            .unwrap();
    assert_eq!((stopped.entries_sent, stopped.pending_entries), (0, 100));
    assert!(!stopped.session_pump_active);
    assert!(session.offer_files_wakeup_at().is_none());
    assert_eq!(session.state.read().await.offer_files_progress, stopped);
}

#[tokio::test]
async fn legacy_soft_budget_sends_200_then_150_and_resets_for_a_new_epoch() {
    use std::sync::Arc;

    use tokio::{
        net::{TcpListener, TcpStream},
        sync::RwLock,
    };

    use crate::ed2k_transfer::IndexedSharedCatalog;

    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer_task = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
    let (server_stream, peer_addr) = listener.accept().await.unwrap();
    let _peer = peer_task.await.unwrap();
    let mut session = super::ServerSession::from_stream_for_test(server_stream, peer_addr);
    session.configure_offer_files_capability(false);
    session.login_accepted = true;
    let shared_catalog = Arc::new(RwLock::new(IndexedSharedCatalog::from_entries(
        (0..1_000).map(shared_entry).collect(),
    )));

    assert_eq!(session.offer_files_batch_limit(), 200);
    assert_eq!(session.offer_files_new_candidate_limit(), 200);

    let first =
        send_offer_files_advertisement(&mut session, &shared_catalog, crate::test_bind_ip(), 4662)
            .await
            .unwrap();
    assert_eq!(first.entries_sent, 200);
    assert_eq!(first.published_entries, 200);
    assert_eq!(first.pending_entries, 800);
    assert_eq!(session.offer_files_distinct_published_hashes.len(), 200);
    assert_eq!(session.offer_files_new_candidate_limit(), 200);
    session.finish_offer_files_batch(
        first.entries_sent,
        first.pending_entries,
        first.skipped_duplicate_batch,
    );
    assert!(session.offer_files_publish_requested);
    session.apply_legacy_server_offer_limits(Some(350), Some(5_000));
    assert_eq!(session.offer_files_new_candidate_limit(), 150);
    assert!(session.offer_files_publish_requested);

    let second =
        send_offer_files_advertisement(&mut session, &shared_catalog, crate::test_bind_ip(), 4662)
            .await
            .unwrap();
    assert_eq!(second.entries_sent, 150);
    assert_eq!(second.published_entries, 350);
    assert_eq!(second.pending_entries, 650);
    assert_eq!(session.offer_files_distinct_published_hashes.len(), 350);
    assert_eq!(session.offer_files_new_candidate_limit(), 0);
    session.finish_offer_files_batch(
        second.entries_sent,
        second.pending_entries,
        second.skipped_duplicate_batch,
    );
    assert!(!session.offer_files_publish_requested);
    assert!(session.offer_files_next_publish_at.is_none());

    let exhausted =
        send_offer_files_advertisement(&mut session, &shared_catalog, crate::test_bind_ip(), 4662)
            .await
            .unwrap();
    assert_eq!(exhausted.entries_sent, 0);
    assert_eq!(exhausted.pending_entries, 650);

    // An ID reassignment on this socket does not reset the budget.
    session.begin_offer_files_publishing().await;
    assert_eq!(session.offer_files_new_candidate_limit(), 0);

    // Only a new TCP session has a fresh distinct-file budget.
    let peer_task = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
    let (stream, peer_addr) = listener.accept().await.unwrap();
    let _new_peer = peer_task.await.unwrap();
    let mut session = super::ServerSession::from_stream_for_test(stream, peer_addr);
    session.configure_offer_files_capability(false);
    session.login_accepted = true;
    session.apply_legacy_server_offer_limits(Some(350), Some(5_000));
    session.begin_offer_files_publishing().await;
    assert!(session.offer_files_distinct_published_hashes.is_empty());
    assert_eq!(session.offer_files_new_candidate_limit(), 350);

    let reconnected_first =
        send_offer_files_advertisement(&mut session, &shared_catalog, crate::test_bind_ip(), 4662)
            .await
            .unwrap();
    assert_eq!(reconnected_first.entries_sent, 200);
    assert_eq!(session.offer_files_distinct_published_hashes.len(), 200);
}

#[tokio::test]
async fn legacy_hard_limit_caps_each_packet_without_clamping_the_soft_budget() {
    use std::sync::Arc;

    use tokio::{
        net::{TcpListener, TcpStream},
        sync::RwLock,
    };

    use crate::ed2k_transfer::IndexedSharedCatalog;

    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer_task = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
    let (server_stream, peer_addr) = listener.accept().await.unwrap();
    let _peer = peer_task.await.unwrap();
    let mut session = super::ServerSession::from_stream_for_test(server_stream, peer_addr);
    session.configure_offer_files_capability(false);
    session.server_soft_files = 1_000;
    session.server_hard_files = 150;
    let shared_catalog = Arc::new(RwLock::new(IndexedSharedCatalog::from_entries(
        (0..300).map(shared_entry).collect(),
    )));

    assert_eq!(session.offer_files_batch_limit(), 149);
    assert_eq!(session.offer_files_new_candidate_limit(), 1_000);

    for (expected_entries, expected_distinct, expected_remaining) in
        [(149, 149, 851), (149, 298, 702), (2, 300, 700)]
    {
        let batch = send_offer_files_advertisement(
            &mut session,
            &shared_catalog,
            crate::test_bind_ip(),
            4662,
        )
        .await
        .unwrap();
        assert_eq!(batch.entries_sent, expected_entries);
        assert_eq!(
            session.offer_files_distinct_published_hashes.len(),
            expected_distinct
        );
        assert_eq!(
            session.offer_files_new_candidate_limit(),
            expected_remaining
        );
    }
}

#[tokio::test]
async fn exclusive_hard_limit_of_one_sends_no_offer_packet() {
    use std::sync::Arc;

    use tokio::{
        net::{TcpListener, TcpStream},
        sync::RwLock,
    };

    use crate::ed2k_transfer::IndexedSharedCatalog;

    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer_task = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
    let (server_stream, peer_addr) = listener.accept().await.unwrap();
    let _peer = peer_task.await.unwrap();
    let mut session = super::ServerSession::from_stream_for_test(server_stream, peer_addr);
    session.configure_offer_files_capability(false);
    session.server_soft_files = 350;
    session.server_hard_files = 1;
    let shared_catalog = Arc::new(RwLock::new(IndexedSharedCatalog::from_entries(vec![
        shared_entry(0),
    ])));

    let batch =
        send_offer_files_advertisement(&mut session, &shared_catalog, crate::test_bind_ip(), 4662)
            .await
            .unwrap();

    assert_eq!(batch.entries_sent, 0);
    assert_eq!(batch.pending_entries, 1);
    assert!(!session.offer_files_sent);
}

#[tokio::test]
async fn legacy_refresh_does_not_consume_another_distinct_candidate_slot() {
    assert_refresh_keeps_connection_candidate_budget(
        super::super::session::OfferFilesPacingMode::Legacy {
            reason: "disabled by client setting".to_string(),
        },
    )
    .await;
}

#[tokio::test]
async fn negotiated_refresh_does_not_consume_another_distinct_candidate_slot() {
    assert_refresh_keeps_connection_candidate_budget(
        super::super::session::OfferFilesPacingMode::Negotiated(
            super::super::offer_policy::OfferFilesPolicy::validate(1, 200, 1, 1, 201).unwrap(),
        ),
    )
    .await;
}

async fn assert_refresh_keeps_connection_candidate_budget(
    pacing: super::super::session::OfferFilesPacingMode,
) {
    use std::sync::Arc;

    use tokio::{
        net::{TcpListener, TcpStream},
        sync::RwLock,
    };

    use crate::ed2k_transfer::IndexedSharedCatalog;

    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer_task = tokio::spawn(async move { TcpStream::connect(addr).await.unwrap() });
    let (server_stream, peer_addr) = listener.accept().await.unwrap();
    let _peer = peer_task.await.unwrap();
    let mut session = super::ServerSession::from_stream_for_test(server_stream, peer_addr);
    session.offer_files_pacing = pacing;
    session.apply_legacy_server_offer_limits(Some(1), Some(201));
    let original = shared_entry(0);
    let shared_catalog = Arc::new(RwLock::new(IndexedSharedCatalog::from_entries(vec![
        original.clone(),
    ])));

    let first =
        send_offer_files_advertisement(&mut session, &shared_catalog, crate::test_bind_ip(), 4662)
            .await
            .unwrap();
    assert_eq!(first.entries_sent, 1);
    assert_eq!(session.offer_files_distinct_published_hashes.len(), 1);
    assert_eq!(session.offer_files_new_candidate_limit(), 0);
    assert_eq!(session.offer_files_batch_limit(), 200);

    let mut changed = original;
    changed.display_name = "renamed-file.bin".to_string();
    shared_catalog.write().await.replace_with(vec![changed]);
    session.offer_files_refresh_catalog = true;

    let second =
        send_offer_files_advertisement(&mut session, &shared_catalog, crate::test_bind_ip(), 4662)
            .await
            .unwrap();
    assert_eq!(second.entries_sent, 1);
    assert_eq!(session.offer_files_distinct_published_hashes.len(), 1);
    assert_eq!(session.offer_files_new_candidate_limit(), 0);

    // A TCP write does not prove the server indexed the offer. Removing it
    // from the catalog still must not give a different hash its candidate slot.
    shared_catalog
        .write()
        .await
        .replace_with(vec![shared_entry(1)]);
    session.offer_files_refresh_catalog = true;

    let third =
        send_offer_files_advertisement(&mut session, &shared_catalog, crate::test_bind_ip(), 4662)
            .await
            .unwrap();
    assert_eq!(third.entries_sent, 0);
    assert_eq!(third.pending_entries, 1);
    assert_eq!(session.offer_files_distinct_published_hashes.len(), 1);
    session.finish_offer_files_batch(
        third.entries_sent,
        third.pending_entries,
        third.skipped_duplicate_batch,
    );
    assert!(!session.offer_files_publish_requested);
}

#[test]
fn cached_ranked_catalog_covers_one_hundred_thousand_distinct_files_once() {
    let shared_catalog = (0..100_000).map(shared_entry).collect::<Vec<_>>();
    let ranked = ranked_offer_files(&shared_catalog, true);
    let mut published = HashSet::with_capacity(ranked.len());
    let mut cursor = 0usize;
    let mut batches = 0usize;

    while published.len() < ranked.len() {
        let offered = ranked_offer_files_at_cursor_skipping_published(
            &ranked,
            cursor,
            &published,
            MAX_OFFER_FILES_PER_ADVERTISEMENT,
        );
        assert!(!offered.entries.is_empty());
        assert!(offered.entries.len() <= MAX_OFFER_FILES_PER_ADVERTISEMENT);
        for entry in offered.entries {
            assert!(published.insert(entry.file_hash));
        }
        cursor = offered.next_cursor;
        batches += 1;
    }

    assert_eq!(published.len(), 100_000);
    assert_eq!(batches, 500);
    assert!(
        ranked_offer_files_at_cursor_skipping_published(
            &ranked,
            cursor,
            &published,
            MAX_OFFER_FILES_PER_ADVERTISEMENT,
        )
        .entries
        .is_empty()
    );
}
