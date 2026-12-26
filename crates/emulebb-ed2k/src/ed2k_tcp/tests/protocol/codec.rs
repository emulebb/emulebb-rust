use super::*;
use crate::ed2k_string::Ed2kStringEncoding;
use crate::ed2k_tcp::codec::encode_file_desc;
use crate::ed2k_tcp::decode_answer_sources2_payload;

#[test]
fn filename_request_versions_divide_each_envelope_at_the_stock_boundary() {
    let hash = Ed2kHash::from_bytes([0x44; 16]);
    let file_size = ED2K_PART_SIZE + 1;
    let identifier = Ed2kFileIdentifier {
        file_hash: hash,
        file_size: Some(file_size),
        aich_root: None,
    };
    for (version, tail) in [
        (0, &[][..]),
        (1, &[2, 0, 1][..]),
        (2, &[2, 0, 1, 0x34, 0x12][..]),
    ] {
        let extension = crate::ed2k_tcp::codec::FilenameRequestExtension {
            version,
            complete_source_count: 0x1234,
        };
        let standalone =
            super::encode_request_filename(&hash, file_size, extension, [true, false].into_iter());
        assert_eq!(&standalone[22..], tail);
        let legacy = encode_multipacket_request(
            &hash,
            file_size,
            extension,
            [true, false].into_iter(),
            false,
            PeerSourceExchangeRequest::None,
            false,
        );
        let extended = encode_multipacket_request(
            &hash,
            file_size,
            extension,
            [true, false].into_iter(),
            true,
            PeerSourceExchangeRequest::None,
            false,
        );
        let ext2 = super::encode_multipacket_ext2_request(
            &identifier,
            file_size,
            extension,
            [true, false].into_iter(),
            PeerSourceExchangeRequest::None,
        );
        let subrequests = [&[OP_REQUESTFILENAME][..], tail, &[OP_SETREQFILEID]].concat();
        for packet in [legacy, extended, ext2] {
            assert!(packet.ends_with(&subrequests));
            let (decoded, rest) = crate::ed2k_tcp::codec::decode_multipacket_filename_ext_info(
                &subrequests[1..],
                file_size,
                version,
            )
            .unwrap();
            assert_eq!(rest, [OP_SETREQFILEID]);
            assert_eq!(
                decoded.part_status,
                (version > 0).then(|| vec![true, false])
            );
            assert_eq!(
                decoded.complete_source_count,
                if version >= 2 { 0x1234 } else { 0 }
            );
        }
    }
}

#[test]
fn compact_request_status_preserves_verified_bits_and_exact_multiple_eof() {
    let status = crate::ed2k_tcp::codec::encode_request_filename_ext_info(
        ED2K_PART_SIZE * 8,
        FILENAME_EXTENSION_V2,
        [true, false, false, true, false, false, false, true].into_iter(),
    );
    assert_eq!(status, [9, 0, 0b1000_1001, 0, 0]);
    let (decoded, rest) = decode_request_filename_ext_info(&status, ED2K_PART_SIZE * 8, 2).unwrap();
    assert!(rest.is_empty());
    assert_eq!(decoded.complete_source_count, 0);
    assert_eq!(
        decoded.part_status.unwrap(),
        [true, false, false, true, false, false, false, true, true]
    );
}

#[test]
fn exact_eight_part_filename_parses_native_and_wide_bitmap_forms() {
    use crate::ed2k_tcp::codec::decode_multipacket_filename_ext_info;

    let file_size = ED2K_PART_SIZE * 8;
    let bits = 0b1000_1001;
    for (version, compact, wide) in [
        (1, &[9, 0, bits][..], &[9, 0, bits, 1][..]),
        (
            2,
            &[9, 0, bits, 0x34, 0x12][..],
            &[9, 0, bits, 1, 0x34, 0x12][..],
        ),
    ] {
        for payload in [compact, wide] {
            let (info, rest) =
                decode_request_filename_ext_info(payload, file_size, version).unwrap();
            assert_eq!(
                info.part_status.unwrap(),
                [true, false, false, true, false, false, false, true, true]
            );
            assert_eq!(
                info.complete_source_count,
                if version == 2 { 0x1234 } else { 0 }
            );
            assert!(rest.is_empty());

            let tail = [OP_SETREQFILEID, OP_REQUESTSOURCES2, 4, 0, 0];
            let packet = [payload, &tail].concat();
            let (info, rest) =
                decode_multipacket_filename_ext_info(&packet, file_size, version).unwrap();
            assert_eq!(
                info.complete_source_count,
                if version == 2 { 0x1234 } else { 0 }
            );
            assert_eq!(rest, tail);
        }
    }

    // Either suffix is framed when the first status sub-op can be consumed
    // as the high byte of a guessed wide count. Keep the compact layout.
    let compact = [
        9,
        0,
        bits,
        0,
        0,
        OP_SETREQFILEID,
        OP_REQUESTSOURCES2,
        4,
        0,
        0,
    ];
    let (info, rest) = decode_multipacket_filename_ext_info(&compact, file_size, 2).unwrap();
    assert_eq!(info.complete_source_count, 0);
    assert_eq!(rest, &compact[5..]);
    // A valid-looking SX2 opcode in the wide count cannot be a subrequest:
    // the complete compact tail lacks the three SX2 option bytes.
    let wide = [9, 0, bits, 1, 0x34, OP_REQUESTSOURCES2, OP_SETREQFILEID];
    let (info, rest) = decode_multipacket_filename_ext_info(&wide, file_size, 2).unwrap();
    assert_eq!(info.complete_source_count, 0x8334);
    assert_eq!(rest, &[OP_SETREQFILEID]);
}

#[test]
fn compact_status_does_not_invent_verified_data_when_bits_are_absent() {
    let status = crate::ed2k_tcp::codec::encode_request_filename_ext_info(
        ED2K_PART_SIZE * 2,
        FILENAME_EXTENSION_V2,
        std::iter::empty(),
    );
    assert_eq!(status, [3, 0, 0b100, 0, 0]);
    let short = crate::ed2k_tcp::codec::encode_request_filename_ext_info(
        ED2K_PART_SIZE + 1,
        FILENAME_EXTENSION_V2,
        [true].into_iter(),
    );
    assert_eq!(short, [2, 0, 1, 0, 0]);
}

#[test]
fn compact_request_status_bounds_output_and_consumption_by_file_geometry() {
    let mut consumed = 0usize;
    let status = crate::ed2k_tcp::codec::encode_request_filename_ext_info(
        ED2K_PART_SIZE * 28_258,
        FILENAME_EXTENSION_V2,
        std::iter::repeat_with(|| {
            consumed += 1;
            false
        }),
    );
    assert_eq!(consumed, 28_258);
    assert_eq!(status.len(), 4 + 28_259usize.div_ceil(8));
    assert!(status.len() < 4096);
    assert_eq!(status[status.len() - 3], 0b100);
}

#[test]
fn firewall_check_udp_request_roundtrip() {
    let request = FirewallCheckUdpRequest {
        internal_udp_port: 41000,
        external_udp_port: 51000,
        sender_udp_key: 0x11223344,
    };

    let encoded = request.encode();
    let decoded = FirewallCheckUdpRequest::decode(&encoded).expect("decode");

    assert_eq!(decoded, request);
}

#[test]
fn firewall_check_udp_request_tolerates_stock_trailing_bytes() {
    let mut payload = [0u8; 10];
    payload[0..2].copy_from_slice(&41000u16.to_le_bytes());
    payload[2..4].copy_from_slice(&51000u16.to_le_bytes());
    payload[4..8].copy_from_slice(&0x1122_3344u32.to_le_bytes());
    payload[8..10].copy_from_slice(&[0xAA, 0xBB]);

    let decoded = FirewallCheckUdpRequest::decode(&payload).expect("decode with trailing bytes");

    assert_eq!(
        decoded,
        FirewallCheckUdpRequest {
            internal_udp_port: 41000,
            external_udp_port: 51000,
            sender_udp_key: 0x1122_3344,
        }
    );
    assert!(FirewallCheckUdpRequest::decode(&payload[..7]).is_err());
}

#[test]
fn queue_ranking_matches_emule_twelve_byte_payload_shape() {
    let packet = super::encode_queue_ranking(7);

    assert_eq!(packet[0], OP_EMULEPROT);
    assert_eq!(packet[5], super::OP_QUEUERANKING);
    assert_eq!(&packet[6..8], &7u16.to_le_bytes());
    assert_eq!(packet.len(), 18);
    assert!(packet[8..].iter().all(|byte| *byte == 0));
}

#[test]
fn queue_rank_payloads_decode_stock_shapes() {
    let edonkey_rank = 1234u32.to_le_bytes();
    assert_eq!(
        decode_edonkey_queue_rank_payload(&edonkey_rank).unwrap(),
        1234
    );
    assert!(decode_edonkey_queue_rank_payload(&edonkey_rank[..3]).is_err());

    let emule_packet = super::encode_queue_ranking(7);
    assert_eq!(
        decode_emule_queue_ranking_payload(&emule_packet[6..]).unwrap(),
        7
    );
    assert!(decode_emule_queue_ranking_payload(&emule_packet[6..8]).is_err());
}

#[test]
fn public_ip_answer_uses_stock_four_byte_ipv4_payload() {
    let packet = encode_public_ip_answer(Ipv4Addr::new(203, 0, 113, 99));

    assert_eq!(packet[0], OP_EMULEPROT);
    assert_eq!(packet[5], OP_PUBLICIP_ANSWER);
    assert_eq!(&packet[6..], &[203, 0, 113, 99]);
    assert_eq!(
        decode_public_ip_answer_payload(&packet[6..]).unwrap(),
        Ipv4Addr::new(203, 0, 113, 99)
    );
    assert!(decode_public_ip_answer_payload(&packet[6..9]).is_err());
}

#[test]
fn file_status_validates_stock_part_count() {
    let file_hash = Ed2kHash([0x4F; 16]);
    let file_size = ED2K_PART_SIZE * 2 + 1;
    let mut payload = file_hash.0.to_vec();
    payload.extend_from_slice(&3u16.to_le_bytes());
    payload.push(0b0000_0111);

    let (returned_hash, part_count) = decode_file_status_payload(&payload).unwrap();

    assert_eq!(returned_hash, file_hash);
    assert_eq!(part_count, 3);
    validate_file_status_part_count(part_count, file_size).unwrap();
    validate_file_status_part_count(0, file_size).unwrap();
    assert!(validate_file_status_part_count(2, file_size).is_err());
    assert!(decode_file_status_payload(&payload[..18]).is_err());

    payload.extend_from_slice(&[0xAA, 0xBB]);
    assert_eq!(
        decode_file_status_payload(&payload).unwrap(),
        (file_hash, 3)
    );
}

#[test]
fn file_status_part_count_uses_ed2k_count_at_exact_partsize_multiple() {
    // eMule's OP_FILESTATUS carries `m_iED2KPartCount` = size / PARTSIZE + 1
    // (KnownFile.cpp:769). At an exact PARTSIZE multiple the ED2K part count is
    // one MORE than the data-part count, so a real eMule peer's status for a
    // 2*PARTSIZE file has 3 bits. Validate must ACCEPT that 3 and REJECT the
    // data-part count 2 that `div_ceil` would have produced.
    let exact_multiple = ED2K_PART_SIZE * 2;
    validate_file_status_part_count(3, exact_multiple).unwrap();
    validate_file_status_part_count(0, exact_multiple).unwrap();
    assert!(validate_file_status_part_count(2, exact_multiple).is_err());

    // A non-multiple size: data-part and ED2K-part counts coincide, so the old
    // div_ceil and the new helper still agree.
    let non_multiple = ED2K_PART_SIZE * 2 + 1;
    validate_file_status_part_count(3, non_multiple).unwrap();
    assert!(validate_file_status_part_count(2, non_multiple).is_err());

    // A sub-PARTSIZE file: 1 data part, 1 ED2K part (the table's first row).
    validate_file_status_part_count(1, ED2K_PART_SIZE - 1).unwrap();
}

#[test]
fn request_filename_ext_info_preserves_bitmap_count_and_multipacket_tail() {
    // Exact two-PARTSIZE files have three ED2K status bits, including the EOF
    // sentinel part. Keep a trailing byte to prove the decoder returns the next
    // multipacket sub-op without consuming it.
    let file_size = ED2K_PART_SIZE * 2;
    let payload = [0x03, 0x00, 0b0000_0101, 0x09, 0x00, OP_SETREQFILEID];

    let (decoded, remaining) =
        decode_request_filename_ext_info(&payload, file_size, 2).expect("decode ext info");

    assert_eq!(decoded.part_status, Some(vec![true, false, true]));
    assert_eq!(decoded.complete_source_count, 9);
    assert_eq!(remaining, &[OP_SETREQFILEID]);
}

#[test]
fn request_filename_ext_info_accepts_stock_no_status_sentinel() {
    let payload = [0x00, 0x00, 0x34, 0x12];

    let (decoded, remaining) =
        decode_request_filename_ext_info(&payload, ED2K_PART_SIZE * 4, 2).unwrap();

    assert_eq!(decoded.part_status, None);
    assert_eq!(decoded.complete_source_count, 0x1234);
    assert!(remaining.is_empty());
}

#[test]
fn request_filename_ext_info_rejects_wrong_count_and_truncation() {
    use crate::ed2k_tcp::codec::FilenamePartCountMismatch;

    let file_size = ED2K_PART_SIZE * 2;
    let mismatch = decode_request_filename_ext_info(&[2, 0, 0, 0, 0], file_size, 2).unwrap_err();
    assert!(mismatch.is::<FilenamePartCountMismatch>());
    let truncated = decode_request_filename_ext_info(&[2, 0, 0, 0], file_size, 2).unwrap_err();
    assert!(!truncated.is::<FilenamePartCountMismatch>());
    assert!(decode_request_filename_ext_info(&[3, 0, 0, 0], file_size, 2).is_err());
    assert!(decode_request_filename_ext_info(&[0, 0, 0], file_size, 2).is_err());
}

#[test]
fn exact_file_hash_payload_rejects_stock_exact_context_trailing_bytes() {
    let file_hash = Ed2kHash([0x51; 16]);
    let mut payload = file_hash.0.to_vec();
    payload.push(0xAA);

    assert_eq!(
        decode_exact_file_hash_payload(&file_hash.0, "OP_SETREQFILEID").unwrap(),
        file_hash
    );
    assert!(decode_exact_file_hash_payload(&payload, "OP_SETREQFILEID").is_err());
    assert_eq!(decode_file_hash_payload(&payload).unwrap(), file_hash);
}

#[test]
fn optional_file_hash_payload_matches_stock_debug_prefix_handling() {
    let file_hash = Ed2kHash([0x5B; 16]);
    let mut payload = file_hash.0.to_vec();
    payload.extend_from_slice(&[0xAA, 0xBB]);

    assert_eq!(decode_optional_file_hash_payload(&payload), Some(file_hash));
    assert_eq!(decode_optional_file_hash_payload(&payload[..15]), None);
}

#[test]
fn request_sources2_uses_stock_version_options_hash_order() {
    let file_hash = Ed2kHash([0x83; 16]);
    let packet = encode_request_sources2(&file_hash);

    assert_eq!(packet[0], OP_EMULEPROT);
    assert_eq!(packet[5], OP_REQUESTSOURCES2);
    assert_eq!(packet[6], ED2K_SOURCE_EXCHANGE2_VERSION);
    assert_eq!(&packet[7..9], &0u16.to_le_bytes());
    assert_eq!(&packet[9..25], &file_hash.0);

    assert_eq!(
        decode_request_sources_payload(OP_REQUESTSOURCES2, &packet[6..]).unwrap(),
        (file_hash, ED2K_SOURCE_EXCHANGE2_VERSION)
    );
    assert!(decode_request_sources_payload(OP_REQUESTSOURCES2, &packet[6..24]).is_err());
}

#[test]
fn port_test_answer_matches_stock_edonkey_ack_shape() {
    let packet = encode_port_test_answer();

    assert_eq!(packet[0], 0xE3);
    assert_eq!(packet[5], 0xFE);
    assert_eq!(&packet[6..], &[0x12]);
}

#[test]
fn port_test_udp_result_matches_stock_edonkey_shape() {
    let packet = encode_port_test_result(b'1');

    assert_eq!(packet[0], 0xE3);
    assert_eq!(packet[5], 0xFE);
    assert_eq!(&packet[6..], b"1");
}

#[test]
fn file_description_decodes_stock_rating_and_long_string() {
    let mut payload = vec![4];
    payload.extend_from_slice(&5u32.to_le_bytes());
    payload.extend_from_slice(b"clean");

    let decoded = decode_file_description_payload(&payload, Ed2kStringEncoding::Utf8).unwrap();

    assert_eq!(decoded.rating, 4);
    assert_eq!(decoded.comment, "clean");
    assert!(decode_file_description_payload(&payload[..4], Ed2kStringEncoding::Utf8).is_err());

    for (raw, expected) in [(0, 0), (1, 1), (5, 5), (6, 0), (255, 0)] {
        payload[0] = raw;
        let decoded = decode_file_description_payload(&payload, Ed2kStringEncoding::Utf8).unwrap();
        assert_eq!(
            (decoded.rating, decoded.comment.as_str()),
            (expected, "clean")
        );
    }
    let mut truncated = payload.clone();
    truncated[1..5].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(decode_file_description_payload(&truncated, Ed2kStringEncoding::Utf8).is_err());
    payload[0] = 4;
    payload.extend_from_slice(b"ignored");
    let decoded = decode_file_description_payload(&payload, Ed2kStringEncoding::Utf8).unwrap();
    assert_eq!(decoded.rating, 4);
    assert_eq!(decoded.comment, "clean");
}

#[test]
fn file_description_uses_negotiated_string_encoding() {
    let comment = "café";
    let legacy = encode_file_desc(4, comment, Ed2kStringEncoding::Legacy);
    let unicode = encode_file_desc(4, comment, Ed2kStringEncoding::Utf8);
    let legacy_bytes = Ed2kStringEncoding::Legacy.encode(comment);

    assert_eq!(&legacy[11..], legacy_bytes);
    assert_eq!(&unicode[11..], comment.as_bytes());
    assert_eq!(
        decode_file_description_payload(&legacy[6..], Ed2kStringEncoding::Legacy)
            .unwrap()
            .comment,
        Ed2kStringEncoding::Legacy.decode(&legacy_bytes)
    );
    assert_eq!(
        decode_file_description_payload(&unicode[6..], Ed2kStringEncoding::Utf8)
            .unwrap()
            .comment,
        comment
    );
    #[cfg(not(windows))]
    assert_eq!(legacy_bytes, b"caf\xE9");
}

#[test]
fn client_id_change_decodes_stock_two_u32_payload() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&0x1122_3344u32.to_le_bytes());
    payload.extend_from_slice(&0x5566_7788u32.to_le_bytes());
    payload.extend_from_slice(&[0xAA, 0xBB]);

    let decoded = decode_client_id_change_payload(&payload).unwrap();

    assert_eq!(decoded.new_user_id, 0x1122_3344);
    assert_eq!(decoded.new_server_ip, 0x5566_7788);
    assert_eq!(decoded.trailing_len, 2);
    assert!(decode_client_id_change_payload(&payload[..7]).is_err());
}

#[test]
fn kad_callback_decodes_stock_buddy_forward_shape() {
    let buddy_check = [0x44; 16];
    let file_hash = Ed2kHash([0x45; 16]);
    let mut payload = Vec::new();
    payload.extend_from_slice(&buddy_check);
    payload.extend_from_slice(&file_hash.0);
    payload.extend_from_slice(&u32::from_be_bytes([203, 0, 113, 77]).to_le_bytes());
    payload.extend_from_slice(&4662u16.to_le_bytes());
    payload.push(0xAA);

    let callback = decode_kad_callback_payload(&payload).unwrap();

    assert_eq!(callback.buddy_check, buddy_check);
    assert_eq!(callback.file_hash, file_hash);
    assert_eq!(callback.peer_ip, Ipv4Addr::new(203, 0, 113, 77));
    assert_eq!(callback.peer_tcp_port, 4662);
    assert_eq!(callback.trailing_len, 1);
    assert!(callback.credentials.is_none());
    payload.truncate(38);
    payload.push(7);
    payload.extend_from_slice(b"0123456789ABCDEF");
    assert!(
        decode_kad_callback_payload(&payload[..54])
            .unwrap()
            .credentials
            .is_none()
    );
    payload.extend_from_slice(&[0xd7, 1, 0x70]);
    let fields = decode_kad_callback_payload(&payload)
        .unwrap()
        .credentials
        .unwrap();
    assert_eq!(fields.options, 7);
    assert_eq!(&fields.hash, b"0123456789ABCDEF");
    payload[39..55].fill(0);
    assert!(
        decode_kad_callback_payload(&payload)
            .unwrap()
            .credentials
            .is_some(),
        "an unusable mandatory identity cannot authorize plaintext"
    );
    payload[38] = 3;
    assert!(
        decode_kad_callback_payload(&payload)
            .unwrap()
            .credentials
            .is_none()
    );
    assert!(decode_kad_callback_payload(&payload[..37]).is_err());
}

#[test]
fn reask_callback_tcp_decodes_buddy_forwarded_udp_reask_shape() {
    let file_hash = Ed2kHash([0x46; 16]);
    let mut payload = Vec::new();
    // dest IP in natural network byte order (198.51.100.8 -> [198,51,100,8]).
    payload.extend_from_slice(&[198, 51, 100, 8]);
    payload.extend_from_slice(&4672u16.to_le_bytes());
    payload.extend_from_slice(&file_hash.0);
    // Our advertised UDP version is 4, so the forwarded OP_REASKFILEPING tail
    // is partstatus(count=3,bits=101) followed by complete-source count 9.
    payload.extend_from_slice(&3u16.to_le_bytes());
    payload.push(0b0000_0101);
    payload.extend_from_slice(&9u16.to_le_bytes());

    let reask = decode_reask_callback_tcp_payload(&payload).unwrap();

    assert_eq!(reask.dest_ip, Ipv4Addr::new(198, 51, 100, 8));
    assert_eq!(reask.dest_port, 4672);
    assert_eq!(reask.file_hash, file_hash);
    assert_eq!(reask.extended_info_len, 5);
    assert_eq!(reask.forwarded_reask, payload[6..]);
    let reconstructed =
        crate::ed2k_client_udp::decode_reask_file_ping(&reask.forwarded_reask, 4).unwrap();
    assert_eq!(reconstructed.file_hash, file_hash);
    assert_eq!(reconstructed.part_status, Some(vec![true, false, true]));
    assert_eq!(reconstructed.complete_source_count, Some(9));
    assert!(decode_reask_callback_tcp_payload(&payload[..21]).is_err());
}

#[test]
fn chat_captcha_packets_decode_minimal_stock_shapes() {
    let request = decode_chat_captcha_request_payload(&[0, 0x42, 0x4D]).unwrap();
    assert_eq!(request.tag_count, 0);
    assert_eq!(request.data_len, 2);

    assert_eq!(decode_chat_captcha_result_payload(&[2]).unwrap(), 2);
    assert!(decode_chat_captcha_request_payload(&[]).is_err());
    assert!(decode_chat_captcha_result_payload(&[]).is_err());
}

#[test]
fn client_message_decodes_stock_length_prefix_and_truncation_limit() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&451u16.to_le_bytes());
    payload.resize(453, b'x');

    let message = decode_client_message_payload(&payload).unwrap();

    assert_eq!(message.message_len, 451);
    assert_eq!(message.accepted_len, 450);
    assert!(decode_client_message_payload(&payload[..452]).is_err());
}

#[test]
fn shared_browse_packets_use_stock_empty_and_denied_shapes() {
    let empty_answer = encode_empty_shared_files_answer();
    assert_eq!(empty_answer[0], OP_EDONKEYPROT);
    assert_eq!(empty_answer[5], OP_ASKSHAREDFILESANSWER);
    let shared_files = decode_shared_files_answer_payload(&empty_answer[6..]).unwrap();
    assert_eq!(shared_files.file_count, 0);
    assert_eq!(shared_files.entry_bytes, 0);

    let denied = encode_shared_browse_denied_answer();
    assert_eq!(denied[0], OP_EDONKEYPROT);
    assert_eq!(denied[5], OP_ASKSHAREDDENIEDANS);
    assert_eq!(denied.len(), 6);

    let mut dir_request = Vec::new();
    dir_request.extend_from_slice(&5u16.to_le_bytes());
    dir_request.extend_from_slice(b"Music");
    assert_eq!(
        decode_shared_files_dir_request_payload(&dir_request, Ed2kStringEncoding::Utf8).unwrap(),
        "Music"
    );
    let mut dir_request_with_trailing = dir_request.clone();
    dir_request_with_trailing.extend_from_slice(&[0xAA, 0xBB]);
    assert_eq!(
        decode_shared_files_dir_request_payload(
            &dir_request_with_trailing,
            Ed2kStringEncoding::Utf8,
        )
        .unwrap(),
        "Music"
    );

    let mut dirs_answer = Vec::new();
    dirs_answer.extend_from_slice(&1u32.to_le_bytes());
    dirs_answer.extend_from_slice(&dir_request);
    dirs_answer.extend_from_slice(&[0xAA, 0xBB]);
    let decoded_dirs =
        decode_shared_dirs_answer_payload(&dirs_answer, Ed2kStringEncoding::Utf8).unwrap();
    assert_eq!(decoded_dirs.dir_count, 1);
    assert_eq!(decoded_dirs.dirs, vec!["Music"]);

    let mut dir_files_answer = dir_request;
    dir_files_answer.extend_from_slice(&0u32.to_le_bytes());
    let decoded_dir_files =
        decode_shared_files_dir_answer_payload(&dir_files_answer, Ed2kStringEncoding::Utf8)
            .unwrap();
    assert_eq!(decoded_dir_files.dir, "Music");
    assert_eq!(decoded_dir_files.file_count, 0);
    assert_eq!(decoded_dir_files.entry_bytes, 0);
}

#[test]
fn preview_packets_decode_stock_hash_and_frame_shape() {
    let file_hash = Ed2kHash([0x5E; 16]);
    let mut request_payload = file_hash.0.to_vec();
    request_payload.push(0xAA);
    let request = decode_preview_request_payload(&request_payload).unwrap();
    assert_eq!(request.file_hash, file_hash);
    assert_eq!(request.trailing_len, 1);

    let mut answer_payload = file_hash.0.to_vec();
    answer_payload.push(2);
    answer_payload.extend_from_slice(&3u32.to_le_bytes());
    answer_payload.extend_from_slice(b"one");
    answer_payload.extend_from_slice(&4u32.to_le_bytes());
    answer_payload.extend_from_slice(b"two!");
    let answer = decode_preview_answer_payload(&answer_payload).unwrap();

    assert_eq!(answer.file_hash, file_hash);
    assert_eq!(answer.frame_count, 2);
    assert_eq!(answer.frame_payload_bytes, 7);
    assert_eq!(answer.trailing_len, 0);
    assert!(decode_preview_request_payload(&request_payload[..15]).is_err());
    assert!(decode_preview_answer_payload(&answer_payload[..20]).is_err());
}

#[test]
fn aich_recovery_packets_decode_stock_shapes() {
    let file_hash = Ed2kHash([0x67; 16]);
    let master_hash = [0x68; 20];
    let mut request_payload = Vec::new();
    request_payload.extend_from_slice(&file_hash.0);
    request_payload.extend_from_slice(&3u16.to_le_bytes());
    request_payload.extend_from_slice(&master_hash);

    let request = decode_aich_recovery_request_payload(&request_payload).unwrap();
    assert_eq!(request.file_hash, file_hash);
    assert_eq!(request.part, 3);
    assert_eq!(request.master_hash, master_hash);

    // The request encoder mirrors the stock OP_AICHREQUEST wire shape exactly.
    let encoded_request = encode_aich_recovery_request(&file_hash, 3, master_hash);
    assert_eq!(encoded_request[0], OP_EMULEPROT);
    assert_eq!(encoded_request[5], OP_AICHREQUEST);
    assert_eq!(&encoded_request[6..], &request_payload[..]);
    let reencoded = decode_aich_recovery_request_payload(&encoded_request[6..]).unwrap();
    assert_eq!(reencoded.file_hash, file_hash);
    assert_eq!(reencoded.part, 3);
    assert_eq!(reencoded.master_hash, master_hash);

    let failure = encode_aich_recovery_failure_answer(&file_hash);
    assert_eq!(failure[0], OP_EMULEPROT);
    assert_eq!(failure[5], OP_AICHANSWER);
    let decoded_failure = decode_aich_recovery_answer_payload(&failure[6..]).unwrap();
    assert_eq!(decoded_failure.file_hash, file_hash);
    assert_eq!(decoded_failure.part, None);
    assert_eq!(decoded_failure.master_hash, None);
    assert_eq!(decoded_failure.recovery_payload_len, 0);

    let mut answer_payload = request_payload;
    answer_payload.extend_from_slice(b"recovery");
    let answer = decode_aich_recovery_answer_payload(&answer_payload).unwrap();
    assert_eq!(answer.file_hash, file_hash);
    assert_eq!(answer.part, Some(3));
    assert_eq!(answer.master_hash, Some(master_hash));
    assert_eq!(answer.recovery_payload_len, 8);
}

#[test]
fn file_identifier_roundtrip_matches_stock_md4_plus_size_shape() {
    let identifier = super::Ed2kFileIdentifier {
        file_hash: Ed2kHash([0xAB; 16]),
        file_size: Some(9_728_000),
        aich_root: None,
    };
    let mut payload = Vec::new();
    identifier.encode_into(&mut payload);

    assert_eq!(payload[0], 0x03);
    assert_eq!(&payload[1..17], &[0xAB; 16]);
    assert_eq!(&payload[17..25], &9_728_000u64.to_le_bytes());

    let (decoded, remaining) = super::Ed2kFileIdentifier::decode(&payload).unwrap();
    assert_eq!(decoded, identifier);
    assert!(remaining.is_empty());
}

#[test]
fn file_identifier_from_manifest_includes_persisted_aich_root() {
    let file_hash = Ed2kHash([0x52; 16]);
    let (_job_store, job) = crate::ed2k_transfer::test_support::admit_unallocated_job(
        file_hash,
        "captured.iso".to_string(),
        ED2K_PART_SIZE + 1,
    );
    let mut manifest = Ed2kResumeManifest::new(&job);
    manifest.aich_root = Some(hex::encode([0x7E; 20]));

    let identifier = super::Ed2kFileIdentifier::from_manifest(&manifest).unwrap();
    assert_eq!(identifier.file_hash, file_hash);
    assert_eq!(identifier.file_size, Some(ED2K_PART_SIZE + 1));
    assert_eq!(identifier.aich_root, Some([0x7E; 20]));
}

#[test]
fn file_identifier_relaxed_match_tolerates_missing_optional_fields() {
    let strict = super::Ed2kFileIdentifier {
        file_hash: Ed2kHash([0x42; 16]),
        file_size: Some(1_234),
        aich_root: Some([0x7C; 20]),
    };
    let loose = super::Ed2kFileIdentifier {
        file_hash: strict.file_hash,
        file_size: None,
        aich_root: None,
    };

    assert!(strict.matches_relaxed(&loose));
    assert!(loose.matches_relaxed(&strict));
}

#[test]
fn file_identifier_rejects_mandatory_option_bits() {
    use crate::ed2k_tcp::Ed2kFileIdentifierError;

    // Descriptor bit 3 (unknown MANDATORY option) invalidates the identifier
    // (oracle ReadIdentifier aborts on byMOpt > 0). Note 0x08 alone also lacks
    // the MD4 bit; 0x09 isolates the mandatory-option rejection.
    let mut payload = vec![0x09];
    payload.extend_from_slice(&[0x11; 16]);
    assert!(matches!(
        super::Ed2kFileIdentifier::decode(&payload),
        Err(Ed2kFileIdentifierError::UnsupportedDescriptor(0x09))
    ));
    assert!(matches!(
        super::Ed2kFileIdentifier::decode(&[0]),
        Err(Ed2kFileIdentifierError::MissingMd4)
    ));
    assert!(matches!(
        super::Ed2kFileIdentifier::decode(&[1]),
        Err(Ed2kFileIdentifierError::Truncated(_))
    ));
}

#[test]
fn file_identifier_ignores_unknown_plain_option_bits() {
    // Descriptor bits 5-7 are forward-compatible plain options: the oracle
    // warns and keeps parsing (ReadIdentifier byOpts), so 0x21 = MD4 + bit 5
    // must decode like a plain MD4-only identifier.
    let mut payload = vec![0x21];
    payload.extend_from_slice(&[0x11; 16]);
    let (identifier, rest) =
        super::Ed2kFileIdentifier::decode(&payload).expect("plain option bits are ignorable");
    assert_eq!(identifier.file_hash, Ed2kHash([0x11; 16]));
    assert!(identifier.file_size.is_none());
    assert!(identifier.aich_root.is_none());
    assert!(rest.is_empty());
}

#[test]
fn hashset_request2_roundtrip_preserves_file_identifier_and_request_bits() {
    let file_identifier = super::Ed2kFileIdentifier {
        file_hash: Ed2kHash([0x31; 16]),
        file_size: Some(ED2K_PART_SIZE + 1),
        aich_root: Some([0x7C; 20]),
    };
    let packet = super::encode_hashset_request2(
        &file_identifier,
        super::Ed2kHashsetRequestOptions {
            request_md4: true,
            request_aich: true,
        },
    )
    .unwrap();

    assert_eq!(packet[0], OP_EMULEPROT);
    assert_eq!(packet[5], super::OP_HASHSETREQUEST2);

    let (decoded_identifier, decoded_options) =
        super::decode_hashset_request2(&packet[6..]).unwrap();
    assert_eq!(decoded_identifier, file_identifier);
    assert!(decoded_options.request_md4);
    assert!(decoded_options.request_aich);

    let mut payload_with_trailing = packet[6..].to_vec();
    payload_with_trailing.extend_from_slice(&[0xAA, 0xBB]);
    let (decoded_identifier, decoded_options) =
        super::decode_hashset_request2(&payload_with_trailing).unwrap();
    assert_eq!(decoded_identifier, file_identifier);
    assert!(decoded_options.request_md4);
    assert!(decoded_options.request_aich);
}

#[test]
fn multipacket_ext2_source_request_matches_peer_source_exchange_version() {
    let file_identifier = super::Ed2kFileIdentifier {
        file_hash: Ed2kHash([0x37; 16]),
        file_size: Some(ED2K_PART_SIZE + 1),
        aich_root: None,
    };
    let sx2 = super::encode_multipacket_ext2_request(
        &file_identifier,
        ED2K_PART_SIZE + 1,
        FILENAME_EXTENSION_V2,
        [false, false].into_iter(),
        PeerSourceExchangeRequest::V2,
    );
    assert_eq!(sx2[0], OP_EMULEPROT);
    assert_eq!(sx2[5], super::OP_MULTIPACKET_EXT2);
    assert!(sx2[6..].contains(&OP_REQUESTSOURCES2));

    let sx1 = super::encode_multipacket_ext2_request(
        &file_identifier,
        ED2K_PART_SIZE + 1,
        FILENAME_EXTENSION_V2,
        [false, false].into_iter(),
        PeerSourceExchangeRequest::V1,
    );
    assert!(sx1[6..].contains(&OP_REQUESTSOURCES));
    assert!(!sx1[6..].contains(&OP_REQUESTSOURCES2));

    let no_sx = super::encode_multipacket_ext2_request(
        &file_identifier,
        ED2K_PART_SIZE + 1,
        FILENAME_EXTENSION_V2,
        [false, false].into_iter(),
        PeerSourceExchangeRequest::None,
    );
    assert!(!no_sx[6..].contains(&OP_REQUESTSOURCES));
    assert!(!no_sx[6..].contains(&OP_REQUESTSOURCES2));
}

#[test]
fn hashset_answer2_roundtrip_preserves_modern_md4_and_aich_sections() {
    let file_identifier = super::Ed2kFileIdentifier {
        file_hash: Ed2kHash([0x44; 16]),
        file_size: Some(ED2K_PART_SIZE + 1),
        aich_root: Some([0x7D; 20]),
    };
    let md4_hashset = vec![[0x11; 16], [0x22; 16]];
    let aich_hashset = super::Ed2kAichHashset {
        master_hash: [0x7D; 20],
        part_hashes: vec![[0x55; 20], [0x66; 20]],
    };
    let packet =
        super::encode_hashset_answer2(&file_identifier, Some(&md4_hashset), Some(&aich_hashset))
            .unwrap();

    assert_eq!(packet[0], OP_EMULEPROT);
    assert_eq!(packet[5], super::OP_HASHSETANSWER2);

    let decoded = super::decode_hashset_answer2(&packet[6..], true).unwrap();
    assert_eq!(decoded.file_identifier, file_identifier);
    assert_eq!(decoded.md4_hashset.unwrap(), md4_hashset);
    assert_eq!(decoded.aich_hashset.unwrap(), aich_hashset);

    let mut payload_with_trailing = packet[6..].to_vec();
    payload_with_trailing.extend_from_slice(&[0xAA, 0xBB]);
    let decoded = super::decode_hashset_answer2(&payload_with_trailing, true).unwrap();
    assert_eq!(decoded.file_identifier, file_identifier);
}

#[test]
fn hashset_answer2_omits_unavailable_or_incomplete_md4_sections() {
    let hash = [[0x11; 16]; 2];
    let aich = super::Ed2kAichHashset {
        master_hash: [0x7D; 20],
        part_hashes: vec![[0x55; 20], [0x66; 20]],
    };
    for (file_size, md4) in [
        (Some(ED2K_PART_SIZE + 1), None),
        (Some(ED2K_PART_SIZE + 1), Some(&hash[..0])),
        (Some(ED2K_PART_SIZE + 1), Some(&hash[..1])),
        (Some(ED2K_PART_SIZE - 1), Some(&hash[..0])),
        (None, Some(&hash[..])),
    ] {
        let identifier = super::Ed2kFileIdentifier {
            file_hash: Ed2kHash([0x44; 16]),
            file_size,
            aich_root: Some(aich.master_hash),
        };
        let packet = super::encode_hashset_answer2(&identifier, md4, Some(&aich)).unwrap();
        let answer = super::decode_hashset_answer2(&packet[6..], true).unwrap();
        assert!(answer.md4_hashset.is_none());
        assert_eq!(answer.aich_hashset.as_ref(), Some(&aich));
    }
}

#[test]
fn hashset_answer2_rejects_mismatched_aich_section_root() {
    let file_identifier = super::Ed2kFileIdentifier {
        file_hash: Ed2kHash([0x44; 16]),
        file_size: Some(ED2K_PART_SIZE + 1),
        aich_root: Some([0x7D; 20]),
    };
    let packet = super::encode_hashset_answer2(
        &file_identifier,
        None,
        Some(&super::Ed2kAichHashset {
            master_hash: [0x6D; 20],
            part_hashes: vec![[0x55; 20], [0x66; 20]],
        }),
    )
    .unwrap();

    assert!(super::decode_hashset_answer2(&packet[6..], true).is_err());
}

#[test]
fn legacy_hashset_answer_tolerates_stock_trailing_bytes() {
    let file_hash = Ed2kHash([0x52; 16]);
    let mut payload = file_hash.0.to_vec();
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.extend_from_slice(&[0x11; 16]);
    payload.extend_from_slice(&[0xAA, 0xBB]);

    let (returned_hash, hashset) = decode_hashset_answer(&payload).unwrap();
    assert_eq!(returned_hash, file_hash);
    assert_eq!(hashset, vec![[0x11; 16]]);
}

#[test]
fn aich_file_hash_answer_carries_file_hash_then_sha1_root() {
    let file_hash = Ed2kHash([0x42; 16]);
    let aich_root = [0x7A; 20];
    let packet = encode_aich_file_hash_answer(&file_hash, aich_root);

    assert_eq!(packet[0], OP_EMULEPROT);
    assert_eq!(packet[5], OP_AICHFILEHASHANS);
    let (decoded_hash, decoded_root) = decode_aich_file_hash_answer(&packet[6..]).unwrap();

    assert_eq!(decoded_hash, file_hash);
    assert_eq!(decoded_root, aich_root);
}

#[test]
fn legacy_multipacket_answer_uses_hash_prefixed_subpackets() {
    let file_hash = Ed2kHash([0x45; 16]);
    let aich_root = [0x6D; 20];

    let packet = encode_multipacket_answer(
        &file_hash,
        "legacy.avi",
        Ed2kStringEncoding::Utf8,
        true,
        Some(&[0, 0]),
        Some(aich_root),
    )
    .unwrap();

    assert_eq!(packet[0], OP_EMULEPROT);
    assert_eq!(packet[5], OP_MULTIPACKETANSWER);
    assert_eq!(&packet[6..22], &file_hash.0);
    let mut remaining = &packet[22..];
    assert_eq!(remaining[0], OP_REQFILENAMEANSWER);
    let name_len = usize::from(u16::from_le_bytes([remaining[1], remaining[2]]));
    assert_eq!(&remaining[3..3 + name_len], b"legacy.avi");
    remaining = &remaining[3 + name_len..];
    assert_eq!(remaining[0], OP_FILESTATUS);
    assert_eq!(&remaining[1..3], &0u16.to_le_bytes());
    remaining = &remaining[3..];
    assert_eq!(remaining[0], OP_AICHFILEHASHANS);
    assert_eq!(&remaining[1..21], &aich_root);
    assert_eq!(remaining.len(), 21);
}

#[test]
fn legacy_multipacket_request_uses_ext_envelope_for_sized_peer() {
    let file_hash = Ed2kHash([0x47; 16]);
    let packet = encode_multipacket_request(
        &file_hash,
        ED2K_PART_SIZE + 1,
        FILENAME_EXTENSION_V2,
        [false, false].into_iter(),
        true,
        PeerSourceExchangeRequest::V2,
        true,
    );

    assert_eq!(packet[0], OP_EMULEPROT);
    assert_eq!(packet[5], OP_MULTIPACKET_EXT);
    assert_eq!(&packet[6..22], &file_hash.0);
    assert_eq!(
        u64::from_le_bytes(packet[22..30].try_into().unwrap()),
        ED2K_PART_SIZE + 1
    );
    assert!(packet[30..].contains(&OP_REQUESTFILENAME));
    assert!(packet[30..].contains(&OP_SETREQFILEID));
    assert!(packet[30..].contains(&OP_REQUESTSOURCES2));
    assert!(packet[30..].contains(&OP_AICHFILEHASHREQ));
}

#[test]
fn legacy_source_answer_v1_uses_peer_advertised_sx1_version() {
    let file_hash = Ed2kHash([0x58; 16]);
    let source = SourceExchangePeer {
        ip: [192, 0, 2, 44],
        low_client_id: None,
        tcp_port: 4662,
        server_ip: u32::from_le_bytes([203, 0, 113, 7]),
        server_port: 4242,
        user_hash: None,
        connect_options: None,
    };

    let packet = encode_answer_sources(&file_hash, &[source]);

    assert_eq!(packet[0], OP_EMULEPROT);
    assert_eq!(packet[5], OP_ANSWERSOURCES);
    let (decoded_hash, decoded_sources) = decode_answer_sources_payload(&packet[6..], 4).unwrap();

    assert_eq!(decoded_hash, file_hash);
    assert_eq!(decoded_sources, vec![source]);
}

#[test]
fn legacy_source_answer_rejects_v4_shape_from_v3_peer() {
    let file_hash = Ed2kHash([0x59; 16]);
    let source = SourceExchangePeer {
        ip: [198, 51, 100, 9],
        low_client_id: None,
        tcp_port: 4662,
        server_ip: u32::from_le_bytes([203, 0, 113, 8]),
        server_port: 4242,
        user_hash: Some([0x7B; 16]),
        connect_options: Some(0x03),
    };
    let mut payload = Vec::with_capacity(16 + 2 + 29);
    payload.extend_from_slice(&file_hash.0);
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.extend_from_slice(&u32::from_be_bytes(source.ip).to_le_bytes());
    payload.extend_from_slice(&source.tcp_port.to_le_bytes());
    payload.extend_from_slice(&source.server_ip.to_le_bytes());
    payload.extend_from_slice(&source.server_port.to_le_bytes());
    payload.extend_from_slice(&source.user_hash.unwrap());
    payload.push(source.connect_options.unwrap());

    assert!(decode_answer_sources_payload(&payload, 3).is_err());
    let (decoded_hash, decoded_sources) = decode_answer_sources_payload(&payload, 4).unwrap();

    assert_eq!(decoded_hash, file_hash);
    assert_eq!(decoded_sources, vec![source]);
}

#[test]
fn source_exchange2_v1_through_v4_preserve_their_wire_capabilities() {
    let file_hash = Ed2kHash([0x5A; 16]);

    for version in 1u8..=ED2K_SOURCE_EXCHANGE2_VERSION {
        for connect_options in 0u8..=0x07 {
            let source = SourceExchangePeer {
                ip: [198, 51, 100, 20 + connect_options],
                low_client_id: None,
                tcp_port: 4662,
                server_ip: u32::from_le_bytes([203, 0, 113, 8]),
                server_port: 4242,
                user_hash: (version >= 2).then_some([0x70 + connect_options; 16]),
                connect_options: (version >= 4).then_some(connect_options),
            };
            let packet = encode_answer_sources2(&file_hash, version, &[source]).unwrap();
            assert_eq!(packet[0], OP_EMULEPROT);
            let (decoded_hash, decoded_sources) =
                decode_answer_sources2_payload(&packet[6..]).unwrap();

            assert_eq!(decoded_hash, file_hash);
            assert_eq!(decoded_sources.len(), 1);
            assert_eq!(decoded_sources[0].ip, source.ip);
            assert_eq!(decoded_sources[0].user_hash, source.user_hash);
            assert_eq!(
                decoded_sources[0].connect_options, source.connect_options,
                "SX2 version {version} options 0x{connect_options:02x}"
            );
        }
    }

    for unsupported in [0, ED2K_SOURCE_EXCHANGE2_VERSION + 1] {
        let mut payload = vec![unsupported];
        payload.extend_from_slice(&file_hash.0);
        payload.extend_from_slice(&0u16.to_le_bytes());
        assert!(decode_answer_sources2_payload(&payload).is_err());
    }
}

#[test]
fn sx2_v4_keeps_marker_only_source_addresses_without_a_peer_identity() {
    use crate::ed2k_server::Ed2kFoundSource;

    let file_hash = Ed2kHash([0x5C; 16]);
    let mut marker_hash = [0; 16];
    marker_hash[5] = 14;
    marker_hash[14] = 111;
    let anonymous = SourceExchangePeer {
        ip: [198, 51, 100, 20],
        low_client_id: None,
        tcp_port: 4662,
        server_ip: u32::from_le_bytes([203, 0, 113, 8]),
        server_port: 4242,
        user_hash: Some(marker_hash),
        connect_options: Some(0x07),
    };
    let mut real_hash = marker_hash;
    real_hash[0] = 0x42;
    let identified = SourceExchangePeer {
        ip: [198, 51, 100, 21],
        user_hash: Some(real_hash),
        ..anonymous
    };

    let packet = encode_answer_sources2(&file_hash, 4, &[anonymous, identified]).unwrap();
    let (decoded_hash, sources) = decode_answer_sources2_payload(&packet[6..]).unwrap();
    assert_eq!(decoded_hash, file_hash);
    assert_eq!(
        sources,
        [
            SourceExchangePeer {
                user_hash: None,
                ..anonymous
            },
            identified
        ]
    );
    assert!(!Ed2kFoundSource::can_dial_directly(
        false,
        sources[0].connect_options,
        sources[0].user_hash,
    ));
    assert!(Ed2kFoundSource::can_dial_directly(
        false,
        sources[1].connect_options,
        sources[1].user_hash,
    ));
}

#[test]
fn sx2_v4_advertises_hybrid_high_id_and_omits_server_low_id() {
    let file_hash = Ed2kHash([0x5B; 16]);
    let high = SourceExchangePeer {
        ip: [198, 51, 100, 0],
        low_client_id: None,
        tcp_port: 4662,
        server_ip: u32::from_le_bytes([203, 0, 113, 8]),
        server_port: 4242,
        user_hash: Some([0x7B; 16]),
        connect_options: Some(0x0F),
    };
    let low = SourceExchangePeer {
        ip: [0x34, 0x12, 0, 0],
        low_client_id: Some(0x1234),
        ..high
    };
    let packet = encode_answer_sources2(&file_hash, 4, &[low, high]).unwrap();
    assert_eq!(&packet[25..29], &[0, 100, 51, 198]);
    let (_, sources) = decode_answer_sources2_payload(&packet[6..]).unwrap();
    assert_eq!(
        sources,
        [SourceExchangePeer {
            connect_options: Some(0x07),
            ..high
        }]
    );
}

/// Build `count` SX2 v4 sources (each carries a user hash so it survives the
/// version>=2 filter) with slowly varying, highly compressible bytes.
fn sx2_test_sources(count: u16) -> Vec<SourceExchangePeer> {
    (0..count)
        .map(|index| SourceExchangePeer {
            ip: [45, 82, 80, (index % 250 + 1) as u8],
            low_client_id: None,
            tcp_port: 4662,
            server_ip: u32::from_le_bytes([203, 0, 113, 7]),
            server_port: 4242,
            user_hash: Some([0x5A; 16]),
            connect_options: Some(0),
        })
        .collect()
}

#[test]
fn source_answer_sx2_packs_when_payload_exceeds_354_bytes() {
    // RUST-PAR-019 R19-4: eMule packs OP_ANSWERSOURCES2 once the payload exceeds
    // 354 bytes (KnownFile.cpp:1330 / PartFile.cpp:4723), flipping OP_EMULEPROT
    // (0xC5) -> OP_PACKEDPROT (0xD4) when the packed form is smaller.
    let file_hash = Ed2kHash([0x61; 16]);
    // 13 v4 sources -> payload = 1 + 16 + 2 + 13*29 = 396 bytes (> 354), and the
    // near-identical entries compress well below raw.
    let sources = sx2_test_sources(13);
    let packet =
        encode_answer_sources2(&file_hash, ED2K_SOURCE_EXCHANGE2_VERSION, &sources).unwrap();

    assert_eq!(packet[0], OP_PACKEDPROT, "SX2 answer > 354 bytes must pack");
    assert_eq!(packet[5], OP_ANSWERSOURCES2);
    // The packed payload inflates back to the raw SX2 body (version, hash, count).
    let (protocol, inflated) = decode_peer_payload(packet[0], packet[6..].to_vec()).unwrap();
    assert_eq!(protocol, OP_EMULEPROT);
    assert_eq!(inflated[0], ED2K_SOURCE_EXCHANGE2_VERSION);
    assert_eq!(&inflated[1..17], &file_hash.0);
    assert_eq!(u16::from_le_bytes([inflated[17], inflated[18]]), 13);
}

#[test]
fn source_answer_sx2_stays_uncompressed_at_or_below_354_bytes() {
    // A small SX2 answer (payload <= 354) is sent raw as OP_EMULEPROT (0xC5).
    let file_hash = Ed2kHash([0x62; 16]);
    // 5 v4 sources -> payload = 1 + 16 + 2 + 5*29 = 164 bytes (<= 354).
    let sources = sx2_test_sources(5);
    let packet =
        encode_answer_sources2(&file_hash, ED2K_SOURCE_EXCHANGE2_VERSION, &sources).unwrap();

    assert_eq!(packet[0], OP_EMULEPROT, "small SX2 answer must stay 0xC5");
    assert_eq!(packet[5], OP_ANSWERSOURCES2);
    assert_eq!(packet[6], ED2K_SOURCE_EXCHANGE2_VERSION);
    assert_eq!(&packet[7..23], &file_hash.0);
}

#[test]
fn request_filename_answer_uses_stock_u16_string_length_prefix() {
    let file_hash = Ed2kHash([0x55; 16]);
    let packet = super::encode_request_filename_answer(
        &file_hash,
        "captured.epub",
        Ed2kStringEncoding::Utf8,
    )
    .unwrap();

    assert_eq!(packet[0], OP_EDONKEYPROT);
    assert_eq!(packet[5], OP_REQFILENAMEANSWER);
    assert_eq!(&packet[6..22], &[0x55; 16]);
    assert_eq!(
        u16::from_le_bytes([packet[22], packet[23]]) as usize,
        "captured.epub".len()
    );
    assert_eq!(&packet[24..], b"captured.epub");

    let mut payload_with_trailing = packet[6..].to_vec();
    payload_with_trailing.extend_from_slice(&[0xAA, 0xBB]);
    assert_eq!(
        decode_request_filename_answer(&payload_with_trailing, Ed2kStringEncoding::Utf8).unwrap(),
        (file_hash, "captured.epub".to_string())
    );
}

#[test]
fn request_filename_answer_uses_negotiated_string_encoding() {
    let file_hash = Ed2kHash([0x56; 16]);
    let file_name = "café.bin";
    let legacy =
        encode_request_filename_answer(&file_hash, file_name, Ed2kStringEncoding::Legacy).unwrap();
    let unicode =
        encode_request_filename_answer(&file_hash, file_name, Ed2kStringEncoding::Utf8).unwrap();
    let legacy_bytes = Ed2kStringEncoding::Legacy.encode(file_name);

    assert_eq!(&legacy[24..], legacy_bytes);
    assert_eq!(&unicode[24..], file_name.as_bytes());
    assert_eq!(
        decode_request_filename_answer(&legacy[6..], Ed2kStringEncoding::Legacy).unwrap(),
        (file_hash, Ed2kStringEncoding::Legacy.decode(&legacy_bytes))
    );
    assert_eq!(
        decode_request_filename_answer(&unicode[6..], Ed2kStringEncoding::Utf8).unwrap(),
        (file_hash, file_name.to_string())
    );
    #[cfg(not(windows))]
    assert_eq!(legacy_bytes, b"caf\xE9.bin");
}

#[test]
fn request_filename_unicode_decode_falls_back_to_legacy_codepage() {
    let file_hash = Ed2kHash([0x57; 16]);
    let legacy_name = b"caf\xE9.bin";
    let mut payload = file_hash.0.to_vec();
    payload.extend_from_slice(&u16::try_from(legacy_name.len()).unwrap().to_le_bytes());
    payload.extend_from_slice(legacy_name);

    let (_, decoded) = decode_request_filename_answer(&payload, Ed2kStringEncoding::Utf8).unwrap();
    assert_eq!(decoded, Ed2kStringEncoding::Legacy.decode(legacy_name));
    #[cfg(not(windows))]
    assert_eq!(decoded, "café.bin");
}

#[test]
fn compressed_part_fragment_roundtrip_preserves_header_shape() {
    let file_hash = Ed2kHash([0xAB; 16]);
    let start = 0u64;
    let bytes = vec![0x5A; 32_768];
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(&bytes).unwrap();
    let compressed = encoder.finish().unwrap();

    let mut payload = Vec::with_capacity(16 + 4 + 4 + compressed.len());
    payload.extend_from_slice(&file_hash.0);
    payload.extend_from_slice(&(u32::try_from(start).unwrap()).to_le_bytes());
    payload.extend_from_slice(&(u32::try_from(compressed.len()).unwrap()).to_le_bytes());
    payload.extend_from_slice(&compressed);

    let (decoded_hash, decoded_start, advertised_compressed_len, decoded_fragment) =
        super::decode_compressed_part_fragment(&payload, false).unwrap();
    assert_eq!(decoded_hash, file_hash);
    assert_eq!(decoded_start, start);
    assert_eq!(advertised_compressed_len, compressed.len());
    assert_eq!(decoded_fragment, compressed);
}

#[test]
fn compressed_part_fragments_inflate_across_multiple_packets() {
    let bytes = vec![0x5A; 32_768];
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(&bytes).unwrap();
    let compressed = encoder.finish().unwrap();
    let split_at = compressed.len() / 2;
    let mut pending = super::PendingCompressedPart {
        piece_index: 0,
        start: 0,
        end: bytes.len() as u64,
        advertised_compressed_len: compressed.len(),
        compressed_received: 0,
        uncompressed_written: 0,
        inflater: flate2::Decompress::new(true),
        zstream_error: false,
    };

    let (first_bytes, first_finished) =
        super::inflate_compressed_part_fragment(&mut pending, &compressed[..split_at]).unwrap();
    let (second_bytes, second_finished) =
        super::inflate_compressed_part_fragment(&mut pending, &compressed[split_at..]).unwrap();

    assert!(!first_finished);
    assert!(second_finished);
    assert_eq!(pending.compressed_received, compressed.len());
    assert_eq!(pending.uncompressed_written, bytes.len() as u64);
    assert_eq!([first_bytes, second_bytes].concat(), bytes);
}

#[test]
fn compressed_part_fragment_rejects_decompression_bomb() {
    // A crafted fragment whose zlib body inflates far beyond the requested piece
    // span must be rejected incrementally, without first materializing the huge
    // uncompressed buffer. Here the part claims a 1 KiB span but the compressed
    // body would inflate to 4 MiB.
    let huge = vec![0x00u8; 4 * 1024 * 1024];
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(&huge).unwrap();
    let compressed = encoder.finish().unwrap();

    let mut pending = super::PendingCompressedPart {
        piece_index: 0,
        start: 0,
        end: 1024,
        advertised_compressed_len: compressed.len(),
        compressed_received: 0,
        uncompressed_written: 0,
        inflater: flate2::Decompress::new(true),
        zstream_error: false,
    };

    let err = super::inflate_compressed_part_fragment(&mut pending, &compressed)
        .expect_err("oversized inflate must be rejected");
    assert!(
        err.to_string().contains("exceeded expected piece length"),
        "unexpected error: {err}"
    );
}

#[test]
fn packed_peer_payload_decodes_to_emule_protocol() {
    let payload = vec![0xCA, 0xFE, 0xBA, 0xBE];
    let packed = encode_packed_packet(super::OP_PUBLICKEY, &payload).unwrap();
    let (protocol, decoded) =
        decode_peer_payload(super::OP_PACKEDPROT, packed[6..].to_vec()).unwrap();

    assert_eq!(protocol, OP_EMULEPROT);
    assert_eq!(decoded, payload);
}

#[test]
fn emule_packet_encoding_uses_standard_header() {
    let packet = encode_packet(OP_EMULEPROT, OP_FWCHECKUDPREQ, &[1, 2, 3, 4]);

    assert_eq!(packet[0], OP_EMULEPROT);
    assert_eq!(
        u32::from_le_bytes([packet[1], packet[2], packet[3], packet[4]]),
        5
    );
    assert_eq!(packet[5], OP_FWCHECKUDPREQ);
    assert_eq!(&packet[6..], &[1, 2, 3, 4]);
}
