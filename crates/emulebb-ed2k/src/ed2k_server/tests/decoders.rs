use super::*;

#[test]
fn server_ident_parser_extracts_name_and_description() {
    let mut payload = vec![0u8; 22];
    payload.extend_from_slice(&2u32.to_le_bytes());
    payload.push(TAG_SHORT_NAME_MASK | (super::TAGTYPE_STR1 + 4));
    payload.push(ST_SERVERNAME);
    payload.extend_from_slice("Café".as_bytes());
    payload.push(TAG_SHORT_NAME_MASK | (super::TAGTYPE_STR1 + 3));
    payload.push(ST_DESCRIPTION);
    let legacy_description = b"caf\xE9";
    payload.extend_from_slice(legacy_description);

    let (name, description) = decode_server_ident(&payload).unwrap();

    assert_eq!(name.as_deref(), Some("Café"));
    assert_eq!(
        description,
        Some(crate::ed2k_string::Ed2kStringEncoding::Legacy.decode(legacy_description))
    );
}

#[test]
fn server_ident_parser_skips_non_short_named_tags() {
    let mut payload = vec![0u8; 22];
    payload.extend_from_slice(&2u32.to_le_bytes());
    payload.push(TAGTYPE_UINT32);
    payload.extend_from_slice(&4u16.to_le_bytes());
    payload.extend_from_slice(b"misc");
    payload.extend_from_slice(&7u32.to_le_bytes());
    payload.push(TAG_SHORT_NAME_MASK | (super::TAGTYPE_STR1 + 3));
    payload.push(ST_SERVERNAME);
    payload.extend_from_slice(b"test");

    let (name, description) = decode_server_ident(&payload).unwrap();

    assert_eq!(name.as_deref(), Some("test"));
    assert_eq!(description, None);
}

fn push_exact_named_u32_tag(payload: &mut Vec<u8>, name: &str, value: u32) {
    payload.push(TAGTYPE_UINT32);
    payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
    payload.extend_from_slice(name.as_bytes());
    payload.extend_from_slice(&value.to_le_bytes());
}

fn push_exact_numeric_u32_tag(payload: &mut Vec<u8>, name: u8, value: u32) {
    payload.push(TAG_SHORT_NAME_MASK | TAGTYPE_UINT32);
    payload.push(name);
    payload.extend_from_slice(&value.to_le_bytes());
}

#[test]
fn server_ident_parser_accepts_complete_offer_files_v1_policy() {
    let mut payload = vec![0u8; 22];
    payload.extend_from_slice(&5u32.to_le_bytes());
    push_exact_named_u32_tag(&mut payload, "offerfiles_v", 1);
    push_exact_named_u32_tag(&mut payload, "offerfiles_batch_max", 200);
    push_exact_named_u32_tag(&mut payload, "offerfiles_min_interval_ms", 500);
    push_exact_numeric_u32_tag(&mut payload, ST_SOFTFILES, 100_000);
    push_exact_numeric_u32_tag(&mut payload, ST_HARDFILES, 201);

    let ident = decode_server_ident_details(&payload).unwrap();

    assert_eq!(
        ident.offer_files_capability,
        OfferFilesCapabilityAdvertisement::Supported(OfferFilesPolicy {
            batch_max: 200,
            min_interval_ms: 500,
            soft_files: 100_000,
            hard_files: 201,
        })
    );
}

#[test]
fn server_ident_requires_complete_consumption_but_preserves_ordinary_metadata() {
    let mut payload = vec![0u8; 22];
    payload.extend_from_slice(&7_u32.to_le_bytes());
    payload.extend_from_slice(&[
        TAG_SHORT_NAME_MASK | (super::TAGTYPE_STR1 + 3),
        ST_SERVERNAME,
    ]);
    payload.extend_from_slice(b"test");
    push_exact_named_u32_tag(&mut payload, "offerfiles_v", 1);
    push_exact_named_u32_tag(&mut payload, "offerfiles_batch_max", 200);
    push_exact_named_u32_tag(&mut payload, "offerfiles_min_interval_ms", 500);
    push_exact_numeric_u32_tag(&mut payload, ST_SOFTFILES, 1_000);
    push_exact_numeric_u32_tag(&mut payload, ST_HARDFILES, 201);
    push_exact_named_u32_tag(&mut payload, "extra", 1);
    assert!(matches!(
        decode_server_ident_snapshot(&payload).offer_files_capability,
        OfferFilesCapabilityAdvertisement::Supported(_)
    ));
    payload.push(0);
    for count in [7_u32, 8] {
        payload[22..26].copy_from_slice(&count.to_le_bytes());
        let ident = decode_server_ident_snapshot(&payload);
        assert_eq!(ident.name.as_deref(), Some("test"));
        assert!(matches!(
            ident.offer_files_capability,
            OfferFilesCapabilityAdvertisement::Invalid(_)
        ));
        assert_eq!((ident.soft_files, ident.hard_files), (None, None));
    }
}

#[test]
fn duplicate_server_ident_tag_flood_keeps_one_diagnostic() {
    let mut payload = vec![0u8; 22];
    payload.extend_from_slice(&1_024_u32.to_le_bytes());
    for _ in 0..1_024 {
        push_exact_named_u32_tag(&mut payload, "offerfiles_v", 1);
    }
    assert_eq!(
        decode_server_ident_snapshot(&payload).offer_files_capability,
        OfferFilesCapabilityAdvertisement::Invalid("duplicate offerfiles_v".to_string())
    );
}

#[test]
fn server_ident_parser_rejects_partial_or_compact_integer_capability() {
    let mut partial = vec![0u8; 22];
    partial.extend_from_slice(&1u32.to_le_bytes());
    push_exact_named_u32_tag(&mut partial, "offerfiles_v", 1);
    assert!(matches!(
        decode_server_ident_details(&partial)
            .unwrap()
            .offer_files_capability,
        OfferFilesCapabilityAdvertisement::Invalid(_)
    ));

    let mut compact = vec![0u8; 22];
    compact.extend_from_slice(&5u32.to_le_bytes());
    compact.push(TAGTYPE_UINT8);
    compact.extend_from_slice(&12u16.to_le_bytes());
    compact.extend_from_slice(b"offerfiles_v");
    compact.push(1);
    push_exact_named_u32_tag(&mut compact, "offerfiles_batch_max", 200);
    push_exact_named_u32_tag(&mut compact, "offerfiles_min_interval_ms", 500);
    push_exact_numeric_u32_tag(&mut compact, ST_SOFTFILES, 100_000);
    push_exact_numeric_u32_tag(&mut compact, ST_HARDFILES, 201);
    assert!(matches!(
        decode_server_ident_details(&compact)
            .unwrap()
            .offer_files_capability,
        OfferFilesCapabilityAdvertisement::Invalid(_)
    ));
}

#[test]
fn server_ident_parser_rejects_duplicate_capability_fields() {
    let mut payload = vec![0u8; 22];
    payload.extend_from_slice(&6u32.to_le_bytes());
    push_exact_named_u32_tag(&mut payload, "offerfiles_v", 1);
    push_exact_named_u32_tag(&mut payload, "offerfiles_v", 1);
    push_exact_named_u32_tag(&mut payload, "offerfiles_batch_max", 200);
    push_exact_named_u32_tag(&mut payload, "offerfiles_min_interval_ms", 500);
    push_exact_numeric_u32_tag(&mut payload, ST_SOFTFILES, 100_000);
    push_exact_numeric_u32_tag(&mut payload, ST_HARDFILES, 201);

    let advertisement = decode_server_ident_details(&payload)
        .unwrap()
        .offer_files_capability;

    assert!(matches!(
        advertisement,
        OfferFilesCapabilityAdvertisement::Invalid(reason)
            if reason.contains("duplicate offerfiles_v")
    ));
}

#[test]
fn malformed_first_server_ident_becomes_an_invalid_legacy_snapshot() {
    let mut payload = vec![0u8; 22];
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.push(TAGTYPE_UINT32);
    payload.extend_from_slice(&12u16.to_le_bytes());
    payload.extend_from_slice(b"truncated");

    assert!(decode_server_ident_details(&payload).is_err());
    assert!(matches!(
        decode_server_ident_snapshot(&payload).offer_files_capability,
        OfferFilesCapabilityAdvertisement::Invalid(reason)
            if reason.contains("malformed OP_SERVERIDENT")
    ));
}

#[test]
fn server_ident_parser_keeps_legacy_when_capability_is_absent() {
    let mut payload = vec![0u8; 22];
    payload.extend_from_slice(&2u32.to_le_bytes());
    push_exact_numeric_u32_tag(&mut payload, ST_SOFTFILES, 1_000);
    push_exact_numeric_u32_tag(&mut payload, ST_HARDFILES, 2_000);

    let ident = decode_server_ident_details(&payload).unwrap();
    assert_eq!(
        ident.offer_files_capability,
        OfferFilesCapabilityAdvertisement::Absent
    );
    assert_eq!(ident.soft_files, Some(1_000));
    assert_eq!(ident.hard_files, Some(2_000));

    payload[22..26].copy_from_slice(&3u32.to_le_bytes());
    push_exact_numeric_u32_tag(&mut payload, ST_SOFTFILES, 1);
    let ambiguous = decode_server_ident_details(&payload).unwrap();
    assert_eq!(ambiguous.soft_files, None);
    assert_eq!(ambiguous.hard_files, None);
}

#[test]
fn search_results_decoder_extracts_count_and_names() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&[0x11; 16]);
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.extend_from_slice(&4662u16.to_le_bytes());
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.push(TAG_SHORT_NAME_MASK | (super::TAGTYPE_STR1 + 9));
    payload.push(FT_FILENAME);
    payload.extend_from_slice(b"ubuntu.iso");
    payload.push(0x00);

    let summary = decode_search_results(&payload).unwrap();

    assert_eq!(summary.count, 1);
    assert_eq!(summary.sample_names, vec!["ubuntu.iso".to_string()]);
}

#[test]
fn search_results_decoder_preserves_source_identity_and_metadata() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&1u32.to_le_bytes());
    payload.extend_from_slice(&[0x22; 16]);
    let client_id = u32::from_le_bytes([10, 20, 30, 40]);
    payload.extend_from_slice(&client_id.to_le_bytes());
    payload.extend_from_slice(&4662u16.to_le_bytes());
    payload.extend_from_slice(&8u32.to_le_bytes());
    payload.push(TAG_SHORT_NAME_MASK | (super::TAGTYPE_STR1 + 9));
    payload.push(FT_FILENAME);
    payload.extend_from_slice(b"ubuntu.iso");
    payload.push(super::TAGTYPE_UINT64);
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.push(FT_FILESIZE);
    payload.extend_from_slice(&4_294_967_300u64.to_le_bytes());
    payload.push(TAG_SHORT_NAME_MASK | (super::TAGTYPE_STR1 + 4));
    payload.push(FT_FILETYPE);
    payload.extend_from_slice(b"Video");
    payload.push(TAGTYPE_UINT32);
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.push(FT_SOURCES);
    payload.extend_from_slice(&12u32.to_le_bytes());
    payload.push(TAGTYPE_UINT32);
    payload.extend_from_slice(&1u16.to_le_bytes());
    payload.push(FT_COMPLETE_SOURCES);
    payload.extend_from_slice(&7u32.to_le_bytes());
    payload.push(TAG_SHORT_NAME_MASK | super::TAGTYPE_UINT16);
    payload.push(FT_FILERATING);
    payload.extend_from_slice(&0x32CCu16.to_le_bytes());
    payload.push(TAG_SHORT_NAME_MASK | super::TAGTYPE_STRING);
    payload.push(FT_AICH_HASH);
    payload.extend_from_slice(&32u16.to_le_bytes());
    payload.extend_from_slice(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    payload.push(TAG_SHORT_NAME_MASK | (super::TAGTYPE_STR1 + 8));
    payload.push(FT_FOLDERNAME);
    payload.extend_from_slice(b"Synthetic");
    payload.push(0x01);

    let page = decode_search_result_page(&payload).unwrap();
    let files = page.files;

    assert_eq!(files.len(), 1);
    assert_eq!(files[0].client_id, client_id);
    assert_eq!(files[0].client_port, 4662);
    assert_eq!(files[0].file_name.as_deref(), Some("ubuntu.iso"));
    assert_eq!(files[0].file_size, Some(4_294_967_300));
    assert_eq!(files[0].file_type.as_deref(), Some("Video"));
    assert_eq!(files[0].source_count, Some(12));
    assert_eq!(files[0].complete_source_count, Some(7));
    assert_eq!(files[0].rating, Some(4));
    assert_eq!(
        files[0].aich_hash.as_deref(),
        Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    );
    assert_eq!(files[0].directory.as_deref(), Some("Synthetic"));
    assert!(page.more_results_available);
}

#[test]
fn search_results_decoder_tolerates_stock_diagnostic_trailing_data() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&0u32.to_le_bytes());
    payload.push(0x7F);

    let page = decode_search_result_page(&payload).unwrap();
    assert!(page.files.is_empty());
    assert!(!page.more_results_available);

    payload.extend_from_slice(&[0x01, 0x02]);
    let page = decode_search_result_page(&payload).unwrap();
    assert!(page.files.is_empty());
    assert!(!page.more_results_available);
}

#[test]
fn found_sources_decoder_extracts_plain_sources() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&[0xAA; 16]);
    payload.push(1);
    payload.extend_from_slice(&[10, 20, 30, 40]);
    payload.extend_from_slice(&4662u16.to_le_bytes());

    let decoded = decode_found_sources(&payload, false).unwrap();
    let client_id = u32::from_le_bytes([10, 20, 30, 40]);

    assert_eq!(decoded.file_hash, Ed2kHash([0xAA; 16]));
    assert_eq!(decoded.trailing_len, 0);
    assert_eq!(
        decoded.sources,
        vec![Ed2kFoundSource {
            file_hash: Ed2kHash([0xAA; 16]),
            ip: Ipv4Addr::new(10, 20, 30, 40),
            tcp_port: 4662,
            client_id,
            low_id: false,
            obfuscated: false,
            obfuscation_options: None,
            user_hash: None,
            source_server: None,
            buddy_id: None,
            buddy_endpoint: None,
            source_udp_port: None,
        }]
    );
}

#[test]
fn found_sources_decoder_marks_low_id_sources_as_callback_only() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&[0xAB; 16]);
    payload.push(1);
    payload.extend_from_slice(&34254u32.to_le_bytes());
    payload.extend_from_slice(&4662u16.to_le_bytes());

    let decoded = decode_found_sources(&payload, false).unwrap();
    let client_id = 34254u32;

    assert_eq!(decoded.file_hash, Ed2kHash([0xAB; 16]));
    assert_eq!(decoded.sources.len(), 1);
    assert_eq!(decoded.sources[0].client_id, client_id);
    assert_eq!(decoded.sources[0].ip, ipv4_from_client_id(client_id));
    assert!(decoded.sources[0].low_id);
    assert!(!decoded.sources[0].is_direct_dialable());
}

#[test]
fn found_sources_decoder_extracts_obfuscated_sources_with_user_hash() {
    let mut payload = Vec::new();
    payload.extend_from_slice(&[0xCC; 16]);
    payload.push(1);
    payload.extend_from_slice(&[10, 20, 30, 40]);
    payload.extend_from_slice(&4662u16.to_le_bytes());
    payload.push(SOURCE_OBFUSCATION_USER_HASH_PRESENT | 0x03);
    payload.extend_from_slice(&[0x61; 16]);

    let decoded = decode_found_sources(&payload, true).unwrap();
    let client_id = u32::from_le_bytes([10, 20, 30, 40]);

    assert_eq!(decoded.file_hash, Ed2kHash([0xCC; 16]));
    assert_eq!(
        decoded.sources,
        vec![Ed2kFoundSource {
            file_hash: Ed2kHash([0xCC; 16]),
            ip: Ipv4Addr::new(10, 20, 30, 40),
            tcp_port: 4662,
            client_id,
            low_id: false,
            obfuscated: true,
            obfuscation_options: Some(SOURCE_OBFUSCATION_USER_HASH_PRESENT | 0x03),
            user_hash: Some([0x61; 16]),
            source_server: None,
            buddy_id: None,
            buddy_endpoint: None,
            source_udp_port: None,
        }]
    );
}

#[test]
fn found_sources_decoder_preserves_empty_envelope_hash_and_tolerates_trailing_data() {
    let mut payload = vec![0xDD; 16];
    payload.push(0);
    payload.extend_from_slice(&[0xAA, 0xBB, 0xCC]);

    let decoded = decode_found_sources(&payload, false).unwrap();

    assert_eq!(decoded.file_hash, Ed2kHash([0xDD; 16]));
    assert!(decoded.sources.is_empty());
    assert_eq!(decoded.trailing_len, 3);
}

#[test]
fn found_sources_validation_rejects_hash_mismatch() {
    let error = validate_found_sources(
        &[Ed2kFoundSource {
            file_hash: Ed2kHash([0xAA; 16]),
            ip: Ipv4Addr::new(1, 2, 3, 4),
            tcp_port: 4662,
            client_id: u32::from(Ipv4Addr::new(1, 2, 3, 4)),
            low_id: false,
            obfuscated: false,
            obfuscation_options: None,
            user_hash: None,
            source_server: None,
            buddy_id: None,
            buddy_endpoint: None,
            source_udp_port: None,
        }],
        Ed2kHash([0xBB; 16]),
    )
    .unwrap_err()
    .to_string();

    assert!(error.contains("unexpected file hash"));
}
