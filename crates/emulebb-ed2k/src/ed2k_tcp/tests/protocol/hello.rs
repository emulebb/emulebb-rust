use super::*;
use crate::ed2k_tcp::{CT_MOD_VERSION, PeerAdvertisement};
use crate::kad_firewall::FirewallUdpPacketOutcome;
use crate::reachability::{NatPortGrant, ReachabilityRuntimeAuthority, ReachabilitySnapshot};
use emulebb_settings::product::DEFAULT_NICKNAME;
use time::OffsetDateTime;

mod client_id_change;

/// Serializes tests that read the exact hello tag count or mutate the
/// process-wide hello buddy snapshot, so a concurrent buddy advertisement does
/// not change another test's observed tag count.
static HELLO_TAG_COUNT_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn hello_request_encoding_matches_ed2k_framing() {
    let packet = encode_hello_request(&Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x11; 16],
        client_id: 0x521B_5895,
        tcp_port: 41001,
        udp_port: 41000,
        server_ip: u32::from_le_bytes([176, 123, 2, 239]),
        server_port: 4232,
        connect_options: emule_connect_options(true),
        direct_udp_callback: false,
    });

    assert_eq!(packet[0], OP_EDONKEYPROT);
    assert_eq!(packet[5], OP_HELLO);
    assert_eq!(packet[6], 16);
    assert_eq!(&packet[7..23], &[0x11; 16]);
    assert_eq!(u16::from_le_bytes([packet[27], packet[28]]), 41001);
    assert!(u32::from_le_bytes([packet[29], packet[30], packet[31], packet[32]]) >= 7);
    assert!(
        packet
            .windows(4)
            .any(|window| window == ((41000u32 << 16) | 41000u32).to_le_bytes())
    );
}

#[test]
fn hello_answer_advertises_emule_style_tags() {
    let _guard = HELLO_TAG_COUNT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    set_hello_buddy_snapshot(None);
    let packet = encode_hello_answer(&Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x22; 16],
        client_id: 0x521B_5895,
        tcp_port: 41001,
        udp_port: 41000,
        server_ip: u32::from_le_bytes([176, 123, 2, 239]),
        server_port: 4232,
        connect_options: emule_connect_options(true),
        direct_udp_callback: false,
    });
    // CT_NAME uses the stock WriteTagToFile form: TAGTYPE_STRING + u16 name-len.
    let expected_name_header = [TAGTYPE_STRING, 0x01, 0x00, CT_NAME];
    let expected_u32_version_header = [TAGTYPE_UINT32, 0x01, 0x00, CT_VERSION];
    let expected_udp_ports_header = [TAGTYPE_UINT32, 0x01, 0x00, CT_EMULE_UDPPORTS];
    let expected_misc1_header = [TAGTYPE_UINT32, 0x01, 0x00, CT_EMULE_MISCOPTIONS1];
    let expected_misc2_header = [TAGTYPE_UINT32, 0x01, 0x00, CT_EMULE_MISCOPTIONS2];
    let expected_emule_version_header = [TAGTYPE_UINT32, 0x01, 0x00, CT_EMULE_VERSION];

    assert_eq!(packet[0], OP_EDONKEYPROT);
    assert_eq!(packet[5], OP_HELLOANSWER);
    assert_eq!(&packet[6..22], &[0x22; 16]);
    assert_eq!(
        u32::from_le_bytes([packet[22], packet[23], packet[24], packet[25]]),
        0x521B_5895
    );
    assert_eq!(
        u32::from_le_bytes([packet[28], packet[29], packet[30], packet[31]]),
        7
    );
    // Only callback assistance is active. Neither direct UDP callback nor
    // a local NAT transport follows from this tag.
    assert!(
        packet
            .windows(8)
            .any(|w| w == [TAGTYPE_UINT32, 1, 0, 0xaa, 0, 0x10, 0, 0])
    );
    let profile = decode_hello_answer_profile(&packet[6..]).unwrap();
    assert!(profile.relays_callback_crypt);
    assert!(!profile.supports_direct_udp_callback);
    // The fixture omits the mod-version string.
    let mod_tag_header = [TAGTYPE_STRING, 1, 0, CT_MOD_VERSION];
    assert!(
        !packet
            .windows(mod_tag_header.len())
            .any(|window| window == mod_tag_header)
    );
    assert!(
        packet
            .windows(expected_name_header.len())
            .any(|window| window == expected_name_header)
    );
    assert!(
        packet
            .windows(expected_u32_version_header.len())
            .any(|window| window == expected_u32_version_header)
    );
    assert!(
        packet
            .windows(expected_udp_ports_header.len())
            .any(|window| window == expected_udp_ports_header)
    );
    assert!(
        packet
            .windows(expected_misc1_header.len())
            .any(|window| window == expected_misc1_header)
    );
    assert!(
        packet
            .windows(expected_misc2_header.len())
            .any(|window| window == expected_misc2_header)
    );
    assert!(
        packet
            .windows(expected_emule_version_header.len())
            .any(|window| window == expected_emule_version_header)
    );
    assert!(
        packet
            .windows(DEFAULT_NICKNAME.len())
            .any(|window| window == DEFAULT_NICKNAME.as_bytes())
    );
    assert!(
        packet
            .windows(4)
            .any(|window| window == EDONKEY_VERSION.to_le_bytes())
    );
    assert!(
        packet
            .windows(4)
            .any(|window| window == ((41000u32 << 16) | 41000u32).to_le_bytes())
    );
    assert!(
        packet
            .windows(4)
            .any(|window| window == emule_misc_options1().to_le_bytes())
    );
    assert!(packet.windows(4).any(|window| {
        window == emule_misc_options2(emule_connect_options(true), false).to_le_bytes()
    }));
    assert!(
        packet
            .windows(4)
            .any(|window| window == emule_version_tag().to_le_bytes())
    );
    assert_eq!(
        u32::from_le_bytes([
            packet[packet.len() - 6],
            packet[packet.len() - 5],
            packet[packet.len() - 4],
            packet[packet.len() - 3]
        ]),
        u32::from_le_bytes([176, 123, 2, 239])
    );
    assert_eq!(
        u16::from_le_bytes([packet[packet.len() - 2], packet[packet.len() - 1]]),
        4232
    );
}

#[test]
fn peer_hello_uses_each_profiles_nickname_and_optional_version() {
    let _guard = HELLO_TAG_COUNT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    set_hello_buddy_snapshot(None);
    let stock = Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x22; 16],
        client_id: 0x521B_5895,
        tcp_port: 41001,
        udp_port: 41000,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(true),
        direct_udp_callback: true,
    };
    let stock_profile = decode_hello_profile(&encode_hello_request(&stock)[6..]).unwrap();
    assert_eq!(stock_profile.emule_version_tag, Some(0x0001_2000));
    for tag in [
        None,
        Some("emulebb-rust-0.1.0-beta.2"),
        Some("emulebb-rust-0.1.0-beta.2.nightly.20261129.g7cec914"),
        None,
    ] {
        let nickname = if tag.is_some() {
            "Sample Name"
        } else {
            DEFAULT_NICKNAME
        };
        let identity = Ed2kHelloIdentity {
            advertisement: std::sync::Arc::new(PeerAdvertisement::new(
                nickname.to_owned(),
                tag.map(str::to_owned),
            )),
            ..stock.clone()
        };
        for (packet, payload_start) in [
            (encode_hello_request(&identity), 7),
            (encode_hello_answer(&identity), 6),
        ] {
            let type_payload = &packet[payload_start..];
            let count = u32::from_le_bytes(type_payload[22..26].try_into().unwrap());
            assert_eq!(count, 7 + u32::from(tag.is_some()));
            let profile = decode_hello_answer_profile(type_payload).unwrap();
            assert_eq!(profile, stock_profile);

            let exact_tag = |name, value: &str| {
                let size = u16::try_from(value.len()).unwrap().to_le_bytes();
                let mut wire = vec![TAGTYPE_STRING, 1, 0, name, size[0], size[1]];
                wire.extend_from_slice(value.as_bytes());
                wire
            };
            let nickname_wire = exact_tag(CT_NAME, nickname);
            assert!(
                type_payload
                    .windows(nickname_wire.len())
                    .any(|bytes| bytes == nickname_wire)
            );
            if let Some(version) = tag {
                let wire = exact_tag(CT_MOD_VERSION, version);
                assert!(type_payload.windows(wire.len()).any(|bytes| bytes == wire));
            } else {
                assert!(
                    !type_payload
                        .windows(4)
                        .any(|bytes| bytes == [TAGTYPE_STRING, 1, 0, CT_MOD_VERSION])
                );
            }
        }
    }
}

#[test]
fn hello_decode_preserves_multipacket_capabilities() {
    let packet = encode_hello_answer(&Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x22; 16],
        client_id: 0x521B_5895,
        tcp_port: 41001,
        udp_port: 41000,
        server_ip: u32::from_le_bytes([176, 123, 2, 239]),
        server_port: 4232,
        connect_options: emule_connect_options(true),
        direct_udp_callback: false,
    });

    let profile = decode_hello_profile(&packet[6..]).unwrap();

    assert!(profile.supports_aich);
    assert!(profile.supports_secure_ident);
    assert!(profile.supports_multipacket);
    assert!(profile.supports_ext_multipacket);
    assert_eq!(profile.source_exchange_version, 0);
    assert!(!profile.supports_source_exchange);
    assert!(profile.supports_source_exchange2);
    assert!(profile.supports_file_identifiers);
    // The peer's eD2k UDP port is recovered from CT_EMULE_UDPPORTS (low 16 bits)
    // for (ip, udp_port) reask correlation.
    assert_eq!(profile.identity.udp_port, 41000);
    assert_eq!(
        profile.identity.server_endpoint,
        Some(SocketAddr::from((Ipv4Addr::new(176, 123, 2, 239), 4232)))
    );
}

#[test]
fn hello_learns_direct_udp_callback_capability_from_bit_12() {
    // A peer that advertises MISCOPTIONS2 bit 12 (eMule m_fDirectUDPCallback,
    // BaseClient.cpp:559) is learned as direct-callback-capable; a peer that
    // leaves it clear is not. The advertised bit is round-tripped through the
    // hello encoder so this covers both the emule_misc_options2 bit position and
    // the decoder.
    for advertised in [false, true] {
        let packet = encode_hello_answer(&Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0x44; 16],
            client_id: 0x0000_1234,
            tcp_port: 41001,
            udp_port: 41000,
            server_ip: 0,
            server_port: 0,
            connect_options: emule_connect_options(true),
            direct_udp_callback: advertised,
        });

        let profile = decode_hello_profile(&packet[6..]).unwrap();

        assert_eq!(profile.supports_direct_udp_callback, advertised);
        assert_eq!(profile.identity.server_endpoint, None);
    }
}

#[test]
fn hello_decode_rejects_a_truncated_server_endpoint_trailer() {
    let mut packet = encode_hello_answer(&Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x45; 16],
        client_id: 0x0000_1234,
        tcp_port: 41001,
        udp_port: 41000,
        server_ip: u32::from_le_bytes([203, 0, 113, 9]),
        server_port: 4661,
        connect_options: emule_connect_options(false),
        direct_udp_callback: false,
    });
    packet.pop();

    assert!(decode_hello_answer_profile(&packet[6..]).is_err());
}

#[test]
fn hello_answer_decode_keeps_user_hash_leading_type_byte() {
    let packet = encode_hello_answer(&Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x10; 16],
        client_id: 0x521B_5895,
        tcp_port: 41001,
        udp_port: 41000,
        server_ip: u32::from_le_bytes([176, 123, 2, 239]),
        server_port: 4232,
        connect_options: emule_connect_options(false),
        direct_udp_callback: false,
    });

    let profile = decode_hello_answer_profile(&packet[6..]).unwrap();

    assert_eq!(profile.identity.user_hash, [0x10; 16]);
    assert!(profile.supports_secure_ident);
}

#[test]
fn hello_misc_options2_is_truthful_about_implemented_capabilities() {
    let misc_options2 = emule_misc_options2(emule_connect_options(false), false);

    assert_eq!(
        (misc_options2 >> 13) & 1,
        1,
        "file identifiers are implemented"
    );
    assert_eq!(
        (misc_options2 >> 11) & 1,
        0,
        "captcha is not advertised without an interactive peer-chat response path"
    );
    assert_eq!(
        (misc_options2 >> 10) & 1,
        1,
        "source exchange 2 is implemented"
    );
    assert_eq!(
        (misc_options2 >> 9) & 1,
        0,
        "crypt requirement follows the disabled local setting"
    );
    assert_eq!(
        (misc_options2 >> 8) & 1,
        0,
        "crypt request follows the disabled local setting"
    );
    assert_eq!(
        (misc_options2 >> 7) & 1,
        0,
        "crypt support follows the disabled local setting"
    );
    assert_eq!(
        (misc_options2 >> 5) & 1,
        1,
        "extended multipacket is implemented"
    );
    assert_eq!(
        (misc_options2 >> 4) & 1,
        1,
        "64-bit large-file transfer is implemented"
    );
    assert_eq!(
        misc_options2 & 0x0F,
        EMULE_ADVERTISED_KAD_VERSION,
        "the advertised Kad version is the implemented wire family"
    );
}

#[test]
fn hello_misc_options1_advertises_stock_comments_but_not_preview() {
    let misc_options1 = emule_misc_options1();

    assert_eq!((misc_options1 >> 29) & 0x7, 1, "AICH is implemented");
    assert_eq!((misc_options1 >> 28) & 1, 1, "Unicode is implemented");
    assert_eq!(
        (misc_options1 >> 24) & 0x0F,
        4,
        "client UDP v4 is implemented"
    );
    assert_eq!(
        (misc_options1 >> 20) & 0x0F,
        1,
        "compressed transfer blocks are implemented"
    );
    assert_eq!(
        (misc_options1 >> 16) & 0x0F,
        EMULE_SECURE_IDENT_VERSION,
        "secure identification is implemented"
    );
    assert_eq!(
        (misc_options1 >> 12) & 0x0F,
        0,
        "deprecated source exchange 1 is not advertised"
    );
    assert_eq!(
        (misc_options1 >> 4) & 0x0F,
        1,
        "stock comment/rating acceptance is advertised"
    );
    assert_eq!(
        (misc_options1 >> 8) & 0x0F,
        2,
        "extended request part state is implemented"
    );
    assert_eq!(
        (misc_options1 >> 3) & 1,
        0,
        "defunct PeerCache is not advertised"
    );
    assert_eq!(
        (misc_options1 >> 2) & 1,
        0,
        "shared-file browsing is enabled by default"
    );
    assert_eq!((misc_options1 >> 1) & 1, 1, "multipacket is implemented");
    assert_eq!(misc_options1 & 1, 0, "preview is not implemented");
}

#[test]
fn hello_sets_the_stock_no_view_bit_only_for_off() {
    let identity = Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x51; 16],
        client_id: 0,
        tcp_port: 4662,
        udp_port: 4672,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(false),
        direct_udp_callback: false,
    };
    for off in [false, true] {
        let packet = crate::ed2k_tcp::hello::encode_hello_request_with_share_policy(&identity, off);
        let hello = decode_hello_profile(&packet[6..]).unwrap();
        assert_eq!(hello.misc_options1.no_view_shared_files, off);
    }
}

#[test]
fn hello_answer_matches_truthful_plaintext_profile() {
    let _guard = HELLO_TAG_COUNT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    set_hello_buddy_snapshot(None);
    let packet = encode_hello_answer(&Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [
            0x73, 0xBE, 0xC5, 0x66, 0x14, 0x0E, 0x7E, 0x60, 0x83, 0xC4, 0x50, 0xC9, 0xAF, 0x02,
            0x6F, 0x83,
        ],
        client_id: 0x521B_5895,
        tcp_port: 46671,
        udp_port: 46673,
        server_ip: u32::from_le_bytes([176, 123, 2, 239]),
        server_port: 4232,
        connect_options: emule_connect_options(false),
        direct_udp_callback: false,
    });

    let expected = decode(
            "e36a0000004c73bec566140e7e6083c450c9af026f8395581b524fb60700000002010001130068747470733a2f2f656d756c6562622e6f7267030100113c000000030100f951b651b6030100fa12021334030100fe3a240000030100aa00100000030100fb00200100b07b02ef8810",
        )
        .unwrap();

    assert_eq!(packet, expected);
}

#[test]
fn emule_info_request_uses_expected_protocol_and_tag_count() {
    let packet = encode_emule_info_request(41000);

    assert_eq!(packet[0], OP_EMULEPROT);
    assert_eq!(packet[5], OP_EMULEINFO);
    assert_eq!(packet[6], EMULE_VERSION_SHORT);
    assert_eq!(packet[7], EMULE_PROTOCOL_VERSION);
    assert_eq!(
        u32::from_le_bytes([packet[8], packet[9], packet[10], packet[11]]),
        7
    );
}

#[test]
fn emule_info_advertises_stock_comments_but_not_preview() {
    let packet = encode_emule_info_answer(41000);

    assert_eq!(
        emule_info_u32_tag(&packet, ET_SOURCEEXCHANGE),
        Some(0),
        "deprecated source exchange 1 is not advertised"
    );
    assert_eq!(emule_info_u32_tag(&packet, ET_COMMENTS), Some(1));
    assert_eq!(
        emule_info_u32_tag(&packet, ET_FEATURES),
        Some(EMULE_INFO_FEATURES)
    );
    assert_eq!(
        EMULE_INFO_FEATURES & 0x03,
        0x03,
        "secure ident is implemented"
    );
    assert_eq!(
        (EMULE_INFO_FEATURES >> 7) & 1,
        0,
        "preview is not implemented"
    );
}

#[test]
fn emule_info_decode_preserves_stock_capability_tags() {
    let packet = encode_emule_info_request(41000);
    let profile = decode_emule_info_profile(&packet[6..]).unwrap();
    let mut requests = crate::ed2k_tcp::hello::ExtendedRequestNegotiation::default();
    requests.apply_info(&profile);

    assert_eq!(profile.data_compression_version, Some(1));
    assert_eq!(profile.udp_version, Some(4));
    assert_eq!(profile.udp_port_update(requests), Some(41000));
    assert_eq!(profile.source_exchange_version_update(requests), Some(0));
    assert_eq!(profile.extended_requests_version, Some(2));
    assert_eq!(profile.secure_ident, Some(3));
    assert!(!profile.supports_preview);
}

fn hello_answer_payload_with_raw_tags(tag_count: u32, raw_tags: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(32 + raw_tags.len());
    payload.extend_from_slice(&[0x55; 16]);
    payload.extend_from_slice(&0x521B_5895u32.to_le_bytes());
    payload.extend_from_slice(&4662u16.to_le_bytes());
    payload.extend_from_slice(&tag_count.to_le_bytes());
    payload.extend_from_slice(raw_tags);
    payload.extend_from_slice(&[0; 6]);
    payload
}

fn low_id_hello_answer_with_raw_crypt_flags(raw: u8) -> Vec<u8> {
    // Build the wire value independently so the encoder cannot repair invalid inputs.
    let flags = (1 << 12) | (1 << 10) | (u32::from(raw) << 7);
    let mut tags = vec![TAGTYPE_UINT32, 1, 0, CT_EMULE_MISCOPTIONS2];
    tags.extend_from_slice(&flags.to_le_bytes());
    tags.extend_from_slice(&[TAGTYPE_UINT32, 1, 0, CT_EMULE_UDPPORTS]);
    tags.extend_from_slice(&((4665u32 << 16) | 4665).to_le_bytes());
    let mut answer = hello_answer_payload_with_raw_tags(2, &tags);
    answer[16..20].copy_from_slice(&0x1234u32.to_le_bytes());
    answer
}

#[test]
fn hello_crypt_flags_follow_stock_dependencies_in_both_directions() {
    let other_flags = emule_misc_options2(0, true);
    for (raw, expected) in (0u8..8).zip([0u8, 1, 0, 3, 0, 1, 0, 7]) {
        let encoded = emule_misc_options2(raw | 0xf8, true);
        assert_eq!(
            encoded,
            other_flags | (u32::from(expected) << 7),
            "raw={raw}"
        );

        let answer = low_id_hello_answer_with_raw_crypt_flags(raw);
        let mut request = vec![16];
        request.extend_from_slice(&answer);
        for profile in [
            decode_hello_profile(&request).unwrap(),
            decode_hello_answer_profile(&answer).unwrap(),
        ] {
            assert_eq!(profile.connect_options, expected, "raw={raw}");
            assert!(profile.supports_direct_udp_callback);
            assert!(profile.supports_source_exchange2);
        }
    }
}

#[test]
fn hello_only_enforces_a_valid_crypt_requirement_for_direct_callbacks() {
    use crate::ed2k_client_udp::DirectCallbackSender;

    let callback_mode = |raw, public_ip_known| {
        let answer = low_id_hello_answer_with_raw_crypt_flags(raw);
        let peer = decode_hello_answer_profile(&answer).unwrap();
        DirectCallbackSender::obfuscation_mode(
            emule_connect_options(true),
            peer.connect_options,
            Some(peer.identity.user_hash),
            public_ip_known,
        )
    };
    assert_eq!(callback_mode(4, true), Some(false));
    assert_eq!(callback_mode(5, false), Some(false));
    assert_eq!(callback_mode(7, true), Some(true));
    assert_eq!(callback_mode(7, false), None);
}

#[test]
fn legacy_upload_classification_uses_hello_identity_evidence() {
    use crate::ed2k_tcp::{CT_NAME, TAGTYPE_STR1};

    let name = [TAGTYPE_STR1 | 0x80, CT_NAME, b'a'];
    let mut answer = hello_answer_payload_with_raw_tags(1, &name);
    let unknown_hash = decode_hello_answer_profile(&answer).unwrap();
    assert!(!unknown_hash.stock_software.is_stock_class_below_ten());
    answer[5] = 14;
    answer[14] = 111;
    let emule_hash = decode_hello_answer_profile(&answer).unwrap();
    assert!(!emule_hash.is_mule_hello);
    assert!(emule_hash.stock_software.is_stock_class_below_ten());
    for trailer in [b"MLDK", b"\0\0\0\0"] {
        let mut other = answer.clone();
        other.extend_from_slice(trailer);
        assert!(
            !decode_hello_answer_profile(&other)
                .unwrap()
                .stock_software
                .is_stock_class_below_ten()
        );
    }

    let mut no_name = hello_answer_payload_with_raw_tags(0, &[]);
    no_name[..16].copy_from_slice(&answer[..16]);
    assert!(
        !decode_hello_answer_profile(&no_name)
            .unwrap()
            .stock_software
            .is_stock_class_below_ten()
    );
}

#[test]
fn marker_only_hello_hash_is_anonymous_but_preserves_software_markers() {
    use crate::ed2k_tcp::{CT_NAME, TAGTYPE_STR1};

    let name = [TAGTYPE_STR1 | 0x80, CT_NAME, b'a'];
    let mut answer = hello_answer_payload_with_raw_tags(1, &name);
    answer[..16].fill(0);
    answer[5] = 14;
    answer[14] = 111;

    let mut request = vec![16];
    request.extend_from_slice(&answer);
    for profile in [
        decode_hello_profile(&request).unwrap(),
        decode_hello_answer_profile(&answer).unwrap(),
    ] {
        assert_eq!(profile.identity.user_hash, [0; 16]);
        assert!(profile.stock_software.has_emule_hash());
    }

    answer[0] = 0x42;
    let real_identity = decode_hello_answer_profile(&answer).unwrap();
    assert_eq!(real_identity.identity.user_hash.as_slice(), &answer[..16]);
    assert!(real_identity.stock_software.has_emule_hash());
}

#[test]
fn legacy_info_before_hello_answer_preserves_extended_request_negotiation() {
    use crate::ed2k_tcp::{ET_COMPRESSION, ET_EXTENDEDREQUEST, hello::ExtendedRequestNegotiation};

    let mut info = vec![0x30, EMULE_PROTOCOL_VERSION, 2, 0, 0, 0];
    info.extend_from_slice(&[TAGTYPE_UINT32, 1, 0, ET_COMPRESSION, 1, 0, 0, 0]);
    info.extend_from_slice(&[TAGTYPE_UINT32, 1, 0, ET_EXTENDEDREQUEST, 2, 0, 0, 0]);
    let mut requests = ExtendedRequestNegotiation::default();
    assert!(!requests.supports_upload_compression());
    requests.apply_info(&decode_emule_info_profile(&info).unwrap());
    let legacy_answer =
        decode_hello_answer_profile(&hello_answer_payload_with_raw_tags(0, &[])).unwrap();
    requests.apply_hello_answer(&legacy_answer);
    assert!(requests.supports_upload_compression());
    assert_eq!(requests.version, 2);

    let empty_info = [0x30, EMULE_PROTOCOL_VERSION, 0, 0, 0, 0];
    requests.apply_info(&decode_emule_info_profile(&empty_info).unwrap());
    assert_eq!(requests.version, 2);
    assert!(requests.supports_upload_compression());
    info[10] = 0;
    requests.apply_info(&decode_emule_info_profile(&info).unwrap());
    assert_eq!(requests.version, 0);
    assert!(!requests.supports_upload_compression());
    info[10] = 2;
    requests.apply_info(&decode_emule_info_profile(&info).unwrap());
    assert!(!requests.supports_upload_compression());
}

fn push_unknown_short_hello_tag(raw: &mut Vec<u8>, tag_type: u8, encoded_value: &[u8]) {
    raw.push(0x80 | tag_type);
    raw.push(0xF0);
    raw.extend_from_slice(encoded_value);
}

fn push_emule_version_sentinel(raw: &mut Vec<u8>) {
    raw.push(0x80 | TAGTYPE_UINT32);
    raw.push(CT_EMULE_VERSION);
    raw.extend_from_slice(&emule_version_tag().to_le_bytes());
}

#[test]
fn hello_binary_corpus_skips_every_stock_tag_representation() {
    const TAGTYPE_NONE: u8 = 0x00;
    const TAGTYPE_HASH: u8 = 0x01;
    const TAGTYPE_FLOAT32: u8 = 0x04;
    const TAGTYPE_BOOL: u8 = 0x05;
    const TAGTYPE_BOOLARRAY: u8 = 0x06;
    const TAGTYPE_BLOB: u8 = 0x07;
    const TAGTYPE_UINT16: u8 = 0x08;
    const TAGTYPE_UINT8: u8 = 0x09;
    const TAGTYPE_BSOB: u8 = 0x0A;
    const TAGTYPE_UINT64: u8 = 0x0B;
    const TAGTYPE_STR1: u8 = 0x11;
    const TAGTYPE_STR22: u8 = 0x26;

    let mut raw = Vec::new();
    let mut tag_count = 0u32;
    {
        let mut push = |tag_type, value: &[u8]| {
            push_unknown_short_hello_tag(&mut raw, tag_type, value);
            tag_count += 1;
        };
        push(TAGTYPE_NONE, &[]);
        push(TAGTYPE_HASH, &[0x11; 16]);
        push(TAGTYPE_STRING, &[3, 0, b'a', b'b', b'c']);
        push(TAGTYPE_UINT32, &0x1122_3344u32.to_le_bytes());
        push(TAGTYPE_FLOAT32, &1.5f32.to_le_bytes());
        push(TAGTYPE_BOOL, &[1]);
        // Stock's historical formula consumes (bit_len / 8) + 1 bytes.
        push(TAGTYPE_BOOLARRAY, &[9, 0, 0xAA, 0x01]);
        push(TAGTYPE_BLOB, &[3, 0, 0, 0, 0x10, 0x20, 0x30]);
        push(TAGTYPE_UINT16, &0x5566u16.to_le_bytes());
        push(TAGTYPE_UINT8, &[0x77]);
        push(TAGTYPE_BSOB, &[3, 0x40, 0x50, 0x60]);
        push(TAGTYPE_UINT64, &0x0102_0304_0506_0708u64.to_le_bytes());
        for tag_type in TAGTYPE_STR1..=TAGTYPE_STR22 {
            let len = usize::from(tag_type - TAGTYPE_STR1 + 1);
            push(tag_type, &vec![tag_type; len]);
        }
    }
    push_emule_version_sentinel(&mut raw);
    tag_count += 1;

    let profile =
        decode_hello_answer_profile(&hello_answer_payload_with_raw_tags(tag_count, &raw)).unwrap();
    assert!(profile.is_mule_hello);
}

#[test]
fn hello_ignores_unknown_long_tag_names_for_stock_valid_values() {
    const TAGTYPE_BSOB: u8 = 0x0A;
    let mut raw = Vec::new();
    raw.push(TAGTYPE_BSOB);
    raw.extend_from_slice(&7u16.to_le_bytes());
    raw.extend_from_slice(b"unknown");
    raw.extend_from_slice(&[4, 1, 2, 3, 4]);
    push_emule_version_sentinel(&mut raw);

    let profile =
        decode_hello_answer_profile(&hello_answer_payload_with_raw_tags(2, &raw)).unwrap();
    assert!(profile.is_mule_hello);
}

#[test]
fn hello_rejects_truncated_variable_width_stock_tags() {
    for raw in [
        vec![0x80 | TAGTYPE_STRING, 0xF0, 4, 0, b'a', b'b', b'c'],
        vec![0x80 | 0x06, 0xF0, 16, 0, 0xAA, 0xBB],
        vec![0x80 | 0x07, 0xF0, 5, 0, 0, 0, 1, 2, 3, 4],
        vec![0x80 | 0x0A, 0xF0, 4, 1, 2, 3],
        {
            let mut raw = vec![0x80 | 0x26, 0xF0];
            raw.extend_from_slice(&[0x11; 21]);
            raw
        },
    ] {
        assert!(decode_hello_answer_profile(&hello_answer_payload_with_raw_tags(1, &raw)).is_err());
    }
}

#[test]
fn emule_info_answer_uses_expected_protocol_and_tag_count() {
    let packet = encode_emule_info_answer(41000);

    assert_eq!(packet[0], OP_EMULEPROT);
    assert_eq!(packet[5], OP_EMULEINFOANSWER);
    assert_eq!(packet[6], EMULE_VERSION_SHORT);
    assert_eq!(packet[7], EMULE_PROTOCOL_VERSION);
    assert_eq!(
        u32::from_le_bytes([packet[8], packet[9], packet[10], packet[11]]),
        7
    );
}

fn emule_info_u32_tag(packet: &[u8], name: u8) -> Option<u32> {
    let header = [TAGTYPE_UINT32, 0x01, 0x00, name];
    let offset = packet
        .windows(header.len())
        .position(|window| window == header)?;
    let value = packet.get(offset + header.len()..offset + header.len() + 4)?;
    Some(u32::from_le_bytes(value.try_into().unwrap()))
}

#[test]
fn encoded_hello_request_is_detected_as_mule_hello() {
    let packet = encode_hello_request(&Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x11; 16],
        client_id: 0x521B_5895,
        tcp_port: 41001,
        udp_port: 41000,
        server_ip: u32::from_le_bytes([176, 123, 2, 239]),
        server_port: 4232,
        connect_options: emule_connect_options(true),
        direct_udp_callback: false,
    });

    assert!(is_mule_hello(&packet[6..]).unwrap());
}

#[test]
fn oracle_server_callback_hello_is_detected_as_non_mule() {
    let payload = decode(
            "105d0e3efaf60e650d1f6f873e19326f635e67bc8236120200000097016553657276657289113c000000000000",
        )
        .unwrap();

    assert!(!is_mule_hello(&payload).unwrap());
}

#[test]
fn non_mule_hello_replies_with_emule_info_then_helloanswer() {
    let payload = decode(
            "105d0e3efaf60e650d1f6f873e19326f635e67bc8236120200000097016553657276657289113c000000000000",
        )
        .unwrap();
    let replies = build_hello_responses(
        &payload,
        &Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0x22; 16],
            client_id: 0x521B_5895,
            tcp_port: 41001,
            udp_port: 41000,
            server_ip: u32::from_le_bytes([176, 123, 2, 239]),
            server_port: 4232,
            connect_options: emule_connect_options(true),
            direct_udp_callback: false,
        },
    )
    .unwrap();

    assert_eq!(replies.len(), 2);
    assert_eq!(replies[0][0], OP_EMULEPROT);
    assert_eq!(replies[0][5], OP_EMULEINFO);
    assert_eq!(replies[1][0], OP_EDONKEYPROT);
    assert_eq!(replies[1][5], OP_HELLOANSWER);
}

#[test]
fn connect_options_request_and_support_crypt_layer() {
    assert_eq!(
        emule_connect_options(true),
        EMULE_CRYPT_SUPPORTS | EMULE_CRYPT_REQUESTS
    );
}

#[test]
fn connect_options_disable_crypt_layer_when_obfuscation_is_off() {
    assert_eq!(emule_connect_options(false), 0);
}

async fn enrich_test_hello_identity(
    identity: Ed2kHelloIdentity,
    server_state: &Arc<RwLock<Ed2kServerState>>,
    firewall: &Arc<Mutex<KadFirewallState>>,
    kad: KadHelloIdentityState,
) -> Ed2kHelloIdentity {
    enrich_hello_identity(identity, server_state, firewall, || {
        (kad, ReachabilitySnapshot::default())
    })
    .await
}

fn complete_hello_udp_probe(
    firewall: &mut KadFirewallState,
    binding: (Option<Ipv4Addr>, u64),
    verified_port: u16,
) {
    let helper = "203.0.113.10".parse().unwrap();
    let now = OffsetDateTime::now_utc();
    assert!(firewall.begin_udp_check_for_binding(
        [helper],
        [41000, verified_port],
        now,
        binding,
        tokio::time::Instant::now() + Duration::from_secs(30),
    ));
    assert!(matches!(
        firewall.record_firewall_udp_packet(helper, 0, verified_port, now),
        FirewallUdpPacketOutcome::Open(_)
    ));
}

#[tokio::test]
async fn peer_hello_uses_current_udp_proof_then_gateway_then_bound_port() {
    let authority = ReachabilityRuntimeAuthority::new();
    let reachability = authority.reader();
    let runtime = authority.begin_runtime();
    let writer = runtime.writer();
    writer.set_peer_confirmed_udp_port(51000);

    let base = Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0xAB; 16],
        client_id: 0,
        tcp_port: 41001,
        udp_port: 41000,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(true),
        direct_udp_callback: false,
    };
    let server_state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let ip = Ipv4Addr::new(192, 0, 2, 81);
    let binding = (Some(ip), 1);
    let mut firewall = KadFirewallState::default();
    complete_hello_udp_probe(&mut firewall, binding, 53000);
    let firewall = Arc::new(Mutex::new(firewall));

    for (binding, gateway_port, expected_port, expected_callback) in [
        (Some(binding), Some(45000), 53000, true),
        (Some((Some(ip), 2)), Some(45000), 45000, false),
        (
            Some((Some(Ipv4Addr::new(192, 0, 2, 82)), 1)),
            None,
            41000,
            false,
        ),
        (None, Some(45000), 45000, false),
    ] {
        writer.set_nat_mapped_ports(
            None,
            gateway_port.and_then(|port| NatPortGrant::new(port, None)),
        );
        let snapshot = reachability.snapshot();
        assert_eq!(snapshot.advertised_udp_port(41000), 51000);
        let identity = enrich_hello_identity(base.clone(), &server_state, &firewall, || {
            (
                KadHelloIdentityState {
                    running: binding.is_some(),
                    udp_probe_binding: binding,
                    ..KadHelloIdentityState::default()
                },
                snapshot,
            )
        })
        .await;

        assert_eq!(identity.udp_port, expected_port);
        assert_eq!(identity.direct_udp_callback, expected_callback);
    }
}

#[tokio::test]
async fn enrich_hello_identity_sets_direct_udp_callback_for_initial_kad_verdict() {
    let server_state = Arc::new(RwLock::new(Ed2kServerState {
        endpoint: Some(SocketAddr::from((Ipv4Addr::new(185, 237, 185, 226), 31031))),
        client_id: Some(0x0000_1234),
        connected: true,
        ..Ed2kServerState::default()
    }));
    let mut firewall = KadFirewallState::default();
    complete_hello_udp_probe(&mut firewall, (None, 1), 41000);
    let kad_firewall = Arc::new(Mutex::new(firewall));

    let identity = enrich_test_hello_identity(
        Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0xAB; 16],
            client_id: 0,
            tcp_port: 41001,
            udp_port: 41000,
            server_ip: 0,
            server_port: 0,
            connect_options: emule_connect_options(true),
            direct_udp_callback: false,
        },
        &server_state,
        &kad_firewall,
        KadHelloIdentityState {
            running: true,
            udp_probe_binding: Some((None, 1)),
            ..KadHelloIdentityState::default()
        },
    )
    .await;

    assert!(identity.direct_udp_callback);
    assert_eq!(identity.client_id, 0x0000_1234);
    assert_eq!(identity.server_ip, u32::from_le_bytes([185, 237, 185, 226]));
    assert_eq!(identity.server_port, 31031);
}

#[tokio::test]
async fn enrich_hello_identity_keeps_server_endpoint_zero_until_connected() {
    let server_state = Arc::new(RwLock::new(Ed2kServerState {
        endpoint: Some(SocketAddr::from((Ipv4Addr::new(185, 237, 185, 226), 31031))),
        connecting: true,
        ..Ed2kServerState::default()
    }));
    let kad_firewall = Arc::new(Mutex::new(KadFirewallState::default()));

    let identity = enrich_test_hello_identity(
        Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0xEF; 16],
            client_id: 0,
            tcp_port: 41001,
            udp_port: 41000,
            server_ip: 0,
            server_port: 0,
            connect_options: emule_connect_options(true),
            direct_udp_callback: false,
        },
        &server_state,
        &kad_firewall,
        KadHelloIdentityState::default(),
    )
    .await;

    assert_eq!(identity.server_ip, 0);
    assert_eq!(identity.server_port, 0);
}

#[tokio::test]
async fn enrich_hello_identity_advertises_direct_callback_using_kad_reachability() {
    let base = Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0xCD; 16],
        client_id: 0,
        tcp_port: 41001,
        udp_port: 41000,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(true),
        direct_udp_callback: false,
    };
    let high_id = 0x521B_5895;
    let low_id = 6;
    for (server_id, running, tcp_firewalled, udp_open, udp_verified, expected) in [
        (high_id, true, true, true, true, true),
        (low_id, true, false, true, true, false),
        (low_id, false, true, true, true, false),
        (low_id, true, true, false, true, false),
        (low_id, true, true, true, false, false),
    ] {
        let server_state = Arc::new(RwLock::new(Ed2kServerState {
            client_id: Some(server_id),
            connected: true,
            ..Ed2kServerState::default()
        }));
        let mut firewall = KadFirewallState::default();
        firewall.tcp_firewalled_verdict = Some(tcp_firewalled);
        let binding = (None, 1);
        if udp_open && udp_verified {
            complete_hello_udp_probe(&mut firewall, binding, 41000);
        } else if udp_verified {
            let helpers = [
                "203.0.113.11".parse().unwrap(),
                "203.0.113.12".parse().unwrap(),
            ];
            let now = OffsetDateTime::now_utc();
            assert!(firewall.begin_udp_check_for_binding(
                helpers,
                [41000],
                now,
                binding,
                tokio::time::Instant::now() + Duration::from_secs(30),
            ));
            for helper in helpers {
                firewall.record_udp_check_request_sent(helper);
                firewall.record_helper_test_failed(helper, "helper reported closed");
            }
            assert!(!firewall.finish_udp_check(now).unwrap().open);
        }
        let identity = enrich_test_hello_identity(
            base.clone(),
            &server_state,
            &Arc::new(Mutex::new(firewall)),
            KadHelloIdentityState {
                running,
                udp_probe_binding: running.then_some(binding),
                ..KadHelloIdentityState::default()
            },
        )
        .await;
        assert_eq!(identity.direct_udp_callback, expected);
        assert_eq!(identity.client_id, server_id);
    }
}

#[tokio::test]
async fn kad_open_identity_precedes_the_connected_server_assignment() {
    let server_endpoint = SocketAddr::from((Ipv4Addr::new(185, 237, 185, 226), 31031));
    let server_state = Arc::new(RwLock::new(Ed2kServerState {
        endpoint: Some(server_endpoint),
        client_id: Some(6),
        connected: true,
        ..Ed2kServerState::default()
    }));
    let mut firewall = KadFirewallState::default();
    firewall.tcp_firewalled_verdict = Some(false);
    let kad_firewall = Arc::new(Mutex::new(firewall));
    let base = Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0xA5; 16],
        client_id: 0,
        tcp_port: 41001,
        udp_port: 41000,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(true),
        direct_udp_callback: false,
    };

    let unknown_kad_ip = enrich_test_hello_identity(
        base.clone(),
        &server_state,
        &kad_firewall,
        KadHelloIdentityState {
            running: true,
            connected: true,
            ..KadHelloIdentityState::default()
        },
    )
    .await;
    assert_eq!(unknown_kad_ip.client_id, 0);
    assert_eq!(
        unknown_kad_ip.server_ip,
        u32::from_le_bytes([185, 237, 185, 226])
    );
    assert_eq!(unknown_kad_ip.server_port, server_endpoint.port());

    let public_ip = Ipv4Addr::new(198, 51, 100, 7);
    let known_kad_ip = enrich_test_hello_identity(
        base,
        &server_state,
        &kad_firewall,
        KadHelloIdentityState {
            running: true,
            connected: true,
            public_ip: Some(public_ip),
            ..KadHelloIdentityState::default()
        },
    )
    .await;
    assert_eq!(
        known_kad_ip.client_id,
        u32::from_le_bytes(public_ip.octets())
    );
}

#[tokio::test]
async fn kad_firewalled_identity_uses_the_server_then_the_stock_sentinel() {
    let server_state = Arc::new(RwLock::new(Ed2kServerState {
        client_id: Some(6),
        connected: true,
        ..Ed2kServerState::default()
    }));
    let mut firewall = KadFirewallState::default();
    firewall.tcp_firewalled_verdict = Some(true);
    let kad_firewall = Arc::new(Mutex::new(firewall));
    let base = Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x5A; 16],
        client_id: 0,
        tcp_port: 41001,
        udp_port: 41000,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(true),
        direct_udp_callback: false,
    };
    let kad_identity = KadHelloIdentityState {
        running: true,
        connected: true,
        ..KadHelloIdentityState::default()
    };

    let server_backed =
        enrich_test_hello_identity(base.clone(), &server_state, &kad_firewall, kad_identity).await;
    assert_eq!(server_backed.client_id, 6);

    {
        let mut state = server_state.write().await;
        state.connected = false;
        state.client_id = None;
    }
    let kad_only =
        enrich_test_hello_identity(base, &server_state, &kad_firewall, kad_identity).await;
    assert_eq!(kad_only.client_id, 1);
}

#[test]
fn hello_advertises_buddy_tags_when_firewalled_with_buddy() {
    let _guard = HELLO_TAG_COUNT_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let buddy_ip = std::net::Ipv4Addr::new(203, 0, 113, 50);
    let buddy_udp_port = 4665u16;
    set_hello_buddy_snapshot(Some(HelloBuddySnapshot {
        ip: buddy_ip,
        udp_port: buddy_udp_port,
    }));

    let packet = encode_hello_answer(&Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x33; 16],
        client_id: 0,
        tcp_port: 41001,
        udp_port: 41000,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(true),
        direct_udp_callback: false,
    });

    // Buddy IP and UDP port add two tags to the base HELLO.
    assert_eq!(
        u32::from_le_bytes([packet[28], packet[29], packet[30], packet[31]]),
        9,
        "buddy advertisement must add two hello tags"
    );

    let buddy_ip_header = [TAGTYPE_UINT32, 0x01, 0x00, CT_EMULE_BUDDYIP];
    let buddy_udp_header = [TAGTYPE_UINT32, 0x01, 0x00, CT_EMULE_BUDDYUDP];
    let buddy_ip_pos = packet
        .windows(buddy_ip_header.len())
        .position(|window| window == buddy_ip_header)
        .expect("CT_EMULE_BUDDYIP tag present");
    let buddy_udp_pos = packet
        .windows(buddy_udp_header.len())
        .position(|window| window == buddy_udp_header)
        .expect("CT_EMULE_BUDDYUDP tag present");

    // BUDDYIP value == the buddy octets read little-endian (network in_addr).
    let ip_value_off = buddy_ip_pos + buddy_ip_header.len();
    assert_eq!(
        u32::from_le_bytes(packet[ip_value_off..ip_value_off + 4].try_into().unwrap()),
        u32::from_le_bytes(buddy_ip.octets())
    );
    // BUDDYUDP low 16 bits == buddy UDP port; high 16 reserved zero.
    let udp_value_off = buddy_udp_pos + buddy_udp_header.len();
    assert_eq!(
        u32::from_le_bytes(packet[udp_value_off..udp_value_off + 4].try_into().unwrap()),
        u32::from(buddy_udp_port)
    );

    // When no buddy is held, neither endpoint tag is advertised.
    set_hello_buddy_snapshot(None);
    let plain = encode_hello_answer(&Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x33; 16],
        client_id: 0,
        tcp_port: 41001,
        udp_port: 41000,
        server_ip: 0,
        server_port: 0,
        connect_options: emule_connect_options(true),
        direct_udp_callback: false,
    });
    assert_eq!(
        u32::from_le_bytes([plain[28], plain[29], plain[30], plain[31]]),
        7
    );
    assert!(
        !plain
            .windows(buddy_ip_header.len())
            .any(|window| window == buddy_ip_header),
        "no buddy tag without a buddy"
    );
}
