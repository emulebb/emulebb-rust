use super::{SearchCriteria, encode_kad_search_expression, encode_search_request_with_criteria};
use crate::ed2k_server::{
    ConfiguredServerEntry, OP_SEARCHREQUEST, ResolvedServerEntry, SERVER_UDP_FLAG_EXT_GETFILES,
    SERVER_UDP_FLAG_LARGEFILES, encode_packet, encode_server_udp_datagram,
    encode_udp_search_request,
};
use emulebb_kad_proto::matches_restrictive_keyword_payload;
use std::net::Ipv4Addr;

fn criteria(extension: Option<&str>) -> SearchCriteria {
    SearchCriteria {
        extension: extension.map(str::to_owned),
        ..Default::default()
    }
}

#[test]
fn tcp_and_global_udp_send_only_the_final_extension() {
    let mut server = ResolvedServerEntry {
        entry: ConfiguredServerEntry::from_endpoint_text("192.0.2.1:4661").unwrap(),
        ip: Ipv4Addr::new(192, 0, 2, 1),
        udp_obfuscation_enabled: false,
    };
    // Complete expression bytes, including the FT_FILEFORMAT string leaf (0x04).
    let gz = b"\x00\x00\x01\x06\x00Sample\x02\x02\x00gz\x01\x00\x04".as_slice();
    let xz = b"\x00\x00\x01\x06\x00Sample\x02\x02\x00xz\x01\x00\x04".as_slice();
    let bz2 = b"\x00\x00\x01\x06\x00Sample\x02\x03\x00bz2\x01\x00\x04".as_slice();
    let plain = b"\x01\x06\x00Sample".as_slice();
    for (suffix, expected) in [
        (Some("tar.gz"), gz),
        (Some("tar.xz"), xz),
        (Some("tar.bz2"), bz2),
        (Some("gz"), gz),
        (Some(" ..Tar.gz "), gz),
        (Some("tar..gz"), gz),
        (Some("tar.gz."), plain),
        (Some("..."), plain),
        (Some(""), plain),
        (None, plain),
    ] {
        let criteria = criteria(suffix);
        for wide in [false, true] {
            let tree = encode_search_request_with_criteria("Sample", &criteria, wide).unwrap();
            let frame = encode_packet(OP_SEARCHREQUEST, &tree, false).unwrap();
            assert_eq!(frame[0], 0xe3);
            assert_eq!(frame[5], 0x16);
            assert_eq!(&frame[6..], expected, "TCP {suffix:?}, wide={wide}");
        }
        let extended = SERVER_UDP_FLAG_EXT_GETFILES;
        for (flags, header) in [
            (0, b"\xe3\x98".as_slice()),
            (extended, b"\xe3\x92".as_slice()),
            (
                extended | SERVER_UDP_FLAG_LARGEFILES,
                b"\xe3\x90\x01\x00\x00\x00\x89\x0e\x01".as_slice(),
            ),
        ] {
            server.entry.udp_flags = flags;
            let wide = flags & SERVER_UDP_FLAG_LARGEFILES != 0;
            let tree = encode_search_request_with_criteria("Sample", &criteria, wide).unwrap();
            let (opcode, body) = encode_udp_search_request(&server, &tree);
            let (_, datagram) = encode_server_udp_datagram(&server, opcode, &body);
            assert_eq!(
                datagram,
                [header, expected].concat(),
                "UDP {suffix:?}, flags={flags}"
            );
        }
        assert_eq!(criteria.extension.as_deref(), suffix);
    }
}

#[test]
fn kad_keeps_the_original_compound_format_and_final_extension_matching() {
    let compound = encode_kad_search_expression("Sample", &criteria(Some(".tar.gz"))).unwrap();
    assert_eq!(
        compound,
        b"\x00\x00\x01\x06\x00Sample\x02\x06\x00tar.gz\x01\x00\x04"
    );
    let single = encode_kad_search_expression("Sample", &criteria(Some("gz"))).unwrap();
    for name in ["Sample.tar.GZ", "Sample.gz"] {
        assert!(!matches_restrictive_keyword_payload(name, &[], &compound));
        assert!(matches_restrictive_keyword_payload(name, &[], &single));
    }
}
