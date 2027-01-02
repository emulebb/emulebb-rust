use super::{
    decode_hello_answer_profile, decode_hello_profile, hello_answer_payload_with_raw_tags,
};
use crate::ed2k_tcp::hello::ClientIdChangeReader::{self, AMuleGit320, Stock072a};

// The two SendHelloTypePacket layouts, independent of our own advertisement.
fn tags(reader: ClientIdChangeReader) -> Vec<Vec<u8>> {
    let mut tags = vec![
        vec![2, 1, 0, 0x01, 1, 0, b'A'],
        vec![3, 1, 0, 0x11, 0x3c, 0, 0, 0],
        vec![3, 1, 0, 0xf9, 0x40, 0x12, 0, 0],
    ];
    match reader {
        Stock072a => tags.extend([
            vec![3, 1, 0, 0xfa, 0x12, 0x42, 0x13, 0x34],
            vec![3, 1, 0, 0xfe, 0x38, 0x2c, 0, 0],
            vec![3, 1, 0, 0xfb, 0, 0x20, 1, 0],
        ]),
        AMuleGit320 => tags.extend([
            vec![3, 1, 0, 0xfb, 0, 8, 6, 3],
            vec![3, 1, 0, 0xfa, 0x12, 0x32, 0x13, 0x34],
            vec![3, 1, 0, 0xfe, 0x38, 0x0c, 0, 0],
            vec![3, 1, 0, 0xef, 1, 0, 0, 0],
            vec![3, 1, 0, 0xaa, 0x21, 0x10, 0, 0],
            b"\x02\x01\0\x55\x09\0aMule GIT".to_vec(),
        ]),
    }
    tags
}

fn answer(tags: &[Vec<u8>]) -> Vec<u8> {
    hello_answer_payload_with_raw_tags(tags.len().try_into().unwrap(), &tags.concat())
}

fn assert_reader(tags: &[Vec<u8>], expected: Option<ClientIdChangeReader>) {
    let answer = answer(tags);
    let mut request = vec![16];
    request.extend_from_slice(&answer);
    for profile in [
        decode_hello_profile(&request).unwrap(),
        decode_hello_answer_profile(&answer).unwrap(),
    ] {
        assert_eq!(profile.client_id_change_reader, expected);
    }
}

#[test]
fn client_id_change_accepts_only_reviewed_hello_software() {
    for reader in [Stock072a, AMuleGit320] {
        let mut hello = tags(reader);
        assert_reader(&hello, Some(reader));
        // Neither callback nor transport options qualify the reader.
        for tag in &mut hello {
            if matches!(tag[3], 0xfe | 0xaa) {
                tag[4..].fill(0);
            }
        }
        hello.splice(
            3..3,
            [
                vec![3, 1, 0, 0xfc, 192, 0, 2, 9],
                vec![3, 1, 0, 0xfd, 0x40, 0x12, 0, 0],
            ],
        );
        assert_reader(&hello, Some(reader));
    }
}

#[test]
fn client_id_change_does_not_inherit_permissive_version_decoding() {
    for reader in [Stock072a, AMuleGit320] {
        let mut hello = tags(reader);
        let index = hello.iter().position(|tag| tag[3] == 0xfb).unwrap();
        let version = hello[index].clone();
        hello[index][0] = 4; // FLOAT32 with identical bits
        let decoded = decode_hello_answer_profile(&answer(&hello)).unwrap();
        assert!(decoded.is_mule_hello);
        assert_eq!(
            decoded.emule_version_tag,
            Some(u32::from_le_bytes(version[4..].try_into().unwrap()))
        );
        assert_reader(&hello, None);
        hello.insert(index + 1, version.clone()); // valid tag after a float
        assert_reader(&hello, None);
        hello[index] = version; // identical duplicates
        assert_reader(&hello, None);
        hello.remove(index);
        hello[index][4] = 1; // same displayed version, different build
        assert_reader(&hello, None);
        hello.remove(index);
        assert_reader(&hello, None);
    }
}

#[test]
fn client_id_change_rejects_mods_extra_tags_and_trailers() {
    let mut amule = tags(AMuleGit320);
    let marker = amule.pop().unwrap();
    assert_reader(&amule, None);
    amule.push(b"\x02\x01\0\x55\x09\0aMule Mod".to_vec());
    assert_reader(&amule, None);
    amule.push(marker.clone());
    assert_reader(&amule, None);
    for extra in [
        marker,
        vec![3, 1, 0, 0xaa, 0, 0x10, 0, 0],
        vec![3, 1, 0, 0xf0, 0, 0, 0, 0],
    ] {
        let mut stock = tags(Stock072a);
        stock.push(extra);
        assert_reader(&stock, None);
    }
    let mut payload = answer(&tags(Stock072a));
    payload.extend_from_slice(b"MLDK");
    let decoded = decode_hello_answer_profile(&payload).unwrap();
    assert!(decoded.stock_software.has_mldonkey_trailer());
    assert_eq!(decoded.client_id_change_reader, None);
}

#[test]
fn client_id_change_ignores_nonstandard_hello_encodings() {
    let mut stock = tags(Stock072a);
    let mut payload = answer(&stock);
    let unprefixed = decode_hello_profile(&payload).unwrap();
    assert!(unprefixed.is_mule_hello);
    assert_eq!(unprefixed.client_id_change_reader, None);
    payload[..16].fill(0);
    assert_eq!(
        decode_hello_answer_profile(&payload)
            .unwrap()
            .client_id_change_reader,
        None
    );
    let version = stock.last_mut().unwrap();
    version[0] |= 0x80;
    version.drain(1..3);
    assert!(
        decode_hello_answer_profile(&answer(&stock))
            .unwrap()
            .is_mule_hello
    );
    assert_reader(&stock, None);
}

#[tokio::test]
async fn client_id_change_uses_the_established_stream_once_and_preserves_the_next_frame() {
    use crate::{
        ed2k_server::Ed2kServerState,
        ed2k_tcp::{
            EMULE_CRYPT_REQUESTS, EMULE_CRYPT_SUPPORTS, Ed2kHelloIdentity,
            Ed2kPeerConnectionOrigin, Ed2kPeerDispatcher, Ed2kTransport, OP_CHANGE_CLIENT_ID,
            OP_EDONKEYPROT, OP_EMULEPROT, OP_HELLO, OP_HELLOANSWER, OP_PUBLICIP_ANSWER,
            OP_PUBLICIP_REQ, codec::encode_packet, decode_public_ip_answer_payload,
            encode_hello_request, encode_public_ip_answer,
        },
        networking::{EgressBinding, EgressRoute},
        reachability::ReachabilityRuntimeAuthority,
    };
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::Arc,
        time::Duration,
    };
    use tokio::{net::TcpListener, sync::RwLock};

    for (reader, encrypted) in [(Stock072a, false), (AMuleGit320, true)] {
        let authority = ReachabilityRuntimeAuthority::new();
        let runtime = authority.begin_runtime();
        let mut server = runtime.writer().begin_server_session().unwrap();
        server.activate();
        let server_ip = Ipv4Addr::new(203, 0, 113, 11);
        let seen = Ipv4Addr::new(198, 51, 100, 20);
        let flags = if encrypted {
            EMULE_CRYPT_SUPPORTS | EMULE_CRYPT_REQUESTS
        } else {
            0
        };
        let sent = Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0x41; 16],
            client_id: 12345,
            tcp_port: 4662,
            udp_port: 4672,
            server_ip: u32::from_le_bytes(server_ip.octets()),
            server_port: 4661,
            connect_options: flags,
            direct_udp_callback: false,
        };
        let state = Arc::new(RwLock::new(Ed2kServerState {
            connected: true,
            endpoint: Some(SocketAddr::from((server_ip, sent.server_port))),
            login_callback: Some(authority.reader().callback_endpoint(sent.tcp_port)),
            session_generation: 42,
            client_id: Some(sent.client_id),
            ..Default::default()
        }));
        server
            .writer()
            .publish_peer_assignment(42, Some(sent.client_id));
        let greeting = answer(&tags(reader));
        let peer_hash = decode_hello_answer_profile(&greeting)
            .unwrap()
            .identity
            .user_hash;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let remote = listener.local_addr().unwrap();
        let outgoing = async {
            let mut stream = Ed2kTransport::connect_outgoing(
                "promotion",
                EgressBinding::new(Ipv4Addr::LOCALHOST, EgressRoute::DirectSystemRoute),
                remote,
                flags,
                Some(peer_hash),
                Some(flags),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            stream
                .write_all(&encode_hello_request(&sent))
                .await
                .unwrap();
            stream
        };
        let incoming = async {
            let (stream, _) = listener.accept().await.unwrap();
            Ed2kTransport::accept(stream, Some(peer_hash))
                .await
                .unwrap()
        };
        let (stream, mut peer) = tokio::join!(outgoing, incoming);
        let mut dispatcher = Ed2kPeerDispatcher::new(
            stream,
            remote,
            Ed2kPeerConnectionOrigin::OutboundEstablished,
        );
        assert_eq!(
            dispatcher.mode() == crate::ed2k_tcp::Ed2kTransportMode::Obfuscated,
            encrypted
        );
        assert_eq!(peer.read_packet().await.unwrap().unwrap().opcode, OP_HELLO);
        peer.write_all(&encode_packet(OP_EDONKEYPROT, OP_HELLOANSWER, &greeting))
            .await
            .unwrap();
        let packet = dispatcher.read_packet().await.unwrap().unwrap();
        let profile = decode_hello_answer_profile(&packet.payload).unwrap();
        dispatcher
            .learned_hello(&sent, &profile, Some(&state))
            .await;
        dispatcher
            .complete_address_check("promotion", seen)
            .await
            .unwrap();
        let high = u32::from_le_bytes(seen.octets());
        state.write().await.client_id = Some(high);
        server.writer().set_server_public_ip(seen);
        server.writer().publish_peer_assignment(42, Some(high));
        let command = tokio::time::timeout(Duration::from_secs(2), dispatcher.wait_for_input())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        dispatcher.send_command("promotion", command).await.unwrap();
        let ask = peer.read_packet().await.unwrap().unwrap();
        assert_eq!((ask.protocol, ask.opcode), (OP_EMULEPROT, OP_PUBLICIP_REQ));
        assert!(ask.payload.is_empty());
        peer.write_all(&encode_public_ip_answer(seen))
            .await
            .unwrap();
        let reply = dispatcher.read_packet().await.unwrap().unwrap();
        assert_eq!(reply.opcode, OP_PUBLICIP_ANSWER);
        let observed = decode_public_ip_answer_payload(&reply.payload).unwrap();
        for _ in 0..2 {
            dispatcher
                .complete_address_check("promotion", observed)
                .await
                .unwrap();
        }
        dispatcher
            .write_all(&encode_packet(OP_EDONKEYPROT, 0x58, b"next"))
            .await
            .unwrap();
        let update = peer.read_packet().await.unwrap().unwrap();
        assert_eq!(
            (update.protocol, update.opcode),
            (OP_EDONKEYPROT, OP_CHANGE_CLIENT_ID)
        );
        assert_eq!(update.payload, [198, 51, 100, 20, 203, 0, 113, 11]);
        let next = peer.read_packet().await.unwrap().unwrap();
        assert_eq!(next.payload, b"next");
    }
}
