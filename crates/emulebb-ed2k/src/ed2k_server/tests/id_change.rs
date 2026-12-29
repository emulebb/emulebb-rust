use super::*;

const HIGH_ID: u32 = 0x0102_0304;
const LISTENER: u16 = 4777;

fn assignment(client_id: u32, flags: u32, port: u32) -> Ed2kPacket {
    let mut packet = id_change_packet(client_id, flags, Some(Ipv4Addr::new(198, 51, 100, 9)));
    packet.payload.extend_from_slice(&port.to_le_bytes());
    packet.payload.extend_from_slice(&5555_u32.to_le_bytes());
    packet
}

#[test]
fn listener_is_the_complete_fifth_word_and_does_not_alias_either_neighbor() {
    let payload = assignment(HIGH_ID, SERVER_TCP_FLAG_TCPOBFUSCATION, u32::from(LISTENER)).payload;
    for len in 0..=payload.len() {
        let decoded = decode_id_change_payload(&payload[..len]);
        if len < 4 {
            assert!(decoded.is_err());
            continue;
        }
        let decoded = decoded.unwrap();
        assert_eq!(decoded.client_id, HIGH_ID);
        assert_eq!(
            decoded.server_flags,
            (len >= 8).then_some(SERVER_TCP_FLAG_TCPOBFUSCATION)
        );
        assert_eq!(
            decoded.reported_client_ip,
            (len >= 16).then_some(Ipv4Addr::new(198, 51, 100, 9))
        );
        assert_eq!(
            decoded.obfuscation_tcp_port,
            (len >= 20).then_some(LISTENER)
        );
    }
    for (word, expected) in [
        (0, None),
        (1, Some(1)),
        (65_535, Some(u16::MAX)),
        (65_536, None),
        (65_537, None),
        (u32::MAX, None),
    ] {
        let packet = assignment(HIGH_ID, SERVER_TCP_FLAG_TCPOBFUSCATION, word);
        assert_eq!(
            decode_id_change_payload(&packet.payload)
                .unwrap()
                .obfuscation_tcp_port,
            expected
        );
    }
}

#[tokio::test]
async fn rejected_retired_and_stale_logins_cannot_promote_a_listener() {
    enum Rejection {
        Zero,
        Retired,
        Stale,
    }
    for rejection in [Rejection::Zero, Rejection::Retired, Rejection::Stale] {
        let (mut session, _peer, mut events, mut context, authority) =
            connected_id_change_fixture().await;
        context.hello_identity.connect_options = emule_connect_options(true);
        let reachability = active_server_reachability(&authority);
        let _replacement = matches!(rejection, Rejection::Stale).then(|| authority.begin_runtime());
        if matches!(rejection, Rejection::Retired) {
            let (activation, owner) = ServerSessionActivation::pending();
            context.activation = activation;
            owner.retire();
        }
        let zero = matches!(rejection, Rejection::Zero);
        context.tcp_history.record_dial(&session.directory_key);
        let packet = assignment(
            if zero { 0 } else { HIGH_ID },
            SERVER_TCP_FLAG_TCPOBFUSCATION,
            u32::from(LISTENER),
        );
        let result =
            handle_server_packet(&mut session, packet, &context, &reachability.writer, false).await;
        assert_eq!(result.is_ok(), zero);
        assert!(events.try_recv().is_err());
        assert_eq!(session.state.read().await.server_obfuscation_port_tcp, None);
        let mut row = ConfiguredServerEntry::from_endpoint_text(&session.directory_key).unwrap();
        context.tcp_history.apply(std::slice::from_mut(&mut row));
        assert!(row.tried_tcp_obfuscation);
        assert_eq!(row.obfuscation_port_tcp, 0);
    }
}

#[tokio::test]
async fn listener_requires_local_and_remote_support_and_preserves_known_ports() {
    for (enabled, flags, port, known) in [
        (
            false,
            SERVER_TCP_FLAG_TCPOBFUSCATION,
            u32::from(LISTENER),
            None,
        ),
        (true, 0, u32::from(LISTENER), None),
        (true, SERVER_TCP_FLAG_TCPOBFUSCATION, 0, None),
        (true, SERVER_TCP_FLAG_TCPOBFUSCATION, 65_537, None),
        (
            true,
            SERVER_TCP_FLAG_TCPOBFUSCATION,
            u32::from(LISTENER),
            Some(4999),
        ),
    ] {
        let (mut session, _peer, mut events, mut context, authority) =
            connected_id_change_fixture().await;
        context.hello_identity.connect_options = emule_connect_options(enabled);
        session.state.write().await.server_obfuscation_port_tcp = known;
        let reachability = active_server_reachability(&authority);
        handle_server_packet(
            &mut session,
            assignment(HIGH_ID, flags, port),
            &context,
            &reachability.writer,
            false,
        )
        .await
        .unwrap();
        assert!(matches!(
            events.try_recv().unwrap(),
            Ed2kServerListEvent::ConnectSucceeded {
                obfuscation_tcp_port: None,
                ..
            }
        ));
        assert!(events.try_recv().is_err());
        assert_eq!(
            session.state.read().await.server_obfuscation_port_tcp,
            known
        );
    }
}

#[tokio::test]
async fn duplicate_id_change_can_fill_a_missing_listener_once_and_short_status_preserves_it() {
    let (mut session, _peer, mut events, mut context, authority) =
        connected_id_change_fixture().await;
    context.hello_identity.connect_options = emule_connect_options(true);
    let reachability = active_server_reachability(&authority);
    for word in [0, u32::from(LISTENER), u32::from(LISTENER), 0] {
        handle_server_packet(
            &mut session,
            assignment(HIGH_ID, SERVER_TCP_FLAG_TCPOBFUSCATION, word),
            &context,
            &reachability.writer,
            false,
        )
        .await
        .unwrap();
    }
    assert!(matches!(
        events.try_recv().unwrap(),
        Ed2kServerListEvent::ConnectSucceeded {
            obfuscation_tcp_port: None,
            ..
        }
    ));
    assert_eq!(
        events.try_recv().unwrap(),
        Ed2kServerListEvent::TcpListenerAdvertised {
            endpoint: session.directory_key.clone(),
            port: LISTENER,
        }
    );
    assert!(events.try_recv().is_err());
    let challenge = 0x55aa_0001_u32;
    let mut pending = Some(challenge);
    let mut server = test_server(0, 0);
    let packet = ServerUdpPacket {
        opcode: OP_GLOBSERVSTATRES,
        payload: [
            challenge.to_le_bytes(),
            12_u32.to_le_bytes(),
            99_u32.to_le_bytes(),
        ]
        .concat(),
        evidence: Ed2kServerUdpEvidence::new(
            1,
            Ed2kServerUdpTransport::Plaintext,
            server.base_endpoint(),
        ),
    };
    let mut state = session.state.write().await;
    handle_background_udp_packet(
        &mut server,
        &packet,
        &mut state,
        &mut pending,
        None,
        0,
        None,
    );
    assert!(pending.is_none());
    assert_eq!(state.server_users, Some(12));
    assert_eq!(state.server_obfuscation_port_tcp, Some(LISTENER));
}

#[test]
fn confirmed_dial_wins_before_the_directory_catches_up() {
    let history = crate::ed2k_server::obfuscation::ServerTcpHistory::default();
    let mut server = test_server(0, 0);
    let key = server.entry.base_endpoint_text();
    history.record_dial(&key);
    assert!(history.record_advertised(&key, LISTENER));
    history.record_accepted(&key, 4999);
    assert!(!history.record_advertised(&key, LISTENER));
    history.apply(std::slice::from_mut(&mut server.entry));
    assert_eq!(server.transport_endpoint(true).port(), 4999);
    assert_eq!(server.transport_endpoint(false), server.base_endpoint());
}
