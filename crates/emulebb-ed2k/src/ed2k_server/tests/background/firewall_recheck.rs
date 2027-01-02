//! Controlled server sockets. Login, assignment, listener proof and publication
//! ownership are observed separately. No external server or gateway is used.
use super::*;
use crate::ed2k_server::{OP_RECHECKFIREWALL, SERVER_TCP_FLAG_FIREWALL_RECHECK};
use crate::reachability::NatPortGrant;

const LOW: u32 = 73;
const HIGH: u32 = u32::from_le_bytes([198, 51, 100, 8]);

async fn send_assignment(stream: &mut TcpStream, id: u32, flags: u32) {
    let mut payload = id_change_packet(id, flags, Some(ipv4_from_client_id(HIGH))).payload;
    // The server's obfuscation listener and the optional sixth word must
    // never become our advertised peer port.
    payload.extend_from_slice(&4777u32.to_le_bytes());
    payload.extend_from_slice(&4888u32.to_le_bytes());
    stream
        .write_all(&encode_packet(OP_IDCHANGE, &payload, false).unwrap())
        .await
        .unwrap();
}

async fn barrier(stream: &mut TcpStream, context: &BackgroundTestContext, users: u32) {
    let mut status = users.to_le_bytes().to_vec();
    status.extend_from_slice(&101u32.to_le_bytes());
    stream
        .write_all(&encode_packet(OP_SERVERSTATUS, &status, false).unwrap())
        .await
        .unwrap();
    while context.state.read().await.server_users != Some(users) {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn firewall_recheck_only_literal_offers_need_a_paced_endpoint_refresh() {
    let (mut session, _stream) = connected_background_test_session().await;
    session.configure_offer_files_capability(false);
    session.login_accepted = true;
    session.server_flags = Some(SERVER_TCP_FLAG_FIREWALL_RECHECK | SERVER_TCP_FLAG_COMPRESSION);
    let hash = [0x53; 16];
    session.offer_files_published_hashes.insert(hash);
    session.offer_files_distinct_published_hashes.insert(hash);
    session.offer_files_catalog_cursor = 7;
    let sent = std::time::Instant::now();
    session.offer_files_sent_at = Some(sent);
    session.refresh_listener_offers();
    assert!(session.offer_files_published_hashes.contains(&hash));
    assert!(!session.offer_files_publish_requested);
    session.server_flags = Some(SERVER_TCP_FLAG_FIREWALL_RECHECK);
    session.refresh_listener_offers();
    assert!(!session.offer_files_published_hashes.contains(&hash));
    assert!(
        session
            .offer_files_distinct_published_hashes
            .contains(&hash)
    );
    assert_eq!(session.offer_files_catalog_cursor, 7);
    assert!(session.offer_files_publish_requested);
    assert_eq!(session.offer_files_sent_at, Some(sent));
    assert!(session.offer_files_next_publish_at.unwrap() > sent);
}

#[tokio::test]
async fn firewall_recheck_promotes_the_selected_socket_without_replaying_startup_or_search() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let server = background_test_server(listener.local_addr().unwrap());
    let mut context = background_test_context(Arc::default(), Duration::from_secs(5));
    context.session.offer_files_capability_enabled = false;
    context
        .shared_catalog
        .write()
        .await
        .push(background_offer_file());
    let (events, mut history) = ed2k_server_list_event_channel();
    context.session.server_list_events = Some(events);
    let candidates = background_tcp_candidates(&server, &context);
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    context.session.probes = Arc::clone(&inbox.probes);
    let inbox = Arc::new(Mutex::new(inbox));
    let runtime = context.reachability_authority.begin_runtime();
    let writer = runtime.writer();
    let mut lease = writer.begin_server_session().unwrap();
    lease.activate();
    let route = lease.writer();
    let session = run_one_server_session(&candidates, &context, &inbox, &route, None);
    let peer = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_login_request(&mut stream).await;
        let endpoint = || {
            context
                .public_ip
                .callback_endpoint(context.hello_identity.tcp_port)
        };
        assert_eq!(handle.probes.issued(), [endpoint()]);
        send_assignment(&mut stream, LOW, SERVER_TCP_FLAG_FIREWALL_RECHECK).await;
        let (opcode, offer) = read_client_frame(&mut stream).await;
        assert!(handle.probes.issued().is_empty());
        assert_eq!(opcode, OP_OFFERFILES);
        assert_eq!(&offer[20..26], &[0; 6]);
        let hash = Ed2kHash(offer[4..20].try_into().unwrap());
        let initial = context.state.read().await.clone();
        assert_eq!(initial.assigned_low_id(), Some(true));
        let published = initial.offer_files_publication.status(&hash).unwrap();
        let cancel = CancellationToken::new();
        let lookup = search_source_via_background_session(
            &handle,
            hash,
            1234,
            Duration::from_secs(5),
            &cancel,
        );
        let respond = async {
            let (opcode, request) = read_client_frame(&mut stream).await;
            assert_eq!(opcode, OP_GETSOURCES);
            assert_eq!(&request[..16], &hash.0);
            writer.set_nat_mapped_ports(NatPortGrant::new(4662, None), None);
            assert_eq!(
                read_client_frame(&mut stream).await,
                (OP_RECHECKFIREWALL, vec![0x36, 0x12])
            );
            assert_eq!(handle.probes.issued(), [endpoint()]);
            send_assignment(&mut stream, HIGH, SERVER_TCP_FLAG_FIREWALL_RECHECK).await;
            let mut reply = hash.0.to_vec();
            reply.push(0);
            stream
                .write_all(&encode_packet(OP_FOUNDSOURCES, &reply, false).unwrap())
                .await
                .unwrap();
        };
        let (result, ()) = tokio::join!(lookup, respond);
        assert!(result.unwrap().is_empty());
        assert!(handle.probes.issued().is_empty());
        let current = context.state.read().await.clone();
        assert_eq!(current.session_generation, initial.session_generation);
        assert_eq!(current.client_id, Some(HIGH));
        assert_eq!(current.tcp_firewalled(), Some(false));
        assert_eq!(current.login_callback.unwrap().tcp_port(), 4662);
        assert_eq!(
            current.offer_files_publication.status(&hash),
            Some(published)
        );
        assert!(matches!(
            history.try_recv(),
            Ok(Ed2kServerListEvent::ConnectSucceeded { .. })
        ));
        assert!(history.try_recv().is_err());
        context.session_cancel.cancel();
        stream
    };
    let (result, _stream) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(session, peer)
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap(), ServerSessionExit::ContinueOrder);
}

#[derive(Clone, Copy)]
enum Reply {
    SameHigh,
    RetiredPort,
    Silent,
}

#[tokio::test]
async fn firewall_recheck_high_id_move_requires_independent_listener_evidence() {
    check_move(Reply::SameHigh).await;
}

#[tokio::test]
async fn firewall_recheck_late_id_after_rotation_does_not_assign_the_next_listener() {
    check_move(Reply::RetiredPort).await;
}

#[tokio::test]
async fn firewall_recheck_silent_server_retains_the_selected_connection() {
    check_move(Reply::Silent).await;
}

async fn check_move(reply: Reply) {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let server = background_test_server(listener.local_addr().unwrap());
    let mut context = background_test_context(Arc::default(), Duration::from_secs(300));
    context.session.offer_files_capability_enabled = false;
    let candidates = background_tcp_candidates(&server, &context);
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let inbox = Arc::new(Mutex::new(inbox));
    let runtime = context.reachability_authority.begin_runtime();
    let writer = runtime.writer();
    let mut lease = writer.begin_server_session().unwrap();
    lease.activate();
    let route = lease.writer();
    let session = run_one_server_session(&candidates, &context, &inbox, &route, None);
    let peer = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        read_login_request(&mut stream).await;
        let first = if matches!(reply, Reply::SameHigh) {
            HIGH
        } else {
            LOW
        };
        send_assignment(&mut stream, first, SERVER_TCP_FLAG_FIREWALL_RECHECK).await;
        barrier(&mut stream, &context, 123).await;
        let initial = context.state.read().await.clone();
        writer.set_nat_mapped_ports(NatPortGrant::new(4662, None), None);
        assert_eq!(
            read_client_frame(&mut stream).await,
            (OP_RECHECKFIREWALL, vec![0x36, 0x12])
        );
        match reply {
            Reply::SameHigh => {
                send_assignment(&mut stream, HIGH, SERVER_TCP_FLAG_FIREWALL_RECHECK).await
            }
            Reply::RetiredPort => {
                writer.set_nat_mapped_ports(NatPortGrant::new(4663, None), None);
                send_assignment(&mut stream, HIGH, SERVER_TCP_FLAG_FIREWALL_RECHECK).await;
            }
            Reply::Silent => {
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(31)).await;
                tokio::task::yield_now().await;
                tokio::time::resume();
            }
        }
        barrier(&mut stream, &context, 124).await;
        let current = context.state.read().await.clone();
        assert_eq!(current.session_generation, initial.session_generation);
        assert_eq!(
            current.client_id,
            Some(if matches!(reply, Reply::Silent) {
                LOW
            } else {
                HIGH
            })
        );
        assert_eq!(current.tcp_firewalled(), None);
        assert_eq!(current.login_callback, initial.login_callback);
        if matches!(reply, Reply::SameHigh) {
            let endpoint = context
                .public_ip
                .callback_endpoint(context.hello_identity.tcp_port);
            writer.record_tcp_verification(&endpoint, true);
            while context.state.read().await.login_callback.as_ref() != Some(&endpoint) {
                tokio::task::yield_now().await;
            }
            assert_eq!(context.state.read().await.tcp_firewalled(), Some(false));
        }
        context
            .shared_catalog
            .write()
            .await
            .push(background_offer_file());
        crate::ed2k_server::publish_shared_catalog_via_background_session(
            &handle,
            Duration::from_secs(2),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        let (opcode, offer) = read_client_frame(&mut stream).await;
        assert_eq!(opcode, OP_OFFERFILES);
        if matches!(reply, Reply::SameHigh) {
            assert_eq!(&offer[20..24], &HIGH.to_le_bytes());
            assert_eq!(&offer[24..26], &4662_u16.to_le_bytes());
        } else {
            assert_eq!(&offer[20..26], &[0; 6]);
        }
        context.session_cancel.cancel();
        stream
    };
    let (result, _stream) = tokio::time::timeout(Duration::from_secs(42), async {
        tokio::join!(session, peer)
    })
    .await
    .unwrap();
    assert_eq!(result.unwrap(), ServerSessionExit::ContinueOrder);
}

#[tokio::test]
async fn firewall_recheck_fresh_legacy_login_forgets_feature_and_defers_until_search_finishes() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let server = background_test_server(listener.local_addr().unwrap());
    let mut context = background_test_context(Arc::default(), Duration::from_secs(5));
    context.session.offer_files_capability_enabled = false;
    for modern in [true, false] {
        context.session.session_cancel = CancellationToken::new();
        let candidates = background_tcp_candidates(&server, &context);
        let (handle, inbox) = new_ed2k_server_search_channel(1);
        let inbox = Arc::new(Mutex::new(inbox));
        let runtime = context.reachability_authority.begin_runtime();
        let writer = runtime.writer();
        let mut lease = writer.begin_server_session().unwrap();
        lease.activate();
        let route = lease.writer();
        let session = run_one_server_session(&candidates, &context, &inbox, &route, None);
        let peer = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_login_request(&mut stream).await;
            if !modern {
                // A rejected ID and the adjacent 0x0040_0000 probe flag cannot negotiate this check.
                send_assignment(&mut stream, 0, SERVER_TCP_FLAG_FIREWALL_RECHECK).await;
            }
            let flags = if modern {
                SERVER_TCP_FLAG_FIREWALL_RECHECK
            } else {
                0x0040_0000
            };
            send_assignment(&mut stream, LOW, flags).await;
            barrier(&mut stream, &context, 301).await;
            let endpoint = context
                .public_ip
                .callback_endpoint(context.hello_identity.tcp_port);
            if modern {
                writer.record_tcp_verification(&endpoint, true);
                assert_eq!(
                    read_client_frame(&mut stream).await,
                    (
                        OP_RECHECKFIREWALL,
                        endpoint.tcp_port().to_le_bytes().to_vec()
                    )
                );
                context.session_cancel.cancel();
            } else {
                let hash = Ed2kHash([0x73; 16]);
                let cancel = CancellationToken::new();
                let lookup = search_source_via_background_session(
                    &handle,
                    hash,
                    1234,
                    Duration::from_secs(5),
                    &cancel,
                );
                let respond = async {
                    assert_eq!(read_client_frame(&mut stream).await.0, OP_GETSOURCES);
                    writer.record_tcp_verification(&endpoint, true);
                    barrier(&mut stream, &context, 302).await;
                    let mut reply = hash.0.to_vec();
                    reply.push(0);
                    stream
                        .write_all(&encode_packet(OP_FOUNDSOURCES, &reply, false).unwrap())
                        .await
                        .unwrap();
                };
                let (result, ()) = tokio::join!(lookup, respond);
                assert!(result.unwrap().is_empty());
                assert_eq!(
                    stream.read(&mut [0u8; 1]).await.unwrap(),
                    0,
                    "legacy session received a recheck"
                );
            }
            stream
        };
        let (result, _stream) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(session, peer)
        })
        .await
        .unwrap();
        assert_eq!(
            result.unwrap(),
            if modern {
                ServerSessionExit::ContinueOrder
            } else {
                ServerSessionExit::CallbackPortChanged
            }
        );
    }
}
