use super::super::service::TransferReaskInfo;
use super::*;
use crate::reachability::{ReachabilityRuntimeAuthority, ReachabilityRuntimeLease};

fn admitted_job(hash: Ed2kHash) -> (emulebb_metadata::MetadataStore, emulebb_metadata::JobToken) {
    let store = emulebb_metadata::MetadataStore::in_memory().unwrap();
    let token = store
        .admit_download_job(&emulebb_metadata::DownloadJobRequest {
            file_hash: hash.to_string(),
            display_name: "reask.bin".to_owned(),
            expected_size_bytes: Some(16),
            category_id: None,
            intent: emulebb_metadata::DownloadIntent::Started,
            piece_size: crate::ed2k_transfer::ED2K_PART_SIZE,
        })
        .unwrap()
        .job
        .token;
    (store, token)
}

fn service() -> (ReaskService, ReachabilityRuntimeLease) {
    let authority = ReachabilityRuntimeAuthority::new();
    let public_ip = authority.reader();
    let lease = authority.begin_runtime();
    lease
        .writer()
        .set_fallback_public_ip(std::net::Ipv4Addr::new(203, 0, 113, 9));
    (ReaskService::new([0x10; 16], 4, public_ip), lease)
}

#[tokio::test]
async fn retirement_receipt_removes_only_its_execution_sources_and_reply_gates() {
    let (mut svc, _reachability) = service();
    let (events, mut rx) = reask_event_channel();
    let hash = Ed2kHash::from_bytes([0xA7; 16]);
    let (store, old) = admitted_job(hash);
    let next = store
        .begin_download_job_execution(old, None)
        .unwrap()
        .unwrap()
        .token;
    let old_endpoint = (Ipv4Addr::new(198, 51, 100, 10), 4672);
    let next_endpoint = (Ipv4Addr::new(198, 51, 100, 11), 4672);
    let now = Instant::now();
    for (token, endpoint) in [(old, old_endpoint), (next, next_endpoint)] {
        svc.register_source(
            hash,
            ReaskSource::new(token, endpoint, hash, 4, now).with_lease_endpoint((endpoint.0, 4662)),
        );
        let status = super::super::registry::ReaskPartStatusSnapshot::new(None, &[false]);
        assert!(svc.mark_reask_sent(endpoint, Some(status), now));
    }
    let (handle, mut commands) = reask_command_channel();
    let retirement = tokio::spawn(async move { handle.retire_execution(old).await });
    let command = commands.recv().await.unwrap();
    assert!(
        !retirement.is_finished(),
        "receipt must wait for actual state retirement"
    );
    apply_reask_command(&mut svc, &events, command);
    retirement.await.unwrap().unwrap();
    assert_eq!(svc.source_count(), 1);
    assert_eq!(svc.source_token(old_endpoint), None);
    assert!(!svc.mark_reask_sent(old_endpoint, None, now));
    assert_eq!(svc.source_token(next_endpoint), Some(next));
    assert!(
        matches!(rx.try_recv(), Ok(ReaskEvent::SourceReleased { job_token, endpoint, .. }) if job_token == old && endpoint == (old_endpoint.0, 4662))
    );
    assert!(rx.try_recv().is_err());
    let (completed, completion) = oneshot::channel();
    apply_reask_command(
        &mut svc,
        &events,
        ReaskCommand::Retire {
            job_token: old,
            completed,
        },
    );
    completion.await.unwrap();
    assert_eq!(svc.source_count(), 1);
    assert!(rx.try_recv().is_err());
}

async fn unbootstrapped_dht(node_byte: u8) -> DhtNode {
    use emulebb_kad_dht::DhtConfig;
    use emulebb_kad_proto::NodeId;

    DhtNode::new(DhtConfig {
        bind_addr: Some(SocketAddr::from((crate::test_bind_ip(), 0))),
        node_id: NodeId::from_bytes([node_byte; 16]),
        udp_key: 0x1020_3040,
        ..DhtConfig::default()
    })
    .await
    .unwrap()
}

#[test]
fn v4_ack_status_resolves_complete_and_bitmap_source_availability() {
    let ours = [true, false, true];

    let complete =
        resolved_reask_ack_bitmap(&ReaskAckPartStatus::CompleteSource, Some(ours.len())).unwrap();
    assert_eq!(complete, vec![true, true, true]);
    assert!(!reask_source_has_no_needed_parts(&ours, &complete));

    let unavailable = ReaskAckPartStatus::Bitmap(vec![true, false, true]);
    let unavailable = resolved_reask_ack_bitmap(&unavailable, Some(ours.len())).unwrap();
    assert!(reask_source_has_no_needed_parts(&ours, &unavailable));

    assert_eq!(
        resolved_reask_ack_bitmap(&ReaskAckPartStatus::NotIncluded, Some(ours.len())),
        None
    );
}

#[test]
fn tcp_firewall_resolution_matches_mfc_connected_authority_or() {
    let low_id_server_with_open_kad =
        resolve_tcp_firewall_verdict(true, Some(true), true, Some(false));
    assert_eq!(
        low_id_server_with_open_kad,
        TcpFirewallVerdict {
            firewalled: false,
            authority: TcpFirewallAuthority::KadOpen,
            server_connected: true,
            server_firewalled: Some(true),
            kad_connected: true,
            kad_firewalled: Some(false),
        }
    );

    let high_id_server_with_firewalled_kad =
        resolve_tcp_firewall_verdict(true, Some(false), true, Some(true));
    assert_eq!(
        high_id_server_with_firewalled_kad,
        TcpFirewallVerdict {
            firewalled: false,
            authority: TcpFirewallAuthority::ServerHighId,
            server_connected: true,
            server_firewalled: Some(false),
            kad_connected: true,
            kad_firewalled: Some(true),
        }
    );

    let stale_disconnected_high_id = resolve_tcp_firewall_verdict(false, Some(false), false, None);
    assert_eq!(
        stale_disconnected_high_id,
        TcpFirewallVerdict {
            firewalled: true,
            authority: TcpFirewallAuthority::NoOpenAuthority,
            server_connected: false,
            server_firewalled: Some(false),
            kad_connected: false,
            kad_firewalled: None,
        }
    );

    assert_eq!(
        resolve_tcp_firewall_verdict(false, None, false, None),
        TcpFirewallVerdict {
            firewalled: true,
            authority: TcpFirewallAuthority::NoOpenAuthority,
            server_connected: false,
            server_firewalled: None,
            kad_connected: false,
            kad_firewalled: None,
        }
    );
}

#[tokio::test]
async fn bound_listener_without_a_connected_authority_remains_firewalled() {
    let _listener = tokio::net::TcpListener::bind((crate::test_bind_ip(), 0))
        .await
        .unwrap();
    let dht = unbootstrapped_dht(0x41).await;
    let server_state = RwLock::new(Ed2kServerState::default());
    let kad_firewall = Mutex::new(KadFirewallState::default());

    assert_eq!(
        current_tcp_firewall_verdict(&dht, &server_state, &kad_firewall).await,
        TcpFirewallVerdict {
            firewalled: true,
            authority: TcpFirewallAuthority::NoOpenAuthority,
            server_connected: false,
            server_firewalled: None,
            kad_connected: false,
            kad_firewalled: None,
        }
    );
}

#[tokio::test]
async fn tcp_firewall_verdict_tracks_live_server_transitions() {
    let dht = unbootstrapped_dht(0x42).await;
    let server_state = RwLock::new(Ed2kServerState::default());
    let kad_firewall = Mutex::new(KadFirewallState::default());

    {
        let mut server = server_state.write().await;
        server.client_id = Some(u32::from(Ipv4Addr::new(198, 51, 100, 7)));
        server.connected = false;
    }
    assert!(
        current_tcp_firewall_verdict(&dht, &server_state, &kad_firewall)
            .await
            .firewalled,
        "a disconnected HighID is stale and cannot prove reachability"
    );

    {
        let mut server = server_state.write().await;
        server.connected = true;
        server.client_id = Some(0x0000_1234);
    }
    assert_eq!(
        current_tcp_firewall_verdict(&dht, &server_state, &kad_firewall)
            .await
            .authority,
        TcpFirewallAuthority::ServerLowId
    );

    server_state.write().await.client_id = Some(u32::from(Ipv4Addr::new(198, 51, 100, 7)));
    assert_eq!(
        current_tcp_firewall_verdict(&dht, &server_state, &kad_firewall)
            .await
            .authority,
        TcpFirewallAuthority::ServerHighId
    );

    server_state.write().await.connected = false;
    let disconnected = current_tcp_firewall_verdict(&dht, &server_state, &kad_firewall).await;
    assert!(disconnected.firewalled);
    assert_eq!(
        disconnected.authority,
        TcpFirewallAuthority::NoOpenAuthority
    );
}

#[tokio::test]
async fn local_firewall_gate_blocks_buddy_reask_until_reachability_opens() {
    use emulebb_kad_dht::DhtConfig;
    use emulebb_kad_proto::NodeId;
    use tokio::net::UdpSocket;

    let bind_ip = crate::test_bind_ip();
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some(SocketAddr::from((bind_ip, 0))),
        node_id: NodeId::from_bytes([0x31; 16]),
        udp_key: 0x5566_7788,
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let receiver = UdpSocket::bind((bind_ip, 0)).await.unwrap();
    let buddy_addr = receiver.local_addr().unwrap();
    let SocketAddr::V4(buddy_addr) = buddy_addr else {
        panic!("test receiver must be IPv4");
    };
    let now = Instant::now();
    let file_hash = Ed2kHash::from_bytes([0xBC; 16]);
    let (_job_store, job_token) = admitted_job(file_hash);
    let source_endpoint = (Ipv4Addr::new(198, 51, 100, 50), 4672);
    let (mut svc, _reachability) = service();
    svc.register_source(
        file_hash,
        ReaskSource::new(job_token, source_endpoint, file_hash, 4, now).with_buddy(
            true,
            Some((*buddy_addr.ip(), buddy_addr.port())),
            Some([0x99; 16]),
        ),
    );

    let mut scheduled = svc.tick(now, Duration::from_secs(20), |_| TransferReaskInfo {
        file_size: None,
        part_status: None,
        complete_source_count: 0,
    });
    assert_eq!(scheduled.send.len(), 1);
    dispatch_scheduled_reask(
        &mut svc,
        &dht,
        scheduled.send.remove(0),
        resolve_tcp_firewall_verdict(true, Some(true), false, None),
    )
    .await;

    let mut datagram = [0u8; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(50), receiver.recv_from(&mut datagram))
            .await
            .is_err(),
        "a firewalled requester must not send OP_REASKCALLBACKUDP"
    );

    let mut rescheduled = svc.tick(now, Duration::from_secs(20), |_| TransferReaskInfo {
        file_size: None,
        part_status: None,
        complete_source_count: 0,
    });
    assert_eq!(
        rescheduled.send.len(),
        1,
        "the skipped source must stay due for a later live-state reevaluation"
    );
    dispatch_scheduled_reask(
        &mut svc,
        &dht,
        rescheduled.send.remove(0),
        resolve_tcp_firewall_verdict(true, Some(false), false, None),
    )
    .await;

    let (received, _) =
        tokio::time::timeout(Duration::from_secs(1), receiver.recv_from(&mut datagram))
            .await
            .expect("an open requester should send the relayed reask")
            .unwrap();
    assert_eq!(
        &datagram[..2],
        &[0xC5, super::super::codec::OP_REASKCALLBACKUDP]
    );
    assert!(received > 2);

    let pending = svc.tick(now, Duration::from_secs(20), |_| TransferReaskInfo {
        file_size: None,
        part_status: None,
        complete_source_count: 0,
    });
    assert!(pending.send.is_empty());
}

async fn reask_test_node() -> DhtNode {
    use emulebb_kad_dht::DhtConfig;
    use emulebb_kad_proto::NodeId;

    let bind_ip = crate::test_bind_ip();
    DhtNode::new(DhtConfig {
        bind_addr: Some(SocketAddr::from((bind_ip, 0))),
        node_id: NodeId::from_bytes([0x21; 16]),
        udp_key: 0x1122_3344,
        ..DhtConfig::default()
    })
    .await
    .unwrap()
}

// aMule's KadBuddyLifecycleIntegrationTest sends a zero-file reask with
// a 0xA0 envelope. Enter through client UDP, including the stock Buddy ID
// conversion, and inspect the actual held connection's outbound frame.
#[tokio::test]
async fn buddy_rendezvous_reaches_the_committed_connection() {
    use crate::buddy_socket::ExpectedInboundBuddy;
    use emulebb_kad_proto::NodeId;

    let (mut svc, _lease) = service();
    let (events, _replies) = reask_event_channel();
    let dht = reask_test_node().await;
    let root = tempfile::tempdir().unwrap();
    let transfers = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
    let registry = BuddySocketRegistry::new();
    let id = ExpectedInboundBuddy {
        ip: Ipv4Addr::new(192, 0, 2, 17),
        buddy_id: NodeId::from_bytes(*b"0123456789abcdef"),
        user_hash: [0x72; 16],
    };
    assert!(
        registry
            .reserve_served_client(
                &emulebb_kad_proto::FindBuddyReq {
                    buddy_id: id.buddy_id,
                    client_hash: emulebb_kad_proto::Ed2kHash::from_bytes(id.user_hash),
                    tcp_port: 4662,
                    connect_options: None,
                    extensions: Vec::new()
                },
                std::net::SocketAddrV4::new(id.ip, 4672),
                Some(0),
                &IpFilter::default(),
                &transfers,
                || crate::buddy_socket::BuddyEligibility::Current
            )
            .unwrap()
            .commit()
    );
    let peer = transfers.track_peer_endpoint(SocketAddr::from((id.ip, 4662)));
    let mut link = registry
        .attach_expected(&peer, id.user_hash, tokio::time::Instant::now())
        .unwrap();

    let mut request = vec![0xc5, 0x94];
    request.extend_from_slice(b"32107654ba98fedc");
    request.extend_from_slice(&[0; 16]);
    request.push(0xa0);
    request.extend_from_slice(&[0x53; 16]);
    request.push(0x40);
    request.extend_from_slice(&[0x64; 16]);
    request.extend_from_slice(&[198, 51, 100, 7, 0x34, 0x12, 2]);
    request.extend_from_slice(&[0x7e, 1, 0x65]);
    let from = "198.51.100.7:4672".parse().unwrap();
    handle_inbound_datagram(
        &mut svc,
        &dht,
        &transfers,
        &events,
        &IpFilter::default(),
        &registry,
        &PortTestRegistry::new(),
        true,
        [0x10; 16],
        4,
        [203, 0, 113, 9],
        &request,
        from,
    )
    .await;
    let frame = tokio::time::timeout(Duration::from_secs(2), link.next_relay())
        .await
        .unwrap()
        .unwrap();
    // opcode + observed endpoint + 16 zero bytes + 34-byte core + tail + TLV
    assert_eq!(
        &frame[..12],
        &[0xc5, 67, 0, 0, 0, 0x9a, 198, 51, 100, 7, 0x40, 0x12]
    );
    assert_eq!(&frame[12..62], &request[18..68]);
    // The documentation address stays as the observed UDP source only.
    // Never hand it back as a globally routable third-party endpoint.
    assert_eq!(&frame[62..68], &[0; 6]);
    assert_eq!(&frame[68..], &request[74..]);
    let counters = registry.serving_status(&transfers, true);
    assert_eq!(counters.reasks, 0);
    assert_eq!(counters.rendezvous.queued, 1);
    assert_eq!(counters.rendezvous.written, 0);
    assert_eq!(counters.rendezvous.hints, 0);

    // The same authoritative path must work after the existing UDP
    // deobfuscator, and keep the independent 0xAD supplement opaque.
    let source = "198.51.100.8:4672".parse().unwrap();
    let wrapped = crate::ed2k_client_udp_obfuscation::obfuscate_client_udp(
        &[0x10; 16],
        [198, 51, 100, 8],
        &request,
    );
    let mut companion = request[..35].to_vec();
    companion[34] = 0xad;
    companion.extend_from_slice(&[0x65; 16]);
    companion.push(3);
    let filter = IpFilter::default();
    let port_test = PortTestRegistry::new();
    for (payload, enabled) in [
        (&request[..36], true),
        (&wrapped[..], false),
        (&wrapped[..], true),
        (&companion[..], true),
    ] {
        handle_inbound_datagram(
            &mut svc,
            &dht,
            &transfers,
            &events,
            &filter,
            &registry,
            &port_test,
            enabled,
            [0x10; 16],
            4,
            [203, 0, 113, 9],
            payload,
            source,
        )
        .await;
    }
    let protected = tokio::time::timeout(Duration::from_secs(2), link.next_delivery())
        .await
        .unwrap()
        .unwrap();
    assert!(protected.requester().unwrap().obfuscated);
    assert_eq!(&protected.bytes[12..], &frame[12..]);
    let supplement = tokio::time::timeout(Duration::from_secs(2), link.next_delivery())
        .await
        .unwrap()
        .unwrap();
    assert!(supplement.requester().is_none());
    assert_eq!(&supplement.bytes[12..], &companion[18..]);
    let counts = registry.serving_status(&transfers, true);
    assert_eq!(counts.reasks, 1);
    assert_eq!(
        (
            counts.rendezvous.received,
            counts.rendezvous.malformed,
            counts.rendezvous.queued
        ),
        (3, 1, 2)
    );
}

#[tokio::test]
async fn replaced_buddy_answer_command_sends_no_udp_response() {
    use tokio::net::UdpSocket;

    let bind_ip = crate::test_bind_ip();
    let dht = reask_test_node().await;
    let receiver = UdpSocket::bind((bind_ip, 0)).await.unwrap();
    let destination = receiver.local_addr().unwrap();
    let temp_dir = tempfile::tempdir().unwrap();
    let transfer_runtime = Ed2kTransferRuntime::load_or_create(temp_dir.path()).unwrap();
    let registry = BuddySocketRegistry::new();
    let stale = registry.register_outbound(bind_ip, [0x44; 16]);
    let replacement = registry.register_outbound(bind_ip, [0x44; 16]);
    let forwarded_reask = super::super::codec::encode_reask_file_ping(
        None,
        &Ed2kHash::from_bytes([0xAB; 16]),
        None,
        0,
        4,
    );

    process_answer_callback_tcp(
        &dht,
        &transfer_runtime,
        bind_ip.octets(),
        &registry,
        stale,
        destination,
        &forwarded_reask,
    )
    .await;

    let mut datagram = [0u8; 64];
    assert!(
        tokio::time::timeout(Duration::from_millis(50), receiver.recv_from(&mut datagram))
            .await
            .is_err()
    );
    assert!(registry.is_current_outbound(replacement));
}

#[test]
fn register_command_adds_a_source_and_remove_drops_it() {
    let (mut svc, _reachability) = service();
    let (events, mut rx) = reask_event_channel();
    let file_hash = Ed2kHash::from_bytes([0xAB; 16]);
    let (_job_store, job_token) = admitted_job(file_hash);
    // Distinct UDP routing port (4672) vs TCP lease port (4662): core's lease
    // sets are keyed by (ip, tcp_port), so a SourceReleased carrying the UDP
    // endpoint would never match and the lease would leak (RUST-PAR-017 DL-11).
    let endpoint = (Ipv4Addr::new(198, 51, 100, 7), 4672);
    let lease_endpoint = (Ipv4Addr::new(198, 51, 100, 7), 4662);
    apply_reask_command(
        &mut svc,
        &events,
        ReaskCommand::Register(ReaskDetachArgs {
            job_token,
            file_hash,
            endpoint,
            tcp_port: lease_endpoint.1,
            udp_version: 4,
            source_exchange: None,
            last_tcp_file_request: None,
            lease_id: None,
            initial_reask_delay: Duration::ZERO,
            user_hash: Some([0x55; 16]),
            should_crypt: true,
            low_id: false,
            buddy_endpoint: None,
            buddy_id: None,
        }),
    );
    assert_eq!(svc.source_count(), 1);
    assert_eq!(svc.registered_file_hashes(), vec![file_hash]);
    assert!(rx.try_recv().is_err());

    apply_reask_command(
        &mut svc,
        &events,
        ReaskCommand::Remove {
            job_token,
            endpoint,
        },
    );
    assert_eq!(svc.source_count(), 0);
    assert!(svc.registered_file_hashes().is_empty());
    match rx.try_recv().expect("a SourceReleased event") {
        ReaskEvent::SourceReleased {
            job_token: released_token,
            endpoint: released,
            ..
        } => {
            assert_eq!(released_token, job_token);
            assert_eq!(
                released, lease_endpoint,
                "the release must carry the TCP lease key, not the UDP routing endpoint"
            )
        }
        other => panic!("expected SourceReleased, got {other:?}"),
    }
}

#[test]
fn register_command_respects_initial_reask_delay() {
    let (mut svc, _reachability) = service();
    let (events, mut rx) = reask_event_channel();
    let file_hash = Ed2kHash::from_bytes([0xAC; 16]);
    let (_job_store, job_token) = admitted_job(file_hash);
    let endpoint = (Ipv4Addr::new(198, 51, 100, 8), 4672);
    apply_reask_command(
        &mut svc,
        &events,
        ReaskCommand::Register(ReaskDetachArgs {
            job_token,
            file_hash,
            endpoint,
            tcp_port: 4662,
            udp_version: 4,
            source_exchange: None,
            last_tcp_file_request: None,
            lease_id: None,
            initial_reask_delay: crate::ed2k_client_udp::FILE_REASK_TIME,
            user_hash: None,
            should_crypt: false,
            low_id: false,
            buddy_endpoint: None,
            buddy_id: None,
        }),
    );
    assert_eq!(svc.source_count(), 1);
    assert!(rx.try_recv().is_err());

    let not_due = Instant::now() + Duration::from_secs(1);
    let out = svc.tick(not_due, Duration::from_secs(20), |_| TransferReaskInfo {
        file_size: None,
        part_status: None,
        complete_source_count: 0,
    });
    assert!(out.send.is_empty());

    let due = Instant::now() + crate::ed2k_client_udp::FILE_REASK_TIME - Duration::from_secs(90);
    let out = svc.tick(due, Duration::from_secs(20), |_| TransferReaskInfo {
        file_size: None,
        part_status: None,
        complete_source_count: 0,
    });
    assert_eq!(out.send.len(), 1);
}

#[test]
fn udp_reask_sent_body_matches_mfc_diag_shape() {
    assert_eq!(
        udp_reask_sent_body(),
        serde_json::json!({ "outcome": "sent", "transport": "udp", "reaskCount": 1 })
    );
}

#[test]
fn reask_send_settlement_opens_pending_only_on_success() {
    let now = Instant::now();
    let timeout = Duration::from_secs(20);
    let file_hash = Ed2kHash::from_bytes([0xAD; 16]);
    let (_job_store, job_token) = admitted_job(file_hash);
    let endpoint = (Ipv4Addr::new(198, 51, 100, 9), 4672);
    let (mut svc, _reachability) = service();
    svc.register_source(
        file_hash,
        ReaskSource::new(job_token, endpoint, file_hash, 4, now),
    );

    let failed = svc.tick(now, timeout, |_| TransferReaskInfo {
        file_size: None,
        part_status: None,
        complete_source_count: 0,
    });
    assert_eq!(failed.send.len(), 1);
    assert_eq!(
        settle_reask_send(
            &mut svc,
            failed.send[0].source_endpoint,
            failed.send[0].request_part_status.clone(),
            Err::<(), _>("local send failed"),
            now,
        ),
        Err("local send failed")
    );

    let retry_at = now + timeout + Duration::from_secs(1);
    let retry = svc.tick(retry_at, timeout, |_| TransferReaskInfo {
        file_size: None,
        part_status: None,
        complete_source_count: 0,
    });
    assert!(retry.timed_out.is_empty());
    assert_eq!(retry.send.len(), 1);
    assert_eq!(
        settle_reask_send(
            &mut svc,
            retry.send[0].source_endpoint,
            retry.send[0].request_part_status.clone(),
            Ok::<(), &str>(()),
            retry_at,
        ),
        Ok(true)
    );

    let gated = svc.tick(retry_at, timeout, |_| TransferReaskInfo {
        file_size: None,
        part_status: None,
        complete_source_count: 0,
    });
    assert!(gated.send.is_empty());
}

#[test]
fn remove_command_for_unknown_endpoint_releases_no_lease() {
    let (mut svc, _reachability) = service();
    let (events, mut rx) = reask_event_channel();
    let (_job_store, job_token) = admitted_job(Ed2kHash::from_bytes([0xAA; 16]));
    apply_reask_command(
        &mut svc,
        &events,
        ReaskCommand::Remove {
            job_token,
            endpoint: (Ipv4Addr::new(203, 0, 113, 1), 4672),
        },
    );
    assert!(rx.try_recv().is_err());
}

#[test]
fn near_front_buddy_rank_wakes_the_job_without_releasing_a_direct_lease() {
    let file_hash = Ed2kHash::from_bytes([0x33; 16]);
    let lease_endpoint = (Ipv4Addr::new(198, 51, 100, 9), 4662);
    let (_job_store, job_token) = admitted_job(file_hash);
    let events = routed_reply_events(
        job_token,
        ReaskAction::UpdatedRank(UNLEASED_REENGAGE_RANK),
        file_hash,
        lease_endpoint,
        None,
        None,
    );
    assert!(matches!(events.as_slice(), [ReaskEvent::SourceReleased {
        job_token: token, endpoint, lease_id: None, retry_tcp: Some(ready),
                    preferred_swap: None,
    }] if *token == job_token && *endpoint == lease_endpoint && *ready == file_hash));
}

#[test]
fn deep_buddy_rank_keeps_its_reask() {
    let file_hash = Ed2kHash::from_bytes([0x44; 16]);
    let (_job_store, job_token) = admitted_job(file_hash);
    let events = routed_reply_events(
        job_token,
        ReaskAction::UpdatedRank(UNLEASED_REENGAGE_RANK + 1),
        file_hash,
        (Ipv4Addr::new(198, 51, 100, 10), 4662),
        None,
        None,
    );
    assert!(events.is_empty(), "deep rank must keep reasking");
}

#[test]
fn dropped_source_is_dead_listed_then_releases_its_lease() {
    // UDP FNF (oracle UDPReaskFNF, DownloadClient.cpp:1774-1795): the source is
    // dead-listed BEFORE its lease is released, so the 45-minute block gates
    // re-acquisition the moment the endpoint becomes free again. Both events
    // carry the TCP lease key; SourceDead also carries the learned hash.
    let lease_endpoint = (Ipv4Addr::new(198, 51, 100, 11), 4662);
    let source_user_hash = [0x56; 16];
    let hash = Ed2kHash::from_bytes([0x55; 16]);
    let (_job_store, job_token) = admitted_job(hash);
    let events = routed_reply_events(
        job_token,
        ReaskAction::DropSource,
        hash,
        lease_endpoint,
        Some(71),
        Some(source_user_hash),
    );
    assert_eq!(events.len(), 2);
    match &events[0] {
        ReaskEvent::SourceDead {
            job_token: dead_token,
            file_hash,
            source_tcp_endpoint,
            source_user_hash: dead_user_hash,
            lease_id: Some(71),
        } => {
            assert_eq!(*dead_token, job_token);
            assert_eq!(*file_hash, hash);
            assert_eq!(*source_tcp_endpoint, lease_endpoint);
            assert_eq!(*dead_user_hash, Some(source_user_hash));
        }
        other => panic!("expected SourceDead, got {other:?}"),
    }
    match &events[1] {
        ReaskEvent::SourceReleased {
            job_token: released_token,
            endpoint: released,
            lease_id: Some(71),
            retry_tcp: None,
            preferred_swap: None,
        } => {
            assert_eq!(*released_token, job_token);
            assert_eq!(
                *released, lease_endpoint,
                "the release must carry the TCP lease key, not the UDP routing endpoint"
            )
        }
        other => panic!("expected SourceReleased, got {other:?}"),
    }
}

fn direct_waiter(
    job_token: emulebb_metadata::JobToken,
    file_hash: Ed2kHash,
    start: Instant,
) -> ReaskDetachArgs {
    ReaskDetachArgs {
        job_token,
        file_hash,
        endpoint: (Ipv4Addr::new(198, 51, 100, 12), 4672),
        tcp_port: 4662,
        udp_version: 4,
        last_tcp_file_request: Some(start),
        source_exchange: None,
        initial_reask_delay: crate::ed2k_client_udp::FILE_REASK_TIME,
        lease_id: Some(73),
        user_hash: None,
        should_crypt: false,
        low_id: false,
        buddy_endpoint: None,
        buddy_id: None,
    }
}

#[tokio::test]
async fn queued_grant_claim_serializes_with_expiry_and_retirement() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Ed2kTransferRuntime::load_or_create(dir.path()).unwrap();
    let (mut service, _lease) = service();
    let (handle, mut commands) = reask_command_channel();
    handle.bind_incoming_grants(&runtime);
    let (events, mut receiver) = reask_event_channel();
    let file = Ed2kHash([31; 16]);
    let (_store, token) = admitted_job(file);
    let now = reask_now();
    let mut args = direct_waiter(token, file, now);
    args.user_hash = Some([7; 16]);
    let endpoint = args.endpoint;
    let tcp = (endpoint.0, args.tcp_port);
    apply_reask_command(&mut service, &events, ReaskCommand::Register(args.clone()));
    assert!(runtime.queued_grants.claim(tcp, [0; 16]).await.is_none());
    for (addr, hash) in [((tcp.0, tcp.1 + 1), [7; 16]), (tcp, [8; 16])] {
        let (claim, ()) = tokio::join!(runtime.queued_grants.claim(addr, hash), async {
            apply_reask_command(&mut service, &events, commands.recv().await.unwrap());
        });
        assert!(claim.is_none());
        assert!(service.source(endpoint).is_some());
    }

    // A deadline that claimed the lease first prohibits an inbound handoff.
    let due = now + crate::ed2k_client_udp::FILE_REASK_TIME;
    let out = service.tick(due, REASK_REPLY_TIMEOUT, reask_info);
    assert_eq!(out.retry_tcp.len(), 1);
    let (late, ()) = tokio::join!(runtime.queued_grants.claim(tcp, [7; 16]), async {
        apply_reask_command(&mut service, &events, commands.recv().await.unwrap());
    });
    assert!(late.is_none());
    args.lease_id = Some(74);
    args.last_tcp_file_request = Some(due);
    apply_reask_command(&mut service, &events, ReaskCommand::Register(args));
    let (claimed, ()) = tokio::join!(runtime.queued_grants.claim(tcp, [7; 16]), async {
        apply_reask_command(&mut service, &events, commands.recv().await.unwrap());
    });
    let claim = claimed.unwrap();
    assert_eq!(claim.source.lease_id, Some(74));
    assert_eq!(service.source_count(), 0);
    let mut drain = std::pin::pin!(handle.retire_execution(token));
    tokio::select! {
        result = &mut drain => panic!("retired before command receipt: {result:?}"),
        command = commands.recv() => apply_reask_command(&mut service, &events, command.unwrap()),
    }
    tokio::select! {
        result = &mut drain => panic!("retired before listener drain: {result:?}"),
        () = claim.stop.cancelled() => {}
    }
    assert!(receiver.try_recv().is_err());
    drop(claim);
    drain.await.unwrap();
    assert!(
        matches!(receiver.try_recv(), Ok(ReaskEvent::SourceReleased {
        endpoint: addr, lease_id: Some(74), retry_tcp: None, ..
    }) if addr == tcp)
    );
    assert!(receiver.try_recv().is_err());
}

#[tokio::test]
async fn queued_tcp_preference_is_direct_and_rechecks_alternate_file_and_peer_clocks() {
    use crate::ed2k_transfer::{SourceExchangePlan, test_support::admit_download_job};
    let root = tempfile::tempdir().unwrap();
    let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
    let file = Ed2kHash([0xe3; 16]);
    let alternate = Ed2kHash([0xe4; 16]);
    let current = admit_download_job(&runtime, file, "current.bin".into(), 16);
    let other = admit_download_job(&runtime, alternate, "other.bin".into(), 16);
    runtime.ensure_job(&current).await.unwrap();
    runtime.ensure_job(&other).await.unwrap();
    for i in 1..=4 {
        assert!(runtime.note_download_source_queue_rank(
            current.token,
            SocketAddr::from(([192, 0, 2, i], 4662)),
            7
        ));
    }
    let (mut svc, _reachability) = service();
    let (events, _rx) = reask_event_channel();
    let now = reask_now();
    let mut waiter = direct_waiter(current.token, file, now);
    let endpoint = waiter.endpoint;
    waiter.source_exchange = Some(SourceExchangePlan {
        total: 12,
        alternate: Some((other.token, alternate, 1)),
    });
    apply_reask_command(&mut svc, &events, ReaskCommand::Register(waiter));
    let mut source = svc.source(endpoint).unwrap().clone();
    assert_eq!(
        queued_tcp_preference(&source, &runtime, now),
        Some(current.token)
    );
    source.low_id = true;
    assert_eq!(queued_tcp_preference(&source, &runtime, now), None);
    source.low_id = false;
    runtime
        .note_source_exchange_answer(current.token, now)
        .await;
    assert_eq!(
        queued_tcp_preference(&source, &runtime, now),
        Some(other.token)
    );
    // Asking for the preferred target does not spend a peer request. A
    // subsequent real TCP request on that endpoint supersedes both choices.
    let tcp = SocketAddr::from(source.lease_endpoint);
    runtime
        .reserve_source_exchange(other.token, tcp, None, 2, None, now)
        .unwrap()
        .sent(now);
    assert_eq!(queued_tcp_preference(&source, &runtime, now), None);
    source.tcp_eligible_at = None;
    assert_eq!(
        queued_tcp_preference(&source, &runtime, now + Duration::from_secs(41 * 60)),
        None
    );
}

fn reask_info(_: &Ed2kHash) -> TransferReaskInfo {
    TransferReaskInfo {
        file_size: None,
        part_status: None,
        complete_source_count: 0,
    }
}

#[tokio::test(start_paused = true)]
async fn tcp_deadline_survives_admission_skips_local_failures_and_lost_packets() {
    #[derive(Clone, Copy)]
    enum Attempt {
        NoSlot,
        Firewalled,
        LocalError,
        Lost,
        Late,
    }
    use Attempt::*;
    for attempt in [NoSlot, Firewalled, LocalError, Lost, Late] {
        let (mut svc, _reachability) = service();
        let (events, mut rx) = reask_event_channel();
        let file_hash = Ed2kHash::from_bytes([0x66; 16]);
        let (_job_store, job_token) = admitted_job(file_hash);
        let start = reask_now();
        let waiter = direct_waiter(job_token, file_hash, start);
        let endpoint = waiter.endpoint;
        let deadline = start + crate::ed2k_client_udp::FILE_REASK_TIME;
        tokio::time::advance(Duration::from_secs(90)).await;
        apply_reask_command(&mut svc, &events, ReaskCommand::Register(waiter));
        assert_eq!(
            svc.source(endpoint).unwrap().tcp_eligible_at,
            Some(deadline)
        );
        assert!(
            svc.due_file_hashes(deadline - Duration::from_secs(120))
                .is_empty()
        );
        let before = if matches!(attempt, Late) { 2 } else { 119 };
        tokio::time::advance((deadline - Duration::from_secs(before)) - reask_now()).await;
        assert_eq!(svc.due_file_hashes(reask_now()), [file_hash]);
        let now = reask_now();
        let out = svc.tick_paced(now, REASK_REPLY_TIMEOUT, |hash| {
            (!matches!(attempt, NoSlot)).then(|| reask_info(hash))
        });
        assert_eq!(out.send.len(), usize::from(!matches!(attempt, NoSlot)));
        match attempt {
            NoSlot | Firewalled => {}
            LocalError => assert!(
                settle_reask_send(&mut svc, endpoint, None, Err("local refusal"), now).is_err()
            ),
            Lost | Late => {
                assert!(settle_reask_send(&mut svc, endpoint, None, Ok::<(), ()>(()), now).unwrap())
            }
        }
        tokio::time::advance(Duration::from_secs(before - 1)).await;
        let out = svc.tick(reask_now(), REASK_REPLY_TIMEOUT, reask_info);
        assert!(out.send.is_empty() && out.retry_tcp.is_empty());
        let queued = svc.source(endpoint).unwrap();
        assert_eq!(queued.udp_failed, u32::from(matches!(attempt, Lost)));
        assert_eq!(queued.tcp_eligible_at, Some(deadline));
        tokio::time::advance(Duration::from_secs(1)).await;
        let reply = [0xc5, super::super::codec::OP_REASKACK, 0, 0, 1, 0];
        if matches!(attempt, Late) {
            assert!(matches!(
                svc.handle_inbound(&reply, SocketAddr::from(endpoint), reask_now()),
                ReaskInboundOutcome::Ignored(ReaskIgnoredReason::UnsolicitedReply)
            ));
        }
        let out = svc.tick_paced(reask_now(), REASK_REPLY_TIMEOUT, |_| None);
        assert_eq!(out.retry_tcp.len(), 1);
        release_waiter(&events, &out.retry_tcp[0], true, None);
        assert!(matches!(rx.try_recv(), Ok(ReaskEvent::SourceReleased {
            job_token: token, endpoint: tcp, lease_id: Some(73), retry_tcp: Some(hash), preferred_swap: None,
        }) if token == job_token && tcp == (endpoint.0, 4662) && hash == file_hash));
        assert!(
            svc.tick(reask_now(), REASK_REPLY_TIMEOUT, reask_info)
                .retry_tcp
                .is_empty()
        );
        assert_eq!(svc.source_count(), 0);
        assert!(svc.source(endpoint).is_none() && rx.try_recv().is_err());
    }
}

#[tokio::test(start_paused = true)]
async fn four_udp_losses_survive_tcp_handoffs_then_a_quiet_route_recovers() {
    let (mut svc, _reachability) = service();
    let (events, _rx) = reask_event_channel();
    let hash = Ed2kHash::from_bytes([0x69; 16]);
    let (_job_store, token) = admitted_job(hash);
    let interval = crate::ed2k_client_udp::FILE_REASK_TIME;
    for cycle in 0..7u32 {
        let start = reask_now();
        let waiter = direct_waiter(token, hash, start);
        let endpoint = waiter.endpoint;
        apply_reask_command(&mut svc, &events, ReaskCommand::Register(waiter));
        let source = svc.source(endpoint).unwrap();
        let suppressed = matches!(cycle, 4 | 5);
        assert_eq!(source.fallback_tcp_only, suppressed);
        assert_eq!(source.udp_failed, if cycle >= 6 { 0 } else { cycle.min(4) });
        tokio::time::advance(interval - Duration::from_secs(119)).await;
        let out = svc.tick(reask_now(), REASK_REPLY_TIMEOUT, reask_info);
        assert_eq!(out.send.len(), usize::from(!suppressed));
        if !suppressed {
            assert!(svc.mark_reask_sent(endpoint, None, reask_now()));
        }
        tokio::time::advance(Duration::from_secs(119)).await;
        let out = svc.tick(reask_now(), REASK_REPLY_TIMEOUT, reask_info);
        assert_eq!(out.retry_tcp.len(), 1);
        assert_eq!(out.retry_tcp[0].tcp_eligible_at, Some(start + interval));
        if cycle == 3 {
            for changed in [0, 1, 2] {
                let mut alternate = out.retry_tcp[0].clone();
                alternate.udp_failed = 0;
                alternate.udp_total = 0;
                alternate.fallback_tcp_only = false;
                match changed {
                    0 => alternate.user_hash = Some([3; 16]),
                    1 => alternate.lease_endpoint.1 += 1,
                    _ => alternate.endpoint.1 += 1,
                }
                svc.restore_direct_history(&mut alternate, reask_now());
                assert_eq!(alternate.udp_failed, 0);
            }
        }
    }
    svc.retire_execution(token, |_| panic!("already handed off"));
    apply_reask_command(
        &mut svc,
        &events,
        ReaskCommand::Register(direct_waiter(token, hash, reask_now())),
    );
    assert_eq!(
        svc.source((Ipv4Addr::new(198, 51, 100, 12), 4672))
            .unwrap()
            .udp_failed,
        0
    );
}

#[tokio::test]
async fn buddy_reask_ack_never_advertises_a_direct_source() {
    use crate::ed2k_client_udp::registry::ReaskPartStatusSnapshot;
    use crate::ed2k_transfer::{DownloadRouteSource, test_support::admit_download_job};
    let dht = reask_test_node().await;
    let dir = tempfile::tempdir().unwrap();
    let runtime = Ed2kTransferRuntime::load_or_create(dir.path()).unwrap();
    let file = Ed2kHash([0x73; 16]);
    let job = admit_download_job(&runtime, file, "reask.bin".into(), 16);
    drop(runtime.ensure_job(&job).await.unwrap());
    let (mut svc, _reachability) = service();
    let (events, mut rx) = reask_event_channel();
    let user = [0x42; 16];
    let mut advertised = Vec::new();
    for (last, low_id, hash) in [
        (10, true, Some(user)),
        (11, true, None),
        (12, false, Some([0x43; 16])),
    ] {
        let now = reask_now();
        let mut args = direct_waiter(job.token, file, now);
        args.endpoint.0 = Ipv4Addr::new(198, 51, 100, last);
        let udp = args.endpoint;
        args.initial_reask_delay = Duration::ZERO;
        args.user_hash = hash;
        if low_id {
            args.low_id = true;
            args.lease_id = None;
            args.last_tcp_file_request = None;
            args.buddy_endpoint = Some((Ipv4Addr::new(192, 0, 2, last), 4672));
            args.buddy_id = Some([last; 16]);
        }
        apply_reask_command(&mut svc, &events, ReaskCommand::Register(args));
        let snapshot = ReaskPartStatusSnapshot::new(Some(16), &[false]);
        assert!(svc.mark_reask_sent(udp, Some(snapshot), reask_now()));
        deliver_rank_ack(&mut svc, &dht, &runtime, &events, [0x10; 16], udp, 27).await;
        assert_eq!(svc.source(udp).unwrap().last_rank, Some(27));
        assert!(rx.try_recv().is_err());
        advertised.clear();
        runtime.visit_live_source_protocol(job.token, |ep, _, _, _| {
            advertised.push(ep);
            true
        });
        if low_id {
            assert!(
                advertised.is_empty(),
                "Buddy ACK exposed {advertised:?} as directly reachable"
            );
        } else {
            assert_eq!(advertised, [SocketAddr::from((udp.0, 4662))]);
        }
    }
    assert_eq!(runtime.live_download_source_count(job.token), 2);
    runtime.with_live_download_source_stats(
        job.token,
        DownloadRouteSource::KadLowId(user),
        |stats| {
            let stats = stats.unwrap();
            assert_eq!(stats.queue_rank, Some(27));
            assert_eq!(stats.available_parts, 1);
        },
    );
    let sources = runtime.live_download_sources(job.token);
    assert!(
        sources
            .iter()
            .any(|source| source.owner == DownloadRouteSource::KadLowId(user)
                && source.user_hash == Some(user))
    );
}

#[tokio::test(start_paused = true)]
async fn queued_grant_ranks_renew_the_direct_deadline_then_retry_once_without_a_grant() {
    use crate::ed2k_client_udp::FILE_REASK_TIME;
    let dht = reask_test_node().await;
    let dir = tempfile::tempdir().unwrap();
    let runtime = Ed2kTransferRuntime::load_or_create(dir.path()).unwrap();
    let hash = Ed2kHash::from_bytes([0x65; 16]);
    let (_store, job_token) = admitted_job(hash);
    let firewall = resolve_tcp_firewall_verdict(false, None, false, None);
    for rank in [0, 1, 4, 5] {
        let (mut svc, _reachability) = service();
        let (events, mut rx) = reask_event_channel();
        let start = reask_now();
        let mut waiter = direct_waiter(job_token, hash, start);
        waiter.user_hash = Some([0x42; 16]);
        let udp = waiter.endpoint;
        apply_reask_command(&mut svc, &events, ReaskCommand::Register(waiter));
        let mut deadline = start + FILE_REASK_TIME;
        // Deliver the second rank one second before TCP eligibility. It
        // must retire the old deadline even at the front of the queue.
        for lead_seconds in [90, 3] {
            let sent = deadline - Duration::from_secs(lead_seconds);
            tokio::time::advance(sent - reask_now()).await;
            let out = svc.tick(reask_now(), REASK_REPLY_TIMEOUT, reask_info);
            assert_eq!(out.send.len(), 1);
            assert!(out.retry_tcp.is_empty());
            assert!(svc.mark_reask_sent(udp, None, reask_now()));
            tokio::time::advance(Duration::from_secs(2)).await;
            let received = reask_now();
            assert_eq!(deadline - received, Duration::from_secs(lead_seconds - 2));
            deliver_rank_ack(&mut svc, &dht, &runtime, &events, [0x10; 16], udp, rank).await;
            assert!(rx.try_recv().is_err(), "early TCP retry for rank {rank}");
            let source = svc.source(udp).unwrap();
            assert_eq!(source.last_rank, Some(rank));
            assert!(!source.remote_queue_full);
            assert_eq!(source.tcp_eligible_at, Some(received + FILE_REASK_TIME));
            tokio::time::advance(deadline - reask_now()).await;
            drive_reask_tick(&mut svc, &dht, &runtime, &events, firewall).await;
            assert!(rx.try_recv().is_err());
            deadline = received + FILE_REASK_TIME;
        }
        // A missed grant and no eligible UDP slot still have a TCP deadline.
        tokio::time::advance(deadline - Duration::from_secs(90) - reask_now()).await;
        let suppressed = svc.tick_paced(reask_now(), REASK_REPLY_TIMEOUT, |_| None);
        assert!(suppressed.send.is_empty() && suppressed.retry_tcp.is_empty());
        tokio::time::advance(deadline - Duration::from_secs(1) - reask_now()).await;
        drive_reask_tick(&mut svc, &dht, &runtime, &events, firewall).await;
        assert!(rx.try_recv().is_err(), "premature fallback for rank {rank}");
        assert_eq!(svc.source(udp).unwrap().tcp_eligible_at, Some(deadline));
        tokio::time::advance(Duration::from_secs(1)).await;
        drive_reask_tick(&mut svc, &dht, &runtime, &events, firewall).await;
        assert!(matches!(rx.try_recv(), Ok(ReaskEvent::SourceReleased {
            job_token: token, endpoint, lease_id: Some(73), retry_tcp: Some(file), preferred_swap: None,
        }) if token == job_token && endpoint == (udp.0, 4662) && file == hash));
        drive_reask_tick(&mut svc, &dht, &runtime, &events, firewall).await;
        assert!(svc.source(udp).is_none() && rx.try_recv().is_err());
        println!(
            "rank {rank}: two ACKs, one retry after {:?}, no duplicate",
            deadline - start
        );
    }
}

#[test]
fn timely_ack_owns_the_next_deadline_and_duplicate_registration_cannot_steal_it() {
    let (mut svc, _reachability) = service();
    let (events, mut rx) = reask_event_channel();
    let hash = Ed2kHash::from_bytes([0x67; 16]);
    let (_store, token) = admitted_job(hash);
    let start = reask_now();
    let waiter = direct_waiter(token, hash, start);
    let endpoint = waiter.endpoint;
    let deadline = start + crate::ed2k_client_udp::FILE_REASK_TIME;
    apply_reask_command(&mut svc, &events, ReaskCommand::Register(waiter.clone()));
    let sent = deadline - Duration::from_secs(90);
    assert_eq!(
        svc.tick(sent, REASK_REPLY_TIMEOUT, reask_info).send.len(),
        1
    );
    assert!(svc.mark_reask_sent(endpoint, None, sent));
    // A new Kad observation can name this same UDP endpoint via a Buddy.
    // It has no direct lease and must not displace the pending TCP waiter.
    let buddy = ReaskDetachArgs {
        low_id: true,
        lease_id: None,
        last_tcp_file_request: None,
        initial_reask_delay: Duration::ZERO,
        buddy_endpoint: Some((Ipv4Addr::new(192, 0, 2, 4), 4672)),
        buddy_id: Some(*b"0123456789abcdef"),
        ..waiter.clone()
    };
    apply_reask_command(&mut svc, &events, ReaskCommand::Register(buddy));
    assert!(rx.try_recv().is_err());
    let owner = svc.source(endpoint).unwrap();
    assert!(!owner.low_id);
    assert_eq!(owner.tcp_eligible_at, Some(deadline));
    let mut conflicting = waiter;
    conflicting.file_hash = Ed2kHash::from_bytes([0x77; 16]);
    conflicting.lease_id = Some(74);
    apply_reask_command(&mut svc, &events, ReaskCommand::Register(conflicting));
    assert!(matches!(
        rx.try_recv(),
        Ok(ReaskEvent::SourceReleased {
            lease_id: Some(74),
            retry_tcp: None,
            ..
        })
    ));
    let received = sent + Duration::from_secs(2);
    let ack = [0xc5, super::super::codec::OP_REASKACK, 0, 0, 12, 0];
    let from = SocketAddr::from(endpoint);
    assert!(matches!(
        svc.handle_inbound(&ack, from, received),
        ReaskInboundOutcome::RoutedReply {
            lease_id: Some(73),
            action: ReaskAction::UpdatedRank(12),
            ..
        }
    ));
    assert!(
        svc.tick(deadline, REASK_REPLY_TIMEOUT, reask_info)
            .retry_tcp
            .is_empty()
    );
    let next = received + crate::ed2k_client_udp::FILE_REASK_TIME;
    assert_eq!(svc.source(endpoint).unwrap().tcp_eligible_at, Some(next));
    assert!(matches!(
        svc.handle_inbound(&ack, from, deadline),
        ReaskInboundOutcome::Ignored(_)
    ));
    assert_eq!(svc.source(endpoint).unwrap().tcp_eligible_at, Some(next));
    apply_reask_command(
        &mut svc,
        &events,
        ReaskCommand::Remove {
            job_token: token,
            endpoint,
        },
    );
    assert!(matches!(
        rx.try_recv(),
        Ok(ReaskEvent::SourceReleased {
            lease_id: Some(73),
            retry_tcp: None,
            ..
        })
    ));
    assert!(
        svc.tick(next, REASK_REPLY_TIMEOUT, reask_info)
            .retry_tcp
            .is_empty()
    );
    assert!(rx.try_recv().is_err());
}

#[test]
fn refused_registration_keeps_lease_with_tcp_caller() {
    let hash = Ed2kHash::from_bytes([0x68; 16]);
    let (_store, token) = admitted_job(hash);
    let waiter = direct_waiter(token, hash, reask_now());
    let (handle, rx) = reask_command_channel();
    let bound = handle.for_direct_lease(token, hash, (waiter.endpoint.0, 4662), 73);
    let mut alternate = waiter.clone();
    alternate.file_hash = Ed2kHash::from_bytes([0x79; 16]);
    assert!(!bound.detach(alternate));
    for _ in 0..REASK_COMMAND_CHANNEL_BOUND {
        assert!(bound.detach(waiter.clone()));
    }
    assert!(!bound.detach(waiter.clone()));
    drop(rx);
    assert!(!bound.detach(waiter));
}

#[test]
fn inbound_direct_callback_req_raises_connect_out_event_when_reask_is_disabled() {
    use crate::ed2k_client_udp::codec::OP_DIRECTCALLBACKREQ;
    use crate::ed2k_client_udp_obfuscation::obfuscate_client_udp_with;
    use crate::port_test::PortTestRegistry;

    let requester: SocketAddr = "198.51.100.7:4662".parse().unwrap();
    let our_user_hash = [0x10; 16];
    let mut body = Vec::new();
    body.extend_from_slice(&4662u16.to_le_bytes());
    body.extend_from_slice(&[0x5A; 16]);
    body.push(0x01);
    let mut plain = vec![0xC5u8, OP_DIRECTCALLBACKREQ];
    plain.extend_from_slice(&body);
    let obfuscated =
        obfuscate_client_udp_with(&our_user_hash, [198, 51, 100, 7], &plain, 0x1357, 0x40);

    for datagram in [plain, obfuscated] {
        let (events, mut rx) = reask_event_channel();
        let disposition = handle_reask_disabled_datagram(
            &events,
            &PortTestRegistry::new(),
            our_user_hash,
            4,
            &datagram,
            requester,
        );
        assert_eq!(
            disposition,
            (
                ClientUdpDumpOutcome::Accepted,
                Some("direct_callback_raised".to_string())
            )
        );
        match rx.try_recv().expect("a direct callback event") {
            ReaskEvent::DirectCallbackReq {
                requester_ip,
                tcp_port,
                user_hash,
                connect_options,
            } => {
                assert_eq!(requester_ip, Ipv4Addr::new(198, 51, 100, 7));
                assert_eq!(tcp_port, 4662);
                assert_eq!(user_hash, [0x5A; 16]);
                assert_eq!(connect_options, 0x01);
            }
            other => panic!("expected DirectCallbackReq event, got {other:?}"),
        }
    }
}

#[test]
fn inbound_source_reask_remains_ignored_when_reask_is_disabled() {
    use crate::ed2k_client_udp::codec::OP_QUEUEFULL;
    use crate::port_test::PortTestRegistry;

    let (events, mut rx) = reask_event_channel();
    let disposition = handle_reask_disabled_datagram(
        &events,
        &PortTestRegistry::new(),
        [0x10; 16],
        4,
        &[0xC5, OP_QUEUEFULL],
        "198.51.100.7:4662".parse().unwrap(),
    );
    assert_eq!(
        disposition,
        (
            ClientUdpDumpOutcome::Ignored,
            Some("reask_disabled".to_string())
        )
    );
    assert!(rx.try_recv().is_err());
}

#[test]
fn inbound_reask_datagram_from_filtered_ip_is_dropped() {
    let filter = IpFilter::parse("198.51.100.0 - 198.51.100.255 , 100 , banned", 127);
    let banned: SocketAddr = "198.51.100.7:4672".parse().unwrap();
    let allowed: SocketAddr = "203.0.113.9:4672".parse().unwrap();
    assert!(is_filtered_reask_source(banned, &filter));
    assert!(!is_filtered_reask_source(allowed, &filter));
}

#[test]
fn empty_filter_allows_all_reask_sources() {
    let filter = IpFilter::default();
    let from: SocketAddr = "198.51.100.7:4672".parse().unwrap();
    assert!(!is_filtered_reask_source(from, &filter));
}

#[test]
fn detach_handle_register_is_received_as_a_command() {
    let (handle, mut rx) = reask_command_channel();
    let file_hash = Ed2kHash::from_bytes([0xCD; 16]);
    let (_job_store, job_token) = admitted_job(file_hash);
    assert!(handle.register_kad_buddy_source(ReaskDetachArgs {
        job_token,
        file_hash,
        endpoint: (Ipv4Addr::new(10, 0, 0, 1), 5000),
        tcp_port: 4662,
        udp_version: 4,
        source_exchange: None,
        last_tcp_file_request: None,
        lease_id: None,
        initial_reask_delay: Duration::ZERO,
        user_hash: None,
        should_crypt: false,
        low_id: true,
        buddy_endpoint: Some((Ipv4Addr::new(203, 0, 113, 9), 5000)),
        buddy_id: Some([0x77; 16]),
    }));
    match rx.try_recv().expect("a queued command") {
        ReaskCommand::Register(args) => {
            assert_eq!(args.job_token, job_token);
            assert_eq!(args.endpoint, (Ipv4Addr::new(10, 0, 0, 1), 5000));
            assert_eq!(args.tcp_port, 4662);
            assert!(args.low_id);
            assert_eq!(
                args.buddy_endpoint,
                Some((Ipv4Addr::new(203, 0, 113, 9), 5000))
            );
            assert_eq!(args.buddy_id, Some([0x77; 16]));
        }
        other => panic!("expected Register, got {other:?}"),
    }
}

#[cfg(feature = "packet-diagnostics")]
#[tokio::test]
async fn diagnostic_wake_is_ordered_after_normal_registration() {
    let (handle, mut rx) = reask_command_channel();
    let file_hash = Ed2kHash::from_bytes([0xCD; 16]);
    let (_job_store, job_token) = admitted_job(file_hash);
    assert!(handle.register_kad_buddy_source(ReaskDetachArgs {
        job_token,
        file_hash,
        endpoint: (Ipv4Addr::new(10, 0, 0, 1), 5000),
        tcp_port: 4662,
        udp_version: 4,
        source_exchange: None,
        last_tcp_file_request: None,
        lease_id: None,
        initial_reask_delay: Duration::ZERO,
        user_hash: Some([0x66; 16]),
        should_crypt: false,
        low_id: true,
        buddy_endpoint: Some((Ipv4Addr::new(203, 0, 113, 9), 5000)),
        buddy_id: Some([0x77; 16]),
    }));

    let wake = tokio::spawn(async move { handle.diagnostic_wake_tick().await });

    match rx.recv().await.expect("the queued registration") {
        ReaskCommand::Register(args) => {
            assert_eq!(args.file_hash, file_hash);
            assert_eq!(args.job_token, job_token);
            assert_eq!(args.endpoint, (Ipv4Addr::new(10, 0, 0, 1), 5000));
        }
        other => panic!("expected Register before the wake, got {other:?}"),
    }
    match rx.recv().await.expect("the queued diagnostics wake") {
        ReaskCommand::DiagnosticWakeTick { completed } => {
            completed.send(()).expect("wake completion receiver");
        }
        other => panic!("expected DiagnosticWakeTick after Register, got {other:?}"),
    }

    assert_eq!(wake.await.expect("wake task"), Ok(()));
}
