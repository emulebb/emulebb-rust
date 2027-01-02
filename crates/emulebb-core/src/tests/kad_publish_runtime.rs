mod file_types;
mod restart;
mod rotation;

use super::*;
use emulebb_kad_proto::{TagName, tag_name};

async fn publish_loop_fixture(scratch_name: &str) -> KadPublishLoopRuntime {
    let root = unique_runtime_dir(scratch_name);
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    KadPublishLoopRuntime {
        ceiling: Arc::clone(&core.kad_publish_ceiling),
        reachability: core.ed2k_reachability.clone(),
        dht: DhtNode::new(DhtConfig {
            bind_addr: Some(bind),
            // This fixture bootstraps only against the single loopback index.
            bootstrap_min_routing_contacts: 1,
            ..Default::default()
        })
        .await
        .unwrap(),
        transfer_runtime: Arc::clone(&core.ed2k_transfers),
        metadata_store: core.metadata_store.clone(),
        diagnostics: Arc::clone(&core.kad_publish_diagnostics),
        ed2k_listener: Arc::new(TcpListener::bind(bind).await.unwrap()),
        server_state: Arc::new(RwLock::new(Ed2kServerState::default())),
        kad_firewall: Arc::new(Mutex::new(KadFirewallState::default())),
        kad_buddy: Arc::new(Mutex::new(KadBuddyState::new())),
        network: test_network_config_with_store(
            &root,
            KadLocalStoreConfig::default(),
            SnoopQueueConfig::default(),
        ),
        kad_notes_dirty: Arc::clone(&core.kad_notes_dirty),
        file_publication: core.kad_file_publication.clone(),
    }
}

#[tokio::test]
async fn idle_publication_releases_borrowed_credit_and_forgets_withdrawn_demand() {
    let runtime = publish_loop_fixture("kad-empty-live-limit").await;
    let mut active = KadSharedPublishActiveCounts::default();
    active.capacity.coverage.eligible_files = 100_000;
    active.capacity.coverage.overdue_keywords = 90;
    active.capacity.coverage.publish_packets_per_second = 96;
    active.capacity.coverage.capacity_limited = true;
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let mut tasks = JoinSet::new();
    for limit in [64, 2] {
        *runtime.ceiling.lock().unwrap() = limit;
        assert_eq!(
            publish_kad_due_shared_files(&runtime, &mut schedule, &mut tasks, &mut active)
                .await
                .unwrap(),
            0
        );
        let diag = kad_publish_diagnostics::snapshot(&runtime.diagnostics);
        assert_eq!(diag.phase, "idle");
        let coverage = diag.coverage;
        assert_eq!(coverage.eligible_files, 0);
        assert_eq!(coverage.overdue_keywords, 0);
        assert_eq!(coverage.operator_max_packets_per_second, limit);
        assert!(coverage.publish_packets_per_second <= coverage.effective_max_packets_per_second);
        assert!(coverage.effective_max_packets_per_second <= limit);
        assert!(coverage.index_complete);
        assert!(!coverage.capacity_limited);
    }
}

fn confirm_kad_listener(firewall: &mut KadFirewallState) {
    let now = OffsetDateTime::now_utc();
    firewall.begin_tcp_recheck(now);
    for address in [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(198, 51, 100, 2)] {
        let ip = IpAddr::V4(address);
        assert!(firewall.try_begin_tcp_firewall_probe(ip, now));
        assert!(firewall.record_tcp_open_ack(ip, tokio::time::Instant::now(), now));
    }
    assert_eq!(firewall.tcp_firewalled(), Some(false));
}

#[tokio::test]
async fn source_publish_tcp_does_not_assume_a_bound_listener_is_open() {
    let runtime = publish_loop_fixture("kad-publish-unchecked").await;
    assert_ne!(runtime.ed2k_listener.local_addr().unwrap().port(), 0);
    let (gate, _) = kad_publish_gate_input(&runtime).await;
    assert!(gate.tcp_firewalled);
    assert!(!gate.udp_open && !gate.buddy_connected);

    // Server HighID still proves the common listener if the Kad check fails.
    let now = OffsetDateTime::now_utc();
    let mut firewall = runtime.kad_firewall.lock().await;
    firewall.begin_tcp_recheck(now);
    firewall.finish_tcp_recheck(now);
    assert_eq!(firewall.tcp_firewalled(), Some(true));
    drop(firewall);
    runtime.server_state.write().await.client_id = Some(0x0102_0304);
    assert!(!kad_publish_gate_input(&runtime).await.0.tcp_firewalled);
}

#[tokio::test]
async fn source_publish_tcp_accepts_kad_proof_even_with_a_server_low_id() {
    let runtime = publish_loop_fixture("kad-publish-server-low").await;
    runtime.server_state.write().await.client_id = Some(1);
    assert!(kad_publish_gate_input(&runtime).await.0.tcp_firewalled);
    confirm_kad_listener(&mut *runtime.kad_firewall.lock().await);
    let (gate, _) = kad_publish_gate_input(&runtime).await;
    assert!(!gate.tcp_firewalled);
    assert!(!gate.udp_open && !gate.buddy_connected);
    // This is a Kad publication decision. Same-server callbacks still see LowID.
    assert_eq!(
        runtime.server_state.read().await.tcp_firewalled(),
        Some(true)
    );
}

#[tokio::test]
async fn source_publish_tcp_rechecks_proof_and_endpoint_before_dispatch() {
    use emulebb_ed2k::reachability::NatPortGrant;

    let mut runtime = publish_loop_fixture("kad-publish-withdrawal").await;
    let authority = ReachabilityRuntimeAuthority::new();
    let lease = authority.begin_runtime();
    runtime.reachability = authority.reader();
    let writer = lease.writer();
    let bound = runtime.ed2k_listener.local_addr().unwrap().port();
    let mapped = if bound == 50000 { 50001 } else { 50000 };
    let original = Ipv4Addr::new(192, 0, 2, 24);
    writer.set_fallback_public_ip(original);
    let guard = source_publish_guard(
        &runtime,
        runtime.reachability.callback_endpoint(bound),
        SourceRouteProof::Open {
            verified_udp_port: None,
        },
    );
    runtime.server_state.write().await.client_id = Some(0x0102_0304);
    assert!(guard.is_current());
    runtime.server_state.write().await.client_id = Some(1);
    assert!(!guard.is_current());
    confirm_kad_listener(&mut *runtime.kad_firewall.lock().await);
    assert!(guard.is_current());
    {
        let _busy = runtime.kad_firewall.lock().await;
        assert!(!guard.is_current());
    }
    writer.set_nat_mapped_ports(NatPortGrant::new(mapped, None), None);
    assert!(!guard.is_current());
    let replacement = source_publish_guard(
        &runtime,
        runtime.reachability.callback_endpoint(bound),
        SourceRouteProof::Open {
            verified_udp_port: None,
        },
    );
    assert!(replacement.is_current());
    writer.set_fallback_public_ip(Ipv4Addr::new(192, 0, 2, 25));
    writer.set_fallback_public_ip(original);
    assert!(!replacement.is_current());
}

#[tokio::test]
async fn source_publish_gate_requires_current_udp_binding() {
    let mut runtime = publish_loop_fixture("kad-source-publish-binding").await;
    let authority = ReachabilityRuntimeAuthority::new();
    let reachability = authority.begin_runtime();
    runtime.reachability = authority.reader();
    runtime.dht.set_running(true);
    runtime.server_state.write().await.client_id = Some(1);
    let a = Ipv4Addr::new(192, 0, 2, 1);
    let b = Ipv4Addr::new(192, 0, 2, 2);
    let helper = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 3));
    let port = runtime.dht.bind_addr().unwrap().port();

    reachability.writer().set_fallback_public_ip(a);
    runtime.dht.set_public_ip_for_udp_keys(Some(a)).await;
    {
        let mut firewall = runtime.kad_firewall.lock().await;
        let now = OffsetDateTime::now_utc();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let binding = runtime.dht.udp_probe_binding();
        assert!(firewall.begin_udp_check_for_binding([helper], [port], now, binding, deadline));
        assert!(matches!(
            firewall.record_firewall_udp_packet(helper, 0, port, now),
            FirewallUdpPacketOutcome::Open(_)
        ));
        // Starting another check on the same binding keeps the completed result.
        assert!(firewall.begin_udp_check_for_binding([helper], [port], now, binding, deadline));
    }
    assert!(kad_publish_gate_input(&runtime).await.0.udp_open);
    assert!(kad_publish_gate_input(&runtime).await.1.is_some());

    reachability.writer().set_fallback_public_ip(b);
    let (gate, direct_route) = kad_publish_gate_input(&runtime).await;
    assert!(gate.tcp_firewalled);
    assert!(!gate.udp_open);
    assert!(direct_route.is_none());
    runtime.dht.set_public_ip_for_udp_keys(Some(b)).await;
    let (gate, direct_route) = kad_publish_gate_input(&runtime).await;
    assert!(!gate.udp_open);
    assert!(direct_route.is_none());
    let firewall = runtime.kad_firewall.lock().await;
    assert!(firewall.udp_open && firewall.udp_verified);
}

#[tokio::test]
async fn source_publish_dispatch_omits_internal_port_after_same_binding_translation() {
    let mut runtime = publish_loop_fixture("kad-source-publish-translated-port").await;
    let authority = ReachabilityRuntimeAuthority::new();
    let reachability = authority.begin_runtime();
    runtime.reachability = authority.reader();
    runtime.dht.set_running(true);
    let ip = Ipv4Addr::new(192, 0, 2, 1);
    reachability.writer().set_fallback_public_ip(ip);
    runtime.dht.set_public_ip_for_udp_keys(Some(ip)).await;
    let binding = runtime.dht.udp_probe_binding();
    let internal_port = runtime.dht.bind_addr().unwrap().port();
    let external_port = if internal_port == 53_000 {
        53_001
    } else {
        53_000
    };
    let helper = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
    let tcp = runtime.ed2k_listener.local_addr().unwrap().port();
    runtime.server_state.write().await.client_id = Some(0x0102_0304);
    let mut previous_guard = None;
    let mut admitted_verdict = None;

    for (verified_port, expected_explicit_port) in [
        (internal_port, Some(internal_port)),
        (external_port, None),
        (internal_port, Some(internal_port)),
    ] {
        let mut firewall = runtime.kad_firewall.lock().await;
        let now = OffsetDateTime::now_utc();
        assert!(firewall.begin_udp_check_for_binding(
            [helper],
            [internal_port, external_port],
            now,
            binding,
            tokio::time::Instant::now() + Duration::from_secs(30),
        ));
        assert!(matches!(
            firewall.record_firewall_udp_packet(helper, 0, verified_port, now),
            FirewallUdpPacketOutcome::Open(_)
        ));
        let (verdict, explicit_port) = kad_hello::kad_source_udp_advertisement(
            &runtime.dht,
            &runtime.reachability,
            &firewall,
            internal_port,
        );
        assert!(verdict.is_some_and(|verdict| verdict.open && verdict.binding == binding));
        assert_eq!(verdict.unwrap().verified_port, Some(verified_port));
        if let Some(previous) = admitted_verdict.replace(verdict) {
            // Even on the original socket the gate cannot authorize a store
            // against the previous mapping while a different port is verified.
            assert!(previous != verdict);
        }
        let tags = build_source_publish_tags(
            explicit_port,
            SourcePublishSettings {
                tcp_port: 4662,
                obfuscation_enabled: true,
            },
            1024,
            SourcePublishReachability::DirectUdpCallback,
            runtime.dht.own_id(),
        );
        let advertised_port = tags.iter().find_map(|tag| match (&tag.name, &tag.value) {
            (TagName::Short(tag_name::SOURCEUPORT), TagValue::U16(port)) => Some(*port),
            _ => None,
        });
        assert_eq!(advertised_port, expected_explicit_port);
        drop(firewall);
        let guard = source_publish_guard(
            &runtime,
            runtime.reachability.callback_endpoint(tcp),
            SourceRouteProof::Open {
                verified_udp_port: Some(verified_port),
            },
        );
        assert!(guard.is_current());
        if let Some(previous) = previous_guard.replace(guard) {
            assert!(!previous.is_current());
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DuringLookup {
    Stable,
    Withdraw,
    RemapTcp,
    ReuseTcp,
}

/// Suspend the actual source lookup between route admission and wire dispatch.
async fn source_store_across_lookup(route: SourcePublishReachability, change: DuringLookup) {
    use emulebb_ed2k::reachability::NatPortGrant;
    use emulebb_kad_proto::Res;
    use emulebb_kad_routing::Contact;
    use tokio::net::UdpSocket;

    let mut runtime = publish_loop_fixture("kad-store-translation-change").await;
    let authority = ReachabilityRuntimeAuthority::new();
    let lease = authority.begin_runtime();
    runtime.reachability = authority.reader();
    let public = Ipv4Addr::new(198, 51, 100, 10);
    lease.writer().set_fallback_public_ip(public);
    let dht = &runtime.dht;
    dht.set_public_ip_for_udp_keys(Some(public)).await;
    let binding = dht.udp_probe_binding();
    let local = dht.bind_addr().unwrap().port();
    let external = if local == 51000 { 51001 } else { 51000 };
    let helper = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 4));
    let now = OffsetDateTime::now_utc();
    let mut firewall = runtime.kad_firewall.lock().await;
    assert!(firewall.begin_udp_check_for_binding(
        [helper],
        [local, external],
        now,
        binding,
        tokio::time::Instant::now() + Duration::from_secs(30),
    ));
    let FirewallUdpPacketOutcome::Open(open) =
        firewall.record_firewall_udp_packet(helper, 0, external, now)
    else {
        panic!("initial UDP proof")
    };
    lease
        .writer()
        .set_peer_confirmed_udp_port_for_ip_at(external, Some(public), open.completed_at);
    let proof = firewall
        .current_udp_peer_verification(binding, now)
        .unwrap();
    let via_buddy = matches!(route, SourcePublishReachability::BuddyRelay { .. });
    if via_buddy {
        assert!(firewall.retire_udp_peer_verification(proof));
        lease.writer().retire_udp_peer_verification(proof);
    }
    let (admitted, explicit) =
        kad_hello::kad_source_udp_advertisement(dht, &runtime.reachability, &firewall, local);
    if via_buddy {
        assert!(!admitted.is_some_and(|v| v.open));
        assert_eq!(explicit, Some(local));
    } else {
        assert!(admitted.is_some_and(|verdict| verdict.verified_port == Some(external)));
        assert_eq!(explicit, None);
    }
    drop(firewall);

    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut contact = Contact::new(
        NodeId::from_bytes([4; 16]),
        Ipv4Addr::LOCALHOST,
        peer.local_addr().unwrap().port(),
        4662,
        4,
    );
    contact.verified = true;
    contact.mark_alive();
    dht.add_contact(contact).await.unwrap();
    let driver = dht.start();
    let tcp = runtime.ed2k_listener.local_addr().unwrap().port();
    let relay = CancellationToken::new();
    let (route_proof, expected_type) = match route {
        SourcePublishReachability::Open => {
            runtime.server_state.write().await.client_id = Some(0x0102_0304);
            (
                SourceRouteProof::Open {
                    verified_udp_port: Some(external),
                },
                1,
            )
        }
        SourcePublishReachability::DirectUdpCallback => {
            (SourceRouteProof::DirectUdp(admitted.unwrap()), 6)
        }
        SourcePublishReachability::BuddyRelay { .. } => (SourceRouteProof::Buddy(relay.clone()), 3),
    };
    let guard = source_publish_guard(
        &runtime,
        runtime.reachability.callback_endpoint(tcp),
        route_proof,
    );
    let tags = build_source_publish_tags(
        explicit,
        SourcePublishSettings {
            tcp_port: tcp,
            obfuscation_enabled: true,
        },
        1024,
        route,
        dht.own_id(),
    );
    let publish = dht.publish_source_while_route_is_current(
        Ed2kHash::from_bytes(*b"1234567890abcdef"),
        dht.own_id(),
        tags,
        RpcWorkClass::Publish,
        1,
        Some(guard),
    );
    let exercise = async {
        tokio::pin!(publish);
        let mut buf = [0; 1024];
        let (len, sender) = tokio::select! {
            result = &mut publish => panic!("source store finished before lookup: {result:?}"),
            request = peer.recv_from(&mut buf) => request.unwrap(),
        };
        let KadPacket::Req(lookup) = KadPacket::decode(&buf[..len]).unwrap() else {
            panic!("expected source routing lookup")
        };
        let withdraw = change != DuringLookup::Stable;
        match change {
            DuringLookup::Stable => {}
            DuringLookup::RemapTcp | DuringLookup::ReuseTcp => {
                let remapped = if tcp == 52000 { 52001 } else { 52000 };
                lease
                    .writer()
                    .set_nat_mapped_ports(NatPortGrant::new(remapped, None), None);
                assert_eq!(runtime.reachability.advertised_tcp_port(tcp), remapped);
                if change == DuringLookup::ReuseTcp {
                    lease.writer().set_nat_mapped_ports(None, None);
                    assert_eq!(runtime.reachability.advertised_tcp_port(tcp), tcp);
                }
                assert_eq!(dht.udp_probe_binding(), binding);
            }
            DuringLookup::Withdraw if via_buddy => relay.cancel(),
            DuringLookup::Withdraw if route == SourcePublishReachability::Open => {
                runtime.server_state.write().await.client_id = Some(1);
            }
            DuringLookup::Withdraw => {
                let mut state = runtime.kad_firewall.lock().await;
                assert!(state.retire_udp_peer_verification(proof));
                lease.writer().retire_udp_peer_verification(proof);
                assert_eq!(dht.udp_probe_binding(), binding);
            }
        }
        let response = KadPacket::Res(Res {
            target: lookup.target,
            contacts: Vec::new(),
        });
        peer.send_to(&response.encode().unwrap(), sender)
            .await
            .unwrap();
        tokio::select! {
            result = &mut publish => {
                assert!(withdraw && matches!(result, Err(DhtError::SearchBusy)));
                assert_eq!(peer.try_recv_from(&mut buf).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
            }
            packet = peer.recv_from(&mut buf) => {
                let (len, from) = packet.unwrap();
                assert_eq!(from, sender);
                let KadPacket::PublishSourceReq(store) = KadPacket::decode(&buf[..len]).unwrap() else {
                    panic!("expected source store")
                };
                assert_eq!(store.target, lookup.target);
                assert!(store.tags.iter().any(|tag| matches!((&tag.name, &tag.value),
                    (TagName::Short(tag_name::SOURCETYPE), TagValue::U8(kind)) if *kind == expected_type)));
                assert!(store.tags.iter().any(|tag| matches!((&tag.name, &tag.value),
                    (TagName::Short(tag_name::SOURCEPORT), TagValue::U16(port)) if *port == tcp)));
                assert!(!withdraw, "sent a stale {route:?} store during lookup with TCP {tcp}");
                let ack = KadPacket::PublishRes(PublishRes { target: store.target, load: 1, options: None });
                peer.send_to(&ack.encode().unwrap(), sender).await.unwrap();
                assert_eq!(publish.await.unwrap().acked_contacts, 1);
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), exercise)
        .await
        .unwrap();
    assert_eq!(
        dht.available_search_permits(),
        dht.max_concurrent_searches()
    );
    dht.close_transport();
    driver.await.unwrap();
}

#[tokio::test]
async fn source_publish_rechecks_direct_udp_after_lookup() {
    for change in [DuringLookup::Stable, DuringLookup::Withdraw] {
        source_store_across_lookup(SourcePublishReachability::DirectUdpCallback, change).await;
    }
}

#[tokio::test]
async fn source_publish_tcp_rechecks_high_id_after_lookup() {
    for change in [
        DuringLookup::Stable,
        DuringLookup::Withdraw,
        DuringLookup::RemapTcp,
        DuringLookup::ReuseTcp,
    ] {
        source_store_across_lookup(SourcePublishReachability::Open, change).await;
    }
}

#[tokio::test]
async fn source_publish_remap_with_direct_udp() {
    for change in [DuringLookup::RemapTcp, DuringLookup::ReuseTcp] {
        source_store_across_lookup(SourcePublishReachability::DirectUdpCallback, change).await;
    }
}

#[tokio::test]
async fn source_publish_remap_with_buddy() {
    let route = SourcePublishReachability::BuddyRelay {
        buddy_ip: Ipv4Addr::new(192, 0, 2, 10),
        buddy_kad_port: 4672,
    };
    for change in [
        DuringLookup::Stable,
        DuringLookup::Withdraw,
        DuringLookup::RemapTcp,
        DuringLookup::ReuseTcp,
    ] {
        source_store_across_lookup(route, change).await;
    }
}

#[tokio::test]
async fn kad_hello_does_not_advertise_closed_udp_for_a_previous_binding() {
    let mut runtime = publish_loop_fixture("kad-hello-category-binding").await;
    let authority = ReachabilityRuntimeAuthority::new();
    let reachability = authority.begin_runtime();
    runtime.reachability = authority.reader();
    runtime.dht.set_running(true);
    let ip = Ipv4Addr::new(192, 0, 2, 1);
    let helpers = [Ipv4Addr::new(192, 0, 2, 2), Ipv4Addr::new(192, 0, 2, 3)].map(IpAddr::V4);
    reachability.writer().set_fallback_public_ip(ip);
    runtime.dht.set_public_ip_for_udp_keys(Some(ip)).await;
    {
        let now = OffsetDateTime::now_utc();
        let port = runtime.dht.bind_addr().unwrap().port();
        let mut firewall = runtime.kad_firewall.lock().await;
        assert!(firewall.begin_udp_check_for_binding(
            helpers,
            [port],
            now,
            runtime.dht.udp_probe_binding(),
            tokio::time::Instant::now() + Duration::from_secs(30),
        ));
        for helper in helpers {
            firewall.record_udp_check_request_sent(helper);
            firewall.record_helper_test_failed(helper, "closed UDP test path");
        }
        assert!(!firewall.finish_udp_check(now).unwrap().open);
    }

    for expected_closed in [true, false] {
        if !expected_closed {
            runtime.dht.set_running(false);
            runtime.dht.set_running(true);
        }
        let request = kad_hello::build_kad_hello_request(
            &runtime.dht,
            &runtime.ed2k_listener,
            &runtime.server_state,
            &runtime.kad_firewall,
            &runtime.reachability,
            KAD_VERSION,
        )
        .await
        .unwrap();
        let response = kad_hello::build_kad_hello_response(
            &runtime.dht,
            &runtime.ed2k_listener,
            &runtime.server_state,
            &runtime.kad_firewall,
            &runtime.reachability,
            false,
            KAD_VERSION,
        )
        .await
        .unwrap();
        for tags in [request.tags, response.tags] {
            let udp_closed = tags.iter().any(|tag| {
                matches!((&tag.name, &tag.value), (TagName::Short(tag_name::KADMISCOPTIONS), TagValue::U8(flags)) if *flags & 1 != 0)
            });
            assert_eq!(udp_closed, expected_closed);
        }
    }
}

#[tokio::test]
async fn keyword_batch_completion_preserves_last_success_until_one_contact_acks_all() {
    let runtime = publish_loop_fixture("kad-keyword-batch-settlement").await;
    let files = [[0x21; 16], [0x42; 16]].map(|hash| Ed2kHash::from_bytes(hash).to_string());
    let keyword = "sample";
    runtime.file_publication.keyword_started(&files, keyword);
    runtime
        .file_publication
        .keyword_finished(&files, keyword, Some(42));
    let target = NodeId::from_bytes([0x33; 16]);
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let mut tasks = JoinSet::new();
    let mut active = KadSharedPublishActiveCounts::default();
    let mut totals = PublishAttemptStats::default();
    let mut published_count = 0;

    for fully_acked in [0, 1] {
        let started_at = Instant::now();
        for file in &files {
            active.capacity.admitted(
                KadSharedPublishKind::Keyword,
                file.parse().unwrap(),
                started_at,
                schedule.has_keyword_clock(file, keyword),
            );
            schedule.mark_keyword_published(file, keyword, started_at);
        }
        active.started(KadSharedPublishKind::Keyword);
        runtime.file_publication.keyword_started(&files, keyword);
        let outcome_files = files.to_vec();
        tasks.spawn(async move {
            KadSharedPublishOutcome {
                advertisements: Default::default(),
                kind: KadSharedPublishKind::Keyword,
                file_hashes: outcome_files,
                keyword: Some((keyword.to_string(), target)),
                source: None,
                started_at,
                result: Ok(PublishAttemptStats {
                    attempted_contacts: 3,
                    acked_contacts: 1,
                    fully_acked_keyword_contacts: fully_acked,
                    ..Default::default()
                }),
            }
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while !tasks.is_empty() {
                drain_completed_kad_publish_tasks(
                    &runtime,
                    &mut schedule,
                    &mut tasks,
                    &mut totals,
                    &mut PublishAttemptStats::default(),
                    &mut PublishAttemptStats::default(),
                    &mut published_count,
                    &mut 0,
                    &mut 0,
                    &mut active,
                )
                .await;
            }
        })
        .await
        .unwrap();

        for file in &files {
            let state = runtime.file_publication.snapshot(file);
            let success = state.keywords[keyword].last_success_at_s;
            if fully_acked == 0 {
                assert_eq!(success, Some(42));
            } else {
                assert!(success.is_some_and(|time| time > 42));
            }
        }
        assert_eq!(published_count, fully_acked as usize * files.len());
        let coverage = active.capacity.snapshot();
        assert_eq!(coverage.attempted_keyword_files, files.len());
        assert_eq!(coverage.acknowledged_keyword_files, published_count);
        let diagnostics = kad_publish_diagnostics::snapshot(&runtime.diagnostics);
        assert_eq!(diagnostics.keyword_published_total, published_count);
        assert_eq!(diagnostics.keyword_acked_contacts_total, fully_acked);
    }
    // Three partial contacts can contribute one normalized answer to the
    // protocol without storing a complete keyword batch on any contact.
    assert_eq!(totals.acked_contacts, 2);
    assert_eq!(totals.fully_acked_keyword_contacts, 1);
}

#[tokio::test]
async fn only_acknowledged_source_and_notes_count_as_published() {
    let runtime = publish_loop_fixture("kad-single-store-settlement").await;
    for acked_contacts in [0, 2] {
        let stats = PublishAttemptStats {
            attempted_contacts: 2,
            acked_contacts,
            ..Default::default()
        };
        for kind in [KadSharedPublishKind::Source, KadSharedPublishKind::Notes] {
            record_kad_publish_completion(&runtime, kind, 1, stats);
        }
        let diagnostics = kad_publish_diagnostics::snapshot(&runtime.diagnostics);
        let published = usize::from(acked_contacts > 0);
        assert_eq!(diagnostics.completed_count, 2 * (1 + published));
        assert_eq!(diagnostics.source_published_total, published);
        assert_eq!(diagnostics.notes_published_total, published);
        assert_eq!(diagnostics.source_acked_contacts_total, acked_contacts);
        assert_eq!(diagnostics.notes_acked_contacts_total, acked_contacts);
    }
}

async fn settle_keywords(
    runtime: &KadPublishLoopRuntime,
    schedule: &mut kad_publish_schedule::KadPublishSchedule,
    tasks: &mut JoinSet<KadSharedPublishOutcome>,
    active: &mut KadSharedPublishActiveCounts,
) -> usize {
    let mut published_count = 0;
    while !tasks.is_empty() {
        drain_completed_kad_publish_tasks(
            runtime,
            schedule,
            tasks,
            &mut PublishAttemptStats::default(),
            &mut PublishAttemptStats::default(),
            &mut PublishAttemptStats::default(),
            &mut published_count,
            &mut 0,
            &mut 0,
            active,
        )
        .await;
    }
    published_count
}

#[tokio::test]
async fn a_pruned_keyword_cannot_regain_its_siblings_ack_after_mutation() {
    use super::kad_publish_candidates::ranked_publication_fixture;

    let runtime = publish_loop_fixture("kad-keyword-mutation").await;
    let catalog = runtime.transfer_runtime.shared_catalog();
    let entries = [ranked_publication_fixture(1), ranked_publication_fixture(2)];
    let files = entries.each_ref().map(|entry| entry.file_hash.clone());
    let ids = files
        .each_ref()
        .map(|file| file.parse::<Ed2kHash>().unwrap());
    catalog.write().await.replace_with(Vec::from(entries));
    let tickets = {
        let view = catalog.read().await;
        ids.map(|id| {
            view.watch_advertisement(id, AdvertisementKind::Keyword)
                .unwrap()
        })
    };

    let mut active = KadSharedPublishActiveCounts::default();
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let kind = KadSharedPublishKind::Keyword;
    let term = "alpha";
    let started_at = Instant::now();
    for id in ids {
        active.capacity.admitted(kind, id, started_at, false);
    }
    active.started(kind);
    mark_kad_keyword_publish_started(
        &runtime.metadata_store,
        &mut schedule,
        &files,
        term,
        started_at,
        unix_time_millis(),
    );
    runtime.file_publication.keyword_started(&files, term);

    // Pruning sees an active writer. By the time the sibling is
    // acknowledged, its neighbor is eligible for a new search again.
    let writer = runtime
        .transfer_runtime
        .begin_shared_file_mutation(&[ids[0].0])
        .unwrap();
    let dispatch = tickets[0].clone();
    assert!(!dispatch.is_current());
    assert!(tickets[1].is_current());
    drop(writer);
    let fresh = catalog
        .read()
        .await
        .watch_advertisement(ids[0], AdvertisementKind::Keyword)
        .unwrap();
    assert!(fresh.is_current());

    let mut tasks = JoinSet::new();
    let outcome = KadSharedPublishOutcome {
        advertisements: Arc::new(ids.into_iter().map(|id| id.0).zip(tickets).collect()),
        kind,
        file_hashes: files.to_vec(),
        keyword: Some((term.to_owned(), keyword_target(term))),
        source: None,
        started_at,
        result: Ok(PublishAttemptStats {
            attempted_contacts: 1,
            acked_contacts: 1,
            fully_acked_keyword_contacts: 1,
            ..Default::default()
        }),
    };
    tasks.spawn(async move { outcome });
    let count = settle_keywords(&runtime, &mut schedule, &mut tasks, &mut active).await;
    assert_eq!(count, 1);
    assert!(!dispatch.is_current());
    assert!(fresh.is_current());
    assert_eq!(active.capacity.snapshot().acknowledged_keyword_files, 1);
    assert!(!schedule.owns_keyword_attempt(&files[0], term, started_at));
    assert!(schedule.owns_keyword_attempt(&files[1], term, started_at));
    let rows = runtime
        .metadata_store
        .load_kad_outbound_publish_schedule()
        .unwrap()
        .publishes;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].file_hash, files[1]);
}

#[tokio::test]
async fn stale_keyword_ack_and_busy_outcomes_settle_only_the_original_rows() {
    let runtime = publish_loop_fixture("kad-publication-replacement").await;
    let files = [[0x11; 16], [0x22; 16]].map(|hash| Ed2kHash::from_bytes(hash).to_string());
    let keyword = "sample";
    let target = keyword_target(keyword);
    let retired = "retired";
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let mut active = KadSharedPublishActiveCounts::default();
    let started_at = Instant::now();
    let replacement = started_at + Duration::from_secs(2);
    let mut tasks = JoinSet::new();
    for hash in &files {
        active.capacity.admitted(
            KadSharedPublishKind::Keyword,
            hash.parse().unwrap(),
            started_at,
            false,
        );
        schedule.mark_keyword_published(hash, keyword, started_at);
    }
    schedule.mark_notes_published(&files[0], started_at);
    schedule.mark_keyword_published(&files[0], retired, started_at);
    runtime.file_publication.keyword_started(&files, keyword);
    runtime
        .file_publication
        .keyword_started(&files[..1], retired);
    schedule.retain_only([files[1].as_str()]);
    runtime.file_publication.forget(&files[0]);
    schedule.mark_keyword_published(&files[0], keyword, replacement);
    schedule.mark_notes_published(&files[0], replacement);
    runtime
        .file_publication
        .keyword_started(&files[..1], keyword);
    let original = files.to_vec();
    let replaced = files[0].clone();
    let loaded_reply = || {
        Ok(PublishAttemptStats {
            attempted_contacts: 1,
            acked_contacts: 1,
            fully_acked_keyword_contacts: 1,
            total_load: 100,
            load_responses: 1,
            ..Default::default()
        })
    };
    for outcome in [
        KadSharedPublishOutcome {
            advertisements: Default::default(),
            kind: KadSharedPublishKind::Keyword,
            file_hashes: original,
            keyword: Some((keyword.to_string(), target)),
            source: None,
            started_at,
            result: loaded_reply(),
        },
        KadSharedPublishOutcome {
            advertisements: Default::default(),
            kind: KadSharedPublishKind::Keyword,
            file_hashes: vec![replaced.clone()],
            keyword: Some((retired.to_string(), keyword_target(retired))),
            source: None,
            started_at,
            result: loaded_reply(),
        },
        KadSharedPublishOutcome {
            advertisements: Default::default(),
            kind: KadSharedPublishKind::Keyword,
            file_hashes: vec![replaced.clone()],
            keyword: Some((keyword.to_string(), target)),
            source: None,
            started_at,
            result: Err(KadSharedPublishError::Busy),
        },
        KadSharedPublishOutcome {
            advertisements: Default::default(),
            kind: KadSharedPublishKind::Notes,
            file_hashes: vec![replaced],
            keyword: None,
            source: None,
            started_at,
            result: Err(KadSharedPublishError::Busy),
        },
    ] {
        active.started(outcome.kind);
        tasks.spawn(async move { outcome });
    }
    let published_count = settle_keywords(&runtime, &mut schedule, &mut tasks, &mut active).await;
    assert_eq!(published_count, 1);
    let coverage = active.capacity.snapshot();
    assert_eq!(coverage.attempted_keyword_files, 2);
    assert_eq!(coverage.acknowledged_keyword_files, 1);
    assert!(schedule.owns_keyword_attempt(&files[0], keyword, replacement));
    assert!(schedule.owns_notes_attempt(&files[0], replacement));
    // A live sibling still reports load for the whole word. A fully
    // withdrawn batch must leave neither a pacing nor a durable load hold.
    let now = Instant::now();
    assert!(schedule.keyword_due(&files[0], retired, now));
    let next_refresh = replacement + kad_publish_schedule::KAD_KEYWORD_REPUBLISH_INTERVAL;
    assert!(!schedule.keyword_due(&files[0], keyword, next_refresh));
    let holds = runtime
        .metadata_store
        .load_kad_keyword_load_deferrals(OffsetDateTime::now_utc().unix_timestamp())
        .unwrap();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].target_node_id, target.to_be_bytes());
    assert_eq!(
        runtime.file_publication.snapshot(&files[0]).keywords[keyword].phase,
        crate::shared_file_publication::TrackedPublishPhase::Publishing
    );
    assert_eq!(
        runtime.file_publication.snapshot(&files[1]).keywords[keyword].phase,
        crate::shared_file_publication::TrackedPublishPhase::Published
    );
}

#[test]
fn keyword_publish_entries_batch_matching_files_up_to_stock_limit() {
    let mut shared_files = (0..160)
        .map(|index| {
            KadKeywordPublishCandidate::new(
                Ed2kHash::from_bytes([index as u8; 16]).to_string(),
                format!("Ubuntu Python Sample {index}.iso"),
                1000 + index,
                None,
            )
            .expect("test hash is valid")
        })
        .collect::<Vec<_>>();
    shared_files.push(
        KadKeywordPublishCandidate::new(
            Ed2kHash::from_bytes([0xFE; 16]).to_string(),
            "Apache Camel Sample.iso".to_string(),
            1,
            None,
        )
        .expect("test hash is valid"),
    );

    let entries = kad_keyword_publish_entries_for_keyword(
        &shared_files,
        "ubuntu",
        KAD_KEYWORD_PUBLISH_FILE_LIMIT,
        0,
    );

    assert_eq!(entries.len(), KAD_KEYWORD_PUBLISH_FILE_LIMIT);
    assert_eq!(entries[0].1.file_hash, Ed2kHash::from_bytes([0_u8; 16]));
    assert_eq!(entries[149].1.file_hash, Ed2kHash::from_bytes([149_u8; 16]));
    assert!(
        entries
            .iter()
            .all(|(_, entry)| entry.tags.iter().any(|tag| tag == &Tag::sources(1)))
    );
}

#[test]
fn keyword_publish_entries_start_at_triggering_file_and_wrap() {
    let shared_files = (0..160)
        .map(|index| {
            KadKeywordPublishCandidate::new(
                Ed2kHash::from_bytes([index as u8; 16]).to_string(),
                format!("Ubuntu Python Sample {index}.iso"),
                1000 + index,
                None,
            )
            .expect("test hash is valid")
        })
        .collect::<Vec<_>>();

    let entries = kad_keyword_publish_entries_for_keyword(
        &shared_files,
        "ubuntu",
        KAD_KEYWORD_PUBLISH_FILE_LIMIT,
        155,
    );

    assert_eq!(entries.len(), KAD_KEYWORD_PUBLISH_FILE_LIMIT);
    assert_eq!(entries[0].1.file_hash, Ed2kHash::from_bytes([155_u8; 16]));
    assert_eq!(entries[4].1.file_hash, Ed2kHash::from_bytes([159_u8; 16]));
    assert_eq!(entries[5].1.file_hash, Ed2kHash::from_bytes([0_u8; 16]));
    assert_eq!(entries[149].1.file_hash, Ed2kHash::from_bytes([144_u8; 16]));
}

#[test]
fn keyword_publish_source_count_is_self_inclusive() {
    let mut candidate = KadKeywordPublishCandidate::new(
        Ed2kHash([7; 16]).to_string(),
        "Ubuntu Sample.iso".into(),
        4096,
        None,
    )
    .unwrap();
    for (observed, expected) in [
        (0, 1),
        (1, 1),
        (2, 2),
        (4, 4),
        (65_500, 65_500),
        (65_501, 1),
        (65_535, 1),
    ] {
        candidate.complete_sources = observed;
        let entries = kad_keyword_publish_entries_for_keyword(
            std::slice::from_ref(&candidate),
            "ubuntu",
            1,
            0,
        );
        use emulebb_kad_proto::{KadPacket, NodeId, PublishEntry, PublishKeyReq};
        let publication = &entries[0].1;
        assert!(publication.tags.contains(&Tag::sources(expected)));
        let packet = KadPacket::PublishKeyReq(PublishKeyReq {
            target: NodeId::from_bytes([0x22; 16]),
            entries: vec![PublishEntry {
                hash: publication.file_hash,
                tags: publication.tags.clone(),
            }],
        });
        let encoded = packet.encode().unwrap();
        eprintln!("Kad keyword packet {expected} {encoded:02x?}");
        let KadPacket::PublishKeyReq(request) = KadPacket::decode(&encoded).unwrap() else {
            panic!("unexpected Kad packet");
        };
        // Inspect the received bytes through the search reader, which does not
        // use the publisher's estimate or the upload queue.
        let entry = request.entries.into_iter().next().unwrap();
        let result = emulebb_kad_dht::SearchResult::from_tags(entry.hash, entry.tags);
        assert_eq!(result.source_count, Some(expected));
    }
}

#[test]
fn keyword_publish_entry_includes_stock_media_tags_and_omits_redundant_text() {
    let shared_files = vec![
        KadKeywordPublishCandidate::new(
            Ed2kHash::from_bytes([9_u8; 16]).to_string(),
            "Example Artist - File Title.mp3".to_string(),
            1_024,
            None,
        )
        .unwrap()
        .with_media(Ed2kMediaMetadata {
            artist: "Example Artist".to_string(),
            album: "Different Album".to_string(),
            title: "File Title".to_string(),
            length_seconds: 240,
            bitrate_kbps: 192,
            codec: "AAC".to_string(),
        }),
    ];

    let entries = kad_keyword_publish_entries_for_keyword(
        &shared_files,
        "example",
        KAD_KEYWORD_PUBLISH_FILE_LIMIT,
        0,
    );
    let tags = &entries[0].1.tags;
    assert!(
        !tags
            .iter()
            .any(|tag| tag.name == emulebb_kad_proto::TagName::Short(tag_name::MEDIA_ARTIST))
    );
    assert!(
        !tags
            .iter()
            .any(|tag| tag.name == emulebb_kad_proto::TagName::Short(tag_name::MEDIA_TITLE))
    );
    assert!(tags.contains(&Tag::new_short(
        tag_name::MEDIA_ALBUM,
        TagValue::String("Different Album".to_string())
    )));
    assert!(tags.contains(&Tag::new_short(tag_name::MEDIA_LENGTH, TagValue::UInt(240))));
    assert!(tags.contains(&Tag::new_short(
        tag_name::MEDIA_BITRATE,
        TagValue::UInt(192)
    )));
    assert!(tags.contains(&Tag::new_short(
        tag_name::MEDIA_CODEC,
        TagValue::String("AAC".to_string())
    )));
}

#[test]
fn keyword_publish_entry_publishes_self_inclusive_source_count() {
    // An unobserved complete file still supplies one local copy.
    let shared_files = vec![
        KadKeywordPublishCandidate::new(
            Ed2kHash::from_bytes([7_u8; 16]).to_string(),
            "Ubuntu Sample.iso".to_string(),
            4096,
            None,
        )
        .expect("test hash is valid"),
    ];

    let entries = kad_keyword_publish_entries_for_keyword(
        &shared_files,
        "ubuntu",
        KAD_KEYWORD_PUBLISH_FILE_LIMIT,
        0,
    );

    assert_eq!(entries.len(), 1);
    assert!(entries[0].1.tags.iter().any(|tag| tag == &Tag::sources(1)));
}

#[test]
fn kad_shared_publish_active_counts_follow_mfc_store_caps() {
    let mut counts = KadSharedPublishActiveCounts::default();
    assert_eq!(
        kad_shared_publish_kind_cap(KadSharedPublishKind::Keyword),
        KAD_KEYWORD_PUBLISH_IN_FLIGHT_CAP
    );
    assert_eq!(
        kad_shared_publish_kind_cap(KadSharedPublishKind::Source),
        KAD_SOURCE_PUBLISH_IN_FLIGHT_CAP
    );
    assert_eq!(
        kad_shared_publish_kind_cap(KadSharedPublishKind::Notes),
        KAD_NOTES_PUBLISH_IN_FLIGHT_CAP
    );

    for _ in 0..KAD_KEYWORD_PUBLISH_IN_FLIGHT_CAP {
        assert!(counts.can_start(KadSharedPublishKind::Keyword));
        counts.started(KadSharedPublishKind::Keyword);
    }
    assert!(!counts.can_start(KadSharedPublishKind::Keyword));
    counts.finished(KadSharedPublishKind::Keyword);
    assert!(counts.can_start(KadSharedPublishKind::Keyword));

    counts.started(KadSharedPublishKind::Notes);
    assert!(!counts.can_start(KadSharedPublishKind::Notes));
    counts.finished(KadSharedPublishKind::Notes);
    assert!(counts.can_start(KadSharedPublishKind::Notes));
}

#[test]
fn kad_shared_publish_budget_reserves_search_capacity() {
    assert_eq!(kad_shared_file_publish_in_flight_budget_for(1), 1);
    assert_eq!(kad_shared_file_publish_in_flight_budget_for(2), 1);
    assert_eq!(kad_shared_file_publish_in_flight_budget_for(5), 4);
    assert_eq!(
        kad_shared_file_publish_in_flight_budget_for(KAD_SHARED_FILE_PUBLISH_DHT_SEARCH_CAP),
        KAD_SHARED_FILE_PUBLISH_KIND_CAP_TOTAL
    );
}

#[test]
fn kad_rpc_class_budgets_give_publish_traversals_room_to_converge() {
    let budgets = kad_rpc_class_budgets();
    assert_eq!(
        budgets.publish_max_outbound_pps,
        KAD_PUBLISH_MAX_OUTBOUND_PPS
    );
    assert!(
        budgets.publish_max_outbound_pps > RpcClassBudgetConfig::default().publish_max_outbound_pps
    );
}

#[tokio::test]
async fn kad_publish_schedule_survives_runtime_replacement_and_only_retires_old_sources() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let store = &core.metadata_store;
    let now = Instant::now();
    let a = Ipv4Addr::new(192, 0, 2, 10);
    let b = Ipv4Addr::new(192, 0, 2, 11);
    let hash = Ed2kHash::from_bytes([0x12; 16]).to_string();
    let waiting = Ed2kHash::from_bytes([0x34; 16]).to_string();
    let mut first = core.kad_publish_schedule.acquire(store).await;
    first.observe_source_ip(Some(a));
    let old = first.mark_source_published(&hash, now, None);
    first.mark_source_published(&waiting, now, None);
    first.mark_keyword_published(&hash, "keyword", now);
    first.mark_notes_published(&hash, now);
    first.advance_cursor(0, 2, 5);
    drop(first);

    let mut replacement = core.kad_publish_schedule.acquire(store).await;
    replacement.observe_source_ip(None);
    replacement.observe_source_ip(Some(a));
    assert!(!replacement.source_due(&hash, now, None));
    replacement.observe_source_ip(Some(b));
    assert_eq!(replacement.cursor(5), 2);
    assert!(!replacement.owns_source_attempt(&hash, old));
    assert!(replacement.source_due(&hash, now, None));
    assert!(replacement.source_due(&waiting, now, None));
    assert!(!replacement.keyword_due(&hash, "keyword", now));
    assert!(!replacement.notes_due(&hash, now));
    let new = replacement.mark_source_published(&hash, now, None);
    drop(replacement);

    // Another flap before the scan has reached every file must preserve
    // both the new publication and the outstanding work for address B.
    let mut resumed = core.kad_publish_schedule.acquire(store).await;
    resumed.observe_source_ip(Some(b));
    assert!(resumed.owns_source_attempt(&hash, new));
    assert!(!resumed.source_due(&hash, now, None));
    assert!(resumed.source_due(&waiting, now, None));
}

#[test]
fn reopened_publication_clocks_reject_invalid_siblings_without_aliasing() {
    let path = unique_runtime_dir("kad-publication-clock-keys").join("metadata.sqlite");
    let hash = Ed2kHash::from_bytes([0x11; 16]).to_string();
    let other = Ed2kHash::from_bytes([0x22; 16]).to_string();
    let now = Instant::now();
    let seconds = time::OffsetDateTime::now_utc().unix_timestamp();
    let store = MetadataStore::open(&path).unwrap();
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    mark_kad_source_publish_started(
        &store,
        &mut schedule,
        &hash,
        now,
        (seconds - 1) * 1000,
        None,
    );
    mark_kad_notes_publish_started(&store, &mut schedule, &hash, now, (seconds - 2) * 1000);
    for (term, delta) in [("sample", 3), ("fixture", 4)] {
        mark_kad_keyword_publish_started(
            &store,
            &mut schedule,
            std::slice::from_ref(&hash),
            term,
            now,
            (seconds - delta) * 1000,
        );
    }
    drop(store);

    // Exercise the actual SQLite constraints. A later malformed sibling must
    // never supersede a valid hash clock during hydration.
    let db = rusqlite::Connection::open(&path).unwrap();
    for (kind, term) in [
        ("source", "sample"),
        ("notes", "sample"),
        ("keyword", ""),
        ("other", ""),
    ] {
        let error = db
            .execute(
                "INSERT OR REPLACE INTO kad_outbound_publish_schedule
                 (ed2k_hash, publish_kind, keyword, published_at_s, updated_at_s)
                 VALUES (?1, ?2, ?3, ?4, ?4)",
                rusqlite::params![[0x11_u8; 16].as_slice(), kind, term, seconds],
            )
            .unwrap_err();
        assert_eq!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::ConstraintViolation)
        );
    }
    drop(db);

    let reopened = MetadataStore::open(&path).unwrap();
    let rows = reopened
        .load_kad_outbound_publish_schedule()
        .unwrap()
        .publishes;
    assert_eq!(rows.len(), 4);
    for row in rows {
        assert_eq!(row.file_hash, hash);
        let offset = match row.key {
            MetadataKadOutboundPublishKey::Source => 1,
            MetadataKadOutboundPublishKey::Notes => 2,
            MetadataKadOutboundPublishKey::Keyword(term) => match term.as_str() {
                "sample" => 3,
                "fixture" => 4,
                other => panic!("unexpected keyword {other:?}"),
            },
        };
        assert_eq!(row.published_at_s, seconds - offset);
    }
    let mut restored = kad_publish_schedule::KadPublishSchedule::new();
    hydrate_kad_outbound_publish_schedule(&reopened, &mut restored);
    let restart = Instant::now();
    assert!(!restored.source_due(&hash, restart, None));
    assert!(!restored.notes_due(&hash, restart));
    assert!(!restored.keyword_due(&hash, "sample", restart));
    assert!(!restored.keyword_due(&hash, "fixture", restart));
    assert!(restored.keyword_due(&hash, "unseen", restart));
    assert!(restored.source_due(&other, restart, None));
    assert!(restored.notes_due(&other, restart));
    assert!(restored.keyword_due(&other, "sample", restart));
}

#[tokio::test]
async fn locally_paced_file_publications_release_only_owned_clocks_for_restart() {
    use emulebb_kad_dht::publish::SourcePublishGuard;

    let runtime = publish_loop_fixture("kad-paced-file-store").await;
    let store = &runtime.metadata_store;
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let mut tasks = JoinSet::new();
    let mut active = KadSharedPublishActiveCounts::default();
    let [refused, replaced, timeout, mixed] =
        [0x21, 0x42, 0x63, 0x84].map(|byte| Ed2kHash::from_bytes([byte; 16]).to_string());
    let start = Instant::now() - Duration::from_secs(3);
    let endpoint = Some("198.51.100.10:4672".parse().unwrap());
    for hash in [&refused, &replaced, &timeout, &mixed] {
        for kind in [KadSharedPublishKind::Source, KadSharedPublishKind::Notes] {
            let source = if kind == KadSharedPublishKind::Source {
                runtime.file_publication.source_started(hash);
                let attempt = mark_kad_source_publish_started(
                    store,
                    &mut schedule,
                    hash,
                    start,
                    unix_time_millis(),
                    endpoint,
                );
                Some(KadSourcePublishCompletion {
                    attempt,
                    guard: SourcePublishGuard::new(|| true),
                })
            } else {
                mark_kad_notes_publish_started(
                    store,
                    &mut schedule,
                    hash,
                    start,
                    unix_time_millis(),
                );
                None
            };
            active.started(kind);
            let error = if hash == &timeout {
                KadSharedPublishError::from(DhtError::SearchTimeout)
            } else if hash == &mixed {
                KadSharedPublishError::from(DhtError::PublishLookupPartiallyPaced)
            } else {
                KadSharedPublishError::DestinationDeferred
            };
            let file_hashes = vec![hash.clone()];
            tasks.spawn(async move {
                KadSharedPublishOutcome {
                    advertisements: Default::default(),
                    kind,
                    file_hashes,
                    keyword: None,
                    source,
                    started_at: start,
                    result: Err(error),
                }
            });
        }
    }
    let before = Instant::now();
    let replacement = mark_kad_source_publish_started(
        store,
        &mut schedule,
        &replaced,
        before,
        unix_time_millis(),
        endpoint,
    );
    mark_kad_notes_publish_started(store, &mut schedule, &replaced, before, unix_time_millis());
    while !tasks.is_empty() {
        drain_completed_kad_publish_tasks(
            &runtime,
            &mut schedule,
            &mut tasks,
            &mut PublishAttemptStats::default(),
            &mut PublishAttemptStats::default(),
            &mut PublishAttemptStats::default(),
            &mut 0,
            &mut 0,
            &mut 0,
            &mut active,
        )
        .await;
    }
    let window = emulebb_kad_dht::DESTINATION_WINDOW;
    let early = before + window - Duration::from_nanos(1);
    let due = Instant::now() + window;
    assert!(!schedule.source_due(&refused, early, endpoint));
    assert!(!schedule.notes_due(&refused, early));
    assert!(schedule.source_due(&refused, due, endpoint));
    assert!(schedule.notes_due(&refused, due));
    assert!(!schedule.source_due(&mixed, early, endpoint));
    assert!(schedule.source_due(&mixed, due, endpoint));
    assert!(!schedule.notes_due(&mixed, due));
    assert!(schedule.owns_source_attempt(&replaced, replacement));
    assert!(schedule.owns_notes_attempt(&replaced, before));
    assert_eq!(
        schedule.source_last_publish_unix_ms(&refused, due, 500_000),
        0
    );
    assert_eq!(
        schedule.notes_last_publish_unix_ms(&refused, due, 500_000),
        0
    );

    let mut restored = kad_publish_schedule::KadPublishSchedule::new();
    hydrate_kad_outbound_publish_schedule(store, &mut restored);
    assert!(restored.source_due(&refused, before, endpoint));
    assert!(restored.notes_due(&refused, before));
    assert!(restored.source_due(&mixed, before, endpoint));
    assert!(!restored.notes_due(&mixed, due));
    for hash in [&replaced, &timeout] {
        assert!(!restored.source_due(hash, due, endpoint));
        assert!(!restored.notes_due(hash, due));
    }
}

#[tokio::test]
async fn refused_keyword_stores_clear_only_owned_clocks_and_retry_after_one_window() {
    let runtime = publish_loop_fixture("kad-local-keyword-refusal").await;
    let files = [[0x21; 16], [0x42; 16]].map(|hash| Ed2kHash::from_bytes(hash).to_string());
    let term = "sample";
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let now = Instant::now();
    let start = now - Duration::from_secs(2);
    mark_kad_keyword_publish_started(
        &runtime.metadata_store,
        &mut schedule,
        &files,
        term,
        start,
        unix_time_millis(),
    );
    runtime.file_publication.keyword_started(&files, term);
    // A newer admission owns the second file by the time the first one completes.
    mark_kad_keyword_publish_started(
        &runtime.metadata_store,
        &mut schedule,
        &files[1..],
        term,
        now,
        unix_time_millis(),
    );
    let mut tasks = JoinSet::new();
    let mut active = KadSharedPublishActiveCounts::default();
    active.started(KadSharedPublishKind::Keyword);
    let hashes = files.to_vec();
    tasks.spawn(async move {
        KadSharedPublishOutcome {
            advertisements: Default::default(),
            kind: KadSharedPublishKind::Keyword,
            file_hashes: hashes,
            keyword: Some((term.to_owned(), keyword_target(term))),
            source: None,
            started_at: start,
            result: Err(KadSharedPublishError::DestinationDeferred),
        }
    });
    let mut published = 0usize;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !tasks.is_empty() {
            drain_completed_kad_publish_tasks(
                &runtime,
                &mut schedule,
                &mut tasks,
                &mut PublishAttemptStats::default(),
                &mut PublishAttemptStats::default(),
                &mut PublishAttemptStats::default(),
                &mut published,
                &mut 0,
                &mut 0,
                &mut active,
            )
            .await;
        }
    })
    .await
    .unwrap();
    assert_eq!(published, 0);
    let window = emulebb_kad_dht::DESTINATION_WINDOW;
    let due = Instant::now() + window;
    assert!(!schedule.keyword_due(&files[0], term, now + window - Duration::from_nanos(1)));
    assert!(schedule.keyword_due(&files[0], term, due));
    assert!(!schedule.keyword_due(&files[1], term, due));
    let rows = runtime
        .metadata_store
        .load_kad_outbound_publish_schedule()
        .unwrap()
        .publishes;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].file_hash, files[1]);
}

#[test]
fn keyword_batch_waits_for_the_destination_window_before_selecting_the_same_contacts() {
    let store = MetadataStore::in_memory().unwrap();
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let at = Instant::now();
    let term = "ubuntu";
    let files: Vec<_> = (1..=300u16).map(|n| format!("{n:032x}")).collect();
    let (first, rest) = files.split_at(KAD_KEYWORD_PUBLISH_FILE_LIMIT);
    assert_eq!(first.len(), 150);
    mark_kad_keyword_publish_started(&store, &mut schedule, first, term, at, unix_time_millis());
    // All three KEY datagrams per contact are needed by the first batch.
    // A second lookup must not spend the other files' 24-hour clocks.
    let next = at + Duration::from_secs(60);
    for hash in rest {
        assert!(!schedule.keyword_due(hash, term, at + Duration::from_secs(2)));
        assert!(!schedule.keyword_due(hash, term, next - Duration::from_nanos(1)));
        assert!(schedule.keyword_due(hash, term, next));
        assert!(schedule.keyword_due(hash, "linux", at));
    }
    for hash in first {
        assert!(!schedule.keyword_due(hash, term, next));
    }
    assert_eq!(
        store
            .load_kad_outbound_publish_schedule()
            .unwrap()
            .publishes
            .len(),
        first.len()
    );
}

#[test]
fn kad_outbound_publish_schedule_advances_when_store_search_starts() {
    let store = MetadataStore::in_memory().unwrap();
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let started_at = Instant::now();
    let published_at_ms = 12_345;
    let keyword = "ubuntu";
    let keyword_hashes = vec![
        Ed2kHash::from_bytes([0x11; 16]).to_string(),
        Ed2kHash::from_bytes([0x22; 16]).to_string(),
    ];
    let source_hash = Ed2kHash::from_bytes([0x33; 16]).to_string();
    let notes_hash = Ed2kHash::from_bytes([0x44; 16]).to_string();

    mark_kad_keyword_publish_started(
        &store,
        &mut schedule,
        &keyword_hashes,
        keyword,
        started_at,
        published_at_ms,
    );
    mark_kad_source_publish_started(
        &store,
        &mut schedule,
        &source_hash,
        started_at,
        published_at_ms,
        None,
    );
    mark_kad_notes_publish_started(
        &store,
        &mut schedule,
        &notes_hash,
        started_at,
        published_at_ms,
    );

    for file_hash in &keyword_hashes {
        assert!(!schedule.keyword_due(file_hash, keyword, started_at));
    }
    assert!(!schedule.source_due(&source_hash, started_at, None));
    assert!(!schedule.notes_due(&notes_hash, started_at));

    let persisted = store.load_kad_outbound_publish_schedule().unwrap();
    assert_eq!(persisted.publishes.len(), 4);
    assert!(persisted.publishes.iter().any(|publish| {
        publish.file_hash == keyword_hashes[0]
            && matches!(&publish.key, MetadataKadOutboundPublishKey::Keyword(term) if term.as_str() == keyword)
            && publish.published_at_s == published_at_ms / 1000
    }));
    assert!(persisted.publishes.iter().any(|publish| {
        publish.file_hash == source_hash
            && publish.key == MetadataKadOutboundPublishKey::Source
            && publish.published_at_s == published_at_ms / 1000
    }));
    assert!(persisted.publishes.iter().any(|publish| {
        publish.file_hash == notes_hash
            && publish.key == MetadataKadOutboundPublishKey::Notes
            && publish.published_at_s == published_at_ms / 1000
    }));
}

#[test]
fn busy_rollback_makes_publish_due_again_while_timeout_keeps_it_advanced() {
    // Publish-G2: a `Busy` outcome (store search could not be created, no
    // packet sent -> oracle PrepareLookup==NULL) rolls the admission-advanced
    // clock back to due so the file retries next tick; a `TimedOut`/`Failed`
    // outcome does NOT roll back (the search WAS created and sent), so that
    // file keeps waiting its interval.
    let path = unique_runtime_dir("kad-publish-clock-rollback").join("metadata.sqlite");
    let store = MetadataStore::open(&path).unwrap();
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let started_at = Instant::now();
    let published_at_ms = unix_time_millis();
    let keyword = "ubuntu";
    let sibling = "linux";
    let busy_keyword_hash = Ed2kHash::from_bytes([0x11; 16]).to_string();
    let busy_source_hash = Ed2kHash::from_bytes([0x22; 16]).to_string();
    let busy_notes_hash = Ed2kHash::from_bytes([0x33; 16]).to_string();
    let timeout_source_hash = Ed2kHash::from_bytes([0x44; 16]).to_string();

    // Admission advances every clock (keyword/source/notes).
    mark_kad_keyword_publish_started(
        &store,
        &mut schedule,
        std::slice::from_ref(&busy_keyword_hash),
        keyword,
        started_at,
        published_at_ms,
    );
    mark_kad_keyword_publish_started(
        &store,
        &mut schedule,
        std::slice::from_ref(&busy_keyword_hash),
        sibling,
        started_at,
        published_at_ms,
    );
    schedule.observe_source_route(SourcePublishReachability::Open, 4662, 4672);
    for hash in [&busy_source_hash, &timeout_source_hash] {
        mark_kad_source_publish_started(
            &store,
            &mut schedule,
            hash,
            started_at,
            published_at_ms,
            None,
        );
    }
    mark_kad_notes_publish_started(
        &store,
        &mut schedule,
        &busy_notes_hash,
        started_at,
        published_at_ms,
    );
    assert!(!schedule.keyword_due(&busy_keyword_hash, keyword, started_at));
    assert!(!schedule.keyword_due(&busy_keyword_hash, sibling, started_at));
    assert!(!schedule.source_due(&busy_source_hash, started_at, None));
    assert!(!schedule.source_due(&timeout_source_hash, started_at, None));
    assert!(!schedule.notes_due(&busy_notes_hash, started_at));

    // Busy rollback on the keyword/source/notes stores that never sent a packet.
    rewind_kad_publish_admission(
        &store,
        &mut schedule,
        KadSharedPublishKind::Keyword,
        std::slice::from_ref(&busy_keyword_hash),
        Some(keyword),
        KadPublishRollback::Busy { started_at },
    );
    rewind_kad_publish_admission(
        &store,
        &mut schedule,
        KadSharedPublishKind::Source,
        std::slice::from_ref(&busy_source_hash),
        None,
        KadPublishRollback::Busy { started_at },
    );
    rewind_kad_publish_admission(
        &store,
        &mut schedule,
        KadSharedPublishKind::Notes,
        std::slice::from_ref(&busy_notes_hash),
        None,
        KadPublishRollback::Busy { started_at },
    );

    // Busy targets are due again immediately (re-selectable next tick).
    assert!(schedule.keyword_due(&busy_keyword_hash, keyword, started_at));
    assert!(!schedule.keyword_due(&busy_keyword_hash, sibling, started_at));
    assert!(schedule.source_due(&busy_source_hash, started_at, None));
    assert!(schedule.notes_due(&busy_notes_hash, started_at));
    // The timed-out source (created + sent, no rollback) keeps its clock.
    assert!(!schedule.source_due(&timeout_source_hash, started_at, None));

    // Restart restores the unaffected sibling and timed-out source only.
    drop(store);
    let reopened = MetadataStore::open(&path).unwrap();
    let mut restored = kad_publish_schedule::KadPublishSchedule::new();
    hydrate_kad_outbound_publish_schedule(&reopened, &mut restored);
    let now = Instant::now();
    assert_eq!(
        reopened
            .load_kad_outbound_publish_schedule()
            .unwrap()
            .publishes
            .len(),
        2
    );
    assert!(restored.keyword_due(&busy_keyword_hash, keyword, now));
    assert!(!restored.keyword_due(&busy_keyword_hash, sibling, now));
    assert!(restored.source_due(&busy_source_hash, now, None));
    assert!(!restored.source_due(&timeout_source_hash, now, None));
    assert!(restored.notes_due(&busy_notes_hash, now));
}

#[tokio::test]
async fn retired_source_results_cannot_settle_replacement_advertisements() {
    use crate::shared_file_publication::TrackedPublishPhase;
    use emulebb_kad_dht::publish::SourcePublishGuard;

    let runtime = publish_loop_fixture("kad-buddy-source-settlement").await;
    let [old_ack, old_busy, cancelled, live, withdrawn] =
        [0x11, 0x22, 0x33, 0x44, 0x66].map(|byte| Ed2kHash::from_bytes([byte; 16]).to_string());
    let old_endpoint = "198.51.100.10:4672".parse().unwrap();
    let new_endpoint = "198.51.100.10:4680".parse().unwrap();
    let at = Instant::now();
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let superseded = Ed2kHash::from_bytes([0x55; 16]).to_string();
    schedule.observe_source_route(SourcePublishReachability::DirectUdpCallback, 4662, 53000);
    runtime.file_publication.source_started(&superseded);
    let previous_port = mark_kad_source_publish_started(
        &runtime.metadata_store,
        &mut schedule,
        &superseded,
        at,
        49_000,
        None,
    );
    schedule.observe_source_route(SourcePublishReachability::DirectUdpCallback, 4662, 53001);
    let mut start = |file: &str, endpoint, wall_ms| {
        runtime.file_publication.source_started(file);
        mark_kad_source_publish_started(
            &runtime.metadata_store,
            &mut schedule,
            file,
            at,
            wall_ms,
            Some(endpoint),
        )
    };
    let old_ack_attempt = start(&old_ack, old_endpoint, 50_000);
    let old_busy_attempt = start(&old_busy, old_endpoint, 50_000);
    let cancelled_attempt = start(&cancelled, old_endpoint, 51_000);
    let live_attempt = start(&live, new_endpoint, 71_000);

    let current_ack_attempt = start(&old_ack, new_endpoint, 70_000);
    let current_busy_attempt = start(&old_busy, new_endpoint, 70_000);
    runtime.file_publication.source_started(&withdrawn);
    let withdrawn_attempt = mark_kad_source_publish_started(
        &runtime.metadata_store,
        &mut schedule,
        &withdrawn,
        at,
        72_000,
        None,
    );
    let mut tasks = JoinSet::new();
    let mut active = KadSharedPublishActiveCounts::default();
    for (file, attempt, retired, busy) in [
        (&superseded, previous_port, false, false),
        (&old_ack, old_ack_attempt, true, false),
        (&old_busy, old_busy_attempt, true, true),
        (&cancelled, cancelled_attempt, true, false),
        (&withdrawn, withdrawn_attempt, true, false),
        (&live, live_attempt, false, false),
    ] {
        // An ACK can arrive before the route is retired but be settled afterwards.
        let guard = if file == &withdrawn {
            SourcePublishGuard::new(|| false)
        } else {
            let relay = CancellationToken::new();
            if retired {
                relay.cancel();
            }
            SourcePublishGuard::new(move || !relay.is_cancelled())
        };
        let file = file.clone();
        active.started(KadSharedPublishKind::Source);
        tasks.spawn(async move {
            KadSharedPublishOutcome {
                advertisements: Default::default(),
                kind: KadSharedPublishKind::Source,
                file_hashes: vec![file],
                keyword: None,
                source: Some(KadSourcePublishCompletion { attempt, guard }),
                started_at: at,
                result: if busy {
                    Err(KadSharedPublishError::Busy)
                } else {
                    Ok(PublishAttemptStats {
                        acked_contacts: 1,
                        ..Default::default()
                    })
                },
            }
        });
    }

    let mut published = 0;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !tasks.is_empty() {
            drain_completed_kad_publish_tasks(
                &runtime,
                &mut schedule,
                &mut tasks,
                &mut PublishAttemptStats::default(),
                &mut PublishAttemptStats::default(),
                &mut PublishAttemptStats::default(),
                &mut 0,
                &mut published,
                &mut 0,
                &mut active,
            )
            .await;
        }
    })
    .await
    .unwrap();

    let persisted = runtime
        .metadata_store
        .load_kad_outbound_publish_schedule()
        .unwrap();
    for (file, attempt) in [
        (&old_ack, current_ack_attempt),
        (&old_busy, current_busy_attempt),
    ] {
        assert!(schedule.owns_source_attempt(file, attempt));
        let publication = runtime.file_publication.snapshot(file).source.unwrap();
        assert_eq!(publication.phase, TrackedPublishPhase::Publishing);
        assert_eq!(publication.last_success_at_s, None);
        assert!(
            persisted
                .publishes
                .iter()
                .any(|row| &row.file_hash == file && row.published_at_s == 70)
        );
    }
    assert!(schedule.source_due(&superseded, at, None));
    assert!(!schedule.is_latest_source_attempt(&superseded, previous_port));
    assert!(
        runtime
            .file_publication
            .snapshot(&superseded)
            .source
            .is_none()
    );
    assert!(
        persisted
            .publishes
            .iter()
            .all(|row| row.file_hash != superseded)
    );
    for (file, endpoint) in [(&cancelled, Some(old_endpoint)), (&withdrawn, None)] {
        assert!(schedule.source_due(file, at, endpoint));
        assert!(persisted.publishes.iter().all(|row| &row.file_hash != file));
        assert!(runtime.file_publication.snapshot(file).source.is_none());
    }
    assert_eq!(
        runtime
            .file_publication
            .snapshot(&live)
            .source
            .unwrap()
            .phase,
        TrackedPublishPhase::Published
    );
    assert_eq!(published, 1);
    assert_eq!(active.count(KadSharedPublishKind::Source), 0);
}

#[test]
fn persisted_kad_calendar_seconds_restore_monotonic_elapsed_time() {
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let now = Instant::now();
    let wall_now_s = 1_700_000_000;
    let file_hash = Ed2kHash::from_bytes([0x99; 16]).to_string();
    let keyword = "ubuntu";
    for (key, published_at_s) in [
        (MetadataKadOutboundPublishKey::Source, 100),
        (MetadataKadOutboundPublishKey::Notes, wall_now_s + 1),
        (
            MetadataKadOutboundPublishKey::Keyword(
                MetadataKadOutboundKeyword::new(keyword).unwrap(),
            ),
            wall_now_s - 10,
        ),
    ] {
        schedule.hydrate_published(
            MetadataKadOutboundPublish {
                file_hash: file_hash.clone(),
                key,
                published_at_s,
                source_route: None,
            },
            wall_now_s,
            now,
        );
    }
    assert!(schedule.source_due(&file_hash, now, None));
    assert_eq!(
        schedule.source_last_publish_unix_ms(&file_hash, now, wall_now_s * 1000),
        100_000
    );
    assert!(!schedule.notes_due(&file_hash, now));
    assert_eq!(
        schedule.notes_last_publish_unix_ms(&file_hash, now, wall_now_s * 1000),
        wall_now_s * 1000
    );
    let just_before_keyword_due =
        now + kad_publish_schedule::KAD_KEYWORD_REPUBLISH_INTERVAL - Duration::from_secs(11);
    assert!(!schedule.keyword_due(&file_hash, keyword, just_before_keyword_due));
    assert!(schedule.keyword_due(
        &file_hash,
        keyword,
        just_before_keyword_due + Duration::from_secs(1)
    ));
}

#[test]
fn kad_keyword_load_deferral_survives_restart_and_expires_at_its_deadline() {
    let path = unique_runtime_dir("kad-keyword-load-restart").join("metadata.sqlite");
    let initial_s = 1_700_000_000;
    let expiry_s = initial_s + 604_800;
    let old_file = Ed2kHash([0x70; 16]).to_string();
    let new_file = Ed2kHash([0x71; 16]).to_string();
    let other_file = Ed2kHash([0x72; 16]).to_string();
    let keyword = "sample";
    let target = keyword_target(keyword);
    // One valid load reply can come from an incomplete three-packet store.
    let load = PublishAttemptStats {
        acked_contacts: 0,
        total_load: 100,
        load_responses: 1,
        ..Default::default()
    };
    let store = MetadataStore::open(&path).unwrap();
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let now = Instant::now();
    mark_kad_keyword_publish_started(
        &store,
        &mut schedule,
        std::slice::from_ref(&old_file),
        keyword,
        now,
        initial_s * 1000,
    );
    assert!(
        apply_kad_keyword_load_feedback(&store, &mut schedule, target, load, now, initial_s)
            .unwrap()
    );
    drop(store);

    let reopened = MetadataStore::open(&path).unwrap();
    let restart = Instant::now();
    let restore_s = expiry_s - 1;
    let mut restored = kad_publish_schedule::KadPublishSchedule::new();
    for clock in reopened
        .load_kad_outbound_publish_schedule()
        .unwrap()
        .publishes
    {
        restored.hydrate_published(clock, restore_s, restart);
    }
    restore_kad_keyword_load_deferrals(&reopened, &mut restored, restart, restore_s).unwrap();
    assert!(!restored.keyword_due(&old_file, keyword, restart));
    assert!(!restored.keyword_due(&new_file, "Sample", restart));
    assert!(restored.keyword_due(&other_file, "unrelated", restart));
    let deadline = restart + Duration::from_secs(1);
    assert!(!restored.keyword_due(&new_file, keyword, deadline - Duration::from_nanos(1)));
    assert!(restored.keyword_due(&new_file, keyword, deadline));
    restored.prune_keyword_load_deferrals(deadline);
    assert!(restored.keyword_due(&old_file, keyword, deadline));
    reopened.prune_kad_keyword_load_deferrals(expiry_s).unwrap();
    drop(reopened);

    let reopened = MetadataStore::open(&path).unwrap();
    let mut expired = kad_publish_schedule::KadPublishSchedule::new();
    restore_kad_keyword_load_deferrals(&reopened, &mut expired, restart, restore_s).unwrap();
    assert!(
        reopened
            .load_kad_keyword_load_deferrals(restore_s)
            .unwrap()
            .is_empty()
    );
    assert!(expired.keyword_due(&new_file, keyword, restart));
}

#[test]
fn kad_keyword_load_deferral_requires_load_samples_and_guards_on_write_failure() {
    let path = unique_runtime_dir("kad-keyword-load-failure").join("metadata.sqlite");
    let store = MetadataStore::open(&path).unwrap();
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER refuse_load_deferral BEFORE INSERT ON kad_keyword_load_deferrals
         BEGIN SELECT RAISE(ABORT, 'synthetic deferral write failure'); END;",
        )
        .unwrap();
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let keyword = "sample";
    let target = keyword_target(keyword);
    let now = Instant::now();
    let wall_now_s = 1_700_000_000;
    let no_load_sample = PublishAttemptStats {
        acked_contacts: 1,
        ..Default::default()
    };
    assert!(
        !apply_kad_keyword_load_feedback(
            &store,
            &mut schedule,
            target,
            no_load_sample,
            now,
            wall_now_s,
        )
        .unwrap()
    );
    assert!(schedule.keyword_due("new", keyword, now));
    let load = PublishAttemptStats {
        acked_contacts: 1,
        total_load: 100,
        load_responses: 1,
        ..Default::default()
    };
    assert!(
        apply_kad_keyword_load_feedback(&store, &mut schedule, target, load, now, wall_now_s,)
            .is_err()
    );
    assert!(!schedule.keyword_due("new", keyword, now));
    assert!(
        store
            .load_kad_keyword_load_deferrals(wall_now_s)
            .unwrap()
            .is_empty()
    );
}
