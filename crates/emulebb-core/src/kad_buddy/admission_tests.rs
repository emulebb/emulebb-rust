//! FINDBUDDY admission through the same target and capacity guard as other searches.
use super::*;
use crate::{
    KAD_BUDDY_TICK_SECS, KadBuddyRuntime, build_kad_find_buddy_request,
    tests::test_network_config_with_store, try_start_kad_buddy_search, unique_runtime_dir,
};
use emulebb_ed2k::reachability::ReachabilityRuntimeAuthority;
use emulebb_kad_dht::{DhtConfig, DhtNode, KadSearchStartError, RpcWorkClass};
use emulebb_kad_proto::{KadPacket, packet::Res};
use emulebb_kad_routing::Contact;
use std::sync::Arc;
use tokio::{
    net::{TcpListener, UdpSocket},
    time::timeout,
};

const NEED: BuddyNeedInput = BuddyNeedInput {
    tcp_firewalled: true,
    udp_requires_relay: true,
    kad_connected: true,
};

async fn fixture() -> (KadBuddyRuntime, UdpSocket) {
    let ip = Ipv4Addr::LOCALHOST;
    let peer = UdpSocket::bind((ip, 0)).await.unwrap();
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some((ip, 0).into()),
        node_id: NodeId::from_bytes([0x11; 16]),
        obfuscation_enabled: false,
        max_concurrent_searches: 2,
        ..Default::default()
    })
    .await
    .unwrap();
    let mut id = [0xee; 16]; // within tolerance of the complemented local ID
    id[15] = 1;
    dht.add_contact(Contact::new(
        NodeId::from_bytes(id),
        ip,
        peer.local_addr().unwrap().port(),
        4662,
        9,
    ))
    .await
    .unwrap();
    let runtime = KadBuddyRuntime {
        dht,
        reachability: ReachabilityRuntimeAuthority::new().reader(),
        ed2k_listener: Arc::new(TcpListener::bind((ip, 0)).await.unwrap()),
        server_state: Arc::default(),
        kad_firewall: Arc::default(),
        kad_buddy: Arc::default(),
        buddy_registry: crate::BuddySocketRegistry::new(),
        buddy_link_cancel: Arc::default(),
        buddy_manager_wake: Arc::default(),
        network: test_network_config_with_store(
            &unique_runtime_dir("buddy-admission"),
            Default::default(),
            Default::default(),
        ),
    };
    (runtime, peer)
}

fn tick(n: i64) -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + SignedDuration::seconds(n * KAD_BUDDY_TICK_SECS as i64)
}

#[tokio::test]
async fn exact_current_buddy_seed_gets_an_early_turn_and_silence_still_runs_a_lookup() {
    for (tcp_port, allowed, early) in [
        (4662, true, true),
        (4663, true, false),
        (4662, false, false),
    ] {
        let (runtime, peer) = fixture().await;
        let dht = &runtime.dht;
        let receiver = dht.start();
        let SocketAddr::V4(endpoint) = peer.local_addr().unwrap() else {
            unreachable!()
        };
        let request = build_kad_find_buddy_request(
            dht.own_id(),
            runtime.network.user_hash,
            &runtime.ed2k_listener,
            &runtime.reachability,
        )
        .unwrap();
        let target = request.buddy_id;
        let walk = dht
            .try_find_buddy_search_with_hints(
                request,
                RpcWorkClass::Interactive,
                HashSet::new(),
                vec![(endpoint, tcp_port)],
                move |probe| allowed && probe == endpoint,
            )
            .unwrap();
        let task = tokio::spawn(walk);
        let mut buf = [0; 512];
        // A remembered matching seed can receive FINDBUDDY in the first
        // packet. Changing the TCP endpoint or revoking policy restores the
        // normal lookup order. An unanswered early request also falls back.
        if early {
            let (n, _) = timeout(Duration::from_secs(3), peer.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert!(
                matches!(KadPacket::decode(&buf[..n]).unwrap(),KadPacket::FindBuddyReq(req) if req.buddy_id == target)
            );
        }
        let (n, _) = timeout(Duration::from_secs(3), peer.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(
            matches!(KadPacket::decode(&buf[..n]).unwrap(),KadPacket::Req(req) if req.target == target)
        );
        task.abort();
        let _ = task.await;
        assert_eq!(dht.available_search_permits(), 2);
        receiver.abort();
        let _ = receiver.await;
    }
}

#[tokio::test]
async fn busy_or_duplicate_buddy_search_retries_on_the_next_tick_then_honors_cooldown() {
    let (runtime, peer) = fixture().await;
    let dht = &runtime.dht;
    let receiver = dht.start();
    let binding = dht.udp_probe_binding();
    let target = buddy_search_target(dht.own_id());
    let hold = |target| {
        let mut request = build_kad_find_buddy_request(
            dht.own_id(),
            runtime.network.user_hash,
            &runtime.ed2k_listener,
            &runtime.reachability,
        )
        .unwrap();
        request.buddy_id = target;
        dht.try_find_buddy_search(request, RpcWorkClass::Interactive, HashSet::new())
            .unwrap()
    };
    let same = hold(target);
    let other = hold(NodeId::from_bytes([0x42; 16]));
    let mut state = KadBuddyState::new();
    let try_tick = |state: &mut KadBuddyState, n| {
        try_start_kad_buddy_search(&runtime, state, NEED, binding, tick(n))
    };
    for n in 0..3 {
        let error = try_tick(&mut state, n).err().unwrap();
        assert_eq!(
            error.downcast_ref::<KadSearchStartError>(),
            Some(&KadSearchStartError::SearchCapacityBusy)
        );
        assert!(state.last_search.is_none());
        assert_eq!(dht.available_search_permits(), 0);
    }
    drop(other);
    let error = try_tick(&mut state, 3).err().unwrap();
    assert_eq!(
        error.downcast_ref::<KadSearchStartError>(),
        Some(&KadSearchStartError::DuplicateTarget)
    );
    assert_eq!(dht.available_search_permits(), 1);
    assert!(!state.outgoing_search_is_current(tick(3), binding));
    let mut buf = [0; 512];
    assert_eq!(
        peer.try_recv_from(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    drop(same);

    let walk = try_tick(&mut state, 4).unwrap().expect("capacity returned");
    assert_eq!(dht.available_search_permits(), 1);
    let task = tokio::spawn(walk);
    let (n, from) = timeout(Duration::from_secs(3), peer.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let KadPacket::Req(req) = KadPacket::decode(&buf[..n]).unwrap() else {
        panic!("expected a lookup before FINDBUDDY");
    };
    assert_eq!(req.target, target);
    peer.send_to(
        &KadPacket::Res(Res {
            target,
            contacts: Vec::new(),
        })
        .encode()
        .unwrap(),
        from,
    )
    .await
    .unwrap();
    let (n, _) = timeout(Duration::from_secs(10), peer.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(KadPacket::decode(&buf[..n]).unwrap(), KadPacket::FindBuddyReq(req) if req.buddy_id == target)
    );
    // A real walk with no Buddy reply still spends the full interval.
    task.abort();
    let _ = task.await;
    assert_eq!(dht.available_search_permits(), 2);
    assert!(!state.should_search(
        NEED,
        tick(4) + SignedDuration::seconds(FIND_BUDDY_RETRY_SECS - 1)
    ));
    assert!(state.should_search(
        NEED,
        tick(4) + SignedDuration::seconds(FIND_BUDDY_RETRY_SECS)
    ));
    receiver.abort();
    let _ = receiver.await;
}

#[tokio::test]
async fn buddy_search_rechecks_need_and_binding_and_cannot_undo_a_replacement() {
    let (runtime, _peer) = fixture().await;
    let dht = &runtime.dht;
    let previous = dht.udp_probe_binding();
    let mut state = KadBuddyState::new();
    let recovered = BuddyNeedInput {
        tcp_firewalled: false,
        ..NEED
    };
    assert!(
        try_start_kad_buddy_search(&runtime, &mut state, recovered, previous, tick(0))
            .unwrap()
            .is_none()
    );
    dht.set_public_ip_for_udp_keys(Some(Ipv4Addr::new(192, 0, 2, 1)))
        .await;
    dht.set_public_ip_for_udp_keys(None).await;
    let binding = dht.udp_probe_binding();
    assert_ne!(previous, binding);
    assert!(
        try_start_kad_buddy_search(&runtime, &mut state, NEED, previous, tick(1))
            .unwrap()
            .is_none()
    );
    assert!(state.last_search.is_none());
    assert_eq!(dht.available_search_permits(), 2);

    let stale = try_start_kad_buddy_search(&runtime, &mut state, NEED, binding, tick(2))
        .unwrap()
        .unwrap();
    dht.set_public_ip_for_udp_keys(Some(Ipv4Addr::new(192, 0, 2, 2)))
        .await;
    let replacement = dht.udp_probe_binding();
    state.mark_search_started(tick(3), replacement);
    state.set_outgoing_buddy(OutgoingBuddy {
        client_hash: Ed2kHash::from_bytes([0x55; 16]),
        tcp_addr: (Ipv4Addr::LOCALHOST, 4662).into(),
        udp_addr: (Ipv4Addr::LOCALHOST, 4672).into(),
        connect_options: 0,
        acquired_at: tick(3),
    });
    timeout(Duration::from_secs(1), stale)
        .await
        .expect("discard stale walk");
    assert_eq!(dht.available_search_permits(), 2);
    // The fresh TCP lease retires its reply window. Completing a stale
    // walk must neither reopen it nor erase the new cooldown and lease.
    assert_eq!(
        state.last_search.map(|search| search.started),
        Some(tick(3))
    );
    assert!(state.active_search().is_none());
    assert!(state.has_outgoing_buddy());
    assert_eq!(
        state.outgoing_buddy_udp_endpoint(),
        Some((Ipv4Addr::LOCALHOST, 4672))
    );
}
