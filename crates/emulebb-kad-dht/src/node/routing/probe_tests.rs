use super::*;
use crate::DhtConfig;
use emulebb_kad_net::NetError;
use emulebb_kad_proto::{KAD_VERSION, packet::Res};
use std::time::{Duration, UNIX_EPOCH};
use tokio::net::UdpSocket;

async fn fixture(grade: u8) -> (DhtNode, UdpSocket, Contact) {
    let bind = (crate::test_bind_ip(), 0);
    let socket = UdpSocket::bind(bind).await.unwrap();
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some(bind.into()),
        obfuscation_enabled: false,
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let mut peer = Contact::new(
        NodeId::from_bytes([0x42; 16]),
        bind.0,
        socket.local_addr().unwrap().port(),
        4662,
        KAD_VERSION,
    );
    peer.verified = true;
    peer.probe_type = grade;
    let expiry = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    peer.created_at = expiry - Duration::from_secs(3600);
    peer.last_seen = peer.created_at;
    peer.expires_at = Some(expiry);
    dht.add_contact(peer.clone()).await.unwrap();
    (dht, socket, peer)
}

fn hello(dht: &DhtNode) -> HelloReq {
    HelloReq {
        node_id: dht.own_id(),
        tcp_port: 4662,
        version: KAD_VERSION,
        tags: vec![],
    }
}

async fn receive(socket: &UdpSocket) -> (KadPacket, SocketAddr) {
    let mut buf = [0; 512];
    let (len, from) = tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    (KadPacket::decode(&buf[..len]).unwrap(), from)
}

#[tokio::test]
async fn unavailable_udp_socket_preserves_the_verified_route_across_sweeps() {
    let (dht, _socket, peer) = fixture(2).await;
    let generation = dht
        .inner
        .routing_table
        .lock()
        .await
        .persistence_generation();
    // Keep Kad enabled so the failure occurs at UDP dispatch.
    dht.inner.transport.close();
    let resume = peer.expires_at.unwrap() + Duration::from_secs(12 * 3600);
    for minute in 0..=5 {
        let now = resume + Duration::from_secs(minute * 60);
        let sweep = dht
            .inner
            .routing_table
            .lock()
            .await
            .small_timer_maintenance(now);
        assert_eq!(sweep.probes.len(), 1);
        let probe = dht.routing_probe_contact(&peer.id).await.unwrap();
        assert!(matches!(
            dht.send_routing_probe(&probe, hello(&dht)).await,
            Err(DhtError::Net(NetError::ChannelClosed))
        ));
    }
    let retained = dht.closest_contacts_max_type(&peer.id, 1, 2).await;
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].expires_at, peer.expires_at);
    assert_eq!(retained[0].last_type_set_at, None);
    assert_eq!(
        dht.inner
            .routing_table
            .lock()
            .await
            .persistence_generation(),
        generation
    );
}

#[tokio::test]
async fn paused_probe_preserves_the_first_lookup_after_resume() {
    let (dht, socket, peer) = fixture(2).await;
    dht.set_running(false);
    // A suspended process misses all timers. Waking up past an expiry
    // must not spend a probe or discard the only working route.
    let resume = peer.expires_at.unwrap() + Duration::from_secs(12 * 3600);
    let sweep = dht
        .inner
        .routing_table
        .lock()
        .await
        .small_timer_maintenance(resume);
    assert_eq!(sweep.probes.len(), 1);
    assert!(sweep.removed.is_empty());
    assert!(matches!(
        dht.send_routing_probe(&peer, hello(&dht)).await,
        Err(DhtError::Net(NetError::KadStopped))
    ));
    assert!(matches!(socket.try_recv_from(&mut [0; 512]),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock));
    assert_eq!(dht.closest_contacts_max_type(&peer.id, 1, 2).await.len(), 1);
    let start = std::time::Instant::now();
    dht.set_running(true);
    let receiver = dht.start();
    assert_first_lookup(dht, socket, peer, start, receiver).await;
}

async fn assert_first_lookup(
    dht: DhtNode,
    socket: UdpSocket,
    peer: Contact,
    start: std::time::Instant,
    receiver: tokio::task::JoinHandle<()>,
) {
    let answer = async {
        let (KadPacket::Req(request), from) = receive(&socket).await else {
            panic!("expected a lookup without rebootstrap");
        };
        assert_eq!(request.recipient_id, peer.id);
        let reply = KadPacket::Res(Res {
            target: request.target,
            contacts: vec![],
        });
        socket
            .send_to(&reply.encode().unwrap(), from)
            .await
            .unwrap();
    };
    let lookup = dht.refresh_node_lookup(&peer.id, RpcWorkClass::Maintenance);
    let (outcome, ()) = tokio::join!(tokio::time::timeout(Duration::from_secs(3), lookup), answer);
    receiver.abort();
    let outcome = outcome.expect("the first lookup should complete without a retry");
    assert!(outcome.responded);
    assert_eq!(outcome.reqs_sent, 1);
    assert!(dht.inner.rpc.last_matched_reply().is_some());
    dht.set_running(false);
    assert!(dht.inner.rpc.last_matched_reply().is_none());
    dht.set_running(true);
    assert!(dht.inner.rpc.last_matched_reply().is_none());
    eprintln!(
        "retained_routes=1 lookup_requests={} elapsed={:?}",
        outcome.reqs_sent,
        start.elapsed()
    );
}

#[tokio::test]
async fn paced_probe_rechecks_current_route_and_filter_before_dispatch() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    enum Change {
        PublicAddress,
        Restart,
        Filter,
        Port,
        Refresh,
        Busy,
    }

    for change in [
        Change::PublicAddress,
        Change::Restart,
        Change::Filter,
        Change::Port,
        Change::Refresh,
        Change::Busy,
    ] {
        let (dht, socket, peer) = fixture(3).await;
        let blocked = Arc::new(AtomicBool::new(false));
        let current = Arc::clone(&blocked);
        assert!(dht.set_ip_filter(Arc::new(move |_| current.load(Ordering::Acquire))));

        // Spend the default one-packet maintenance credit. The HELLO must
        // capture its route before permission changes during the pacing wait.
        tokio::time::pause();
        dht.send_packet_with_class(
            addr_from_contact(&peer),
            &KadPacket::Ping,
            RpcWorkClass::Maintenance,
        )
        .await
        .unwrap();
        let probe = dht.send_routing_probe(&peer, hello(&dht));
        tokio::pin!(probe);
        tokio::select! {
            biased;
            outcome = &mut probe => panic!("probe unexpectedly completed before pacing: {outcome:?}"),
            () = std::future::ready(()) => {}
        }
        match change {
            Change::PublicAddress => {
                dht.set_public_ip_for_udp_keys(Some(std::net::Ipv4Addr::new(192, 0, 2, 1)))
                    .await
            }
            Change::Restart => {
                dht.set_running(false);
                dht.set_running(true);
            }
            Change::Filter => blocked.store(true, Ordering::Release),
            Change::Port => {
                let mut moved = peer.clone();
                moved.udp_port = if peer.udp_port == 4672 { 4673 } else { 4672 };
                dht.add_contact(moved.clone()).await.unwrap();
                let current = dht.routing_probe_contact(&peer.id).await.unwrap();
                assert_eq!(current.udp_port, moved.udp_port);
            }
            Change::Refresh => {
                let mut fresh = peer.clone();
                fresh.received_hello_packet = true;
                dht.add_contact(fresh).await.unwrap();
                assert!(dht.routing_probe_contact(&peer.id).await.is_none());
            }
            Change::Busy => {}
        }
        let expected = dht.routing_contacts().await.pop().unwrap();
        let busy = if matches!(change, Change::Busy) {
            Some(dht.inner.routing_table.lock().await)
        } else {
            None
        };
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(2), probe)
                .await
                .unwrap(),
            Err(DhtError::Net(NetError::RequestCancelled))
        ));
        drop(busy);
        tokio::time::resume();
        let maintenance = dht
            .rpc_observability()
            .work_classes
            .into_iter()
            .find(|class| class.class == RpcWorkClass::Maintenance)
            .unwrap();
        assert_eq!(maintenance.sent_packets, 1);
        assert!(matches!(receive(&socket).await.0, KadPacket::Ping));
        assert_eq!(
            socket.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let retained = dht.routing_contacts().await.pop().unwrap();
        assert!(watch::Stamp::from(&retained) == watch::Stamp::from(&expected));
    }
}

#[tokio::test]
async fn broad_silence_loopback_hello_reconfirms_before_first_lookup() {
    // Compare an ordinary ungraded recovery target with one that a stock
    // expiry sweep would already have removed from the routing table.
    for held in [false, true] {
        reconfirm_loopback_after_silence(held).await;
    }
}

async fn reconfirm_loopback_after_silence(held: bool) {
    let (dht, socket, peer) = fixture(if held { 3 } else { 2 }).await;
    let epoch = dht.inner.rpc.udp_probe_epoch();
    // Model dispatch receipts, never send to the synthetic /24s. Only the
    // fifth contact (loopback) participates in real HELLO and lookup I/O.
    {
        let mut table = dht.inner.routing_table.lock().await;
        let sent = tokio::time::Instant::now() - Duration::from_secs(121);
        for i in 1..=4 {
            let mut other = peer.clone();
            other.id = NodeId::from_bytes([i; 16]);
            other.ip = std::net::Ipv4Addr::new(10, 1, i, 1);
            other.probe_type = 3;
            table.add_contact(other.clone()).unwrap();
            dht.probe_watch().sent(&mut table, &other, epoch, sent);
        }
        if held {
            dht.probe_watch()
                .seed_expired_target(&mut table, &peer, sent);
        }
    }
    let probes = dht.routing_small_timer_maintenance().await;
    assert_eq!(probes.len(), 1);
    assert_eq!(probes[0].id, peer.id);
    let probe = dht.routing_probe_contact(&peer.id).await.unwrap();
    assert_eq!(probe.is_dead(), held);
    let health = dht.routing_probe_health();
    assert!(health.paused);
    assert_eq!(health.pauses, 1);
    assert_eq!(health.held_contacts, 4 + usize::from(held));
    assert_eq!(health.probes_while_paused, 0);
    if held {
        assert!(
            dht.closest_contacts_max_type(&peer.id, 1, 3)
                .await
                .is_empty()
        );
    }
    let receiver = dht.start();
    let mut packets = dht.subscribe_packets();
    dht.send_routing_probe(&probe, hello(&dht)).await.unwrap();
    let (KadPacket::HelloReq(_), from) = receive(&socket).await else {
        panic!("expected one HELLO");
    };
    assert!(dht.routing_probe_contact(&peer.id).await.is_none());
    socket
        .send_to(&KadPacket::Ping.encode().unwrap(), from)
        .await
        .unwrap();
    let ping = tokio::time::timeout(Duration::from_secs(3), packets.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(ping.packet, KadPacket::Ping));
    assert!(dht.inner.rpc.last_matched_reply().is_none());
    assert_eq!(
        dht.inner
            .routing_table
            .lock()
            .await
            .get(&peer.id)
            .unwrap()
            .probe_type,
        probe.probe_type
    );
    let start = std::time::Instant::now();
    let reply = KadPacket::HelloRes(emulebb_kad_proto::HelloRes {
        node_id: peer.id,
        tcp_port: peer.tcp_port,
        version: peer.kad_version,
        tags: vec![],
    });
    socket
        .send_to(&reply.encode().unwrap(), from)
        .await
        .unwrap();
    let packet = tokio::time::timeout(Duration::from_secs(3), packets.recv())
        .await
        .unwrap()
        .unwrap();
    let KadPacket::HelloRes(response) = &packet.packet else {
        panic!("expected HELLO_RES");
    };
    let result = dht
        .add_contact_from_hello(
            packet.reply_target(),
            response.node_id,
            response.tcp_port,
            response.version,
            &response.tags,
            packet.receiver_verify_key_valid,
        )
        .await;
    assert!(matches!(result.mutation, HelloRoutingMutation::Updated));
    assert!(dht.inner.rpc.last_matched_reply().is_some());
    assert_eq!(dht.routing_probe_health().probes_while_paused, 1);
    assert!(dht.routing_small_timer_maintenance().await.is_empty());
    let health = dht.routing_probe_health();
    assert!(!health.paused);
    assert_eq!(health.held_contacts, 4);
    assert_eq!(health.pauses, 1);
    {
        let mut table = dht.inner.routing_table.lock().await;
        for i in 1..=4 {
            assert!(table.remove(&NodeId::from_bytes([i; 16])));
        }
        let fresh = table.get(&peer.id).unwrap();
        assert_eq!(fresh.probe_type, 0);
        assert_ne!(fresh.expires_at, peer.expires_at);
    }
    eprintln!("modeled_silent_sites=4 loopback_held={held} loopback_probes=1 reconfirmed=1");
    assert_first_lookup(dht, socket, peer, start, receiver).await;
}

#[tokio::test]
async fn dispatched_probe_retires_a_silent_peer_at_the_stock_deadline() {
    let (dht, socket, peer) = fixture(3).await;
    dht.send_routing_probe(&peer, hello(&dht)).await.unwrap();
    let (KadPacket::HelloReq(request), _) = receive(&socket).await else {
        panic!("expected a maintenance HELLO");
    };
    assert_eq!(request, hello(&dht));
    let mut table = dht.inner.routing_table.lock().await;
    let aged = table.get(&peer.id).unwrap();
    assert!(aged.is_dead());
    let deadline = aged.last_type_set_at.unwrap() + Duration::from_secs(120);
    assert_eq!(aged.expires_at, Some(deadline));
    assert!(
        table
            .small_timer_maintenance(deadline - Duration::from_secs(1))
            .removed
            .is_empty()
    );
    assert_eq!(table.small_timer_maintenance(deadline).removed, [peer.id]);
}

#[tokio::test]
async fn probe_completion_cannot_demote_a_racing_hello_or_replacement_endpoint() {
    let (dht, _socket, peer) = fixture(2).await;
    let mut moved = peer.clone();
    moved.udp_port = if peer.udp_port == 4672 { 4673 } else { 4672 };
    dht.add_contact(moved.clone()).await.unwrap();
    dht.record_sent_probe(
        &peer,
        dht.inner.rpc.udp_probe_epoch(),
        tokio::time::Instant::now(),
    )
    .await;
    let current = dht.routing_probe_contact(&peer.id).await.unwrap();
    assert_eq!(current.udp_port, moved.udp_port);
    assert_eq!(current.probe_type, 2);

    let reply = KadReplyTarget::plaintext(addr_from_contact(&current));
    let outcome = dht
        .add_contact_from_hello(reply, peer.id, peer.tcp_port, peer.kad_version, &[], true)
        .await;
    assert!(matches!(outcome.mutation, HelloRoutingMutation::Updated));
    dht.record_sent_probe(
        &current,
        dht.inner.rpc.udp_probe_epoch(),
        tokio::time::Instant::now(),
    )
    .await;
    let refreshed = dht.routing_contacts().await.pop().unwrap();
    assert_eq!(refreshed.probe_type, 0);
    assert_eq!(
        refreshed.expires_at,
        Some(refreshed.last_seen + Duration::from_secs(2 * 3600))
    );
    assert!(dht.routing_probe_contact(&peer.id).await.is_none());
}
