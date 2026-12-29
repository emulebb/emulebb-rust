// These tests qualify the datagram handed to the UDP sender. No socket is
// opened to a public address. Use the runtime tests for ingress and TCP.
use super::*;
use crate::{
    buddy_socket::{BuddyEligibility, BuddyRefusal, InboundBuddyReservation},
    ed2k_client_udp::codec::decode_reask_callback_udp,
    ed2k_transfer::Ed2kDownloadCoordinatorConfig,
};
use emulebb_kad_proto::{Ed2kHash, NodeId};
use std::net::SocketAddr;

struct Fixture {
    registry: BuddySocketRegistry,
    transfers: Ed2kTransferRuntime,
    filter: IpFilter,
}
fn fixture(cap: usize) -> Fixture {
    let transfers =
        Ed2kTransferRuntime::load_or_create(&crate::paths::unique_test_dir("buddy-assistance"))
            .unwrap();
    transfers.apply_download_coordinator_config(Ed2kDownloadCoordinatorConfig {
        max_connections: cap,
        ..Default::default()
    });
    Fixture {
        registry: BuddySocketRegistry::new(),
        transfers,
        filter: IpFilter::default(),
    }
}

fn served(index: u8, options: Option<u8>) -> (FindBuddyReq, SocketAddrV4) {
    (
        FindBuddyReq {
            buddy_id: NodeId::from_bytes([index; 16]),
            client_hash: Ed2kHash::from_bytes([index + 32; 16]),
            tcp_port: 4662,
            connect_options: options,
            extensions: Vec::new(),
        },
        SocketAddrV4::new(Ipv4Addr::new(83, 81, 82, index), 4669),
    )
}

impl Fixture {
    fn reserve(
        &self,
        index: u8,
        options: Option<u8>,
        local: Option<u8>,
    ) -> Result<InboundBuddyReservation, BuddyRefusal> {
        let (req, addr) = served(index, options);
        self.registry.reserve_served_client(
            &req,
            addr,
            local,
            &self.filter,
            &self.transfers,
            || BuddyEligibility::Current,
        )
    }
    fn attach(&self, index: u8, options: Option<u8>) -> InboundBuddyAttachment {
        let (req, addr) = served(index, options);
        assert!(self.reserve(index, options, Some(3)).unwrap().commit());
        let endpoint = SocketAddr::from((*addr.ip(), req.tcp_port));
        let link = self
            .registry
            .attach_expected(
                &self.transfers.track_peer_endpoint(endpoint),
                req.client_hash.0,
                Instant::now(),
            )
            .unwrap();
        link.observe_peer_crypt(0x83);
        link
    }

    fn enqueue(&self, request: &Request) -> Admission {
        self.registry
            .lock()
            .serving
            .enqueue_request(request, Instant::now())
    }
}

fn requester(id: u8, source: u8, flags: u8) -> Request {
    requester_with_tail(id, source, flags, &[])
}

fn requester_with_tail(id: u8, source: u8, flags: u8, extra: &[u8]) -> Request {
    let mut packet = vec![id; 16];
    packet.extend_from_slice(&[0; 16]);
    packet.push(0xa0);
    packet.extend_from_slice(&[source; 16]);
    packet.push(flags);
    packet.extend_from_slice(&[12; 16]);
    packet.extend_from_slice(extra);
    let address = SocketAddrV4::new(Ipv4Addr::new(84, 81, 82, source), 4668);
    Request::parse(
        &decode_reask_callback_udp(&packet).unwrap(),
        address,
        packet.len() + 2,
        false,
    )
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn classic_relays_separate_endpoints_behind_one_address_without_opening_rendezvous() {
    use emulebb_kad_proto::{CallbackCrypt, CallbackReq};

    let f = fixture(80);
    let mut link = f.attach(1, Some(0x81));
    let (served, udp) = served(1, Some(0x81));
    let ip = *udp.ip();
    let other = SocketAddrV4::new(ip, udp.port() + 1);
    let callback = |tcp_port, hash: Option<[u8; 16]>| {
        f.registry.relay_callback(
            &CallbackReq {
                buddy_id: served.buddy_id,
                file_hash: Ed2kHash::from_bytes([12; 16]),
                tcp_port,
                crypt: hash.map(|h| CallbackCrypt::new(3, h)),
            },
            ip,
        )
    };
    assert!(callback(served.tcp_port, None).is_none());
    assert!(callback(5010, Some(served.client_hash.0)).is_none());
    assert!(callback(5010, None).is_some());
    assert!(
        callback(5011, None).is_none(),
        "changing port cannot evade the sender budget"
    );
    let frame = link.next_relay().await.unwrap();
    assert_eq!(&frame[42..44], &5010u16.to_le_bytes());

    let reask = |address| f.registry.relay_reask(served.buddy_id, address, vec![7]);
    assert!(!reask(udp));
    assert!(reask(other));
    assert_eq!(link.next_relay().await, Some(vec![7]));
    let mut intro = requester(1, 2, 0x81);
    intro.requester.address = other;
    assert!(matches!(f.enqueue(&intro), Admission::Declined(None)));
    assert!(link.receiver.try_recv().is_err());

    tokio::time::advance(OBSERVATION_TTL).await;
    assert!(
        !reask(other),
        "an expired observation cannot disambiguate UDP"
    );
    assert!(callback(5010, Some([0x66; 16])).is_some());
    assert_eq!(f.registry.serving_status(&f.transfers, true).active, 1);
}

#[test]
fn buddy_slot_reserve_depends_on_usable_local_forwarding_and_never_evicts() {
    for (connections, cap) in [(10, 1_u8), (20, 2), (30, 3), (80, 8), (500, 8)] {
        for local in [None, Some(0)] {
            let f = fixture(connections);
            let kept = if local.is_none() { 0 } else { cap / 3 };
            for i in 1..=cap - kept {
                assert!(f.reserve(i, None, local).unwrap().commit());
            }
            assert!(matches!(
                f.reserve(10, Some(7), local),
                Err(BuddyRefusal::Capacity)
            ));
            for i in 1..=kept {
                assert!(f.reserve(10 + i, Some(0xc1), local).unwrap().commit());
            }
            assert!(matches!(
                f.reserve(15, Some(0x81), local),
                Err(BuddyRefusal::Capacity)
            ));
            assert_eq!(
                f.registry.serving_status(&f.transfers, true).pending,
                usize::from(cap)
            );
            for i in 1..=cap - kept {
                assert!(f.registry.knows_inbound(NodeId::from_bytes([i; 16])));
            }
        }
    }
    let f = fixture(30);
    assert!(f.reserve(1, Some(0x40), Some(0)).unwrap().commit());
    assert!(f.reserve(2, None, Some(0)).unwrap().commit());
    assert!(f.reserve(3, None, Some(0)).unwrap().commit());
}

#[tokio::test(start_paused = true)]
async fn buddy_closing_or_delaying_one_relay_never_leaks_to_another() {
    let f = fixture(80);
    let mut one = f.attach(1, Some(0x41));
    let mut two = f.attach(2, Some(0x81));
    let mut legacy = f.attach(3, None);
    let first = requester(1, 101, 0x60);
    let second = requester(2, 102, 0xa0);
    assert!(matches!(f.enqueue(&first), Admission::Queued));
    assert!(matches!(f.enqueue(&second), Admission::Queued));
    assert!(matches!(
        f.enqueue(&requester(3, 103, 0xc0)),
        Admission::Queued
    ));
    assert!(matches!(f.enqueue(&first), Admission::Declined(None)));
    assert!(matches!(
        f.enqueue(&requester(2, 104, 0x40)),
        Admission::Declined(Some(Signal {
            kind: Response::Failed(Failure::Incompatible),
            ..
        }))
    ));
    assert!(matches!(
        f.enqueue(&requester(7, 105, 0xc0)),
        Admission::Declined(Some(Signal {
            kind: Response::Failed(Failure::Unknown),
            ..
        }))
    ));
    assert!(matches!(
        f.enqueue(&requester(1, 33, 0x40)),
        Admission::Declined(None)
    ));
    let other = two.next_delivery().await.unwrap();
    assert_eq!(other.bytes, second.frame());
    assert_eq!(other.requester().unwrap().hash, second.requester.hash);
    assert_eq!(
        legacy
            .next_delivery()
            .await
            .unwrap()
            .requester()
            .unwrap()
            .hash,
        [103; 16]
    );

    // After the delivery lifetime, discard only the introduction. The
    // next ordinary request already waiting in the same slot still drains.
    assert!(
        f.registry
            .relay_reask(one.buddy_id, first.requester.address, vec![77])
    );
    tokio::time::advance(QUEUE_VALIDITY).await;
    assert_eq!(one.next_relay().await, Some(vec![77]));
    assert!(matches!(f.enqueue(&first), Admission::Queued));
    let old = one.generation;
    drop(one);
    let mut replacement = f.attach(1, Some(0x80));
    assert_ne!(old, replacement.generation);
    assert!(replacement.receiver.try_recv().is_err());
    assert!(matches!(
        f.enqueue(&requester(1, 108, 0x40)),
        Admission::Declined(Some(Signal {
            kind: Response::Failed(Failure::Incompatible),
            ..
        }))
    ));
    assert!(matches!(f.enqueue(&second), Admission::Queued));
    assert_eq!(two.next_delivery().await.unwrap().bytes, second.frame());
    let counts = f.registry.serving_status(&f.transfers, true).rendezvous;
    assert_eq!(
        (
            counts.queued,
            counts.expired,
            counts.incompatible,
            counts.unknown,
            counts.refused,
            counts.limited
        ),
        (5, 1, 2, 1, 1, 1)
    );
    f.registry.clear_inbound();
    assert!(two.next_delivery().await.is_none());
    assert!(replacement.next_delivery().await.is_none());
    assert!(matches!(
        f.enqueue(&requester(1, 108, 0x80)),
        Admission::Declined(None)
    ));
}

#[tokio::test(start_paused = true)]
async fn buddy_rendezvous_budgets_recover_with_no_effect_on_classic_control() {
    let f = fixture(80);
    let mut one = f.attach(1, Some(0x40));
    let mut two = f.attach(2, Some(0x80));
    for n in 100..148 {
        assert!(matches!(
            f.enqueue(&requester(1, n, 0x40)),
            Admission::Queued
        ));
        assert_eq!(
            one.next_delivery().await.unwrap().requester().unwrap().hash,
            [n; 16]
        );
    }
    assert!(matches!(
        f.enqueue(&requester(1, 148, 0x40)),
        Admission::Declined(Some(Signal {
            kind: Response::Failed(Failure::Refused),
            ..
        }))
    ));
    assert!(matches!(
        f.enqueue(&requester(2, 149, 0x80)),
        Admission::Queued
    ));
    assert!(f.registry.relay_reask(
        one.buddy_id,
        SocketAddrV4::new(Ipv4Addr::new(84, 81, 82, 148), 4668),
        vec![0x55]
    ));
    assert_eq!(one.next_relay().await, Some(vec![0x55]));
    assert_eq!(
        two.next_delivery().await.unwrap().requester().unwrap().hash,
        [149; 16]
    );
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(matches!(
        f.enqueue(&requester(1, 148, 0x40)),
        Admission::Queued
    ));
    let banned = requester(1, 149, 0x40);
    assert!(matches!(f.enqueue(&banned), Admission::Queued));
    f.transfers
        .ban_store()
        .ban(None, Some(banned.requester.hash));
    f.filter
        .reload_from("84.81.82.148 - 84.81.82.148 , 000 , test", 127);
    assert!(f.filter.is_filtered(Ipv4Addr::new(84, 81, 82, 148)));
    assert!(f.registry.relay_reask(
        one.buddy_id,
        SocketAddrV4::new(Ipv4Addr::new(84, 81, 82, 151), 4668),
        vec![0x56]
    ));
    assert_eq!(one.next_relay().await, Some(vec![0x56]));
    let status = f.registry.serving_status(&f.transfers, true);
    assert_eq!(status.rendezvous.refused, 3);
    assert_eq!(status.rendezvous.written, 0);
}

fn hint(
    f: &Fixture,
    link: &InboundBuddyAttachment,
    request: Requester,
    now: Instant,
) -> Option<Signal> {
    f.registry
        .lock()
        .serving
        .get_mut(link.generation)?
        .hint(request, now, now + SEND_WINDOW)
}

#[tokio::test(start_paused = true)]
async fn buddy_endpoint_hints_bind_the_exact_observation_and_route() {
    let f = fixture(80);
    let mut one = f.attach(1, Some(0x41));
    let other = f.attach(2, Some(0x81));
    let now = Instant::now();
    let us = Ipv4Addr::new(85, 81, 82, 1);
    // Real well-formed extensions provide enough credit for one correction.
    let mut tail = vec![84, 81, 82, 160, 0x3c, 0x12, 2, 3, 0, 0x7e, 65];
    tail.extend_from_slice(&[0x45; 65]);
    let intro = requester_with_tail(1, 160, 0x60, &tail);
    assert_eq!(intro.requester.received_bytes, 144);
    assert!(matches!(f.enqueue(&intro), Admission::Queued));
    let delivery = one.next_delivery().await.unwrap();
    let r = delivery.requester().unwrap();
    let no_file = Requester { file: [0; 16], ..r };
    assert!(hint(&f, &one, no_file, now).is_none());
    assert!(hint(&f, &one, Requester { options: 0x40, ..r }, now).is_none());
    assert!(
        hint(
            &f,
            &one,
            Requester {
                address: "10.1.2.3:42".parse().unwrap(),
                ..r
            },
            now
        )
        .is_none()
    );
    let mut first = hint(&f, &one, r, now).unwrap();
    let mut state = f.registry.lock();
    let serving = &mut state.serving;
    assert!(serving.packet(&first, now, *r.address.ip()).is_none());
    let (packet, cancel) = serving.packet(&first, now, us).unwrap();
    assert_eq!(&packet.bytes[..3], &[0xc5, 0xaa, 1]);
    assert_eq!(&packet.bytes[3..19], &[33; 16]);
    assert_eq!(&packet.bytes[19..35], &[1; 16]);
    assert_eq!(&packet.bytes[35..51], &[12; 16]);
    assert_eq!(&packet.bytes[51..], &[83, 81, 82, 1, 0x3d, 0x12, 0x43]);
    serving.replied(&first, true, now);
    first.kind = Response::Punch;
    assert_eq!(
        serving.packet(&first, now, us).unwrap().0.bytes,
        [0xc5, 0xa1]
    );
    serving.replied(&first, false, now);

    let slot = serving.get_mut(one.generation).unwrap();
    assert!(slot.assist.update(4669, vec![], now).is_empty());
    let pending = slot.assist.update(4679, vec![0x7e, 1, 15], now);
    assert_eq!(pending.len(), 1);
    let moved = slot.hint(pending[0].0, now, now + SEND_WINDOW).unwrap();
    assert!(serving.packet(&first, now, us).is_none());
    let updated = serving.packet(&moved, now, us).unwrap().0;
    assert_eq!(&updated.bytes[55..], &[0x47, 0x12, 0x43, 0x7e, 1, 15]);
    serving.replied(&moved, false, now);
    assert!(
        serving
            .get_mut(one.generation)
            .unwrap()
            .assist
            .update(4680, vec![], now)
            .is_empty()
    );
    assert_eq!(
        (
            serving.totals.rendezvous.hints,
            serving.totals.rendezvous.punches
        ),
        (2, 1)
    );
    assert!(
        serving
            .get_mut(other.generation)
            .unwrap()
            .assist
            .sent
            .is_empty()
    );
    assert!(!cancel.is_cancelled());
    drop(state);
    drop(one);
    assert!(cancel.is_cancelled());
    let replacement = f.attach(1, Some(0x80));
    assert!(f.registry.lock().serving.packet(&moved, now, us).is_none());
    assert!(hint(&f, &replacement, r, now).is_some());
    assert!(hint(&f, &replacement, r, now + OBSERVATION_TTL).is_none());
}

#[tokio::test(start_paused = true)]
async fn buddy_requires_current_keyed_owner_to_refresh_a_nat_observation() {
    use emulebb_kad_dht::DhtConfig;
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some(SocketAddr::from((crate::test_bind_ip(), 0))),
        node_id: NodeId::from_bytes([40; 16]),
        udp_key: 0x82,
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let f = fixture(80);
    let mut one = f.attach(1, Some(0x41));
    let (mut offer, mut addr) = served(1, Some(0x80));
    addr.set_port(4679);
    let refresh = |claimed: FindBuddyReq, from, key| {
        let registry = f.registry.clone();
        let node = dht.clone();
        async move {
            registry
                .refresh_served_endpoint(&node, &claimed, from, key)
                .await
        }
    };
    offer.extensions = vec![0x7f, 1, 0x44];
    assert!(!refresh(offer.clone(), addr, false).await);
    assert!(!refresh(offer.clone(), served(2, None).1, true).await);
    let (other, _) = served(2, None);
    assert!(
        !refresh(
            FindBuddyReq {
                buddy_id: other.buddy_id,
                ..offer.clone()
            },
            addr,
            true
        )
        .await
    );
    assert!(
        !refresh(
            FindBuddyReq {
                client_hash: other.client_hash,
                ..offer.clone()
            },
            addr,
            true
        )
        .await
    );
    let now = Instant::now();
    let r = requester(1, 115, 0x60).requester;
    assert_eq!(
        &hint(&f, &one, r, now).unwrap().payload[53..],
        &[0x3d, 0x12, 0x43]
    );
    {
        let mut inner = f.registry.lock();
        let slot = inner.serving.get_mut(one.generation).unwrap();
        slot.assist.observed.as_mut().unwrap().1.wall -= OBSERVATION_TTL;
    }
    assert!(
        hint(&f, &one, r, now).is_none(),
        "a suspended host may lose its NAT route"
    );
    assert!(refresh(offer.clone(), addr, true).await);
    // Refreshing a port cannot renegotiate a transport or crypt identity.
    assert_eq!(
        &hint(&f, &one, r, now).unwrap().payload[53..],
        &[0x47, 0x12, 0x43]
    );
    let read = Requester {
        reads_block: true,
        ..r
    };
    assert_eq!(
        &hint(&f, &one, read, now).unwrap().payload[53..],
        &[0x47, 0x12, 0x43, 0x7f, 1, 0x44]
    );
    assert!(matches!(
        f.enqueue(&requester(1, 105, 0x40)),
        Admission::Queued
    ));
    let mut pending = one.next_delivery().await.unwrap();
    pending.rendezvous.as_mut().unwrap().1.wall -= QUEUE_VALIDITY;
    one.completed(&dht, &pending).await;
    let stats = f.registry.serving_status(&f.transfers, true);
    assert_eq!(stats.active, 1);
    assert_eq!(stats.admitted, 1);
    assert_eq!(
        (
            stats.rendezvous.written,
            stats.rendezvous.expired,
            stats.rendezvous.hints
        ),
        (1, 1, 0)
    );
    f.registry.clear_inbound();
    assert!(!refresh(offer, addr, true).await);
    dht.close_transport();
}

// A route can be revoked while the writer is parked. No registry sweep,
// new packet or REST poll should be required to notice it.
async fn stalled_writer_rechecks_owner(introduction: bool, revoked: bool) {
    use std::sync::atomic::{AtomicU8, Ordering};

    let f = fixture(80);
    let mut one = f.attach(1, Some(0x40));
    let mut two = f.attach(2, None);
    let verdict = Arc::new(AtomicU8::new(0));
    let observed = Arc::clone(&verdict);
    f.registry
        .lock()
        .serving
        .get_mut(one.generation)
        .unwrap()
        .eligible = Box::new(move || match observed.load(Ordering::Acquire) {
        0 => BuddyEligibility::Current,
        1 => BuddyEligibility::Busy,
        _ => BuddyEligibility::Revoked,
    });
    if introduction {
        assert!(matches!(
            f.enqueue(&requester(1, 165, 0x40)),
            Admission::Queued
        ));
    } else {
        assert!(
            f.registry
                .relay_to_inbound(served(1, None).0.buddy_id, vec![1])
        );
    }
    let delivery = one.next_delivery().await.unwrap();
    let (ready, held) = tokio::sync::oneshot::channel::<()>();
    let resumed = std::cell::Cell::new(false);
    let mut write = std::pin::pin!(one.write_until(
        &delivery,
        Instant::now() + Duration::from_secs(120),
        async {
            held.await.unwrap();
            resumed.set(true);
        },
    ));
    tokio::select! {biased; _=&mut write=>panic!("write should be pending"), ()=async{}=>{}}
    verdict.store(if revoked { 2 } else { 1 }, Ordering::Release);
    ready.send(()).unwrap();
    if revoked {
        assert!(write.await.is_none(), "revoked Buddy writer resumed");
        assert!(!resumed.get());
        assert_eq!(f.registry.serving_status(&f.transfers, true).active, 1);
    } else {
        tokio::select! {biased; _=&mut write=>panic!("busy guard cannot permit a write or retire the socket"), ()=async{}=>{}}
        assert!(!resumed.get());
        verdict.store(0, Ordering::Release);
        assert_eq!(write.await, Some(()));
        assert!(resumed.get());
        assert_eq!(f.registry.serving_status(&f.transfers, true).active, 2);
    }
    assert!(
        f.registry
            .relay_to_inbound(served(2, None).0.buddy_id, vec![2])
    );
    assert_eq!(two.next_relay().await, Some(vec![2]));
}

#[tokio::test(start_paused = true)]
async fn buddy_blocked_writer_revoked_classic() {
    stalled_writer_rechecks_owner(false, true).await;
}

#[tokio::test(start_paused = true)]
async fn buddy_blocked_writer_revoked_introduction() {
    stalled_writer_rechecks_owner(true, true).await;
}

#[tokio::test(start_paused = true)]
async fn buddy_blocked_writer_waits_for_a_busy_guard() {
    stalled_writer_rechecks_owner(false, false).await;
    stalled_writer_rechecks_owner(true, false).await;
}

#[tokio::test(start_paused = true)]
async fn buddy_queued_introduction_expires_during_backpressure() {
    let f = fixture(80);
    let mut one = f.attach(1, Some(0x40));
    let mut two = f.attach(2, None);
    assert!(matches!(
        f.enqueue(&requester(1, 166, 0x40)),
        Admission::Queued
    ));
    let delivery = one.next_delivery().await.unwrap();
    let (ready, held) = tokio::sync::oneshot::channel::<()>();
    let resumed = std::cell::Cell::new(false);
    {
        let mut write = std::pin::pin!(one.write_until(
            &delivery,
            Instant::now() + Duration::from_secs(120),
            async {
                held.await.unwrap();
                resumed.set(true);
            }
        ));
        tokio::select! {biased; _=&mut write=>panic!("writer should be pending"), ()=async{}=>{}}
        tokio::time::advance(QUEUE_VALIDITY).await;
        ready.send(()).unwrap();
        assert!(write.await.is_none());
    }
    assert!(!resumed.get());
    let stats = f.registry.serving_status(&f.transfers, true);
    assert_eq!((stats.rendezvous.expired, stats.rendezvous.written), (1, 0));
    drop(one);
    assert!(matches!(
        f.enqueue(&requester(2, 167, 0x80)),
        Admission::Queued
    ));
    assert!(two.next_delivery().await.is_some());
}

#[tokio::test(start_paused = true)]
async fn buddy_endpoint_rotation_cancels_an_unsent_hint_on_a_live_socket() {
    let f = fixture(80);
    let mut one = f.attach(1, Some(0x40));
    assert!(matches!(
        f.enqueue(&requester(1, 171, 0x60)),
        Admission::Queued
    ));
    let delivery = one.next_delivery().await.unwrap();
    let hint = one.hint_after_write(&delivery).await.unwrap();
    let (_packet, cancel) = f
        .registry
        .lock()
        .serving
        .packet(&hint, Instant::now(), Ipv4Addr::new(85, 81, 82, 1))
        .unwrap();
    let (ready, held) = tokio::sync::oneshot::channel::<()>();
    let sent = std::cell::Cell::new(false);
    let mut send = std::pin::pin!(hint.dispatch(&cancel, || true, async {
        held.await.unwrap();
        sent.set(true);
        true
    }));
    tokio::select! {biased; _=&mut send=>panic!("writer should be pending"), ()=async{}=>{}}
    f.registry
        .lock()
        .serving
        .get_mut(one.generation)
        .unwrap()
        .assist
        .update(5017, vec![], Instant::now());
    ready.send(()).unwrap();
    assert!(!send.await);
    assert!(!cancel.is_cancelled());
    assert!(!sent.get());
    assert_eq!(
        f.registry
            .serving_status(&f.transfers, true)
            .rendezvous
            .hints,
        0
    );
}

#[tokio::test(start_paused = true)]
async fn buddy_normal_amule_request_uses_a_prompt_refresh_or_the_next_retry() {
    let f = fixture(80);
    let mut one = f.attach(1, Some(0x40));
    let us = Ipv4Addr::new(85, 81, 82, 1);
    let intro = requester_with_tail(1, 170, 0x60, &[84, 81, 82, 170, 0x3c, 0x12, 2, 3, 0]);
    assert_eq!(intro.requester.received_bytes, 77);
    tokio::time::advance(Duration::from_secs(45)).await;
    assert!(matches!(f.enqueue(&intro), Admission::Queued));
    let delivery = one.next_delivery().await.unwrap();
    let mut first = {
        let mut waiting = std::pin::pin!(one.hint_after_write(&delivery));
        tokio::select! {biased; _=&mut waiting=>panic!("expected the refresh window"), ()=async{}=>{}}
        // A keyed refresh after receipt of the forwarded 0xA0.
        tokio::time::advance(Duration::from_millis(80)).await;
        f.registry
            .lock()
            .serving
            .get_mut(one.generation)
            .unwrap()
            .assist
            .update(5017, vec![], Instant::now());
        waiting.await.unwrap()
    };
    assert_eq!(&first.payload[53..55], &5017_u16.to_le_bytes());
    let now = Instant::now();
    {
        let mut inner = f.registry.lock();
        let serving = &mut inner.serving;
        assert_eq!(serving.packet(&first, now, us).unwrap().0.bytes.len(), 58);
        serving.replied(&first, true, now);
        first.kind = Response::Punch;
        assert_eq!(serving.packet(&first, now, us).unwrap().0.bytes.len(), 2);
        serving.replied(&first, false, now);
        let slot = serving.get_mut(one.generation).unwrap();
        let pending = slot.assist.update(5020, vec![], now);
        assert_eq!(pending.len(), 1);
        let moved = slot.hint(pending[0].0, now, now + SEND_WINDOW).unwrap();
        // A fresh destination does not justify more reply bytes than the
        // original datagram. A retry brings its own response allowance.
        assert!(serving.packet(&moved, now, us).is_none());
    }
    tokio::time::advance(Duration::from_secs(5)).await;
    assert!(matches!(f.enqueue(&intro), Admission::Queued));
    let delivery = one.next_delivery().await.unwrap();
    let retry = one.hint_after_write(&delivery).await.unwrap();
    let packet = f
        .registry
        .lock()
        .serving
        .packet(&retry, Instant::now(), us)
        .unwrap()
        .0;
    assert_eq!(&packet.bytes[55..57], &5020_u16.to_le_bytes());
}
