use super::*;
use crate::error::NetError;
use emulebb_kad_proto::constants::opcode;
use emulebb_kad_proto::{
    Ed2kHash, PublishEntry, PublishKeyReq, PublishRes, PublishSourceReq, Req, Res,
};
use std::collections::{HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};

const WINDOW_MS: u64 = 60_000;
const CROWDED_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const ALTERNATE_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const RESPONSE_TIMEOUT: Duration = Duration::from_millis(100);
const WORK_CLASSES: [RpcWorkClass; 4] = [
    RpcWorkClass::Interactive,
    RpcWorkClass::Harvest,
    RpcWorkClass::Maintenance,
    RpcWorkClass::Publish,
];

#[derive(Clone, Copy)]
struct Lookup {
    at_ms: u64,
    addr: SocketAddr,
    target: NodeId,
    recipient_id: NodeId,
    work_class: RpcWorkClass,
}

fn seeded_workload() -> Vec<Lookup> {
    (1..=8)
        .map(|target| (0, CROWDED_IP, target))
        .chain([
            (0, ALTERNATE_IP, 8),
            (WINDOW_MS - 1, CROWDED_IP, 9),
            (WINDOW_MS - 1, ALTERNATE_IP, 9),
            (WINDOW_MS, CROWDED_IP, 10),
        ])
        .enumerate()
        .map(|(index, (at_ms, ip, target))| {
            let endpoint_index = u8::try_from(index).unwrap();
            Lookup {
                at_ms,
                addr: SocketAddr::from((ip, 4_672 + u16::from(endpoint_index))),
                target: NodeId::from_bytes([target; 16]),
                recipient_id: NodeId::from_bytes([32 + endpoint_index; 16]),
                work_class: WORK_CLASSES[index % WORK_CLASSES.len()],
            }
        })
        .collect()
}

#[derive(Default)]
struct RollingLookupWindow {
    sent_at: HashMap<IpAddr, VecDeque<u64>>,
}

impl RollingLookupWindow {
    fn admit(&mut self, lookup: Lookup, cap: Option<usize>) -> bool {
        let Some(cap) = cap else {
            return true;
        };
        let sent = self.sent_at.entry(lookup.addr.ip()).or_default();
        while sent
            .front()
            .is_some_and(|at_ms| lookup.at_ms - at_ms >= WINDOW_MS)
        {
            sent.pop_front();
        }
        if sent.len() >= cap {
            return false;
        }
        sent.push_back(lookup.at_ms);
        true
    }
}

// Historical mixed-opcode case described by aMule for eMule 0.70b.
// Stock 0.72a (ac3d52ea) scans for a matching opcode and has separate credit.
// A preceding HELLO at each peer leaves 40 s of credit. Its lookup charges
// 6 s against that same bucket, including when a lookup exceeds the credit.
// The logical workload timestamps drive credit, independently of the RPC timer.
struct StockLookupBudget {
    last_ms: u64,
    credit_ms: i64,
}

impl Default for StockLookupBudget {
    fn default() -> Self {
        Self {
            last_ms: 0,
            credit_ms: 40_000,
        }
    }
}

impl StockLookupBudget {
    fn accepts(&mut self, at_ms: u64) -> bool {
        let elapsed_ms = i64::try_from(at_ms - self.last_ms).unwrap();
        self.last_ms = at_ms;
        self.credit_ms = (self.credit_ms + elapsed_ms).min(60_000) - 6_000;
        self.credit_ms >= 0
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Response,
    PeerTimeout,
    LocalDeferral,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Measurement {
    datagrams: usize,
    responses: usize,
    timeouts: usize,
    deferrals: usize,
    useful_targets: usize,
}

async fn send_lookup(
    rpc: &RpcManager,
    transport: &MockTransport,
    stock: &mut StockLookupBudget,
    lookup: Lookup,
) -> Outcome {
    let request = KadPacket::Req(Req {
        count: 2,
        target: lookup.target,
        recipient_id: lookup.recipient_id,
    });
    let (result, replied) = tokio::join!(
        biased;
        rpc.request_with_class_and_metadata(
            lookup.addr,
            &request,
            opcode::RES,
            RESPONSE_TIMEOUT,
            lookup.work_class,
        ),
        async {
            let outgoing = transport.drain_outgoing();
            let [(to, wire)] = outgoing.as_slice() else {
                panic!("expected one lookup datagram, observed {}", outgoing.len());
            };
            assert_eq!(*to, lookup.addr);
            let KadPacket::Req(req) = KadPacket::decode(wire).unwrap() else {
                panic!("expected a lookup request on the wire");
            };
            assert_eq!(req.count, 2);
            assert_eq!(req.recipient_id, lookup.recipient_id);
            assert_eq!(req.target, lookup.target);
            if !stock.accepts(lookup.at_ms) {
                return false;
            }
            let reply = KadPacket::Res(Res {
                target: req.target,
                contacts: Vec::new(),
            });
            transport.inject(reply.encode().unwrap(), *to).await;
            true
        },
    );
    match (result, replied) {
        (Ok(response), true) => {
            assert_eq!(response.from, lookup.addr);
            assert!(matches!(response.packet, KadPacket::Res(res) if res.target == lookup.target));
            Outcome::Response
        }
        (Err(NetError::Timeout { addr, .. }), false) => {
            assert_eq!(addr, lookup.addr);
            Outcome::PeerTimeout
        }
        (result, replied) => panic!("unexpected RPC result: {result:?}, peer replied: {replied}"),
    }
}

fn unthrottled_rpc() -> (RpcManager, Arc<MockTransport>) {
    let transport = Arc::new(MockTransport::new(make_local_addr()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig {
            max_outbound_pps: 0,
            class_budgets: RpcClassBudgetConfig {
                interactive_max_outbound_pps: 0,
                harvest_max_outbound_pps: 0,
                maintenance_max_outbound_pps: 0,
                publish_max_outbound_pps: 0,
            },
            ..Default::default()
        },
    );
    (rpc, transport)
}

async fn measure(cap: Option<usize>, workload: &[Lookup]) -> Measurement {
    let mut window = RollingLookupWindow::default();
    let mut peers = HashMap::<IpAddr, StockLookupBudget>::new();
    let mut measurement = Measurement::default();
    let mut useful_targets = HashSet::new();

    // Isolate the historical experiment's simulated cap from production
    // accounting. The production workload below uses a single shared manager.
    for &lookup in workload {
        let (rpc, transport) = unthrottled_rpc();
        let receiver = rpc.start();
        let outcome = if window.admit(lookup, cap) {
            let stock = peers.entry(lookup.addr.ip()).or_default();
            measurement.datagrams += 1;
            send_lookup(&rpc, &transport, stock, lookup).await
        } else {
            Outcome::LocalDeferral
        };
        receiver.abort();
        assert_eq!(rpc.pending_len(), 0);
        assert!(transport.drain_outgoing().is_empty());

        if lookup.addr.ip() == IpAddr::V4(ALTERNATE_IP) || lookup.at_ms == WINDOW_MS {
            assert_eq!(outcome, Outcome::Response, "cap {cap:?}");
        } else if lookup.at_ms == WINDOW_MS - 1 && cap.is_some() {
            assert_eq!(outcome, Outcome::LocalDeferral, "cap {cap:?}");
        }
        match outcome {
            Outcome::Response => {
                measurement.responses += 1;
                useful_targets.insert(lookup.target);
            }
            Outcome::PeerTimeout => measurement.timeouts += 1,
            Outcome::LocalDeferral => measurement.deferrals += 1,
        }
    }

    measurement.useful_targets = useful_targets.len();
    measurement
}

#[tokio::test(start_paused = true)]
async fn rolling_lookup_caps_against_historical_mixed_opcode_peer() {
    let workload = seeded_workload();
    for (cap, expected) in [
        (
            None,
            Measurement {
                datagrams: 12,
                responses: 10,
                timeouts: 2,
                deferrals: 0,
                useful_targets: 9,
            },
        ),
        (
            Some(6),
            Measurement {
                datagrams: 9,
                responses: 9,
                timeouts: 0,
                deferrals: 3,
                useful_targets: 9,
            },
        ),
        (
            Some(7),
            Measurement {
                datagrams: 10,
                responses: 9,
                timeouts: 1,
                deferrals: 2,
                useful_targets: 9,
            },
        ),
    ] {
        assert_eq!(measure(cap, &workload).await, expected, "cap {cap:?}");
    }
}

fn request_for(id: u8) -> KadPacket {
    KadPacket::Req(Req {
        count: 2,
        target: NodeId::from_bytes([id; 16]),
        recipient_id: NodeId::from_bytes([id + 32; 16]),
    })
}

fn keyword_chunk(first: u8) -> KadPacket {
    KadPacket::PublishKeyReq(PublishKeyReq {
        target: NodeId::from_bytes([42; 16]),
        entries: (first..first + 50)
            .map(|id| PublishEntry {
                hash: Ed2kHash::from_bytes([id; 16]),
                tags: Vec::new(),
            })
            .collect(),
    })
}

#[tokio::test(start_paused = true)]
async fn publication_leaves_lookup_capacity_and_charges_each_keyword_datagram() {
    use RpcWorkClass::{Harvest, Interactive, Publish};
    let (rpc, transport) = unthrottled_rpc();
    let receiver = rpc.start();
    let peer = SocketAddr::from((CROWDED_IP, 4672));
    let changed = SocketAddr::from((CROWDED_IP, 4673));
    let alternate = SocketAddr::from((ALTERNATE_IP, 4672));
    let start = tokio::time::Instant::now();
    let mut stock = StockLookupBudget {
        last_ms: 0,
        credit_ms: 60_000,
    };
    for mut lookup in seeded_workload().into_iter().take(5) {
        lookup.work_class = Publish;
        assert_eq!(
            send_lookup(&rpc, &transport, &mut stock, lookup).await,
            Outcome::Response
        );
    }
    let store = |request| {
        rpc.request_with_class(
            peer,
            request,
            opcode::PUBLISH_RES,
            RESPONSE_TIMEOUT,
            Publish,
        )
    };
    let chunks = [keyword_chunk(0), keyword_chunk(50), keyword_chunk(100)];
    let search = request_for(6);
    let harvest = request_for(7);
    let deferred = request_for(8);
    let (first, second, third, blocked, interactive, discovery, ()) = tokio::join!(
        biased;
        store(&chunks[0]),
        store(&chunks[1]),
        store(&chunks[2]),
        rpc.request_with_class(changed, &deferred, opcode::RES, RESPONSE_TIMEOUT, Publish),
        rpc.request_with_class(changed, &search, opcode::RES, RESPONSE_TIMEOUT, Interactive),
        rpc.request_with_class(peer, &harvest, opcode::RES, RESPONSE_TIMEOUT, Harvest),
        async {
            let outgoing = transport.drain_outgoing();
            assert_eq!(outgoing.len(), 5);
            for (index, (addr, wire)) in outgoing.into_iter().enumerate() {
                let packet = KadPacket::decode(&wire).unwrap();
                let reply = match packet {
                    KadPacket::PublishKeyReq(req) => {
                        let KadPacket::PublishKeyReq(expected) = &chunks[index] else { unreachable!() };
                        assert_eq!(&req, expected);
                        KadPacket::PublishRes(PublishRes { target: req.target, load: 7, options: None })
                    }
                    KadPacket::Req(req) => KadPacket::Res(Res { target: req.target, contacts: Vec::new() }),
                    _ => panic!("unexpected outbound packet"),
                };
                transport.inject(reply.encode().unwrap(), addr).await;
            }
        }
    );
    for ack in [first, second, third] {
        assert!(matches!(ack, Ok(KadPacket::PublishRes(_))));
    }
    assert!(matches!(blocked, Err(NetError::RateLimited)));
    assert!(matches!(interactive, Ok(KadPacket::Res(_))));
    assert!(matches!(discovery, Ok(KadPacket::Res(_))));
    assert_eq!(rpc.pending_len(), 0);
    assert_eq!(start.elapsed(), Duration::ZERO);

    let request = PublishSourceReq {
        target: NodeId::from_bytes([91; 16]),
        publisher_id: NodeId::ZERO,
        tags: Vec::new(),
    };
    let legacy = KadPacket::LegacyPublishSourceReq(request.clone());
    let source = KadPacket::PublishSourceReq(request);
    rpc.send_with_class(peer, &legacy, Publish).await.unwrap();
    rpc.send_with_class(changed, &source, Publish)
        .await
        .unwrap();
    let wire = transport.drain_outgoing();
    assert_eq!(wire.len(), 2);
    assert_eq!(&wire[0].1[..2], &[0xe4, 0x40]);
    assert_eq!(&wire[1].1[..2], &[0xe4, 0x44]);
    tokio::time::advance(Duration::from_millis(WINDOW_MS - 1)).await;
    for packet in [&source, &legacy, &chunks[0], &search] {
        assert!(matches!(
            rpc.send(changed, packet).await,
            Err(NetError::RateLimited)
        ));
        rpc.send(alternate, packet).await.unwrap();
        assert!(matches!(transport.drain_outgoing().as_slice(), [(addr, _)] if *addr == alternate));
    }
    tokio::time::advance(Duration::from_millis(1)).await;
    for packet in [&source, &legacy, &chunks[0], &search] {
        rpc.send(peer, packet).await.unwrap();
    }
    assert_eq!(transport.drain_outgoing().len(), 4);
    receiver.abort();
}

#[tokio::test(start_paused = true)]
async fn keyword_group_returns_unsent_credit_and_binds_each_slot_to_one_store() {
    let (rpc, transport) = unthrottled_rpc();
    let addr = SocketAddr::from((CROWDED_IP, 4672));
    let changed = SocketAddr::from((CROWDED_IP, 4673));
    let target = NodeId::from_bytes([42; 16]);
    let reserve =
        |addr, count| rpc.reserve_keyword_group(addr, target, RpcWorkClass::Publish, count);
    for invalid in [0, 4, usize::MAX] {
        assert!(matches!(reserve(addr, invalid), Err(NetError::RateLimited)));
    }
    let mut slots = reserve(addr, 3).unwrap();
    assert!(matches!(reserve(changed, 1), Err(NetError::RateLimited)));
    let mut slot = slots.pop().unwrap();
    drop(slots);
    let packet = keyword_chunk(0);
    let mut wrong = packet.clone();
    if let KadPacket::PublishKeyReq(req) = &mut wrong {
        req.target = NodeId::ZERO;
    }
    for invalid in [KadPacket::Ping, wrong] {
        assert!(matches!(
            slot.request_when(&invalid, RESPONSE_TIMEOUT, &|| true)
                .await,
            Err(NetError::RequestCancelled)
        ));
    }
    assert!(matches!(
        slot.request_when(&packet, RESPONSE_TIMEOUT, &|| false)
            .await,
        Err(NetError::RequestCancelled)
    ));
    assert_eq!(rpc.pending_len(), 0);
    assert!(transport.drain_outgoing().is_empty());
    drop(slot);
    let mut slots = reserve(changed, 3).unwrap();
    let mut single = slots.pop().unwrap();
    let receiver = rpc.start();
    let answer = async {
        tokio::task::yield_now().await;
        let sent = transport.drain_outgoing();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, changed);
        let reply = KadPacket::PublishRes(PublishRes {
            target,
            load: 1,
            options: None,
        });
        transport.inject(reply.encode().unwrap(), changed).await;
    };
    let (result, ()) = tokio::join!(
        single.request_when(&packet, RESPONSE_TIMEOUT, &|| true),
        answer
    );
    result.unwrap();
    assert!(matches!(
        single
            .request_when(&packet, RESPONSE_TIMEOUT, &|| true)
            .await,
        Err(NetError::RequestCancelled)
    ));
    drop(slots);
    assert!(matches!(reserve(addr, 3), Err(NetError::RateLimited)));
    drop(reserve(addr, 2).unwrap());
    tokio::time::advance(Duration::from_millis(WINDOW_MS)).await;
    drop(reserve(addr, 3).unwrap());
    assert!(transport.drain_outgoing().is_empty());
    assert_eq!(rpc.pending_len(), 0);
    receiver.abort();
}

#[tokio::test(start_paused = true)]
async fn cancelled_dispatch_does_not_spend_destination_credit() {
    let (rpc, transport) = unthrottled_rpc();
    let addr = SocketAddr::from((CROWDED_IP, 4672));
    let packet = keyword_chunk(0);
    for _ in 0..3 {
        assert!(matches!(
            rpc.send_with_class_when(addr, &packet, RpcWorkClass::Publish, &|| false)
                .await,
            Err(NetError::RequestCancelled)
        ));
    }
    assert_eq!(rpc.pending_len(), 0);
    assert!(transport.drain_outgoing().is_empty());
    for _ in 0..3 {
        rpc.send(addr, &packet).await.unwrap();
    }
    assert_eq!(transport.drain_outgoing().len(), 3);
}

#[tokio::test(start_paused = true)]
async fn publication_tracks_transport_sends_and_destination_rejections_by_class() {
    use RpcWorkClass::{Harvest, Interactive, Publish};
    let (rpc, transport) = unthrottled_rpc();
    let peer = SocketAddr::from((CROWDED_IP, 4672));
    let changed = SocketAddr::from((CROWDED_IP, 4673));
    let source = PublishSourceReq {
        target: NodeId::from_bytes([42; 16]),
        publisher_id: NodeId::ZERO,
        tags: Vec::new(),
    };
    for packet in [
        request_for(1),
        keyword_chunk(0),
        keyword_chunk(50),
        keyword_chunk(100),
        KadPacket::PublishSourceReq(source.clone()),
        KadPacket::LegacyPublishSourceReq(source),
        KadPacket::PublishNotesReq(emulebb_kad_proto::PublishNotesReq {
            target: NodeId::from_bytes([43; 16]),
            publisher_id: NodeId::ZERO,
            tags: Vec::new(),
        }),
    ] {
        rpc.send_with_class(peer, &packet, Publish).await.unwrap();
    }
    assert!(matches!(
        rpc.send_with_class(changed, &keyword_chunk(0), Publish)
            .await,
        Err(NetError::RateLimited)
    ));
    for class in [Interactive, Harvest] {
        rpc.send_with_class(changed, &request_for(2), class)
            .await
            .unwrap();
    }
    assert_eq!(transport.drain_outgoing().len(), 9);
    let snapshot = rpc.observability();
    let counts = |class| {
        let row = snapshot
            .work_classes
            .iter()
            .find(|entry| entry.class == class)
            .unwrap();
        (
            row.sent_packets,
            row.lookup_datagrams,
            row.store_datagrams,
            row.destination_deferrals,
        )
    };
    assert_eq!(counts(Publish), (7, 1, 6, 1));
    assert_eq!(counts(Interactive), (1, 1, 0, 0));
    assert_eq!(counts(Harvest), (1, 1, 0, 0));
}

#[tokio::test(start_paused = true)]
async fn withdrawn_store_returns_class_and_global_credit_after_wait() {
    use RpcWorkClass::Publish;
    let transport = Arc::new(MockTransport::new(make_local_addr()));
    let rpc = RpcManager::new(
        transport.clone(),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig {
            max_outbound_pps: 1,
            class_budgets: RpcClassBudgetConfig {
                publish_max_outbound_pps: 1,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let peer = make_peer_addr();
    let start = tokio::time::Instant::now();
    rpc.send_with_class(peer, &request_for(1), Publish)
        .await
        .unwrap();
    let packet = keyword_chunk(0);
    let cancelled = rpc
        .request_with_class_and_metadata_when(
            peer,
            &packet,
            opcode::PUBLISH_RES,
            RESPONSE_TIMEOUT,
            Publish,
            &|| false,
        )
        .await;
    assert!(matches!(cancelled, Err(NetError::RequestCancelled)));
    let waited = start.elapsed();
    assert!(waited >= Duration::from_secs(1));
    rpc.send_with_class(peer, &packet, Publish).await.unwrap();
    assert_eq!(start.elapsed(), waited);
    assert_eq!(transport.drain_outgoing().len(), 2);
    let row = rpc
        .observability()
        .work_classes
        .into_iter()
        .find(|entry| entry.class == Publish)
        .unwrap();
    assert_eq!(
        (
            row.sent_packets,
            row.lookup_datagrams,
            row.store_datagrams,
            row.destination_deferrals
        ),
        (2, 1, 1, 0)
    );
    assert_eq!(row.delayed_packets, 0);
}
