use super::*;
use crate::error::NetError;
use emulebb_kad_proto::constants::opcode;
use emulebb_kad_proto::{Req, Res};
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

// Model the frozen eMule 0.72a PacketTracking.cpp mixed-opcode lookup case.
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

async fn measure(cap: Option<usize>, workload: &[Lookup]) -> Measurement {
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
    let receiver = rpc.start();
    let mut window = RollingLookupWindow::default();
    let mut peers = HashMap::<IpAddr, StockLookupBudget>::new();
    let mut measurement = Measurement::default();
    let mut useful_targets = HashSet::new();

    for &lookup in workload {
        let outcome = if window.admit(lookup, cap) {
            let stock = peers.entry(lookup.addr.ip()).or_default();
            measurement.datagrams += 1;
            send_lookup(&rpc, &transport, stock, lookup).await
        } else {
            Outcome::LocalDeferral
        };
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

    receiver.abort();
    measurement.useful_targets = useful_targets.len();
    measurement
}

#[tokio::test(start_paused = true)]
async fn rolling_lookup_caps_against_stock_shaped_peer() {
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
