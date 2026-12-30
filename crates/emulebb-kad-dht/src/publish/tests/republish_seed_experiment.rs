use super::super::{
    PublishAttemptStats, build_source_publish_packet, execute_publish_fanout_for_contacts,
    record_publish_results, resolve_publish_contacts,
};
use super::full_source_publish_tags;
use emulebb_kad_net::{
    MockTransport, ObfuscationLayer, RpcClassBudgetConfig, RpcConfig, RpcManager, RpcWorkClass,
};
use emulebb_kad_proto::{
    KadPacket, NodeId,
    packet::{ContactEntry, PublishRes, Res},
};
use emulebb_kad_routing::{Contact, RoutingTable};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::sync::Mutex;

mod direct;

const SEED_LIMIT: usize = 8;
const SEED_TTL: Duration = Duration::from_secs(30 * 3_600);
const FANOUT: usize = 8;
const LOOKUP_TIME: Duration = Duration::from_millis(1_500);
const DATAGRAMS_PER_SECOND: u32 = 128;
const POLL_TIME: Duration = Duration::from_millis(2);
// Includes a seeded attempt followed by one ordinary retry. This ceiling is
// common to all arms, with the same topology, fanout, and RPC limits.
const MAX_DATAGRAMS: usize = 84;
const TARGET: NodeId = NodeId::ZERO;
const ROOTS: [u8; 2] = [64, 66];
const OLD_CONTACTS: std::ops::RangeInclusive<u8> = 1..=8;
const NEW_CONTACTS: std::ops::RangeInclusive<u8> = 9..=16;

#[derive(Clone, Copy)]
enum Topology {
    Stable,
    Churned,
}

impl Topology {
    fn is_gone(self, index: u8) -> bool {
        matches!(self, Self::Churned) && OLD_CONTACTS.contains(&index)
    }

    fn reply(self, index: u8, packet: KadPacket) -> Option<KadPacket> {
        if self.is_gone(index) {
            return None;
        }
        match packet {
            KadPacket::Req(request) => {
                assert_eq!(request.target, TARGET);
                assert_eq!(request.recipient_id, peer_id(index));
                let contacts = if ROOTS.contains(&index) {
                    let offset = (index - ROOTS[0]) * 2;
                    (32 + offset..36 + offset).map(contact_entry).collect()
                } else if (32..=39).contains(&index) {
                    let start = match self {
                        Self::Stable => *OLD_CONTACTS.start(),
                        Self::Churned => *NEW_CONTACTS.start(),
                    };
                    let start = start + (index % 2) * 4;
                    (start..start + 4).map(contact_entry).collect()
                } else {
                    Vec::new()
                };
                assert!(contacts.len() <= usize::from(request.count));
                Some(KadPacket::Res(Res {
                    target: TARGET,
                    contacts,
                }))
            }
            KadPacket::PublishSourceReq(request) => {
                assert_eq!(request.target, TARGET);
                Some(KadPacket::PublishRes(PublishRes {
                    target: TARGET,
                    load: 0,
                    options: None,
                }))
            }
            packet => panic!("unexpected fixture packet {packet:?}"),
        }
    }
}

fn peer_id(index: u8) -> NodeId {
    let mut id = [0; 16];
    id[15] = index;
    NodeId::from_be_bytes(id)
}

fn peer_ip(index: u8) -> Ipv4Addr {
    // Distinct /24s so the production RES sanitization admits this topology.
    Ipv4Addr::new(127, 0, index, 1)
}

fn contact_entry(index: u8) -> ContactEntry {
    ContactEntry {
        node_id: peer_id(index),
        ip: u32::from(peer_ip(index)),
        udp_port: 4672,
        tcp_port: 4662,
        version: 9,
    }
}

fn peer_index(address: SocketAddr) -> u8 {
    let IpAddr::V4(ip) = address.ip() else {
        unreachable!()
    };
    ip.octets()[2]
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Attempt {
    lookups: usize,
    stores: usize,
    acks: Vec<u8>,
}

async fn try_publish(topology: Topology, seeds: &[u8], budget: usize) -> Attempt {
    let publisher = peer_id(u8::MAX);
    let mut routing = RoutingTable::new(publisher);
    for index in ROOTS.into_iter().chain(seeds.iter().copied()) {
        let entry = contact_entry(index);
        routing
            .add_contact(Contact::new(
                entry.node_id,
                entry.ip_addr(),
                entry.udp_port,
                entry.tcp_port,
                entry.version,
            ))
            .unwrap();
    }
    let routing = Mutex::new(routing);
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        transport.clone(),
        ObfuscationLayer::new(publisher, 0, false),
        RpcConfig {
            max_outbound_pps: DATAGRAMS_PER_SECOND,
            class_budgets: RpcClassBudgetConfig {
                publish_max_outbound_pps: DATAGRAMS_PER_SECOND,
                ..RpcClassBudgetConfig::default()
            },
            ..RpcConfig::default()
        },
    );
    let _receive = rpc.start();
    let publication = async {
        let Ok((contacts, mut stats)) = resolve_publish_contacts(
            &rpc,
            &routing,
            TARGET,
            FANOUT,
            LOOKUP_TIME,
            RpcWorkClass::Publish,
            None,
            None,
        )
        .await
        else {
            return (PublishAttemptStats::default(), Vec::new());
        };
        let tags = full_source_publish_tags();
        let replies = execute_publish_fanout_for_contacts(
            &rpc,
            &contacts,
            RpcWorkClass::Publish,
            None,
            |peer| build_source_publish_packet(TARGET, publisher, &tags, peer.version),
        )
        .await;
        let mut acknowledgers = replies
            .iter()
            .filter(|(_, result)| {
                matches!(result, Ok(KadPacket::PublishRes(reply)) if reply.target == TARGET)
            })
            .map(|(attempt, _)| peer_index(attempt.contact.addr))
            .collect::<Vec<_>>();
        acknowledgers.sort_unstable();
        acknowledgers.dedup();
        record_publish_results(&mut stats, "source", "publish_source", true, replies).unwrap();
        (stats, acknowledgers)
    };
    let mut result = Attempt::default();
    tokio::pin!(publication);
    let (stats, acks) = loop {
        tokio::select! {
            completed = &mut publication => break completed,
            () = tokio::time::sleep(POLL_TIME) => {
                for (address, payload) in transport.drain_outgoing() {
                    let packet = KadPacket::decode(&payload).unwrap();
                    match &packet {
                        KadPacket::Req(_) => result.lookups += 1,
                        KadPacket::PublishSourceReq(_) => result.stores += 1,
                        packet => panic!("unexpected fixture packet {packet:?}"),
                    }
                    assert!(result.lookups + result.stores <= budget, "fixture exceeded its datagram ceiling");
                    if let Some(reply) = topology.reply(peer_index(address), packet) {
                        transport.inject(reply.encode().unwrap(), address).await;
                    }
                }
            }
        }
    };
    assert!(
        transport.drain_outgoing().is_empty(),
        "uncounted outbound datagram"
    );
    assert_eq!(stats.acked_contacts as usize, acks.len());
    result.acks = acks;
    result
}

async fn reuse_prior_acks(
    topology: Topology,
    acks: &[u8],
    age: Duration,
) -> (Attempt, Option<Attempt>) {
    let seeds = if age < SEED_TTL {
        &acks[..acks.len().min(SEED_LIMIT)]
    } else {
        &[]
    };
    let first = try_publish(topology, seeds, MAX_DATAGRAMS).await;
    let fallback = if !seeds.is_empty() && first.acks.len() < FANOUT {
        Some(try_publish(topology, &[], MAX_DATAGRAMS - first.lookups - first.stores).await)
    } else {
        None
    };
    (first, fallback)
}

#[tokio::test]
async fn measure_kad_republish_seed_reuse() {
    let cold = try_publish(Topology::Stable, &[], MAX_DATAGRAMS).await;
    assert_eq!(
        cold.acks,
        OLD_CONTACTS.collect::<Vec<_>>(),
        "cold trace: {cold:?}"
    );
    let warm = reuse_prior_acks(Topology::Stable, &cold.acks, Duration::from_secs(5 * 3_600)).await;
    assert_eq!(warm.0.acks, cold.acks);
    assert!(warm.1.is_none());

    let churned_cold = try_publish(Topology::Churned, &[], MAX_DATAGRAMS).await;
    assert_eq!(churned_cold.acks, NEW_CONTACTS.collect::<Vec<_>>());
    let stale = reuse_prior_acks(
        Topology::Churned,
        &cold.acks,
        Duration::from_secs(5 * 3_600),
    )
    .await;
    assert!(stale.0.lookups > 0 && stale.0.stores == 0 && stale.0.acks.is_empty());
    let recovered = stale
        .1
        .as_ref()
        .expect("stale seeds must use the ordinary retry");
    assert_eq!(recovered.acks, churned_cold.acks);
    let expired = reuse_prior_acks(Topology::Churned, &cold.acks, SEED_TTL).await;
    assert_eq!(expired.0.acks, churned_cold.acks);
    assert!(expired.1.is_none());
    eprintln!(
        "Kad republish datagrams: cold={cold:?}, warm={warm:?}, churned_cold={churned_cold:?}, stale={stale:?}, expired={expired:?}"
    );
}
