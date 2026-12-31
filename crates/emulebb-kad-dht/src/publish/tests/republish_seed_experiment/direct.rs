//! Compare a direct-to-prior-responder shortcut with the regular store walk.
//! This is a controlled counterfactual only. The existing seeded experiment
//! still exercises aMule's probe-before-STORE approach.
use super::{FANOUT, MAX_DATAGRAMS, SEED_TTL, TARGET, contact_entry, peer_id, peer_index, peer_ip};
use crate::publish::tests::{full_notes_publish_tags, full_source_publish_tags, keyword_entries};
use crate::publish::{
    PUBLISH_RESPONSE_TIMEOUT, QUERY_TIMEOUT, acknowledge_publish_response,
    build_keyword_publish_packets, build_notes_publish_packet, build_source_publish_packet,
    publish_response_opcode, publish_target_is_within_tolerance, register_publish_contact,
    resolve_publish_contacts, select_publish_contacts,
};
use crate::traversal::{
    KadIpFilter, MoreResultsMode, TraversalConfig, TraversalContact, TraversalKind,
    contact_endpoint_allowed, run_traversal,
};
use emulebb_kad_net::{
    MockTransport, ObfuscationLayer, RpcClassBudgetConfig, RpcConfig, RpcManager,
    RpcWorkClass::{self, Harvest, Interactive, Publish},
};
use emulebb_kad_proto::{K, KadPacket, LegacyPublishRes, NodeId, PublishRes, Req, Res, opcode};
use emulebb_kad_routing::{Contact, RoutingTable};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, SystemTime},
};
use tokio::{sync::Mutex, task::JoinSet, time::Instant};

mod catalog;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Source,
    Keyword,
    Notes,
}

#[derive(Clone, Copy)]
enum Reuse<'a> {
    Ordinary,
    Probe(&'a Prior, Duration),
    Direct(&'a Prior, Duration),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Topology {
    Stable,
    Silent,
    Closer,
}

fn routes() -> RoutingTable {
    let mut table = RoutingTable::new(peer_id(u8::MAX));
    // Eight destinations and one spare. Independent fresh verifications
    // are an optimistic upper bound, never inferred from an old STORE.
    for index in 2..=10 {
        let version = if index == 3 { 3 } else { 9 };
        let mut c = Contact::new(peer_id(index), peer_ip(index), 4672, 4662, version);
        c.verified = true;
        c.mark_alive();
        table.add_contact(c).unwrap();
    }
    table
}

#[derive(Clone)]
struct Prior {
    family: Family,
    target: NodeId,
    responders: Vec<TraversalContact>,
}

impl Prior {
    fn eligible(
        &self,
        family: Family,
        table: &RoutingTable,
        age: Duration,
        filter: Option<&KadIpFilter>,
    ) -> bool {
        self.eligible_for(family, TARGET, table, age, filter)
    }

    fn eligible_for(
        &self,
        family: Family,
        target: NodeId,
        table: &RoutingTable,
        age: Duration,
        filter: Option<&KadIpFilter>,
    ) -> bool {
        if family != self.family
            || self.target != target
            || age >= SEED_TTL
            || self.responders.len() != FANOUT
        {
            return false;
        }
        let now = SystemTime::now();
        self.responders.iter().all(|prior| {
            table.get(&prior.id).is_some_and(|live| {
                live.verified
                    && !live.is_dead()
                    && !live.is_expired_at(now)
                    && prior.addr == SocketAddr::from((live.ip, live.udp_port))
                    && prior.version == live.kad_version
                    && contact_endpoint_allowed(live.ip, live.udp_port, live.kad_version, filter)
                    && publish_target_is_within_tolerance(self.target, prior)
            })
        })
    }
}

fn packets(family: Family, version: u8) -> Vec<KadPacket> {
    let publisher = peer_id(u8::MAX);
    match family {
        Family::Source => vec![build_source_publish_packet(
            TARGET,
            publisher,
            &full_source_publish_tags(),
            version,
        )],
        Family::Keyword => build_keyword_publish_packets(TARGET, &keyword_entries(51), version),
        Family::Notes => vec![build_notes_publish_packet(
            TARGET,
            publisher,
            &full_notes_publish_tags(),
            version,
        )],
    }
}

async fn publish_to(rpc: &RpcManager, recipients: &[TraversalContact], accepted: &mut Prior) {
    let family = accepted.family;
    publish_packets(rpc, recipients, accepted, |version| {
        packets(family, version)
    })
    .await;
}

async fn publish_packets(
    rpc: &RpcManager,
    recipients: &[TraversalContact],
    accepted: &mut Prior,
    packets: impl Fn(u8) -> Vec<KadPacket>,
) {
    let target = accepted.target;
    let mut tasks = JoinSet::new();
    let mut counts = vec![0; recipients.len()];
    let mut expected = vec![0; recipients.len()];
    for (index, contact) in recipients.iter().enumerate() {
        if accepted
            .responders
            .iter()
            .any(|prior| prior.id == contact.id)
        {
            continue;
        }
        register_publish_contact(rpc, contact);
        for packet in packets(contact.version) {
            expected[index] += 1;
            let rpc = rpc.clone();
            let peer = contact.addr;
            tasks.spawn(async move {
                let expected_opcode = publish_response_opcode(&packet);
                let reply = rpc
                    .request_with_class_and_metadata(
                        peer,
                        &packet,
                        expected_opcode,
                        PUBLISH_RESPONSE_TIMEOUT,
                        Publish,
                    )
                    .await;
                // A same-IP port migration may resolve an RPC. It does not
                // prove that the old endpoint can be reused on a later turn.
                let exact = reply.as_ref().is_ok_and(|r| r.from == peer);
                let result = acknowledge_publish_response(&rpc, Publish, reply).await;
                let valid = match result {
                    Ok(KadPacket::PublishRes(r)) => {
                        expected_opcode == opcode::PUBLISH_RES && r.target == target
                    }
                    Ok(KadPacket::LegacyPublishRes(r)) => {
                        expected_opcode == opcode::PUBLISH_RES_LEGACY && r.target == target
                    }
                    _ => false,
                };
                (index, exact && valid)
            });
        }
    }
    while let Some(done) = tasks.join_next().await {
        let (index, acknowledged) = done.unwrap();
        if acknowledged {
            counts[index] += 1;
        }
    }
    for (index, contact) in recipients.iter().enumerate() {
        if expected[index] != 0 && counts[index] == expected[index] {
            accepted.responders.push(contact.clone());
        }
    }
}

async fn probe(rpc: &RpcManager, prior: &Prior) -> Vec<TraversalContact> {
    let traversal = run_traversal(
        rpc,
        prior.responders.clone(),
        TraversalConfig {
            target: prior.target,
            search_kind: TraversalKind::Store,
            timeout: Duration::from_secs(50),
            response_grace: Duration::ZERO,
            query_timeout: QUERY_TIMEOUT,
            phase2_fanout: FANOUT.max(K),
            more_results: MoreResultsMode::RecoveryOnly,
            cancel: tokio_util::sync::CancellationToken::new(),
            result_tx: None,
            work_class: Publish,
            ip_filter: None,
            res_contact_sink: None,
        },
    )
    .await;
    select_publish_contacts(prior.target, &traversal.closest, FANOUT)
}

async fn attempt(rpc: &RpcManager, family: Family, reuse: Reuse<'_>) -> Prior {
    let table = routes();
    let mut accepted = Prior {
        family,
        target: TARGET,
        responders: Vec::new(),
    };
    match reuse {
        Reuse::Direct(seed, age) if seed.eligible(family, &table, age, None) => {
            publish_to(rpc, &seed.responders, &mut accepted).await;
        }
        Reuse::Probe(seed, age) if seed.eligible(family, &table, age, None) => {
            let fresh = probe(rpc, seed).await;
            if fresh.len() == FANOUT {
                publish_to(rpc, &fresh, &mut accepted).await;
            }
        }
        _ => {}
    }
    if accepted.responders.len() < FANOUT {
        let table = Mutex::new(table);
        let (destinations, _) = resolve_publish_contacts(
            rpc,
            &table,
            TARGET,
            FANOUT,
            Duration::from_secs(50),
            Publish,
            None,
            None,
        )
        .await
        .unwrap();
        publish_to(rpc, &destinations, &mut accepted).await;
    }
    accepted
}

async fn foreground(rpc: &RpcManager, class: RpcWorkClass, id: u8) -> Duration {
    tokio::time::sleep(Duration::from_millis(350)).await;
    let started = Instant::now();
    let target = peer_id(id);
    let packet = KadPacket::Req(Req {
        count: 2,
        target,
        recipient_id: peer_id(4),
    });
    let result = rpc
        .request_with_class(
            SocketAddr::from((peer_ip(4), 4672)),
            &packet,
            opcode::RES,
            Duration::from_secs(2),
            class,
        )
        .await
        .unwrap();
    assert!(matches!(result,KadPacket::Res(reply) if reply.target==target));
    started.elapsed()
}

#[derive(Debug, Default)]
struct Traffic {
    datagrams: usize,
    accepted_stores: usize,
    lookups: u64,
    stores: u64,
    first_ack: Option<Duration>,
    refresh_time: Duration,
    foreground: Duration,
}

impl Traffic {
    async fn respond(&mut self, transport: &MockTransport, topology: Topology, start: Instant) {
        for (addr, wire) in transport.drain_outgoing() {
            self.datagrams += 1;
            assert!(
                self.datagrams <= MAX_DATAGRAMS,
                "identical campaign ceiling exceeded"
            );
            let index = peer_index(addr);
            let packet = KadPacket::decode(&wire).unwrap();
            if topology == Topology::Silent && index == 2 {
                continue;
            }
            let reply = match packet {
                KadPacket::Req(req) => {
                    assert_eq!(req.recipient_id, peer_id(index));
                    let contacts =
                        if topology == Topology::Closer && index == 4 && req.target == TARGET {
                            vec![contact_entry(1)]
                        } else {
                            Vec::new()
                        };
                    KadPacket::Res(Res {
                        target: req.target,
                        contacts,
                    })
                }
                // The stock v3 request is deliberately send-only. The receiver
                // decodes it as Unknown, so verify the complete encoded request.
                KadPacket::Unknown {
                    opcode: opcode::PUBLISH_REQ_LEGACY,
                    ..
                } => {
                    assert_eq!(index, 3);
                    assert_eq!(
                        wire.as_slice(),
                        packets(Family::Source, 3)[0].encode().unwrap().as_slice()
                    );
                    KadPacket::LegacyPublishRes(LegacyPublishRes {
                        target: TARGET,
                        load: Some(2),
                    })
                }
                KadPacket::PublishSourceReq(_)
                | KadPacket::PublishKeyReq(_)
                | KadPacket::PublishNotesReq(_) => KadPacket::PublishRes(PublishRes {
                    target: TARGET,
                    load: 2,
                    options: None,
                }),
                packet => panic!("unexpected datagram {packet:?}"),
            };
            if !matches!(reply, KadPacket::Res(_)) {
                self.accepted_stores += 1;
                self.first_ack.get_or_insert(start.elapsed());
            }
            transport.inject(reply.encode().unwrap(), addr).await;
        }
    }
}

async fn measure(family: Family, topology: Topology, seed: Reuse<'_>) -> (Prior, Traffic) {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        transport.clone(),
        ObfuscationLayer::new(peer_id(u8::MAX), 0, false),
        RpcConfig {
            max_outbound_pps: 8,
            class_budgets: RpcClassBudgetConfig {
                publish_max_outbound_pps: 2,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let receiver = rpc.start();
    let start = Instant::now();
    let work = async {
        tokio::join!(
            attempt(&rpc, family, seed),
            foreground(&rpc, Interactive, 40),
            foreground(&rpc, Harvest, 41)
        )
    };
    let mut traffic = Traffic::default();
    tokio::pin!(work);
    let (answers, interactive, download) = loop {
        tokio::select! {
            result=&mut work=>break result,
            ()=tokio::time::sleep(Duration::from_millis(10))=>{
                traffic.respond(&transport,topology,start).await;
                assert!(start.elapsed()<Duration::from_secs(60));
            }
        }
    };
    receiver.abort();
    assert!(transport.drain_outgoing().is_empty());
    let snapshot = rpc.observability();
    let row = snapshot
        .work_classes
        .iter()
        .find(|row| row.class == Publish)
        .unwrap();
    assert_eq!(row.destination_deferrals, 0);
    assert_eq!(row.sent_packets, row.lookup_datagrams + row.store_datagrams);
    assert_eq!(row.sent_packets + 2, traffic.datagrams as u64);
    traffic.lookups = row.lookup_datagrams;
    traffic.stores = row.store_datagrams;
    traffic.refresh_time = start.elapsed();
    traffic.foreground = interactive.max(download);
    assert!(traffic.foreground < Duration::from_millis(100));
    assert_eq!(answers.responders.len(), FANOUT);
    assert_eq!(traffic.accepted_stores, FANOUT * packets(family, 9).len());
    (answers, traffic)
}

#[tokio::test(start_paused = true)]
async fn compare_prior_exact_acks_with_ordinary_publication_under_equal_traffic_budgets() {
    for family in [Family::Source, Family::Keyword, Family::Notes] {
        let interval = Duration::from_secs(if family == Family::Source {
            5 * 3600
        } else {
            24 * 3600
        });
        let (prior, cold) = measure(family, Topology::Stable, Reuse::Ordinary).await;
        let (warm, shortcut) =
            measure(family, Topology::Stable, Reuse::Direct(&prior, interval)).await;
        let identities = |prior: &Prior| {
            prior
                .responders
                .iter()
                .map(|peer| peer.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(identities(&prior), identities(&warm));
        let (seeded, verified) =
            measure(family, Topology::Stable, Reuse::Probe(&prior, interval)).await;
        assert_eq!(identities(&seeded), identities(&prior));
        assert_eq!(verified.stores, cold.stores);
        assert_eq!(verified.lookups, FANOUT as u64);
        assert!(cold.lookups > 0 && shortcut.lookups == 0);
        assert_eq!(cold.stores, shortcut.stores);
        assert!(shortcut.first_ack < cold.first_ack && shortcut.refresh_time < cold.refresh_time);
        let (_, expired) = measure(family, Topology::Stable, Reuse::Probe(&prior, SEED_TTL)).await;
        assert_eq!(expired.datagrams, cold.datagrams);
        let mut insufficient = prior.clone();
        insufficient.responders.pop();
        let (_, short) = measure(
            family,
            Topology::Stable,
            Reuse::Probe(&insufficient, interval),
        )
        .await;
        assert_eq!(short.datagrams, cold.datagrams);
        let (ordinary, baseline) = measure(family, Topology::Silent, Reuse::Ordinary).await;
        let (fallback, retry) =
            measure(family, Topology::Silent, Reuse::Direct(&prior, interval)).await;
        assert_eq!(identities(&fallback), identities(&ordinary));
        assert_eq!(baseline.lookups, retry.lookups);
        assert!(retry.stores > baseline.stores);
        let (fallback, probed_retry) =
            measure(family, Topology::Silent, Reuse::Probe(&prior, interval)).await;
        assert_eq!(identities(&fallback), identities(&ordinary));
        assert_eq!(probed_retry.stores, baseline.stores);
        assert_eq!(probed_retry.lookups, baseline.lookups + FANOUT as u64);
        let (fresh, closer) = measure(family, Topology::Closer, Reuse::Ordinary).await;
        let (cached, missed) =
            measure(family, Topology::Closer, Reuse::Direct(&prior, interval)).await;
        let (updated, probed_closer) =
            measure(family, Topology::Closer, Reuse::Probe(&prior, interval)).await;
        assert_eq!(identities(&fresh), identities(&updated));
        // A full set of genuine replies still misses a newly closer peer.
        // Retain the ordinary walk in production.
        assert!(identities(&fresh).contains(&peer_id(1)));
        assert!(!identities(&cached).contains(&peer_id(1)));
        eprintln!(
            "{family:?} controlled refresh cold={cold:?} seeded={verified:?} direct={shortcut:?} silent_ordinary={baseline:?} silent_seeded={probed_retry:?} silent_direct={retry:?} closer_ordinary={closer:?} closer_seeded={probed_closer:?} closer_direct={missed:?}"
        );
    }
}

#[test]
fn prior_acks_cannot_promote_or_extend_a_route() {
    let table = routes();
    let mut prior = Prior {
        family: Family::Source,
        target: TARGET,
        responders: crate::traversal::routing_seeds(&table, &TARGET, FANOUT),
    };
    let age = Duration::from_secs(5 * 3600);
    assert!(prior.eligible(Family::Source, &table, age, None));
    let blocked: KadIpFilter = Arc::new(|ip| ip == peer_ip(2));
    assert!(!prior.eligible(Family::Source, &table, age, Some(&blocked)));
    assert!(!prior.eligible(Family::Notes, &table, age, None));
    assert!(!prior.eligible(Family::Source, &table, SEED_TTL, None));
    let mut table = table;
    let id = prior.responders[0].id;
    let mut stale = table.get(&id).unwrap().clone();
    assert!(table.remove(&id));
    stale.verified = false;
    table.add_contact(stale.clone()).unwrap();
    assert!(!prior.eligible(Family::Source, &table, age, None));
    assert!(!table.get(&id).unwrap().verified);
    assert!(table.remove(&id));
    stale.verified = true;
    stale.expires_at = Some(SystemTime::UNIX_EPOCH);
    table.add_contact(stale).unwrap();
    assert!(!prior.eligible(Family::Source, &table, age, None));
    prior.responders[0].addr.set_port(4673);
    assert!(!prior.eligible(Family::Source, &routes(), age, None));
}
