//! #388. One serial, loss-controlled walk per target. Compare the selection
//! change alone, without projecting scheduler throughput or public visibility.
//! Each phase shares one real RPC manager, including its destination ledger.
//! Only the transport, the peer replies and Tokio's clock are simulated.
use super::*;
use emulebb_kad_proto::Ed2kHash;
use std::{collections::HashMap, net::Ipv4Addr};

const FILES: usize = 100_000;
const BATCH: usize = 50;
const NOTES_EVERY: usize = 100;
const BANKS: usize = 1_024;
const CACHE_ROWS: usize = 4_096;
const PPS: u32 = 96;
const SERVICE: Duration = Duration::from_millis(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Case {
    Miss,
    Stable,
    Silent,
    Closer,
    Expired,
    Short,
    ChangedPort,
    WrongTarget,
}

#[derive(Clone, Copy)]
struct Job {
    family: Family,
    ordinal: usize,
}

fn file(index: usize) -> Ed2kHash {
    let mut bytes = [0; 16];
    bytes[8..12].copy_from_slice(&u32::try_from(index + 1).unwrap().to_be_bytes());
    Ed2kHash::from_bytes(bytes)
}

impl Job {
    fn target(self) -> NodeId {
        match self.family {
            Family::Source => NodeId::from_be_bytes(file(self.ordinal).0),
            Family::Notes => NodeId::from_be_bytes(file(self.ordinal * NOTES_EVERY).0),
            // Distinct synthetic terms. Production serialization and target
            // correlation are exercised, not tokenization or search recall.
            Family::Keyword => NodeId::from_be_bytes(file(FILES + self.ordinal).0),
        }
    }

    fn packets(self, version: u8) -> Vec<KadPacket> {
        let publisher = peer_id(u8::MAX);
        let target = self.target();
        match self.family {
            Family::Source => vec![build_source_publish_packet(
                target,
                publisher,
                &full_source_publish_tags(),
                version,
            )],
            Family::Keyword => {
                let mut entries = keyword_entries(BATCH);
                for (index, entry) in entries.iter_mut().enumerate() {
                    entry.file_hash = file(self.ordinal * BATCH + index);
                }
                build_keyword_publish_packets(target, &entries, version)
            }
            Family::Notes => vec![build_notes_publish_packet(
                target,
                publisher,
                &full_notes_publish_tags(),
                version,
            )],
        }
    }

    fn case(self, jobs: usize) -> Case {
        // Sample before the first walk, independently of its latency or ACKs.
        // The two refresh arms always see the same silent and closer peers.
        let stride = jobs.div_ceil(CACHE_ROWS);
        if !self.ordinal.is_multiple_of(stride) {
            return Case::Miss;
        }
        match (self.ordinal / stride) % 16 {
            0 => Case::Silent,
            1 => Case::Closer,
            2 => Case::Expired,
            3 => Case::Short,
            4 => Case::ChangedPort,
            5 => Case::WrongTarget,
            _ => Case::Stable,
        }
    }

    // Nine fresh verified contacts, plus a newly discovered peer in Closer.
    // Separate loopback banks keep the actual /IP caps in force. A bank is
    // revisited in each sweep, without resetting the manager between targets.
    fn peer(self, index: u8) -> emulebb_kad_proto::packet::ContactEntry {
        let bank = self.ordinal % BANKS;
        let mut id = peer_id(index).to_be_bytes();
        id[4..8].copy_from_slice(&u32::try_from(bank).unwrap().to_be_bytes());
        let ip = Ipv4Addr::new(127, (bank / 240 + 1) as u8, index, (bank % 240 + 1) as u8);
        emulebb_kad_proto::packet::ContactEntry {
            node_id: NodeId::from_be_bytes(id),
            ip: u32::from(ip),
            version: 9,
            ..contact_entry(index)
        }
    }

    fn table(self) -> RoutingTable {
        let mut table = RoutingTable::new(peer_id(u8::MAX));
        for index in 2..=10 {
            let peer = self.peer(index);
            let mut contact = Contact::new(
                peer.node_id,
                peer.ip_addr(),
                peer.udp_port,
                peer.tcp_port,
                peer.version,
            );
            contact.verified = true;
            contact.mark_alive();
            table.add_contact(contact).unwrap();
        }
        table
    }

    async fn walk(
        self,
        rpc: &RpcManager,
        seed: Option<(&Prior, Duration)>,
        case: Case,
    ) -> (Prior, bool, bool) {
        let table = self.table();
        let mut accepted = Prior {
            family: self.family,
            target: self.target(),
            responders: Vec::new(),
        };
        let mut probed = false;
        let mut recipients = Vec::new();
        if let Some((prior, age)) = seed {
            let mut seed = prior.clone();
            let mut age = age;
            match case {
                Case::Expired => age = SEED_TTL,
                Case::Short => {
                    seed.responders.pop();
                }
                Case::ChangedPort => seed.responders[0].addr.set_port(4673),
                Case::WrongTarget => seed.target = peer_id(1),
                _ => {}
            }
            if seed.eligible_for(self.family, self.target(), &table, age, None) {
                probed = true;
                recipients = probe(rpc, &seed).await;
            }
        }
        let ordinary = recipients.len() < FANOUT;
        if ordinary {
            (recipients, _) = resolve_publish_contacts(
                rpc,
                &Mutex::new(table),
                self.target(),
                FANOUT,
                Duration::from_secs(50),
                Publish,
                None,
                None,
            )
            .await
            .unwrap();
        }
        publish_packets(rpc, &recipients, &mut accepted, |version| {
            self.packets(version)
        })
        .await;
        (accepted, probed, ordinary)
    }
}

#[derive(Default)]
struct Counts {
    requests: usize,
    stores: usize,
    foreground: usize,
    cycles: usize,
    probes: usize,
    ordinary: usize,
    fallbacks: usize,
    anomalies: usize,
    max_foreground: Duration,
    first_reply: Option<Instant>,
}

impl Counts {
    fn answer(
        &mut self,
        job: Job,
        case: Case,
        addr: SocketAddr,
        packet: KadPacket,
    ) -> Option<KadPacket> {
        let index = peer_index(addr);
        let peer = job.peer(index);
        if let KadPacket::Req(q) = packet {
            if addr == SocketAddr::from((peer_ip(4), 4672)) {
                self.foreground += 1;
                assert_eq!(q.recipient_id, peer_id(4));
                assert!([peer_id(40), peer_id(41)].contains(&q.target));
                return Some(KadPacket::Res(Res {
                    target: q.target,
                    contacts: Vec::new(),
                }));
            }
            assert_eq!(addr, SocketAddr::from((peer.ip_addr(), peer.udp_port)));
            assert_eq!(q.recipient_id, peer.node_id);
            assert_eq!(q.target, job.target());
            self.requests += 1;
            if case == Case::Silent && index == 2 {
                return None;
            }
            let contacts = if case == Case::Closer && index == 4 {
                vec![job.peer(1)]
            } else {
                Vec::new()
            };
            return Some(KadPacket::Res(Res {
                target: q.target,
                contacts,
            }));
        }
        assert_eq!(addr, SocketAddr::from((peer.ip_addr(), peer.udp_port)));
        let target = match (job.family, packet) {
            (Family::Source, KadPacket::PublishSourceReq(req)) => req.target,
            (Family::Notes, KadPacket::PublishNotesReq(req)) => req.target,
            (Family::Keyword, KadPacket::PublishKeyReq(req)) => {
                assert_eq!(req.entries.len(), BATCH);
                for (i, entry) in req.entries.iter().enumerate() {
                    assert_eq!(entry.hash, file(job.ordinal * BATCH + i));
                }
                req.target
            }
            (_, other) => panic!("unexpected STORE {other:?}"),
        };
        assert_eq!(target, job.target());
        assert!(!(case == Case::Silent && index == 2));
        self.stores += 1;
        self.first_reply.get_or_insert_with(Instant::now);
        Some(KadPacket::PublishRes(PublishRes {
            target,
            load: 2,
            options: None,
        }))
    }

    async fn drive(
        &mut self,
        rpc: &RpcManager,
        transport: &MockTransport,
        job: Job,
        seed: Option<(&Prior, Duration)>,
        case: Case,
    ) -> Prior {
        let start = Instant::now();
        let before = self.requests + self.stores + self.foreground;
        let work = async {
            tokio::join!(job.walk(rpc, seed, case), async {
                if job.ordinal.is_multiple_of(256) {
                    let (search, source) = tokio::join!(
                        foreground(rpc, Interactive, 40),
                        foreground(rpc, Harvest, 41)
                    );
                    search.max(source)
                } else {
                    Duration::ZERO
                }
            })
        };
        tokio::pin!(work);
        let ((answers, probed, ordinary), waited) = loop {
            tokio::select! {
                result = &mut work => break result,
                () = tokio::time::sleep(SERVICE) => {
                    for (addr, wire) in transport.drain_outgoing() {
                        let packet = KadPacket::decode(&wire).unwrap();
                        if let Some(response) = self.answer(job, case, addr, packet) {
                            transport.inject(response.encode().unwrap(), addr).await;
                        }
                    }
                    assert!(start.elapsed() < Duration::from_secs(60));
                    assert!(self.requests + self.stores + self.foreground - before <= MAX_DATAGRAMS);
                }
            }
        };
        assert!(transport.drain_outgoing().is_empty());
        let first = match case {
            Case::Closer => 1,
            Case::Silent => 3,
            _ => 2,
        };
        assert!(
            answers
                .responders
                .iter()
                .map(|c| c.id)
                .eq((first..first + FANOUT as u8).map(|index| job.peer(index).node_id))
        );
        let wanted_probe =
            seed.is_some() && matches!(case, Case::Stable | Case::Silent | Case::Closer);
        assert_eq!(probed, wanted_probe, "case={case:?}");
        assert_eq!(ordinary, !probed || case == Case::Silent);
        self.probes += usize::from(probed);
        self.cycles += 1;
        self.ordinary += usize::from(ordinary);
        self.fallbacks += usize::from(probed && ordinary);
        self.anomalies += usize::from(seed.is_some() && !probed);
        self.max_foreground = self.max_foreground.max(waited);
        answers
    }

    fn check(&self, rpc: &RpcManager, jobs: usize) {
        let snapshot = rpc.observability();
        let sent = |class| {
            snapshot
                .work_classes
                .iter()
                .find(|row| row.class == class)
                .unwrap()
        };
        let publication = sent(Publish);
        assert_eq!(publication.destination_deferrals, 0);
        assert_eq!(publication.lookup_datagrams, self.requests as u64);
        assert_eq!(publication.store_datagrams, self.stores as u64);
        assert_eq!(
            publication.sent_packets,
            (self.requests + self.stores) as u64
        );
        assert_eq!(self.stores, jobs * FANOUT);
        assert_eq!(self.cycles, jobs);
        assert!(self.max_foreground < Duration::from_millis(100));
        for class in [Interactive, Harvest] {
            assert_eq!(sent(class).sent_packets, jobs.div_ceil(256) as u64);
        }
        assert_eq!(self.foreground, jobs.div_ceil(256) * 2);
    }
}

#[derive(Default)]
struct Wave {
    starts: Vec<Duration>,
    cache: HashMap<NodeId, (Prior, Duration)>,
    elapsed: Duration,
    counts: Counts,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arm {
    Cold,
    Ordinary,
    Probe,
}

async fn run(family: Family, jobs: usize, arm: Arm, cold: &Wave) -> Wave {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        transport.clone(),
        ObfuscationLayer::new(peer_id(u8::MAX), 0, false),
        RpcConfig {
            max_outbound_pps: PPS + 6,
            class_budgets: RpcClassBudgetConfig {
                publish_max_outbound_pps: PPS,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    let receiver = rpc.start();
    let hours = if family == Family::Source { 5 } else { 24 };
    let interval = Duration::from_secs(hours * 3600);
    let mut wave = Wave::default();
    let mut starts = Vec::with_capacity(jobs);
    let mut replies = Vec::with_capacity(jobs);
    let origin = Instant::now();
    for ordinal in 0..jobs {
        let job = Job { family, ordinal };
        let (case, due) = if arm == Arm::Cold {
            (Case::Miss, Duration::ZERO)
        } else {
            (job.case(jobs), cold.starts[ordinal] + interval)
        };
        // All files are eligible together at cold start. Reopen the exact same
        // cold start clocks in both arms, including any pre-existing backlog.
        let now = || cold.elapsed + origin.elapsed();
        let gap = due.saturating_sub(now());
        if !gap.is_zero() {
            tokio::time::advance(gap).await;
        }
        let admitted = now();
        starts.push(admitted.saturating_sub(due));
        let prior = if arm == Arm::Probe {
            cold.cache
                .get(&job.target())
                .map(|(prior, at)| (prior, admitted - *at))
        } else {
            None
        };
        let accepted = wave.counts.drive(&rpc, &transport, job, prior, case).await;
        let first = wave.counts.first_reply.take().unwrap() - origin + cold.elapsed;
        replies.push(first.saturating_sub(due));
        if arm == Arm::Cold {
            wave.starts.push(admitted);
            if job.case(jobs) != Case::Miss {
                assert!(wave.cache.insert(job.target(), (accepted, now())).is_none());
                assert!(wave.cache.len() <= CACHE_ROWS);
            }
        }
    }
    wave.elapsed = origin.elapsed();
    wave.counts.check(&rpc, jobs);
    receiver.abort();
    starts.sort_unstable();
    replies.sort_unstable();
    let p95 = jobs * 95 / 100;
    let c = &wave.counts;
    let cache = wave.cache.len().max(cold.cache.len());
    eprintln!(
        "Kad #388 controlled {family:?} {arm:?} targets={jobs} cache={cache}/{CACHE_ROWS} pps={PPS} lookup={} store={} acked_stores={} probes={} ordinary={} stale_retry={} rejected_prior={} foreground={} foreground_max={:?} start_delay_p95={:?} first_ack_delay_p50={:?} first_ack_delay_p95={:?} first_ack_delay_max={:?} elapsed_with_due_wait={:?}",
        c.requests,
        c.stores,
        jobs * FANOUT,
        c.probes,
        c.ordinary,
        c.fallbacks,
        c.anomalies,
        c.foreground,
        c.max_foreground,
        starts[p95],
        replies[jobs / 2],
        replies[p95],
        replies[jobs - 1],
        wave.elapsed,
    );
    wave
}

async fn compare(targets: [usize; 3]) {
    for (family, jobs) in [
        (Family::Source, targets[0]),
        (Family::Keyword, targets[1]),
        (Family::Notes, targets[2]),
    ] {
        let cold = run(family, jobs, Arm::Cold, &Wave::default()).await;
        let baseline = run(family, jobs, Arm::Ordinary, &cold).await;
        let seeded = run(family, jobs, Arm::Probe, &cold).await;
        assert_eq!(cold.counts.ordinary, jobs);
        assert_eq!(baseline.counts.ordinary, jobs);
        assert_eq!(seeded.counts.stores, baseline.counts.stores);
        assert!(seeded.counts.ordinary < jobs);
        assert!(seeded.counts.fallbacks > 0);
        assert!(seeded.counts.anomalies > 0);
        assert_eq!(
            seeded.counts.probes + seeded.counts.anomalies,
            cold.cache.len()
        );
    }
}

#[tokio::test(start_paused = true)]
#[ignore = "small fixture check before the full controlled 100k campaign"]
async fn prior_ack_catalog_smoke_covers_all_anomalies() {
    compare([16; 3]).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "100k controlled files, encoded RPC traffic across three publication families"]
async fn hundred_thousand_files_compare_prior_acks_with_ordinary_walks() {
    compare([FILES, FILES / BATCH, FILES / NOTES_EVERY]).await;
}
