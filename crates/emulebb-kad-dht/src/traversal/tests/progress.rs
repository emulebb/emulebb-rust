use super::*;
use emulebb_kad_proto::packet::{Res, SearchResultEntry};

fn latency(profile: &str, n: u8, trial: u8) -> Duration {
    let ms = match profile {
        "slow" => 2_900,
        "jitter" if n.is_multiple_of(3) => 2_200,
        _ => 20 + u64::from((n + trial) % 7) * 10,
    };
    Duration::from_millis(ms)
}

fn response(target: NodeId) -> KadPacket {
    KadPacket::Res(Res {
        target,
        contacts: Vec::new(),
    })
}

async fn history(rpc: &RpcManager, transport: &MockTransport, profile: &str, trial: u8) {
    for n in 1..=8 {
        let addr = SocketAddr::from(([10, 1, n, 1], 4672));
        let target = NodeId::from_bytes([n; 16]);
        let request = KadPacket::Req(Req {
            count: KADEMLIA_FIND_VALUE,
            target,
            recipient_id: NodeId::from_bytes([n + 10; 16]),
        });
        let reply = async {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                assert!(Instant::now() < deadline, "missing training request");
                if let Some((to, _)) = transport.drain_outgoing().pop() {
                    assert_eq!(addr, to);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::sleep(latency(profile, n, trial)).await;
            transport
                .inject(response(target).encode().unwrap(), addr)
                .await;
        };
        let (accepted, ()) = tokio::join!(
            rpc.request(addr, &request, opcode::RES, Duration::from_secs(4)),
            reply,
        );
        accepted.unwrap();
    }
    assert!(rpc.lookup_progress_wait().is_some());
}

struct Outcome {
    first_ms: u128,
    results: HashSet<Ed2kHash>,
    packets: usize,
    peak: usize,
}

async fn replay(profile: &str, trial: u8, adaptive: bool) -> Outcome {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig::default(),
    );
    let driver = rpc.start();
    history(&rpc, &transport, profile, trial).await;
    // Same calibration traffic and budgets. A new binding discards only
    // timing history here (mock datagrams are plaintext). Three ordinary
    // replies cannot warm the control back up during this search.
    if !adaptive {
        rpc.reset_peer_keys(true);
        assert_eq!(rpc.lookup_progress_wait(), None);
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let target = NodeId::from_bytes([0x77; 16]);
    let seeds = (1..=3u8)
        .map(|n| TraversalContact {
            id: NodeId::from_bytes([n; 16]),
            addr: SocketAddr::from(([10, 2, n, 1], 4672)),
            tcp_port: 4662,
            version: 9,
        })
        .collect();
    let (results, mut stream) = mpsc::channel(8);
    let started = Instant::now();
    let manager = rpc.clone();
    let task = tokio::spawn(async move {
        run_traversal(
            &manager,
            seeds,
            TraversalConfig {
                target,
                search_kind: TraversalKind::Keyword {
                    request: SearchKeyReq {
                        target,
                        start_position: 0,
                        restrictive_payload: Vec::new(),
                    },
                },
                timeout: Duration::from_secs(10),
                response_grace: Duration::from_secs(4),
                query_timeout: Duration::from_secs(4),
                phase2_fanout: 3,
                more_results: MoreResultsMode::RecoveryOnly,
                cancel: CancellationToken::new(),
                result_tx: Some(results),
                work_class: RpcWorkClass::Interactive,
                ip_filter: None,
                res_contact_sink: None,
            },
        )
        .await
    });
    let mut out = Outcome {
        first_ms: u128::MAX,
        results: HashSet::new(),
        packets: 0,
        peak: 0,
    };
    let mut changed = false;
    let mut unresolved = HashSet::new();
    let (answered, mut replies) = mpsc::unbounded_channel();
    let mut search_sends = Vec::new();
    let mut queries = HashSet::new();
    while !task.is_finished() {
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(started.elapsed() < Duration::from_secs(16));
        if profile == "rebind" && !changed && started.elapsed() >= Duration::from_millis(400) {
            rpc.reset_peer_keys(true);
            changed = true;
        }
        while let Ok(addr) = replies.try_recv() {
            assert!(unresolved.remove(&addr));
        }
        for (addr, bytes) in transport.drain_outgoing() {
            let IpAddr::V4(ip) = addr.ip() else {
                unreachable!()
            };
            let n = ip.octets()[2];
            out.packets += 1;
            let mut delay = latency(profile, n, trial);
            let packet = match KadPacket::decode(&bytes).unwrap() {
                KadPacket::Req(req) => {
                    assert_eq!(req.target, target);
                    assert!(queries.insert(addr));
                    unresolved.insert(addr);
                    out.peak = out.peak.max(unresolved.len());
                    if profile == "lossy" && n == 2 {
                        continue;
                    }
                    response(target)
                }
                KadPacket::SearchKeyReq(req) => {
                    assert_eq!(req.target, target);
                    search_sends.push(started.elapsed());
                    if profile == "late" {
                        if search_sends.len() < 3 {
                            continue;
                        }
                        delay = Duration::from_secs(8);
                    }
                    KadPacket::SearchRes(SearchRes {
                        sender_id: NodeId::from_bytes([n; 16]),
                        target,
                        results: vec![SearchResultEntry {
                            entry_id: Ed2kHash::from_bytes([n; 16]),
                            tags: vec![],
                        }],
                    })
                }
                other => panic!("unexpected opcode {:?}", other.opcode()),
            };
            let answered = answered.clone();
            let transport = Arc::clone(&transport);
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                transport.inject(packet.encode().unwrap(), addr).await;
                if matches!(packet, KadPacket::Res(_)) {
                    answered.send(addr).unwrap();
                }
            });
        }
        while let Ok(row) = stream.try_recv() {
            out.first_ms = out.first_ms.min(started.elapsed().as_millis());
            out.results.insert(row.entry_id);
        }
    }
    let result = task.await.unwrap();
    assert_eq!(queries.len(), 3);
    assert_eq!(result.phase2_dispatch.sent, search_sends.len());
    assert!(
        search_sends
            .windows(2)
            .all(|pair| pair[1] - pair[0] >= Duration::from_millis(980))
    );
    assert!(out.peak <= ALPHA);
    assert_eq!(
        out.results.len(),
        match profile {
            "lossy" => 2,
            "late" => 1,
            _ => 3,
        }
    );
    if profile == "late" {
        assert!(out.first_ms > 10_000);
    }
    driver.abort();
    out
}

async fn compare(samples: u8) {
    for profile in ["fast", "slow", "jitter", "lossy", "late", "rebind"] {
        let mut fixed = Vec::new();
        let mut adaptive = Vec::new();
        let mut totals = (0usize, 0usize, 0usize);
        for trial in 0..samples {
            let old = replay(profile, trial, false).await;
            let new = replay(profile, trial, true).await;
            assert_eq!(old.results, new.results);
            assert_eq!(old.packets, new.packets);
            assert_eq!(old.peak, new.peak);
            assert!(new.first_ms <= old.first_ms + 40, "{profile}");
            if matches!(profile, "fast" | "late") {
                assert!(new.first_ms + 2000 <= old.first_ms, "{profile}");
            }
            if matches!(profile, "slow" | "jitter" | "rebind") {
                assert!(old.first_ms.abs_diff(new.first_ms) <= 40, "{profile}");
            }
            totals = (new.results.len(), new.packets, totals.2.max(new.peak));
            fixed.push(old.first_ms);
            adaptive.push(new.first_ms);
        }
        fixed.sort_unstable();
        adaptive.sort_unstable();
        let n = fixed.len();
        let p95 = (95 * n).div_ceil(100) - 1;
        eprintln!(
            "lookup-progress profile={profile} runs={n} fixed_p50_ms={} adaptive_p50_ms={} \
             fixed_p95_ms={} adaptive_p95_ms={} results={} packets={} peak_reqs={}",
            fixed[n / 2],
            adaptive[n / 2],
            fixed[p95],
            adaptive[p95],
            totals.0,
            totals.1,
            totals.2,
        );
    }
}

#[tokio::test(start_paused = true)]
async fn lookup_progress_preserves_slow_results_and_route_reset() {
    compare(1).await;
}

#[tokio::test(start_paused = true)]
#[ignore = "paired deterministic virtual-clock traversal distributions"]
async fn lookup_progress_compare_controlled_routes() {
    compare(20).await;
}

#[tokio::test(start_paused = true)]
async fn lookup_progress_ignores_local_pacing_and_unsent_work() {
    let transport = Arc::new(MockTransport::new("127.0.0.1:0".parse().unwrap()));
    let rpc = RpcManager::new(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
        RpcConfig {
            max_outbound_pps: 1,
            ..Default::default()
        },
    );
    let driver = rpc.start();
    let started = Instant::now();
    history(&rpc, &transport, "fast", 0).await;
    assert!(started.elapsed() >= Duration::from_secs(7));
    assert_eq!(rpc.lookup_progress_wait(), Some(Duration::from_millis(750)));
    rpc.reset_peer_keys(true);
    for n in 1..=8 {
        let rejected = rpc
            .request_with_class_and_metadata_when(
                SocketAddr::from(([10, 3, n, 1], 4672)),
                &KadPacket::Req(Req {
                    count: KADEMLIA_FIND_VALUE,
                    target: NodeId::ZERO,
                    recipient_id: NodeId::from_bytes([n; 16]),
                }),
                opcode::RES,
                Duration::from_secs(4),
                RpcWorkClass::Interactive,
                &|| false,
            )
            .await;
        assert!(rejected.is_err());
    }
    assert!(transport.drain_outgoing().is_empty());
    assert_eq!(rpc.lookup_progress_wait(), None);
    driver.abort();
}
