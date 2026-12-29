//! Exercise real Kad receive accounting and PING reply dispatch without external traffic.
use super::*;
use emulebb_kad_proto::{KadPacket, NodeId, Pong};
use std::sync::Barrier;
use std::time::{Duration, Instant};

struct Sample {
    sweep: Duration,
    admission: Duration,
    round_trip: Duration,
}

async fn measure(population: usize, half_expired: bool, contended: bool) -> Sample {
    let transport = Arc::new(MockTransport::new(make_local_addr()));
    let rpc = make_rpc_with_shared_transport(
        Arc::clone(&transport),
        ObfuscationLayer::new(NodeId::ZERO, 0, false),
    );
    let peer: SocketAddr = "198.51.100.20:4672".parse().unwrap();
    let (banned, retained) =
        rpc.inner
            .tracker
            .lock()
            .prepare_receive_sample(population, half_expired, peer.ip());
    let mut incoming = rpc.subscribe();
    let receiver = rpc.start();
    tokio::task::yield_now().await;
    let ping = KadPacket::Ping.encode().unwrap();

    // Start the request just as maintenance starts pruning under the lock.
    // Exclude worker startup and barrier scheduling from lock-held time.
    let gate = Arc::new(Barrier::new(2));
    let worker = contended.then(|| {
        let gate = Arc::clone(&gate);
        let inner = Arc::clone(&rpc.inner);
        tokio::task::spawn_blocking(move || {
            let mut tracker = inner.tracker.lock();
            gate.wait();
            let started = Instant::now();
            tracker.prune();
            started.elapsed()
        })
    });
    if contended {
        gate.wait();
    }
    let started = Instant::now();
    transport.inject(ping, peer).await;
    let packet = tokio::time::timeout(Duration::from_secs(5), incoming.recv())
        .await
        .expect("admitted PING")
        .unwrap();
    let admission = started.elapsed();
    assert_eq!(packet.from, peer);
    assert!(matches!(packet.packet, KadPacket::Ping));
    // Same PONG and Interactive send_reply path as the daemon's PING handler.
    let response = KadPacket::Pong(Pong {
        udp_port: packet.from.port(),
    });
    rpc.send_reply(packet.reply_target(), &response, RpcWorkClass::Interactive)
        .await
        .unwrap();
    let round_trip = started.elapsed();

    let sweep = if let Some(worker) = worker {
        worker.await.unwrap()
    } else {
        let mut tracker = rpc.inner.tracker.lock();
        let start = Instant::now();
        tracker.prune();
        start.elapsed()
    };
    receiver.abort();
    let _ = receiver.await;
    let replies = transport.drain_outgoing();
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].0, peer);
    let [lo, hi] = peer.port().to_le_bytes();
    assert_eq!(replies[0].1, [0xe4, 0x61, lo, hi]);
    let mut tracker = rpc.inner.tracker.lock();
    assert_eq!(tracker.tracked_population(), retained);
    assert!(tracker.is_banned(banned));
    tracker.assert_ping_counted(peer.ip());
    Sample {
        sweep,
        admission,
        round_trip,
    }
}

#[tokio::test]
async fn mixed_expiry_keeps_the_ban_and_a_live_ping_reply() {
    for contended in [false, true] {
        measure(4096, true, contended).await;
    }
}

#[tokio::test]
#[ignore = "selected, optimized tracker and RPC latency measurement"]
async fn measure_mixed_expiry_and_ping_handler_latency() {
    fn summary(mut values: Vec<Duration>) -> String {
        values.sort_unstable();
        let p = |q: usize| values[(q * values.len()).div_ceil(100) - 1].as_nanos();
        format!("p50={} p95={} max={}", p(50), p(95), p(100))
    }
    for population in [4096, 65536] {
        for half_expired in [false, true] {
            for contended in [false, true] {
                let mut rows = Vec::new();
                for i in 0..68 {
                    let row = measure(population, half_expired, contended).await;
                    if i >= 4 {
                        rows.push(row);
                    }
                }
                eprintln!(
                    "kad tracker sample slots={population} mixed={half_expired} overlap={contended} samples=64 sweep_ns=[{}] admission_ns=[{}] ping_pong_ns=[{}]",
                    summary(rows.iter().map(|r| r.sweep).collect()),
                    summary(rows.iter().map(|r| r.admission).collect()),
                    summary(rows.iter().map(|r| r.round_trip).collect()),
                );
            }
        }
    }
}
