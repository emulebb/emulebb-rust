//! Exercise real publish admission. The private index sees only loopback traffic.

use super::*;
use crate::tests::kad_publish_candidates::ranked_publication_fixture;
use tokio::net::UdpSocket;

const TOTAL: usize = 100_000;

pub(super) async fn join_private_index(dht: &DhtNode, peer: &UdpSocket) {
    let SocketAddr::V4(address) = peer.local_addr().unwrap() else {
        unreachable!()
    };
    let respond = answer_bootstrap_and_self_lookup(peer, dht, NodeId::from_bytes([0x56; 16]));
    let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(dht.bootstrap_from_endpoint(address), respond)
    })
    .await
    .unwrap();
    result.unwrap();
    assert!(dht.is_bootstrapped());
}

async fn admit_window(
    runtime: &KadPublishLoopRuntime,
    schedule: &mut kad_publish_schedule::KadPublishSchedule,
    expected_starts: (usize, usize, usize),
) {
    let mut tasks = JoinSet::new();
    let mut active = KadSharedPublishActiveCounts::default();
    let started = Instant::now();
    let count = publish_kad_due_shared_files(runtime, schedule, &mut tasks, &mut active)
        .await
        .unwrap();
    let elapsed = started.elapsed();
    let snapshot = kad_publish_diagnostics::snapshot(&runtime.diagnostics);
    // The private index does not acknowledge any advertisement. End the
    // unresolved lookups here, without simulating a successful delivery.
    tasks.shutdown().await;
    assert_eq!(count, TOTAL);
    let starts = (
        snapshot.source_attempted,
        snapshot.keyword_attempted,
        snapshot.notes_attempted,
    );
    assert!(snapshot.gate_allowed);
    assert_eq!(starts, expected_starts);
    assert_eq!(
        snapshot.inspected_count,
        KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET
    );
    assert_eq!(
        snapshot.source_due_count,
        KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET
    );
    assert_eq!(
        snapshot.source_skipped_by_budget + 1,
        snapshot.source_due_count
    );
    assert!(snapshot.in_flight_count <= snapshot.in_flight_budget);
    eprintln!(
        "100k Kad admission: cursor={} starts={starts:?} elapsed={elapsed:?}",
        schedule.cursor(TOTAL)
    );
}

#[tokio::test]
async fn same_ip_buddy_rotation_at_100k_preserves_other_work_and_pacing() {
    let runtime = publish_loop_fixture("kad-refresh-100k").await;
    let old: SocketAddrV4 = "192.0.2.8:4601".parse().unwrap();
    let mut buddy = OutgoingBuddy {
        client_hash: emulebb_kad_proto::Ed2kHash::from_bytes([0x55; 16]),
        tcp_addr: "192.0.2.8:4662".parse().unwrap(),
        udp_addr: old.into(),
        connect_options: 0,
        acquired_at: OffsetDateTime::now_utc(),
    };
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    schedule.observe_source_route(
        SourcePublishReachability::BuddyRelay {
            buddy_ip: *old.ip(),
            buddy_kad_port: old.port(),
        },
        runtime.ed2k_listener.local_addr().unwrap().port(),
        runtime.dht.bind_addr().unwrap().port(),
    );
    let now = Instant::now();
    let mut entries: Vec<_> = (1..=TOTAL).map(ranked_publication_fixture).collect();
    for file in &mut entries {
        file.display_name = "archive.iso".into();
        schedule.mark_source_published(&file.file_hash, now, Some(old));
        schedule.mark_keyword_published(&file.file_hash, "archive", now);
    }
    // Give one ordinary keyword and note the first place in the scan.
    entries[0].display_name = "uncommon.iso".into();
    entries[0].upload_priority = "release".into();
    entries[0].comment = "test note".into();
    let first = entries[0].file_hash.clone();
    let last = entries[TOTAL - 1].file_hash.clone();
    let pending = schedule.mark_source_published(&last, now, Some(old));
    assert!(!schedule.source_due(&last, now, Some(old)));
    let shared = runtime.transfer_runtime.shared_catalog();
    shared.write().await.replace_with(entries);
    runtime.server_state.write().await.client_id = Some(1);
    runtime.dht.set_running(true);
    let task = runtime.dht.start();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    join_private_index(&runtime.dht, &peer).await;

    let replacement = SocketAddrV4::new(*old.ip(), 4602);
    buddy.udp_addr = replacement.into();
    runtime
        .kad_buddy
        .lock()
        .await
        .set_outgoing_buddy(buddy.clone());
    admit_window(&runtime, &mut schedule, (1, 1, 1)).await;
    assert!(!schedule.owns_source_attempt(&last, pending));
    assert!(!schedule.source_due(&first, Instant::now(), Some(replacement)));
    admit_window(&runtime, &mut schedule, (1, 0, 0)).await;
    assert_eq!(
        schedule.cursor(TOTAL),
        2 * KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET
    );
    let now = Instant::now();
    assert_eq!(
        shared
            .read()
            .await
            .iter()
            .filter(|row| { !schedule.source_due(&row.file_hash, now, Some(replacement)) })
            .count(),
        2
    );

    // Reuse the old endpoint, then prove TCP without changing the LowID.
    buddy.udp_addr = old.into();
    runtime.kad_buddy.lock().await.set_outgoing_buddy(buddy);
    admit_window(&runtime, &mut schedule, (1, 0, 0)).await;
    assert!(!schedule.owns_source_attempt(&last, pending));
    runtime.kad_buddy.lock().await.clear_outgoing_buddy();
    confirm_kad_listener(&mut *runtime.kad_firewall.lock().await);
    admit_window(&runtime, &mut schedule, (1, 0, 0)).await;
    assert_eq!(
        schedule.cursor(TOTAL),
        4 * KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET
    );
    assert_eq!(schedule.source_count_hint(), TOTAL);
    assert!(!schedule.notes_due(&first, Instant::now()));
    assert!(!schedule.keyword_due(&first, "uncommon", Instant::now()));
    runtime.dht.close_transport();
    task.abort();
    let _ = task.await;
}
