use super::*;
use crate::ed2k_transfer::Ed2kDownloadCoordinatorConfig;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

fn client(i: u8) -> ExpectedInboundBuddy {
    expected(Ipv4Addr::new(192, 0, 2, i), i, i + 10)
}

fn connections(runtime: &Ed2kTransferRuntime, max_connections: usize) {
    runtime.apply_download_coordinator_config(Ed2kDownloadCoordinatorConfig {
        max_connections,
        ..Default::default()
    });
}

async fn uplink(runtime: &Ed2kTransferRuntime, kib_per_second: u64) {
    let mut policy = runtime.upload_queue_policy_snapshot().await;
    policy.upload_limit_bytes_per_sec = kib_per_second * 1024;
    runtime.apply_upload_queue_policy(&policy).await;
    assert_eq!(
        runtime
            .upload_queue_policy_snapshot()
            .await
            .upload_limit_bytes_per_sec,
        runtime.served_buddy_admission().upload
    );
}

fn attach(
    registry: &BuddySocketRegistry,
    runtime: &Ed2kTransferRuntime,
    id: ExpectedInboundBuddy,
) -> InboundBuddyAttachment {
    let peer = runtime.track_peer_endpoint(SocketAddr::from((id.ip, 4662)));
    registry
        .attach_expected(&peer, id.user_hash, tokio::time::Instant::now())
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn served_buddy_capacity_reductions_drain_committed_and_pending_slots() {
    let registry = BuddySocketRegistry::new();
    let runtime = transfers();
    connections(&runtime, 40);
    uplink(&runtime, 256).await;
    let status = || registry.serving_status(&runtime, true);
    let reserve = |i| registry.reserve_inbound(client(i), 4662, &runtime);
    let before = status();
    assert_eq!(before.capacity, 4);
    assert_eq!(before.limiting_factor, BuddyServingLimit::Connections);
    assert!(reserve(1).unwrap().commit());
    let mut first = attach(&registry, &runtime, client(1));
    assert!(reserve(2).unwrap().commit());
    let second = attach(&registry, &runtime, client(2));
    let third = reserve(3).unwrap();
    assert!(reserve(4).unwrap().commit());
    assert!(reserve(5).is_none());

    uplink(&runtime, 32).await;
    let reduced = status();
    assert_eq!((reduced.capacity, reduced.available), (1, 0));
    assert_eq!((reduced.active, reduced.pending), (2, 2));
    assert_eq!(
        serde_json::to_value(reduced).unwrap()["limitingFactor"],
        "upload"
    );
    assert!(third.commit(), "the offer already reserved its slot");
    let third = attach(&registry, &runtime, client(3));
    assert!(reserve(5).is_none());
    assert!(registry.relay_to_inbound(client(1).buddy_id, vec![1]));
    assert_eq!(first.next_relay().await, Some(vec![1]));

    tokio::time::advance(Duration::from_secs(120)).await;
    registry.reconcile_served();
    let drained = status();
    assert_eq!(
        (drained.active, drained.pending, drained.expired),
        (3, 0, 1)
    );
    drop((second, third));
    assert!(reserve(5).is_none());
    drop(first);
    assert!(reserve(5).unwrap().commit());
    assert!(reserve(6).is_none());

    uplink(&runtime, 256).await;
    connections(&runtime, 80);
    assert_eq!((status().capacity, status().available), (8, 7));
    assert_eq!(status().limiting_factor, BuddyServingLimit::HardCeiling);
    for i in 6..=8 {
        assert!(reserve(i).unwrap().commit());
    }
    connections(&runtime, 20);
    let constrained = status();
    assert_eq!((constrained.capacity, constrained.pending), (2, 4));
    assert_eq!(constrained.available, 0);
    assert_eq!(constrained.limiting_factor, BuddyServingLimit::Connections);
    assert!(reserve(9).is_none());
    connections(&runtime, 0);
    uplink(&runtime, 0).await;
    assert_eq!((status().capacity, status().available), (4, 0));
    assert_eq!(
        status().limiting_factor,
        BuddyServingLimit::UploadUnspecified
    );
}

#[tokio::test(start_paused = true)]
async fn served_buddy_eligibility_revokes_even_while_capacity_is_draining() {
    let registry = BuddySocketRegistry::new();
    let runtime = transfers();
    let own = registry.register_outbound(Ipv4Addr::new(203, 0, 113, 1), [77; 16]);
    let reachable = Arc::new(AtomicBool::new(true));
    let offer = |i| {
        let reachable = Arc::clone(&reachable);
        registry.reserve_checked(client(i), 4662, &runtime, move || {
            if reachable.load(Ordering::Acquire) {
                BuddyEligibility::Current
            } else {
                BuddyEligibility::Revoked
            }
        })
    };
    assert!(offer(1).unwrap().commit());
    let mut old = attach(&registry, &runtime, client(1));
    let pending = offer(2).unwrap();
    uplink(&runtime, 1).await;
    let draining = registry.serving_status(&runtime, true);
    assert_eq!(
        (draining.capacity, draining.active, draining.pending),
        (0, 1, 1)
    );
    assert!(matches!(offer(3), Err(BuddyRefusal::Capacity)));
    assert!(registry.relay_to_inbound(client(1).buddy_id, vec![7]));
    reachable.store(false, Ordering::Release);
    registry.reconcile_served();
    assert!(!registry.knows_inbound(client(1).buddy_id));
    assert!(!registry.knows_inbound(client(2).buddy_id));
    assert_eq!(old.next_relay().await, None);
    assert!(matches!(offer(1), Err(BuddyRefusal::Ineligible)));
    assert!(registry.is_current_outbound(own));

    uplink(&runtime, 64).await;
    assert_eq!(registry.serving_status(&runtime, false).available, 0);
    reachable.store(true, Ordering::Release);
    assert!(offer(1).unwrap().commit());
    assert!(offer(2).unwrap().commit());
    let mut fresh = attach(&registry, &runtime, client(1));
    drop(old);
    assert!(!pending.commit());
    assert!(registry.knows_inbound(client(2).buddy_id));
    assert!(registry.relay_to_inbound(client(1).buddy_id, vec![8]));
    assert_eq!(fresh.next_relay().await, Some(vec![8]));
    assert!(registry.is_current_outbound(own));
}

#[tokio::test(start_paused = true)]
async fn served_buddy_operator_zero_invalidates_offers_and_idle_streams_across_reenable() {
    let registry = BuddySocketRegistry::new();
    let runtime = transfers();
    connections(&runtime, 80);
    uplink(&runtime, 256).await;
    let own = registry.register_outbound(Ipv4Addr::new(203, 0, 113, 1), [77; 16]);
    let status = || registry.serving_status(&runtime, true);
    let offer = |i| registry.reserve_inbound(client(i), 4662, &runtime);
    assert_eq!(runtime.kad_buddy_max_slots(), 8);
    runtime.apply_kad_buddy_max_slots(2);
    let capped = status();
    assert_eq!((capped.capacity, capped.available), (2, 2));
    assert_eq!(
        serde_json::to_value(capped).unwrap()["limitingFactor"],
        "operator"
    );
    assert!(offer(1).unwrap().commit());
    let mut old = attach(&registry, &runtime, client(1));
    let pending = offer(2).unwrap();
    runtime.apply_kad_buddy_max_slots(1);
    assert!(offer(3).is_none());
    assert_eq!((status().active, status().pending), (1, 1));
    assert!(registry.relay_to_inbound(client(1).buddy_id, vec![1]));
    assert_eq!(old.next_relay().await, Some(vec![1]));

    runtime.apply_kad_buddy_max_slots(0);
    let disabled = status();
    assert_eq!(disabled.limiting_factor, BuddyServingLimit::Disabled);
    assert!(!disabled.eligible);
    assert_eq!((disabled.capacity, disabled.available), (0, 0));
    assert_eq!((disabled.active, disabled.pending), (0, 0));
    assert!(!registry.has_inbound());
    assert!(!registry.knows_inbound(client(2).buddy_id));
    assert_eq!(old.while_current(std::future::ready(())).await, None);
    assert!(registry.is_current_outbound(own));
    assert!(offer(3).is_none());
    registry.clear_inbound();
    runtime.apply_kad_buddy_max_slots(2);
    assert!(offer(1).unwrap().commit());
    assert!(offer(2).unwrap().commit());
    let mut replacement = attach(&registry, &runtime, client(1));
    assert!(!pending.commit());
    drop(old);
    assert!(registry.relay_to_inbound(client(1).buddy_id, vec![2]));
    assert_eq!(replacement.next_relay().await, Some(vec![2]));
    assert_eq!(status().reasks, 2);
    assert_eq!(status().admitted, 3);
    assert!(registry.is_current_outbound(own));
    runtime.apply_kad_buddy_max_slots(u8::MAX);
    assert_eq!(runtime.kad_buddy_max_slots(), 8);
    assert_eq!(status().limiting_factor, BuddyServingLimit::HardCeiling);
}

#[tokio::test(start_paused = true)]
async fn served_buddy_reconnects_cannot_reset_the_aggregate_signalling_budget() {
    let registry = BuddySocketRegistry::new();
    let runtime = transfers();
    uplink(&runtime, 32).await;
    assert_eq!(registry.serving_status(&runtime, true).capacity, 1);
    let id = client(1);
    let connect = || {
        assert!(
            registry
                .reserve_inbound(id, 4662, &runtime)
                .unwrap()
                .commit()
        );
        attach(&registry, &runtime, id)
    };
    for _ in 0..8 {
        let mut stream = connect();
        assert!(registry.relay_to_inbound(id.buddy_id, vec![0; 64 * 1024]));
        assert!(!registry.relay_to_inbound(id.buddy_id, vec![1]));
        assert_eq!(stream.next_relay().await.unwrap().len(), 64 * 1024);
    }
    let mut stream = connect();
    assert!(!registry.relay_to_inbound(id.buddy_id, vec![1]));
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(registry.relay_to_inbound(id.buddy_id, vec![2]));
    assert_eq!(stream.next_relay().await, Some(vec![2]));
}
