//! Slow/idle upload-slot recycle window (RUST-PAR-020 U-GAP2): the fork tracks
//! two sustained-underfill windows. Spare bandwidth alone starts the 2 s
//! window that gates slow/idle active-slot RECYCLING
//! (`HasSustainedBroadbandUnderfill`, UploadQueue.cpp:1047-1050, via
//! `ShouldTrackSlowUploadSlots`, :1114) and a 10 s window that gates elastic slot
//! OPENING (`HasSustainedElasticBroadbandUnderfill`, UploadQueue.cpp:1052-1055,
//! via `AcceptNewClient`). The recycle window must be 2 s while elastic opening
//! requires full base occupancy throughout the config-driven 10 s window.

use std::time::{Duration, Instant};

use crate::ed2k_transfer::{
    Ed2kUploadQueueConfig, Ed2kUploadSessionHandle, Ed2kUploadSessionStatus,
    upload_queue::Ed2kUploadQueueState,
};

use super::upload_queue_support::upload_peer;

const FILE_HASH: &str = "00112233445566778899aabbccddeeff";

/// One base slot with elastic room, an underfilled 100 KB/s budget, and a 10 s
/// elastic-open window. `granted_timeout` is 1 s so the idle-recycle test can
/// isolate the 2 s underfill window from the grant-idle timer.
fn recycle_window_config() -> Ed2kUploadQueueConfig {
    Ed2kUploadQueueConfig {
        base_slots: 1,
        credit_system_enabled: true,
        elastic_percent: 100,
        upload_limit_bytes_per_sec: 100 * 1024,
        elastic_underfill_bytes_per_sec: 50 * 1024,
        elastic_underfill: Duration::from_secs(10),
        waiting_capacity: 8,
        soft_queue_size: 10_000,
        waiting_timeout: Duration::from_secs(100_000),
        granted_timeout: Duration::from_secs(1),
        upload_timeout: Duration::from_secs(100_000),
        session_transfer_percent: 0,
        session_time_limit: Duration::ZERO,
    }
}

fn begin(
    state: &mut Ed2kUploadQueueState,
    octet: u8,
    now: Instant,
) -> (Ed2kUploadSessionHandle, Ed2kUploadSessionStatus) {
    let connection_id = u64::from(octet);
    let peer = upload_peer(octet, octet, 0x0A00_0000 + u32::from(octet));
    let handle = Ed2kUploadSessionHandle::new(peer, FILE_HASH.to_string(), connection_id);
    let status = state.begin_session(
        handle.key().clone(),
        connection_id,
        now,
        7,     // default file priority score
        1_000, // neutral credit ratio (permille)
        1_000, // all-time upload ratio at/above the low-ratio threshold
        0,     // file size (unknown; session caps disabled in this fixture)
    );
    (handle, status)
}

/// A slow/idle active slot is recycled once the underfill has been sustained for
/// 2 s -- NOT the 10 s elastic-open window.
#[test]
fn idle_active_slot_recycles_after_two_seconds_underfill() {
    let mut state = Ed2kUploadQueueState::new(recycle_window_config());
    let t0 = Instant::now();
    let (active, active_status) = begin(&mut state, 1, t0);
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    let (waiter, waiter_status) = begin(&mut state, 2, t0);
    assert!(matches!(
        waiter_status,
        Ed2kUploadSessionStatus::Waiting { .. }
    ));

    // +1.5 s: the grant-idle timer (1 s) has elapsed, but the 2 s sustained-
    // underfill window has NOT, so the idle slot is retained.
    assert_eq!(
        state.poll_session(&active, t0 + Duration::from_millis(1_500), false),
        Ed2kUploadSessionStatus::Granted
    );

    // +3 s: the 2 s underfill window is sustained, so the idle slot is recycled
    // (demoted to the waiting queue) and the waiter takes the freed slot -- well
    // before the 10 s elastic-open window.
    assert!(matches!(
        state.poll_session(&active, t0 + Duration::from_secs(3), false),
        Ed2kUploadSessionStatus::Waiting { .. }
    ));
    assert_eq!(
        state.poll_session(&waiter, t0 + Duration::from_secs(3), false),
        Ed2kUploadSessionStatus::Granted
    );
}

/// Elastic slot OPENING still waits the full 10 s window: a productive base slot
/// that holds its slot does not let a waiter in via an elastic slot at 2 s.
#[test]
fn elastic_slot_opening_still_waits_ten_seconds() {
    let mut state = Ed2kUploadQueueState::new(recycle_window_config());
    let t0 = Instant::now();
    let (active, active_status) = begin(&mut state, 1, t0);
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    // Mark the base slot productive so it is never eligible for the slow/idle
    // recycle (uploaded_bytes > 0, and upload_timeout is far out): the only way
    // the waiter can activate is a NEWLY OPENED elastic slot.
    // One full eMule block clears the productive-burst floor, so the drained
    // no-request path defers this peer through the 30 s warm-up.
    state.note_uploaded_bytes(&active, crate::ed2k_transfer::ED2K_EMBLOCK_SIZE, t0);
    let (waiter, waiter_status) = begin(&mut state, 2, t0);
    assert!(matches!(
        waiter_status,
        Ed2kUploadSessionStatus::Waiting { .. }
    ));

    // +4 s: past the 2 s recycle window but well short of the 10 s elastic-open
    // window -> no elastic slot opens, the waiter stays queued.
    assert!(matches!(
        state.poll_session(&waiter, t0 + Duration::from_secs(4), false),
        Ed2kUploadSessionStatus::Waiting { .. }
    ));

    // +11 s: the 10 s elastic-open window is sustained -> the elastic slot opens
    // and the waiter is granted while the base slot keeps uploading.
    assert_eq!(
        state.poll_session(&waiter, t0 + Duration::from_secs(11), false),
        Ed2kUploadSessionStatus::Granted
    );
    assert_eq!(
        state.poll_session(&active, t0 + Duration::from_secs(11), false),
        Ed2kUploadSessionStatus::Granted
    );
}

fn elastic_queue() -> Ed2kUploadQueueState {
    Ed2kUploadQueueState::new(Ed2kUploadQueueConfig {
        granted_timeout: Duration::from_secs(60),
        ..recycle_window_config()
    })
}

#[test]
fn elastic_opening_ignores_twenty_idle_seconds_and_capacity_polling() {
    use Ed2kUploadSessionStatus::{Granted, Waiting};
    for poll_status in [false, true] {
        let mut queue = elastic_queue();
        let idle = Instant::now();
        if poll_status {
            for second in 0..20 {
                let status = queue.capacity_snapshot(idle + Duration::from_secs(second));
                assert_eq!(status.underfill_since_ms, None);
                assert!(!status.elastic_underfill);
            }
        }
        let full = idle + Duration::from_secs(20);
        let (a, status) = begin(&mut queue, 1, full);
        assert_eq!(status, Granted);
        let (b, status) = begin(&mut queue, 2, full + Duration::from_secs(2));
        assert_eq!(status, Waiting { rank: 1 });
        for second in 3..10 {
            let now = full + Duration::from_secs(second);
            assert_eq!(queue.note_uploaded_bytes(&a, 1024, now), Granted);
            if poll_status {
                let snapshot = queue.capacity_snapshot(now);
                assert_eq!(snapshot.underfill_since_ms, Some(second * 1000));
                assert!(!snapshot.elastic_underfill);
            }
        }
        let boundary = full + Duration::from_secs(10);
        assert_eq!(
            queue.poll_session(&b, boundary - Duration::from_millis(1), false),
            Waiting { rank: 1 }
        );
        if poll_status {
            // Reading the newly available slot must not itself promote B.
            let status = queue.capacity_snapshot(boundary);
            assert!(status.elastic_underfill);
            assert_eq!(status.active_slots, 2);
            assert_eq!((status.active_sessions, status.waiting_sessions), (1, 1));
        }
        assert_eq!(queue.poll_session(&b, boundary, false), Granted);
        assert_eq!(queue.poll_session(&a, boundary, false), Granted);
    }
}

#[test]
fn elastic_clock_restarts_when_a_waiter_refills_a_vacant_base_slot() {
    use Ed2kUploadSessionStatus::{Granted, Waiting};
    let mut queue = elastic_queue();
    let start = Instant::now();
    let (a, _) = begin(&mut queue, 1, start);
    let (b, status) = begin(&mut queue, 2, start + Duration::from_secs(1));
    assert_eq!(status, Waiting { rank: 1 });
    let refill = start + Duration::from_secs(9);
    queue.release_session(&a, refill);
    assert_eq!(queue.poll_session(&b, refill, false), Granted);
    let (c, status) = begin(&mut queue, 3, refill + Duration::from_secs(2));
    assert_eq!(status, Waiting { rank: 1 });
    assert_eq!(
        queue.poll_session(&c, refill + Duration::from_millis(9999), false),
        Waiting { rank: 1 }
    );
    assert_eq!(
        queue.poll_session(&c, refill + Duration::from_secs(10), false),
        Granted
    );
}

#[test]
fn elastic_clock_resets_on_budget_pressure_without_status_driving_rate_samples() {
    use Ed2kUploadSessionStatus::{Granted, Waiting};
    for poll_status in [false, true] {
        let mut queue = elastic_queue();
        let start = Instant::now();
        let (a, _) = begin(&mut queue, 1, start);
        queue.note_uploaded_bytes(&a, 256 * 1024, start + Duration::from_secs(8));
        let (b, status) = begin(&mut queue, 2, start + Duration::from_secs(9));
        assert_eq!(status, Waiting { rank: 1 });
        if poll_status {
            for second in 10..20 {
                queue.capacity_snapshot(start + Duration::from_secs(second));
            }
        }
        // The first scheduler observation with spare budget starts the new window.
        let recovered = start + Duration::from_secs(20);
        assert_eq!(
            queue.poll_session(&b, recovered, false),
            Waiting { rank: 1 }
        );
        assert_eq!(
            queue.poll_session(&b, recovered + Duration::from_secs(9), false),
            Waiting { rank: 1 }
        );
        assert_eq!(
            queue.poll_session(&b, recovered + Duration::from_secs(10), false),
            Granted
        );
    }
}

#[test]
fn elastic_clock_requires_all_base_slots_and_unlimited_rate_never_opens_extras() {
    use Ed2kUploadSessionStatus::{Granted, Waiting};
    for limit in [0, 100 * 1024] {
        let mut queue = Ed2kUploadQueueState::new(Ed2kUploadQueueConfig {
            base_slots: 2,
            upload_limit_bytes_per_sec: limit,
            granted_timeout: Duration::from_secs(60),
            ..recycle_window_config()
        });
        let start = Instant::now();
        assert_eq!(begin(&mut queue, 1, start).1, Granted);
        let full = start + Duration::from_secs(20);
        assert_eq!(begin(&mut queue, 2, full).1, Granted);
        let (c, status) = begin(&mut queue, 3, full + Duration::from_secs(2));
        assert_eq!(status, Waiting { rank: 1 });
        assert_eq!(
            queue.poll_session(&c, full + Duration::from_secs(10), false),
            if limit == 0 {
                Waiting { rank: 1 }
            } else {
                Granted
            }
        );
    }
}

/// RUST-PAR-024 GAP-1: a slot that uploaded a fast BURST and then stalls is
/// slow-recycled after the 30 s stabilization warm-up plus its configured
/// accumulated slow grace. The 10 s datarate window still supplies the signal;
/// the warm-up and accumulator prevent a single noisy sample from churning a
/// useful slot.
#[test]
fn burst_then_stall_slot_is_slow_recycled_within_the_ten_second_window() {
    // Unlimited upload so the recycle signal is pure slot scarcity (no aggregate-
    // budget underfill gate), a short 5 s upload timeout so the slow branch is
    // reachable quickly, and a far-out granted-idle timer so ONLY the slow-rate
    // path (not the 0-byte no-request path) can recycle this productive slot.
    let config = Ed2kUploadQueueConfig {
        base_slots: 1,
        credit_system_enabled: true,
        elastic_percent: 0,
        upload_limit_bytes_per_sec: 0,
        elastic_underfill_bytes_per_sec: 0,
        elastic_underfill: Duration::from_secs(10),
        waiting_capacity: 8,
        soft_queue_size: 10_000,
        waiting_timeout: Duration::from_secs(100_000),
        granted_timeout: Duration::from_secs(100_000),
        upload_timeout: Duration::from_secs(5),
        session_transfer_percent: 0,
        session_time_limit: Duration::ZERO,
    };
    let mut state = Ed2kUploadQueueState::new(config);
    let t0 = Instant::now();
    let (active, active_status) = begin(&mut state, 1, t0);
    assert_eq!(active_status, Ed2kUploadSessionStatus::Granted);
    let (waiter, waiter_status) = begin(&mut state, 2, t0);
    assert!(matches!(
        waiter_status,
        Ed2kUploadSessionStatus::Waiting { .. }
    ));

    // A 10 MB burst at t0, then silence.
    state.note_uploaded_bytes(&active, 10 * 1024 * 1024, t0);

    // +6 s: past the 5 s upload timeout, but the burst is still inside the 10 s
    // per-slot window, so the datarate reads ~1.7 MB/s -- far above the 1 KiB/s
    // slow bar -> the productive slot is RETAINED.
    assert_eq!(
        state.poll_session(&active, t0 + Duration::from_secs(6), false),
        Ed2kUploadSessionStatus::Granted
    );

    // +31 s: the datarate has decayed to zero, but only one second of post-warmup
    // zero-rate time has accumulated, so the slot remains.
    assert_eq!(
        state.poll_session(&active, t0 + Duration::from_secs(31), false),
        Ed2kUploadSessionStatus::Granted
    );

    // +36 s: the 5 s configured zero/slow grace has accumulated after warm-up;
    // recycle the stalled slot and let the waiter take it.
    assert!(matches!(
        state.poll_session(&active, t0 + Duration::from_secs(36), false),
        Ed2kUploadSessionStatus::Waiting { .. }
    ));
    assert_eq!(
        state.poll_session(&waiter, t0 + Duration::from_secs(36), false),
        Ed2kUploadSessionStatus::Granted
    );
}
