//! RUST-PAR-020 U-GAP3 upload anti-abuse cooldown / repeat-offender ban wiring
//! at the queue-state level: a never-requested slot cools its peer and is skipped
//! for promotion until the cooldown expires, repeated offences ban the peer via
//! the shared `BanStore`, the cooldown probe re-promotes a cooled peer when a
//! base slot would otherwise idle, and a failed promote-connect cools the peer.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use crate::ban_store::BanStore;
use crate::ed2k_transfer::{
    Ed2kUploadPeerIdentity, Ed2kUploadQueueConfig, Ed2kUploadSessionHandle,
    Ed2kUploadSessionStatus, upload_queue::Ed2kUploadQueueState,
};

use super::upload_queue_support::upload_peer;

const FILE_HASH: &str = "00112233445566778899aabbccddeeff";
/// Standard (non-broadband) upload budget: below the 4 MiB/s broadband
/// threshold, so the standard cooldown tiers + 8-strike ban apply.
const STANDARD_BUDGET: u64 = 100 * 1024;

/// One base slot, no elastic room, a standard underfilled budget, a 1 s
/// granted-idle timer, and disabled session caps: the minimal fixture that
/// drives the no-request recycle (and hence the cooldown/strike/ban path).
fn cooldown_config() -> Ed2kUploadQueueConfig {
    Ed2kUploadQueueConfig {
        base_slots: 1,
        credit_system_enabled: true,
        elastic_percent: 0,
        upload_limit_bytes_per_sec: STANDARD_BUDGET,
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
    peer: Ed2kUploadPeerIdentity,
    connection_id: u64,
    now: Instant,
) -> (Ed2kUploadSessionHandle, Ed2kUploadSessionStatus) {
    let handle = Ed2kUploadSessionHandle::new(peer, FILE_HASH.to_string(), connection_id);
    let status = state.begin_session(
        handle.key().clone(),
        connection_id,
        now,
        7,     // default file priority score
        1_000, // neutral credit ratio (permille)
        1_000, // all-time upload ratio at/above the low-ratio threshold
        0,     // file size unknown (session caps disabled)
    );
    (handle, status)
}

fn is_waiting(status: Ed2kUploadSessionStatus) -> bool {
    matches!(status, Ed2kUploadSessionStatus::Waiting { .. })
}

/// A no-request recycle cools the recycled peer, so when a slot frees the
/// queue prefers a NON-cooled waiter over the cooled peer -- until the cooldown
/// expires, after which the peer is promotable again.
#[test]
fn no_request_recycle_keeps_a_same_address_sibling_ahead_of_a_younger_waiter() {
    let mut state = Ed2kUploadQueueState::new(cooldown_config());
    let t0 = Instant::now();

    let idle = upload_peer(1, 1, 0x0A00_0001);
    let mut sibling = upload_peer(2, 2, 0x0A00_0002);
    sibling.ip = idle.ip;
    sibling.tcp_port = idle.tcp_port;
    let (a, a_status) = begin(&mut state, idle, 1, t0);
    assert_eq!(a_status, Ed2kUploadSessionStatus::Granted);
    let (b, b_status) = begin(&mut state, sibling, 2, t0);
    assert!(is_waiting(b_status));
    let (c, c_status) = begin(
        &mut state,
        upload_peer(3, 3, 0x0A00_0003),
        3,
        t0 + Duration::from_secs(1),
    );
    assert!(is_waiting(c_status));

    // +3 s: the sustained-underfill no-request recycle demotes A (0 bytes served)
    // and promotes the older sibling ahead of C, who is selectable from another IP.
    let t3 = t0 + Duration::from_secs(3);
    assert!(is_waiting(state.poll_session(&a, t3, false)));
    assert_eq!(
        state.poll_session(&b, t3, false),
        Ed2kUploadSessionStatus::Granted
    );

    assert!(is_waiting(state.poll_session(&c, t3, false)));

    // Free the slot: the non-cooled C is promoted, the cooled A is skipped.
    let t3b = t3 + Duration::from_millis(500);
    state.release_session(&b, t3b);
    assert_eq!(
        state.poll_session(&c, t3b, false),
        Ed2kUploadSessionStatus::Granted
    );
    assert!(is_waiting(state.poll_session(&a, t3b, false)));

    // Past A's 30 s standard cooldown (seeded at +3 s), A is promotable again.
    let t34 = t0 + Duration::from_secs(34);
    state.release_session(&c, t34);
    assert_eq!(
        state.poll_session(&a, t34, false),
        Ed2kUploadSessionStatus::Granted
    );
}

/// Eight no-request recycles of the same peer within the 4 h window ban it by
/// user hash via the shared `BanStore` (standard threshold 8,
/// `kNoRequestRepeatBanThreshold`). Two peers alternate through the single slot
/// (each recycle re-promotes the other via the cooldown probe), so the target
/// peer accrues its eight strikes and is banned.
#[test]
fn no_request_ban_leaves_other_upload_identity_on_same_address_eligible() {
    let mut state = Ed2kUploadQueueState::new(cooldown_config());
    let ban_store = Arc::new(BanStore::new());
    state.set_ban_store(Arc::clone(&ban_store));
    let t0 = Instant::now();

    let hash_a = [0xAAu8; 16];
    let hash_b = [0xBBu8; 16];
    let mut peer_a = upload_peer(1, 1, 0x0A00_0001);
    peer_a.user_hash = Some(hash_a);
    let mut peer_b = upload_peer(2, 2, 0x0A00_0002);
    peer_b.user_hash = Some(hash_b);
    peer_b.ip = peer_a.ip;
    peer_b.tcp_port = peer_a.tcp_port;
    let a_ip = peer_a.ip;

    let (a, a_status) = begin(&mut state, peer_a, 1, t0);
    assert_eq!(a_status, Ed2kUploadSessionStatus::Granted);
    let (b, _) = begin(&mut state, peer_b, 2, t0);

    // Drive 3 s ticks: each poll recycles the active peer and the cooldown probe
    // re-promotes the other. A accrues a strike every other tick.
    let mut banned_at = None;
    for tick in 1..=20u64 {
        let now = t0 + Duration::from_secs(3 * tick);
        let _ = state.poll_session(&a, now, false);
        let _ = state.poll_session(&b, now, false);
        if ban_store.is_hash_banned_at(&hash_a, now) {
            banned_at = Some(now);
            break;
        }
    }

    let banned_at = banned_at.expect("peer A must be banned after eight no-request strikes");
    // The ban is by hash (standard threshold, valid hash present) and also
    // reachable by the `is_banned` OR-of-keys lookup.
    assert!(ban_store.is_hash_banned_at(&hash_a, banned_at));
    let a_ip_v4 = match a_ip {
        std::net::IpAddr::V4(v4) => v4,
        _ => unreachable!("test peers are IPv4"),
    };
    assert!(ban_store.is_banned_at(Some(a_ip_v4), Some(&hash_a), banned_at));
    assert!(!ban_store.is_ip_banned_at(a_ip_v4, banned_at));
    assert!(!ban_store.is_banned_at(Some(a_ip_v4), Some(&hash_b), banned_at));
}

#[test]
fn banned_same_address_waiter_cannot_trigger_repeated_no_request_strikes() {
    let mut state = Ed2kUploadQueueState::new(cooldown_config());
    let bans = Arc::new(BanStore::new());
    state.set_ban_store(Arc::clone(&bans));
    let t0 = Instant::now();
    let (active, status) = begin(&mut state, upload_peer(1, 1, 0x0A00_0001), 1, t0);
    assert_eq!(status, Ed2kUploadSessionStatus::Granted);
    let (waiting, status) = begin(&mut state, upload_peer(1, 2, 0x0A00_0002), 2, t0);
    assert!(is_waiting(status));
    bans.ban_at(None, Some([2; 16]), t0);

    // A reprobe can immediately return the same slot, masking a strike until
    // the active peer reaches the ban threshold. Run well past that point.
    for tick in 1..=20 {
        let now = t0 + Duration::from_secs(3 * tick);
        assert_eq!(
            state.poll_session(&active, now, false),
            Ed2kUploadSessionStatus::Granted
        );
        assert!(!bans.is_hash_banned_at(&[1; 16], now));
        assert!(is_waiting(state.poll_session(&waiting, now, false)));
    }

    bans.unban(None, Some(&[2; 16]));
    let now = t0 + Duration::from_secs(63);
    assert!(is_waiting(state.poll_session(&active, now, false)));
    assert_eq!(
        state.poll_session(&waiting, now, false),
        Ed2kUploadSessionStatus::Granted
    );
}

#[test]
fn banned_same_address_waiter_does_not_cool_a_short_disconnect() {
    let mut state = Ed2kUploadQueueState::new(cooldown_config());
    let bans = Arc::new(BanStore::new());
    state.set_ban_store(Arc::clone(&bans));
    let t0 = Instant::now();
    let peer = upload_peer(1, 1, 0x0A00_0001);
    let (active, status) = begin(&mut state, peer.clone(), 1, t0);
    assert_eq!(status, Ed2kUploadSessionStatus::Granted);
    let (_, status) = begin(&mut state, upload_peer(1, 2, 0x0A00_0002), 2, t0);
    assert!(is_waiting(status));
    bans.ban_at(None, Some([2; 16]), t0);

    state.release_session(&active, t0 + Duration::from_secs(2));
    let (_, status) = begin(&mut state, peer, 3, t0 + Duration::from_secs(3));
    assert_eq!(status, Ed2kUploadSessionStatus::Granted);
}

/// When every eligible waiter is cooled down and a base slot would otherwise
/// idle, the cooldown probe re-promotes the best (lowest-remaining) cooled
/// waiter rather than starving the slot.
#[test]
fn cooldown_probe_repromotes_when_all_cooled_and_slot_idle() {
    let mut state = Ed2kUploadQueueState::new(cooldown_config());
    let t0 = Instant::now();

    let (a, a_status) = begin(&mut state, upload_peer(1, 1, 0x0A00_0001), 1, t0);
    assert_eq!(a_status, Ed2kUploadSessionStatus::Granted);
    let (b, _) = begin(&mut state, upload_peer(2, 2, 0x0A00_0002), 2, t0);

    // +3 s: A recycled + cooled, B promoted.
    let t3 = t0 + Duration::from_secs(3);
    assert!(is_waiting(state.poll_session(&a, t3, false)));
    assert_eq!(
        state.poll_session(&b, t3, false),
        Ed2kUploadSessionStatus::Granted
    );

    // +6 s: B recycled + cooled too. Now both waiters are cooled and the slot is
    // idle -- the probe re-promotes A (the lower-remaining cooldown).
    let t6 = t0 + Duration::from_secs(6);
    assert!(is_waiting(state.poll_session(&b, t6, false)));
    assert_eq!(
        state.poll_session(&a, t6, false),
        Ed2kUploadSessionStatus::Granted
    );
}

/// A failed promote-connect seeds the churn cooldown for that peer, so a
/// subsequent slot request is queued (gated) rather than granted inline even
/// though a slot is free -- and it is promotable again once the cooldown
/// expires. Mirrors the fork's failed-admission / no-socket removal.
#[test]
fn failed_promotion_cools_the_peer_and_gates_inline_grant() {
    let mut state = Ed2kUploadQueueState::new(cooldown_config());
    let t0 = Instant::now();
    let peer = upload_peer(1, 1, 0x0A00_0001);

    state.note_failed_promotion(&peer, t0);

    // A fresh admission for the cooled peer is queued, not granted, even with a
    // free slot (the cooldown gate applies to the inline grant too).
    let (handle, status) = begin(&mut state, peer, 1, t0 + Duration::from_secs(1));
    assert!(
        is_waiting(status),
        "a cooled peer must not be granted inline"
    );

    // A different, non-cooled peer would take the free slot.
    let (other, other_status) = begin(&mut state, upload_peer(2, 2, 0x0A00_0002), 2, t0);
    assert_eq!(other_status, Ed2kUploadSessionStatus::Granted);
    state.release_session(&other, t0 + Duration::from_secs(2));

    // Past the 30 s churn cooldown the original peer is promotable again.
    let t31 = t0 + Duration::from_secs(31);
    assert_eq!(
        state.poll_session(&handle, t31, false),
        Ed2kUploadSessionStatus::Granted
    );
}

#[test]
fn failed_promotion_keeps_a_same_address_sibling_eligible_for_a_free_slot() {
    let mut state = Ed2kUploadQueueState::new(cooldown_config());
    let t0 = Instant::now();
    let mut owner = upload_peer(1, 1, 0x0A00_0001);
    let mut sibling = upload_peer(2, 2, 0x0A00_0002);
    sibling.ip = owner.ip;
    sibling.tcp_port = owner.tcp_port;
    state.note_failed_promotion(&owner, t0);

    // The owner reconnects from a different port while retaining its user hash.
    owner.tcp_port += 1;
    let (owner, status) = begin(&mut state, owner, 1, t0 + Duration::from_secs(1));
    assert!(is_waiting(status));

    let (sibling, status) = begin(&mut state, sibling, 2, t0 + Duration::from_secs(2));
    assert_eq!(status, Ed2kUploadSessionStatus::Granted);
    state.release_session(&sibling, t0 + Duration::from_secs(3));
    assert!(is_waiting(state.poll_session(
        &owner,
        t0 + Duration::from_secs(3),
        false
    )));
    assert_eq!(
        state.poll_session(&owner, t0 + Duration::from_secs(31), false),
        Ed2kUploadSessionStatus::Granted
    );
}

#[test]
fn local_listener_retirement_is_order_independent_and_preserves_slot_fairness() {
    use tokio_util::sync::CancellationToken;
    for active_first in [false, true] {
        let mut state = Ed2kUploadQueueState::new(Ed2kUploadQueueConfig {
            granted_timeout: Duration::from_secs(60),
            ..cooldown_config()
        });
        let owner = CancellationToken::new();
        state.attach_listener(owner.clone());
        let now = Instant::now();
        let end = now + Duration::from_secs(2);
        let active_peer = upload_peer(1, 1, 0x0A00_0001);
        let (active, grant) = begin(&mut state, active_peer.clone(), 1, now);
        assert_eq!(grant, Ed2kUploadSessionStatus::Granted);
        let (waiting, rank) = begin(&mut state, upload_peer(2, 2, 0x0A00_0002), 2, now);
        assert_eq!(rank, Ed2kUploadSessionStatus::Waiting { rank: 1 });
        let id = state
            .snapshot(now)
            .iter()
            .find(|e| e.queue_rank == Some(1))
            .unwrap()
            .id;

        owner.cancel();
        let order = if active_first {
            [&active, &waiting]
        } else {
            [&waiting, &active]
        };
        state.release_session(order[0], end);
        // Exercise a racing promotion failure and a policy edit in the gap.
        state.note_failed_promotion(&active_peer, end);
        state.promote_after_unban(end);
        state.release_session(order[1], end);
        assert!(
            state
                .take_pending_promotions(end, Duration::from_secs(5), || 7)
                .is_empty()
        );
        let retained = state.snapshot(end);
        assert_eq!(retained.len(), 1);
        assert_eq!(retained[0].id, id);
        assert!(!retained[0].connected);
        assert_eq!(retained[0].queue_rank, Some(1));
        assert_eq!(retained[0].wait_time_ms, 2_000);

        state.attach_listener(CancellationToken::new());
        state.promote_after_unban(end);
        let promoted = state.snapshot(end);
        assert_eq!(promoted.len(), 1);
        assert_eq!(promoted[0].id, id);
        assert_eq!(promoted[0].queue_rank, None);
        assert_eq!(promoted[0].wait_time_ms, 2_000);

        // The restored listener already promoted the waiter. Release
        // that active grant and cross the normal slot-opening interval.
        let retry_at = end + Duration::from_secs(1);
        assert!(state.release_client(&id.to_string(), false, retry_at));
        let (_, retry) = begin(&mut state, active_peer, 9, retry_at);
        assert_eq!(
            retry,
            Ed2kUploadSessionStatus::Granted,
            "local loss cannot seed churn"
        );
    }
}

/// RUST-PAR-021 GAP2: an ACTIVE upload slot torn down young (<= 30 s) after
/// serving little (<= 1 MB) while a replacement waiter was denied its turn is the
/// "grabbed a slot then bailed" churn signal, so the peer is put on the churn
/// cooldown; its re-request is then gated even with a free slot (oracle
/// `ShouldCooldownShortFailedUploadSlot`, UploadQueueSeams.h:644-659, applied in
/// RemoveFromUploadQueue).
#[test]
fn short_failed_disconnect_cools_the_peer() {
    let mut state = Ed2kUploadQueueState::new(cooldown_config());
    let t0 = Instant::now();
    let churner = upload_peer(1, 1, 0x0A00_0001);
    let (a, a_status) = begin(&mut state, churner.clone(), 1, t0);
    assert_eq!(a_status, Ed2kUploadSessionStatus::Granted);

    // A distinct-IP waiter is denied its turn by the churn: this is the
    // replacement pressure the short-failed cooldown protects.
    let (w, w_status) = begin(&mut state, upload_peer(2, 2, 0x0A00_0002), 2, t0);
    assert!(is_waiting(w_status));

    // Disconnect at +2 s having served nothing: short-failed -> cool the peer; the
    // denied waiter takes the freed slot.
    state.release_session(&a, t0 + Duration::from_secs(2));
    assert_eq!(
        state.poll_session(&w, t0 + Duration::from_secs(2), false),
        Ed2kUploadSessionStatus::Granted
    );

    // Free the slot again (W is now the sole peer, so its own release is not
    // cooled -- no replacement was denied).
    state.release_session(&w, t0 + Duration::from_secs(3));

    // The churner's re-request finds a free slot but is gated by its
    // short-failed cooldown, proving the cooldown took hold.
    let (a2, a2_status) = begin(&mut state, churner, 11, t0 + Duration::from_secs(3));
    assert!(is_waiting(a2_status), "short-failed peer must be cooled");

    // Past the 30 s churn cooldown (seeded at +2 s) the peer is promotable again.
    assert_eq!(
        state.poll_session(&a2, t0 + Duration::from_secs(33), false),
        Ed2kUploadSessionStatus::Granted
    );
}

#[test]
fn local_retirement_promotes_the_waiter_without_cooling_the_peer() {
    let mut state = Ed2kUploadQueueState::new(cooldown_config());
    let t0 = Instant::now();
    let peer = upload_peer(1, 1, 0x0A00_0001);
    let (active, status) = begin(&mut state, peer.clone(), 1, t0);
    assert_eq!(status, Ed2kUploadSessionStatus::Granted);
    let (waiter, status) = begin(&mut state, upload_peer(2, 2, 0x0A00_0002), 2, t0);
    assert!(is_waiting(status));

    let end = t0 + Duration::from_secs(2);
    state.retire_local_session(&active, end);
    assert_eq!(
        state.poll_session(&waiter, end, false),
        Ed2kUploadSessionStatus::Granted
    );
    state.release_session(&waiter, end);
    let (new_session, status) = begin(&mut state, peer, 11, end);
    assert_eq!(status, Ed2kUploadSessionStatus::Granted);
    // Late cleanup of the old socket cannot evict a new owner.
    state.retire_local_session(&active, end);
    assert_eq!(
        state.poll_session(&new_session, end, false),
        Ed2kUploadSessionStatus::Granted
    );
}

/// A productive session (> 1 MB served) ending young is NOT churn: no cooldown,
/// so the same peer is immediately re-grantable.
#[test]
fn productive_disconnect_does_not_cool_the_peer() {
    let mut state = Ed2kUploadQueueState::new(cooldown_config());
    let t0 = Instant::now();
    let peer = upload_peer(1, 1, 0x0A00_0001);
    let (a, a_status) = begin(&mut state, peer.clone(), 1, t0);
    assert_eq!(a_status, Ed2kUploadSessionStatus::Granted);

    // 2 MB served (> the 1 MB short-failed ceiling) before a young disconnect.
    state.note_uploaded_bytes(&a, 2 * 1024 * 1024, t0 + Duration::from_secs(1));
    state.release_session(&a, t0 + Duration::from_secs(2));

    let (_a2, a2_status) = begin(&mut state, peer, 11, t0 + Duration::from_secs(3));
    assert_eq!(
        a2_status,
        Ed2kUploadSessionStatus::Granted,
        "a productive disconnect must not cool the peer"
    );
}

/// A long-lived session (aged past 30 s) ending is NOT churn even with little
/// served: no cooldown.
#[test]
fn long_low_served_disconnect_does_not_cool_the_peer() {
    let mut state = Ed2kUploadQueueState::new(cooldown_config());
    let t0 = Instant::now();
    let peer = upload_peer(1, 1, 0x0A00_0001);
    let (a, a_status) = begin(&mut state, peer.clone(), 1, t0);
    assert_eq!(a_status, Ed2kUploadSessionStatus::Granted);

    // Disconnect only after 31 s (> the 30 s short-failed age).
    state.release_session(&a, t0 + Duration::from_secs(31));
    let (_a2, a2_status) = begin(&mut state, peer, 11, t0 + Duration::from_secs(32));
    assert_eq!(
        a2_status,
        Ed2kUploadSessionStatus::Granted,
        "a long-lived disconnect must not cool the peer"
    );
}

/// RUST-PAR-021 GAP3: when every waiter is cooled with a hard (non-probeable)
/// cooldown and none is admissible, an idle no-request slot is RETAINED with no
/// strike, matching the oracle's HasNoRequestUploadReplacementPressure retain
/// (UploadQueue.cpp:1570-1584) -- rust must not strike (and escalate toward a
/// ban) a slot it has no candidate to replace.
#[test]
fn idle_no_request_slot_is_retained_when_all_waiters_are_hard_cooled() {
    let mut state = Ed2kUploadQueueState::new(cooldown_config());
    let t0 = Instant::now();

    let (a, a_status) = begin(&mut state, upload_peer(1, 1, 0x0A00_0001), 1, t0);
    assert_eq!(a_status, Ed2kUploadSessionStatus::Granted);

    // The only waiter carries a churn cooldown: a hard, non-probeable gate, so it
    // is neither an admissible nor a probeable replacement.
    let peer_b = upload_peer(2, 2, 0x0A00_0002);
    state.note_failed_promotion(&peer_b, t0);
    let (_b, b_status) = begin(&mut state, peer_b, 2, t0);
    assert!(is_waiting(b_status));

    // +3 s: past the grant-idle timer and the 2 s underfill window, A has served
    // nothing -- but the sole waiter cannot replace it, so A is retained, NOT
    // recycled/struck.
    assert_eq!(
        state.poll_session(&a, t0 + Duration::from_secs(3), false),
        Ed2kUploadSessionStatus::Granted,
        "an unreplaceable idle no-request slot must be retained, not struck"
    );
}

/// RUST-PAR-021 GAP4: a cooled WAITING peer that sends a valid queued block
/// request clears its retry/slow cooldown once per window (oracle AddReqBlock ->
/// ClearUploadRetryCooldown), so it becomes promotable again -- proving genuine
/// renewed demand escapes the retry cooldown.
#[test]
fn queued_block_request_clears_a_waiting_peers_cooldown() {
    let mut state = Ed2kUploadQueueState::new(cooldown_config());
    let t0 = Instant::now();

    let (a, a_status) = begin(&mut state, upload_peer(1, 1, 0x0A00_0001), 1, t0);
    assert_eq!(a_status, Ed2kUploadSessionStatus::Granted);

    // A waiter carrying a churn (retry) cooldown.
    let peer_b = upload_peer(2, 2, 0x0A00_0002);
    state.note_failed_promotion(&peer_b, t0);
    let (b, b_status) = begin(&mut state, peer_b.clone(), 2, t0);
    assert!(is_waiting(b_status));

    // Free the slot: B stays queued because its churn cooldown gates promotion.
    state.release_session(&a, t0 + Duration::from_secs(1));
    assert!(is_waiting(state.poll_session(
        &b,
        t0 + Duration::from_secs(1),
        false
    )));

    // B sends a valid queued block request: its cooldown clears and it promotes.
    let cleared = state.note_queued_block_request(&peer_b, t0 + Duration::from_secs(2));
    assert!(
        cleared,
        "a valid queued block request must clear the cooldown"
    );
    assert_eq!(
        state.poll_session(&b, t0 + Duration::from_secs(2), false),
        Ed2kUploadSessionStatus::Granted
    );
}

/// Direct unit coverage of the `UploadCooldownTracker` policy (tiers, strike
/// thresholds, rolling window, probe eligibility), confirmed against
/// `UploadQueueSeams.h`.
mod tracker {
    use std::{
        net::{IpAddr, Ipv4Addr},
        time::{Duration, Instant},
    };

    use crate::ed2k_transfer::upload_cooldown::{UploadCooldownPeer, UploadCooldownTracker};

    const STANDARD_BUDGET: u64 = 100 * 1024;
    const BROADBAND_BUDGET: u64 = 8 * 1024 * 1024;
    const STRIKE_WINDOW: Duration = Duration::from_secs(4 * 60 * 60);

    fn peer(octet: u8, user_hash: Option<[u8; 16]>) -> UploadCooldownPeer {
        UploadCooldownPeer::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet)), 4662, user_hash)
    }

    #[test]
    fn no_request_recycle_seeds_cooldown_and_gates_selection() {
        let mut tracker = UploadCooldownTracker::new();
        let t0 = Instant::now();
        let peer = peer(1, Some([1; 16]));
        let outcome = tracker.register_no_request_recycle(peer, false, STANDARD_BUDGET, t0, false);
        assert_eq!(outcome.strikes, 1);
        assert_eq!(outcome.ban_user_hash, None);
        // Strike 1 standard cooldown = base 30s.
        assert!(tracker.is_cooled(peer, false, t0 + Duration::from_secs(29)));
        assert!(!tracker.is_cooled(peer, false, t0 + Duration::from_secs(31)));
        // A friend is never suppressed.
        assert!(!tracker.is_cooled(peer, true, t0 + Duration::from_secs(1)));
    }

    #[test]
    fn standard_hash_offender_is_banned_at_eight_strikes() {
        let mut tracker = UploadCooldownTracker::new();
        let t0 = Instant::now();
        let peer = peer(2, Some([7; 16]));
        for strike in 1..8u32 {
            let outcome =
                tracker.register_no_request_recycle(peer, false, STANDARD_BUDGET, t0, false);
            assert_eq!(outcome.strikes, strike);
            assert_eq!(outcome.ban_user_hash, None, "strike {strike} must not ban");
        }
        let outcome = tracker.register_no_request_recycle(peer, false, STANDARD_BUDGET, t0, false);
        assert_eq!(outcome.strikes, 8);
        assert_eq!(outcome.ban_user_hash, Some([7; 16]));
    }

    #[test]
    fn broadband_hash_offender_is_banned_at_sixteen_strikes() {
        let mut tracker = UploadCooldownTracker::new();
        let t0 = Instant::now();
        let peer = peer(3, Some([9; 16]));
        for strike in 1..16u32 {
            let outcome =
                tracker.register_no_request_recycle(peer, false, BROADBAND_BUDGET, t0, false);
            assert_eq!(outcome.ban_user_hash, None, "strike {strike} must not ban");
        }
        let outcome = tracker.register_no_request_recycle(peer, false, BROADBAND_BUDGET, t0, false);
        assert_eq!(outcome.strikes, 16);
        assert_eq!(outcome.ban_user_hash, Some([9; 16]));
    }

    #[test]
    fn distinct_peers_at_one_address_do_not_share_no_request_strikes() {
        let mut tracker = UploadCooldownTracker::new();
        let t0 = Instant::now();
        let peers = [1, 2, 3].map(|marker| peer(4, Some([marker; 16])));
        for round in 1..=2 {
            let now = t0 + Duration::from_secs(60 * u64::from(round));
            for peer in peers {
                let outcome =
                    tracker.register_no_request_recycle(peer, false, STANDARD_BUDGET, now, false);
                assert_eq!(outcome.strikes, round);
                assert_eq!(outcome.ban_user_hash, None);
            }
        }
    }

    #[test]
    fn placeholder_peer_recycles_back_off_only_its_endpoint() {
        let mut tracker = UploadCooldownTracker::new();
        let t0 = Instant::now();
        let address = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));
        let mut placeholder = [0; 16];
        placeholder[5] = 0x0e;
        placeholder[14] = 0x6f;
        let owner = UploadCooldownPeer::new(address, 4662, Some(placeholder));
        let sibling = UploadCooldownPeer::new(address, 4663, None);
        tracker.register_no_request_recycle(owner, false, STANDARD_BUDGET, t0, false);
        assert!(!tracker.is_cooled(sibling, false, t0));
        let owner_without_placeholder = UploadCooldownPeer::new(address, 4662, None);
        assert!(tracker.is_cooled(owner_without_placeholder, false, t0));
        for strike in 2..=8 {
            let outcome = tracker.register_no_request_recycle(
                owner_without_placeholder,
                false,
                STANDARD_BUDGET,
                t0,
                false,
            );
            assert_eq!(outcome.strikes, strike);
            assert_eq!(outcome.ban_user_hash, None);
        }
        let sibling_outcome =
            tracker.register_no_request_recycle(sibling, false, STANDARD_BUDGET, t0, false);
        assert_eq!(sibling_outcome.strikes, 1);
        assert_eq!(
            tracker.cooldown_remaining(owner, t0),
            Some(Duration::from_secs(180))
        );
        assert_eq!(
            tracker.cooldown_remaining(sibling, t0),
            Some(Duration::from_secs(30))
        );
    }

    #[test]
    fn strikes_reset_after_the_four_hour_window() {
        let mut tracker = UploadCooldownTracker::new();
        let t0 = Instant::now();
        let peer = peer(6, Some([4; 16]));
        let first = tracker.register_no_request_recycle(peer, false, STANDARD_BUDGET, t0, false);
        assert_eq!(first.strikes, 1);
        // Past the 4h window the counter resets to a fresh strike 1.
        let later = t0 + STRIKE_WINDOW + Duration::from_secs(1);
        let reset = tracker.register_no_request_recycle(peer, false, STANDARD_BUDGET, later, false);
        assert_eq!(reset.strikes, 1);
    }

    #[test]
    fn productive_recycle_is_not_penalized() {
        let mut tracker = UploadCooldownTracker::new();
        let t0 = Instant::now();
        let peer = peer(7, Some([5; 16]));
        let outcome = tracker.register_no_request_recycle(peer, false, STANDARD_BUDGET, t0, true);
        assert_eq!(outcome.strikes, 0);
        assert_eq!(outcome.ban_user_hash, None);
        // Productive standard cap is 10s, shorter than the base 30s.
        assert!(tracker.is_cooled(peer, false, t0 + Duration::from_secs(9)));
        assert!(!tracker.is_cooled(peer, false, t0 + Duration::from_secs(11)));
    }

    #[test]
    fn churn_cooldown_gates_but_is_not_probeable() {
        let mut tracker = UploadCooldownTracker::new();
        let t0 = Instant::now();
        let peer = peer(8, None);
        tracker.set_churn_cooldown(peer, false, STANDARD_BUDGET, t0);
        assert!(tracker.is_cooled(peer, false, t0 + Duration::from_secs(29)));
        // A pure churn/retry cooldown is a hard gate: never probeable.
        assert!(!tracker.can_probe(peer, t0 + Duration::from_secs(1), true));
    }

    #[test]
    fn no_request_cooldown_is_probeable_only_under_open_base_slot_underfill() {
        let mut tracker = UploadCooldownTracker::new();
        let t0 = Instant::now();
        let peer = peer(9, Some([6; 16]));
        tracker.register_no_request_recycle(peer, false, STANDARD_BUDGET, t0, false);
        let probe_at = t0 + Duration::from_secs(1);
        assert!(!tracker.can_probe(peer, probe_at, false));
        assert!(tracker.can_probe(peer, probe_at, true));
        // Once the cooldown expires there is nothing to probe.
        assert!(!tracker.can_probe(peer, t0 + Duration::from_secs(31), true));
    }

    #[test]
    fn repeat_cooldown_backoff_doubles_and_caps() {
        let tracker = UploadCooldownTracker::new();
        // Standard: 30, 60, 120, capped at 180.
        assert_eq!(tracker.repeat_cooldown_secs(1, STANDARD_BUDGET), 30);
        assert_eq!(tracker.repeat_cooldown_secs(2, STANDARD_BUDGET), 60);
        assert_eq!(tracker.repeat_cooldown_secs(3, STANDARD_BUDGET), 120);
        assert_eq!(tracker.repeat_cooldown_secs(4, STANDARD_BUDGET), 180);
        assert_eq!(tracker.repeat_cooldown_secs(9, STANDARD_BUDGET), 180);
        // Broadband caps at 45.
        assert_eq!(tracker.repeat_cooldown_secs(1, BROADBAND_BUDGET), 30);
        assert_eq!(tracker.repeat_cooldown_secs(2, BROADBAND_BUDGET), 45);
        assert_eq!(tracker.repeat_cooldown_secs(5, BROADBAND_BUDGET), 45);
    }

    /// GAP4: a retry/churn cooldown is always clearable once per window by a
    /// queued block request (oracle ClearUploadRetryCooldown retry path,
    /// UploadQueue.cpp:1401-1415).
    #[test]
    fn queued_request_clears_a_retry_cooldown_once() {
        let mut tracker = UploadCooldownTracker::new();
        let t0 = Instant::now();
        let peer = peer(11, None);
        tracker.set_churn_cooldown(peer, false, STANDARD_BUDGET, t0);
        assert!(tracker.is_cooled(peer, false, t0 + Duration::from_secs(1)));
        assert!(tracker.clear_retry_cooldown_on_queued_request(
            peer,
            false,
            t0 + Duration::from_secs(1)
        ));
        assert!(!tracker.is_cooled(peer, false, t0 + Duration::from_secs(1)));
    }

    /// GAP4: an active UNPRODUCTIVE no-request cooldown blocks the clear while no
    /// base slot is open (ShouldBlockQueuedRequestRetryClearForActiveNoRequest),
    /// and the once-per-window clear is consumed so a later attempt is rejected
    /// even once a slot opens (ShouldAllowNoRequestCooldownClear).
    #[test]
    fn queued_request_blocked_by_unproductive_no_request_cooldown_and_consumes_the_window() {
        let mut tracker = UploadCooldownTracker::new();
        let t0 = Instant::now();
        let peer = peer(12, Some([1; 16]));
        tracker.register_no_request_recycle(peer, false, STANDARD_BUDGET, t0, false);
        // No open base slot: the unproductive no-request cooldown blocks the clear.
        assert!(!tracker.clear_retry_cooldown_on_queued_request(
            peer,
            false,
            t0 + Duration::from_secs(1)
        ));
        assert!(tracker.is_cooled(peer, false, t0 + Duration::from_secs(1)));
        // The window is consumed: even with an open slot now, the clear is refused.
        assert!(!tracker.clear_retry_cooldown_on_queued_request(
            peer,
            true,
            t0 + Duration::from_secs(2)
        ));
        assert!(tracker.is_cooled(peer, false, t0 + Duration::from_secs(2)));
    }

    /// GAP4: an active no-request cooldown clears when a base slot is open under
    /// underfill, or when the recycle was productive
    /// (ShouldClearActiveNoRequestCooldownOnQueuedRequest).
    #[test]
    fn queued_request_clears_no_request_cooldown_when_open_slot_or_productive() {
        let t0 = Instant::now();

        let mut open_slot = UploadCooldownTracker::new();
        let peer = peer(13, Some([2; 16]));
        open_slot.register_no_request_recycle(peer, false, STANDARD_BUDGET, t0, false);
        assert!(open_slot.clear_retry_cooldown_on_queued_request(
            peer,
            true,
            t0 + Duration::from_secs(1)
        ));
        assert!(!open_slot.is_cooled(peer, false, t0 + Duration::from_secs(1)));

        let mut productive = UploadCooldownTracker::new();
        let peer = self::peer(14, Some([3; 16]));
        productive.register_no_request_recycle(peer, false, STANDARD_BUDGET, t0, true);
        // Productive clears even with no open base slot.
        assert!(productive.clear_retry_cooldown_on_queued_request(
            peer,
            false,
            t0 + Duration::from_secs(1)
        ));
        assert!(!productive.is_cooled(peer, false, t0 + Duration::from_secs(1)));
    }
}
