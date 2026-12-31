use super::*;

fn fixture(waiters: u16, now: Instant) -> Ed2kUploadQueueState {
    let mut queue = Ed2kUploadQueueState::new(Ed2kUploadQueueConfig {
        base_slots: 1,
        elastic_percent: 0,
        ..Default::default()
    });
    for id in 0..=waiters {
        let mut peer = test_support_peer();
        let [hi, lo] = id.to_be_bytes();
        peer.ip = IpAddr::V4(std::net::Ipv4Addr::new(198, 18, hi, lo));
        peer.tcp_port += id;
        peer.user_hash = Some((u128::from(id) + 1).to_le_bytes());
        if id == 1 {
            peer.client_id = Some(42);
        }
        queue.begin_session(
            Ed2kUploadSessionKey {
                peer,
                file_hash: "45".repeat(16),
            },
            u64::from(id) + 1,
            now,
            i128::from(2 + id % 7),
            i128::from(1000 + id % 13 * 25),
            1000,
            1000,
        );
    }
    assert_eq!(queue.waiting_order.len(), usize::from(waiters));
    queue
}

// Reference selection by stable queue rank, then a second pass for probes.
fn ranked_grant(
    queue: &Ed2kUploadQueueState,
    now: Instant,
    allow_detached_low_id: bool,
) -> Option<Ed2kUploadSessionKey> {
    let ranked = queue.ranked_waiting_keys(now);
    let selectable = |key: &Ed2kUploadSessionKey| {
        queue.waiter_is_selectable(key, &queue.sessions[key], allow_detached_low_id, now)
    };
    let ordinary = ranked.iter().copied().find(|key| {
        selectable(key)
            && !queue
                .cooldown
                .is_cooled((&key.peer).into(), key.peer.friend_slot, now)
    });
    if ordinary.is_some() || !queue.open_base_slot_underfill() {
        return ordinary.cloned();
    }
    ranked
        .into_iter()
        .filter(|key| selectable(key) && queue.cooldown.can_probe((&key.peer).into(), now, true))
        .min_by_key(|key| {
            queue
                .cooldown
                .cooldown_remaining((&key.peer).into(), now)
                .unwrap()
        })
        .cloned()
}

#[test]
fn one_pass_grants_match_ranked_grants_across_cooldowns_and_low_id_callbacks() {
    let start = Instant::now();
    let mut queue = fixture(4, start);
    queue
        .sessions
        .get_mut(&queue.waiting_order[0])
        .unwrap()
        .connected = false;
    // Each waiter is independently available, hard-cooled or probeable.
    for pattern in 0..3_u32.pow(4) {
        queue.cooldown = UploadCooldownTracker::new();
        let mut states = pattern;
        for (index, key) in queue.waiting_order.iter().enumerate() {
            let peer = (&key.peer).into();
            match states % 3 {
                1 => queue.cooldown.set_slow_cooldown(peer, false, 0, start),
                2 => {
                    queue.cooldown.register_no_request_recycle(
                        peer,
                        false,
                        0,
                        start,
                        index % 2 == 0,
                    );
                }
                _ => {}
            }
            states /= 3;
        }
        for (slots, budget, underfilled) in [
            (1, 0, false),
            (2, 0, false),
            (2, 1024, false),
            (2, 1024, true),
        ] {
            queue.config.base_slots = slots;
            queue.config.upload_limit_bytes_per_sec = budget;
            queue.underfill_since = underfilled.then_some(start);
            for seconds in [0, 5, 10, 30] {
                let now = start + Duration::from_secs(seconds);
                for allow in [false, true] {
                    assert_eq!(
                        queue.best_admissible_waiting_key(now, allow),
                        ranked_grant(&queue, now, allow),
                        "pattern={pattern}, slots={slots}, budget={budget}, underfilled={underfilled}, seconds={seconds}, allow={allow}"
                    );
                }
            }
        }
    }
}

#[test]
fn tied_probes_keep_waiting_order_and_yield_to_eligible_friends() {
    let now = Instant::now();
    let mut queue = fixture(4, now);
    queue.config.base_slots = 2;
    queue.config.upload_limit_bytes_per_sec = 0;
    for key in &queue.waiting_order {
        queue.sessions.get_mut(key).unwrap().waiting_sequence = u64::MAX;
        queue
            .cooldown
            .register_no_request_recycle((&key.peer).into(), false, 0, now, false);
    }
    queue.waiting_order.reverse();
    let winner = |queue: &Ed2kUploadQueueState| {
        let key = queue.best_admissible_waiting_key(now, true);
        assert_eq!(key, ranked_grant(queue, now, true));
        key.unwrap()
    };
    assert_eq!(winner(&queue), queue.waiting_order[0]);
    queue.waiting_order[2].peer.friend_slot = true;
    assert_eq!(winner(&queue), queue.waiting_order[2]);
    queue.waiting_order[2].peer.banned = true;
    assert_eq!(winner(&queue), queue.waiting_order[0]);
}

#[test]
#[ignore = "opt-in comparison of grant selection with 1,024 waiting peers"]
fn measure_one_pass_and_ranked_grants() {
    let start = Instant::now();
    let queue = fixture(1024, start);
    let now = start + Duration::from_secs(100);
    let measure =
        |select: fn(&Ed2kUploadQueueState, Instant, bool) -> Option<Ed2kUploadSessionKey>| {
            let timer = Instant::now();
            for _ in 0..64 {
                let _ = std::hint::black_box(select(&queue, now, true));
            }
            timer.elapsed()
        };
    assert_eq!(
        queue.best_admissible_waiting_key(now, true),
        ranked_grant(&queue, now, true)
    );
    let ranked = measure(ranked_grant);
    let single = measure(Ed2kUploadQueueState::best_admissible_waiting_key);
    eprintln!("64 grants / 1024 waiters, ranked={ranked:?}, one pass={single:?}");
}
