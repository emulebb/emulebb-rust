use super::*;
use emulebb_kad_proto::KAD_VERSION;
use std::time::UNIX_EPOCH;

fn id(i: u8) -> NodeId {
    NodeId::from_bytes([i; 16])
}

fn contact(i: u8, subnet: u8) -> Contact {
    let mut peer = Contact::new(
        id(i),
        Ipv4Addr::new(10, 1, subnet, i),
        4672,
        4662,
        KAD_VERSION,
    );
    peer.verified = true;
    peer.probe_type = 3;
    peer.expires_at = Some(UNIX_EPOCH);
    peer
}

fn dispatched(count: u8, sites: u8, start: Instant) -> (RoutingTable, ProbeWatch) {
    let mut table = RoutingTable::new(id(0));
    let mut watch = ProbeWatch::default();
    for i in 1..=count {
        let peer = contact(i, i % sites);
        table.add_contact(peer.clone()).unwrap();
        watch.sent(&mut table, &peer, 0, start);
    }
    (table, watch)
}

fn wall() -> SystemTime {
    SystemTime::now() + SILENCE + Duration::from_secs(1)
}

impl ProbeWatch {
    /// Replay one old maintenance receipt using the same wall time for the
    /// contact and its stamp. Tokio's clock cannot advance SystemTime.
    pub(in crate::node::routing) fn seed_expired_target(
        &mut self,
        table: &mut RoutingTable,
        peer: &Contact,
        sent: Instant,
    ) {
        let mut expired = peer.clone();
        let wall = SystemTime::now();
        expired.checking_type_at(wall - SILENCE - Duration::from_secs(1));
        assert!(expired.is_dead());
        let mut control = RoutingTable::new(id(0));
        control.add_contact(expired.clone()).unwrap();
        assert_eq!(control.small_timer_maintenance(wall).removed, [peer.id]);
        assert!(table.remove(&peer.id));
        table.add_contact(expired.clone()).unwrap();
        self.history.push_back((sent, Stamp::from(&expired)));
    }
}

#[test]
fn idle_isolated_late_and_replaced_observations_do_not_pause() {
    let start = Instant::now();
    let now = start + SILENCE;
    for (count, sites, epoch, last, elapsed) in [
        (0, 1, 0, None, now),
        (1, 1, 0, None, now),
        (6, 1, 0, None, now),
        (4, 4, 1, None, now),
        (4, 4, 0, Some(start + MATURITY), now),
        (4, 4, 0, None, start + OBSERVATION + MATURITY),
    ] {
        let (mut table, mut watch) = dispatched(count, sites, start);
        assert!(
            watch
                .sweep(&mut table, epoch, last, elapsed, wall())
                .is_empty()
        );
        assert!(watch.paused.is_none());
        assert!(table.is_empty());
    }
    let (mut table, mut watch) = dispatched(3, 3, start);
    let fourth = contact(4, 4);
    table.add_contact(fourth.clone()).unwrap();
    watch.sent(&mut table, &fourth, 0, now);
    assert!(!watch.broad_silence(now));
    assert!(watch.broad_silence(now + MATURITY));
    assert!(!watch.broad_silence(now - Duration::from_secs(1)));
}

#[test]
fn broad_silence_saves_only_the_affected_rows_and_rechecks_in_batches() {
    let start = Instant::now();
    let now = start + SILENCE;
    let (mut control, _) = dispatched(8, 8, start);
    let dropped = control.small_timer_maintenance(wall()).removed.len();
    assert_eq!(dropped, 8);
    let (mut table, mut watch) = dispatched(8, 8, start);
    let mut unrelated = contact(9, 9);
    unrelated.mark_dead();
    table.add_contact(unrelated).unwrap();
    let wall = wall();
    let first = watch.sweep(&mut table, 0, None, now, wall);
    assert_eq!(first.len(), BATCH);
    assert!(table.get(&id(9)).is_none());
    assert_eq!(table.len(), 8);
    assert!(table.lookup_contacts(&id(1), 8).is_empty());
    assert!(table.closest_non_dead(&id(1), 8).is_empty());
    assert!(table.bootstrap_contacts(8, &mut || true).is_empty());
    let generation = table.persistence_generation();
    for probe in &first {
        let peer = table.get(&probe.id).unwrap().clone();
        assert!(watch.eligible(&peer, 0));
        watch.sent(&mut table, &peer, 0, now);
        assert!(!watch.eligible(&peer, 0));
        assert!(Stamp::from(&peer) == Stamp::from(table.get(&probe.id).unwrap()));
    }
    let next = watch.sweep(&mut table, 0, None, now + MATURITY, wall);
    assert_eq!(next.len(), BATCH);
    assert!(next.iter().all(|peer| !first.contains(peer)));
    assert_eq!(table.persistence_generation(), generation);

    let recovered = now + Duration::from_secs(60);
    let probes = watch.sweep(&mut table, 0, Some(recovered), recovered, wall);
    assert_eq!(probes.len(), BATCH);
    assert!(watch.paused.is_none());
    for probe in &probes {
        let mut peer = table.get(&probe.id).unwrap().clone();
        watch.sent(&mut table, &peer, 0, recovered);
        peer.received_hello_packet = true;
        table.add_contact(peer).unwrap();
    }
    let second = watch.sweep(&mut table, 0, Some(recovered), recovered + MATURITY, wall);
    assert_eq!(second.len(), BATCH);
    assert_eq!(table.lookup_contacts(&id(1), 8).len(), BATCH);
    let retry = recovered + MATURITY;
    for probe in &second {
        let peer = table.get(&probe.id).unwrap().clone();
        watch.sent(&mut table, &peer, 0, retry);
    }
    watch.sweep(
        &mut table,
        0,
        None,
        retry + SILENCE - Duration::from_secs(1),
        wall,
    );
    assert_eq!(table.len(), 8);
    watch.sweep(&mut table, 0, None, retry + SILENCE, wall);
    assert_eq!(table.len(), BATCH);
    assert!(watch.held.is_empty());
    eprintln!(
        "model stock_removed={dropped} held=8 unrelated_removed=1 reconfirmed={} recovery_probes={}",
        table.len(),
        probes.len() + second.len()
    );
}

#[test]
fn long_loss_and_route_change_exit_without_reusing_old_permissions() {
    let start = Instant::now();
    let now = start + SILENCE;
    for route_change in [false, true] {
        let (mut table, mut watch) = dispatched(8, 8, start);
        let wall = wall();
        let batch = watch.sweep(&mut table, 0, None, now, wall);
        assert_eq!(batch.len(), BATCH);
        let old = table.get(&batch[0].id).unwrap().clone();
        assert!(!watch.eligible(&old, 1));
        let mut stale = old.clone();
        stale.udp_port += 1;
        assert!(!watch.eligible(&stale, 0));
        assert!(table.remove(&old.id));
        table.add_contact(stale).unwrap();
        let epoch = u64::from(route_change);
        let exit = now + if route_change { MATURITY } else { MAX_PAUSE };
        let next = watch.sweep(&mut table, epoch, None, exit, wall);
        assert!(watch.paused.is_none());
        assert_eq!(next.len(), BATCH);
        assert!(next.iter().all(|probe| probe.id != old.id));
        assert_eq!(table.len(), 7);
        // Local admission blocks every retry. Wake up after a long sleep:
        // at most four held records become removable per ordinary sweep.
        let awake = exit + Duration::from_secs(12 * 3600);
        watch.sweep(&mut table, epoch, None, awake, wall);
        assert_eq!(table.len(), 3);
        watch.sweep(&mut table, epoch, None, awake + MATURITY, wall);
        assert!(table.is_empty());
        assert!(watch.held.is_empty());
        assert!(watch.permits.is_empty());
    }
}

#[test]
fn a_second_outage_preserves_the_last_routes_without_resetting_the_pause_forever() {
    let start = Instant::now();
    let (mut table, mut watch) = dispatched(4, 4, start);
    let wall = wall();
    let first = start + SILENCE;
    watch.sweep(&mut table, 0, None, first, wall);
    assert_eq!(watch.health().pauses, 1);

    // A reply outside the four held contacts proves recovery. All four real
    // retries then go unanswered on different networks, with no other route.
    let reply = first + Duration::from_secs(60);
    let retry = reply + Duration::from_secs(1);
    let dispatch = |watch: &mut ProbeWatch, table: &mut RoutingTable, at| {
        let batch = watch.sweep(table, 0, Some(reply), at, wall);
        assert!(watch.paused.is_none());
        assert_eq!(batch.len(), BATCH);
        for probe in batch {
            let peer = table.get(&probe.id).unwrap().clone();
            watch.sent(table, &peer, 0, at);
        }
    };
    dispatch(&mut watch, &mut table, retry);
    let second = retry + SILENCE;
    let probes = watch.sweep(&mut table, 0, Some(reply), second, wall);
    assert_eq!(watch.health().pauses, 2);
    assert_eq!(watch.health().held_contacts, BATCH);
    assert_eq!(probes.len(), BATCH);
    assert_eq!(table.len(), BATCH);
    assert!(table.lookup_contacts(&id(1), BATCH).is_empty());

    // The second pause protects the rows until it expires, without
    // resetting the original retention deadline on each transition.
    let expired = second + MAX_PAUSE;
    watch.sweep(&mut table, 0, Some(reply), expired - MATURITY, wall);
    assert_eq!(table.len(), BATCH);
    assert!(watch.paused.is_some());
    assert!(
        watch
            .sweep(&mut table, 0, Some(reply), expired, wall)
            .is_empty()
    );
    assert_eq!(watch.health().pauses, 2);
    assert!(watch.held.is_empty());
    assert!(table.is_empty());

    // In contrast, a first pause with no reply permits a final retry. Its
    // timeout must retire the peers without starting a second pause.
    let (mut table, mut watch) = dispatched(4, 4, start);
    watch.sweep(&mut table, 0, None, first, wall);
    let expired = first + MAX_PAUSE;
    let last = watch.sweep(&mut table, 0, None, expired, wall);
    assert_eq!(last.len(), BATCH);
    for probe in last {
        let peer = table.get(&probe.id).unwrap().clone();
        watch.sent(&mut table, &peer, 0, expired);
    }
    watch.sweep(&mut table, 0, None, expired + SILENCE, wall);
    assert_eq!(watch.health().pauses, 1);
    assert!(watch.held.is_empty());
    assert!(table.is_empty());
}

#[test]
fn repeated_transitions_require_new_dispatch_and_do_not_accumulate() {
    let mut start = Instant::now();
    let mut watch = ProbeWatch::default();
    let mut table = RoutingTable::new(id(0));
    for epoch in 0..3 {
        for i in 1..=4 {
            let peer = contact(i, i);
            table.add_contact(peer.clone()).unwrap();
            watch.sent(&mut table, &peer, epoch, start);
        }
        let now = start + SILENCE;
        let wall = wall();
        let batch = watch.sweep(&mut table, epoch, None, now, wall);
        assert_eq!(batch.len(), 4);
        assert!(watch.paused.is_some());
        assert!(watch.history.is_empty());
        assert_eq!(watch.held.len(), 4);
        for probe in &batch {
            assert!(table.remove(&probe.id));
        }
        start = now + MATURITY;
        watch.sweep(&mut table, epoch, Some(start), start, wall);
        assert!(watch.paused.is_none());
        assert!(watch.held.is_empty());
        start += MATURITY;
    }
}
