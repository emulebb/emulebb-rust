use super::*;
use crate::{EmulebbCore, FileIndex, tests::test_network_config_with_store, unique_runtime_dir};

mod recovery;

const BINDING: OutgoingBuddyBinding = (Some(Ipv4Addr::new(12, 4, 5, 6)), 3);
const NEED: BuddyNeedInput = BuddyNeedInput {
    tcp_firewalled: true,
    udp_requires_relay: true,
    kad_connected: true,
};

fn network() -> Ed2kNetworkConfig {
    test_network_config_with_store(
        &unique_runtime_dir("buddy-hint-route"),
        Default::default(),
        Default::default(),
    )
}
fn offer(last: u8, now: OffsetDateTime) -> OutgoingBuddy {
    let ip = Ipv4Addr::new(11, 1, 2, last);
    OutgoingBuddy {
        client_hash: Ed2kHash::from_bytes([last; 16]),
        tcp_addr: (ip, 4662).into(),
        udp_addr: (ip, 4672).into(),
        connect_options: 0,
        acquired_at: now,
    }
}
fn state() -> KadBuddyState {
    KadBuddyState::new().with_candidates(Default::default(), Arc::new(BanStore::new()))
}
fn begin(
    state: &mut KadBuddyState,
    candidate: KadBuddyCandidate,
    now: OffsetDateTime,
) -> CancellationToken {
    state.mark_search_started(now, BINDING);
    let cancel = state.begin_hint_round(vec![candidate]);
    state.hints.pending[0].status = ProbeStatus::Armed;
    cancel
}

// Run the checkpoint writer to completion in a different process. A cached
// route, open SQLite connection or in-memory lease cannot survive this boundary.
#[tokio::test]
async fn verified_buddy_checkpoint_reopens_as_a_hint_and_requires_fresh_admission() {
    const WRITER: &str = "EMULEBB_TEST_BUDDY_CHECKPOINT_DIR";
    if let Some(dir) = std::env::var_os(WRITER) {
        let root = std::path::PathBuf::from(dir);
        assert!(root.read_dir().unwrap().next().is_none());
        let network = test_network_config_with_store(&root, Default::default(), Default::default());
        let core = EmulebbCore::new(
            "test",
            FileIndex::open(root.join("metadata.sqlite")).unwrap(),
            root.join("transfers"),
        )
        .unwrap();
        let mut live = state();
        let buddy = offer(1, OffsetDateTime::now_utc());
        live.remember_verified_link(&network, own(), (BINDING.0, 55), &buddy);
        let owner = core
            .persistence_owner
            .owner(&core.metadata_store, &core.state)
            .unwrap();
        finish_candidates(&live.hints.cache, &owner).await.unwrap();
        drop(owner);
        core.drain_persistence().await.unwrap();
        return;
    }

    let root = unique_runtime_dir("buddy-hints-checkpoint");
    let name = concat!(
        module_path!(),
        "::verified_buddy_checkpoint_reopens_as_a_hint_and_requires_fresh_admission"
    );
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name.split_once("::").unwrap().1, "--nocapture"])
        .env(WRITER, &root)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "checkpoint writer failed: {result:?}"
    );
    let database = root.join("metadata.sqlite");
    assert!(database.is_file());
    let network = test_network_config_with_store(&root, Default::default(), Default::default());
    let now = OffsetDateTime::now_utc();
    let buddy = offer(1, now);
    let store = MetadataStore::open(&database).unwrap();
    let mut fresh =
        KadBuddyState::new().with_candidates(load_candidates(&store), Arc::new(BanStore::new()));
    let candidates = fresh.eligible_hints(&network, own(), BINDING, now);
    assert_eq!(candidates.len(), 1);
    assert!(fresh.should_search(NEED, now));
    assert!(!fresh.offer_outgoing_buddy(&buddy, BINDING, Instant::now()));
    let cancel = begin(&mut fresh, candidates[0], now);
    assert!(fresh.offer_outgoing_buddy(&buddy, BINDING, Instant::now()));
    assert!(fresh.outgoing_buddy_udp_endpoint().is_none());
    assert!(fresh.outgoing_publication_lease().is_none());
    assert!(fresh.can_establish_outgoing_buddy(now, BINDING));
    fresh.set_outgoing_buddy(buddy);
    assert!(cancel.is_cancelled());
    assert_eq!(
        fresh.outgoing_buddy_udp_endpoint(),
        Some((Ipv4Addr::new(11, 1, 2, 1), 4672))
    );
    assert!(fresh.outgoing_publication_lease().is_some());
}

#[test]
fn buddy_hints_recheck_identity_scope_route_filters_and_expiry() {
    let mut network = network();
    let now = OffsetDateTime::UNIX_EPOCH + SignedDuration::days(30);
    let mut state = state();
    let buddy = offer(1, now);
    state.remember_verified_link(&network, own(), BINDING, &buddy);
    let eligible =
        |network: &Ed2kNetworkConfig, binding| state.eligible_hints(network, own(), binding, now);
    assert_eq!(eligible(&network, (BINDING.0, 55)).len(), 1);
    assert!(eligible(&network, (None, 3)).is_empty());
    assert!(eligible(&network, (Some(Ipv4Addr::new(13, 4, 5, 6)), 3)).is_empty());
    assert!(
        state
            .eligible_hints(&network, NodeId::ZERO, BINDING, now)
            .is_empty()
    );
    network.kad_buddy_enabled = false;
    assert!(eligible(&network, BINDING).is_empty());
    network.kad_buddy_enabled = true;
    network.egress_route = EgressRoute::UnavailableInterface;
    assert!(eligible(&network, BINDING).is_empty());
    network.egress_route = EgressRoute::StrictInterface;
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Block;
    assert!(eligible(&network, BINDING).is_empty());
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
    network.ip_filter.reload_from(
        "11.1.2.1 - 11.1.2.1 , 100 , blocked",
        network.ip_filter_level,
    );
    assert!(eligible(&network, BINDING).is_empty());
    network.ip_filter.reload_from("", network.ip_filter_level);
    assert_eq!(eligible(&network, BINDING).len(), 1);
    state
        .hints
        .bans
        .as_ref()
        .unwrap()
        .ban(None, Some(buddy.client_hash.0));
    assert!(eligible(&network, BINDING).is_empty());
    let mut cache = state.hints.cache.lock();
    cache.prune(now.unix_timestamp() + RETENTION_S - 1);
    assert_eq!(cache.entries.len(), 1);
    cache.prune(now.unix_timestamp() + RETENTION_S);
    assert!(cache.entries.is_empty());
}

#[test]
fn buddy_hints_deduplicate_prune_and_reject_changed_responses() {
    let network = network();
    let now = OffsetDateTime::UNIX_EPOCH + SignedDuration::hours(1);
    let mut state = state();
    for last in 1..=20 {
        state.remember_verified_link(&network, own(), BINDING, &offer(last, now));
    }
    state.remember_verified_link(&network, own(), BINDING, &offer(20, now));
    let candidates = state.eligible_hints(&network, own(), BINDING, now);
    assert_eq!(candidates.len(), KadBuddyCandidate::CAPACITY);
    assert_eq!(candidates.last().unwrap().client_hash, [5; 16]);
    for (index, mut buddy) in [offer(20, now), offer(19, now), offer(18, now)]
        .into_iter()
        .enumerate()
    {
        match index {
            0 => buddy.udp_addr.set_port(4673),
            1 => buddy.tcp_addr.set_port(4663),
            _ => buddy.client_hash = Ed2kHash::from_bytes([99; 16]),
        }
        let _cancel = begin(&mut state, candidates[index], now);
        for _ in 0..2 {
            assert!(!state.offer_outgoing_buddy(&buddy, BINDING, Instant::now()));
        }
        assert!(state.outgoing_buddy_udp_endpoint().is_none());
        assert!(
            !state
                .hints
                .cache
                .lock()
                .entries
                .contains(&candidates[index])
        );
    }
}

#[test]
fn only_silent_dispatched_buddy_hints_age_and_new_reachability_cancels_without_penalty() {
    let network = network();
    let mut now = OffsetDateTime::UNIX_EPOCH + SignedDuration::hours(1);
    let mut state = state();
    state.remember_verified_link(&network, own(), BINDING, &offer(1, now));
    let original = state.eligible_hints(&network, own(), BINDING, now)[0];
    let deadline =
        SignedDuration::seconds(emulebb_kad_proto::constants::SEARCHFINDBUDDY_LIFETIME_SECS as i64);
    let cancel = begin(&mut state, original, now);
    state.note_hint_dispatch(now, BINDING, &[original.endpoint]);
    state.age_hints(
        BuddyNeedInput {
            tcp_firewalled: false,
            ..NEED
        },
        Some(BINDING),
        now,
    );
    assert!(cancel.is_cancelled());
    // If the same interface needs a Buddy again, an old reply cannot become
    // an ordinary offer after its expected identity has been discarded.
    let late = now + SignedDuration::seconds(1);
    assert!(!state.offer_outgoing_buddy(&offer(1, late), BINDING, Instant::now()));
    assert!(!state.outgoing_connecting);
    assert!(!state.has_outgoing_buddy());
    assert!(!state.should_search(NEED, late));
    assert!(state.should_search(NEED, now + SignedDuration::seconds(FIND_BUDDY_RETRY_SECS)));
    assert_eq!(state.hints.cache.lock().entries, [original]);
    let _cancel = begin(&mut state, original, now);
    state.note_hint_dispatch(now, (BINDING.0, 4), &[original.endpoint]);
    state.age_hints(NEED, Some(BINDING), now + deadline);
    assert_eq!(state.hints.cache.lock().entries, [original]);
    for misses in 0..KadBuddyCandidate::MAX_UNANSWERED {
        let candidate = state.eligible_hints(&network, own(), BINDING, now)[0];
        assert_eq!(candidate.unanswered, misses);
        let _cancel = begin(&mut state, candidate, now);
        state.note_hint_dispatch(now, BINDING, &[candidate.endpoint]);
        state.age_hints(
            NEED,
            Some(BINDING),
            now + deadline - SignedDuration::seconds(1),
        );
        assert_eq!(state.hints.cache.lock().entries, [candidate]);
        state.age_hints(NEED, Some(BINDING), now + deadline);
        assert!(
            state
                .eligible_hints(&network, own(), BINDING, now + deadline)
                .is_empty()
        );
        now += SignedDuration::seconds(FIND_BUDDY_RETRY_SECS);
        assert!(state.should_search(NEED, now));
    }
    assert!(state.hints.cache.lock().entries.is_empty());
}

fn own() -> NodeId {
    NodeId::from_bytes([0x33; 16])
}
