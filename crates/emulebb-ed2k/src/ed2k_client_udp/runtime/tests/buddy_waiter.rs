//! Buddy reasks can start before a job has payload storage or a TCP lease.

use super::*;

#[test]
fn near_front_buddy_rank_wakes_the_job_without_releasing_a_direct_lease() {
    let file_hash = Ed2kHash::from_bytes([0x33; 16]);
    let lease_endpoint = (Ipv4Addr::new(198, 51, 100, 9), 4662);
    let (_job_store, job_token) = admitted_job(file_hash);
    let events = |low_id, lease_id| {
        routed_reply_events(
            job_token,
            ReaskAction::UpdatedRank(UNLEASED_REENGAGE_RANK),
            low_id,
            file_hash,
            lease_endpoint,
            lease_id,
            None,
        )
    };
    assert!(matches!(events(true, None).as_slice(),
        [ReaskEvent::BuddyRankReady { job_token: token }] if *token == job_token));
    assert!(events(true, Some(1)).is_empty());
    assert!(events(false, None).is_empty());
}

#[test]
fn deep_buddy_rank_keeps_its_reask() {
    let file_hash = Ed2kHash::from_bytes([0x44; 16]);
    let (_job_store, job_token) = admitted_job(file_hash);
    let events = routed_reply_events(
        job_token,
        ReaskAction::UpdatedRank(UNLEASED_REENGAGE_RANK + 1),
        true,
        file_hash,
        (Ipv4Addr::new(198, 51, 100, 10), 4662),
        None,
        None,
    );
    assert!(events.is_empty(), "deep rank must keep reasking");
}

fn buddy_waiter(
    token: emulebb_metadata::JobToken,
    hash: Ed2kHash,
    now: Instant,
) -> ReaskDetachArgs {
    ReaskDetachArgs {
        low_id: true,
        lease_id: None,
        last_tcp_file_request: None,
        initial_reask_delay: Duration::ZERO,
        user_hash: Some([0x43; 16]),
        buddy_endpoint: Some((Ipv4Addr::new(192, 0, 2, 4), 4672)),
        buddy_id: Some(*b"0123456789abcdef"),
        ..direct_waiter(token, hash, now)
    }
}

#[tokio::test(start_paused = true)]
async fn buddy_ack_wakes_without_consuming_the_queued_waiter() {
    use crate::ed2k_client_udp::FILE_REASK_TIME;
    let dht = reask_test_node().await;
    let root = tempfile::tempdir().unwrap();
    let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
    let hash = Ed2kHash([0x84; 16]);
    let (_store, token) = admitted_job(hash);
    for rank in [0, 1, 4, 5, 37] {
        let (mut svc, _lease) = service();
        let (events, mut rx) = reask_event_channel();
        let request = buddy_waiter(token, hash, reask_now());
        let udp = request.endpoint;
        apply_reask_command(&mut svc, &events, ReaskCommand::Register(request.clone()));
        assert!(svc.mark_reask_sent(udp, None, reask_now()));
        let received = reask_now();
        deliver_rank_ack(&mut svc, &dht, &runtime, &events, [0x10; 16], udp, rank).await;
        if rank <= UNLEASED_REENGAGE_RANK {
            assert!(
                matches!(rx.try_recv(), Ok(ReaskEvent::BuddyRankReady { job_token })
                if job_token == token)
            );
        }
        // The nonresident job cannot consume the hint. A duplicate ACK
        // and rediscovery must leave the original reask clock alone.
        deliver_rank_ack(&mut svc, &dht, &runtime, &events, [0x10; 16], udp, 3).await;
        apply_reask_command(&mut svc, &events, ReaskCommand::Register(request));
        assert!(rx.try_recv().is_err());
        assert_eq!(runtime.live_download_source_count(token), 0);
        let source = svc.source(udp).unwrap();
        assert_eq!(source.last_rank, Some(rank));
        assert_eq!(source.udp_total, 1);
        assert_eq!(source.tcp_eligible_at, None);
        assert_eq!(source.next_reask, received + FILE_REASK_TIME);
        let due = source.next_reask;
        let before = svc.tick(
            due - Duration::from_secs(1),
            REASK_REPLY_TIMEOUT,
            reask_info,
        );
        assert!(before.send.is_empty() && before.retry_tcp.is_empty());
        let next = svc.tick(due, REASK_REPLY_TIMEOUT, reask_info);
        assert_eq!(next.send.len(), 1);
        assert!(next.retry_tcp.is_empty());
    }
}

#[tokio::test]
async fn buddy_selection_preserves_only_its_own_pending_ack_and_retires_with_the_job() {
    use crate::ed2k_transfer::{DownloadRouteSource, ED2K_PART_SIZE, new_transfer_job};
    let dht = reask_test_node().await;
    let root = tempfile::tempdir().unwrap();
    let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
    let hash = Ed2kHash([0x85; 16]);
    let queued = runtime
        .admit_download_job(
            &emulebb_metadata::DownloadJobRequest {
                file_hash: hash.to_string(),
                display_name: "buddy.bin".to_owned(),
                expected_size_bytes: Some(16),
                category_id: None,
                intent: emulebb_metadata::DownloadIntent::Started,
                piece_size: ED2K_PART_SIZE,
            },
            false,
            &Default::default(),
            None,
        )
        .await
        .unwrap()
        .job
        .token;
    let (token, info) = runtime.reask_transfer_info(&hash).await.unwrap().unwrap();
    assert_eq!(token, queued);
    assert!(info.part_status.is_none());
    let (mut svc, _lease) = service();
    let (events, mut rx) = reask_event_channel();
    let (handle, mut commands) = reask_command_channel();
    let request = buddy_waiter(queued, hash, reask_now());
    let udp = request.endpoint;
    assert!(handle.register_kad_buddy_source(request));
    apply_reask_command(&mut svc, &events, commands.recv().await.unwrap());
    assert!(svc.mark_reask_sent(udp, None, reask_now()));
    let mut due = buddy_waiter(queued, hash, reask_now());
    due.endpoint.1 += 2;
    let unsent = due.endpoint;
    apply_reask_command(&mut svc, &events, ReaskCommand::Register(due));
    let mut answered = buddy_waiter(queued, hash, reask_now());
    answered.endpoint.1 += 3;
    let ranked = answered.endpoint;
    apply_reask_command(&mut svc, &events, ReaskCommand::Register(answered));
    assert!(svc.mark_reask_sent(ranked, None, reask_now()));
    deliver_rank_ack(&mut svc, &dht, &runtime, &events, [0x10; 16], ranked, 23).await;
    let deadline = svc.source(ranked).unwrap().next_reask;
    let hold = runtime.hold_reasks_for_selection(queued);
    let selected = runtime
        .begin_download_job_execution(queued, Some(root.path()))
        .await
        .unwrap()
        .as_ref()
        .unwrap()
        .token;
    // One due peer forces a tick after Begin but before the partfile
    // exists. It must not send, lose the open ACK or forget a prior rank.
    assert_eq!(svc.due_file_hashes(reask_now()), [hash]);
    let firewall = resolve_tcp_firewall_verdict(false, None, false, None);
    drive_reask_tick(&mut svc, &dht, &runtime, &events, firewall).await;
    assert_eq!(svc.source_token(unsent), Some(queued));
    assert_eq!(svc.source(unsent).unwrap().udp_total, 0);
    assert_eq!(svc.source(ranked).unwrap().last_rank, Some(23));
    assert_eq!(svc.source_token(udp), Some(queued));
    let job = new_transfer_job(selected, hash, "buddy.bin".into(), 16);
    drop(runtime.ensure_job(&job).await.unwrap());
    let mut direct = direct_waiter(queued, hash, reask_now());
    direct.endpoint.1 += 1;
    let peer = direct.endpoint;
    apply_reask_command(&mut svc, &events, ReaskCommand::Register(direct));
    // An unrelated file or a skipped generation cannot inherit this gate.
    let mut wrong = selected;
    wrong.generation += 1;
    assert_eq!(svc.select_buddy_waiters(hash, queued, wrong), 0);
    assert_eq!(
        svc.select_buddy_waiters(Ed2kHash([0x87; 16]), queued, selected),
        0
    );
    let handoff = handle.select_buddy_waiters(hash, queued, selected);
    let (moved, ()) = tokio::join!(handoff, async {
        apply_reask_command(&mut svc, &events, commands.recv().await.unwrap());
    });
    assert_eq!(moved, 3);
    drop(hold);
    assert!(!runtime.selecting_reasks(selected));
    svc.prune_buddy_waiters(hash, Some(selected));
    assert_eq!(svc.source_token(unsent), Some(selected));
    assert_eq!(svc.source_token(ranked), Some(selected));
    assert_eq!(svc.source(ranked).unwrap().next_reask, deadline);
    assert_eq!(svc.source_token(udp), Some(selected));
    assert_eq!(svc.source_token(peer), Some(queued));
    deliver_rank_ack(&mut svc, &dht, &runtime, &events, [0x10; 16], udp, 37).await;
    assert!(rx.try_recv().is_err());
    assert_eq!(svc.source(udp).unwrap().last_rank, Some(37));
    assert_eq!(runtime.live_download_source_count(queued), 0);
    runtime.with_live_download_source_stats(
        selected,
        DownloadRouteSource::KadLowId([0x43; 16]),
        |activity| assert_eq!(activity.unwrap().queue_rank, Some(37)),
    );
    svc.retire_execution(selected, |_| {});
    assert!(svc.source(udp).is_none());
    assert_eq!(svc.source_token(peer), Some(queued));
    assert!(runtime.stop_download_job(selected, None).await.unwrap());
    assert!(runtime.reask_transfer_info(&hash).await.unwrap().is_none());
}

#[test]
fn canceled_hydration_releases_only_its_reask_hold() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Ed2kTransferRuntime::load_or_create(dir.path()).unwrap();
    let (_store, queued) = admitted_job(Ed2kHash([0x91; 16]));
    let mut other = queued;
    other.generation += 2;
    let hold = runtime.hold_reasks_for_selection(queued);
    assert!(runtime.selecting_reasks(queued));
    assert!(!runtime.selecting_reasks(other));
    let second = runtime.hold_reasks_for_selection(other);
    drop(hold);
    assert!(!runtime.selecting_reasks(queued));
    assert!(runtime.selecting_reasks(other));
    drop(second);
    assert!(!runtime.selecting_reasks(other));
}

#[test]
fn buddy_restart_drops_obsolete_gates_without_reassigning_late_replies() {
    let hash = Ed2kHash([0x89; 16]);
    let (store, old) = admitted_job(hash);
    let current = store
        .begin_download_job_execution(old, None)
        .unwrap()
        .unwrap()
        .token;
    let (mut svc, _lease) = service();
    let (events, _rx) = reask_event_channel();
    let now = reask_now();
    let request = buddy_waiter(old, hash, now);
    let udp = request.endpoint;
    apply_reask_command(&mut svc, &events, ReaskCommand::Register(request));
    assert!(svc.mark_reask_sent(udp, None, now));
    apply_reask_command(
        &mut svc,
        &events,
        ReaskCommand::Register(buddy_waiter(current, hash, now)),
    );
    assert_eq!(svc.source_token(udp), Some(current));
    assert!(!svc.mark_reask_sent(udp, None, now));
    assert!(
        svc.tick(now, REASK_REPLY_TIMEOUT, reask_info)
            .send
            .is_empty()
    );
    let due = now + REASK_REPLY_TIMEOUT + Duration::from_secs(1);
    assert_eq!(svc.tick(due, REASK_REPLY_TIMEOUT, reask_info).send.len(), 1);
    svc.prune_buddy_waiters(hash, None);
    assert_eq!(svc.source_count(), 0);
    assert!(svc.source_token(udp).is_none());
    assert!(svc.due_file_hashes(due).is_empty());
}

#[tokio::test]
async fn buddy_reask_ack_never_advertises_a_direct_source() {
    use crate::ed2k_client_udp::registry::ReaskPartStatusSnapshot;
    use crate::ed2k_transfer::{DownloadRouteSource, test_support::admit_download_job};
    let dht = reask_test_node().await;
    let dir = tempfile::tempdir().unwrap();
    let runtime = Ed2kTransferRuntime::load_or_create(dir.path()).unwrap();
    let file = Ed2kHash([0x73; 16]);
    let job = admit_download_job(&runtime, file, "reask.bin".into(), 16);
    drop(runtime.ensure_job(&job).await.unwrap());
    let (mut svc, _reachability) = service();
    let (events, mut rx) = reask_event_channel();
    let user = [0x42; 16];
    let mut advertised = Vec::new();
    for (last, low_id, hash) in [
        (10, true, Some(user)),
        (11, true, None),
        (12, false, Some([0x43; 16])),
    ] {
        let now = reask_now();
        let mut args = direct_waiter(job.token, file, now);
        args.endpoint.0 = Ipv4Addr::new(198, 51, 100, last);
        let udp = args.endpoint;
        args.initial_reask_delay = Duration::ZERO;
        args.user_hash = hash;
        if low_id {
            args.low_id = true;
            args.lease_id = None;
            args.last_tcp_file_request = None;
            args.buddy_endpoint = Some((Ipv4Addr::new(192, 0, 2, last), 4672));
            args.buddy_id = Some([last; 16]);
        }
        apply_reask_command(&mut svc, &events, ReaskCommand::Register(args));
        let snapshot = ReaskPartStatusSnapshot::new(Some(16), &[false]);
        assert!(svc.mark_reask_sent(udp, Some(snapshot), reask_now()));
        deliver_rank_ack(&mut svc, &dht, &runtime, &events, [0x10; 16], udp, 27).await;
        assert_eq!(svc.source(udp).unwrap().last_rank, Some(27));
        assert!(rx.try_recv().is_err());
        advertised.clear();
        runtime.visit_live_source_protocol(job.token, |ep, _, _, _| {
            advertised.push(ep);
            true
        });
        if low_id {
            assert!(
                advertised.is_empty(),
                "Buddy ACK exposed {advertised:?} as directly reachable"
            );
        } else {
            assert_eq!(advertised, [SocketAddr::from((udp.0, 4662))]);
        }
    }
    assert_eq!(runtime.live_download_source_count(job.token), 2);
    runtime.with_live_download_source_stats(
        job.token,
        DownloadRouteSource::KadLowId(user),
        |stats| {
            let stats = stats.unwrap();
            assert_eq!(stats.queue_rank, Some(27));
            assert_eq!(stats.available_parts, 1);
        },
    );
    let sources = runtime.live_download_sources(job.token);
    assert!(
        sources
            .iter()
            .any(|source| source.owner == DownloadRouteSource::KadLowId(user)
                && source.user_hash == Some(user))
    );
}
