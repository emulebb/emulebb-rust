//! Exercise the connected TCP walk and its handoff to supplemental source discovery.

use super::*;
use crate::ed2k_source_batch::DownloadSourceTarget;
use emulebb_metadata::{DownloadIntent, DownloadJobRequest};
use tokio::net::TcpStream;

fn admit(core: &EmulebbCore, byte: u8, size: u64) -> (Ed2kHash, DownloadSourceTarget) {
    let hash = Ed2kHash::from_bytes([byte; 16]);
    let job = core
        .metadata_store
        .admit_download_job(&DownloadJobRequest {
            file_hash: hash.to_string(),
            display_name: format!("Sample{byte}.bin"),
            expected_size_bytes: Some(size),
            category_id: None,
            intent: DownloadIntent::Started,
            piece_size: ED2K_PART_SIZE,
        })
        .unwrap()
        .job;
    assert!(job.storage.is_none());
    (
        hash,
        DownloadSourceTarget {
            token: job.token,
            hash: job.file_hash,
            size_bytes: size,
        },
    )
}

async fn request(stream: &mut TcpStream, size: u32) -> Ed2kHash {
    loop {
        let (protocol, opcode, payload) = read_sx2_fixture_frame(stream).await;
        if matches!(opcode, 0x19 | 0x23) {
            assert_eq!(protocol, 0xE3);
            assert_eq!(&payload[16..], &size.to_le_bytes());
            return Ed2kHash::from_bytes(payload[..16].try_into().unwrap());
        }
    }
}

async fn answer(stream: &mut TcpStream, hash: Ed2kHash, port: Option<u16>) {
    let mut payload = hash.0.to_vec();
    payload.push(u8::from(port.is_some()));
    if let Some(port) = port {
        payload.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
        payload.extend_from_slice(&port.to_le_bytes());
    }
    write_sx2_fixture_frame(stream, 0xE3, 0x42, &payload).await;
}

#[tokio::test]
async fn two_cold_downloads_reach_the_second_peer_in_the_first_window() {
    exercise_waiting_download(false).await;
}

#[tokio::test]
async fn one_silent_hash_does_not_hold_another_downloads_peer() {
    exercise_waiting_download(true).await;
}

async fn exercise_waiting_download(delay_first: bool) {
    let addr = (Ipv4Addr::LOCALHOST, 0);
    let server = TcpListener::bind(addr).await.unwrap();
    let peer = TcpListener::bind(addr).await.unwrap();
    let port = peer.local_addr().unwrap().port();
    let (core, _) = server_callback::requester_core(
        "cold-server-source-frame",
        &[server.local_addr().unwrap()],
    )
    .await;
    let (first, a) = admit(&core, 0x31, 1024);
    let (second, b) = admit(&core, 0x32, 2048);
    // Reserve both preparations before the network opens its ordinary scheduler.
    let _first_guard = core.download_attempts.try_prepare(a.token, first).unwrap();
    let second_guard = core.download_attempts.try_prepare(b.token, second).unwrap();
    let started = Instant::now();
    let mut stream = tokio::time::timeout(
        Duration::from_secs(10),
        server_callback::connect(&core, &server),
    )
    .await
    .expect("test server login");
    assert!(core.state.lock().await.transfers.is_empty());
    let network = core.admitted_ed2k_network().unwrap();
    let cancel = CancellationToken::new();
    let lookup = core.acquire_ed2k_sources(
        &network,
        &a,
        first,
        &cancel,
        true,
        crate::ed2k_source_batch::SourceDelivery::Prepare(None),
    );
    let script = async {
        let sent = request(&mut stream, 1024).await;
        assert_eq!(sent, first);
        let first_at = started.elapsed();
        if !delay_first {
            answer(&mut stream, first, None).await;
        }
        let reserved = core
            .state
            .lock()
            .await
            .ed2k_server_source_last_queried
            .len();
        eprintln!("first GETSOURCES {first} at {first_at:?}, reserved {reserved} of 2");
        assert_eq!(
            reserved, 2,
            "one waiting job spent the whole connected-server window"
        );
        assert_eq!(request(&mut stream, 2048).await, second);
        let second_at = started.elapsed();
        answer(&mut stream, second, Some(port)).await;
        let replied = Instant::now();
        // Do not answer A until B has dialled, even if the rest of the batch is silent.
        loop {
            let state = core.state.lock().await;
            if state
                .download_source_registry
                .candidate_count_for_file(Instant::now(), second)
                == 1
            {
                assert_eq!(
                    state
                        .download_source_registry
                        .candidate_count_for_file(Instant::now(), first),
                    0
                );
                assert!(state.transfers.is_empty());
                break;
            }
            drop(state);
            tokio::task::yield_now().await;
        }
        let registered = replied.elapsed();
        let mut remembered = Vec::new();
        loop {
            core.merge_remembered_ed2k_sources(b.token, second, &mut remembered)
                .await
                .unwrap();
            if !remembered.is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(remembered.len(), 1);
        assert_eq!(remembered[0].tcp_port, port);
        assert_eq!(
            core.register_download_source_candidates(second, &remembered)
                .await,
            (1, 1)
        );
        let stop = CancellationToken::new();
        let probe = core.prepare_download_sources(&second_guard, &stop, true);
        tokio::pin!(probe);
        let accepted = tokio::select! {
            result = &mut probe => panic!("peer preparation ended before first dial: {:?}", result.err()),
            result = peer.accept() => result.unwrap().0,
        };
        eprintln!(
            "second GETSOURCES {second} at {second_at:?}, reply to registry {registered:?}, reply to dial {:?}, delayed first={delay_first}",
            replied.elapsed()
        );
        if delay_first {
            answer(&mut stream, first, None).await;
        }
        stop.cancel();
        drop(accepted);
        assert!(matches!(
            probe.await.unwrap(),
            crate::download_preparation::DownloadPreparation::Waiting
        ));
    };
    let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(lookup, script)
    })
    .await
    .expect("B must be usable before the connected-server reply deadline");
    assert!(result.unwrap().is_empty());
    for job in [&a, &b] {
        assert!(
            core.ed2k_transfers
                .download_job(job.token.job_id)
                .await
                .unwrap()
                .unwrap()
                .storage
                .is_none()
        );
    }
    core.disconnect_ed2k().await.unwrap();
}

// Keep the real server loop and command inbox. Drive only the selection
// clock here, without racing the automatic five-second scheduler.
async fn connected_without_scheduler() -> (EmulebbCore, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let (core, _) = server_callback::requester_core(
        "paced-server-source-frame",
        &[listener.local_addr().unwrap()],
    )
    .await;
    let stream = tokio::time::timeout(
        Duration::from_secs(10),
        server_callback::connect(&core, &listener),
    )
    .await
    .expect("connected source server login");
    let drained = core
        .ed2k_download_tasks
        .stop_and_drain(async { Ok(0) })
        .await;
    assert_eq!(drained.forced_task_count, 0);
    drained.checkpoint.unwrap();
    (core, stream)
}

#[tokio::test]
async fn cold_queue_rotates_real_tcp_frames_without_hydration() {
    use crate::ed2k_source_batch::{
        ConnectedSourceWalk, ED2K_CONNECTED_SERVER_SOURCE_FRAME_INTERVAL as FRAME,
    };
    for count in [1_u8, 15, 16, 50] {
        let (core, mut stream) = connected_without_scheduler().await;
        let jobs: Vec<_> = (1..=count).map(|byte| admit(&core, byte, 1024)).collect();
        let (first, current) = &jobs[0];
        let (handle, _, flags, generation) = core.connected_ed2k_search_session().await.unwrap();
        let mut sent = HashMap::new();
        let mut walk = ConnectedSourceWalk::default();
        let initial = Instant::now();
        let cancel = CancellationToken::new();
        for frame_index in 0..u32::from(count).div_ceil(15) {
            let elapsed = FRAME * frame_index;
            let now = initial + elapsed;
            let batch = after_mutation_capacity(async || {
                walk.claim(&core, current, *first, flags, now).await
            })
            .await
            .unwrap();
            assert!(!batch.targets.is_empty());
            assert!(batch.targets.len() <= 15);
            // A claim reserves a position, not permission to write. Resolve transient
            // read pressure before measuring rotation. Stop or replacement still fails
            // the test, and the server owner checks each permit again on the wire.
            let mut pending = handle.source_batch(generation);
            for target in &batch.targets {
                let hash = target.file_hash;
                let job = &batch.transfers[&hash];
                let permit = after_mutation_capacity(async || {
                    core.ed2k_transfers
                        .download_source_permit(job.token, hash, job.size_bytes)
                        .await
                })
                .await
                .unwrap()
                .expect("cold job remains current");
                pending.admit(hash, permit);
            }
            let mut captured = Vec::new();
            let serve = async {
                for target in &batch.targets {
                    let hash = request(&mut stream, 1024).await;
                    assert_eq!(hash, target.file_hash);
                    assert_eq!(
                        batch.transfers[&hash].token,
                        jobs[usize::from(hash.0[0] - 1)].1.token
                    );
                    if let Some(last) = sent.insert(hash, elapsed) {
                        assert!(elapsed - last >= Duration::from_secs(900));
                    }
                    captured.push(hash.0[0]);
                    answer(&mut stream, hash, None).await;
                }
            };
            let mut answered = HashSet::new();
            let run = async {
                let mut unsent = Vec::new();
                pending
                    .search(
                        &batch.targets,
                        Duration::from_secs(15),
                        &cancel,
                        &mut unsent,
                        |hash, reply| {
                            assert!(reply.sources.is_empty());
                            assert!(batch.transfers.contains_key(&hash));
                            assert!(answered.insert(hash));
                            std::future::ready(())
                        },
                    )
                    .await
                    .unwrap();
                assert!(unsent.is_empty(), "deferred writes: {unsent:?}");
            };
            let outcome =
                tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(run, serve) })
                    .await;
            assert!(
                outcome.is_ok(),
                "jobs={count} frame={elapsed:?} requests={captured:?} replies={answered:?}"
            );
            assert_eq!(answered.len(), batch.targets.len());
            eprintln!("cold jobs={count} frame={elapsed:?} repeated hash octets={captured:?}");
            assert_eq!(
                sent.len(),
                usize::from(count).min(15 * (frame_index as usize + 1))
            );
            let early = walk
                .claim(
                    &core,
                    current,
                    *first,
                    flags,
                    now + FRAME - Duration::from_millis(1),
                )
                .await
                .unwrap();
            assert!(early.targets.is_empty());
        }
        let still_cold = after_mutation_capacity(async || {
            core.ed2k_transfers
                .download_jobs_after(None, 60, true)
                .await
        })
        .await
        .unwrap();
        assert_eq!(still_cold.len(), usize::from(count));
        assert!(still_cold.iter().all(|job| job.storage.is_none()));
        drop(still_cold);
        assert!(core.state.lock().await.transfers.is_empty());
        core.disconnect_ed2k().await.unwrap();
    }
}

#[tokio::test]
async fn cold_frame_refunds_capacity_deferrals_before_the_first_write() {
    use crate::ed2k_source_batch::ConnectedSourceWalk;
    use emulebb_ed2k::ed2k_transfer::LocalMutationError;

    let (core, mut stream) = connected_without_scheduler().await;
    let (first, job) = admit(&core, 1, 1024);
    let (second, _) = admit(&core, 2, 1024);
    let (handle, _, flags, generation) = core.connected_ed2k_search_session().await.unwrap();
    let mut walk = ConnectedSourceWalk::default();
    let now = Instant::now();
    let cancel = CancellationToken::new();
    let batch = walk.claim(&core, &job, first, flags, now).await.unwrap();
    assert_eq!(batch.targets.len(), 2);

    // Simulate a retained result leaving less than one exact job read available.
    let runtime = &core.ed2k_transfers;
    let limit = runtime.download_resource_snapshot().transient_limit;
    let held = runtime
        .download_job_counts()
        .await
        .unwrap()
        .try_project(limit - 512 * 1024, |_| Ok(()))
        .unwrap();
    let refused = runtime
        .download_source_permit(job.token, first, job.size_bytes)
        .await;
    assert!(matches!(
        refused.as_ref().err().and_then(|e| e.downcast_ref()),
        Some(LocalMutationError::Busy)
    ));
    core.run_connected_source_batch(
        handle.source_batch(generation),
        &batch,
        first,
        None,
        Duration::from_secs(1),
        &cancel,
    )
    .await;
    {
        let state = core.state.lock().await;
        assert!(state.ed2k_server_source_last_queried.is_empty());
        assert!(state.ed2k_server_source_last_frame_at.is_none());
    }
    drop(held);

    // Reclaim both at the very same instant. Give the real dispatcher no extra
    // frame or per-file cooldown and require both requests on this connection.
    let retry = walk.claim(&core, &job, first, flags, now).await.unwrap();
    assert_eq!(retry.targets.len(), 2);
    let run = core.run_connected_source_batch(
        handle.source_batch(generation),
        &retry,
        first,
        None,
        Duration::from_secs(5),
        &cancel,
    );
    let serve = async {
        for hash in [first, second] {
            assert_eq!(request(&mut stream, 1024).await, hash);
            answer(&mut stream, hash, None).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(8), async { tokio::join!(run, serve) })
        .await
        .expect("both cold jobs reached the same server after capacity recovered");
    assert_eq!(
        core.state
            .lock()
            .await
            .ed2k_server_source_last_queried
            .len(),
        2
    );
    core.disconnect_ed2k().await.unwrap();
}

#[tokio::test]
async fn cancelled_retired_and_superseded_targets_refund_only_unwritten_hashes() {
    use crate::ed2k_source_batch::ConnectedSourceWalk;
    let (core, mut stream) = connected_without_scheduler().await;
    let (first, a) = admit(&core, 0x51, 1024);
    let (second, b) = admit(&core, 0x52, 2048);
    let (large, _) = admit(&core, 0x53, 1_u64 << 33);
    let (handle, _, flags, generation) = core.connected_ed2k_search_session().await.unwrap();
    let mut walk = ConnectedSourceWalk::default();
    let mut instant = Instant::now();
    let cancel = CancellationToken::new();
    let cancelled = CancellationToken::new();
    cancelled.cancel();
    for (session, stop) in [
        (generation, &cancelled),
        (generation.wrapping_add(1), &cancel),
    ] {
        let batch = walk.claim(&core, &a, first, flags, instant).await.unwrap();
        assert_eq!(batch.targets.len(), 2);
        assert!(!batch.transfers.contains_key(&large));
        core.run_connected_source_batch(
            handle.source_batch(session),
            &batch,
            first,
            None,
            Duration::from_secs(1),
            stop,
        )
        .await;
        let state = core.state.lock().await;
        assert!(state.ed2k_server_source_last_queried.is_empty());
        assert!(state.ed2k_server_source_last_frame_at.is_none());
        instant += Duration::from_millis(1);
    }
    let batch = walk.claim(&core, &a, first, flags, instant).await.unwrap();
    let mut pending = handle.source_batch(generation);
    for (hash, target) in [(first, &a), (second, &b)] {
        let permit = core
            .ed2k_transfers
            .download_source_permit(target.token, hash, target.size_bytes)
            .await
            .unwrap()
            .unwrap();
        pending.admit(hash, permit);
    }
    // The batch has already captured both generations. Only B changes before the write.
    assert!(
        core.ed2k_transfers
            .stop_download_job(b.token, None)
            .await
            .unwrap()
    );
    let mut unsent = Vec::new();
    let serve = async {
        assert_eq!(request(&mut stream, 1024).await, first);
        answer(&mut stream, first, None).await;
    };
    let send = pending.search(
        &batch.targets,
        Duration::from_secs(5),
        &cancel,
        &mut unsent,
        |hash, result| {
            assert_eq!(hash, first);
            assert!(result.sources.is_empty());
            std::future::ready(())
        },
    );
    let (sent, ()) =
        tokio::time::timeout(Duration::from_secs(8), async { tokio::join!(send, serve) })
            .await
            .expect("independent target reached the wire");
    sent.unwrap();
    assert_eq!(unsent, [second]);
    {
        let mut state = core.state.lock().await;
        batch.release_unsent(&mut state, &unsent);
        assert_eq!(state.ed2k_server_source_last_queried.len(), 1);
        assert_eq!(state.ed2k_server_source_last_queried[&a.hash], instant);
        assert_eq!(state.ed2k_server_source_last_frame_at, Some(instant));
    }
    core.disconnect_ed2k().await.unwrap();
}

#[tokio::test]
async fn delayed_answers_cannot_attach_to_stopped_or_replaced_downloads() {
    use crate::ed2k_source_batch::ConnectedSourceWalk;
    let (core, mut stream) = connected_without_scheduler().await;
    let (first, a) = admit(&core, 0x54, 1024);
    let (second, b) = admit(&core, 0x55, 1024);
    let (third, c) = admit(&core, 0x56, 1024);
    let (handle, _, flags, generation) = core.connected_ed2k_search_session().await.unwrap();
    let mut walk = ConnectedSourceWalk::default();
    let batch = walk
        .claim(&core, &a, first, flags, Instant::now())
        .await
        .unwrap();
    assert_eq!(batch.targets.len(), 3);
    let cancel = CancellationToken::new();
    let serve = async {
        for hash in [first, second, third] {
            assert_eq!(request(&mut stream, 1024).await, hash);
        }
        assert!(
            core.ed2k_transfers
                .stop_download_job(b.token, None)
                .await
                .unwrap()
        );
        let selected = core
            .ed2k_transfers
            .begin_download_job_execution(c.token, None)
            .await
            .unwrap();
        assert_ne!(selected.as_ref().unwrap().token, c.token);
        drop(selected);
        for (hash, port) in [(third, 4665), (second, 4664), (first, 4663)] {
            answer(&mut stream, hash, Some(port)).await;
        }
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    let run = core.run_connected_source_batch(
        handle.source_batch(generation),
        &batch,
        first,
        Some(tx),
        Duration::from_secs(15),
        &cancel,
    );
    tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(run, serve) })
        .await
        .expect("settle outstanding replies");
    let found = rx.await.unwrap().unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].tcp_port, 4663);
    {
        let state = core.state.lock().await;
        assert_eq!(state.ed2k_server_source_last_queried.len(), 3);
        assert_eq!(state.download_source_registry.candidate_count(), 1);
        assert_eq!(
            state
                .download_source_registry
                .candidate_count_for_file(Instant::now(), first),
            1
        );
    }
    for job in [&b, &c] {
        let fresh = core
            .ed2k_transfers
            .download_job(job.token.job_id)
            .await
            .unwrap()
            .unwrap()
            .token;
        assert_ne!(fresh, job.token);
        assert!(
            core.ed2k_transfers
                .download_source_endpoints_after(fresh, 0, 10)
                .await
                .unwrap()
                .is_empty()
        );
    }
    core.disconnect_ed2k().await.unwrap();
}

#[tokio::test]
async fn ordinary_scheduler_dials_the_second_download_in_the_first_window() {
    for (count, silent) in [(2_u8, false), (15, false), (15, true)] {
        let bind = (Ipv4Addr::LOCALHOST, 0);
        let server = TcpListener::bind(bind).await.unwrap();
        let peer = TcpListener::bind(bind).await.unwrap();
        let (core, _) = server_callback::requester_core(
            "cold-source-ordinary-scheduler",
            &[server.local_addr().unwrap()],
        )
        .await;
        let jobs: Vec<_> = (1..=count).map(|byte| admit(&core, byte, 1024)).collect();
        let (wanted, target) = &jobs[1];
        assert!(core.state.lock().await.transfers.is_empty());
        let start = Instant::now();
        let mut stream = tokio::time::timeout(
            Duration::from_secs(10),
            server_callback::connect(&core, &server),
        )
        .await
        .expect("ordinary scheduler login");
        let mut requested = HashSet::new();
        let mut offer = None;
        let mut first_request = None;
        let mut answer_times = Vec::new();
        let fixture = async {
            for _ in 0..count {
                let hash = request(&mut stream, 1024).await;
                first_request.get_or_insert(start.elapsed());
                assert!(jobs.iter().any(|(candidate, _)| *candidate == hash));
                assert!(requested.insert(hash));
                if silent && hash == jobs.last().unwrap().0 {
                    continue;
                }
                let port = (hash == *wanted).then(|| peer.local_addr().unwrap().port());
                answer(&mut stream, hash, port).await;
                answer_times.push((hash.0[0], start.elapsed()));
                if port.is_some() {
                    offer = Some(start.elapsed());
                }
            }
        };
        let dial = async {
            let (mut socket, _) = peer.accept().await.unwrap();
            let elapsed = start.elapsed();
            let (protocol, opcode, _) = read_sx2_fixture_frame(&mut socket).await;
            assert_eq!((protocol, opcode), (0xE3, 0x01));
            (socket, elapsed)
        };
        let ((), (socket, dialed)) = tokio::time::timeout(Duration::from_secs(12), async {
            tokio::join!(fixture, dial)
        })
        .await
        .expect("ordinary job must reach a new source before the 15-second reply deadline");
        assert_eq!(requested.len(), usize::from(count));
        assert_eq!(answer_times.len(), usize::from(count) - usize::from(silent));
        if silent {
            // Keep the fifteenth reply outstanding through the real HELLO.
            answer(&mut stream, jobs.last().unwrap().0, None).await;
        }
        let mut found = Vec::new();
        core.merge_remembered_ed2k_sources(target.token, *wanted, &mut found)
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].tcp_port, peer.local_addr().unwrap().port());
        eprintln!(
            "automatic cold jobs={count}, silent={silent}, first GETSOURCES {:?}, repeated hash octets and replies {answer_times:?}, startup to dial {dialed:?}, reply to dial {:?}",
            first_request.unwrap(),
            dialed.saturating_sub(offer.unwrap())
        );
        drop(socket);
        core.disconnect_ed2k().await.unwrap();
    }
}

#[tokio::test]
async fn reconnect_discards_the_old_inbox_and_refunds_the_whole_unsent_frame() {
    use crate::ed2k_source_batch::ConnectedSourceWalk;
    let addr = (Ipv4Addr::LOCALHOST, 0);
    let server = TcpListener::bind(addr).await.unwrap();
    let (core, _) =
        server_callback::requester_core("cold-server-reconnect", &[server.local_addr().unwrap()])
            .await;
    let (mut stream, previous, generation) = tokio::time::timeout(Duration::from_secs(15), async {
        let stream = server_callback::connect(&core, &server).await;
        let (old, _, _, epoch) = core.connected_ed2k_search_session().await.unwrap();
        let pending = old.source_batch(epoch);
        core.disconnect_ed2k().await.unwrap();
        drop(stream);
        (
            server_callback::connect(&core, &server).await,
            pending,
            epoch,
        )
    })
    .await
    .expect("second login on the same server");
    let drained = core
        .ed2k_download_tasks
        .stop_and_drain(async { Ok(0) })
        .await;
    assert_eq!(drained.forced_task_count, 0);
    drained.checkpoint.unwrap();
    let (handle, _, flags, fresh) = core.connected_ed2k_search_session().await.unwrap();
    assert_ne!(generation, fresh);
    let (hash, job) = admit(&core, 0x71, 1024);
    let mut walk = ConnectedSourceWalk::default();
    let stop = CancellationToken::new();
    let timeout = Duration::from_secs(5);
    // Both the captured inbox and an old generation with the new inbox must
    // refuse the send. The server address alone cannot fence a reconnect.
    for stale in [previous, handle.source_batch(generation)] {
        let batch = walk
            .claim(&core, &job, hash, flags, Instant::now())
            .await
            .unwrap();
        assert_eq!(batch.targets.len(), 1);
        core.run_connected_source_batch(stale, &batch, hash, None, timeout, &stop)
            .await;
        let state = core.state.lock().await;
        assert!(state.ed2k_server_source_last_queried.is_empty());
        assert!(state.ed2k_server_source_last_frame_at.is_none());
    }
    let current = walk
        .claim(&core, &job, hash, flags, Instant::now())
        .await
        .unwrap();
    let serve = async {
        assert_eq!(request(&mut stream, 1024).await, hash);
        answer(&mut stream, hash, None).await;
    };
    let run = core.run_connected_source_batch(
        handle.source_batch(fresh),
        &current,
        hash,
        None,
        timeout,
        &stop,
    );
    tokio::time::timeout(Duration::from_secs(8), async { tokio::join!(run, serve) })
        .await
        .expect("fresh login must be able to reuse the frame");
    assert_eq!(
        core.state
            .lock()
            .await
            .ed2k_server_source_last_queried
            .len(),
        1
    );
    core.disconnect_ed2k().await.unwrap();
}

mod mixed_timing;
mod settlement;
