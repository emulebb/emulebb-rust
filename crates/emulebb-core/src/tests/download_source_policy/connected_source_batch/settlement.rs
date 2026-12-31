use super::*;
use crate::ed2k_source_batch::{
    ConnectedSourceWalk, Ed2kUdpSourceWalk, SourceDelivery, UdpSourceRequest,
    select_ed2k_udp_source_batch,
};
use emulebb_ed2k::ed2k_server::{
    Ed2kServerUdpEvidence, Ed2kServerUdpTransport, Ed2kUdpSourceSearchResult,
};
use emulebb_metadata::{DownloadDiscoverySource as Origin, JobToken};

async fn retire(core: &EmulebbCore, b: &DownloadSourceTarget, replace: bool) -> JobToken {
    let fresh = if replace {
        assert!(
            core.ed2k_transfers
                .remove_download_job(b.token.job_id, false, None)
                .await
                .unwrap()
        );
        let hash = b.hash.parse::<Ed2kHash>().unwrap();
        admit(core, hash.0[0], b.size_bytes).1.token
    } else {
        assert!(
            core.ed2k_transfers
                .stop_download_job(b.token, None)
                .await
                .unwrap()
        );
        core.metadata_store
            .download_job(b.token.job_id)
            .unwrap()
            .unwrap()
            .token
    };
    assert_ne!(fresh, b.token);
    fresh
}

async fn check_siblings(
    core: &EmulebbCore,
    targets: [&DownloadSourceTarget; 3],
    b_current: JobToken,
    origin: Origin,
    primary: &[Ed2kFoundSource],
) {
    let [a, b, c] = targets;
    let first = a.hash.parse::<Ed2kHash>().unwrap();
    assert_eq!(primary.len(), 1);
    assert_eq!(primary[0].file_hash, first);
    // The initiating job persists only after the supplement has been merged.
    assert!(
        core.ed2k_transfers
            .remember_discovered_sources(
                a.token,
                first,
                primary,
                |_| Some(origin),
                &CancellationToken::new(),
            )
            .await
            .unwrap()
    );
    for (job, port) in [(a, 4663), (c, 4665)] {
        let hash = job.hash.parse().unwrap();
        let mut found = Vec::new();
        core.merge_remembered_ed2k_sources(job.token, hash, &mut found)
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].tcp_port, port);
        assert!(found[0].is_direct_dialable());
        let page = core
            .metadata_store
            .download_job_sources_after(job.token, 0, 4)
            .unwrap();
        assert_eq!(page.sources[0].discovery_source, Some(origin));
        assert_eq!(
            core.state
                .lock()
                .await
                .download_source_registry
                .candidate_count_for_file(Instant::now(), hash),
            1
        );
    }
    assert!(
        core.metadata_store
            .download_job_sources_after(b_current, 0, 4)
            .unwrap()
            .sources
            .is_empty()
    );
    assert_eq!(
        core.state
            .lock()
            .await
            .download_source_registry
            .candidate_count_for_file(Instant::now(), b.hash.parse().unwrap()),
        0
    );
}

#[tokio::test]
async fn tcp_dispatch_settles_valid_siblings_around_a_retired_target() {
    for replace in [false, true] {
        let (core, mut stream) = connected_without_scheduler().await;
        let (first, a) = admit(&core, 0x71, 1024);
        let (second, b) = admit(&core, 0x72, 1024);
        let (third, c) = admit(&core, 0x73, 1024);
        let _b = core.download_attempts.try_prepare(b.token, second).unwrap();
        let _c = core.download_attempts.try_prepare(c.token, third).unwrap();
        let (handle, _, flags, generation) = core.connected_ed2k_search_session().await.unwrap();
        let batch = ConnectedSourceWalk::default()
            .claim(&core, &a, first, flags, Instant::now())
            .await
            .unwrap();
        assert_eq!(batch.targets.len(), 3);
        let serve = async {
            for hash in [first, second, third] {
                assert_eq!(request(&mut stream, 1024).await, hash);
            }
            let fresh = retire(&core, &b, replace).await;
            let mut responses = [(first, 4663), (second, 4664), (third, 4665)];
            if replace {
                responses.reverse();
            }
            for (hash, port) in responses {
                answer(&mut stream, hash, Some(port)).await;
            }
            fresh
        };
        let (send, receive) = tokio::sync::oneshot::channel();
        let cancel = CancellationToken::new();
        let run = core.run_connected_source_batch(
            handle.source_batch(generation),
            &batch,
            first,
            Some(send),
            Duration::from_secs(15),
            &cancel,
        );
        let ((), fresh) =
            tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(run, serve) })
                .await
                .expect("sent siblings must settle independently");
        let primary = receive.await.unwrap().unwrap();
        check_siblings(&core, [&a, &b, &c], fresh, Origin::ServerTcp, &primary).await;
        assert_eq!(
            core.state
                .lock()
                .await
                .ed2k_server_source_last_queried
                .len(),
            3
        );
        core.disconnect_ed2k().await.unwrap();
    }
}

#[tokio::test]
async fn stopping_the_requester_keeps_sent_tcp_siblings_and_their_cooldowns() {
    let (core, mut stream) = connected_without_scheduler().await;
    core.ed2k_download_tasks.start();
    let (first, a) = admit(&core, 0x81, 1024);
    let (second, b) = admit(&core, 0x82, 1024);
    let (third, c) = admit(&core, 0x83, 1024);
    let owner = core.download_attempts.try_prepare(a.token, first).unwrap();
    let _b = core.download_attempts.try_prepare(b.token, second).unwrap();
    // C remains cold and should receive only the durable update.
    let (handle, _, flags, generation) = core.connected_ed2k_search_session().await.unwrap();
    let cancel = owner.cancellation();
    let lookup = core.connected_source_results(
        handle.source_batch(generation),
        flags,
        &a,
        first,
        Duration::from_secs(15),
        &cancel,
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        let stop = async {
            for hash in [first, second, third] {
                assert_eq!(request(&mut stream, 1024).await, hash);
            }
            core.stop_download(a.token.job_id).await.unwrap();
        };
        let (found, ()) = tokio::join!(lookup, stop);
        assert!(cancel.is_cancelled());
        assert!(found.unwrap().is_empty());
        // No one has replied yet. The requester must be free to retire.
        for (hash, port) in [(third, 4665), (first, 4663), (second, 4664)] {
            answer(&mut stream, hash, Some(port)).await;
        }
        drop(core.ed2k_connected_source_walk.lock().await);
    })
    .await
    .expect("stopped requester must not wait for or consume siblings' replies");
    for (job, port) in [(&b, 4664), (&c, 4665)] {
        let page = core
            .metadata_store
            .download_job_sources_after(job.token, 0, 4)
            .unwrap();
        assert_eq!(page.sources.len(), 1);
        assert_eq!(page.sources[0].source.tcp_port, port);
        assert_eq!(page.sources[0].discovery_source, Some(Origin::ServerTcp));
    }
    let stopped = core
        .metadata_store
        .download_job(a.token.job_id)
        .unwrap()
        .unwrap();
    assert!(
        core.metadata_store
            .download_job_sources_after(stopped.token, 0, 4)
            .unwrap()
            .sources
            .is_empty()
    );
    {
        let state = core.state.lock().await;
        assert_eq!(state.ed2k_server_source_last_queried.len(), 3);
        for (hash, expected) in [(first, 0), (second, 1), (third, 0)] {
            assert_eq!(
                state
                    .download_source_registry
                    .candidate_count_for_file(Instant::now(), hash),
                expected
            );
        }
    }
    core.disconnect_ed2k().await.unwrap();
}

#[tokio::test]
async fn paced_udp_walk_rechecks_sibling_generation_and_charges_only_sent_hashes() {
    for change in ["stop", "remove", "replace", "stop-after-send"] {
        let (core, _stream) = connected_without_scheduler().await;
        core.ed2k_download_tasks.start();
        let (server, udp) = server_callback::owner_listeners().await;
        let mut config = core.admitted_ed2k_network().unwrap().ed2k.clone();
        config.server_endpoints = vec![server.local_addr().unwrap().to_string()];
        config.server_entries.clear();
        let [first, second, third] = [0x51, 0x52, 0x53].map(|byte| Ed2kHash([byte; 16]));
        let [a, b, c] = [first, second, third].map(|hash| {
            crate::tests::a4af_test_transfer_with_size(&core, hash, "downloading", 1024)
        });
        let owner = core
            .download_attempts
            .try_prepare(a.job_token(), first)
            .unwrap();
        let current = DownloadSourceTarget::from(&a);
        let sibling = DownloadSourceTarget::from(&b);
        let mut walk = Arc::clone(&core.ed2k_udp_source_walk).lock_owned().await;
        let batch = {
            let mut state = core.state.lock().await;
            state
                .transfers
                .extend([(first, a), (second, b), (third, c)]);
            select_ed2k_udp_source_batch(&mut walk, &state, &current, first, 0, Instant::now())
        };
        assert_eq!(
            batch
                .targets
                .iter()
                .map(|t| t.file_hash)
                .collect::<Vec<_>>(),
            [first, second, third]
        );
        let cancel = owner.cancellation();
        let lookup = core.udp_source_results(
            config,
            None,
            walk,
            batch,
            UdpSourceRequest {
                hash: first,
                cancel: cancel.clone(),
                delivery: SourceDelivery::Merged,
            },
        );
        let sent_b = change == "stop-after-send";
        let control = async {
            // A legacy server takes one hash per packet. Leave the captured
            // transfer projection unchanged to exercise the durable job fence.
            mixed_timing::source_request(&udp, first).await;
            if sent_b {
                mixed_timing::source_request(&udp, second).await;
            }
            if change == "remove" {
                assert!(
                    core.ed2k_transfers
                        .remove_download_job(sibling.token.job_id, false, None)
                        .await
                        .unwrap()
                );
            } else {
                retire(&core, &sibling, change == "replace").await;
            }
            mixed_timing::source_request(&udp, third).await;
            cancel.cancel();
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(lookup, control)
        })
        .await
        .expect("valid siblings must progress across the paced gap");
        assert!(result.unwrap().is_empty());
        let report = core
            .ed2k_download_tasks
            .stop_and_drain(async { Ok(0) })
            .await;
        assert_eq!(report.forced_task_count, 0);
        {
            let mut walk = core.ed2k_udp_source_walk.try_lock().unwrap();
            let state = core.state.lock().await;
            let due =
                select_ed2k_udp_source_batch(&mut walk, &state, &current, first, 0, Instant::now());
            let hashes = due.targets.iter().map(|t| t.file_hash).collect::<Vec<_>>();
            assert_eq!(
                hashes,
                if sent_b { vec![] } else { vec![second] },
                "{change}"
            );
        }
        core.disconnect_ed2k().await.unwrap();
    }
}

#[tokio::test]
async fn stopped_udp_requester_keeps_only_sent_siblings_until_network_shutdown() {
    use crate::ed2k_source_batch::Ed2kUdpSourceBatch;
    use emulebb_ed2k::ed2k_server::Ed2kUdpSourceBatchTarget;
    for shutdown in [true, false] {
        let (core, _stream) = connected_without_scheduler().await;
        core.ed2k_download_tasks.start();
        let (server, udp) = server_callback::owner_listeners().await;
        let mut config = core.admitted_ed2k_network().unwrap().ed2k.clone();
        config.server_endpoints = vec![server.local_addr().unwrap().to_string()];
        config.server_entries.clear();
        let (first, a) = admit(&core, 0x91, 1024);
        let (second, b) = admit(&core, 0x92, 1024);
        let owner = core.download_attempts.try_prepare(a.token, first).unwrap();
        let _b = core.download_attempts.try_prepare(b.token, second).unwrap();
        // Legacy UDP sends one hash per datagram. Stop between B and A.
        let batch = Ed2kUdpSourceBatch {
            targets: [second, first]
                .map(|file_hash| Ed2kUdpSourceBatchTarget {
                    file_hash,
                    file_size: 1024,
                })
                .to_vec(),
            transfers: [(first, a.clone()), (second, b.clone())].into(),
        };
        let cancel = owner.cancellation();
        let walk = std::sync::Arc::clone(&core.ed2k_udp_source_walk)
            .lock_owned()
            .await;
        let lookup = core.udp_source_results(
            config,
            None,
            walk,
            batch,
            UdpSourceRequest {
                hash: first,
                cancel: cancel.clone(),
                delivery: SourceDelivery::Merged,
            },
        );
        let mut packet = [0; 128];
        let from = tokio::time::timeout(Duration::from_secs(5), async {
            let stop = async {
                let (n, from) = udp.recv_from(&mut packet).await.unwrap();
                assert_eq!(&packet[..2], &[0xe3, 0x9a]);
                assert_eq!(&packet[2..n], &second.0);
                cancel.cancel();
                from
            };
            let (result, from) = tokio::join!(lookup, stop);
            assert!(result.unwrap().is_empty());
            from
        })
        .await
        .expect("initiator must retire before the UDP reply deadline");
        if shutdown {
            let report = core
                .ed2k_download_tasks
                .stop_and_drain(async { Ok(0) })
                .await;
            assert_eq!(report.forced_task_count, 0);
            assert!(core.ed2k_download_tasks.is_empty());
        } else {
            let mut reply = vec![0xe3, 0x9b];
            reply.extend(second.0);
            reply.extend([1, 127, 0, 0, 1]);
            reply.extend(4664_u16.to_le_bytes());
            udp.send_to(&reply, from).await.unwrap();
            tokio::time::timeout(Duration::from_secs(25), async {
                tokio::select! {
                    res = udp.recv_from(&mut packet) => panic!("write after stop: {res:?}"),
                    walk = core.ed2k_udp_source_walk.lock() => drop(walk),
                }
                loop {
                    let page = core
                        .metadata_store
                        .download_job_sources_after(b.token, 0, 4)
                        .unwrap();
                    if !page.sources.is_empty() {
                        assert_eq!(page.sources.len(), 1);
                        assert_eq!(page.sources[0].source.tcp_port, 4664);
                        assert_eq!(page.sources[0].discovery_source, Some(Origin::ServerUdp));
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("sent UDP sibling must retain its reply window");
        }
        {
            let mut walk = core.ed2k_udp_source_walk.try_lock().unwrap();
            let state = core.state.lock().await;
            let still_due =
                select_ed2k_udp_source_batch(&mut walk, &state, &a, first, 0, Instant::now());
            assert_eq!(still_due.targets.len(), 1);
            assert_eq!(still_due.targets[0].file_hash, first);
            assert!(
                select_ed2k_udp_source_batch(&mut walk, &state, &b, second, 0, Instant::now())
                    .targets
                    .is_empty()
            );
        }
        core.disconnect_ed2k().await.unwrap();
    }
}

fn udp_result(hash: Ed2kHash, port: u16) -> (Ed2kHash, Vec<Ed2kUdpSourceSearchResult>) {
    let server = "198.51.100.1:4661".parse().unwrap();
    let mut source = direct_test_source(hash, Ipv4Addr::new(192, 0, 2, 7), port);
    source.source_server = Some(server);
    (
        hash,
        vec![Ed2kUdpSourceSearchResult {
            server_endpoint: server,
            evidence: Ed2kServerUdpEvidence::new(
                u64::from(port),
                Ed2kServerUdpTransport::Plaintext,
                "198.51.100.1:4665".parse().unwrap(),
            ),
            request_opcode: 0x94,
            response_opcode: 0x9b,
            sources: vec![source],
        }],
    )
}

#[tokio::test]
async fn udp_dispatch_skips_retired_and_failed_jobs_without_losing_other_answers() {
    for scenario in ["pause", "replace", "storage"] {
        let root = unique_runtime_dir("udp-batch-settlement");
        let network = test_network_config_with_store(
            &root,
            KadLocalStoreConfig::default(),
            SnoopQueueConfig::default(),
        );
        let database = root.join("metadata.sqlite");
        let core = EmulebbCore::new("test", FileIndex::open(&database).unwrap(), &root).unwrap();
        let [first, second, third] =
            [0x61, 0x62, 0x63].map(|byte| Ed2kHash::from_bytes([byte; 16]));
        let [a, b, c] = [first, second, third].map(|hash| {
            crate::tests::a4af_test_transfer_with_size(&core, hash, "downloading", 1024)
        });
        let target = DownloadSourceTarget::from(&a);
        let _b = core
            .download_attempts
            .try_prepare(b.job_token(), second)
            .unwrap();
        let _c = core
            .download_attempts
            .try_prepare(c.job_token(), third)
            .unwrap();
        let mut walk = Ed2kUdpSourceWalk::default();
        let sent = Instant::now();
        let batch = {
            let mut state = core.state.lock().await;
            state
                .transfers
                .extend([(first, a), (second, b), (third, c)]);
            select_ed2k_udp_source_batch(&mut walk, &state, &target, first, 0, sent)
        };
        let hashes: Vec<_> = batch.targets.iter().map(|entry| entry.file_hash).collect();
        assert_eq!(hashes, [first, second, third]);
        walk.record_send(&hashes, sent);
        let b = &batch.transfers[&second];
        let current = if scenario == "storage" {
            rusqlite::Connection::open(&database)
                .unwrap()
                .execute_batch(
                    "CREATE TRIGGER reject_sibling BEFORE INSERT ON download_job_sources
                 WHEN NEW.tcp_port=4664 BEGIN SELECT RAISE(ABORT,'sibling storage failure'); END;",
                )
                .unwrap();
            // A real write error reaches the initiating writer. The sibling
            // loop isolates and reports the same failure for this target.
            let failed = direct_test_source(second, Ipv4Addr::new(192, 0, 2, 7), 4664);
            let error = core
                .ed2k_transfers
                .remember_discovered_sources(
                    b.token,
                    second,
                    &[failed],
                    |_| Some(Origin::ServerUdp),
                    &CancellationToken::new(),
                )
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains("sibling storage failure"),
                "{error:#}"
            );
            b.token
        } else {
            retire(&core, b, scenario == "replace").await
        };
        let mut replies = [
            udp_result(second, 4664),
            udp_result(first, 4663),
            udp_result(third, 4665),
        ];
        if scenario == "replace" {
            replies.reverse();
        }
        let (tx, rx) = tokio::sync::mpsc::channel(3);
        for (hash, rows) in replies {
            for row in rows {
                tx.try_send((hash, row)).unwrap();
            }
        }
        drop(tx);
        let mut request = UdpSourceRequest {
            hash: first,
            cancel: CancellationToken::new(),
            delivery: SourceDelivery::Merged,
        };
        let primary = core
            .apply_udp_source_results(
                &network,
                &batch,
                &mut request,
                rx,
                &CancellationToken::new(),
            )
            .await
            .unwrap();
        check_siblings(
            &core,
            [&target, b, &batch.transfers[&third]],
            current,
            Origin::ServerUdp,
            &primary,
        )
        .await;
        let state = core.state.lock().await;
        assert!(
            select_ed2k_udp_source_batch(&mut walk, &state, &target, first, 0, sent,)
                .targets
                .is_empty()
        );
    }
}
