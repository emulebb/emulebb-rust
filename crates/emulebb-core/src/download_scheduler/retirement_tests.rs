use super::*;
use crate::{DownloadCreate, DownloadCreateSource};
use emulebb_index::FileIndex;
use emulebb_metadata::{DownloadIntent, JobToken};
use std::{net::Ipv4Addr, sync::atomic::Ordering};

async fn admitted() -> (EmulebbCore, DownloadAttemptGuard, JobToken) {
    let core =
        EmulebbCore::new_in_memory("test", emulebb_index::FileIndex::in_memory().unwrap()).unwrap();
    let (_, created) = core
        .create_download(DownloadCreate {
            source: DownloadCreateSource::Content {
                hash: "56565656565656565656565656565656".into(),
                name: "Sample.bin".into(),
                size_bytes: Some(16),
            },
            category: None,
            intent: DownloadIntent::Started,
            redownload: false,
        })
        .await
        .unwrap();
    let id = created.id;
    drop(created);
    let job = core.ed2k_transfers.download_job(id).await.unwrap().unwrap();
    let guard = core
        .download_attempts
        .try_enter(job.token, job.file_hash.parse().unwrap())
        .unwrap();
    let token = job.token;
    drop(job);
    (core, guard, token)
}

#[tokio::test(start_paused = true)]
async fn late_file_offer_releases_stalled_storage_without_marking_a_disk_wait() {
    use crate::download_attempts::HandoffRequest;
    use tokio::{sync::oneshot, time::Instant};

    for abandon in [false, true] {
        let (core, guard, token) = admitted().await;
        let hash = guard.hash();
        let held = core.download_attempts.storage_admission.lock().await;
        let (admitted, receipt) = oneshot::channel();
        let (_claim, claimed) = oneshot::channel();
        let (_ticks, clock) = watch::channel(());
        let started = Instant::now();
        let budget = Duration::from_millis(200);
        let request = HandoffRequest {
            token,
            hash,
            remaining: 16,
            deadline: started + budget,
            admitted,
            claimed,
        };
        let selected = core.run_selected_download(
            guard,
            DownloadPreparation::Handoff(Box::new(request)),
            clock,
            CancellationToken::new(),
        );
        let cancel_after = Duration::from_millis(20);
        let observer = async {
            if abandon {
                tokio::time::sleep(cancel_after).await;
                assert_eq!(core.download_attempts.resource_stats().active, 1);
                drop(receipt);
            } else {
                assert!(receipt.await.is_err(), "no loan without a storage owner");
            }
        };
        tokio::join!(selected, observer);
        assert_eq!(
            started.elapsed(),
            if abandon { cancel_after } else { budget }
        );
        drop(held);
        assert_eq!(core.download_attempts.resource_stats().active, 0);
        assert!(core.download_attempts.storage_reservations().is_empty());
        let job = core
            .ed2k_transfers
            .download_job(token.job_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(job.token, token);
        assert_eq!(job.intent, DownloadIntent::Started);
        assert!(job.storage.is_none() && job.storage_failure.is_none());
        drop(job);
        let next = core.download_attempts.try_prepare(token, hash).unwrap();
        assert!(!next.was_waiting_for_storage());
    }
}

async fn prepared() -> (EmulebbCore, DownloadAttemptGuard, JobToken) {
    let (core, mut guard, token) = admitted().await;
    let started = core
        .ed2k_transfers
        .begin_download_job_execution(token, Some(&core.transfer_root))
        .await
        .unwrap();
    let job = started.as_ref().unwrap();
    let selected = emulebb_ed2k::ed2k_transfer::new_transfer_job(
        job.token,
        job.file_hash.parse().unwrap(),
        job.display_name.clone(),
        job.expected_size_bytes.unwrap(),
    );
    assert!(guard.rebind(job.token));
    let token = job.token;
    drop(started);
    drop(core.ed2k_transfers.ensure_job(&selected).await.unwrap());
    (core, guard, token)
}

#[tokio::test]
async fn idle_retirement_releases_peers_but_preserves_only_the_continuing_jobs_nnp_delay() {
    let (core, guard, token) = prepared().await;
    let hash = guard.hash();
    let held = crate::tests::direct_test_source(hash, Ipv4Addr::LOCALHOST, 41001);
    let busy = crate::tests::direct_test_source(hash, Ipv4Addr::LOCALHOST, 41002);
    core.register_download_source_candidates(hash, &[held.clone(), busy.clone()])
        .await;
    let (sources, _, _) = core
        .acquire_direct_download_source_leases(token, hash, std::slice::from_ref(&busy))
        .await;
    assert_eq!(sources.len(), 1);
    let now = std::time::Instant::now();
    {
        let mut state = core.state.lock().await;
        let registry = &mut state.download_source_registry;
        assert!(registry.mark_no_needed_parts(now, &held, hash, token.job_id));
        assert!(registry.try_nnp_purge(now, token.job_id));
    }
    let (_ticks, mut clock) = watch::channel(());
    let next = core
        .retire_download_selection(&guard, &mut clock, &CancellationToken::new())
        .await
        .unwrap();
    drop(guard);
    assert_eq!(next.job_id, token.job_id);
    assert_ne!(next.generation, token.generation);
    core.register_download_source_candidates(hash, std::slice::from_ref(&held))
        .await;
    let mut state = core.state.lock().await;
    assert!(state.active_download_peer_endpoints.is_empty());
    let registry = &mut state.download_source_registry;
    assert_eq!(registry.leased_peer_count(), 0);
    assert!(!registry.try_nnp_purge(now + Duration::from_secs(39), next.job_id));
    let cooldown = Duration::from_secs(20 * 60);
    for minutes in [20, 57] {
        let at = now + Duration::from_secs(minutes * 60);
        registry.prune_stale_candidates(at);
        assert_eq!(
            registry.endpoint_retry_delay(at, cooldown, &held, hash, next.job_id),
            Some(Duration::from_secs((58 - minutes) * 60))
        );
        assert!(
            registry
                .lease_best_for_file(at, cooldown, &held, hash, next.job_id)
                .is_none()
        );
    }
    let deadline = now + Duration::from_secs(58 * 60);
    registry.prune_stale_candidates(deadline);
    assert_eq!(registry.nnp_source_count(deadline), 0);
    assert!(
        registry
            .lease_best_for_file(deadline, cooldown, &held, hash, next.job_id)
            .is_some()
    );
}

#[tokio::test]
async fn removing_an_idle_job_drops_its_nnp_history_before_readding_the_same_hash() {
    let (core, guard, token) = prepared().await;
    let hash = guard.hash();
    let source = crate::tests::direct_test_source(hash, Ipv4Addr::LOCALHOST, 41003);
    core.register_download_source_candidates(hash, std::slice::from_ref(&source))
        .await;
    assert_eq!(
        core.hold_no_needed_parts_sources(token, hash, std::slice::from_ref(&source))
            .await,
        1
    );
    let (_ticks, mut clock) = watch::channel(());
    core.retire_download_selection(&guard, &mut clock, &CancellationToken::new())
        .await
        .unwrap();
    drop(guard);
    assert_eq!(
        core.state
            .lock()
            .await
            .download_source_registry
            .nnp_source_count(std::time::Instant::now()),
        1
    );
    core.remove_download(token.job_id, false).await.unwrap();
    assert_eq!(
        core.state
            .lock()
            .await
            .download_source_registry
            .nnp_source_count(std::time::Instant::now()),
        0
    );
    let (_, created) = core
        .create_download(DownloadCreate {
            source: DownloadCreateSource::Content {
                hash: hash.to_string(),
                name: "Sample.bin".into(),
                size_bytes: Some(16),
            },
            category: None,
            intent: DownloadIntent::Started,
            redownload: true,
        })
        .await
        .unwrap();
    assert_ne!(created.id, token.job_id);
    core.register_download_source_candidates(hash, std::slice::from_ref(&source))
        .await;
    let mut state = core.state.lock().await;
    assert!(
        state
            .download_source_registry
            .lease_best_for_file(
                std::time::Instant::now(),
                Duration::ZERO,
                &source,
                hash,
                created.id
            )
            .is_some()
    );
}

#[tokio::test(start_paused = true)]
async fn missing_allocation_waits_for_original_storage_without_overriding_stop() {
    for stop in [false, true] {
        let (core, guard, token) = prepared().await;
        let hash = guard.hash();
        let (_ticks, mut clock) = watch::channel(());
        let shutdown = CancellationToken::new();
        let mut next = core
            .retire_download_selection(&guard, &mut clock, &shutdown)
            .await
            .unwrap();
        drop(guard);
        let allocation = core
            .ed2k_transfers
            .download_job(token.job_id)
            .await
            .unwrap()
            .unwrap()
            .storage
            .clone()
            .unwrap();
        assert!(allocation.identity.is_some());
        let parked = allocation.path.with_extension("detached");
        std::fs::rename(&allocation.path, &parked).unwrap();
        for foreign in [false, true] {
            if foreign {
                // A replacement path, even with copied authority markers,
                // must not receive writes or acquire the old job.
                std::fs::create_dir(&allocation.path).unwrap();
                for entry in std::fs::read_dir(&parked).unwrap() {
                    let entry = entry.unwrap();
                    if entry.file_type().unwrap().is_file() {
                        std::fs::copy(entry.path(), allocation.path.join(entry.file_name()))
                            .unwrap();
                    }
                }
            }
            let guard = core.download_attempts.try_prepare(next, hash).unwrap();
            assert_eq!(guard.was_waiting_for_storage(), foreign);
            if foreign {
                // Ordinary partial transfers check readiness before dialing.
                // An unrelated mount with ample space must not clear the wait.
                assert_eq!(
                    core.check_download_storage_space(&guard, &shutdown)
                        .await
                        .unwrap(),
                    DownloadStorageCapacity::Waiting
                );
                assert!(guard.was_waiting_for_storage());
            }
            core.run_selected_download(
                guard,
                DownloadPreparation::Finalization,
                clock.clone(),
                shutdown.clone(),
            )
            .await;
            let job = core
                .ed2k_transfers
                .download_job(token.job_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(job.intent, DownloadIntent::Started);
            assert!(
                job.storage_failure.is_none(),
                "a missing owned volume should remain retryable"
            );
            assert_eq!(job.storage.as_ref(), Some(&allocation));
            if foreign {
                assert_eq!(
                    job.token, next,
                    "a retry on foreign storage should perform no begin or end write"
                );
            } else {
                assert!(job.token.generation > next.generation);
            }
            next = job.token;
            drop(job);
            assert!(
                core.download_attempts
                    .resource_waiting_jobs()
                    .contains(&next)
            );
            assert!(matches!(
                core.download_attempts.try_prepare(next, hash),
                Err(AdmissionDenied::Busy)
            ));
            assert!(core.download_attempts.snapshot().is_empty());
            tokio::time::advance(Duration::from_secs(5)).await;
        }
        if stop {
            assert_eq!(
                core.stop_download(token.job_id).await.unwrap(),
                crate::DownloadChange::Changed
            );
        }
        std::fs::rename(
            &allocation.path,
            allocation.path.with_extension("replacement"),
        )
        .unwrap();
        std::fs::rename(&parked, &allocation.path).unwrap();
        let selected = core.select_download_execution(token.job_id).await.unwrap();
        if stop {
            assert!(selected.is_none());
        } else {
            let (guard, _) = selected.unwrap();
            assert_ne!(guard.token(), next);
            core.retire_download_selection(&guard, &mut clock, &shutdown)
                .await
                .unwrap();
        }
        let job = core
            .ed2k_transfers
            .download_job(token.job_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(job.storage.as_ref(), Some(&allocation));
        assert_eq!(
            job.intent,
            if stop {
                DownloadIntent::Stopped
            } else {
                DownloadIntent::Started
            }
        );
        assert!(job.storage_failure.is_none());
    }
}

#[tokio::test]
async fn unsuccessful_hydration_retires_begun_execution_and_only_faults_storage_errors() {
    use emulebb_ed2k::ed2k_transfer::LocalMutationError;
    for case in 0..4 {
        let (core, guard, token) = prepared().await;
        let result = match case {
            0 => Ok(None),
            1 => Err(LocalMutationError::Busy.into()),
            2 => Err(LocalMutationError::Closing.into()),
            _ => Err(anyhow::anyhow!("synthetic storage preparation failure")),
        };
        let before = core.download_attempts.available();
        let (_ticks, mut clock) = watch::channel(());
        assert!(
            core.finish_download_hydration(&guard, result, &mut clock, &CancellationToken::new())
                .await
                .is_none()
        );
        assert!(guard.cancellation().is_cancelled());
        assert_eq!(
            core.download_attempts.available(),
            before,
            "cleanup retains ownership until the guard drops"
        );
        let current = core
            .ed2k_transfers
            .download_job(token.job_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(current.intent, DownloadIntent::Started);
        assert!(current.token.generation > token.generation);
        if case == 3 {
            assert_eq!(
                current.storage_failure.as_ref().unwrap().code(),
                "STORAGE_PREPARATION_FAILED"
            );
            assert!(
                core.ed2k_transfers
                    .download_jobs_after(None, 1, true)
                    .await
                    .unwrap()
                    .is_empty()
            );
        } else {
            assert!(current.storage_failure.is_none());
            assert_eq!(
                core.ed2k_transfers
                    .download_jobs_after(None, 1, true)
                    .await
                    .unwrap()
                    .len(),
                1
            );
        }
        drop(current);
        assert!(
            core.ed2k_transfers
                .manifest_optional(token)
                .await
                .unwrap()
                .is_none(),
            "old cache backing must be retired"
        );
        drop(guard);
        assert_eq!(core.download_attempts.available().0, before.0 + 1);
    }
}

#[tokio::test]
async fn successful_hydration_keeps_native_execution_and_attempt_owned() {
    let (core, guard, token) = prepared().await;
    let manifest = core.ed2k_transfers.manifest(token).await.unwrap();
    let transfer = core
        .transfer_from_manifest(&manifest, "downloading")
        .unwrap();
    drop(manifest);
    let (_ticks, mut clock) = watch::channel(());
    let shutdown = CancellationToken::new();
    assert!(
        core.finish_download_hydration(&guard, Ok(Some(transfer)), &mut clock, &shutdown)
            .await
            .is_some()
    );
    assert!(!guard.cancellation().is_cancelled());
    assert!(core.download_attempts.owns(token));
    assert_eq!(
        core.ed2k_transfers
            .download_job(token.job_id)
            .await
            .unwrap()
            .unwrap()
            .token,
        token
    );
    assert!(
        core.ed2k_transfers
            .manifest_optional(token)
            .await
            .unwrap()
            .is_some()
    );
    core.retire_download_selection(&guard, &mut clock, &shutdown)
        .await;
    assert!(
        core.ed2k_transfers
            .manifest_optional(token)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn local_hydration_busy_keeps_one_execution_and_lease_until_retry_or_cancellation() {
    for action in 0..4 {
        let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
        let (_, created) = core
            .create_download(DownloadCreate {
                source: DownloadCreateSource::Content {
                    hash: "95959595959595959595959595959595".into(),
                    name: "Sample.bin".into(),
                    size_bytes: Some(16),
                },
                category: None,
                intent: emulebb_metadata::DownloadIntent::Started,
                redownload: false,
            })
            .await
            .unwrap();
        let id = created.id;
        drop(created);
        let job = core.ed2k_transfers.download_job(id).await.unwrap().unwrap();
        let original = job.token;
        let mut guard = core
            .download_attempts
            .try_prepare(original, job.file_hash.parse().unwrap())
            .unwrap();
        drop(job);
        let endpoint = (Ipv4Addr::LOCALHOST, 41010);
        let source = crate::tests::direct_test_source(guard.hash(), endpoint.0, endpoint.1);
        let file = guard.hash();
        let now = std::time::Instant::now();
        let mut state = core.state.lock().await;
        state.download_source_registry.add_candidate(
            now,
            crate::download_source_registry::DownloadSourceCandidate {
                file_hash: file,
                source: source.clone(),
                last_seen: now,
            },
        );
        assert!(
            state
                .download_source_registry
                .lease_best_for_file(now, Duration::from_secs(1200), &source, file, id)
                .is_some()
        );
        let lease = state
            .download_source_registry
            .source_lease_id(&source, file)
            .unwrap();
        state
            .active_download_peer_endpoints
            .insert(endpoint, original);
        drop(state);
        let mut reservation = crate::download_preparation::PreparedSourceReservation {
            source,
            token: original,
            hash: guard.hash(),
            lease,
        };
        let baseline = core
            .ed2k_transfers
            .download_resource_snapshot()
            .resident_bytes;
        core.download_hydration_busy.store(true, Ordering::Release);
        let cancel = guard.cancellation();
        let shutdown = CancellationToken::new();
        let (ticks, mut clock) = tokio::sync::watch::channel(());
        let deadline =
            tokio::time::Instant::now() + Duration::from_secs(if action == 3 { 1 } else { 5 });
        let hydration = core.wait_for_download_hydration(
            &mut guard,
            Some(&mut reservation),
            Some(deadline),
            &mut clock,
            &shutdown,
        );
        let release = async {
            while core.download_hydration_busy.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
            let current = core.ed2k_transfers.download_job(id).await.unwrap().unwrap();
            assert_eq!(current.token.generation, original.generation + 1);
            assert!(
                current
                    .storage
                    .as_ref()
                    .is_some_and(|storage| storage.identity.is_none() && !storage.path.exists())
            );
            assert!(current.storage_failure.is_none());
            assert_eq!(
                core.state
                    .lock()
                    .await
                    .active_download_peer_endpoints
                    .get(&endpoint),
                Some(&current.token)
            );
            assert!(
                core.category_mutation_gate.try_lock().is_ok(),
                "capacity waits must not hold the category gate"
            );
            let token = current.token;
            drop(current);
            assert_eq!(
                core.ed2k_transfers
                    .download_resource_snapshot()
                    .resident_bytes,
                baseline,
                "Busy was injected before manifest/storage hydration"
            );

            match action {
                0 => {
                    ticks.send_replace(());
                }
                1 => cancel.cancel(),
                2 => shutdown.cancel(),
                _ => {}
            }
            token
        };
        let (result, selected_token) = tokio::time::timeout(Duration::from_secs(6), async {
            tokio::join!(hydration, release)
        })
        .await
        .unwrap();
        let result = result.unwrap();
        assert_eq!(reservation.token, selected_token);
        assert_eq!(result.is_some(), action == 0);
        assert_eq!(
            guard.token(),
            selected_token,
            "local retries cannot begin another generation"
        );
        let current = core.ed2k_transfers.download_job(id).await.unwrap().unwrap();
        assert_eq!(current.token, selected_token);
        assert!(current.storage_failure.is_none());
        if action == 0 {
            assert!(
                current
                    .storage
                    .as_ref()
                    .is_some_and(|storage| storage.identity.is_some() && storage.path.exists())
            );
        }
        drop(current);
        core.settle_source_reservation(&reservation, true, None)
            .await;
        core.retire_download_selection(&guard, &mut clock, &shutdown)
            .await;
        assert!(
            !core
                .state
                .lock()
                .await
                .active_download_peer_endpoints
                .contains_key(&endpoint)
        );
    }
}

#[tokio::test(start_paused = true)]
async fn late_file_offer_does_not_queue_after_the_download_limit_drops() {
    use tokio::sync::oneshot;

    let (core, target, token) = admitted().await;
    let hash = target.hash();
    drop(target);
    let attempts = &core.download_attempts;
    attempts.apply_concurrency_limit(Some(2));
    let donor = attempts
        .try_enter(
            JobToken {
                job_id: JobId::new(42).unwrap(),
                generation: 1,
            },
            Ed2kHash::from_bytes([42; 16]),
        )
        .unwrap();
    assert_eq!(donor.reserve_storage(), Some(false));
    let (admitted, mut receipt) = oneshot::channel();
    let (_claim, claimed) = oneshot::channel();
    let offer = HandoffRequest {
        token,
        hash,
        remaining: 16,
        deadline: tokio::time::Instant::now() + Duration::from_millis(200),
        admitted,
        claimed,
    };
    assert!(attempts.request_handoff(donor.token(), offer).await);
    let mut ready = Vec::new();
    core.collect_handoff_requests(&mut ready);
    assert_eq!(ready.len(), 1);
    assert_eq!(attempts.resource_stats().preparing, 1);

    // The donor still owns the socket. The target has no right to wait
    // for a slot while the donor is active at the new limit.
    attempts.apply_concurrency_limit(Some(1));
    let (_ticks, clock) = watch::channel(());
    let mut workers = JoinSet::new();
    let mut last = None;
    core.admit_ready_downloads(
        &mut ready,
        &mut last,
        &mut workers,
        &clock,
        &CancellationToken::new(),
    )
    .await;
    assert!(workers.is_empty());
    assert_eq!(last, None);
    assert_eq!(attempts.resource_stats().preparing, 0);
    assert!(ready.is_empty());
    assert_eq!(
        receipt.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    );
    assert_eq!(attempts.storage_reservations(), [donor.token()]);
    let retry = attempts.try_prepare(token, hash).unwrap();
    assert!(!retry.was_waiting_for_storage());
}
