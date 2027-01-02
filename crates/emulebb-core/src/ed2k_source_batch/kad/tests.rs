use super::super::tests::core_state_with_transfers;
use super::*;

#[test]
fn confirmed_unsent_recovers_without_spending_or_resetting_a_real_multiplier() {
    let mut state = core_state_with_transfers([]);
    let now = Instant::now();
    let hour = ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN;
    let hash = Ed2kHash([42; 16]);
    let cold = claim_kad_source_refresh(&mut state, hash, now).unwrap();
    cold.release_unsent(&mut state, now);
    assert!(
        claim_kad_source_refresh(
            &mut state,
            hash,
            now + RECOVERY_DELAY - Duration::from_secs(1)
        )
        .is_none()
    );
    let first_at = now + RECOVERY_DELAY;
    let first = claim_kad_source_refresh(&mut state, hash, first_at).unwrap();
    let busy = claim_kad_source_refresh(&mut state, hash, first_at + hour).unwrap();
    busy.release_unsent(&mut state, first_at + hour);
    assert_eq!(state.kad_source_history.entries[&hash.0].multiplier, 1);
    let resumed = first_at + hour + RECOVERY_DELAY;
    let replacement = claim_kad_source_refresh(&mut state, hash, resumed).unwrap();
    // Late cancellation must not roll the replacement back to a cold file.
    first.release_unsent(&mut state, resumed);
    assert_eq!(state.kad_source_history.entries[&hash.0].multiplier, 2);
    assert!(claim_kad_source_refresh(&mut state, hash, resumed + hour).is_none());
    drop(replacement);
    assert!(claim_kad_source_refresh(&mut state, hash, resumed + hour * 2).is_some());
    assert_eq!(state.kad_source_history.reviews.len(), 1);
}

#[test]
fn review_cannot_erase_a_replacement_or_a_pending_reservation() {
    let mut history = KadSourceHistory::default();
    let hash = [7; 16];
    let now = Instant::now();
    let hour = ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN;
    let pending = history.claim(hash, now).unwrap();
    assert!(history.review_page(now + hour).is_empty());
    drop(pending);
    let old = history.review_page(now + hour * 2).pop().unwrap();
    let replacement = history.claim(hash, now + hour * 2).unwrap();
    history.finish_review(old, false, now + hour * 2);
    assert_eq!(history.entries[&hash].multiplier, 2);
    assert_eq!(history.reviews.len(), 1);
    drop(replacement);
    let old = history.review_page(now + hour * 4).pop().unwrap();
    history.finish_review(old, false, now + hour * 4);
    assert!(history.entries.is_empty());
    assert!(history.reviews.is_empty());
}

#[tokio::test]
async fn maintenance_keeps_unhydrated_jobs_but_releases_removed_downloads() {
    let core = EmulebbCore::new_in_memory("test", crate::FileIndex::in_memory().unwrap()).unwrap();
    let active = Ed2kHash([1; 16]);
    let removed = Ed2kHash([2; 16]);
    let readded = Ed2kHash([3; 16]);
    let now = Instant::now();
    for hash in [active, removed, readded] {
        let mut request = job_request(hash);
        let job = core
            .metadata_store
            .admit_download_job(&request)
            .unwrap()
            .job;
        drop(
            core.state
                .lock()
                .await
                .kad_source_history
                .claim(hash.0, now)
                .unwrap(),
        );
        if hash != active {
            assert!(
                core.metadata_store
                    .remove_download_job(job.token.job_id)
                    .unwrap()
            );
        }
        if hash == readded {
            request.intent = emulebb_metadata::DownloadIntent::Stopped;
            assert!(
                core.metadata_store
                    .admit_download_job(&request)
                    .unwrap()
                    .created
            );
        }
    }
    let due = now + ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN;
    assert_eq!(core.maintain_kad_source_history(due).await, REVIEW_IDLE);
    let state = core.state.lock().await;
    assert!(state.transfers.is_empty());
    assert_eq!(state.kad_source_history.entries.len(), 2);
    for hash in [active, readded] {
        let entry = &state.kad_source_history.entries[&hash.0];
        assert_eq!(entry.multiplier, 1);
        assert_eq!(entry.review, due + ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN);
    }
}

fn job_request(hash: Ed2kHash) -> emulebb_metadata::DownloadJobRequest {
    emulebb_metadata::DownloadJobRequest {
        file_hash: hash.to_string(),
        display_name: "pending.bin".into(),
        expected_size_bytes: Some(1024),
        category_id: None,
        intent: emulebb_metadata::DownloadIntent::Started,
        piece_size: emulebb_ed2k::ed2k_transfer::ED2K_PART_SIZE,
    }
}

#[tokio::test]
async fn pending_reviews_count_towards_the_page_and_only_backlog_shortens_sleep() {
    let core = EmulebbCore::new_in_memory("test", crate::FileIndex::in_memory().unwrap()).unwrap();
    let now = Instant::now();
    let due = now + ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN;
    for count in [64, 65] {
        let pending = {
            let mut state = core.state.lock().await;
            let history = &mut state.kad_source_history;
            *history = KadSourceHistory::default();
            (0..count)
                .map(|n| history.claim([n; 16], now).unwrap())
                .collect::<Vec<_>>()
        };
        let delay = core.maintain_kad_source_history(due).await;
        assert_eq!(delay, Duration::from_secs(if count == 65 { 1 } else { 30 }));
        if count == 65 {
            assert_eq!(
                core.maintain_kad_source_history(due + delay).await,
                Duration::from_secs(30)
            );
        }
        let state = core.state.lock().await;
        assert_eq!(state.kad_source_history.entries.len(), pending.len());
        assert_eq!(state.kad_source_history.reviews.len(), pending.len());
    }
}

#[tokio::test]
async fn failed_review_retains_the_whole_page_and_retries_after_idle_delay() {
    let core = EmulebbCore::new_in_memory("test", crate::FileIndex::in_memory().unwrap()).unwrap();
    let now = Instant::now();
    let due = now + ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN;
    {
        let mut state = core.state.lock().await;
        for n in 0..65 {
            drop(state.kad_source_history.claim([n; 16], now).unwrap());
        }
    }
    let delay = core
        .review_kad_source_history(due, |hash| {
            anyhow::ensure!(hash[0] != 63, "synthetic final lookup failure");
            Ok(false)
        })
        .await;
    assert_eq!(delay, Duration::from_secs(30));
    {
        let state = core.state.lock().await;
        let history = &state.kad_source_history;
        assert_eq!(history.entries.len(), 65);
        assert_eq!(history.entries[&[0; 16]].review, due + delay);
        assert_eq!(history.entries[&[64; 16]].review, due);
    }
    let retry = due + delay;
    assert_eq!(
        core.maintain_kad_source_history(retry).await,
        REVIEW_BACKLOG
    );
    assert_eq!(
        core.maintain_kad_source_history(retry + REVIEW_BACKLOG)
            .await,
        REVIEW_IDLE
    );
    assert!(
        core.state
            .lock()
            .await
            .kad_source_history
            .entries
            .is_empty()
    );
}

#[tokio::test]
async fn history_shutdown_wakes_idle_sleep_and_finishes_an_admitted_turn() {
    let core = EmulebbCore::new_in_memory("test", crate::FileIndex::in_memory().unwrap()).unwrap();
    for hold_turn in [false, true] {
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let held = if hold_turn {
            Some(core.state.lock().await)
        } else {
            None
        };
        let mut worker = std::pin::pin!(core.run_kad_source_history_maintenance(shutdown));
        assert!(futures_util::poll!(worker.as_mut()).is_pending());
        stop.send_replace(true);
        if hold_turn {
            assert!(futures_util::poll!(worker.as_mut()).is_pending());
        }
        drop(held);
        assert!(futures_util::poll!(worker.as_mut()).is_ready());
    }
}

#[tokio::test]
async fn turnover_retires_only_inactive_expired_hashes_in_bounded_pages() {
    for count in [1_000_u128, 10_000, 100_000] {
        let core =
            EmulebbCore::new_in_memory("test", crate::FileIndex::in_memory().unwrap()).unwrap();
        let mut history = KadSourceHistory::default();
        let now = Instant::now();
        let hour = ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN;
        let active = 1_u128.to_be_bytes();
        let readded = 2_u128.to_be_bytes();
        core.metadata_store
            .admit_download_job(&job_request(Ed2kHash(active)))
            .unwrap();
        for n in 1..=count {
            drop(history.claim(n.to_be_bytes(), now).unwrap());
        }
        // A new job for the same hash still owes the first job's cooldown.
        assert!(
            history
                .claim(readded, now + Duration::from_secs(15))
                .is_none()
        );
        for hour_index in [1, 3, 6, 10, 15, 21, 28] {
            drop(history.claim(active, now + hour * hour_index).unwrap());
        }
        assert_eq!(history.entries[&active].multiplier, 7);
        let review_at = now + hour * 36;
        drop(
            history
                .claim(readded, review_at - Duration::from_secs(1))
                .unwrap(),
        );
        let pending = history.claim([0xff; 16], now).unwrap();
        core.state.lock().await.kad_source_history = history;
        // Model only the scheduler delays. Measure the real blocking worker,
        // including in-memory SQLite membership checks, separately.
        let started = Instant::now();
        let mut pages = 0_u128;
        let mut elapsed = Duration::ZERO;
        loop {
            let delay = core.maintain_kad_source_history(review_at + elapsed).await;
            pages += 1;
            assert!(pages <= count.div_ceil(64));
            if delay == Duration::from_secs(30) {
                break;
            }
            assert_eq!(delay, Duration::from_secs(1));
            elapsed += delay;
        }
        let service = started.elapsed();
        assert_eq!(pages, count.div_ceil(64));
        if count == 100_000 {
            assert_eq!(elapsed, Duration::from_secs(1_562));
        }
        let mut state = core.state.lock().await;
        let history = &mut state.kad_source_history;
        eprintln!(
            "Kad turnover {count} hashes, {pages} pages, {} retained, modeled waits {elapsed:?}, in-memory service {service:?}",
            history.entries.len()
        );
        assert_eq!(history.entries.len(), 3);
        assert_eq!(history.reviews.len(), 3);
        assert_eq!(history.entries[&active].multiplier, 7);
        assert_eq!(history.entries[&readded].multiplier, 2);
        drop(pending);
        assert!(history.claim(active, review_at + elapsed).is_some());
        assert_eq!(history.entries[&active].multiplier, 7);
    }
}
