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
    history.forget_inactive(old);
    assert_eq!(history.entries[&hash].multiplier, 2);
    assert_eq!(history.reviews.len(), 1);
    drop(replacement);
    let old = history.review_page(now + hour * 4).pop().unwrap();
    history.forget_inactive(old);
    assert!(history.entries.is_empty());
    assert!(history.reviews.is_empty());
}

#[tokio::test]
async fn maintenance_keeps_unhydrated_jobs_but_releases_removed_downloads() {
    let core = EmulebbCore::new_in_memory("test", crate::FileIndex::in_memory().unwrap()).unwrap();
    let active = Ed2kHash([1; 16]);
    let removed = Ed2kHash([2; 16]);
    let now = Instant::now();
    for hash in [active, removed] {
        let job = core
            .metadata_store
            .admit_download_job(&emulebb_metadata::DownloadJobRequest {
                file_hash: hash.to_string(),
                display_name: "pending.bin".into(),
                expected_size_bytes: Some(1024),
                category_id: None,
                intent: emulebb_metadata::DownloadIntent::Started,
                piece_size: emulebb_ed2k::ed2k_transfer::ED2K_PART_SIZE,
            })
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
        if hash == removed {
            assert!(
                core.metadata_store
                    .remove_download_job(job.token.job_id)
                    .unwrap()
            );
        }
    }
    core.maintain_kad_source_history(now + ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN)
        .await
        .unwrap();
    let state = core.state.lock().await;
    assert!(state.transfers.is_empty());
    assert_eq!(state.kad_source_history.entries.len(), 1);
    assert_eq!(state.kad_source_history.entries[&active.0].multiplier, 1);
}

#[test]
fn turnover_retires_only_inactive_expired_hashes_in_bounded_pages() {
    for count in [1_000_u128, 10_000, 100_000] {
        let mut history = KadSourceHistory::default();
        let now = Instant::now();
        let hour = ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN;
        let active = 1_u128.to_be_bytes();
        let readded = 2_u128.to_be_bytes();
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
        let started = Instant::now();
        let mut pages = 0;
        while history
            .reviews
            .first()
            .is_some_and(|(when, _)| *when <= review_at)
        {
            let expired = history.review_page(review_at);
            pages += 1;
            assert!(expired.len() <= REVIEW_PAGE);
            for row in expired {
                if row.hash != active {
                    history.forget_inactive(row);
                }
            }
        }
        eprintln!(
            "Kad turnover {count} hashes, {pages} pages, {} retained, index maintenance {:?}",
            history.entries.len(),
            started.elapsed()
        );
        assert_eq!(history.entries.len(), 3);
        assert_eq!(history.reviews.len(), 3);
        assert_eq!(history.entries[&active].multiplier, 7);
        assert_eq!(history.entries[&readded].multiplier, 2);
        drop(pending);
        assert!(history.claim(active, review_at).is_some());
        assert_eq!(history.entries[&active].multiplier, 7);
    }
}
