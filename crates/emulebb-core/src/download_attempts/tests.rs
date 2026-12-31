use super::*;
fn token(id: i64, generation: u64) -> JobToken {
    JobToken {
        job_id: JobId::new(id).unwrap(),
        generation,
    }
}
fn hash(byte: u8) -> Ed2kHash {
    Ed2kHash::from_bytes([byte; 16])
}

fn handoff_offer(
    token: JobToken,
    hash: Ed2kHash,
) -> (HandoffRequest, tokio::sync::oneshot::Receiver<JobToken>) {
    let (admitted, response) = tokio::sync::oneshot::channel();
    let (_, claimed) = tokio::sync::oneshot::channel();
    (
        HandoffRequest {
            token,
            hash,
            remaining: 16,
            deadline: tokio::time::Instant::now() + Duration::from_millis(200),
            admitted,
            claimed,
        },
        response,
    )
}

#[tokio::test(start_paused = true)]
async fn handoff_waits_for_the_exact_preparation_then_excludes_a_rescan() {
    let control = Arc::new(DownloadAttemptControl::with_limit(Some(2)));
    let donor = control.try_enter(token(1, 1), hash(1)).unwrap();
    assert_eq!(donor.reserve_storage(), Some(false));
    let job = token(2, 1);
    let preparing = control.try_prepare(job, hash(2)).unwrap();
    let (request, mut response) = handoff_offer(job, hash(2));
    let offer = control.request_handoff(donor.token(), request);
    tokio::pin!(offer);
    tokio::select! {
        biased;
        result = &mut offer => panic!("resolved before preparation retired: {result}"),
        () = std::future::ready(()) => {}
    }
    assert!(control.take_handoff_requests().is_empty());
    assert_eq!(control.resource_stats().preparing, 1);
    drop(preparing);
    // Retirement wakes the selector but the scheduler can scan the same
    // page before that wake is polled. The lease must span both turns.
    assert!(matches!(
        control.try_prepare(job, hash(2)),
        Err(AdmissionDenied::Busy)
    ));
    let (competing, _reply) = handoff_offer(token(3, 1), hash(3));
    assert!(!control.request_handoff(donor.token(), competing).await);
    assert!(offer.await);
    assert!(matches!(
        control.try_prepare(job, hash(2)),
        Err(AdmissionDenied::Busy)
    ));
    let mut requests = control.take_handoff_requests();
    assert_eq!(requests.len(), 1);
    let accepted = requests.pop().unwrap();
    let guard = control.try_prepare(accepted.token, accepted.hash).unwrap();
    assert_eq!(guard.token(), job);
    assert!(control.take_handoff_requests().is_empty());
    assert!(response.try_recv().is_err());
}

#[tokio::test(start_paused = true)]
async fn handoff_waiter_releases_the_scan_on_drop_or_expiry() {
    let control = Arc::new(DownloadAttemptControl::with_limit(Some(2)));
    let donor = control.try_enter(token(1, 1), hash(1)).unwrap();
    assert_eq!(donor.reserve_storage(), Some(false));
    let job = token(2, 1);
    for expire in [false, true] {
        let preparing = control.try_prepare(job, hash(2)).unwrap();
        let (request, _response) = handoff_offer(job, hash(2));
        let mut offer = Box::pin(control.request_handoff(donor.token(), request));
        tokio::select! {
            biased;
            result = &mut offer => panic!("unexpected offer result: {result}"),
            () = std::future::ready(()) => {}
        }
        drop(preparing);
        if expire {
            // The deadline itself releases the scan, even before repolling.
            tokio::time::advance(Duration::from_millis(200)).await;
            let _retry = control.try_prepare(job, hash(2)).unwrap();
            assert!(!offer.await);
        } else {
            drop(offer);
            let _retry = control.try_prepare(job, hash(2)).unwrap();
        }
        assert!(control.take_handoff_requests().is_empty());
    }
    let (fresh, _response) = handoff_offer(job, hash(2));
    assert!(control.request_handoff(donor.token(), fresh).await);
    assert_eq!(control.take_handoff_requests().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn handoff_waiter_cannot_use_a_replacement_donor_with_the_same_token() {
    let control = Arc::new(DownloadAttemptControl::with_limit(Some(2)));
    let from = token(1, 1);
    let donor = control.try_enter(from, hash(1)).unwrap();
    assert_eq!(donor.reserve_storage(), Some(false));
    let job = token(2, 1);
    let preparing = control.try_prepare(job, hash(2)).unwrap();
    let (request, _response) = handoff_offer(job, hash(2));
    let offer = control.request_handoff(from, request);
    tokio::pin!(offer);
    tokio::select! {
        biased;
        result = &mut offer => panic!("unexpected offer result: {result}"),
        () = std::future::ready(()) => {}
    }
    drop(donor);
    let replacement = control.try_enter(from, hash(1)).unwrap();
    assert_eq!(replacement.reserve_storage(), Some(false));
    drop(preparing);
    assert!(!offer.await);
    assert!(control.take_handoff_requests().is_empty());
    let _ordinary = control.try_prepare(job, hash(2)).unwrap();
}

#[tokio::test(start_paused = true)]
async fn handoff_requests_require_live_storage_and_spare_capacity() {
    let control = Arc::new(DownloadAttemptControl::with_limit(Some(2)));
    let donor = control.try_enter(token(1, 1), hash(1)).unwrap();
    let request = async |from| {
        let (offer, response) = handoff_offer(token(2, 1), hash(2));
        let queued = control.request_handoff(from, offer).await;
        (queued, response)
    };
    assert!(!request(donor.token()).await.0);
    assert_eq!(donor.reserve_storage(), Some(false));
    assert!(!request(token(1, 2)).await.0);
    control.apply_concurrency_limit(Some(1));
    assert!(!request(donor.token()).await.0);
    control.apply_concurrency_limit(Some(2));
    let preparing = control.try_prepare(token(2, 1), hash(2)).unwrap();
    let start = tokio::time::Instant::now();
    assert!(!request(donor.token()).await.0);
    assert_eq!(start.elapsed(), Duration::from_millis(200));
    drop(preparing);
    for abandon in [true, false] {
        let (queued, response) = request(donor.token()).await;
        assert!(queued);
        assert!(!request(donor.token()).await.0);
        if abandon {
            drop(response);
        } else {
            tokio::time::advance(Duration::from_millis(200)).await;
        }
        // Another socket can reach a boundary before the scheduler collects
        // the abandoned offer. Deliver only the fresh request.
        let next = token(3, 1);
        let (fresh, _reply) = handoff_offer(next, hash(3));
        assert!(control.request_handoff(donor.token(), fresh).await);
        let selected = control.take_handoff_requests();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].token, next);
    }
    let (queued, _response) = request(donor.token()).await;
    assert!(queued);
    donor.cancellation().cancel();
    assert!(control.take_handoff_requests().is_empty());
    assert!(!request(donor.token()).await.0);
}

#[tokio::test(start_paused = true)]
async fn handoff_rejects_wrong_owner_and_cancellation_during_preparation() {
    let control = Arc::new(DownloadAttemptControl::with_limit(Some(2)));
    let donor = control.try_enter(token(1, 1), hash(1)).unwrap();
    assert_eq!(donor.reserve_storage(), Some(false));
    let target = token(2, 1);
    let start = tokio::time::Instant::now();
    let preparing = control.try_prepare(target, hash(2)).unwrap();
    for (job, file) in [(token(2, 2), hash(2)), (target, hash(3))] {
        let (request, _reply) = handoff_offer(job, file);
        assert!(!control.request_handoff(donor.token(), request).await);
    }
    let (request, _reply) = handoff_offer(target, hash(2));
    let offered = control.request_handoff(donor.token(), request);
    tokio::pin!(offered);
    tokio::select! {
        biased;
        result = &mut offered => panic!("expected pending handoff, got {result}"),
        () = std::future::ready(()) => {}
    }
    preparing.cancellation().cancel();
    drop(preparing);
    assert!(!offered.await);
    let ready = control.try_prepare(target, hash(2)).unwrap();
    ready.mark_ready(None);
    let (request, _reply) = handoff_offer(target, hash(2));
    assert!(!control.request_handoff(donor.token(), request).await);
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert!(control.take_handoff_requests().is_empty());
}

#[tokio::test(start_paused = true)]
async fn expired_or_abandoned_handoff_never_blocks_an_ordinary_scan() {
    let control = Arc::new(DownloadAttemptControl::with_limit(Some(2)));
    let donor = control.try_enter(token(1, 1), hash(1)).unwrap();
    assert_eq!(donor.reserve_storage(), Some(false));
    for abandon in [false, true] {
        let (request, reply) = handoff_offer(token(2, 1), hash(2));
        assert!(control.request_handoff(donor.token(), request).await);
        if abandon {
            drop(reply);
        } else {
            tokio::time::advance(Duration::from_millis(200)).await;
        }
        let _next = control.try_prepare(token(2, 1), hash(2)).unwrap();
        assert!(control.take_handoff_requests().is_empty());
    }
}

#[test]
fn resource_observation_preserves_draining_owners_and_separates_preparation() {
    let control = Arc::new(DownloadAttemptControl::with_limit(Some(1)));
    let active = control.try_enter(token(1, 1), hash(1)).unwrap();
    let preparing = control.try_prepare(token(2, 1), hash(2)).unwrap();
    let stats = control.resource_stats();
    assert_eq!(
        (
            stats.active,
            stats.preparing,
            stats.target,
            stats.configured_limit
        ),
        (1, 1, 1, Some(1))
    );
    assert_eq!(stats.selected.len(), 2);
    assert!(stats.selected.contains(&token(1, 1).job_id));
    assert!(stats.selected.contains(&token(2, 1).job_id));
    control.cancel_all();
    control.apply_admission_window(crate::download_admission::AdmissionWindow {
        active: 0,
        burst: 0,
        preparing: 0,
        total: 0,
    });
    let stats = control.resource_stats();
    assert_eq!((stats.active, stats.preparing, stats.target), (1, 1, 0));
    drop(preparing);
    drop(active);
    let stats = control.resource_stats();
    assert_eq!((stats.active, stats.preparing), (0, 0));
    assert!(stats.selected.is_empty());
}

#[tokio::test(start_paused = true)]
async fn preparation_evidence_expires_and_never_survives_rebind_cancel_or_drop() {
    let control = Arc::new(DownloadAttemptControl::with_limit(Some(1)));
    let mut guard = control.try_prepare(token(1, 1), hash(1)).unwrap();
    assert!(control.resource_waiting_jobs().is_empty());
    guard.mark_ready(Some(tokio::time::Instant::now() + Duration::from_secs(1)));
    assert_eq!(control.resource_waiting_jobs(), vec![token(1, 1)]);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(control.resource_waiting_jobs().is_empty());
    guard.mark_ready(None);
    assert!(guard.rebind(token(1, 2)));
    assert!(control.resource_waiting_jobs().is_empty());
    guard.mark_ready(None);
    assert_eq!(control.resource_waiting_jobs(), vec![token(1, 2)]);
    control.cancel_all();
    guard.mark_ready(None);
    assert!(control.resource_waiting_jobs().is_empty());
    drop(guard);
    assert!(control.resource_waiting_jobs().is_empty());
    let next = control.try_prepare(token(1, 3), hash(1)).unwrap();
    assert!(control.resource_waiting_jobs().is_empty());
    next.mark_ready(None);
    assert!(next.promote());
    assert!(control.resource_waiting_jobs().is_empty());
}

#[test]
fn displacement_keeps_capacity_owned_and_protects_fresh_readiness() {
    let control = Arc::new(DownloadAttemptControl::with_limit(Some(1)));
    let prepared = control.try_prepare(token(1, 1), hash(1)).unwrap();
    assert!(prepared.promote_ready(true));
    let owners = control.displacement_owners();
    assert_eq!(owners.len(), 1);
    assert!(owners[0].protected_readiness);
    assert!(
        !control.mark_yielding(token(1, 2)),
        "stale selection cannot mark a successor"
    );
    assert!(control.mark_yielding(token(1, 1)));
    assert!(control.displacement_owners()[0].draining);
    assert_eq!(control.admission_counts().1, 1);
    assert_eq!(control.available().0, 0);
    assert!(
        !prepared.cancellation().is_cancelled(),
        "safe yield does not abort its producer"
    );
    drop(prepared);
    assert!(control.displacement_owners().is_empty());
    assert_eq!(control.available().0, 1);
}

#[tokio::test(start_paused = true)]
async fn storage_waits_release_capacity_and_retry_only_the_exact_generation() {
    let control = Arc::new(DownloadAttemptControl::with_limit(Some(2)));
    let first = control.try_enter(token(1, 1), hash(1)).unwrap();
    let second = control.try_enter(token(2, 1), hash(2)).unwrap();
    assert!(control.storage_reservations().is_empty());
    assert_eq!(first.reserve_storage(), Some(false));
    assert_eq!(control.storage_reservations(), vec![first.token()]);

    assert!(second.defer_for_storage(None));
    drop(second);
    assert_eq!(control.resource_waiting_jobs(), vec![token(2, 1)]);
    assert_eq!(control.available().0, 1);
    assert!(matches!(
        control.try_prepare(token(2, 1), hash(2)),
        Err(AdmissionDenied::Busy)
    ));

    // An explicit Start can give the same job a new generation.
    let successor = control.try_prepare(token(2, 2), hash(2)).unwrap();
    assert!(!successor.was_waiting_for_storage());
    drop(successor);
    tokio::time::advance(STORAGE_RETRY_DELAY).await;
    let retry = control.try_prepare(token(2, 1), hash(2)).unwrap();
    assert!(retry.was_waiting_for_storage());
    assert_eq!(retry.reserve_storage(), Some(true));
    assert!(control.resource_waiting_jobs().is_empty());
    assert_eq!(control.storage_reservations(), vec![first.token()]);

    assert!(retry.promote());
    retry.cancellation().cancel();
    assert!(!retry.defer_for_storage(None));
    assert!(!retry.defer_for_storage(Some(token(2, 3))));
    assert!(retry.defer_for_storage(Some(token(2, 2))));
    drop(retry);
    assert_eq!(control.resource_waiting_jobs(), vec![token(2, 2)]);
    tokio::time::advance(STORAGE_OBSERVATION_LIFETIME).await;
    assert!(control.resource_waiting_jobs().is_empty());
}

#[test]
fn rare_bursts_round_up_and_do_not_admit_ordinary_work_over_its_limit() {
    for (ordinary, ceiling) in [(1u32, 2usize), (4, 5), (5, 7)] {
        let control = Arc::new(DownloadAttemptControl::with_limit(Some(ordinary)));
        control.apply_admission_window(crate::download_admission::AdmissionWindow {
            active: 32,
            burst: 8,
            preparing: 2,
            total: 42,
        });
        let mut active = (1..=ordinary)
            .map(|id| {
                control
                    .try_enter(token(i64::from(id), 1), hash(id as u8))
                    .unwrap()
            })
            .collect::<Vec<_>>();
        for id in ordinary as usize + 1..=ceiling {
            let prepared = control
                .try_prepare(token(id as i64, 1), hash(id as u8))
                .unwrap();
            assert!(
                !prepared.promote(),
                "ordinary work must wait at its configured ceiling"
            );
            assert!(prepared.promote_ready(true));
            active.push(prepared);
        }
        let waiting = control
            .try_prepare(token(ceiling as i64 + 1, 1), hash(ceiling as u8 + 1))
            .unwrap();
        assert!(
            !waiting.promote_ready(true),
            "rarity cannot exceed the rounded-up allowance"
        );
        drop(active.pop());
        assert!(!waiting.promote());
        assert!(waiting.promote_ready(true));
        control.apply_admission_window(crate::download_admission::AdmissionWindow {
            active: 0,
            burst: 0,
            preparing: 0,
            total: 0,
        });
        assert!(
            active
                .iter()
                .all(|owner| !owner.cancellation().is_cancelled())
        );
        assert!(
            waiting.promote(),
            "an owned burst execution drains after pressure closes admission"
        );
    }
}

#[test]
fn rare_admission_respects_resource_ceiling_and_shared_cohort_drain() {
    let control = Arc::new(DownloadAttemptControl::with_limit(Some(4)));
    let active = (1..=4)
        .map(|id| control.try_enter(token(id, 1), hash(id as u8)).unwrap())
        .collect::<Vec<_>>();
    let prepared = control.try_prepare(token(5, 1), hash(5)).unwrap();
    control.apply_admission_window(crate::download_admission::AdmissionWindow {
        active: 16,
        burst: 0,
        preparing: 2,
        total: 20,
    });
    assert!(
        !prepared.promote_ready(true),
        "resource pressure closes the burst allowance"
    );
    control.apply_admission_window(crate::download_admission::AdmissionWindow {
        active: 4,
        burst: 1,
        preparing: 2,
        total: 4,
    });
    assert!(
        !prepared.promote_ready(true),
        "pending owners do not count as released capacity"
    );
    drop(active);
    assert!(prepared.promote_ready(true));
}

#[test]
fn promotion_keeps_one_guard_and_waits_for_ordinary_capacity() {
    let control = Arc::new(DownloadAttemptControl::with_limit(Some(1)));
    let active = control.try_enter(token(1, 1), hash(1)).unwrap();
    let prepared = control.try_prepare(token(2, 1), hash(2)).unwrap();
    let nonce = prepared.nonce;
    assert!(
        prepared.preparation_has_headroom(2),
        "preparation is independent of ordinary payload admission"
    );
    assert!(control.owns_observation(token(2, 1)));
    assert!(
        !control.owns(token(2, 1)),
        "preparation grants no payload authority"
    );
    assert!(!prepared.promote());
    assert_eq!(control.snapshot().len(), 1);
    assert!(matches!(
        control.try_enter(token(2, 1), hash(2)),
        Err(AdmissionDenied::Duplicate)
    ));
    drop(active);
    assert!(!prepared.preparation_has_headroom(0));
    assert!(prepared.preparation_has_headroom(1));
    assert!(prepared.promote());
    assert_eq!(prepared.nonce, nonce);
    assert!(control.owns(token(2, 1)));
    assert_eq!(control.snapshot(), [(token(2, 1), false)]);
    control.apply_concurrency_limit(Some(0));
    assert!(
        prepared.promote(),
        "already-owned executions drain after a lower limit"
    );
    assert!(control.cancel(token(2, 1).job_id));
    assert!(!prepared.promote(), "cancellation must never be revived");
    assert!(!control.owns_observation(token(2, 1)));
    assert!(prepared.cancellation().is_cancelled());
    drop(prepared);
    assert!(control.snapshot().is_empty());
}

#[test]
fn preparation_cannot_promote_while_the_shared_cohort_must_drain() {
    let control = Arc::new(DownloadAttemptControl::default());
    let first = control.try_prepare(token(1, 1), hash(1)).unwrap();
    let second = control.try_prepare(token(2, 1), hash(2)).unwrap();
    control.apply_admission_window(crate::download_admission::AdmissionWindow {
        active: 1,
        burst: 0,
        preparing: 0,
        total: 1,
    });
    assert!(!first.promote());
    assert!(
        !first.promote_ready(true),
        "rarity cannot treat another preparation as retired"
    );
    assert!(!first.cancellation().is_cancelled());
    drop(second);
    assert!(first.promote());
    assert_eq!(control.available(), (0, 0));
}

#[test]
fn adaptive_window_honors_user_limit_without_initial_baseline_clipping() {
    let control = Arc::new(DownloadAttemptControl::with_limit(Some(24)));
    control.apply_admission_window(crate::download_admission::AdmissionWindow {
        active: 32,
        burst: 8,
        preparing: 2,
        total: 34,
    });
    let guards: Vec<_> = (1..=24)
        .map(|id| control.try_enter(token(id, 1), hash(id as u8)).unwrap())
        .collect();
    assert!(matches!(
        control.try_enter(token(25, 1), hash(25)),
        Err(AdmissionDenied::Busy)
    ));
    control.apply_admission_window(crate::download_admission::AdmissionWindow {
        active: 0,
        burst: 0,
        preparing: 0,
        total: 0,
    });
    assert_eq!(control.available(), (0, 0));
    assert!(
        guards
            .iter()
            .all(|guard| !guard.cancellation().is_cancelled())
    );
    assert_eq!(
        control.snapshot().len(),
        24,
        "pressure drains without cancelling owned work"
    );
    drop(guards);
    assert_eq!(control.admission_counts().1, 0);
}

#[test]
fn active_and_preparation_share_adaptive_total_capacity() {
    let control = Arc::new(DownloadAttemptControl::default());
    control.apply_admission_window(crate::download_admission::AdmissionWindow {
        active: 2,
        burst: 1,
        preparing: 2,
        total: 2,
    });
    let active = control.try_enter(token(1, 1), hash(1)).unwrap();
    let preparation = control.try_prepare(token(2, 1), hash(2)).unwrap();
    assert_eq!(control.available(), (0, 0));
    assert!(matches!(
        control.try_enter(token(3, 1), hash(3)),
        Err(AdmissionDenied::Busy)
    ));
    assert!(matches!(
        control.try_prepare(token(3, 1), hash(3)),
        Err(AdmissionDenied::Busy)
    ));
    drop(active);
    assert!(control.try_enter(token(3, 1), hash(3)).is_ok());
    drop(preparation);
}

#[tokio::test]
async fn verification_excludes_selection_until_actual_execution_retirement() {
    let control = Arc::new(DownloadAttemptControl::default());
    let active = control.try_enter(token(1, 1), hash(1)).unwrap();
    let verification = control.try_verify(token(1, 1), hash(1)).unwrap();
    assert!(active.cancellation().is_cancelled());
    assert!(matches!(
        control.try_prepare(token(1, 2), hash(1)),
        Err(AdmissionDenied::Busy)
    ));
    assert!(matches!(
        control.try_enter(token(2, 1), hash(1)),
        Err(AdmissionDenied::Busy)
    ));
    assert!(matches!(
        control.try_verify(token(1, 1), hash(1)),
        Err(AdmissionDenied::Duplicate)
    ));
    {
        let wait = verification.wait_for_execution();
        tokio::pin!(wait);
        assert!(futures_util::poll!(&mut wait).is_pending());
        drop(active);
        wait.await;
    }
    verification.rebind(token(1, 2));
    assert_eq!(control.verifications(), vec![token(1, 2)]);
    drop(verification);
    assert!(control.try_enter(token(1, 3), hash(1)).is_ok());
}

#[test]
fn verification_capacity_refusal_does_not_cancel_another_execution() {
    let control = Arc::new(DownloadAttemptControl::default());
    let first = control.try_verify(token(1, 1), hash(1)).unwrap();
    let second = control.try_verify(token(2, 1), hash(2)).unwrap();
    let active = control.try_enter(token(3, 1), hash(3)).unwrap();
    assert!(matches!(
        control.try_verify(token(3, 1), hash(3)),
        Err(AdmissionDenied::Busy)
    ));
    assert!(!active.cancellation().is_cancelled());
    drop(first);
    drop(second);
    assert!(control.verifications().is_empty());
}

#[test]
fn initial_active_and_preparation_windows_share_content_ownership() {
    let control = Arc::new(DownloadAttemptControl::default());
    let active: Vec<_> = (1..=16)
        .map(|id| control.try_enter(token(id, 1), hash(id as u8)).unwrap())
        .collect();
    let first = control.try_prepare(token(17, 1), hash(17)).unwrap();
    let second = control.try_prepare(token(18, 1), hash(18)).unwrap();
    assert_eq!(control.available(), (0, 0));
    assert_eq!(
        control.snapshot().len(),
        16,
        "preparation is never exposed as downloading"
    );
    assert!(matches!(
        control.try_prepare(token(19, 1), hash(19)),
        Err(AdmissionDenied::Busy)
    ));
    assert!(matches!(
        control.try_enter(token(19, 1), hash(19)),
        Err(AdmissionDenied::Busy)
    ));
    assert!(!control.owns(first.token()));
    assert!(control.selected_token(hash(17).0).is_none());
    control.cancel_all();
    assert_eq!(
        control.available(),
        (0, 0),
        "cancellation is not retirement"
    );
    drop(active);
    assert!(matches!(
        control.try_enter(token(19, 1), hash(17)),
        Err(AdmissionDenied::Busy)
    ));
    drop(first);
    assert!(control.try_enter(token(19, 1), hash(17)).is_ok());
    drop(second);
    assert_eq!(control.available(), (16, 2));
}

#[test]
fn admission_precedes_tasks_and_drop_releases_without_an_async_runtime() {
    let control = Arc::new(DownloadAttemptControl::default());
    let guards: Vec<_> = (1..=crate::download_admission::AdmissionWindow::default().active)
        .map(|id| {
            control
                .try_enter(token(id as i64, 1), hash(id as u8))
                .unwrap()
        })
        .collect();
    assert!(matches!(
        control.try_enter(token(100, 1), hash(100)),
        Err(AdmissionDenied::Busy)
    ));
    drop(guards);
    assert!(control.state.lock().unwrap().entries.is_empty());
    assert!(control.try_enter(token(100, 1), hash(100)).is_ok());
}
#[test]
fn cancellation_keeps_generation_and_content_owned_until_actual_exit() {
    let control = Arc::new(DownloadAttemptControl::default());
    let old = control.try_enter(token(1, 1), hash(1)).unwrap();
    assert_eq!(old.token(), token(1, 1));
    assert!(control.cancel(JobId::new(1).unwrap()));
    assert!(old.cancellation().is_cancelled());
    assert!(matches!(
        control.try_enter(token(1, 2), hash(1)),
        Err(AdmissionDenied::Duplicate)
    ));
    assert!(matches!(
        control.try_enter(token(2, 1), hash(1)),
        Err(AdmissionDenied::Busy)
    ));
    drop(old);
    assert!(control.try_enter(token(2, 1), hash(1)).is_ok());
}
#[test]
fn stale_execution_cannot_cancel_a_new_generation_of_the_same_job() {
    let control = Arc::new(DownloadAttemptControl::default());
    let old = control.try_enter(token(1, 1), hash(1)).unwrap();
    drop(old);
    let current = control.try_enter(token(1, 2), hash(1)).unwrap();
    assert!(!control.cancel_execution(token(1, 1)));
    assert!(!current.cancellation().is_cancelled());
    assert!(control.cancel_execution(token(1, 2)));
    assert!(current.cancellation().is_cancelled());
    assert_eq!(control.snapshot().len(), 1);
    drop(current);
    assert!(!control.cancel_execution(token(1, 2)));
}

#[test]
fn stale_guard_cannot_clear_a_replacement_owner() {
    let control = Arc::new(DownloadAttemptControl::default());
    let old = control.try_enter(token(1, 1), hash(1)).unwrap();
    // Exercise nonce fencing independently of normal one-owner admission.
    control
        .state
        .lock()
        .unwrap()
        .entries
        .remove(&JobId::new(1).unwrap());
    let replacement = control.try_enter(token(1, 2), hash(1)).unwrap();
    drop(old);
    assert_eq!(
        control.state.lock().unwrap().entries[&JobId::new(1).unwrap()].nonce,
        replacement.nonce
    );
    assert!(!replacement.cancellation().is_cancelled());
}
#[test]
fn all_cancel_signals_do_not_release_owned_slots() {
    let control = Arc::new(DownloadAttemptControl::default());
    let first = control.try_enter(token(1, 1), hash(1)).unwrap();
    let second = control.try_enter(token(2, 1), hash(2)).unwrap();
    control.cancel_all();
    assert!(first.cancellation().is_cancelled());
    assert!(second.cancellation().is_cancelled());
    assert_eq!(control.state.lock().unwrap().entries.len(), 2);
}

#[test]
fn operator_stop_covers_older_execution_but_cannot_cancel_a_later_start() {
    let control = Arc::new(DownloadAttemptControl::default());
    let older = control.try_enter(token(1, 1), hash(1)).unwrap();
    assert!(control.cancel_through(token(1, 2)));
    assert!(older.cancellation().is_cancelled());
    drop(older);
    let newer = control.try_enter(token(1, 3), hash(1)).unwrap();
    assert!(!control.cancel_through(token(1, 2)));
    assert!(!newer.cancellation().is_cancelled());
}

#[test]
fn initial_allocation_rebinds_one_slot_and_a_prior_cancellation_cannot_be_revived() {
    let control = Arc::new(DownloadAttemptControl::default());
    let mut guard = control.try_enter(token(1, 0), hash(1)).unwrap();
    assert!(guard.rebind(token(1, 1)));
    assert_eq!(control.snapshot(), vec![(token(1, 1), false)]);
    assert!(!control.cancel_through(token(1, 0)));
    assert!(!guard.rebind(token(2, 2)));
    assert!(control.cancel_through(token(1, 1)));
    assert!(!guard.rebind(token(1, 2)));
    assert!(guard.cancellation().is_cancelled());
    assert_eq!(
        guard.token(),
        token(1, 2),
        "native generation remains known for retirement"
    );
    assert!(!control.owns(token(1, 2)));
    assert!(control.selected_token(hash(1).0).is_none());
    assert_eq!(guard.hash(), hash(1));
    assert_eq!(control.snapshot(), vec![(token(1, 2), true)]);
    drop(guard);
    assert!(control.snapshot().is_empty());
}
