use super::*;

fn job(value: i64) -> JobId {
    JobId::new(value).unwrap()
}

#[test]
fn subscription_baseline_and_following_changes_have_no_capture_gap() {
    let events = std::sync::Arc::new(DownloadEvents::default());
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let worker = {
        let events = events.clone();
        let barrier = barrier.clone();
        std::thread::spawn(move || {
            barrier.wait();
            for value in 1..=256 {
                events.changed(job(value));
            }
        })
    };
    barrier.wait();
    let mut subscription = events.subscribe(DownloadEventResetReason::Initial, None);
    let baseline = subscription.reset.id();
    worker.join().unwrap();
    let mut ids = Vec::new();
    while let Ok(event) = subscription.receiver.try_recv() {
        assert_eq!(event.epoch(), subscription.reset.epoch());
        ids.push(event.id());
    }
    assert_eq!(ids, ((baseline + 1)..=256).collect::<Vec<_>>());
}

#[test]
fn lag_reset_replaces_old_receiver_before_delivering_newer_events() {
    let events = DownloadEvents::default();
    let mut old = events.subscribe(DownloadEventResetReason::Initial, None);
    for _ in 0..=CHANNEL_CAPACITY {
        events.changed(job(1));
    }
    let missed = match old.receiver.try_recv() {
        Err(broadcast::error::TryRecvError::Lagged(missed)) => missed,
        other => panic!("expected lag, got {other:?}"),
    };
    let mut current = events.subscribe(DownloadEventResetReason::Lagged, Some(missed));
    drop(old);
    assert_eq!(current.reset.id(), (CHANNEL_CAPACITY + 1) as u64);
    assert!(matches!(
        current.receiver.try_recv(),
        Err(broadcast::error::TryRecvError::Empty)
    ));
    events.removed(job(1));
    let next = current.receiver.try_recv().unwrap();
    assert_eq!(next.id(), current.reset.id() + 1);
    assert_eq!(next.epoch(), current.reset.epoch());
    assert!(matches!(next.as_ref(),DownloadEvent::Removed{download_id,..} if *download_id==job(1)));
    assert!(events.diagnostics().queued_event_count <= CHANNEL_CAPACITY);
}

#[test]
fn bulk_change_reset_uses_one_revision_in_the_current_epoch() {
    let events = DownloadEvents::default();
    let mut subscription = events.subscribe(DownloadEventResetReason::Initial, None);
    let epoch = subscription.reset.epoch().to_owned();
    events.changed(job(1));
    events.bulk_changed();
    events.removed(job(2));
    let preceding = subscription.receiver.try_recv().unwrap();
    let reset = subscription.receiver.try_recv().unwrap();
    let following = subscription.receiver.try_recv().unwrap();
    assert_eq!(preceding.cursor(), format!("{epoch}:1"));
    assert_eq!(reset.cursor(), format!("{epoch}:2"));
    assert_eq!(following.cursor(), format!("{epoch}:3"));
    assert_eq!(
        serde_json::to_value(reset.as_ref()).unwrap(),
        serde_json::json!({"type":"sync.reset","id":2,"epoch":epoch,"reason":"bulk-change"})
    );
}

#[test]
fn sequence_rollover_changes_epoch_and_emits_reset_before_identity_only_change() {
    let events = DownloadEvents::default();
    events.state.lock().unwrap().revision = u64::MAX;
    let DownloadChanges::Reset { through: previous } = events.changes(None) else {
        panic!("initial poll must return a baseline");
    };
    let mut subscription = events.subscribe(DownloadEventResetReason::Initial, None);
    let previous_epoch = subscription.reset.epoch().to_owned();
    events.changed(job(9));
    let reset = subscription.receiver.try_recv().unwrap();
    assert!(matches!(
        reset.as_ref(),
        DownloadEvent::SyncReset {
            reason: DownloadEventResetReason::EpochChanged,
            ..
        }
    ));
    assert_eq!(reset.id(), 0);
    assert_ne!(reset.epoch(), previous_epoch);
    let next = subscription.receiver.try_recv().unwrap();
    assert_eq!(next.cursor(), format!("{}:1", reset.epoch()));
    assert_eq!(
        serde_json::to_value(next.as_ref()).unwrap(),
        serde_json::json!({"type":"download.changed","id":1,"epoch":reset.epoch(),"downloadId":"9"})
    );
    let DownloadChanges::Reset { through } = events.changes(Some(&previous)) else {
        panic!("an old epoch must require a fresh projection");
    };
    assert_eq!(through.epoch, reset.epoch());
    assert_eq!(through.revision, 1);
}

#[test]
fn polling_retains_ordered_changes_without_subscribers_and_shares_stream_events() {
    let events = DownloadEvents::default();
    let DownloadChanges::Reset { through: baseline } = events.changes(None) else {
        panic!("initial poll must return a baseline");
    };
    assert_eq!(baseline.revision, 0);

    events.changed(job(4));
    let mut stream = events.subscribe(DownloadEventResetReason::Initial, None);
    assert_eq!(stream.reset.id(), 1);
    events.removed(job(4));
    let streamed = stream.receiver.try_recv().unwrap();

    let DownloadChanges::Delta {
        through,
        events: delta,
    } = events.changes(Some(&baseline))
    else {
        panic!("the initial changes must still be retained");
    };
    assert_eq!(through.revision, 2);
    assert_eq!(through.epoch, baseline.epoch);
    assert!(
        matches!(delta[0].as_ref(), DownloadEvent::Changed { download_id, id: 1, .. } if *download_id == job(4))
    );
    assert!(
        matches!(delta[1].as_ref(), DownloadEvent::Removed { download_id, id: 2, .. } if *download_id == job(4))
    );
    assert!(Arc::ptr_eq(&delta[1], &streamed));
    assert!(
        matches!(events.changes(Some(&through)), DownloadChanges::Delta { events, .. } if events.is_empty())
    );
}

#[test]
fn polling_resets_before_expired_history_and_after_the_current_revision() {
    let events = DownloadEvents::default();
    let DownloadChanges::Reset { through: baseline } = events.changes(None) else {
        panic!("initial poll must return a baseline");
    };
    for _ in 0..=CHANNEL_CAPACITY {
        events.changed(job(1));
    }
    let DownloadChanges::Reset { through } = events.changes(Some(&baseline)) else {
        panic!("the oldest notification has expired");
    };
    assert_eq!(through.revision, (CHANNEL_CAPACITY + 1) as u64);
    assert_eq!(events.state.lock().unwrap().history.len(), CHANNEL_CAPACITY);
    let available = DownloadEventPosition {
        revision: 1,
        ..baseline
    };
    let DownloadChanges::Delta { events: delta, .. } = events.changes(Some(&available)) else {
        panic!("a cursor preceding the oldest retained entry is still valid");
    };
    assert_eq!(delta.len(), CHANNEL_CAPACITY);
    assert_eq!(delta[0].id(), 2);
    let future = DownloadEventPosition {
        revision: through.revision + 1,
        ..through.clone()
    };
    assert!(
        matches!(events.changes(Some(&future)), DownloadChanges::Reset { through: current } if current == through)
    );
}

#[test]
fn polling_resets_across_a_bulk_change_and_resumes_after_the_new_baseline() {
    let events = DownloadEvents::default();
    let DownloadChanges::Reset { through: baseline } = events.changes(None) else {
        panic!("initial poll must return a baseline");
    };
    events.changed(job(1));
    events.bulk_changed();
    events.changed(job(2));
    let DownloadChanges::Reset { through } = events.changes(Some(&baseline)) else {
        panic!("bulk invalidation must require a fresh projection");
    };
    assert_eq!(through.revision, 3);
    events.removed(job(2));
    assert!(
        matches!(events.changes(Some(&through)), DownloadChanges::Delta { events, .. }
        if events.len() == 1 && events[0].id() == 4)
    );
}
