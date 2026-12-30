use super::*;
use crate::persistence_owner::content_observations::tests::search_fixture;
use crate::persistence_owner::tests::{usage, wait_for_slots};
use crate::search_queue::{ConcreteSearchLane, SEARCH_QUEUE_DRAIN_SLOT, SearchBackendReadiness};
use crate::{EmulebbCore, Search, SearchCreate};
use std::time::Duration;

struct Rejected {
    root: std::path::PathBuf,
    core: EmulebbCore,
    owner: Arc<PersistenceOwner>,
    db: rusqlite::Connection,
    session: Search,
    cancel: tokio_util::sync::CancellationToken,
    gate: Arc<PublicationGate>,
    caller: tokio::task::JoinHandle<()>,
}

fn dispatch(core: &EmulebbCore, session: &Search, now: Instant) {
    let tick = core.search_queue.lock().tick(
        now,
        SearchBackendReadiness {
            server: true,
            kad: false,
        },
    );
    let [dispatch] = tick.dispatches.as_slice() else {
        panic!("expected one server dispatch")
    };
    assert_eq!(dispatch.lane, ConcreteSearchLane::Server);
    assert_eq!(dispatch.entry.search_id, session.id);
    assert_eq!(dispatch.entry.send_attempts, 1);
}

async fn observe(core: &EmulebbCore, session: &Search) {
    let mut raw = crate::search_observations::tests::raw_file();
    raw.file_size = Some(4096);
    let reporter = Some("192.0.2.9:4661".parse().unwrap());
    let result = crate::search_query::search_result_from_ed2k(
        &session.id,
        &session.spec,
        "server",
        reporter,
        raw.clone(),
    );
    let update = crate::search_observations::ed2k(
        result,
        emulebb_metadata::MetadataObservationOrigin::Server,
        reporter,
        &raw,
    );
    core.apply_search_live_update(&session.id, &session.spec, update)
        .await
        .unwrap();
}

impl Rejected {
    async fn first_write(failed_network: bool) -> Self {
        let root = crate::unique_runtime_dir("rejected-search-transition");
        let network = crate::tests::test_network_config_with_store(
            &root,
            Default::default(),
            Default::default(),
        );
        let path = root.join("metadata.sqlite");
        let core = EmulebbCore::new_with_network(
            "test",
            crate::FileIndex::open(&path).unwrap(),
            root.join("transfers"),
            Some(network),
        )
        .unwrap();
        // Drive only the queue and the real terminal dispatch methods. No network worker.
        assert!(core.search_queue.lock().claim_drain_task());
        let session = core
            .create_search(SearchCreate {
                query: "Sample".into(),
                method: "server".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        dispatch(&core, &session, Instant::now());
        core.update_search_status(&session.id, "running", None, Some("server"))
            .await;
        let cancel = core.state.lock().await.search_cancels[&session.id].clone();
        observe(&core, &session).await;
        core.search_queue.lock().finish(ConcreteSearchLane::Server);
        let db = rusqlite::Connection::open(path).unwrap();
        db.execute_batch(
            "CREATE TRIGGER refuse_terminal BEFORE UPDATE OF status ON search_sessions
            WHEN old.status='running' AND new.status IN ('completed','error')
            BEGIN SELECT RAISE(ABORT,'injected terminal failure'); END;",
        )
        .unwrap();
        let owner = core
            .persistence_owner
            .owner(&core.metadata_store, &core.state)
            .unwrap();
        let gate = Arc::new(PublicationGate::default());
        *owner.publication_gate.lock().unwrap() = Some(Arc::clone(&gate));
        let caller = {
            let core = core.clone();
            let session = session.clone();
            tokio::spawn(async move {
                if failed_network {
                    core.fail_search(
                        &session.id,
                        &session.spec,
                        "server",
                        "server-network-unavailable",
                    )
                    .await;
                } else {
                    core.complete_search_with_results(
                        &session.id,
                        &session.spec,
                        "server",
                        None,
                        None,
                    )
                    .await;
                }
            })
        };
        tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
            .await
            .unwrap();
        let header = core
            .metadata_store
            .search_header(session.id.parse().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(header.data.status, "running");
        assert_eq!(header.result_count, 1);
        *owner.publication_gate.lock().unwrap() = None;
        Self {
            root,
            core,
            owner,
            db,
            session,
            cancel,
            gate,
            caller,
        }
    }

    fn restore(&self) {
        self.db
            .execute_batch("DROP TRIGGER refuse_terminal")
            .unwrap();
    }

    async fn check_retained(&self, status: &str, reason: Option<&str>) {
        let id = self.session.id.parse().unwrap();
        let header = self.core.search_header(id).await.unwrap();
        let header = header.value().as_ref().unwrap();
        assert_eq!(header.data.status, status);
        assert_eq!(header.data.status_reason.as_deref(), reason);
        assert_eq!(header.result_count, 1);
        let page = self.core.search_headers_page(None, 2).await.unwrap();
        assert_eq!(&page.value().items[0], header);
        let results = self
            .core
            .search_result_headers_page(id, 0, 2)
            .await
            .unwrap();
        let items = &results.value().as_ref().unwrap().items;
        assert_eq!(items.len(), 1);
        let observations = self
            .core
            .search_result_observations_page(id, items[0].claim_id, 0, 2, Default::default())
            .await
            .unwrap();
        let rows = &observations.value().as_ref().unwrap().items;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].observation_count, 1);
    }

    async fn close(self) {
        {
            let state = self.core.state.lock().await;
            assert!(state.searches.is_empty());
            assert!(state.search_cancels.is_empty());
        }
        assert_eq!(usage(&self.owner), (0, 0));
        let next = self.core.create_search(self.session.spec).await.unwrap();
        dispatch(&self.core, &next, Instant::now() + SEARCH_QUEUE_DRAIN_SLOT);
        self.core
            .search_queue
            .lock()
            .finish(ConcreteSearchLane::Server);
        assert!(self.core.stop_search(&next.id).await.unwrap());
        assert!(self.core.search_queue.lock().release_drain_task_if_idle());
        self.core.drain_persistence().await.unwrap();
        drop((self.core, self.owner, self.db));
        std::fs::remove_dir_all(self.root).unwrap();
    }
}

#[tokio::test]
async fn rejected_completion_and_network_failure_recover_without_replaying_the_search() {
    for failed in [false, true] {
        let mut run = Rejected::first_write(failed).await;
        run.restore();
        if !failed {
            run.caller.abort();
            assert!((&mut run.caller).await.unwrap_err().is_cancelled());
        }
        run.gate.release.notify_one();
        if failed {
            (&mut run.caller).await.unwrap();
        }
        wait_for_slots(&run.owner, 0).await;
        assert_eq!(run.cancel.is_cancelled(), failed);
        if failed {
            run.check_retained("error", Some("server-network-unavailable"))
                .await;
        } else {
            run.check_retained("completed", None).await;
        }
        run.close().await;
    }
}

#[tokio::test]
async fn persistent_rejection_retires_active_state_and_exposes_storage_error() {
    let mut run = Rejected::first_write(false).await;
    *run.owner.publication_gate.lock().unwrap() = Some(Arc::clone(&run.gate));
    for _ in 2..=MAX_ATTEMPTS {
        run.gate.release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), run.gate.entered.notified())
            .await
            .unwrap();
    }
    *run.owner.publication_gate.lock().unwrap() = None;
    run.gate.release.notify_one();
    tokio::time::timeout(Duration::from_secs(5), &mut run.caller)
        .await
        .unwrap()
        .unwrap();
    assert!(run.cancel.is_cancelled());
    run.check_retained("error", Some(STORAGE_FAILURE)).await;
    run.restore();
    run.close().await;
}

#[tokio::test]
async fn stop_delete_and_clear_win_before_deferred_finalization() {
    #[derive(Clone, Copy)]
    enum Action {
        Stop,
        Delete,
        Clear,
    }
    for action in [Action::Stop, Action::Delete, Action::Clear] {
        let mut run = Rejected::first_write(false).await;
        run.restore();
        let mutation = {
            let core = run.core.clone();
            let id = run.session.id.clone();
            tokio::spawn(async move {
                match action {
                    Action::Stop => assert!(core.stop_search(&id).await.unwrap()),
                    Action::Delete => assert!(core.delete_search(&id).await.unwrap()),
                    Action::Clear => core.clear_searches().await.unwrap(),
                }
            })
        };
        wait_for_slots(&run.owner, 2).await;
        run.gate.release.notify_one();
        mutation.await.unwrap();
        (&mut run.caller).await.unwrap();
        assert!(run.cancel.is_cancelled());
        if matches!(action, Action::Stop) {
            run.check_retained("stopped", None).await;
        } else {
            assert!(
                run.core
                    .search_header(run.session.id.parse().unwrap())
                    .await
                    .unwrap()
                    .value()
                    .is_none()
            );
        }
        run.close().await;
    }
}

#[tokio::test]
async fn owner_drains_deferred_header_and_excludes_late_observation() {
    let mut run = Rejected::first_write(false).await;
    run.restore();
    let late = {
        let core = run.core.clone();
        let session = run.session.clone();
        tokio::spawn(async move { observe(&core, &session).await })
    };
    wait_for_slots(&run.owner, 2).await;
    let closing = {
        let owner = Arc::clone(&run.owner);
        tokio::spawn(async move { owner.close_and_drain().await })
    };
    let cancelled = run.owner.admission.lock().unwrap().cancel_ingress.clone();
    cancelled.cancelled().await;
    run.gate.release.notify_one();
    late.await.unwrap();
    (&mut run.caller).await.unwrap();
    closing.await.unwrap().unwrap();
    let store = &run.core.metadata_store;
    let id = run.session.id.parse().unwrap();
    assert_eq!(
        store.search_header(id).unwrap().unwrap().data.status,
        "completed"
    );
    let claim = store
        .search_result_headers_page(id, 0, 2)
        .unwrap()
        .unwrap()
        .items[0]
        .claim_id;
    let rows = store
        .search_result_observations_page(id, claim, 0, 2)
        .unwrap()
        .unwrap()
        .items;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].observation_count, 1);
    assert_eq!(usage(&run.owner), (0, 0));
    assert!(run.core.search_queue.lock().release_drain_task_if_idle());
    run.core.drain_persistence().await.unwrap();
    drop((run.core, run.owner, run.db));
    std::fs::remove_dir_all(run.root).unwrap();
}

#[tokio::test]
async fn lost_terminal_receipt_recovers_only_accepted_votes_or_faults_without_replay() {
    for injected in [1, 2] {
        let (store, state, owner, publication, events) = search_fixture().await;
        owner
            .observe_content(&events, Some(&publication))
            .await
            .unwrap();
        let mut votes = KadAichSearchVotes::default();
        votes.record("192.0.2.4".parse().unwrap(), [0x12; 20]);
        owner
            .fault
            .store(injected, std::sync::atomic::Ordering::SeqCst);
        let result = owner
            .transition_search(Transition {
                id: publication.search_id.clone(),
                phase: Phase::Completed,
                reason: Some("partial".into()),
                method: Some("server".into()),
                method_token: "server",
                votes: Some(HashMap::from([
                    (publication.result.hash.clone(), votes.clone()),
                    ("ff".repeat(16), votes),
                ])),
            })
            .await;
        let header = store
            .search_header(publication.search_id.parse().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(header.data.status, "completed");
        assert_eq!(header.result_count, 1);
        assert_eq!(
            store.content_observations_page(1, 0, 1).unwrap().items[0]
                .receipt
                .observation_count,
            1
        );
        assert!(state.lock().await.searches.is_empty());
        assert_eq!(usage(&owner), (0, 0));
        if injected == 1 {
            result.unwrap();
            assert_eq!(state.lock().await.kad_aich_search_votes.len(), 1);
            owner.close_and_drain().await.unwrap();
        } else {
            assert!(matches!(result, Err(PersistenceError::CommitUnknown)));
            assert_eq!(state.lock().await.kad_aich_search_votes.len(), 0);
            assert!(matches!(
                owner.check_coherent_state(),
                Err(PersistenceError::CommitUnknown)
            ));
            assert!(owner.close_and_drain().await.is_err());
        }
    }
}
