use super::*;
use crate::{DownloadCreate, DownloadCreateSource, EmulebbCore, FileIndex};
use emulebb_metadata::{DownloadIntent, DownloadJobQuery};

fn setup() -> (Arc<EmulebbCore>, Arc<PersistenceOwner>) {
    let core =
        Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
    let owner = core
        .persistence_owner
        .owner(&core.metadata_store, &core.state)
        .unwrap();
    (core, owner)
}

fn request() -> DownloadCreate {
    DownloadCreate {
        source: DownloadCreateSource::Content {
            hash: "87".repeat(16),
            name: "Sample.bin".into(),
            size_bytes: None,
        },
        category: None,
        intent: DownloadIntent::Started,
        redownload: false,
    }
}

#[tokio::test]
async fn caller_abort_after_sql_cannot_skip_scheduler_publication() {
    let (core, owner) = setup();
    let mut events = core.subscribe_download_events(crate::DownloadEventResetReason::Initial, None);
    let gate = Arc::new(PublicationGate::default());
    *owner.publication_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let caller = {
        let core = Arc::clone(&core);
        tokio::spawn(async move { core.create_download(request()).await })
    };
    gate.entered.notified().await;
    let page = core
        .metadata_store
        .download_job_page(DownloadJobQuery::default())
        .unwrap();
    assert_eq!(page.jobs.len(), 1);
    assert_eq!(page.jobs[0].intent, DownloadIntent::Started);
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    *owner.publication_gate.lock().unwrap() = None;
    gate.release.notify_one();
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        core.download_attempts.changed.notified(),
    )
    .await
    .unwrap();
    owner.close_and_drain().await.unwrap();
    assert!(
        matches!(events.receiver.try_recv().unwrap(),crate::DownloadEvent::Changed{download_id,..} if download_id.get()==1)
    );
    assert_eq!(super::super::tests::usage(&owner), (0, 0));
}

#[tokio::test]
async fn shared_owner_refusal_precedes_durable_creation() {
    let (core, owner) = setup();
    let guard = core.state.lock().await;
    let mut writers = Vec::new();
    for value in 0..MAX_SLOTS {
        let owner = Arc::clone(&owner);
        writers.push(tokio::spawn(async move {
            owner.add(format!("{value:032x}"), "Sample".into()).await
        }));
    }
    super::super::tests::wait_for_slots(&owner, MAX_SLOTS).await;
    let error = core.create_download(request()).await.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<PersistenceError>(),
        Some(PersistenceError::Busy)
    ));
    assert!(
        core.metadata_store
            .download_job_page(DownloadJobQuery::default())
            .unwrap()
            .jobs
            .is_empty()
    );
    drop(guard);
    for writer in writers {
        writer.await.unwrap().unwrap();
    }
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn create_keeps_its_response_capacity_when_pressure_arrives_after_commit() {
    let (core, owner) = setup();
    let gate = Arc::new(PublicationGate::default());
    *owner.publication_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let name = "a".repeat(65_536);
    let create = {
        let core = Arc::clone(&core);
        let mut request = request();
        let DownloadCreateSource::Content {
            name: request_name, ..
        } = &mut request.source
        else {
            unreachable!();
        };
        request_name.clone_from(&name);
        tokio::spawn(async move { core.create_download(request).await })
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), gate.entered.notified())
        .await
        .expect("the download did not reach the post-commit gate");
    let jobs = core
        .metadata_store
        .download_job_page(DownloadJobQuery::default())
        .unwrap()
        .jobs;
    assert_eq!(jobs.len(), 1);

    // Hold every remaining response allowance while the committed request
    // projects its own receipt. A fresh allocation of this name could not fit.
    let mut pressure = Vec::new();
    loop {
        match core
            .ed2k_transfers
            .reserve_download_admission_response()
            .await
        {
            Ok(reservation) => pressure.push(reservation),
            Err(error) => {
                assert!(matches!(
                    error.downcast_ref::<emulebb_ed2k::ed2k_transfer::LocalMutationError>(),
                    Some(emulebb_ed2k::ed2k_transfer::LocalMutationError::Busy)
                ));
                break;
            }
        }
    }
    gate.release.notify_one();
    let (created, response) = create.await.unwrap().unwrap();
    assert!(created);
    assert_eq!(response.id, jobs[0].token.job_id);
    assert_eq!(response.name, name);
    drop(response);
    drop(pressure);
    owner.close_and_drain().await.unwrap();
}
