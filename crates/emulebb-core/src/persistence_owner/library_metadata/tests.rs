use super::super::tests::usage;
use super::*;
use crate::{DownloadCreate, DownloadCreateSource, LibraryTagRequest};
use emulebb_index::FileIndex;

#[tokio::test]
async fn disconnected_copyless_editor_finishes_both_network_publications() {
    let core =
        Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
    let hash = "61".repeat(16);
    let (_, job) = core
        .create_download(DownloadCreate {
            source: DownloadCreateSource::Content {
                hash: hash.clone(),
                name: "Sample.bin".into(),
                size_bytes: Some(32),
            },
            category: None,
            intent: emulebb_metadata::DownloadIntent::Stopped,
            redownload: false,
        })
        .await
        .unwrap();
    let id = job.id;
    drop(job);
    let owner = core
        .persistence_owner
        .owner(&core.metadata_store, &core.state)
        .unwrap();
    let gate = Arc::new(PublicationGate::default());
    *owner.publication_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let caller = {
        let core = Arc::clone(&core);
        let hash = hash.clone();
        tokio::spawn(async move {
            core.edit_library_file_metadata(
                &hash,
                &LibraryFileUpdate {
                    upload_priority: Some(emulebb_metadata::UploadPriority::High),
                    comment: Some("Operator note".into()),
                    rating: Some(4),
                },
            )
            .await
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), gate.entered.notified())
        .await
        .unwrap();
    // The durable edit and Native publication are done; Core publication is held.
    let stored = core
        .metadata_store
        .download_job_manifest(id)
        .unwrap()
        .unwrap();
    assert_eq!(
        (stored.comment.as_str(), stored.rating),
        ("Operator note", 4)
    );
    assert!(core.kad_notes_dirty.lock().unwrap().is_empty());
    let queued = core.ed2k_publish_diagnostics().queued_count;
    caller.abort();
    assert!(caller.await.is_err_and(|error| error.is_cancelled()));
    *owner.publication_gate.lock().unwrap() = None;
    gate.release.notify_one();
    // Existing ordered profile read is a completion barrier, not a retry.
    drop(
        core.library_tags(&LibraryTagRequest::Get("Missing".into()))
            .await
            .unwrap(),
    );
    assert!(core.kad_notes_dirty.lock().unwrap().remove(&hash));
    assert_eq!(core.ed2k_publish_diagnostics().queued_count, queued + 1);
    assert_eq!(usage(&owner), (0, 0));

    // An unchanged note and ordinary priority edit do not dirty Kad notes.
    for request in [
        LibraryFileUpdate {
            comment: Some("Operator note".into()),
            rating: Some(4),
            ..Default::default()
        },
        LibraryFileUpdate {
            upload_priority: Some(emulebb_metadata::UploadPriority::Low),
            ..Default::default()
        },
    ] {
        assert!(
            core.edit_library_file_metadata(&hash, &request)
                .await
                .unwrap()
        );
        assert!(core.kad_notes_dirty.lock().unwrap().is_empty());
        assert_eq!(core.ed2k_publish_diagnostics().queued_count, queued + 1);
    }
    assert!(
        !core
            .edit_library_file_metadata(
                &"ff".repeat(16),
                &LibraryFileUpdate {
                    upload_priority: Some(emulebb_metadata::UploadPriority::Normal),
                    ..Default::default()
                }
            )
            .await
            .unwrap()
    );
    assert_eq!(usage(&owner), (0, 0));
    owner.close_and_drain().await.unwrap();
    core.ed2k_transfers.drain_local_mutations().await.unwrap();
}

#[tokio::test]
async fn uncertain_library_metadata_commit_fences_profile_and_preserves_note_schedule() {
    let root = crate::unique_runtime_dir("uncertain-library-metadata");
    let database = root.join("metadata.sqlite");
    let core = EmulebbCore::new(
        "test",
        FileIndex::open(&database).unwrap(),
        root.join("transfers"),
    )
    .unwrap();
    let hash = "62".repeat(16);
    let (_, job) = core
        .create_download(DownloadCreate {
            source: DownloadCreateSource::Content {
                hash: hash.clone(),
                name: "Sample.bin".into(),
                size_bytes: Some(32),
            },
            category: None,
            intent: emulebb_metadata::DownloadIntent::Stopped,
            redownload: false,
        })
        .await
        .unwrap();
    let schedule = emulebb_metadata::MetadataKadOutboundPublish {
        file_hash: hash.clone(),
        key: emulebb_metadata::MetadataKadOutboundPublishKey::Notes,
        published_at_s: 100,
        source_route: None,
    };
    core.metadata_store
        .upsert_kad_outbound_publish(&schedule, 100)
        .unwrap();
    let sql = rusqlite::Connection::open(&database).unwrap();
    sql.execute_batch(
        "CREATE TABLE fixture_parent(id INTEGER PRIMARY KEY);
         CREATE TABLE fixture_child(id INTEGER REFERENCES fixture_parent(id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER refuse_library_metadata AFTER UPDATE OF upload_priority, comment, rating ON known_files
         BEGIN INSERT INTO fixture_child VALUES(1); END;",
    )
    .unwrap();
    drop(sql);
    let before = core
        .metadata_store
        .download_job_manifest(job.id)
        .unwrap()
        .unwrap();

    let error = core
        .edit_library_file_metadata(
            &hash,
            &LibraryFileUpdate {
                comment: Some("Uncommitted note".into()),
                rating: Some(4),
                upload_priority: Some(UploadPriority::High),
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<PersistenceError>(),
        Some(PersistenceError::CommitUnknown)
    ));
    let owner = core
        .persistence_owner
        .owner(&core.metadata_store, &core.state)
        .unwrap();
    assert!(matches!(
        owner.add("ab".repeat(16), "Peer".into()).await,
        Err(PersistenceError::CommitUnknown)
    ));
    let stored = core
        .metadata_store
        .download_job_manifest(job.id)
        .unwrap()
        .unwrap();
    assert_eq!(stored.upload_priority, before.upload_priority);
    assert_eq!(stored.auto_upload_priority, before.auto_upload_priority);
    assert_eq!(stored.comment, before.comment);
    assert_eq!(stored.rating, before.rating);
    assert_eq!(
        core.metadata_store
            .load_kad_outbound_publish_schedule()
            .unwrap()
            .publishes,
        [schedule]
    );
    assert!(core.kad_notes_dirty.lock().unwrap().is_empty());
    assert!(owner.close_and_drain().await.is_err());
    assert!(core.ed2k_transfers.drain_local_mutations().await.is_err());
}
