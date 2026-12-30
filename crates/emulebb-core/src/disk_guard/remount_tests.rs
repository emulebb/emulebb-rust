//! Interleave a completed capacity sample with a same-path allocation replacement.
use super::*;
use crate::{DownloadChange, DownloadCreate, DownloadCreateSource};
use md4::{Digest, Md4};
use std::{cell::Cell, fs};
use tokio::sync::oneshot;

tokio::task_local! {
    static RECEIPT: Cell<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>;
}

pub(super) async fn hold_receipt() {
    if let Ok(Some((reached, release))) = RECEIPT.try_with(Cell::take) {
        reached.send(()).unwrap();
        release.await.unwrap();
    }
}

async fn complete_piece(core: &EmulebbCore, token: JobToken, data: &[u8]) {
    let runtime = &core.ed2k_transfers;
    drop(runtime.store_md4_hashset(token, Vec::new()).await.unwrap());
    runtime.store_piece_data(token, 0, data).await.unwrap();
    let job = runtime.download_job(token.job_id).await.unwrap().unwrap();
    assert!(job.payload_verified);
    assert_eq!(job.checkpointed_bytes, data.len() as u64);
}

async fn advance_healthy_job(core: &EmulebbCore, shutdown: &CancellationToken) {
    let data = b"healthy";
    let hash = Ed2kHash::from_bytes(Md4::digest(data).into());
    let (_, created) = core
        .create_download(DownloadCreate {
            source: DownloadCreateSource::Content {
                hash: hash.to_string(),
                name: "Healthy.bin".into(),
                size_bytes: Some(data.len() as u64),
            },
            category: None,
            intent: DownloadIntent::Started,
            redownload: false,
        })
        .await
        .unwrap();
    let id = created.id;
    drop(created);
    let token = core.metadata_store.download_job(id).unwrap().unwrap().token;
    let mut guard = core.download_attempts.try_enter(token, hash).unwrap();
    assert!(matches!(
        core.check_download_storage_space(&guard, shutdown)
            .await
            .unwrap(),
        DownloadStorageCapacity::Ready(_)
    ));
    core.hydrate_selected_download(&mut guard)
        .await
        .unwrap()
        .unwrap();
    complete_piece(core, guard.token(), data).await;
}

#[tokio::test]
async fn delayed_storage_success_cannot_resume_a_replacement_or_override_stop() {
    // Exercise both an otherwise current receipt and one superseded by another writer.
    for (compete, stop) in [(false, false), (true, false), (true, true)] {
        let root = crate::unique_runtime_dir("delayed-storage-receipt");
        let mount = root.join("mounted");
        let detached = root.join("detached");
        fs::create_dir(&mount).unwrap();
        let core = EmulebbCore::new(
            "delayed-storage-receipt",
            emulebb_index::FileIndex::in_memory().unwrap(),
            root.join("local"),
        )
        .unwrap();
        let runtime = &core.ed2k_transfers;
        let data = b"original";
        let hash = Ed2kHash::from_bytes(Md4::digest(data).into());
        let active = crate::tests::admit_scheduler_test_job(
            runtime,
            &mount,
            hash,
            "Sample.bin".into(),
            data.len() as u64,
        )
        .await;
        let id = active.job_id;
        let payload = runtime.payload_path(id).unwrap();
        let guard = core.download_attempts.try_enter(active, hash).unwrap();
        let next = runtime
            .release_download_job_execution(active)
            .await
            .unwrap()
            .unwrap();
        core.finish_download_for_storage(guard, Some(next)).await;
        let mut retry = core.download_attempts.try_enter(next, hash).unwrap();
        assert!(retry.was_waiting_for_storage());
        let job = || core.metadata_store.download_job(id).unwrap().unwrap();
        let allocation = job().storage.unwrap();
        assert!(allocation.identity.is_some());
        let shutdown = CancellationToken::new();
        let result = tokio::time::timeout(STORAGE_ADMISSION_DEADLINE, async {
            let (reached, ready) = oneshot::channel();
            let (resume, release) = oneshot::channel();
            let probe = RECEIPT.scope(
                Cell::new(Some((reached, release))),
                core.check_download_storage_space(&retry, &shutdown),
            );
            tokio::pin!(probe);
            tokio::select! {
                result = &mut probe => panic!("expected a held successful receipt, got {result:?}"),
                result = ready => result.unwrap(),
            }
            // No device notification. Copy even the authority marker to the replacement.
            fs::rename(&mount, &detached).unwrap();
            assert!(!allocation.path.exists());
            fs::create_dir_all(&allocation.path).unwrap();
            let original = detached.join(allocation.path.strip_prefix(&mount).unwrap());
            for entry in fs::read_dir(original).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_file() {
                    fs::copy(entry.path(), allocation.path.join(entry.file_name())).unwrap();
                }
            }
            fs::write(&payload, b"foreign").unwrap();
            if compete {
                advance_healthy_job(&core, &shutdown).await;
            }
            if stop {
                assert_eq!(
                    core.stop_download(id).await.unwrap(),
                    DownloadChange::Changed
                );
            }
            resume.send(()).unwrap();
            probe.await.unwrap()
        })
        .await
        .expect("storage receipt or unrelated job stalled");
        assert_eq!(
            result,
            if stop {
                DownloadStorageCapacity::Ineligible
            } else {
                DownloadStorageCapacity::Waiting
            }
        );
        assert!(core.download_attempts.storage_reservations().is_empty());
        assert!(runtime.transfer_dir_path(id).is_err());
        assert_eq!(fs::read(&payload).unwrap(), b"foreign");
        assert_eq!(job().storage.as_ref(), Some(&allocation));
        assert!(job().storage_failure.is_none());

        fs::rename(&mount, root.join("replacement")).unwrap();
        fs::rename(&detached, &mount).unwrap();
        if stop {
            assert!(retry.cancellation().is_cancelled());
            drop(retry);
            assert!(core.select_download_execution(id).await.unwrap().is_none());
            assert_eq!(job().intent, DownloadIntent::Stopped);
        } else {
            assert!(retry.was_waiting_for_storage());
            assert_eq!(job().token, next);
            assert!(matches!(
                core.check_download_storage_space(&retry, &shutdown)
                    .await
                    .unwrap(),
                DownloadStorageCapacity::Ready(_)
            ));
            assert!(!retry.was_waiting_for_storage());
            core.hydrate_selected_download(&mut retry)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(job().storage.as_ref(), Some(&allocation));
            complete_piece(&core, retry.token(), data).await;
            assert_eq!(fs::read(&payload).unwrap(), data);
        }
    }
}
