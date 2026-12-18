//! Retained structural hash deltas with content publication in the same unit.
use super::publication::{ContentPublication, Md4PublicationDeferred, PublicationGuards};
use super::*;
use crate::ed2k_transfer as transfer;
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{JobId, JobToken};
use std::sync::atomic::Ordering;

const HASH_WORKSPACE: usize = PUBLICATION_WORKSPACE + 512 * 1024;
const PARKED_WORKSPACE: usize = 128 * 1024;
impl LocalMutationRegistry {
    fn submit_md4_hashes(
        &self,
        runtime: &transfer::Ed2kTransferRuntime,
        token: JobToken,
        input: &mut Option<Vec<[u8; 16]>>,
        guard: transfer::store::ScopedLockGuard<JobId>,
    ) -> Result<oneshot::Receiver<Result<()>>> {
        let input_ref = input.as_ref().expect("unadmitted MD4 input");
        ensure!(
            input_ref.len() <= 28_259 && input_ref.capacity() <= 65_536,
            LocalMutationError::TooLarge
        );
        let mut state = self.state.lock().map_err(|_| LocalMutationError::Unknown)?;
        Self::reap(&mut state);
        let (resident_write, lease) = self.residents.reserve_with(token.job_id, || {
            Self::reserve_unit(&mut state, HASH_WORKSPACE, true, false)
        })?;
        let hashes = input.take().expect("admitted MD4 input");
        let metadata = runtime.metadata.clone();
        let locks = Arc::clone(&runtime.content_locks);
        let eligibility = Arc::clone(&runtime.share_eligibility);
        let cache = Arc::clone(&runtime.manifest_cache);
        let failed = Arc::clone(&runtime.share_publication_failed);
        let dirty = Arc::clone(&runtime.category_root_dirty);
        let publication = ContentPublication::new(runtime);
        let (sender, receipt) = oneshot::channel();
        #[cfg(test)]
        let publication_gate = state.publication_gate.take();
        #[cfg(test)]
        let root_parked = state.md4_root_parked.take();
        state.tasks.spawn(async move {
            let worker = tokio::task::spawn_blocking(move || {
                let mut lease = lease;
                let mut committed = false;
                let result = (|| {
                let job = metadata
                    .download_job(token.job_id)?
                    .ok_or_else(|| anyhow!("missing MD4 callback job"))?;
                ensure!(job.token == token, "stale MD4 callback generation");
                let size = job
                    .expected_size_bytes
                    .ok_or_else(|| anyhow!("MD4 callback needs admitted size"))?;
                ensure!(
                    hashes.len() == usize::from(transfer::hashset::expected_md4_hash_count(size)?),
                    "unexpected MD4 hashset length"
                );
                transfer::hashset::validate_md4_hashset(&job.file_hash, &hashes)?;
                let hash = job.file_hash.parse::<emulebb_kad_proto::Ed2kHash>()?;
                let _content = transfer::store::scoped_lock(&locks, job.file_hash.clone())
                    .blocking_lock_owned();
                let _stripe = eligibility.begin_mutation(&[hash.0])?;
                ensure!(
                    metadata.activate_download_md4_hashes(token, &hashes)?,
                    "stale MD4 callback"
                );
                committed = true;
                #[cfg(test)]
                if let Some((reached, release)) = publication_gate {
                    let _ = reached.send(());
                    let _ = release.recv();
                }
                {
                    let mut cache = cache.blocking_lock();
                    if let Some(manifest) =
                        cache.get_mut(&token.job_id).filter(|m| m.token == token)
                    {
                        manifest.write_with(resident_write, |manifest| {
                            // Drop the old list before allocating its exact-capacity replacement.
                            manifest.md4_hashset = Vec::with_capacity(hashes.len());
                            manifest.md4_hashset.extend(hashes.iter().map(hex::encode));
                            manifest.md4_hashset_acquired = true;
                            Ok(())
                        })?;
                    }
                }
                // Raw input and publication scratch do not overlap. The resident
                // replacement is the selected job's cache, not a second DTO.
                drop(hashes);
                drop(job);
                let result = publication.publish_md4(
                    hash,
                    &mut lease,
                    PublicationGuards {
                        content: _content,
                        stripe: _stripe,
                        job: Some((token, guard)),
                    },
                );
                Ok((hash, result))
                })();
                (publication, lease, committed, result)
            });
            let (result, outcome) = match worker.await {
                Ok((publication, lease, committed, result)) => {
                    let result = match result {
                        Ok((hash, result)) => finish_md4_publication(
                            publication, lease, token, hash, result,
                            #[cfg(test)]
                            root_parked,
                        ).await,
                        Err(error) => Err(error),
                    };
                    match result {
                        Err(error) if committed => {
                            tracing::error!(%error, "MD4 activation committed but publication failed");
                            (Err(LocalMutationError::Committed.into()), 1)
                        }
                        result => (result, 0),
                    }
                }
                Err(_) => (Err(LocalMutationError::Unknown.into()), 2),
            };
            if outcome != 0 {
                failed.store(true, Ordering::Release);
                dirty.store(true, Ordering::Release);
            }
            let _ = sender.send(result);
            outcome
        });
        Ok(receipt)
    }
}

async fn finish_md4_publication(
    mut publication: ContentPublication,
    mut lease: CapacityLease,
    token: JobToken,
    hash: Ed2kHash,
    mut result: Result<Option<u64>>,
    #[cfg(test)] mut root_parked: Option<oneshot::Sender<()>>,
) -> Result<()> {
    let mut overlap = None;
    let mut contention_retries = 0;
    loop {
        match result {
            Ok(published) => {
                if let (Some(overlap_root_epoch), Some(published_root_epoch)) = (overlap, published)
                {
                    tracing::info!(
                        event = "md4_activation_publication_completed",
                        job_id = token.job_id.get(),
                        generation = token.generation,
                        file_hash = %hash,
                        overlap_root_epoch,
                        published_root_epoch,
                        "MD4 activation publication completed after root overlap"
                    );
                }
                return Ok(());
            }
            Err(error) => {
                let Some(deferred) = error.downcast_ref() else {
                    return Err(error);
                };
                match *deferred {
                    Md4PublicationDeferred::RootInProgress(root_epoch) => {
                        if overlap.is_none() {
                            overlap = Some(root_epoch);
                            tracing::info!(
                                event = "md4_activation_catalog_overlap",
                                job_id = token.job_id.get(),
                                generation = token.generation,
                                file_hash = %hash,
                                root_epoch,
                                "MD4 activation waiting for catalog root publication"
                            );
                        }
                    }
                    Md4PublicationDeferred::Contended => {
                        contention_retries += 1;
                        ensure!(
                            contention_retries < 100,
                            "content publication could not stabilize"
                        );
                    }
                }
            }
        }
        // WHY: SQLite already owns the MD4 identity. A root writer may take
        // seconds to settle and must progress without our job/content locks,
        // filesystem allowance or blocking-pool thread. Retry projection only.
        lease.park_publication(PARKED_WORKSPACE)?;
        #[cfg(test)]
        if let Some(parked) = root_parked.take() {
            let _ = parked.send(());
        }
        let locks = loop {
            publication.wait_for_root_publication().await;
            let locks = publication.lock_md4_publication(hash, token).await;
            if lease.try_resume_publication(PUBLICATION_WORKSPACE)? {
                break locks;
            }
            drop(locks);
            lease
                .wait_for_publication_capacity(PUBLICATION_WORKSPACE)
                .await?;
        };
        (publication, lease, result) = tokio::task::spawn_blocking(move || {
            let result = publication.resume_md4(hash, token, &mut lease, locks);
            (publication, lease, result)
        })
        .await
        .map_err(|_| LocalMutationError::Unknown)?;
    }
}
impl transfer::Ed2kTransferRuntime {
    pub(in crate::ed2k_transfer) async fn activate_md4_hashes(
        &self,
        token: JobToken,
        hashes: Vec<[u8; 16]>,
    ) -> Result<()> {
        let mut input = Some(hashes);
        let mut priority = None;
        loop {
            let capacity_revision = self.local_mutations.capacity_revision();
            let submitted = self.local_mutations.submit_md4_hashes(
                self,
                token,
                &mut input,
                self.lock_manifest(token).await,
            );
            match submitted {
                Ok(receipt) => {
                    drop(priority.take());
                    return receipt.await.map_err(|_| LocalMutationError::Unknown)?;
                }
                Err(error)
                    if matches!(
                        error.downcast_ref::<LocalMutationError>(),
                        Some(LocalMutationError::Busy)
                    ) =>
                {
                    self.local_mutations
                        .wait_for_durable_capacity(capacity_revision, &mut priority)
                        .await?
                }
                Err(error) => return Err(error),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use md4::{Digest, Md4};
    use std::time::Duration;

    #[test]
    fn md4_overlap_releases_publication_resources_and_resumes_the_same_job() {
        // The root transaction needs the only available blocking thread.
        // Polling an odd epoch in the original worker would block it.
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap()
            .block_on(assert_md4_overlap_recovers());
    }

    async fn assert_md4_overlap_recovers() {
        let profile = crate::paths::unique_test_dir("job-md4-root-overlap");
        let runtime = Arc::new(transfer::Ed2kTransferRuntime::load_or_create(&profile).unwrap());
        let database = rusqlite::Connection::open(profile.join("metadata.sqlite")).unwrap();
        database
            .execute_batch(
                "CREATE TABLE md4_test_activations (job_id INTEGER NOT NULL);
             CREATE TRIGGER md4_test_commit AFTER UPDATE OF md4_hashset_acquired ON download_jobs
             WHEN NEW.md4_hashset_acquired=1
             BEGIN INSERT INTO md4_test_activations VALUES (NEW.id); END;",
            )
            .unwrap();
        let body = b"verified after the same download resumes";
        let hash = Ed2kHash::from_bytes(Md4::digest(body).into());
        let job = transfer::test_support::admit_download_job(
            &runtime,
            hash,
            "md4-overlap.bin".into(),
            body.len() as u64,
        );
        drop(runtime.ensure_job(&job).await.unwrap());
        let token = job.token;
        let root = profile.join("library");
        std::fs::create_dir(&root).unwrap();
        runtime
            .metadata
            .clone()
            .replace_shared_directory_roots(&[emulebb_metadata::MetadataSharedDirectoryRoot {
                path: root.clone(),
                watch_enabled: false,
                monitor_owned: false,
                shareable: true,
                accessible: true,
            }])
            .unwrap();
        let (reached, committed) = oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        runtime
            .local_mutations
            .install_publication_gate(reached, resume);
        let (parked, waiting) = oneshot::channel();
        runtime
            .local_mutations
            .state
            .lock()
            .unwrap()
            .md4_root_parked = Some(parked);
        let caller = {
            let runtime = Arc::clone(&runtime);
            tokio::spawn(async move {
                runtime
                    .store_md4_hashset(token, Vec::new())
                    .await
                    .map(|manifest| manifest.md4_hashset_acquired)
            })
        };
        tokio::time::timeout(Duration::from_secs(5), committed)
            .await
            .unwrap()
            .unwrap();
        let root_change = runtime.begin_category_root_mutation().await.unwrap();
        assert!(
            runtime
                .metadata
                .download_job_manifest(token.job_id)
                .unwrap()
                .unwrap()
                .md4_hashset_acquired
        );
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .unwrap()
            .unwrap();
        assert!(!caller.is_finished());
        let job_guard = transfer::store::scoped_lock(&runtime.manifest_locks, token.job_id)
            .try_lock_owned()
            .expect("parked publisher must release its job guard");
        let content_guard = transfer::store::scoped_lock(&runtime.content_locks, hash.to_string())
            .try_lock_owned()
            .expect("parked publisher must release its content guard");
        assert!(
            runtime
                .share_eligibility
                .stripe_snapshot(&[hash.0])
                .is_some()
        );
        drop((job_guard, content_guard));

        let capacity = Arc::clone(&runtime.local_mutations.state.lock().unwrap().capacity);
        assert_eq!(capacity.usage().bytes, PARKED_WORKSPACE);
        let bytes = capacity.limits.transient_bytes() - PARKED_WORKSPACE;
        let pressure = capacity.reserve(bytes, false, false).unwrap();
        let capacity_waiting = capacity.phase_wait_signal();
        let metadata = runtime.metadata.clone();
        let root_commit = tokio::task::spawn_blocking(move || {
            assert!(metadata.set_shared_root_accessible(&root, false).unwrap());
            drop(root_change);
        });
        tokio::time::timeout(Duration::from_secs(5), root_commit)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), capacity_waiting)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !caller.is_finished(),
            "publication must wait for scratch admission"
        );
        let contender = transfer::store::scoped_lock(&runtime.manifest_locks, token.job_id)
            .try_lock_owned()
            .expect("a capacity wait must leave the job unlocked");
        drop(pressure);
        tokio::task::yield_now().await;
        tokio::time::timeout(
            Duration::from_secs(5),
            tokio::task::spawn_blocking(move || drop(contender)),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(5), caller)
                .await
                .unwrap()
                .unwrap()
                .unwrap()
        );
        let count: i64 = database
            .query_row(
                "SELECT count(*) FROM md4_test_activations WHERE job_id=?1",
                [token.job_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
        database
            .execute_batch("DROP TRIGGER md4_test_commit; DROP TABLE md4_test_activations;")
            .unwrap();
        assert!(!runtime.share_publication_failed.load(Ordering::Acquire));
        runtime
            .store_piece_data_unfinalized(token, 0, body)
            .await
            .unwrap();
        runtime.drain_local_mutations().await.unwrap();
        drop(runtime);
        drop(database);

        let restarted = transfer::Ed2kTransferRuntime::load_or_create(&profile).unwrap();
        let manifest = restarted.manifest(token).await.unwrap();
        assert_eq!(manifest.token, token);
        assert!(manifest.md4_hashset_acquired);
        assert_eq!(manifest.pieces[0].bytes_written, body.len() as u64);
        drop(manifest);
        drop(restarted);
        std::fs::remove_dir_all(profile).unwrap();
    }

    #[tokio::test]
    async fn md4_waiter_wakes_after_abandoned_root_without_publishing_a_superseded_job() {
        let profile = crate::paths::unique_test_dir("job-md4-abandoned-root");
        let runtime = Arc::new(transfer::Ed2kTransferRuntime::load_or_create(&profile).unwrap());
        let hash = Ed2kHash::from_bytes([0x62; 16]);
        let job = transfer::test_support::admit_download_job(
            &runtime,
            hash,
            "superseded-md4.bin".into(),
            16,
        );
        drop(runtime.ensure_job(&job).await.unwrap());
        let token = job.token;
        let (reached, committed) = oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        runtime
            .local_mutations
            .install_publication_gate(reached, resume);
        let (parked, waiting) = oneshot::channel();
        runtime
            .local_mutations
            .state
            .lock()
            .unwrap()
            .md4_root_parked = Some(parked);
        let caller = {
            let runtime = Arc::clone(&runtime);
            tokio::spawn(async move { runtime.activate_md4_hashes(token, Vec::new()).await })
        };
        tokio::time::timeout(Duration::from_secs(5), committed)
            .await
            .unwrap()
            .unwrap();
        let root_change = runtime.begin_category_root_mutation().await.unwrap();
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), waiting)
            .await
            .unwrap()
            .unwrap();
        let catalog_generation = runtime.shared_catalog_generation.load(Ordering::Acquire);
        assert!(runtime.metadata.stop_download_job(token).unwrap());
        drop(root_change);
        tokio::time::timeout(Duration::from_secs(5), caller)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let stopped = runtime
            .metadata
            .download_job(token.job_id)
            .unwrap()
            .unwrap();
        assert_eq!(stopped.token.generation, token.generation + 1);
        assert_eq!(stopped.intent, emulebb_metadata::DownloadIntent::Stopped);
        assert_eq!(
            runtime.shared_catalog_generation.load(Ordering::Acquire),
            catalog_generation
        );
        assert!(!runtime.share_publication_failed.load(Ordering::Acquire));
        runtime.drain_local_mutations().await.unwrap();
        drop(runtime);
        std::fs::remove_dir_all(profile).unwrap();
    }

    #[tokio::test]
    async fn md4_activation_caller_and_first_drain_cancel_after_sql_keep_publication_owned() {
        let root = crate::paths::unique_test_dir("job-md4-cancel");
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let runtime = Arc::new(
            transfer::Ed2kTransferRuntime::load_or_create_with_metadata(&root, metadata.clone())
                .unwrap(),
        );
        let admitted = metadata
            .admit_download_job(&emulebb_metadata::DownloadJobRequest {
                file_hash: "61".repeat(16),
                display_name: "hash-evidence.bin".into(),
                expected_size_bytes: Some(16),
                category_id: None,
                intent: emulebb_metadata::DownloadIntent::Started,
                piece_size: transfer::ED2K_PART_SIZE,
            })
            .unwrap()
            .job;
        let job = transfer::new_transfer_job(
            admitted.token,
            admitted.file_hash.parse().unwrap(),
            admitted.display_name,
            16,
        );
        let mut manifest = transfer::Ed2kResumeManifest::new(&job);
        manifest.md4_hashset_acquired = false;
        manifest.pieces[0].bytes_written = 7;
        metadata
            .upsert_transfer_manifest(
                &transfer::transfer_sql::manifest_to_metadata(&manifest).unwrap(),
            )
            .unwrap();
        runtime.manifest_cache.lock().await.insert_fixture(
            job.token.job_id,
            runtime
                .local_mutations
                .residents
                .copy_manifest(&manifest)
                .unwrap(),
        );
        let (reached, ready) = oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        runtime
            .local_mutations
            .install_publication_gate(reached, resume);
        let worker = Arc::clone(&runtime);
        let caller =
            tokio::spawn(async move { worker.activate_md4_hashes(job.token, Vec::new()).await });
        tokio::time::timeout(std::time::Duration::from_secs(5), ready)
            .await
            .unwrap()
            .unwrap();
        assert!(
            metadata
                .download_job_manifest(job.token.job_id)
                .unwrap()
                .unwrap()
                .md4_hashset_acquired
        );
        assert!(!runtime.manifest_cache.lock().await[&job.token.job_id].md4_hashset_acquired);
        caller.abort();
        let _ = caller.await;
        let pending = runtime.local_mutations.signal_next_pending_drain();
        let worker = Arc::clone(&runtime);
        let first = tokio::spawn(async move { worker.local_mutations.seal_and_drain().await });
        tokio::time::timeout(std::time::Duration::from_secs(5), pending)
            .await
            .unwrap()
            .unwrap();
        first.abort();
        let _ = first.await;
        release.send(()).unwrap();
        runtime.local_mutations.seal_and_drain().await.unwrap();
        {
            let cache = runtime.manifest_cache.lock().await;
            assert!(cache[&job.token.job_id].md4_hashset_acquired);
            assert_eq!(cache[&job.token.job_id].pieces[0].bytes_written, 7);
        }
        drop(runtime);
        drop(metadata);
        std::fs::remove_dir_all(root).unwrap();
    }
}
