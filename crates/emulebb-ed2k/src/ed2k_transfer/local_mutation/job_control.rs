//! Retained logical admission and execution fencing; physical allocation remains separate.
use super::read_result::RetainedRead;
use super::*;
use crate::ed2k_transfer as transfer;
use emulebb_metadata::{
    DownloadAdmissionEvidence, DownloadDeliveryDestination, DownloadJobAdmission,
    DownloadJobRecord, DownloadJobRequest, DownloadJobStorageFailure,
    DownloadJobStorageFailureOutcome, JobToken,
};
use std::{
    path::{Path, PathBuf},
    sync::atomic::Ordering,
};

const CONTROL_WORKSPACE: usize = PUBLICATION_WORKSPACE + 1024 * 1024;

enum Control<'a> {
    Admit(
        &'a DownloadJobRequest,
        bool,
        &'a DownloadAdmissionEvidence,
        Option<&'a transfer::DownloadJobChangeObserver>,
    ),
    Start(
        JobToken,
        &'a Path,
        Option<&'a transfer::DownloadJobChangeObserver>,
    ),
    RetryDelivery(JobToken, Option<&'a transfer::DownloadJobChangeObserver>),
    Begin(JobToken, Option<&'a Path>),
    End(
        JobToken,
        transfer::store::ScopedLockGuard<emulebb_metadata::JobId>,
    ),
    Learn(
        JobToken,
        u64,
        Option<&'a transfer::DownloadJobChangeObserver>,
    ),
    Fail(
        JobToken,
        &'a DownloadJobStorageFailure,
        Option<&'a DownloadDeliveryDestination>,
        Option<&'a transfer::DownloadJobChangeObserver>,
    ),
}
enum OwnedControl {
    Admit(
        DownloadJobRequest,
        bool,
        DownloadAdmissionEvidence,
        Option<transfer::DownloadJobChangeObserver>,
    ),
    Start(
        JobToken,
        PathBuf,
        Option<transfer::DownloadJobChangeObserver>,
    ),
    RetryDelivery(JobToken, Option<transfer::DownloadJobChangeObserver>),
    Begin(JobToken, Option<PathBuf>),
    End(
        JobToken,
        transfer::store::ScopedLockGuard<emulebb_metadata::JobId>,
    ),
    Learn(JobToken, u64, Option<transfer::DownloadJobChangeObserver>),
    Fail(
        JobToken,
        DownloadJobStorageFailure,
        Option<DownloadDeliveryDestination>,
        Option<transfer::DownloadJobChangeObserver>,
    ),
}
enum ControlResult {
    Admission(DownloadJobAdmission),
    Job(Option<DownloadJobRecord>),
    Failure(DownloadJobStorageFailureOutcome),
}
impl ControlResult {
    fn job(&self) -> Option<&DownloadJobRecord> {
        match self {
            Self::Admission(value) => Some(&value.job),
            Self::Job(value) => value.as_ref(),
            Self::Failure(value) => value.job.as_ref(),
        }
    }
}
impl LocalMutationRegistry {
    fn submit_control(
        &self,
        runtime: &transfer::Ed2kTransferRuntime,
        change: Control<'_>,
    ) -> Result<oneshot::Receiver<Result<RetainedRead<ControlResult>>>> {
        // Validate caller backing before cloning it under the admitted workspace.
        match &change {
            Control::Admit(request, _, evidence, _) => {
                evidence.payload_bytes()?;
                ensure!(
                    request.file_hash.len() == 32
                        && request.display_name.len() <= MAX_DOWNLOAD_NAME_BYTES,
                    LocalMutationError::TooLarge
                );
            }
            Control::Start(_, path, _) => {
                withdrawal_path_charge(path)?;
            }
            Control::Begin(_, path) => {
                if let Some(path) = path {
                    withdrawal_path_charge(path)?;
                }
            }
            Control::RetryDelivery(..)
            | Control::End(..)
            | Control::Learn(..)
            | Control::Fail(..) => {}
        }
        // WHY: selection's caller cannot rebind its prepared peer until it
        // receives the committed successor. Reject a competing root writer
        // before SQL or keep the same stable cut through that publication.
        let selection = if matches!(&change, Control::Begin(..)) {
            let guard = Arc::clone(&runtime.category_root_selection)
                .try_read_owned()
                .map_err(|_| LocalMutationError::Busy)?;
            ensure!(
                runtime
                    .category_root_epoch
                    .load(Ordering::Acquire)
                    .is_multiple_of(2),
                LocalMutationError::Busy
            );
            Some(guard)
        } else {
            None
        };
        let mut state = self.state.lock().map_err(|_| LocalMutationError::Unknown)?;
        Self::reap(&mut state);
        let lease = Self::reserve_unit(&mut state, CONTROL_WORKSPACE, true, false)?;
        let change = match change {
            Control::Admit(request, redownload, evidence, observer) => OwnedControl::Admit(
                request.clone(),
                redownload,
                evidence.clone(),
                observer.cloned(),
            ),
            Control::Start(token, path, observer) => {
                OwnedControl::Start(token, path.to_owned(), observer.cloned())
            }
            Control::RetryDelivery(token, observer) => {
                OwnedControl::RetryDelivery(token, observer.cloned())
            }
            Control::Begin(token, path) => OwnedControl::Begin(token, path.map(Path::to_owned)),
            Control::End(token, guard) => OwnedControl::End(token, guard),
            Control::Learn(token, size, observer) => {
                OwnedControl::Learn(token, size, observer.cloned())
            }
            Control::Fail(token, failure, delivery_preflight, observer) => OwnedControl::Fail(
                token,
                failure.clone(),
                delivery_preflight.cloned(),
                observer.cloned(),
            ),
        };
        let metadata = runtime.metadata.clone();
        let publication = super::publication::ContentPublication::new(runtime);
        let locks = Arc::clone(&runtime.content_locks);
        let eligibility = Arc::clone(&runtime.share_eligibility);
        let cache = Arc::clone(&runtime.manifest_cache);
        let sessions = Arc::clone(&runtime.job_storage);
        let payloads = Arc::clone(&runtime.payload_handles);
        let checkpoints = Arc::clone(&runtime.manifest_checkpoint_state);
        let activity = Arc::clone(&runtime.download_activity);
        let sources = Arc::clone(&runtime.download_sources);
        let votes = Arc::clone(&runtime.aich_root_corroboration);
        let blackboxes = Arc::clone(&runtime.corruption_blackbox);
        let source_exchange = runtime.source_exchange.clone();
        let epoch = Arc::clone(&runtime.category_root_epoch);
        let dirty = Arc::clone(&runtime.category_root_dirty);
        let failed = Arc::clone(&runtime.share_publication_failed);
        let (sender, receipt) = oneshot::channel();
        #[cfg(test)]
        let gate = state.publication_gate.take();
        Self::spawn_unit_reply(&mut state, lease, sender, move |lease| {
            let _selection = selection;
            let mut committed = false;
            let work = || -> Result<RetainedRead<ControlResult>> {
                let (hash, old_token) = match &change {
                    OwnedControl::Admit(request, ..) => (request.file_hash.clone(), None),
                    OwnedControl::Start(token, ..)
                    | OwnedControl::RetryDelivery(token, _)
                    | OwnedControl::Begin(token, _)
                    | OwnedControl::End(token, _)
                    | OwnedControl::Learn(token, ..)
                    | OwnedControl::Fail(token, ..) => {
                        let Some(job) = metadata.download_job(token.job_id)? else {
                            return Ok(RetainedRead::new(
                                ControlResult::Job(None),
                                lease.take_result(),
                            ));
                        };
                        (job.file_hash, Some(*token))
                    }
                };
                let hash = hash.parse::<emulebb_kad_proto::Ed2kHash>()?;
                // Filesystem capacity and SQL snapshots are acquired before any
                // content/stripe guard. The original worker owns every phase.
                let availability = if let OwnedControl::Admit(request, redownload, evidence, _) =
                    &change
                {
                    let root_cut = epoch.load(Ordering::Acquire);
                    ensure!(root_cut.is_multiple_of(2), LocalMutationError::Busy);
                    let cut = metadata.capture_download_availability()?;
                    let active = metadata.active_download_job(&hash.to_string())?.is_some();
                    let state = if active || *redownload {
                        emulebb_metadata::LocalContentAvailability::Unavailable
                    } else {
                        // Retain all admitted input through the filesystem phase.
                        let input_bytes =
                            128 * 1024 + request.display_name.len() + evidence.payload_bytes()?;
                        lease.enter_filesystem(input_bytes, super::availability::WORKSPACE)?;
                        let mut budget = super::availability::ScanBudget::default();
                        let (mut state, present) = super::availability::scan(
                            &metadata,
                            &hash.to_string(),
                            &cut,
                            &mut budget,
                        )?;
                        drop(present);
                        #[cfg(test)]
                        lease.pause_after_probe();
                        // WHY: a physical-only change during a scheduling gap
                        // must not turn stale absence into creation permission.
                        // Both passes share one work budget. After the final
                        // probe neither capacity nor content admission may wait.
                        if state == emulebb_metadata::LocalContentAvailability::ConfirmedAbsent {
                            let (fresh, present) = super::availability::scan(
                                &metadata,
                                &hash.to_string(),
                                &cut,
                                &mut budget,
                            )?;
                            drop(present);
                            state = fresh;
                        }
                        lease.try_enter_publication(CONTROL_WORKSPACE)?;
                        state
                    };
                    Some((cut, root_cut, state))
                } else {
                    None
                };
                let content_lock = transfer::store::scoped_lock(&locks, hash.to_string());
                let content = if matches!(&change, OwnedControl::Admit(..)) {
                    content_lock
                        .try_lock_owned()
                        .ok_or(LocalMutationError::Busy)?
                } else {
                    content_lock.blocking_lock_owned()
                };
                let stripe = eligibility.begin_mutation(&[hash.0])?;
                let invalidate_uncertain_commit = |error: &anyhow::Error| {
                    if error.is::<emulebb_metadata::DownloadJobCommitUncertain>() {
                        // Invalidate cached authority before the stripe is released.
                        dirty.store(true, Ordering::Release);
                        failed.store(true, Ordering::Release);
                    }
                };
                let result = match &change {
                    OwnedControl::Admit(request, redownload, evidence, observer) => {
                        let (cut, root_cut, state) = availability.as_ref().expect("admission cut");
                        let value = metadata.admit_available_download_job(
                            request,
                            emulebb_metadata::DownloadAvailabilityAdmission {
                                cut,
                                availability: *state,
                                redownload: *redownload,
                                evidence,
                                root_epoch: (&epoch, *root_cut),
                            },
                        )?;
                        committed = value.created;
                        if committed && let Some(observer) = observer {
                            observer(value.job.token.job_id);
                        }
                        ControlResult::Admission(value)
                    }
                    OwnedControl::Start(token, path, observer) => {
                        let value = metadata
                            .start_download_job(*token, path)
                            .inspect_err(invalidate_uncertain_commit)?;
                        committed = value.as_ref().is_some_and(|job| job.token != *token);
                        if committed && let Some(observer) = observer {
                            observer(token.job_id);
                        }
                        ControlResult::Job(value)
                    }
                    OwnedControl::RetryDelivery(token, observer) => {
                        let value = metadata
                            .retry_failed_delivery(*token)
                            .inspect_err(invalidate_uncertain_commit)?;
                        committed = value.is_some();
                        if committed && let Some(observer) = observer {
                            observer(token.job_id);
                        }
                        ControlResult::Job(value)
                    }
                    OwnedControl::Begin(token, path) => {
                        let value = metadata
                            .begin_download_job_execution(*token, path.as_deref())
                            .inspect_err(invalidate_uncertain_commit)?;
                        committed = value.is_some();
                        ControlResult::Job(value)
                    }
                    OwnedControl::End(token, _guard) => {
                        // The transferred job I/O guard drains earlier native
                        // work. Refuse dirty backing rather than evicting
                        // acknowledged but uncheckpointed partial progress.
                        ensure!(
                            checkpoints
                                .blocking_lock()
                                .get(token)
                                .is_none_or(|state| state.dirty_piece_indexes.is_empty()),
                            LocalMutationError::Busy
                        );
                        let value = metadata
                            .end_download_job_execution(*token)
                            .inspect_err(invalidate_uncertain_commit)?;
                        committed = value.is_some();
                        ControlResult::Job(value)
                    }
                    OwnedControl::Learn(token, size, observer) => {
                        // WHY: size discovery precedes execution hydration. Changing
                        // geometry under an active manifest would lose dirty progress.
                        ensure!(
                            !cache.blocking_lock().contains_key(&token.job_id),
                            "size claim requires an unhydrated execution"
                        );
                        committed = metadata.learn_download_job_size(*token, *size)?;
                        // The committed event must survive readback or publication failure.
                        if committed && let Some(observer) = observer {
                            observer(token.job_id);
                        }
                        ControlResult::Job(metadata.download_job(token.job_id)?)
                    }
                    OwnedControl::Fail(token, failure, delivery_preflight, observer) => {
                        let value = metadata.fail_download_job_storage(
                            *token,
                            failure,
                            delivery_preflight.as_ref(),
                        )?;
                        committed = value.applied;
                        if committed && let Some(observer) = observer {
                            observer(token.job_id);
                        }
                        ControlResult::Failure(value)
                    }
                };
                #[cfg(test)]
                if let Some((reached, release)) = gate {
                    let _ = reached.send(());
                    let _ = release.recv();
                }
                // A quiesced verification view must also release resident
                // backing when stopped/faulted intent prevents a generation
                // advance. Every eviction below still matches its exact token.
                let retire_view = matches!(&change, OwnedControl::End(..))
                    || (committed && result.job().is_some_and(|job| Some(job.token) != old_token));
                if retire_view && let Some(old) = old_token {
                    // Token-invalidated workers retain their own capabilities;
                    // neither their late cache publication nor later cleanup can
                    // acquire this new generation through a hash lookup.
                    let mut manifests = cache.blocking_lock();
                    if manifests.get(&old.job_id).is_some_and(|m| m.token == old) {
                        manifests.remove(&old.job_id);
                    }
                    drop(manifests);
                    let mut storage = sessions.lock().map_err(|_| LocalMutationError::Unknown)?;
                    if storage.get(&old.job_id).is_some_and(|s| s.token == old) {
                        storage.remove(&old.job_id);
                    }
                    drop(storage);
                    payloads
                        .lock()
                        .map_err(|_| LocalMutationError::Unknown)?
                        .remove(&old);
                    activity
                        .lock()
                        .map_err(|_| LocalMutationError::Unknown)?
                        .remove(&old);
                    sources
                        .lock()
                        .map_err(|_| LocalMutationError::Unknown)?
                        .remove(&old);
                    votes
                        .lock()
                        .map_err(|_| LocalMutationError::Unknown)?
                        .remove(&old);
                    blackboxes
                        .lock()
                        .map_err(|_| LocalMutationError::Unknown)?
                        .remove(&old);
                    checkpoints.blocking_lock().remove(&old);
                    source_exchange.clear(old);
                }
                // The response and projection own disjoint portions of the same
                // admitted workspace; conversion cannot release response charge.
                let retained = lease.split_retained_bytes(1024 * 1024)?;
                if committed {
                    publication.publish(
                        hash,
                        lease,
                        super::publication::PublicationGuards {
                            content,
                            stripe,
                            job: None,
                        },
                    )?;
                }
                Ok(RetainedRead::new(result, retained))
            };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
            let (result, outcome) = match result {
                Ok(Ok(result)) => (Ok(result), 0),
                Ok(Err(error)) if error.is::<emulebb_metadata::DownloadJobCommitUncertain>() => {
                    tracing::error!(%error, "job control commit outcome is uncertain");
                    (Err(LocalMutationError::Unknown.into()), 2)
                }
                Ok(Err(error)) if committed => {
                    tracing::error!(%error, "job control committed but publication failed");
                    (Err(LocalMutationError::Committed.into()), 1)
                }
                Ok(Err(error)) => (Err(super::availability::changed_to_busy(error)), 0),
                Err(_) => (Err(LocalMutationError::Unknown.into()), 2),
            };
            if outcome != 0 {
                dirty.store(true, Ordering::Release);
                failed.store(true, Ordering::Release);
            }
            (result, outcome)
        });
        Ok(receipt)
    }
}
impl transfer::Ed2kTransferRuntime {
    /// Reserve backing for the compact create response before durable admission.
    pub async fn reserve_download_admission_response(&self) -> Result<RetainedRead<()>> {
        // The summary takes ownership of the admitted name. Cover it plus the
        // bounded hash, category, and fixed fields until the caller consumes it.
        self.local_mutations
            .retain_read(MAX_DOWNLOAD_NAME_BYTES + 4096, || async { Ok(()) })
            .await
    }

    /// Native admission preserves active duplicates unchanged. Busy occurs
    /// before effects. Notify observers under the content fence after the first
    /// commit, even if later publication fails.
    pub async fn admit_download_job(
        &self,
        request: &DownloadJobRequest,
        redownload: bool,
        evidence: &DownloadAdmissionEvidence,
        observer: Option<transfer::DownloadJobChangeObserver>,
    ) -> Result<RetainedRead<DownloadJobAdmission>> {
        let result = self
            .local_mutations
            .submit_control(
                self,
                Control::Admit(request, redownload, evidence, observer.as_ref()),
            )?
            .await
            .map_err(|_| LocalMutationError::Unknown)??;
        Ok(result.map(|result| match result {
            ControlResult::Admission(value) => value,
            _ => unreachable!(),
        }))
    }
    /// Explicit start/retry with idempotent healthy-start semantics. A changed
    /// job notifies under the commit fence, before cache publication. The receipt
    /// does not claim physical storage exists; prepare_download_job_storage owns it.
    pub async fn start_download_job(
        &self,
        token: JobToken,
        global_temp: &Path,
        observer: Option<transfer::DownloadJobChangeObserver>,
    ) -> Result<RetainedRead<Option<DownloadJobRecord>>> {
        let result = self
            .local_mutations
            .submit_control(self, Control::Start(token, global_temp, observer.as_ref()))?
            .await
            .map_err(|_| LocalMutationError::Unknown)??;
        Ok(result.map(|result| match result {
            ControlResult::Job(value) => value,
            _ => unreachable!(),
        }))
    }
    /// Reopen only the recorded delivery fault on this exact generation.
    /// The next ordinary delivery pass owns all destination I/O.
    pub async fn retry_failed_delivery(
        &self,
        token: JobToken,
        observer: Option<transfer::DownloadJobChangeObserver>,
    ) -> Result<bool> {
        let receipt = self
            .local_mutations
            .submit_control(self, Control::RetryDelivery(token, observer.as_ref()))?
            .await
            .map_err(|_| LocalMutationError::Unknown)??;
        Ok(receipt.job().is_some())
    }

    /// Select healthy started work with a fresh callback fence. A missing path
    /// selects discovery only; it creates no logical or physical backing.
    pub async fn begin_download_job_execution(
        &self,
        token: JobToken,
        global_temp: Option<&Path>,
    ) -> Result<RetainedRead<Option<DownloadJobRecord>>> {
        let result = self
            .local_mutations
            .submit_control(self, Control::Begin(token, global_temp))?
            .await
            .map_err(|_| LocalMutationError::Unknown)??;
        Ok(result.map(|result| match result {
            ControlResult::Job(value) => value,
            _ => unreachable!(),
        }))
    }

    /// Release one quiesced selected execution without stopping its job. Drain
    /// all protocol producers before calling. Dirty progress is checkpointed
    /// first; admitted fencing/cache publication survives caller cancellation.
    /// Retire execution and return only the successor committed by this owner.
    pub async fn release_download_job_execution(
        &self,
        token: JobToken,
    ) -> Result<Option<JobToken>> {
        let _lifecycle = self.lock_lifecycle(token.job_id).await;
        let mut priority = None;
        loop {
            self.checkpoint_download_progress(token, transfer::store::CheckpointTarget::Retirement)
                .await?;
            let revision = self.local_mutations.capacity_revision();
            let guard = self.lock_manifest(token).await;
            let submitted = self
                .local_mutations
                .submit_control(self, Control::End(token, guard));
            let result = match submitted {
                Ok(receipt) => {
                    drop(priority.take());
                    receipt.await.map_err(|_| LocalMutationError::Unknown)?
                }
                Err(error) => Err(error),
            };
            match result {
                Ok(result) => {
                    let successor = result.map(|result| match result {
                        ControlResult::Job(job) => job.map(|job| job.token),
                        _ => unreachable!(),
                    });
                    return Ok(*successor);
                }
                Err(error)
                    if matches!(
                        error.downcast_ref::<LocalMutationError>(),
                        Some(LocalMutationError::Busy)
                    ) =>
                {
                    self.local_mutations
                        .wait_for_durable_capacity(revision, &mut priority)
                        .await?;
                }
                Err(error) => return Err(error),
            }
        }
    }
    /// Fill an unknown size before selecting/hydrating network execution.
    pub async fn learn_download_job_size(
        &self,
        token: JobToken,
        size: u64,
        observer: Option<transfer::DownloadJobChangeObserver>,
    ) -> Result<RetainedRead<Option<DownloadJobRecord>>> {
        let result = self
            .local_mutations
            .submit_control(self, Control::Learn(token, size, observer.as_ref()))?
            .await
            .map_err(|_| LocalMutationError::Unknown)??;
        Ok(result.map(|result| match result {
            ControlResult::Job(value) => value,
            _ => unreachable!(),
        }))
    }
    /// Capture only the failed execution. Stale callbacks return the actual
    /// current record without replacing its fault, intent or completion.
    pub async fn fail_download_job_storage(
        &self,
        token: JobToken,
        failure: &DownloadJobStorageFailure,
        delivery_preflight: Option<&DownloadDeliveryDestination>,
        observer: Option<transfer::DownloadJobChangeObserver>,
    ) -> Result<RetainedRead<DownloadJobStorageFailureOutcome>> {
        let result = self
            .local_mutations
            .submit_control(
                self,
                Control::Fail(token, failure, delivery_preflight, observer.as_ref()),
            )?
            .await
            .map_err(|_| LocalMutationError::Unknown)??;
        Ok(result.map(|result| match result {
            ControlResult::Failure(value) => value,
            ControlResult::Job(None) => DownloadJobStorageFailureOutcome {
                applied: false,
                job: None,
            },
            _ => unreachable!(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> DownloadJobRequest {
        DownloadJobRequest {
            file_hash: "12121212121212121212121212121212".into(),
            display_name: "sample.bin".into(),
            expected_size_bytes: None,
            category_id: None,
            intent: emulebb_metadata::DownloadIntent::Started,
            piece_size: transfer::ED2K_PART_SIZE,
        }
    }
    #[tokio::test]
    async fn releasing_quiesced_stopped_or_failed_view_evicts_backing_without_state_change() {
        for failed in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let runtime = transfer::Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
            let mut input = request();
            input.expected_size_bytes = Some(16);
            let initial = runtime.metadata.admit_download_job(&input).unwrap().job;
            let selected = runtime
                .metadata
                .start_download_job(initial.token, root.path())
                .unwrap()
                .unwrap();
            drop(
                runtime
                    .ensure_job(&transfer::new_transfer_job(
                        selected.token,
                        input.file_hash.parse().unwrap(),
                        input.display_name,
                        16,
                    ))
                    .await
                    .unwrap(),
            );
            if failed {
                drop(
                    runtime
                        .fail_download_job_storage(
                            selected.token,
                            &DownloadJobStorageFailure::new(
                                "STORAGE_WRITE_FAILED",
                                "full disk",
                                123,
                            )
                            .unwrap(),
                            None,
                            None,
                        )
                        .await
                        .unwrap(),
                );
            } else {
                assert!(
                    runtime
                        .stop_download_job(selected.token, None)
                        .await
                        .unwrap()
                );
            }
            let before = runtime
                .metadata
                .download_job(selected.token.job_id)
                .unwrap()
                .unwrap();
            runtime
                .reopen_download_job_storage_for_verification(before.token)
                .await
                .unwrap();
            let manifest = runtime.manifest(before.token).await.unwrap();
            // Stopped reads remain private. Explicit recheck publication can
            // cache this same current-generation view before releasing it.
            drop(runtime.cache_manifest_unlocked(&manifest).await.unwrap());
            drop(manifest);
            assert_eq!(runtime.manifest_cache.lock().await.len(), 1);
            assert_eq!(runtime.job_storage.lock().unwrap().len(), 1);
            runtime
                .release_download_job_execution(before.token)
                .await
                .unwrap();
            assert!(runtime.manifest_cache.lock().await.is_empty());
            assert!(runtime.job_storage.lock().unwrap().is_empty());
            assert!(runtime.manifest_checkpoint_state.lock().await.is_empty());
            assert_eq!(
                runtime
                    .metadata
                    .download_job(before.token.job_id)
                    .unwrap()
                    .unwrap(),
                before
            );
            runtime.local_mutations.seal_and_drain().await.unwrap();
        }
    }
    #[tokio::test]
    async fn releasing_selection_checkpoints_partial_data_and_reselection_reuses_backing() {
        let root = tempfile::tempdir().unwrap();
        let runtime = transfer::Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        let mut input = request();
        input.expected_size_bytes = Some(32_768);
        let admitted = runtime
            .admit_download_job(&input, false, &Default::default(), None)
            .await
            .unwrap();
        let token = admitted.job.token;
        drop(admitted);
        let selection = runtime
            .begin_download_job_execution(token, Some(root.path()))
            .await
            .unwrap();
        let job = selection.as_ref().unwrap().clone();
        drop(selection);
        let descriptor = transfer::new_transfer_job(
            job.token,
            input.file_hash.parse().unwrap(),
            input.display_name,
            32_768,
        );
        drop(runtime.ensure_job(&descriptor).await.unwrap());
        assert!(
            !runtime
                .append_piece_block(job.token, 0, 0, 8192, &[0x5a; 8192])
                .await
                .unwrap()
                .is_completed()
        );
        assert_eq!(
            runtime.manifest(job.token).await.unwrap().pieces[0].bytes_written,
            8192
        );
        runtime
            .release_download_job_execution(job.token)
            .await
            .unwrap();
        assert!(
            !runtime
                .manifest_cache
                .lock()
                .await
                .contains_key(&job.token.job_id)
        );
        assert!(
            !runtime
                .job_storage
                .lock()
                .unwrap()
                .contains_key(&job.token.job_id)
        );
        assert!(
            !runtime
                .manifest_checkpoint_state
                .lock()
                .await
                .contains_key(&job.token)
        );
        assert!(job.storage.as_ref().unwrap().path.is_dir());
        let ended = runtime
            .download_job(job.token.job_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ended.intent, emulebb_metadata::DownloadIntent::Started);
        assert_eq!(ended.checkpointed_bytes, 8192);
        assert!(ended.token.generation > job.token.generation);
        let token = ended.token;
        drop(ended);
        let reselected = runtime
            .begin_download_job_execution(token, Some(root.path()))
            .await
            .unwrap();
        let token = reselected.as_ref().unwrap().token;
        assert_eq!(
            reselected.as_ref().unwrap().storage.as_ref().unwrap().path,
            job.storage.as_ref().unwrap().path
        );
        drop(reselected);
        let resumed = runtime
            .ensure_job(&transfer::new_transfer_job(
                token,
                descriptor.file_hash.parse().unwrap(),
                descriptor.display_name,
                32_768,
            ))
            .await
            .unwrap();
        assert_eq!(resumed.pieces[0].bytes_written, 8192);
        drop(resumed);
        runtime.local_mutations.seal_and_drain().await.unwrap();
    }
    #[tokio::test]
    async fn cancelled_release_keeps_its_io_guard_until_fenced_cache_publication_finishes() {
        let root = tempfile::tempdir().unwrap();
        let runtime = Arc::new(transfer::Ed2kTransferRuntime::load_or_create(root.path()).unwrap());
        let mut input = request();
        input.expected_size_bytes = Some(16);
        let admitted = runtime
            .admit_download_job(&input, false, &Default::default(), None)
            .await
            .unwrap();
        let token = admitted.job.token;
        drop(admitted);
        let selected = runtime
            .begin_download_job_execution(token, Some(root.path()))
            .await
            .unwrap();
        let token = selected.as_ref().unwrap().token;
        drop(selected);
        drop(
            runtime
                .ensure_job(&transfer::new_transfer_job(
                    token,
                    input.file_hash.parse().unwrap(),
                    input.display_name,
                    16,
                ))
                .await
                .unwrap(),
        );
        let (reached, ready) = oneshot::channel();
        let (release, gate) = std::sync::mpsc::channel();
        runtime
            .local_mutations
            .install_publication_gate(reached, gate);
        let owner = Arc::clone(&runtime);
        let caller = tokio::spawn(async move { owner.release_download_job_execution(token).await });
        ready.await.unwrap();
        caller.abort();
        let _ = caller.await;
        let waiter = runtime.lock_manifest(token);
        tokio::pin!(waiter);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut waiter)
                .await
                .is_err()
        );
        assert!(
            runtime
                .manifest_cache
                .lock()
                .await
                .contains_key(&token.job_id)
        );
        release.send(()).unwrap();
        runtime.local_mutations.seal_and_drain().await.unwrap();
        let _guard = waiter.await;
        assert!(
            !runtime
                .manifest_cache
                .lock()
                .await
                .contains_key(&token.job_id)
        );
        assert!(
            !runtime
                .job_storage
                .lock()
                .unwrap()
                .contains_key(&token.job_id)
        );
        assert!(
            runtime
                .metadata
                .download_job(token.job_id)
                .unwrap()
                .unwrap()
                .token
                .generation
                > token.generation
        );
    }
    #[tokio::test]
    async fn selection_defers_before_commit_then_publishes_before_the_next_root_writer() {
        let root = tempfile::tempdir().unwrap();
        let runtime = Arc::new(transfer::Ed2kTransferRuntime::load_or_create(root.path()).unwrap());
        let token = runtime
            .metadata
            .admit_download_job(&request())
            .unwrap()
            .job
            .token;
        let first_root = runtime.begin_category_root_mutation().await.unwrap();
        // A conditional root attempt may already hold the SQL slot needed by
        // this active root. Its stale observation must be refused immediately.
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                runtime.begin_observed_root_mutation(first_root.completion_epoch() - 2),
            )
            .await
            .unwrap()
            .unwrap()
            .is_none()
        );

        for path in [None, Some(root.path())] {
            let result = runtime.begin_download_job_execution(token, path).await;
            assert!(matches!(
                result
                    .err()
                    .as_ref()
                    .and_then(|error| error.downcast_ref::<LocalMutationError>()),
                Some(LocalMutationError::Busy)
            ));
            let row = runtime
                .metadata
                .download_job(token.job_id)
                .unwrap()
                .unwrap();
            assert_eq!(row.token, token);
            assert!(row.storage.is_none());
        }
        drop(first_root);

        let (reached, committed) = oneshot::channel();
        let (release, resume) = std::sync::mpsc::channel();
        runtime
            .local_mutations
            .install_publication_gate(reached, resume);
        let caller = {
            let runtime = Arc::clone(&runtime);
            let path = root.path().to_owned();
            tokio::spawn(async move {
                runtime
                    .begin_download_job_execution(token, Some(&path))
                    .await
            })
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), committed)
            .await
            .unwrap()
            .unwrap();
        let successor = runtime
            .metadata
            .download_job(token.job_id)
            .unwrap()
            .unwrap();
        assert_eq!(successor.token.generation, token.generation + 1);
        assert!(successor.storage.is_some());
        let cut = runtime.category_root_epoch.load(Ordering::Acquire);
        assert!(cut.is_multiple_of(2));

        let next_root = runtime.begin_category_root_mutation();
        tokio::pin!(next_root);
        std::future::poll_fn(|cx| {
            assert!(next_root.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        assert_eq!(runtime.category_root_epoch.load(Ordering::Acquire), cut);
        let behind_writer = runtime
            .begin_download_job_execution(successor.token, None)
            .await;
        assert!(matches!(
            behind_writer
                .err()
                .as_ref()
                .and_then(|error| error.downcast_ref::<LocalMutationError>()),
            Some(LocalMutationError::Busy)
        ));

        release.send(()).unwrap();
        let selected = tokio::time::timeout(std::time::Duration::from_secs(5), caller)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(selected.as_ref().unwrap().token, successor.token);
        let next_root = tokio::time::timeout(std::time::Duration::from_secs(5), next_root)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(next_root.completion_epoch(), cut + 2);
        drop(next_root);
        drop(selected);
        assert!(!runtime.share_publication_failed.load(Ordering::Acquire));
        let latest = runtime
            .metadata
            .latest_download_job(&request().file_hash)
            .unwrap()
            .unwrap();
        assert_eq!(latest.token, successor.token);
        runtime.drain_local_mutations().await.unwrap();
    }

    #[tokio::test]
    async fn selection_fences_old_callbacks_and_discovery_does_not_create_storage() {
        let root = tempfile::tempdir().unwrap();
        let runtime = transfer::Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        let admitted = runtime
            .admit_download_job(&request(), false, &Default::default(), None)
            .await
            .unwrap();
        let token = admitted.job.token;
        drop(admitted);
        let preparation = runtime
            .begin_download_job_execution(token, None)
            .await
            .unwrap();
        let job = preparation.as_ref().unwrap();
        assert!(job.storage.is_none());
        assert!(job.selected_temp.is_none());
        let prepared_token = job.token;
        drop(preparation);
        let sized = runtime
            .learn_download_job_size(prepared_token, 16, None)
            .await
            .unwrap();
        drop(sized);
        let selected = runtime
            .begin_download_job_execution(prepared_token, Some(root.path()))
            .await
            .unwrap();
        let selected_token = selected.as_ref().unwrap().token;
        assert_ne!(selected_token, prepared_token);
        drop(selected);
        let manifest = runtime
            .ensure_job(&transfer::new_transfer_job(
                selected_token,
                request().file_hash.parse().unwrap(),
                request().display_name,
                16,
            ))
            .await
            .unwrap();
        drop(manifest);
        let next = runtime
            .begin_download_job_execution(selected_token, Some(root.path()))
            .await
            .unwrap();
        let next_token = next.as_ref().unwrap().token;
        drop(next);
        assert_ne!(next_token, selected_token);
        let failure =
            DownloadJobStorageFailure::new("TEMP_UNAVAILABLE", "Sample storage offline", 1)
                .unwrap();
        let stale = runtime
            .fail_download_job_storage(selected_token, &failure, None, None)
            .await
            .unwrap();
        assert!(!stale.applied);
        assert_eq!(stale.job.as_ref().unwrap().token, next_token);
        assert!(stale.job.as_ref().unwrap().storage_failure.is_none());
        drop(stale);
        runtime.local_mutations.seal_and_drain().await.unwrap();
    }
    #[tokio::test]
    async fn control_returns_actual_tokens_preserves_duplicates_and_fences_late_faults() {
        let root = tempfile::tempdir().unwrap();
        let runtime = transfer::Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        let admitted = runtime
            .admit_download_job(&request(), false, &Default::default(), None)
            .await
            .unwrap();
        assert!(admitted.created);
        let token = admitted.job.token;
        drop(admitted);
        let (sender, events) = std::sync::mpsc::channel();
        let observer: transfer::DownloadJobChangeObserver = Arc::new(move |id| {
            sender.send(id).unwrap();
        });
        for applied in [true, false] {
            let size = runtime
                .learn_download_job_size(token, 16, Some(Arc::clone(&observer)))
                .await
                .unwrap();
            assert_eq!(size.as_ref().unwrap().expected_size_bytes, Some(16));
            if applied {
                assert_eq!(events.try_recv(), Ok(token.job_id));
            }
            assert_eq!(events.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty));
        }
        let started = runtime
            .start_download_job(token, root.path(), None)
            .await
            .unwrap();
        let started = started.as_ref().unwrap().token;
        assert_ne!(started, token);
        assert!(!root.path().read_dir().unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(&format!("{}-", token.job_id))
        }));
        let failure =
            DownloadJobStorageFailure::new("TEMP_UNAVAILABLE", "sample storage unavailable", 1)
                .unwrap();
        let fault = runtime
            .fail_download_job_storage(started, &failure, None, Some(Arc::clone(&observer)))
            .await
            .unwrap();
        assert!(fault.applied);
        assert_eq!(events.try_recv(), Ok(started.job_id));
        assert_eq!(events.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty));
        let failed_token = fault.job.as_ref().unwrap().token;
        assert_eq!(
            fault.job.as_ref().unwrap().intent,
            emulebb_metadata::DownloadIntent::Started
        );
        drop(fault);
        let mut duplicate = request();
        duplicate.display_name = "other.bin".into();
        duplicate.intent = emulebb_metadata::DownloadIntent::Stopped;
        let duplicate = runtime
            .admit_download_job(&duplicate, true, &Default::default(), None)
            .await
            .unwrap();
        assert!(!duplicate.created);
        assert_eq!(duplicate.job.token, failed_token);
        assert_eq!(duplicate.job.display_name, "sample.bin");
        assert_eq!(duplicate.job.storage_failure.as_ref(), Some(&failure));
        drop(duplicate);
        let restart = runtime
            .start_download_job(failed_token, root.path(), None)
            .await
            .unwrap();
        let restarted = restart.as_ref().unwrap().token;
        assert!(restart.as_ref().unwrap().storage_failure.is_none());
        drop(restart);
        let stale = runtime
            .fail_download_job_storage(started, &failure, None, Some(Arc::clone(&observer)))
            .await
            .unwrap();
        assert!(!stale.applied);
        assert_eq!(events.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty));
        assert_eq!(stale.job.as_ref().unwrap().token, restarted);
        assert!(stale.job.as_ref().unwrap().storage_failure.is_none());
        drop(stale);
        assert!(
            runtime
                .remove_download_job(restarted.job_id, false, None)
                .await
                .unwrap()
        );
        let next = runtime
            .admit_download_job(&request(), false, &Default::default(), None)
            .await
            .unwrap();
        assert!(next.created);
        let next_token = next.job.token;
        assert_ne!(next_token.job_id, restarted.job_id);
        drop(next);
        let old_attempt = runtime
            .fail_download_job_storage(restarted, &failure, None, Some(Arc::clone(&observer)))
            .await
            .unwrap();
        assert!(!old_attempt.applied);
        assert_eq!(events.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty));
        assert_eq!(
            old_attempt.job.as_ref().unwrap().token.job_id,
            restarted.job_id
        );
        drop(old_attempt);
        let next = runtime
            .download_job(next_token.job_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(next.token, next_token);
        assert!(next.storage_failure.is_none());
        drop(next);
        runtime.local_mutations.seal_and_drain().await.unwrap();
    }
    #[tokio::test]
    async fn repeated_start_retains_selected_backing_and_repeated_stop_is_unchanged() {
        let root = tempfile::tempdir().unwrap();
        let runtime = transfer::Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        let mut input = request();
        input.expected_size_bytes = Some(16);
        let admitted = runtime
            .admit_download_job(&input, false, &Default::default(), None)
            .await
            .unwrap();
        let token = admitted.job.token;
        drop(admitted);
        let start_result = runtime
            .start_download_job(token, root.path(), None)
            .await
            .unwrap();
        let started = start_result.as_ref().unwrap().clone();
        drop(start_result);
        let manifest = runtime
            .ensure_job(&transfer::new_transfer_job(
                started.token,
                input.file_hash.parse().unwrap(),
                input.display_name,
                16,
            ))
            .await
            .unwrap();
        // Storage preparation establishes native directory identity. Compare
        // the repeated control with that settled record, not its allocation.
        let prepared = runtime
            .download_job(started.token.job_id)
            .await
            .unwrap()
            .unwrap();
        let prepared_record = (*prepared).clone();
        drop(prepared);
        let repeated = runtime
            .start_download_job(started.token, &root.path().join("other"), None)
            .await
            .unwrap();
        assert_eq!(repeated.as_ref().unwrap(), &prepared_record);
        let current = runtime.manifest(started.token).await.unwrap();
        assert!(std::ptr::eq(&*manifest, &*current));
        drop(current);
        drop(repeated);
        drop(manifest);

        assert!(
            runtime
                .stop_download_job(started.token, None)
                .await
                .unwrap()
        );
        let stopped = runtime
            .download_job(started.token.job_id)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !runtime
                .stop_download_job(stopped.token, None)
                .await
                .unwrap()
        );
        let current = runtime
            .download_job(stopped.token.job_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(*current, *stopped);
        drop(current);
        drop(stopped);
        runtime.local_mutations.seal_and_drain().await.unwrap();
    }

    #[tokio::test]
    async fn admission_observer_survives_publication_failure_and_ignores_duplicate() {
        let root = tempfile::tempdir().unwrap();
        let runtime = transfer::Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        let (reached, ready) = oneshot::channel();
        let (release, gate) = std::sync::mpsc::channel();
        runtime
            .local_mutations
            .install_publication_gate(reached, gate);
        let (sender, events) = std::sync::mpsc::channel();
        let observer: transfer::DownloadJobChangeObserver = Arc::new(move |id| {
            sender.send(id).unwrap();
        });
        let request = request();
        let evidence = DownloadAdmissionEvidence {
            initial_peers: emulebb_metadata::MetadataDownloadInitialPeers {
                sources: vec![emulebb_metadata::MetadataTransferSource {
                    ip: "192.0.2.9".into(),
                    tcp_port: 4662,
                    user_hash: None,
                    connect_options: None,
                    file_comment: String::new(),
                    file_rating: 0,
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let receipt = runtime
            .local_mutations
            .submit_control(
                &runtime,
                Control::Admit(&request, false, &evidence, Some(&observer)),
            )
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), ready)
            .await
            .unwrap()
            .unwrap();

        let job = runtime
            .metadata
            .latest_download_job(&request.file_hash)
            .unwrap()
            .unwrap();
        assert_eq!(
            runtime
                .metadata
                .download_job_sources_after(job.token, 0, 10)
                .unwrap()
                .sources[0]
                .source
                .ip,
            "192.0.2.9",
        );
        let sql = rusqlite::Connection::open(root.path().join("metadata.sqlite")).unwrap();
        sql.execute_batch("ALTER TABLE library_files RENAME TO unavailable_library_files")
            .unwrap();
        release.send(()).unwrap();
        let Err(error) = receipt.await.unwrap() else {
            panic!("publication unexpectedly succeeded");
        };
        assert!(matches!(
            error.downcast_ref::<LocalMutationError>(),
            Some(LocalMutationError::Committed),
        ));
        assert_eq!(events.try_recv().unwrap(), job.token.job_id);
        assert_eq!(events.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty));

        sql.execute_batch("ALTER TABLE unavailable_library_files RENAME TO library_files")
            .unwrap();
        let duplicate = runtime
            .admit_download_job(&request, false, &evidence, Some(observer))
            .await
            .unwrap();
        assert!(!duplicate.created);
        assert_eq!(duplicate.job.token, job.token);
        assert!(events.try_recv().is_err());
        drop(duplicate);
        assert!(runtime.local_mutations.seal_and_drain().await.is_err());
    }

    #[tokio::test]
    async fn cancelled_control_caller_does_not_abandon_publication() {
        let root = tempfile::tempdir().unwrap();
        let runtime = transfer::Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        let registry = Arc::clone(&runtime.local_mutations);
        let (reached, ready) = oneshot::channel();
        let (release, gate) = std::sync::mpsc::channel();
        registry.install_publication_gate(reached, gate);
        let evidence = DownloadAdmissionEvidence {
            initial_peers: emulebb_metadata::MetadataDownloadInitialPeers {
                discovery_source: None,
                sources: vec![emulebb_metadata::MetadataTransferSource {
                    ip: "192.0.2.9".into(),
                    tcp_port: 4662,
                    user_hash: None,
                    connect_options: None,
                    file_comment: String::new(),
                    file_rating: 0,
                }],
                observations: Vec::new(),
            },
            ..Default::default()
        };
        let receipt = registry
            .submit_control(&runtime, Control::Admit(&request(), false, &evidence, None))
            .unwrap();
        ready.await.unwrap();
        drop(receipt);
        release.send(()).unwrap();
        registry.seal_and_drain().await.unwrap();
        let job = runtime
            .metadata
            .latest_download_job(&request().file_hash)
            .unwrap()
            .unwrap();
        assert_eq!(job.display_name, "sample.bin");
        assert_eq!(
            runtime
                .metadata
                .download_job_sources_after(job.token, 0, 10)
                .unwrap()
                .sources[0]
                .source
                .ip,
            "192.0.2.9"
        );
        assert_eq!(registry.state.lock().unwrap().capacity.usage().bytes, 0);
        assert!(!runtime.share_publication_failed.load(Ordering::Acquire));
    }
}
