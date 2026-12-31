//! Durable job-ID controls; execution is selected separately by the bounded scheduler.
use crate::{
    EmulebbCore, LibraryReply, PersistenceError, download_attempts::DownloadAttemptControl,
};
use anyhow::{Context, Result, ensure};
use emulebb_ed2k::ed2k_transfer::{Ed2kTransferRuntime, LocalMutationError};
use emulebb_metadata::{DownloadIntent, JobId};
use std::{path::PathBuf, sync::Arc};
use tokio::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadChange {
    Changed,
    Unchanged,
    NotFound,
}

/// Explicit job controls. Verification preserves desired execution intent.
#[derive(Debug, Clone, Copy)]
pub enum DownloadAction {
    Start,
    RetryDelivery { generation: u64 },
    Stop,
    Verify,
    Remove { delete_data: bool },
}

/// Stable domain failures; transport owners choose their status and envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadControlError {
    Completed,
    Unavailable,
    Committed,
    CommitUnknown,
    NotAttempted,
    Failed,
    OutputMissing,
    OutputDamaged,
}
impl std::fmt::Display for DownloadControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Completed => "a completed job cannot be started again",
            Self::Unavailable => "download control is temporarily unavailable",
            Self::Committed => {
                "download control committed but derived publication did not complete"
            }
            Self::CommitUnknown => "download control commit outcome is uncertain",
            Self::NotAttempted => "download control was not attempted",
            Self::Failed => "download control failed",
            Self::OutputMissing => "completed output is missing",
            Self::OutputDamaged => "completed output failed verification",
        })
    }
}
impl std::error::Error for DownloadControlError {}

/// The evidence from one explicit check, independent of whether its control
/// changed the job. Missing or damaged delivered outputs retain typed errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DownloadVerification {
    Full,
    Partial,
    PartialDamaged,
    Damaged,
    Conflict,
    NoVerifiedParts,
    NoStorage,
    AlreadyRunning,
    Superseded,
}

impl From<emulebb_ed2k::ed2k_transfer::PayloadRecheck> for DownloadVerification {
    fn from(result: emulebb_ed2k::ed2k_transfer::PayloadRecheck) -> Self {
        use emulebb_ed2k::ed2k_transfer::PayloadRecheck;
        match result {
            PayloadRecheck::Full => Self::Full,
            PayloadRecheck::Partial => Self::Partial,
            PayloadRecheck::PartialDamaged => Self::PartialDamaged,
            PayloadRecheck::Damaged => Self::Damaged,
            PayloadRecheck::Conflict => Self::Conflict,
            PayloadRecheck::NoVerifiedParts => Self::NoVerifiedParts,
            PayloadRecheck::Superseded { .. } => Self::Superseded,
        }
    }
}

#[derive(Debug)]
pub struct DownloadControlResult {
    pub id: JobId,
    pub verification: Option<DownloadVerification>,
    pub outcome: std::result::Result<DownloadChange, DownloadControlError>,
}

/// A decimal i64 ID and fixed error fields have a bounded wire representation.
pub(crate) fn download_receipt_wire_limit(items: usize) -> usize {
    256 + 384 * items
}

/// Ordered results retain their domain and wire reservations independently of
/// the owner's request slot.
pub struct DownloadControlBatch(pub(crate) LibraryReply<Vec<DownloadControlResult>>);

impl DownloadControlBatch {
    pub fn results(&self) -> &[DownloadControlResult] {
        self.0.value()
    }

    pub fn into_json<T: serde::Serialize>(
        self,
        project: impl FnOnce(Vec<DownloadControlResult>) -> T,
    ) -> Result<bytes::Bytes, PersistenceError> {
        let wire_limit = download_receipt_wire_limit(self.results().len());
        self.0
            .into_reserved_json(wire_limit, project)
            // Losing the receipt leaves the caller unable to reconcile individual writes.
            .map_err(|_| PersistenceError::CommitUnknown)
    }
}

/// Only the resources needed after admission; never retain a Core/owner cycle.
pub(crate) struct DownloadControlContext {
    pub runtime: Arc<Ed2kTransferRuntime>,
    pub attempts: Arc<DownloadAttemptControl>,
    state: std::sync::Weak<Mutex<crate::CoreState>>,
    pub category_gate: Arc<Mutex<()>>,
    pub transfer_root: PathBuf,
    pub events: Arc<crate::download_events::DownloadEvents>,
}

impl EmulebbCore {
    /// An explicit start retries a storage failure and preserves fixed storage.
    /// It does not allocate a per-queued-job worker or a piece map.
    pub async fn start_download(&self, id: JobId) -> Result<DownloadChange> {
        self.control_download(id, DownloadAction::Start).await
    }

    /// Stop preserves all resumable data and finishes cancellation even when
    /// its caller disappears after admission.
    pub async fn stop_download(&self, id: JobId) -> Result<DownloadChange> {
        self.control_download(id, DownloadAction::Stop).await
    }

    pub async fn verify_download(&self, id: JobId) -> Result<DownloadChange> {
        self.control_download(id, DownloadAction::Verify).await
    }

    /// Physical retirement remains owned by the automatic cleanup journal.
    pub async fn remove_download(&self, id: JobId, delete_data: bool) -> Result<DownloadChange> {
        self.control_download(id, DownloadAction::Remove { delete_data })
            .await
    }

    async fn control_download(&self, id: JobId, action: DownloadAction) -> Result<DownloadChange> {
        let batch = self.control_downloads(action, &[id]).await?;
        Ok(batch.results()[0].outcome?)
    }

    /// Admit a bounded batch and its receipt before changing any job. The owner
    /// continues after caller abort and stops later items on an uncertain commit.
    pub async fn control_downloads(
        &self,
        action: DownloadAction,
        ids: &[JobId],
    ) -> Result<DownloadControlBatch> {
        ensure!(
            (1..=100).contains(&ids.len()),
            "expected 1 to 100 download IDs"
        );
        ensure!(
            !matches!(action, DownloadAction::RetryDelivery { .. }) || ids.len() == 1,
            "delivery retry requires one exact generation"
        );
        ensure!(
            ids.iter()
                .enumerate()
                .all(|(index, id)| !ids[..index].contains(id)),
            "download IDs must be distinct"
        );
        self.persistence_owner.check_coherent_state()?;
        let owner = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        Ok(owner
            .downloads(action, ids, &self.transfer_root, || {
                DownloadControlContext {
                    runtime: Arc::clone(&self.ed2k_transfers),
                    attempts: Arc::clone(&self.download_attempts),
                    state: Arc::downgrade(&self.state),
                    category_gate: Arc::clone(&self.category_mutation_gate),
                    transfer_root: self.transfer_root.clone(),
                    events: Arc::clone(&self.download_events),
                }
            })
            .await?)
    }
}

impl DownloadControlContext {
    pub(crate) async fn apply(&self, action: DownloadAction, id: JobId) -> DownloadControlResult {
        let mut verification = None;
        let result = match action {
            DownloadAction::Start => self.start(id).await,
            DownloadAction::RetryDelivery { generation } => {
                self.retry_delivery(id, generation).await
            }
            DownloadAction::Stop => self.stop(id).await,
            DownloadAction::Verify => self.verify(id).await.map(|evidence| {
                verification = evidence;
                // Preserve existing per-item control status for older clients.
                match evidence {
                    None => DownloadChange::NotFound,
                    Some(
                        DownloadVerification::AlreadyRunning | DownloadVerification::NoStorage,
                    ) => DownloadChange::Unchanged,
                    Some(_) => DownloadChange::Changed,
                }
            }),
            DownloadAction::Remove { delete_data } => self.remove(id, delete_data).await,
        };
        let outcome = result.map_err(|error| {
            let kind = if let Some(error) = error.downcast_ref::<DownloadControlError>() {
                *error
            } else {
                match error.downcast_ref::<LocalMutationError>() {
                    Some(LocalMutationError::Committed) => DownloadControlError::Committed,
                    Some(LocalMutationError::Unknown) => DownloadControlError::CommitUnknown,
                    Some(LocalMutationError::Busy | LocalMutationError::Closing) => {
                        DownloadControlError::Unavailable
                    }
                    _ => DownloadControlError::Failed,
                }
            };
            tracing::warn!(job_id = %id, error = %format_args!("{error:#}"), "download control item failed");
            kind
        });
        DownloadControlResult {
            id,
            verification,
            outcome,
        }
    }

    async fn retry_delivery(&self, id: JobId, generation: u64) -> Result<DownloadChange> {
        let _category_guard = self.category_gate.lock().await;
        let Some(job) = self.runtime.download_job(id).await? else {
            return Ok(DownloadChange::NotFound);
        };
        if job.removed_at_s.is_some() {
            return Ok(DownloadChange::NotFound);
        }
        let token = job.token;
        drop(job);
        if token.generation != generation {
            return Ok(DownloadChange::Unchanged);
        }
        let events = Arc::clone(&self.events);
        let applied = self
            .runtime
            .retry_failed_delivery(token, Some(Arc::new(move |id| events.changed(id))))
            .await?;
        Ok(if applied {
            DownloadChange::Changed
        } else {
            DownloadChange::Unchanged
        })
    }

    async fn start(&self, id: JobId) -> Result<DownloadChange> {
        let _category_guard = self.category_gate.lock().await;
        let Some(job) = self.runtime.download_job(id).await? else {
            return Ok(DownloadChange::NotFound);
        };
        if job.removed_at_s.is_some() {
            return Ok(DownloadChange::NotFound);
        }
        if job.finalized_at_s.is_some() {
            return Err(DownloadControlError::Completed.into());
        }
        let token = job.token;
        drop(job);
        let events = Arc::clone(&self.events);
        let started = self
            .runtime
            .start_download_job(
                token,
                &self.transfer_root,
                Some(Arc::new(move |id| events.changed(id))),
            )
            .await?;
        let Some(started) = started.as_ref() else {
            return Ok(DownloadChange::NotFound);
        };
        let changed = started.token != token;
        if changed {
            self.attempts.changed.notify_one();
        }
        Ok(if changed {
            DownloadChange::Changed
        } else {
            DownloadChange::Unchanged
        })
    }

    async fn verify(&self, id: JobId) -> Result<Option<DownloadVerification>> {
        use crate::download_attempts::AdmissionDenied;
        use emulebb_ed2k::ed2k_transfer::DeliveredOutputVerification;
        use emulebb_metadata::MetadataTransferDeliveryState;
        // WHY: a preceding batch item can receive its read result before its
        // worker slot is reaped. Retry that brief contention before taking an
        // attempt guard, while this lookup is still independent of any write.
        let Some(job) = self
            .runtime
            .retry_persistence_status_read(|| self.runtime.download_job(id))
            .await
            .context("read download before verification admission")?
        else {
            return Ok(None);
        };
        if job.removed_at_s.is_some() {
            return Ok(None);
        }
        let guard = match self.attempts.try_verify(job.token, job.file_hash.parse()?) {
            Ok(guard) => guard,
            Err(AdmissionDenied::Duplicate) => {
                return Ok(Some(DownloadVerification::AlreadyRunning));
            }
            Err(AdmissionDenied::Busy) => {
                return Err(anyhow::Error::new(DownloadControlError::Unavailable)
                    .context("reserve download verification attempt"));
            }
            Err(AdmissionDenied::Exhausted) => anyhow::bail!("download admission nonce exhausted"),
        };
        drop(job);
        guard.wait_for_execution().await;
        // A drained execution fences its callbacks with a new generation.
        // Read the current job after that boundary; never reuse its old token.
        // The verification reservation excludes other attempts, but holds no
        // storage lock or read result lease while the metadata worker becomes free.
        let Some(job) = self
            .runtime
            .retry_persistence_status_read(|| self.runtime.download_job(id))
            .await
            .context("refresh download after draining its execution")?
        else {
            return Ok(None);
        };
        if job.removed_at_s.is_some() {
            return Ok(None);
        }
        guard.rebind(job.token);
        let token = job.token;
        if job.delivery_state == MetadataTransferDeliveryState::Delivered {
            drop(job);
            return match self
                .runtime
                .verify_delivered_output(token)
                .await
                .context("verify delivered download output")?
            {
                None => Ok(None),
                Some(DeliveredOutputVerification::Verified) => Ok(Some(DownloadVerification::Full)),
                Some(DeliveredOutputVerification::Missing) => {
                    Err(DownloadControlError::OutputMissing.into())
                }
                Some(DeliveredOutputVerification::Damaged) => {
                    Err(DownloadControlError::OutputDamaged.into())
                }
            };
        }
        if job.storage.is_none()
            || job.internal_storage_retired
            || job.expected_size_bytes.is_none()
        {
            return Ok(Some(DownloadVerification::NoStorage));
        }
        drop(job);
        self.events.changed(id);
        let checked = async {
            self.runtime
                .reopen_download_job_storage_for_verification(token)
                .await
                .context("reopen established download storage for verification")?;
            self.runtime
                .recheck_transfer_with_evidence(token)
                .await
                .context("rehash internal download payload")
        }
        .await;
        let persistence_fault = |error: &anyhow::Error| {
            matches!(
                error.downcast_ref::<LocalMutationError>(),
                Some(LocalMutationError::Unknown | LocalMutationError::Committed)
            )
        };
        // Retire the quiesced view after an ordinary failure. A commit or
        // publication fault ends this operation before any further write.
        let released = if checked.as_ref().is_err_and(persistence_fault) {
            Ok(None)
        } else {
            self.runtime
                .release_download_job_execution(token)
                .await
                .context("retire verified download execution")
        };
        drop(guard);
        self.events.changed(id);
        match released {
            // Preserve the durable outcome of retirement even if the scan failed.
            Err(error) if persistence_fault(&error) => Err(error),
            result => {
                let evidence = checked?;
                result?;
                Ok(Some(evidence.into()))
            }
        }
    }

    async fn stop(&self, id: JobId) -> Result<DownloadChange> {
        let Some(job) = self.runtime.download_job(id).await? else {
            return Ok(DownloadChange::NotFound);
        };
        if job.removed_at_s.is_some() {
            return Ok(DownloadChange::NotFound);
        }
        if job.finalized_at_s.is_some() || job.intent == DownloadIntent::Stopped {
            return Ok(DownloadChange::Unchanged);
        }
        let token = job.token;
        drop(job);
        let attempts = Arc::clone(&self.attempts);
        let events = Arc::clone(&self.events);
        let changed = self
            .runtime
            .stop_download_job(
                token,
                Some(Arc::new(move |id| {
                    // A delayed predecessor must never cancel a newer start.
                    attempts.cancel_through(token);
                    events.changed(id);
                })),
            )
            .await?;
        Ok(if changed {
            DownloadChange::Changed
        } else {
            DownloadChange::Unchanged
        })
    }

    async fn remove(&self, id: JobId, delete_data: bool) -> Result<DownloadChange> {
        let Some(job) = self.runtime.download_job(id).await? else {
            return Ok(DownloadChange::NotFound);
        };
        if job.removed_at_s.is_some() {
            return Ok(DownloadChange::NotFound);
        }
        drop(job);
        let attempts = Arc::clone(&self.attempts);
        let events = Arc::clone(&self.events);
        let changed = self
            .runtime
            .remove_download_job(
                id,
                delete_data,
                Some(Arc::new(move |id| {
                    attempts.cancel(id);
                    events.removed(id);
                })),
            )
            .await?;
        if changed && let Some(state) = self.state.upgrade() {
            state.lock().await.download_source_registry.forget_job(id);
        }
        Ok(if changed {
            DownloadChange::Changed
        } else {
            DownloadChange::Unchanged
        })
    }
}
