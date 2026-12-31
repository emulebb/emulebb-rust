//! Job-addressed completed-output delivery and bounded maintenance.
use crate::EmulebbCore;
use anyhow::{Result, ensure};
use emulebb_ed2k::ed2k_transfer::{
    DeliveryPreflightError, DisplacedDelivery, Ed2kDeliveryOutcome, LocalMutationError,
};
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{JobId, JobToken};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

const DELIVERY_JOBS_PER_PASS: usize = 4;

impl EmulebbCore {
    #[must_use]
    pub fn with_incoming_dir(mut self, incoming_dir: PathBuf) -> Self {
        self.category_incoming_dir = Arc::new(incoming_dir.clone());
        self.incoming_dir = incoming_dir;
        self
    }

    #[must_use]
    pub fn incoming_dir(&self) -> &Path {
        &self.incoming_dir
    }

    async fn download_ready_for_delivery(&self, token: JobToken) -> Result<bool> {
        let Some(job) = self.ed2k_transfers.download_job(token.job_id).await? else {
            return Ok(false);
        };
        if job.token != token
            || job.removed_at_s.is_some()
            || job.finalized_at_s.is_some()
            || job.storage_failure.is_some()
            || job.intent != emulebb_metadata::DownloadIntent::Started
            || !job.payload_verified
        {
            return Ok(false);
        }
        self.persistence_owner.check_coherent_state()?;
        Ok(true)
    }

    /// Deliver only this captured execution. Historical completion is never
    /// revisited to recreate a missing output. Native journaling owns recovery
    /// when a delivery attempt was interrupted before terminal completion.
    pub(crate) async fn deliver_completed_download(&self, token: JobToken) -> Result<bool> {
        if !self.download_ready_for_delivery(token).await? {
            return Ok(false);
        }
        let result: Result<bool> = async {
            let displaced = match self
                .ed2k_transfers
                .materialize_with_space(
                    token,
                    &self.incoming_dir,
                    &crate::disk_guard::DeliveryBudget(self),
                )
                .await?
            {
                Ed2kDeliveryOutcome::Delivered(_) | Ed2kDeliveryOutcome::AlreadyDelivered(_) => {
                    None
                }
                Ed2kDeliveryOutcome::Displaced(proof) => Some(proof),
                Ed2kDeliveryOutcome::NotCompleted => return Ok(false),
            };
            self.promote_delivered_download(token, displaced).await?;
            Ok(true)
        }
        .await;
        if let Err(error) = &result {
            if error.is::<emulebb_ed2k::ed2k_transfer::DeliverySpacePending>() {
                return Ok(false);
            }
            // WHY: subsystem admission is a pending retry, not a disk fault.
            // Actual unfinished storage failures require explicit start, with
            // the exact token fencing late delivery against another execution.
            let capacity = matches!(
                error.downcast_ref::<LocalMutationError>(),
                Some(LocalMutationError::Busy | LocalMutationError::Closing)
            ) || matches!(
                error.downcast_ref::<crate::persistence_owner::PersistenceError>(),
                Some(
                    crate::persistence_owner::PersistenceError::Busy
                        | crate::persistence_owner::PersistenceError::Closing
                )
            );
            if !capacity {
                let destination = error
                    .downcast_ref::<DeliveryPreflightError>()
                    .map(DeliveryPreflightError::destination);
                let mut message = format!("{error:#}");
                message.truncate(message.floor_char_boundary(1024));
                let fault = emulebb_metadata::DownloadJobStorageFailure::new(
                    "DELIVERY_FAILED",
                    &message,
                    time::OffsetDateTime::now_utc().unix_timestamp(),
                )?;
                let outcome = self
                    .ed2k_transfers
                    .fail_download_job_storage(
                        token,
                        &fault,
                        destination,
                        Some(self.download_change_observer()),
                    )
                    .await?;
                if outcome.applied {
                    self.download_attempts.cancel_execution(token);
                } else if destination.is_some() {
                    return Ok(false);
                }
            }
        }
        result
    }

    async fn promote_delivered_download(
        &self,
        token: JobToken,
        displaced: Option<DisplacedDelivery>,
    ) -> Result<()> {
        let job = self
            .ed2k_transfers
            .download_job(token.job_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("delivered job disappeared during admission"))?;
        ensure!(job.token == token, "stale delivered job admission");
        let hash = job.file_hash.clone();
        let file_hash: Ed2kHash = hash.parse()?;
        drop(job);
        let observer = Some(self.download_change_observer());
        let completed = if let Some(proof) = displaced {
            self.ed2k_transfers
                .complete_displaced_download(proof, observer)
                .await?
        } else {
            self.admit_delivered_output(token, &hash).await?;
            self.ed2k_transfers
                .complete_download_job(token, observer)
                .await?
        };
        if !completed {
            let current = self.ed2k_transfers.download_job(token.job_id).await?;
            ensure!(
                current.as_ref().is_some_and(|job| job.token == token
                    && job.finalized_at_s.is_some()
                    && job.removed_at_s.is_none()),
                "download completion was superseded"
            );
        }
        // Retire only the selected runtime view. The durable job remains visible
        // in completed history; physical pieces retire through the native journal.
        let mut state = self.state.lock().await;
        state.download_source_registry.forget_job(token.job_id);
        if state
            .transfers
            .get(&file_hash)
            .is_some_and(|selected| selected.job_token() == token)
        {
            state.transfers.remove(&file_hash);
        }
        drop(state);
        self.download_attempts.changed.notify_waiters();
        self.queue_ed2k_shared_catalog_publish();
        Ok(())
    }

    async fn admit_delivered_output(&self, token: JobToken, hash: &str) -> Result<()> {
        crate::shared_directories::sync_implicit_shared_directory_roots(self).await?;
        let (path, fingerprint) = self
            .ed2k_transfers
            .register_delivered_local_content(token)
            .await?;
        let admission = crate::shared_dir_monitor::admit_delivered_path(
            self,
            &crate::long_path(&path),
            &fingerprint,
            hash,
        )
        .await?;
        // An eligible output can remain outside the current sharing roots.
        ensure!(
            !matches!(
                admission,
                crate::shared_dir_monitor::VerifiedPathAdmission::Ineligible
            ),
            "delivered output could not be admitted under a configured sharing root"
        );
        Ok(())
    }

    /// One bounded maintenance pass, advancing even over pending failures. Its
    /// cursor/gate has no other readers and never holds global Core state over I/O.
    /// Read-result leases are dropped before delivery enters its native owner.
    pub async fn maintain_download_delivery(&self) -> Result<usize> {
        let Ok(mut cursor) = self.delivery_cursor.try_lock() else {
            return Ok(0);
        };
        let mut attempted = 0;
        for _ in 0..DELIVERY_JOBS_PER_PASS {
            let page = self
                .ed2k_transfers
                .pending_delivery_jobs_after(*cursor, 1)
                .await?;
            let id: Option<JobId> = page.first().copied();
            drop(page);
            let Some(id) = id else {
                *cursor = None;
                break;
            };
            *cursor = Some(id);
            let Some(job) = self.ed2k_transfers.download_job(id).await? else {
                continue;
            };
            let token = job.token;
            drop(job);
            attempted += 1;
            if let Err(error) = self.deliver_completed_download(token).await {
                tracing::warn!(job_id = %id, %error, "download delivery remains pending");
            }
        }
        Ok(attempted)
    }
}
