use super::*;

impl EmulebbCore {
    /// Ephemeral identity shared by this running core and all its handles.
    /// Hosts use it to distinguish a live listener from a stale readiness receipt.
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// Recent download storage waits from the bounded scheduler observation
    /// window. Read the same expiry as the waiting detail, without probing disk.
    pub fn download_storage_wait_count(&self) -> usize {
        self.download_attempts.storage_wait_count()
    }

    pub fn diagnostic_writer_health(&self) -> emulebb_diagnostics::DiagWriterHealth {
        emulebb_diagnostics::writer_health()
    }

    pub fn app_info(&self) -> AppInfo {
        AppInfo {
            name: "eMuleBB".to_string(),
            version: self.version.clone(),
            api_version: "v1".to_string(),
            lifecycle: AppLifecycle {
                state: self.lifecycle_state_name().to_string(),
            },
            capabilities: vec![
                "downloads".to_string(),
                "downloads.sse".to_string(),
                "downloads.sse.status".to_string(),
                "searches".to_string(),
                "servers".to_string(),
                "sharedFiles".to_string(),
                "libraryRoots".to_string(),
                "uploads".to_string(),
                "logs".to_string(),
                "categoriesRead".to_string(),
                "categoryAssignment".to_string(),
                "categoryCrud".to_string(),
                "renameFile".to_string(),
                "downloadParts".to_string(),
                "fileRatingComment".to_string(),
                "friends".to_string(),
                "peerControls".to_string(),
            ],
        }
    }

    /// Network/lifecycle state never waits for SQLite, including VPN monitoring.
    pub async fn status(&self) -> Status {
        let kad_requested = self.state.lock().await.kad_requested;

        Status {
            lifecycle: AppLifecycle {
                state: self.lifecycle_state_name().to_string(),
            },
            uptime_secs: self.started_at.elapsed().as_secs(),
            kad: self.kad_status(kad_requested).await,
            ed2k: self.ed2k_status().await,
            indexing: IndexingStatus {
                enabled: true,
                backend: "sqlite-fts5".to_string(),
            },
        }
    }

    /// WHY: the bounded runtime cohort is not retained download history. Await
    /// canonical counts under contention and propagate failures rather than
    /// publishing an empty cohort as a successful zero-count response.
    pub async fn transfer_stats(
        &self,
    ) -> Result<emulebb_ed2k::ed2k_transfer::RetainedRead<TransferStats>> {
        self.ed2k_transfers
            .retry_persistence_status_read(|| self.read_transfer_stats())
            .await
    }

    async fn read_transfer_stats(
        &self,
    ) -> Result<emulebb_ed2k::ed2k_transfer::RetainedRead<TransferStats>> {
        self.persistence_owner.check_coherent_state()?;
        let mut attempts = self.download_attempts.resource_stats();
        attempts.selected.extend(
            self.ed2k_transfers
                .verifying_downloads()
                .await
                .into_iter()
                .map(|token| token.job_id),
        );
        attempts.selected.sort_unstable();
        attempts.selected.dedup();
        let counts = self
            .ed2k_transfers
            .transfer_status_counts(attempts.selected)
            .await?;
        let native = self.ed2k_transfers.download_resource_snapshot();
        self.persistence_owner.check_coherent_state()?;
        counts.try_project(4096, |(waiting, counts)| {
            Ok(TransferStats {
                resources: DownloadResources {
                    active: attempts.active,
                    preparing: attempts.preparing,
                    waiting,
                    concurrency: DownloadConcurrency {
                        mode: if attempts.configured_limit.is_some() {
                            DownloadConcurrencyMode::Fixed
                        } else {
                            DownloadConcurrencyMode::Automatic
                        },
                        configured_limit: attempts.configured_limit,
                        target: attempts.target,
                        burst_active: attempts.active.saturating_sub(attempts.target),
                    },
                    resident_memory: DownloadResidentMemory {
                        used_bytes: native.resident_bytes,
                        soft_target_bytes: crate::download_admission::SOFT_RESIDENT_BYTES,
                        limit_bytes: native.resident_limit,
                    },
                },
                completed: counts.completed,
                total: counts.total,
            })
        })
    }
}
