//! Thin on-demand detail and part projections; HTTP owns their envelopes/cursors.
use super::*;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadDetail {
    #[serde(flatten)]
    pub summary: DownloadSummary,
    pub name_editable: bool,
    pub sanitized_name: String,
    pub waiting_detail: Option<DownloadWaitingDetail>,
    pub delivery_retry: Option<DownloadDeliveryRetry>,
    pub payload_verified: bool,
    pub delivery: DownloadDelivery,
    pub failure: Option<DownloadFailure>,
}

/// Only a verified, undelivered, started job may be awaiting delivery.
#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum DownloadDeliveryRetry {
    Automatic,
    Manual { generation: String },
}

impl DownloadDeliveryRetry {
    fn for_job(job: &DownloadJobRecord, state: DownloadDeliveryState) -> Option<Self> {
        if state != DownloadDeliveryState::Pending
            || !job.payload_verified
            || job.finalized_at_s.is_some()
            || job.removed_at_s.is_some()
            || job.intent != DownloadIntent::Started
        {
            return None;
        }
        match &job.storage_failure {
            None => Some(Self::Automatic),
            Some(error) if error.code() == "DELIVERY_FAILED" => Some(Self::Manual {
                generation: job.token.generation.to_string(),
            }),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadDelivery {
    pub state: DownloadDeliveryState,
    /// Exact native path when its code units can be represented in JSON.
    pub path: Option<String>,
    /// Display form of the selected path, escaping unrepresentable code units.
    pub display_path: Option<String>,
    pub ownership: DownloadDeliveryOwnership,
}

impl DownloadDelivery {
    fn from_native_path(
        state: DownloadDeliveryState,
        ownership: DownloadDeliveryOwnership,
        path: Option<&std::path::Path>,
    ) -> Self {
        let (path, display_path) = path.map_or((None, None), |path| {
            (
                path.to_str().map(str::to_owned),
                Some(emulebb_ed2k::long_path::normal_path_display(path)),
            )
        });
        Self {
            state,
            path,
            display_path,
            ownership,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DownloadDeliveryState {
    Pending,
    Delivered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum DownloadDeliveryOwnership {
    None,
    Owned,
    Unowned,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadFailure {
    pub code: String,
    pub message: String,
    pub failed_at: i64,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadPart {
    pub index: u32,
    /// Inclusive byte offsets.
    pub start: u64,
    pub end: u64,
    pub size_bytes: u64,
    /// Checkpointed internal presence, independent of successful verification.
    pub present_bytes: u64,
    pub complete: bool,
    pub corrupted: bool,
}

#[derive(Debug)]
pub struct DownloadPartPage {
    pub parts: Vec<DownloadPart>,
    pub next_after: Option<u32>,
    pub has_more: bool,
}

impl EmulebbCore {
    pub async fn download_detail(&self, id: JobId) -> Result<Option<RetainedRead<DownloadDetail>>> {
        self.persistence_owner.check_coherent_state()?;
        let started = std::time::Instant::now();
        let _fence = self.ed2k_transfers.lock_category_publication().await;
        let category_ready = std::time::Instant::now();
        let detail = self.ed2k_transfers.download_detail(id).await;
        if started.elapsed() >= std::time::Duration::from_secs(1) {
            tracing::warn!(
                job_id = %id,
                category_wait_ms = (category_ready - started).as_millis(),
                retained_read_ms = category_ready.elapsed().as_millis(),
                succeeded = detail.is_ok(),
                "slow download detail preparation"
            );
        }
        let Some(detail) = detail? else {
            return Ok(None);
        };
        let mut verifying = self.ed2k_transfers.verifying_downloads().await;
        verifying.extend(self.download_attempts.verifications());
        let running = self.download_attempts.snapshot();
        let transport_available = self.download_transport_available();
        let state = self.state.lock().await;
        let waiting =
            WaitingObservation::capture(transport_available, &state, &self.download_attempts);
        self.persistence_owner.check_coherent_state()?;
        let category = detail
            .job
            .category_id
            .map(|id| {
                state
                    .categories
                    .get(&id)
                    .context("job category is missing from coherent Core state")
            })
            .transpose()?;
        let bytes = 4096
            + detail.job.display_name.capacity()
            + (detail.job.display_name.len() + 1).max("download".len())
            + detail.job.file_hash.capacity()
            + category.map_or(0, |value| value.name.len())
            + detail
                .delivered_path
                .as_ref()
                .map_or(0, |path| path.as_os_str().len() * 4)
            + detail.job.storage_failure.as_ref().map_or(0, |failure| {
                2 * (failure.code().len() + failure.message().len())
            });
        Ok(Some(detail.try_project(bytes, |detail| {
            let failure = detail
                .job
                .storage_failure
                .as_ref()
                .map(|value| DownloadFailure {
                    code: value.code().to_owned(),
                    message: value.message().to_owned(),
                    failed_at: value.failed_at_s(),
                });
            let ownership = match detail.ownership {
                emulebb_metadata::MetadataTransferDeliveryOwnership::None => {
                    DownloadDeliveryOwnership::None
                }
                emulebb_metadata::MetadataTransferDeliveryOwnership::Owned => {
                    DownloadDeliveryOwnership::Owned
                }
                emulebb_metadata::MetadataTransferDeliveryOwnership::Unowned => {
                    DownloadDeliveryOwnership::Unowned
                }
            };
            let delivery_state = match detail.job.delivery_state {
                emulebb_metadata::MetadataTransferDeliveryState::Pending => {
                    DownloadDeliveryState::Pending
                }
                emulebb_metadata::MetadataTransferDeliveryState::Delivered => {
                    DownloadDeliveryState::Delivered
                }
            };
            let token = detail.job.token;
            let payload_verified = detail.job.payload_verified;
            let delivery_retry = DownloadDeliveryRetry::for_job(&detail.job, delivery_state);
            let summary = live_download_summary(
                &self.ed2k_transfers,
                detail.job,
                category.map(|value| value.name.as_str()),
                &running,
                &verifying,
                &waiting,
            );
            Ok(DownloadDetail {
                name_editable: detail.name_editable,
                sanitized_name: emulebb_ed2k::ed2k_transfer::sanitized_delivery_name(&summary.name),
                waiting_detail: summary.waiting_reason.map(|_| waiting.detail(token)),
                delivery_retry,
                summary,
                payload_verified,
                delivery: DownloadDelivery::from_native_path(
                    delivery_state,
                    ownership,
                    detail.delivered_path.as_deref(),
                ),
                failure,
            })
        })?))
    }

    pub async fn download_parts_page(
        &self,
        id: JobId,
        after: Option<u32>,
        limit: usize,
    ) -> Result<Option<RetainedRead<DownloadPartPage>>> {
        ensure!((1..=200).contains(&limit), "invalid part page size");
        self.persistence_owner.check_coherent_state()?;
        let Some(page) = self
            .ed2k_transfers
            .download_parts_after(id, after, limit)
            .await?
        else {
            return Ok(None);
        };
        let bytes = 1024 + page.parts.len() * std::mem::size_of::<DownloadPart>();
        Ok(Some(page.try_project(bytes, |page| {
            Ok(DownloadPartPage {
                parts: page
                    .parts
                    .into_iter()
                    .map(|part| DownloadPart {
                        index: part.index,
                        start: part.start,
                        end: part.end,
                        size_bytes: part.size_bytes,
                        present_bytes: part.present_bytes,
                        complete: part.complete,
                        corrupted: part.corrupted,
                    })
                    .collect(),
                next_after: page.next_after,
                has_more: page.has_more,
            })
        })?))
    }
}
