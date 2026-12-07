//! Explicit output verification is separate from durable completion and ownership.
use super::{
    Ed2kTransferRuntime,
    deliver::{DeliveredOutputIdentity, classify_delivered_output},
};
use anyhow::{Context, Result, ensure};
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::JobToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveredOutputVerification {
    Verified,
    Missing,
    Damaged,
}

impl Ed2kTransferRuntime {
    /// Hash the job's recorded output as soon as delivery is durable.
    /// Keep the per-job lifecycle guard through the read and never open internal
    /// pieces, seek another copy, or refresh destructive ownership.
    pub async fn verify_delivered_output(
        &self,
        token: JobToken,
    ) -> Result<Option<DeliveredOutputVerification>> {
        let _lifecycle = self.lock_lifecycle(token.job_id).await;
        let Some(detail) = self.download_detail(token.job_id).await? else {
            return Ok(None);
        };
        if detail.job.removed_at_s.is_some() {
            return Ok(None);
        }
        ensure!(
            detail.job.token == token,
            "stale delivered output verification generation"
        );
        ensure!(
            detail.job.delivery_state == emulebb_metadata::MetadataTransferDeliveryState::Delivered,
            "job has no durable delivery"
        );
        let path = detail
            .delivered_path
            .as_deref()
            .context("delivered job has no recorded output")?;
        let size = detail
            .job
            .expected_size_bytes
            .context("delivered job has no recorded size")?;
        let hash = detail.job.file_hash.parse::<Ed2kHash>()?;
        // Explicit verify always reads bytes; a matching cached fingerprint is
        // sufficient for routine delivery checks, never for this action.
        let outcome = match classify_delivered_output(path, None, size, hash.0).await? {
            DeliveredOutputIdentity::Matching(Some(_)) => DeliveredOutputVerification::Verified,
            DeliveredOutputIdentity::Matching(None) => {
                anyhow::bail!("delivered output lacks stable native verification evidence");
            }
            DeliveredOutputIdentity::Missing => DeliveredOutputVerification::Missing,
            DeliveredOutputIdentity::Foreign => DeliveredOutputVerification::Damaged,
        };
        Ok(Some(outcome))
    }
}
