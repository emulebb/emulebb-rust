//! Read authority for private download directories. Physical cleanup owns retirement.

use anyhow::Result;
use rusqlite::params;
use uuid::Uuid;

use crate::{JobId, MetadataStore, NativeFileIdentity};

impl MetadataStore {
    /// A private directory can be reserved before its native ID is established.
    pub fn has_live_download_storage(&self) -> Result<bool> {
        Ok(self
            .connection()?
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM download_jobs
             WHERE selected_temp_path_id IS NOT NULL AND internal_storage_retired=0)",
            )?
            .query_row([], |row| row.get(0))?)
    }

    pub fn owns_download_storage_directory(
        &self,
        identity: Option<NativeFileIdentity>,
        reservation: Option<(JobId, Uuid)>,
    ) -> Result<bool> {
        let (job, marker) = reservation.unzip();
        Ok(self
            .connection()?
            .prepare_cached(
                "SELECT EXISTS(
                    SELECT 1 FROM download_jobs
                    WHERE storage_directory_identity=?1 AND internal_storage_retired=0
                    UNION ALL
                    SELECT 1 FROM download_jobs
                    WHERE id=?2 AND storage_directory_marker_id=?3 AND internal_storage_retired=0
                )",
            )?
            .query_row(
                params![
                    identity.map(NativeFileIdentity::storage_bytes),
                    job,
                    marker.map(|marker| marker.to_string())
                ],
                |row| row.get(0),
            )?)
    }

    /// Markers are private throughout allocation and physical retirement.
    pub fn owns_download_storage_marker(&self, marker: Uuid) -> Result<bool> {
        Ok(self
            .connection()?
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM download_jobs WHERE storage_directory_marker_id=?1
             AND internal_storage_retired=0)",
            )?
            .query_row([marker.to_string()], |row| row.get(0))?)
    }
}
