use super::Migration;

pub(super) const STEP: Migration = Migration {
    from: 148,
    database: |transaction| {
        transaction.execute_batch(
            "CREATE INDEX download_jobs_live_storage_identity_idx ON download_jobs(storage_directory_identity)
                WHERE storage_directory_identity IS NOT NULL AND internal_storage_retired = 0;

             CREATE INDEX download_jobs_live_storage_marker_idx ON download_jobs(storage_directory_marker_id)
                WHERE storage_directory_marker_id IS NOT NULL AND internal_storage_retired = 0;",
        )?;
        Ok(())
    },
};
