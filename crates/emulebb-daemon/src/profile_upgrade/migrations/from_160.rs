use super::Migration;

pub(super) const STEP: Migration = Migration {
    from: 160,
    // WHY: A saved endpoint or part bitmap cannot prove a direct connection.
    // Leave every existing source unverified until a new direct observation.
    database: |tx| {
        tx.execute_batch(
            "ALTER TABLE download_job_sources ADD COLUMN
             verified_direct_at_s INTEGER CHECK(verified_direct_at_s IS NULL OR (
                 verified_direct_at_s >= 0 AND user_hash IS NOT NULL AND low_client_id IS NULL AND kad_low_id = 0));
             CREATE UNIQUE INDEX download_job_sources_verified_direct_idx
             ON download_job_sources(job_id, user_hash) WHERE verified_direct_at_s IS NOT NULL;",
        )?;
        Ok(())
    },
};
