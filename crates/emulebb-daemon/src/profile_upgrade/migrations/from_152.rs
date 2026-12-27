use super::Migration;

pub(super) const STEP: Migration = Migration {
    from: 152,
    // Existing data cannot distinguish an inbound socket from an independent
    // direct source. Preserve all identities and foreign keys in place.
    database: |tx| {
        tx.execute_batch(
            "ALTER TABLE download_job_sources ADD COLUMN
             kad_low_id INTEGER NOT NULL DEFAULT 0 CHECK(
                 kad_low_id = 0 OR (kad_low_id = 1 AND user_hash IS NOT NULL
                     AND low_client_id IS NULL AND server_ip IS NULL AND discovery_source IS 3));
             DROP INDEX download_job_sources_identity_idx;
             CREATE UNIQUE INDEX download_job_sources_identity_idx
             ON download_job_sources(job_id, ip, tcp_port) WHERE low_client_id IS NULL AND kad_low_id=0;
             CREATE UNIQUE INDEX download_job_sources_kad_idx
             ON download_job_sources(job_id, user_hash) WHERE kad_low_id=1;",
        )?;
        Ok(())
    },
};
