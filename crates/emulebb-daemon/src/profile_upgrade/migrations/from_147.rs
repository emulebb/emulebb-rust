use super::Migration;

pub(super) const STEP: Migration = Migration {
    from: 147,
    database: |transaction| {
        // Old cancellation outcomes did not retain an AICH root. Leave it unset
        // and preserve the evidence the old profile actually recorded.
        transaction.execute_batch(
            "ALTER TABLE download_job_outcomes ADD COLUMN cancelled_aich_root BLOB
                CHECK(length(cancelled_aich_root) = 20)
                CHECK(outcome = 'cancelled' OR cancelled_aich_root IS NULL);

             CREATE INDEX download_job_outcomes_cancelled_aich_idx
                ON download_job_outcomes(ed2k_hash, cancelled_aich_root, job_id DESC)
                WHERE outcome = 'cancelled';

             CREATE INDEX download_job_outcomes_cancelled_size_aich_idx
                ON download_job_outcomes(ed2k_hash, expected_size_bytes, cancelled_aich_root, job_id DESC)
                WHERE outcome = 'cancelled';",
        )?;
        Ok(())
    },
};
