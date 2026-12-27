-- Test-only. Restore the source columns and indexes in a fresh fixture
-- before selecting a pre-153 metadata schema.
DROP INDEX download_job_sources_kad_idx;
DROP INDEX download_job_sources_identity_idx;
ALTER TABLE download_job_sources DROP COLUMN kad_low_id;
CREATE UNIQUE INDEX download_job_sources_identity_idx
ON download_job_sources(job_id, ip, tcp_port) WHERE low_client_id IS NULL;
