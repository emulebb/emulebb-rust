-- Test-only. Restore the source columns and indexes in a fresh fixture
-- before selecting a pre-153 metadata schema.
DROP TABLE nat_port_hints;
DROP TABLE kad_buddy_candidates;
DROP TABLE peer_browse_snapshot_metadata;
ALTER TABLE kad_outbound_publish_schedule DROP COLUMN source_route;
ALTER TABLE kad_outbound_publish_schedule DROP COLUMN buddy_kad_port;
ALTER TABLE kad_outbound_publish_schedule DROP COLUMN buddy_ip;
ALTER TABLE kad_outbound_publish_schedule DROP COLUMN source_udp_port;
ALTER TABLE kad_outbound_publish_schedule DROP COLUMN source_tcp_port;
ALTER TABLE kad_outbound_publish_schedule DROP COLUMN source_ip;
DROP INDEX download_job_sources_verified_direct_idx;
ALTER TABLE download_job_sources DROP COLUMN verified_direct_at_s;
DROP INDEX download_job_sources_kad_idx;
DROP INDEX download_job_sources_identity_idx;
ALTER TABLE download_job_sources DROP COLUMN kad_low_id;
CREATE UNIQUE INDEX download_job_sources_identity_idx
ON download_job_sources(job_id, ip, tcp_port) WHERE low_client_id IS NULL;
