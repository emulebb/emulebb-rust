use super::Migration;

pub(super) const STEP: Migration = Migration {
    from: 153,
    // A timestamp alone cannot reconstruct the route used by a previous process.
    // Keep existing clocks and populate the nullable snapshot on the next start.
    database: |tx| {
        tx.execute_batch(
            "ALTER TABLE kad_outbound_publish_schedule ADD COLUMN
                 source_ip INTEGER CHECK(source_ip BETWEEN 1 AND 4294967295);
             ALTER TABLE kad_outbound_publish_schedule ADD COLUMN
                 source_tcp_port INTEGER CHECK(source_tcp_port BETWEEN 1 AND 65535);
             ALTER TABLE kad_outbound_publish_schedule ADD COLUMN
                 source_udp_port INTEGER CHECK(source_udp_port BETWEEN 1 AND 65535);
             ALTER TABLE kad_outbound_publish_schedule ADD COLUMN
                 buddy_ip INTEGER CHECK(buddy_ip BETWEEN 1 AND 4294967295);
             ALTER TABLE kad_outbound_publish_schedule ADD COLUMN
                 buddy_kad_port INTEGER CHECK(buddy_kad_port BETWEEN 1 AND 65535);
             ALTER TABLE kad_outbound_publish_schedule ADD COLUMN
                 source_route TEXT CHECK(
                     CASE WHEN source_route IS NULL THEN
                         source_ip IS NULL AND source_tcp_port IS NULL AND source_udp_port IS NULL
                         AND buddy_ip IS NULL AND buddy_kad_port IS NULL
                     ELSE
                         publish_kind = 'source' AND source_route IN ('open', 'direct_udp', 'buddy')
                         AND source_tcp_port IS NOT NULL AND source_udp_port IS NOT NULL
                         AND (source_route = 'buddy') = (buddy_ip IS NOT NULL)
                         AND (source_route = 'buddy') = (buddy_kad_port IS NOT NULL)
                     END
                 );",
        )?;
        Ok(())
    },
};
