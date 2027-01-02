use super::Migration;

pub(super) const STEP: Migration = Migration {
    from: 161,
    // No earlier profile records independent verification for a particular gateway.
    database: |tx| {
        tx.execute_batch(
            "CREATE TABLE nat_port_hints (
                 transport TEXT PRIMARY KEY CHECK(transport IN ('tcp', 'udp')),
                 scope_sha256 BLOB NOT NULL CHECK(length(scope_sha256) = 32),
                 external_port INTEGER NOT NULL CHECK(external_port BETWEEN 1 AND 65535),
                 verified_at_s INTEGER NOT NULL CHECK(verified_at_s >= 0)
             ) STRICT, WITHOUT ROWID;",
        )?;
        Ok(())
    },
};
