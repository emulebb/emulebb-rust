use super::Migration;

// No older routing contact or source-publication receipt establishes a
// verified outgoing relationship. Start empty and retain sparse settings.
pub(super) const STEP: Migration = Migration {
    from: 156,
    database: |tx| {
        tx.execute_batch(
            "CREATE TABLE kad_buddy_candidates (
                 slot INTEGER PRIMARY KEY CHECK(slot BETWEEN 0 AND 15),
                 route_key BLOB NOT NULL CHECK(length(route_key) = 32),
                 ip INTEGER NOT NULL UNIQUE CHECK(ip BETWEEN 1 AND 4294967295),
                 udp_port INTEGER NOT NULL CHECK(udp_port BETWEEN 1 AND 65535),
                 tcp_port INTEGER NOT NULL CHECK(tcp_port BETWEEN 1 AND 65535),
                 client_hash BLOB NOT NULL UNIQUE CHECK(length(client_hash) = 16 AND client_hash <> zeroblob(16)),
                 verified_at_s INTEGER NOT NULL CHECK(verified_at_s >= 0),
                 retry_at_s INTEGER NOT NULL CHECK(retry_at_s >= 0),
                 unanswered INTEGER NOT NULL CHECK(unanswered BETWEEN 0 AND 2)
             ) STRICT, WITHOUT ROWID;",
        )?;
        Ok(())
    },
};
