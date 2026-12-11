use super::Migration;

pub(super) const STEP: Migration = Migration {
    from: 149,
    database: |transaction| {
        transaction.execute_batch(
            "CREATE TABLE profile_compatibility (
                id INTEGER PRIMARY KEY CHECK(id = 1),
                stable_schema INTEGER NOT NULL CHECK(stable_schema > 0),
                nightly_backup_id TEXT CHECK(length(nightly_backup_id) = 36)
            ) STRICT;",
        )?;
        Ok(())
    },
    bootstrap: None,
};
