use super::Migration;

pub(super) const STEP: Migration = Migration {
    from: 154,
    // Older snapshots have no peer metadata. Keep them sparse and preserve
    // their ordinals, retention charges and the profile's saved settings.
    database: |tx| {
        tx.execute_batch(
            "CREATE TABLE peer_browse_snapshot_metadata (
                 peer_id INTEGER NOT NULL,
                 ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
                 rating INTEGER NOT NULL CHECK(rating BETWEEN 0 AND 5),
                 artist TEXT NOT NULL CHECK(length(CAST(artist AS BLOB)) <= 1024),
                 album TEXT NOT NULL CHECK(length(CAST(album AS BLOB)) <= 1024),
                 title TEXT NOT NULL CHECK(length(CAST(title AS BLOB)) <= 1024),
                 codec TEXT NOT NULL CHECK(length(CAST(codec AS BLOB)) <= 1024),
                 length_seconds INTEGER NOT NULL CHECK(length_seconds BETWEEN 0 AND 4294967295),
                 bitrate_kbps INTEGER NOT NULL CHECK(bitrate_kbps BETWEEN 0 AND 4294967295),
                 PRIMARY KEY(peer_id, ordinal),
                 FOREIGN KEY(peer_id, ordinal) REFERENCES peer_browse_snapshot_files(peer_id, ordinal) ON DELETE CASCADE,
                 CHECK(rating > 0 OR artist <> '' OR album <> '' OR title <> '' OR codec <> ''
                       OR length_seconds > 0 OR bitrate_kbps > 0)
             ) STRICT, WITHOUT ROWID;",
        )?;
        Ok(())
    },
};
