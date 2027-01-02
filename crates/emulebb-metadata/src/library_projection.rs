//! Incrementally maintained connection-local physical library index.

use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};

/// Same-session proof for a complete offer projection. Never persist this
/// value or compare it across MetadataStore connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetadataShareCatalogRevision {
    durable: i64,
    session: i64,
    other_writers: i64,
}

impl crate::MetadataStore {
    pub fn share_catalog_revision(&self) -> Result<MetadataShareCatalogRevision> {
        Ok(self.connection()?.query_row(
            "SELECT d.revision,s.offer_revision,(SELECT data_version FROM pragma_data_version)
             FROM library_catalog_revision d CROSS JOIN temp.session_library_revision s
             WHERE d.id=1 AND s.id=1",
            [],
            |row| {
                Ok(MetadataShareCatalogRevision {
                    durable: row.get(0)?,
                    session: row.get(1)?,
                    other_writers: row.get(2)?,
                })
            },
        )?)
    }
}

pub(crate) fn initialize(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TEMP TABLE session_library_catalog (
            known_file_id INTEGER PRIMARY KEY, path_id INTEGER NOT NULL,
            sort_key TEXT NOT NULL, ed2k_hash BLOB NOT NULL
         ) STRICT;
         CREATE INDEX temp.session_library_catalog_sort_idx ON session_library_catalog(sort_key, ed2k_hash);
         CREATE TEMP TABLE session_library_pending (
            known_file_id INTEGER PRIMARY KEY
         ) STRICT;
         CREATE TEMP TABLE session_library_statistics_presence_pending (
            known_file_id INTEGER PRIMARY KEY
         ) STRICT;
         CREATE TEMP TABLE session_library_revision (
            id INTEGER PRIMARY KEY CHECK(id = 1), cached_durable_revision INTEGER NOT NULL,
            offer_revision INTEGER NOT NULL DEFAULT 0
         ) STRICT;
         INSERT INTO session_library_revision(id,cached_durable_revision)
            SELECT 1, revision FROM library_catalog_revision WHERE id = 1;",
    )?;
    conn.execute_batch(
        "CREATE TEMP TABLE session_library_files (
            known_file_id INTEGER PRIMARY KEY, ed2k_hash BLOB NOT NULL UNIQUE,
            name_key TEXT, size_bytes INTEGER,
            size_key INTEGER GENERATED ALWAYS AS (coalesce(size_bytes,-1)) STORED,
            present INTEGER NOT NULL DEFAULT 0 CHECK(present IN (0,1)),
            sharing_enabled INTEGER NOT NULL CHECK(sharing_enabled IN (0,1))
         ) STRICT;
         CREATE INDEX temp.library_file_present_name_idx ON session_library_files(present,name_key,ed2k_hash);
         CREATE INDEX temp.library_file_present_size_idx ON session_library_files(present,size_key,ed2k_hash);
         CREATE INDEX temp.library_file_pending_name_idx ON session_library_files(known_file_id) WHERE name_key IS NULL;
         INSERT INTO session_library_files(known_file_id,ed2k_hash,size_bytes,sharing_enabled)
            SELECT k.id,k.ed2k_hash,k.size_bytes,k.sharing_enabled FROM library_files l
            CROSS JOIN known_files k ON k.id=l.known_file_id;
         CREATE TEMP TRIGGER library_file_accept AFTER INSERT ON main.library_files
         BEGIN
            INSERT INTO session_library_files(known_file_id,ed2k_hash,size_bytes,sharing_enabled)
                SELECT k.id,k.ed2k_hash,k.size_bytes,k.sharing_enabled FROM known_files k WHERE k.id=new.known_file_id;
         END;
         CREATE TEMP TRIGGER library_file_remove AFTER DELETE ON main.library_files
         BEGIN
            DELETE FROM session_library_files WHERE known_file_id=old.known_file_id;
            DELETE FROM session_library_statistics_presence_pending WHERE known_file_id=old.known_file_id;
         END;
         CREATE TEMP TRIGGER library_file_statistics_presence AFTER UPDATE OF present ON session_library_files
         WHEN old.present IS NOT new.present
         BEGIN
            INSERT INTO session_library_statistics_presence_pending VALUES(new.known_file_id)
                ON CONFLICT(known_file_id) DO NOTHING;
         END;
         CREATE TEMP TRIGGER library_file_metadata_update
         AFTER UPDATE OF display_name,size_bytes,sharing_enabled,ed2k_hash ON main.known_files
         BEGIN
            UPDATE session_library_files SET
                name_key=CASE WHEN old.display_name IS NOT new.display_name THEN NULL ELSE name_key END,
                size_bytes=new.size_bytes,sharing_enabled=new.sharing_enabled,ed2k_hash=new.ed2k_hash
            WHERE known_file_id=new.id AND
                (old.display_name,old.size_bytes,old.sharing_enabled,old.ed2k_hash)
                  IS NOT (new.display_name,new.size_bytes,new.sharing_enabled,new.ed2k_hash);
         END;"
    )?;
    // The durable library clock covers physical eligibility, not all fields
    // used to publish a complete or partial offer. Keep the remaining clock
    // connection-local and transactional. PRAGMA data_version covers commits
    // made through another SQLite connection, which cannot run TEMP triggers.
    for (table, updates) in [
        ("library_files", "UPDATE"),
        ("verified_local_content", "UPDATE OF part_count,aich_root_verified"),
        ("known_files", "UPDATE OF size_bytes,display_name,aich_root,upload_priority,comment,rating,
            media_artist,media_album,media_title,media_length_seconds,
            media_bitrate_kbps,media_codec,media_extractor_version"),
        ("download_jobs", "UPDATE OF display_name,expected_size_bytes,payload_complete,final_rehash_pending,
            md4_hashset_acquired,removed_at_s,finalized_at_s,delete_requested_at_s,execution_generation,
            aich_root,part_size_bytes,part_count,storage_path_id,storage_directory_identity,
            storage_directory_marker_id,payload_fingerprint,internal_storage_retired"),
        ("download_retirements", "UPDATE OF job_id"),
        ("download_job_verified_ranges", "UPDATE"),
    ] {
        for (action, event) in [("insert", "INSERT"), ("delete", "DELETE"), ("update", updates)] {
            if table == "known_files" && action != "update" {
                continue;
            }
            conn.execute_batch(&format!(
                "CREATE TEMP TRIGGER session_offer_{table}_{action} AFTER {event} ON main.{table}
                 BEGIN UPDATE session_library_revision SET offer_revision=offer_revision+1; END;"
            ))?;
        }
    }
    // WHY: session evidence belongs to this connection. Durable changes use a
    // per-content clock index so another connection cannot consume our changes.
    for (event, versions) in [
        ("INSERT", &["new"][..]),
        ("DELETE", &["old"][..]),
        ("UPDATE", &["old", "new"][..]),
    ] {
        let select = versions
            .iter()
            .map(|v| {
                format!(
                    "SELECT known_file_id FROM local_file_instances WHERE path_id = {v}.path_id"
                )
            })
            .collect::<Vec<_>>()
            .join(" UNION ");
        let changed = if event == "UPDATE" {
            "WHEN old.path_id IS NOT new.path_id OR old.verified_fingerprint IS NOT new.verified_fingerprint"
        } else {
            ""
        };
        // WHY: an outer UPSERT can override a trigger's OR IGNORE policy.
        // Give this deduplication its own conflict clause for changed evidence.
        conn.execute_batch(&format!(
            "CREATE TEMP TRIGGER session_library_verified_{event}
             AFTER {event} ON session_verified_local_paths {changed}
             BEGIN UPDATE session_library_revision SET offer_revision=offer_revision+1;
             INSERT INTO session_library_pending
             SELECT known_file_id FROM ({select}) WHERE true
             ON CONFLICT(known_file_id) DO NOTHING; END;"
        ))?;
    }
    Ok(())
}

/// Reconcile only changed content in the caller's read transaction. Policy,
/// statistics and tags are joined at read time and never rebuild this index.
pub(crate) fn refresh(conn: &Connection) -> Result<()> {
    let (durable, cached): (i64, i64) = conn.query_row(
        "SELECT d.revision, s.cached_durable_revision
         FROM library_catalog_revision d CROSS JOIN temp.session_library_revision s WHERE d.id = 1 AND s.id = 1",
        [], |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    if durable < cached {
        // A clock rollover invalidates all representatives, including tombstones.
        conn.execute_batch(
            "INSERT OR IGNORE INTO temp.session_library_pending SELECT known_file_id FROM library_catalog_changes;
             INSERT OR IGNORE INTO temp.session_library_pending SELECT known_file_id FROM temp.session_library_catalog;",
        )?;
    } else if durable != cached {
        conn.execute(
            "INSERT OR IGNORE INTO temp.session_library_pending
             SELECT known_file_id FROM library_catalog_changes INDEXED BY library_catalog_changes_revision_idx WHERE revision > ?1 AND revision <= ?2",
            params![cached, durable],
        )?;
    }
    let representative = crate::local_catalog::representative_path(true);
    // Work is proportional to changed content and its aliases, not the entire
    // library on every mutation. SQLite owns pending keys; no full Rust snapshot.
    conn.execute_batch(&format!(
        "DELETE FROM temp.session_library_catalog
            WHERE known_file_id IN (SELECT known_file_id FROM temp.session_library_pending);
         INSERT INTO temp.session_library_catalog
            SELECT known_files.id, local_file_instances.path_id, local_paths.sort_key, known_files.ed2k_hash
            FROM temp.session_library_pending pending
            CROSS JOIN known_files ON known_files.id = pending.known_file_id
            CROSS JOIN verified_local_content ON verified_local_content.known_file_id = known_files.id
            CROSS JOIN local_file_instances ON local_file_instances.path_id = ({representative})
            CROSS JOIN local_paths ON local_paths.id = local_file_instances.path_id;
         UPDATE temp.session_library_files SET present=EXISTS(
            SELECT 1 FROM temp.session_library_catalog c WHERE c.known_file_id=session_library_files.known_file_id)
            WHERE known_file_id IN (SELECT known_file_id FROM temp.session_library_pending);
         DELETE FROM temp.session_library_pending;"
    ))?;
    conn.execute(
        "UPDATE temp.session_library_revision SET cached_durable_revision = ?1 WHERE id = 1 AND cached_durable_revision IS NOT ?1",
        [durable],
    )?;
    Ok(())
}

/// Refresh the presence keys in upload-stat sort indexes in the caller's
/// transaction. Ordinary library reads use the file projection directly.
pub(crate) fn refresh_statistics_presence(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "UPDATE temp.session_file_upload_statistics AS s SET present=f.present
         FROM temp.session_library_statistics_presence_pending p
         CROSS JOIN temp.session_library_files f ON f.known_file_id=p.known_file_id
         WHERE s.known_file_id=p.known_file_id AND s.present IS NOT f.present;
         DELETE FROM temp.session_library_statistics_presence_pending;",
    )?;
    Ok(())
}

/// Warm only missing/changed folded labels. Each iteration owns at most one
/// bounded name and its lowercase expansion; SQLite owns the complete index.
pub(crate) fn refresh_names(conn: &Connection) -> Result<()> {
    let mut pending = conn.prepare_cached(
        "SELECT f.known_file_id,length(CAST(k.display_name AS BLOB)),
                CASE WHEN length(CAST(k.display_name AS BLOB))<=65536 THEN k.display_name END
         FROM temp.session_library_files f INDEXED BY library_file_pending_name_idx
         CROSS JOIN known_files k ON k.id=f.known_file_id
         WHERE f.name_key IS NULL ORDER BY f.known_file_id LIMIT 1",
    )?;
    let mut update = conn.prepare_cached(
        "UPDATE temp.session_library_files SET name_key=?2 WHERE known_file_id=?1",
    )?;
    loop {
        let next = pending
            .query_row([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            })
            .optional()?;
        let Some((id, bytes, name)) = next else {
            break;
        };
        ensure!(bytes <= 65_536, "library display name exceeds allowance");
        let name = name.expect("bounded name was selected");
        update.execute(params![id, name.to_lowercase()])?;
    }
    Ok(())
}
