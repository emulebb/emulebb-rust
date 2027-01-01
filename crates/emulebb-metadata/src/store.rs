use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, TryLockError,
        atomic::{AtomicU64, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use uuid::Uuid;

use crate::{
    ProfileLeaseGuard,
    model::{MetadataIndexedFile, MetadataIndexedFileOrigin, MetadataSharedDirectoryRoot},
    native_path::{NativePath, current_platform, path_from_row},
    schema::{SCHEMA_ID, SCHEMA_SQL, SCHEMA_VERSION},
    text::{normalize_path_key, normalize_search_text},
};

/// Age cap for `download_job_sources` rows. A source last seen longer ago than this
/// almost certainly no longer carries the file, and a live transfer re-learns
/// its current sources from the network, so older rows are pruned on startup.
pub(crate) const TRANSFER_SOURCE_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// Canonical host folder values to commit together with a newly initialized schema.
pub struct InitialProfileStorage {
    pub incoming_dir: PathBuf,
    pub temp_dir: PathBuf,
    pub shared_dir: PathBuf,
}

/// An edit to the profile-wide sharing exclusion rules.
pub enum SharedIgnoreEdit<'a> {
    Add(&'a str),
    Remove(&'a str),
    SetDefault { key: &'a str, enabled: bool },
}

pub struct SharedIgnoreSnapshot {
    pub custom: Vec<String>,
    pub disabled_defaults: Vec<String>,
}

#[derive(Debug)]
pub struct SharedIgnoreCommitUncertain(rusqlite::Error);

impl std::fmt::Display for SharedIgnoreCommitUncertain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "shared ignore rule commit outcome is uncertain: {}",
            self.0
        )
    }
}

impl std::error::Error for SharedIgnoreCommitUncertain {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

#[derive(Debug)]
pub struct SharedIgnorePolicyChanged;

impl std::fmt::Display for SharedIgnorePolicyChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("shared file ignore rules changed during the operation")
    }
}

impl std::error::Error for SharedIgnorePolicyChanged {}

type StorageInitializer = Box<dyn FnOnce() -> Result<InitialProfileStorage>>;

#[derive(Debug, Clone)]
pub struct MetadataStore {
    pub(crate) conn: Arc<Mutex<Connection>>,
    download_reader: Option<Arc<Mutex<Connection>>>,
    pub(crate) saved_page_cache: Arc<crate::peer_browse_store::SavedPageCache>,
    ignore_rules_revision: Arc<AtomicU64>,
    // Close both connections before releasing the process profile lease.
    _profile_lease: Option<Arc<ProfileLeaseGuard>>,
    initialized_new_schema: bool,
}

impl MetadataStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_database(path.as_ref(), None, None)
    }

    /// Open under an already acquired OS-backed writable-profile lease.
    ///
    /// The caller acquires the lock before bootstrap/metadata initialization.
    /// Every cloned store retains it until its connection has finished closing.
    pub fn open_with_profile_lease(
        path: impl AsRef<Path>,
        lease: Arc<ProfileLeaseGuard>,
    ) -> Result<Self> {
        Self::open_database(path.as_ref(), Some(lease), None)
    }

    /// Apply storage defaults only within fresh-schema creation. The factory is
    /// never called for an existing schema, including an empty operator root list.
    pub fn open_with_profile_lease_and_storage(
        path: impl AsRef<Path>,
        lease: Arc<ProfileLeaseGuard>,
        initialize: impl FnOnce() -> Result<InitialProfileStorage> + 'static,
    ) -> Result<Self> {
        Self::open_database(path.as_ref(), Some(lease), Some(Box::new(initialize)))
    }

    fn open_database(
        path: &Path,
        lease: Option<Arc<ProfileLeaseGuard>>,
        initialize: Option<StorageInitializer>,
    ) -> Result<Self> {
        let conn = Connection::open(path)?;
        // Let a large inventory spill through the platform VFS. This pragma
        // drops existing TEMP objects, so only set it on a fresh connection,
        // before installing any session-local projections or triggers.
        conn.pragma_update(None, "temp_store", "FILE")?;
        let mut store = Self::from_connection_with_profile_lease(conn, lease, initialize)?;
        let reader = {
            let conn = store.connection()?;
            if let Some(filename) = conn.path().filter(|filename| !filename.is_empty())
                && conn.pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))?
                    == "wal"
            {
                let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
                let reader = Connection::open_with_flags(filename, flags)
                    .context("open read-only download metadata connection")?;
                reader.pragma_update(None, "busy_timeout", 5000)?;
                Some(Arc::new(Mutex::new(reader)))
            } else {
                None
            }
        };
        store.download_reader = reader;
        Ok(store)
    }

    /// Whether this connection initialized the profile rather than opening one.
    pub fn initialized_new_schema(&self) -> bool {
        self.initialized_new_schema
    }

    pub fn in_memory() -> Result<Self> {
        Self::from_connection(Connection::open_in_memory()?)
    }

    pub fn from_connection(conn: Connection) -> Result<Self> {
        Self::from_connection_with_profile_lease(conn, None, None)
    }

    fn from_connection_with_profile_lease(
        conn: Connection,
        profile_lease: Option<Arc<ProfileLeaseGuard>>,
        initialize_storage: Option<StorageInitializer>,
    ) -> Result<Self> {
        // The guarded constructor retains ownership before any pragma/schema
        // initialization, including all early-error exits below.
        let mut store = Self {
            conn: Arc::new(Mutex::new(conn)),
            download_reader: None,
            saved_page_cache: Arc::default(),
            ignore_rules_revision: Arc::default(),
            _profile_lease: profile_lease,
            initialized_new_schema: false,
        };
        {
            let conn = store.connection()?;
            conn.pragma_update(None, "journal_mode", "WAL")?;
            conn.pragma_update(None, "foreign_keys", "ON")?;
            // Crash-consistency: WAL's default `synchronous = NORMAL` does NOT fsync
            // the WAL on every commit, so a committed transfer-manifest transaction
            // (e.g. a piece marked Verified) can reach SQLite's cache while the
            // matching payload bytes are still in the OS cache. On an OS crash /
            // power loss this lets the manifest outrace the on-disk bytes and would
            // resurrect a "Verified" range whose bytes are stale/zero. FULL fsyncs
            // the WAL on commit so a committed manifest state is durable. Paired
            // with `sync_all()` on the payload before the piece-complete checkpoint
            // commit, neither side can outrace the other.
            conn.pragma_update(None, "synchronous", "FULL")?;
            // Defensive: bound contention waits instead of failing immediately with
            // SQLITE_BUSY (the persistence audit flagged the absent busy_timeout).
            conn.pragma_update(None, "busy_timeout", 5000)?;
        }
        store.initialized_new_schema = store.ensure_schema(initialize_storage)?;
        store.connection()?.execute_batch(
            "CREATE TEMP TABLE session_verified_local_paths (
                path_id INTEGER PRIMARY KEY,
                verified_fingerprint BLOB NOT NULL
            )",
        )?;
        crate::library_projection::initialize(&*store.connection()?)?;
        crate::file_upload_statistics::initialize(&*store.connection()?)?;
        Ok(store)
    }

    pub(crate) fn connection(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| anyhow::anyhow!("metadata database mutex poisoned"))
    }

    /// Durable download reads can take a committed WAL snapshot while a root
    /// transaction owns the writer. Connection-local projections use the writer.
    pub(crate) fn download_read_connection(&self) -> Result<MutexGuard<'_, Connection>> {
        match &self.download_reader {
            Some(reader) => reader
                .lock()
                .map_err(|_| anyhow::anyhow!("download metadata reader mutex poisoned")),
            None => self.connection(),
        }
    }

    pub(crate) fn try_connection(&self) -> Result<Option<MutexGuard<'_, Connection>>> {
        match self.conn.try_lock() {
            Ok(conn) => Ok(Some(conn)),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Poisoned(_)) => {
                Err(anyhow::anyhow!("metadata database mutex poisoned"))
            }
        }
    }

    /// Ensure the database matches this build's current schema.
    ///
    /// Rust product code is current-schema-only: it creates a schema for an empty
    /// database, and otherwise requires the stored schema marker to match exactly.
    /// An incompatible product profile must be replaced with an entirely fresh
    /// profile; this crate never migrates, repairs, or resets it.
    fn ensure_schema(&mut self, initialize_storage: Option<StorageInitializer>) -> Result<bool> {
        if self.table_exists("metadata_schema")? {
            let stored_version = self
                .stored_schema_version()?
                .with_context(|| format!("metadata schema marker {SCHEMA_ID:?} is missing; create an entirely fresh profile for this build"))?;
            ensure!(
                stored_version == SCHEMA_VERSION,
                "metadata schema version {stored_version} is not current {SCHEMA_VERSION}; create an entirely fresh profile for this build"
            );
            crate::schema_validation::validate(&*self.connection()?)?;
            self.prune_download_job_sources()?;
            return Ok(false);
        }
        ensure!(
            !self.has_user_tables()?,
            "metadata database has existing user objects but no metadata_schema marker; refusing to create or repair schema in Rust"
        );
        self.create_schema(initialize_storage)?;
        Ok(true)
    }

    fn stored_schema_version(&self) -> Result<Option<i64>> {
        self.connection()?
            .query_row(
                "SELECT schema_version FROM metadata_schema WHERE schema_id = ?1",
                params![SCHEMA_ID],
                |row| row.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    /// Bound the `download_job_sources` table on startup. Source rows accumulate per
    /// transfer with no age cap of their own; this drops the rows that can no
    /// longer be useful: those belonging to a transfer that has been removed
    /// (`removed_at_s` set), and those last seen beyond
    /// [`TRANSFER_SOURCE_TTL_MS`]. Removed-transfer rows would otherwise survive
    /// (a removed transfer's row is soft-kept) and stale rows describe peers that
    /// almost certainly no longer have the file. Correctness-neutral: a live
    /// transfer re-learns current sources from the network and rewrites them.
    fn prune_download_job_sources(&self) -> Result<()> {
        let cutoff = crate::store::unix_s().saturating_sub(TRANSFER_SOURCE_TTL_MS / 1000);
        let conn = self.connection()?;
        conn.execute(
            r#"
            DELETE FROM download_job_sources
            WHERE last_seen_at_s < ?1
               OR job_id IN (
                   SELECT id FROM download_jobs WHERE removed_at_s IS NOT NULL
               )
            "#,
            params![cutoff],
        )?;
        Ok(())
    }

    fn table_exists(&self, table: &str) -> Result<bool> {
        self.connection()?
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type IN ('table', 'view') AND name = ?1 LIMIT 1",
                params![table],
                |_| Ok(()),
            )
            .optional()
            .map(|value| value.is_some())
            .map_err(Into::into)
    }

    fn has_user_tables(&self) -> Result<bool> {
        let count: i64 = self.connection()?.query_row(
            r#"
            SELECT count(*)
            FROM sqlite_master
            WHERE type IN ('table', 'view', 'trigger')
              AND name NOT LIKE 'sqlite_%'
            "#,
            [],
            |row| row.get(0),
        )?;
        Ok(count != 0)
    }

    fn create_schema(&mut self, initialize_storage: Option<StorageInitializer>) -> Result<()> {
        let now = unix_s();
        let profile_uuid = Uuid::new_v4().to_string();
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_SQL)?;
        tx.execute(
            "INSERT INTO metadata_schema(schema_id, schema_version, created_at_s) VALUES (?1, ?2, ?3)",
            params![SCHEMA_ID, SCHEMA_VERSION, now],
        )?;
        tx.execute(
            r#"
            INSERT INTO profile(id, uuid, created_by, created_at_s, updated_at_s)
            VALUES (1, ?1, 'emulebb-rust', ?2, ?2)
            "#,
            params![profile_uuid, now],
        )?;
        let mut settings = emulebb_settings::product::SavedSettings::default();
        // WHY: publishing the schema marker before host defaults can make a
        // failed first start permanently skip its folders on retry. Both belong
        // to the same transaction; failed initialization leaves no current schema.
        if let Some(initialize) = initialize_storage {
            let storage = initialize()?;
            let mut edit = emulebb_settings::product::SettingsEdit::default();
            edit.set.storage.incoming_directory =
                emulebb_settings::product::PartialValue::Set(storage.incoming_dir.clone());
            edit.set.storage.temp_directory =
                emulebb_settings::product::PartialValue::Set(storage.temp_dir.clone());
            settings = settings.edited(&edit)?;
            crate::profile_store::seed_host_storage_defaults(&tx, &storage)?;
        }
        crate::app_settings_store::seed(&tx, &settings)?;
        tx.commit()?;
        Ok(())
    }

    pub fn upsert_indexed_file(
        &mut self,
        file: &MetadataIndexedFile,
        origin: MetadataIndexedFileOrigin,
    ) -> Result<()> {
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        Self::upsert_indexed_file_on_connection(&tx, file, origin)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn upsert_indexed_file_on_connection(
        tx: &rusqlite::Connection,
        file: &MetadataIndexedFile,
        origin: MetadataIndexedFileOrigin,
    ) -> Result<()> {
        let hash = decode_fixed_hex(&file.ed2k_hash, 16, "ED2K hash")?;
        let normalized = normalize_search_text(&file.name);
        let now = unix_s();
        crate::content_identity::check_accepted_identity(
            tx,
            &hash,
            i64::try_from(file.size_bytes)?,
            None,
        )?;
        let existing = tx
            .query_row(
                r#"
                SELECT known_files.id,
                       max(CASE known_file_origins.origin
                           WHEN 'local_share' THEN 3
                           WHEN 'transfer' THEN 2
                           WHEN 'passive_cache' THEN 1
                           ELSE 0
                       END)
                FROM known_files
                LEFT JOIN known_file_origins
                    ON known_file_origins.known_file_id = known_files.id
                WHERE known_files.ed2k_hash = ?1
                GROUP BY known_files.id
                "#,
                params![hash],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
            )
            .optional()?;
        let known_file_id = if let Some((known_file_id, strongest_origin)) = existing {
            if origin.precedence() >= strongest_origin {
                tx.execute(
                    r#"
                    UPDATE known_files
                    SET display_name = CASE
                            WHEN EXISTS(SELECT 1 FROM library_files WHERE known_file_id=known_files.id)
                            THEN display_name ELSE ?2 END,
                        content_type = ?3,
                        availability_score = max(availability_score, ?4),
                        last_seen_at_s = ?5,
                        updated_at_s = ?5
                    WHERE id = ?1
                    "#,
                    params![
                        known_file_id,
                        file.name,
                        file.content_type,
                        file.availability_score,
                        now,
                    ],
                )?;
            } else {
                tx.execute(
                    r#"
                    UPDATE known_files
                    SET availability_score = max(availability_score, ?2),
                        last_seen_at_s = ?3,
                        updated_at_s = ?3
                    WHERE id = ?1
                    "#,
                    params![known_file_id, file.availability_score, now],
                )?;
            }
            known_file_id
        } else {
            tx.execute(
                r#"
                INSERT INTO known_files(
                    ed2k_hash, size_bytes, display_name,
                    content_type, availability_score, first_seen_at_s, last_seen_at_s, updated_at_s
                )
                VALUES (?1, NULL, ?2, ?3, ?4, ?5, ?5, ?5)
                "#,
                params![
                    hash,
                    file.name,
                    file.content_type,
                    file.availability_score,
                    now,
                ],
            )?;
            tx.last_insert_rowid()
        };

        tx.execute(
            r#"
            INSERT INTO known_file_origins(
                known_file_id, origin, size_bytes, content_type,
                availability_score, first_seen_at_s, last_seen_at_s
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
            ON CONFLICT(known_file_id, origin) DO UPDATE SET
                size_bytes = excluded.size_bytes,
                content_type = excluded.content_type,
                availability_score = max(known_file_origins.availability_score, excluded.availability_score),
                last_seen_at_s = excluded.last_seen_at_s
            "#,
            params![
                known_file_id,
                origin.as_str(),
                i64::try_from(file.size_bytes)?,
                file.content_type,
                file.availability_score,
                now,
            ],
        )?;

        tx.execute(
            r#"
            INSERT INTO file_names(known_file_id, name, normalized_name, seen_count, first_seen_at_s, last_seen_at_s)
            VALUES (?1, ?2, ?3, 1, ?4, ?4)
            ON CONFLICT(known_file_id, normalized_name) DO UPDATE SET
                name = excluded.name,
                seen_count = file_names.seen_count + 1,
                last_seen_at_s = excluded.last_seen_at_s
            "#,
            params![known_file_id, file.name, normalized, now],
        )?;
        let file_name_id: i64 = tx.query_row(
            "SELECT id FROM file_names WHERE known_file_id = ?1 AND normalized_name = ?2",
            params![known_file_id, normalized],
            |row| row.get(0),
        )?;
        tx.execute(
            r#"
            INSERT INTO file_name_origins(file_name_id, origin, first_seen_at_s, last_seen_at_s)
            VALUES (?1, ?2, ?3, ?3)
            ON CONFLICT(file_name_id, origin) DO UPDATE SET
                last_seen_at_s = excluded.last_seen_at_s
            "#,
            params![file_name_id, origin.as_str(), now],
        )?;
        Ok(())
    }

    pub fn search_index_by_origin(
        &self,
        query: &str,
        origin: MetadataIndexedFileOrigin,
        limit: usize,
    ) -> Result<Vec<MetadataIndexedFile>> {
        let normalized = normalize_search_text(query);
        if normalized.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.connection()?;
        let mut stmt = conn.prepare(
            r#"
            SELECT lower(hex(known_files.ed2k_hash)), file_names.name,
                   known_file_origins.size_bytes, known_file_origins.content_type,
                   known_file_origins.availability_score
            FROM file_name_fts
            JOIN file_names ON file_names.id = file_name_fts.rowid
            JOIN file_name_origins ON file_name_origins.file_name_id = file_names.id
            JOIN known_files ON known_files.id = file_names.known_file_id
            JOIN known_file_origins
              ON known_file_origins.known_file_id = known_files.id
             AND known_file_origins.origin = file_name_origins.origin
            WHERE file_name_fts MATCH ?1 AND file_name_origins.origin = ?2
            ORDER BY bm25(file_name_fts), known_file_origins.availability_score DESC,
                     file_names.seen_count DESC
            LIMIT ?3
            "#,
        )?;
        let rows = stmt.query_map(
            params![normalized, origin.as_str(), i64::try_from(limit)?],
            |row| {
                Ok(MetadataIndexedFile {
                    ed2k_hash: row.get(0)?,
                    name: row.get(1)?,
                    size_bytes: crate::sql_value::unsigned::<u64>(row, 2)?,
                    content_type: row.get(3)?,
                    availability_score: row.get(4)?,
                })
            },
        )?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn search_index(&self, query: &str, limit: usize) -> Result<Vec<MetadataIndexedFile>> {
        let normalized = normalize_search_text(query);
        if normalized.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.connection()?;
        let mut stmt = conn.prepare(
            r#"
            SELECT lower(hex(known_files.ed2k_hash)), file_names.name, coalesce(known_files.size_bytes,(SELECT o.size_bytes FROM known_file_origins o WHERE o.known_file_id=known_files.id ORDER BY CASE o.origin WHEN 'local_share' THEN 0 WHEN 'transfer' THEN 1 ELSE 2 END LIMIT 1)),
                   known_files.content_type, known_files.availability_score
            FROM file_name_fts
            JOIN file_names ON file_names.id = file_name_fts.rowid
            JOIN known_files ON known_files.id = file_names.known_file_id
            WHERE file_name_fts MATCH ?1
            ORDER BY bm25(file_name_fts), known_files.availability_score DESC, file_names.seen_count DESC
            LIMIT ?2
            "#,
        )?;
        let rows = stmt.query_map(params![normalized, i64::try_from(limit)?], |row| {
            Ok(MetadataIndexedFile {
                ed2k_hash: row.get(0)?,
                name: row.get(1)?,
                size_bytes: crate::sql_value::unsigned::<u64>(row, 2)?,
                content_type: row.get(3)?,
                availability_score: row.get(4)?,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn find_indexed_file_by_hash(
        &self,
        ed2k_hash: &str,
    ) -> Result<Option<MetadataIndexedFile>> {
        let hash = decode_fixed_hex(ed2k_hash, 16, "ED2K hash")?;
        self.connection()?
            .query_row(
                r#"
                SELECT lower(hex(known_files.ed2k_hash)), known_files.display_name, coalesce(known_files.size_bytes,(SELECT o.size_bytes FROM known_file_origins o WHERE o.known_file_id=known_files.id ORDER BY CASE o.origin WHEN 'local_share' THEN 0 WHEN 'transfer' THEN 1 ELSE 2 END LIMIT 1)),
                       known_files.content_type, known_files.availability_score
                FROM known_files
                WHERE known_files.ed2k_hash = ?1 AND (known_files.size_bytes IS NOT NULL OR EXISTS(SELECT 1 FROM known_file_origins o WHERE o.known_file_id=known_files.id))
                LIMIT 1
                "#,
                params![hash],
                |row| {
                    Ok(MetadataIndexedFile {
                        ed2k_hash: row.get(0)?,
                        name: row.get(1)?,
                        size_bytes: crate::sql_value::unsigned::<u64>(row, 2)?,
                        content_type: row.get(3)?,
                        availability_score: row.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn replace_shared_directory_roots(
        &mut self,
        roots: &[MetadataSharedDirectoryRoot],
    ) -> Result<()> {
        self.replace_shared_directory_roots_by_origin(roots, "explicit")
    }

    /// Replace mandatory Incoming and category roots independently of the
    /// operator's explicit root list.
    pub fn replace_implicit_shared_directory_roots(
        &mut self,
        roots: &[MetadataSharedDirectoryRoot],
    ) -> Result<()> {
        self.replace_shared_directory_roots_by_origin(roots, "implicit")
    }

    fn replace_shared_directory_roots_by_origin(
        &mut self,
        roots: &[MetadataSharedDirectoryRoot],
        origin: &str,
    ) -> Result<()> {
        let now = unix_s();
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        Self::replace_root_origins_in_transaction(&tx, roots, origin, now)?;
        tx.commit()?;
        Ok(())
    }

    fn replace_root_origins_in_transaction(
        tx: &rusqlite::Transaction<'_>,
        roots: &[MetadataSharedDirectoryRoot],
        origin: &str,
        now: i64,
    ) -> Result<()> {
        tx.execute(
            "DELETE FROM shared_directory_root_origins WHERE origin = ?1",
            params![origin],
        )?;
        for root in roots {
            let path_id = upsert_local_path(tx, &root.path)?;
            tx.execute(
                r#"
                INSERT INTO shared_directory_roots(
                    path_id, monitor_owned, shareable, accessible, watch_enabled,
                    enabled, created_at_s, deleted_at_s
                )
                VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, NULL)
                ON CONFLICT(path_id) WHERE deleted_at_s IS NULL DO NOTHING
                "#,
                params![
                    path_id,
                    bool_to_i64(root.monitor_owned),
                    bool_to_i64(root.shareable),
                    bool_to_i64(root.accessible),
                    bool_to_i64(root.watch_enabled),
                    now,
                ],
            )?;
            // Watch policy belongs to the physical root. Refreshing mandatory
            // Incoming/category membership must not reset an operator choice.
            if origin == "explicit" {
                tx.execute(
                    "UPDATE shared_directory_roots SET watch_enabled=?2 WHERE path_id=?1 AND deleted_at_s IS NULL",
                    params![path_id, bool_to_i64(root.watch_enabled)],
                )?;
            }
            tx.execute(
                "INSERT INTO shared_directory_root_origins(
                    root_id, origin, monitor_owned, shareable, accessible
                 ) VALUES (
                    (SELECT id FROM shared_directory_roots WHERE path_id = ?1 AND deleted_at_s IS NULL),
                    ?2, ?3, ?4, ?5
                 ) ON CONFLICT(root_id, origin) DO UPDATE SET
                    monitor_owned = excluded.monitor_owned,
                    shareable = excluded.shareable,
                    accessible = excluded.accessible",
                params![
                    path_id,
                    origin,
                    bool_to_i64(root.monitor_owned),
                    bool_to_i64(root.shareable),
                    bool_to_i64(root.accessible),
                ],
            )?;
        }
        refresh_shared_root_eligibility(tx, now)?;
        Ok(())
    }

    pub fn shared_directory_roots(&self) -> Result<Vec<MetadataSharedDirectoryRoot>> {
        let conn = self.connection()?;
        let mut stmt = conn.prepare(
            r#"
            SELECT local_paths.platform, local_paths.native_path,
                   shared_directory_root_origins.monitor_owned,
                   shared_directory_root_origins.shareable,
                   shared_directory_root_origins.accessible,
                   shared_directory_roots.watch_enabled
            FROM shared_directory_roots
            JOIN local_paths ON local_paths.id = shared_directory_roots.path_id
            JOIN shared_directory_root_origins ON shared_directory_root_origins.root_id = shared_directory_roots.id
            WHERE shared_directory_roots.enabled = 1
              AND shared_directory_roots.deleted_at_s IS NULL
              AND shared_directory_root_origins.origin = 'explicit'
            ORDER BY shared_directory_roots.id
            "#,
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(MetadataSharedDirectoryRoot {
                path: path_from_row(row, 0, 1)?,
                monitor_owned: row.get::<_, i64>(2)? != 0,
                shareable: row.get::<_, i64>(3)? != 0,
                accessible: row.get::<_, i64>(4)? != 0,
                watch_enabled: row.get::<_, i64>(5)? != 0,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Current mandatory roots and their durable aggregate health.
    pub fn implicit_shared_directory_roots(&self) -> Result<Vec<MetadataSharedDirectoryRoot>> {
        let conn = self.connection()?;
        Self::implicit_roots_on_connection(&conn)
    }

    fn implicit_roots_on_connection(
        conn: &rusqlite::Connection,
    ) -> Result<Vec<MetadataSharedDirectoryRoot>> {
        let mut stmt = conn.prepare(
            "SELECT p.platform, p.native_path, r.monitor_owned, r.shareable, r.accessible, r.watch_enabled
             FROM shared_directory_roots r
             JOIN local_paths p ON p.id=r.path_id
             JOIN shared_directory_root_origins o ON o.root_id=r.id
             WHERE o.origin='implicit' AND r.enabled=1 AND r.deleted_at_s IS NULL
             ORDER BY r.id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(MetadataSharedDirectoryRoot {
                path: path_from_row(row, 0, 1)?,
                monitor_owned: row.get::<_, i64>(2)? != 0,
                shareable: row.get::<_, i64>(3)? != 0,
                accessible: row.get::<_, i64>(4)? != 0,
                watch_enabled: row.get::<_, i64>(5)? != 0,
            })
        })?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    pub fn add_shared_file_ignore_pattern(&self, pattern: &str) -> Result<()> {
        self.write_shared_ignore_rule(SharedIgnoreEdit::Add(pattern))
            .map(|_| ())
    }

    pub fn remove_shared_file_ignore_pattern(&self, pattern: &str) -> Result<bool> {
        self.write_shared_ignore_rule(SharedIgnoreEdit::Remove(pattern))
    }

    pub fn shared_file_ignore_patterns(&self) -> Result<Vec<String>> {
        let conn = self.connection()?;
        read_ignore_rule_values(&conn, CUSTOM_IGNORE_RULES)
    }

    pub fn set_shared_default_ignore_rule_enabled(
        &self,
        rule_key: &str,
        enabled: bool,
    ) -> Result<()> {
        self.write_shared_ignore_rule(SharedIgnoreEdit::SetDefault {
            key: rule_key,
            enabled,
        })
        .map(|_| ())
    }

    fn write_shared_ignore_rule(&self, edit: SharedIgnoreEdit<'_>) -> Result<bool> {
        let conn = self.connection()?;
        let changed = write_shared_ignore_rule(&conn, edit)?;
        if changed {
            self.ignore_rules_revision.fetch_add(1, Ordering::Release);
        }
        Ok(changed)
    }

    pub fn disabled_shared_default_ignore_rules(&self) -> Result<Vec<String>> {
        let conn = self.connection()?;
        read_ignore_rule_values(&conn, DISABLED_DEFAULT_IGNORE_RULES)
    }

    /// Revision of ignore rules written through this profile connection and its clones.
    pub fn shared_ignore_rules_revision(&self) -> u64 {
        self.ignore_rules_revision.load(Ordering::Acquire)
    }

    /// Compare while holding the profile connection guard so a rule edit
    /// cannot interleave with the following admission transaction.
    pub(crate) fn ensure_shared_ignore_rules_revision(&self, expected: u64) -> Result<()> {
        ensure!(
            self.shared_ignore_rules_revision() == expected,
            SharedIgnorePolicyChanged
        );
        Ok(())
    }

    /// Read the rules and the cache revision under the same connection guard.
    pub fn shared_ignore_rules_snapshot(&self) -> Result<(u64, Vec<String>, Vec<String>)> {
        let conn = self.connection()?;
        Ok((
            self.shared_ignore_rules_revision(),
            read_ignore_rule_values(&conn, CUSTOM_IGNORE_RULES)?,
            read_ignore_rule_values(&conn, DISABLED_DEFAULT_IGNORE_RULES)?,
        ))
    }

    /// Read both public rule lists with one connection guard and backing-store budget.
    pub fn bounded_shared_ignore_rules(
        &self,
        budget: usize,
    ) -> Result<Option<SharedIgnoreSnapshot>> {
        let mut conn = self.connection()?;
        let transaction = conn.transaction()?;
        let rules = read_bounded_ignore_rules(&transaction, budget)?;
        transaction.commit()?;
        Ok(rules)
    }

    /// Apply and read back one edit in one transaction. Edits that grow the set
    /// roll back if the resulting reply would exceed its budget. Reductions can
    /// clean up an oversized set over multiple edits.
    pub fn edit_shared_ignore_rules(
        &self,
        edit: SharedIgnoreEdit<'_>,
        budget: usize,
    ) -> Result<(bool, Option<SharedIgnoreSnapshot>)> {
        let growing = matches!(
            edit,
            SharedIgnoreEdit::Add(_) | SharedIgnoreEdit::SetDefault { enabled: false, .. }
        );
        let mut conn = self.connection()?;
        let transaction = conn.transaction()?;
        let changed = write_shared_ignore_rule(&transaction, edit)?;
        let snapshot = read_bounded_ignore_rules(&transaction, budget)?;
        if growing && snapshot.is_none() {
            return Ok((false, None));
        }
        let commit = transaction.commit();
        // Treat an uncertain commit as a possible rule change for every
        // decision still holding the old compiled policy.
        if changed {
            self.ignore_rules_revision.fetch_add(1, Ordering::Release);
        }
        commit.map_err(SharedIgnoreCommitUncertain)?;
        Ok((changed, snapshot))
    }

    pub fn table_count(&self, table_name: &str) -> Result<i64> {
        ensure!(
            table_name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_'),
            "invalid table name"
        );
        self.connection()?
            .query_row(&format!("SELECT count(*) FROM {table_name}"), [], |row| {
                row.get(0)
            })
            .with_context(|| format!("failed to count {table_name}"))
    }
}

const CUSTOM_IGNORE_RULES: &str =
    "SELECT pattern FROM shared_file_ignore_patterns ORDER BY pattern";
const DISABLED_DEFAULT_IGNORE_RULES: &str =
    "SELECT rule_key FROM shared_default_ignore_overrides WHERE enabled = 0 ORDER BY rule_key";
// Budget four 64-bit String slots per entry for spare capacity and projection,
// even on 32-bit hosts, so identical rule sets have the same public limit.
const IGNORE_RULE_ENTRY_BYTES: usize = 4 * 24;

fn write_shared_ignore_rule(conn: &Connection, edit: SharedIgnoreEdit<'_>) -> Result<bool> {
    let changed = match edit {
        SharedIgnoreEdit::Add(pattern) => conn.execute(
            "INSERT OR IGNORE INTO shared_file_ignore_patterns(pattern, created_at_s) VALUES (?1, ?2)",
            params![pattern, unix_s()],
        )?,
        SharedIgnoreEdit::Remove(pattern) => conn.execute(
            "DELETE FROM shared_file_ignore_patterns WHERE pattern = ?1",
            params![pattern],
        )?,
        SharedIgnoreEdit::SetDefault { key, enabled } => {
            ensure!(!key.trim().is_empty(), "rule key must not be empty");
            if enabled {
                conn.execute(
                    "DELETE FROM shared_default_ignore_overrides WHERE rule_key = ?1",
                    params![key],
                )?
            } else {
                conn.execute(
                    "INSERT INTO shared_default_ignore_overrides(rule_key, enabled, updated_at_s) VALUES (?1, 0, ?2) ON CONFLICT(rule_key) DO UPDATE SET enabled = 0, updated_at_s = excluded.updated_at_s WHERE enabled != 0",
                    params![key, unix_s()],
                )?
            }
        }
    };
    Ok(changed != 0)
}

fn read_bounded_ignore_rules(
    conn: &Connection,
    mut budget: usize,
) -> Result<Option<SharedIgnoreSnapshot>> {
    let mut custom = Vec::new();
    let mut disabled_defaults = Vec::new();
    for (sql, values) in [
        (CUSTOM_IGNORE_RULES, &mut custom),
        (DISABLED_DEFAULT_IGNORE_RULES, &mut disabled_defaults),
    ] {
        let mut statement = conn.prepare_cached(sql)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            let value = row.get_ref(0)?.as_str()?;
            let charge = value.len().saturating_add(IGNORE_RULE_ENTRY_BYTES);
            let Some(remaining) = budget.checked_sub(charge) else {
                return Ok(None);
            };
            budget = remaining;
            values.push(value.to_owned());
        }
    }
    Ok(Some(SharedIgnoreSnapshot {
        custom,
        disabled_defaults,
    }))
}

fn read_ignore_rule_values(conn: &Connection, sql: &str) -> Result<Vec<String>> {
    let mut stmt = conn.prepare_cached(sql)?;
    let rows = stmt.query_map([], |row| row.get(0))?;
    rows.collect::<std::result::Result<Vec<_>, _>>()
        .map_err(Into::into)
}

#[cfg(test)]
#[test]
fn shared_ignore_budget_rolls_back_add_and_allows_oversized_cleanup() {
    let store = MetadataStore::in_memory().unwrap();
    let first = "*.private";
    let second = "*.secret";
    let budget = first.len() + IGNORE_RULE_ENTRY_BYTES;
    let (changed, rules) = store
        .edit_shared_ignore_rules(SharedIgnoreEdit::Add(first), budget)
        .unwrap();
    assert!(changed);
    assert_eq!(rules.unwrap().custom, [first]);
    let revision = store.shared_ignore_rules_revision();
    let (changed, rules) = store
        .edit_shared_ignore_rules(SharedIgnoreEdit::Add(second), budget)
        .unwrap();
    assert!(!changed);
    assert!(rules.is_none());
    assert_eq!(store.shared_ignore_rules_revision(), revision);
    let (changed, rules) = store
        .edit_shared_ignore_rules(
            SharedIgnoreEdit::SetDefault {
                key: "noise.desktop-ini",
                enabled: false,
            },
            budget,
        )
        .unwrap();
    assert!(!changed);
    assert!(rules.is_none());
    assert!(
        store
            .disabled_shared_default_ignore_rules()
            .unwrap()
            .is_empty()
    );
    store.add_shared_file_ignore_pattern(second).unwrap();
    store.add_shared_file_ignore_pattern("*.local").unwrap();
    assert!(store.bounded_shared_ignore_rules(budget).unwrap().is_none());
    let (changed, rules) = store
        .edit_shared_ignore_rules(SharedIgnoreEdit::Remove("*.local"), budget)
        .unwrap();
    assert!(changed);
    assert!(rules.is_none());
    let (changed, rules) = store
        .edit_shared_ignore_rules(SharedIgnoreEdit::Remove(second), budget)
        .unwrap();
    assert!(changed);
    assert_eq!(rules.unwrap().custom, [first]);
}

#[cfg(test)]
#[test]
fn shared_ignore_commit_uncertainty_retires_the_previous_policy_generation() {
    let store = MetadataStore::in_memory().unwrap();
    let revision = store.shared_ignore_rules_revision();
    store
        .connection()
        .unwrap()
        .execute_batch(
            "CREATE TABLE synthetic_parent(id INTEGER PRIMARY KEY);
         CREATE TABLE synthetic_child(id INTEGER REFERENCES synthetic_parent(id)
             DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER synthetic_ignore_commit_failure AFTER INSERT ON shared_file_ignore_patterns
         BEGIN INSERT INTO synthetic_child VALUES (1); END;",
        )
        .unwrap();

    let Err(error) = store.edit_shared_ignore_rules(SharedIgnoreEdit::Add("*.private"), 1024)
    else {
        panic!("the deferred foreign key must fail at commit");
    };
    assert!(error.is::<SharedIgnoreCommitUncertain>());
    assert_eq!(store.shared_ignore_rules_revision(), revision + 1);
    assert!(store.shared_file_ignore_patterns().unwrap().is_empty());
}

/// Reconcile aggregate root and membership eligibility after origin changes.
pub(crate) fn refresh_shared_root_eligibility(
    tx: &rusqlite::Transaction<'_>,
    now: i64,
) -> Result<()> {
    tx.execute(
            "UPDATE shared_directory_roots SET
                monitor_owned = coalesce((SELECT max(monitor_owned) FROM shared_directory_root_origins WHERE root_id = shared_directory_roots.id), 0),
                shareable = coalesce((SELECT max(shareable) FROM shared_directory_root_origins WHERE root_id = shared_directory_roots.id), 0),
                accessible = coalesce((SELECT max(shareable * accessible) FROM shared_directory_root_origins WHERE root_id = shared_directory_roots.id), 0),
                enabled = CASE WHEN EXISTS(SELECT 1 FROM shared_directory_root_origins WHERE root_id = shared_directory_roots.id) THEN 1 ELSE 0 END,
                deleted_at_s = CASE WHEN EXISTS(SELECT 1 FROM shared_directory_root_origins WHERE root_id = shared_directory_roots.id) THEN NULL ELSE coalesce(deleted_at_s, ?1) END",
        params![now],
    )?;
    tx.execute(
        "UPDATE shared_file_memberships SET removed_at_s = ?1
             WHERE removed_at_s IS NULL
               AND root_id IN (
                   SELECT id FROM shared_directory_roots
                   WHERE accessible = 0 OR shareable = 0 OR enabled = 0
               )",
        params![now],
    )?;
    Ok(())
}

pub(crate) fn upsert_local_path(tx: &rusqlite::Transaction<'_>, path: &Path) -> Result<i64> {
    let native_path = NativePath::from(path);
    let display_path = native_path.display_path();
    let search_key = normalize_path_key(&display_path);
    let platform = current_platform();
    tx.execute(
        r#"
        INSERT INTO local_paths(
            display_path, native_path, search_key, platform, sort_key, file_name_search_key
        )
        VALUES (?1, ?2, ?3, ?4, ?5, ?6)
        ON CONFLICT(platform, native_path) DO UPDATE SET
            display_path = excluded.display_path,
            search_key = excluded.search_key,
            sort_key = excluded.sort_key,
            file_name_search_key = excluded.file_name_search_key
        "#,
        params![
            display_path,
            native_path.storage_bytes(),
            search_key,
            platform,
            display_path.to_lowercase(),
            native_path
                .display_file_name()
                .unwrap_or_default()
                .to_lowercase(),
        ],
    )?;
    tx.query_row(
        "SELECT id FROM local_paths WHERE platform = ?1 AND native_path = ?2",
        params![platform, native_path.storage_bytes()],
        |row| row.get(0),
    )
    .map_err(Into::into)
}

pub(crate) fn bool_to_i64(value: bool) -> i64 {
    if value { 1 } else { 0 }
}

pub(crate) fn decode_fixed_hex(value: &str, byte_len: usize, label: &str) -> Result<Vec<u8>> {
    let clean = value.trim();
    ensure!(
        clean.len() == byte_len * 2,
        "{label} must be {} hex characters",
        byte_len * 2
    );
    hex::decode(clean).with_context(|| format!("invalid {label}"))
}

/// Current calendar time as nonnegative Unix seconds.
pub(crate) fn unix_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .try_into()
        .unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_storage_failure_rolls_back_schema_and_retry_preserves_later_edits() {
        let path =
            std::env::temp_dir().join(format!("emulebb-initial-storage-{}.db", Uuid::new_v4()));
        let rejected = MetadataStore::from_connection_with_profile_lease(
            Connection::open(&path).unwrap(),
            None,
            Some(Box::new(|| anyhow::bail!("injected initializer failure"))),
        );
        assert!(rejected.is_err());
        let inspect = Connection::open(&path).unwrap();
        assert_eq!(inspect.query_row("SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'", [], |row| row.get::<_, i64>(0)).unwrap(), 0);
        drop(inspect);
        let incoming = path.with_extension("incoming");
        let shared = path.with_extension("shared");
        let wanted = incoming.clone();
        let mut store = MetadataStore::from_connection_with_profile_lease(
            Connection::open(&path).unwrap(),
            None,
            Some(Box::new(move || {
                Ok(InitialProfileStorage {
                    temp_dir: incoming.with_extension("temp"),
                    incoming_dir: incoming,
                    shared_dir: shared,
                })
            })),
        )
        .unwrap();
        assert!(store.initialized_new_schema());
        let canonical = store.load_app_settings().unwrap();
        assert_eq!(canonical.revision.get(), 1);
        assert_eq!(canonical.saved.storage.incoming_directory.value, wanted);
        assert_eq!(
            canonical.saved.storage.temp_directory.value,
            wanted.with_extension("temp")
        );
        assert_eq!(
            canonical.saved.storage.temp_directory.mode,
            emulebb_settings::product::ValueMode::Custom
        );
        assert_eq!(
            canonical.saved.storage.incoming_directory.mode,
            emulebb_settings::product::ValueMode::Custom
        );
        assert_eq!(store.shared_directory_roots().unwrap().len(), 1);
        let mut edit = emulebb_settings::product::SettingsEdit::default();
        edit.set.storage.incoming_directory = emulebb_settings::product::PartialValue::Set(
            wanted.with_extension("operator-incoming"),
        );
        let edited = store.edit_app_settings(&edit, Path::new(".")).unwrap();
        store.replace_shared_directory_roots(&[]).unwrap();
        drop(store);
        let store = MetadataStore::from_connection_with_profile_lease(
            Connection::open(&path).unwrap(),
            None,
            Some(Box::new(|| {
                panic!("existing profile must not invoke its initializer")
            })),
        )
        .unwrap();
        assert!(!store.initialized_new_schema());
        assert_eq!(store.load_app_settings().unwrap(), edited);
        assert!(store.shared_directory_roots().unwrap().is_empty());
        drop(store);
        std::fs::remove_file(path).unwrap();
    }
    use rusqlite::Connection;

    #[test]
    fn creates_clean_schema() {
        let store = MetadataStore::in_memory().unwrap();
        assert_eq!(store.table_count("metadata_schema").unwrap(), 1);
        assert_eq!(store.table_count("profile").unwrap(), 1);
    }

    #[test]
    fn local_path_identity_does_not_collapse_search_equivalent_paths() {
        let store = MetadataStore::in_memory().unwrap();
        let mut conn = store.connection().unwrap();
        let tx = conn.transaction().unwrap();
        let circled = Path::new("shared/①.bin");
        let ascii = Path::new("shared/1.bin");

        assert_eq!(
            normalize_path_key(&NativePath::from(circled).display_path()),
            normalize_path_key(&NativePath::from(ascii).display_path())
        );

        let circled_id = upsert_local_path(&tx, circled).unwrap();
        let ascii_id = upsert_local_path(&tx, ascii).unwrap();
        let repeated_id = upsert_local_path(&tx, circled).unwrap();

        assert_ne!(circled_id, ascii_id);
        assert_eq!(circled_id, repeated_id);
        assert_eq!(
            tx.query_row("SELECT count(*) FROM local_paths", [], |row| {
                row.get::<_, i64>(0)
            })
            .unwrap(),
            2
        );
    }

    #[test]
    fn connection_enables_durable_synchronous_and_busy_timeout() {
        // Crash-consistency guard: WAL alone defaults to synchronous = NORMAL,
        // which does not fsync the WAL on commit and would let a committed
        // transfer-manifest state outrace the on-disk payload bytes. The store
        // must raise it to FULL (2) and set a defensive busy_timeout.
        let store = MetadataStore::in_memory().unwrap();
        let conn = store.connection().unwrap();
        let synchronous: i64 = conn
            .query_row("PRAGMA synchronous", [], |row| row.get(0))
            .unwrap();
        assert_eq!(synchronous, 2, "synchronous must be FULL (2)");
        let busy_timeout: i64 = conn
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap();
        assert_eq!(busy_timeout, 5000, "busy_timeout must be 5000ms");
    }

    #[test]
    fn rejects_unmarked_existing_database() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute("CREATE TABLE files(id INTEGER PRIMARY KEY)", [])
            .unwrap();
        let error = MetadataStore::from_connection(conn).unwrap_err();

        assert!(
            format!("{error:#}").contains("no metadata_schema marker"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn rejects_marked_database_with_noncurrent_schema_version() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE metadata_schema (
                schema_id TEXT PRIMARY KEY,
                schema_version INTEGER NOT NULL,
                created_at_s INTEGER NOT NULL
            );
            CREATE TABLE files(id INTEGER PRIMARY KEY);
            INSERT INTO metadata_schema(schema_id, schema_version, created_at_s)
            VALUES ('emulebb.metadata', 24, 0);
            INSERT INTO files(id) VALUES (7);
            "#,
        )
        .unwrap();

        let error = MetadataStore::from_connection(conn).unwrap_err();

        let message = format!("{error:#}");
        assert!(
            message.contains(&format!(
                "metadata schema version 24 is not current {SCHEMA_VERSION}"
            )),
            "unexpected error: {error:#}"
        );
        assert!(
            message.contains("create an entirely fresh profile"),
            "unexpected error: {error:#}"
        );
        assert!(!message.to_ascii_lowercase().contains("python"));
        assert!(!message.to_ascii_lowercase().contains("migration"));
    }

    #[test]
    fn rejects_marked_database_missing_current_schema_id() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE metadata_schema (
                schema_id TEXT PRIMARY KEY,
                schema_version INTEGER NOT NULL,
                created_at_s INTEGER NOT NULL
            );
            INSERT INTO metadata_schema(schema_id, schema_version, created_at_s)
            VALUES ('other-schema', 16, 0);
            "#,
        )
        .unwrap();

        let error = MetadataStore::from_connection(conn).unwrap_err();

        assert!(
            format!("{error:#}").contains("metadata schema marker"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn file_index_roundtrips_unicode_names() {
        let mut store = MetadataStore::in_memory().unwrap();
        store
            .upsert_indexed_file(
                &MetadataIndexedFile {
                    ed2k_hash: "00112233445566778899aabbccddeeff".to_string(),
                    name: "Zażółć.Gęślą.Jaźń.2026.mkv".to_string(),
                    size_bytes: 1024,
                    content_type: "video".to_string(),
                    availability_score: 7,
                },
                MetadataIndexedFileOrigin::Transfer,
            )
            .unwrap();

        let results = store.search_index("gęślą jaźń", 10).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].ed2k_hash, "00112233445566778899aabbccddeeff");
    }

    #[test]
    fn duplicate_normalized_name_updates_one_row() {
        let mut store = MetadataStore::in_memory().unwrap();
        let file = MetadataIndexedFile {
            ed2k_hash: "00112233445566778899aabbccddeeff".to_string(),
            name: "Sample.Title.mkv".to_string(),
            size_bytes: 1024,
            content_type: "video".to_string(),
            availability_score: 1,
        };
        store
            .upsert_indexed_file(&file, MetadataIndexedFileOrigin::Transfer)
            .unwrap();
        store
            .upsert_indexed_file(&file, MetadataIndexedFileOrigin::Transfer)
            .unwrap();

        assert_eq!(store.table_count("file_names").unwrap(), 1);
    }

    #[test]
    fn indexed_origins_preserve_first_client_name_and_stronger_metadata() {
        let mut store = MetadataStore::in_memory().unwrap();
        let hash = "00112233445566778899aabbccddeeff";
        let transfer = MetadataIndexedFile {
            ed2k_hash: hash.to_string(),
            name: "Transfer.Name.bin".to_string(),
            size_bytes: 2_048,
            content_type: "program".to_string(),
            availability_score: 3,
        };
        let local_share = MetadataIndexedFile {
            ed2k_hash: hash.to_string(),
            name: "Local.Share.Name.bin".to_string(),
            size_bytes: 4_096,
            content_type: "program".to_string(),
            availability_score: 1,
        };
        let passive = MetadataIndexedFile {
            ed2k_hash: hash.to_string(),
            name: "Passive.Cache.Name.bin".to_string(),
            size_bytes: 999,
            content_type: "unknown".to_string(),
            availability_score: 12,
        };

        store
            .upsert_indexed_file(&passive, MetadataIndexedFileOrigin::PassiveCache)
            .unwrap();
        store
            .upsert_indexed_file(&transfer, MetadataIndexedFileOrigin::Transfer)
            .unwrap();
        store
            .upsert_indexed_file(&local_share, MetadataIndexedFileOrigin::LocalShare)
            .unwrap();
        store
            .upsert_indexed_file(&passive, MetadataIndexedFileOrigin::PassiveCache)
            .unwrap();
        store
            .upsert_indexed_file(&transfer, MetadataIndexedFileOrigin::Transfer)
            .unwrap();

        let canonical = store.find_indexed_file_by_hash(hash).unwrap().unwrap();
        assert_eq!(canonical.name, transfer.name);
        assert_eq!(canonical.size_bytes, local_share.size_bytes);
        assert_eq!(canonical.content_type, local_share.content_type);
        assert_eq!(canonical.availability_score, passive.availability_score);

        let passive_results = store
            .search_index_by_origin("passive cache", MetadataIndexedFileOrigin::PassiveCache, 10)
            .unwrap();
        assert_eq!(passive_results, vec![passive]);
        assert!(
            store
                .search_index_by_origin("local share", MetadataIndexedFileOrigin::PassiveCache, 10)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn prune_download_job_sources_drops_removed_transfer_and_stale_rows() {
        let store = MetadataStore::in_memory().unwrap();
        let now = crate::store::unix_s();
        {
            let conn = store.connection().unwrap();
            // Two known files + download_jobs: one live, one removed.
            conn.execute(
                "INSERT INTO known_files(id, ed2k_hash, size_bytes, display_name, first_seen_at_s, last_seen_at_s, updated_at_s)
                 VALUES (1, ?1, 1, 'a.bin', 0, 0, 0), (2, ?2, 1, 'b.bin', 0, 0, 0)",
                params![vec![0x11u8; 16], vec![0x22u8; 16]],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO download_jobs(
                     id, known_file_id, delivery_state,
                     created_at_s, updated_at_s, removed_at_s, display_name, part_size_bytes, part_count
                 )
                 VALUES (1, 1, 'pending', 0, 0, NULL, 'a.bin', 1, 1),
                        (2, 2, 'pending', 0, 0, ?1, 'b.bin', 1, 1)",
                params![now],
            )
            .unwrap();
            // Live transfer: one fresh source (kept) + one stale source (pruned).
            // Removed transfer: one fresh source (pruned by transfer removal).
            conn.execute(
                "INSERT INTO download_job_sources(job_id, ip, tcp_port, first_seen_at_s, last_seen_at_s)
                 VALUES (1, '10.0.0.1', 4662, 0, ?1),
                        (1, '10.0.0.2', 4662, 0, ?2),
                        (2, '10.0.0.3', 4662, 0, ?1)",
                params![now, now - TRANSFER_SOURCE_TTL_MS / 1000 - 1],
            )
            .unwrap();
        }

        store.prune_download_job_sources().unwrap();

        let conn = store.connection().unwrap();
        let remaining: Vec<(i64, String)> = conn
            .prepare("SELECT job_id, ip FROM download_job_sources ORDER BY id")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(
            remaining,
            vec![(1, "10.0.0.1".to_string())],
            "only the fresh source of the live transfer should survive"
        );
    }

    #[test]
    fn shared_directory_roots_roundtrip_and_replace() {
        let mut store = MetadataStore::in_memory().unwrap();
        store
            .replace_shared_directory_roots(&[
                MetadataSharedDirectoryRoot {
                    path: "/tmp/alpha".into(),
                    watch_enabled: false,
                    monitor_owned: false,
                    shareable: true,
                    accessible: true,
                },
                MetadataSharedDirectoryRoot {
                    path: "/tmp/beta".into(),
                    watch_enabled: false,
                    monitor_owned: false,
                    shareable: true,
                    accessible: true,
                },
            ])
            .unwrap();
        let roots = store.shared_directory_roots().unwrap();
        assert_eq!(roots.len(), 2);
        assert_eq!(roots[0].path, Path::new("/tmp/alpha"));

        store
            .replace_shared_directory_roots(&[MetadataSharedDirectoryRoot {
                path: "/tmp/beta".into(),
                watch_enabled: false,
                monitor_owned: false,
                shareable: true,
                accessible: true,
            }])
            .unwrap();
        let roots = store.shared_directory_roots().unwrap();
        assert_eq!(roots.len(), 1);
        assert_eq!(roots[0].path, Path::new("/tmp/beta"));
    }

    fn library_root_config(path: &Path, watch_enabled: bool) -> MetadataSharedDirectoryRoot {
        MetadataSharedDirectoryRoot {
            path: path.to_path_buf(),
            watch_enabled,
            monitor_owned: false,
            shareable: true,
            accessible: true,
        }
    }

    #[test]
    fn root_pages_stop_before_decoding_paths_beyond_the_byte_budget() {
        let store = MetadataStore::in_memory().unwrap();
        let base = std::env::temp_dir().join("root-page-byte-budget");
        let mut ids = Vec::new();
        for name in ["a", "b", "c"] {
            let path = base.join(name.repeat(20 * 1024));
            ids.push(
                store
                    .create_library_root(&path, false, false)
                    .unwrap()
                    .unwrap()
                    .id,
            );
        }
        let mut after = 0;
        for (index, id) in ids.iter().enumerate() {
            let page = store.library_root_page(after, 100).unwrap();
            assert_eq!(page.total, 3);
            assert_eq!(page.items.len(), 1);
            assert_eq!(page.items[0].id, *id);
            assert_eq!(page.next_id, (index < 2).then_some(*id));
            after = *id;
        }
        assert!(
            store
                .library_root_page(after, 100)
                .unwrap()
                .items
                .is_empty()
        );
        let conn = store.connection().unwrap();
        conn.execute("UPDATE local_paths SET native_path=zeroblob(65538) WHERE id=(SELECT path_id FROM shared_directory_roots WHERE id=?1)", [ids[0]]).unwrap();
        drop(conn);
        assert!(store.library_root(ids[0]).is_err());
        assert!(store.library_root_page(0, 100).is_err());
    }

    #[test]
    fn root_overlap_probe_releases_connection_and_rechecks_concurrent_roots() {
        let store = MetadataStore::in_memory().unwrap();
        let base = std::env::temp_dir().join("emulebb-root-probe");
        let sibling = base.join("sibling");
        let parent = base.join("shared");
        let child = parent.join("nested");
        store
            .create_library_root(&sibling, true, true)
            .unwrap()
            .unwrap();
        let mut inserted = false;
        let result = store
            .create_library_root_with_overlap(&child, true, true, |path, existing| {
                assert!(
                    store.conn.try_lock().is_ok(),
                    "native filesystem probe holds the metadata connection"
                );
                if !inserted {
                    store
                        .create_library_root(&parent, true, true)
                        .unwrap()
                        .unwrap();
                    inserted = true;
                }
                path.starts_with(existing) || existing.starts_with(path)
            })
            .unwrap();
        assert!(inserted);
        assert!(result.is_none(), "a new overlapping root must win the race");
    }

    #[test]
    fn root_creation_rejects_overlaps_but_allows_siblings_and_retired_paths() {
        let store = MetadataStore::in_memory().unwrap();
        let parent = std::env::temp_dir().join("emulebb-root-overlap");
        let path = parent.join("shared");
        let child = path.join("rare");
        let root = store
            .create_library_root(&path, true, false)
            .unwrap()
            .unwrap();
        for conflict in [&path, &parent, &child] {
            assert!(
                store
                    .create_library_root(conflict, false, true)
                    .unwrap()
                    .is_none()
            );
        }
        assert_eq!(store.library_root(root.id).unwrap(), Some(root.clone()));
        let sibling = store
            .create_library_root(&parent.join("shared-other"), false, true)
            .unwrap()
            .unwrap();
        assert_ne!(root.id, sibling.id);
        store.delete_library_root(root.id).unwrap();
        assert!(
            store
                .create_library_root(&child, false, true)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn concurrent_parent_and_child_creation_admits_only_one_root() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("metadata.sqlite");
        let first = MetadataStore::open(&database).unwrap();
        let second = MetadataStore::open(&database).unwrap();
        let parent = directory.path().join("library");
        let child = parent.join("rare");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let writers: Vec<_> = [(first, parent), (second, child)]
            .into_iter()
            .map(|(store, path)| {
                let barrier = std::sync::Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    store
                        .create_library_root(&path, false, true)
                        .unwrap()
                        .is_some()
                })
            })
            .collect();
        let admitted = writers
            .into_iter()
            .map(|writer| writer.join().unwrap())
            .filter(|created| *created)
            .count();
        assert_eq!(admitted, 1);
        assert_eq!(
            MetadataStore::open(&database)
                .unwrap()
                .library_root_page(0, 100)
                .unwrap()
                .total,
            1
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_root_admission_without_filesystem_evidence_keeps_case_variants() {
        let store = MetadataStore::in_memory().unwrap();
        store
            .create_library_root(Path::new(r"C:\Library\Shared"), false, true)
            .unwrap()
            .unwrap();
        assert!(
            store
                .create_library_root(Path::new(r"C:\Library\Shared\Rare"), false, true)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .create_library_root(Path::new(r"C:\Library\shared"), false, true)
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .create_library_root(Path::new(r"C:\Library\SharedOther"), false, true)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn creating_a_root_preserves_active_path_conflicts_and_allocates_a_fresh_id() {
        let mut store = MetadataStore::in_memory().unwrap();
        let path = std::env::temp_dir().join("emulebb-root-create");
        let first = store
            .create_library_root(&path, true, false)
            .unwrap()
            .unwrap();
        assert!(!first.managed && first.watch_enabled && !first.accessible);
        assert!(
            store
                .create_library_root(&path, false, true)
                .unwrap()
                .is_none()
        );
        assert_eq!(store.library_root(first.id).unwrap(), Some(first.clone()));
        store.delete_library_root(first.id).unwrap();
        let next = store
            .create_library_root(&path, false, true)
            .unwrap()
            .unwrap();
        assert!(next.id > first.id);
        store
            .replace_implicit_shared_directory_roots(&[library_root_config(&path, false)])
            .unwrap();
        let managed = store.library_root(next.id).unwrap().unwrap();
        assert!(managed.managed);
        assert!(
            store
                .create_library_root(&path, true, false)
                .unwrap()
                .is_none()
        );
        assert_eq!(store.library_root(next.id).unwrap(), Some(managed));
        assert!(
            store
                .create_library_root(Path::new("relative"), false, true)
                .is_err()
        );
    }

    #[test]
    fn root_membership_pages_keep_retired_and_replacement_resources_separate() {
        let store = MetadataStore::in_memory().unwrap();
        let path = std::env::temp_dir().join("emulebb-root-membership-identities");
        let first = store
            .create_library_root(&path, false, true)
            .unwrap()
            .unwrap();
        store.delete_library_root(first.id).unwrap();
        let next = store
            .create_library_root(&path, false, true)
            .unwrap()
            .unwrap();
        {
            let mut conn = store.connection().unwrap();
            let tx = conn.transaction().unwrap();
            for (n, root) in [(1u8, first.id), (2u8, next.id)] {
                let file = upsert_local_path(&tx, &path.join(format!("sample-{n}.bin"))).unwrap();
                let fingerprint = crate::NativeFileFingerprint {
                    identity: crate::NativeFileIdentity::Unix {
                        device_id: 1,
                        inode_number: u64::from(n),
                    },
                    size_bytes: 1,
                    modified: crate::NativeFileTimestamp::new(1, 0).unwrap(),
                    changed: None,
                };
                tx.execute("INSERT INTO known_files(id,ed2k_hash,size_bytes,display_name,first_seen_at_s,last_seen_at_s,updated_at_s) VALUES(?1,?2,1,'sample.bin',0,0,0)", params![n, vec![n;16]]).unwrap();
                tx.execute("INSERT INTO local_file_instances(path_id,known_file_id,size_bytes,native_identity,verified_fingerprint,verified_at_s) VALUES(?1,?2,1,?3,?4,0)", params![file,n,fingerprint.identity.storage_bytes(),fingerprint.storage_bytes()]).unwrap();
                tx.execute("INSERT INTO shared_file_memberships(root_id,path_id,known_file_id,relative_path,first_seen_at_s,last_seen_at_s,removed_at_s) VALUES(?1,?2,?3,'sample.bin',0,0,0)", params![root,file,n]).unwrap();
            }
            tx.commit().unwrap();
        }
        assert_eq!(
            store.library_root_hash_page(first.id, 0, 1).unwrap(),
            vec![(1, [1; 16])]
        );
        assert_eq!(
            store.library_root_hash_page(next.id, 0, 1).unwrap(),
            vec![(2, [2; 16])]
        );
        assert!(
            store
                .library_root_hash_page(first.id, 1, 128)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            store.category_root_hash_page(&path, 0, 128).unwrap(),
            vec![(2, [2; 16])]
        );
        assert!(store.library_root_hash_page(first.id, 0, 129).is_err());
    }

    #[test]
    fn deleting_one_root_preserves_another_roots_observed_health() {
        let mut store = MetadataStore::in_memory().unwrap();
        let base = std::env::temp_dir().join("emulebb-root-resource-health");
        let alpha = base.join("alpha");
        let beta = base.join("beta");
        store
            .replace_shared_directory_roots(&[
                library_root_config(&alpha, false),
                library_root_config(&beta, true),
            ])
            .unwrap();
        let roots = store.library_root_page(0, 100).unwrap().items;
        let alpha_id = roots.iter().find(|root| root.path == alpha).unwrap().id;
        let beta_id = roots.iter().find(|root| root.path == beta).unwrap().id;
        store.set_shared_root_accessible(&beta, false).unwrap();
        let before = store.library_root(beta_id).unwrap().unwrap();
        assert!(!before.accessible);
        assert!(matches!(
            store.delete_library_root(alpha_id).unwrap(),
            crate::MetadataLibraryRootDelete::Deleted(_)
        ));
        assert_eq!(store.library_root(beta_id).unwrap(), Some(before));
    }

    #[test]
    fn root_resource_ids_retire_without_retargeting_or_reusing_path_history() {
        let mut store = MetadataStore::in_memory().unwrap();
        let path = std::env::temp_dir().join("emulebb-root-resource-history");
        let root = library_root_config(&path, false);
        store
            .replace_shared_directory_roots(std::slice::from_ref(&root))
            .unwrap();
        let first = store.library_root_page(0, 10).unwrap().items.remove(0);
        assert!(first.id > 0);
        store
            .connection()
            .unwrap()
            .execute(
                "UPDATE shared_directory_roots SET last_scanned_at_s=123 WHERE id=?1",
                [first.id],
            )
            .unwrap();
        assert!(
            store
                .patch_library_root_watch(first.id, true)
                .unwrap()
                .unwrap()
                .watch_enabled
        );
        store
            .replace_shared_directory_roots(&[library_root_config(&path, true)])
            .unwrap();
        assert_eq!(
            store.library_root_page(0, 10).unwrap().items[0].id,
            first.id
        );
        assert!(matches!(
            store.delete_library_root(first.id).unwrap(),
            crate::MetadataLibraryRootDelete::Deleted(_)
        ));
        assert!(store.library_root(first.id).unwrap().is_none());
        store.replace_shared_directory_roots(&[root]).unwrap();
        let replacement = store.library_root_page(0, 10).unwrap().items.remove(0);
        assert!(replacement.id > first.id);
        assert!(!replacement.watch_enabled);
        assert!(
            store
                .patch_library_root_watch(first.id, true)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store.delete_library_root(first.id).unwrap(),
            crate::MetadataLibraryRootDelete::Missing
        );
        assert_eq!(
            store.library_root(replacement.id).unwrap(),
            Some(replacement)
        );
        assert_eq!(store.shared_root_last_scan_s(&path).unwrap(), None);
        let retained: (i64, i64) = store.connection().unwrap().query_row(
            "SELECT (SELECT count(*) FROM local_paths),(SELECT last_scanned_at_s FROM shared_directory_roots WHERE id=?1)",
            [first.id], |row| Ok((row.get(0)?,row.get(1)?)),
        ).unwrap();
        assert_eq!(retained, (1, 123));
    }

    #[test]
    fn root_pages_include_managed_resources_and_preserve_required_ownership() {
        let mut store = MetadataStore::in_memory().unwrap();
        let base = std::env::temp_dir().join("emulebb-root-resource-page");
        store
            .replace_shared_directory_roots(&[library_root_config(&base.join("user"), false)])
            .unwrap();
        store
            .replace_implicit_shared_directory_roots(&[library_root_config(
                &base.join("incoming"),
                false,
            )])
            .unwrap();
        let first = store.library_root_page(0, 1).unwrap();
        assert_eq!(first.total, 2);
        assert_eq!(first.items.len(), 1);
        assert!(!first.items[0].managed);
        let second = store.library_root_page(first.next_id.unwrap(), 1).unwrap();
        assert_eq!(second.total, 2);
        assert!(second.next_id.is_none());
        let incoming = &second.items[0];
        assert!(incoming.managed);
        assert_eq!(
            store.delete_library_root(incoming.id).unwrap(),
            crate::MetadataLibraryRootDelete::Managed
        );
        assert!(
            store
                .patch_library_root_watch(incoming.id, true)
                .unwrap()
                .unwrap()
                .watch_enabled
        );
        store
            .replace_implicit_shared_directory_roots(&[library_root_config(
                &base.join("incoming"),
                false,
            )])
            .unwrap();
        assert!(
            store
                .library_root(incoming.id)
                .unwrap()
                .unwrap()
                .watch_enabled
        );
        assert_eq!(store.library_root_page(0, 100).unwrap().total, 2);
        assert!(store.library_root_page(0, 0).is_err());
        assert!(store.library_root_page(0, 101).is_err());
    }

    #[test]
    fn root_watch_patch_preserves_other_connection_changes_after_a_stale_read() {
        let database =
            std::env::temp_dir().join(format!("emulebb-root-resource-{}.sqlite", Uuid::new_v4()));
        let base = std::env::temp_dir().join("emulebb-root-resource-interleaving");
        {
            let mut first = MetadataStore::open(&database).unwrap();
            first
                .replace_shared_directory_roots(&[
                    library_root_config(&base.join("alpha"), false),
                    library_root_config(&base.join("beta"), false),
                ])
                .unwrap();
            let stale = first.library_root_page(0, 100).unwrap();
            let alpha_id = stale.items[0].id;
            let beta_id = stale.items[1].id;
            let mut other = MetadataStore::open(&database).unwrap();
            other
                .replace_shared_directory_roots(&[
                    library_root_config(&base.join("alpha"), false),
                    library_root_config(&base.join("beta"), true),
                    library_root_config(&base.join("gamma"), false),
                ])
                .unwrap();
            first
                .patch_library_root_watch(alpha_id, true)
                .unwrap()
                .unwrap();
            let current = other.library_root_page(0, 100).unwrap();
            assert_eq!(current.total, 3);
            assert!(
                current
                    .items
                    .iter()
                    .find(|root| root.id == beta_id)
                    .unwrap()
                    .watch_enabled
            );
            assert!(
                current
                    .items
                    .iter()
                    .find(|root| root.id == alpha_id)
                    .unwrap()
                    .watch_enabled
            );
            assert_eq!(current.items[2].path, base.join("gamma"));
        }
        std::fs::remove_file(database).unwrap();
    }

    #[test]
    fn explicit_and_implicit_roots_keep_independent_ownership() {
        let mut store = MetadataStore::in_memory().unwrap();
        let path = PathBuf::from("/tmp/overlapping-root");
        let explicit = MetadataSharedDirectoryRoot {
            path: path.clone(),
            watch_enabled: false,
            monitor_owned: false,
            shareable: false,
            accessible: true,
        };
        let implicit = MetadataSharedDirectoryRoot {
            path,
            watch_enabled: false,
            monitor_owned: false,
            shareable: true,
            accessible: true,
        };
        store
            .replace_shared_directory_roots(std::slice::from_ref(&explicit))
            .unwrap();
        store
            .replace_implicit_shared_directory_roots(&[implicit])
            .unwrap();
        assert_eq!(store.shared_directory_roots().unwrap(), vec![explicit]);
        let active: (i64, i64) = store
            .connection()
            .unwrap()
            .query_row(
                "SELECT shareable, accessible FROM shared_directory_roots",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(active, (1, 1));

        store.replace_shared_directory_roots(&[]).unwrap();
        assert!(store.shared_directory_roots().unwrap().is_empty());
        let active: (i64, Option<i64>) = store
            .connection()
            .unwrap()
            .query_row(
                "SELECT enabled, deleted_at_s FROM shared_directory_roots",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(active, (1, None));
        store.replace_implicit_shared_directory_roots(&[]).unwrap();
        let retired: (i64, Option<i64>) = store
            .connection()
            .unwrap()
            .query_row(
                "SELECT enabled, deleted_at_s FROM shared_directory_roots",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(retired.0, 0);
        assert!(retired.1.is_some());
    }

    #[test]
    fn root_watch_policy_survives_implicit_refresh_and_explicitly_turns_off() {
        let mut store = MetadataStore::in_memory().unwrap();
        let mut root = MetadataSharedDirectoryRoot {
            path: "/tmp/watch-policy".into(),
            watch_enabled: true,
            monitor_owned: false,
            shareable: true,
            accessible: true,
        };
        store
            .replace_shared_directory_roots(std::slice::from_ref(&root))
            .unwrap();
        let mut implicit = root.clone();
        implicit.watch_enabled = false;
        store
            .replace_implicit_shared_directory_roots(&[implicit])
            .unwrap();
        assert!(store.shared_directory_roots().unwrap()[0].watch_enabled);
        assert!(store.implicit_shared_directory_roots().unwrap()[0].watch_enabled);
        root.watch_enabled = false;
        store.replace_shared_directory_roots(&[root]).unwrap();
        assert!(!store.shared_directory_roots().unwrap()[0].watch_enabled);
        assert!(!store.implicit_shared_directory_roots().unwrap()[0].watch_enabled);
        let connection = store.connection().unwrap();
        assert!(
            connection
                .execute("UPDATE shared_directory_roots SET watch_enabled=2", [])
                .is_err()
        );
    }

    #[test]
    fn shared_file_ignore_patterns_and_default_overrides_survive_restart() {
        let database_path = std::env::temp_dir().join(format!(
            "emulebb-shared-ignores-{}-{}.sqlite",
            std::process::id(),
            Uuid::new_v4(),
        ));
        let pattern = "*.private.bin";
        {
            let store = MetadataStore::open(&database_path).unwrap();
            store.add_shared_file_ignore_pattern(pattern).unwrap();
            store
                .set_shared_default_ignore_rule_enabled("noise.desktop-ini", false)
                .unwrap();
        }
        {
            let store = MetadataStore::open(&database_path).unwrap();
            assert_eq!(
                store.shared_file_ignore_patterns().unwrap(),
                vec![pattern.to_string()]
            );
            assert_eq!(
                store.disabled_shared_default_ignore_rules().unwrap(),
                vec!["noise.desktop-ini".to_string()]
            );
            assert!(store.remove_shared_file_ignore_pattern(pattern).unwrap());
            store
                .set_shared_default_ignore_rule_enabled("noise.desktop-ini", true)
                .unwrap();
            assert!(store.shared_file_ignore_patterns().unwrap().is_empty());
            assert!(
                store
                    .disabled_shared_default_ignore_rules()
                    .unwrap()
                    .is_empty()
            );
        }
        std::fs::remove_file(database_path).ok();
    }
}
