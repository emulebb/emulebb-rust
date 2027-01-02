//! Root membership is the durable sharing intent for verified local paths.

use std::{
    borrow::Borrow,
    path::{Path, PathBuf},
};

use anyhow::{Result, ensure};
use rusqlite::{OptionalExtension, params};

use crate::{
    MetadataRootScanWatermark, MetadataStore, NativeFileFingerprint, NativePath,
    RootScanSuperseded, store::unix_s,
};

mod inventory;
pub use inventory::{MetadataScanFile, MetadataScanInventory};

#[derive(Clone, Copy, PartialEq, Eq)]
enum RootScan {
    Complete,
    Incomplete,
    WatchRecovery,
}

struct StagedRoot<'a> {
    inventory: MetadataScanInventory,
    aliases_ready: bool,
    check_active: &'a dyn Fn() -> Result<()>,
}

#[derive(Debug)]
struct ResolveScanAliases;
impl std::fmt::Display for ResolveScanAliases {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("staged root needs canonical reservation checks")
    }
}
impl std::error::Error for ResolveScanAliases {}

fn checked_relative_name(relative: &Path) -> Result<String> {
    ensure!(
        !relative.as_os_str().is_empty()
            && !relative.is_absolute()
            && relative
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_))),
        "shared member must have a safe relative path"
    );
    Ok(NativePath::from(relative).display_path())
}

fn mark_complete_root(tx: &rusqlite::Transaction<'_>, root_id: i64, now: i64) -> Result<()> {
    tx.execute(
        "UPDATE shared_directory_roots SET accessible=1, last_scanned_at_s=?2,
                    scan_revision=scan_revision+1, scan_required=0
                 WHERE id=?1",
        params![root_id, now],
    )?;
    Ok(())
}

const LIBRARY_ROOT_SELECT: &str = "SELECT r.id,p.platform,p.native_path,r.watch_enabled,
    EXISTS(SELECT 1 FROM shared_directory_root_origins o WHERE o.root_id=r.id AND o.origin='implicit'),
    r.accessible,r.shareable,r.last_scanned_at_s,length(p.native_path),r.scan_required
    FROM shared_directory_roots r INDEXED BY shared_directory_roots_active_id_idx
    JOIN local_paths p ON p.id=r.path_id";

fn library_root_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<crate::MetadataLibraryRoot> {
    root_path_bytes(row)?;
    Ok(crate::MetadataLibraryRoot {
        id: row.get(0)?,
        path: crate::native_path::path_from_row(row, 1, 2)?,
        watch_enabled: row.get(3)?,
        scan_required: row.get(9)?,
        managed: row.get(4)?,
        accessible: row.get(5)?,
        shareable: row.get(6)?,
        last_scanned_at_s: row.get(7)?,
    })
}

// A native Windows extended path fits in 64 KiB. Inspect SQLite's byte count
// before decoding; corrupt or oversized rows cannot defeat response admission.
fn root_path_bytes(row: &rusqlite::Row<'_>) -> rusqlite::Result<usize> {
    let bytes: i64 = row.get(8)?;
    if !(1..=65_536).contains(&bytes) {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            8,
            rusqlite::types::Type::Integer,
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "root path exceeds read budget",
            )
            .into(),
        ));
    }
    usize::try_from(bytes).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(8, bytes))
}

fn library_root_on_connection(
    conn: &rusqlite::Connection,
    id: i64,
) -> Result<Option<crate::MetadataLibraryRoot>> {
    conn.prepare_cached(&format!(
        "{LIBRARY_ROOT_SELECT} WHERE r.enabled=1 AND r.deleted_at_s IS NULL AND r.id=?1"
    ))?
    .query_row([id], library_root_row)
    .optional()
    .map_err(Into::into)
}

fn active_library_root_paths(conn: &rusqlite::Connection) -> Result<Vec<PathBuf>> {
    let mut roots = conn.prepare_cached(
        "SELECT p.platform,p.native_path
        FROM shared_directory_roots r INDEXED BY shared_directory_roots_active_id_idx
        JOIN local_paths p ON p.id=r.path_id WHERE r.enabled=1 AND r.deleted_at_s IS NULL
        ORDER BY r.id",
    )?;
    let paths = roots.query_map([], |row| crate::native_path::path_from_row(row, 0, 1))?;
    Ok(paths.collect::<rusqlite::Result<_>>()?)
}

fn set_root_accessibility(
    tx: &rusqlite::Transaction<'_>,
    root_id: i64,
    accessible: bool,
    removed_at: i64,
) -> Result<bool> {
    // WHY: a walk can retain matching fingerprints even after the root goes
    // offline. Fence those snapshots at the same commit that hides memberships.
    let changed = tx.execute(
        "UPDATE shared_directory_roots SET accessible=?2,
            watch_loss_revision=CASE WHEN ?2=0 AND watch_loss_revision<9223372036854775807
                THEN watch_loss_revision+1 ELSE watch_loss_revision END
         WHERE id=?1 AND accessible!=?2",
        params![root_id, i64::from(accessible)],
    )?;
    let removed = if accessible {
        0
    } else {
        tx.execute(
            "UPDATE shared_file_memberships SET removed_at_s=?2
             WHERE root_id=?1 AND removed_at_s IS NULL",
            params![root_id, removed_at],
        )?
    };
    Ok(changed != 0 || removed != 0)
}

#[derive(Debug)]
pub struct ObservedRootChanged;
impl std::fmt::Display for ObservedRootChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("observed root changed")
    }
}
impl std::error::Error for ObservedRootChanged {}

impl MetadataStore {
    /// Create one explicit root at an already normalized absolute path and return
    /// its committed identity. An active duplicate or ancestor/descendant conflict
    /// leaves existing policies, origins and observed health unchanged.
    pub fn create_library_root(
        &self,
        path: &Path,
        watch_enabled: bool,
        accessible: bool,
    ) -> Result<Option<crate::MetadataLibraryRoot>> {
        self.create_library_root_with_overlap(path, watch_enabled, accessible, |left, right| {
            left.starts_with(right) || right.starts_with(left)
        })
    }

    /// Use the caller's filesystem comparison when available. Recheck the
    /// active path set under the writer transaction before inserting.
    pub fn create_library_root_with_overlap(
        &self,
        path: &Path,
        watch_enabled: bool,
        accessible: bool,
        mut overlaps: impl FnMut(&Path, &Path) -> bool,
    ) -> Result<Option<crate::MetadataLibraryRoot>> {
        ensure!(path.is_absolute(), "root path must be absolute");
        let mut observed = {
            let conn = self.connection()?;
            active_library_root_paths(&conn)?
        };
        loop {
            // WHY: an offline volume can stall native alias checks. Keep both
            // the shared connection and the writer transaction free meanwhile.
            let conflict = observed.iter().any(|existing| overlaps(path, existing));
            let mut conn = self.connection()?;
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let current = active_library_root_paths(&tx)?;
            if current != observed {
                observed = current;
                continue;
            }
            if conflict {
                return Ok(None);
            }
            let path_id = crate::store::upsert_local_path(&tx, path)?;
            let inserted = tx.execute(
                "INSERT INTO shared_directory_roots(path_id,watch_enabled,accessible,created_at_s)
                 VALUES(?1,?2,?3,?4)
                 ON CONFLICT(path_id) WHERE deleted_at_s IS NULL DO NOTHING",
                params![path_id, watch_enabled, accessible, unix_s()],
            )?;
            if inserted == 0 {
                return Ok(None);
            }
            let id = tx.last_insert_rowid();
            tx.execute("INSERT INTO shared_directory_root_origins(root_id,origin,monitor_owned,shareable,accessible) VALUES(?1,'explicit',0,1,?2)", params![id, accessible])?;
            let root = library_root_on_connection(&tx, id)?;
            ensure!(root.is_some(), "created root is not active");
            tx.commit()?;
            return Ok(root);
        }
    }

    /// Page one exact root's content for bounded internal reconciliation.
    /// Retired IDs remain valid and cannot be redirected by re-adding their path.
    pub fn library_root_hash_page(
        &self,
        id: i64,
        after: i64,
        limit: usize,
    ) -> Result<Vec<(i64, [u8; 16])>> {
        ensure!(
            id > 0 && after >= 0 && (1..=128).contains(&limit),
            "invalid root membership page"
        );
        let conn = self.connection()?;
        let mut stmt = conn.prepare_cached("SELECT m.known_file_id,k.ed2k_hash FROM shared_file_memberships m INDEXED BY shared_file_memberships_root_content_idx JOIN known_files k ON k.id=m.known_file_id WHERE m.root_id=?1 AND m.known_file_id>?2 GROUP BY m.known_file_id ORDER BY m.known_file_id LIMIT ?3")?;
        let mut rows = stmt.query(params![id, after, i64::try_from(limit)?])?;
        let mut page = Vec::with_capacity(limit);
        while let Some(row) = rows.next()? {
            let hash: Vec<u8> = row.get(1)?;
            let hash = hash
                .try_into()
                .map_err(|_| anyhow::anyhow!("invalid content hash"))?;
            page.push((row.get(0)?, hash));
        }
        Ok(page)
    }

    /// Read one current resource without resolving or probing its filesystem path.
    pub fn library_root(&self, id: i64) -> Result<Option<crate::MetadataLibraryRoot>> {
        ensure!(id > 0, "root id must be positive");
        let conn = self.connection()?;
        library_root_on_connection(&conn, id)
    }

    /// Page the active-ID index; retired roots do not inflate page traversal.
    pub fn library_root_page(
        &self,
        after: i64,
        limit: usize,
    ) -> Result<crate::MetadataLibraryRootPage> {
        ensure!(after >= 0, "root continuation must be nonnegative");
        ensure!(
            (1..=100).contains(&limit),
            "root page limit must be between 1 and 100"
        );
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        let total: i64 = tx.query_row("SELECT count(*) FROM shared_directory_roots INDEXED BY shared_directory_roots_active_id_idx WHERE enabled=1 AND deleted_at_s IS NULL", [], |row| row.get(0))?;
        let (items, more) = {
            let mut stmt = tx.prepare_cached(&format!("{LIBRARY_ROOT_SELECT} WHERE r.enabled=1 AND r.deleted_at_s IS NULL AND r.id>?1 ORDER BY r.id LIMIT ?2"))?;
            let mut rows = stmt.query(params![after, i64::try_from(limit + 1)?])?;
            let mut items = Vec::with_capacity(limit);
            let mut bytes = 0;
            let mut more = false;
            while let Some(row) = rows.next()? {
                if items.len() == limit {
                    more = true;
                    break;
                }
                let path_bytes = root_path_bytes(row)?;
                // WHY: a count limit alone can retain megabytes of native paths.
                // Allow one long path, then continue by ID before decoding another.
                if !items.is_empty() && bytes + path_bytes > 32 * 1024 {
                    more = true;
                    break;
                }
                bytes += path_bytes;
                items.push(library_root_row(row)?);
            }
            (items, more)
        };
        let next_id = more.then(|| items.last().expect("nonempty root page").id);
        tx.commit()?;
        Ok(crate::MetadataLibraryRootPage {
            items,
            total: u64::try_from(total)?,
            next_id,
        })
    }

    /// Commit only the addressed watch policy, retaining the receipt in the same transaction.
    /// The serialized root owner publishes this result before completing its request.
    pub fn patch_library_root_watch(
        &self,
        id: i64,
        watch_enabled: bool,
    ) -> Result<Option<crate::MetadataLibraryRoot>> {
        ensure!(id > 0, "root id must be positive");
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        tx.execute("UPDATE shared_directory_roots SET watch_enabled=?2 WHERE id=?1 AND enabled=1 AND deleted_at_s IS NULL AND watch_enabled!=?2", params![id, watch_enabled])?;
        let result = library_root_on_connection(&tx, id)?;
        tx.commit()?;
        Ok(result)
    }

    /// Retire one explicit root by ID, preserving memberships and native identity history.
    pub fn delete_library_root(&self, id: i64) -> Result<crate::MetadataLibraryRootDelete> {
        ensure!(id > 0, "root id must be positive");
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(root) = library_root_on_connection(&tx, id)? else {
            return Ok(crate::MetadataLibraryRootDelete::Missing);
        };
        if root.managed {
            return Ok(crate::MetadataLibraryRootDelete::Managed);
        }
        let removed = tx.execute(
            "DELETE FROM shared_directory_root_origins WHERE root_id=?1 AND origin='explicit'",
            [id],
        )?;
        ensure!(
            removed == 1,
            "active unmanaged root lacks explicit ownership"
        );
        // WHY: retiring one root must not recompute other roots' observed health
        // from origin snapshots, which can predate their latest availability probe.
        let now = unix_s();
        tx.execute("UPDATE shared_directory_roots SET monitor_owned=0,shareable=0,accessible=0,enabled=0,deleted_at_s=?2 WHERE id=?1", params![id, now])?;
        tx.execute("UPDATE shared_file_memberships SET removed_at_s=?2 WHERE root_id=?1 AND removed_at_s IS NULL", params![id, now])?;
        tx.commit()?;
        Ok(crate::MetadataLibraryRootDelete::Deleted(root))
    }

    pub fn shared_root_last_scan_s(&self, root: &Path) -> Result<Option<i64>> {
        let native = NativePath::from(root);
        self.connection()?
            .query_row(
                "SELECT shared_directory_roots.last_scanned_at_s
                 FROM shared_directory_roots
                 JOIN local_paths ON local_paths.id = shared_directory_roots.path_id
                 WHERE local_paths.platform = ?1 AND local_paths.native_path = ?2
                   AND shared_directory_roots.enabled = 1 AND shared_directory_roots.deleted_at_s IS NULL",
                params![NativePath::platform(), native.storage_bytes()],
                |row| row.get(0),
            )
            .optional()
            .map(Option::flatten)
            .map_err(Into::into)
    }

    /// Admit one newly verified path from a live watcher without replacing the
    /// rest of the root's membership set.
    pub fn admit_local_path_to_root(
        &self,
        root: &Path,
        path: &Path,
        relative: &Path,
        current: &NativeFileFingerprint,
    ) -> Result<bool> {
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        let admitted =
            Self::admit_local_path_on_connection(&tx, root, path, relative, current, false)?;
        tx.commit()?;
        Ok(admitted)
    }

    pub(crate) fn admit_local_path_on_connection(
        tx: &rusqlite::Connection,
        root: &Path,
        path: &Path,
        relative: &Path,
        current: &NativeFileFingerprint,
        observed_root: bool,
    ) -> Result<bool> {
        ensure!(
            !relative.as_os_str().is_empty()
                && !relative.is_absolute()
                && relative
                    .components()
                    .all(|part| matches!(part, std::path::Component::Normal(_))),
            "shared member must have a safe relative path"
        );
        let native_root = NativePath::from(root);
        let native_path = NativePath::from(path);
        if crate::delivery_exclusion_store::identity_is_excluded(tx, current.identity)?
            || crate::delivery_exclusion_store::is_excluded(tx, path)?
        {
            return Ok(false);
        }
        let found = tx.query_row(
            "SELECT shared_directory_roots.id, local_file_instances.path_id,
                    local_file_instances.verified_fingerprint,local_file_instances.secondary_identity
             FROM shared_directory_roots
             JOIN local_paths root_paths ON root_paths.id = shared_directory_roots.path_id
             JOIN local_paths file_paths ON file_paths.platform = root_paths.platform
             JOIN local_file_instances ON local_file_instances.path_id = file_paths.id
             WHERE root_paths.platform = ?1 AND root_paths.native_path = ?2
               AND file_paths.native_path = ?3
               AND shared_directory_roots.enabled = 1
               AND shared_directory_roots.deleted_at_s IS NULL
               AND (?4 = 1 OR shared_directory_roots.accessible = 1)
               AND shared_directory_roots.shareable = 1",
            params![
                NativePath::platform(),
                native_root.storage_bytes(),
                native_path.storage_bytes(),
                i64::from(observed_root)
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Vec<u8>>(2)?,crate::native_file::optional_identity_from_row(row,3)?,
                ))
            },
        );
        let (root_id, path_id, stored, secondary) = match found {
            Ok(found) => found,
            Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        if !NativeFileFingerprint::from_storage_bytes(&stored)
            .is_some_and(|fingerprint| fingerprint.safely_matches(current))
        {
            return Ok(false);
        }
        let evidence = crate::NativeFileIdentityEvidence::new(current.identity, secondary)?;
        if crate::delivery_exclusion_store::evidence_is_excluded(tx, evidence)? {
            return Ok(false);
        }
        let now = unix_s();
        let admission_revision: i64 = tx.query_row(
            "UPDATE shared_directory_roots
             SET admission_revision=admission_revision+1,
                 accessible=CASE WHEN ?2 THEN 1 ELSE accessible END
             WHERE id=?1 RETURNING admission_revision",
            params![root_id, observed_root],
            |row| row.get(0),
        )?;
        if observed_root {
            tx.execute("UPDATE shared_directory_root_origins SET accessible=1 WHERE root_id=?1 AND shareable=1", [root_id])?;
        }
        tx.execute(
            "INSERT INTO shared_file_memberships(
                root_id, path_id, known_file_id, relative_path, first_seen_at_s, last_seen_at_s,
                removed_at_s, point_admission_revision
             ) VALUES (?1, ?2, (SELECT known_file_id FROM local_file_instances WHERE path_id=?2), ?3, ?4, ?4, NULL, ?5)
             ON CONFLICT(root_id, path_id) DO UPDATE SET
                relative_path = excluded.relative_path,
                last_seen_at_s = excluded.last_seen_at_s,
                removed_at_s = NULL,
                point_admission_revision = excluded.point_admission_revision",
            params![
                root_id,
                path_id,
                NativePath::from(relative).display_path(),
                now,
                admission_revision,
            ],
        )?;
        // WHY: replacing unchanged evidence fires the projection's INSERT
        // trigger and makes a later read rebuild otherwise unchanged content.
        tx.execute(
            "INSERT INTO temp.session_verified_local_paths(path_id, verified_fingerprint)
             VALUES (?1, ?2)
             ON CONFLICT(path_id) DO UPDATE SET verified_fingerprint = excluded.verified_fingerprint
             WHERE session_verified_local_paths.verified_fingerprint IS NOT excluded.verified_fingerprint",
            params![path_id, stored],
        )?;
        Ok(true)
    }

    /// Atomically admit a particular verified copy and prepare its bounded
    /// catalog projection before committing the membership change.
    #[expect(
        clippy::too_many_arguments,
        reason = "flat verified path commit boundary"
    )]
    pub fn admit_shared_path_with_projection(
        &self,
        root: &Path,
        path: &Path,
        relative: &Path,
        current: &NativeFileFingerprint,
        file_hash: &str,
        observed_root: Option<(&std::sync::atomic::AtomicU64, u64)>,
        ignore_revision: u64,
    ) -> Result<
        Option<(
            crate::MetadataTransferCatalogEntry,
            Option<crate::MetadataPartialShare>,
        )>,
    > {
        let mut conn = self.connection()?;
        self.ensure_shared_ignore_rules_revision(ignore_revision)?;
        let tx = conn.transaction()?;
        if !Self::admit_local_path_on_connection(
            &tx,
            root,
            path,
            relative,
            current,
            observed_root.is_some(),
        )? {
            return Ok(None);
        }
        let native = NativePath::from(path);
        let hash = crate::store::decode_fixed_hex(file_hash, 16, "ED2K hash")?;
        let sql = format!(
            "SELECT {} FROM local_paths
             JOIN local_file_instances ON local_file_instances.path_id=local_paths.id
             JOIN known_files ON known_files.id=local_file_instances.known_file_id
             JOIN verified_local_content ON verified_local_content.known_file_id=known_files.id
             WHERE local_paths.platform=?1 AND local_paths.native_path=?2 AND known_files.ed2k_hash=?3
               AND length(CAST(known_files.upload_priority AS BLOB))<=65536
               AND length(CAST(known_files.comment AS BLOB))<=65536
               AND length(CAST(known_files.media_artist AS BLOB))<=65536
               AND length(CAST(known_files.media_album AS BLOB))<=65536
               AND length(CAST(known_files.media_title AS BLOB))<=65536
               AND length(CAST(known_files.media_codec AS BLOB))<=65536",
            crate::local_catalog::COLUMNS
        );
        let entry = tx.query_row(
            &sql,
            params![NativePath::platform(), native.storage_bytes(), hash],
            crate::local_catalog::catalog_entry,
        )?;
        let partial = Self::partial_share_on_connection(&tx, file_hash)?;
        if let Some((epoch, expected)) = observed_root
            && epoch.load(std::sync::atomic::Ordering::Acquire) != expected
        {
            return Err(ObservedRootChanged.into());
        }
        tx.commit()?;
        Ok(Some((entry, partial)))
    }

    /// Whether a verified path has ever been governed by a shared root.
    pub fn local_file_has_root_membership(&self, path: &Path) -> Result<bool> {
        let native = NativePath::from(path);
        let exists: i64 = self.connection()?.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM shared_file_memberships
                JOIN local_paths ON local_paths.id = shared_file_memberships.path_id
                WHERE local_paths.platform = ?1 AND local_paths.native_path = ?2
             )",
            params![NativePath::platform(), native.storage_bytes()],
            |row| row.get(0),
        )?;
        Ok(exists != 0)
    }

    /// Withdraw a changed local path from every root while retaining its
    /// path-to-hash cache for later reconciliation.
    pub fn withdraw_local_file_path(&self, path: &Path) -> Result<usize> {
        let native = NativePath::from(path);
        let changed = self.connection()?.execute(
            "UPDATE shared_file_memberships SET removed_at_s = ?3
             WHERE path_id = (SELECT id FROM local_paths WHERE platform = ?1 AND native_path = ?2)
               AND removed_at_s IS NULL",
            params![NativePath::platform(), native.storage_bytes(), unix_s()],
        )?;
        Ok(changed)
    }

    /// Withdraw memberships only while the path still names the observed
    /// verified generation. A watcher may replace and re-admit it between an
    /// upload's snapshot and its failed file open.
    pub fn withdraw_local_file_path_if_verified(
        &self,
        path: &Path,
        file_hash: &str,
        expected: &NativeFileFingerprint,
    ) -> Result<usize> {
        let native = NativePath::from(path);
        let hash = crate::store::decode_fixed_hex(file_hash, 16, "ED2K hash")?;
        let changed = self.connection()?.execute(
            "UPDATE shared_file_memberships SET removed_at_s = ?5
             WHERE path_id IN (
                 SELECT local_file_instances.path_id
                 FROM local_file_instances
                 JOIN local_paths ON local_paths.id = local_file_instances.path_id
                 JOIN known_files ON known_files.id = local_file_instances.known_file_id
                 WHERE local_paths.platform = ?1 AND local_paths.native_path = ?2
                   AND known_files.ed2k_hash = ?3
                   AND local_file_instances.verified_fingerprint = ?4
             ) AND removed_at_s IS NULL",
            params![
                NativePath::platform(),
                native.storage_bytes(),
                hash,
                expected.storage_bytes(),
                unix_s()
            ],
        )?;
        Ok(changed)
    }

    /// Withdraw the observed path and validate its bounded catalog projection
    /// in the same transaction, so projection failures roll the mutation back.
    pub fn withdraw_shared_path_with_projection(
        &self,
        path: &Path,
        file_hash: &str,
        expected: Option<&NativeFileFingerprint>,
    ) -> Result<(usize, bool, Option<crate::MetadataPartialShare>)> {
        let native = NativePath::from(path);
        let hash = crate::store::decode_fixed_hex(file_hash, 16, "ED2K hash")?;
        let fingerprint = expected.map(NativeFileFingerprint::storage_bytes);
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "UPDATE shared_file_memberships SET removed_at_s=?5 WHERE path_id IN (SELECT i.path_id FROM local_file_instances i JOIN local_paths p ON p.id=i.path_id JOIN known_files k ON k.id=i.known_file_id WHERE p.platform=?1 AND p.native_path=?2 AND k.ed2k_hash=?3 AND (?4 IS NULL OR i.verified_fingerprint=?4)) AND removed_at_s IS NULL",
            params![NativePath::platform(), native.storage_bytes(), hash, fingerprint, unix_s()],
        )?;
        let complete = tx.query_row(
            crate::local_catalog::VERIFIED_SHARE_EXISTS_SQL,
            [&hash],
            |row| row.get::<_, bool>(0),
        )?;
        let partial = Self::partial_share_on_connection(&tx, file_hash)?;
        tx.commit()?;
        Ok((changed, complete, partial))
    }

    /// Re-read a bounded projection without replaying a previously committed mutation.
    pub fn shared_path_projection(
        &self,
        file_hash: &str,
    ) -> Result<(bool, Option<crate::MetadataPartialShare>)> {
        let hash = crate::store::decode_fixed_hex(file_hash, 16, "ED2K hash")?;
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        let complete = tx.query_row(
            crate::local_catalog::VERIFIED_SHARE_EXISTS_SQL,
            [&hash],
            |row| row.get::<_, bool>(0),
        )?;
        let partial = Self::partial_share_on_connection(&tx, file_hash)?;
        tx.commit()?;
        Ok((complete, partial))
    }

    /// Commit one successful full scan of a root. The caller supplies only
    /// scanned local paths with their live fingerprints; a failed or incomplete
    /// scan must never call this. Only safely matched cache entries are admitted.
    /// Input is consumed within the transaction, without collecting a snapshot.
    /// The watermark must precede the walk. A newer watcher loss or root
    /// withdrawal makes the entire snapshot stale.
    pub fn replace_root_memberships<M>(
        &self,
        root: &Path,
        watermark: &crate::MetadataRootScanWatermark,
        paths: impl IntoIterator<Item = M>,
    ) -> Result<()>
    where
        M: Borrow<(PathBuf, PathBuf, NativeFileFingerprint)>,
    {
        self.commit_root_memberships(root, watermark, paths, RootScan::Complete, None)
            .map(|_| ())
    }

    /// Withdraw unverifiable paths without acknowledging a complete walk.
    /// Preserve the cached identities so a later scan can readmit unchanged files.
    pub fn apply_incomplete_root_scan<M>(
        &self,
        root: &Path,
        watermark: &crate::MetadataRootScanWatermark,
        paths: impl IntoIterator<Item = M>,
    ) -> Result<()>
    where
        M: Borrow<(PathBuf, PathBuf, NativeFileFingerprint)>,
    {
        self.commit_root_memberships(root, watermark, paths, RootScan::Incomplete, None)
            .map(|_| ())
    }

    /// Reconcile a degraded watch only if the exact scan/loss authority is
    /// still current. Return the identities whose committed eligibility changed.
    pub fn recover_watched_root_memberships<M>(
        &self,
        root: &Path,
        watermark: &crate::MetadataRootScanWatermark,
        paths: impl IntoIterator<Item = M>,
    ) -> Result<Vec<[u8; 16]>>
    where
        M: Borrow<(PathBuf, PathBuf, NativeFileFingerprint)>,
    {
        self.commit_root_memberships(root, watermark, paths, RootScan::WatchRecovery, None)
    }

    /// Publish only a fully staged and revalidated inventory. The same
    /// admission transaction arbitrates direct and staged observations.
    /// The liveness check must be lock-free and must not call this store.
    pub fn commit_scan_inventory_root(
        &self,
        root: &Path,
        watermark: &MetadataRootScanWatermark,
        inventory: MetadataScanInventory,
        incomplete: bool,
        check_active: impl Fn() -> Result<()>,
    ) -> Result<()> {
        let scan = if incomplete {
            RootScan::Incomplete
        } else {
            RootScan::Complete
        };
        let mut aliases_ready = false;
        loop {
            let result = self.commit_root_memberships(
                root,
                watermark,
                std::iter::empty::<(PathBuf, PathBuf, NativeFileFingerprint)>(),
                scan,
                Some(StagedRoot {
                    inventory,
                    aliases_ready,
                    check_active: &check_active,
                }),
            );
            match result {
                Err(error) if !aliases_ready && error.is::<ResolveScanAliases>() => {
                    // The reservation snapshot required canonical paths. Drop
                    // the transaction and connection before resolving them,
                    // then reacquire and recheck every generation exactly once.
                    self.resolve_scan_aliases(inventory, *watermark, &check_active)?;
                    aliases_ready = true;
                }
                other => return other.map(|_| ()),
            }
        }
    }

    fn commit_root_memberships<M>(
        &self,
        root: &Path,
        watermark: &crate::MetadataRootScanWatermark,
        paths: impl IntoIterator<Item = M>,
        scan: RootScan,
        stage: Option<StagedRoot<'_>>,
    ) -> Result<Vec<[u8; 16]>>
    where
        M: Borrow<(PathBuf, PathBuf, NativeFileFingerprint)>,
    {
        let paths = paths.into_iter();
        let started = std::time::Instant::now();
        tracing::debug!(
            phase = "connectionWait",
            minimum_paths = paths.size_hint().0,
            "root admission"
        );
        let native_root = NativePath::from(root);
        let mut conn = self.connection()?;
        tracing::debug!(
            phase = "connectionAcquired",
            elapsed_ms = started.elapsed().as_millis(),
            "root admission"
        );
        let acquired = std::time::Instant::now();
        // From transaction entry onward the complete atomic unit settles.
        if let Some(stage) = &stage {
            (stage.check_active)()?;
        }
        let inventory = stage.map(|stage| (stage.inventory, stage.aliases_ready));
        let tx = conn.transaction()?;
        // Ignore edits advance this revision while holding the same connection
        // guard. A stale walk must neither admit paths nor retire memberships.
        self.ensure_shared_ignore_rules_revision(watermark.ignore_rules_revision)?;
        let (root_id, loss_revision, scan_revision, available): (i64, i64, i64, bool) = tx.query_row(
            "SELECT shared_directory_roots.id, shared_directory_roots.watch_loss_revision, shared_directory_roots.scan_revision,
             shared_directory_roots.shareable=1 AND shared_directory_roots.accessible=1 AND shared_directory_roots.scan_required=0
             FROM shared_directory_roots
             JOIN local_paths ON local_paths.id = shared_directory_roots.path_id
             WHERE local_paths.platform = ?1 AND local_paths.native_path = ?2
               AND shared_directory_roots.enabled = 1
               AND shared_directory_roots.deleted_at_s IS NULL",
            params![NativePath::platform(), native_root.storage_bytes()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
        ensure!(
            root_id == watermark.root_id,
            "root was replaced during scan"
        );
        ensure!(
            loss_revision == watermark.watch_loss_revision
                && scan_revision == watermark.scan_revision,
            RootScanSuperseded
        );
        ensure!(loss_revision < i64::MAX, "root loss revision exhausted");
        let watched_recovery = scan == RootScan::WatchRecovery;
        let catalog_revision = if watched_recovery {
            let current = crate::library_scan_store::watched_root_recovery_watermark_on_connection(
                &tx,
                root_id,
                root,
                watermark.ignore_rules_revision,
            )?;
            // A point admission does not complete a scan or acknowledge watcher loss.
            ensure!(
                current.scan_revision == watermark.scan_revision,
                "watch recovery changed during scan"
            );
            Some(tx.query_row(
                "SELECT revision FROM library_catalog_revision WHERE id=1",
                [],
                |row| row.get::<_, i64>(0),
            )?)
        } else {
            None
        };
        let now = unix_s();
        // WHY: reservations share this transaction's snapshot. An empty table
        // needs one test per root, and a populated table needs at most one
        // lookup for both identities plus one for the canonical path.
        let has_exclusions = crate::delivery_exclusion_store::has_exclusions(&tx)?;
        if let Some((stage, aliases_ready)) = inventory {
            ensure!(!has_exclusions || aliases_ready, ResolveScanAliases);
            if !has_exclusions
                && available
                && scan == RootScan::Complete
                && stage.matches_active_root(&tx, *watermark)?
            {
                mark_complete_root(&tx, root_id, now)?;
                tx.commit()?;
                tracing::debug!(
                    phase = "commit",
                    exact_match = true,
                    writer_ms = acquired.elapsed().as_millis(),
                    "root admission"
                );
                return Ok(Vec::new());
            }
        }
        tx.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS scanned_membership_paths(
                path_id INTEGER PRIMARY KEY, verified_known_file_id INTEGER
            );
            DELETE FROM temp.scanned_membership_paths;",
        )?;
        // WHY: admission is atomic, but its input need not be another complete
        // library allocation. Consume each scan record inside this transaction.
        let admit = |path: &Path,
                     relative: &str,
                     current_fingerprint: &NativeFileFingerprint,
                     canonical: Option<&Path>|
         -> Result<()> {
            let native_path = NativePath::from(path);
            // WHY: one atomic scan repeats these point operations for every
            // path. Reuse compiled statements while holding the metadata lock.
            let (path_id, known_file_id, fingerprint_bytes, secondary, point_admission_revision) = match tx.prepare_cached(
                "SELECT local_file_instances.path_id, local_file_instances.known_file_id,
                        local_file_instances.verified_fingerprint, local_file_instances.secondary_identity,
                        COALESCE(m.point_admission_revision,0)
                 FROM local_file_instances
                 JOIN local_paths ON local_paths.id = local_file_instances.path_id
                 LEFT JOIN shared_file_memberships m ON m.path_id=local_file_instances.path_id AND m.root_id=?3
                 WHERE local_paths.platform = ?1 AND local_paths.native_path = ?2")?.query_row(
                params![NativePath::platform(), native_path.storage_bytes(), root_id],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?,
                    row.get::<_, Vec<u8>>(2)?, crate::native_file::optional_identity_from_row(row, 3)?, row.get::<_, i64>(4)?)),
            ) {
                Ok(cached) => cached,
                Err(rusqlite::Error::QueryReturnedNoRows) if !watched_recovery => return Ok(()),
                Err(error) => return Err(error.into()),
            };
            // WHY: a newer point admission has better evidence for this path.
            // Do not restamp the candidate or undo a subsequent withdrawal.
            if point_admission_revision > watermark.admission_revision {
                return Ok(());
            }
            let matched = NativeFileFingerprint::from_storage_bytes(&fingerprint_bytes)
                .is_some_and(|stored| stored.safely_matches(current_fingerprint));
            if !matched {
                ensure!(
                    !watched_recovery,
                    "watched-root candidate changed since its scan"
                );
                return Ok(());
            }
            let evidence =
                crate::NativeFileIdentityEvidence::new(current_fingerprint.identity, secondary)?;
            if has_exclusions {
                use crate::delivery_exclusion_store as exclusions;
                let excluded = match (inventory, canonical) {
                    (None, _) => exclusions::path_is_excluded(&tx, path)?,
                    (Some(_), Some(alias)) => exclusions::normalized_path_is_excluded(&tx, alias)?,
                    (Some(_), None) => true,
                };
                if excluded || exclusions::evidence_is_excluded(&tx, evidence)? {
                    return Ok(());
                }
            }
            tx.prepare_cached(
                "INSERT OR IGNORE INTO temp.scanned_membership_paths(path_id) VALUES(?1)",
            )?
            .execute([path_id])?;
            // The root scan revision and timestamp record a complete pass.
            // Avoid rewriting every unchanged durable membership just to
            // restamp it. Point observations keep their own freshness clock.
            tx.prepare_cached(
                "INSERT INTO shared_file_memberships(
                    root_id, path_id, known_file_id, relative_path, first_seen_at_s, last_seen_at_s, removed_at_s
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?5, NULL)
                 ON CONFLICT(root_id, path_id) DO UPDATE SET
                    relative_path = excluded.relative_path,
                    last_seen_at_s = excluded.last_seen_at_s,
                    removed_at_s = NULL
                 WHERE shared_file_memberships.relative_path IS NOT excluded.relative_path
                    OR shared_file_memberships.removed_at_s IS NOT NULL")?.execute(
                params![
                    root_id,
                    path_id,
                    known_file_id,
                    relative,
                    now
                ],
            )?;
            let verified = tx.prepare_cached(
                "INSERT INTO temp.session_verified_local_paths(path_id, verified_fingerprint)
                 VALUES (?1, ?2)
                 ON CONFLICT(path_id) DO UPDATE SET verified_fingerprint = excluded.verified_fingerprint
                 WHERE session_verified_local_paths.verified_fingerprint IS NOT excluded.verified_fingerprint")?.execute(
                params![path_id, fingerprint_bytes],
            )?;
            if watched_recovery && verified != 0 {
                tx.prepare_cached(
                    "UPDATE temp.scanned_membership_paths SET verified_known_file_id=?2 WHERE path_id=?1",
                )?
                .execute(params![path_id, known_file_id])?;
            }
            Ok(())
        };
        if let Some((inventory, _)) = inventory {
            inventory.for_each_member(&tx, *watermark, scan == RootScan::Incomplete, admit)?;
        } else {
            for member in paths {
                let (path, relative, fingerprint) = member.borrow();
                admit(path, &checked_relative_name(relative)?, fingerprint, None)?;
            }
        }
        tx.execute(
            "UPDATE shared_file_memberships SET removed_at_s = ?2
            WHERE root_id = ?1 AND removed_at_s IS NULL
              AND point_admission_revision <= ?3
              AND path_id NOT IN (SELECT path_id FROM temp.scanned_membership_paths)",
            params![root_id, now, watermark.admission_revision],
        )?;
        tracing::debug!(
            phase = "membershipsBound",
            elapsed_ms = started.elapsed().as_millis(),
            "root admission"
        );
        if scan == RootScan::Incomplete {
            // WHY: absence during an unreadable walk cannot certify coverage.
            // Fence older scans in the same transaction as the withdrawals and
            // leave the last successful scan and rejoin completion unchanged.
            tx.execute(
                "UPDATE shared_directory_roots SET accessible=1, scan_required=1,
                    watch_loss_revision=watch_loss_revision+1 WHERE id=?1",
                [root_id],
            )?;
        } else {
            // The same transaction checked the loss cut before writing any members.
            mark_complete_root(&tx, root_id, now)?;
        }
        let changed_hashes = match catalog_revision {
            Some(before) => {
                let after: i64 = tx.query_row(
                    "SELECT revision FROM library_catalog_revision WHERE id=1",
                    [],
                    |row| row.get(0),
                )?;
                // WHY: the same transaction owns the revision window. It
                // captures additions and removals without loading sibling
                // memberships or refreshing the unchanged paths we restamped.
                // Rollover resets older rows to zero before the first change.
                let floor = if after < before { -1 } else { before };
                let mut statement = tx.prepare_cached(
                    "SELECT k.ed2k_hash FROM (
                         SELECT known_file_id FROM library_catalog_changes
                         INDEXED BY library_catalog_changes_revision_idx
                         WHERE revision>?1 AND revision<=?2
                         UNION
                         SELECT verified_known_file_id FROM temp.scanned_membership_paths
                         WHERE verified_known_file_id IS NOT NULL
                     ) changed JOIN known_files k ON k.id=changed.known_file_id",
                )?;
                let mut rows = statement.query(params![floor, after])?;
                let mut hashes = Vec::new();
                while let Some(row) = rows.next()? {
                    let hash: Vec<u8> = row.get(0)?;
                    hashes.push(
                        hash.try_into()
                            .map_err(|_| anyhow::anyhow!("invalid content hash"))?,
                    );
                }
                hashes
            }
            None => Vec::new(),
        };
        tx.execute("DELETE FROM temp.scanned_membership_paths", [])?;
        tx.commit()?;
        tracing::debug!(
            phase = "commit",
            exact_match = false,
            writer_ms = acquired.elapsed().as_millis(),
            "root admission"
        );
        Ok(changed_hashes)
    }

    /// Withdraw a root immediately without losing cached path/hash identities.
    pub fn set_shared_root_accessible(&self, root: &Path, accessible: bool) -> Result<bool> {
        self.set_shared_roots_accessible([root], accessible)
    }

    /// Apply one availability observation atomically to its active root paths.
    pub fn set_shared_roots_accessible(
        &self,
        roots: impl IntoIterator<Item = impl AsRef<Path>>,
        accessible: bool,
    ) -> Result<bool> {
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut any_changed = false;
        let removed_at = unix_s();
        for root in roots {
            let native_path = NativePath::from(root.as_ref()).storage_bytes();
            let root_id = tx
                .query_row(
                    "SELECT r.id FROM shared_directory_roots r
                     JOIN local_paths p ON p.id=r.path_id
                     WHERE p.platform=?1 AND p.native_path=?2 AND r.enabled=1 AND r.deleted_at_s IS NULL",
                    params![NativePath::platform(), native_path],
                    |row| row.get(0),
                )
                .optional()?;
            if let Some(root_id) = root_id {
                any_changed |= set_root_accessibility(&tx, root_id, accessible, removed_at)?;
            }
        }
        tx.commit()?;
        Ok(any_changed)
    }

    /// Withdraw unsuccessful scans only while both root revisions remain current.
    pub fn withdraw_failed_root_scans(
        &self,
        roots: impl IntoIterator<Item = (PathBuf, MetadataRootScanWatermark)>,
    ) -> Result<bool> {
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut any_changed = false;
        let removed_at = unix_s();
        for (root, watermark) in roots {
            self.ensure_shared_ignore_rules_revision(watermark.ignore_rules_revision)?;
            let native_path = NativePath::from(root.as_path()).storage_bytes();
            let still_current = tx.query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM shared_directory_roots r
                     JOIN local_paths p ON p.id=r.path_id
                     WHERE r.id=?1 AND r.scan_revision=?2 AND r.admission_revision=?3
                       AND p.platform=?4 AND p.native_path=?5
                       AND r.enabled=1 AND r.deleted_at_s IS NULL
                 )",
                params![
                    watermark.root_id,
                    watermark.scan_revision,
                    watermark.admission_revision,
                    NativePath::platform(),
                    native_path
                ],
                |row| row.get(0),
            )?;
            // A replacement root, successful scan or verified path admission
            // can supersede an earlier failed walk.
            if still_current {
                any_changed |= set_root_accessibility(&tx, watermark.root_id, false, removed_at)?;
            }
        }
        tx.commit()?;
        Ok(any_changed)
    }

    /// Count distinct complete files eligible by persisted root membership.
    /// The runtime still checks the open file's fingerprint before serving.
    pub fn active_shared_content_count(&self) -> Result<usize> {
        let count: i64 = self.connection()?.query_row(
            concat!("SELECT count(DISTINCT local_file_instances.known_file_id)
             FROM shared_file_memberships
             JOIN shared_directory_roots ON shared_directory_roots.id = shared_file_memberships.root_id
             JOIN local_file_instances ON local_file_instances.path_id = shared_file_memberships.path_id
             WHERE shared_file_memberships.removed_at_s IS NULL
               AND ", crate::local_catalog::unexcluded_identity_sql!("local_file_instances"), "
               AND shared_directory_roots.enabled = 1
               AND shared_directory_roots.deleted_at_s IS NULL
               AND shared_directory_roots.accessible = 1
               AND shared_directory_roots.shareable = 1"),
            [], |row| row.get(0),
        )?;
        Ok(usize::try_from(count)?)
    }
}

#[cfg(test)]
mod tests;
