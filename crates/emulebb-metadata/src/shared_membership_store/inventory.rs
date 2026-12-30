//! Connection-local spill for the exhaustive shared-root walk. Only the
//! membership transaction may turn a sealed observation into serving intent.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, params};

use crate::{
    MetadataRootScanWatermark, MetadataSharedSourceFailure, MetadataStore, NativeFileFingerprint,
    NativePath, RootScanSuperseded, transfer_store::optional_fingerprint_from_row,
};

/// One reload owns the TEMP tables. A successor invalidates every older handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataScanInventory(i64);

#[derive(Debug)]
pub struct MetadataScanFile {
    pub path: PathBuf,
    pub file_size: u64,
    pub disk_key: String,
    pub fingerprint: Option<NativeFileFingerprint>,
}

// SQLite compares BLOBs bytewise. UTF-16LE storage and separators do not
// sort like native path components. NUL cannot occur in a scanned component.
// This index is connection-local and is never decoded or persisted.
fn scan_order_key(path: &Path) -> Vec<u8> {
    let mut key = Vec::with_capacity(path.as_os_str().len() + 2);
    for part in path.components() {
        key.extend_from_slice(part.as_os_str().as_encoded_bytes());
        key.push(0);
    }
    key
}

impl MetadataScanInventory {
    pub const PAGE_ROWS: usize = 256;
    pub const PAGE_BYTES: usize = 512 * 1024;

    fn check(&self, conn: &Connection, sealed: bool) -> Result<()> {
        let current: bool = conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM temp.scan_owner WHERE generation=?1 AND sealed=?2)",
            )?
            .query_row(params![self.0, sealed], |row| row.get(0))?;
        ensure!(current, RootScanSuperseded);
        Ok(())
    }

    fn ensure_sealed(
        self,
        conn: &Connection,
        cut: MetadataRootScanWatermark,
        incomplete: bool,
    ) -> Result<()> {
        self.check(conn, true)?;
        let sealed: bool = conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM temp.scan_roots WHERE root_id=?1 AND loss=?2
             AND revision=?3 AND admission=?4 AND incomplete=?5)",
            )?
            .query_row(
                params![
                    cut.root_id,
                    cut.watch_loss_revision,
                    cut.scan_revision,
                    cut.admission_revision,
                    incomplete
                ],
                |row| row.get(0),
            )?;
        ensure!(sealed, RootScanSuperseded);
        Ok(())
    }

    /// Count equality alone misses a replacement. Each staged path must
    /// resolve to the same active membership, exact session fingerprint and
    /// relative name. All joins are unique and the first miss ends the probe.
    pub(super) fn matches_active_root(
        self,
        conn: &Connection,
        cut: MetadataRootScanWatermark,
    ) -> Result<bool> {
        self.ensure_sealed(conn, cut, false)?;
        let (observed, active): (i64, i64) = conn.prepare_cached(
            "SELECT (SELECT count(*) FROM temp.scan_inventory WHERE root_id=?1),
             (SELECT count(*) FROM shared_file_memberships WHERE root_id=?1 AND removed_at_s IS NULL)"
        )?.query_row([cut.root_id], |row| Ok((row.get(0)?, row.get(1)?)))?;
        if observed != active {
            return Ok(false);
        }
        let mut statement = conn.prepare_cached(
            "SELECT s.fingerprint,i.secondary_identity,v.path_id
             FROM temp.scan_inventory s
             LEFT JOIN local_paths p ON s.checked=1 AND p.platform=?1 AND p.native_path=s.native_path
             LEFT JOIN local_file_instances i ON i.path_id=p.id AND i.verified_fingerprint=s.fingerprint
             LEFT JOIN shared_file_memberships m ON m.root_id=s.root_id AND m.path_id=i.path_id
               AND m.removed_at_s IS NULL AND m.point_admission_revision<=?3
               AND m.known_file_id=i.known_file_id AND m.relative_path=s.relative_path
             LEFT JOIN temp.session_verified_local_paths v ON v.path_id=m.path_id AND v.verified_fingerprint=s.fingerprint
             WHERE s.root_id=?2 ORDER BY s.native_path"
        )?;
        let mut rows = statement.query(params![
            NativePath::platform(),
            cut.root_id,
            cut.admission_revision
        ])?;
        while let Some(row) = rows.next()? {
            if row.get::<_, Option<i64>>(2)?.is_none() {
                return Ok(false);
            }
            // Preserve native evidence validation on both Windows identity
            // forms. Equality of the serialized fingerprint is exact.
            let current =
                optional_fingerprint_from_row(row, 0)?.context("missing staged fingerprint")?;
            let secondary = crate::native_file::optional_identity_from_row(row, 1)?;
            crate::NativeFileIdentityEvidence::new(current.identity, secondary)?;
        }
        Ok(true)
    }

    pub(super) fn for_each_member(
        self,
        conn: &Connection,
        cut: MetadataRootScanWatermark,
        incomplete: bool,
        mut admit: impl FnMut(&Path, &str, &NativeFileFingerprint, Option<&Path>) -> Result<()>,
    ) -> Result<()> {
        self.ensure_sealed(conn, cut, incomplete)?;
        let mut statement = conn.prepare_cached(
            "SELECT native_path,relative_path,fingerprint,checked,canonical_path FROM temp.scan_inventory
             WHERE root_id=?1 ORDER BY native_path",
        )?;
        let mut rows = statement.query([cut.root_id])?;
        while let Some(row) = rows.next()? {
            ensure!(row.get::<_, bool>(3)?, "unfinished staged root validation");
            if let Some(relative) = row.get::<_, Option<String>>(1)? {
                let path =
                    NativePath::from_storage(NativePath::platform(), row.get_ref(0)?.as_blob()?)?;
                let alias = row
                    .get::<_, Option<Vec<u8>>>(4)?
                    .map(|value| NativePath::from_storage(NativePath::platform(), &value))
                    .transpose()?;
                let fingerprint =
                    optional_fingerprint_from_row(row, 2)?.context("missing staged fingerprint")?;
                admit(
                    path.as_path(),
                    &relative,
                    &fingerprint,
                    alias.as_ref().map(NativePath::as_path),
                )?;
            }
        }
        Ok(())
    }
}

impl MetadataStore {
    /// Reclaim any interrupted predecessor. The owner sequence remains live
    /// across cleanup so a cancelled blocking worker cannot target a new scan.
    /// Check the caller's lock-free liveness signal *after* acquiring the
    /// writer. A cancelled worker can wake behind a newer reload's claim.
    pub fn begin_scan_inventory(
        &self,
        check_active: impl FnOnce() -> Result<()>,
    ) -> Result<MetadataScanInventory> {
        let mut conn = self.connection()?;
        check_active()?;
        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TEMP TABLE IF NOT EXISTS scan_owner(
                 id INTEGER PRIMARY KEY CHECK(id=1),generation INTEGER NOT NULL,sealed INTEGER NOT NULL
             ) STRICT;
             CREATE TEMP TABLE IF NOT EXISTS scan_roots(
                 root_id INTEGER PRIMARY KEY,loss INTEGER NOT NULL,revision INTEGER NOT NULL,
                 admission INTEGER NOT NULL,incomplete INTEGER NOT NULL
             ) STRICT;
             CREATE TEMP TABLE IF NOT EXISTS scan_inventory(
                 root_id INTEGER NOT NULL,native_path BLOB NOT NULL,size_bytes INTEGER NOT NULL,
                 disk_key TEXT NOT NULL,fingerprint BLOB,relative_path TEXT,canonical_path BLOB,
                 checked INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(root_id,native_path)
             ) STRICT, WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS temp.scan_inventory_path ON scan_inventory(native_path,root_id);
             CREATE TEMP TABLE IF NOT EXISTS scan_kept(hash BLOB PRIMARY KEY) STRICT, WITHOUT ROWID;
             CREATE TEMP TABLE IF NOT EXISTS scan_hash_queue(
                 order_key BLOB NOT NULL,native_path BLOB NOT NULL,
                 reason TEXT NOT NULL CHECK(reason IN ('new','changed')),
                 PRIMARY KEY(order_key,native_path)
             ) STRICT, WITHOUT ROWID;
             DELETE FROM temp.scan_hash_queue;
             DELETE FROM temp.scan_roots;
             DELETE FROM temp.scan_inventory;
             DELETE FROM temp.scan_kept;"
        )?;
        let generation = tx.query_row(
            "INSERT INTO temp.scan_owner VALUES(1,1,0)
             ON CONFLICT(id) DO UPDATE SET generation=generation+1,sealed=0 RETURNING generation",
            [],
            |row| row.get(0),
        )?;
        tx.commit()?;
        Ok(MetadataScanInventory(generation))
    }

    /// Append one bounded batch. Recheck each root at its original cut.
    /// Point observations are reconciled per path at commit, never broad loss.
    pub fn append_scan_inventory(
        &self,
        scan: MetadataScanInventory,
        batch: impl IntoIterator<Item = (MetadataRootScanWatermark, MetadataScanFile)>,
    ) -> Result<usize> {
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        scan.check(&tx, false)?;
        let mut payload_bytes = 0;
        let mut previous = None;
        let mut current = false;
        let mut bytes = 0;
        for (index, (cut, file)) in batch.into_iter().enumerate() {
            ensure!(
                index < MetadataScanInventory::PAGE_ROWS,
                "scan page row limit exceeded"
            );
            if previous != Some(cut) {
                self.ensure_shared_ignore_rules_revision(cut.ignore_rules_revision)?;
                current = scan_root_is_current(&tx, cut)?;
                previous = Some(cut);
            }
            if !current {
                continue;
            }
            let path = NativePath::from(file.path).storage_bytes();
            ensure!(
                path.len() <= 65_536 && file.disk_key.len() <= 65_536,
                "scan path or disk identifier exceeds page budget"
            );
            bytes += path.len() + file.disk_key.len() + 128;
            ensure!(
                bytes <= MetadataScanInventory::PAGE_BYTES,
                "scan page byte limit exceeded"
            );
            let fingerprint = file.fingerprint.map(|f| f.storage_bytes());
            payload_bytes +=
                path.len() + file.disk_key.len() + fingerprint.as_ref().map_or(0, Vec::len);
            tx.prepare_cached(
                "INSERT INTO temp.scan_inventory(root_id,native_path,size_bytes,disk_key,fingerprint)
                 VALUES(?1,?2,?3,?4,?5) ON CONFLICT(root_id,native_path) DO NOTHING"
            )?.execute(params![cut.root_id,path,i64::try_from(file.file_size)?,file.disk_key,fingerprint])?;
        }
        tx.commit()?;
        Ok(payload_bytes)
    }

    pub fn seal_scan_inventory(
        &self,
        scan: MetadataScanInventory,
        roots: impl IntoIterator<Item = (MetadataRootScanWatermark, usize, bool)>,
    ) -> Result<usize> {
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        scan.check(&tx, false)?;
        for (cut, expected, incomplete) in roots {
            self.ensure_shared_ignore_rules_revision(cut.ignore_rules_revision)?;
            if !scan_root_is_current(&tx, cut)? {
                tx.execute(
                    "DELETE FROM temp.scan_inventory WHERE root_id=?1",
                    [cut.root_id],
                )?;
                continue;
            }
            let actual: i64 = tx
                .prepare_cached("SELECT count(*) FROM temp.scan_inventory WHERE root_id=?1")?
                .query_row([cut.root_id], |row| row.get(0))?;
            ensure!(
                usize::try_from(actual)? == expected,
                "incomplete root inventory"
            );
            tx.prepare_cached("INSERT INTO temp.scan_roots VALUES(?1,?2,?3,?4,?5)")?
                .execute(params![
                    cut.root_id,
                    cut.watch_loss_revision,
                    cut.scan_revision,
                    cut.admission_revision,
                    incomplete
                ])?;
        }
        tx.execute("UPDATE temp.scan_owner SET sealed=1 WHERE id=1", [])?;
        let count: i64 = tx.query_row(
            "SELECT count(*) FROM (SELECT native_path FROM temp.scan_inventory INDEXED BY scan_inventory_path GROUP BY native_path)",
            [],|row| row.get(0))?;
        tx.commit()?;
        Ok(usize::try_from(count)?)
    }

    /// A missing root filter requests the distinct planning stream. Overlapping
    /// roots keep independent observations for their final admission streams.
    pub fn scan_inventory_page(
        &self,
        scan: MetadataScanInventory,
        root: Option<MetadataRootScanWatermark>,
        after: Option<&Path>,
    ) -> Result<Vec<MetadataScanFile>> {
        let conn = self.connection()?;
        scan.check(&conn, true)?;
        let query = if let Some(cut) = root {
            self.ensure_shared_ignore_rules_revision(cut.ignore_rules_revision)?;
            ensure!(scan_root_is_current(&conn, cut)?, RootScanSuperseded);
            "SELECT native_path,size_bytes,disk_key,fingerprint FROM temp.scan_inventory
             WHERE root_id=?3 AND native_path>?1 ORDER BY native_path LIMIT ?2"
        } else {
            "SELECT native_path,size_bytes,disk_key,fingerprint,min(root_id) FROM temp.scan_inventory INDEXED BY scan_inventory_path
             WHERE native_path>?1 GROUP BY native_path ORDER BY native_path LIMIT ?2"
        };
        let cursor = after
            .map(|p| NativePath::from(p).storage_bytes())
            .unwrap_or_default();
        let limit = i64::try_from(MetadataScanInventory::PAGE_ROWS)?;
        let mut statement = conn.prepare_cached(query)?;
        let mut rows = if let Some(cut) = root {
            statement.query(params![cursor, limit, cut.root_id])?
        } else {
            statement.query(params![cursor, limit])?
        };
        let mut files = Vec::new();
        let mut bytes = 0;
        while let Some(row) = rows.next()? {
            let raw = row.get_ref(0)?.as_blob()?;
            let disk_key: String = row.get(2)?;
            bytes += raw.len() + disk_key.len() + 128;
            if bytes > MetadataScanInventory::PAGE_BYTES {
                break;
            }
            files.push(MetadataScanFile {
                path: NativePath::from_storage(NativePath::platform(), raw)?.into_path_buf(),
                file_size: crate::sql_value::unsigned(row, 1)?,
                disk_key,
                fingerprint: optional_fingerprint_from_row(row, 3)?,
            });
        }
        Ok(files)
    }

    pub fn validate_scan_inventory_page(
        &self,
        scan: MetadataScanInventory,
        cut: MetadataRootScanWatermark,
        checks: &[(PathBuf, Option<PathBuf>)],
    ) -> Result<()> {
        ensure!(
            checks.len() <= MetadataScanInventory::PAGE_ROWS,
            "oversized validation page"
        );
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        scan.check(&tx, true)?;
        self.ensure_shared_ignore_rules_revision(cut.ignore_rules_revision)?;
        ensure!(scan_root_is_current(&tx, cut)?, RootScanSuperseded);
        for (path, relative) in checks {
            let changed = tx
                .prepare_cached(
                    "UPDATE temp.scan_inventory SET checked=1, relative_path=?3
                 WHERE root_id=?1 AND native_path=?2 AND checked=0",
                )?
                .execute(params![
                    cut.root_id,
                    NativePath::from(path.as_path()).storage_bytes(),
                    relative
                        .as_deref()
                        .map(super::checked_relative_name)
                        .transpose()?
                ])?;
            ensure!(changed == 1, "staged root member changed during validation");
        }
        tx.commit()?;
        Ok(())
    }

    /// Resolve outside the metadata connection. The final transaction checks
    /// the current reservation and both observed identities. Unresolved paths
    /// remain unavailable while any reservation is active.
    pub(super) fn resolve_scan_aliases(
        &self,
        scan: MetadataScanInventory,
        cut: MetadataRootScanWatermark,
        check_active: &dyn Fn() -> Result<()>,
    ) -> Result<()> {
        let mut cursor: Option<PathBuf> = None;
        loop {
            check_active()?;
            let page = self.scan_inventory_page(scan, Some(cut), cursor.as_deref())?;
            let Some(last) = page.last() else {
                return Ok(());
            };
            cursor = Some(last.path.clone());
            let resolved = page
                .into_iter()
                .map(|file| {
                    check_active()?;
                    let normalized = crate::delivery_exclusion_store::exclusion_path(&file.path)
                        .ok()
                        .map(|path| NativePath::from(path).storage_bytes());
                    Ok((NativePath::from(file.path).storage_bytes(), normalized))
                })
                .collect::<Result<Vec<_>>>()?;
            let mut conn = self.connection()?;
            check_active()?;
            let tx = conn.transaction()?;
            scan.check(&tx, true)?;
            self.ensure_shared_ignore_rules_revision(cut.ignore_rules_revision)?;
            ensure!(scan_root_is_current(&tx, cut)?, RootScanSuperseded);
            for (path, normalized) in resolved {
                tx.prepare_cached("UPDATE temp.scan_inventory SET canonical_path=?3 WHERE root_id=?1 AND native_path=?2")?
                      .execute(params![cut.root_id, path, normalized])?;
            }
            tx.commit()?;
        }
    }

    pub fn scan_inventory_failures(
        &self,
        scan: MetadataScanInventory,
        paths: impl IntoIterator<Item = impl AsRef<Path>>,
    ) -> Result<Vec<MetadataSharedSourceFailure>> {
        let conn = self.connection()?;
        scan.check(&conn, true)?;
        if !conn
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM shared_file_scan_failures)")?
            .query_row([], |row| row.get::<_, bool>(0))?
        {
            return Ok(Vec::new());
        }
        let mut statement = conn.prepare_cached(
            "SELECT f.size_bytes,f.source_fingerprint,f.reason,f.created_at_s,f.updated_at_s
             FROM local_paths p JOIN shared_file_scan_failures f ON f.path_id=p.id
             WHERE p.platform=?1 AND p.native_path=?2",
        )?;
        let mut failures = Vec::new();
        for (index, path) in paths.into_iter().enumerate() {
            ensure!(
                index < MetadataScanInventory::PAGE_ROWS,
                "oversized failure lookup"
            );
            let path = path.as_ref();
            let mut rows = statement.query(params![
                NativePath::platform(),
                NativePath::from(path).storage_bytes()
            ])?;
            if let Some(row) = rows.next()? {
                failures.push(MetadataSharedSourceFailure {
                    source_path: path.to_path_buf(),
                    file_size: crate::sql_value::unsigned(row, 0)?,
                    source_fingerprint: optional_fingerprint_from_row(row, 1)?,
                    reason: row.get(2)?,
                    created_at_s: row.get(3)?,
                    updated_at_s: row.get(4)?,
                });
            }
        }
        Ok(failures)
    }

    pub fn keep_scan_hashes(
        &self,
        scan: MetadataScanInventory,
        hashes: impl IntoIterator<Item = [u8; 16]>,
    ) -> Result<()> {
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        scan.check(&tx, true)?;
        for (index, hash) in hashes.into_iter().enumerate() {
            ensure!(
                index < MetadataScanInventory::PAGE_ROWS,
                "oversized kept hash page"
            );
            tx.prepare_cached("INSERT OR IGNORE INTO temp.scan_kept VALUES(?1)")?
                .execute([hash.as_slice()])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Retain only the ordering key, path and reason. The sealed inventory
    /// already owns the file identity and the original disk attribution.
    pub fn enqueue_scan_hashes<'a>(
        &self,
        scan: MetadataScanInventory,
        targets: impl IntoIterator<Item = (&'a Path, &'a str)>,
    ) -> Result<()> {
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        scan.check(&tx, true)?;
        let mut bytes = 0;
        let mut insert = tx.prepare_cached(
            "INSERT INTO temp.scan_hash_queue(order_key,native_path,reason)
             SELECT ?1,?2,?3 WHERE EXISTS
                (SELECT 1 FROM temp.scan_inventory WHERE native_path=?2)",
        )?;
        for (index, (path, reason)) in targets.into_iter().enumerate() {
            let raw = NativePath::from(path).storage_bytes();
            bytes += raw.len() + 128;
            ensure!(
                index < MetadataScanInventory::PAGE_ROWS
                    && bytes <= MetadataScanInventory::PAGE_BYTES,
                "oversized hash queue page"
            );
            ensure!(
                insert.execute(params![scan_order_key(path), raw, reason])? == 1,
                "planned hash is outside the sealed inventory"
            );
        }
        drop(insert);
        tx.commit()?;
        Ok(())
    }

    /// Continue in component order. Overlapping roots use the same first
    /// observation as the planning cursor, even if one root changed later.
    pub fn scan_hash_page(
        &self,
        scan: MetadataScanInventory,
        after: Option<&Path>,
    ) -> Result<Vec<(MetadataScanFile, String)>> {
        let conn = self.connection()?;
        scan.check(&conn, true)?;
        let key = after.map(scan_order_key).unwrap_or_default();
        let raw = after
            .map(|path| NativePath::from(path).storage_bytes())
            .unwrap_or_default();
        let mut query = conn.prepare_cached(
            "SELECT i.native_path, i.size_bytes, i.disk_key, i.fingerprint, q.reason
             FROM temp.scan_hash_queue q CROSS JOIN temp.scan_inventory i
             WHERE (q.order_key,q.native_path) > (?1,?2)
             AND i.native_path=q.native_path
             AND i.root_id=(SELECT min(root_id) FROM temp.scan_inventory WHERE native_path=q.native_path)
             ORDER BY q.order_key, q.native_path LIMIT ?3"
        )?;
        let mut rows = query.query(params![
            key,
            raw,
            i64::try_from(MetadataScanInventory::PAGE_ROWS)?
        ])?;
        let mut targets = Vec::new();
        let mut bytes = 0;
        while let Some(row) = rows.next()? {
            let data = row.get_ref(0)?.as_blob()?;
            let disk_key: String = row.get(2)?;
            bytes += data.len() + disk_key.len() + 128;
            if bytes > MetadataScanInventory::PAGE_BYTES {
                ensure!(!targets.is_empty(), "hash target exceeds inventory page");
                break;
            }
            targets.push((
                MetadataScanFile {
                    path: NativePath::from_storage(NativePath::platform(), data)?.into_path_buf(),
                    file_size: crate::sql_value::unsigned(row, 1)?,
                    disk_key,
                    fingerprint: optional_fingerprint_from_row(row, 3)?,
                },
                row.get(4)?,
            ));
        }
        Ok(targets)
    }

    pub fn scan_pruned_count(&self, scan: MetadataScanInventory) -> Result<usize> {
        let conn = self.connection()?;
        scan.check(&conn, true)?;
        let count:i64 = conn.query_row(
            "SELECT count(*) FROM local_file_instances i JOIN local_paths p ON p.id=i.path_id
             JOIN known_files k ON k.id=i.known_file_id
             WHERE NOT EXISTS (SELECT 1 FROM temp.scan_inventory s WHERE s.native_path=p.native_path)
             AND NOT EXISTS (SELECT 1 FROM temp.scan_kept h WHERE h.hash=k.ed2k_hash)",[],|row| row.get(0)
        )?;
        Ok(usize::try_from(count)?)
    }

    pub fn finish_scan_inventory(&self, scan: MetadataScanInventory) -> Result<()> {
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        scan.check(&tx, true)?;
        tx.execute_batch(
            "UPDATE temp.scan_owner SET sealed=2;
            DELETE FROM temp.scan_hash_queue; DELETE FROM temp.scan_inventory;
            DELETE FROM temp.scan_kept; DELETE FROM temp.scan_roots;",
        )?;
        tx.commit()?;
        Ok(())
    }
}

fn scan_root_is_current(conn: &Connection, cut: MetadataRootScanWatermark) -> Result<bool> {
    Ok(conn.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM shared_directory_roots
         WHERE id=?1 AND enabled=1 AND deleted_at_s IS NULL AND watch_loss_revision=?2 AND scan_revision=?3)"
    )?.query_row(params![cut.root_id,cut.watch_loss_revision,cut.scan_revision],|row|row.get(0))?)
}
