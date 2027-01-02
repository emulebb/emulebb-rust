//! Bound direct delivery alias retirement before creating a partial output.

use super::{exclusion_path, reservation_by_id};
use crate::{
    JobToken, MetadataDeliveryOutputReservation, MetadataStore, NativeFileIdentity, NativePath,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::{Path, PathBuf};
use uuid::Uuid;

fn live_delivery_target(conn: &Connection, token: JobToken, path: &Path, id: Uuid) -> Result<bool> {
    let requested = NativePath::from(path);
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM download_jobs j
             JOIN download_delivery_attempts a ON a.job_id=j.id
             JOIN local_paths p ON p.id=a.target_path_id
             WHERE j.id=?1 AND j.execution_generation=?2 AND j.intent='started'
               AND j.removed_at_s IS NULL AND j.delete_requested_at_s IS NULL
               AND j.finalized_at_s IS NULL AND j.payload_complete=1 AND j.final_rehash_pending=0
               AND j.delivery_state='pending' AND j.delivered_path_id IS NULL
               AND a.attempt_id=?3 AND a.phase IN ('prepared','staged')
               AND p.platform=?4 AND p.native_path=?5)",
        params![
            token.job_id,
            i64::try_from(token.generation)?,
            id.to_string(),
            NativePath::platform(),
            requested.storage_bytes()
        ],
        |row| row.get(0),
    )?)
}

// The filename index only narrows candidates. Canonical parent and exact
// native leaf equality still establish whether a path aliases the target.
pub(super) const ALIAS_PAGE_ROWS: usize = 64;
const ALIAS_PAGE_BYTES: usize = NativePath::STORAGE_BYTE_LIMIT;
pub(crate) const ALIAS_PAGE_SQL: &str = "SELECT p.id,
   CASE WHEN i.path_id IS NOT NULL
         AND (EXISTS (SELECT 1 FROM shared_file_memberships m WHERE m.path_id=p.id AND m.removed_at_s IS NULL)
           OR EXISTS (SELECT 1 FROM temp.session_verified_local_paths v WHERE v.path_id=p.id))
        THEN p.native_path END, i.known_file_id
   FROM local_paths p INDEXED BY local_paths_delivery_leaf_idx
   LEFT JOIN local_file_instances i ON i.path_id=p.id
   WHERE p.platform=?1 AND p.file_name_search_key=?2 AND p.id>=?3 AND p.id<=?4
   ORDER BY p.id LIMIT ?5";

/// A durable exclusion is in place before resolving any aliases. Nothing
/// can be created until the caller has reconciled all returned file hashes.
pub struct DeliveryReservationScan {
    token: JobToken,
    target: PathBuf,
    reservation: MetadataDeliveryOutputReservation,
    leaf_key: String,
    next: Option<i64>,
    through: i64,
}

impl DeliveryReservationScan {
    pub fn has_more(&self) -> bool {
        self.next.is_some()
    }

    fn check_owner(&self, conn: &Connection) -> Result<()> {
        let id = self.reservation.reservation_id;
        ensure!(
            live_delivery_target(conn, self.token, &self.target, id)?
                && reservation_by_id(conn, self.token.job_id, id)?.as_ref()
                    == Some(&self.reservation),
            "delivery owner changed during alias withdrawal"
        );
        Ok(())
    }

    pub fn finish(self, store: &MetadataStore) -> Result<MetadataDeliveryOutputReservation> {
        ensure!(!self.has_more(), "delivery alias withdrawal is incomplete");
        let conn = store.connection()?;
        self.check_owner(&conn)?;
        Ok(self.reservation)
    }

    /// Withdraw one bounded page. The caller can fence cached offers for the
    /// exact hashes before commit. The fence callback runs under the writer
    /// and must only try nonblocking admission and in-memory invalidation.
    pub fn withdraw_next(
        &mut self,
        store: &MetadataStore,
        fence: impl FnOnce(&[String]) -> Result<()>,
    ) -> Result<Vec<String>> {
        self.withdraw_page(store, |parent| std::fs::canonicalize(parent).ok(), fence)
    }

    #[cfg(test)]
    pub(super) fn withdraw_next_with(
        &mut self,
        store: &MetadataStore,
        resolve: impl FnMut(&Path) -> Option<PathBuf>,
    ) -> Result<Vec<String>> {
        self.withdraw_page(store, resolve, |_| Ok(()))
    }

    fn withdraw_page(
        &mut self,
        store: &MetadataStore,
        mut resolve: impl FnMut(&Path) -> Option<PathBuf>,
        fence: impl FnOnce(&[String]) -> Result<()>,
    ) -> Result<Vec<String>> {
        let start = self.next.context("delivery alias withdrawal is complete")?;
        let mut next = None;
        let mut paths = Vec::new();
        {
            let conn = store.connection()?;
            let mut statement = conn.prepare_cached(ALIAS_PAGE_SQL)?;
            let mut rows = statement.query(params![
                NativePath::platform(),
                self.leaf_key,
                start,
                self.through,
                i64::try_from(ALIAS_PAGE_ROWS)?
            ])?;
            let mut bytes = 0;
            for index in 0..ALIAS_PAGE_ROWS {
                let Some(row) = rows.next()? else { break };
                let id: i64 = row.get(0)?;
                if index + 1 == ALIAS_PAGE_ROWS && id < self.through {
                    next = id.checked_add(1);
                }
                let raw = row.get_ref(1)?;
                if raw == rusqlite::types::ValueRef::Null {
                    continue;
                }
                let raw = raw.as_blob()?;
                ensure!(
                    raw.len() <= ALIAS_PAGE_BYTES,
                    "delivery alias exceeds the path limit"
                );
                if bytes + raw.len() > ALIAS_PAGE_BYTES {
                    next = Some(id);
                    break;
                }
                bytes += raw.len();
                let path = NativePath::from_storage(NativePath::platform(), raw)?;
                paths.push((id, path, row.get::<_, i64>(2)?));
            }
        }

        // Never resolve a directory under the SQLite mutex. Keep only this
        // bounded native page while the filesystem may block.
        paths.retain(|(_, native, _)| {
            let path = native.as_path();
            let Some((parent, leaf)) = path.parent().zip(path.file_name()) else {
                return false;
            };
            resolve(parent).is_some_and(|parent| parent.join(leaf) == self.reservation.path)
        });

        let mut conn = store.connection()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        self.check_owner(&tx)?;
        let mut hashes = Vec::with_capacity(paths.len());
        for (path_id, native, content_id) in paths {
            let current: Option<(String, i64)> = tx
                .query_row(
                    "SELECT lower(hex(k.ed2k_hash)), i.known_file_id FROM local_paths p
                 JOIN local_file_instances i ON i.path_id=p.id
                 JOIN known_files k ON k.id=i.known_file_id
                 WHERE p.id=?1 AND p.platform=?2 AND p.native_path=?3",
                    params![path_id, NativePath::platform(), native.storage_bytes()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((hash, current_id)) = current else {
                continue;
            };
            ensure!(
                current_id == content_id,
                "delivery alias content changed during resolution"
            );
            tx.execute("UPDATE shared_file_memberships SET removed_at_s = ?2 WHERE path_id = ?1 AND removed_at_s IS NULL", params![path_id,crate::store::unix_s()])?;
            tx.execute(
                "DELETE FROM temp.session_verified_local_paths WHERE path_id = ?1",
                [path_id],
            )?;
            hashes.push(hash);
        }
        hashes.sort_unstable();
        hashes.dedup();
        if !hashes.is_empty() {
            fence(&hashes)?;
        }
        tx.commit()?;
        self.next = next;
        Ok(hashes)
    }
}

impl MetadataStore {
    /// Reserve an exact live attempt's final name before exclusive creation.
    /// The caller retains the directory handle backing the supplied identity.
    /// For callers without a live catalog. The runtime uses the same pages
    /// and refreshes only the withdrawn hashes before creating the file.
    pub fn reserve_delivery_output(
        &self,
        token: JobToken,
        path: &Path,
        id: Uuid,
        canonical_path: &Path,
        parent_identity: NativeFileIdentity,
    ) -> Result<bool> {
        let Some(mut scan) = self.begin_delivery_output_reservation(
            token,
            path,
            id,
            canonical_path,
            parent_identity,
        )?
        else {
            return Ok(false);
        };
        while scan.has_more() {
            scan.withdraw_next(self, |_| Ok(()))?;
        }
        scan.finish(self)?;
        Ok(true)
    }

    /// Reserve the target before resolving potentially slow directory aliases.
    /// The caller retains the pinned parent through exclusive creation.
    pub fn begin_delivery_output_reservation(
        &self,
        token: JobToken,
        path: &Path,
        id: Uuid,
        canonical_path: &Path,
        parent_identity: NativeFileIdentity,
    ) -> Result<Option<DeliveryReservationScan>> {
        let job_id = token.job_id;
        let normalized = exclusion_path(path)?;
        ensure!(
            normalized == canonical_path,
            "delivery destination alias changed during reservation"
        );
        let native = NativePath::from(canonical_path);
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if !live_delivery_target(&tx, token, path, id)? {
            return Ok(None);
        }
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO download_delivery_exclusions(platform,native_path,reservation_id,originating_job_id,parent_identity) VALUES (?1,?2,?3,?4,?5)",
            params![NativePath::platform(),native.storage_bytes(),id.to_string(),job_id,parent_identity.storage_bytes()],
        )? == 1;
        if !inserted {
            return Ok(None);
        }
        // Freeze an upper bound in the reservation transaction. Later
        // admissions already have to pass the durable sharing exclusion.
        let leaf_key = native
            .display_file_name()
            .unwrap_or_default()
            .to_lowercase();
        let through: Option<i64> = tx.query_row(
            "SELECT max(id) FROM local_paths INDEXED BY local_paths_delivery_leaf_idx
             WHERE platform=?1 AND file_name_search_key=?2",
            params![NativePath::platform(), leaf_key],
            |row| row.get(0),
        )?;
        let reservation =
            reservation_by_id(&tx, job_id, id)?.context("new delivery reservation missing")?;
        tx.commit()?;
        Ok(Some(DeliveryReservationScan {
            token,
            target: path.to_path_buf(),
            reservation,
            leaf_key,
            next: through.map(|_| i64::MIN),
            through: through.unwrap_or_default(),
        }))
    }
}
