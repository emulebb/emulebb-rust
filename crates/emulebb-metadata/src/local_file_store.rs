//! Durable path-to-content identities, independent of download jobs.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{
    MetadataKadOutboundPublishKey, MetadataStore, MetadataTransferCatalogEntry,
    NativeFileFingerprint, NativePath, UploadPriority,
    kad_publish_store::delete_kad_outbound_publish_in,
    native_path::path_from_row,
    store::{decode_fixed_hex, unix_s, upsert_local_path},
};

/// One keyset position. A missing source still advances the cursor and
/// participates in the caller's concurrent-change checks.
pub struct MetadataCatalogRebuildRow {
    pub entry: MetadataTransferCatalogEntry,
    pub source: Option<crate::MetadataSharedCopyCandidate>,
}

/// A rejected content merge. Database and I/O errors retain their original types.
#[derive(Debug)]
pub struct MetadataContentConflict(pub(crate) &'static str);

impl std::fmt::Display for MetadataContentConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for MetadataContentConflict {}

fn decode_hashset<const N: usize>(hashes: &[String], label: &str) -> Result<Vec<[u8; N]>> {
    let mut decoded = Vec::with_capacity(hashes.len());
    for hash in hashes {
        let bytes = decode_fixed_hex(hash, N, label)?;
        let mut fixed = [0; N];
        fixed.copy_from_slice(&bytes);
        decoded.push(fixed);
    }
    Ok(decoded)
}

/// Compare ordered hash rows without retaining a second complete hashset.
/// The count distinguishes absent optional AICH data from a conflicting set.
pub(crate) fn compare_stored_hashes<const N: usize>(
    rows: &mut rusqlite::Rows<'_>,
    expected: &[[u8; N]],
) -> Result<(usize, bool)> {
    let mut count = 0usize;
    let mut matches = true;
    while let Some(row) = rows.next()? {
        let hash = row.get_ref(0)?.as_blob()?;
        matches &= expected
            .get(count)
            .is_some_and(|expected| expected.as_slice() == hash);
        count = count
            .checked_add(1)
            .context("stored hash count exceeds usize")?;
    }
    Ok((count, matches && count == expected.len()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataLocalShareEntry {
    pub file_hash: String,
    pub display_name: String,
    pub file_size: u64,
    pub part_count: u32,
    pub path: PathBuf,
    pub aich_root: Option<String>,
    pub upload_priority: String,
    pub auto_upload_priority: bool,
    pub all_time_uploaded_bytes: u64,
    pub all_time_upload_requests: u64,
    pub all_time_upload_accepts: u64,
    pub comment: String,
    pub rating: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataSharedFileCursor {
    pub sort_path: String,
    pub file_hash: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetadataSharedFileQuery {
    pub search: Option<String>,
    pub priority: Option<String>,
    pub after: Option<MetadataSharedFileCursor>,
    pub limit: usize,
    pub count_total: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataSharedFilePage {
    pub entries: Vec<MetadataLocalShareEntry>,
    pub total: usize,
    pub next_cursor: Option<MetadataSharedFileCursor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataLocalFileInstance {
    pub path: PathBuf,
    pub file_hash: String,
    pub file_size: u64,
    pub verified_fingerprint: NativeFileFingerprint,
    pub secondary_identity: Option<crate::NativeFileIdentity>,
}

/// One indexed path/fingerprint lookup for a shared-root reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataLocalReloadEntry {
    pub path_id: i64,
    pub file_hash: [u8; 16],
    pub source_fingerprint: NativeFileFingerprint,
}

const ALIAS_PAGE_ROWS: u16 = 64;
type LocalAliasPage = (Vec<(PathBuf, String)>, Option<i64>);

// path_id is the rowid suffix of both indexes. Drive the native path lookups
// from the matching range so advancing a page never sorts or walks the library.
const IDENTITY_ALIAS_PAGE_SQL: &str =
    "SELECT i.path_id,p.platform,p.native_path,lower(hex(k.ed2k_hash)),i.verified_fingerprint
     FROM local_file_instances i INDEXED BY local_file_instances_identity_idx
     CROSS JOIN local_paths p ON p.id=i.path_id
     CROSS JOIN known_files k ON k.id=i.known_file_id
     WHERE i.native_identity=?1 AND i.size_bytes=?2 AND i.path_id>?3
     ORDER BY i.path_id LIMIT ?4";
const CONTENT_ALIAS_PAGE_SQL: &str = "SELECT i.path_id,p.platform,p.native_path,lower(hex(?1))
     FROM local_file_instances i INDEXED BY local_file_instances_content_idx
     CROSS JOIN local_paths p ON p.id=i.path_id
     WHERE i.known_file_id=(SELECT id FROM known_files WHERE ed2k_hash=?1)
       AND i.path_id>?2 ORDER BY i.path_id LIMIT ?3";

// Resolve only a surviving name of the displaced file. An earlier independent
// copy can have the same hash but a different change time. This selects one
// active member in index order without sorting all copies of the content.
const ACTIVE_LOCAL_LINK_SQL: &str = concat!(
    "SELECT p.platform,p.native_path,lower(hex(?3)),i.size_bytes,
            i.verified_fingerprint,i.secondary_identity
     FROM local_file_instances i INDEXED BY local_file_instances_identity_idx
     CROSS JOIN local_paths p ON p.id=i.path_id
     WHERE i.native_identity=?1 AND i.size_bytes=?2
       AND i.known_file_id=(SELECT id FROM known_files WHERE ed2k_hash=?3)
       AND p.platform=?4 AND ",
    crate::local_catalog::unexcluded_identity_sql!("i"),
    " AND EXISTS(
         SELECT 1 FROM shared_file_memberships m
         JOIN shared_directory_roots r ON r.id=m.root_id
         WHERE m.path_id=i.path_id AND m.removed_at_s IS NULL
           AND r.enabled=1 AND r.deleted_at_s IS NULL AND r.accessible=1 AND r.shareable=1)
     ORDER BY i.path_id LIMIT 1"
);

fn local_instance_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<MetadataLocalFileInstance> {
    let bytes = row.get_ref(4)?.as_blob()?;
    let verified_fingerprint =
        NativeFileFingerprint::from_storage_bytes(bytes).ok_or_else(|| {
            rusqlite::Error::InvalidColumnType(
                4,
                "verified_fingerprint".to_owned(),
                rusqlite::types::Type::Blob,
            )
        })?;
    Ok(MetadataLocalFileInstance {
        path: path_from_row(row, 0, 1)?,
        file_hash: row.get(2)?,
        file_size: crate::sql_value::unsigned::<u64>(row, 3)?,
        verified_fingerprint,
        secondary_identity: crate::native_file::optional_identity_from_row(row, 5)?,
    })
}

pub(crate) const LOCAL_RELOAD_ENTRY_SQL: &str =
    "SELECT i.path_id,k.ed2k_hash,i.verified_fingerprint
    FROM local_paths p JOIN local_file_instances i ON i.path_id=p.id
    JOIN known_files k ON k.id=i.known_file_id
    WHERE p.platform=?1 AND p.native_path=?2";

/// Local content hashes computed by Rust or accepted from a stock hash cache.
#[derive(Debug, Clone)]
pub struct MetadataVerifiedLocalContent {
    pub file_hash: String,
    pub display_name: String,
    pub file_size: u64,
    pub part_size: u64,
    pub md4_hashset: Vec<String>,
    pub aich_root: Option<String>,
    pub aich_hashset: Vec<String>,
    pub path: PathBuf,
    pub fingerprint: NativeFileFingerprint,
    pub secondary_identity: Option<crate::NativeFileIdentity>,
    pub upload_priority: String,
    pub auto_upload_priority: bool,
    pub comment: String,
    pub rating: u8,
}

/// Scalar publication receipt computed in the same transaction as an edit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetadataContentEdit {
    pub token: Option<crate::JobToken>,
    pub notes_changed: bool,
    pub rating_changed: bool,
}

impl MetadataStore {
    /// Update the client hash's persistent presentation independently of copies.
    /// The optional current token fences its active execution cache publication;
    /// historical jobs never own separate presentation values.
    pub fn update_shared_content_metadata(
        &self,
        file_hash: &str,
        priority: Option<UploadPriority>,
        comment_rating: Option<(&str, u8)>,
    ) -> Result<Option<MetadataContentEdit>> {
        ensure!(
            comment_rating.is_none_or(|(value, _)| value.len() <= 65_536),
            "share comment exceeds allowance"
        );
        let hash = decode_fixed_hex(file_hash, 16, "ED2K hash")?;
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let changed: Option<(i64, bool, bool)> = tx
            .query_row(
                "SELECT k.id, ?2 IS NOT NULL AND (k.comment<>?2 OR k.rating<>?3),
             ?3 IS NOT NULL AND k.rating<>?3
             FROM known_files k JOIN library_files l ON l.known_file_id=k.id WHERE k.ed2k_hash=?1",
                params![
                    &hash,
                    comment_rating.map(|v| v.0),
                    comment_rating.map(|v| v.1)
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((known_id, notes_changed, rating_changed)) = changed else {
            return Ok(None);
        };
        let token = tx
            .query_row(
                "SELECT id,execution_generation FROM download_jobs WHERE known_file_id=?1
             AND removed_at_s IS NULL AND finalized_at_s IS NULL AND delete_requested_at_s IS NULL",
                [known_id],
                |row| {
                    Ok(crate::JobToken {
                        job_id: row.get(0)?,
                        generation: crate::sql_value::unsigned(row, 1)?,
                    })
                },
            )
            .optional()?;
        tx.execute(
            "UPDATE known_files SET upload_priority=coalesce(?2,upload_priority),
             comment=coalesce(?3,comment),rating=coalesce(?4,rating) WHERE id=?1",
            params![
                known_id,
                priority.map(UploadPriority::as_str),
                comment_rating.map(|v| v.0),
                comment_rating.map(|v| v.1)
            ],
        )?;
        if notes_changed {
            delete_kad_outbound_publish_in(&tx, &hash, &MetadataKadOutboundPublishKey::Notes)?;
        }
        crate::library_policy_store::commit_policy_write(tx)?;
        Ok(Some(MetadataContentEdit {
            token,
            notes_changed,
            rating_changed,
        }))
    }

    /// Read complete local content and its first candidate together. The
    /// candidate holds the native path and still requires disk verification.
    /// Resume from the final hash even when the byte cap shortens the page.
    pub fn active_local_catalog_page(
        &self,
        after_hash: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MetadataCatalogRebuildRow>> {
        ensure!((1..=256).contains(&limit), "invalid catalog page size");
        let boundary = after_hash
            .map(|hash| decode_fixed_hex(hash, 16, "ED2K hash"))
            .transpose()?
            .unwrap_or_default();
        let conn = self.connection()?;
        let sql = crate::local_catalog::catalog_sql(
            false,
            false,
            crate::local_catalog::CatalogProjection::Rebuild,
        );
        let mut statement = conn.prepare_cached(&sql)?;
        let mut rows = statement.query(params![i64::try_from(limit)?, boundary])?;
        let mut entries = Vec::with_capacity(limit);
        let mut bytes = 0;
        while let Some(row) = rows.next()? {
            let charge = crate::local_catalog::rebuild_entry_bytes(row)?;
            if bytes + charge > crate::download_job_store::JOB_PAGE_BYTES {
                ensure!(!entries.is_empty(), "catalog row exceeds page allowance");
                break;
            }
            bytes += charge;
            let mut entry = crate::local_catalog::catalog_entry(row)?;
            let source = if row.get::<_, bool>(24)? {
                Some(crate::MetadataSharedCopyCandidate {
                    path_id: row.get(21)?,
                    file_size: crate::sql_value::unsigned::<u64>(row, 22)?,
                    source_path: entry
                        .media_path
                        .take()
                        .context("catalog row missing candidate path")?,
                    source_fingerprint: crate::transfer_store::optional_fingerprint_from_row(
                        row, 23,
                    )?,
                })
            } else {
                None
            };
            entries.push(MetadataCatalogRebuildRow { entry, source });
        }
        Ok(entries)
    }

    /// Page local shares whose exact path identity was verified this session.
    pub fn verified_local_catalog_page(
        &self,
        after_hash: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MetadataTransferCatalogEntry>> {
        self.active_local_catalog_filtered(after_hash, None, limit, true)
    }

    pub fn active_local_catalog_entry(
        &self,
        file_hash: &str,
    ) -> Result<Option<MetadataTransferCatalogEntry>> {
        Ok(self
            .active_local_catalog_filtered(None, Some(file_hash), 1, false)?
            .into_iter()
            .next())
    }

    fn active_local_catalog_filtered(
        &self,
        after_hash: Option<&str>,
        exact_hash: Option<&str>,
        limit: usize,
        verified_only: bool,
    ) -> Result<Vec<MetadataTransferCatalogEntry>> {
        let conn = self.connection()?;
        Self::active_local_catalog_filtered_on_connection(
            &conn,
            after_hash,
            exact_hash,
            limit,
            verified_only,
        )
    }

    fn active_local_catalog_filtered_on_connection(
        conn: &Connection,
        after_hash: Option<&str>,
        exact_hash: Option<&str>,
        limit: usize,
        verified_only: bool,
    ) -> Result<Vec<MetadataTransferCatalogEntry>> {
        let mut entries = Vec::new();
        Self::visit_active_local_catalog_on_connection(
            conn,
            after_hash,
            exact_hash,
            limit,
            verified_only,
            |entry| {
                entries.push(entry);
                Ok(())
            },
        )?;
        Ok(entries)
    }

    fn visit_active_local_catalog_on_connection(
        conn: &Connection,
        after_hash: Option<&str>,
        exact_hash: Option<&str>,
        limit: usize,
        verified_only: bool,
        mut visit: impl FnMut(MetadataTransferCatalogEntry) -> Result<()>,
    ) -> Result<()> {
        let after_hash = after_hash
            .map(|hash| decode_fixed_hex(hash, 16, "ED2K hash"))
            .transpose()?;
        let exact_hash = exact_hash
            .map(|hash| decode_fixed_hex(hash, 16, "ED2K hash"))
            .transpose()?;
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let sql = crate::local_catalog::catalog_sql(
            exact_hash.is_some(),
            verified_only,
            crate::local_catalog::CatalogProjection::Entry,
        );
        let boundary = exact_hash.or(after_hash).unwrap_or_default();
        let mut statement = conn.prepare(&sql)?;
        let rows = statement.query_map(
            params![limit, boundary],
            crate::local_catalog::catalog_entry,
        )?;
        for row in rows {
            visit(row?)?;
        }
        Ok(())
    }

    pub fn active_local_share_entries(&self) -> Result<Vec<MetadataLocalShareEntry>> {
        self.verified_local_share_page(None, usize::MAX)
    }

    pub fn verified_local_share_page(
        &self,
        after_hash: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MetadataLocalShareEntry>> {
        self.verified_local_catalog_page(after_hash, limit)?
            .into_iter()
            .map(local_share_from_catalog)
            .collect()
    }

    /// Remember a live-checked path for this connection only. A subsequent
    /// rehash changes the stored fingerprint and invalidates this admission.
    pub fn mark_session_verified_local_path(
        &self,
        path: &Path,
        fingerprint: &NativeFileFingerprint,
    ) -> Result<bool> {
        let native = NativePath::from(path);
        let conn = self.connection()?;
        if crate::delivery_exclusion_store::identity_is_excluded(&conn, fingerprint.identity)?
            || crate::delivery_exclusion_store::is_excluded(&conn, path)?
        {
            return Ok(false);
        }
        let secondary = conn.query_row("SELECT i.secondary_identity FROM local_file_instances i JOIN local_paths p ON p.id=i.path_id WHERE p.platform=?1 AND p.native_path=?2 AND i.verified_fingerprint=?3",
            params![NativePath::platform(),native.storage_bytes(),fingerprint.storage_bytes()],|row|crate::native_file::optional_identity_from_row(row,0)).optional()?;
        let Some(secondary) = secondary else {
            return Ok(false);
        };
        let evidence = crate::NativeFileIdentityEvidence::new(fingerprint.identity, secondary)?;
        if crate::delivery_exclusion_store::evidence_is_excluded(&conn, evidence)? {
            return Ok(false);
        }
        let changed = conn.execute(
            "INSERT INTO temp.session_verified_local_paths(path_id, verified_fingerprint)
             SELECT local_file_instances.path_id, local_file_instances.verified_fingerprint
             FROM local_file_instances
             JOIN local_paths ON local_paths.id = local_file_instances.path_id
             WHERE local_paths.platform = ?1 AND local_paths.native_path = ?2
               AND local_file_instances.verified_fingerprint = ?3
             ON CONFLICT(path_id) DO UPDATE
             SET verified_fingerprint = excluded.verified_fingerprint",
            params![
                NativePath::platform(),
                native.storage_bytes(),
                fingerprint.storage_bytes()
            ],
        )?;
        Ok(changed != 0)
    }

    /// Count distinct shares with at least one session-verified active path.
    pub fn verified_local_share_count(&self) -> Result<usize> {
        let count: i64 = self.connection()?.query_row(
            concat!("SELECT COUNT(DISTINCT local_file_instances.known_file_id)
             FROM shared_file_memberships
             JOIN shared_directory_roots ON shared_directory_roots.id = shared_file_memberships.root_id
             JOIN local_file_instances ON local_file_instances.path_id = shared_file_memberships.path_id
             JOIN temp.session_verified_local_paths verified ON verified.path_id = local_file_instances.path_id
                  AND verified.verified_fingerprint = local_file_instances.verified_fingerprint
             WHERE shared_file_memberships.removed_at_s IS NULL AND ", crate::local_catalog::unexcluded_identity_sql!("local_file_instances"), "
               AND shared_directory_roots.enabled = 1
               AND shared_directory_roots.deleted_at_s IS NULL
               AND shared_directory_roots.accessible = 1
               AND shared_directory_roots.shareable = 1"),
            [],
            |row| row.get(0),
        )?;
        Ok(usize::try_from(count)?)
    }

    /// Return the eligible local publication set only when a metadata
    /// connection can be acquired immediately.
    pub fn try_active_local_catalog_page(
        &self,
    ) -> Result<Option<Vec<MetadataTransferCatalogEntry>>> {
        let Some(conn) = self.try_connection()? else {
            return Ok(None);
        };
        Self::active_local_catalog_filtered_on_connection(&conn, None, None, usize::MAX, false)
            .map(Some)
    }

    pub fn active_local_share_entry(
        &self,
        file_hash: &str,
    ) -> Result<Option<MetadataLocalShareEntry>> {
        self.active_local_catalog_filtered(None, Some(file_hash), 1, true)?
            .into_iter()
            .next()
            .map(local_share_from_catalog)
            .transpose()
    }

    /// Store verified local content and its path atomically, without a download
    /// transfer. Existing content-level display metadata remains stable when a
    /// second path to the same hash is discovered.
    pub fn upsert_verified_local_content(
        &self,
        content: &MetadataVerifiedLocalContent,
    ) -> Result<()> {
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        Self::upsert_verified_local_content_tx(&tx, content, unix_s())?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn upsert_verified_local_content_tx(
        tx: &rusqlite::Transaction<'_>,
        content: &MetadataVerifiedLocalContent,
        now: i64,
    ) -> Result<()> {
        Self::upsert_verified_local_content_with_origin_tx(
            tx,
            content,
            now,
            crate::transfer_model::AcceptedAichRootOrigin::LocalComputed,
        )
    }

    /// Stock cache acceptance shares geometry/fingerprint admission with native
    /// hashing, but never pretends that Rust read and hashed the imported bytes.
    pub(crate) fn upsert_verified_local_content_with_origin_tx(
        tx: &rusqlite::Transaction<'_>,
        content: &MetadataVerifiedLocalContent,
        now: i64,
        origin: crate::transfer_model::AcceptedAichRootOrigin,
    ) -> Result<()> {
        let evidence = crate::NativeFileIdentityEvidence::new(
            content.fingerprint.identity,
            content.secondary_identity,
        )?;
        crate::delivery_exclusion_store::ensure_evidence_not_excluded(tx, evidence)?;
        crate::delivery_exclusion_store::ensure_not_excluded(tx, &content.path)?;
        ensure!(
            matches!(
                origin,
                crate::transfer_model::AcceptedAichRootOrigin::LocalComputed
                    | crate::transfer_model::AcceptedAichRootOrigin::StockImport
            ),
            "invalid local AICH origin"
        );
        ensure!(
            content.path.is_absolute(),
            "local file path must be absolute"
        );
        ensure!(
            content.file_size > 0 && content.part_size > 0,
            "local content geometry is invalid"
        );
        ensure!(
            content.file_size == content.fingerprint.size_bytes,
            "local content fingerprint size differs"
        );
        ensure!(
            !content.display_name.trim().is_empty(),
            "local content name is empty"
        );
        let hash = decode_fixed_hex(&content.file_hash, 16, "ED2K hash")?;
        let aich_root = content
            .aich_root
            .as_deref()
            .map(|root| decode_fixed_hex(root, 20, "AICH root"))
            .transpose()?;
        let size = i64::try_from(content.file_size)?;
        let part_size = i64::try_from(content.part_size)?;
        let part_count = i64::try_from(content.md4_hashset.len())?;
        crate::content_identity::check_accepted_identity(tx, &hash, size, aich_root.as_deref())?;
        let md4_hashset = decode_hashset::<16>(&content.md4_hashset, "MD4 part hash")?;
        let aich_hashset = decode_hashset::<20>(&content.aich_hashset, "AICH part hash")?;
        // A stock exchange can supply a manual tier with the automatic flag set.
        let upload_priority = if content.auto_upload_priority {
            UploadPriority::Auto
        } else {
            content
                .upload_priority
                .parse()
                .map_err(anyhow::Error::msg)?
        };
        tx.execute(
            "INSERT INTO known_files(
                ed2k_hash, size_bytes, display_name, aich_root, aich_root_origin,
                first_seen_at_s, last_seen_at_s, updated_at_s,
                upload_priority, comment, rating
             ) VALUES (?1, ?2, ?3, ?4, ?6, ?5, ?5, ?5, ?7, ?8, ?9)
             ON CONFLICT(ed2k_hash) DO UPDATE SET
                 display_name = CASE
                    WHEN EXISTS(SELECT 1 FROM library_files WHERE known_file_id=known_files.id)
                    THEN known_files.display_name ELSE excluded.display_name END,
                 upload_priority = CASE WHEN EXISTS(SELECT 1 FROM library_files WHERE known_file_id=known_files.id) THEN known_files.upload_priority ELSE excluded.upload_priority END,
                 comment = CASE WHEN EXISTS(SELECT 1 FROM library_files WHERE known_file_id=known_files.id) THEN known_files.comment ELSE excluded.comment END,
                 rating = CASE WHEN EXISTS(SELECT 1 FROM library_files WHERE known_file_id=known_files.id) THEN known_files.rating ELSE excluded.rating END,
                 size_bytes = excluded.size_bytes,
                 aich_root = coalesce(excluded.aich_root, known_files.aich_root),
                 aich_root_origin = CASE
                    WHEN excluded.aich_root IS NULL THEN known_files.aich_root_origin
                    WHEN known_files.aich_root_origin = 'local_computed' THEN known_files.aich_root_origin
                    ELSE excluded.aich_root_origin END,
                last_seen_at_s = excluded.last_seen_at_s,
                updated_at_s = excluded.updated_at_s",
            params![hash, size, content.display_name, aich_root, now, aich_root.as_ref().map(|_| origin), upload_priority.as_str(), content.comment, content.rating],
        )?;
        let (known_file_id, stored_size): (i64, i64) = tx.query_row(
            "SELECT id, size_bytes FROM known_files WHERE ed2k_hash = ?1",
            params![hash],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        ensure!(
            stored_size == size,
            MetadataContentConflict("ED2K identity has conflicting file size")
        );
        crate::transfer_store::reconcile_transfer_aich_authority_tx(tx, known_file_id)?;
        let inserted = tx.execute(
            "INSERT INTO verified_local_content(
                known_file_id, display_name, part_size_bytes, part_count, aich_root_verified
             ) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(known_file_id) DO NOTHING",
            params![
                known_file_id,
                content.display_name,
                part_size,
                part_count,
                aich_root.is_some(),
            ],
        )?;
        let mut write_aich = inserted != 0;
        if inserted == 0 {
            let (stored_part_size, stored_part_count, aich_root_verified): (i64, i64, bool) = tx
                .query_row(
                "SELECT part_size_bytes, part_count, aich_root_verified FROM verified_local_content
                     WHERE known_file_id = ?1",
                params![known_file_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )?;
            ensure!(
                stored_part_size == part_size && stored_part_count == part_count,
                MetadataContentConflict(
                    "ED2K identity has conflicting verified local content geometry"
                )
            );
            let (_, md4_matches) = compare_stored_hashes(
                &mut tx
                    .prepare_cached(
                        "SELECT md4_hash FROM verified_local_md4_hashes
                     WHERE known_file_id = ?1 ORDER BY part_index",
                    )?
                    .query(params![known_file_id])?,
                &md4_hashset,
            )?;
            let (stored_aich_count, aich_matches) = compare_stored_hashes(
                &mut tx
                    .prepare_cached(
                        "SELECT aich_hash FROM verified_local_aich_hashes
                     WHERE known_file_id = ?1 ORDER BY part_index",
                    )?
                    .query(params![known_file_id])?,
                &aich_hashset,
            )?;
            ensure!(
                md4_matches && (stored_aich_count == 0 || aich_hashset.is_empty() || aich_matches),
                MetadataContentConflict("ED2K identity has conflicting verified local hashsets")
            );
            // WHY: optional AICH data can be absent from a stock record. Missing
            // data is not a conflict and must not erase a richer cached hashset.
            write_aich = stored_aich_count == 0 && !aich_hashset.is_empty();
            if !aich_root_verified && aich_root.is_some() {
                tx.execute(
                    "UPDATE verified_local_content SET aich_root_verified = 1 WHERE known_file_id = ?1",
                    params![known_file_id],
                )?;
            }
        }
        tx.execute(
            "INSERT INTO known_file_origins(
                known_file_id, origin, size_bytes, first_seen_at_s, last_seen_at_s
             ) VALUES (?1, 'local_share', ?2, ?3, ?3)
             ON CONFLICT(known_file_id, origin) DO UPDATE SET
                last_seen_at_s = excluded.last_seen_at_s",
            params![known_file_id, size, now],
        )?;
        if inserted != 0 {
            for (part_index, part_hash) in md4_hashset.iter().enumerate() {
                tx.execute(
                    "INSERT INTO verified_local_md4_hashes(known_file_id, part_index, md4_hash) VALUES (?1, ?2, ?3)",
                    params![known_file_id, i64::try_from(part_index)?, part_hash.as_slice()],
                )?;
            }
        }
        if write_aich {
            for (part_index, part_hash) in aich_hashset.iter().enumerate() {
                tx.execute(
                    "INSERT INTO verified_local_aich_hashes(known_file_id, part_index, aich_hash) VALUES (?1, ?2, ?3)",
                    params![known_file_id, i64::try_from(part_index)?, part_hash.as_slice()],
                )?;
            }
        }
        let path_id = upsert_local_path(tx, &content.path)?;
        // Clear stale scan failures atomically with verified path admission.
        tx.execute(
            "DELETE FROM shared_file_scan_failures WHERE path_id = ?1",
            params![path_id],
        )?;
        tx.execute(
            "INSERT INTO local_file_instances(
                path_id, known_file_id, size_bytes, native_identity,
                verified_fingerprint, verified_at_s, secondary_identity
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(path_id) DO UPDATE SET
                known_file_id = excluded.known_file_id,
                size_bytes = excluded.size_bytes,
                native_identity = excluded.native_identity,
                verified_fingerprint = excluded.verified_fingerprint,
                verified_at_s = excluded.verified_at_s,
                secondary_identity = excluded.secondary_identity",
            params![
                path_id,
                known_file_id,
                size,
                content.fingerprint.identity.storage_bytes(),
                content.fingerprint.storage_bytes(),
                now,
                content
                    .secondary_identity
                    .map(|identity| identity.storage_bytes())
            ],
        )?;
        Ok(())
    }

    /// Cache a content identity after the file bytes have been verified.
    /// This record alone never authorizes serving or publication.
    pub fn upsert_local_file_instance(
        &self,
        path: &Path,
        file_hash: &str,
        fingerprint: &NativeFileFingerprint,
        evidence: crate::NativeFileIdentityEvidence,
    ) -> Result<()> {
        evidence.validate_fingerprint(fingerprint)?;
        ensure!(path.is_absolute(), "local file path must be absolute");
        let hash = decode_fixed_hex(file_hash, 16, "ED2K hash")?;
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        crate::delivery_exclusion_store::ensure_evidence_not_excluded(&tx, evidence)?;
        crate::delivery_exclusion_store::ensure_not_excluded(&tx, path)?;
        let (known_file_id, known_size): (i64, i64) = tx
            .query_row(
                "SELECT id, size_bytes FROM known_files WHERE ed2k_hash = ?1",
                params![hash],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .with_context(|| "verified content is absent from known_files")?;
        ensure!(
            known_size >= 0 && u64::try_from(known_size)? == fingerprint.size_bytes,
            "verified local file size differs from known content"
        );
        let path_id = upsert_local_path(&tx, path)?;
        // Clear stale scan failures atomically with verified path admission.
        tx.execute(
            "DELETE FROM shared_file_scan_failures WHERE path_id = ?1",
            params![path_id],
        )?;
        tx.execute(
            "INSERT INTO local_file_instances(path_id, known_file_id, size_bytes, native_identity, verified_fingerprint, verified_at_s, secondary_identity)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(path_id) DO UPDATE SET
                 known_file_id = excluded.known_file_id,
                 size_bytes = excluded.size_bytes,
                 native_identity = excluded.native_identity,
                 verified_fingerprint = excluded.verified_fingerprint,
                 verified_at_s = excluded.verified_at_s, secondary_identity = excluded.secondary_identity",
            params![path_id, known_file_id, known_size, fingerprint.identity.storage_bytes(), fingerprint.storage_bytes(), unix_s(),evidence.secondary().map(|identity|identity.storage_bytes())],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Return a verified cache entry for an exact native path, including one
    /// currently absent from disk. The caller must stat and compare before use.
    pub fn local_file_instance(&self, path: &Path) -> Result<Option<MetadataLocalFileInstance>> {
        let native = NativePath::from(path);
        self.connection()?
            .query_row(
                "SELECT local_paths.platform, local_paths.native_path,
                        lower(hex(known_files.ed2k_hash)), local_file_instances.size_bytes,
                        local_file_instances.verified_fingerprint,local_file_instances.secondary_identity
                 FROM local_file_instances
                 JOIN local_paths ON local_paths.id = local_file_instances.path_id
                 JOIN known_files ON known_files.id = local_file_instances.known_file_id
                 WHERE local_paths.platform = ?1 AND local_paths.native_path = ?2",
                params![NativePath::platform(), native.storage_bytes()],
                local_instance_from_row,
            )
            .optional()
            .map_err(Into::into)
    }

    /// Capture only numeric path IDs and binary hashes for missing-source counts.
    /// No native paths, fingerprints or geometry are retained in this snapshot.
    pub fn local_reload_identities(&self) -> Result<Vec<(i64, [u8; 16])>> {
        let conn = self.connection()?;
        let mut statement = conn.prepare(
            "SELECT local_file_instances.path_id,known_files.ed2k_hash
             FROM local_file_instances
             JOIN known_files ON known_files.id=local_file_instances.known_file_id",
        )?;
        let mut rows = statement.query([])?;
        let mut identities = Vec::new();
        while let Some(row) = rows.next()? {
            let hash = row
                .get_ref(1)?
                .as_blob()?
                .try_into()
                .context("stored ED2K hash must contain 16 bytes")?;
            identities.push((row.get(0)?, hash));
        }
        Ok(identities)
    }

    /// Read one persisted native fingerprint through the unique path index.
    /// Root membership remains independent; the scan establishes current intent.
    pub fn local_reload_entry(&self, path: &Path) -> Result<Option<MetadataLocalReloadEntry>> {
        let native = NativePath::from(path);
        let conn = self.connection()?;
        let mut statement = conn.prepare_cached(LOCAL_RELOAD_ENTRY_SQL)?;
        let mut rows = statement.query(params![NativePath::platform(), native.storage_bytes()])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        Ok(Some(MetadataLocalReloadEntry {
            path_id: row.get(0)?,
            file_hash: row
                .get_ref(1)?
                .as_blob()?
                .try_into()
                .context("stored ED2K hash must contain 16 bytes")?,
            source_fingerprint: NativeFileFingerprint::from_storage_bytes(
                row.get_ref(2)?.as_blob()?,
            )
            .context("invalid persisted native fingerprint")?,
        }))
    }

    /// Look up cached paths for an exact native fingerprint. A page with no
    /// matches may still have a continuation. Cached paths do not grant sharing.
    pub fn local_identity_alias_page(
        &self,
        current: &NativeFileFingerprint,
        after: i64,
    ) -> Result<LocalAliasPage> {
        self.local_alias_page(
            IDENTITY_ALIAS_PAGE_SQL,
            params![
                current.identity.storage_bytes(),
                i64::try_from(current.size_bytes)
                    .context("local file exceeds SQLite size range")?,
                after,
                ALIAS_PAGE_ROWS
            ],
            Some(current),
        )
    }

    /// Return one path-ID page of remembered copies, including withdrawn paths.
    /// The watcher must still check its current tracking and the filesystem.
    pub fn local_content_alias_page(&self, hash: &str, after: i64) -> Result<LocalAliasPage> {
        let hash = decode_fixed_hex(hash, 16, "ED2K hash")?;
        self.local_alias_page(
            CONTENT_ALIAS_PAGE_SQL,
            params![hash, after, ALIAS_PAGE_ROWS],
            None,
        )
    }

    fn local_alias_page(
        &self,
        sql: &str,
        bindings: impl rusqlite::Params,
        current: Option<&NativeFileFingerprint>,
    ) -> Result<LocalAliasPage> {
        let conn = self.connection()?;
        let mut statement = conn.prepare_cached(sql)?;
        let mut rows = statement.query(bindings)?;
        let mut paths = Vec::new();
        let mut next = None;
        for position in 1..=ALIAS_PAGE_ROWS {
            let Some(row) = rows.next()? else { break };
            // WHY: Even a full page of stale fingerprints must advance without
            // retaining the connection while another page is inspected.
            if position == ALIAS_PAGE_ROWS {
                next = Some(row.get(0)?);
            }
            if row.get_ref(1)?.as_str()? != NativePath::platform() {
                continue;
            }
            if let Some(current) = current {
                let stored = NativeFileFingerprint::from_storage_bytes(row.get_ref(4)?.as_blob()?)
                    .context("invalid persisted native fingerprint")?;
                if !stored.safely_matches(current) {
                    continue;
                }
            }
            ensure!(
                row.get_ref(2)?.as_blob()?.len() <= NativePath::STORAGE_BYTE_LIMIT,
                "shared alias exceeds native path budget"
            );
            paths.push((path_from_row(row, 1, 2)?, row.get(3)?));
        }
        Ok((paths, next))
    }

    /// Find a verified prior path after a rename or hard link. A matching
    /// native identity alone is insufficient: the full safe fingerprint must
    /// match, and conflicting remembered content identities force a rehash.
    pub fn reusable_local_file_by_identity(
        &self,
        current: &NativeFileFingerprint,
    ) -> Result<Option<MetadataLocalFileInstance>> {
        let size =
            i64::try_from(current.size_bytes).context("local file exceeds SQLite size range")?;
        let conn = self.connection()?;
        let mut statement = conn.prepare(
            "SELECT local_paths.platform, local_paths.native_path,
                    lower(hex(known_files.ed2k_hash)), local_file_instances.size_bytes,
                    local_file_instances.verified_fingerprint,local_file_instances.secondary_identity
             FROM local_file_instances
             JOIN local_paths ON local_paths.id = local_file_instances.path_id
             JOIN known_files ON known_files.id = local_file_instances.known_file_id
             WHERE local_file_instances.native_identity = ?1
               AND local_file_instances.size_bytes = ?2
             ORDER BY local_paths.platform, local_paths.native_path",
        )?;
        let rows = statement.query_map(
            params![current.identity.storage_bytes(), size],
            local_instance_from_row,
        )?;
        let mut chosen: Option<MetadataLocalFileInstance> = None;
        for row in rows {
            let candidate = row?;
            if !candidate.verified_fingerprint.safely_matches(current) {
                continue;
            }
            if chosen
                .as_ref()
                .is_some_and(|prior| prior.file_hash != candidate.file_hash)
            {
                return Ok(None);
            }
            if chosen.is_none() {
                chosen = Some(candidate);
            }
        }
        Ok(chosen)
    }

    /// Page distinct complete-file candidates from eligible roots. The first
    /// native path supplies the network name; callers still validate the open
    /// file fingerprint before serving and withdraw stale candidates.
    pub fn active_local_share_page(
        &self,
        after_hash: Option<&str>,
        limit: usize,
    ) -> Result<Vec<MetadataLocalFileInstance>> {
        let after_hash = after_hash
            .map(|hash| decode_fixed_hex(hash, 16, "ED2K hash"))
            .transpose()?;
        let limit = i64::try_from(limit).context("local share page limit exceeds SQLite range")?;
        let conn = self.connection()?;
        let sql = crate::local_catalog::catalog_sql(
            false,
            false,
            crate::local_catalog::CatalogProjection::Instance,
        );
        let mut statement = conn.prepare(&sql)?;
        let rows = statement.query_map(
            params![limit, after_hash.unwrap_or_default()],
            local_instance_from_row,
        )?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(Into::into)
    }

    /// Select a remaining name after a monitored link disappears. A hard-link
    /// count change can invalidate the previous fingerprint. This is a recheck
    /// candidate only, never permission to read or advertise a changed file.
    pub fn active_local_link_by_hash(
        &self,
        file_hash: &str,
        previous: &NativeFileFingerprint,
    ) -> Result<Option<MetadataLocalFileInstance>> {
        let hash = decode_fixed_hex(file_hash, 16, "ED2K hash")?;
        let size =
            i64::try_from(previous.size_bytes).context("local file exceeds SQLite size range")?;
        let conn = self.connection()?;
        let mut stmt = conn.prepare_cached(ACTIVE_LOCAL_LINK_SQL)?;
        stmt.query_row(
            params![
                previous.identity.storage_bytes(),
                size,
                hash,
                NativePath::platform()
            ],
            local_instance_from_row,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Resolve one currently eligible complete-file path for upload. The
    /// caller must validate this fingerprint against the opened file handle.
    pub fn active_local_file_by_hash(
        &self,
        file_hash: &str,
    ) -> Result<Option<MetadataLocalFileInstance>> {
        let hash = decode_fixed_hex(file_hash, 16, "ED2K hash")?;
        self.connection()?
            .query_row(
                concat!("SELECT local_paths.platform, local_paths.native_path,
                        lower(hex(known_files.ed2k_hash)), local_file_instances.size_bytes,
                        local_file_instances.verified_fingerprint,local_file_instances.secondary_identity
                 FROM local_file_instances
                 JOIN local_paths ON local_paths.id = local_file_instances.path_id
                 JOIN known_files ON known_files.id = local_file_instances.known_file_id
                 JOIN shared_file_memberships ON shared_file_memberships.path_id = local_file_instances.path_id
                 JOIN shared_directory_roots ON shared_directory_roots.id = shared_file_memberships.root_id
                 WHERE known_files.ed2k_hash = ?1 AND ", crate::local_catalog::unexcluded_identity_sql!("local_file_instances"), "
                   AND shared_file_memberships.removed_at_s IS NULL
                   AND shared_directory_roots.enabled = 1
                   AND shared_directory_roots.deleted_at_s IS NULL
                   AND shared_directory_roots.accessible = 1
                   AND shared_directory_roots.shareable = 1
                 ORDER BY local_paths.platform, local_paths.native_path LIMIT 1"),
                params![hash],
                local_instance_from_row,
            )
            .optional()
            .map_err(Into::into)
    }

    /// Read hashsets and the first eligible verified path without consulting
    /// download jobs. Used to hydrate complete-file protocol responses.
    pub fn active_local_content_by_hash(
        &self,
        file_hash: &str,
    ) -> Result<Option<MetadataVerifiedLocalContent>> {
        let Some(instance) = self.active_local_file_by_hash(file_hash)? else {
            return Ok(None);
        };
        self.verified_local_content_for_instance(instance).map(Some)
    }

    /// Hydrate known content for an already selected instance without sorting all copies.
    pub fn verified_local_content_for_instance(
        &self,
        instance: MetadataLocalFileInstance,
    ) -> Result<MetadataVerifiedLocalContent> {
        let file_hash = &instance.file_hash;
        let hash = decode_fixed_hex(file_hash, 16, "ED2K hash")?;
        let conn = self.connection()?;
        let (name, size, part_size, aich_root, priority, auto_priority, comment, rating):
            (String, i64, i64, Option<String>, String, bool, String, u8) = conn
            .query_row(
            "SELECT verified_local_content.display_name, known_files.size_bytes,
                    verified_local_content.part_size_bytes,
                    CASE WHEN verified_local_content.aich_root_verified THEN lower(hex(known_files.aich_root)) END,
                    known_files.upload_priority,
                    (known_files.upload_priority = 'auto'),
                    known_files.comment, known_files.rating
                 FROM known_files
                 JOIN verified_local_content ON verified_local_content.known_file_id = known_files.id
                 WHERE known_files.ed2k_hash = ?1",
            params![hash],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?, row.get(5)?, row.get(6)?, row.get(7)?)),
        )?;
        ensure!(
            size >= 0 && u64::try_from(size)? == instance.file_size,
            "active local file size differs from known content"
        );
        let mut md4_stmt = conn.prepare(
            "SELECT lower(hex(verified_local_md4_hashes.md4_hash))
             FROM verified_local_md4_hashes JOIN known_files ON known_files.id = verified_local_md4_hashes.known_file_id
             WHERE known_files.ed2k_hash = ?1 ORDER BY part_index",
        )?;
        let md4_hashset = md4_stmt
            .query_map(params![hash], |row| row.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut aich_stmt = conn.prepare(
            "SELECT lower(hex(verified_local_aich_hashes.aich_hash))
             FROM verified_local_aich_hashes JOIN known_files ON known_files.id = verified_local_aich_hashes.known_file_id
             WHERE known_files.ed2k_hash = ?1 ORDER BY part_index",
        )?;
        let aich_hashset = aich_stmt
            .query_map(params![hash], |row| row.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(MetadataVerifiedLocalContent {
            secondary_identity: instance.secondary_identity,
            file_hash: instance.file_hash,
            display_name: name,
            file_size: instance.file_size,
            part_size: u64::try_from(part_size)?,
            md4_hashset,
            aich_root,
            aich_hashset,
            path: instance.path,
            fingerprint: instance.verified_fingerprint,
            upload_priority: priority,
            auto_upload_priority: auto_priority,
            comment,
            rating,
        })
    }
}

pub(crate) fn local_share_from_catalog(
    entry: MetadataTransferCatalogEntry,
) -> Result<MetadataLocalShareEntry> {
    let path = entry
        .media_path
        .context("active local catalog entry has no path")?;
    Ok(MetadataLocalShareEntry {
        file_hash: entry.file_hash,
        display_name: entry.display_name,
        file_size: entry.file_size,
        part_count: entry.part_count,
        path,
        aich_root: entry.aich_root,
        upload_priority: entry.upload_priority,
        auto_upload_priority: entry.auto_upload_priority,
        all_time_uploaded_bytes: entry.all_time_uploaded_bytes,
        all_time_upload_requests: entry.all_time_upload_requests,
        all_time_upload_accepts: entry.all_time_upload_accepts,
        comment: entry.comment,
        rating: entry.rating,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NativeFileIdentity, NativeFileTimestamp};

    fn fingerprint(inode_number: u64) -> NativeFileFingerprint {
        NativeFileFingerprint {
            identity: NativeFileIdentity::Unix {
                device_id: 7,
                inode_number,
            },
            size_bytes: 32,
            modified: NativeFileTimestamp::new(1_700_000_000, 123_456_789).unwrap(),
            changed: Some(NativeFileTimestamp::new(1_700_000_001, 234_567_890).unwrap()),
        }
    }

    #[test]
    fn alias_pages_seek_past_stale_fingerprints_without_visiting_other_content() {
        let store = MetadataStore::in_memory().unwrap();
        let hash = "00112233445566778899aabbccddeeff";
        let other = "ffeeddccbbaa99887766554433221100";
        for value in [hash, other] {
            store
                .connection()
                .unwrap()
                .execute(
                    "INSERT INTO known_files(ed2k_hash,size_bytes,display_name,
                 first_seen_at_s,last_seen_at_s,updated_at_s) VALUES (?1,32,'Sample.bin',1,1,1)",
                    params![decode_fixed_hex(value, 16, "ED2K hash").unwrap()],
                )
                .unwrap();
        }
        let root = std::env::temp_dir();
        let remember = |name: &str, hash: &str, file: &NativeFileFingerprint| {
            store
                .upsert_local_file_instance(
                    &root.join(name),
                    hash,
                    file,
                    crate::NativeFileIdentityEvidence::new(file.identity, None).unwrap(),
                )
                .unwrap();
        };
        let current = fingerprint(1);
        let mut stale = current.clone();
        stale.changed = None;
        for i in 0..ALIAS_PAGE_ROWS {
            remember(&format!("old-{i}.bin"), hash, &stale);
            remember(&format!("other-{i}.bin"), other, &fingerprint(2));
        }
        remember("current.bin", hash, &current);
        let (identities, next) = store.local_identity_alias_page(&current, i64::MIN).unwrap();
        assert!(identities.is_empty());
        let after = next.unwrap();
        let (copies, cursor) = store.local_content_alias_page(hash, i64::MIN).unwrap();
        assert_eq!(copies.len(), usize::from(ALIAS_PAGE_ROWS));
        assert!(copies.iter().all(|(_, value)| value == hash));
        assert_eq!(cursor, next);
        let last = (vec![(root.join("current.bin"), hash.to_owned())], None);
        assert_eq!(
            store.local_identity_alias_page(&current, after).unwrap(),
            last
        );
        assert_eq!(store.local_content_alias_page(hash, after).unwrap(), last);

        let identity = current.identity.storage_bytes();
        let raw = decode_fixed_hex(hash, 16, "ED2K hash").unwrap();
        let conn = store.connection().unwrap();
        for (sql, args, index, seek) in [
            (
                ACTIVE_LOCAL_LINK_SQL,
                params![identity, 32, raw, NativePath::platform()],
                "local_file_instances_identity_idx",
                "native_identity=? AND size_bytes=?",
            ),
            (
                IDENTITY_ALIAS_PAGE_SQL,
                params![
                    identity,
                    i64::try_from(current.size_bytes).unwrap(),
                    after,
                    ALIAS_PAGE_ROWS
                ],
                "local_file_instances_identity_idx",
                "rowid>?",
            ),
            (
                CONTENT_ALIAS_PAGE_SQL,
                params![raw, after, ALIAS_PAGE_ROWS],
                "local_file_instances_content_idx",
                "rowid>?",
            ),
        ] {
            let plan = conn
                .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
                .unwrap()
                .query_map(args, |row| row.get::<_, String>(3))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            assert!(
                plan.iter()
                    .any(|step| step.contains(index) && step.contains(seek)),
                "{plan:?}"
            );
            assert!(
                !plan
                    .iter()
                    .any(|step| step.starts_with("SCAN ") || step.contains("TEMP B-TREE")),
                "{plan:?}"
            );
        }
    }

    #[test]
    fn verified_path_cache_needs_no_transfer_and_retains_identity() {
        let before = crate::store::unix_s();
        let store = MetadataStore::in_memory().unwrap();
        let hash = "00112233445566778899aabbccddeeff";
        store
            .connection()
            .unwrap()
            .execute(
                "INSERT INTO known_files(ed2k_hash, size_bytes, display_name,
                first_seen_at_s, last_seen_at_s, updated_at_s)
             VALUES (?1, 32, 'Sample.bin', 1, 1, 1)",
                params![decode_fixed_hex(hash, 16, "ED2K hash").unwrap()],
            )
            .unwrap();
        let path = std::env::temp_dir().join("emulebb-verified-library-sample.bin");
        let first = fingerprint(11);
        store
            .upsert_local_file_instance(
                &path,
                hash,
                &first,
                crate::NativeFileIdentityEvidence::new(first.identity, None).unwrap(),
            )
            .unwrap();
        assert_eq!(
            store
                .connection()
                .unwrap()
                .query_row("SELECT count(*) FROM download_jobs", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            store.local_file_instance(&path).unwrap(),
            Some(MetadataLocalFileInstance {
                secondary_identity: None,
                path: path.clone(),
                file_hash: hash.to_string(),
                file_size: 32,
                verified_fingerprint: first,
            })
        );
        let verified_at: i64 = store
            .connection()
            .unwrap()
            .query_row(
                "SELECT verified_at_s FROM local_file_instances",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!((before..=crate::store::unix_s()).contains(&verified_at));
        let changed = fingerprint(12);
        store
            .upsert_local_file_instance(
                &path,
                hash,
                &changed,
                crate::NativeFileIdentityEvidence::new(changed.identity, None).unwrap(),
            )
            .unwrap();
        assert_eq!(
            store
                .local_file_instance(&path)
                .unwrap()
                .unwrap()
                .verified_fingerprint,
            changed
        );
        assert!(
            store
                .upsert_local_file_instance(
                    &path,
                    hash,
                    &NativeFileFingerprint {
                        size_bytes: 31,
                        ..changed
                    },
                    crate::NativeFileIdentityEvidence::new(
                        NativeFileFingerprint {
                            size_bytes: 31,
                            ..changed
                        }
                        .identity,
                        None
                    )
                    .unwrap()
                )
                .is_err()
        );
        assert_eq!(
            store
                .reusable_local_file_by_identity(&changed)
                .unwrap()
                .unwrap()
                .file_hash,
            hash
        );
        assert!(
            store
                .reusable_local_file_by_identity(&fingerprint(13))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn verified_content_writes_hashsets_and_paths_without_download_rows() {
        let mut store = MetadataStore::in_memory().unwrap();
        let first_path = std::env::temp_dir().join("emulebb-local-content-first.bin");
        let second_path = std::env::temp_dir().join("emulebb-local-content-second.bin");
        let mut content = MetadataVerifiedLocalContent {
            secondary_identity: None,
            file_hash: "00112233445566778899aabbccddeeff".to_string(),
            display_name: "First.bin".to_string(),
            file_size: 32,
            part_size: 32,
            md4_hashset: vec!["11111111111111111111111111111111".to_string()],
            aich_root: Some("2222222222222222222222222222222222222222".to_string()),
            aich_hashset: vec!["3333333333333333333333333333333333333333".to_string()],
            path: first_path.clone(),
            fingerprint: fingerprint(41),
            upload_priority: "normal".to_string(),
            auto_upload_priority: false,
            comment: String::new(),
            rating: 0,
        };
        store
            .upsert_indexed_file(
                &crate::MetadataIndexedFile {
                    ed2k_hash: content.file_hash.clone(),
                    name: "Remote.bin".into(),
                    size_bytes: content.file_size,
                    content_type: String::new(),
                    availability_score: 0,
                },
                crate::MetadataIndexedFileOrigin::PassiveCache,
            )
            .unwrap();
        store.upsert_verified_local_content(&content).unwrap();
        content.path = second_path.clone();
        content.display_name = "Second.bin".to_string();
        content.fingerprint = fingerprint(42);
        store.upsert_verified_local_content(&content).unwrap();
        let conn = store.connection().unwrap();
        let (name, download_jobs, md4, aich, paths): (String, i64, i64, i64, i64) = conn
            .query_row(
                "SELECT known_files.display_name,
                (SELECT count(*) FROM download_jobs),
                (SELECT count(*) FROM verified_local_md4_hashes),
                (SELECT count(*) FROM verified_local_aich_hashes),
                (SELECT count(*) FROM local_file_instances)
             FROM known_files WHERE ed2k_hash = ?1",
                params![decode_fixed_hex(&content.file_hash, 16, "ED2K hash").unwrap()],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            (name.as_str(), download_jobs, md4, aich, paths),
            ("First.bin", 0, 1, 1, 2)
        );
        drop(conn);
        assert!(
            store
                .active_local_content_by_hash(&content.file_hash)
                .unwrap()
                .is_none()
        );
        let root = std::env::temp_dir();
        store
            .replace_shared_directory_roots(&[crate::MetadataSharedDirectoryRoot {
                path: root.to_path_buf(),
                watch_enabled: false,
                monitor_owned: false,
                shareable: true,
                accessible: true,
            }])
            .unwrap();
        store
            .replace_root_memberships(
                &root,
                &store.shared_root_scan_watermark(&root).unwrap(),
                &[
                    (
                        first_path.clone(),
                        "emulebb-local-content-first.bin".into(),
                        fingerprint(41),
                    ),
                    (
                        second_path.clone(),
                        "emulebb-local-content-second.bin".into(),
                        fingerprint(42),
                    ),
                ],
            )
            .unwrap();
        let active = store
            .active_local_content_by_hash(&content.file_hash)
            .unwrap()
            .unwrap();
        assert_eq!(active.display_name, "First.bin");
        assert_eq!(active.md4_hashset, content.md4_hashset);
        assert_eq!(active.aich_hashset, content.aich_hashset);
    }

    #[test]
    fn optional_aich_enriches_cached_content_without_losing_richer_hashsets() {
        let store = MetadataStore::in_memory().unwrap();
        let mut native = fingerprint(41);
        native.size_bytes = 9_728_001;
        let mut content = MetadataVerifiedLocalContent {
            secondary_identity: None,
            file_hash: "11".repeat(16),
            display_name: "Sample.bin".to_string(),
            file_size: native.size_bytes,
            part_size: 9_728_000,
            md4_hashset: vec!["22".repeat(16), "33".repeat(16)],
            aich_root: None,
            aich_hashset: Vec::new(),
            path: std::env::temp_dir().join("stock-sample-first.bin"),
            fingerprint: native,
            upload_priority: "normal".to_string(),
            auto_upload_priority: false,
            comment: String::new(),
            rating: 0,
        };
        store.upsert_verified_local_content(&content).unwrap();
        store
            .connection()
            .unwrap()
            .execute(
                "UPDATE known_files SET aich_root = ?1, aich_root_origin = 'operator_link'
             WHERE id = (SELECT known_file_id FROM verified_local_content)",
                [[0x44u8; 20].as_slice()],
            )
            .unwrap();
        assert!(!store.has_live_aich_content(&[0x44; 20], 9_728_001).unwrap());
        content.path = std::env::temp_dir().join("stock-sample-richer.bin");
        content.aich_root = Some("44".repeat(20));
        content.aich_hashset = vec!["55".repeat(20), "66".repeat(20)];
        store.upsert_verified_local_content(&content).unwrap();
        content.path = std::env::temp_dir().join("stock-sample-no-aich.bin");
        content.aich_root = None;
        content.aich_hashset.clear();
        store.upsert_verified_local_content(&content).unwrap();
        let (root, parts, paths): (String, i64, i64) = store
            .connection()
            .unwrap()
            .query_row(
                "SELECT CASE WHEN c.aich_root_verified THEN lower(hex(f.aich_root)) END,
                (SELECT count(*) FROM verified_local_aich_hashes),
                (SELECT count(*) FROM local_file_instances)
             FROM verified_local_content c JOIN known_files f ON f.id = c.known_file_id",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert!(store.has_live_aich_content(&[0x44; 20], 9_728_001).unwrap());
        assert_eq!(root, "44".repeat(20));
        assert_eq!(parts, 2);
        assert_eq!(paths, 3);
    }

    #[test]
    fn same_ed2k_hash_rejects_conflicting_verified_content_without_admitting_path() {
        let store = MetadataStore::in_memory().unwrap();
        let original = MetadataVerifiedLocalContent {
            secondary_identity: None,
            file_hash: "00112233445566778899aabbccddeeff".to_string(),
            display_name: "Original.bin".to_string(),
            file_size: 32,
            part_size: 32,
            md4_hashset: vec!["11".repeat(16)],
            aich_root: Some("22".repeat(20)),
            aich_hashset: vec!["33".repeat(20)],
            path: std::env::temp_dir().join("emulebb-original-content.bin"),
            fingerprint: fingerprint(61),
            upload_priority: "normal".to_string(),
            auto_upload_priority: false,
            comment: String::new(),
            rating: 0,
        };
        store.upsert_verified_local_content(&original).unwrap();
        let mut collision = original.clone();
        collision.path = std::env::temp_dir().join("emulebb-colliding-content.bin");
        collision.fingerprint = fingerprint(62);
        collision.aich_root = Some("44".repeat(20));
        assert!(store.upsert_verified_local_content(&collision).is_err());
        collision.aich_root = original.aich_root.clone();
        collision.aich_hashset = vec!["55".repeat(20)];
        assert!(store.upsert_verified_local_content(&collision).is_err());
        collision.aich_hashset = original.aich_hashset.clone();
        // Streaming comparison must reject both prefix matches and extra rows.
        collision.md4_hashset.clear();
        assert!(store.upsert_verified_local_content(&collision).is_err());
        collision.md4_hashset = vec!["11".repeat(16), "11".repeat(16)];
        assert!(store.upsert_verified_local_content(&collision).is_err());
        collision.md4_hashset = original.md4_hashset.clone();
        collision.aich_hashset.push("33".repeat(20));
        assert!(store.upsert_verified_local_content(&collision).is_err());

        let conn = store.connection().unwrap();
        let (root, part_hash, paths): (String, String, i64) = conn
            .query_row(
                "SELECT CASE WHEN verified_local_content.aich_root_verified THEN lower(hex(known_files.aich_root)) END,
                        lower(hex(verified_local_aich_hashes.aich_hash)),
                        (SELECT count(*) FROM local_file_instances)
                 FROM verified_local_content
                 JOIN known_files ON known_files.id = verified_local_content.known_file_id
                 JOIN verified_local_aich_hashes USING (known_file_id)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(Some(root), original.aich_root);
        assert_eq!(part_hash, original.aich_hashset[0]);
        assert_eq!(paths, 1);
    }

    #[test]
    fn maximum_file_hash_decoding_has_fixed_width_capacity() {
        const PARTS: usize = 28_257;
        let md4 = vec!["12".repeat(16); PARTS];
        let aich = vec!["34".repeat(20); PARTS];
        let decoded_md4 = decode_hashset::<16>(&md4, "MD4 part hash").unwrap();
        let decoded_aich = decode_hashset::<20>(&aich, "AICH part hash").unwrap();
        assert_eq!(decoded_md4.capacity(), PARTS);
        assert_eq!(decoded_aich.capacity(), PARTS);
        assert!(decoded_md4.iter().all(|hash| *hash == [0x12; 16]));
        assert!(decoded_aich.iter().all(|hash| *hash == [0x34; 20]));
        assert_eq!(
            decoded_md4.capacity() * 16 + decoded_aich.capacity() * 20,
            1_017_252
        );
        assert_eq!(
            decode_hashset::<16>(&[format!(" {} ", md4[0])], "MD4").unwrap(),
            vec![[0x12; 16]]
        );
        assert!(decode_hashset::<16>(&["00".into()], "MD4").is_err());
        assert!(decode_hashset::<20>(&["gg".repeat(20)], "AICH").is_err());
    }

    #[test]
    fn streamed_hash_comparison_checks_values_and_both_lengths() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        let mut statement = conn
            .prepare("SELECT x'0102' UNION ALL SELECT x'0304'")
            .unwrap();
        for (expected, matches) in [
            (vec![[1, 2], [3, 4]], true),
            (vec![[1, 2]], false),
            (vec![[1, 2], [3, 4], [5, 6]], false),
            (vec![[1, 2], [3, 5]], false),
            (vec![], false),
        ] {
            assert_eq!(
                compare_stored_hashes(&mut statement.query([]).unwrap(), &expected).unwrap(),
                (2, matches)
            );
        }
        let mut empty = conn.prepare("SELECT x'0102' WHERE 0").unwrap();
        assert_eq!(
            compare_stored_hashes(&mut empty.query([]).unwrap(), &[[1, 2]]).unwrap(),
            (0, false)
        );
    }

    #[test]
    fn shared_file_query_pages_in_path_order_when_hash_order_differs() {
        let mut store = MetadataStore::in_memory().unwrap();
        let root = std::env::temp_dir();
        store
            .replace_shared_directory_roots(&[crate::MetadataSharedDirectoryRoot {
                path: root.to_path_buf(),
                watch_enabled: false,
                monitor_owned: false,
                shareable: true,
                accessible: true,
            }])
            .unwrap();
        let files = [
            ("Zulu.bin", "00000000000000000000000000000001", 51),
            ("Middle.bin", "00000000000000000000000000000002", 52),
            ("Alpha.bin", "00000000000000000000000000000003", 53),
        ];
        let mut members = Vec::new();
        for (name, hash, inode) in files {
            let path = root.join(name);
            store
                .upsert_verified_local_content(&MetadataVerifiedLocalContent {
                    secondary_identity: None,
                    file_hash: hash.to_string(),
                    display_name: name.to_string(),
                    file_size: 32,
                    part_size: 32,
                    md4_hashset: vec![hash.to_string()],
                    aich_root: Some("22".repeat(20)),
                    aich_hashset: vec!["33".repeat(20)],
                    path: path.clone(),
                    fingerprint: fingerprint(inode),
                    upload_priority: "normal".to_string(),
                    auto_upload_priority: false,
                    comment: String::new(),
                    rating: 0,
                })
                .unwrap();
            members.push((path, PathBuf::from(name), fingerprint(inode)));
        }
        store
            .replace_root_memberships(
                &root,
                &store.shared_root_scan_watermark(&root).unwrap(),
                &members,
            )
            .unwrap();
        let first = store
            .query_active_local_share_entries(&MetadataSharedFileQuery {
                limit: 1,
                count_total: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(first.total, 3);
        assert_eq!(first.entries[0].display_name, "Alpha.bin");
        let second = store
            .query_active_local_share_entries(&MetadataSharedFileQuery {
                limit: 1,
                count_total: true,
                after: first.next_cursor,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(second.total, 3);
        assert_eq!(second.entries[0].display_name, "Middle.bin");
        let third = store
            .query_active_local_share_entries(&MetadataSharedFileQuery {
                limit: 1,
                count_total: true,
                after: second.next_cursor,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(third.total, 3);
        assert_eq!(third.entries[0].display_name, "Zulu.bin");
        assert!(third.next_cursor.is_none());
    }
}
