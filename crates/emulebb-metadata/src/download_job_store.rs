//! Admission, explicit latest-job ownership, and bounded job pages.
use crate::{
    DownloadIntent, DownloadJobAdmission, DownloadJobRecord, DownloadJobRequest,
    ED2K_MAX_FILE_SIZE, JobId, JobToken, MetadataContentConflict, MetadataStore, NativePath,
    native_path::{optional_path_from_row, path_from_row},
    store::{decode_fixed_hex, unix_s, upsert_local_path},
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::{Path, PathBuf};

pub(crate) const MAX_JOB_TEXT_BYTES: usize = 65_536;
pub(crate) const MAX_JOB_PATH_BYTES: usize = NativePath::STORAGE_BYTE_LIMIT;
pub(crate) const JOB_PAGE_BYTES: usize = 2 * 1024 * 1024;

/// A job mutation reached commit without a definite receipt.
#[derive(Debug)]
pub struct DownloadJobCommitUncertain;

impl std::fmt::Display for DownloadJobCommitUncertain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("download job commit outcome is uncertain")
    }
}

impl std::error::Error for DownloadJobCommitUncertain {}

pub(crate) fn commit_job_write(tx: rusqlite::Transaction<'_>) -> Result<()> {
    tx.commit().context(DownloadJobCommitUncertain)
}

const RETAINED_TEMP_PATH_NEXT: &str = "SELECT p.id,p.platform,length(p.native_path),
    CASE WHEN length(p.native_path)<=?2 THEN p.native_path END
    FROM local_paths p WHERE p.id=(
        SELECT min(selected_temp_path_id) FROM download_jobs INDEXED BY download_jobs_live_temp_path_idx
        WHERE selected_temp_path_id > ?1 AND selected_temp_path_id IS NOT NULL
            AND internal_storage_retired = 0
    )";

const RETAINED_DESTINATION_NEXT: &str = "SELECT p.id,p.platform,length(p.native_path),
    CASE WHEN length(p.native_path)<=?2 THEN p.native_path END
    FROM local_paths p WHERE p.id=(
        SELECT min(destination_path_id) FROM download_delivery_attempts
            INDEXED BY download_delivery_attempts_destination_path_id_idx
        WHERE destination_path_id > ?1
    )";

const SHARED_PATH_NEXT: &str = "SELECT p.id,p.platform,length(p.native_path),
    CASE WHEN length(p.native_path)<=?2 THEN p.native_path END
    FROM local_paths p WHERE p.id=(
        SELECT min(r.path_id) FROM shared_directory_roots r
        WHERE r.path_id>?1 AND r.deleted_at_s IS NULL AND r.enabled=1
          AND EXISTS (
              SELECT 1 FROM shared_directory_root_origins o
              WHERE o.root_id=r.id AND o.origin IN ('explicit','implicit')
          )
    )";

const CATEGORY_STORAGE: &str = "SELECT length(CAST(c.name AS BLOB)),c.name,
    length(t.native_path),t.platform,CASE WHEN length(t.native_path)<=?1 THEN t.native_path END,
    length(d.native_path),d.platform,CASE WHEN length(d.native_path)<=?1 THEN d.native_path END
    FROM categories c
    LEFT JOIN local_paths t ON t.id=c.temp_path_id
    LEFT JOIN local_paths d ON d.id=c.destination_path_id
    WHERE c.temp_path_id IS NOT NULL OR c.destination_path_id IS NOT NULL
    ORDER BY c.id";

pub struct MetadataStorageInventory {
    pub temp: Vec<PathBuf>,
    pub incoming: Vec<PathBuf>,
    pub categories: Vec<MetadataCategoryStorage>,
    pub shared: Vec<PathBuf>,
}

pub struct MetadataCategoryStorage {
    pub name: String,
    pub temp: Option<PathBuf>,
    pub incoming: Option<PathBuf>,
}

#[derive(Debug)]
pub struct MetadataStorageInventoryTooLarge;

impl std::fmt::Display for MetadataStorageInventoryTooLarge {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("storage inventory exceeds metadata byte allowance")
    }
}

impl std::error::Error for MetadataStorageInventoryTooLarge {}

pub(crate) fn validate_job_path(path: &Path) -> Result<()> {
    ensure!(
        NativePath::fits_storage_byte_limit(path),
        "download path exceeds metadata byte allowance"
    );
    Ok(())
}

fn validate_job_temp_path(path: &Path) -> Result<()> {
    validate_job_path(path)?;
    ensure!(path.is_absolute(), "download temp path must be absolute");
    Ok(())
}

pub(crate) fn bounded_row_bytes(
    row: &rusqlite::Row<'_>,
    lengths: &[(usize, usize, usize)],
) -> rusqlite::Result<usize> {
    let mut bytes = 2048usize;
    for &(column, limit, multiplier) in lengths {
        let length = crate::sql_value::optional_unsigned::<usize>(row, column)?.unwrap_or(0);
        if length > limit {
            return Err(rusqlite::Error::FromSqlConversionFailure(
                column,
                rusqlite::types::Type::Integer,
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "download row exceeds metadata byte allowance",
                )
                .into(),
            ));
        }
        bytes = bytes
            .checked_add(
                length
                    .checked_mul(multiplier)
                    .ok_or(rusqlite::Error::InvalidQuery)?,
            )
            .ok_or(rusqlite::Error::InvalidQuery)?;
    }
    Ok(bytes)
}

/// Decode a fixed UUID directly from SQLite's borrowed bytes. SQLite TEXT
/// length counts characters and stops at NUL, so its CHECK is not a byte cap.
pub(crate) fn bounded_uuid_from_row(
    row: &rusqlite::Row<'_>,
    column: usize,
) -> rusqlite::Result<uuid::Uuid> {
    let value = row.get_ref(column)?.as_str()?;
    if value.len() != 36 {
        return Err(rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Text,
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "job UUID exceeds byte bound",
            )
            .into(),
        ));
    }
    uuid::Uuid::parse_str(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Text,
            Box::new(error),
        )
    })
}

pub(crate) const JOB_COLUMNS: &str = "j.id,j.execution_generation,lower(hex(k.ed2k_hash)),
    CASE WHEN length(CAST(j.display_name AS BLOB))<=65536 THEN j.display_name END,
    k.size_bytes,j.expected_size_bytes,j.category_id,j.intent,p.platform,
    CASE WHEN length(p.native_path)<=65536 THEN p.native_path END,
    j.payload_complete,j.final_rehash_pending,j.delivery_state,j.created_at_s,j.updated_at_s,
    j.finalized_at_s,j.removed_at_s,j.internal_storage_retired,
    length(CAST(j.display_name AS BLOB)),length(p.native_path),
    storage.platform,CASE WHEN length(storage.native_path)<=65536 THEN storage.native_path END,
    j.storage_directory_marker_id,CASE WHEN length(j.storage_directory_identity)<=64 THEN j.storage_directory_identity END,length(storage.native_path),length(j.storage_directory_identity),
    CASE WHEN length(CAST(j.storage_failure_code AS BLOB))<=64 THEN j.storage_failure_code END,
    CASE WHEN length(CAST(j.storage_failure_message AS BLOB))<=4096 THEN j.storage_failure_message END,
    j.storage_failed_at_s,length(CAST(j.storage_failure_code AS BLOB)),length(CAST(j.storage_failure_message AS BLOB)),j.checkpointed_bytes";

pub(crate) fn job_row_bytes(row: &rusqlite::Row<'_>) -> rusqlite::Result<usize> {
    bounded_row_bytes(
        row,
        &[
            (18, MAX_JOB_TEXT_BYTES, 2),
            (19, MAX_JOB_PATH_BYTES, 4),
            (24, MAX_JOB_PATH_BYTES, 4),
            (25, 64, 2),
            (29, 64, 1),
            (30, 4096, 1),
        ],
    )
}

pub(crate) fn row_job(row: &rusqlite::Row<'_>) -> rusqlite::Result<DownloadJobRecord> {
    job_row_bytes(row)?;
    let intent: String = row.get(7)?;
    let delivery: String = row.get(12)?;
    Ok(DownloadJobRecord {
        token: JobToken {
            job_id: row.get(0)?,
            generation: crate::sql_value::unsigned(row, 1)?,
        },
        file_hash: row.get(2)?,
        display_name: row.get(3)?,
        accepted_size_bytes: crate::sql_value::optional_unsigned(row, 4)?,
        expected_size_bytes: crate::sql_value::optional_unsigned(row, 5)?,
        checkpointed_bytes: crate::sql_value::unsigned(row, 31)?,
        category_id: row.get(6)?,
        intent: match intent.as_str() {
            "started" => DownloadIntent::Started,
            "stopped" => DownloadIntent::Stopped,
            _ => return Err(rusqlite::Error::InvalidQuery),
        },
        selected_temp: optional_path_from_row(row, 8, 9)?,
        storage: optional_path_from_row(row, 20, 21)?
            .map(|path| {
                let marker_id = bounded_uuid_from_row(row, 22)?;
                let identity = row
                    .get::<_, Option<Vec<u8>>>(23)?
                    .map(|bytes| {
                        crate::NativeFileIdentity::from_storage_bytes(&bytes)
                            .ok_or(rusqlite::Error::InvalidQuery)
                    })
                    .transpose()?;
                Ok::<_, rusqlite::Error>(crate::DownloadJobStorage {
                    path,
                    marker_id,
                    identity,
                })
            })
            .transpose()?,
        storage_failure: match (
            row.get_ref(26)?.as_str_or_null()?,
            row.get_ref(27)?.as_str_or_null()?,
            row.get::<_, Option<i64>>(28)?,
        ) {
            (None, None, None) => None,
            (Some(code), Some(message), Some(at)) => Some(
                crate::DownloadJobStorageFailure::new(code, message, at).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        26,
                        rusqlite::types::Type::Text,
                        error.into(),
                    )
                })?,
            ),
            _ => return Err(rusqlite::Error::InvalidQuery),
        },
        payload_verified: row.get::<_, bool>(10)? && !row.get::<_, bool>(11)?,
        delivery_state: match delivery.as_str() {
            "pending" => crate::MetadataTransferDeliveryState::Pending,
            "delivered" => crate::MetadataTransferDeliveryState::Delivered,
            _ => return Err(rusqlite::Error::InvalidQuery),
        },
        created_at_s: row.get(13)?,
        updated_at_s: row.get(14)?,
        finalized_at_s: row.get(15)?,
        removed_at_s: row.get(16)?,
        internal_storage_retired: row.get(17)?,
    })
}

const JOB_ROW_SOURCE: &str = "FROM download_jobs j JOIN known_files k ON k.id=j.known_file_id
    LEFT JOIN local_paths p ON p.id=j.selected_temp_path_id
    LEFT JOIN local_paths storage ON storage.id=j.storage_path_id";

pub(crate) fn read_job(conn: &Connection, id: JobId) -> Result<Option<DownloadJobRecord>> {
    let sql = format!("SELECT {JOB_COLUMNS} {JOB_ROW_SOURCE} WHERE j.id=?1");
    Ok(conn.query_row(&sql, [id], row_job).optional()?)
}

fn charge_storage_row(bytes: &mut usize, charge: usize) -> Result<()> {
    *bytes += charge;
    ensure!(
        *bytes <= MetadataStore::STORAGE_INVENTORY_BYTES,
        MetadataStorageInventoryTooLarge
    );
    Ok(())
}

fn read_storage_paths(
    conn: &Connection,
    sql: &str,
    path_limit: usize,
    bytes: &mut usize,
) -> Result<Vec<PathBuf>> {
    let mut next = conn.prepare_cached(sql)?;
    let mut result = Vec::new();
    let mut last = 0i64;
    // Each index seek skips every owner already represented by the last path.
    loop {
        let mut rows = next.query([last, path_limit as i64])?;
        let Some(row) = rows.next()? else { break };
        charge_storage_row(bytes, bounded_row_bytes(row, &[(2, path_limit, 4)])?)?;
        last = row.get(0)?;
        result.push(path_from_row(row, 1, 3)?);
    }
    Ok(result)
}

fn read_category_storage(
    conn: &Connection,
    bytes: &mut usize,
) -> Result<Vec<MetadataCategoryStorage>> {
    let path_limit = MetadataStore::STORAGE_INVENTORY_BYTES;
    let mut stmt = conn.prepare_cached(CATEGORY_STORAGE)?;
    let mut rows = stmt.query([path_limit as i64])?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        charge_storage_row(
            bytes,
            bounded_row_bytes(row, &[(0, 64, 2), (2, path_limit, 4), (5, path_limit, 4)])?,
        )?;
        result.push(MetadataCategoryStorage {
            name: row.get(1)?,
            temp: optional_path_from_row(row, 3, 4)?,
            incoming: optional_path_from_row(row, 6, 7)?,
        });
    }
    // Sort only admitted rows. SQLite's name sort would retain path rows in
    // a temporary table before the inventory byte limit can stop traversal.
    result.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    Ok(result)
}

impl MetadataStore {
    /// Shared representation and traversal charge for the entire inventory.
    pub const STORAGE_INVENTORY_BYTES: usize = JOB_PAGE_BYTES;

    /// Read assigned paths, delivery journals, categories and active sharing roots
    /// together so Diagnostics can show the roles for one committed state.
    pub fn storage_inventory(&self) -> Result<MetadataStorageInventory> {
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        let mut bytes = 0usize;
        let temp =
            read_storage_paths(&tx, RETAINED_TEMP_PATH_NEXT, MAX_JOB_PATH_BYTES, &mut bytes)?;
        let incoming = read_storage_paths(
            &tx,
            RETAINED_DESTINATION_NEXT,
            MAX_JOB_PATH_BYTES,
            &mut bytes,
        )?;
        let categories = read_category_storage(&tx, &mut bytes)?;
        let shared = read_storage_paths(
            &tx,
            SHARED_PATH_NEXT,
            Self::STORAGE_INVENTORY_BYTES,
            &mut bytes,
        )?;
        Ok(MetadataStorageInventory {
            temp,
            incoming,
            categories,
            shared,
        })
    }

    /// Allocate identity and latest pointer together. An unfinished duplicate
    /// returns unchanged, including intent, name, category, and fixed storage.
    pub fn admit_download_job(&self, request: &DownloadJobRequest) -> Result<DownloadJobAdmission> {
        self.admit_download_job_inner(request, None)
    }

    /// Persistence half of native admission. The filesystem observation cannot
    /// be used after any intervening metadata mutation or root-policy change.
    pub fn admit_available_download_job(
        &self,
        request: &DownloadJobRequest,
        gate: crate::DownloadAvailabilityAdmission<'_>,
    ) -> Result<DownloadJobAdmission> {
        self.admit_download_job_inner(request, Some(gate))
    }

    fn admit_download_job_inner(
        &self,
        request: &DownloadJobRequest,
        gate: Option<crate::DownloadAvailabilityAdmission<'_>>,
    ) -> Result<DownloadJobAdmission> {
        if let Some(gate) = &gate {
            gate.evidence.payload_bytes()?;
        }
        let hash = decode_fixed_hex(&request.file_hash, 16, "ED2K hash")?;
        use crate::DownloadAichClaim::{OperatorLink, SearchResult};

        let aich = gate.as_ref().and_then(|g| g.evidence.aich_claim);
        let (claimed_root, operator_root) = match aich.as_ref() {
            Some(OperatorLink(root)) => (Some(root.as_slice()), Some(root.as_slice())),
            Some(SearchResult(root)) => (Some(root.as_slice()), None),
            None => (None, None),
        };
        ensure!(
            !request.display_name.trim().is_empty()
                && request.display_name.len() <= MAX_JOB_TEXT_BYTES,
            "download job name is empty or exceeds metadata byte allowance"
        );
        ensure!(request.piece_size > 0, "download piece size is zero");
        ensure!(
            request
                .expected_size_bytes
                .is_none_or(|size| (1..=ED2K_MAX_FILE_SIZE).contains(&size)),
            "download size must be within the supported eD2K file size or unknown"
        );
        let expected = request.expected_size_bytes.map(i64::try_from).transpose()?;
        // WHY: availability is a physical observation, not permission to wait
        // behind unrelated work while its filesystem facts can change.
        let conn = if gate.is_some() {
            match self.conn.try_lock() {
                Ok(conn) => conn,
                Err(std::sync::TryLockError::WouldBlock) => {
                    return Err(crate::MetadataAvailabilityChanged.into());
                }
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    anyhow::bail!("metadata connection lock poisoned")
                }
            }
        } else {
            self.connection()?
        };
        let _no_wait = gate
            .as_ref()
            .map(|_| crate::download_availability::AvailabilityNoWait::new(&conn))
            .transpose()?;
        let tx =
            rusqlite::Transaction::new_unchecked(&conn, rusqlite::TransactionBehavior::Immediate)
                .map_err(|error| match &error {
                rusqlite::Error::SqliteFailure(code, _)
                    if gate.is_some()
                        && matches!(
                            code.code,
                            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
                        ) =>
                {
                    anyhow::Error::new(crate::MetadataAvailabilityChanged)
                }
                _ => error.into(),
            })?;
        let existing = tx
            .query_row(
                "SELECT j.id FROM download_jobs j JOIN known_files k ON k.id=j.known_file_id
            WHERE k.ed2k_hash=?1 AND j.removed_at_s IS NULL AND j.finalized_at_s IS NULL",
                [&hash],
                |row| row.get::<_, JobId>(0),
            )
            .optional()?;
        crate::content_identity::check_accepted_claims(&tx, &hash, expected, claimed_root)?;
        if let Some(id) = existing {
            let job = read_job(&tx, id)?.expect("selected job");
            let stored_aich: Option<Vec<u8>> = tx.query_row(
                "SELECT aich_root FROM download_jobs WHERE id=?1",
                [id],
                |row| row.get(0),
            )?;
            ensure!(
                stored_aich
                    .as_deref()
                    .zip(claimed_root)
                    .is_none_or(|(a, b)| a == b),
                MetadataContentConflict("download attempt has conflicting AICH root")
            );
            ensure!(
                job.expected_size_bytes
                    .zip(request.expected_size_bytes)
                    .is_none_or(|(a, b)| a == b),
                MetadataContentConflict("download attempt has conflicting expected size")
            );
            return Ok(DownloadJobAdmission {
                created: false,
                job,
            });
        }
        if let Some(gate) = &gate {
            gate.cut.check(self, &tx)?;
            gate.check_root()?;
            ensure!(
                gate.redownload
                    || gate.availability == crate::LocalContentAvailability::ConfirmedAbsent,
                crate::MetadataLocalContentChoiceRequired(gate.availability)
            );
        }
        // Admission records a claim on the job, never accepted size on content.
        // WHY: passive knowledge must not choose the client's library label.
        // Select it before the job trigger establishes retained membership;
        // later jobs and observations preserve that first accepted label.
        tx.execute("INSERT INTO known_files(ed2k_hash,size_bytes,display_name,first_seen_at_s,last_seen_at_s,updated_at_s)
            VALUES(?1,NULL,?2,?3,?3,?3) ON CONFLICT(ed2k_hash) DO UPDATE SET display_name=excluded.display_name
            WHERE NOT EXISTS(SELECT 1 FROM library_files WHERE known_file_id=known_files.id)",
            params![hash, request.display_name, unix_s()])?;
        let (known, accepted): (i64, Option<i64>) = tx.query_row(
            "SELECT id,size_bytes FROM known_files WHERE ed2k_hash=?1",
            [&hash],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        ensure!(
            accepted.zip(expected).is_none_or(|(a, b)| a == b),
            MetadataContentConflict("ED2K identity has conflicting file size")
        );
        let expected = expected.or(accepted);
        ensure!(
            expected.is_none_or(|size| (1..=ED2K_MAX_FILE_SIZE as i64).contains(&size)),
            "unsupported eD2K download size"
        );
        let md4_hashes = gate
            .as_ref()
            .map(|gate| gate.evidence.md4_part_hashes.as_slice())
            .unwrap_or_default();
        tx.execute("INSERT INTO download_jobs(known_file_id,expected_size_bytes,display_name,part_size_bytes,part_count,
            intent,category_id,delivery_state,created_at_s,updated_at_s,aich_root,aich_root_origin,md4_hashset_acquired)
            VALUES(?1,?2,?3,?4,0,?5,?6,'pending',?7,?7,?8,CASE WHEN ?8 IS NOT NULL THEN 'operator_link' END,?9)",
            params![known,expected,request.display_name,i64::try_from(request.piece_size)?,request.intent.as_str(),request.category_id,unix_s(),operator_root,!md4_hashes.is_empty()])?;
        let id = JobId::new(tx.last_insert_rowid())?;
        if !md4_hashes.is_empty() {
            let size = request
                .expected_size_bytes
                .context("MD4 admission requires a supplied file size")?;
            crate::download_hash_store::insert_download_md4_hashes(
                &tx,
                id,
                size,
                request.piece_size,
                md4_hashes,
            )?;
        }
        tx.execute(
            "UPDATE known_files SET latest_download_job_id=?2 WHERE id=?1",
            params![known, id],
        )?;
        let job = read_job(&tx, id)?.expect("inserted job");
        if let Some(gate) = &gate {
            gate.evidence.initial_peers.insert(&tx, job.token)?;
            crate::download_peer_store::hostname::insert(&tx, id, &gate.evidence.hostname_hints)?;
            gate.check_root()?;
        }
        tx.commit()?;
        Ok(DownloadJobAdmission { created: true, job })
    }

    /// A separate claim transition; duplicate admission never enriches an existing attempt.
    pub fn learn_download_job_size(&self, token: JobToken, size: u64) -> Result<bool> {
        ensure!(
            (1..=ED2K_MAX_FILE_SIZE).contains(&size),
            "unsupported eD2K download size"
        );
        let size_sql = i64::try_from(size)?;
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(job) = read_job(&tx, token.job_id)?
            .filter(|j| j.token == token && j.removed_at_s.is_none() && j.finalized_at_s.is_none())
        else {
            return Ok(false);
        };
        ensure!(
            job.expected_size_bytes
                .is_none_or(|previous| previous == size),
            MetadataContentConflict("download attempt has conflicting expected size")
        );
        let hash = decode_fixed_hex(&job.file_hash, 16, "ED2K hash")?;
        crate::content_identity::check_accepted_identity(&tx, &hash, size_sql, None)?;
        let changed = tx.execute(
            "UPDATE download_jobs SET expected_size_bytes=?2,updated_at_s=?3
            WHERE id=?1 AND expected_size_bytes IS NULL",
            params![token.job_id, size_sql, unix_s()],
        )?;
        tx.commit()?;
        Ok(changed != 0)
    }

    pub fn download_job(&self, id: JobId) -> Result<Option<DownloadJobRecord>> {
        let conn = self.connection()?;
        read_job(&conn, id)
    }

    pub fn latest_download_job(&self, hash: &str) -> Result<Option<DownloadJobRecord>> {
        let raw = decode_fixed_hex(hash, 16, "ED2K hash")?;
        let conn = self.connection()?;
        // Read the current head and its row from the same SQLite statement.
        let sql = format!(
            "SELECT {JOB_COLUMNS} {JOB_ROW_SOURCE}
            WHERE k.ed2k_hash=?1 AND j.id=k.latest_download_job_id"
        );
        Ok(conn.query_row(&sql, [raw], row_job).optional()?)
    }

    /// Logical removal clears only its own head and reserves internal-storage
    /// retirement atomically. Completed output paths are never deletion authority
    /// here; stop is the operation which retains resumable internal pieces.
    pub fn remove_download_job(&self, id: JobId) -> Result<bool> {
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let changed = crate::transfer_store::request_job_removal(&tx, id, false)?;
        commit_job_write(tx)?;
        Ok(changed)
    }

    /// Select the persisted category temp or running default before filesystem work.
    /// Starting an already healthy allocated job is unchanged. A first start,
    /// restart after stop, or explicit storage retry issues a new generation;
    /// the job's first selected path remains fixed.
    pub fn start_download_job(
        &self,
        token: JobToken,
        global_temp: &Path,
    ) -> Result<Option<DownloadJobRecord>> {
        self.activate_download_job(token, Some(global_temp), false)
    }
    /// Re-admit only a failed, verified payload for scheduled delivery. Never
    /// select transfer storage or change intent, progress, paths or ownership.
    pub fn retry_failed_delivery(&self, token: JobToken) -> Result<Option<DownloadJobRecord>> {
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE download_jobs SET execution_generation=execution_generation+1,
                    storage_failure_code=NULL,storage_failure_message=NULL,storage_failed_at_s=NULL,
                    updated_at_s=?3
             WHERE id=?1 AND execution_generation=?2 AND execution_generation<9223372036854775807
               AND intent='started' AND storage_failure_code='DELIVERY_FAILED'
               AND payload_complete=1 AND final_rehash_pending=0
               AND delivery_state='pending' AND delivered_path_id IS NULL
               AND finalized_at_s IS NULL AND removed_at_s IS NULL AND delete_requested_at_s IS NULL",
            params![token.job_id,i64::try_from(token.generation)?,unix_s()],
        )? != 0;
        if !changed {
            return Ok(None);
        }
        let job = read_job(&tx, token.job_id)?;
        commit_job_write(tx)?;
        Ok(job)
    }

    /// Begin a distinct selected execution without retrying a storage fault or
    /// restarting stopped work. Discovery-only selection passes no temp path
    /// and allocates no backing; every successful selection gets a fresh fence.
    pub fn begin_download_job_execution(
        &self,
        token: JobToken,
        global_temp: Option<&Path>,
    ) -> Result<Option<DownloadJobRecord>> {
        self.activate_download_job(token, global_temp, true)
    }

    /// Fence a quiesced selection while leaving its desired intent, progress
    /// and fixed storage available for later selection. This is not a stop.
    pub fn end_download_job_execution(&self, token: JobToken) -> Result<Option<DownloadJobRecord>> {
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let generation = i64::try_from(token.generation)?
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("job generation exhausted"))?;
        let changed = tx.execute(
            "UPDATE download_jobs SET execution_generation=?3,updated_at_s=?4
             WHERE id=?1 AND execution_generation=?2 AND intent='started'
               AND storage_failure_code IS NULL AND removed_at_s IS NULL
               AND finalized_at_s IS NULL AND delete_requested_at_s IS NULL",
            params![
                token.job_id,
                i64::try_from(token.generation)?,
                generation,
                unix_s()
            ],
        )? != 0;
        let result = if changed {
            read_job(&tx, token.job_id)?
        } else {
            None
        };
        if changed {
            commit_job_write(tx)?;
        }
        Ok(result)
    }

    fn activate_download_job(
        &self,
        token: JobToken,
        global_temp: Option<&Path>,
        selecting: bool,
    ) -> Result<Option<DownloadJobRecord>> {
        if let Some(path) = global_temp {
            validate_job_temp_path(path)?;
        }
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current = read_job(&tx, token.job_id)?;
        let Some(current) = current.filter(|job| {
            job.token == token
                && job.removed_at_s.is_none()
                && job.finalized_at_s.is_none()
                && (!selecting
                    // Verification may win between a candidate page and admission.
                    || (job.intent == DownloadIntent::Started
                        && job.storage_failure.is_none()
                        && !job.payload_verified))
        }) else {
            return Ok(None);
        };
        if !selecting
            && current.intent == DownloadIntent::Started
            && current.storage.is_some()
            && current.storage_failure.is_none()
        {
            // WHY: an idempotent start must not fence healthy writers, reset
            // their progress, or allocate a new path for an existing job.
            tx.commit()?;
            return Ok(Some(current));
        }
        let category_temp = match (
            current.selected_temp.as_ref(),
            global_temp,
            current.category_id,
        ) {
            (None, Some(_), Some(category_id)) => tx
                .query_row(
                    "SELECT p.platform, CASE WHEN length(p.native_path)<=?2 THEN p.native_path END,
                        length(p.native_path)
                 FROM categories c JOIN local_paths p ON p.id=c.temp_path_id WHERE c.id=?1",
                    params![category_id, i64::try_from(MAX_JOB_PATH_BYTES)?],
                    |row| {
                        bounded_row_bytes(row, &[(2, MAX_JOB_PATH_BYTES, 2)])?;
                        path_from_row(row, 0, 1)
                    },
                )
                .optional()?,
            _ => None,
        };
        if let Some(path) = category_temp.as_deref() {
            validate_job_temp_path(path)?;
        }
        let selected = current
            .selected_temp
            .as_deref()
            .or(category_temp.as_deref())
            .or(global_temp);
        let path_id = selected
            .map(|path| upsert_local_path(&tx, path))
            .transpose()?;
        let storage = match (&current.storage, selected) {
            (Some(storage), _) => Some((storage.path.clone(), storage.marker_id)),
            (None, Some(path)) => {
                let marker = uuid::Uuid::new_v4();
                Some((path.join(format!("{}-{marker}", token.job_id)), marker))
            }
            (None, None) => None,
        };
        let storage_path_id = storage
            .as_ref()
            .map(|(path, _)| {
                validate_job_path(path)?;
                upsert_local_path(&tx, path)
            })
            .transpose()?;
        let marker = storage.as_ref().map(|(_, marker)| marker.to_string());
        let generation = i64::try_from(token.generation)?
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("job generation exhausted"))?;
        tx.execute(
            "UPDATE download_jobs SET selected_temp_path_id=coalesce(selected_temp_path_id,?2),
            execution_generation=?3,intent='started',updated_at_s=?4,
            storage_failure_code=NULL,storage_failure_message=NULL,storage_failed_at_s=NULL,
            storage_path_id=coalesce(storage_path_id,?5),storage_directory_marker_id=coalesce(storage_directory_marker_id,?6) WHERE id=?1",
            params![token.job_id, path_id, generation, unix_s(),storage_path_id,marker],
        )?;
        let result = read_job(&tx, token.job_id)?;
        commit_job_write(tx)?;
        Ok(result)
    }

    /// Called only after exclusive allocation and marker creation. A stale
    /// creator cannot publish ownership into a newer execution generation.
    pub fn establish_download_job_storage(
        &self,
        token: JobToken,
        identity: crate::NativeFileIdentity,
    ) -> Result<bool> {
        let identity = identity.storage_bytes();
        Ok(self.connection()?.execute("UPDATE download_jobs SET storage_directory_identity=?3,updated_at_s=?4
            WHERE id=?1 AND execution_generation=?2 AND intent='started' AND removed_at_s IS NULL
              AND finalized_at_s IS NULL AND delete_requested_at_s IS NULL AND storage_path_id IS NOT NULL
              AND (storage_directory_identity IS NULL OR storage_directory_identity=?3)",
            params![token.job_id,i64::try_from(token.generation)?,identity,unix_s()])?!=0)
    }

    /// Capture an unfinished attempt's storage fault and fence all its callbacks.
    /// Desired intent is retained; only an admitted explicit start clears it.
    pub fn fail_download_job_storage(
        &self,
        token: JobToken,
        failure: &crate::DownloadJobStorageFailure,
        delivery_preflight: Option<&crate::DownloadDeliveryDestination>,
    ) -> Result<crate::DownloadJobStorageFailureOutcome> {
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if let Some(destination) = delivery_preflight {
            ensure!(
                destination.token == token,
                "delivery preflight belongs to a different execution"
            );
            let current = crate::transfer_store::resolve_download_delivery_destination(
                &tx,
                token,
                destination.incoming_fallback(),
            )?;
            let reserved: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM download_delivery_attempts WHERE job_id=?1)",
                [token.job_id],
                |row| row.get(0),
            )?;
            // A path failure can fence the job only while the same directory
            // still owns the next delivery and no journal supersedes the probe.
            if current.as_deref() != Some(destination.path()) || reserved {
                return Ok(crate::DownloadJobStorageFailureOutcome {
                    applied: false,
                    job: read_job(&tx, token.job_id)?,
                });
            }
        }
        let generation = i64::try_from(token.generation)?;
        // A concurrent promotion can fail after durable delivery. Its old path
        // must remain eligible for reconciliation, never a fresh delivery.
        // Advancing the callback fence still protects pending storage faults.
        let applied = tx.execute("UPDATE download_jobs SET execution_generation=execution_generation+1,
            storage_failure_code=?3,storage_failure_message=?4,storage_failed_at_s=?5,updated_at_s=?6
            WHERE id=?1 AND execution_generation=?2 AND execution_generation<9223372036854775807
             AND (?3 != 'DELIVERY_FAILED' OR delivery_state='pending')
             AND removed_at_s IS NULL AND finalized_at_s IS NULL AND delete_requested_at_s IS NULL",
            params![token.job_id,generation,failure.code(),failure.message(),failure.failed_at_s(),unix_s()])? != 0;
        let job = read_job(&tx, token.job_id)?;
        tx.commit()?;
        Ok(crate::DownloadJobStorageFailureOutcome { applied, job })
    }

    pub fn stop_download_job(&self, token: JobToken) -> Result<bool> {
        self.checkpoint_and_stop_download_job(token, &[])
    }

    /// Persist already flushed cache-only progress and stop in the same commit.
    /// The native owner supplies exact current deltas under its content fence;
    /// stopped or stale executions never replay progress into a later attempt.
    pub fn checkpoint_and_stop_download_job(
        &self,
        token: JobToken,
        pieces: &[crate::MetadataTransferPiece],
    ) -> Result<bool> {
        let generation = i64::try_from(token.generation)?;
        ensure!(generation < i64::MAX, "job generation exhausted");
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if !pieces.is_empty()
            && !crate::download_progress_store::checkpoint_download_progress_in(&tx, token, pieces)?
        {
            return Ok(false);
        }
        let changed = tx.execute("UPDATE download_jobs SET intent='stopped',execution_generation=execution_generation+1,
            updated_at_s=?3 WHERE id=?1 AND execution_generation=?2 AND intent='started' AND removed_at_s IS NULL AND finalized_at_s IS NULL",
            params![token.job_id,generation,unix_s()])? != 0;
        if changed {
            commit_job_write(tx)?;
        }
        Ok(changed)
    }

    pub fn download_jobs_after(
        &self,
        after: Option<JobId>,
        limit: usize,
        runnable_only: bool,
    ) -> Result<Vec<DownloadJobRecord>> {
        ensure!((1..=256).contains(&limit), "invalid download job page size");
        let conn = self.connection()?;
        let predicate = if runnable_only {
            "AND j.intent='started' AND j.finalized_at_s IS NULL AND j.storage_failure_code IS NULL
             AND (j.payload_complete=0 OR j.final_rehash_pending=1)"
        } else {
            ""
        };
        let sql=format!("SELECT {JOB_COLUMNS} FROM download_jobs j JOIN known_files k ON k.id=j.known_file_id
            LEFT JOIN local_paths p ON p.id=j.selected_temp_path_id LEFT JOIN local_paths storage ON storage.id=j.storage_path_id WHERE j.id>?1 AND j.removed_at_s IS NULL {predicate}
            ORDER BY j.id LIMIT ?2");
        let mut stmt = conn.prepare_cached(&sql)?;
        let mut rows = stmt.query(params![after.map_or(0, JobId::get), i64::try_from(limit)?])?;
        let mut result = Vec::new();
        let mut bytes = 0usize;
        while let Some(row) = rows.next()? {
            let charge = job_row_bytes(row)?;
            if bytes + charge > JOB_PAGE_BYTES {
                ensure!(!result.is_empty(), "download row exceeds page allowance");
                break;
            }
            bytes += charge;
            result.push(row_job(row)?);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests;
