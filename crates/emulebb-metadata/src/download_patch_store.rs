//! Atomic scalar edits, independent of payload allocation and progress writes.
use crate::store::unix_s;
use crate::{
    JobToken, MetadataStore,
    content_identity::check_accepted_identity,
    download_job_store::{MAX_JOB_TEXT_BYTES, bounded_row_bytes, commit_job_write},
    store::decode_fixed_hex,
};
use anyhow::Result;
use rusqlite::{OptionalExtension, TransactionBehavior, params};

// The detail preview and the write must agree on when delivery fixes a name.
// Both queries bind the download_jobs row as j.
pub(crate) const NAME_EDITABLE_SQL: &str = "j.finalized_at_s IS NULL
    AND j.delivery_state='pending' AND j.delete_requested_at_s IS NULL
    AND NOT EXISTS(SELECT 1 FROM download_delivery_attempts a WHERE a.job_id=j.id)";

#[derive(Debug, Clone, Default)]
pub struct MetadataDownloadPatch {
    pub name: Option<String>,
    /// Exact prior canonical name for a conditional name-only edit.
    pub expected_name: Option<String>,
    /// Omission retains assignment; Some(None) clears it.
    pub category_id: Option<Option<i64>>,
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DownloadPatchError {
    Empty,
    InvalidName,
    InvalidNameGuard,
    InvalidSize,
    InvalidCategory,
    CategoryNotFound,
    NameFixed,
    NameChanged,
    SizeConflict,
    Stale,
}
impl std::fmt::Display for DownloadPatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Empty => "download patch must contain at least one field",
            Self::InvalidName => {
                "download name must be nonempty, NUL-free and at most 65536 UTF-8 bytes"
            }
            Self::InvalidNameGuard => {
                "expectedName requires a name-only edit and a valid prior name"
            }
            Self::InvalidSize => "download size must be a positive supported integer",
            Self::InvalidCategory => "invalid download category",
            Self::CategoryNotFound => "category does not exist",
            Self::NameChanged => "download name changed since it was read",
            Self::NameFixed => {
                "download name is fixed after completion or delivery-attempt selection"
            }
            Self::SizeConflict => "download has conflicting expected or accepted content size",
            Self::Stale => "download execution changed before the edit",
        })
    }
}
impl std::error::Error for DownloadPatchError {}

#[derive(Debug)]
pub struct MetadataDownloadPatched {
    pub token: JobToken,
    pub name: String,
    pub category_id: Option<i64>,
    pub size_bytes: Option<u64>,
    pub changed: bool,
    pub size_changed: bool,
}

impl MetadataDownloadPatch {
    pub fn validate(&self) -> std::result::Result<(), DownloadPatchError> {
        Self::validate_fields(
            self.name.as_deref(),
            self.expected_name.as_deref(),
            self.category_id.is_some(),
            self.size_bytes,
        )?;
        if self.category_id.flatten().is_some_and(|id| id <= 0) {
            return Err(DownloadPatchError::InvalidCategory);
        }
        Ok(())
    }

    pub fn validate_fields(
        name: Option<&str>,
        expected_name: Option<&str>,
        has_category: bool,
        size_bytes: Option<u64>,
    ) -> std::result::Result<(), DownloadPatchError> {
        let invalid_name = |name: &str| {
            name.trim().is_empty() || name.len() > MAX_JOB_TEXT_BYTES || name.contains('\0')
        };
        if let Some(expected) = expected_name
            && (name.is_none() || has_category || size_bytes.is_some() || invalid_name(expected))
        {
            return Err(DownloadPatchError::InvalidNameGuard);
        }
        if name.is_none() && !has_category && size_bytes.is_none() {
            return Err(DownloadPatchError::Empty);
        }
        if name.is_some_and(invalid_name) {
            return Err(DownloadPatchError::InvalidName);
        }
        if size_bytes.is_some_and(|size| !(1..=crate::ED2K_MAX_FILE_SIZE).contains(&size)) {
            return Err(DownloadPatchError::InvalidSize);
        }
        Ok(())
    }
}

impl MetadataStore {
    /// Validate the complete candidate and commit all supplied scalar fields
    /// together. The caller retains native publication guards through its reply.
    pub fn patch_download_job(
        &self,
        token: JobToken,
        patch: &MetadataDownloadPatch,
    ) -> Result<Option<MetadataDownloadPatched>> {
        patch.validate()?;
        let mut conn = self.connection()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sql = format!(
            "SELECT j.execution_generation,lower(hex(k.ed2k_hash)),
            CASE WHEN length(CAST(j.display_name AS BLOB))<=65536 THEN j.display_name END,
            j.expected_size_bytes,j.category_id,{NAME_EDITABLE_SQL},
            length(CAST(j.display_name AS BLOB))
            FROM download_jobs j JOIN known_files k ON k.id=j.known_file_id
            WHERE j.id=?1 AND j.removed_at_s IS NULL AND j.delete_requested_at_s IS NULL"
        );
        let row = tx
            .query_row(&sql, [token.job_id], |row| {
                bounded_row_bytes(row, &[(6, MAX_JOB_TEXT_BYTES, 2)])?;
                Ok((
                    crate::sql_value::unsigned::<u64>(row, 0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    crate::sql_value::optional_unsigned::<u64>(row, 3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, bool>(5)?,
                ))
            })
            .optional()?;
        let Some((generation, hash, old_name, old_size, old_category, name_editable)) = row else {
            return Ok(None);
        };
        if generation != token.generation {
            return Err(DownloadPatchError::Stale.into());
        }
        let name = patch.name.as_deref().unwrap_or(&old_name);
        let category = patch.category_id.unwrap_or(old_category);
        let size = patch.size_bytes.or(old_size);
        // Compare under the same immediate transaction as the write. A guarded
        // no-op must also fail if someone else changed the name or chose a path.
        if patch
            .expected_name
            .as_deref()
            .is_some_and(|expected| expected != old_name)
        {
            return Err(DownloadPatchError::NameChanged.into());
        }
        if (name != old_name || patch.expected_name.is_some()) && !name_editable {
            return Err(DownloadPatchError::NameFixed.into());
        }
        if let Some(size) = patch.size_bytes {
            if old_size.is_some_and(|old| old != size) {
                return Err(DownloadPatchError::SizeConflict.into());
            }
            let raw = decode_fixed_hex(&hash, 16, "ED2K hash")?;
            if let Err(error) = check_accepted_identity(&tx, &raw, i64::try_from(size)?, None) {
                if error.is::<crate::MetadataContentConflict>() {
                    return Err(DownloadPatchError::SizeConflict.into());
                }
                return Err(error);
            }
        }
        if let Some(category) = category {
            let exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM categories WHERE id=?1)",
                [category],
                |row| row.get(0),
            )?;
            if !exists {
                return Err(DownloadPatchError::CategoryNotFound.into());
            }
        }
        let changed = name != old_name || category != old_category || size != old_size;
        if changed {
            tx.execute("UPDATE download_jobs SET display_name=?2,category_id=?3,expected_size_bytes=?4,updated_at_s=?5 WHERE id=?1",
                params![token.job_id, name, category, size.map(i64::try_from).transpose()?, unix_s()])?;
        }
        let result = MetadataDownloadPatched {
            token,
            name: name.to_owned(),
            category_id: category,
            size_bytes: size,
            changed,
            size_changed: size != old_size,
        };
        if changed {
            commit_job_write(tx)?;
        }
        Ok(Some(result))
    }
}

#[cfg(test)]
mod tests;
