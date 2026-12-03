//! Cached file captions for upload management; never payload authority.
use anyhow::{Context, Result, ensure};
use rusqlite::{Row, params_from_iter};

use crate::MetadataStore;

const MAX_NAME_BYTES: usize = 65_536;

/// Scalar file facts for an upload row, without hashsets, paths or part arrays.
/// Names are the cached content/job names, even when the physical copy is offline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataUploadFileSummary {
    pub display_name: String,
    pub file_size: u64,
    pub parts_total: u32,
    pub parts_obtained: u32,
}

pub const UPLOAD_FILE_BATCH_BYTES: usize = 256 * 1024;
// Names may be present in SQLite's sorter and in the returned Rust values together.
const MAX_BATCH_NAME_BYTES: usize = 96 * 1024;
pub type MetadataUploadFileBatch = Vec<([u8; 16], Option<MetadataUploadFileSummary>)>;

fn summary(row: &Row<'_>, complete: bool) -> Result<MetadataUploadFileSummary> {
    let name_bytes = usize::try_from(row.get::<_, i64>(0)?)?;
    ensure!(
        name_bytes <= MAX_NAME_BYTES,
        "upload file name exceeds read allowance"
    );
    let file_size = u64::try_from(row.get::<_, i64>(2)?)?;
    let piece_size = u64::try_from(row.get::<_, i64>(3)?)?;
    ensure!(piece_size > 0, "invalid upload file part size");
    let parts_total = u32::try_from(file_size.div_ceil(piece_size))
        .context("upload file part count exceeds u32")?;
    let parts_obtained = if complete { parts_total } else { row.get(4)? };
    ensure!(
        parts_obtained <= parts_total,
        "invalid upload file verified part count"
    );
    Ok(MetadataUploadFileSummary {
        display_name: row.get(1)?,
        file_size,
        parts_total,
        parts_obtained,
    })
}

fn upload_file_batch_sql(count: usize) -> String {
    let placeholders = (0..count)
        .map(|ordinal| format!("(?{}, {ordinal})", ordinal + 1))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "WITH requested(hash, ordinal) AS (VALUES {placeholders}),
         candidates AS MATERIALIZED (
           SELECT requested.ordinal, c.known_file_id AS complete_id, d.id AS job_id,
               k.size_bytes, length(CAST(coalesce(c.display_name, d.display_name) AS BLOB)) AS name_bytes
           FROM requested
           LEFT JOIN known_files k ON k.ed2k_hash=requested.hash
           LEFT JOIN verified_local_content c ON c.known_file_id=k.id
           LEFT JOIN download_jobs d ON d.id=(
               SELECT j.id FROM download_jobs j
               WHERE c.known_file_id IS NULL AND j.known_file_id=k.id AND j.expected_size_bytes IS NOT NULL
               ORDER BY j.id DESC LIMIT 1)
         ), prefix AS MATERIALIZED (
           SELECT *, sum(coalesce(name_bytes, 0)) OVER (ORDER BY ordinal) AS total_name_bytes
           FROM candidates
         )
         SELECT prefix.name_bytes,
             CASE WHEN prefix.name_bytes <= {MAX_NAME_BYTES} THEN coalesce(c.display_name, d.display_name) END,
             CASE WHEN c.known_file_id IS NOT NULL THEN prefix.size_bytes ELSE d.expected_size_bytes END,
             coalesce(c.part_size_bytes, d.part_size_bytes),
             CASE WHEN d.id IS NOT NULL THEN (
                 SELECT coalesce(sum(max(0, r.end_offset/d.part_size_bytes
                   + CASE WHEN r.end_offset=d.expected_size_bytes AND r.end_offset%d.part_size_bytes!=0
                          THEN 1 ELSE 0 END
                   - r.start_offset/d.part_size_bytes
                   - CASE WHEN r.start_offset%d.part_size_bytes!=0 THEN 1 ELSE 0 END)),0)
                 FROM download_job_verified_ranges r WHERE r.job_id=d.id)
             END,
             c.known_file_id IS NOT NULL, prefix.ordinal
         FROM prefix
         LEFT JOIN verified_local_content c ON c.known_file_id=prefix.complete_id
         LEFT JOIN download_jobs d ON d.id=prefix.job_id
         WHERE total_name_bytes <= {MAX_BATCH_NAME_BYTES} OR prefix.ordinal = 0
         ORDER BY prefix.ordinal"
    )
}

impl MetadataStore {
    /// Read an ordered prefix of distinct hashes within the caption workspace.
    /// Completed local evidence takes precedence over the newest sized job.
    pub fn upload_file_summaries(&self, hashes: &[[u8; 16]]) -> Result<MetadataUploadFileBatch> {
        ensure!(hashes.len() <= 200, "too many upload file hashes");
        if hashes.is_empty() {
            return Ok(Vec::new());
        }
        let sql = upload_file_batch_sql(hashes.len());
        let connection = self.connection()?;
        let mut query = connection.prepare(&sql)?;
        let mut rows = query.query(params_from_iter(hashes.iter().map(|hash| hash.as_slice())))?;
        let mut result = Vec::with_capacity(hashes.len());
        while let Some(row) = rows.next()? {
            let ordinal = usize::try_from(row.get::<_, i64>(6)?)?;
            let value = row
                .get::<_, Option<i64>>(0)?
                .map(|_| summary(row, row.get(5)?))
                .transpose()?;
            result.push((hashes[ordinal], value));
        }
        Ok(result)
    }

    pub fn upload_file_summary(
        &self,
        hash: &[u8; 16],
    ) -> Result<Option<MetadataUploadFileSummary>> {
        Ok(self
            .upload_file_summaries(&[*hash])?
            .pop()
            .and_then(|(_, summary)| summary))
    }
}

#[cfg(test)]
mod tests;
