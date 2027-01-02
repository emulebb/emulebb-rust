//! Native newest-ID browsing and the fixed download dashboard summary.
use anyhow::{Result, ensure};
use rusqlite::{params, params_from_iter};
use std::collections::BTreeMap;

use crate::download_job_store::{JOB_COLUMNS, JOB_PAGE_BYTES, job_row_bytes, row_job};
use crate::transfer_store::{TRANSFER_COUNTS_SQL, transfer_counts_from_row};
use crate::{DownloadJobRecord, JobId, JobToken, MetadataStore, MetadataTransferCounts};

pub const DOWNLOAD_CHANGE_BATCH_LIMIT: usize = 1_024;
pub const DOWNLOAD_CONTENT_PAGE_LIMIT: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadContentHead {
    pub hash: [u8; 16],
    pub latest_job: Option<JobId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CurrentDownloadContent {
    pub hash: [u8; 16],
    pub job_id: JobId,
}

#[derive(Debug, PartialEq, Eq)]
pub struct DownloadContentPage {
    pub entries: Vec<CurrentDownloadContent>,
    pub next_after: Option<JobId>,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct RememberedDownloadCandidate {
    pub token: JobToken,
    pub hash: [u8; 16],
    pub remaining_bytes: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RememberedDownloadPage {
    pub candidates: Vec<RememberedDownloadCandidate>,
    pub next_after: Option<JobId>,
}

impl MetadataStore {
    /// Seek direct endpoint rows before testing runnable jobs, so a long
    /// retained history without sources never gates the first remembered job.
    pub fn remembered_download_candidates(
        &self,
        after: Option<JobId>,
        limit: usize,
    ) -> Result<RememberedDownloadPage> {
        ensure!(
            (1..=256).contains(&limit),
            "invalid remembered source page size"
        );
        let conn = self.download_read_connection()?;
        // Bound the indexed input before deduplicating or filtering it. Keep the
        // last examined ID even if no job in the window is still runnable.
        let mut stmt = conn.prepare_cached(
            "WITH hints AS MATERIALIZED (
                SELECT s.job_id FROM download_job_sources s INDEXED BY download_job_sources_identity_idx
                WHERE s.job_id>?1 AND s.low_client_id IS NULL AND s.kad_low_id=0
                ORDER BY s.job_id LIMIT ?2
             )
             SELECT DISTINCT h.job_id,j.id,j.execution_generation,k.ed2k_hash,
                    j.expected_size_bytes-j.checkpointed_bytes
             FROM hints h LEFT JOIN download_jobs j ON j.id=h.job_id
                AND j.intent='started' AND j.removed_at_s IS NULL AND j.finalized_at_s IS NULL
                AND j.storage_failure_code IS NULL AND j.delete_requested_at_s IS NULL
                AND j.expected_size_bytes IS NOT NULL
                AND (j.payload_complete=0 OR j.final_rehash_pending=1)
             LEFT JOIN known_files k ON k.id=j.known_file_id
             ORDER BY h.job_id",
        )?;
        let mut rows = stmt.query(params![after.map_or(0, JobId::get), i64::try_from(limit)?])?;
        let mut next_after = None;
        let mut candidates = Vec::new();
        while let Some(row) = rows.next()? {
            next_after = Some(row.get(0)?);
            if let Some(job_id) = row.get(1)? {
                candidates.push(RememberedDownloadCandidate {
                    token: JobToken {
                        job_id,
                        generation: crate::sql_value::unsigned(row, 2)?,
                    },
                    hash: row.get_ref(3)?.as_blob()?.try_into()?,
                    remaining_bytes: crate::sql_value::unsigned(row, 4)?,
                });
            }
        }
        Ok(RememberedDownloadPage {
            candidates,
            next_after,
        })
    }

    /// Stop a paged bootstrap at the highest current head when it began.
    pub fn download_content_upper_job(&self) -> Result<Option<JobId>> {
        Ok(self.connection()?.query_row(
            "SELECT max(latest_download_job_id) FROM known_files",
            [],
            |row| row.get(0),
        )?)
    }

    pub fn download_content_page(
        &self,
        after: Option<JobId>,
        upper: Option<JobId>,
        limit: usize,
    ) -> Result<DownloadContentPage> {
        ensure!(
            (1..=DOWNLOAD_CONTENT_PAGE_LIMIT).contains(&limit),
            "invalid download content page size"
        );
        let connection = self.connection()?;
        let mut query = connection.prepare_cached(
            "SELECT ed2k_hash, latest_download_job_id FROM known_files
             WHERE latest_download_job_id > ?1 AND latest_download_job_id <= ?2
             ORDER BY latest_download_job_id LIMIT ?3",
        )?;
        let mut rows = query.query(params![
            after.map_or(0, JobId::get),
            upper.map_or(0, JobId::get),
            i64::try_from(limit + 1)?
        ])?;
        let mut entries = Vec::<CurrentDownloadContent>::with_capacity(limit);
        while let Some(row) = rows.next()? {
            if entries.len() == limit {
                let next_after = entries.last().map(|entry| entry.job_id);
                return Ok(DownloadContentPage {
                    entries,
                    next_after,
                });
            }
            entries.push(CurrentDownloadContent {
                hash: row.get_ref(0)?.as_blob()?.try_into()?,
                job_id: row.get(1)?,
            });
        }
        Ok(DownloadContentPage {
            entries,
            next_after: None,
        })
    }

    /// Resolve changed jobs through durable outcomes when cleanup removed the
    /// execution row. A missing head is an explicit content removal. If any
    /// job has no identity evidence, the caller must rebuild its projection.
    pub fn download_content_heads(
        &self,
        jobs: &[JobId],
    ) -> Result<Option<Vec<DownloadContentHead>>> {
        ensure!(
            jobs.len() <= DOWNLOAD_CHANGE_BATCH_LIMIT,
            "too many changed download jobs"
        );
        if jobs.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let mut ids = jobs.to_vec();
        ids.sort_unstable();
        ids.dedup();
        let mut connection = self.connection()?;
        let snapshot = connection.transaction()?;
        let mut heads = BTreeMap::new();
        for ids in ids.chunks(256) {
            let values = vec!["(?)"; ids.len()].join(",");
            let sql = format!(
                "WITH requested(job_id) AS (VALUES {values}),
                 resolved AS (
                     SELECT coalesce(content.ed2k_hash, outcome.ed2k_hash) AS hash
                     FROM requested
                     LEFT JOIN download_jobs job ON job.id=requested.job_id
                     LEFT JOIN known_files content ON content.id=job.known_file_id
                     LEFT JOIN download_job_outcomes outcome ON outcome.job_id=requested.job_id
                 )
                 SELECT resolved.hash, head.latest_download_job_id
                 FROM resolved LEFT JOIN known_files head ON head.ed2k_hash=resolved.hash"
            );
            let mut query = snapshot.prepare(&sql)?;
            let mut rows = query.query(params_from_iter(ids))?;
            while let Some(row) = rows.next()? {
                let Some(hash) = row.get_ref(0)?.as_blob_or_null()? else {
                    return Ok(None);
                };
                heads.insert(<[u8; 16]>::try_from(hash)?, row.get(1)?);
            }
        }
        snapshot.commit()?;
        Ok(Some(
            heads
                .into_iter()
                .map(|(hash, latest_job)| DownloadContentHead { hash, latest_job })
                .collect(),
        ))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DownloadJobView {
    #[default]
    Unfinished,
    Completed,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadJobQuery {
    pub view: DownloadJobView,
    /// Resolved internal category ID; None includes every category.
    pub category_id: Option<i64>,
    /// Exclusive numeric boundary in descending order.
    pub before: Option<JobId>,
    pub limit: usize,
}
impl Default for DownloadJobQuery {
    fn default() -> Self {
        Self {
            view: DownloadJobView::Unfinished,
            category_id: None,
            before: None,
            limit: 100,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadJobPage {
    pub jobs: Vec<DownloadJobRecord>,
    pub has_more: bool,
    /// Last returned ID only when more matching rows existed in this read.
    pub next_before: Option<JobId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadJobCounts {
    pub unfinished: u64,
    pub completed: u64,
}
const COUNTS_SQL: &str = "SELECT unfinished,completed FROM download_job_counts WHERE id=1";

fn page_sql(query: &DownloadJobQuery) -> String {
    let (index, view) = match (query.category_id.is_some(), query.view) {
        (false, DownloadJobView::All) => ("download_jobs_visible_page_idx", ""),
        (false, DownloadJobView::Unfinished) => (
            "download_jobs_unfinished_page_idx",
            "AND j.finalized_at_s IS NULL",
        ),
        (false, DownloadJobView::Completed) => (
            "download_jobs_completed_page_idx",
            "AND j.finalized_at_s IS NOT NULL",
        ),
        (true, DownloadJobView::All) => ("download_jobs_category_page_idx", ""),
        (true, DownloadJobView::Unfinished) => (
            "download_jobs_category_unfinished_page_idx",
            "AND j.finalized_at_s IS NULL",
        ),
        (true, DownloadJobView::Completed) => (
            "download_jobs_category_completed_page_idx",
            "AND j.finalized_at_s IS NOT NULL",
        ),
    };
    let category = if query.category_id.is_some() {
        "AND j.category_id=?2"
    } else {
        ""
    };
    let bound = if query.before.is_some() { "<" } else { "<=" };
    format!(
        "SELECT {JOB_COLUMNS} FROM download_jobs j INDEXED BY {index}
        JOIN known_files k ON k.id=j.known_file_id
        LEFT JOIN local_paths p ON p.id=j.selected_temp_path_id
        LEFT JOIN local_paths storage ON storage.id=j.storage_path_id
        WHERE j.removed_at_s IS NULL {view} {category} AND j.id{bound}?1
        ORDER BY j.id DESC LIMIT ?3"
    )
}

fn transfer_summary(conn: &rusqlite::Connection) -> Result<(u64, MetadataTransferCounts)> {
    Ok(conn
        .prepare_cached(TRANSFER_COUNTS_SQL)?
        .query_row([], |row| {
            Ok((
                crate::sql_value::unsigned(row, 2)?,
                transfer_counts_from_row(row)?,
            ))
        })?)
}

fn exclude_selected_from_waiting(
    conn: &rusqlite::Connection,
    selected: &[JobId],
    mut waiting: u64,
) -> Result<u64> {
    if selected.is_empty() {
        return Ok(waiting);
    }
    ensure!(
        selected.windows(2).all(|pair| pair[0] < pair[1]),
        "selected download IDs must be sorted and unique"
    );
    let mut stmt = conn.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM download_jobs WHERE id=?1
             AND removed_at_s IS NULL AND finalized_at_s IS NULL
             AND delete_requested_at_s IS NULL AND intent='started'
             AND storage_failure_code IS NULL AND expected_size_bytes IS NOT NULL
             AND NOT(payload_complete AND NOT final_rehash_pending))",
    )?;
    // WHY: eligibility can change while an execution drains. Subtract only
    // owners that still belong to the counter, rather than the cohort size.
    for id in selected {
        if stmt.query_row([id], |row| row.get::<_, bool>(0))? {
            waiting = waiting
                .checked_sub(1)
                .ok_or_else(|| anyhow::anyhow!("incoherent waiting download count"))?;
        }
    }
    Ok(waiting)
}

impl MetadataStore {
    /// Count queued work without scanning retained jobs. Exclusions are the
    /// sorted, unique runtime attempt/verification cohort, including draining owners.
    /// One SQLite read transaction keeps the summary and exact lookups coherent.
    pub fn waiting_download_count(&self, selected: &[JobId]) -> Result<u64> {
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        let waiting = tx.query_row(
            "SELECT awaiting_execution FROM download_job_counts WHERE id=1",
            [],
            |row| crate::sql_value::unsigned(row, 0),
        )?;
        exclude_selected_from_waiting(&tx, selected, waiting)
    }

    /// Read the queue and historical counts from the same SQLite snapshot.
    pub fn transfer_status_counts(
        &self,
        selected: &[JobId],
    ) -> Result<(u64, MetadataTransferCounts)> {
        let mut conn = self.download_read_connection()?;
        // One row is already a coherent SQLite snapshot. Only the exact
        // cohort checks need a transaction spanning multiple statements.
        if selected.is_empty() {
            return transfer_summary(&conn);
        }
        let tx = conn.transaction()?;
        let (waiting, counts) = transfer_summary(&tx)?;
        Ok((
            exclude_selected_from_waiting(&tx, selected, waiting)?,
            counts,
        ))
    }

    /// One coherent, byte-bounded read. Subsequent requests are live pages:
    /// inserts above the boundary wait for a fresh traversal; removal, category,
    /// or completion changes may add/remove matches below it. IDs never repeat.
    pub fn download_job_page(&self, query: DownloadJobQuery) -> Result<DownloadJobPage> {
        ensure!(
            (1..=200).contains(&query.limit),
            "invalid download job page size"
        );
        ensure!(
            query.category_id.is_none_or(|id| id > 0),
            "invalid download category ID"
        );
        let conn = self.connection()?;
        let mut stmt = conn.prepare_cached(&page_sql(&query))?;
        let mut rows = stmt.query(params![
            query.before.map_or(i64::MAX, JobId::get),
            query.category_id,
            i64::try_from(query.limit + 1)?
        ])?;
        let mut jobs = Vec::new();
        let mut bytes = 0;
        let mut has_more = false;
        while let Some(row) = rows.next()? {
            // WHY: lookahead establishes existence without hydrating another DTO,
            // including when the byte budget ended before the requested limit.
            if jobs.len() == query.limit {
                has_more = true;
                break;
            }
            let charge = job_row_bytes(row)?;
            if bytes + charge > JOB_PAGE_BYTES {
                ensure!(!jobs.is_empty(), "download row exceeds page allowance");
                has_more = true;
                break;
            }
            bytes += charge;
            jobs.push(row_job(row)?);
        }
        let next_before = if has_more {
            jobs.last().map(|job| job.token.job_id)
        } else {
            None
        };
        Ok(DownloadJobPage {
            jobs,
            has_more,
            next_before,
        })
    }

    /// Fixed-size unremoved historical-completion counts, read atomically from
    /// the single persistence-maintained summary rather than scanning jobs.
    pub fn download_job_counts(&self) -> Result<DownloadJobCounts> {
        Ok(self.connection()?.query_row(COUNTS_SQL, [], |row| {
            Ok(DownloadJobCounts {
                unfinished: crate::sql_value::unsigned(row, 0)?,
                completed: crate::sql_value::unsigned(row, 1)?,
            })
        })?)
    }
}

#[cfg(test)]
mod tests;
