//! Bounded ranking evidence for ordinary download preparation.
use super::*;
use rusqlite::OptionalExtension;

const MAX_REPORTS_PER_JOB: usize = 64;
const MAX_USEFUL_SOURCE_COUNT: u8 = 5;

impl MetadataStore {
    /// Use recent observations from this daemon across natural slot rotation.
    /// The current job fence and checkpoint geometry are checked independently.
    /// Returned counts saturate at the highest scheduling band.
    pub fn download_useful_source_counts(
        &self,
        tokens: &[JobToken],
        session: [u8; 16],
        now_s: i64,
        freshness_s: i64,
    ) -> Result<Vec<u8>> {
        ensure!(
            tokens.len() <= 32 && now_s >= 0 && freshness_s > 0,
            "invalid useful-source query"
        );
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        let mut geometry = tx.prepare_cached(
            "SELECT expected_size_bytes,part_size_bytes FROM download_jobs
             WHERE id=?1 AND execution_generation=?2 AND intent='started'
               AND removed_at_s IS NULL AND finalized_at_s IS NULL
               AND delete_requested_at_s IS NULL AND storage_failure_code IS NULL
               AND internal_storage_retired=0 AND expected_size_bytes>0",
        )?;
        let mut pieces = tx.prepare_cached(
            "SELECT piece_index,present_bytes,state FROM download_job_pieces WHERE job_id=?1",
        )?;
        let mut reports = tx.prepare_cached(
            "SELECT recent.observed_user_hash,recent.part_status,recent.observed_at_s,recent.source_id
             FROM (SELECT source_id,observed_user_hash,part_status,observed_at_s,session_id,
                          file_size_bytes,part_count FROM download_job_source_availability
                   WHERE job_id=?1 ORDER BY source_id DESC LIMIT ?7) recent
             JOIN download_job_sources s ON s.job_id=?1 AND s.id=recent.source_id
                 AND s.user_hash=recent.observed_user_hash
             WHERE recent.session_id=?2 AND recent.file_size_bytes=?3 AND recent.part_count=?4
                 AND recent.observed_at_s BETWEEN ?5 AND ?6",
        )?;
        let mut counts = Vec::with_capacity(tokens.len());
        for token in tokens {
            let Some((size, part_size)) = geometry
                .query_row(
                    params![token.job_id, i64::try_from(token.generation)?],
                    |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
                )
                .optional()?
            else {
                counts.push(0);
                continue;
            };
            let part_count = usize::try_from(1 + (size - 1) / part_size)?;
            ensure!(
                (1..=65534).contains(&part_count),
                "invalid useful-source geometry"
            );
            let mut rows = reports.query(params![
                token.job_id,
                session.as_slice(),
                size,
                part_count as i64,
                now_s.saturating_sub(freshness_s).max(0),
                now_s,
                MAX_REPORTS_PER_JOB as i64
            ])?;
            let mut next_report = rows.next()?;
            if next_report.is_none() {
                counts.push(0);
                continue;
            }
            let mut missing = vec![u8::MAX; part_count.div_ceil(8)];
            if !part_count.is_multiple_of(8) {
                *missing.last_mut().expect("nonempty geometry") = (1 << (part_count % 8)) - 1;
            }
            let mut piece_rows = pieces.query([token.job_id])?;
            while let Some(row) = piece_rows.next()? {
                let index = crate::sql_value::unsigned::<usize>(row, 0)?;
                ensure!(index < part_count, "part outside useful-source geometry");
                let part_len = part_size.min(size - i64::try_from(index)? * part_size);
                if row.get::<_, i64>(1)? >= part_len || row.get_ref(2)?.as_str()? == "Verified" {
                    missing[index / 8] &= !(1 << (index % 8));
                }
            }
            let mut identities: Vec<([u8; 16], (i64, i64), bool)> = Vec::new();
            while let Some(row) = next_report {
                let identity: [u8; 16] = row.get_ref(0)?.as_blob()?.try_into()?;
                let bitmap = row.get_ref(1)?.as_blob()?;
                ensure!(
                    bitmap.len() == missing.len(),
                    "invalid useful-source bitmap"
                );
                let observed = (row.get::<_, i64>(2)?, row.get::<_, i64>(3)?);
                let useful = bitmap
                    .iter()
                    .zip(&missing)
                    .any(|(offered, missing)| offered & missing != 0);
                if let Some(entry) = identities.iter_mut().find(|entry| entry.0 == identity) {
                    if observed > entry.1 {
                        *entry = (identity, observed, useful);
                    }
                } else {
                    identities.push((identity, observed, useful));
                }
                next_report = rows.next()?;
            }
            counts.push(
                (identities.iter().filter(|entry| entry.2).count() as u8)
                    .min(MAX_USEFUL_SOURCE_COUNT),
            );
        }
        Ok(counts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::download_peer_store::tests::{job, source};

    #[test]
    fn useful_source_counts_require_fresh_offers_and_deduplicate_latest_status() {
        let store = MetadataStore::in_memory().unwrap();
        let job = job(&store);
        let record = |last, identity: u8, available, at| {
            let mut source = source(last, String::new());
            source.user_hash = Some(hex::encode([identity; 16]));
            store
                .apply_download_peer_delta(
                    job.token,
                    &MetadataDownloadPeerDelta::Availability {
                        source,
                        session_id: [1; 16],
                        file_size_bytes: 16,
                        available_parts: vec![available],
                        observed_at_s: at,
                    },
                )
                .unwrap();
        };
        record(1, 1, true, 40);
        record(2, 1, false, 41);
        record(3, 2, true, 39);
        record(4, 2, true, 42);
        record(5, 3, true, 8);
        store
            .apply_download_peer_delta(
                job.token,
                &MetadataDownloadPeerDelta::Source {
                    source: source(6, String::new()),
                    description_only: false,
                },
            )
            .unwrap();
        let counts = |session, at| {
            store
                .download_useful_source_counts(&[job.token], session, at, 30)
                .unwrap()
        };
        assert_eq!(counts([1; 16], 42), [1]);
        assert_eq!(counts([1; 16], 73), [0]);
        assert_eq!(counts([2; 16], 42), [0]);
        store.connection().unwrap().execute(
            "INSERT INTO download_job_pieces(job_id,piece_index,state,prefix_bytes,present_bytes,updated_at_s)
             VALUES(?1,0,'Verified',16,16,45)", [job.token.job_id],
        ).unwrap();
        assert_eq!(counts([1; 16], 45), [0]);
    }
}
