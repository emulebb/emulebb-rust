//! Bounded local-evidence enrichment for the selected result page.

use anyhow::Result;
use rusqlite::{Connection, params};

use crate::{
    JobId, MetadataContentConflict,
    content_identity::check_accepted_claims,
    local_catalog::VERIFIED_SHARE_EXISTS_SQL,
    search_model::{MetadataSearchLocalEvidence, MetadataSearchResultHeader},
    store::decode_fixed_hex,
};

// Each branch seeks one exact index prefix before comparing attempt IDs.
// Neither long incompatible histories nor timestamp order affect the result.
macro_rules! cancellation_head {
    ($index:literal, $constraints:literal) => {
        concat!(
            "coalesce((SELECT job_id FROM download_job_outcomes INDEXED BY ",
            $index,
            " WHERE ed2k_hash=input.hash AND outcome='cancelled' ",
            $constraints,
            " ORDER BY job_id DESC LIMIT 1),0)"
        )
    };
}

const LOCAL_EVIDENCE_SQL: &str = concat!(
    "SELECT EXISTS(SELECT 1 FROM library_files WHERE known_file_id=k.id),
        EXISTS(SELECT 1 FROM local_file_instances i INDEXED BY local_file_instances_content_idx
            JOIN temp.session_verified_local_paths v ON v.path_id=i.path_id
            AND v.verified_fingerprint=i.verified_fingerprint
            WHERE i.known_file_id=k.id AND ",
    crate::local_catalog::unexcluded_identity_sql!("i"),
    "),
        coalesce(k.sharing_enabled,0),
        (SELECT id FROM download_jobs WHERE known_file_id=k.id
            AND removed_at_s IS NULL AND finalized_at_s IS NULL
            AND (?2 IS NULL OR expected_size_bytes IS NULL OR expected_size_bytes=?2)
            AND (?3 IS NULL OR aich_root IS NULL OR aich_root=?3)),
        (SELECT outcome_at_s FROM download_job_outcomes
         WHERE ed2k_hash=input.hash AND outcome='completed'
         ORDER BY job_id DESC LIMIT 1),
        cancellation.job_id,cancellation.outcome_at_s
     FROM (SELECT ?1 AS hash) input
     LEFT JOIN known_files k ON k.ed2k_hash=input.hash
     LEFT JOIN download_job_outcomes cancellation ON cancellation.job_id=nullif(CASE
         WHEN ?2 IS NULL AND ?3 IS NULL THEN ",
    cancellation_head!("download_job_outcomes_latest_idx", ""),
    " WHEN ?3 IS NULL THEN max(",
    cancellation_head!(
        "download_job_outcomes_cancelled_size_idx",
        "AND expected_size_bytes=?2"
    ),
    ",",
    cancellation_head!(
        "download_job_outcomes_cancelled_size_idx",
        "AND expected_size_bytes IS NULL"
    ),
    ") WHEN ?2 IS NULL THEN max(",
    cancellation_head!(
        "download_job_outcomes_cancelled_aich_idx",
        "AND cancelled_aich_root=?3"
    ),
    ",",
    cancellation_head!(
        "download_job_outcomes_cancelled_aich_idx",
        "AND cancelled_aich_root IS NULL"
    ),
    ") ELSE max(",
    cancellation_head!(
        "download_job_outcomes_cancelled_size_aich_idx",
        "AND expected_size_bytes=?2 AND cancelled_aich_root=?3"
    ),
    ",",
    cancellation_head!(
        "download_job_outcomes_cancelled_size_aich_idx",
        "AND expected_size_bytes=?2 AND cancelled_aich_root IS NULL"
    ),
    ",",
    cancellation_head!(
        "download_job_outcomes_cancelled_size_aich_idx",
        "AND expected_size_bytes IS NULL AND cancelled_aich_root=?3"
    ),
    ",",
    cancellation_head!(
        "download_job_outcomes_cancelled_size_aich_idx",
        "AND expected_size_bytes IS NULL AND cancelled_aich_root IS NULL"
    ),
    ") END,0)"
);

pub(super) fn attach(conn: &Connection, results: &mut [MetadataSearchResultHeader]) -> Result<()> {
    if results.is_empty() {
        return Ok(());
    }
    let mut local = conn.prepare_cached(LOCAL_EVIDENCE_SQL)?;
    let mut verified_share = conn.prepare_cached(VERIFIED_SHARE_EXISTS_SQL)?;
    for result in results {
        let hash = decode_fixed_hex(&result.file_hash, 16, "ED2K hash")?;
        let Ok(size) = result.size_bytes.map(i64::try_from).transpose() else {
            continue;
        };
        let aich = (!result.summary.aich_hash.is_empty())
            .then(|| data_encoding::BASE32_NOPAD.decode(result.summary.aich_hash.as_bytes()))
            .transpose()?;
        if let Err(error) = check_accepted_claims(conn, &hash, size, aich.as_deref()) {
            // A contradictory remote claim is still a result. Its hash cannot
            // be presented as evidence that the claimed file exists locally.
            if error.is::<MetadataContentConflict>() {
                continue;
            }
            return Err(error);
        }
        let (mut evidence, sharing_enabled) =
            local.query_row(params![&hash, size, aich], |row| {
                Ok((
                    MetadataSearchLocalEvidence {
                        in_library: row.get(0)?,
                        on_disk: row.get(1)?,
                        shared: false,
                        download_id: row.get(3)?,
                        last_completed_at_s: row.get(4)?,
                        last_cancellation: row.get::<_, Option<JobId>>(5)?.zip(row.get(6)?),
                    },
                    row.get::<_, bool>(2)?,
                ))
            })?;
        if evidence.on_disk && sharing_enabled {
            evidence.shared = verified_share.query_row([&hash], |row| row.get(0))?;
        }
        result.local = evidence;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use rusqlite::StatementStatus;

    use super::*;

    #[test]
    fn evidence_seeks_one_among_a_hundred_thousand_files_and_outcomes() {
        let store = crate::MetadataStore::in_memory().unwrap();
        let conn = store.connection().unwrap();
        conn.execute_batch(
            "WITH RECURSIVE files(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM files WHERE n<100000)
             INSERT INTO known_files(id,ed2k_hash,size_bytes,display_name,first_seen_at_s,last_seen_at_s,updated_at_s)
             SELECT n,CAST(printf('%016d',n) AS BLOB),32,'sample.bin',0,0,0 FROM files;
             INSERT INTO download_job_outcomes(job_id,ed2k_hash,expected_size_bytes,outcome,outcome_at_s)
             SELECT id,ed2k_hash,32,'completed',id FROM known_files;
             INSERT INTO download_job_outcomes(job_id,ed2k_hash,expected_size_bytes,outcome,outcome_at_s,cancelled_aich_root)
             VALUES(100001,x'30303030303030303030303939393939',32,'cancelled',1,zeroblob(20));
             WITH RECURSIVE attempts(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM attempts WHERE n<10000)
             INSERT INTO download_job_outcomes(job_id,ed2k_hash,expected_size_bytes,outcome,outcome_at_s,cancelled_aich_root)
             SELECT 100001+n,x'30303030303030303030303939393939',32,'cancelled',2,
                 x'0101010101010101010101010101010101010101' FROM attempts
             UNION ALL SELECT 110001+n,x'30303030303030303030303939393939',64,'cancelled',3,
                 zeroblob(20) FROM attempts;
             ANALYZE;",
        ).unwrap();
        let hash = b"0000000000099999";
        let root = [0_u8; 20];
        for (size, aich, expected) in [
            (None, None, 120_001),
            (Some(32), None, 110_001),
            (None, Some(root.as_slice()), 120_001),
            (Some(32), Some(root.as_slice()), 100_001),
        ] {
            let mut query = conn.prepare(LOCAL_EVIDENCE_SQL).unwrap();
            let result: (i64, i64) = query
                .query_row(params![hash.as_slice(), size, aich], |row| {
                    Ok((row.get(4)?, row.get(5)?))
                })
                .unwrap();
            assert_eq!(result, (99_999, expected));
            assert_eq!(query.get_status(StatementStatus::FullscanStep), 0);
            assert_eq!(query.get_status(StatementStatus::Sort), 0);
            assert!(query.get_status(StatementStatus::VmStep) < 400);
        }
    }
}
