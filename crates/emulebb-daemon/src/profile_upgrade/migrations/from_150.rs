use anyhow::{Result, ensure};
use emulebb_kad_proto::Ed2kHash;
use rusqlite::{OptionalExtension, Transaction};

use super::Migration;

pub(super) const STEP: Migration = Migration {
    from: 150,
    database: canonicalize_keyword_file_ids,
};

/// Schema 150 and earlier indexed incoming PUBLISH_KEY_REQ file IDs as
/// the exact 16 wire bytes. Convert only that cache, once, under the
/// profile upgrade transaction. Other eD2K hashes are already canonical.
fn canonicalize_keyword_file_ids(tx: &Transaction<'_>) -> Result<()> {
    let mut read = tx.prepare(
        "SELECT id, ed2k_hash FROM kad_keyword_publishes WHERE id >= ?1 ORDER BY id LIMIT 1",
    )?;
    let mut partner = tx.prepare(
        "SELECT peer.id FROM kad_keyword_publishes AS current
         JOIN kad_keyword_publishes AS peer
           ON peer.target_node_id = current.target_node_id
          AND peer.size_bytes = current.size_bytes AND peer.ed2k_hash = ?2
         WHERE current.id = ?1",
    )?;
    let mut update = tx.prepare(
        "UPDATE kad_keyword_publishes SET ed2k_hash = ?2,
            known_file_id = (SELECT id FROM known_files WHERE ed2k_hash = ?2)
         WHERE id = ?1",
    )?;
    // WHY: the conversion is its own inverse. Two different rows can swap
    // unique keys. Hold just one row during such a swap, preserving both IDs,
    // payloads and insertion order without materializing the whole cache.
    tx.execute_batch(
        "CREATE TEMP TABLE keyword_swap AS SELECT * FROM kad_keyword_publishes WHERE 0",
    )?;
    let mut cursor = Some(i64::MIN);
    while let Some(first) = cursor {
        let Some((id, wire)) = read
            .query_row([first], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, [u8; 16]>(1)?))
            })
            .optional()?
        else {
            break;
        };
        cursor = id.checked_add(1);
        let canonical = Ed2kHash::from_kad_uint128_wire_bytes(wire).0;
        if wire == canonical {
            continue;
        }
        let other: Option<i64> = partner
            .query_row((id, canonical), |row| row.get(0))
            .optional()?;
        if let Some(other) = other {
            if other < id {
                // The earlier member already exchanged this pair.
                continue;
            }
            tx.execute(
                "INSERT INTO temp.keyword_swap SELECT * FROM kad_keyword_publishes WHERE id = ?1",
                [other],
            )?;
            ensure!(tx.execute("DELETE FROM kad_keyword_publishes WHERE id = ?1", [other])? == 1);
        }
        ensure!(update.execute((id, canonical))? == 1);
        if other.is_some() {
            ensure!(tx.execute(
                "INSERT INTO kad_keyword_publishes(
                    id, size_bytes, target_node_id, ed2k_hash, known_file_id, raw_tags,
                    publisher_observations, load, valid, observed_at_s)
                 SELECT id, size_bytes, target_node_id, ?1,
                    (SELECT id FROM known_files WHERE ed2k_hash = ?1),
                    raw_tags, publisher_observations, load, valid, observed_at_s FROM temp.keyword_swap",
                [wire],
            )? == 1);
            tx.execute("DELETE FROM temp.keyword_swap", [])?;
        }
    }
    tx.execute_batch("DROP TABLE temp.keyword_swap")?;
    Ok(())
}
