//! Admission rules shared by every writer of accepted content identity.

use anyhow::{Result, ensure};
use rusqlite::{Connection, params};

use crate::MetadataContentConflict;

/// Network observations may enrich accepted content, but cannot redefine it.
pub(crate) fn check_accepted_identity(
    conn: &Connection,
    hash: &[u8],
    size_bytes: i64,
    aich_root: Option<&[u8]>,
) -> Result<()> {
    check_accepted_claims(conn, hash, Some(size_bytes), aich_root)
}

pub(crate) fn check_accepted_claims(
    conn: &Connection,
    hash: &[u8],
    size_bytes: Option<i64>,
    aich_root: Option<&[u8]>,
) -> Result<()> {
    // WHY: a removed download's completion history remains identity authority,
    // while an incomplete job still needs to learn provisional size/root claims.
    let mut stmt = conn.prepare_cached(
        "SELECT size_bytes, aich_root FROM download_history WHERE ed2k_hash = ?1
             UNION ALL
             SELECT f.size_bytes, coalesce(c.aich_root, f.aich_root)
             FROM known_files f
             LEFT JOIN verified_local_content c ON c.known_file_id = f.id
             WHERE f.ed2k_hash = ?1",
    )?;
    let rows = stmt.query_map(params![hash], |row| {
        Ok((
            row.get::<_, Option<i64>>(0)?,
            row.get::<_, Option<Vec<u8>>>(1)?,
        ))
    })?;
    for row in rows {
        let (stored_size, stored_root) = row?;
        ensure!(
            stored_size
                .zip(size_bytes)
                .is_none_or(|(stored, claimed)| stored == claimed),
            MetadataContentConflict("ED2K identity has conflicting file size")
        );
        ensure!(
            stored_root
                .as_deref()
                .zip(aich_root)
                .is_none_or(|(a, b)| a == b),
            MetadataContentConflict("ED2K identity has conflicting AICH root")
        );
    }
    Ok(())
}
