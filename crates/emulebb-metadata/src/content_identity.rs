//! Admission rules shared by every writer of accepted content identity.

use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension};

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
    let accepted = conn
        .prepare_cached("SELECT size_bytes, aich_root FROM known_files WHERE ed2k_hash = ?1")?
        .query_row([hash], |row| {
            Ok((
                row.get::<_, Option<i64>>(0)?,
                row.get::<_, Option<Vec<u8>>>(1)?,
            ))
        })
        .optional()?;
    if let Some((stored_size, stored_root)) = accepted {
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
