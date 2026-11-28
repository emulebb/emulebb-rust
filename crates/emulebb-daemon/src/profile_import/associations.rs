//! Match portable stock names without changing the native path or choosing an
//! identity based on archive row order.

use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use emulebb_metadata::{
    MetadataFileImportRecord, NativeFileFingerprint, NativeFileIdentityEvidence,
    canonical_profile_filename,
};
use rusqlite::{Connection, OptionalExtension, Statement, params};
use serde::Deserialize;

use super::{MAX_PATH_BYTES, MAX_RECORD_BYTES, archive_path_fits};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NameMatch {
    Exact,
    Normalized,
}

fn compare_name(native: &str, archived: &str) -> Option<NameMatch> {
    if native == archived {
        return Some(NameMatch::Exact);
    }
    (canonical_profile_filename(native) == canonical_profile_filename(archived))
        .then_some(NameMatch::Normalized)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArchiveName {
    display_name: String,
    file_hash: String,
    file_size: u64,
    modified_s: i64,
    aich_root: Option<String>,
}

pub(super) enum AliasResolution {
    Matched {
        path: PathBuf,
        fingerprint: NativeFileFingerprint,
        evidence: NativeFileIdentityEvidence,
        kind: NameMatch,
    },
    Unavailable,
    Unmatched,
    Changed,
    Ambiguous,
}

pub(super) struct ArchiveAssociations(Option<Connection>);

impl ArchiveAssociations {
    pub(super) fn prepare(source: &Connection) -> Result<Self> {
        let needed = visit_archive_links(source, |_, archived, raw| {
            let matched = Path::new(raw)
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| compare_name(name, &archived.display_name));
            Ok(matched == Some(NameMatch::Normalized))
        })?;
        if !needed {
            return Ok(Self(None));
        }

        // SQLite's empty filename creates a private temporary database. Keep
        // the archive read-only and the cache small regardless of alias count.
        let mut db = Connection::open("")?;
        db.execute_batch(
            r#"
            PRAGMA cache_size = -2048;
            PRAGMA temp_store = FILE;
            PRAGMA journal_mode = OFF;
            CREATE TABLE records(
                id INTEGER PRIMARY KEY, spelling TEXT NOT NULL, canonical TEXT NOT NULL,
                size_bytes INTEGER NOT NULL, mtime INTEGER NOT NULL, file_hash TEXT NOT NULL,
                aich_root TEXT);
            CREATE INDEX canonical_claims ON records(canonical, size_bytes, mtime);
            CREATE INDEX exact_claims ON records(spelling, size_bytes, mtime);
            CREATE TABLE bindings(
                path TEXT NOT NULL, id INTEGER NOT NULL, basename TEXT NOT NULL,
                normalized INTEGER NOT NULL, fingerprint BLOB NOT NULL, secondary BLOB,
                PRIMARY KEY(path, id));
            CREATE TABLE identities(
                native_id BLOB NOT NULL, path TEXT NOT NULL, id INTEGER NOT NULL,
                PRIMARY KEY(native_id, path, id));
            CREATE TABLE ambiguous(path TEXT PRIMARY KEY);
            CREATE TABLE disputed_names(
                canonical TEXT, size_bytes INTEGER, mtime INTEGER,
                PRIMARY KEY(canonical, size_bytes, mtime)) WITHOUT ROWID;
            "#,
        )?;
        let tx = db.transaction()?;
        visit_archive_names(source, |id, archived| {
            tx.execute(
                "INSERT INTO records VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    id,
                    archived.display_name,
                    canonical_profile_filename(&archived.display_name).as_ref(),
                    i64::try_from(archived.file_size)?,
                    archived.modified_s,
                    archived.file_hash.to_ascii_lowercase(),
                    archived.aich_root.as_deref().map(str::to_ascii_lowercase),
                ],
            )?;
            Ok(false)
        })?;
        visit_archive_links(source, |id, archived, raw| {
            let path = Path::new(raw);
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                return Ok(false);
            };
            let Some(kind) = compare_name(name, &archived.display_name) else {
                return Ok(false);
            };
            let path = emulebb_ed2k::long_path::long_path(&path);
            let Some((fingerprint, evidence)) = opened_identity(&path) else {
                return Ok(false);
            };
            if fingerprint.size_bytes != archived.file_size
                || fingerprint.modified.seconds != archived.modified_s
            {
                return Ok(false);
            }
            tx.execute(
                "INSERT OR IGNORE INTO bindings VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    raw,
                    id,
                    name,
                    kind == NameMatch::Normalized,
                    fingerprint.storage_bytes(),
                    evidence
                        .secondary()
                        .map(|identity| identity.storage_bytes())
                ],
            )?;
            for identity in std::iter::once(evidence.primary()).chain(evidence.secondary()) {
                tx.execute(
                    "INSERT OR IGNORE INTO identities VALUES (?1, ?2, ?3)",
                    params![identity.storage_bytes(), raw, id],
                )?;
            }
            Ok(false)
        })?;
        tx.execute_batch(
            r#"
            INSERT INTO ambiguous
            SELECT b.path FROM bindings b JOIN records r ON r.id=b.id
            GROUP BY b.path
            HAVING count(DISTINCT r.file_hash) > 1 OR count(DISTINCT r.aich_root) > 1
                OR count(DISTINCT b.fingerprint) > 1;

            INSERT OR IGNORE INTO ambiguous
            SELECT i.path
            FROM identities i JOIN (
                SELECT x.native_id FROM identities x JOIN records r ON r.id=x.id
                GROUP BY x.native_id
                HAVING count(DISTINCT r.file_hash) > 1 OR count(DISTINCT r.aich_root) > 1
                    OR count(DISTINCT r.size_bytes) > 1
            ) bad ON bad.native_id=i.native_id;

            INSERT INTO disputed_names
            SELECT canonical, size_bytes, mtime FROM records
            GROUP BY canonical, size_bytes, mtime
            HAVING count(DISTINCT file_hash) > 1 OR count(DISTINCT aich_root) > 1;

            INSERT OR IGNORE INTO ambiguous
            SELECT b.path
            FROM bindings b JOIN records r ON r.id=b.id
            WHERE b.normalized AND (
                EXISTS (
                    SELECT 1 FROM records exact
                    WHERE exact.spelling=b.basename AND exact.size_bytes=r.size_bytes AND exact.mtime=r.mtime
                )
                OR EXISTS (
                    SELECT 1 FROM disputed_names contender
                    WHERE contender.canonical=r.canonical
                      AND contender.size_bytes=r.size_bytes AND contender.mtime=r.mtime
                )
            );
            "#,
        )?;
        tx.commit()?;
        Ok(Self(Some(db)))
    }

    pub(super) fn resolve(
        &self,
        raw: &str,
        id: i64,
        entry: &MetadataFileImportRecord,
    ) -> Result<AliasResolution> {
        use AliasResolution::*;
        let path = Path::new(raw);
        let Some(kind) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| compare_name(n, &entry.display_name))
        else {
            return Ok(Unmatched);
        };
        let path = emulebb_ed2k::long_path::long_path(&path);
        let Some((fingerprint, evidence)) = opened_identity(&path) else {
            return Ok(Unavailable);
        };
        if fingerprint.size_bytes != entry.file_size
            || fingerprint.modified.seconds != entry.modified_s
        {
            return Ok(Changed);
        }

        if let Some(db) = &self.0 {
            if db.query_row(
                "SELECT EXISTS(SELECT 1 FROM ambiguous WHERE path=?1)",
                [raw],
                |row| row.get(0),
            )? {
                return Ok(Ambiguous);
            }
            let still_same: Option<bool> = db.query_row(
                "SELECT fingerprint=?3 AND secondary IS ?4 FROM bindings WHERE path=?1 AND id=?2",
                params![raw, id, fingerprint.storage_bytes(), evidence.secondary().map(|identity| identity.storage_bytes())],
                |row| row.get(0),
            ).optional()?;
            if still_same != Some(true) {
                return Ok(Changed);
            }
        }
        Ok(Matched {
            path,
            fingerprint,
            evidence,
            kind,
        })
    }
}

fn opened_identity(path: &Path) -> Option<(NativeFileFingerprint, NativeFileIdentityEvidence)> {
    let file = std::fs::File::open(path).ok()?;
    emulebb_ed2k::ed2k_transfer::Ed2kTransferRuntime::opened_source_identity(&file).ok()
}

fn archive_names(source: &Connection) -> Result<Statement<'_>> {
    Ok(source.prepare(
        "SELECT id, CASE WHEN typeof(record)='text' AND octet_length(record)<=?1 THEN record END
         FROM known_files ORDER BY id",
    )?)
}

fn visit_archive_names(
    source: &Connection,
    mut visit: impl FnMut(i64, &ArchiveName) -> Result<bool>,
) -> Result<bool> {
    let mut records = archive_names(source)?;
    let mut records = records.query([MAX_RECORD_BYTES as i64])?;
    while let Some(row) = records.next()? {
        let id = row.get(0)?;
        let raw = row
            .get_ref(1)?
            .as_str()
            .context("known-file record must be text no larger than 64 KiB")?;
        let archived: ArchiveName =
            serde_json::from_str(raw).context("invalid known-file record JSON")?;
        if visit(id, &archived)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn visit_archive_links(
    source: &Connection,
    mut visit: impl FnMut(i64, &ArchiveName, &str) -> Result<bool>,
) -> Result<bool> {
    let mut paths = source.prepare(
        "SELECT CASE WHEN typeof(path)='text' AND octet_length(path)<=?2 THEN path END
         FROM file_paths WHERE known_file_id=?1 ORDER BY 1",
    )?;
    visit_archive_names(source, |id, archived| {
        let mut aliases = paths.query(params![id, MAX_PATH_BYTES as i64])?;
        while let Some(row) = aliases.next()? {
            let raw = row
                .get_ref(0)?
                .as_str()
                .context("profile exchange alias must be a bounded native path")?;
            ensure!(
                archive_path_fits(raw),
                "profile exchange alias exceeds native path length"
            );
            if visit(id, archived, raw)? {
                return Ok(true);
            }
        }
        Ok(false)
    })
}
