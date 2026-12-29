use std::{
    collections::{BTreeMap, HashSet},
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use emulebb_ed2k::ed2k_transfer::ED2K_PART_SIZE;
use emulebb_metadata::{
    ED2K_MAX_FILE_SIZE, MetadataAichRecoverySet, MetadataContentConflict, MetadataFileImportRecord,
    MetadataSharedDirectoryRoot, MetadataStore, NativePath,
};
use serde::{Deserialize, Deserializer, Serialize, de};

use crate::DaemonProfile;

mod associations;
use associations::{AliasResolution, ArchiveAssociations, NameMatch};

struct ImportCounts {
    imported_known_files: usize,
    skipped_native_known_files: usize,
    merged_shared_roots: usize,
}

#[derive(Default)]
struct PathCounts {
    exact: usize,
    normalized: usize,
    unmatched: usize,
    conflicting: usize,
    ambiguous: usize,
    changed: usize,
    unavailable: usize,
}

impl PathCounts {
    fn accept(&mut self, kind: NameMatch) {
        match kind {
            NameMatch::Exact => self.exact += 1,
            NameMatch::Normalized => self.normalized += 1,
        }
    }
}

type ImportedPath = (
    MetadataFileImportRecord,
    PathBuf,
    emulebb_metadata::NativeFileFingerprint,
    emulebb_metadata::NativeFileIdentityEvidence,
);

/// The read-only archive, live destination, and mode shared by bounded merge batches.
struct ExchangeMerge<'a> {
    source: &'a rusqlite::Connection,
    metadata: &'a MetadataStore,
    associations: ArchiveAssociations,
    hashes_only: bool,
}

const MANIFEST_SCHEMA: &str = "emulebb.profile-exchange.v2";
const MAX_MD4_BYTES: usize = (ED2K_MAX_FILE_SIZE / ED2K_PART_SIZE + 1) as usize * 16;
const MAX_AICH_BYTES: usize = ED2K_MAX_FILE_SIZE.div_ceil(ED2K_PART_SIZE) as usize * 20;
const MAX_RECOVERY_PART_BYTES: usize = 53 * 20;
const MAX_ARCHIVE_SQLITE_ROW_BYTES: i32 = 8 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 4 * 1024 * 1024;
const MAX_RECORD_BYTES: usize = 64 * 1024;
const MAX_SHARED_ROOTS: usize = 1_024;
// Preserve Windows extended paths, including three-byte UTF-8 BMP characters.
const MAX_PATH_BYTES: usize = 32_767 * 3;
const KNOWN_BATCH_BYTES: usize = 4 * 1024 * 1024;
const RECOVERY_BATCH_BYTES: usize = 8 * 1024 * 1024;
const UPLOAD_PRIORITIES: &[&str] = &["auto", "verylow", "low", "normal", "high", "release"];

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArchiveHeader {
    schema: String,
    target_platform: String,
    #[serde(rename = "source", deserialize_with = "deserialize_source_object")]
    _source: (),
    #[serde(deserialize_with = "deserialize_shared_roots")]
    shared_roots: Vec<ProfileImportRoot>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProfileImportRoot {
    #[serde(deserialize_with = "deserialize_archive_path")]
    path: String,
    origin: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProfileImportKnownFile {
    file_hash: String,
    display_name: String,
    file_size: u64,
    modified_s: i64,
    #[serde(skip_deserializing)]
    md4_hashset: Vec<String>,
    aich_root: Option<String>,
    #[serde(skip_deserializing)]
    aich_hashset: Vec<String>,
    upload_priority: String,
    auto_upload_priority: bool,
    all_time_uploaded_bytes: u64,
    all_time_upload_requests: u64,
    all_time_upload_accepts: u64,
    last_upload_requested_at_seconds: Option<i64>,
}

fn deserialize_shared_roots<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<ProfileImportRoot>, D::Error> {
    struct Roots;
    impl<'de> de::Visitor<'de> for Roots {
        type Value = Vec<ProfileImportRoot>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "at most {MAX_SHARED_ROOTS} shared roots")
        }

        fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut roots = Vec::new();
            for _ in 0..MAX_SHARED_ROOTS {
                let Some(root) = seq.next_element()? else {
                    return Ok(roots);
                };
                roots.push(root);
            }
            if seq.next_element::<de::IgnoredAny>()?.is_some() {
                return Err(de::Error::custom("too many shared roots"));
            }
            Ok(roots)
        }
    }
    deserializer.deserialize_seq(Roots)
}

fn deserialize_source_object<'de, D: Deserializer<'de>>(deserializer: D) -> Result<(), D::Error> {
    struct SourceObject;
    impl<'de> de::Visitor<'de> for SourceObject {
        type Value = ();

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an archive source object")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            while map
                .next_entry::<de::IgnoredAny, de::IgnoredAny>()?
                .is_some()
            {}
            Ok(())
        }
    }
    deserializer.deserialize_map(SourceObject)
}

fn archive_path_fits(path: &str) -> bool {
    path.len() <= MAX_PATH_BYTES && (!cfg!(windows) || path.encode_utf16().count() <= 32_767)
}

fn deserialize_archive_path<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<String, D::Error> {
    struct NativePathText;
    impl de::Visitor<'_> for NativePathText {
        type Value = String;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "a native path of at most {MAX_PATH_BYTES} UTF-8 bytes")
        }

        fn visit_str<E: de::Error>(self, value: &str) -> Result<String, E> {
            if !archive_path_fits(value) {
                return Err(E::custom("oversized shared-root path"));
            }
            Ok(value.to_owned())
        }
    }
    deserializer.deserialize_str(NativePathText)
}

fn archive_hash_blob<'row>(
    row: &'row rusqlite::Row<'_>,
    column: usize,
    width: usize,
    error: &'static str,
) -> Result<&'row [u8]> {
    let bytes = row.get_ref(column)?.as_blob().context(error)?;
    ensure!(bytes.len().is_multiple_of(width), "{error}");
    Ok(bytes)
}

// Each stored hash owns its hex bytes and String slot. The validation scratch
// for one file adds at most the original packed bytes.
fn hex_hash_budget(count: usize, width: usize) -> usize {
    count * (2 * width + std::mem::size_of::<String>())
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileImportApplySummary {
    manifest: PathBuf,
    imported_known_files: usize,
    skipped_native_known_files: usize,
    merged_shared_roots: usize,
    imported_recovery_sets: usize,
    rejected_recovery_sets: usize,
    recovery_rejection_reasons: BTreeMap<String, usize>,
    unmatched_paths: usize,
    conflicting_paths: usize,
    exact_paths: usize,
    normalized_paths: usize,
    ambiguous_paths: usize,
    changed_metadata_paths: usize,
    unavailable_paths: usize,
}

pub fn apply_profile_import(
    profile: &DaemonProfile,
    manifest_path: &Path,
    hashes_only: bool,
) -> Result<ProfileImportApplySummary> {
    use rusqlite::{Connection, OpenFlags, limits::Limit};
    let source = Connection::open_with_flags(manifest_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    source.set_limit(Limit::SQLITE_LIMIT_LENGTH, MAX_ARCHIVE_SQLITE_ROW_BYTES)?;
    source.execute_batch("PRAGMA query_only=ON; PRAGMA cache_size=-8192; BEGIN")?;
    // WHY: octet_length on a table column can check on-disk size before
    // fetching the value. SQLite and Rust both see only admitted field bytes.
    let header: ArchiveHeader = {
        let text: String = source
            .query_row(
                "SELECT CASE WHEN typeof(value) = 'text' AND octet_length(value) <= ?1
                         THEN value END FROM header",
                [MAX_HEADER_BYTES as i64],
                |row| row.get(0),
            )
            .context("profile exchange header must be text no larger than 4 MiB")?;
        serde_json::from_str(&text).map_err(|_| {
            anyhow::anyhow!("invalid profile exchange header or shared-root limits exceeded")
        })?
    };
    ensure!(
        header.schema == MANIFEST_SCHEMA,
        "unsupported profile exchange format"
    );
    ensure!(
        hashes_only || header.target_platform == NativePath::platform(),
        "profile import targets a different platform"
    );
    let mut shared_roots = if hashes_only {
        Vec::new()
    } else {
        validate_shared_roots(header.shared_roots)?
    };
    let associations = ArchiveAssociations::prepare(&source)?;
    let metadata = profile.open_metadata_store()?;
    let mut total = ImportCounts {
        imported_known_files: 0,
        skipped_native_known_files: 0,
        merged_shared_roots: 0,
    };
    let merger = ExchangeMerge {
        source: &source,
        metadata: &metadata,
        associations,
        hashes_only,
    };
    let mut query = source.prepare(
        "SELECT CASE WHEN typeof(record) = 'text' AND octet_length(record) <= ?1 THEN record END,
                CASE WHEN typeof(md4) = 'blob' AND octet_length(md4) <= ?2 THEN md4 END,
                CASE WHEN typeof(aich) = 'blob' AND octet_length(aich) <= ?3 THEN aich END,
                id FROM known_files ORDER BY id",
    )?;
    let mut rows = query.query(rusqlite::params![
        MAX_RECORD_BYTES as i64,
        MAX_MD4_BYTES as i64,
        MAX_AICH_BYTES as i64
    ])?;
    let mut batch = Vec::new();
    let mut batch_bytes = 0usize;
    let mut count = 0usize;
    let mut paths_batch: Vec<i64> = Vec::new();
    let mut path_counts = PathCounts::default();
    while let Some(row) = rows.next()? {
        let record = row
            .get_ref(0)?
            .as_str()
            .context("known-file record must be text no larger than 64 KiB")?;
        let md4 = archive_hash_blob(row, 1, 16, "invalid or oversized packed MD4 hashset")?;
        let aich = archive_hash_blob(row, 2, 20, "invalid or oversized packed AICH hashset")?;
        let record_bytes = record.len()
            + hex_hash_budget(md4.len() / 16, 16)
            + hex_hash_budget(aich.len() / 20, 20);
        if batch_bytes + record_bytes > KNOWN_BATCH_BYTES && !batch.is_empty() {
            merger.merge_batch(
                &mut shared_roots,
                &mut batch,
                &mut total,
                &mut paths_batch,
                &mut path_counts,
            )?;
            batch_bytes = 0;
        }
        let mut record: ProfileImportKnownFile = serde_json::from_str(record)
            .map_err(|_| anyhow::anyhow!("invalid known-file record JSON"))?;
        record.md4_hashset = md4.as_chunks::<16>().0.iter().map(hex::encode).collect();
        record.aich_hashset = aich.as_chunks::<20>().0.iter().map(hex::encode).collect();
        let id: i64 = row.get(3)?;
        paths_batch.push(id);
        batch.push(record);
        batch_bytes += record_bytes;
        count += 1;
        if batch.len() == 128 {
            merger.merge_batch(
                &mut shared_roots,
                &mut batch,
                &mut total,
                &mut paths_batch,
                &mut path_counts,
            )?;
            batch_bytes = 0;
        }
    }
    if !batch.is_empty() {
        merger.merge_batch(
            &mut shared_roots,
            &mut batch,
            &mut total,
            &mut paths_batch,
            &mut path_counts,
        )?;
    }
    ensure!(count > 0, "profile exchange contains no known files");
    let mut summary = apply_summary(manifest_path, total);
    summary.unmatched_paths = path_counts.unmatched;
    summary.conflicting_paths = path_counts.conflicting;
    summary.exact_paths = path_counts.exact;
    summary.normalized_paths = path_counts.normalized;
    summary.ambiguous_paths = path_counts.ambiguous;
    summary.changed_metadata_paths = path_counts.changed;
    summary.unavailable_paths = path_counts.unavailable;
    let mut sets = source.prepare(
        "SELECT CASE WHEN typeof(root) = 'blob' AND octet_length(root) = 20 THEN root END,
                CASE WHEN typeof(size_bytes) = 'integer' THEN size_bytes END
         FROM recovery_sets ORDER BY 1, 2",
    )?;
    let mut sets = sets.query([])?;
    let mut leaves_query = source.prepare(
        "SELECT part_index,
                CASE WHEN typeof(leaves) = 'blob' AND octet_length(leaves) <= ?3 THEN leaves END
         FROM recovery_parts WHERE root = ?1 AND size_bytes = ?2 ORDER BY part_index",
    )?;
    let mut recovery_batch = Vec::new();
    let mut recovery_bytes = 0usize;
    while let Some(row) = sets.next()? {
        let recovery_identity = (|| -> Result<([u8; 20], i64)> {
            let root = row.get_ref(0)?.as_blob().context("invalid recovery root")?;
            let size: i64 = row.get(1).context("invalid recovery size")?;
            ensure!(
                size > 0 && size as u64 <= ED2K_MAX_FILE_SIZE,
                "invalid recovery size"
            );
            Ok((root.try_into()?, size))
        })();
        let (master, size) = match recovery_identity {
            Ok(identity) => identity,
            Err(error) => {
                reject_recovery(&mut summary, error);
                continue;
            }
        };
        if !metadata.has_live_aich_content(&master, size)? {
            continue;
        }
        // Reserve the worst case from the admitted geometry before copying rows.
        // A single maximum-sized file is valid even when it fills its own batch.
        let part_count = (size as u64).div_ceil(ED2K_PART_SIZE) as usize;
        let max_set_bytes =
            part_count * (MAX_RECOVERY_PART_BYTES + std::mem::size_of::<Vec<u8>>() + 20);
        if !recovery_batch.is_empty() && recovery_bytes + max_set_bytes > RECOVERY_BATCH_BYTES {
            flush_recovery_batch(&metadata, &mut recovery_batch, &mut summary)?;
            recovery_bytes = 0;
        }
        let result = (|| -> Result<MetadataAichRecoverySet> {
            let mut leaves = leaves_query.query(rusqlite::params![
                master.as_slice(),
                size,
                MAX_RECOVERY_PART_BYTES as i64,
            ])?;
            let mut parts = Vec::with_capacity(part_count);
            while let Some(row) = leaves.next()? {
                let index: i64 = row.get(0)?;
                ensure!(
                    index == parts.len() as i64 && parts.len() < part_count,
                    "invalid recovery part index"
                );
                let packed = row
                    .get_ref(1)?
                    .as_blob()
                    .context("invalid or oversized recovery part")?;
                parts.push(packed.to_vec());
            }
            let roots = emulebb_ed2k::ed2k_transfer::validate_aich_recovery_set(
                size as u64,
                master,
                &parts,
            )?;
            Ok(MetadataAichRecoverySet {
                root: master,
                size: size as u64,
                parts,
                part_roots: roots,
            })
        })();
        match result {
            Ok(entry) => {
                recovery_bytes += max_set_bytes;
                recovery_batch.push(entry);
                if recovery_batch.len() == 128 || recovery_bytes >= RECOVERY_BATCH_BYTES {
                    flush_recovery_batch(&metadata, &mut recovery_batch, &mut summary)?;
                    recovery_bytes = 0;
                }
            }
            Err(error) => reject_recovery(&mut summary, error),
        }
    }
    if !recovery_batch.is_empty() {
        flush_recovery_batch(&metadata, &mut recovery_batch, &mut summary)?;
    }

    Ok(summary)
}

fn reject_recovery(summary: &mut ProfileImportApplySummary, error: anyhow::Error) {
    summary.rejected_recovery_sets += 1;
    let reason = if summary.recovery_rejection_reasons.len() < 16 {
        error.to_string()
    } else {
        "additional rejection reasons".to_string()
    };
    *summary
        .recovery_rejection_reasons
        .entry(reason)
        .or_default() += 1;
    if summary.rejected_recovery_sets <= 8 {
        tracing::warn!(%error,"AICH recovery set rejected; MD4 cache retained");
    }
}

fn flush_recovery_batch(
    metadata: &MetadataStore,
    batch: &mut Vec<MetadataAichRecoverySet>,
    summary: &mut ProfileImportApplySummary,
) -> Result<()> {
    for result in metadata.store_aich_recovery_batch(batch)? {
        match result {
            Ok(()) => summary.imported_recovery_sets += 1,
            Err(error) => reject_recovery(summary, error),
        }
    }
    batch.clear();
    Ok(())
}

impl ExchangeMerge<'_> {
    fn merge_batch(
        &self,
        shared_roots: &mut Vec<MetadataSharedDirectoryRoot>,
        batch: &mut Vec<ProfileImportKnownFile>,
        total: &mut ImportCounts,
        paths: &mut Vec<i64>,
        path_counts: &mut PathCounts,
    ) -> Result<()> {
        let source = self.source;
        let metadata = self.metadata;
        let hashes_only = self.hashes_only;
        let known_files = validate_known_files(std::mem::take(batch))?;
        let mut files = Vec::new();
        let mut bytes = 0;
        let mut query = source.prepare(
            "SELECT CASE WHEN typeof(path) = 'text' AND octet_length(path) <= ?2 THEN path END
             FROM file_paths WHERE known_file_id = ?1 ORDER BY 1",
        )?;
        for (entry, id) in known_files.into_iter().zip(paths.drain(..)) {
            if hashes_only {
                match metadata.enrich_live_import(&entry) {
                    Ok(true) => {
                        total.skipped_native_known_files += 1;
                        continue;
                    }
                    Err(error) if error.is::<MetadataContentConflict>() => {
                        path_counts.conflicting += 1;
                        continue;
                    }
                    Ok(false) => {}
                    Err(error) => {
                        return Err(error.context("failed to enrich live imported content"));
                    }
                }
            }
            let mut found = false;
            let mut aliases = query.query(rusqlite::params![id, MAX_PATH_BYTES as i64])?;
            while let Some(row) = aliases.next()? {
                found = true;
                let path = row
                    .get_ref(0)?
                    .as_str()
                    .context("profile exchange alias must be a bounded native path")?;
                ensure!(
                    archive_path_fits(path),
                    "profile exchange alias exceeds native path length"
                );
                let (path, fingerprint, evidence, kind) =
                    match self.associations.resolve(path, id, &entry)? {
                        AliasResolution::Matched {
                            path,
                            fingerprint,
                            evidence,
                            kind,
                        } => (path, fingerprint, evidence, kind),
                        AliasResolution::Unmatched => {
                            path_counts.unmatched += 1;
                            continue;
                        }
                        AliasResolution::Unavailable => {
                            path_counts.unmatched += 1;
                            path_counts.unavailable += 1;
                            continue;
                        }
                        AliasResolution::Changed => {
                            path_counts.unmatched += 1;
                            path_counts.changed += 1;
                            continue;
                        }
                        AliasResolution::Ambiguous => {
                            path_counts.ambiguous += 1;
                            continue;
                        }
                    };
                let file_bytes = hex_hash_budget(entry.md4_hashset.len(), 16)
                    + hex_hash_budget(entry.aich_hashset.len(), 20)
                    + entry.file_hash.len()
                    + entry.display_name.len()
                    + entry.upload_priority.len()
                    + entry.aich_root.as_ref().map_or(0, String::len)
                    + path.as_os_str().len();
                if !files.is_empty() && bytes + file_bytes > KNOWN_BATCH_BYTES {
                    accept_live_batch(metadata, &mut files, total, path_counts)?;
                    bytes = 0;
                }
                bytes += file_bytes;
                files.push((kind, (entry.clone(), path, fingerprint, evidence)));
                if files.len() >= 128 {
                    accept_live_batch(metadata, &mut files, total, path_counts)?;
                    bytes = 0;
                }
            }
            if !found {
                path_counts.unmatched += 1;
            }
        }
        accept_live_batch(metadata, &mut files, total, path_counts)?;
        if !shared_roots.is_empty() {
            let roots = emulebb_core::consolidate_shared_directory_roots(
                metadata
                    .shared_directory_roots()?
                    .into_iter()
                    .chain(shared_roots.drain(..)),
            );
            let mut writer = metadata.clone();
            writer.replace_shared_directory_roots(&roots)?;
            total.merged_shared_roots += roots.len();
        }
        Ok(())
    }
}

fn accept_live_batch(
    metadata: &MetadataStore,
    candidates: &mut Vec<(NameMatch, ImportedPath)>,
    total: &mut ImportCounts,
    counts: &mut PathCounts,
) -> Result<()> {
    if candidates.is_empty() {
        return Ok(());
    }
    let (matches, files): (Vec<_>, Vec<_>) = candidates.drain(..).unzip();
    // Fast path commits one bounded batch. Retry conflicts individually so
    // one rejected record cannot overwrite accepted data or discard neighbors.
    match metadata.accept_imported_local_files(&files) {
        Ok(()) => {
            total.imported_known_files += files.len();
            for kind in matches {
                counts.accept(kind);
            }
        }
        Err(error) if error.is::<MetadataContentConflict>() => {
            for (kind, file) in matches.into_iter().zip(files) {
                match metadata.accept_imported_local_files(&[file]) {
                    Ok(()) => {
                        total.imported_known_files += 1;
                        counts.accept(kind);
                    }
                    Err(error) if error.is::<MetadataContentConflict>() => counts.conflicting += 1,
                    Err(error) => return Err(error.context("failed to persist imported content")),
                }
            }
        }
        Err(error) => return Err(error.context("failed to persist imported content batch")),
    }
    Ok(())
}

fn validate_known_files(
    files: Vec<ProfileImportKnownFile>,
) -> Result<Vec<MetadataFileImportRecord>> {
    let mut identities = HashSet::new();
    let mut known_files = Vec::with_capacity(files.len());
    for file in files {
        validate_known_file(&file)?;
        let identity = (
            file.file_hash.to_ascii_lowercase(),
            file.display_name.clone(),
            file.file_size,
            file.modified_s,
        );
        ensure!(
            identities.insert(identity),
            "profile import contains a duplicate known-file identity"
        );
        known_files.push(MetadataFileImportRecord {
            file_hash: file.file_hash,
            display_name: file.display_name,
            file_size: file.file_size,
            modified_s: file.modified_s,
            md4_hashset: file.md4_hashset,
            aich_root: file.aich_root,
            aich_hashset: file.aich_hashset,
            upload_priority: file.upload_priority,
            auto_upload_priority: file.auto_upload_priority,
            all_time_uploaded_bytes: file.all_time_uploaded_bytes,
            all_time_upload_requests: file.all_time_upload_requests,
            all_time_upload_accepts: file.all_time_upload_accepts,
            last_upload_requested_at_s: file.last_upload_requested_at_seconds,
        });
    }
    Ok(known_files)
}

fn validate_shared_roots(
    roots: Vec<ProfileImportRoot>,
) -> Result<Vec<MetadataSharedDirectoryRoot>> {
    let mut root_paths = HashSet::new();
    let mut shared_roots = Vec::with_capacity(roots.len());
    for root in roots {
        ensure!(
            !root.origin.trim().is_empty(),
            "shared-root origin must not be empty"
        );
        let path = Path::new(&root.path);
        ensure!(path.is_absolute(), "shared root must be absolute");
        ensure!(
            !path
                .components()
                .any(|component| component == Component::ParentDir),
            "shared root must not contain traversal"
        );
        let root_identity = emulebb_ed2k::long_path::long_path(path);
        ensure!(root_paths.insert(root_identity), "duplicate shared root");
        let accessible = path.is_dir();
        shared_roots.push(MetadataSharedDirectoryRoot {
            path: root.path.into(),
            watch_enabled: false,
            monitor_owned: false,
            shareable: accessible,
            accessible,
        });
    }

    Ok(shared_roots)
}

fn validate_known_file(file: &ProfileImportKnownFile) -> Result<()> {
    validate_hex(&file.file_hash, 16, "ED2K hash")?;
    ensure!(
        !file.display_name.trim().is_empty(),
        "known-file name must not be empty"
    );
    ensure!(file.file_size > 0, "known-file size must be positive");
    ensure!(
        file.file_size <= ED2K_MAX_FILE_SIZE,
        "known-file size exceeds supported eD2K geometry"
    );
    ensure!(file.modified_s > 0, "known-file mtime must be positive");
    ensure!(
        file.md4_hashset.len() == expected_md4_hash_count(file.file_size),
        "known-file MD4 hashset count does not match file size"
    );
    for hash in &file.md4_hashset {
        validate_hex(hash, 16, "MD4 part hash")?;
    }
    // WHY: trusting stock avoids payload reads, but contradictory metadata
    // must never become verified live content. Reuse protocol-layer geometry.
    emulebb_ed2k::ed2k_transfer::validate_md4_hashset(
        &file.file_hash,
        &file
            .md4_hashset
            .iter()
            .map(|h| decode_hash(h))
            .collect::<Result<Vec<_>>>()?,
    )?;
    if let Some(aich_root) = file.aich_root.as_deref() {
        validate_hex(aich_root, 20, "AICH root")?;
        ensure!(
            file.aich_hashset.is_empty()
                || file.aich_hashset.len() == expected_aich_hash_count(file.file_size),
            "known-file AICH hashset count does not match file size"
        );
    } else {
        ensure!(
            file.aich_hashset.is_empty(),
            "AICH hashset requires an AICH root"
        );
    }
    for hash in &file.aich_hashset {
        validate_hex(hash, 20, "AICH part hash")?;
    }
    if let Some(master) = file
        .aich_root
        .as_deref()
        .filter(|_| !file.aich_hashset.is_empty())
    {
        emulebb_ed2k::ed2k_transfer::validate_aich_part_hashes(
            file.file_size,
            decode_hash(master)?,
            &file
                .aich_hashset
                .iter()
                .map(|h| decode_hash(h))
                .collect::<Result<Vec<_>>>()?,
        )?;
    }
    ensure!(
        UPLOAD_PRIORITIES.contains(&file.upload_priority.as_str()),
        "unsupported upload priority"
    );
    i64::try_from(file.all_time_uploaded_bytes)
        .context("uploaded-byte total exceeds SQLite range")?;
    i64::try_from(file.all_time_upload_requests)
        .context("upload-request total exceeds SQLite range")?;
    i64::try_from(file.all_time_upload_accepts)
        .context("upload-accept total exceeds SQLite range")?;
    ensure!(
        file.last_upload_requested_at_seconds
            .is_none_or(|at| at >= 0),
        "last upload request timestamp must not be negative"
    );
    Ok(())
}

fn validate_hex(value: &str, byte_len: usize, label: &str) -> Result<()> {
    ensure!(
        value.len() == byte_len * 2 && value.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{label} must be {} hex characters",
        byte_len * 2
    );
    Ok(())
}

fn decode_hash<const N: usize>(value: &str) -> Result<[u8; N]> {
    let mut hash = [0; N];
    hex::decode_to_slice(value, &mut hash)?;
    Ok(hash)
}

fn expected_md4_hash_count(file_size: u64) -> usize {
    let whole_parts = file_size / ED2K_PART_SIZE;
    usize::try_from(whole_parts + u64::from(whole_parts > 0)).unwrap_or(usize::MAX)
}

fn expected_aich_hash_count(file_size: u64) -> usize {
    if file_size <= ED2K_PART_SIZE {
        return 0;
    }
    usize::try_from(file_size.div_ceil(ED2K_PART_SIZE)).unwrap_or(usize::MAX)
}

fn apply_summary(manifest_path: &Path, summary: ImportCounts) -> ProfileImportApplySummary {
    ProfileImportApplySummary {
        manifest: manifest_path.to_path_buf(),
        imported_known_files: summary.imported_known_files,
        skipped_native_known_files: summary.skipped_native_known_files,
        merged_shared_roots: summary.merged_shared_roots,
        unmatched_paths: 0,
        conflicting_paths: 0,
        exact_paths: 0,
        normalized_paths: 0,
        ambiguous_paths: 0,
        changed_metadata_paths: 0,
        unavailable_paths: 0,
        imported_recovery_sets: 0,
        rejected_recovery_sets: 0,
        recovery_rejection_reasons: BTreeMap::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name_test_archive(path: &Path) -> rusqlite::Connection {
        let source = rusqlite::Connection::open(path).unwrap();
        source.execute_batch(
            "CREATE TABLE header(value TEXT);
             CREATE TABLE known_files(id INTEGER PRIMARY KEY,record TEXT,md4 BLOB,aich BLOB);
             CREATE TABLE file_paths(path TEXT PRIMARY KEY,known_file_id INTEGER);
             CREATE TABLE recovery_sets(root BLOB,size_bytes INTEGER);
             CREATE TABLE recovery_parts(root BLOB,size_bytes INTEGER,part_index INTEGER,leaves BLOB);",
        ).unwrap();
        source.execute("INSERT INTO header VALUES (?1)", [serde_json::json!({
            "schema":MANIFEST_SCHEMA,"targetPlatform":NativePath::platform(),"source":{},"sharedRoots":[]
        }).to_string()]).unwrap();
        source
    }

    fn insert_name_fixture(
        source: &rusqlite::Connection,
        id: i64,
        name: &str,
        hash: u8,
        root: Option<[u8; 20]>,
        path: Option<&Path>,
    ) {
        let record = serde_json::json!({
            "fileHash":hex::encode([hash;16]),"displayName":name,"fileSize":1024,
            "modifiedS":1700000000,"aichRoot":root.map(hex::encode),"uploadPriority":"normal",
            "autoUploadPriority":false,"allTimeUploadedBytes":0,"allTimeUploadRequests":0,
            "allTimeUploadAccepts":0,"lastUploadRequestedAtSeconds":null
        });
        source
            .execute(
                "INSERT INTO known_files VALUES (?1,?2,X'',X'')",
                rusqlite::params![id, record.to_string()],
            )
            .unwrap();
        if let Some(path) = path {
            source
                .execute(
                    "INSERT INTO file_paths VALUES (?1,?2)",
                    rusqlite::params![path.to_str().unwrap(), id],
                )
                .unwrap();
        }
    }

    fn name_fixture_file(path: &Path, bytes: u64) {
        let file = std::fs::File::create(path).unwrap();
        file.set_len(bytes).unwrap();
        file.set_times(
            std::fs::FileTimes::new().set_modified(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
            ),
        )
        .unwrap();
    }

    #[test]
    fn import_load_upgrades_schema_149_before_applying_the_archive() {
        let temp = tempfile::tempdir().unwrap();
        let destination = temp.path().join("destination");
        let profile = DaemonProfile::load_for_import(destination.clone()).unwrap();
        let database_path = profile.metadata_path();
        drop(profile);
        let database = rusqlite::Connection::open(&database_path).unwrap();
        database
            .execute_batch(include_str!("../tests/fixtures/pre_153_sources.sql"))
            .unwrap();
        database
            .execute_batch(
                "DROP TABLE profile_compatibility;
             UPDATE metadata_schema SET schema_version = 149;",
            )
            .unwrap();
        drop(database);

        let archive = temp.path().join("profile.sqlite");
        let source = name_test_archive(&archive);
        let media = temp.path().join("Sample.bin");
        name_fixture_file(&media, 1024);
        insert_name_fixture(&source, 1, "Sample.bin", 1, None, Some(&media));
        drop(source);
        let loaded = DaemonProfile::load_for_import(destination);
        if matches!(crate::BUILD_CHANNEL, "stable" | "nightly") {
            let loaded = loaded.unwrap();
            let result = apply_profile_import(&loaded, &archive, false).unwrap();
            assert_eq!(result.exact_paths, 1);
            let metadata = loaded.open_metadata_store().unwrap();
            let path = emulebb_ed2k::long_path::long_path(&media);
            assert!(metadata.local_file_instance(&path).unwrap().is_some());
        } else {
            assert!(loaded.is_err());
            let database = rusqlite::Connection::open(database_path).unwrap();
            assert_eq!(
                database
                    .query_row("SELECT schema_version FROM metadata_schema", [], |row| row
                        .get::<_, i64>(
                        0
                    ))
                    .unwrap(),
                149
            );
        }
    }

    #[test]
    fn archive_reuses_unique_nfc_stock_hashes_and_preserves_the_native_path() {
        let temp = tempfile::tempdir().unwrap();
        let archive = temp.path().join("profile.sqlite");
        let source = name_test_archive(&archive);
        let normalized = temp.path().join("Cafe\u{0301}.bin");
        let exact = temp.path().join("Plain.bin");
        let changed = temp.path().join("Changed.bin");
        let missing = temp.path().join("Missing.bin");
        name_fixture_file(&normalized, 1024);
        name_fixture_file(&exact, 1024);
        name_fixture_file(&changed, 1025);
        let master = [0x77; 20];
        insert_name_fixture(
            &source,
            1,
            "Caf\u{e9}.bin",
            1,
            Some(master),
            Some(&normalized),
        );
        insert_name_fixture(&source, 2, "Plain.bin", 2, None, Some(&exact));
        insert_name_fixture(&source, 3, "Changed.bin", 3, None, Some(&changed));
        insert_name_fixture(&source, 4, "Missing.bin", 4, None, Some(&missing));
        source
            .execute(
                "INSERT INTO recovery_sets VALUES(?1,1024)",
                [master.as_slice()],
            )
            .unwrap();
        source
            .execute(
                "INSERT INTO recovery_parts VALUES(?1,1024,0,?1)",
                [master.as_slice()],
            )
            .unwrap();
        drop(source);
        let original = std::fs::read(&archive).unwrap();
        let profile = DaemonProfile::load_for_import(temp.path().join("target")).unwrap();

        for _ in 0..2 {
            let output = apply_profile_import(&profile, &archive, false).unwrap();
            assert_eq!((output.exact_paths, output.normalized_paths), (1, 1));
            assert_eq!(
                (output.changed_metadata_paths, output.unavailable_paths),
                (1, 1)
            );
            assert_eq!(output.ambiguous_paths, 0);
            assert_eq!(output.imported_recovery_sets, 1);
        }
        let metadata = profile.open_metadata_store().unwrap();
        let native_path = emulebb_ed2k::long_path::long_path(&normalized);
        let instance = metadata.local_file_instance(&native_path).unwrap().unwrap();
        assert_eq!(instance.path, native_path);
        assert_eq!(instance.path.file_name(), normalized.file_name());
        assert_eq!(instance.file_hash, hex::encode([1; 16]));
        assert_eq!(
            metadata
                .aich_recovery_part(&hex::encode(master), 1024, 0)
                .unwrap(),
            Some(master.to_vec())
        );
        assert_eq!(std::fs::read(&archive).unwrap(), original);
    }

    #[test]
    fn archive_quarantines_canonical_and_native_alias_conflicts_before_binding() {
        for normalized_first in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let archive = temp.path().join("profile.sqlite");
            let source = name_test_archive(&archive);
            let ambiguous = temp.path().join("\u{212b}.bin");
            let primary = temp.path().join("Cafe\u{0301}.bin");
            let alias = temp.path().join("Alias.bin");
            let incompatible = temp.path().join("1.bin");
            name_fixture_file(&ambiguous, 1024);
            name_fixture_file(&primary, 1024);
            name_fixture_file(&incompatible, 1024);
            std::fs::hard_link(&primary, &alias).unwrap();

            let (first, second) = if normalized_first { (1, 2) } else { (2, 1) };
            insert_name_fixture(&source, first, "Caf\u{e9}.bin", 1, None, Some(&primary));
            insert_name_fixture(&source, second, "Alias.bin", 2, None, Some(&alias));
            insert_name_fixture(&source, 3, "\u{c5}.bin", 3, None, Some(&ambiguous));
            insert_name_fixture(&source, 4, "A\u{30a}.bin", 4, None, None);
            insert_name_fixture(&source, 5, "\u{2460}.bin", 5, None, Some(&incompatible));
            drop(source);
            let profile = DaemonProfile::load_for_import(temp.path().join("target")).unwrap();
            let output = apply_profile_import(&profile, &archive, false).unwrap();
            assert_eq!(output.ambiguous_paths, 3);
            assert_eq!(output.imported_known_files, 0);
            let metadata = profile.open_metadata_store().unwrap();
            for path in [ambiguous, primary, alias, incompatible] {
                let native_path = emulebb_ed2k::long_path::long_path(&path);
                assert!(
                    metadata
                        .local_file_instance(&native_path)
                        .unwrap()
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn archive_row_limits_reject_structural_fields_before_copying() {
        for (update, limit, expected) in [
            (
                "UPDATE header SET value=printf('%.*c',?1,'x')",
                MAX_HEADER_BYTES + 1,
                "header must be text",
            ),
            (
                "UPDATE known_files SET record=printf('%.*c',?1,'x')",
                MAX_RECORD_BYTES + 1,
                "known-file record must be text",
            ),
            (
                "UPDATE known_files SET md4=zeroblob(?1)",
                MAX_MD4_BYTES + 16,
                "oversized packed MD4 hashset",
            ),
            (
                "UPDATE known_files SET aich=zeroblob(?1)",
                MAX_AICH_BYTES + 20,
                "oversized packed AICH hashset",
            ),
            ("UPDATE known_files SET aich=?1", 1, "packed AICH hashset"),
            (
                "UPDATE file_paths SET path=printf('%.*c',?1,'x')",
                MAX_PATH_BYTES + 1,
                "bounded native path",
            ),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let artifact = temp.path().join("admission.sqlite");
            let source = rusqlite::Connection::open(&artifact).unwrap();
            source.execute_batch("CREATE TABLE file_paths(path TEXT PRIMARY KEY,known_file_id INTEGER); CREATE TABLE header(value TEXT); CREATE TABLE known_files(id INTEGER PRIMARY KEY,record TEXT,md4 BLOB,aich BLOB); CREATE TABLE recovery_sets(root BLOB,size_bytes INTEGER); CREATE TABLE recovery_parts(root BLOB,size_bytes INTEGER,part_index INTEGER,leaves BLOB); INSERT INTO file_paths VALUES ('missing.bin',1);").unwrap();
            let header = serde_json::json!({"schema":MANIFEST_SCHEMA,"targetPlatform":NativePath::platform(),"source":{},"sharedRoots":[]});
            source
                .execute("INSERT INTO header VALUES (?1)", [header.to_string()])
                .unwrap();
            let record = serde_json::json!({"fileHash":"11".repeat(16),"displayName":"Sample.bin","fileSize":1024,"modifiedS":1700000000i64,"aichRoot":null,"uploadPriority":"normal","autoUploadPriority":false,"allTimeUploadedBytes":0,"allTimeUploadRequests":0,"allTimeUploadAccepts":0,"lastUploadRequestedAtSeconds":null});
            source
                .execute(
                    "INSERT INTO known_files VALUES (1,?1,X'',X'')",
                    [record.to_string()],
                )
                .unwrap();
            source.execute(update, [limit as i64]).unwrap();
            let profile = DaemonProfile::load_for_import(temp.path().join("target")).unwrap();
            let error = apply_profile_import(&profile, &artifact, true).unwrap_err();
            assert!(error.to_string().contains(expected), "{update}: {error:#}");
        }
    }

    #[test]
    fn archive_header_bounds_shared_root_count_and_utf8_path_bytes() {
        let root = serde_json::json!({"path":"sample","origin":"test"});
        let mut header = serde_json::json!({"schema":MANIFEST_SCHEMA,"targetPlatform":NativePath::platform(),"source":{},"sharedRoots":vec![root.clone(); MAX_SHARED_ROOTS]});
        assert!(serde_json::from_value::<ArchiveHeader>(header.clone()).is_ok());
        header["sharedRoots"].as_array_mut().unwrap().push(root);
        assert!(
            serde_json::from_value::<ArchiveHeader>(header.clone())
                .unwrap_err()
                .to_string()
                .contains("too many shared roots")
        );
        header["sharedRoots"] =
            serde_json::json!([{"path":"a".repeat(MAX_PATH_BYTES + 1),"origin":"test"}]);
        assert!(
            serde_json::from_value::<ArchiveHeader>(header)
                .unwrap_err()
                .to_string()
                .contains("oversized shared-root path")
        );
    }

    #[test]
    fn sqlite_import_streams_100k_aliases_without_payload_paths() {
        let temp = tempfile::tempdir().unwrap();
        let artifact = temp.path().join("scale.sqlite");
        let mut source = rusqlite::Connection::open(&artifact).unwrap();
        source.execute_batch("CREATE TABLE file_paths(path TEXT PRIMARY KEY,known_file_id INTEGER); CREATE TABLE header(value TEXT); CREATE TABLE known_files(id INTEGER PRIMARY KEY,record TEXT,md4 BLOB,aich BLOB); CREATE TABLE recovery_sets(root BLOB,size_bytes INTEGER); CREATE TABLE recovery_parts(root BLOB,size_bytes INTEGER,part_index INTEGER,leaves BLOB);").unwrap();
        source.execute("INSERT INTO header VALUES (?1)",[serde_json::json!({"schema":MANIFEST_SCHEMA,"targetPlatform":NativePath::platform(),"source":{},"sharedRoots":[]}).to_string()]).unwrap();
        let mut record = serde_json::json!({"fileHash":"11".repeat(16),"displayName":"Sample.bin","fileSize":1024,"modifiedS":1700000000i64,"aichRoot":null,"uploadPriority":"normal","autoUploadPriority":false,"allTimeUploadedBytes":0,"allTimeUploadRequests":0,"allTimeUploadAccepts":0,"lastUploadRequestedAtSeconds":null});
        let tx = source.transaction().unwrap();
        {
            let mut insert = tx
                .prepare("INSERT INTO known_files(record,md4,aich) VALUES(?1,X'',X'')")
                .unwrap();
            let mut insert_set = tx
                .prepare("INSERT INTO recovery_sets VALUES (?1,1024)")
                .unwrap();
            let mut insert_part = tx
                .prepare("INSERT INTO recovery_parts VALUES (?1,1024,0,?1)")
                .unwrap();
            for index in 0..100_001 {
                let identity = index / 2;
                let mut master = [0u8; 20];
                master[..8].copy_from_slice(&((identity + 1) as u64).to_le_bytes());
                record["fileHash"] =
                    serde_json::Value::from(hex::encode(((identity + 1) as u128).to_le_bytes()));
                record["aichRoot"] = if identity % 3 == 2 {
                    serde_json::Value::Null
                } else {
                    serde_json::Value::from(hex::encode(master))
                };
                record["displayName"] = serde_json::Value::from(format!("Sample {index}.bin"));
                insert.execute([record.to_string()]).unwrap();
                if index % 2 == 0 && identity % 3 == 0 {
                    insert_set.execute([master.as_slice()]).unwrap();
                    insert_part.execute([master.as_slice()]).unwrap();
                }
            }
        }
        tx.commit().unwrap();
        let profile = DaemonProfile::load_for_import(temp.path().join("target")).unwrap();
        let summary = apply_profile_import(&profile, &artifact, true).unwrap();
        assert_eq!(summary.imported_known_files, 0);
        assert_eq!(summary.unmatched_paths, 100_001);
        assert_eq!(summary.imported_recovery_sets, 0);
        let target = rusqlite::Connection::open(profile.metadata_path()).unwrap();
        assert_eq!(
            target
                .query_row("SELECT count(*) FROM known_files", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn sqlite_exchange_reimports_recovery_and_rejects_corruption_without_losing_md4() {
        let temp = tempfile::tempdir().unwrap();
        let artifact = temp.path().join("hashes.sqlite");
        let source = rusqlite::Connection::open(&artifact).unwrap();
        source.execute_batch("CREATE TABLE file_paths(path TEXT PRIMARY KEY,known_file_id INTEGER); CREATE TABLE header(value TEXT); CREATE TABLE known_files(id INTEGER PRIMARY KEY,record TEXT,md4 BLOB,aich BLOB); CREATE TABLE recovery_sets(root BLOB,size_bytes INTEGER); CREATE TABLE recovery_parts(root BLOB,size_bytes INTEGER,part_index INTEGER,leaves BLOB,PRIMARY KEY(root,size_bytes,part_index));").unwrap();
        let master = hex::encode([7u8; 20]);
        let header = serde_json::json!({"schema":"emulebb.profile-exchange.v2","targetPlatform":"foreign-platform","sharedRoots":[],"source":{}});
        source
            .execute("INSERT INTO header VALUES (?1)", [header.to_string()])
            .unwrap();
        let record = serde_json::json!({"fileHash":"11".repeat(16),"displayName":"Sample.bin","fileSize":1024,"modifiedS":1700000000i64,"aichRoot":master,"uploadPriority":"normal","autoUploadPriority":false,"allTimeUploadedBytes":0,"allTimeUploadRequests":0,"allTimeUploadAccepts":0,"lastUploadRequestedAtSeconds":null});
        source
            .execute(
                "INSERT INTO known_files VALUES(1,?1,X'',X'')",
                [record.to_string()],
            )
            .unwrap();
        source
            .execute(
                "INSERT INTO recovery_sets VALUES (?1,1024)",
                [[7u8; 20].as_slice()],
            )
            .unwrap();
        source
            .execute(
                "INSERT INTO recovery_parts VALUES(?1,1024,0,?1)",
                [[7u8; 20].as_slice()],
            )
            .unwrap();
        let payload = temp.path().join("Sample.bin");
        std::fs::write(&payload, vec![0u8; 1024]).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&payload)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new().set_modified(
                    std::time::UNIX_EPOCH + std::time::Duration::from_secs(1700000000),
                ),
            )
            .unwrap();
        source
            .execute(
                "INSERT INTO file_paths VALUES(?1,1)",
                [payload.to_str().unwrap()],
            )
            .unwrap();
        let profile = DaemonProfile::load_for_import(temp.path().join("target")).unwrap();
        assert!(apply_profile_import(&profile, &artifact, false).is_err());
        for _ in 0..2 {
            let summary = apply_profile_import(&profile, &artifact, true).unwrap();
            assert_eq!(summary.imported_recovery_sets, 1);
            assert_eq!(summary.rejected_recovery_sets, 0);
        }
        source
            .execute(
                "UPDATE recovery_parts SET leaves=?1",
                [[8u8; 20].as_slice()],
            )
            .unwrap();
        let summary = apply_profile_import(&profile, &artifact, true).unwrap();
        assert_eq!(summary.rejected_recovery_sets, 1);
        source
            .execute(
                "UPDATE recovery_parts SET leaves=zeroblob(?1)",
                [MAX_ARCHIVE_SQLITE_ROW_BYTES + 1],
            )
            .unwrap();
        let summary = apply_profile_import(&profile, &artifact, true).unwrap();
        assert_eq!(summary.rejected_recovery_sets, 1);
        assert!(
            summary
                .recovery_rejection_reasons
                .keys()
                .any(|reason| reason.contains("oversized recovery part"))
        );
        let native = MetadataStore::open(profile.metadata_path()).unwrap();
        assert_eq!(
            native.aich_recovery_part(&master, 1024, 0).unwrap(),
            Some(vec![7; 20])
        );
    }

    #[test]
    fn maximum_archive_geometry_does_not_hide_recovery_on_either_side_of_a_rejection() {
        use emulebb_metadata::{
            NativeFileFingerprint, NativeFileIdentity, NativeFileIdentityEvidence,
            NativeFileTimestamp,
        };

        let temp = tempfile::tempdir().unwrap();
        let artifact = temp.path().join("maximum.sqlite");
        let mut source = rusqlite::Connection::open(&artifact).unwrap();
        source
            .execute_batch(
                "CREATE TABLE file_paths(path TEXT PRIMARY KEY,known_file_id INTEGER);
            CREATE TABLE header(value TEXT);
            CREATE TABLE known_files(id INTEGER PRIMARY KEY,record TEXT,md4 BLOB,aich BLOB);
            CREATE TABLE recovery_sets(root BLOB,size_bytes INTEGER);
            CREATE TABLE recovery_parts(root BLOB,size_bytes INTEGER,part_index INTEGER,leaves BLOB,
                PRIMARY KEY(root,size_bytes,part_index));",
            )
            .unwrap();
        let header = serde_json::json!({"schema":MANIFEST_SCHEMA,"targetPlatform":NativePath::platform(),"source":{},"sharedRoots":[]});
        source
            .execute("INSERT INTO header VALUES (?1)", [header.to_string()])
            .unwrap();

        // Independent MD4 of the packed zero part hashes and stock SHA-1 tree
        // root for 256 GiB of synthetic 0x5a block digests. No payload exists.
        let file_hash = "8482467f42735e620474bbb21bac32c9";
        let master = "1519f8f476a2baffd78c2cee9340e5e4af525145";
        let largest_root = decode_hash::<20>(master).unwrap();
        let record = serde_json::json!({"fileHash":file_hash,"displayName":"Large.bin","fileSize":ED2K_MAX_FILE_SIZE,"modifiedS":1700000000i64,"aichRoot":master,"uploadPriority":"normal","autoUploadPriority":false,"allTimeUploadedBytes":0,"allTimeUploadRequests":0,"allTimeUploadAccepts":0,"lastUploadRequestedAtSeconds":null});
        let tx = source.transaction().unwrap();
        tx.execute(
            "INSERT INTO known_files VALUES (1,?1,zeroblob(?2),X'')",
            rusqlite::params![record.to_string(), MAX_MD4_BYTES as i64],
        )
        .unwrap();
        let bad_root = [0x16; 20];
        let final_root = [0x17; 20];
        let expected = [
            (largest_root, ED2K_MAX_FILE_SIZE),
            (bad_root, 1024),
            (final_root, 1024),
        ];
        for (root, size) in expected {
            tx.execute(
                "INSERT INTO recovery_sets VALUES (?1,?2)",
                rusqlite::params![root.as_slice(), size as i64],
            )
            .unwrap();
        }
        {
            let mut insert = tx
                .prepare("INSERT INTO recovery_parts VALUES (?1,?2,?3,?4)")
                .unwrap();
            for index in 0..ED2K_MAX_FILE_SIZE.div_ceil(ED2K_PART_SIZE) {
                let size = (ED2K_MAX_FILE_SIZE - index * ED2K_PART_SIZE).min(ED2K_PART_SIZE);
                let len = size.div_ceil(184_320) as usize * 20;
                insert
                    .execute(rusqlite::params![
                        largest_root.as_slice(),
                        ED2K_MAX_FILE_SIZE as i64,
                        index as i64,
                        &[0x5au8; MAX_RECOVERY_PART_BYTES][..len]
                    ])
                    .unwrap();
            }
            insert
                .execute(rusqlite::params![
                    final_root.as_slice(),
                    1024,
                    0,
                    final_root.as_slice()
                ])
                .unwrap();
        }
        tx.execute(
            "INSERT INTO recovery_parts VALUES (?1,1024,0,zeroblob(?2))",
            rusqlite::params![bad_root.as_slice(), MAX_ARCHIVE_SQLITE_ROW_BYTES + 1],
        )
        .unwrap();
        tx.commit().unwrap();
        source.close().unwrap();

        let profile = DaemonProfile::load_for_import(temp.path().join("target")).unwrap();
        let native = MetadataStore::open(profile.metadata_path()).unwrap();
        for (ordinal, (root, size)) in expected.into_iter().enumerate() {
            let mut file = small_file();
            file.aich_root = Some(hex::encode(root));
            file.file_size = size;
            file.file_hash = if ordinal == 0 {
                file_hash.into()
            } else {
                hex::encode([root[0]; 16])
            };
            if ordinal == 0 {
                file.md4_hashset = vec!["00".repeat(16); expected_md4_hash_count(size)];
            }
            let mut validated = validate_known_files(vec![file]).unwrap();
            let identity = NativeFileIdentity::Unix {
                device_id: 1,
                inode_number: ordinal as u64 + 1,
            };
            let evidence = NativeFileIdentityEvidence::new(identity, None).unwrap();
            let fingerprint = NativeFileFingerprint {
                identity,
                size_bytes: size,
                modified: NativeFileTimestamp::new(validated[0].modified_s, 0).unwrap(),
                changed: None,
            };
            native
                .accept_imported_local_files(&[(
                    validated.remove(0),
                    temp.path().join(format!("synthetic-{ordinal}.bin")),
                    fingerprint,
                    evidence,
                )])
                .unwrap();
        }

        let summary = apply_profile_import(&profile, &artifact, true).unwrap();
        assert_eq!(summary.skipped_native_known_files, 1);
        assert_eq!(summary.imported_recovery_sets, 2);
        assert_eq!(summary.rejected_recovery_sets, 1);
        assert_eq!(
            native
                .aich_recovery_part(master, ED2K_MAX_FILE_SIZE, 28_256)
                .unwrap(),
            Some(vec![0x5a; 400])
        );
        assert_eq!(
            native
                .aich_recovery_part(&hex::encode(bad_root), 1024, 0)
                .unwrap(),
            None
        );
        assert_eq!(
            native
                .aich_recovery_part(&hex::encode(final_root), 1024, 0)
                .unwrap(),
            Some(final_root.to_vec())
        );
    }

    fn small_file() -> ProfileImportKnownFile {
        ProfileImportKnownFile {
            file_hash: "00112233445566778899aabbccddeeff".to_string(),
            display_name: "sample.bin".to_string(),
            file_size: 1024,
            modified_s: 1_700_000_000,
            md4_hashset: Vec::new(),
            aich_root: None,
            aich_hashset: Vec::new(),
            upload_priority: "normal".to_string(),
            auto_upload_priority: false,
            all_time_uploaded_bytes: 0,
            all_time_upload_requests: 0,
            all_time_upload_accepts: 0,
            last_upload_requested_at_seconds: None,
        }
    }

    #[test]
    fn import_storage_failure_is_not_reported_as_a_content_conflict() {
        let temp = tempfile::tempdir().unwrap();
        let database = temp.path().join("metadata.sqlite");
        let metadata = MetadataStore::open(&database).unwrap();
        let connection = rusqlite::Connection::open(&database).unwrap();
        connection.execute_batch("CREATE TRIGGER reject_write BEFORE INSERT ON verified_local_content BEGIN SELECT RAISE(FAIL, 'injected storage failure'); END;").unwrap();
        let file = validate_known_files(vec![small_file()])
            .unwrap()
            .pop()
            .unwrap();
        let fingerprint = emulebb_metadata::NativeFileFingerprint {
            identity: emulebb_metadata::NativeFileIdentity::Unix {
                device_id: 1,
                inode_number: 1,
            },
            size_bytes: file.file_size,
            modified: emulebb_metadata::NativeFileTimestamp::new(file.modified_s, 0).unwrap(),
            changed: None,
        };
        let evidence =
            emulebb_metadata::NativeFileIdentityEvidence::new(fingerprint.identity, None).unwrap();
        let mut files = vec![(
            NameMatch::Exact,
            (file, temp.path().join("sample.bin"), fingerprint, evidence),
        )];
        let mut counts = ImportCounts {
            imported_known_files: 0,
            skipped_native_known_files: 0,
            merged_shared_roots: 0,
        };
        let mut paths = PathCounts::default();
        let error = accept_live_batch(&metadata, &mut files, &mut counts, &mut paths).unwrap_err();
        assert!(format!("{error:#}").contains("injected storage failure"));
        assert!(!error.is::<MetadataContentConflict>());
        assert_eq!(paths.conflicting, 0);
        assert_eq!(counts.imported_known_files, 0);
        assert_eq!(
            connection
                .query_row("SELECT count(*) FROM known_files", [], |row| row
                    .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    fn import_roots(paths: &[&str]) -> Vec<ProfileImportRoot> {
        paths
            .iter()
            .map(|path| ProfileImportRoot {
                path: (*path).to_string(),
                origin: "test".to_string(),
            })
            .collect()
    }

    #[test]
    fn small_file_without_part_hashes_is_valid() {
        let file = small_file();

        validate_known_file(&file).unwrap();
    }

    #[test]
    fn hash_only_manifest_needs_no_shared_roots() {
        assert!(validate_shared_roots(Vec::new()).unwrap().is_empty());
        assert_eq!(validate_known_files(vec![small_file()]).unwrap().len(), 1);
    }

    #[test]
    fn aich_root_without_optional_part_hashes_preserves_ed2k_hashes() {
        let mut file = small_file();
        file.file_size = ED2K_PART_SIZE + 1;
        file.md4_hashset = vec!["11".repeat(16), "22".repeat(16)];
        file.file_hash = "4fc04f905ecaa1d0a09de4b001f26bc2".to_string();
        file.aich_root = Some("33".repeat(20));
        validate_known_file(&file).unwrap();
    }

    #[test]
    fn imported_part_hashes_must_reconstruct_their_advertised_identities() {
        let mut file = small_file();
        file.file_size = ED2K_PART_SIZE + 1;
        file.file_hash = "4fc04f905ecaa1d0a09de4b001f26bc2".to_string();
        file.md4_hashset = vec!["11".repeat(16), "22".repeat(16)];
        file.aich_root = Some("4e6858ecb73b468331a1e83dd183a1e069b0aa10".to_string());
        file.aich_hashset = vec!["33".repeat(20), "44".repeat(20)];
        validate_known_file(&file).unwrap();

        file.md4_hashset[0] = "55".repeat(16);
        assert!(
            validate_known_file(&file)
                .unwrap_err()
                .to_string()
                .contains("MD4 hashset does not reconstruct")
        );
        file.md4_hashset[0] = "11".repeat(16);
        file.aich_hashset[0] = "55".repeat(20);
        assert!(
            validate_known_file(&file)
                .unwrap_err()
                .to_string()
                .contains("AICH hashset does not reconstruct")
        );
    }

    #[test]
    fn mismatched_hashset_count_is_rejected() {
        let file = ProfileImportKnownFile {
            file_hash: "00112233445566778899aabbccddeeff".to_string(),
            display_name: "sample.bin".to_string(),
            file_size: ED2K_PART_SIZE + 1,
            modified_s: 1_700_000_000,
            md4_hashset: Vec::new(),
            aich_root: None,
            aich_hashset: Vec::new(),
            upload_priority: "normal".to_string(),
            auto_upload_priority: false,
            all_time_uploaded_bytes: 0,
            all_time_upload_requests: 0,
            all_time_upload_accepts: 0,
            last_upload_requested_at_seconds: None,
        };

        assert!(validate_known_file(&file).is_err());
    }

    #[test]
    fn shared_root_traversal_is_rejected() {
        let root = if cfg!(windows) {
            r"C:\shared\..\escape"
        } else {
            "/shared/../escape"
        };

        let error = validate_shared_roots(import_roots(&[root]))
            .unwrap_err()
            .to_string();

        assert!(error.contains("must not contain traversal"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_import_keeps_unresolved_case_variants() {
        let temp = tempfile::tempdir().unwrap();
        let upper = temp.path().join("Missing");
        let lower = temp.path().join("missing");
        let validated = validate_shared_roots(import_roots(&[
            upper.to_str().unwrap(),
            lower.to_str().unwrap(),
        ]))
        .unwrap();
        let roots = emulebb_core::consolidate_shared_directory_roots(validated);
        assert_eq!(roots.len(), 2);
        assert!(roots.iter().all(|root| !root.accessible));
    }
}
