//! Native filesystem identities for incremental shared-directory scans.
//! Persisted fingerprints are queried through metadata's indexed native paths;
//! matching safe identities let the scanner reuse verified content hashes.

use std::fs::Metadata;
use std::path::{Path, PathBuf};

use emulebb_metadata::NativeFileFingerprint;

use super::Ed2kTransferRuntime;

impl Ed2kTransferRuntime {
    /// Use the observed metadata as a fallback when the file cannot be opened.
    #[must_use]
    pub fn scanned_source_identity_from_metadata(
        source_path: &Path,
        metadata: &Metadata,
    ) -> (PathBuf, u64, Option<NativeFileFingerprint>) {
        Self::scanned_source_identity_with_size(source_path, metadata.len())
    }

    /// Use the directory walk's size when the file cannot be opened. A usable
    /// fingerprint and its size both describe the same opened file.
    #[must_use]
    pub fn scanned_source_identity_with_size(
        source_path: &Path,
        observed_size: u64,
    ) -> (PathBuf, u64, Option<NativeFileFingerprint>) {
        let normalized = crate::long_path::long_path(source_path);
        let fingerprint = super::ingest::native_file_fingerprint(&normalized);
        let size = fingerprint
            .as_ref()
            .map_or(observed_size, |fingerprint| fingerprint.size_bytes);
        (normalized, size, fingerprint)
    }

    /// Stat one scanned shared file for the incremental reload, returning its
    /// long-path-normalized key plus its on-disk native fingerprint. The key is
    /// produced with the same `long_path` normalization as indexed native-path
    /// lookups. A matching safe fingerprint skips rehashing. Returns `None` when the
    /// file cannot be stat-ed (treated as changed, so it is (re)hashed).
    #[must_use]
    pub fn scanned_source_identity(
        source_path: &Path,
    ) -> Option<(PathBuf, u64, Option<NativeFileFingerprint>)> {
        let normalized = crate::long_path::long_path(source_path);
        let fingerprint = super::ingest::native_file_fingerprint(&normalized);
        let size = match &fingerprint {
            Some(fingerprint) => fingerprint.size_bytes,
            None => std::fs::metadata(&normalized).ok()?.len(),
        };
        Some((normalized, size, fingerprint))
    }
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;

    #[test]
    fn scanned_size_matches_the_fingerprint_when_the_file_changed_after_the_walk() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("changing.bin");
        std::fs::write(&path, [1]).unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        std::fs::write(&path, [2; 32]).unwrap();

        let (_, size, fingerprint) =
            Ed2kTransferRuntime::scanned_source_identity_from_metadata(&path, &metadata);
        assert_eq!(size, 32);
        assert_eq!(fingerprint.unwrap().size_bytes, size);
    }
}
