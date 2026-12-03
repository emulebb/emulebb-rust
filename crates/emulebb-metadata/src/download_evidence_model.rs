use std::path::PathBuf;

use crate::NativeFileFingerprint;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataDownloadContentVerification {
    pub file_hash: String,
    pub display_name: String,
    pub file_size: u64,
    pub aich_root: Option<String>,
    pub first_verified_at_s: i64,
    pub last_verified_at_s: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataCurrentSharedFile {
    pub display_name: String,
    pub file_size: u64,
    pub source_path: PathBuf,
    pub source_fingerprint: Option<NativeFileFingerprint>,
}

/// One bounded candidate path for root-change catalog reconciliation.
#[derive(Debug, Clone)]
pub struct MetadataSharedCopyCandidate {
    pub path_id: i64,
    pub source_path: PathBuf,
    pub file_size: u64,
    pub source_fingerprint: Option<NativeFileFingerprint>,
}
