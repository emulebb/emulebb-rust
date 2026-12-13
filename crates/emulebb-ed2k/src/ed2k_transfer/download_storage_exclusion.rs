//! Prevent private download payloads from becoming independently shared files.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use anyhow::Result;
use emulebb_metadata::{JobId, MetadataStore, NativeFileFingerprint, NativeFileIdentity};
use uuid::Uuid;

use super::ingest::native_file_fingerprint;
use crate::long_path::long_path;

const DIRECTORY_CACHE_LIMIT: usize = 64;

#[derive(Debug)]
pub struct InternalDownloadFile;

impl std::fmt::Display for InternalDownloadFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("local file belongs to internal download storage")
    }
}

impl std::error::Error for InternalDownloadFile {}

/// Reuse one observed parent across an adjacent run of files. Open a fresh
/// check at publication, so a scan cannot supply long-lived sharing authority.
pub struct DownloadStorageExclusions<'a> {
    metadata: &'a MetadataStore,
    has_storage: bool,
    parent: Option<(PathBuf, bool)>,
    directories: HashMap<PathBuf, (NativeFileIdentity, bool)>,
}

impl<'a> DownloadStorageExclusions<'a> {
    pub fn new(metadata: &'a MetadataStore) -> Result<Self> {
        Ok(Self {
            metadata,
            has_storage: metadata.has_live_download_storage()?,
            parent: None,
            directories: HashMap::new(),
        })
    }

    pub fn contains_file(&mut self, path: &Path) -> Result<bool> {
        if !self.has_storage {
            return Ok(false);
        }
        let Some(parent) = path.parent() else {
            return Ok(false);
        };
        let owned = if let Some((cached, owned)) = &self.parent
            && cached == parent
        {
            *owned
        } else {
            let owned = self
                .observe_parent(parent, true)?
                .is_none_or(|(_, owned)| owned);
            self.parent = Some((parent.to_path_buf(), owned));
            owned
        };
        if owned {
            return Ok(true);
        }
        self.owns_marker(path)
    }

    /// Revalidate the captured file and the resolved parent on the native
    /// worker. Cached scan verdicts for lexical paths grant no authority here.
    pub fn verifies_public_file(
        &mut self,
        path: &Path,
        expected: &NativeFileFingerprint,
    ) -> Result<bool> {
        if !self.has_storage {
            return Ok(native_file_fingerprint(path).as_ref() == Some(expected));
        }
        let Some(parent) = path.parent() else {
            return Ok(false);
        };
        let Some((identity, false)) = self.observe_parent(parent, false)? else {
            return Ok(false);
        };
        Ok(!self.owns_marker(path)?
            && native_file_fingerprint(path).as_ref() == Some(expected)
            && directory_identity(&long_path(parent)) == Some(identity))
    }

    fn owns_marker(&self, path: &Path) -> Result<bool> {
        // The allocation writes its UUID marker before publishing a physical
        // ID. It is private even if this path uses a distinct alias spelling.
        let marker = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix(".emulebb-delete-authority-"))
            .and_then(|name| name.strip_suffix(".tmp"))
            .and_then(|value| Uuid::parse_str(value).ok());
        marker.map_or(Ok(false), |marker| {
            self.metadata.owns_download_storage_marker(marker)
        })
    }

    fn observe_parent(
        &mut self,
        parent: &Path,
        allow_cached_public: bool,
    ) -> Result<Option<(NativeFileIdentity, bool)>> {
        // A configured directory can be an alias at its final component.
        // Resolve that spelling for the observation only. Paths keep their
        // exact stored spelling, and allocation/cleanup still require no-follow.
        let Ok(observed) = std::fs::canonicalize(long_path(parent)) else {
            return Ok(None);
        };
        let Some(parent_identity) = directory_identity(&observed) else {
            return Ok(None);
        };
        let mut owned = false;
        let mut visited = Vec::new();
        for (depth, directory) in observed.ancestors().enumerate() {
            let identity = if depth == 0 {
                Some(parent_identity)
            } else {
                directory_identity(directory)
            };
            let Some(identity) = identity else {
                return Ok(None);
            };
            if let Some((previous, allowed)) = self.directories.get(directory)
                && *previous == identity
                && (*allowed || allow_cached_public)
            {
                owned = *allowed;
                break;
            }
            if visited.len() < DIRECTORY_CACHE_LIMIT {
                visited.push((directory, identity));
            }
            let reservation = directory
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.split_once('-'))
                .and_then(|(id, marker)| {
                    Some((id.parse::<JobId>().ok()?, Uuid::parse_str(marker).ok()?))
                });
            if self
                .metadata
                .owns_download_storage_directory(Some(identity), reservation)?
            {
                owned = true;
                break;
            }
        }
        if self.directories.len() + visited.len() > DIRECTORY_CACHE_LIMIT {
            self.directories.clear();
        }
        for (directory, identity) in visited {
            self.directories
                .insert(directory.to_path_buf(), (identity, owned));
        }
        Ok(Some((parent_identity, owned)))
    }
}

#[cfg(unix)]
fn directory_identity(path: &Path) -> Option<NativeFileIdentity> {
    use std::os::unix::fs::MetadataExt;
    let metadata = std::fs::metadata(path).ok()?;
    metadata.is_dir().then(|| NativeFileIdentity::Unix {
        device_id: metadata.dev(),
        inode_number: metadata.ino(),
    })
}

#[cfg(windows)]
fn directory_identity(path: &Path) -> Option<NativeFileIdentity> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE,
    };

    // A sharing barrier follows directory aliases and needs only attributes,
    // unlike the no-follow handles that grant destructive cleanup authority.
    let file = std::fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    metadata
        .is_dir()
        .then(|| super::ingest::native_file_identity_from_handle(&file, &metadata))
        .flatten()
}

#[cfg(not(any(unix, windows)))]
fn directory_identity(path: &Path) -> Option<NativeFileIdentity> {
    super::ingest::native_directory_identity(path)
}

pub fn is_internal_download_file(metadata: &MetadataStore, path: &Path) -> Result<bool> {
    DownloadStorageExclusions::new(metadata)?.contains_file(path)
}
