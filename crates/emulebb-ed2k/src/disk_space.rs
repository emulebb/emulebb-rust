//! Disk free-space query for the core aggregate protected-volume policy.
//!
//! Core owns the free-space policy and aggregate reservations. This module
//! queries volume capacity and allocation evidence for existing payloads.

mod allocated;

pub use allocated::fully_allocated_payload;

use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, Copy)]
pub struct VolumeSpace {
    pub available_bytes: u64,
    pub total_bytes: u64,
}

#[cfg(target_os = "android")]
type AndroidVolumeLookup = dyn Fn(&Path) -> Option<String> + Send + Sync;

#[cfg(target_os = "android")]
static ANDROID_VOLUME_LOOKUP: std::sync::OnceLock<Box<AndroidVolumeLookup>> =
    std::sync::OnceLock::new();

/// Install the APK process's Android storage-volume lookup before daemon start.
#[cfg(target_os = "android")]
pub fn register_android_volume_lookup(
    lookup: impl Fn(&Path) -> Option<String> + Send + Sync + 'static,
) {
    let _ = ANDROID_VOLUME_LOOKUP.set(Box::new(lookup));
}

/// Return the private backing-volume identity for a storage view the Android
/// host recognizes. Android shell packages use the native filesystem key.
#[cfg(target_os = "android")]
pub fn android_volume_identity(directory: &Path) -> Option<String> {
    ANDROID_VOLUME_LOOKUP.get()?(directory)
}

/// Resolve a probe directory in the daemon's own mount namespace. Walk up
/// only for missing components, never beyond a dangling link or access error.
#[must_use]
pub fn volume_probe_directory(path: &Path) -> Option<PathBuf> {
    for candidate in path.ancestors() {
        // Android's storage collection is not the volume hosting a missing
        // removable destination. Never measure the collection's backing disk.
        #[cfg(target_os = "android")]
        if candidate == Path::new("/storage") || candidate == Path::new("/mnt/media_rw") {
            return None;
        }
        match fs::metadata(candidate) {
            Ok(metadata) if metadata.is_dir() => {
                #[cfg(windows)]
                return candidate.canonicalize().ok();
                #[cfg(not(windows))]
                return Some(candidate.to_path_buf());
            }
            Ok(_) => return None,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                match fs::symlink_metadata(candidate) {
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    // A broken path alias must not select the unrelated parent volume.
                    _ => return None,
                }
            }
            Err(_) => return None,
        }
    }
    None
}

/// Read capacity and space available to the daemon on an existing probe directory.
#[cfg(not(windows))]
#[must_use]
pub fn volume_space(directory: &Path) -> Option<VolumeSpace> {
    let stats = fs4::statvfs(directory).ok()?;
    Some(VolumeSpace {
        available_bytes: stats.available_space(),
        total_bytes: stats.total_space(),
    })
}

/// Query the resolved directory directly so volume mount points, UNC shares,
/// long paths and caller-specific NTFS quotas use the same Win32 data source.
#[cfg(windows)]
#[must_use]
pub fn volume_space(directory: &Path) -> Option<VolumeSpace> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let mut path: Vec<_> = directory.as_os_str().encode_wide().collect();
    // GetDiskFreeSpaceExW requires a trailing separator for UNC shares.
    if !path.ends_with(&[u16::from(b'\\')]) {
        path.push(u16::from(b'\\'));
    }
    path.push(0);
    let mut available_bytes = 0;
    let mut total_bytes = 0;
    // SAFETY: path is live and NUL-terminated, and both outputs point to
    // writable u64 values. The unused volume-wide free-space output is optional.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            path.as_ptr(),
            &mut available_bytes,
            &mut total_bytes,
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(VolumeSpace {
        available_bytes,
        total_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_space_reports_capacity_and_available_bytes_for_a_real_dir() {
        let directory = tempfile::tempdir().unwrap();
        let probe = volume_probe_directory(&directory.path().join("new/incoming")).unwrap();
        assert_eq!(
            probe.canonicalize().unwrap(),
            directory.path().canonicalize().unwrap()
        );
        let stats = volume_space(&probe).expect("read temp volume space");
        assert!(stats.total_bytes > 0);
        assert!(stats.available_bytes <= stats.total_bytes);
    }

    #[cfg(unix)]
    #[test]
    fn volume_probe_does_not_fall_back_past_a_dangling_mount_alias() {
        let directory = tempfile::tempdir().unwrap();
        let alias = directory.path().join("external");
        std::os::unix::fs::symlink(directory.path().join("absent"), &alias).unwrap();
        assert_eq!(volume_probe_directory(&alias.join("incoming")), None);
    }
}
