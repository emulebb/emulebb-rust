//! Group shared-directory progress by backing storage.
//!
//! On Windows the path is first resolved to its real volume mount point (drive
//! letter or mounted folder), then the key is the disk number reported by
//! `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`. Two mount points backed by one
//! physical drive share a group. Spanned volumes report a sorted set of disks.
//! Windows resolution failures fall back to a volume key. Unix uses the
//! observed filesystem device ID as a portable scheduling proxy; separate
//! partitions or virtual volumes can share underlying hardware.

use std::path::Path;
use std::sync::Arc;

/// Stable key for the filesystem volume containing an existing probe directory.
/// Distinct volumes on one physical disk remain distinct because their
/// free-space pools differ.
pub(crate) fn volume_key(anchor: &Path) -> String {
    #[cfg(target_os = "android")]
    if let Some(identity) = emulebb_ed2k::disk_space::android_volume_identity(anchor) {
        return format!("android-storage:{identity}");
    }
    native_volume_key(anchor)
}

fn native_volume_key(anchor: &Path) -> String {
    #[cfg(windows)]
    {
        windows_volume_mount_path(anchor)
            .map(|mount| {
                // Local drive letters and mounted folders can expose the same pool.
                let name = windows_volume_device_path(&mount)
                    .unwrap_or_else(|| mount.to_string_lossy().into_owned());
                format!("vol:{}", name.to_ascii_lowercase())
            })
            .or_else(|| drive_letter(anchor).map(|letter| format!("vol:{letter}:")))
            .unwrap_or_else(|| format!("vol:{}", anchor.to_string_lossy().to_ascii_lowercase()))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(anchor)
            .map(|metadata| unix_device_key(metadata.dev()))
            .unwrap_or_else(|_| format!("vol:{}", anchor.display()))
    }
    #[cfg(not(any(windows, unix)))]
    {
        format!("vol:{}", anchor.display())
    }
}

#[cfg(any(unix, test))]
pub(crate) fn unix_device_key(device_id: u64) -> String {
    format!("dev:{device_id}")
}

/// Attribute scanned files using the walk's existing metadata on Unix.
/// Resolve a root key once on other platforms.
pub(crate) fn scanned_disk_keys(root: &Path) -> impl FnMut(&walkdir::Metadata) -> Arc<str> {
    #[cfg(unix)]
    {
        use walkdir::os::unix::MetadataExt;
        let _ = root;
        // WHY: a recursive walk can cross a real mount without following symlinks.
        let mut keys = std::collections::HashMap::<u64, Arc<str>>::new();
        move |metadata: &walkdir::Metadata| {
            let device = metadata.dev();
            Arc::clone(
                keys.entry(device)
                    .or_insert_with(|| unix_device_key(device).into()),
            )
        }
    }
    #[cfg(not(unix))]
    {
        // Windows marks native folder mounts as symlink-like reparse points.
        // The walk skips these descendants and can follow an explicit root.
        let key: Arc<str> = physical_disk_key(root).into();
        move |_: &walkdir::Metadata| Arc::clone(&key)
    }
}

#[cfg(not(unix))]
fn physical_disk_key(path: &Path) -> String {
    #[cfg(windows)]
    {
        if let Some(mount_path) = windows_volume_mount_path(path) {
            if let Some(volume_device) = windows_volume_device_path(&mount_path) {
                return windows_disk_extent_key(&volume_device)
                    .unwrap_or_else(|| format!("vol:{}", volume_device.to_ascii_lowercase()));
            }
            return format!("vol:{}", mount_path.to_string_lossy().to_ascii_lowercase());
        }

        // Retain a useful fallback for a path that does not exist yet or a
        // volume whose mount point cannot be queried.
        match drive_letter(path) {
            Some(letter) => windows_disk_extent_key(&format!(r"\\.\{letter}:"))
                .unwrap_or_else(|| format!("vol:{letter}:")),
            None => "vol:other".to_string(),
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        // No portable physical-disk query: group by the top-level path component
        // (a mount-point proxy) so distinct mounts still hash concurrently.
        path.components()
            .next()
            .map(|c| format!("vol:{}", c.as_os_str().to_string_lossy()))
            .unwrap_or_else(|| "vol:other".to_string())
    }
}

/// Resolve a path to the deepest volume mount point containing it. Unlike
/// taking the leading drive letter, this recognizes volumes mounted below a
/// directory such as `C:\M\library-disk\`.
#[cfg(windows)]
fn windows_volume_mount_path(path: &Path) -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW;

    const WINDOWS_LONG_PATH_CAPACITY: usize = 32_768;
    let wide = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut buffer = vec![0u16; WINDOWS_LONG_PATH_CAPACITY];
    // SAFETY: both buffers are valid UTF-16 storage, the input is
    // NUL-terminated, and the output capacity passed to Win32 matches the
    // allocation.
    let ok = unsafe {
        GetVolumePathNameW(
            wide.as_ptr(),
            buffer.as_mut_ptr(),
            u32::try_from(buffer.len()).ok()?,
        )
    };
    if ok == 0 {
        return None;
    }
    let len = buffer.iter().position(|unit| *unit == 0)?;
    Some(std::path::PathBuf::from(String::from_utf16_lossy(
        &buffer[..len],
    )))
}

/// Convert a mount point to the GUID volume device accepted by `CreateFileW`.
#[cfg(windows)]
fn windows_volume_device_path(mount_path: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::Storage::FileSystem::GetVolumeNameForVolumeMountPointW;

    const VOLUME_GUID_CAPACITY: usize = 64;
    let wide = mount_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let mut buffer = vec![0u16; VOLUME_GUID_CAPACITY];
    // SAFETY: both buffers are valid UTF-16 storage, the input is
    // NUL-terminated, and the output capacity passed to Win32 matches the
    // allocation.
    let ok = unsafe {
        GetVolumeNameForVolumeMountPointW(
            wide.as_ptr(),
            buffer.as_mut_ptr(),
            u32::try_from(buffer.len()).ok()?,
        )
    };
    if ok == 0 {
        return None;
    }
    let len = buffer.iter().position(|unit| *unit == 0)?;
    let volume_name = String::from_utf16_lossy(&buffer[..len]);
    // CreateFileW opens a volume GUID without its final backslash.
    Some(volume_name.trim_end_matches(['\\', '/']).to_string())
}

/// Extract the ASCII drive letter (uppercased) from a path, tolerating the
/// verbatim `\\?\` long-path prefix the shared-directory walk produces. Returns
/// `None` for UNC (`\\?\UNC\...`, `\\server\...`) and relative paths.
#[cfg(windows)]
fn drive_letter(path: &Path) -> Option<char> {
    let s = path.to_string_lossy();
    let rest = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let b = rest.as_bytes();
    if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        Some(b[0].to_ascii_uppercase() as char)
    } else {
        None
    }
}

#[cfg(windows)]
#[repr(C)]
#[derive(Default)]
struct VolumeDiskExtents {
    count: u32,
    extents: [windows_sys::Win32::System::Ioctl::DISK_EXTENT; 8],
}

#[cfg(windows)]
impl VolumeDiskExtents {
    fn disk_key(&self, returned: u32) -> Option<String> {
        let extents = self.extents.get(..self.count as usize)?;
        let bytes = std::mem::offset_of!(Self, extents) + std::mem::size_of_val(extents);
        if (returned as usize) < bytes {
            return None;
        }
        let mut disks: Vec<_> = extents.iter().map(|extent| extent.DiskNumber).collect();
        disks.sort_unstable();
        disks.dedup();
        match disks.as_slice() {
            [] => None,
            [disk] => Some(format!("disk:{disk}")),
            _ => Some(format!(
                "disks:{}",
                disks
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            )),
        }
    }
}

/// Query the backing disks of a volume without opening it for data access.
/// Incomplete or oversized replies use the caller's volume fallback.
#[cfg(windows)]
fn windows_disk_extent_key(device_path: &str) -> Option<String> {
    use std::ffi::c_void;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
        OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;

    let device: Vec<u16> = device_path
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: standard Win32 FFI. `device` is NUL-terminated and outlives the
    // call; null security attributes / template handle are valid; the handle is
    // always closed before returning; the IOCTL writes into a correctly sized,
    // C-layout buffer. We validate the filled length and extent count after success.
    unsafe {
        let handle = CreateFileW(
            device.as_ptr(),
            0, // query only: no read/write access needed for the extents IOCTL
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut buf = VolumeDiskExtents::default();
        let mut returned: u32 = 0;
        let ok = DeviceIoControl(
            handle,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            ptr::null(),
            0,
            (&raw mut buf).cast::<c_void>(),
            size_of::<VolumeDiskExtents>() as u32,
            &raw mut returned,
            ptr::null_mut(),
        );
        CloseHandle(handle);
        if ok != 0 {
            buf.disk_key(returned)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(unix))]
    use std::path::PathBuf;

    #[test]
    fn scanned_files_on_one_device_reuse_the_key_backing() {
        let root = std::env::temp_dir();
        let metadata = walkdir::metadata(&root).unwrap();
        let mut disk_key = scanned_disk_keys(&root);
        let first = disk_key(&metadata);
        let second = disk_key(&metadata);
        assert!(Arc::ptr_eq(&first, &second));
    }

    #[cfg(not(unix))]
    #[test]
    fn key_is_stable_and_non_empty() {
        let p = PathBuf::from("C:\\Windows\\notepad.exe");
        let a = physical_disk_key(&p);
        let b = physical_disk_key(&p);
        assert_eq!(a, b, "same path must yield the same disk key");
        assert!(!a.is_empty());
        #[cfg(windows)]
        assert!(
            a.starts_with("disk:") || a.starts_with("disks:") || a.starts_with("vol:"),
            "got {a}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_scan_grouping_uses_the_observed_metadata_without_reopening_the_path() {
        use walkdir::os::unix::MetadataExt;
        let root = std::env::temp_dir();
        let metadata = walkdir::metadata(&root).unwrap();
        let future = root
            .join(format!("emulebb-uncreated-{}", uuid::Uuid::new_v4()))
            .join("nested");
        assert_eq!(
            scanned_disk_keys(&future)(&metadata).as_ref(),
            format!("dev:{}", metadata.dev())
        );
        assert_eq!(
            scanned_disk_keys(&root)(&metadata).as_ref(),
            native_volume_key(&root)
        );
    }

    #[cfg(windows)]
    #[test]
    fn drive_letter_tolerates_verbatim_prefix_and_rejects_unc() {
        assert_eq!(drive_letter(&PathBuf::from(r"F:\M\x")), Some('F'));
        assert_eq!(drive_letter(&PathBuf::from(r"\\?\f:\M\x")), Some('F'));
        assert_eq!(
            drive_letter(&PathBuf::from(r"\\?\C:\dir\file.bin")),
            Some('C')
        );
        assert_eq!(drive_letter(&PathBuf::from(r"\\server\share\file")), None);
        assert_eq!(drive_letter(&PathBuf::from(r"\\?\UNC\server\share")), None);
        assert_eq!(drive_letter(&PathBuf::from("relative\\path")), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_extent_key_lists_distinct_devices_and_rejects_partial_results() {
        let mut reply = VolumeDiskExtents {
            count: 4,
            ..Default::default()
        };
        for (extent, disk) in reply.extents.iter_mut().zip([7, 2, 7, 3]) {
            extent.DiskNumber = disk;
        }
        let complete = (std::mem::offset_of!(VolumeDiskExtents, extents)
            + std::mem::size_of_val(&reply.extents[..4])) as u32;
        assert_eq!(reply.disk_key(complete).as_deref(), Some("disks:2,3,7"));
        assert_eq!(reply.disk_key(complete - 1), None);

        let first = reply.extents[0];
        reply.extents[..4].fill(first);
        assert_eq!(reply.disk_key(complete).as_deref(), Some("disk:7"));
        reply.count = reply.extents.len() as u32 + 1;
        assert_eq!(reply.disk_key(complete), None);
    }

    #[cfg(windows)]
    #[test]
    fn system_path_resolves_to_a_mount_point_and_volume_device() {
        let mount = windows_volume_mount_path(&PathBuf::from(r"C:\Windows"))
            .expect("system path should resolve to a volume mount point");
        assert!(mount.is_absolute());
        let device = windows_volume_device_path(&mount)
            .expect("system mount point should resolve to a volume device");
        assert!(device.starts_with(r"\\?\Volume{"), "got {device}");
        assert!(!device.ends_with('\\'));
    }
}
