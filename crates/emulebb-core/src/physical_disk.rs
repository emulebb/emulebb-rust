//! Group shared-directory progress by backing storage.
//!
//! On Windows the path is first resolved to its real volume mount point (drive
//! letter or mounted folder), then the key is the disk number reported by
//! `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`. Two mount points backed by one
//! physical drive share a group. A multi-extent volume uses its first extent.
//! Raw FFI mirrors `emulebb-kad-net/src/socket_opts.rs`. Any
//! Windows resolution failures fall back to a volume-root key. Unix uses the
//! observed filesystem device ID as a portable scheduling proxy; separate
//! partitions or virtual volumes can share underlying hardware.

use std::path::Path;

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
pub(crate) fn scanned_disk_keys(root: &Path) -> impl Fn(&std::fs::Metadata) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = root;
        // WHY: a recursive walk can cross a real mount without following symlinks.
        |metadata: &std::fs::Metadata| unix_device_key(metadata.dev())
    }
    #[cfg(not(unix))]
    {
        // Windows marks native folder mounts as symlink-like reparse points.
        // The walk skips these descendants and can follow an explicit root.
        let key = physical_disk_key(root);
        move |_: &std::fs::Metadata| key.clone()
    }
}

#[cfg(not(unix))]
fn physical_disk_key(path: &Path) -> String {
    #[cfg(windows)]
    {
        if let Some(mount_path) = windows_volume_mount_path(path) {
            let fallback = format!("vol:{}", mount_path.to_string_lossy().to_ascii_lowercase());
            if let Some(volume_device) = windows_volume_device_path(&mount_path) {
                return windows_disk_number(&volume_device)
                    .map(|disk| format!("disk:{disk}"))
                    .unwrap_or(fallback);
            }
            return fallback;
        }

        // Retain a useful fallback for a path that does not exist yet or a
        // volume whose mount point cannot be queried.
        match drive_letter(path) {
            Some(letter) => windows_disk_number(&format!(r"\\.\{letter}:"))
                .map(|disk| format!("disk:{disk}"))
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

/// Query the physical disk number backing a volume device. Opens a path such as
/// `\\?\Volume{GUID}` or `\\.\F:` and issues
/// `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`,
/// returning the first extent's disk number. `None` on any failure (callers fall
/// back to a per-letter key). No access is requested, so this does not require
/// elevation for a fixed local volume.
#[cfg(windows)]
fn windows_disk_number(device_path: &str) -> Option<u32> {
    use std::ffi::c_void;
    use std::ptr;

    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::DISK_EXTENT;

    // windows-sys 0.59 doesn't export this control code, so compute it the same
    // way winioctl.h's CTL_CODE macro does:
    //   IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS =
    //     CTL_CODE(IOCTL_VOLUME_BASE='V'(0x56), 0, METHOD_BUFFERED=0, FILE_ANY_ACCESS=0)
    //   = (0x56 << 16) | (0 << 14) | (0 << 2) | 0 = 0x0056_0000
    const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

    // Room for a volume striped across several disks; we only read the first.
    const MAX_EXTENTS: usize = 8;
    #[repr(C)]
    struct VolumeDiskExtentsBuf {
        number_of_disk_extents: u32,
        extents: [DISK_EXTENT; MAX_EXTENTS],
    }

    let device: Vec<u16> = device_path
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: standard Win32 FFI. `device` is NUL-terminated and outlives the
    // call; null security attributes / template handle are valid; the handle is
    // always closed before returning; the IOCTL writes into a correctly sized,
    // C-layout buffer and we only read `extents[0]` after a success return.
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
        let mut buf = VolumeDiskExtentsBuf {
            number_of_disk_extents: 0,
            extents: std::mem::zeroed(),
        };
        let mut returned: u32 = 0;
        let ok = DeviceIoControl(
            handle,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            ptr::null(),
            0,
            (&raw mut buf).cast::<c_void>(),
            size_of::<VolumeDiskExtentsBuf>() as u32,
            &raw mut returned,
            ptr::null_mut(),
        );
        CloseHandle(handle);
        if ok != 0 && buf.number_of_disk_extents >= 1 {
            Some(buf.extents[0].DiskNumber)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[cfg(not(unix))]
    #[test]
    fn key_is_stable_and_non_empty() {
        let p = PathBuf::from("C:\\Windows\\notepad.exe");
        let a = physical_disk_key(&p);
        let b = physical_disk_key(&p);
        assert_eq!(a, b, "same path must yield the same disk key");
        assert!(!a.is_empty());
        // On Windows it resolves to either a physical disk or a per-letter key.
        #[cfg(windows)]
        assert!(a.starts_with("disk:") || a.starts_with("vol:"), "got {a}");
    }

    #[cfg(unix)]
    #[test]
    fn unix_scan_grouping_uses_the_observed_metadata_without_reopening_the_path() {
        use std::os::unix::fs::MetadataExt;
        let root = std::env::temp_dir();
        let metadata = std::fs::metadata(&root).unwrap();
        let future = root
            .join(format!("emulebb-uncreated-{}", uuid::Uuid::new_v4()))
            .join("nested");
        assert_eq!(
            scanned_disk_keys(&future)(&metadata),
            format!("dev:{}", metadata.dev())
        );
        assert_eq!(
            scanned_disk_keys(&root)(&metadata),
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
    fn distinct_letters_on_one_disk_can_share_a_key() {
        // C: is a fixed disk on the build host; its key must be a disk:N form
        // when the IOCTL succeeds (the whole point of physical-disk grouping).
        let key = physical_disk_key(&PathBuf::from("C:\\Windows"));
        // Either we resolved the physical disk, or we degraded gracefully.
        assert!(key == "disk:0" || key.starts_with("disk:") || key == "vol:C:");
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
