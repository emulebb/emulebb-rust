//! Positive allocation evidence for a previously selected, owned payload.

use std::{fs, path::Path};

/// Check whether overwriting the missing blocks needs no additional payload
/// allocation. Call on the blocking storage owner after validating the parent
/// directory. This is a snapshot, never evidence of data presence or integrity.
/// Keep the ordinary remaining-byte reservation on any uncertainty.
#[must_use]
pub fn fully_allocated_payload(path: &Path, expected: u64) -> bool {
    expected != 0
        && i64::try_from(expected).is_ok()
        && fs::symlink_metadata(path).is_ok_and(|entry| entry.is_file())
        && allocated(path, expected)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn allocated(path: &Path, expected: u64) -> bool {
    use rustix::fs::{SeekFrom, seek};
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let Ok(file) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
    else {
        return false;
    };
    let Ok(info) = file.metadata() else {
        return false;
    };
    // WHY: st_blocks can include metadata and allocations past EOF. Check
    // the first hole on the same handle, without reading any payload bytes.
    info.is_file()
        && info.nlink() == 1
        && info.len() == expected
        && info
            .blocks()
            .checked_mul(512)
            .is_some_and(|bytes| bytes >= expected)
        && plain_ext4(&file)
        && seek(&file, SeekFrom::Hole(0)) == Ok(expected)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn plain_ext4(file: &fs::File) -> bool {
    use rustix::fs::{IFlags, fstatfs, ioctl_getflags};

    // ext2/3 share this magic. Require an ext4 extent-based inode, where
    // SEEK_HOLE is meaningful. CoW, network and emulated views fail closed.
    const FS_EXTENT_FL: u32 = 0x0008_0000; // Linux uapi/linux/fs.h
    fstatfs(file).is_ok_and(|fs| i128::from(fs.f_type) == i128::from(libc::EXT4_SUPER_MAGIC))
        && ioctl_getflags(file).is_ok_and(|flags| {
            flags.bits() & FS_EXTENT_FL != 0
                && !flags.intersects(IFlags::COMPRESSED | IFlags::APPEND | IFlags::IMMUTABLE)
        })
}

#[cfg(windows)]
fn allocated(path: &Path, expected: u64) -> bool {
    use std::os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_STANDARD_INFO, FileStandardInfo,
        GetFileInformationByHandleEx,
    };

    let Ok(file) = fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    else {
        return false;
    };
    let Ok(info) = file.metadata() else {
        return false;
    };
    if !info.is_file() || !plain_attributes(info.file_attributes()) || !local_ntfs(&file) {
        return false;
    }
    let mut standard = FILE_STANDARD_INFO::default();
    // SAFETY: the synchronous call borrows a live handle and a writable
    // FILE_STANDARD_INFO of exactly the size required by FileStandardInfo.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileStandardInfo,
            (&raw mut standard).cast(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    };
    ok != 0
        && standard.Directory == 0
        && standard.DeletePending == 0
        && standard.NumberOfLinks == 1
        && u64::try_from(standard.EndOfFile) == Ok(expected)
        && u64::try_from(standard.AllocationSize).is_ok_and(|bytes| bytes >= expected)
}

#[cfg(windows)]
fn plain_attributes(attributes: u32) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_TEMPORARY,
    };
    // WHY: a sparse or compressed stream can report the full logical length.
    // Reject reparse points, offline placeholders and unknown attributes too.
    const PLAIN: u32 = FILE_ATTRIBUTE_ARCHIVE
        | FILE_ATTRIBUTE_HIDDEN
        | FILE_ATTRIBUTE_NORMAL
        | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED
        | FILE_ATTRIBUTE_SYSTEM
        | FILE_ATTRIBUTE_TEMPORARY;
    attributes != 0 && attributes & !PLAIN == 0
}

#[cfg(windows)]
fn local_ntfs(file: &fs::File) -> bool {
    use std::{os::windows::io::AsRawHandle, ptr::null_mut};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_OPENED, GetFinalPathNameByHandleW, GetVolumeInformationByHandleW,
        VOLUME_NAME_GUID,
    };

    // A remote share can report NTFS. Require a local volume GUID on the
    // opened file. Internal payload paths are short. Reject oversized replies.
    let mut path = [0u16; 512];
    // SAFETY: the handle is live and the writable buffer length is in UTF-16 units.
    let length = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            path.as_mut_ptr(),
            path.len() as u32,
            FILE_NAME_OPENED | VOLUME_NAME_GUID,
        )
    } as usize;
    const GUID_PREFIX: &str = r"\\?\Volume{";
    if length <= GUID_PREFIX.len()
        || length >= path.len()
        || !path[..GUID_PREFIX.len()]
            .iter()
            .copied()
            .eq(GUID_PREFIX.encode_utf16())
        || path[..length].contains(&u16::from(b':'))
    {
        return false;
    }
    let mut name = [0u16; 32];
    let mut flags = 0;
    // SAFETY: both outputs remain writable throughout the synchronous query.
    // The optional unused outputs are null, with zero length for the label.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    const FILE_SUPPORTS_BLOCK_REFCOUNTING: u32 = 0x0800_0000; // winnt.h
    ok != 0
        && flags & FILE_SUPPORTS_BLOCK_REFCOUNTING == 0
        && name[..5].iter().copied().eq("NTFS\0".encode_utf16())
}

#[cfg(not(any(windows, target_os = "linux", target_os = "android")))]
fn allocated(_: &Path, _: u64) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom, Write};

    const BLOCK: [u8; 16 * 1024] = [0x65; 16 * 1024];
    const SIZE: u64 = 4 * 1024 * 1024;

    #[test]
    fn last_block_before_and_after_reopen_only_credits_a_fully_backed_payload() {
        let dir = crate::paths::unique_test_dir("plain-allocation");
        let path = dir.join("payload");
        assert!(!fully_allocated_payload(&path, SIZE));
        assert!(!fully_allocated_payload(&dir, SIZE));
        let mut file = fs::File::create_new(&path).unwrap();
        assert!(!fully_allocated_payload(&path, 0));
        file.seek(SeekFrom::Start(SIZE - BLOCK.len() as u64))
            .unwrap();
        file.write_all(&BLOCK).unwrap();
        file.sync_all().unwrap();
        #[cfg(windows)]
        let dense_tail = {
            use std::os::windows::fs::MetadataExt;
            local_ntfs(&file) && plain_attributes(file.metadata().unwrap().file_attributes())
        };
        #[cfg(not(windows))]
        let dense_tail = false;
        assert_eq!(fully_allocated_payload(&path, SIZE), dense_tail);
        drop(file);
        assert_eq!(fully_allocated_payload(&path, SIZE), dense_tail);

        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        for _ in 1..SIZE / BLOCK.len() as u64 {
            file.write_all(&BLOCK).unwrap();
        }
        file.sync_all().unwrap();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let dense = plain_ext4(&file);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let dense = dense_tail;
        drop(file);
        assert_eq!(fully_allocated_payload(&path, SIZE), dense);
        for wrong in [SIZE - 1, SIZE + 1, u64::MAX] {
            assert!(!fully_allocated_payload(&path, wrong));
        }
        #[cfg(unix)]
        {
            let alias = dir.join("alias");
            std::os::unix::fs::symlink(&path, &alias).unwrap();
            assert!(!fully_allocated_payload(&alias, SIZE));
        }
        let second = dir.join("second");
        if fs::hard_link(&path, &second).is_ok() {
            assert!(!fully_allocated_payload(&second, SIZE));
        }
    }

    #[cfg(windows)]
    #[test]
    fn ntfs_sparse_stream_never_credits_a_tail_write() {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::{
            Storage::FileSystem::{
                FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SPARSE_FILE,
            },
            System::{IO::DeviceIoControl, Ioctl::FSCTL_SET_SPARSE},
        };

        for flag in [
            FILE_ATTRIBUTE_COMPRESSED,
            FILE_ATTRIBUTE_REPARSE_POINT,
            FILE_ATTRIBUTE_SPARSE_FILE,
        ] {
            assert!(!plain_attributes(flag));
        }
        let dir = crate::paths::unique_test_dir("sparse-allocation");
        let path = dir.join("sparse");
        let mut file = fs::File::create_new(&path).unwrap();
        if !local_ntfs(&file) {
            return;
        }
        let mut returned = 0;
        // SAFETY: the owned scratch handle and byte count outlive this
        // synchronous call. Null input enables sparseness on this file alone.
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle(),
                FSCTL_SET_SPARSE,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
        file.seek(SeekFrom::Start(SIZE - BLOCK.len() as u64))
            .unwrap();
        file.write_all(&BLOCK).unwrap();
        file.sync_all().unwrap();
        assert!(!fully_allocated_payload(&path, SIZE));
        drop(file);
        assert!(!fully_allocated_payload(&path, SIZE));
    }
}
