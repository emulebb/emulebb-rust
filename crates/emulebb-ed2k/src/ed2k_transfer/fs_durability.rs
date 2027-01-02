use std::{
    ffi::OsStr,
    fs::File,
    io,
    path::{Path, PathBuf},
};

use emulebb_metadata::{MetadataDeliveryOutputReservation, NativeFileIdentity};

use anyhow::{Context, Result};

#[cfg(any(target_os = "linux", target_os = "android"))]
use super::ingest::native_directory_mount_id;
#[cfg(windows)]
use crate::long_path::long_path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NoReplaceMoveOutcome {
    Moved,
    AlreadyExists,
}

/// Only the rename syscall itself may trigger the direct-copy publication path.
#[derive(Debug)]
pub(super) struct AtomicMoveUnsupported(io::Error);

impl std::fmt::Display for AtomicMoveUnsupported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for AtomicMoveUnsupported {}

#[cfg(test)]
pub(super) async fn move_path_no_replace(
    source: &Path,
    destination: &Path,
) -> Result<NoReplaceMoveOutcome> {
    let source = source.to_path_buf();
    let destination = destination.to_path_buf();
    tokio::task::spawn_blocking(move || move_path_no_replace_retained(&source, &destination))
        .await
        .context("no-replace move task failed")?
}

/// Run inside an already retained blocking I/O owner, without spawning a second
/// untracked operation. Unsupported no-replace rename stays an explicit failure.
pub(super) fn move_path_no_replace_retained(
    source: &Path,
    destination: &Path,
) -> Result<NoReplaceMoveOutcome> {
    #[cfg(test)]
    if forced_unsupported_moves()
        .lock()
        .unwrap()
        .remove(&crate::long_path::long_path(destination))
    {
        return Err(AtomicMoveUnsupported(io::Error::new(
            io::ErrorKind::Unsupported,
            "forced unsupported rename",
        ))
        .into());
    }
    let outcome = match move_path_no_replace_blocking(source, destination) {
        Err(error) if error.kind() == io::ErrorKind::Unsupported => {
            return Err(AtomicMoveUnsupported(error).into());
        }
        other => other?,
    };
    if outcome == NoReplaceMoveOutcome::Moved {
        #[cfg(test)]
        if forced_parent_sync_failures()
            .lock()
            .unwrap()
            .remove(&crate::long_path::long_path(destination))
        {
            return Err(io::Error::other("forced parent sync failure after rename").into());
        }
        sync_delivery_parent_retained(destination)?;
    }
    Ok(outcome)
}

#[cfg(test)]
fn forced_unsupported_moves()
-> &'static std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>> {
    static PATHS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>>,
    > = std::sync::OnceLock::new();
    PATHS.get_or_init(Default::default)
}

#[cfg(test)]
pub(super) fn force_unsupported_move(path: &Path) {
    forced_unsupported_moves()
        .lock()
        .unwrap()
        .insert(crate::long_path::long_path(path));
}

#[cfg(test)]
fn forced_parent_sync_failures()
-> &'static std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>> {
    static PATHS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>>,
    > = std::sync::OnceLock::new();
    PATHS.get_or_init(Default::default)
}

#[cfg(all(test, not(target_os = "freebsd")))]
pub(super) fn force_parent_sync_failure(path: &Path) {
    forced_parent_sync_failures()
        .lock()
        .unwrap()
        .insert(crate::long_path::long_path(path));
}

pub(super) async fn sync_parent_directory(path: &Path) -> Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || sync_parent_directory_retained(&path))
        .await
        .context("directory sync task failed")?
}

pub(super) async fn sync_delivery_parent(path: &Path) -> Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || sync_delivery_parent_retained(&path))
        .await
        .context("delivery parent sync task failed")?
}

pub(super) fn sync_delivery_parent_retained(path: &Path) -> Result<()> {
    // WHY: Publication changes the exact parent, even when it is reached
    // through a directory symlink. Syncing an ancestor would miss that entry.
    let parent = path
        .parent()
        .context("delivery path has no parent directory")?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    sync_directory(parent)
        .with_context(|| format!("failed to sync delivery parent {}", parent.display()))
}

/// Pins the physical destination while creating or checking one direct-copy leaf.
pub(super) struct DirectDeliveryParent {
    path: PathBuf,
    directory: File,
    identity: NativeFileIdentity,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    mount_id: Option<u64>,
}

impl DirectDeliveryParent {
    pub(super) fn for_target(path: &Path) -> Result<Self> {
        let parent = path
            .parent()
            .context("direct delivery target has no parent")?;
        let canonical = std::fs::canonicalize(parent)?;
        Self::open(canonical)
    }

    fn open(path: PathBuf) -> Result<Self> {
        let directory = open_direct_delivery_parent(&path)
            .with_context(|| format!("cannot open direct delivery parent {}", path.display()))?;
        let metadata = directory.metadata()?;
        anyhow::ensure!(
            metadata.is_dir(),
            "direct delivery parent is not a directory"
        );
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
            anyhow::ensure!(
                metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
                "direct delivery parent changed to a reparse point"
            );
        }
        let identity = super::ingest::native_file_identity_from_handle(&directory, &metadata)
            .context("direct delivery parent has no stable native identity")?;
        Ok(Self {
            path,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            // Mount IDs may change after remount and may be absent on older
            // kernels. Keep the observation in this live directory guard.
            mount_id: native_directory_mount_id(&directory),
            directory,
            identity,
        })
    }

    pub(super) fn identity(&self) -> NativeFileIdentity {
        self.identity
    }

    pub(super) fn canonical_target(&self, target: &Path) -> Result<PathBuf> {
        Ok(self.path.join(direct_delivery_leaf(target)?))
    }
    pub(super) fn validate_binding(&self, requested_target: &Path) -> Result<()> {
        let requested = Self::for_target(requested_target)?;
        // The stored canonical pathname must itself still open without
        // crossing a newly installed final-component symlink or junction.
        let canonical = Self::open(self.path.clone())?;
        anyhow::ensure!(
            requested.path == self.path
                && self.same_directory(&requested)
                && self.same_directory(&canonical),
            "direct delivery parent changed during filesystem operation"
        );
        Ok(())
    }

    fn same_directory(&self, other: &Self) -> bool {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.mount_id != other.mount_id {
            return false;
        }
        self.identity == other.identity
    }

    pub(super) fn create_output(&self, target: &Path) -> io::Result<File> {
        let leaf = target.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "direct delivery target has no filename",
            )
        })?;
        create_direct_delivery_leaf(&self.directory, leaf)
    }

    pub(super) fn sync(&self, requested_target: &Path) -> Result<()> {
        self.validate_binding(requested_target)?;
        self.directory.sync_all().with_context(|| {
            format!(
                "failed to sync direct delivery parent {}",
                self.path.display()
            )
        })?;
        self.validate_binding(requested_target)
    }

    fn leaf_exists(&self, target: &Path) -> Result<bool> {
        Ok(direct_delivery_leaf_exists(
            &self.directory,
            direct_delivery_leaf(target)?,
        )?)
    }

    pub(super) fn confirm_absent(&self, requested_target: &Path) -> Result<bool> {
        self.validate_binding(requested_target)?;
        if self.leaf_exists(requested_target)? {
            return Ok(false);
        }
        self.sync(requested_target)?;
        let missing = !self.leaf_exists(requested_target)?;
        self.validate_binding(requested_target)?;
        Ok(missing)
    }
}

pub(super) fn reopen_direct_delivery_parent(
    reservation: &MetadataDeliveryOutputReservation,
    requested_target: &Path,
) -> Result<DirectDeliveryParent> {
    let canonical = reservation
        .path
        .parent()
        .context("reserved direct output has no parent")?;
    let parent = DirectDeliveryParent::open(canonical.to_owned())?;
    anyhow::ensure!(
        parent.identity == reservation.parent_identity
            && parent.canonical_target(requested_target)? == reservation.path,
        "reserved direct delivery parent changed for job {}",
        reservation.originating_job_id
    );
    parent.validate_binding(requested_target)?;
    Ok(parent)
}

fn direct_delivery_leaf(target: &Path) -> Result<&OsStr> {
    target
        .file_name()
        .context("direct delivery target has no filename")
}

#[cfg(unix)]
fn open_direct_delivery_parent(path: &Path) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, open};

    Ok(open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?
    .into())
}

#[cfg(unix)]
fn create_direct_delivery_leaf(directory: &File, leaf: &OsStr) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags, openat};

    Ok(openat(
        directory,
        leaf,
        OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_bits_truncate(0o666),
    )?
    .into())
}

#[cfg(unix)]
fn direct_delivery_leaf_exists(directory: &File, leaf: &OsStr) -> io::Result<bool> {
    use rustix::fs::{AtFlags, statat};
    use rustix::io::Errno;

    match statat(directory, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

#[cfg(windows)]
fn open_direct_delivery_parent(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    // Deny delete sharing while pinned so ordinary directory rename cannot
    // invalidate the final component. Relative child operations also survive
    // a concurrent ancestor rename without touching the replacement tree.
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(long_path(path))
}

#[cfg(windows)]
fn create_direct_delivery_leaf(directory: &File, leaf: &OsStr) -> io::Result<File> {
    open_direct_delivery_leaf(directory, leaf, true)?
        .ok_or_else(|| io::Error::other("exclusive direct output creation returned no file"))
}

#[cfg(windows)]
fn direct_delivery_leaf_exists(directory: &File, leaf: &OsStr) -> io::Result<bool> {
    Ok(open_direct_delivery_leaf(directory, leaf, false)?.is_some())
}

#[cfg(windows)]
fn open_direct_delivery_leaf(
    directory: &File,
    leaf: &OsStr,
    create: bool,
) -> io::Result<Option<File>> {
    use std::{
        os::windows::{
            ffi::OsStrExt,
            io::{AsRawHandle, FromRawHandle},
        },
        ptr::{null, null_mut},
    };
    use windows_sys::{
        Wdk::{
            Foundation::OBJECT_ATTRIBUTES,
            Storage::FileSystem::{
                FILE_CREATE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
                FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
            },
        },
        Win32::{
            Foundation::{
                HANDLE, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, STATUS_NO_SUCH_FILE,
                STATUS_OBJECT_NAME_NOT_FOUND, UNICODE_STRING,
            },
            Storage::FileSystem::{
                FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES,
                FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, SYNCHRONIZE,
            },
            System::IO::IO_STATUS_BLOCK,
        },
    };

    let mut name: Vec<u16> = leaf.encode_wide().collect();
    if name.is_empty() || name.iter().any(|unit| matches!(*unit, 0 | 47 | 58 | 92)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid direct delivery leaf",
        ));
    }
    let length = u16::try_from(name.len() * 2).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "direct delivery leaf too long")
    })?;
    let name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: name.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: directory.as_raw_handle() as HANDLE,
        ObjectName: &name,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    let mut handle: HANDLE = null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    let (access, disposition, options) = if create {
        (
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            FILE_CREATE,
            FILE_NON_DIRECTORY_FILE,
        )
    } else {
        (FILE_READ_ATTRIBUTES, FILE_OPEN, 0)
    };
    // SAFETY: The borrowed directory handle and UTF-16 buffer outlive the
    // synchronous call. The object name is one relative leaf, excludes stream
    // and path separators, and FILE_OPEN_REPARSE_POINT prevents final following.
    // The status block and handle output are initialized and writable.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            access | SYNCHRONIZE,
            &attributes,
            &mut status_block,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            disposition,
            options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
            null(),
            0,
        )
    };
    if !create && matches!(status, STATUS_NO_SUCH_FILE | STATUS_OBJECT_NAME_NOT_FOUND) {
        return Ok(None);
    }
    if status != 0 {
        // SAFETY: Status is a scalar NTSTATUS returned by NtCreateFile.
        return Err(io::Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(status) } as i32,
        ));
    }
    if handle.is_null() {
        return Err(io::Error::other(
            "relative direct delivery open returned no handle",
        ));
    }
    // SAFETY: A successful synchronous NtCreateFile returned a fresh owned
    // handle. Ownership is transferred once to File.
    Ok(Some(unsafe { File::from_raw_handle(handle) }))
}

#[cfg(not(any(unix, windows)))]
fn open_direct_delivery_parent(_path: &Path) -> io::Result<File> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(not(any(unix, windows)))]
fn create_direct_delivery_leaf(_directory: &File, _leaf: &OsStr) -> io::Result<File> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(not(any(unix, windows)))]
fn direct_delivery_leaf_exists(_directory: &File, _leaf: &OsStr) -> io::Result<bool> {
    Err(io::ErrorKind::Unsupported.into())
}

/// The same nearest-existing-parent durability rule for retained blocking units.
pub(super) fn sync_parent_directory_retained(path: &Path) -> Result<()> {
    let mut parent = path
        .parent()
        .with_context(|| format!("path {} has no parent directory", path.display()))?
        .to_path_buf();
    loop {
        match parent.symlink_metadata() {
            Ok(metadata) if metadata.file_type().is_dir() => match sync_directory(&parent) {
                Ok(()) => return Ok(()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            },
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        anyhow::ensure!(
            parent.pop(),
            "no existing parent directory for {}",
            path.display()
        );
    }
}

#[cfg(unix)]
/// Synchronize persistent entries in an existing directory.
pub fn sync_directory(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(path)?
        .sync_all()
}

#[cfg(not(any(unix, windows)))]
/// Synchronize persistent entries in an existing directory.
pub fn sync_directory(path: &Path) -> io::Result<()> {
    std::fs::File::open(path)?.sync_all()
}

#[cfg(windows)]
/// Synchronize persistent entries in an existing directory.
pub fn sync_directory(path: &Path) -> io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;

    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(long_path(path))?
        .sync_all()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn move_path_no_replace_blocking(
    source: &Path,
    destination: &Path,
) -> io::Result<NoReplaceMoveOutcome> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};

    // WHY: Android is a separate Rust target but uses Linux's atomic no-replace
    // rename too. Rustix also handles musl builds lacking the libc wrapper;
    // never substitute a check-then-rename that could overwrite another file.
    let error = match renameat_with(CWD, source, CWD, destination, RenameFlags::NOREPLACE) {
        Ok(()) => return Ok(NoReplaceMoveOutcome::Moved),
        Err(error) => io::Error::from(error),
    };
    match error.raw_os_error() {
        Some(libc::EEXIST) => Ok(NoReplaceMoveOutcome::AlreadyExists),
        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("filesystem does not support atomic no-replace rename: {error}"),
        )),
        _ => Err(error),
    }
}

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
fn move_path_no_replace_blocking(
    source: &Path,
    destination: &Path,
) -> io::Result<NoReplaceMoveOutcome> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};

    let source = CString::new(source.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "source path contains NUL"))?;
    let destination = CString::new(destination.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "destination path contains NUL")
    })?;
    // SAFETY: both paths are NUL-terminated and valid for the duration of the
    // call. The exclusive flag makes publication atomic without clobbering.
    #[cfg(target_os = "macos")]
    let result =
        unsafe { libc::renamex_np(source.as_ptr(), destination.as_ptr(), libc::RENAME_EXCL) };
    #[cfg(target_os = "freebsd")]
    // SAFETY: both C strings remain valid and RENAME_NOREPLACE prevents the
    // kernel from replacing an existing file or directory.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            destination.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        return Ok(NoReplaceMoveOutcome::Moved);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EEXIST) => Ok(NoReplaceMoveOutcome::AlreadyExists),
        Some(libc::ENOTSUP) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("filesystem does not support atomic no-replace rename: {error}"),
        )),
        _ => Err(error),
    }
}

#[cfg(windows)]
fn move_path_no_replace_blocking(
    source: &Path,
    destination: &Path,
) -> io::Result<NoReplaceMoveOutcome> {
    use std::os::windows::ffi::OsStrExt;

    use windows_sys::Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS},
        Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW},
    };

    let source = long_path(source)
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    let destination = long_path(destination)
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();
    // SAFETY: both buffers are NUL-terminated UTF-16 paths and remain alive
    // for the call. Omitting REPLACE_EXISTING preserves no-clobber semantics.
    let moved = unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved != 0 {
        return Ok(NoReplaceMoveOutcome::Moved);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(code) if code == ERROR_FILE_EXISTS as i32 || code == ERROR_ALREADY_EXISTS as i32 => {
            Ok(NoReplaceMoveOutcome::AlreadyExists)
        }
        _ => Err(error),
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "freebsd",
    windows
)))]
fn move_path_no_replace_blocking(
    _source: &Path,
    _destination: &Path,
) -> io::Result<NoReplaceMoveOutcome> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "atomic no-replace file moves are unsupported on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn syncs_nearest_existing_ancestor_when_parent_is_missing() {
        let root = tempfile::tempdir().unwrap();
        let missing_path = root.path().join("removed-parent").join("payload.bin");

        sync_parent_directory(&missing_path).await.unwrap();
    }

    #[tokio::test]
    async fn unsupported_no_replace_preserves_source_and_foreign_destination() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source.tmp");
        let destination = root.path().join("destination.bin");
        std::fs::write(&source, b"owned").unwrap();

        for occupied in [false, true] {
            if occupied {
                std::fs::write(&destination, b"foreign").unwrap();
            }
            // Exercise the actual refusal where the OS has no adapter. Elsewhere
            // inject it for this destination only, without masking native success.
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "freebsd",
                windows
            ))]
            force_unsupported_move(&destination);
            let error = move_path_no_replace(&source, &destination)
                .await
                .unwrap_err();
            assert!(error.is::<AtomicMoveUnsupported>(), "{error:#}");
            assert_eq!(std::fs::read(&source).unwrap(), b"owned");
            if occupied {
                assert_eq!(std::fs::read(&destination).unwrap(), b"foreign");
            } else {
                assert!(!destination.try_exists().unwrap());
            }
        }
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "freebsd",
        windows
    ))]
    #[tokio::test]
    async fn no_replace_move_publishes_once_without_clobbering() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source.tmp");
        let destination = root.path().join("destination.bin");
        std::fs::write(&source, b"first").unwrap();

        assert_eq!(
            move_path_no_replace(&source, &destination).await.unwrap(),
            NoReplaceMoveOutcome::Moved
        );
        assert!(!source.exists());
        assert_eq!(std::fs::read(&destination).unwrap(), b"first");

        std::fs::write(&source, b"second").unwrap();
        assert_eq!(
            move_path_no_replace(&source, &destination).await.unwrap(),
            NoReplaceMoveOutcome::AlreadyExists
        );
        assert_eq!(std::fs::read(&source).unwrap(), b"second");
        assert_eq!(std::fs::read(&destination).unwrap(), b"first");
    }

    #[cfg(target_os = "freebsd")]
    #[test]
    fn freebsd_no_replace_renames_directories_without_clobbering_empty_targets() {
        let root = tempfile::tempdir().unwrap();
        let owned = root.path().join("owned");
        let tombstone = root.path().join("tombstone");
        std::fs::create_dir(&owned).unwrap();
        std::fs::write(owned.join("marker"), b"owned").unwrap();
        std::fs::create_dir(&tombstone).unwrap();
        assert_eq!(
            move_path_no_replace_retained(&owned, &tombstone).unwrap(),
            NoReplaceMoveOutcome::AlreadyExists
        );
        assert_eq!(std::fs::read(owned.join("marker")).unwrap(), b"owned");
        assert!(tombstone.read_dir().unwrap().next().is_none());

        std::fs::remove_dir(&tombstone).unwrap();
        assert_eq!(
            move_path_no_replace_retained(&owned, &tombstone).unwrap(),
            NoReplaceMoveOutcome::Moved
        );
        assert!(!owned.exists());
        assert_eq!(std::fs::read(tombstone.join("marker")).unwrap(), b"owned");
    }
}
