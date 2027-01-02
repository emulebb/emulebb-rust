//! OS-backed ownership of a writable profile, retained by all metadata handles.

use std::{
    fs::{self, OpenOptions, TryLockError},
    path::{Path, PathBuf},
    sync::Arc,
};

use anyhow::{Context, Result, bail, ensure};
use emulebb_metadata::ProfileLeaseGuard;

pub(super) const PROFILE_LEASE_FILE: &str = ".emulebb-profile.lock";

enum LockAccess {
    Writable,
    Inspect,
}

/// Reject links before traversing a native backup or taking its profile lock.
/// Windows junctions and other reparse points may look like directories.
pub(super) fn direct_entry(path: &Path) -> std::io::Result<fs::Metadata> {
    let metadata = fs::symlink_metadata(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(std::io::Error::other("unexpected reparse point"));
        }
    }
    if metadata.is_symlink() {
        return Err(std::io::Error::other("unexpected symbolic link"));
    }
    Ok(metadata)
}

/// An opaque, cloneable lease for one physical profile directory.
///
/// The persistent empty file is a lock target, not an ownership marker. Never
/// remove it on release: the final logical owner unlocks its acquired descriptor,
/// and the operating system releases ownership after process death. Locks must
/// be supported by the selected filesystem; a failed lock is never a bypass.
#[derive(Debug, Clone)]
pub struct ProfileLease {
    directory: PathBuf,
    guard: Arc<ProfileLeaseGuard>,
}

impl ProfileLease {
    pub(crate) fn acquire(profile: &Path, create_if_missing: bool) -> Result<Self> {
        if create_if_missing {
            super::create_private_profile_dir(profile)?;
        }
        Self::open(profile, LockAccess::Writable)
    }

    /// Inspect a stopped profile without initializing any part of its layout.
    pub(super) fn inspect(profile: &Path) -> Result<Self> {
        Self::open(profile, LockAccess::Inspect)
    }

    fn open(profile: &Path, access: LockAccess) -> Result<Self> {
        let canonical_profile = fs::canonicalize(profile)
            .with_context(|| format!("failed to resolve writable profile {}", profile.display()))?;
        ensure!(
            canonical_profile.is_dir(),
            "profile is not a directory: {}",
            profile.display()
        );
        #[cfg(windows)]
        let canonical_profile = short_profile_directory(&canonical_profile).with_context(|| {
            format!(
                "failed to resolve short-path profile directory {}",
                profile.display()
            )
        })?;
        let lock_path = canonical_profile.join(PROFILE_LEASE_FILE);
        let mut options = OpenOptions::new();
        options.read(true);
        match access {
            LockAccess::Writable => {
                options.write(true).create(true).truncate(false);
            }
            LockAccess::Inspect => {
                let metadata = match direct_entry(&lock_path) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => bail!(
                        "missing {PROFILE_LEASE_FILE}. Cannot verify exclusive profile ownership. Select the original stopped profile. No lock was created."
                    ),
                    other => other.context("cannot inspect the existing profile lock")?,
                };
                ensure!(metadata.is_file(), "profile lock must be a regular file");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                }
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // WHY: sharing reads/writes lets contenders reach the OS lock;
            // withholding FILE_SHARE_DELETE prevents replacing the live target.
            const FILE_SHARE_READ_WRITE: u32 = 0x0000_0001 | 0x0000_0002;
            options.share_mode(FILE_SHARE_READ_WRITE);
        }
        let file = options.open(&lock_path).with_context(|| {
            format!(
                "failed to open ownership lock for profile {}; check profile permissions and filesystem locking support",
                profile.display()
            )
        })?;
        match ProfileLeaseGuard::try_lock(file) {
            Ok(guard) => Ok(Self { directory: canonical_profile, guard: Arc::new(guard) }),
            Err(TryLockError::WouldBlock) => bail!(
                "profile is already in use: {}; stop its daemon or offline command before retrying",
                profile.display()
            ),
            Err(TryLockError::Error(error)) => Err(error).with_context(|| {
                format!(
                    "failed to acquire exclusive ownership of profile {}; check permissions and use a filesystem supporting OS file locks",
                    profile.display()
                )
            }),
        }
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.directory
    }

    pub(crate) fn guard(&self) -> Arc<ProfileLeaseGuard> {
        Arc::clone(&self.guard)
    }
}

#[cfg(windows)]
fn short_profile_directory(canonical: &Path) -> Result<PathBuf> {
    use std::{
        ffi::OsString,
        path::{Component, Prefix},
    };

    // WHY: canonicalize uses a verbatim prefix on Windows. Keep internal I/O
    // on ordinary paths and verify the spelling still names the same directory.
    let mut components = canonical.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        bail!("writable profile directory needs an absolute drive or UNC path");
    };
    let mut directory = match prefix.kind() {
        Prefix::VerbatimDisk(drive) => PathBuf::from(format!("{}:", char::from(drive))),
        Prefix::VerbatimUNC(server, share) => {
            let mut unc = OsString::from(r"\\");
            unc.push(server);
            unc.push(r"\");
            unc.push(share);
            PathBuf::from(unc)
        }
        Prefix::Disk(_) | Prefix::UNC(_, _) => return Ok(canonical.to_path_buf()),
        _ => bail!("writable profile directory needs an ordinary drive or UNC path"),
    };
    for component in components {
        directory.push(component.as_os_str());
    }
    ensure!(
        fs::canonicalize(&directory)? == canonical,
        "ordinary profile path resolves to a different directory"
    );
    Ok(directory)
}
