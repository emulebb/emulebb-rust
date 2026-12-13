//! Category name and profile-relative path preparation.

use anyhow::{Result, ensure};
use emulebb_metadata::NativePath;
use std::path::{Component, Path, PathBuf};

pub(crate) fn normalize_category_name(name: String) -> Result<String> {
    ensure!(
        emulebb_metadata::valid_category_name(&name),
        "name must be 1-64 ASCII letters, digits, or hyphens and start with a letter or digit"
    );
    Ok(name)
}

pub(crate) fn resolve_category_path(profile: &Path, value: String) -> Result<String> {
    ensure!(!value.trim().is_empty(), "path must not be empty");
    ensure!(!value.contains('\0'), "path must not contain NUL");
    let path = PathBuf::from(value);
    let path = if path.is_absolute() {
        path
    } else {
        ensure!(
            !path.has_root() && !matches!(path.components().next(), Some(Component::Prefix(_))),
            "path must be absolute or relative to the profile"
        );
        profile.join(path)
    };
    #[cfg(windows)]
    ensure!(
        emulebb_settings::product::is_windows_filesystem_path(&path),
        "category path must use valid Windows filesystem names"
    );
    ensure!(
        NativePath::fits_storage_byte_limit(&path),
        "category path exceeds {} native bytes",
        NativePath::STORAGE_BYTE_LIMIT
    );
    // Keep a Windows verbatim namespace in the saved execution path.
    path.into_os_string()
        .into_string()
        .map_err(|_| anyhow::anyhow!("resolved category path cannot be represented as Unicode"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn category_paths_reject_nul_and_preserve_unicode_spelling() {
        let profile = std::env::temp_dir();
        let resolve = |value: &str| resolve_category_path(&profile, value.into());
        assert!(resolve("invalid\0component").is_err());
        let native_name = "sample-e\u{301}-\u{1f680}";
        assert_eq!(
            PathBuf::from(resolve(native_name).unwrap()),
            profile.join(native_name)
        );
        #[cfg(windows)]
        {
            assert!(resolve(r"C:drive-relative").is_err());
            assert!(resolve(r"\root-relative").is_err());
            assert!(resolve(r"\\.\pipe\category").is_err());
            assert!(resolve(r"\\server\bad?share\Incoming").is_err());
            for value in [r"invalid\name*", r"name:stream", "control\u{1}"] {
                assert!(resolve(value).is_err(), "{value:?}");
            }
            let volume = r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\Incoming";
            assert_eq!(resolve(volume).unwrap(), volume);
        }
        #[cfg(unix)]
        assert_eq!(
            PathBuf::from(resolve(r"legal\name:*.bin").unwrap()),
            profile.join(r"legal\name:*.bin")
        );
    }
}
