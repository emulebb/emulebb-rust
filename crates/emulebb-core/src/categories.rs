//! Category name and profile-relative path preparation.

use crate::NullableStringField;
use anyhow::{Result, ensure};
use emulebb_ed2k::long_path::normal_path;
use std::path::{Component, Path, PathBuf};

pub(crate) fn normalize_category_name(name: String) -> Result<String> {
    ensure!(
        emulebb_metadata::valid_category_name(&name),
        "name must be 1-64 ASCII letters, digits, or hyphens and start with a letter or digit"
    );
    Ok(name)
}

pub(crate) fn resolve_category_path(
    profile: &Path,
    value: NullableStringField,
    previous: Option<String>,
) -> Result<Option<String>> {
    match value {
        NullableStringField::Missing => Ok(previous),
        NullableStringField::Null(()) => Ok(None),
        NullableStringField::Value(value) => {
            ensure!(!value.trim().is_empty(), "path must not be empty");
            ensure!(!value.contains('\0'), "path must not contain NUL");
            let path = PathBuf::from(value);
            let path = if path.is_absolute() {
                path
            } else {
                ensure!(
                    !path.has_root()
                        && !matches!(path.components().next(), Some(Component::Prefix(_))),
                    "path must be absolute or relative to the profile"
                );
                profile.join(path)
            };
            #[cfg(windows)]
            validate_windows_category_path(&path)?;
            let native = normal_path(&path);
            let value = native.to_str().ok_or_else(|| {
                anyhow::anyhow!("resolved category path cannot be represented as Unicode")
            })?;
            Ok(Some(value.to_owned()))
        }
    }
}

#[cfg(windows)]
fn validate_windows_category_path(path: &Path) -> Result<()> {
    use std::path::Prefix;

    for component in path.components() {
        match component {
            Component::Prefix(prefix) => ensure!(
                !matches!(prefix.kind(), Prefix::DeviceNS(_)),
                "Windows device namespaces are invalid for category paths"
            ),
            Component::Normal(name) => ensure!(
                !name
                    .as_encoded_bytes()
                    .iter()
                    .any(|byte| { *byte < b' ' || b"<>:\"/\\|?*".contains(byte) }),
                "category path contains an invalid Windows filename character"
            ),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn category_paths_reject_nul_and_preserve_unicode_spelling() {
        let profile = std::env::temp_dir();
        let resolve = |value: &str| {
            resolve_category_path(&profile, NullableStringField::Value(value.into()), None)
        };
        assert!(resolve("invalid\0component").is_err());
        let native_name = "sample-e\u{301}-\u{1f680}";
        assert_eq!(
            PathBuf::from(resolve(native_name).unwrap().unwrap()),
            profile.join(native_name)
        );
        #[cfg(windows)]
        {
            assert!(resolve(r"C:drive-relative").is_err());
            assert!(resolve(r"\root-relative").is_err());
            assert!(resolve(r"\\.\pipe\category").is_err());
            for value in [r"invalid\name*", r"name:stream", "control\u{1}"] {
                assert!(resolve(value).is_err(), "{value:?}");
            }
        }
        #[cfg(unix)]
        assert_eq!(
            PathBuf::from(resolve(r"legal\name:*.bin").unwrap().unwrap()),
            profile.join(r"legal\name:*.bin")
        );
    }
}
