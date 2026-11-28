//! Windows long-path (`\\?\` verbatim) normalization for operator-facing
//! content paths.
//!
//! SCOPE (the operator rule, recorded in `AGENTS.md` + `policy/rust-client.toml`):
//! [`long_path`] is applied ONLY at the three operator-facing content path
//! boundaries -- shared-directory trees, incoming downloads, and category
//! paths. It MUST NOT be applied to config, logs, the SQLite metadata DB, the
//! hash-named per-transfer piece-store directories, or any other internal path;
//! those stay short-path on purpose.
//!
//! MECHANISM. On Windows, an absolute path is rewritten into the verbatim
//! `\\?\` form so the standard library bypasses the legacy `MAX_PATH` (260)
//! limit. The process-global enabler is the `longPathAware` application manifest
//! embedded by the daemon's `build.rs`; this helper is the per-path complement
//! at the content boundaries. A verbatim path is NOT normalized by the OS, so we
//! must produce a clean absolute path first: components are resolved against the
//! current directory, `.`/`..` are removed, and separators are backslashes.
//!
//! On every non-Windows target [`long_path`] is the identity function.

use std::{
    borrow::Cow,
    path::{Path, PathBuf},
};

/// Rewrite an operator-facing content path into a long-path-safe form.
///
/// On Windows: for an ABSOLUTE path, return the verbatim form
/// (`\\?\C:\...` for a drive path, `\\?\UNC\server\share\...` for a UNC
/// `\\server\share\...` path) with `.`/`..` resolved and `/` separators turned
/// into `\`. A path that is already verbatim (`\\?\`) or relative is returned
/// unchanged.
///
/// On non-Windows: identity (the input path is returned as-is).
#[must_use]
pub fn long_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        windows_long_path(path)
    }
    #[cfg(not(windows))]
    {
        path.to_path_buf()
    }
}

/// Convert a verbatim drive or UNC path back to its ordinary native spelling.
///
/// Strip only the platform prefix while preserving the native code units.
#[must_use]
pub fn normal_path(path: &Path) -> Cow<'_, Path> {
    #[cfg(windows)]
    {
        use std::{
            ffi::OsString,
            os::windows::ffi::{OsStrExt, OsStringExt},
            path::{Component, Prefix},
        };
        if let Some(Component::Prefix(prefix)) = path.components().next() {
            let (strip, mut wide) = match prefix.kind() {
                Prefix::VerbatimDisk(_) => (4, Vec::new()),
                Prefix::VerbatimUNC(_, _) => (8, vec![u16::from(b'\\'); 2]),
                _ => return Cow::Borrowed(path),
            };
            wide.extend(path.as_os_str().encode_wide().skip(strip));
            return Cow::Owned(PathBuf::from(OsString::from_wide(&wide)));
        }
    }
    Cow::Borrowed(path)
}

/// Render a content path for API/UI display, escaping non-Unicode code units.
#[must_use]
pub fn normal_path_display(path: impl AsRef<Path>) -> String {
    emulebb_metadata::NativePath::from(normal_path(path.as_ref()).as_ref()).display_path()
}

#[cfg(windows)]
fn windows_long_path(path: &Path) -> PathBuf {
    use std::{
        ffi::OsString,
        os::windows::ffi::{OsStrExt, OsStringExt},
        path::{Component, Prefix},
    };

    let Some(first) = path.components().next() else {
        // Empty path: nothing to rewrite.
        return path.to_path_buf();
    };

    // Already verbatim (`\\?\...` / `\\?\UNC\...`) -- leave untouched so we never
    // double-prefix or re-normalize a caller-supplied verbatim path.
    if let Component::Prefix(prefix) = first {
        match prefix.kind() {
            Prefix::VerbatimDisk(_) | Prefix::Verbatim(_) | Prefix::VerbatimUNC(_, _) => {
                return path.to_path_buf();
            }
            _ => {}
        }
    }

    // Relative paths are returned unchanged: a verbatim path must be absolute,
    // and silently anchoring a relative path to the cwd here would surprise the
    // caller. (The content boundaries pass absolute operator paths.)
    if !path.is_absolute() {
        return path.to_path_buf();
    }

    // Build a normalized absolute path: keep the prefix + root, drop `.`, and
    // pop on `..`, since the OS will NOT normalize a verbatim path for us.
    let mut verbatim_prefix: Option<Vec<u16>> = None;
    let mut is_unc = false;
    let mut stack: Vec<std::ffi::OsString> = Vec::new();

    for component in path.components() {
        match component {
            Component::Prefix(prefix) => match prefix.kind() {
                Prefix::Disk(letter) => {
                    verbatim_prefix = Some(
                        format!("\\\\?\\{}:", (letter as char).to_ascii_uppercase())
                            .encode_utf16()
                            .collect(),
                    );
                }
                Prefix::UNC(server, share) => {
                    is_unc = true;
                    let mut prefix = r"\\?\UNC\".encode_utf16().collect::<Vec<_>>();
                    prefix.extend(server.encode_wide());
                    prefix.push(b'\\' as u16);
                    prefix.extend(share.encode_wide());
                    verbatim_prefix = Some(prefix);
                }
                // Drive-relative / device / already-verbatim prefixes are not
                // ones we rewrite; bail out to the original path untouched.
                _ => return path.to_path_buf(),
            },
            Component::RootDir => {}
            Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            Component::Normal(part) => stack.push(part.to_os_string()),
        }
    }

    let Some(mut verbatim) = verbatim_prefix else {
        // No drive/UNC prefix (e.g. a rooted-but-prefixless `\foo` path): not a
        // form we can safely make verbatim, so leave it unchanged.
        return path.to_path_buf();
    };

    if !stack.is_empty() || !is_unc {
        verbatim.push(b'\\' as u16);
    }
    for (index, part) in stack.iter().enumerate() {
        if index != 0 {
            verbatim.push(b'\\' as u16);
        }
        verbatim.extend(part.encode_wide());
    }

    PathBuf::from(OsString::from_wide(&verbatim))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn drive_absolute_becomes_verbatim() {
        let out = long_path(Path::new("C:\\SampleData\\shared\\file.bin"));
        assert_eq!(
            out,
            PathBuf::from("\\\\?\\C:\\SampleData\\shared\\file.bin")
        );
    }

    #[cfg(windows)]
    #[test]
    fn forward_slashes_are_normalized_to_backslashes() {
        let out = long_path(Path::new("C:/SampleData/shared/file.bin"));
        assert_eq!(
            out,
            PathBuf::from("\\\\?\\C:\\SampleData\\shared\\file.bin")
        );
    }

    #[cfg(windows)]
    #[test]
    fn lowercase_drive_letter_is_uppercased() {
        let out = long_path(Path::new("c:\\data\\x"));
        assert_eq!(out, PathBuf::from("\\\\?\\C:\\data\\x"));
    }

    #[cfg(windows)]
    #[test]
    fn dot_and_dotdot_components_are_resolved() {
        let out = long_path(Path::new("C:\\a\\.\\b\\..\\c\\file"));
        assert_eq!(out, PathBuf::from("\\\\?\\C:\\a\\c\\file"));
    }

    #[cfg(windows)]
    #[test]
    fn invalid_utf16_component_is_preserved_exactly() {
        use std::{ffi::OsString, os::windows::ffi::OsStringExt};

        let input = PathBuf::from(OsString::from_wide(&[
            b'C' as u16,
            b':' as u16,
            b'\\' as u16,
            0xD800,
            b'.' as u16,
            b'b' as u16,
            b'i' as u16,
            b'n' as u16,
        ]));
        let expected = OsString::from_wide(&[
            b'\\' as u16,
            b'\\' as u16,
            b'?' as u16,
            b'\\' as u16,
            b'C' as u16,
            b':' as u16,
            b'\\' as u16,
            0xD800,
            b'.' as u16,
            b'b' as u16,
            b'i' as u16,
            b'n' as u16,
        ]);

        assert_eq!(long_path(&input).as_os_str(), expected.as_os_str());
    }

    #[cfg(windows)]
    #[test]
    fn drive_root_only_keeps_trailing_separator() {
        let out = long_path(Path::new("C:\\"));
        assert_eq!(out, PathBuf::from("\\\\?\\C:\\"));
    }

    #[cfg(windows)]
    #[test]
    fn unc_path_becomes_verbatim_unc() {
        let out = long_path(Path::new("\\\\server\\share\\dir\\file.bin"));
        assert_eq!(
            out,
            PathBuf::from("\\\\?\\UNC\\server\\share\\dir\\file.bin")
        );
    }

    #[cfg(windows)]
    #[test]
    fn unc_share_root_only() {
        let out = long_path(Path::new("\\\\server\\share"));
        assert_eq!(out, PathBuf::from("\\\\?\\UNC\\server\\share"));
    }

    #[cfg(windows)]
    #[test]
    fn unicode_brackets_and_nested_components_are_preserved_verbatim() {
        // The shared-directory ingest boundary must build the verbatim path
        // WITHOUT altering non-ASCII characters, brackets, or nested-folder
        // components -- these are exactly the names that were being dropped.
        // (`\u{00e0}` = a-grave, plus a CJK component.)
        let out = long_path(Path::new(
            "C:\\lib\\Studio\\La citt\u{00e0} [tt0000001]\\\u{6620}\u{753b}\\file.mkv",
        ));
        assert_eq!(
            out,
            PathBuf::from(
                "\\\\?\\C:\\lib\\Studio\\La citt\u{00e0} [tt0000001]\\\u{6620}\u{753b}\\file.mkv"
            )
        );
    }

    #[cfg(windows)]
    #[test]
    fn already_verbatim_unicode_path_is_unchanged() {
        // A walk that already produced a verbatim Unicode/bracketed path must
        // pass through untouched (no double-prefix, no re-normalization).
        let input = Path::new("\\\\?\\C:\\lib\\La citt\u{00e0} [tt0000001]\\(2001) sample.mkv");
        assert_eq!(long_path(input), PathBuf::from(input));
    }

    #[cfg(windows)]
    #[test]
    fn already_verbatim_drive_is_unchanged() {
        let input = Path::new("\\\\?\\C:\\already\\verbatim\\file");
        assert_eq!(long_path(input), PathBuf::from(input));
    }

    #[cfg(windows)]
    #[test]
    fn already_verbatim_unc_is_unchanged() {
        let input = Path::new("\\\\?\\UNC\\server\\share\\file");
        assert_eq!(long_path(input), PathBuf::from(input));
    }

    #[cfg(windows)]
    #[test]
    fn relative_path_is_unchanged() {
        let input = Path::new("shared\\sub\\file.bin");
        assert_eq!(long_path(input), PathBuf::from(input));
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_is_identity() {
        // On non-Windows the helper never rewrites: absolute or relative, the
        // path is returned exactly as given.
        let absolute = Path::new("/srv/shared/file.bin");
        assert_eq!(long_path(absolute), PathBuf::from(absolute));
        let relative = Path::new("shared/file.bin");
        assert_eq!(long_path(relative), PathBuf::from(relative));
    }

    #[cfg(windows)]
    #[test]
    fn normal_display_strips_verbatim_drive_prefix() {
        assert_eq!(
            normal_path_display(r"\\?\C:\SampleData\shared\file.bin"),
            r"C:\SampleData\shared\file.bin"
        );
    }

    #[cfg(windows)]
    #[test]
    fn normal_display_strips_verbatim_unc_prefix() {
        assert_eq!(
            normal_path_display(r"\\?\UNC\server\share\dir\file.bin"),
            r"\\server\share\dir\file.bin"
        );
    }

    #[test]
    fn normal_display_keeps_normal_paths_unchanged() {
        assert_eq!(
            normal_path_display(r"C:\SampleData\shared\file.bin"),
            r"C:\SampleData\shared\file.bin"
        );
        assert_eq!(
            normal_path_display(r"\\server\share\dir\file.bin"),
            r"\\server\share\dir\file.bin"
        );
    }

    #[test]
    fn normal_display_leaves_non_drive_verbatim_paths_unchanged() {
        assert_eq!(
            normal_path_display(r"\\?\Volume{00000000-0000-0000-0000-000000000000}\file.bin"),
            r"\\?\Volume{00000000-0000-0000-0000-000000000000}\file.bin"
        );
    }

    #[cfg(windows)]
    #[test]
    fn prefix_removal_preserves_unpaired_utf16_before_display_escaping() {
        use std::{ffi::OsString, os::windows::ffi::OsStringExt};

        let mut native: Vec<u16> = "C:\\library\\".encode_utf16().collect();
        native.push(0xd800);
        let input = PathBuf::from(OsString::from_wide(&native));
        let verbatim = long_path(&input);
        assert_eq!(normal_path(&verbatim).as_os_str(), input.as_os_str());
        assert_eq!(normal_path_display(verbatim), r"C:\\library\\\u{D800}");
    }

    #[cfg(not(windows))]
    #[test]
    fn display_preserves_literal_windows_prefix_in_native_name() {
        let name = r"\\?\C:\sample";
        assert_eq!(normal_path_display(name), name);
    }
}
