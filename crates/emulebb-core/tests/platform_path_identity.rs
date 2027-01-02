#![cfg(any(windows, target_os = "linux", target_os = "macos"))]

#[path = "support/test_dir.rs"]
mod test_dir;

use std::fs;
use test_dir::unique_test_dir;

#[cfg(windows)]
use std::path::Path;

use emulebb_core::EmulebbCore;
#[cfg(target_os = "macos")]
use emulebb_core::LocalShareCreate;
#[cfg(any(windows, target_os = "macos"))]
use emulebb_ed2k::ed2k_transfer::Ed2kTransferRuntime;
use emulebb_index::FileIndex;

#[tokio::test]
async fn in_memory_clients_share_only_their_own_incoming_files() {
    let client = || EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let publisher = client();
    let other = client();
    assert_ne!(publisher.incoming_dir(), other.incoming_dir());

    fs::create_dir_all(publisher.incoming_dir()).unwrap();
    fs::write(publisher.incoming_dir().join("private.bin"), b"completed").unwrap();
    let published = publisher.reload_shared_directories().await.unwrap();
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].name, "private.bin");
    assert!(other.reload_shared_directories().await.unwrap().is_empty());
}

#[cfg(any(windows, target_os = "linux"))]
#[tokio::test]
async fn case_distinct_library_roots_keep_independent_memberships() {
    let runtime_dir = unique_test_dir("case-distinct-roots");
    #[cfg(windows)]
    if !enable_windows_case_sensitive_directory(&runtime_dir) {
        eprintln!("skipping Windows case-sensitive root test: volume capability unavailable");
        return;
    }
    let upper = runtime_dir.join("Library");
    let lower = runtime_dir.join("library");
    fs::create_dir(&upper).unwrap();
    fs::create_dir(&lower)
        .expect("fixture must support two directory names differing only by case");
    fs::write(upper.join("upper.bin"), b"upper branch bytes").unwrap();
    fs::write(lower.join("lower.bin"), b"lower branch bytes").unwrap();

    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let first_id = core
        .create_library_root(upper.to_str().unwrap(), false)
        .await
        .unwrap()
        .unwrap()
        .value()
        .id;
    let second_id = core
        .create_library_root(lower.to_str().unwrap(), false)
        .await
        .unwrap()
        .unwrap()
        .value()
        .id;
    assert_ne!(first_id, second_id);
    let mut shares = core.reload_shared_directories().await.unwrap();
    shares.sort_by(|left, right| left.name.cmp(&right.name));
    assert_eq!(
        shares
            .iter()
            .map(|share| share.name.as_str())
            .collect::<Vec<_>>(),
        ["lower.bin", "upper.bin"]
    );
    assert!(matches!(
        core.delete_library_root(first_id).await.unwrap(),
        emulebb_metadata::MetadataLibraryRootDelete::Deleted(_)
    ));
    let shares = core.shares().await;
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].name, "lower.bin");
    core.stop_shared_directory_monitor().await.unwrap();
}

#[cfg(any(windows, target_os = "macos"))]
#[tokio::test]
async fn native_case_alias_is_admitted_only_once() {
    let runtime_dir = unique_test_dir("case-alias-roots");
    let root = runtime_dir.join("Library");
    let alias = runtime_dir.join("library");
    fs::create_dir(&root).unwrap();
    if !alias.is_dir() {
        eprintln!("skipping native root alias test: fixture filesystem is case-sensitive");
        return;
    }
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    assert!(
        core.create_library_root(root.to_str().unwrap(), false)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        core.create_library_root(alias.to_str().unwrap(), false)
            .await
            .unwrap()
            .is_none()
    );
    core.stop_shared_directory_monitor().await.unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn case_sensitive_windows_directory_preserves_case_variant_files() {
    use std::io::Write;

    let runtime_dir = unique_test_dir("windows-case-sensitive-paths");
    let shared_root = runtime_dir.join("shared-root");
    fs::create_dir_all(&shared_root).unwrap();
    if !enable_windows_case_sensitive_directory(&shared_root) {
        eprintln!("skipping Windows case-sensitive path test: volume capability unavailable");
        return;
    }

    let upper_path = shared_root.join("Case.bin");
    let lower_path = shared_root.join("case.bin");
    fs::write(&upper_path, b"UPPER").unwrap();
    let mut lower_file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lower_path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            eprintln!(
                "skipping Windows case-sensitive path test: directory remained case-insensitive"
            );
            return;
        }
        Err(error) => panic!("create case-variant file: {error}"),
    };
    lower_file.write_all(b"lower").unwrap();
    drop(lower_file);
    let upper_fingerprint = Ed2kTransferRuntime::scanned_source_identity(&upper_path)
        .unwrap()
        .2
        .unwrap();
    let lower_fingerprint = Ed2kTransferRuntime::scanned_source_identity(&lower_path)
        .unwrap()
        .2
        .unwrap();
    assert_ne!(upper_fingerprint.identity, lower_fingerprint.identity);

    let core = EmulebbCore::new(
        "test",
        FileIndex::open(runtime_dir.join("metadata.sqlite")).unwrap(),
        runtime_dir.join("transfers"),
    )
    .unwrap();
    core.create_library_root(&(shared_root.display().to_string()), false)
        .await
        .unwrap()
        .unwrap();
    core.stop_shared_directory_monitor().await.unwrap();

    let mut shares = core.reload_shared_directories().await.unwrap();
    shares.sort_by(|left, right| left.name.cmp(&right.name));
    assert_eq!(
        shares
            .iter()
            .map(|share| share.name.as_str())
            .collect::<Vec<_>>(),
        vec!["Case.bin", "case.bin"],
    );
    assert_ne!(shares[0].hash, shares[1].hash);
}

#[cfg(windows)]
fn enable_windows_case_sensitive_directory(path: &Path) -> bool {
    use std::{mem::size_of, os::windows::fs::OpenOptionsExt, os::windows::io::AsRawHandle};
    use windows_sys::Win32::{
        Storage::FileSystem::{
            FILE_CASE_SENSITIVE_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_ATTRIBUTES,
            FileCaseSensitiveInfo, SetFileInformationByHandle,
        },
        System::SystemServices::FILE_CS_FLAG_CASE_SENSITIVE_DIR,
    };

    let directory = match fs::OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
    {
        Ok(directory) => directory,
        Err(error) => {
            eprintln!("open case-sensitive test directory: {error}");
            return false;
        }
    };
    let info = FILE_CASE_SENSITIVE_INFO {
        Flags: FILE_CS_FLAG_CASE_SENSITIVE_DIR,
    };
    // SAFETY: `directory` remains open for the call and `info` points to the
    // exact structure required by `FileCaseSensitiveInfo`.
    let changed = unsafe {
        SetFileInformationByHandle(
            directory.as_raw_handle(),
            FileCaseSensitiveInfo,
            std::ptr::from_ref(&info).cast(),
            size_of::<FILE_CASE_SENSITIVE_INFO>() as u32,
        )
    };
    if changed == 0 {
        eprintln!(
            "enable case-sensitive directory: {}",
            std::io::Error::last_os_error()
        );
    }
    changed != 0
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn case_insensitive_macos_alias_keeps_one_native_file_identity() {
    let runtime_dir = unique_test_dir("macos-case-insensitive-alias");
    let source_dir = runtime_dir.join("library");
    fs::create_dir_all(&source_dir).unwrap();
    let upper_path = source_dir.join("Case.bin");
    let lower_alias = source_dir.join("case.bin");
    fs::write(&upper_path, b"case-insensitive alias payload").unwrap();
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lower_alias)
    {
        Ok(_) => {
            eprintln!("skipping macOS case-insensitive alias test: volume is case-sensitive");
            return;
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => panic!("probe macOS case-insensitive volume: {error}"),
    }
    let upper_fingerprint = Ed2kTransferRuntime::scanned_source_identity(&upper_path)
        .unwrap()
        .2
        .unwrap();
    let alias_fingerprint = Ed2kTransferRuntime::scanned_source_identity(&lower_alias)
        .unwrap()
        .2
        .unwrap();
    assert_eq!(upper_fingerprint.identity, alias_fingerprint.identity);
    assert!(upper_fingerprint.safely_matches(&alias_fingerprint));

    let metadata_path = runtime_dir.join("metadata.sqlite");
    let transfer_root = runtime_dir.join("transfers");
    let first_hash = {
        let core = EmulebbCore::new(
            "test",
            FileIndex::open(&metadata_path).unwrap(),
            &transfer_root,
        )
        .unwrap();
        core.create_library_root(&source_dir.display().to_string(), false)
            .await
            .unwrap()
            .unwrap();
        let first = core
            .share_local_file(LocalShareCreate {
                path: upper_path.display().to_string(),
                name: Some("Case.bin".to_string()),
            })
            .await
            .unwrap();
        let alias = core
            .share_local_file(LocalShareCreate {
                path: lower_alias.display().to_string(),
                name: Some("Case.bin".to_string()),
            })
            .await
            .unwrap();
        assert_eq!(alias.hash, first.hash);
        assert_eq!(core.shares().await.len(), 1);
        first.hash
    };

    let reloaded = EmulebbCore::new(
        "test",
        FileIndex::open(&metadata_path).unwrap(),
        &transfer_root,
    )
    .unwrap();
    reloaded.hydrate_shared_catalog().await.unwrap();
    let shares = reloaded.shares().await;
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].hash, first_hash);
}
