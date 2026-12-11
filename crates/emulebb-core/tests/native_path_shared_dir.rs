#![cfg(unix)]

use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use emulebb_core::EmulebbCore;
use emulebb_index::FileIndex;
use emulebb_metadata::NativePath;

#[tokio::test]
async fn non_utf8_shared_path_survives_restart_rename_and_delete() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};

    let runtime_dir = unique_test_dir("non-utf8-shared-path");
    let transfer_root = runtime_dir.join("transfers");
    let metadata_path = runtime_dir.join("metadata.sqlite");
    let shared_root = runtime_dir.join("shared-root");
    fs::create_dir_all(&shared_root).unwrap();
    let source_path = shared_root.join(OsString::from_vec(b"native-\xff.bin".to_vec()));
    let payload = b"non-UTF-8 native path payload";
    if let Err(error) = fs::write(&source_path, payload) {
        eprintln!("skipping non-UTF-8 path test: filesystem rejected name: {error}");
        let _ = fs::remove_dir_all(&runtime_dir);
        return;
    }

    let first_hash = {
        let core = EmulebbCore::new(
            "test",
            FileIndex::open(&metadata_path).unwrap(),
            &transfer_root,
        )
        .unwrap();
        core.create_library_root(&(shared_root.display().to_string()), false)
            .await
            .unwrap()
            .unwrap();
        core.stop_shared_directory_monitor().await.unwrap();

        wait_for_detached_reload(&core).await;
        let shares = core.shares().await;
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].name, r"native-\xFF.bin");
        let expected_source_path = NativePath::from(source_path.as_path()).display_path();
        assert_eq!(shares[0].path, expected_source_path,);
        assert_eq!(
            core.shared_directories()
                .await
                .reload_progress
                .escaped_display_path_count,
            1,
        );
        shares[0].hash.clone()
    };

    let renamed_path = shared_root.join(OsString::from_vec(b"renamed-\xfe.bin".to_vec()));
    fs::rename(&source_path, &renamed_path).unwrap();

    let core = EmulebbCore::new(
        "test",
        FileIndex::open(&metadata_path).unwrap(),
        &transfer_root,
    )
    .unwrap();
    let shares = core.reload_shared_directories().await.unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].hash, first_hash);
    assert_eq!(shares[0].name, r"renamed-\xFE.bin");

    fs::remove_file(&renamed_path).unwrap();
    assert!(core.reload_shared_directories().await.unwrap().is_empty());
    assert!(core.shares().await.is_empty());

    let _ = fs::remove_dir_all(&runtime_dir);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn unicode_alias_to_native_root_survives_restart_without_merging_display_sibling() {
    use std::{
        ffi::OsString,
        os::unix::{ffi::OsStringExt, fs::symlink},
    };

    let runtime = unique_test_dir("native-root-restart");
    let transfer_root = runtime.join("transfers");
    let metadata_path = runtime.join("metadata.sqlite");
    let native = runtime.join(OsString::from_vec(b"shared-\xff".to_vec()));
    let literal = runtime.join(r"shared-\xFF");
    let alias = runtime.join("shared-alias");
    fs::create_dir(&native).unwrap();
    fs::create_dir(&literal).unwrap();
    symlink(&native, &alias).unwrap();
    fs::write(native.join("native.bin"), b"native root payload").unwrap();
    fs::write(literal.join("literal.bin"), b"literal root payload").unwrap();

    let open = || {
        EmulebbCore::new(
            "test",
            FileIndex::open(&metadata_path).unwrap(),
            &transfer_root,
        )
        .unwrap()
    };
    let (native_id, literal_id) = {
        let core = open();
        let native_root = core
            .create_library_root(alias.to_str().unwrap(), false)
            .await
            .unwrap()
            .unwrap();
        let literal_root = core
            .create_library_root(literal.to_str().unwrap(), false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(native_root.value().path, native.canonicalize().unwrap());
        assert_eq!(literal_root.value().path, literal.canonicalize().unwrap());
        let shared = core.shared_directories().await;
        assert_eq!(shared.roots.len(), 2);
        assert_eq!(shared.roots[0].path, shared.roots[1].path);
        wait_for_detached_reload(&core).await;
        core.drain_persistence().await.unwrap();
        (native_root.value().id, literal_root.value().id)
    };

    // A restart must use the saved target, even after the alias is removed.
    fs::remove_file(alias).unwrap();
    let core = open();
    let shares = core.reload_shared_directories().await.unwrap();
    let mut names = shares
        .iter()
        .map(|share| share.name.as_str())
        .collect::<Vec<_>>();
    names.sort_unstable();
    assert_eq!(names, ["literal.bin", "native.bin"]);

    core.patch_library_root_watch(native_id, true)
        .await
        .unwrap()
        .unwrap();
    let shared = core.shared_directories().await;
    assert!(shared.roots[0].watch_enabled);
    assert!(!shared.roots[1].watch_enabled);

    assert!(matches!(
        core.delete_library_root(native_id).await.unwrap(),
        emulebb_metadata::MetadataLibraryRootDelete::Deleted(_)
    ));
    let shared = core.shared_directories().await;
    assert_eq!(shared.roots.len(), 1);
    assert!(!shared.roots[0].watch_enabled);
    assert!(
        core.library_root(literal_id)
            .await
            .unwrap()
            .value()
            .is_some()
    );

    core.drain_persistence().await.unwrap();
    drop(core);
    fs::remove_dir_all(runtime).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn native_incoming_root_scans_the_saved_path_and_ignores_its_display_sibling() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};

    let runtime = unique_test_dir("native-incoming-root");
    let native = runtime.join(OsString::from_vec(b"incoming-\xff".to_vec()));
    let literal = runtime.join(r"incoming-\xFF");
    fs::create_dir(&native).unwrap();
    fs::create_dir(&literal).unwrap();
    fs::write(native.join("native.bin"), b"incoming root payload").unwrap();
    fs::write(literal.join("literal.bin"), b"unconfigured root payload").unwrap();

    let core = EmulebbCore::new(
        "test",
        FileIndex::open(runtime.join("metadata.sqlite")).unwrap(),
        runtime.join("transfers"),
    )
    .unwrap()
    .with_incoming_dir(native);
    let shares = core.reload_shared_directories().await.unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].name, "native.bin");

    core.drain_persistence().await.unwrap();
    drop(core);
    fs::remove_dir_all(runtime).unwrap();
}

async fn wait_for_detached_reload(core: &EmulebbCore) {
    for _ in 0..600 {
        let progress = core.shared_directories().await.reload_progress;
        if progress.phase == "idle" && !progress.running && !progress.pending {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("detached shared-directory reload did not finish in time");
}

fn unique_test_dir(name: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_nanos();
    let root = std::env::var_os("EMULEBB_RUST_TEST_SCRATCH")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("EMULEBB_WORKSPACE_OUTPUT_ROOT")
                .map(PathBuf::from)
                .map(|path| path.join("tmp"))
        })
        .unwrap_or_else(std::env::temp_dir);
    let path = root.join(format!(
        "emulebb-core-{name}-{}-{stamp}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("create test dir");
    path
}
