//! Each fixture owns a fresh directory. The launcher reclaims the run after
//! the test process exits and Windows releases the remaining SQLite handles.

use std::{
    fs,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

pub fn unique_test_dir(name: &str) -> PathBuf {
    let root = std::env::var_os("EMULEBB_RUST_TEST_SCRATCH")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("EMULEBB_WORKSPACE_OUTPUT_ROOT")
                .map(|path| PathBuf::from(path).join("tmp"))
                .unwrap_or_else(std::env::temp_dir)
                .join("emulebb-rust-tests")
        });
    assert!(root.is_absolute(), "test scratch must be absolute");
    assert!(name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    fs::create_dir_all(&root).expect("create test scratch parent");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_nanos();
    let path = root.join(format!(
        "emulebb-core-{name}-{}-{stamp}",
        std::process::id()
    ));
    // A collision is never permission to remove a different test's files.
    fs::create_dir(&path).expect("reserve fresh test scratch");
    path
}
