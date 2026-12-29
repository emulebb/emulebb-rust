use super::*;

#[test]
fn missing_statx_mount_id_uses_the_open_directory() {
    let (directory, _) = open_native_directory(Path::new(".")).unwrap();
    let fallback = linux_directory_mount_id(&directory, None).expect("Linux directory fdinfo");
    assert_eq!(native_directory_mount_id(&directory), Some(fallback));
    assert_eq!(
        linux_directory_mount_id(&directory, Some(0)),
        Some(fallback)
    );
    let reported = fallback + 1;
    assert_eq!(
        linux_directory_mount_id(&directory, Some(reported)),
        Some(reported)
    );
}

#[test]
fn same_inode_in_different_mount_views_is_distinct() {
    let (directory, metadata) = open_native_directory(Path::new(".")).unwrap();
    let identity = native_file_identity_from_handle(&directory, &metadata).unwrap();
    let view = |record: &[u8]| NativeDirectoryScanIdentity {
        identity,
        mount_id: fdinfo_mount_id(record).unwrap(),
    };
    let first = view(b"pos:\t0\nflags:\t0300000\nmnt_id:\t42\nino:\t7\n");
    assert_eq!(first.mount_id, 42);
    assert_ne!(first, view(b"mnt_id:\t43\n"));
}

#[test]
fn fdinfo_requires_one_complete_unambiguous_mount_id() {
    for record in [
        "",
        "ino:\t42\n",
        "other_mnt_id:\t42\n",
        "mnt_id:\t42",
        "mnt_id:\t\n",
        "mnt_id:\t0\n",
        "mnt_id:\t+42\n",
        "mnt_id:\t42x\n",
        "mnt_id:\t18446744073709551616\n",
        "mnt_id:\t42\nmnt_id:\t42\n",
        "mnt_id:\t42\nmnt_id:\t43\n",
        "mnt_id:\t42\nmnt_id:\tbad\n",
        "mnt_id:\t42\n mnt_id:\t43\n",
    ] {
        assert_eq!(fdinfo_mount_id(record.as_bytes()), None, "{record:?}");
    }
    assert_eq!(fdinfo_mount_id(&b"mnt_id:\t42\n\xff\n"[..]), None);
    let oversized = format!("mnt_id:\t42\n{}\n", "x".repeat(4096));
    assert_eq!(fdinfo_mount_id(oversized.as_bytes()), None);
}
