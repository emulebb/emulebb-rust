use super::super::tests::{setup, usage};
use super::*;

#[tokio::test]
async fn loss_waits_for_admission_capacity_and_records_during_drain() {
    use std::{
        future::{Future, poll_fn},
        task::Poll,
    };
    let (store, _state, owner) = setup();
    let path = std::env::temp_dir().join("root-loss-admission");
    let root = store
        .create_library_root(&path, true, true)
        .unwrap()
        .unwrap();
    let initial = store.shared_root_scan_watermark(&path).unwrap();
    let quota = Arc::clone(&owner.admission.lock().unwrap().quota);
    quota.lock().unwrap().bytes = MAX_BYTES;
    let held = ByteLease {
        quota,
        bytes: MAX_BYTES,
    };
    owner.admission.lock().unwrap().stopping = true;
    let mut marking = Box::pin(owner.mark_root_scan_required(root.id));
    let observed = poll_fn(|context| Poll::Ready(marking.as_mut().poll(context))).await;
    assert!(matches!(observed, Poll::Pending));
    assert!(!store.library_root(root.id).unwrap().unwrap().scan_required);
    assert_eq!(store.shared_root_scan_watermark(&path).unwrap(), initial);
    drop(held);
    marking.await.unwrap();
    assert_ne!(store.shared_root_scan_watermark(&path).unwrap(), initial);
    assert!(store.library_root(root.id).unwrap().unwrap().scan_required);
    assert_eq!(usage(&owner), (0, 0));
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn root_reply_keeps_quota_through_projection_and_serialization() {
    let (store, _state, owner) = setup();
    let path = std::env::temp_dir().join("root-read-does-not-probe");
    let root = store
        .create_library_root(&path, false, false)
        .unwrap()
        .unwrap();
    let reply = owner.read_library_roots(Query::Get(root.id)).await.unwrap();
    assert_eq!(usage(&owner), (0, RESULT_BYTES));
    let reply = reply.map(|value| match value {
        Value::Root(Some(root)) => {
            crate::LibraryRoot::from_record(root, crate::LibraryRootWatchState::Disabled)
        }
        _ => panic!("expected root"),
    });
    let body = reply.serialize_json_ref(reply.value()).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["id"], root.id.to_string());
    assert_eq!(
        json["path"],
        emulebb_metadata::NativePath::from(path).display_path()
    );
    assert_eq!(json["accessible"], false);
    assert_eq!(json["watchEnabled"], false);
    assert_eq!(json["scanRequired"], false);
    owner.mark_root_scan_required(root.id).await.unwrap();
    let current = owner.read_library_roots(Query::Get(root.id)).await.unwrap();
    assert!(matches!(current.value(), Value::Root(Some(root)) if root.scan_required));
    drop(current);
    assert!(!reply.value().scan_required);
    store.patch_library_root_watch(root.id, true).unwrap();
    // The serialized response is a committed read snapshot, independent of later edits.
    assert!(!reply.value().watch_enabled);
    assert_eq!(usage(&owner), (0, RESULT_BYTES + body.len()));
    let body_size = body.len();
    let frame = body.slice(0..1);
    drop(reply);
    drop(body);
    assert_eq!(usage(&owner), (0, body_size));
    drop(frame);
    assert_eq!(usage(&owner), (0, 0));
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn retained_root_replies_exhaust_and_release_the_shared_budget() {
    let (_store, _state, owner) = setup();
    let mut replies = Vec::new();
    for _ in 0..7 {
        replies.push(
            owner
                .read_library_roots(Query::Get(i64::MAX))
                .await
                .unwrap(),
        );
    }
    assert_eq!(usage(&owner), (0, 7 * RESULT_BYTES));
    assert!(matches!(
        owner.read_library_roots(Query::Get(i64::MAX)).await,
        Err(PersistenceError::Busy)
    ));
    replies.pop();
    drop(
        owner
            .read_library_roots(Query::Page {
                after: 0,
                limit: 100,
            })
            .await
            .unwrap(),
    );
    drop(replies);
    assert_eq!(usage(&owner), (0, 0));
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn root_write_replies_encode_at_full_quota_and_charge_the_last_frame() {
    #[derive(serde::Serialize)]
    struct Envelope {
        data: crate::LibraryRoot,
    }

    let core =
        crate::EmulebbCore::new_in_memory("test", crate::FileIndex::in_memory().unwrap()).unwrap();
    let owner = core
        .persistence_owner
        .owner(&core.metadata_store, &core.state)
        .unwrap();
    let execution = core.shared_reload_gate.lock().await;
    let new_path = crate::unique_runtime_dir("root-write-receipt");
    // The PATCH only reads the persisted path. Exercise maximum expansion
    // without asking the filesystem to create a 64 KiB native path.
    #[cfg(unix)]
    let path = std::path::PathBuf::from(format!("/{}", "\u{1}".repeat(65_535)));
    #[cfg(windows)]
    let path = {
        use std::os::windows::ffi::OsStringExt;
        let mut units: Vec<_> = "C:\\".encode_utf16().collect();
        units.resize(32_768, 0xD800);
        std::path::PathBuf::from(std::ffi::OsString::from_wide(&units))
    };
    let root = core
        .metadata_store
        .create_library_root(&path, false, false)
        .unwrap()
        .unwrap();

    let quota = Arc::clone(&owner.admission.lock().unwrap().quota);
    let work_bytes =
        FIXED_CHARGE + super::super::category::CATEGORY_PROBE_BYTES + 4 * new_path.capacity();
    let held_bytes = MAX_BYTES - work_bytes;
    quota.lock().unwrap().bytes = held_bytes;
    let pressure = ByteLease {
        quota,
        bytes: held_bytes,
    };
    assert!(matches!(
        owner.create_root(new_path.clone(), false, &core).await,
        Err(PersistenceError::Busy)
    ));
    assert!(matches!(
        owner
            .patch_root_watch(root.id, true, core.category_sharing_context())
            .await,
        Err(PersistenceError::Busy)
    ));
    assert_eq!(
        core.metadata_store.library_root_page(0, 100).unwrap().total,
        1
    );
    assert!(
        !core
            .metadata_store
            .library_root(root.id)
            .unwrap()
            .unwrap()
            .watch_enabled
    );
    drop(pressure);

    let created = owner
        .create_root(new_path.clone(), false, &core)
        .await
        .unwrap()
        .unwrap();
    let edited = owner
        .patch_root_watch(root.id, true, core.category_sharing_context())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(usage(&owner), (0, 2 * RESULT_BYTES));
    assert!(edited.value().watch_enabled);
    let fill = edited
        .0
        .lease
        .reserve_output(MAX_BYTES - 2 * RESULT_BYTES)
        .unwrap();
    assert_eq!(usage(&owner), (0, MAX_BYTES));
    let patch_body = edited
        .into_json(|value| Envelope {
            data: core.project_library_root(value),
        })
        .unwrap();
    assert!(patch_body.len() > 256 * 1024);
    let patch_json: serde_json::Value = serde_json::from_slice(&patch_body).unwrap();
    let expected_path = emulebb_metadata::NativePath::from(path).display_path();
    assert!(patch_json["data"]["path"] == expected_path);
    assert_eq!(patch_json["data"]["id"], root.id.to_string());
    assert_eq!(patch_json["data"]["watchEnabled"], true);

    let patch_frame = patch_body.slice(0..1);
    let create_id = created.value().id;
    let create_body = created
        .into_json(|value| Envelope {
            data: core.project_library_root(value),
        })
        .unwrap();
    let create_json: serde_json::Value = serde_json::from_slice(&create_body).unwrap();
    assert_eq!(create_json["data"]["id"], create_id.to_string());
    let patch_size = patch_body.len();
    let create_size = create_body.len();
    drop(fill);
    drop(patch_body);
    assert_eq!(usage(&owner), (0, create_size + patch_size));
    drop(create_body);
    assert_eq!(usage(&owner), (0, patch_size));
    drop(patch_frame);
    assert_eq!(usage(&owner), (0, 0));
    drop(execution);
    core.drain_persistence().await.unwrap();
    std::fs::remove_dir(new_path).unwrap();
}

#[tokio::test]
async fn core_root_reads_preserve_cached_health_and_page_managed_resources() {
    let core =
        crate::EmulebbCore::new_in_memory("test", crate::FileIndex::in_memory().unwrap()).unwrap();
    let path = std::env::temp_dir().join("root-read-cached-health");
    let root = core
        .metadata_store
        .create_library_root(&path, false, true)
        .unwrap()
        .unwrap();
    core.metadata_store
        .clone()
        .replace_implicit_shared_directory_roots(&[emulebb_metadata::MetadataSharedDirectoryRoot {
            path: path.to_path_buf(),
            watch_enabled: false,
            monitor_owned: false,
            shareable: true,
            accessible: true,
        }])
        .unwrap();
    let page = core.library_root_page(0, 1).await.unwrap();
    assert_eq!(page.value().total, 1);
    assert!(page.value().next_id.is_none());
    assert!(page.value().roots[0].managed && page.value().roots[0].accessible);
    let point = core.library_root(root.id).await.unwrap();
    assert_eq!(point.value().as_ref(), Some(&page.value().roots[0]));
    assert!(core.library_root(i64::MAX).await.unwrap().value().is_none());
    assert!(core.library_root(0).await.is_err());
    assert!(core.library_root_page(-1, 1).await.is_err());
    assert!(core.library_root_page(0, 101).await.is_err());
    assert!(core.library_root_page(0, 0).await.is_err());
    drop(page);
    drop(point);
    core.drain_persistence().await.unwrap();
}

#[test]
fn root_timestamps_use_unix_seconds_and_ids_remain_decimal_strings() {
    let root = crate::LibraryRoot::from_record(
        emulebb_metadata::MetadataLibraryRoot {
            id: i64::MAX,
            path: std::env::temp_dir(),
            watch_enabled: false,
            scan_required: true,
            managed: false,
            accessible: false,
            shareable: true,
            last_scanned_at_s: Some(1234),
        },
        crate::LibraryRootWatchState::Disabled,
    );
    let json = serde_json::to_value(root).unwrap();
    assert_eq!(json["id"], i64::MAX.to_string());
    assert_eq!(json["lastScannedAt"], 1234);
    assert_eq!(json["scanRequired"], true);
    assert_eq!(json["watchState"], "disabled");
}
