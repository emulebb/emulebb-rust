use emulebb_core::{
    CategoryCreate, CategoryUpdate, DownloadCreate, DownloadCreateSource, EmulebbCore,
};
use emulebb_index::FileIndex;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn category_dtos_preserve_field_presence() {
    use serde_json::{from_value, json, to_value};

    let patch = json!({"comment": "Example category"});
    let update = from_value::<CategoryUpdate>(patch.clone()).unwrap();
    assert_eq!(to_value(update).unwrap(), patch);

    let patch = json!({"tempDir": null, "destinationDir": "Incoming"});
    let update = from_value::<CategoryUpdate>(patch.clone()).unwrap();
    assert_eq!(update.temp_dir, Some(None));
    assert_eq!(to_value(update).unwrap(), patch);

    let create = json!({"name": "Sample", "destinationDir": null});
    let request = from_value::<CategoryCreate>(create.clone()).unwrap();
    assert_eq!(to_value(request).unwrap(), create);
    assert!(from_value::<CategoryUpdate>(json!({"comment": null})).is_err());
    assert!(from_value::<CategoryCreate>(json!({"name": "Sample", "tempDir": []})).is_err());
}

async fn category(core: &EmulebbCore, name: &str) -> emulebb_core::Category {
    core.create_category(CategoryCreate {
        name: name.into(),
        temp_dir: None,
        destination_dir: None,
        comment: None,
    })
    .await
    .unwrap()
}
async fn queue_download(core: &EmulebbCore, hash: &str, category: &str) -> emulebb_metadata::JobId {
    let (created, download) = core
        .create_download(DownloadCreate {
            source: DownloadCreateSource::Content {
                hash: hash.into(),
                name: "Sample.bin".into(),
                size_bytes: Some(4096),
            },
            category: Some(category.into()),
            intent: emulebb_metadata::DownloadIntent::Stopped,
            redownload: false,
        })
        .await
        .unwrap();
    assert!(created);
    assert_eq!(download.category.as_deref(), Some(category));
    download.id
}
#[tokio::test]
async fn download_category_and_public_identity_survive_restart() {
    let root = unique_runtime_dir("category-restart");
    let db = root.join("metadata.sqlite");
    let core = EmulebbCore::new(
        "test",
        FileIndex::open(&db).unwrap(),
        root.join("transfers"),
    )
    .unwrap();
    let temp = emulebb_ed2k::long_path::long_path(&root.join("category-temp."));
    let incoming = emulebb_ed2k::long_path::long_path(&root.join("category-incoming."));
    let temp = temp.to_str().unwrap();
    let incoming = incoming.to_str().unwrap();
    let category = core
        .create_category(CategoryCreate {
            name: "Queued-Samples".into(),
            temp_dir: Some(Some(temp.into())),
            destination_dir: Some(Some(incoming.into())),
            comment: None,
        })
        .await
        .unwrap();
    assert_eq!(category.temp_dir.as_deref(), Some(temp));
    assert_eq!(category.destination_dir.as_deref(), Some(incoming));
    let id = queue_download(&core, "00112233445566778899aabbccddeeff", &category.name).await;
    drop(core);
    let core = EmulebbCore::new(
        "test",
        FileIndex::open(&db).unwrap(),
        root.join("transfers"),
    )
    .unwrap();
    let saved = core
        .category_by_name(&category.name)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.temp_dir.as_deref(), Some(temp));
    assert_eq!(saved.destination_dir.as_deref(), Some(incoming));
    let page = core.download_page(Default::default()).await.unwrap();
    assert_eq!(page.downloads.len(), 1);
    assert_eq!(page.downloads[0].id, id);
    assert_eq!(
        page.downloads[0].category.as_deref(),
        Some("Queued-Samples")
    );
    assert_eq!(
        page.downloads[0].state,
        emulebb_core::DownloadState::Stopped
    );
}
#[tokio::test]
async fn deleting_a_category_preserves_other_download_categories_and_names() {
    let root = unique_runtime_dir("category-delete");
    let db = root.join("metadata.sqlite");
    let core = EmulebbCore::new(
        "test",
        FileIndex::open(&db).unwrap(),
        root.join("transfers"),
    )
    .unwrap();
    let first = category(&core, "First-Samples").await;
    let deleted = category(&core, "Deleted-Samples").await;
    let surviving = category(&core, "Surviving-Samples").await;
    let first_id = queue_download(&core, "00112233445566778899aabbccddeeff", &first.name).await;
    let deleted_id = queue_download(&core, "102132435465768798a9babbdcddedef", &deleted.name).await;
    let surviving_id =
        queue_download(&core, "ffeeddccbbaa99887766554433221100", &surviving.name).await;
    assert_eq!(
        core.delete_category(deleted.id)
            .await
            .unwrap()
            .unwrap()
            .name,
        deleted.name
    );
    let page = core.download_page(Default::default()).await.unwrap();
    for (id, expected) in [
        (first_id, Some(first.name.as_str())),
        (deleted_id, None),
        (surviving_id, Some(surviving.name.as_str())),
    ] {
        assert_eq!(
            page.downloads
                .iter()
                .find(|download| download.id == id)
                .unwrap()
                .category
                .as_deref(),
            expected
        );
    }
    drop(page);
    let page = core.category_page(0, 100, |_| Ok(0)).await.unwrap();
    let categories = &page.value().categories;
    assert!(
        categories
            .iter()
            .all(|category| category.name != deleted.name)
    );
    assert!(
        categories
            .iter()
            .any(|category| category.id == surviving.id && category.name == surviving.name)
    );
    drop(page);
    drop(core);
    let core = EmulebbCore::new(
        "test",
        FileIndex::open(&db).unwrap(),
        root.join("transfers"),
    )
    .unwrap();
    let page = core.download_page(Default::default()).await.unwrap();
    assert_eq!(
        page.downloads
            .iter()
            .find(|download| download.id == deleted_id)
            .unwrap()
            .category,
        None
    );
    assert_eq!(
        page.downloads
            .iter()
            .find(|download| download.id == surviving_id)
            .unwrap()
            .category
            .as_deref(),
        Some(surviving.name.as_str())
    );
}

fn unique_runtime_dir(name: &str) -> std::path::PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_nanos();
    let path = rust_test_tmp_root().join(format!(
        "emulebb-rust-{name}-{}-{stamp}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("create runtime dir");
    path
}

fn rust_test_tmp_root() -> std::path::PathBuf {
    if let Some(root) = std::env::var_os("EMULEBB_RUST_TEST_SCRATCH") {
        return std::path::PathBuf::from(root);
    }
    std::env::var_os("EMULEBB_WORKSPACE_OUTPUT_ROOT")
        .map(std::path::PathBuf::from)
        .map(|root| root.join("tmp").join("emulebb-rust-tests"))
        .unwrap_or_else(|| std::env::temp_dir().join("emulebb-rust-tests"))
}
