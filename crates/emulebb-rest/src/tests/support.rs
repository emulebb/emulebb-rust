use std::sync::atomic::{AtomicU64, Ordering};
pub(crate) use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

pub(crate) use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
pub(crate) use emulebb_core::{Ed2kNetworkConfig, EmulebbCore, LocalShareCreate, VpnGuardConfig};
use emulebb_ed2k::{
    NatConfig, config::Ed2kRuntimeConfig, ed2k_tcp::Ed2kSecureIdent, ipfilter::IpFilter,
};
pub(crate) use emulebb_index::{FileIndex, IndexedFile, KadLocalStoreConfig, SnoopQueueConfig};
pub(crate) use serde_json::{Value, json};
pub(crate) use tokio::sync::watch;
pub(crate) use tower::ServiceExt;

pub(crate) use crate::{RestServerSettings, router, router_with_shutdown};

pub(crate) fn test_router() -> Router {
    let core =
        Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
    router(
        core,
        RestServerSettings {
            api_key: "secret".to_string(),
            web_root_dir: None,
        },
    )
}

pub(crate) fn test_search_router() -> Router {
    router(
        test_search_core(&[]),
        RestServerSettings {
            api_key: "secret".to_string(),
            web_root_dir: None,
        },
    )
}

pub(crate) fn test_search_core(files: &[IndexedFile]) -> Arc<EmulebbCore> {
    test_search_core_with_seed(files, |_| {})
}

pub(crate) fn test_search_core_with_seed(
    files: &[IndexedFile],
    seed: impl FnOnce(&emulebb_metadata::MetadataStore),
) -> Arc<EmulebbCore> {
    let runtime_dir = unique_test_dir("search-core");
    let index = FileIndex::open(runtime_dir.join("metadata.sqlite")).unwrap();
    if !files.is_empty() {
        seed_recorded_search(&index.metadata_store(), files, None);
    }
    seed(&index.metadata_store());
    Arc::new(
        EmulebbCore::new_with_network(
            "test",
            index,
            &runtime_dir,
            Some(test_network_config(&runtime_dir)),
        )
        .unwrap(),
    )
}

pub(crate) fn test_network_config(runtime_dir: &std::path::Path) -> Ed2kNetworkConfig {
    let bind_ip = Ipv4Addr::new(198, 51, 100, 10);
    Ed2kNetworkConfig {
        egress_route: emulebb_ed2k::networking::EgressRoute::StrictInterface,
        bind_ip,
        kad_bind_addr: SocketAddr::new(IpAddr::V4(bind_ip), 4665),
        listen_port: 4662,
        user_hash: [0x44; 16],
        secure_ident: Arc::new(
            Ed2kSecureIdent::load_or_create(&runtime_dir.join("secure-ident.der")).unwrap(),
        ),
        kad_local_store: KadLocalStoreConfig::default(),
        kad_snoop_queue: SnoopQueueConfig::default(),
        kad_passive_replay_enabled: true,
        kad_bootstrap_endpoints: Vec::new(),
        kad_bootstrap_min_routing_contacts: 10,
        kad_publish_shared_files: true,
        kad_republish_interval_secs: 1_800,
        kad_publish_contact_fanout: 4,
        kad_routing_maintenance_enabled: true,
        kad_udp_firewall_check_enabled: true,
        kad_udp_firewall_check_interval_secs: 600,
        kad_tcp_firewall_check_enabled: true,
        kad_tcp_firewall_check_interval_secs: 600,
        kad_buddy_enabled: true,
        nat_config: NatConfig::default(),
        ed2k: Ed2kRuntimeConfig::default(),
        p2p_bind_ip: Some(bind_ip),
        p2p_bind_interface: None,
        vpn_guard: VpnGuardConfig::default(),
        vpn_interface_bound: false,
        vpn_interface_bound_runtime: None,
        ip_filter: IpFilter::default(),
        ip_filter_path: None,
        ip_filter_level: emulebb_ed2k::ipfilter::DEFAULT_FILTER_LEVEL,
    }
}

pub(crate) fn test_router_with_webui(web_root_dir: std::path::PathBuf) -> Router {
    let core =
        Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
    router(
        core,
        RestServerSettings {
            api_key: "secret".to_string(),
            web_root_dir: Some(web_root_dir),
        },
    )
}

pub(crate) async fn assert_invalid_json_response(
    app: Router,
    method: &str,
    uri: &str,
    body: impl Into<Body>,
    expected_message: &str,
) {
    let response = app
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(body.into())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{method} {uri}");
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["error"]["code"], "INVALID_ARGUMENT");
    assert_eq!(value["error"]["message"], expected_message);
}

pub(crate) async fn assert_invalid_query_response(app: Router, method: &str, uri: &str) {
    let response = app
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{method} {uri}");
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["error"]["code"], "INVALID_ARGUMENT");
    assert_eq!(
        value["error"]["message"],
        "unknown query parameter: unsupportedQuery"
    );
}

pub(crate) fn unique_test_dir(name: &str) -> std::path::PathBuf {
    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock before unix epoch")
        .as_nanos();
    let root = rust_test_tmp_root();
    std::fs::create_dir_all(&root).expect("create test root");
    allocate_test_dir(&root, name, stamp, &NEXT_DIRECTORY)
}

fn allocate_test_dir(
    root: &std::path::Path,
    name: &str,
    stamp: u128,
    next: &AtomicU64,
) -> std::path::PathBuf {
    loop {
        let sequence = next
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                value.checked_add(1)
            })
            .expect("test directory counter exhausted");
        let path = root.join(format!(
            "emulebb-rest-{name}-{}-{stamp}-{sequence}",
            std::process::id()
        ));
        // WHY: Windows clocks can return the same timestamp on parallel test
        // threads. Claim a new directory atomically; never reuse or delete an
        // existing fixture while another test may still have its database open.
        match std::fs::create_dir(&path) {
            Ok(()) => return path,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!("create test directory {}: {error}", path.display()),
        }
    }
}

#[test]
fn same_clock_directory_allocations_are_isolated_and_preserve_existing_fixtures() {
    let root = unique_test_dir("directory-allocation");
    let existing = root.join(format!(
        "emulebb-rest-same-clock-{}-7-0",
        std::process::id()
    ));
    std::fs::create_dir(&existing).unwrap();
    let sentinel = existing.join("active-fixture.txt");
    std::fs::write(&sentinel, b"still owned by another test").unwrap();
    let next = AtomicU64::new(0);
    let paths = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| scope.spawn(|| allocate_test_dir(&root, "same-clock", 7, &next)))
            .collect();
        threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect::<std::collections::BTreeSet<_>>()
    });
    assert_eq!(paths.len(), 8);
    assert!(!paths.contains(&existing));
    for path in paths {
        assert_eq!(std::fs::read_dir(path).unwrap().count(), 0);
    }
    assert_eq!(
        std::fs::read(sentinel).unwrap(),
        b"still owned by another test"
    );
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

pub(crate) async fn request(
    app: &Router,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let response = request_response(app, method, path, body).await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        },
    )
}

pub(crate) async fn request_response(
    app: &Router,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(body.map_or_else(Body::empty, |body| Body::from(body.to_string())))
                .unwrap(),
        )
        .await
        .unwrap()
}

pub(crate) async fn known_library_hash(app: &Router, byte: u8) -> String {
    let hash = format!("{byte:02x}").repeat(16);
    let (status, _) = request(app,"POST","/api/v1/downloads",Some(json!({
        "source":{"type":"content","hash":hash,"name":"Sample.bin","sizeBytes":123},"intent":"stopped"
    }))).await;
    assert_eq!(status, StatusCode::CREATED);
    hash
}

/// Persist recorded server evidence for browsing/download route tests. Live
/// search creation remains empty and never consults these fixture results.
pub(crate) fn seed_recorded_search(
    store: &emulebb_metadata::MetadataStore,
    files: &[IndexedFile],
    aich_root: Option<[u8; 20]>,
) -> i64 {
    use emulebb_metadata::{
        MetadataContentClaim, MetadataContentMetadata, MetadataContentObservationEvent,
        MetadataObservationOrigin, MetadataSearchData, MetadataSearchProjection,
        MetadataSearchResultFields, MetadataSearchSpec,
    };
    let header = MetadataSearchData {
        parent_search_id: None,
        normalized_query: "paged result".into(),
        spec: MetadataSearchSpec {
            query: "paged result".into(),
            method: "automatic".into(),
            file_type: String::new(),
            extension: "iso".into(),
            min_size_bytes: Some(1),
            max_size_bytes: Some(1000),
            min_availability: Some(2),
            min_complete_sources: None,
            min_bitrate_kbps: None,
            min_length_seconds: None,
            codec: String::new(),
            title: String::new(),
            album: String::new(),
            artist: String::new(),
        },
        resolved_method: Some("server".into()),
        status: "running".into(),
        status_reason: None,
        created_at_s: 1,
        updated_at_s: 1,
        completed_at_s: None,
    };
    let session_id = store.create_search(&header).unwrap();
    for file in files {
        let sources = u32::try_from(file.availability_score).unwrap();
        let hash: [u8; 16] = hex::decode(&file.ed2k_hash).unwrap().try_into().unwrap();
        store
            .ingest_search_observations(
                &[MetadataContentObservationEvent {
                    claim: MetadataContentClaim {
                        hash,
                        size_bytes: Some(file.size_bytes),
                    },
                    origin: MetadataObservationOrigin::Server,
                    reporter_endpoint: Some("192.0.2.4:4661".parse().unwrap()),
                    metadata: MetadataContentMetadata {
                        name: Some(file.name.clone()),
                        source_count: Some(sources),
                        file_type: Some(file.content_type.clone()),
                        aich_root,
                        ..Default::default()
                    },
                    observed_at_s: 1,
                }],
                &MetadataSearchProjection {
                    session_id,
                    name_votes: vec![emulebb_metadata::MetadataSearchNameVote {
                        normalized_name: emulebb_ed2k::normalize_ed2k_file_name(&file.name),
                        inferred_file_type: None,
                        origin: MetadataObservationOrigin::Server,
                        reporter_endpoint: Some("192.0.2.4:4661".parse().unwrap()),
                        quality: emulebb_metadata::MetadataSearchNameQuality {
                            useful: true,
                            sources,
                            complete_sources: 0,
                            rating: 0,
                        },
                    }],
                    fields: vec![MetadataSearchResultFields {
                        quality: Default::default(),
                        source_client_id: None,
                        source_client_port: None,
                        file_type: file.content_type.clone(),
                        media_artist: String::new(),
                        media_album: String::new(),
                        media_title: String::new(),
                        media_length_seconds: 0,
                        media_bitrate_kbps: 0,
                        media_codec: String::new(),
                        rating: None,
                        aich_hash: aich_root
                            .map(|root| data_encoding::BASE32_NOPAD.encode(&root))
                            .unwrap_or_default(),
                        complete: false,
                        directory: String::new(),
                    }],
                },
            )
            .unwrap();
    }
    store
        .transition_search(
            session_id,
            &emulebb_metadata::MetadataSearchTransition {
                status: emulebb_metadata::MetadataSearchStatus::Completed,
                status_reason: None,
                resolved_method: None,
                updated_at_s: header.updated_at_s,
            },
            &[],
        )
        .unwrap();
    session_id
}
