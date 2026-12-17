use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use emulebb_core::{Ed2kNetworkConfig, EmulebbCore, LocalShare};
use emulebb_ed2k::{
    NatConfig,
    config::{Ed2kRuntimeConfig, Ed2kUploadQueueRuntimeConfig},
    ed2k_tcp::Ed2kSecureIdent,
};
use emulebb_index::{FileIndex, KadLocalStoreConfig, SnoopQueueConfig};
use emulebb_metadata::{JobId, LIBRARY_READ_MAX_BYTES, MetadataStore};

use super::node::LocalKadNode;

const TRANSFER_TIMEOUT: Duration = Duration::from_secs(120);

pub fn open_network_core(
    root: &Path,
    bind_ip: Ipv4Addr,
    bootstrap: SocketAddr,
    listen_port: u16,
    user_hash: [u8; 16],
    publish_shared_files: bool,
) -> (EmulebbCore, MetadataStore) {
    std::fs::create_dir_all(root).expect("create core root");
    let index = FileIndex::open(root.join("metadata.sqlite")).expect("open metadata");
    let metadata = index.metadata_store();
    let core = EmulebbCore::new_with_network(
        "kad-transfer-test",
        index,
        root.join("transfers"),
        Some(test_network_config(
            root,
            bind_ip,
            bootstrap,
            listen_port,
            user_hash,
            publish_shared_files,
        )),
    )
    .expect("open network core");
    (core, metadata)
}

pub async fn wait_for_kad_connected(core: &EmulebbCore) {
    wait_until("Kad runtime did not bootstrap", || async {
        core.status().await.kad.connected
    })
    .await;
}

pub async fn wait_for_published_source(node: &LocalKadNode, share: &LocalShare, seed: SocketAddr) {
    let hash = share.hash.parse().expect("parse shared file hash");
    let message = format!("Kad did not advertise {} from {seed}", share.name);
    wait_until(&message, || {
        node.has_published_source(hash, share.size_bytes, seed)
    })
    .await;
}

pub async fn wait_for_completed_download(
    core: &EmulebbCore,
    metadata: &MetadataStore,
    job: JobId,
    hash: &str,
) -> emulebb_core::LocalShare {
    let deadline = Instant::now() + TRANSFER_TIMEOUT;
    // This fixture constructs Core directly, so it must drive the daemon's
    // recovery sweep when the first delivery attempt defers on admission.
    let delivery_maintenance = async {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let _ = core.maintain_download_delivery().await;
        }
    };
    tokio::pin!(delivery_maintenance);
    loop {
        let page = core
            .download_page(emulebb_metadata::DownloadJobQuery {
                view: emulebb_metadata::DownloadJobView::Completed,
                ..Default::default()
            })
            .await;
        let share = core.share(hash).await;
        let completed = page.as_ref().is_ok_and(|page| {
            page.downloads
                .iter()
                .any(|download| download.id == job && download.hash == hash)
        });
        if completed && let Some(share) = share {
            return share;
        }
        if Instant::now() >= deadline {
            let headers = format!("{:?}", page.as_ref().map(|page| &page.downloads));
            drop(page);
            let facts = tokio::time::timeout(
                Duration::from_secs(5),
                delivery_failure_facts(core, metadata, hash, job),
            )
            .await;
            panic!(
                "download {job:?} did not finish delivery: headers={headers}, evidence={facts:?}"
            );
        }
        drop(page);
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(100)) => {}
            _ = &mut delivery_maintenance => unreachable!("delivery maintenance does not exit"),
        }
    }
}

async fn delivery_failure_facts(
    core: &EmulebbCore,
    metadata: &MetadataStore,
    hash: &str,
    job: JobId,
) -> String {
    let delivered = match core.download_detail(job).await {
        Ok(Some(detail)) => {
            let stat = match &detail.delivery.path {
                Some(path) => {
                    match tokio::fs::metadata(emulebb_core::long_path(Path::new(path))).await {
                        Ok(stat) => format!("regular={}, size={}", stat.is_file(), stat.len()),
                        Err(error) => format!("file stat {:?}", error.kind()),
                    }
                }
                None => "no delivered path".to_owned(),
            };
            format!(
                "state={:?}, waiting={:?}, progress={:?}, sources={:?}, verified={}, delivery={:?}, failure={:?}, file={stat}",
                detail.summary.state,
                detail.summary.waiting_reason,
                detail.summary.progress,
                detail.summary.observed_source_counts,
                detail.payload_verified,
                detail.delivery.state,
                detail.failure,
            )
        }
        Ok(None) => "missing download detail".to_owned(),
        Err(error) => format!("download detail error: {error:#}"),
    };
    let sources = core.download_sources_page(job, 0, 4).await.map(|page| {
        page.map(|page| {
            page.sources
                .iter()
                .map(|source| {
                    format!(
                        "endpoint={}, mechanism={:?}, route={:?}, state={}, banned={}",
                        source.endpoint,
                        source.discovery_source,
                        source.connection_route,
                        source.download_state,
                        source.banned,
                    )
                })
                .collect::<Vec<_>>()
        })
    });
    let metadata = metadata.clone();
    let hash = hash.to_owned();
    // The clone shares the original connection's TEMP verification state.
    let library = tokio::task::spawn_blocking(move || {
        let lookup = match metadata.active_local_share_entry(&hash) {
            Ok(Some(_)) => "visible",
            Ok(None) => "absent",
            Err(_) => "lookup error",
        };
        let locations = metadata
            .library_locations(&hash, 0, 2, LIBRARY_READ_MAX_BYTES)
            .map(|page| {
                page.map(|page| {
                    page.locations
                        .into_iter()
                        .map(|row| {
                            format!(
                                "verified={}, rootConfigured={}, rootAccessible={}, excluded={}",
                                row.verified_in_session,
                                row.root_configured,
                                row.root_accessible,
                                row.identity_excluded,
                            )
                        })
                        .collect::<Vec<_>>()
                })
            })
            .map_err(|_| "location lookup error");
        format!("share={lookup}, locations={locations:?}")
    })
    .await
    .unwrap_or_else(|_| "library worker failed".to_owned());
    format!("delivered={delivered}, persisted_sources={sources:?}, {library}")
}

pub fn free_lan_tcp_port(bind_ip: Ipv4Addr) -> u16 {
    TcpListener::bind(SocketAddr::new(IpAddr::V4(bind_ip), 0))
        .expect("bind LAN TCP port probe")
        .local_addr()
        .expect("LAN TCP port probe address")
        .port()
}

pub fn deterministic_payload(size: usize) -> Vec<u8> {
    (0..size)
        .map(|index| (index.wrapping_mul(31).wrapping_add(17) % 251) as u8)
        .collect()
}

fn test_network_config(
    root: &Path,
    bind_ip: Ipv4Addr,
    bootstrap: SocketAddr,
    listen_port: u16,
    user_hash: [u8; 16],
    publish_shared_files: bool,
) -> Ed2kNetworkConfig {
    let dummy_server_port = free_lan_tcp_port(bind_ip);
    let mut config = Ed2kRuntimeConfig {
        server_endpoints: vec![format!("{bind_ip}:{dummy_server_port}")],
        obfuscation_enabled: false,
        connect_timeout_secs: 1,
        max_parallel_download_peers: 1,
        keyword_server_attempt_budget: 1,
        exact_hash_keyword_server_attempt_budget: 1,
        source_server_attempt_budget: 1,
        upload_queue: Ed2kUploadQueueRuntimeConfig {
            base_slots: 2,
            credit_system_enabled: true,
            elastic_percent: 0,
            upload_limit_bytes_per_sec: 0,
            elastic_underfill_bytes_per_sec: 0,
            elastic_underfill_secs: 10,
            waiting_capacity: 8,
            waiting_timeout_secs: 5,
            granted_timeout_secs: 10,
            upload_timeout_secs: 30,
            session_transfer_percent: 0,
            session_time_limit_secs: 0,
        },
        ..Ed2kRuntimeConfig::default()
    };
    config.listen_port = Some(listen_port);
    Ed2kNetworkConfig {
        egress_route: emulebb_ed2k::networking::EgressRoute::StrictInterface,
        bind_ip,
        kad_bind_addr: SocketAddr::new(IpAddr::V4(bind_ip), 0),
        listen_port,
        user_hash,
        secure_ident: Arc::new(
            Ed2kSecureIdent::load_or_create(&root.join("secure-ident.der"))
                .expect("load secure ident"),
        ),
        kad_local_store: KadLocalStoreConfig {
            enabled: true,
            ..KadLocalStoreConfig::default()
        },
        kad_snoop_queue: SnoopQueueConfig::default(),
        kad_passive_replay_enabled: false,
        kad_bootstrap_endpoints: vec![bootstrap.to_string()],
        kad_bootstrap_min_routing_contacts: 1,
        kad_publish_shared_files: publish_shared_files,
        kad_republish_interval_secs: 1,
        kad_publish_contact_fanout: 4,
        kad_udp_firewall_check_enabled: false,
        kad_udp_firewall_check_interval_secs: 600,
        kad_tcp_firewall_check_enabled: false,
        kad_tcp_firewall_check_interval_secs: 600,
        kad_buddy_enabled: false,
        kad_routing_maintenance_enabled: false,
        nat_config: NatConfig {
            enabled: false,
            ..NatConfig::default()
        },
        ed2k: config,
        p2p_bind_ip: Some(bind_ip),
        p2p_bind_interface: None,
        vpn_guard: emulebb_core::VpnGuardConfig::default(),
        vpn_interface_bound: false,
        vpn_interface_bound_runtime: None,
        ip_filter: Default::default(),
        ip_filter_path: None,
        ip_filter_level: 127,
    }
}

async fn wait_until<T, F, Fut>(message: &str, mut probe: F) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = T>,
    T: WaitOutcome,
{
    let deadline = Instant::now() + TRANSFER_TIMEOUT;
    loop {
        let result = probe().await;
        if result.is_ready() {
            return result;
        }
        assert!(Instant::now() < deadline, "{message}");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

trait WaitOutcome {
    fn is_ready(&self) -> bool;
}

impl WaitOutcome for bool {
    fn is_ready(&self) -> bool {
        *self
    }
}

impl<T> WaitOutcome for Option<T> {
    fn is_ready(&self) -> bool {
        self.is_some()
    }
}
