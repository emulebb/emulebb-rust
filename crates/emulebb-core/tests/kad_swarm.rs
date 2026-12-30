mod kad_swarm_support;
#[path = "support/test_dir.rs"]
mod test_dir;

use std::time::Duration;

use emulebb_core::{DownloadCreate, DownloadCreateSource, LocalShare};
use emulebb_kad_proto::{Ed2kHash, PublishEntry, Tag, TagValue, tag_name};
use kad_swarm_support::{
    LocalKadSwarm, deterministic_payload, file_hash, free_lan_tcp_port, node_id, open_network_core,
    wait_for_completed_download, wait_for_kad_connected, wait_for_published_source,
};
use test_dir::unique_test_dir;
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;

const FILE_SIZE: u64 = 1_048_576;
const SEARCH_TIMEOUT: Duration = Duration::from_secs(10);

#[tokio::test]
async fn local_kad_swarm_bootstraps_from_lan_seed() {
    let mut swarm = LocalKadSwarm::new().await;
    let seed = swarm.add_seed(1).await;
    let follower = swarm.add_bootstrap_node(2, seed).await;

    swarm.nodes[follower]
        .dht
        .bootstrap()
        .await
        .expect("bootstrap from LAN seed");

    assert!(swarm.nodes[follower].dht.is_bootstrapped());
    assert!(swarm.nodes[follower].dht.routing_table_size() > 0);
}

#[tokio::test]
async fn local_kad_swarm_publishes_and_searches_keywords() {
    let swarm = LocalKadSwarm::with_star_topology(4).await;
    let target = node_id(0x41);
    let hash = file_hash(0x51);
    let tags = vec![
        Tag::filename("Synthetic Unicode Sample äöü.txt"),
        Tag::filesize(FILE_SIZE),
        Tag::sources(1),
    ];

    let stats = swarm.nodes[1]
        .dht
        .publish_keyword(target, hash, tags, None)
        .await
        .expect("publish keyword");
    assert!(stats.attempted_contacts > 0);
    assert!(stats.acked_contacts > 0);

    let cancel = CancellationToken::new();
    let mut results = swarm.nodes[2]
        .dht
        .search_keywords_with_cancel(target, cancel.clone())
        .await
        .expect("start keyword search");
    let found = tokio::time::timeout(SEARCH_TIMEOUT, async {
        while let Some(result) = results.next().await {
            if result.hash == hash {
                return result;
            }
        }
        panic!("keyword search ended before expected result");
    })
    .await
    .expect("keyword search timed out");
    cancel.cancel();

    assert_eq!(found.size, Some(FILE_SIZE));
    assert!(
        found
            .names
            .iter()
            .any(|name| name == "Synthetic Unicode Sample äöü.txt")
    );
}

#[tokio::test]
async fn local_kad_swarm_carries_aich_agreement_and_rejects_conflict() {
    let swarm = LocalKadSwarm::with_star_topology(4).await;
    let target = node_id(0x42);
    let agreed_hash = file_hash(0x52);
    let conflicted_hash = file_hash(0x53);
    let agreed_root = [0xA1; 20];
    let make_entry = |hash, name: &str, root| PublishEntry {
        hash,
        tags: vec![
            Tag::filename(name),
            Tag::filesize(FILE_SIZE),
            Tag::sources(2),
            Tag::kad_aich_hash_pub(root),
        ],
    };

    for publisher_ip in [
        std::net::Ipv4Addr::new(198, 51, 100, 7),
        std::net::Ipv4Addr::new(203, 0, 113, 9),
    ] {
        swarm.nodes[0]
            .inject_keyword_publish(
                target,
                &[make_entry(agreed_hash, "agreed-aich.iso", agreed_root)],
                publisher_ip,
            )
            .await;
    }
    swarm.nodes[0]
        .inject_keyword_publish(
            target,
            &[make_entry(
                conflicted_hash,
                "conflicted-aich.iso",
                [0xB1; 20],
            )],
            std::net::Ipv4Addr::new(192, 0, 2, 3),
        )
        .await;
    swarm.nodes[0]
        .inject_keyword_publish(
            target,
            &[make_entry(
                conflicted_hash,
                "conflicted-aich.iso",
                [0xB2; 20],
            )],
            std::net::Ipv4Addr::new(192, 0, 3, 4),
        )
        .await;

    let cancel = CancellationToken::new();
    let mut results = swarm.nodes[2]
        .dht
        .search_keywords_with_cancel(target, cancel.clone())
        .await
        .expect("start keyword search");
    let (agreed, conflicted) = tokio::time::timeout(SEARCH_TIMEOUT, async {
        let mut agreed = None;
        let mut conflicted = None;
        while let Some(result) = results.next().await {
            if result.hash == agreed_hash {
                agreed = Some(result);
            } else if result.hash == conflicted_hash {
                conflicted = Some(result);
            }
            if let (Some(agreed), Some(conflicted)) = (&agreed, &conflicted) {
                return (agreed.clone(), conflicted.clone());
            }
        }
        panic!("keyword search ended before both AICH fixtures arrived");
    })
    .await
    .expect("AICH keyword search timed out");
    cancel.cancel();

    let candidate = agreed.aich_candidate.expect("agreed AICH candidate");
    assert_eq!(candidate.root, agreed_root);
    assert_eq!(candidate.responder_ip, swarm.bind_ip());
    assert!(
        conflicted.aich_candidate.is_none(),
        "one storage responder reporting competing roots must not cast a vote"
    );
    assert_eq!(conflicted.size, Some(FILE_SIZE));
}

#[tokio::test]
async fn local_kad_swarm_publishes_and_searches_sources() {
    let swarm = LocalKadSwarm::with_star_topology(4).await;
    let hash = file_hash(0x61);
    let publisher_id = node_id(0x62);
    let source_ip = swarm.bind_ip();
    let source_tcp_port = 38_462;
    let source_udp_port = swarm.nodes[1].addr.port();
    let tags = vec![
        Tag::filesize(FILE_SIZE),
        Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(source_tcp_port)),
        Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(source_udp_port)),
        Tag::new_short(tag_name::SOURCETYPE, TagValue::U8(1)),
    ];

    let stats = swarm.nodes[1]
        .dht
        .publish_source(hash, publisher_id, tags)
        .await
        .expect("publish source");
    assert!(stats.attempted_contacts > 0);
    assert!(stats.acked_contacts > 0);

    let cancel = CancellationToken::new();
    let mut results = swarm.nodes[2]
        .dht
        .search_sources_with_cancel(hash, FILE_SIZE, cancel.clone())
        .await
        .expect("start source search");
    let found = tokio::time::timeout(SEARCH_TIMEOUT, async {
        while let Some(result) = results.next().await {
            if result.file_hash == hash {
                return result;
            }
        }
        panic!("source search ended before expected result");
    })
    .await
    .expect("source search timed out");
    cancel.cancel();

    assert_eq!(found.ip, source_ip);
    assert_eq!(found.tcp_port, source_tcp_port);
    assert_eq!(found.udp_port, source_udp_port);
    assert_eq!(
        found.source_id,
        Ed2kHash::from_bytes(publisher_id.to_be_bytes())
    );
}

#[tokio::test]
async fn local_kad_swarm_publishes_and_searches_notes() {
    let swarm = LocalKadSwarm::with_star_topology(4).await;
    let hash = file_hash(0x71);
    let publisher_id = node_id(0x72);
    let tags = vec![
        Tag::filename("Note Sample.bin"),
        Tag::filesize(FILE_SIZE),
        Tag::new_short(
            tag_name::DESCRIPTION,
            TagValue::String("useful sample".into()),
        ),
        Tag::new_short(tag_name::FILERATING, TagValue::U8(4)),
    ];

    let stats = swarm.nodes[1]
        .dht
        .publish_notes(hash, publisher_id, tags)
        .await
        .expect("publish notes");
    assert!(stats.attempted_contacts > 0);
    assert!(stats.acked_contacts > 0);

    let cancel = CancellationToken::new();
    let mut results = swarm.nodes[2]
        .dht
        .search_notes_with_cancel(hash, FILE_SIZE, cancel.clone())
        .await
        .expect("start notes search");
    let found = tokio::time::timeout(SEARCH_TIMEOUT, async {
        while let Some(result) = results.next().await {
            if result.file_hash == hash {
                return result;
            }
        }
        panic!("notes search ended before expected result");
    })
    .await
    .expect("notes search timed out");
    cancel.cancel();

    assert_eq!(
        found.publisher_id,
        Ed2kHash::from_bytes(publisher_id.to_be_bytes())
    );
    let reporter = std::net::SocketAddr::V4(found.reporter_endpoint);
    assert!(swarm.nodes.iter().any(|node| node.addr == reporter));
    assert_ne!(reporter, swarm.nodes[1].addr);
    assert_eq!(found.reported_file_name.as_deref(), Some("Note Sample.bin"));
    assert_eq!(found.reported_size_bytes, Some(FILE_SIZE));
    assert_eq!(found.rating, Some(4));
    assert_eq!(found.comment.as_deref(), Some("useful sample"));
}

#[tokio::test]
async fn explicit_bootstrap_contacts_the_requested_endpoint() {
    let swarm = LocalKadSwarm::with_star_topology(2).await;
    let bind_ip = swarm.bind_ip();
    let selected = swarm.nodes[1].addr;
    let unavailable = std::net::SocketAddr::new(bind_ip.into(), free_lan_tcp_port(bind_ip));
    let root = unique_test_dir("kad-explicit-bootstrap");
    let (core, _) = open_network_core(
        &root,
        bind_ip,
        unavailable,
        0, // Let Core bind an ephemeral port without releasing a probe socket first.
        [0x41; 16],
        None,
    );
    core.connect_ed2k().await.expect("start local network");
    core.bootstrap_kad(&selected.ip().to_string(), selected.port())
        .await
        .expect("bootstrap from explicitly requested endpoint");
    assert!(
        core.kad_nodes().await.unwrap().iter().any(|node| {
            node.ip == selected.ip().to_string() && node.udp_port == selected.port()
        })
    );
    assert!(core.status().await.kad.connected);
    let rejected = emulebb_kad_dht::bootstrap::encode_nodes_dat(&[
        emulebb_kad_dht::bootstrap::BootstrapContact {
            node_id: node_id(0x79),
            ip: bind_ip,
            udp_port: selected.port(),
            tcp_port: selected.port(),
            version: 9,
            udp_key: emulebb_kad_proto::KadUdpKey::ZERO,
            udp_key_ip: None,
            verified: false,
        },
    ])
    .unwrap();
    assert_eq!(
        core.import_kad_nodes_bytes(rejected).await.unwrap(),
        0,
        "a rejected duplicate-IP contact must not be reported as imported"
    );
}

#[tokio::test]
async fn local_kad_swarm_discovers_shared_tree_sources_and_completes_ed2k_transfers() {
    exercise_same_seeder(false).await;
}

#[cfg(feature = "packet-diagnostics")]
#[tokio::test]
#[ignore = "opt-in #538 overlapping download diagnostics; requires EMULEBB_RUST_LOG_DIR"]
async fn diagnose_overlapping_kad_downloads_from_one_seeder() {
    assert_ne!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
    let output = std::path::PathBuf::from(
        std::env::var_os("EMULEBB_WORKSPACE_OUTPUT_ROOT")
            .expect("inherit the workspace output root"),
    )
    .canonicalize()
    .expect("workspace output root is available");
    let logs = emulebb_diagnostics::configured_writer_directory()
        .expect("select an isolated EMULEBB_RUST_LOG_DIR under workspace output")
        .canonicalize()
        .expect("create the isolated diagnostic directory before the fixture");
    assert!(
        logs != output && logs.starts_with(output) && logs.read_dir().unwrap().next().is_none(),
        "use a fresh private diagnostic directory under workspace output"
    );
    emulebb_diagnostics::enable_kad_overlap_fixture_events();
    assert!(
        emulebb_diagnostics::emit(
            "sched",
            "fixture_overlap_started",
            "info",
            serde_json::json!({}),
            serde_json::json!({"jobCount": 2, "seederCount": 1}),
        ),
        "admit the initial event before running the fixture"
    );
    exercise_same_seeder(true).await;
    tokio::task::spawn_blocking(emulebb_diagnostics::shutdown_writer)
        .await
        .unwrap()
        .unwrap();
    let health = emulebb_diagnostics::writer_health();
    assert!(health.initialized && health.records_written > 0);
    assert_eq!(health.dropped_events, 0, "lost overlap events: {health:?}");
}

async fn exercise_same_seeder(overlap: bool) {
    let swarm = LocalKadSwarm::with_star_topology(4).await;
    let bootstrap = swarm.nodes[0].addr;
    let bind_ip = swarm.bind_ip();
    let runtime_dir = unique_test_dir("kad-source-ed2k-transfer");
    let payload_name = "Kad Unicode Transfer äöü 漢.bin";
    let payload = deterministic_payload(2 * 1024 * 1024 + 17);
    let second_payload_name = "Kad Batch Transfer.bin";
    let second_payload = deterministic_payload(1024 * 1024 + 33);
    let shared_root = runtime_dir.join("shared");
    let nested_root = shared_root.join("nested").join("unicode");
    std::fs::create_dir_all(&nested_root).expect("create nested shared root");
    let payload_path = nested_root.join(payload_name);
    std::fs::write(&payload_path, &payload).expect("write shared payload");
    std::fs::write(shared_root.join(second_payload_name), &second_payload)
        .expect("write second shared payload");

    let seed_hash = [0x31; 16];
    let witness = tokio::net::TcpListener::bind((bind_ip, 0)).await.unwrap();
    let witness_addr = witness.local_addr().unwrap();
    let (seed_core, _) = open_network_core(
        &runtime_dir.join("seed"),
        bind_ip,
        bootstrap,
        0, // Let the listener own its ephemeral port through the TCP verification.
        seed_hash,
        Some(witness_addr),
    );
    seed_core
        .create_library_root(&(shared_root.display().to_string()), false)
        .await
        .expect("configure seed shared tree")
        .unwrap();
    let shares = seed_core
        .reload_shared_directories()
        .await
        .expect("reload seed shared tree");
    let share = require_share_by_name(&shares, payload_name);
    let second_share = require_share_by_name(&shares, second_payload_name);
    seed_core
        .connect_ed2k_server(&witness_addr.to_string())
        .await
        .expect("start seed network")
        .expect("owned server is enabled");
    seed_core.start_kad().await.expect("start seed Kad");
    wait_for_kad_connected(&seed_core).await;
    let (seed_endpoint, _login) =
        kad_swarm_support::verify_seed_listener(&seed_core, seed_hash, witness).await;

    let (download_core, download_metadata) = open_network_core(
        &runtime_dir.join("download"),
        bind_ip,
        bootstrap,
        free_lan_tcp_port(bind_ip),
        [0x32; 16],
        None,
    );
    download_core
        .connect_ed2k()
        .await
        .expect("start downloader network");
    download_core
        .start_kad()
        .await
        .expect("start downloader Kad");
    wait_for_kad_connected(&download_core).await;

    // Bootstrap can finish before the background publisher advertises a file.
    // Prove discovery and byte delivery for each file through the same seeder.
    // The scheduler tests exercise contention for one peer separately.
    if overlap {
        #[cfg(feature = "packet-diagnostics")]
        {
            let ((), ()) = tokio::join!(
                wait_for_published_source(&swarm.nodes[0], &share, seed_endpoint),
                wait_for_published_source(&swarm.nodes[0], &second_share, seed_endpoint),
            );
            let first = queue_kad_download(&download_core, &share).await;
            let second = queue_kad_download(&download_core, &second_share).await;
            let jobs = [
                (first, share.hash.as_str()),
                (second, second_share.hash.as_str()),
            ];
            let db = runtime_dir.join("download/metadata.sqlite");
            tokio::select! {
                () = async {
                    verify_kad_download(&download_core, &download_metadata, first, &share, &payload).await;
                    verify_kad_download(&download_core, &download_metadata, second, &second_share, &second_payload).await;
                } => {}
                () = kad_swarm_support::watch_persisted_sources(&db, jobs, seed_endpoint) => unreachable!(),
            }
        }
        #[cfg(not(feature = "packet-diagnostics"))]
        unreachable!("overlap requires packet diagnostics");
    } else {
        for (file, expected) in [(&share, &payload), (&second_share, &second_payload)] {
            wait_for_published_source(&swarm.nodes[0], file, seed_endpoint).await;
            let job = queue_kad_download(&download_core, file).await;
            verify_kad_download(&download_core, &download_metadata, job, file, expected).await;
        }
    }
    let completed_page = tokio::time::timeout(SEARCH_TIMEOUT, async {
        loop {
            match download_core
                .download_page(emulebb_metadata::DownloadJobQuery {
                    view: emulebb_metadata::DownloadJobView::Completed,
                    ..Default::default()
                })
                .await
            {
                Ok(page) => break page,
                Err(error)
                    if matches!(
                        error.downcast_ref::<emulebb_ed2k::ed2k_transfer::LocalMutationError>(),
                        Some(emulebb_ed2k::ed2k_transfer::LocalMutationError::Busy)
                    ) =>
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => panic!("read completed Kad download page: {error:#}"),
            }
        }
    })
    .await
    .expect("completed page capacity becomes available");
    for file in [&share, &second_share] {
        assert!(
            completed_page
                .downloads
                .iter()
                .any(|download| download.hash == file.hash)
        );
    }
}

async fn queue_kad_download(
    core: &emulebb_core::EmulebbCore,
    file: &LocalShare,
) -> emulebb_metadata::JobId {
    let (created, job) = tokio::time::timeout(SEARCH_TIMEOUT, async {
        loop {
            let result = core
                .create_download(DownloadCreate {
                    source: DownloadCreateSource::Ed2kLink {
                        link: file.ed2k_link.clone(),
                    },
                    category: None,
                    intent: emulebb_metadata::DownloadIntent::Started,
                    redownload: false,
                })
                .await;
            match result {
                Ok(value) => break value,
                Err(error)
                    if matches!(
                        error.downcast_ref::<emulebb_ed2k::ed2k_transfer::LocalMutationError>(),
                        Some(emulebb_ed2k::ed2k_transfer::LocalMutationError::Busy)
                    ) =>
                {
                    tokio::time::sleep(Duration::from_millis(10)).await
                }
                Err(error) => panic!("queue one Kad-discovered download: {error:#}"),
            }
        }
    })
    .await
    .expect("download admission capacity becomes available");
    assert!(created);
    job.id
}

async fn verify_kad_download(
    core: &emulebb_core::EmulebbCore,
    metadata: &emulebb_metadata::MetadataStore,
    job: emulebb_metadata::JobId,
    file: &LocalShare,
    expected: &[u8],
) {
    let completed = wait_for_completed_download(core, metadata, job, &file.hash).await;
    assert_eq!(completed.size_bytes, expected.len() as u64);
    assert_eq!(
        std::fs::read(&completed.path).expect("read completed Kad transfer payload"),
        expected
    );
}

fn require_share_by_name(shares: &[LocalShare], name: &str) -> LocalShare {
    shares
        .iter()
        .find(|share| share.name == name)
        .cloned()
        .unwrap_or_else(|| panic!("shared tree did not publish {name}"))
}
