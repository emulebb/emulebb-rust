use emulebb_ed2k::buddy_socket::ExpectedInboundBuddy;
use emulebb_ed2k::{Ed2kFileLinkSourceHint, Ed2kFileLinkSourceHost, NatConfig, ipfilter::IpFilter};
use emulebb_index::IndexedFile;
use emulebb_kad_proto::{NodeId, Tag, TagValue};
use md4::{Digest, Md4};

use super::*;
use crate::download_attempts::DownloadAttemptGuard;

#[path = "../tests/support/discovery_fixture.rs"]
pub(crate) mod discovery_fixture;
use crate::source_publish::emule_high_id_source_type;

/// A published result can become visible before its native worker retires.
/// Only retry a typed refusal before effects. A failed or ambiguous mutation
/// must reach the assertion unchanged, including in negative tests.
async fn after_mutation_capacity<T>(
    mut operation: impl AsyncFnMut() -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    use emulebb_ed2k::ed2k_transfer::LocalMutationError;

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match operation().await {
                Err(error)
                    if matches!(
                        error.downcast_ref::<LocalMutationError>(),
                        Some(LocalMutationError::Busy)
                    ) =>
                {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                result => return result,
            }
        }
    })
    .await
    .expect("local mutation capacity did not recover")
}

#[tokio::test(start_paused = true)]
async fn mutation_capacity_wait_retries_only_a_refusal_before_effects() {
    use emulebb_ed2k::ed2k_transfer::LocalMutationError;

    let mut calls = 0;
    let outcome: anyhow::Result<()> = after_mutation_capacity(async || {
        calls += 1;
        match calls {
            1 => Err(LocalMutationError::Busy.into()),
            2 => Err(LocalMutationError::Unknown.into()),
            _ => panic!("replayed a mutation with an unknown outcome"),
        }
    })
    .await;
    assert!(matches!(
        outcome.unwrap_err().downcast_ref::<LocalMutationError>(),
        Some(LocalMutationError::Unknown)
    ));
    assert_eq!(calls, 2);
}

/// Seed current product values before constructing the runtime under test.
fn test_index_with_settings(index: FileIndex, values: serde_json::Value) -> FileIndex {
    let edit = emulebb_settings::product::SettingsEdit {
        set: serde_json::from_value(values).unwrap(),
        ..Default::default()
    };
    index
        .metadata_store()
        .edit_app_settings(&edit, Path::new("."))
        .unwrap();
    index
}

async fn update_test_settings(core: &EmulebbCore, values: serde_json::Value) -> SettingsWriteReply {
    let revision = core.settings().await.unwrap().value().revision();
    core.update_settings(&emulebb_settings::product::SettingsPatch {
        expected_revision: revision,
        set: serde_json::from_value(values).unwrap(),
        reset: Vec::new(),
    })
    .await
    .unwrap()
}

async fn configure_test_shared_root(core: &EmulebbCore, file: &Path) {
    let root = file.parent().unwrap();
    // WHY: this fixture bypasses the API, but must retain its canonical root
    // invariant so mixed Windows separators do not create a different key.
    let canonical = std::fs::canonicalize(root).unwrap();
    let path = emulebb_ed2k::long_path::normal_path(&canonical).into_owned();
    let descriptor = emulebb_metadata::MetadataSharedDirectoryRoot {
        path,
        watch_enabled: false,
        monitor_owned: false,
        shareable: true,
        accessible: true,
    };
    core.metadata_store
        .clone()
        .replace_shared_directory_roots(std::slice::from_ref(&descriptor))
        .unwrap();
    core.state.lock().await.shared_directories = vec![descriptor];
}

#[test]
fn ed2k_link_parser_decodes_stock_utf8_filename() {
    let link = "ed2k://|file|Linux%20Guide%20%C3%A9%25.pdf|123|00112233445566778899aabbccddeeff|/";
    let parsed = parse_ed2k_link(link).expect("stock encoded ED2K link");
    assert_eq!(parsed.name, "Linux Guide é%.pdf");
    assert_eq!(parsed.size_bytes, Some(123));
    assert_eq!(parsed.file_hash, "00112233445566778899aabbccddeeff");
    assert_eq!(parsed.aich_root, None);
}

#[test]
fn ed2k_link_accepts_unknown_size_with_file_evidence() {
    let link = "ed2k://|file|Unknown%20Size.bin||00112233445566778899aabbccddeeff|h=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|sources,192.0.2.10:4662|/";
    validate_ed2k_file_link(link).unwrap();
    let parsed = parse_ed2k_link(link).unwrap();
    assert_eq!(parsed.size_bytes, None);
    assert_eq!(parsed.name, "Unknown Size.bin");
    assert_eq!(parsed.aich_root, Some([0; 20]));
    assert_eq!(parsed.sources.len(), 1);
    assert_eq!(parsed.sources[0].tcp_port.get(), 4662);
}

#[test]
fn ed2k_link_explicit_size_must_match_download_geometry() {
    let hash = "00112233445566778899aabbccddeeff";
    let max = emulebb_metadata::ED2K_MAX_FILE_SIZE;
    for size in [1, max] {
        let link = format!("ed2k://|file|Sample.bin|{size}|{hash}|/");
        assert_eq!(parse_ed2k_link(&link).unwrap().size_bytes, Some(size));
    }
    for invalid in ["0", "no-size", &(max + 1).to_string()] {
        assert!(
            validate_ed2k_file_link(&format!("ed2k://|file|Sample.bin|{invalid}|{hash}|/"))
                .is_err()
        );
    }
    assert!(validate_ed2k_file_link(&format!("ed2k://|file|Sample.bin|{hash}|/")).is_err());
}

#[test]
fn ed2k_link_parser_decodes_valid_aich_root() {
    let link = "ed2k://|file|Aich.bin|123|00112233445566778899aabbccddeeff|h=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|/";
    let parsed = parse_ed2k_link(link).expect("AICH ED2K link");

    assert_eq!(parsed.aich_root, Some([0; 20]));
}

#[test]
fn ed2k_link_parser_keeps_only_usable_md4_hints() {
    let size = ED2K_PART_SIZE.to_string();
    let parts: [[u8; 16]; 2] = [[0xAB; 16], Md4::digest(b"").into()];
    let file_hash = hex::encode(Md4::digest(parts.concat()));
    let good_hint = format!(
        "p={}:{}",
        hex::encode_upper(parts[0]),
        hex::encode(parts[1])
    );
    let link = |size: &str, hint: &str| {
        format!(
            "ed2k://|file|Parts.bin|{size}|{file_hash}|{hint}|h=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|sources,192.0.2.10:4662|/"
        )
    };
    let valid = parse_ed2k_link(&link(&size, &good_hint)).unwrap();
    assert_eq!(valid.md4_part_hashes, parts);
    for (size, hint) in [
        (size.as_str(), "p=".to_owned()),
        (size.as_str(), "p=not-hex:still-not-hex".to_owned()),
        (size.as_str(), format!("p={}", hex::encode(parts[0]))),
        (
            size.as_str(),
            format!("p={}:{}", hex::encode(parts[1]), hex::encode(parts[0])),
        ),
        (size.as_str(), format!("{good_hint}|{good_hint}")),
        ("8192", good_hint.clone()),
        ("", good_hint.clone()),
    ] {
        let parsed = parse_ed2k_link(&link(size, &hint)).unwrap();
        assert!(parsed.md4_part_hashes.is_empty(), "{hint}");
        assert_eq!(parsed.aich_root, Some([0; 20]));
        assert_eq!(parsed.sources[0].tcp_port.get(), 4662);
    }
}

#[test]
fn ed2k_link_parser_rejects_malformed_aich_root() {
    let link = "ed2k://|file|Aich.bin|123|00112233445566778899aabbccddeeff|h=AAAA|/";

    assert_eq!(
        parse_ed2k_link(link).unwrap_err().to_string(),
        "ED2K AICH root must decode to 20 bytes"
    );
}

#[test]
fn ed2k_link_parser_preserves_explicit_source_connect_options() {
    let link = "ed2k://|file|Crypt.bin|123|00112233445566778899aabbccddeeff|/|sources,192.0.2.10:4662:135:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|/";
    let parsed = parse_ed2k_link(link).expect("extended ED2K source hint");

    assert_eq!(parsed.sources.len(), 1);
    assert_eq!(
        parsed.sources[0],
        Ed2kFileLinkSourceHint {
            host: Ed2kFileLinkSourceHost::Ipv4(Ipv4Addr::new(192, 0, 2, 10)),
            tcp_port: std::num::NonZeroU16::new(4662).unwrap(),
            user_hash: Some([0xaa; 16]),
            connect_options: Some(135),
        }
    );
}

#[test]
fn ed2k_link_parser_keeps_plain_and_explicit_crypt_disabled_hints() {
    let link = "ed2k://|file|Identity.bin|123|00112233445566778899aabbccddeeff|/|sources,192.0.2.10:4662,192.0.2.11:4662:0,192.0.2.12:4662:128,192.0.2.13:4662:0:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|/";
    let parsed = parse_ed2k_link(link).expect("plain and options-only ED2K source hints");

    assert_eq!(parsed.sources.len(), 2);
    assert_eq!(
        parsed.sources[0].host,
        Ed2kFileLinkSourceHost::Ipv4(Ipv4Addr::new(192, 0, 2, 10))
    );
    assert_eq!(parsed.sources[0].connect_options, None);
    assert_eq!(
        parsed.sources[1].host,
        Ed2kFileLinkSourceHost::Ipv4(Ipv4Addr::new(192, 0, 2, 11))
    );
    assert_eq!(parsed.sources[1].connect_options, Some(0));
    assert!(
        parsed
            .sources
            .iter()
            .all(|source| source.user_hash.is_none())
    );
}

#[test]
fn ed2k_link_parser_enriches_duplicate_source_metadata() {
    let link = "ed2k://|file|Duplicate.bin|123|00112233445566778899aabbccddeeff|/|sources,192.0.2.10:4662,192.0.2.10:4662:131:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA|/";
    let parsed = parse_ed2k_link(link).expect("duplicate ED2K source hints");

    assert_eq!(parsed.sources.len(), 1);
    assert_eq!(parsed.sources[0].user_hash, Some([0xaa; 16]));
    assert_eq!(parsed.sources[0].connect_options, Some(131));
}

#[test]
fn ed2k_link_parser_keeps_one_complete_offer_at_a_shared_tcp_endpoint() {
    let prefix = "ed2k://|file|Reuse.bin|123|00112233445566778899aabbccddeeff|/|sources";
    let first = "192.0.2.10:4662:128:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let second = "192.0.2.10:4662:135:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    for (a, b, hash, flags) in [(first, second, 0xaa, 128), (second, first, 0xbb, 135)] {
        let parsed = parse_ed2k_link(&format!("{prefix},{a},{b}|/")).unwrap();
        assert_eq!(parsed.sources.len(), 1);
        assert_eq!(parsed.sources[0].user_hash, Some([hash; 16]));
        assert_eq!(parsed.sources[0].connect_options, Some(flags));
    }
}

#[test]
fn ed2k_link_parser_keeps_placeholder_sources_anonymous_until_a_usable_hash_arrives() {
    let prefix = "ed2k://|file|Identity.bin|123|00112233445566778899aabbccddeeff|/|sources";
    for placeholder in [
        "00000000000000000000000000000000",
        "00000000000e00000000000000006f00",
    ] {
        let anonymous =
            format!(",192.0.2.10:4662:135:{placeholder},192.0.2.11:4662:128:{placeholder}");
        let malformed = ",192.0.2.12:4662:135:invalid";
        let parsed = parse_ed2k_link(&format!("{prefix}{anonymous}{malformed}|/")).unwrap();
        assert_eq!(parsed.sources.len(), 2);
        assert!(
            parsed
                .sources
                .iter()
                .all(|source| source.user_hash.is_none())
        );
        assert_eq!(parsed.sources[0].connect_options, Some(135));
        assert_eq!(parsed.sources[1].connect_options, Some(128));

        let usable = ",192.0.2.10:4662:131:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let parsed = parse_ed2k_link(&format!("{prefix}{anonymous}{usable}|/")).unwrap();
        assert_eq!(parsed.file_hash, "00112233445566778899aabbccddeeff");
        assert_eq!(parsed.sources.len(), 2);
        assert_eq!(parsed.sources[0].user_hash, Some([0xaa; 16]));
        assert_eq!(parsed.sources[0].connect_options, Some(131));
    }
}

mod category_persistence;
mod core_config;
pub(crate) use core_config::install_checkpoint_fixture;
mod download_endgame;
pub(crate) mod download_preparation;
mod download_scheduler;
mod download_source_policy;
mod kad_protocol;
mod kad_publish_candidates;
mod kad_publish_runtime;
mod library_files;
mod library_locations;
mod search_servers;
mod server_reads;
mod transfer_lifecycle;
mod upload_pages;

/// Answer the real UDP bootstrap request and the following self lookup.
pub(super) async fn answer_bootstrap_and_self_lookup(
    socket: &tokio::net::UdpSocket,
    node: &DhtNode,
    peer_id: NodeId,
) {
    use emulebb_kad_proto::{BootstrapRes, KadPacket, Res};

    let mut buf = [0; 512];
    let (n, from) = socket.recv_from(&mut buf).await.unwrap();
    assert_eq!(from, node.bind_addr().unwrap());
    assert!(matches!(
        KadPacket::decode(&buf[..n]).unwrap(),
        KadPacket::BootstrapReq
    ));
    let message = KadPacket::BootstrapRes(BootstrapRes {
        sender_id: peer_id,
        sender_tcp_port: 4662,
        sender_version: 5,
        contacts: vec![],
    });
    socket
        .send_to(&message.encode().unwrap(), from)
        .await
        .unwrap();
    let (n, lookup_from) = socket.recv_from(&mut buf).await.unwrap();
    assert_eq!(lookup_from, from);
    let KadPacket::Req(req) = KadPacket::decode(&buf[..n]).unwrap() else {
        panic!("expected a fresh self lookup");
    };
    assert_eq!(req.recipient_id, peer_id);
    assert_eq!(req.target, node.own_id());
    let answer = KadPacket::Res(Res {
        target: req.target,
        contacts: vec![],
    });
    socket
        .send_to(&answer.encode().unwrap(), from)
        .await
        .unwrap();
}

fn test_server_connect_plan_sender() -> tokio::sync::watch::Sender<Ed2kServerConnectPlan> {
    tokio::sync::watch::channel(Ed2kServerConnectPlan::new(
        Ed2kRuntimeConfig::default(),
        Ed2kServerConnectMode::Manual,
    ))
    .0
}

fn test_server_task() -> JoinHandle<()> {
    tokio::spawn(async {})
}

fn test_server_control_handle() -> Ed2kServerControlHandle {
    ed2k_server_control_channel(true).0
}

#[test]
fn kad_tcp_verdict_remains_independent_of_the_source_publish_route() {
    assert!(source_tcp_open(Some(false), Some(true)));
    assert!(resolve_kad_tcp_firewalled(Some(true), Some(false), false));
    assert!(!resolve_kad_tcp_firewalled(Some(false), Some(true), true));
    assert!(resolve_kad_tcp_firewalled(None, Some(true), false));
    assert!(!resolve_kad_tcp_firewalled(None, None, false));
}

#[tokio::test(start_paused = true)]
async fn outgoing_buddy_link_completion_wakes_one_reconnect_attempt() {
    let now = time::OffsetDateTime::now_utc();
    let buddy = OutgoingBuddy {
        client_hash: emulebb_kad_proto::Ed2kHash::from_bytes([0x55; 16]),
        tcp_addr: "192.0.2.20:4662".parse().unwrap(),
        udp_addr: "192.0.2.20:4672".parse().unwrap(),
        connect_options: 0,
        acquired_at: now,
    };
    let need = BuddyNeedInput {
        tcp_firewalled: true,
        udp_requires_relay: true,
        kad_connected: true,
    };
    let mut state = KadBuddyState::new();
    state.mark_search_started(now, (None, 0));
    state.set_outgoing_buddy(buddy.clone());
    let state = Arc::new(Mutex::new(state));
    let cancel = CancellationToken::new();
    let current_cancel = Arc::new(std::sync::Mutex::new(Some(cancel.clone())));
    let wake = Arc::new(tokio::sync::Notify::new());

    assert!(complete_outgoing_buddy_link(&state, &current_cancel, &wake, &buddy, &cancel).await);
    assert!(state.lock().await.should_search(need, now));
    assert!(current_cancel.lock().unwrap().is_none());
    assert!(take_buddy_wake(&wake).await);
    assert!(!take_buddy_wake(&wake).await);

    assert!(!complete_outgoing_buddy_link(&state, &current_cancel, &wake, &buddy, &cancel).await);
    assert!(!take_buddy_wake(&wake).await);
}

async fn take_buddy_wake(wake: &tokio::sync::Notify) -> bool {
    tokio::select! {
        biased;
        () = wake.notified() => true,
        () = tokio::time::sleep(Duration::ZERO) => false,
    }
}

#[test]
fn path_is_within_classifies_incoming_vs_shared_dirs() {
    use std::path::Path;
    let incoming = Path::new(r"C:\Downloads\Incoming");
    // A downloaded file living in the incoming dir (verbatim long path, mixed
    // case, forward slashes) is recognized as in-incoming.
    assert!(path_is_within(
        r"\\?\C:\Downloads\Incoming\example.iso",
        incoming
    ));
    assert!(path_is_within(
        r"c:/downloads/incoming/sub/file.bin",
        incoming
    ));
    // A file shared only from a separate shared dir is NOT in-incoming.
    assert!(!path_is_within(r"D:\Library\Media\sample.mkv", incoming));
    // A sibling dir sharing a name prefix must not count as inside.
    assert!(!path_is_within(r"C:\Downloads\IncomingOther\x", incoming));
    assert!(!path_is_within("anything", Path::new("")));
}

#[test]
fn connected_server_keyword_search_timeout_matches_mfc_floor() {
    let mut config = Ed2kRuntimeConfig {
        connect_timeout_secs: 1,
        ..Ed2kRuntimeConfig::default()
    };

    assert_eq!(
        connected_server_keyword_search_timeout(&config),
        Duration::from_secs(ED2K_LOCAL_SERVER_SEARCH_TIMEOUT_SECS)
    );

    config.connect_timeout_secs = 75;
    assert_eq!(
        connected_server_keyword_search_timeout(&config),
        Duration::from_secs(75)
    );
}

#[test]
fn find_buddy_res_connect_options_present_only_for_keyed_requester() {
    // LOWID-G11: a keyless legacy requester gets no trailing options byte.
    assert_eq!(find_buddy_res_connect_options(false, true), None);
    assert_eq!(find_buddy_res_connect_options(false, false), None);
    // A keyed requester gets the 0.49a+ connect-options byte.
    assert_eq!(
        find_buddy_res_connect_options(true, true),
        Some(emule_connect_options(true))
    );
    assert_eq!(
        find_buddy_res_connect_options(true, false),
        Some(emule_connect_options(false))
    );
}

#[test]
fn find_buddy_req_self_endpoint_matches_only_our_ip_and_port() {
    // LOWID-G12: refuse a request whose (IP, TCP port) is our own endpoint.
    let ours = Ipv4Addr::new(203, 0, 113, 5);
    let our_port = 4662u16;
    assert!(find_buddy_req_is_self_endpoint(
        IpAddr::V4(ours),
        our_port,
        Some(ours),
        our_port
    ));
    // Different IP or port is not us.
    assert!(!find_buddy_req_is_self_endpoint(
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        our_port,
        Some(ours),
        our_port
    ));
    assert!(!find_buddy_req_is_self_endpoint(
        IpAddr::V4(ours),
        4663,
        Some(ours),
        our_port
    ));
    // Unknown public IP: can never match (we cannot be sure it is us).
    assert!(!find_buddy_req_is_self_endpoint(
        IpAddr::V4(ours),
        our_port,
        None,
        our_port
    ));
}

pub(crate) fn test_network_config_with_store(
    transfer_root: &Path,
    kad_local_store: KadLocalStoreConfig,
    kad_snoop_queue: SnoopQueueConfig,
) -> Ed2kNetworkConfig {
    Ed2kNetworkConfig {
        egress_route: emulebb_ed2k::networking::EgressRoute::StrictInterface,
        bind_ip: Ipv4Addr::new(198, 51, 100, 10),
        kad_bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)), 4665),
        listen_port: 4662,
        user_hash: [0x44; 16],
        secure_ident: Arc::new(
            Ed2kSecureIdent::load_or_create(&transfer_root.join("secure-ident.der")).unwrap(),
        ),
        kad_local_store,
        kad_snoop_queue,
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
        p2p_bind_ip: Some(Ipv4Addr::new(198, 51, 100, 10)),
        p2p_bind_interface: None,
        vpn_guard: VpnGuardConfig::default(),
        vpn_interface_bound: false,
        vpn_interface_bound_runtime: None,
        ip_filter: IpFilter::default(),
        ip_filter_path: None,
        ip_filter_level: emulebb_ed2k::ipfilter::DEFAULT_FILTER_LEVEL,
    }
}

#[tokio::test]
async fn kad_callback_req_relays_op_callback_down_held_buddy_socket() {
    use emulebb_ed2k::buddy_socket::BuddySocketRegistry;

    let buddy_id = NodeId::from_bytes([0x77; 16]);
    let file_hash = Ed2kHash::from_bytes([0xC4; 16]);
    let requester_ip = Ipv4Addr::new(203, 0, 113, 9);
    let requester_tcp = 4662u16;
    let firewalled_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 30)), 4662);

    // Simulate the held inbound buddy session: attach a relay writer.
    let registry = BuddySocketRegistry::new();
    let transfers =
        Ed2kTransferRuntime::load_or_create(&unique_runtime_dir("buddy-relay")).unwrap();
    let expected = ExpectedInboundBuddy {
        ip: Ipv4Addr::new(192, 0, 2, 30),
        user_hash: [0x11; 16],
        buddy_id,
    };
    assert!(
        registry
            .reserve_checked(expected, 4662, &transfers, || BuddyEligibility::Current)
            .unwrap()
            .commit()
    );
    let mut attachment = registry
        .attach_expected(
            &transfers.track_peer_endpoint(firewalled_addr),
            expected.user_hash,
            tokio::time::Instant::now(),
        )
        .unwrap();

    // The callback requester (UDP source) wants the firewalled client; its
    // CALLBACK_REQ echoes the buddy check id (== registered buddy_id).
    let req = CallbackReq {
        buddy_id,
        file_hash,
        tcp_port: requester_tcp,
        crypt: None,
    };
    let from = SocketAddr::new(IpAddr::V4(requester_ip), 5000);

    handle_kad_callback_req(&registry, from, &req);

    // The exact OP_CALLBACK relay frame must be pushed down the held socket.
    let relayed = attachment
        .next_relay()
        .await
        .expect("relay frame delivered to held buddy socket");
    let expected =
        emulebb_ed2k::ed2k_tcp::encode_kad_callback_relay_frame(buddy_id.0, &req, requester_ip);
    assert_eq!(relayed, expected);
}

#[tokio::test]
async fn kad_callback_req_without_held_socket_does_not_relay() {
    use emulebb_ed2k::buddy_socket::BuddySocketRegistry;

    let buddy_id = NodeId::from_bytes([0x88; 16]);
    let registry = BuddySocketRegistry::new();
    let transfers =
        Ed2kTransferRuntime::load_or_create(&unique_runtime_dir("buddy-no-link")).unwrap();
    let offer = ExpectedInboundBuddy {
        ip: Ipv4Addr::new(192, 0, 2, 31),
        user_hash: [0x22; 16],
        buddy_id,
    };
    assert!(
        registry
            .reserve_checked(offer, 4662, &transfers, || BuddyEligibility::Current)
            .unwrap()
            .commit()
    );
    let req = CallbackReq {
        buddy_id,
        file_hash: Ed2kHash::from_bytes([0xC5; 16]),
        tcp_port: 4662,
        crypt: None,
    };
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 5000);
    // Must not panic and must not relay (no attached socket).
    handle_kad_callback_req(&registry, from, &req);
    assert!(registry.knows_inbound(buddy_id));
    assert_eq!(registry.serving_status(&transfers, true).callbacks, 0);
    assert!(!registry.has_inbound());
}

#[tokio::test]
async fn ed2k_shared_catalog_publish_waits_for_connected_server() {
    let transfer_root = unique_runtime_dir("emulebb-core-shared-publish-disconnected");
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::in_memory().unwrap(),
        &transfer_root,
        Some(test_network_config_with_store(
            &transfer_root,
            KadLocalStoreConfig::default(),
            SnoopQueueConfig::default(),
        )),
    )
    .unwrap();
    let (search_handle, _search_inbox) = new_ed2k_server_search_channel(1);
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some("0.0.0.0:0".parse().unwrap()),
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let dht_task = dht.start();

    *core.ed2k_runtime.lock().await = Some(Ed2kRuntime {
        buddy_registry: crate::BuddySocketRegistry::new(),
        local_endpoints: None,
        search_handle,
        server_state: Arc::new(RwLock::new(Ed2kServerState::default())),
        server_control: test_server_control_handle(),
        dht,
        callback_sessions: ed2k_callback_session_channel().0,
        kad_persistence_finished: true,
        kad_publish_cache_checkpoint: None,
        kad_firewall: Arc::new(Mutex::new(KadFirewallState::default())),
        reachability: Arc::new(parking_lot::Mutex::new(
            core.ed2k_reachability_authority.begin_runtime(),
        )),
        nat: Arc::new(NatManager::default()),
        shutdown: Arc::clone(&shutdown),
        listener_task: None,
        vpn_registration: None,
        server_connect_plan: test_server_connect_plan_sender(),
        server_task: test_server_task(),
        kad_firewall_recheck: None,
        tasks: vec![dht_task],
    });

    assert_eq!(
        shared_catalog_publisher::SharedCatalogPublisher::new(&core)
            .publish_ed2k_shared_catalog()
            .await
            .unwrap(),
        Ed2kSharedCatalogPublishOutcome::NotConnected
    );
    shutdown.store(true, Ordering::SeqCst);
    let _ = core.disconnect_ed2k().await;
}

#[test]
fn kad_snoop_entry_builders_preserve_passive_search_shapes() {
    let target = NodeId::from_bytes([
        0x04, 0x03, 0x02, 0x01, 0x08, 0x07, 0x06, 0x05, 0x0c, 0x0b, 0x0a, 0x09, 0x10, 0x0f, 0x0e,
        0x0d,
    ]);
    let now = time::OffsetDateTime::now_utc();

    let keyword = build_keyword_snoop_entry(
        &SearchKeyReq {
            target,
            start_position: 0x8002,
            restrictive_payload: vec![0xaa, 0xbb],
        },
        now,
    );
    let source = build_source_snoop_entry(
        &SearchSourceReq {
            target,
            start_position: 0x0011,
            size: 123_456,
        },
        now,
    );
    let notes = build_notes_snoop_entry(
        &SearchNotesReq {
            target,
            size: 654_321,
        },
        now,
    );

    assert_eq!(
        keyword.logical_key(),
        "keyword:0102030405060708090a0b0c0d0e0f10:8002:aabb"
    );
    assert_eq!(keyword.restrictive_payload_hex(), Some("aabb"));
    assert_eq!(
        source.logical_key(),
        "source:0102030405060708090a0b0c0d0e0f10:0011:123456"
    );
    assert_eq!(
        notes.logical_key(),
        "notes:0102030405060708090a0b0c0d0e0f10:654321"
    );
}

#[test]
fn configured_kad_bootstrap_endpoints_text_keeps_only_valid_ipv4_endpoints() {
    let endpoints = vec![
        "192.0.2.20:4665".to_string(),
        " ".to_string(),
        "[2001:db8::1]:4665".to_string(),
        "not-an-address".to_string(),
        "192.0.2.21:4666".to_string(),
    ];

    assert_eq!(
        configured_kad_bootstrap_endpoints_text(&endpoints).as_deref(),
        Some("192.0.2.20:4665\n192.0.2.21:4666")
    );
    assert_eq!(
        configured_kad_bootstrap_endpoints_text(&["bad".to_string()]),
        None
    );
}

#[test]
fn ed2k_file_type_search_term_matches_oracle_families() {
    assert_eq!(
        ed2k_file_type_search_term("ubuntu-linux-oracle-sample.iso"),
        Some("Pro")
    );
    assert_eq!(ed2k_file_type_search_term("album.flac"), Some("Audio"));
    assert_eq!(ed2k_file_type_search_term("surround.ac3"), Some("Audio"));
    assert_eq!(ed2k_file_type_search_term("movie.mkv"), Some("Video"));
    assert_eq!(ed2k_file_type_search_term("scan.png"), Some("Image"));
    assert_eq!(ed2k_file_type_search_term("manual.pdf"), Some("Doc"));
    assert_eq!(ed2k_file_type_search_term("bundle.cbz"), Some("Pro"));
    assert_eq!(ed2k_file_type_search_term("disc.nrg"), Some("Pro"));
    assert_eq!(
        ed2k_file_type_search_term("bundle.emulecollection"),
        Some("EmuleCollection")
    );
    assert_eq!(ed2k_file_type_search_term("README"), None);
}

#[test]
fn passive_replay_family_core_setting_follows_deepest_queue_with_stable_tie_breaks() {
    assert_eq!(
        preferred_passive_replay_families(SnoopQueueFamilyCounts {
            keyword: 1,
            source: 4,
            notes: 2,
        }),
        [
            PassiveReplayFamily::Source,
            PassiveReplayFamily::Notes,
            PassiveReplayFamily::Keyword,
        ]
    );
    assert_eq!(
        preferred_passive_replay_families(SnoopQueueFamilyCounts {
            keyword: 2,
            source: 2,
            notes: 2,
        }),
        [
            PassiveReplayFamily::Keyword,
            PassiveReplayFamily::Source,
            PassiveReplayFamily::Notes,
        ]
    );
}

#[tokio::test]
async fn passive_keyword_result_indexes_searchable_file_metadata() {
    let index = Arc::new(Mutex::new(FileIndex::in_memory().unwrap()));
    index_passive_keyword_result(
        &index,
        &KadSearchResult {
            hash: Ed2kHash::from_bytes([0x31; 16]),
            names: vec!["Passive Replay Result.iso".to_string(), "   ".to_string()],
            size: Some(4096),
            file_type: None,
            source_count: Some(7),
            media_artist: None,
            media_album: None,
            media_title: None,
            media_length_seconds: None,
            media_bitrate_kbps: None,
            media_codec: None,
            aich_candidate: None,
            reporter_endpoint: None,
            tags: vec![],
        },
    )
    .await;

    let results = index.lock().await.search("passive replay", 10).unwrap();

    assert_eq!(results.len(), 1);
    assert_eq!(results[0].ed2k_hash, "31313131313131313131313131313131");
    assert_eq!(results[0].size_bytes, 4096);
    assert_eq!(results[0].availability_score, 7);
}

#[tokio::test]
async fn passive_kad_source_memory_persists_usable_same_endpoint_observation_in_both_orders() {
    use crate::kad_passive_replay::collect_passive_source_routes;
    use emulebb_kad_proto::constants::tag_name;

    let file_hash = Ed2kHash::from_bytes([0x41; 16]);
    let observation = |last_octet, source_id, source_type: Option<u8>| {
        let mut tags = vec![
            Tag::new_short(
                tag_name::SOURCEIP,
                TagValue::U32(u32::from(Ipv4Addr::new(198, 51, 100, last_octet))),
            ),
            Tag::new_short(tag_name::SOURCEPORT, TagValue::U16(4662)),
            Tag::new_short(tag_name::SOURCEUPORT, TagValue::U16(4672)),
        ];
        if let Some(source_type) = source_type {
            tags.push(Tag::new_short(
                tag_name::SOURCETYPE,
                TagValue::U8(source_type),
            ));
        }
        let observation =
            SourceResult::from_tags(file_hash, Ed2kHash::from_bytes([source_id; 16]), tags)
                .unwrap();
        assert_eq!(observation.source_type, source_type.unwrap_or_default());
        observation
    };

    let usable = observation(22, 0x52, Some(1));
    let independent = observation(23, 0x53, Some(4));
    let missing = observation(22, 0x54, None);
    let ignored = observation(22, 0x55, Some(2));
    let reserved = observation(22, 0x56, Some(7));
    let mut crypt_required_without_identity = observation(22, 0, Some(1));
    crypt_required_without_identity.obfuscation_options = Some(0x07);
    let mut buddy = observation(22, 0x57, Some(3));
    buddy.buddy_id = Some([0x58; 16]);
    buddy.buddy_ip = Some(Ipv4Addr::new(198, 51, 100, 24));
    buddy.buddy_port = 4673;

    for (observations, cap, expected) in [
        (
            vec![&missing, &usable, &independent],
            3,
            vec![&usable, &independent],
        ),
        (
            vec![&usable, &missing, &independent],
            3,
            vec![&usable, &independent],
        ),
        (
            vec![&crypt_required_without_identity, &usable, &independent],
            2,
            vec![&usable],
        ),
        (vec![&usable, &buddy, &independent], 2, vec![&usable]),
        (vec![&buddy, &usable, &independent], 2, vec![&usable]),
        (
            vec![
                &missing,
                &ignored,
                &reserved,
                &crypt_required_without_identity,
                &usable,
            ],
            4,
            vec![],
        ),
    ] {
        let transfer_root = unique_runtime_dir("emulebb-core-passive-source-memory");
        let transfer_runtime =
            Arc::new(Ed2kTransferRuntime::load_or_create(&transfer_root).unwrap());
        let token = admit_scheduler_test_job(
            &transfer_runtime,
            &transfer_root,
            file_hash,
            "passive-source-target.bin".into(),
            4096,
        )
        .await;
        let (observed, routes) = collect_passive_source_routes(
            tokio_stream::iter(observations.into_iter().cloned()),
            cap,
        )
        .await;
        assert_eq!(observed, cap);
        assert_eq!(routes.len(), expected.len());
        remember_passive_source_results(&transfer_runtime, token, &routes).await;

        let source_page = transfer_runtime
            .download_sources_after(token, 0, 16)
            .await
            .unwrap();
        assert_eq!(source_page.sources.len(), expected.len());
        for expected in expected {
            let source = source_page
                .sources
                .iter()
                .find(|row| row.source.ip == expected.ip.to_string())
                .unwrap();
            assert_eq!(source.source.tcp_port, expected.tcp_port);
            assert_eq!(
                source.discovery_source,
                Some(emulebb_metadata::DownloadDiscoverySource::Kad)
            );
            assert_eq!(
                source.source.user_hash.as_deref(),
                Some(expected.source_id.to_string().as_str())
            );
        }
    }
}

pub(crate) async fn admit_scheduler_test_job(
    runtime: &Ed2kTransferRuntime,
    temp: &Path,
    file_hash: Ed2kHash,
    name: String,
    size: u64,
) -> emulebb_metadata::JobToken {
    let admitted = runtime
        .admit_download_job(
            &emulebb_metadata::DownloadJobRequest {
                file_hash: file_hash.to_string(),
                display_name: name.clone(),
                expected_size_bytes: Some(size),
                category_id: None,
                intent: emulebb_metadata::DownloadIntent::Started,
                piece_size: emulebb_ed2k::ed2k_transfer::ED2K_PART_SIZE,
            },
            true,
            &Default::default(),
            None,
        )
        .await
        .unwrap();
    let token = admitted.job.token;
    drop(admitted);
    let started = runtime.start_download_job(token, temp, None).await.unwrap();
    let token = started.as_ref().unwrap().token;
    drop(started);
    drop(
        runtime
            .ensure_job(&emulebb_ed2k::ed2k_transfer::new_transfer_job(
                token, file_hash, name, size,
            ))
            .await
            .unwrap(),
    );
    token
}

async fn completed_ed2k_transfer_runtime(
    test_name: &str,
) -> (
    Arc<Ed2kTransferRuntime>,
    Arc<Ed2kSecureIdent>,
    String,
    String,
    u64,
    emulebb_metadata::JobToken,
) {
    let runtime_dir = unique_runtime_dir(test_name);
    let payload_path = runtime_dir.join("fixture.bin");
    let payload = b"completed direct download scheduler payload".repeat(64);
    std::fs::write(&payload_path, &payload).unwrap();
    let temp = runtime_dir.join("transfers");
    let transfer_runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&temp).unwrap());
    let summary = transfer_runtime
        .ingest_local_file(&payload_path, "fixture.bin")
        .await
        .unwrap();
    let token = admit_scheduler_test_job(
        &transfer_runtime,
        &temp,
        summary.file_hash.parse().unwrap(),
        summary.display_name.clone(),
        summary.file_size,
    )
    .await;
    drop(
        transfer_runtime
            .store_md4_hashset(token, Vec::new())
            .await
            .unwrap(),
    );
    transfer_runtime
        .store_piece_data(token, 0, &payload)
        .await
        .unwrap();
    let secure_ident =
        Arc::new(Ed2kSecureIdent::load_or_create(&runtime_dir.join("secure-ident.der")).unwrap());
    (
        transfer_runtime,
        secure_ident,
        summary.file_hash,
        summary.display_name,
        summary.file_size,
        token,
    )
}

pub(crate) fn direct_test_source(
    file_hash: Ed2kHash,
    ip: Ipv4Addr,
    tcp_port: u16,
) -> Ed2kFoundSource {
    Ed2kFoundSource {
        file_hash,
        ip,
        tcp_port,
        client_id: u32::from_be_bytes(ip.octets()),
        low_id: false,
        obfuscated: false,
        obfuscation_options: None,
        user_hash: None,
        source_server: None,
        buddy_id: None,
        buddy_endpoint: None,
        source_udp_port: None,
    }
}

fn direct_download_options(
    job_token: emulebb_metadata::JobToken,
    transfer_runtime: Arc<Ed2kTransferRuntime>,
    secure_ident: Arc<Ed2kSecureIdent>,
    file_hash_hex: String,
    file_name: String,
    file_size: u64,
    sources: Vec<Ed2kFoundSource>,
) -> DirectDownloadOptions {
    DirectDownloadOptions {
        completion_read_busy: false,
        prepared: None,
        job_token,
        bind_ip: Ipv4Addr::new(192, 0, 2, 10),
        hello_identity: Ed2kHelloIdentity {
            advertisement: Arc::default(),
            user_hash: [0x11; 16],
            client_id: 0,
            tcp_port: 41001,
            udp_port: 41000,
            server_ip: 0,
            server_port: 0,
            connect_options: emule_connect_options(false),
            direct_udp_callback: false,
        },
        secure_ident,
        transfer_runtime,
        file_hash_hex,
        file_name,
        file_size,
        sources,
        connect_timeout: Duration::from_secs(1),
        max_parallel_download_peers: 1,
    }
}

fn a4af_test_owner(core: &EmulebbCore, hash: Ed2kHash) -> DownloadAttemptGuard {
    let transfer = a4af_test_transfer(core, hash, "downloading");
    core.download_attempts
        .try_enter(transfer.job_token(), hash)
        .unwrap()
}

fn a4af_test_transfer(core: &EmulebbCore, hash: Ed2kHash, state_name: &str) -> Transfer {
    a4af_test_transfer_with_size(core, hash, state_name, 1)
}

fn a4af_test_transfer_with_size(
    core: &EmulebbCore,
    hash: Ed2kHash,
    state_name: &str,
    size: u64,
) -> Transfer {
    let job = core
        .metadata_store
        .admit_download_job(&emulebb_metadata::DownloadJobRequest {
            file_hash: hash.to_string(),
            display_name: "Sample.bin".into(),
            expected_size_bytes: Some(size),
            category_id: None,
            intent: emulebb_metadata::DownloadIntent::Started,
            piece_size: emulebb_ed2k::ed2k_transfer::ED2K_PART_SIZE,
        })
        .unwrap()
        .job;
    Transfer {
        id: job.token.job_id,
        execution_generation: job.token.generation,
        hash: hash.to_string(),
        name: "file".to_string(),
        path: String::new(),
        delivered_path: None,
        delivery_error: None,
        size_bytes: size,
        completed_bytes: 0,
        state: state_name.to_string(),
        progress: 0.0,
        sources: 0,
        sources_transferring: 0,
        download_speed_ki_bps: 0.0,
        upload_speed_ki_bps: 0.0,
        stopped: state_name == "paused" || state_name == "stopped",
        ed2k_link: String::new(),
        category_id: None,
        category_name: None,
        eta: None,
        added_at: None,
        completed_at: None,
        parts_total: 1,
        parts_obtained: 0,
        parts_progress_text: "0".to_string(),
        parts_available: 0,
        in_incoming: false,
    }
}

#[test]
fn parse_ban_ip_accepts_dialable_ipv4_only() {
    assert_eq!(
        parse_ban_ip("203.0.113.7"),
        Some(Ipv4Addr::new(203, 0, 113, 7))
    );
    // Empty / unspecified / LowID-style non-IP fall back to no IP key.
    assert_eq!(parse_ban_ip(""), None);
    assert_eq!(parse_ban_ip("0.0.0.0"), None);
    assert_eq!(parse_ban_ip("low-id-12345"), None);
}

#[test]
fn parse_ban_hash_decodes_16_byte_hex() {
    assert_eq!(
        parse_ban_hash(Some("000102030405060708090a0b0c0d0e0f")),
        Some([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])
    );
    assert_eq!(parse_ban_hash(None), None);
    assert_eq!(parse_ban_hash(Some("not-hex")), None);
    // Wrong length is rejected.
    assert_eq!(parse_ban_hash(Some("0011")), None);
}
