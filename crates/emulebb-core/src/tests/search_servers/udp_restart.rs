use super::super::download_source_policy::{
    read_sx2_fixture_frame as read_frame, write_sx2_fixture_frame as send,
};
use super::*;
use tokio::net::{TcpStream, UdpSocket};

const UDP_OBFUSCATION: u32 = 0x0200;
const LOOPBACK: (Ipv4Addr, u16) = (Ipv4Addr::LOCALHOST, 0);
const CACHED_KEY: u32 = 0x1122_3344;
const CLIENT_ID: u32 = u32::from_le_bytes(Ipv4Addr::LOCALHOST.octets());

#[tokio::test]
async fn server_udp_preference_survives_profile_reopen_with_a_current_key() {
    let root = unique_runtime_dir("server-udp-preference");
    let database = root.join("metadata.sqlite");
    let open = || {
        EmulebbCore::new(
            "test",
            FileIndex::open(&database).unwrap(),
            root.join("transfers"),
        )
        .unwrap()
    };
    let mut core = open();
    core.create_server_resource(&emulebb_metadata::MetadataServerCreate {
        address: "192.0.2.45".into(),
        port: 4661,
        priority: "normal".into(),
        static_server: false,
        enabled: true,
    })
    .await
    .unwrap();
    let public_ip = Ipv4Addr::new(198, 51, 100, 7);
    let client_id = u32::from_le_bytes(public_ip.octets());
    core.note_ed2k_server_status(
        "192.0.2.45:4661",
        12,
        34,
        100,
        0,
        37,
        111,
        222,
        UDP_OBFUSCATION,
        0x1122_3344,
        client_id,
        None,
        4723,
    )
    .await
    .unwrap();

    // Change only the preference. Both reopens must use the original status.
    for enabled in [false, true] {
        update_test_settings(
            &core,
            serde_json::json!({"security": {"obfuscationEnabled": enabled}}),
        )
        .await;
        drop(core);
        core = open();
        let settings = core.effective_settings().await.unwrap();
        assert_eq!(settings.security.obfuscation_enabled, enabled);
        let base = Ed2kRuntimeConfig {
            obfuscation_enabled: settings.security.obfuscation_enabled,
            ..Default::default()
        };
        let reachability = core.ed2k_reachability_authority.begin_runtime();
        let mut session = reachability.writer().begin_server_session().unwrap();
        session.activate();
        session.writer().set_server_public_ip(public_ip);
        let config = core.effective_ed2k_config(&base).await;
        assert_eq!(config.obfuscation_enabled, enabled);
        let entry = config
            .server_entries
            .iter()
            .find(|entry| entry.host == "192.0.2.45" && entry.port == 4661)
            .expect("restored server");
        assert_eq!(entry.udp_flags, UDP_OBFUSCATION);
        assert_eq!(entry.udp_key, 0x1122_3344);
        assert_eq!(entry.udp_key_ip, client_id);
        assert_eq!(entry.obfuscation_port_udp, 4723);
    }
}

fn seed_profile(root: &Path, login: SocketAddr, target: SocketAddr, alternate_port: u16) -> i64 {
    let index = test_index_with_settings(
        FileIndex::open(root.join("profile.sqlite")).unwrap(),
        serde_json::json!({
            "network": {
                "kadEnabled": false,
                "servers": {"autoReconnect": false, "safeConnect": false, "staticOnly": false}
            },
            "security": {"obfuscationEnabled": true}
        }),
    );
    let store = index.metadata_store();
    let create = |endpoint: SocketAddr, enabled| {
        store
            .create_server_resource(emulebb_metadata::MetadataServerCreate {
                address: endpoint.ip().to_string(),
                port: endpoint.port(),
                priority: "normal".into(),
                static_server: false,
                enabled,
            })
            .unwrap()
            .server
    };
    create(login, true);
    // The first poll must see a current key. Keep the target out of the plan
    // until the new login establishes the address for which it was saved.
    let mut saved = create(target, false);
    saved.udp_flags = Some(UDP_OBFUSCATION);
    saved.udp_key = Some(CACHED_KEY);
    saved.udp_key_ip = Some(CLIENT_ID);
    saved.obfuscation_udp_port = Some(alternate_port);
    store.upsert_server(&saved).unwrap()
}

fn open_network_core(root: &Path) -> EmulebbCore {
    let index = FileIndex::open(root.join("profile.sqlite")).unwrap();
    let profile = index.metadata_store().load_app_settings().unwrap();
    let settings = profile.saved.values();
    let mut network = session_metadata::loopback_network(root);
    network.ed2k.auto_connect_static_only = settings.network.servers.static_only;
    network.ed2k.obfuscation_enabled = settings.security.obfuscation_enabled;
    EmulebbCore::new_with_network("test", index, root.join("transfers"), Some(network)).unwrap()
}

async fn shutdown(core: EmulebbCore) {
    core.begin_shutdown();
    core.stop_persistence_admission().unwrap();
    core.finish_upload_wait_checkpoint().await.unwrap();
    core.disconnect_ed2k().await.unwrap();
    core.drain_persistence().await.unwrap();
}

async fn tcp_request(stream: &mut TcpStream, expected: u8) -> Vec<u8> {
    loop {
        let (protocol, opcode, body) = read_frame(stream).await;
        if opcode == expected {
            assert_eq!(protocol, 0xe3);
            return body;
        }
    }
}

async fn verify_requests(core: &EmulebbCore, stream: &mut TcpStream, ordinary: &UdpSocket) {
    let mut packet = [0; 128];
    let n = ordinary.recv(&mut packet).await.unwrap();
    assert!(matches!(&packet[..n], [0xe3, 0x96, _, _, 0xaa, 0x55]));

    // Empty TCP replies drive the ordinary global keyword and source walks.
    let search = core
        .create_search(SearchCreate {
            query: "sample".into(),
            method: "global".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let query = tcp_request(stream, 0x16).await;
    assert_eq!(query.as_slice(), b"\x01\x06\x00sample");
    send(stream, 0xe3, 0x33, &0u32.to_le_bytes()).await;
    let n = ordinary.recv(&mut packet).await.unwrap();
    assert_eq!(&packet[..n], b"\xe3\x98\x01\x06\x00sample");
    core.stop_search(&search.id).await.unwrap();

    let hash = Ed2kHash::from_bytes([0x5a; 16]);
    let (created, _) = core
        .create_download(DownloadCreate {
            source: DownloadCreateSource::Content {
                hash: hash.to_string(),
                name: "sample.bin".into(),
                size_bytes: Some(1024),
            },
            category: None,
            intent: emulebb_metadata::DownloadIntent::Started,
            redownload: false,
        })
        .await
        .unwrap();
    assert!(created);
    let request = tcp_request(stream, 0x19).await;
    assert_eq!(&request[..16], &hash.0);
    let mut empty = hash.0.to_vec();
    empty.push(0);
    send(stream, 0xe3, 0x42, &empty).await;
    let n = ordinary.recv(&mut packet).await.unwrap();
    assert_eq!(n, 18);
    assert_eq!(&packet[..2], &[0xe3, 0x9a]);
    assert_eq!(&packet[2..n], &hash.0);
}

#[tokio::test]
async fn server_udp_uses_ordinary_port_after_network_core_restart_with_current_key() {
    let root = unique_runtime_dir("server-udp-network-restart");
    let listener = TcpListener::bind(LOOPBACK).await.unwrap();
    let login = listener.local_addr().unwrap();
    let mut ordinary = UdpSocket::bind(LOOPBACK).await.unwrap();
    // The directory port is four below its ordinary UDP port.
    if ordinary.local_addr().unwrap().port().checked_sub(4) == Some(login.port()) {
        ordinary = UdpSocket::bind(LOOPBACK).await.unwrap();
    }
    let port = ordinary
        .local_addr()
        .unwrap()
        .port()
        .checked_sub(4)
        .unwrap();
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let alternate = UdpSocket::bind(LOOPBACK).await.unwrap();
    let alternate_port = alternate.local_addr().unwrap().port();
    let id = seed_profile(&root, login, target, alternate_port);
    let endpoint = login.to_string();

    let exercise = async {
        let prior = open_network_core(&root);
        let initial = prior.effective_settings().await.unwrap();
        assert!(initial.security.obfuscation_enabled);
        prior.connect_ed2k_server(&endpoint).await.unwrap().unwrap();
        // The first runtime has a real connection. Only the restarted Core
        // needs to complete login to exercise the three UDP request paths.
        let (pending, _) = listener.accept().await.unwrap();
        update_test_settings(
            &prior,
            serde_json::json!({"security": {"obfuscationEnabled": false}}),
        )
        .await;
        shutdown(prior).await;
        drop(pending);

        let core = open_network_core(&root);
        let restarted = core.effective_settings().await.unwrap();
        assert!(!restarted.security.obfuscation_enabled);
        core.connect_ed2k_server(&endpoint).await.unwrap().unwrap();
        let mut stream = session_metadata::login(&listener).await;
        send(&mut stream, 0xe3, 0x40, &CLIENT_ID.to_le_bytes()).await;
        while core.observed_public_ipv4().is_none()
            || !core.server(&endpoint).await.unwrap().current
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(core.observed_public_ipv4(), Some(Ipv4Addr::LOCALHOST));
        let enable = MetadataServerUpdate {
            enabled: Some(true),
            ..Default::default()
        };
        assert!(core.update_server_resource(id, &enable).await.unwrap());
        let restored = core.server(&target.to_string()).await.unwrap();
        assert_eq!(restored.udp_flags, Some(UDP_OBFUSCATION));
        assert_eq!(restored.udp_key, Some(CACHED_KEY));
        assert_eq!(restored.udp_key_ip, Some(CLIENT_ID));
        assert_eq!(restored.obfuscation_udp_port, Some(alternate_port));
        verify_requests(&core, &mut stream, &ordinary).await;
        shutdown(core).await;
    };
    let mut unexpected = [0; 128];
    tokio::select! {
        biased;
        packet = alternate.recv(&mut unexpected) => {
            panic!("unexpected alternate UDP traffic: {packet:?}");
        }
        result = tokio::time::timeout(Duration::from_secs(20), exercise) => {
            result.expect("Core restart and ordinary status, keyword and source datagrams");
        }
    }
}
