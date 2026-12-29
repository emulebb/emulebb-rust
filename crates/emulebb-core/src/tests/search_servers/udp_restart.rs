use super::*;

#[tokio::test]
async fn server_udp_preference_survives_profile_reopen_with_a_current_key() {
    const UDP_OBFUSCATION: u32 = 0x0200;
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
