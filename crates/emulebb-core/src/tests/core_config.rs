use super::*;

#[tokio::test]
async fn live_kad_limits_update_and_can_be_restored_without_restarting() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let original = core.state.lock().await.settings.values().clone();
    let mut next = original.clone();
    next.sharing.kad_buddy_max_slots = 0;
    next.sharing.kad_publish_max_packets_per_second = 2;
    core.apply_live_settings(&original, &next).await;
    assert_eq!(core.ed2k_transfers.kad_buddy_max_slots(), 0);
    assert_eq!(*core.kad_publish_ceiling.lock().unwrap(), 2);
    let limits = core.kad_publish_diagnostics().coverage;
    assert_eq!(limits.operator_max_packets_per_second, 2);
    assert!(limits.publish_packets_per_second <= limits.effective_max_packets_per_second);
    core.apply_live_settings(&next, &original).await;
    assert_eq!(core.ed2k_transfers.kad_buddy_max_slots(), 8);
    assert_eq!(
        *core.kad_publish_ceiling.lock().unwrap(),
        emulebb_kad_dht::PUBLICATION_WINDOW_PPS
    );
    assert_eq!(
        core.kad_publish_diagnostics()
            .coverage
            .operator_max_packets_per_second,
        emulebb_kad_dht::PUBLICATION_WINDOW_PPS
    );
}

#[tokio::test]
async fn dashboard_counts_wait_for_sql_without_blocking_network_status_or_using_the_live_cohort() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    for (hash, intent) in [
        ("61", emulebb_metadata::DownloadIntent::Started),
        ("62", emulebb_metadata::DownloadIntent::Stopped),
    ] {
        core.metadata_store
            .admit_download_job(&emulebb_metadata::DownloadJobRequest {
                file_hash: hash.repeat(16),
                display_name: "retained.bin".into(),
                expected_size_bytes: Some(1024),
                category_id: None,
                intent,
                piece_size: 9_728_000,
            })
            .unwrap();
    }
    assert!(core.state.lock().await.transfers.is_empty());
    let store = core.metadata_store.clone();
    let (locked_send, locked_receive) = tokio::sync::oneshot::channel();
    let (release_send, release_receive) = std::sync::mpsc::channel();
    let holding = tokio::task::spawn_blocking(move || {
        // Deliberately hold the real SQLite mutex behind a projection callback.
        // No journal-mode changes or synthetic settings API are needed.
        store
            .with_library_sharing_policy(&"ff".repeat(16), |_| {
                locked_send.send(()).unwrap();
                release_receive
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap();
                Ok(())
            })
            .unwrap();
    });
    locked_receive.await.unwrap();
    let reader = core.clone();
    let mut reading = tokio::spawn(async move { reader.transfer_stats().await });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(20), &mut reading)
            .await
            .is_err()
    );
    tokio::time::timeout(std::time::Duration::from_secs(1), core.status())
        .await
        .unwrap();
    release_send.send(()).unwrap();
    holding.await.unwrap();
    let counts = reading.await.unwrap().unwrap();
    assert_eq!(
        (counts.total, counts.resources.waiting, counts.completed),
        (2, 1, 0)
    );
}

#[test]
fn upload_queue_policy_uses_canonical_values_and_preserves_internal_timeouts() {
    let mut values = emulebb_settings::product::SettingsValues::default();
    values.transfers.upload.base_slots = 11;
    values.transfers.upload.queue_capacity = 6_000;
    values.transfers.upload.session_transfer_percent = 45;
    values.transfers.upload.session_time_limit_seconds = 1_234;
    let base = Ed2kUploadQueueRuntimeConfig {
        waiting_timeout_secs: 44,
        granted_timeout_secs: 22,
        upload_timeout_secs: 88,
        ..Default::default()
    };
    let policy = ed2k_upload_queue_policy(Some(&base), &values);
    assert_eq!(policy.base_slots, 11);
    assert_eq!(policy.waiting_capacity, 6_000);
    assert_eq!(
        policy.elastic_percent,
        values.transfers.upload.elastic_percent
    );
    assert_eq!(
        policy.upload_limit_bytes_per_sec,
        values.transfers.upload_limit_bytes_per_second
    );
    assert_eq!(
        policy.elastic_underfill_bytes_per_sec,
        values.transfers.upload.target_client_rate_bytes_per_second
    );
    assert_eq!(
        (
            policy.waiting_timeout_secs,
            policy.granted_timeout_secs,
            policy.upload_timeout_secs
        ),
        (44, 22, 88)
    );
    assert_eq!(
        (
            policy.session_transfer_percent,
            policy.session_time_limit_secs
        ),
        (45, 1_234)
    );
}

#[tokio::test]
async fn persisted_settings_configure_upload_queue_on_startup() {
    let root = unique_runtime_dir("canonical-upload-startup");
    let index = test_index_with_settings(
        FileIndex::open(root.join("metadata.sqlite")).unwrap(),
        serde_json::json!({"transfers":{"upload":{"baseSlots":2,"queueCapacity":3000}}}),
    );
    let core = EmulebbCore::new("test", index, root.join("transfers")).unwrap();
    let policy = core.ed2k_transfers.upload_queue_policy_snapshot().await;
    assert_eq!(policy.base_slots, 2);
    assert_eq!(policy.waiting_capacity, 3_000);
}

#[tokio::test]
async fn settings_update_reconfigures_live_upload_queue() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let updated = update_test_settings(
        &core,
        serde_json::json!({"transfers":{"upload":{"baseSlots":4,"queueCapacity":4000}}}),
    )
    .await;
    let policy = core.ed2k_transfers.upload_queue_policy_snapshot().await;
    assert_eq!(
        updated
            .value()
            .data()
            .effective()
            .transfers
            .upload
            .base_slots,
        4
    );
    assert_eq!(policy.base_slots, 4);
    assert_eq!(policy.waiting_capacity, 4_000);
}

#[tokio::test]
async fn ip_filter_reload_status_reflects_live_reparsed_ranges() {
    let runtime_dir = unique_runtime_dir("emulebb-core-ip-filter-reload");
    let ip_filter_path = runtime_dir.join("ipfilter.dat");
    std::fs::write(
        &ip_filter_path,
        "198.51.100.0 - 198.51.100.255 , 100 , initial\n",
    )
    .unwrap();
    let mut network = test_network_config_with_store(
        &runtime_dir,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    network.ip_filter_path = Some(ip_filter_path.clone());
    network.ip_filter = IpFilter::parse(
        "198.51.100.0 - 198.51.100.255 , 100 , initial\n",
        network.ip_filter_level,
    );
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::in_memory().unwrap(),
        runtime_dir.join("transfers"),
        Some(network),
    )
    .unwrap();

    assert_eq!(core.ip_filter_status().range_count, 1);
    std::fs::write(
        &ip_filter_path,
        "198.51.100.0 - 198.51.100.255 , 100 , first\n203.0.113.0 - 203.0.113.255 , 100 , second\n",
    )
    .unwrap();

    let status = Arc::new(core).reload_ip_filter_status().await.unwrap();
    let expected_path = ip_filter_path.display().to_string();

    assert!(status.configured);
    assert!(status.reloadable);
    assert_eq!(status.path.as_deref(), Some(expected_path.as_str()));
    assert_eq!(status.level, emulebb_ed2k::ipfilter::DEFAULT_FILTER_LEVEL);
    assert_eq!(status.range_count, 2);
    assert_eq!(
        status.loaded_sha256.as_deref(),
        Some("ce977fed02d185f1bc1f880bcea0ded2e11ff02633741cf580da9376ffbaaf99")
    );
}

#[tokio::test]
async fn network_readiness_uses_the_admitted_enable_flags_until_restart() {
    use crate::NetworkReadiness::{Disabled, Stopped};

    for (ed2k, kad, expected) in [
        (false, false, Disabled),
        (false, true, Stopped),
        (true, false, Stopped),
    ] {
        let root = unique_runtime_dir("network-readiness-enable");
        let network = test_network_config_with_store(&root, Default::default(), Default::default());
        let index = test_index_with_settings(
            FileIndex::in_memory().unwrap(),
            serde_json::json!({"network":{"ed2kEnabled":ed2k, "kadEnabled":kad}}),
        );
        let core = EmulebbCore::new_with_network("test", index, &root, Some(network)).unwrap();
        assert_eq!(core.network_diagnostics().await.readiness, expected);
        let enable = !ed2k && !kad;
        let saved = update_test_settings(
            &core,
            serde_json::json!({"network":{"ed2kEnabled":enable, "kadEnabled":enable}}),
        )
        .await;
        assert!(
            !saved
                .value()
                .data()
                .application()
                .pending_restart()
                .is_empty()
        );
        drop(saved);
        assert_eq!(core.network_diagnostics().await.readiness, expected);
        core.drain_persistence().await.unwrap();
    }
}

#[tokio::test]
async fn network_enable_changes_require_restart_before_runtime_admission() {
    let index = test_index_with_settings(
        FileIndex::in_memory().unwrap(),
        serde_json::json!({"network":{"kadEnabled":false}}),
    );
    let metadata = index.metadata_store();
    let core = EmulebbCore::new_in_memory("test", index).unwrap();
    let error = core.bootstrap_kad("203.0.113.9", 4672).await.unwrap_err();
    assert!(error.to_string().contains("Kademlia network is disabled"));
    let updated =
        update_test_settings(&core, serde_json::json!({"network":{"kadEnabled":true}})).await;
    assert!(!updated.value().data().effective().network.kad_enabled);
    assert!(updated.value().data().saved().values().network.kad_enabled);
    assert!(
        updated
            .value()
            .data()
            .application()
            .pending_restart()
            .iter()
            .any(|key| key.as_str() == "network.kadEnabled")
    );
    drop(updated);
    core.drain_persistence().await.unwrap();
    drop(core);
    let restarted =
        EmulebbCore::new_in_memory("test", FileIndex::from_metadata_store(metadata)).unwrap();
    assert!(
        restarted
            .effective_settings()
            .await
            .unwrap()
            .network
            .kad_enabled
    );
    let error = restarted
        .bootstrap_kad("203.0.113.9", 4672)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("runtime is not running"));
}

#[tokio::test]
async fn vpn_guard_revokes_standalone_global_search_without_an_installed_runtime() {
    let root = unique_runtime_dir("emulebb-global-search-guard");
    let mut network = test_network_config_with_store(
        &root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.vpn_guard = VpnGuardConfig {
        mode: emulebb_settings::product::VpnMode::Block,
        allowed_public_ip_cidrs: vec!["8.8.8.0/24".parse().unwrap()],
    };
    network.vpn_interface_bound_runtime = Some(Arc::new(AtomicBool::new(true)));
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::in_memory().unwrap(),
        root.join("transfers"),
        Some(network),
    )
    .unwrap();
    let purpose = "Global eD2k search";

    assert_eq!(
        core.standalone_p2p_egress(purpose).unwrap_err(),
        "vpn-guard-blocked"
    );
    let report = |ip| {
        let probe = emulebb_ed2k::public_ip_probe::BoundProbeResult {
            attempted: true,
            succeeded: true,
            public_ip: Some(ip),
            observed_at: Some(tokio::time::Instant::now()),
            ..Default::default()
        };
        vpn_guard::EgressProbeReport {
            stun: probe.clone(),
            http: probe,
        }
    };
    let allowed = Ipv4Addr::new(8, 8, 8, 8);
    let ticket = core.begin_vpn_guard_probe().unwrap();
    core.finish_vpn_guard_probe(ticket, report(allowed));
    let (startup, permit) = core.standalone_p2p_egress(purpose).unwrap();
    assert_eq!(startup.bind_ip, Ipv4Addr::LOCALHOST);
    assert!(core.ed2k_runtime.lock().await.is_none());

    let owner = Arc::new(());
    let operation_owner = owner.clone();
    let mut active = std::pin::pin!(crate::search_queue_runtime::until_vpn_guard_revokes(
        &permit,
        async move {
            let _operation_owner = operation_owner;
            std::future::pending::<()>().await;
        },
    ));
    assert!(futures_util::poll!(active.as_mut()).is_pending());
    let ticket = core.begin_vpn_guard_probe().unwrap();
    core.finish_vpn_guard_probe(ticket, report(Ipv4Addr::new(1, 1, 1, 1)));
    assert!(permit.is_cancelled());
    assert!(active.await.is_none());
    assert_eq!(Arc::strong_count(&owner), 1);
    assert_eq!(
        core.standalone_p2p_egress(purpose).unwrap_err(),
        "vpn-guard-blocked"
    );

    let ticket = core.begin_vpn_guard_probe().unwrap();
    core.finish_vpn_guard_probe(ticket, report(allowed));
    let (_, new_permit) = core.standalone_p2p_egress(purpose).unwrap();
    assert!(!new_permit.is_cancelled());
    assert!(permit.is_cancelled());

    core.publish_p2p_binding(None, None, false);
    assert!(new_permit.is_cancelled());
    assert!(!core.p2p_search_dispatch_ready());
    assert_eq!(
        core.standalone_p2p_egress(purpose).unwrap_err(),
        "p2p-route-unavailable"
    );

    let routing_id = emulebb_ed2k::detect_interfaces()
        .unwrap()
        .into_iter()
        .find(|interface| interface.owns_ipv4(Ipv4Addr::LOCALHOST))
        .unwrap()
        .routing_id
        .unwrap();
    let selected = emulebb_ed2k::networking::EgressRoute::AdmittedInterface(routing_id);
    core.publish_p2p_binding(
        Some(emulebb_ed2k::networking::EgressBinding::new(
            Ipv4Addr::LOCALHOST,
            selected.clone(),
        )),
        None,
        true,
    );
    assert_eq!(
        core.standalone_p2p_egress(purpose).unwrap_err(),
        "vpn-guard-blocked"
    );
    let ticket = core.begin_vpn_guard_probe().unwrap();
    core.finish_vpn_guard_probe(ticket, report(allowed));
    let (recovered, recovered_permit) = core.standalone_p2p_egress(purpose).unwrap();
    assert_eq!(recovered.egress_route, selected);
    assert_ne!(recovered.egress_route, startup.egress_route);
    assert!(core.p2p_search_dispatch_ready());
    core.update_vpn_guard_binding(false);
    assert!(recovered_permit.is_cancelled());
}

#[tokio::test]
async fn vpn_guard_waits_for_verified_public_egress_and_rejects_stale_probes() {
    let transfer_root = unique_runtime_dir("emulebb-core-vpn-guard-kad-start");
    let mut network = test_network_config_with_store(
        &transfer_root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.kad_bind_addr.set_ip(Ipv4Addr::LOCALHOST.into());
    network.p2p_bind_ip = Some(Ipv4Addr::LOCALHOST);
    network.vpn_guard = VpnGuardConfig {
        mode: emulebb_settings::product::VpnMode::Block,
        allowed_public_ip_cidrs: vec!["8.8.8.0/24".parse().unwrap()],
    };
    network.vpn_interface_bound = true;
    network.vpn_interface_bound_runtime = Some(Arc::new(AtomicBool::new(true)));
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::open(transfer_root.join("metadata.sqlite")).unwrap(),
        transfer_root.join("transfers"),
        Some(network),
    )
    .unwrap();

    let mut startup = std::pin::pin!(core.wait_for_vpn_guard_startup());
    assert!(futures_util::poll!(startup.as_mut()).is_pending());
    assert!(core.start_kad().await.is_err());
    assert!(core.connect_ed2k().await.is_err());

    let failed = core.begin_vpn_guard_probe().unwrap();
    core.finish_vpn_guard_probe(
        failed,
        vpn_guard::EgressProbeReport {
            stun: emulebb_ed2k::public_ip_probe::BoundProbeResult {
                attempted: true,
                ..Default::default()
            },
            ..Default::default()
        },
    );
    assert!(futures_util::poll!(startup.as_mut()).is_pending());

    let allowed = || vpn_guard::EgressProbeReport {
        stun: emulebb_ed2k::public_ip_probe::BoundProbeResult {
            attempted: true,
            succeeded: true,
            public_ip: Some(Ipv4Addr::new(8, 8, 8, 8)),
            observed_at: Some(tokio::time::Instant::now()),
            ..Default::default()
        },
        http: emulebb_ed2k::public_ip_probe::BoundProbeResult {
            attempted: true,
            succeeded: true,
            public_ip: Some(Ipv4Addr::new(8, 8, 8, 9)),
            observed_at: Some(tokio::time::Instant::now()),
            ..Default::default()
        },
    };
    let previous_binding = core.begin_vpn_guard_probe().unwrap();
    core.update_vpn_guard_binding(false);
    assert!(core.begin_vpn_guard_probe().is_none());
    core.update_vpn_guard_binding(true);
    core.finish_vpn_guard_probe(previous_binding, allowed());
    assert!(futures_util::poll!(startup.as_mut()).is_pending());

    let earlier_probe = core.begin_vpn_guard_probe().unwrap();
    let recovery = core.begin_vpn_guard_probe().unwrap();
    core.finish_vpn_guard_probe(earlier_probe, allowed());
    assert!(futures_util::poll!(startup.as_mut()).is_pending());
    core.finish_vpn_guard_probe(recovery, allowed());
    assert!(futures_util::poll!(startup.as_mut()).is_ready());
    assert!(core.vpn_guard_status().egress_verified);
    assert!(core.start_kad().await.is_ok());
    core.set_kad_running(false).await;

    let reachability = core.ed2k_reachability_authority.begin_runtime();
    let reachability_writer = reachability.writer();
    reachability_writer.set_fallback_public_ip(Ipv4Addr::new(1, 1, 1, 1));
    let err = core
        .start_kad()
        .await
        .expect_err("Kad start must be refused after public IP is outside the allowed CIDR");
    assert!(err.to_string().contains("blocked by VPN guard"));
    assert!(
        err.to_string()
            .contains("outside VPN Guard allowed public IP CIDRs")
    );

    reachability_writer.set_fallback_public_ip(Ipv4Addr::new(8, 8, 8, 8));
    assert!(core.start_kad().await.is_ok());
}

#[tokio::test]
async fn network_ed2k_disabled_refuses_server_connect() {
    let core = EmulebbCore::new_in_memory(
        "test",
        test_index_with_settings(
            FileIndex::in_memory().unwrap(),
            serde_json::json!({"network": {"ed2kEnabled": false}}),
        ),
    )
    .unwrap();
    // Disable the eD2k network (eMule thePrefs.GetNetworkED2K() == false): the
    // server connect is refused on the core setting gate (before any network
    // config / VPN-guard checks).

    let err = core
        .connect_ed2k()
        .await
        .expect_err("eD2k connect must be refused when networkEd2k=false");
    assert!(err.to_string().contains("eD2k network is disabled"));
}

#[test]
fn ed2k_nat_mappings_follow_configured_listener_addresses() {
    let transfer_root = unique_runtime_dir("emulebb-core-nat-mappings");
    let network = test_network_config_with_store(
        &transfer_root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );

    let mappings = ed2k_nat_mappings(&network);

    assert_eq!(mappings.len(), 2);
    assert_eq!(mappings[0].name, "ed2k_tcp");
    assert_eq!(
        mappings[0].local_addr,
        "198.51.100.10:4662".parse().unwrap()
    );
    assert_eq!(mappings[0].protocol, TransportProtocol::Tcp);
    assert_eq!(mappings[0].exposure, MappingExposure::Required);
    assert_eq!(mappings[1].name, "kad_udp");
    assert_eq!(
        mappings[1].local_addr,
        "198.51.100.10:4665".parse().unwrap()
    );
    assert_eq!(mappings[1].protocol, TransportProtocol::Udp);
    assert_eq!(mappings[1].exposure, MappingExposure::Preferred);
    assert!(
        mappings
            .iter()
            .all(|spec| spec.preferred_external_port.is_none())
    );

    let strict = |config: &Ed2kNetworkConfig| {
        for spec in ed2k_nat_mappings(config) {
            assert_eq!(spec.preferred_external_port, Some(spec.local_addr.port()));
        }
    };
    let mut guarded = network.clone();
    guarded.vpn_guard.mode = emulebb_settings::product::VpnMode::Block;
    strict(&guarded);
    let mut tunnel = network.clone();
    tunnel.vpn_interface_bound = true;
    strict(&tunnel);
    let mut manual = network.clone();
    manual.nat_config.external_ip_override = Some("192.0.2.1".into());
    strict(&manual);
    let mut shared = network;
    shared.kad_bind_addr.set_port(shared.listen_port);
    strict(&shared);
}

#[test]
fn kad_firewalled_response_ip_uses_sender_ipv4_bytes() {
    let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 4672);

    assert_eq!(
        firewalled_response_ip_for_sender(from),
        Some(u32::from_be_bytes([203, 0, 113, 9]))
    );
}

#[tokio::test]
async fn network_config_initializes_kad_local_store() {
    let transfer_root = unique_runtime_dir("emulebb-core-kad-local-store-config");
    let expected = KadLocalStoreConfig {
        enabled: true,
        keyword_ttl: Duration::from_secs(11),
        source_ttl: Duration::from_secs(22),
        notes_ttl: Duration::from_secs(33),
        keyword_capacity: 44,
        source_capacity: 55,
        notes_capacity: 66,
        source_per_file_capacity: 77,
        notes_per_file_capacity: 88,
    };
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::in_memory().unwrap(),
        &transfer_root,
        Some(test_network_config_with_store(
            &transfer_root,
            expected,
            SnoopQueueConfig::default(),
        )),
    )
    .unwrap();

    assert_eq!(
        core.kad_local_store_config_for_tests().await,
        Some(expected)
    );
}

#[tokio::test]
async fn network_config_hydrates_kad_publish_cache() {
    let transfer_root = unique_runtime_dir("emulebb-core-kad-publish-cache-hydrate");
    let metadata_path = transfer_root.join("metadata.sqlite");
    let metadata_store = MetadataStore::open(&metadata_path).unwrap();
    let target = NodeId::from_bytes([1; 16]);
    let file_hash = Ed2kHash::from_bytes([2; 16]);
    let allowed_relay = Ipv4Addr::new(198, 51, 100, 136);
    let filtered_relay = Ipv4Addr::new(198, 51, 100, 137);
    let source_publishes = [allowed_relay, filtered_relay]
        .into_iter()
        .enumerate()
        .map(|(index, relay)| {
            let ordinal = index as u8 + 3;
            let publisher_id = NodeId::from_bytes([ordinal; 16]);
            emulebb_index::KadSourcePublishSnapshot {
                observed_at: time::OffsetDateTime::now_utc(),
                target,
                publisher_id,
                source_ip: Ipv4Addr::new(192, 0, 2, ordinal),
                source_tcp_port: 41001,
                source_udp_port: 41000,
                tags: build_source_publish_tags(
                    Some(41000),
                    SourcePublishSettings {
                        tcp_port: 41001,
                        obfuscation_enabled: false,
                    },
                    123,
                    SourcePublishReachability::BuddyRelay {
                        buddy_ip: relay,
                        buddy_kad_port: 4672,
                    },
                    publisher_id,
                ),
                load: None,
            }
        })
        .collect();
    let snapshot = emulebb_index::KadPublishCacheSnapshot {
        keyword_publishes: vec![emulebb_index::KadKeywordPublishSnapshot {
            observed_at: time::OffsetDateTime::now_utc(),
            target,
            file_hash,
            tags: vec![
                Tag::filename("Sample Publish Cache.bin"),
                Tag::filesize(123),
            ],
            load: None,
            publisher_observations: vec![emulebb_index::KadKeywordPublisherObservation {
                publisher: Ipv4Addr::new(192, 0, 2, 1),
                name: Some(Arc::from("Sample Publish Cache.bin")),
                first_seen: time::OffsetDateTime::now_utc(),
                last_seen: time::OffsetDateTime::now_utc(),
                aich_root: Some([0xAB; 20]),
            }],
        }],
        source_publishes,
        note_publishes: Vec::new(),
    };
    metadata_store
        .replace_kad_publish_cache(
            &emulebb_index::metadata_from_publish_snapshot(&snapshot).unwrap(),
        )
        .unwrap();
    drop(metadata_store);
    let metadata_store = MetadataStore::open(&metadata_path).unwrap();

    let mut network = test_network_config_with_store(
        &transfer_root,
        KadLocalStoreConfig {
            enabled: true,
            ..KadLocalStoreConfig::default()
        },
        SnoopQueueConfig::default(),
    );
    network.ip_filter = emulebb_ed2k::ipfilter::IpFilter::parse(
        &format!("{filtered_relay} - {filtered_relay}, 0, test relay"),
        emulebb_ed2k::ipfilter::DEFAULT_FILTER_LEVEL,
    );
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::from_metadata_store(metadata_store),
        &transfer_root,
        Some(network),
    )
    .unwrap();

    let hydrated = core.kad_publish_cache_snapshot_for_tests().await.unwrap();
    assert_eq!(hydrated.keyword_publishes.len(), 1);
    assert_eq!(hydrated.keyword_publishes[0].file_hash, file_hash);
    assert_eq!(
        hydrated.keyword_publishes[0].publisher_observations,
        snapshot.keyword_publishes[0].publisher_observations
    );
    assert_eq!(hydrated.source_publishes.len(), 1);
    assert_eq!(
        hydrated.source_publishes[0].publisher_id,
        NodeId::from_bytes([3; 16])
    );
}

#[tokio::test]
async fn network_config_initializes_kad_snoop_queue() {
    let transfer_root = unique_runtime_dir("emulebb-core-kad-snoop-queue-config");
    let expected = SnoopQueueConfig {
        dedup_window_secs: 7,
        general_max_queries_per_600s: 8,
        general_drain_cooldown_secs: 9,
        source_max_queries_per_600s: 10,
        source_drain_cooldown_secs: 11,
        source_stop_after_results: 12,
    };
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::in_memory().unwrap(),
        &transfer_root,
        Some(test_network_config_with_store(
            &transfer_root,
            KadLocalStoreConfig::default(),
            expected.clone(),
        )),
    )
    .unwrap();

    assert_eq!(
        core.kad_snoop_queue_config_for_tests().await,
        Some(expected)
    );
    assert_eq!(
        core.kad_snoop_queue_snapshot_for_tests().await,
        Some(vec![])
    );
}

#[tokio::test]
async fn disabled_passive_replay_does_not_initialize_kad_snoop_queue() {
    let transfer_root = unique_runtime_dir("emulebb-core-kad-snoop-queue-disabled");
    let mut network = test_network_config_with_store(
        &transfer_root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    network.kad_passive_replay_enabled = false;
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::in_memory().unwrap(),
        &transfer_root,
        Some(network),
    )
    .unwrap();

    assert_eq!(core.kad_snoop_queue_config_for_tests().await, None);
    assert_eq!(core.kad_snoop_queue_snapshot_for_tests().await, None);
}

#[tokio::test]
async fn status_reports_live_dht_runtime_kad_contacts() {
    let transfer_root = unique_runtime_dir("emulebb-core-kad-status-runtime");
    let core = EmulebbCore::new("test", FileIndex::in_memory().unwrap(), &transfer_root).unwrap();
    let (search_handle, _search_inbox) = new_ed2k_server_search_channel(1);
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some("0.0.0.0:0".parse().unwrap()),
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let dht_task = dht.start();
    let server_state = Arc::new(RwLock::new(Ed2kServerState::default()));
    let reachability = core.ed2k_reachability_authority.begin_runtime();
    let reachability_writer = reachability.writer();
    let mut server_reachability = reachability_writer.begin_server_session().unwrap();
    server_reachability.activate();
    let server_reachability_writer = server_reachability.writer();
    let (server_control, server_control_rx) = ed2k_server_control_channel(true);
    let server_state_for_task = Arc::clone(&server_state);
    let shutdown_for_task = Arc::clone(&shutdown);
    let server_task = tokio::spawn(async move {
        loop {
            server_control_rx.wait_for_wake().await;
            if shutdown_for_task.load(Ordering::SeqCst) {
                break;
            }
            if server_control_rx.is_enabled() {
                continue;
            }
            server_reachability.retire();
            *server_state_for_task.write().await = Ed2kServerState::default();
            assert!(server_control_rx.acknowledge_disabled());
        }
    });

    let kad_firewall = Arc::new(Mutex::new(KadFirewallState::default()));
    *core.ed2k_runtime.lock().await = Some(Ed2kRuntime {
        buddy_registry: crate::BuddySocketRegistry::new(),
        local_endpoints: None,
        search_handle,
        server_state,
        server_control,
        dht,
        callback_sessions: ed2k_callback_session_channel().0,
        kad_persistence_finished: true,
        kad_publish_cache_checkpoint: None,
        kad_firewall: Arc::clone(&kad_firewall),
        reachability: Arc::new(parking_lot::Mutex::new(reachability)),
        nat: Arc::new(NatManager::default()),
        shutdown: Arc::clone(&shutdown),
        listener_task: None,
        vpn_registration: None,
        server_connect_plan: test_server_connect_plan_sender(),
        server_task,
        kad_firewall_recheck: None,
        tasks: vec![dht_task],
    });
    core.set_kad_running(true).await;

    let status = core.status().await;

    assert!(status.kad.running);
    assert!(!status.kad.connected);
    assert_eq!(status.kad.contact_count, Some(0));
    // Empty routing table: not connected and nothing to bootstrap from, so
    // we report not-bootstrapping (the always-running driver has no seeds).
    assert_eq!(status.kad.bootstrapping, Some(false));
    assert_eq!(status.kad.firewalled, None);
    assert_eq!(status.kad.users, None);
    assert_eq!(status.kad.files, None);

    let now = time::OffsetDateTime::now_utc();
    let helpers = ["192.0.2.11".parse().unwrap(), "192.0.2.12".parse().unwrap()];
    let deadline = || tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    let binding = (None, 0);
    {
        let mut firewall = kad_firewall.lock().await;
        assert!(firewall.begin_udp_check_for_binding(helpers, [4672], now, binding, deadline()));
        firewall.record_firewall_udp_packet(helpers[0], 0, 4672, now);
    }
    assert_eq!(core.status().await.kad.firewalled, Some(false));
    assert!(kad_firewall.lock().await.begin_udp_check_for_binding(
        helpers,
        [4672],
        now,
        binding,
        deadline()
    ));
    assert_eq!(
        core.status().await.kad.firewalled,
        Some(false),
        "retest retains the verified verdict"
    );
    {
        let mut firewall = kad_firewall.lock().await;
        for helper in helpers {
            firewall.record_udp_check_request_sent(helper);
            firewall.record_helper_test_failed(helper, "fixture helper disconnected");
        }
        assert!(firewall.finish_udp_check(now).is_some());
    }
    assert_eq!(core.status().await.kad.firewalled, Some(true));
    assert!(
        kad_firewall
            .lock()
            .await
            .expire_udp_verification_if_stale(now + time::SignedDuration::hours(3))
    );
    assert_eq!(core.status().await.kad.firewalled, None);

    core.set_kad_running(false).await;
    let stopped = core.status().await;
    assert!(!stopped.kad.running);
    let runtime = core.ed2k_runtime.lock().await;
    assert!(!runtime.as_ref().unwrap().dht.is_running());
    assert!(runtime.as_ref().unwrap().server_control.is_enabled());
    drop(runtime);

    core.set_kad_running(true).await;
    let fallback_ip = Ipv4Addr::new(198, 51, 100, 4);
    reachability_writer.set_fallback_public_ip(fallback_ip);
    server_reachability_writer.set_server_public_ip(Ipv4Addr::new(203, 0, 113, 9));
    reachability_writer.set_nat_mapped_ports(
        emulebb_ed2k::reachability::NatPortGrant::new(45000, None),
        emulebb_ed2k::reachability::NatPortGrant::new(46000, None),
    );
    reachability_writer.set_peer_confirmed_udp_port(51000);
    {
        let runtime = core.ed2k_runtime.lock().await;
        let mut server = runtime.as_ref().unwrap().server_state.write().await;
        server.connected = true;
        server.endpoint = Some("127.0.0.1:4661".parse().unwrap());
    }
    assert_eq!(core.ed2k_reachability.advertised_udp_port(4672), 51000);
    assert!(core.ed2k_reachability.udp_port_is_peer_confirmed());
    let ed2k = core.disconnect_ed2k_server().await.unwrap();
    assert!(!ed2k.running);
    assert_eq!(core.ed2k_reachability.get(), Some(fallback_ip));
    assert_eq!(core.ed2k_reachability.advertised_tcp_port(4662), 45000);
    // Only the gateway grant survives a transition to a different public IP.
    assert_eq!(core.ed2k_reachability.advertised_udp_port(4672), 46000);
    assert!(!core.ed2k_reachability.udp_port_is_peer_confirmed());
    let status = core.status().await;
    assert!(status.kad.running);
    assert!(
        core.ed2k_runtime
            .lock()
            .await
            .as_ref()
            .unwrap()
            .dht
            .is_running()
    );

    shutdown.store(true, Ordering::SeqCst);
    let _ = core.disconnect_ed2k().await;
    assert_eq!(core.ed2k_reachability.get(), None);
    assert_eq!(core.ed2k_reachability.advertised_tcp_port(4662), 4662);
    assert_eq!(core.ed2k_reachability.advertised_udp_port(4672), 4672);
    assert!(!core.ed2k_reachability.udp_port_is_peer_confirmed());
}

#[tokio::test]
async fn server_disconnect_waits_for_supervisor_retirement_ack() {
    let transfer_root = unique_runtime_dir("emulebb-core-server-only-retirement-barrier");
    let core = EmulebbCore::new("test", FileIndex::in_memory().unwrap(), &transfer_root).unwrap();
    let (search_handle, _search_inbox) = new_ed2k_server_search_channel(1);
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some("0.0.0.0:0".parse().unwrap()),
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let dht_task = dht.start();
    let shutdown = Arc::new(AtomicBool::new(false));
    let server_state = Arc::new(RwLock::new(Ed2kServerState {
        endpoint: Some("203.0.113.20:4661".parse().unwrap()),
        connected: true,
        ..Ed2kServerState::default()
    }));
    let reachability = core.ed2k_reachability_authority.begin_runtime();
    let reachability_writer = reachability.writer();
    let fallback_ip = Ipv4Addr::new(198, 51, 100, 4);
    let server_ip = Ipv4Addr::new(203, 0, 113, 9);
    reachability_writer.set_fallback_public_ip(fallback_ip);
    let mut server_reachability = reachability_writer.begin_server_session().unwrap();
    server_reachability.activate();
    let stale_server_writer = server_reachability.writer();
    stale_server_writer.set_server_public_ip(server_ip);

    let (server_control, server_control_rx) = ed2k_server_control_channel(true);
    let (retirement_started, retirement_started_rx) = tokio::sync::oneshot::channel();
    let (allow_retirement, allow_retirement_rx) = tokio::sync::oneshot::channel();
    let server_state_for_task = Arc::clone(&server_state);
    let server_task = tokio::spawn(async move {
        server_control_rx.wait_for_wake().await;
        assert!(!server_control_rx.is_enabled());
        retirement_started.send(()).unwrap();
        allow_retirement_rx.await.unwrap();
        server_reachability.retire();
        *server_state_for_task.write().await = Ed2kServerState::default();
        assert!(server_control_rx.acknowledge_disabled());
    });

    *core.ed2k_runtime.lock().await = Some(Ed2kRuntime {
        buddy_registry: crate::BuddySocketRegistry::new(),
        local_endpoints: None,
        search_handle,
        server_state: Arc::clone(&server_state),
        server_control,
        dht,
        callback_sessions: ed2k_callback_session_channel().0,
        kad_persistence_finished: true,
        kad_publish_cache_checkpoint: None,
        kad_firewall: Arc::new(Mutex::new(KadFirewallState::default())),
        reachability: Arc::new(parking_lot::Mutex::new(reachability)),
        nat: Arc::new(NatManager::default()),
        shutdown,
        listener_task: None,
        vpn_registration: None,
        server_connect_plan: test_server_connect_plan_sender(),
        server_task,
        kad_firewall_recheck: None,
        tasks: vec![dht_task],
    });

    let core_for_disconnect = core.clone();
    let disconnect =
        tokio::spawn(async move { core_for_disconnect.disconnect_ed2k_server().await.unwrap() });
    retirement_started_rx.await.unwrap();

    assert!(!disconnect.is_finished());
    assert_eq!(core.ed2k_reachability.get(), Some(server_ip));
    allow_retirement.send(()).unwrap();

    let status = tokio::time::timeout(Duration::from_secs(1), disconnect)
        .await
        .expect("server disconnect should finish after retirement acknowledgment")
        .unwrap();
    assert!(!status.running);
    assert_eq!(core.ed2k_reachability.get(), Some(fallback_ip));
    let retired_state = server_state.read().await;
    assert!(!retired_state.connected);
    assert!(!retired_state.connecting);
    assert_eq!(retired_state.endpoint, None);
    drop(retired_state);
    assert_eq!(
        stale_server_writer.set_server_public_ip(Ipv4Addr::new(192, 0, 2, 55)),
        emulebb_ed2k::reachability::ReachabilityUpdate::RejectedStale
    );

    let _ = core.disconnect_ed2k().await;
}

#[tokio::test]
async fn full_disconnect_waits_for_server_supervisor_retirement() {
    let transfer_root = unique_runtime_dir("emulebb-core-server-retirement-barrier");
    let core = EmulebbCore::new("test", FileIndex::in_memory().unwrap(), &transfer_root).unwrap();
    let (search_handle, _search_inbox) = new_ed2k_server_search_channel(1);
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some("0.0.0.0:0".parse().unwrap()),
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_for_task = Arc::clone(&shutdown);
    let (allow_exit, allow_exit_rx) = tokio::sync::oneshot::channel();
    let retirement_started = Arc::new(AtomicBool::new(false));
    let retirement_started_for_task = Arc::clone(&retirement_started);
    let server_task = tokio::spawn(async move {
        while !shutdown_for_task.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        retirement_started_for_task.store(true, Ordering::SeqCst);
        allow_exit_rx.await.unwrap();
    });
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
        shutdown,
        listener_task: None,
        vpn_registration: None,
        server_connect_plan: test_server_connect_plan_sender(),
        server_task,
        kad_firewall_recheck: None,
        tasks: Vec::new(),
    });
    let core_for_disconnect = core.clone();
    let disconnect = tokio::spawn(async move { core_for_disconnect.disconnect_ed2k().await });
    tokio::time::timeout(Duration::from_secs(1), async {
        while !retirement_started.load(Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("server supervisor should observe runtime shutdown");

    assert!(!disconnect.is_finished());
    allow_exit.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), disconnect)
        .await
        .expect("disconnect should finish after supervisor retirement")
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn nodes_dat_import_persists_while_kad_is_stopped() {
    let transfer_root = unique_runtime_dir("emulebb-core-kad-stopped-import");
    let network = test_network_config_with_store(
        &transfer_root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::in_memory().unwrap(),
        &transfer_root,
        Some(network),
    )
    .unwrap();

    // One valid legacy nodes.dat contact: count, node id, IPv4, UDP/TCP, type.
    let mut bytes = 1u32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[0x42; 16]);
    bytes.extend_from_slice(&u32::from_be_bytes([1, 2, 3, 4]).to_le_bytes());
    bytes.extend_from_slice(&4665u16.to_le_bytes());
    bytes.extend_from_slice(&4662u16.to_le_bytes());
    bytes.push(0);

    assert_eq!(core.import_kad_nodes_bytes(bytes).await.unwrap(), 1);
    assert_eq!(
        core.metadata_store
            .load_kad_routing_snapshot()
            .unwrap()
            .contacts
            .len(),
        1
    );
    assert!(!core.status().await.kad.running);
}

#[tokio::test]
async fn bootstrap_only_nodes_dat_leaves_the_sqlite_routing_snapshot_unchanged() {
    let root = unique_runtime_dir("emulebb-core-kad-bootstrap-only-import");
    let database_path = root.join("metadata.sqlite");
    let network = test_network_config_with_store(
        &root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::open(&database_path).unwrap(),
        &root,
        Some(network),
    )
    .unwrap();
    let original = core.metadata_store.load_kad_routing_snapshot().unwrap();
    let mut data = Vec::new();
    for word in [0u32, 3, 1, 1] {
        data.extend_from_slice(&word.to_le_bytes());
    }
    data.extend_from_slice(&[0x42; 16]);
    data.extend_from_slice(&u32::from_be_bytes([1, 2, 3, 4]).to_le_bytes());
    data.extend_from_slice(&4665u16.to_le_bytes());
    data.extend_from_slice(&4662u16.to_le_bytes());
    data.push(9);
    assert_eq!(core.import_kad_nodes_bytes(data.clone()).await.unwrap(), 1);
    data.push(0);
    assert!(core.import_kad_nodes_bytes(data).await.is_err());
    assert_eq!(
        core.metadata_store.load_kad_routing_snapshot().unwrap(),
        original
    );
    assert!(!core.status().await.kad.running);
    core.drain_persistence().await.unwrap();
    drop(core);
    let reopened = MetadataStore::open(database_path).unwrap();
    assert_eq!(reopened.load_kad_routing_snapshot().unwrap(), original);
}

#[tokio::test]
async fn rejected_discovery_url_documents_leave_servers_and_nodes_bytes_unchanged() {
    use super::discovery_fixture::{Reply, server};

    let temporary = unique_runtime_dir("bounded-discovery-import");
    let mut network = test_network_config_with_store(
        &temporary,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    network.egress_route = emulebb_ed2k::networking::EgressRoute::DirectSystemRoute;
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.p2p_bind_ip = None;
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::in_memory().unwrap(),
        &temporary,
        Some(network),
    )
    .unwrap();
    let mut met = vec![0x0e];
    met.extend_from_slice(&1u32.to_le_bytes());
    met.extend_from_slice(&[203, 0, 113, 8]);
    met.extend_from_slice(&4661u16.to_le_bytes());
    met.extend_from_slice(&0u32.to_le_bytes());
    core.import_server_met_bytes(&met).await.unwrap();
    let original_servers = serde_json::to_value(core.servers().await).unwrap();

    for oversized in [false, true] {
        let replies = (0..2).map(|_| if oversized {
            Reply::raw(b"HTTP/1.1 200 OK\r\nContent-Length: 999999999\r\nConnection: close\r\n\r\n")
        } else { Reply::body(b"malformed discovery bytes") }).collect();
        let source = server(replies).await;
        let result = core.import_server_met_url(&source.url).await;
        if oversized {
            assert!(matches!(result, Ok(false)));
        } else {
            assert!(result.is_err());
        }
        let result = core.import_kad_nodes_url(&source.url).await;
        if oversized {
            assert!(matches!(result, Ok(false)));
        } else {
            assert!(result.is_err());
        }
        assert_eq!(
            serde_json::to_value(core.servers().await).unwrap(),
            original_servers
        );
        assert!(
            core.metadata_store
                .load_kad_routing_snapshot()
                .unwrap()
                .contacts
                .is_empty()
        );
        assert_eq!(source.hits.load(Ordering::SeqCst), 2);
    }
}

#[tokio::test]
async fn shutdown_cancels_unadmitted_slow_kad_url_fetch() {
    use super::discovery_fixture::{Reply, server};
    let source = server(vec![Reply {
        parts: vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nx".to_vec(),
            vec![0; 99],
        ],
        before: Duration::ZERO,
        between: Duration::from_secs(30),
    }])
    .await;
    let core =
        Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
    let owner = core
        .persistence_owner
        .owner(&core.metadata_store, &core.state)
        .unwrap();
    let id = owner.load_or_create_kad_node_id().await.unwrap();
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        node_id: emulebb_kad_proto::NodeId::from_bytes(*id.as_bytes()),
        ..DhtConfig::default()
    })
    .await
    .unwrap();
    owner.attach_kad(&dht).await.unwrap().commit();
    owner.load_or_create_kad_node_id().await.unwrap();
    dht.add_contact(emulebb_kad_routing::Contact::new(
        emulebb_kad_proto::NodeId::from_bytes([77; 16]),
        "192.0.2.77".parse().unwrap(),
        4672,
        4662,
        9,
    ))
    .await
    .unwrap();
    let fetch = {
        let core = Arc::clone(&core);
        let url = source.url.clone();
        tokio::spawn(async move { core.import_kad_nodes_url(&url).await })
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        while source.hits.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    core.stop_persistence_admission().unwrap();
    let finish = {
        let owner = Arc::clone(&owner);
        let dht = dht.clone();
        tokio::spawn(async move { owner.finish_kad(&dht).await })
    };
    let error = tokio::time::timeout(Duration::from_secs(2), fetch)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(matches!(
        error.downcast_ref::<crate::PersistenceError>(),
        Some(crate::PersistenceError::Closing)
    ));
    tokio::time::timeout(Duration::from_secs(2), finish)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(
        core.metadata_store
            .load_kad_routing_snapshot()
            .unwrap()
            .contacts
            .len(),
        1
    );
    core.drain_persistence().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn long_lived_hello_uses_local_ports_after_the_gateway_lease_expires() {
    let temporary = unique_runtime_dir("hello-lease-expiry");
    let network = test_network_config_with_store(
        &temporary,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let lease = core.ed2k_reachability_authority.begin_runtime();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    lease.writer().set_nat_mapped_ports(
        emulebb_ed2k::reachability::NatPortGrant::new(54_000, Some(deadline)),
        emulebb_ed2k::reachability::NatPortGrant::new(54_001, Some(deadline)),
    );
    lease.writer().set_peer_confirmed_udp_port(54_002);
    let live = core.ed2k_hello_identity(&network);
    assert_eq!((live.tcp_port, live.udp_port), (54_000, 54_001));
    tokio::time::advance(Duration::from_secs(5)).await;
    let expired = core.ed2k_hello_identity(&network);
    assert_eq!(
        (expired.tcp_port, expired.udp_port),
        (network.listen_port, network.kad_bind_addr.port())
    );
}

#[tokio::test]
async fn conflicting_peer_socket_is_detected_before_nat_start() {
    let occupied_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let root = unique_runtime_dir("nat-startup-bind-conflict");
    let mut network = test_network_config_with_store(
        &root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    network.egress_route = emulebb_ed2k::networking::EgressRoute::DirectSystemRoute;
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.kad_bind_addr = "127.0.0.1:0".parse().unwrap();
    network.listen_port = occupied_listener.local_addr().unwrap().port();
    network.p2p_bind_ip = None;
    network.ed2k.server_endpoints = vec!["127.0.0.1:1".into()];
    network.nat_config.enabled = true;
    network.nat_config.require_initial_mapping = true;
    // Invalid backend selection marks an attempted NAT start without router I/O.
    network.nat_config.backend_order.clear();
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::in_memory().unwrap(),
        &root,
        Some(network),
    )
    .unwrap();

    let error = core.connect_ed2k().await.unwrap_err();
    assert!(
        error
            .to_string()
            .contains("failed to bind eD2k TCP listener")
    );
    let generation = core.initial_p2p_generation();
    let error = core.auto_connect_ed2k(generation).await.unwrap_err();
    assert!(!error.is::<crate::AutomaticStartupRouteInterrupted>());
    assert!(!error.is::<crate::InitialMappingUnavailable>());
    drop(occupied_listener);
    let error = core.retry_auto_connect_ed2k(generation).await.unwrap_err();
    assert!(error.to_string().contains("backendOrder"), "{error:#}");
    assert!(!error.is::<crate::InitialMappingUnavailable>());
    assert!(core.ed2k_runtime.lock().await.is_none());
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn shared_peer_port_requires_both_sockets_and_loses_proof_when_guard_closes() {
    use crate::{
        Ed2kServerVerdict, EndpointRole, InboundDiagnostics, KadFirewallVerdict, NetworkReadiness,
    };
    let root = unique_runtime_dir("one-peer-port");
    // TCP ephemeral allocation may repeatedly choose UDP-excluded port
    // ranges on Windows. Sample across the range and hold both sockets.
    let (tcp, udp) = (0..64)
        .find_map(|slot| {
            let port = 20_000 + ((std::process::id() % 27_000 + 997 * slot) % 27_000) as u16;
            let tcp = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, port)).ok()?;
            let udp = std::net::UdpSocket::bind(tcp.local_addr().ok()?).ok()?;
            Some((tcp, udp))
        })
        .expect("one available TCP and UDP pair");
    let endpoint = tcp.local_addr().unwrap();
    let core = guarded_local_p2p_with_settings(&root, false, true, |network| {
        network.kad_bind_addr = endpoint;
        network.listen_port = endpoint.port();
        network.ed2k.listen_port = Some(endpoint.port());
    });
    let require_conflict = |error: &anyhow::Error, listener: &str| {
        let kind = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<std::io::Error>())
            .expect("listener error retains its I/O cause")
            .kind();
        assert!(
            matches!(
                kind,
                std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
            ),
            "{error:#}"
        );
        // The manual REST operation exposes only the outer context.
        let message = error.to_string();
        assert!(
            message.contains(listener),
            "missing failed listener in {message}"
        );
        assert!(
            message.contains(&kind.to_string()),
            "missing bind reason in {message}"
        );
    };
    let error = core.connect_ed2k().await.unwrap_err();
    assert!(error.to_string().contains("Kad runtime"), "{error:#}");
    require_conflict(&error, &format!("UDP port {}", endpoint.port()));
    assert!(core.ed2k_runtime.lock().await.is_none());
    drop(udp);
    let error = core.connect_ed2k().await.unwrap_err();
    require_conflict(&error, &format!("TCP listener on {endpoint}"));
    assert!(core.network_diagnostics().await.endpoints.is_empty());
    drop(tcp);
    core.connect_ed2k().await.unwrap();
    core.disconnect_ed2k_server().await.unwrap();
    let state = core.network_diagnostics().await;
    assert_eq!(state.readiness, NetworkReadiness::Ready);
    assert_eq!(state.endpoints.len(), 2);
    assert_eq!(state.kad_tcp_verdict, KadFirewallVerdict::Unknown);
    assert_eq!(state.kad_udp_verdict, KadFirewallVerdict::Unknown);
    for role in [EndpointRole::Ed2kPeerTcp, EndpointRole::KadUdp] {
        let socket = state
            .endpoints
            .iter()
            .find(|info| info.role == role)
            .unwrap();
        assert_eq!(socket.local_address, endpoint);
        assert_eq!(socket.advertised_port, endpoint.port());
        assert!(socket.gateway_grant.is_none());
        assert_eq!(socket.inbound, InboundDiagnostics::Unknown);
    }
    let peer = tokio::net::TcpStream::connect(endpoint).await.unwrap();
    core.set_kad_running(true).await;
    let (dht, firewall, writer, server, control) = {
        let owner = core.ed2k_runtime.lock().await;
        let runtime = owner.as_ref().unwrap();
        (
            runtime.dht.clone(),
            Arc::clone(&runtime.kad_firewall),
            runtime.reachability.lock().writer(),
            Arc::clone(&runtime.server_state),
            runtime.server_control.clone(),
        )
    };
    assert_eq!(dht.bind_addr().unwrap(), endpoint);
    assert!(std::net::UdpSocket::bind(endpoint).is_err());
    let helpers = ["192.0.2.11".parse().unwrap(), "192.0.2.12".parse().unwrap()];
    let now = time::OffsetDateTime::now_utc();
    {
        let mut proof = firewall.lock().await;
        let callback = core.ed2k_reachability.callback_endpoint(endpoint.port());
        assert!(proof.begin_tcp_recheck_for_endpoint(&callback, now));
        assert!(proof.begin_udp_check_for_binding(
            helpers,
            [endpoint.port()],
            now,
            dht.udp_probe_binding(),
            tokio::time::Instant::now() + Duration::from_secs(30),
        ));
        for helper in helpers {
            assert!(proof.try_begin_tcp_firewall_probe(helper, now));
            assert!(proof.record_tcp_open_ack(helper, tokio::time::Instant::now(), now));
            proof.record_udp_check_request_sent(helper);
            proof.record_helper_test_failed(helper, "UDP unreachable");
        }
        assert!(proof.finish_udp_check(now).is_some());
    }
    let checked = core.network_diagnostics().await;
    assert_eq!(checked.kad_tcp_verdict, KadFirewallVerdict::Open);
    assert_eq!(checked.kad_udp_verdict, KadFirewallVerdict::Firewalled);
    // Do not let a diagnostic parked on Kad report the old TCP assignment
    // alongside the new advertised port. No actual server traffic is needed.
    let held = firewall.lock().await;
    {
        let mut state = server.write().await;
        state.client_id = Some(u32::from_le_bytes([192, 0, 2, 1]));
        state.connected = true;
        state.login_callback = Some(core.ed2k_reachability.callback_endpoint(endpoint.port()));
        assert_eq!(state.tcp_firewalled(), Some(false));
    }
    control.enable();
    let mut reading = std::pin::pin!(core.network_diagnostics());
    assert!(futures_util::poll!(reading.as_mut()).is_pending());
    writer.set_nat_mapped_ports(
        emulebb_ed2k::reachability::NatPortGrant::new(52000, None),
        None,
    );
    drop(held);
    let moved = reading.await;
    control.disable();
    assert_eq!(moved.ed2k_server_verdict, Ed2kServerVerdict::HighId);
    assert_eq!(
        moved
            .endpoints
            .iter()
            .find(|e| e.role == EndpointRole::Ed2kPeerTcp)
            .unwrap()
            .advertised_port,
        52000
    );
    assert!(moved.ed2k_callback_refresh_pending);
    assert_eq!(moved.kad_tcp_verdict, KadFirewallVerdict::Unknown);
    assert_eq!(moved.kad_udp_verdict, KadFirewallVerdict::Firewalled);

    core.update_vpn_guard_binding(false);
    let revoked = core.network_diagnostics().await;
    assert!(revoked.endpoints.is_empty());
    assert!(!revoked.ed2k_callback_refresh_pending);
    assert_eq!(revoked.kad_tcp_verdict, KadFirewallVerdict::Unknown);
    assert_eq!(revoked.kad_udp_verdict, KadFirewallVerdict::Unknown);
    assert!(dht.bind_addr().is_err());
    drop(peer);
    core.disconnect_ed2k().await.unwrap();
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn cancelled_actual_startup_before_install_retires_owner_handoff() {
    let root = unique_runtime_dir("kad-startup-cancel");
    let mut network = test_network_config_with_store(
        &root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    network.egress_route = emulebb_ed2k::networking::EgressRoute::DirectSystemRoute;
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.kad_bind_addr = "127.0.0.1:0".parse().unwrap();
    network.listen_port = 0;
    network.p2p_bind_ip = None;
    network.nat_config.enabled = false;
    network.ed2k.server_endpoints = vec!["127.0.0.1:1".into()];
    let core = Arc::new(
        EmulebbCore::new_with_network(
            "test",
            FileIndex::in_memory().unwrap(),
            &root,
            Some(network),
        )
        .unwrap(),
    );
    let gate = Arc::new(crate::network_api::KadStartupGate::default());
    *core.kad_startup_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let starting = {
        let core = Arc::clone(&core);
        tokio::spawn(async move { core.connect_ed2k().await })
    };
    tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
        .await
        .unwrap();
    let nat = tokio::time::timeout(Duration::from_secs(1), core.nat_status())
        .await
        .expect("NAT status must remain available during pending startup");
    assert!(!nat.enabled);
    let pending = core.status().await.ed2k;
    assert!(pending.running);
    assert_eq!(pending.operation_queued, Some(true));
    starting.abort();
    let _ = starting.await;
    assert!(core.ed2k_runtime.lock().await.is_none());
    let gate = Arc::new(crate::network_api::KadStartupGate::default());
    *core.kad_startup_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let starting = {
        let core = Arc::clone(&core);
        tokio::spawn(async move { core.connect_ed2k().await })
    };
    tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
        .await
        .unwrap();
    let status = tokio::time::timeout(Duration::from_secs(1), core.disconnect_ed2k_server())
        .await
        .expect("disconnect must not wait for the pending startup")
        .unwrap();
    assert!(!status.running);
    let error = tokio::time::timeout(Duration::from_secs(1), starting)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(error.to_string().contains("P2P startup cancelled"));
    *core.kad_startup_gate.lock().unwrap() = None;
    let owner = core
        .persistence_owner
        .owner(&core.metadata_store, &core.state)
        .unwrap();
    owner.load_or_create_kad_node_id().await.unwrap();
    core.connect_ed2k().await.unwrap();
    assert!(core.ed2k_runtime.lock().await.is_some());
    core.disconnect_ed2k().await.unwrap();
    core.drain_persistence().await.unwrap();
}

fn core_with_guarded_local_p2p(
    root: &std::path::Path,
    mapping_enabled: bool,
    kad_enabled: bool,
) -> EmulebbCore {
    guarded_local_p2p_with_settings(root, mapping_enabled, kad_enabled, |_| {})
}

fn guarded_local_p2p_with_settings(
    root: &std::path::Path,
    mapping_enabled: bool,
    kad_enabled: bool,
    configure: impl FnOnce(&mut crate::Ed2kNetworkConfig),
) -> EmulebbCore {
    let mut network = test_network_config_with_store(
        root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.kad_bind_addr = "127.0.0.1:0".parse().unwrap();
    network.listen_port = 0;
    network.p2p_bind_ip = Some(Ipv4Addr::LOCALHOST);
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Block;
    network.vpn_interface_bound_runtime = Some(Arc::new(AtomicBool::new(true)));
    network.nat_config.enabled = mapping_enabled;
    network.ed2k.enable_udp_reask = false;
    network.ed2k.server_endpoints = vec!["127.0.0.1:1".into()];
    configure(&mut network);
    let index = test_index_with_settings(
        FileIndex::in_memory().unwrap(),
        serde_json::json!({"network": {"kadEnabled": kad_enabled}}),
    );
    EmulebbCore::new_with_network("test", index, root, Some(network)).unwrap()
}

#[tokio::test]
async fn kad_disconnect_retires_transport_when_publish_cache_flush_fails() {
    let root = unique_runtime_dir("kad-disconnect-cache-failure");
    let database = root.join("metadata.sqlite");
    let index = FileIndex::from_metadata_store(MetadataStore::open(&database).unwrap());
    let mut network = test_network_config_with_store(
        &root,
        KadLocalStoreConfig {
            enabled: true,
            ..Default::default()
        },
        SnoopQueueConfig::default(),
    );
    network.egress_route = emulebb_ed2k::networking::EgressRoute::DirectSystemRoute;
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.kad_bind_addr = "127.0.0.1:0".parse().unwrap();
    network.listen_port = 0;
    network.p2p_bind_ip = None;
    network.nat_config.enabled = false;
    network.ed2k.server_endpoints = vec!["127.0.0.1:1".into()];
    let core = EmulebbCore::new_with_network("test", index, &root, Some(network)).unwrap();
    core.connect_ed2k().await.unwrap();

    let retired_dht = {
        let runtime = core.ed2k_runtime.lock().await;
        runtime.as_ref().unwrap().dht.clone()
    };
    let address = retired_dht.bind_addr().unwrap();
    let file_hash = Ed2kHash::from_bytes([0x32; 16]);
    {
        let mut store = core.kad_local_store.as_ref().unwrap().lock().await;
        store.record_keyword_publish_batch(
            NodeId::from_bytes([0x31; 16]),
            &[emulebb_kad_proto::PublishEntry {
                hash: file_hash,
                tags: vec![Tag::filename("Sample Title.bin"), Tag::filesize(2048)],
            }],
            Ipv4Addr::LOCALHOST,
            time::OffsetDateTime::now_utc(),
        );
    }
    let fault = rusqlite::Connection::open(&database).unwrap();
    fault
        .execute_batch(
            "CREATE TRIGGER refuse_kad_cache BEFORE INSERT ON kad_keyword_publishes
             BEGIN SELECT RAISE(ABORT, 'injected Kad cache failure'); END;",
        )
        .unwrap();

    let error = core.disconnect_ed2k().await.unwrap_err();
    assert!(matches!(
        error.downcast_ref::<PersistenceError>(),
        Some(PersistenceError::Storage(_))
    ));
    assert!(core.ed2k_runtime.lock().await.is_none());
    assert!(
        retired_dht
            .send_raw_datagram(address, b"retired")
            .await
            .is_err()
    );
    assert!(
        core.metadata_store
            .load_kad_publish_cache()
            .unwrap()
            .keyword_publishes
            .is_empty()
    );

    fault
        .execute_batch("DROP TRIGGER refuse_kad_cache;")
        .unwrap();
    drop(fault);
    core.connect_ed2k().await.unwrap();
    {
        let runtime = core.ed2k_runtime.lock().await;
        let checkpoint = runtime
            .as_ref()
            .unwrap()
            .kad_publish_cache_checkpoint
            .as_ref()
            .unwrap();
        assert!(checkpoint.accepts_publications());
    }
    core.disconnect_ed2k().await.unwrap();
    let cache = core.metadata_store.load_kad_publish_cache().unwrap();
    assert_eq!(cache.keyword_publishes.len(), 1);
    assert_eq!(cache.keyword_publishes[0].file_hash, file_hash.to_string());
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn shutdown_fences_delayed_manual_and_pending_automatic_starts() {
    let root = unique_runtime_dir("shutdown-pending-peer-start");
    let core = Arc::new(core_with_guarded_local_p2p(&root, false, true));
    let gate = Arc::new(crate::network_api::KadStartupGate {
        phase: crate::network_api::KadStartupPhase::AfterAttach,
        ..Default::default()
    });
    *core.kad_startup_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let starting = {
        let core = Arc::clone(&core);
        tokio::spawn(async move { core.auto_connect_ed2k(core.initial_p2p_generation()).await })
    };
    tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
        .await
        .unwrap();
    core.begin_shutdown();
    core.finish_kad_persistence().await.unwrap();
    gate.release.notify_one();
    let result = tokio::time::timeout(Duration::from_secs(5), starting)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        result
            .unwrap_err()
            .downcast_ref::<crate::PersistenceError>(),
        Some(crate::PersistenceError::Closing)
    ));
    assert!(!core.p2p_start_is_pending());
    assert!(core.ed2k_runtime.lock().await.is_none());
    *core.kad_startup_gate.lock().unwrap() = None;
    core.disconnect_ed2k_after_persistence().await.unwrap();
    // A delayed REST request now sees the new generation. It is still closed.
    assert!(matches!(
        core.connect_ed2k()
            .await
            .unwrap_err()
            .downcast_ref::<crate::PersistenceError>(),
        Some(crate::PersistenceError::Closing)
    ));
    assert!(core.ed2k_runtime.lock().await.is_none());
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn vpn_guard_cancels_startup_during_initial_nat_wait() {
    let root = unique_runtime_dir("vpn-startup-nat-cancellation");
    let core = Arc::new(core_with_guarded_local_p2p(&root, true, false));
    let gate = Arc::new(crate::network_api::KadStartupGate {
        phase: crate::network_api::KadStartupPhase::InitialNat,
        ..Default::default()
    });
    *core.kad_startup_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let starting = {
        let core = Arc::clone(&core);
        tokio::spawn(async move { core.connect_ed2k().await })
    };
    tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
        .await
        .unwrap();
    assert_eq!(core.status().await.ed2k.operation_queued, Some(true));
    core.update_vpn_guard_binding(false);
    let error = tokio::time::timeout(Duration::from_secs(1), starting)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(error.to_string().contains("P2P startup cancelled"));
    assert!(core.ed2k_runtime.lock().await.is_none());
    assert_eq!(core.status().await.lifecycle.state, "running");
    core.drain_persistence().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn automatic_startup_strict_nat_timeout_retries_even_with_an_eligible_provider() {
    let root = unique_runtime_dir("strict-automatic-startup-timeout");
    let core = core_with_guarded_local_p2p(&root, true, true);
    let gate = Arc::new(crate::network_api::KadStartupGate {
        phase: crate::network_api::KadStartupPhase::InitialNat,
        ..Default::default()
    });
    *core.kad_startup_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let generation = core.initial_p2p_generation();
    let starting = core.auto_connect_ed2k(generation);
    tokio::pin!(starting);
    tokio::select! {
        result = &mut starting => panic!("startup completed before the NAT gate: {result:?}"),
        () = gate.entered.notified() => {}
    }
    let pending = core.ed2k_startup.lock().as_ref().unwrap().nat().unwrap();
    tokio::time::advance(crate::ED2K_NAT_INITIAL_RECONCILE_TIMEOUT).await;
    let error = starting.await.unwrap_err();
    assert!(error.is::<crate::InitialMappingUnavailable>(), "{error:#}");
    assert!(core.ed2k_runtime.lock().await.is_none());
    assert!(core.ed2k_startup.lock().is_none());
    assert!(
        pending
            .start()
            .await
            .unwrap_err()
            .to_string()
            .contains("stopped")
    );
    // No provider was reached. The fallback is immediately eligible.
    tokio::time::timeout(Duration::ZERO, core.wait_for_automatic_mapping())
        .await
        .unwrap();
    core.disconnect_ed2k_server().await.unwrap();
    let cancelled = core.retry_auto_connect_ed2k(generation).await.unwrap_err();
    assert!(!cancelled.is::<crate::InitialMappingUnavailable>());
    assert!(cancelled.to_string().contains("cancelled"));
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn automatic_startup_retries_when_the_admitted_adapter_disappears_before_inventory_refresh() {
    use emulebb_ed2k::networking::{EgressBinding, EgressRoute, InterfaceRoutingId};

    let root = unique_runtime_dir("vpn-startup-stale-adapter");
    let core = core_with_guarded_local_p2p(&root, false, true);
    core.publish_p2p_binding(
        Some(EgressBinding::new(
            Ipv4Addr::LOCALHOST,
            EgressRoute::AdmittedInterface(Arc::new(InterfaceRoutingId::new(
                "unavailable-adapter".into(),
                u32::MAX,
            ))),
        )),
        None,
        true,
    );
    assert!(!core.vpn_guard_status().startup_blocked);
    let error = core
        .auto_connect_ed2k(core.initial_p2p_generation())
        .await
        .unwrap_err();
    assert!(error.is::<crate::AutomaticStartupRouteInterrupted>());
    assert!(core.state.lock().await.kad_requested);
    assert!(core.ed2k_runtime.lock().await.is_none());
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn automatic_startup_route_retry_preserves_operator_stops_and_retires_pending_nat() {
    let root = unique_runtime_dir("vpn-automatic-startup-retry");
    let core = Arc::new(core_with_guarded_local_p2p(&root, true, true));
    let generation = core.initial_p2p_generation();
    let gate = Arc::new(crate::network_api::KadStartupGate {
        phase: crate::network_api::KadStartupPhase::InitialNat,
        ..Default::default()
    });
    *core.kad_startup_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let starting = {
        let core = Arc::clone(&core);
        tokio::spawn(async move { core.auto_connect_ed2k(generation).await })
    };
    tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
        .await
        .unwrap();
    let pending_nat = core.ed2k_startup.lock().as_ref().unwrap().nat().unwrap();
    assert!(core.state.lock().await.kad_requested);
    core.stop_kad().await.unwrap();

    // Re-admit the same route before join; the revoked permit stays cancelled.
    core.update_vpn_guard_binding(false);
    core.update_vpn_guard_binding(true);
    let error = tokio::time::timeout(Duration::from_secs(5), starting)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert!(
        error.is::<crate::AutomaticStartupRouteInterrupted>(),
        "{error}"
    );
    assert!(core.ed2k_runtime.lock().await.is_none());
    assert!(core.ed2k_startup.lock().is_none());
    assert_eq!(
        pending_nat.start().await.unwrap_err().to_string(),
        "NAT manager has stopped"
    );

    let retrying = {
        let core = Arc::clone(&core);
        tokio::spawn(async move { core.retry_auto_connect_ed2k(generation).await })
    };
    tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
        .await
        .unwrap();
    assert!(!core.state.lock().await.kad_requested);
    core.disconnect_ed2k_server().await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(5), retrying)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error.to_string(), "P2P startup cancelled");
    assert!(!error.is::<crate::AutomaticStartupRouteInterrupted>());
    assert!(core.ed2k_runtime.lock().await.is_none());
    *core.kad_startup_gate.lock().unwrap() = None;
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn automatic_startup_retry_keeps_an_operator_runtime() {
    let root = unique_runtime_dir("vpn-automatic-retry-operator-runtime");
    let core = core_with_guarded_local_p2p(&root, false, true);
    let generation = core.initial_p2p_generation();
    core.update_vpn_guard_binding(false);
    let interrupted = core.auto_connect_ed2k(generation).await.unwrap_err();
    assert!(interrupted.is::<crate::AutomaticStartupRouteInterrupted>());
    assert!(core.state.lock().await.kad_requested);
    core.stop_kad().await.unwrap();
    core.update_vpn_guard_binding(true);
    core.connect_ed2k().await.unwrap();
    core.retry_auto_connect_ed2k(generation).await.unwrap();
    let slot = core.ed2k_runtime.lock().await;
    let runtime = slot.as_ref().unwrap();
    assert!(matches!(
        runtime.server_connect_plan.borrow().mode(),
        emulebb_ed2k::ed2k_server::Ed2kServerConnectMode::Manual
    ));
    assert!(!runtime.dht.is_running());
    drop(slot);
    core.disconnect_ed2k().await.unwrap();
    core.begin_shutdown();
    let error = core
        .retry_auto_connect_ed2k(core.initial_p2p_generation())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "P2P startup cancelled");
    assert!(core.ed2k_runtime.lock().await.is_none());
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn automatic_route_replacement_retires_io_and_keeps_operator_intent() {
    use emulebb_ed2k::networking::{EgressBinding, EgressRoute};
    const CYCLES: usize = 100;
    // This test has its own Tokio runtime. Count live tasks separately from the
    // old generation's handles, which must all be finished before readmission.
    let metrics = tokio::runtime::Handle::current().metrics();
    let initial_tasks = metrics.num_alive_tasks();
    let mut peak_after_rebind = 0;
    let mut retired_tasks = 0;
    let root = unique_runtime_dir("direct-route-recovery");
    let mut network = test_network_config_with_store(
        &root,
        KadLocalStoreConfig::default(),
        SnoopQueueConfig::default(),
    );
    network.egress_route = EgressRoute::DirectSystemRoute;
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.p2p_bind_ip = None;
    network.kad_bind_addr = "127.0.0.1:0".parse().unwrap();
    network.listen_port = 0;
    network.nat_config.enabled = false;
    network.ed2k.enable_udp_reask = false;
    network.ed2k.server_endpoints = vec!["127.0.0.1:1".into()];
    let index = test_index_with_settings(
        FileIndex::in_memory().unwrap(),
        serde_json::json!({"network": {"kadEnabled": true}}),
    );
    let core = EmulebbCore::new_with_network("test", index, &root, Some(network)).unwrap();
    let instance = Arc::clone(&core.instance_id);
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let monitor = tokio::spawn({
        let core = core.clone();
        async move { core.run_p2p_revocations_until_shutdown(shutdown).await }
    });
    core.auto_connect_ed2k(core.initial_p2p_generation())
        .await
        .unwrap();
    core.disconnect_ed2k_server().await.unwrap();
    let route = || {
        Some(EgressBinding::new(
            Ipv4Addr::LOCALHOST,
            EgressRoute::DirectSystemRoute,
        ))
    };
    use emulebb_ed2k::ed2k_transfer::{
        Ed2kCallbackDispatchOutcome, Ed2kCallbackDownload, Ed2kCallbackReservation,
        Ed2kCallbackTicketRequest, Ed2kSourceHint,
    };
    let hash = emulebb_kad_proto::Ed2kHash::from_bytes([0x7e; 16]);
    let job = core
        .metadata_store
        .admit_download_job(&emulebb_metadata::DownloadJobRequest {
            file_hash: hash.to_string(),
            display_name: "retained.bin".into(),
            expected_size_bytes: Some(1024),
            category_id: None,
            intent: emulebb_metadata::DownloadIntent::Stopped,
            piece_size: 9_728_000,
        })
        .unwrap()
        .job;
    let endpoint = "192.0.2.1:4662".parse().unwrap();
    let callback = || {
        Ed2kCallbackTicketRequest::direct_udp(
            "192.0.2.1:4672".parse().unwrap(),
            17,
            [0x49; 16],
            4662,
            Ed2kCallbackDownload {
                preparation_id: None,
                job_token: job.token,
                file_hash: hash,
                display_name: "retained.bin".into(),
                file_size: 1024,
                source: Ed2kSourceHint {
                    ip: "192.0.2.1".into(),
                    tcp_port: 4662,
                    user_hash: None,
                    connect_options: None,
                    file_comment: String::new(),
                    file_rating: 0,
                },
            },
            Duration::from_secs(120),
        )
        .unwrap()
    };
    for cycle in 0..CYCLES {
        let (old, permit) = core.standalone_p2p_egress("test").unwrap();
        let Ed2kCallbackReservation::Dispatch(callback_permit) = core
            .ed2k_transfers
            .reserve_callback_ticket(callback())
            .await
            .unwrap()
        else {
            panic!("old route retained a ticket")
        };
        let dispatch = core
            .ed2k_transfers
            .begin_callback_ticket_dispatch(callback_permit)
            .unwrap();
        assert!(
            core.ed2k_transfers
                .try_reserve_inbound_buddy(endpoint)
                .is_none()
        );
        let runtime = core.ed2k_runtime.lock().await;
        let active = runtime.as_ref().unwrap();
        let previous_tasks: Vec<_> = active
            .tasks
            .iter()
            .chain([
                &active.server_task,
                &active.listener_task.as_ref().unwrap().1,
            ])
            .map(tokio::task::JoinHandle::abort_handle)
            .collect();
        let writer = active.reachability.lock().writer();
        let nat = Arc::clone(&active.nat);
        let dht = active.dht.clone();
        if cycle == 0 {
            // WAN changes behind the same router must not replace the listener.
            let socket = dht.bind_addr().unwrap();
            let mut session = writer.begin_server_session().unwrap();
            session.activate();
            let server = session.writer();
            for ip in [Ipv4Addr::new(192, 0, 2, 20), Ipv4Addr::new(192, 0, 2, 21)] {
                server.set_server_public_ip(ip);
                tokio::time::timeout(Duration::from_secs(5), async {
                    while dht.public_ip_for_udp_keys() != Some(ip) {
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();
                let mut firewall = active.kad_firewall.lock().await;
                assert!(!firewall.udp_verified);
                assert!(!core.ed2k_reachability.udp_port_is_peer_confirmed());
                assert_eq!(dht.bind_addr().unwrap(), socket);
                assert!(!permit.is_cancelled());
                firewall.udp_verified = true;
                writer.set_peer_confirmed_udp_port(53000);
            }
        }
        core.publish_p2p_binding(route(), None, false);
        assert!(!permit.is_cancelled());
        if cycle % 2 == 0 {
            core.publish_p2p_binding(None, None, false);
            assert!(core.admitted_ed2k_network().is_none());
            core.publish_p2p_binding(route(), None, false);
        } else {
            core.publish_observed_p2p_binding(route(), None, false, true);
        }
        assert!(permit.is_cancelled());
        assert!(dht.bind_addr().is_err());
        assert!(active.listener_task.as_ref().unwrap().0.is_cancelled());
        drop(runtime);
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(next) = core.ed2k_runtime.lock().await.as_ref()
                    && !Arc::ptr_eq(&next.nat, &nat)
                {
                    assert!(!next.server_control.is_enabled());
                    assert!(next.dht.is_running());
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("replacement peer runtime");
        assert!(
            previous_tasks
                .iter()
                .all(tokio::task::AbortHandle::is_finished),
            "old network task survived route cycle {cycle}"
        );
        retired_tasks += previous_tasks.len();
        peak_after_rebind = peak_after_rebind.max(metrics.num_alive_tasks());
        assert_eq!(
            dispatch.mark_dispatched(),
            Ed2kCallbackDispatchOutcome::Settled,
            "old callback survived route cycle {cycle}"
        );
        assert!(
            core.ed2k_transfers
                .try_reserve_inbound_buddy(endpoint)
                .is_some()
        );
        assert_eq!(
            Arc::strong_count(&nat),
            1,
            "leaked NAT owner after cycle {cycle}"
        );
        assert!(!Arc::ptr_eq(&old, &core.admitted_ed2k_network().unwrap()));
        assert_eq!(
            writer.set_fallback_public_ip(Ipv4Addr::new(192, 0, 2, 10)),
            emulebb_ed2k::reachability::ReachabilityUpdate::RejectedStale
        );
        assert!(Arc::ptr_eq(&core.instance_id, &instance));
    }
    stop.send_replace(true);
    monitor.await.unwrap();
    core.disconnect_ed2k().await.unwrap();
    core.drain_persistence().await.unwrap();
    let publisher = Arc::clone(&core.shared_catalog_publish_worker);
    drop(core);
    tokio::task::yield_now().await;
    let remaining = metrics.num_alive_tasks();
    let publisher_pending = publisher.load(Ordering::Acquire);
    // There is one coalescing catalog worker per core. Once the sockets
    // and storage are drained, let its debounce or offline retry elapse
    // without sleeping on a real clock or advancing time during network I/O.
    tokio::time::pause();
    tokio::time::timeout(Duration::from_secs(15), async {
        while publisher.load(Ordering::Acquire) || metrics.num_alive_tasks() != initial_tasks {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("catalog publisher and network tasks must retire after disconnect");
    let settled = metrics.num_alive_tasks();
    assert_eq!(settled, initial_tasks);
    eprintln!(
        "route replacements={CYCLES} retired_tasks={retired_tasks} initial_tasks={initial_tasks} \
         peak_after_rebind={peak_after_rebind} tasks_after_drain={remaining} \
         publisher_pending={publisher_pending} tasks_after_timers={settled}"
    );
}

#[tokio::test]
async fn vpn_guard_revokes_peer_only_runtime_before_waiting_for_its_lock() {
    let root = unique_runtime_dir("vpn-peer-only-revocation");
    let core = Arc::new(core_with_guarded_local_p2p(&root, false, false));
    core.connect_ed2k().await.unwrap();
    core.disconnect_ed2k_server().await.unwrap();
    let status = core.status().await;
    assert!(!status.ed2k.connected);
    assert!(!status.kad.running);

    let watch = {
        let core = Arc::clone(&core);
        tokio::spawn(async move { core.run_vpn_guard_p2p_revocations().await })
    };
    let runtime = core.ed2k_runtime.lock().await;
    let active = runtime.as_ref().unwrap();
    let old_dht = active.dht.clone();
    let addr = old_dht.bind_addr().unwrap();
    let writer = active.reachability.lock().writer();
    writer.set_fallback_public_ip(Ipv4Addr::new(8, 8, 8, 8));
    assert_eq!(
        core.ed2k_reachability.get(),
        Some(Ipv4Addr::new(8, 8, 8, 8))
    );

    core.update_vpn_guard_binding(false);
    // Check the revoked socket while holding the runtime lock. Rebinding an
    // ephemeral address would also depend on other tests and the OS allocator.
    let closed = old_dht.bind_addr().unwrap_err();
    let socket_error = std::error::Error::source(&closed)
        .and_then(std::error::Error::source)
        .and_then(|cause| cause.downcast_ref::<std::io::Error>());
    assert_eq!(
        socket_error.map(std::io::Error::kind),
        Some(std::io::ErrorKind::NotConnected),
        "{closed}"
    );
    assert!(old_dht.send_raw_datagram(addr, b"retired").await.is_err());
    assert!(core.ed2k_reachability.get().is_none());
    assert!(active.listener_task.as_ref().unwrap().0.is_cancelled());
    core.update_vpn_guard_binding(true);
    assert!(core.vpn_guard_status().startup_blocked);
    drop(runtime);

    tokio::time::timeout(Duration::from_secs(5), core.wait_for_vpn_guard_startup())
        .await
        .unwrap();
    assert_eq!(core.status().await.lifecycle.state, "running");
    assert!(core.ed2k_runtime.lock().await.is_none());
    watch.abort();
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn vpn_guard_rebootstraps_from_fresh_replies_after_twelve_hours_offline() {
    use emulebb_kad_routing::Contact;
    use tokio::net::UdpSocket;

    let root = unique_runtime_dir("vpn-kad-long-outage");
    // Configure the single fixture peer threshold before constructing the
    // core so the VPN replacement uses the same immutable startup settings.
    let core = Arc::new(guarded_local_p2p_with_settings(
        &root,
        false,
        true,
        |network| {
            network.kad_bootstrap_min_routing_contacts = 1;
        },
    ));
    // No first-run provider, imported seeds or configured addresses.
    core.metadata_store
        .replace_kad_routing_snapshot(0, true, &[])
        .unwrap();
    core.auto_connect_ed2k(core.initial_p2p_generation())
        .await
        .unwrap();
    let watch = tokio::spawn({
        let core = Arc::clone(&core);
        async move { core.run_vpn_guard_p2p_revocations().await }
    });
    let old = core.ed2k_runtime.lock().await.as_ref().unwrap().dht.clone();
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    let peer_id = NodeId::from_bytes([0x5c; 16]);
    // Use the clear v5 control to inspect both real requests independently.
    let mut contact = Contact::new(peer_id, Ipv4Addr::LOCALHOST, addr.port(), 4662, 5);
    contact.mark_alive();
    contact.verified = true;
    contact.created_at = std::time::SystemTime::now() - Duration::from_secs(13 * 3600);
    contact.last_seen = contact.created_at + Duration::from_secs(3600);
    contact.expires_at = Some(contact.last_seen + Duration::from_secs(90 * 60));
    contact.probe_type = 1;
    old.add_contact(contact).await.unwrap();

    core.update_vpn_guard_binding(false);
    assert!(old.bind_addr().is_err());
    tokio::time::timeout(Duration::from_secs(5), async {
        while core.ed2k_runtime.lock().await.is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Retirement clears the installed runtime before its final checkpoint.
        drop(core.ed2k_startup_serial.lock().await);
    })
    .await
    .expect("VPN loss should retire the original Kad socket");
    assert_eq!(
        core.metadata_store
            .load_kad_routing_snapshot()
            .unwrap()
            .contacts
            .len(),
        1
    );
    let mut buf = [0; 512];
    assert_eq!(
        socket.try_recv(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let started = std::time::Instant::now();
    core.update_vpn_guard_binding(true);
    let replacement = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(runtime) = core.ed2k_runtime.lock().await.as_ref() {
                break runtime.dht.clone();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("replace Kad only when the route is admitted");
    assert!(replacement.is_running());
    assert_eq!(
        core.admitted_ed2k_network()
            .unwrap()
            .kad_bootstrap_min_routing_contacts,
        1
    );
    assert_eq!(replacement.own_id(), old.own_id());
    assert!(replacement.routing_contacts().await.is_empty());
    assert!(replacement.known_peer_key(addr).is_none());

    // Observe the daemon's own two-second bootstrap task. The test never
    // triggers discovery, resume, import or a manual bootstrap request.
    tokio::time::timeout(Duration::from_secs(8), async {
        answer_bootstrap_and_self_lookup(&socket, &replacement, peer_id).await;
        while !replacement.is_bootstrapped() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("automatic bootstrap and self lookup before the next retry");
    let fresh = replacement.routing_contacts().await;
    assert_eq!(fresh.len(), 1);
    assert_eq!(fresh[0].id, peer_id);
    assert!(
        !fresh[0].verified,
        "clear reply cannot inherit the old verification"
    );
    eprintln!(
        "retained_routes=0 new_routes={} first_lookup_after_admission={:?}",
        fresh.len(),
        started.elapsed()
    );
    watch.abort();
    let _ = watch.await;
    core.disconnect_ed2k().await.unwrap();
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn vpn_guard_restores_requested_lanes_and_honors_stop_during_revocation() {
    let root = unique_runtime_dir("vpn-restore-requested-lanes");
    let core = Arc::new(core_with_guarded_local_p2p(&root, false, true));
    core.auto_connect_ed2k(core.initial_p2p_generation())
        .await
        .unwrap();
    let watch = tokio::spawn({
        let core = Arc::clone(&core);
        async move { core.run_vpn_guard_p2p_revocations().await }
    });

    let new_server = emulebb_metadata::MetadataServerCreate {
        address: "127.0.0.1".into(),
        port: 2,
        priority: "normal".into(),
        static_server: false,
        enabled: true,
    };
    for (server_enabled, kad_enabled) in [(true, true), (false, true), (false, false)] {
        let previous_nat = {
            let runtime = core.ed2k_runtime.lock().await;
            let runtime = runtime.as_ref().unwrap();
            assert!(runtime.dht.is_running());
            Arc::clone(&runtime.nat)
        };
        // Hold retirement at the common startup gate while the operator
        // disconnect races the already revoked runtime.
        let retirement = core.ed2k_startup_serial.lock().await;
        core.update_vpn_guard_binding(false);
        assert!(!core.status().await.kad.running);
        if !server_enabled {
            core.disconnect_ed2k_server().await.unwrap();
        }
        drop(retirement);
        tokio::time::timeout(Duration::from_secs(5), async {
            while core.ed2k_runtime.lock().await.is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("revoke the old peer runtime while the route stays blocked");
        let gate = Arc::new(crate::network_api::KadStartupGate {
            phase: crate::network_api::KadStartupPhase::BeforeAttach,
            ..Default::default()
        });
        *core.kad_startup_gate.lock().unwrap() = Some(Arc::clone(&gate));
        core.update_vpn_guard_binding(true);
        tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
            .await
            .expect("replacement reaches the publication boundary");
        if server_enabled {
            tokio::time::timeout(
                Duration::from_secs(5),
                core.create_server_resource(&new_server),
            )
            .await
            .expect("server edits can commit before the Kad handoff")
            .unwrap();
        }
        if !kad_enabled {
            tokio::time::timeout(Duration::from_secs(5), core.stop_kad())
                .await
                .expect("Kad can stop during replacement")
                .unwrap();
        }
        gate.release.notify_one();
        tokio::time::timeout(Duration::from_secs(5), async {
            while core.p2p_start_is_pending() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("settle the replacement after publication resumes");
        *core.kad_startup_gate.lock().unwrap() = None;
        let runtime = core.ed2k_runtime.lock().await;
        if kad_enabled {
            let runtime = runtime.as_ref().expect("requested Kad should recover");
            assert!(!Arc::ptr_eq(&runtime.nat, &previous_nat));
            assert_eq!(runtime.server_control.is_enabled(), server_enabled);
            assert!(runtime.dht.is_running());
            let plan = runtime.server_connect_plan.borrow();
            assert!(plan.mode().is_automatic());
            assert!(
                plan.config()
                    .server_entries
                    .iter()
                    .any(|entry| entry.port == new_server.port)
            );
        } else {
            assert!(runtime.is_none(), "both lanes stopped during recovery");
        }
    }

    watch.abort();
    let _ = watch.await;
    core.disconnect_ed2k().await.unwrap();
    core.drain_persistence().await.unwrap();
}

/// Install an attached loopback DHT without starting discovery or external traffic.
pub(crate) async fn install_checkpoint_fixture(
    core: &EmulebbCore,
    config: DhtConfig,
    server_task: JoinHandle<()>,
) {
    let owner = core
        .persistence_owner
        .owner(&core.metadata_store, &core.state)
        .unwrap();
    let id = owner.load_or_create_kad_node_id().await.unwrap();
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        node_id: emulebb_kad_proto::NodeId::from_bytes(*id.as_bytes()),
        ..config
    })
    .await
    .unwrap();
    owner.attach_kad(&dht).await.unwrap().commit();
    dht.add_contact(emulebb_kad_routing::Contact::new(
        emulebb_kad_proto::NodeId::from_bytes([78; 16]),
        Ipv4Addr::LOCALHOST,
        4672,
        4662,
        9,
    ))
    .await
    .unwrap();
    let (server_control, _rx) = ed2k_server_control_channel(true);
    let (search_handle, _search_rx) = new_ed2k_server_search_channel(1);
    *core.ed2k_runtime.lock().await = Some(Ed2kRuntime {
        buddy_registry: crate::BuddySocketRegistry::new(),
        local_endpoints: None,
        search_handle,
        server_state: Arc::new(RwLock::new(Ed2kServerState::default())),
        server_control,
        dht,
        callback_sessions: ed2k_callback_session_channel().0,
        kad_persistence_finished: false,
        kad_publish_cache_checkpoint: None,
        kad_firewall: Arc::new(Mutex::new(KadFirewallState::default())),
        reachability: Arc::new(parking_lot::Mutex::new(
            core.ed2k_reachability_authority.begin_runtime(),
        )),
        nat: Arc::new(NatManager::default()),
        shutdown: Arc::new(AtomicBool::new(false)),
        listener_task: None,
        vpn_registration: None,
        server_connect_plan: test_server_connect_plan_sender(),
        server_task,
        kad_firewall_recheck: None,
        tasks: Vec::new(),
    });
}

#[tokio::test]
async fn final_kad_capture_survives_timed_out_network_cleanup() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    // This fixture installs the existing real Kad runtime directly; it does
    // not launch STUN, server discovery, or bootstrap against default sources.
    // Server bootstrap intentionally rejects an empty list. An operator add
    // initializes that domain through the normal API without connecting.
    let server_listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let definition = emulebb_metadata::MetadataServerCreate {
        address: Ipv4Addr::LOCALHOST.to_string(),
        port: server_listener.local_addr().unwrap().port(),
        priority: "normal".into(),
        static_server: false,
        enabled: true,
    };
    core.create_server_resource(&definition).await.unwrap();
    core.import_server_resource(&emulebb_metadata::MetadataServerImport {
        address: definition.address,
        port: definition.port,
        name: Some("Local fixture".into()),
    })
    .await
    .unwrap();
    let initial_revision = core
        .metadata_store
        .replace_kad_routing_snapshot(0, true, &[])
        .unwrap()
        .unwrap();
    for domain in [
        emulebb_metadata::DiscoveryDomain::Servers,
        emulebb_metadata::DiscoveryDomain::Kad,
    ] {
        assert_eq!(
            core.metadata_store
                .discovery_initialization_status(domain)
                .unwrap(),
            emulebb_metadata::DiscoveryInitializationStatus::Initialized
        );
    }
    install_checkpoint_fixture(
        &core,
        DhtConfig::default(),
        tokio::spawn(std::future::pending()),
    )
    .await;
    // Hold only the reload execution gate. This proves shutdown scheduling
    // against owned reload work, not latency of an actual filesystem probe.
    let execution = core.shared_reload_gate.lock().await;
    core.reload_shared_directories_detached().await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while core.shared_reload_pending.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    core.begin_shutdown();
    core.stop_persistence_admission().unwrap();
    tokio::time::timeout(Duration::from_secs(5), core.finish_kad_persistence())
        .await
        .expect("final Kad capture must not wait for the held reload")
        .unwrap();
    let snapshot = core.metadata_store.load_kad_routing_snapshot().unwrap();
    assert_eq!(snapshot.revision, initial_revision + 1);
    assert_eq!(snapshot.contacts.len(), 1);
    assert_eq!(snapshot.contacts[0].node_id, [78; 16]);
    assert_eq!(snapshot.contacts[0].ip, u32::from(Ipv4Addr::LOCALHOST));
    assert!(
        core.ed2k_runtime
            .lock()
            .await
            .as_ref()
            .unwrap()
            .kad_persistence_finished
    );
    assert!(core.shared_reload_running.load(Ordering::Acquire));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), core.disconnect_ed2k())
            .await
            .is_err()
    );
    drop(execution);
    core.drain_persistence().await.unwrap();
    assert_eq!(
        core.metadata_store
            .load_kad_routing_snapshot()
            .unwrap()
            .contacts
            .len(),
        1
    );
}

#[tokio::test]
async fn network_kademlia_disabled_reports_kad_stopped_even_with_ed2k_runtime() {
    let transfer_root = unique_runtime_dir("emulebb-core-kad-disabled-runtime-status");
    let core = EmulebbCore::new(
        "test",
        test_index_with_settings(
            FileIndex::in_memory().unwrap(),
            serde_json::json!({"network": {"kadEnabled": false}}),
        ),
        &transfer_root,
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

    let status = core.status().await;

    assert!(!status.kad.running);
    assert!(!status.kad.connected);
    assert_eq!(status.kad.contact_count, None);
    shutdown.store(true, Ordering::SeqCst);
    let _ = core.disconnect_ed2k().await;
}
