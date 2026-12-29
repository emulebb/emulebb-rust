use super::*;

#[tokio::test]
async fn daemon_finalization_drains_owner_and_stops_network_after_snapshot_sql_failure() {
    check_kad_finalization(FinalKadState::ExpiredContact).await;
}

#[tokio::test]
async fn daemon_finalization_skips_unchanged_live_import_and_drains_owner() {
    check_kad_finalization(FinalKadState::CleanImport).await;
}

#[derive(Clone, Copy)]
enum FinalKadState {
    CleanImport,
    ExpiredContact,
}

async fn check_kad_finalization(case: FinalKadState) {
    let scratch = std::env::var_os("EMULEBB_RUST_TEST_SCRATCH")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            std::env::var_os("EMULEBB_WORKSPACE_OUTPUT_ROOT")
                .map(|root| PathBuf::from(root).join("tmp"))
                .unwrap_or_else(std::env::temp_dir)
                .join("emulebb-rust-tests")
        });
    assert!(scratch.is_absolute());
    fs::create_dir_all(&scratch).unwrap();
    let temporary = tempfile::Builder::new()
        .prefix("daemon-kad-finalization-")
        .tempdir_in(scratch)
        .unwrap();
    let root = temporary.path();
    let profile = profile_with_ed2k_network(root.to_path_buf(), Some(Ipv4Addr::LOCALHOST));
    let store = MetadataStore::open(profile.metadata_path()).unwrap();
    let mut network = profile
        .ed2k_network_config_from_interfaces(&store, &[iface("loopback", "127.0.0.1")])
        .unwrap()
        .unwrap();
    network.egress_route = emulebb_ed2k::networking::EgressRoute::DirectSystemRoute;
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
    network.p2p_bind_ip = None;
    network.p2p_bind_interface = None;
    network.kad_bind_addr = "127.0.0.1:0".parse().unwrap();
    network.listen_port = 0;
    network.nat_config.enabled = false;
    network.ed2k.server_endpoints = vec!["127.0.0.1:1".into()];
    let core = Arc::new(
        EmulebbCore::new_with_network(
            "test",
            FileIndex::from_metadata_store(store.clone()),
            root,
            Some(network),
        )
        .unwrap(),
    );
    prepare_kad_snapshot(case, &core, &store).await;
    let saved = store.load_kad_routing_snapshot().unwrap();
    assert_eq!(saved.contacts.len(), 1);
    let fault = rusqlite::Connection::open(profile.metadata_path()).unwrap();
    fault
        .execute_batch(
            "CREATE TRIGGER fail_kad_checkpoint BEFORE UPDATE ON kad_routing_revision
             BEGIN SELECT RAISE(ABORT, 'injected checkpoint failure'); END;",
        )
        .unwrap();
    let result = finalize_daemon(&core, None).await;
    match case {
        FinalKadState::CleanImport => result.unwrap(),
        FinalKadState::ExpiredContact => {
            let error = result.unwrap_err();
            let message = format!("{error:#}");
            assert!(
                message.contains("failed to persist final Kad state"),
                "{message}"
            );
            assert!(
                !message.contains("injected checkpoint failure"),
                "{message}"
            );
            assert!(matches!(
                error.downcast_ref::<emulebb_core::PersistenceError>(),
                Some(emulebb_core::PersistenceError::Storage(reason)) if reason == "database operation failed"
            ));
        }
    }
    let status = core.status().await.ed2k;
    assert!(!status.running);
    assert!(!status.connected);
    let trigger_count: i64 = fault
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='trigger' AND name='fail_kad_checkpoint'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(trigger_count, 1);
    assert!(matches!(
        core.kad_discovery_pending()
            .await
            .unwrap_err()
            .downcast_ref::<emulebb_core::PersistenceError>(),
        Some(emulebb_core::PersistenceError::Closing)
    ));
    drop(core);
    drop(store);
    fault
        .execute_batch("DROP TRIGGER fail_kad_checkpoint;")
        .unwrap();
    drop(fault);
    let reopened = MetadataStore::open(profile.metadata_path()).unwrap();
    assert_eq!(reopened.load_kad_routing_snapshot().unwrap(), saved);
}

async fn prepare_kad_snapshot(case: FinalKadState, core: &EmulebbCore, store: &MetadataStore) {
    let mut source = 0u32.to_le_bytes().to_vec();
    source.extend_from_slice(&1u32.to_le_bytes());
    source.extend_from_slice(&1u32.to_le_bytes());
    source.extend_from_slice(&[45; 16]);
    source.extend_from_slice(&u32::from_be_bytes([192, 0, 2, 45]).to_le_bytes());
    source.extend_from_slice(&4672u16.to_le_bytes());
    source.extend_from_slice(&4662u16.to_le_bytes());
    source.push(9);
    match case {
        FinalKadState::CleanImport => {
            core.connect_ed2k().await.unwrap();
            core.set_kad_running(false).await;
            assert_eq!(core.import_kad_nodes_bytes(source).await.unwrap(), 1);
            assert_eq!(core.kad_nodes().await.unwrap().len(), 1);
        }
        FinalKadState::ExpiredContact => {
            // WHY: a live import already committed its contacts. Restore an expired
            // contact instead so finalization really has a deletion to persist.
            assert_eq!(core.import_kad_nodes_bytes(source).await.unwrap(), 1);
            let mut snapshot = store.load_kad_routing_snapshot().unwrap();
            let contact = &mut snapshot.contacts[0];
            contact.created_at_seconds = 1;
            contact.last_seen_at_seconds = 1;
            contact.last_type_set_at_seconds = Some(1);
            contact.expires_at_seconds = Some(2);
            assert_eq!(
                store
                    .checkpoint_kad_routing_snapshot(snapshot.revision, &snapshot.contacts)
                    .unwrap(),
                Some(snapshot.revision + 1)
            );
            core.connect_ed2k().await.unwrap();
            core.set_kad_running(false).await;
            assert!(core.kad_nodes().await.unwrap().is_empty());
        }
    }
}
