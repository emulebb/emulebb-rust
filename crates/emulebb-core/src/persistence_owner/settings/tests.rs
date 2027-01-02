use super::*;
use crate::EmulebbCore;
use crate::persistence_owner::tests::wait_for_slots;
use emulebb_index::FileIndex;
use serde_json::json;
use std::time::Duration;

fn patch(revision: &str, set: serde_json::Value) -> SettingsPatch {
    serde_json::from_value(json!({"expectedRevision":revision,"set":set})).unwrap()
}
fn core() -> EmulebbCore {
    EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap()
}
fn file_core() -> (EmulebbCore, rusqlite::Connection) {
    let root = crate::unique_runtime_dir("settings-owner");
    let database = root.join("metadata.sqlite");
    let core = EmulebbCore::new(
        "test",
        FileIndex::open(&database).unwrap(),
        root.join("temp"),
    )
    .unwrap();
    (core, rusqlite::Connection::open(database).unwrap())
}

#[tokio::test]
async fn invalid_whole_candidate_changes_neither_saved_document_nor_runtime() {
    let core = core();
    let saved = core.metadata_store.load_app_settings().unwrap();
    let effective = core.effective_settings().await.unwrap();
    let error = core
        .update_settings(&patch(
            "1",
            json!({"network":{"nat":{"enabled":false}},"transfers":{"upload":{"baseSlots":0}}}),
        ))
        .await
        .err()
        .unwrap();
    assert!(matches!(
        error.downcast_ref::<SettingsMutationError>(),
        Some(SettingsMutationError::Invalid(_))
    ));
    assert_eq!(core.metadata_store.load_app_settings().unwrap(), saved);
    assert_eq!(core.effective_settings().await.unwrap(), effective);
}

#[tokio::test]
async fn loopback_dns_servers_are_rejected_before_publishing_settings() {
    let core = core();
    let saved = core.metadata_store.load_app_settings().unwrap();
    let effective = core.effective_settings().await.unwrap();
    let error = core
        .update_settings(&patch(
            "1",
            json!({"network":{"hostnameLookup":{"dnsServers":["127.0.0.11:53"]}}}),
        ))
        .await
        .err()
        .unwrap();
    let Some(SettingsMutationError::Invalid(SettingsError::Validation(issues))) =
        error.downcast_ref::<SettingsMutationError>()
    else {
        panic!("unexpected settings error: {error}");
    };
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].key.as_str(), "network.hostnameLookup.dnsServers");
    assert_eq!(core.metadata_store.load_app_settings().unwrap(), saved);
    assert_eq!(core.effective_settings().await.unwrap(), effective);
}

#[tokio::test]
async fn hostname_lookup_settings_retire_active_resolution_generations() {
    let core = core();
    assert!(core.hostname_lookup_context().is_none());
    core.update_settings(&patch(
        "1",
        json!({"network":{"hostnameLookup":{"enabled":true,"dnsServers":["192.0.2.53:53"]}}}),
    ))
    .await
    .unwrap();
    let first = core.hostname_lookup_context().unwrap();
    assert_eq!(first.dns_servers[0], "192.0.2.53:53".parse().unwrap());

    core.update_settings(&patch(
        "2",
        json!({"network":{"hostnameLookup":{"dnsServers":["198.51.100.53:53"]}}}),
    ))
    .await
    .unwrap();
    assert!(first.generation.is_cancelled());
    let second = core.hostname_lookup_context().unwrap();
    assert_eq!(second.dns_servers[0], "198.51.100.53:53".parse().unwrap());

    core.update_settings(&patch(
        "3",
        json!({"network":{"hostnameLookup":{"enabled":false}}}),
    ))
    .await
    .unwrap();
    assert!(second.generation.is_cancelled());
    assert!(core.hostname_lookup_context().is_none());
}

#[tokio::test]
async fn concurrent_same_revision_writers_commit_only_one_whole_candidate() {
    let core = core();
    let a = patch(
        "1",
        json!({"transfers":{"uploadLimitBytesPerSecond":1048576}}),
    );
    let b = patch(
        "1",
        json!({"transfers":{"downloadLimitBytesPerSecond":2097152}}),
    );
    let (a, b) = tokio::join!(core.update_settings(&a), core.update_settings(&b));
    let results = [a, b];
    assert_eq!(results.iter().filter(|v| v.is_ok()).count(), 1);
    let error = results.iter().find_map(|v| v.as_ref().err()).unwrap();
    assert!(
        matches!(error.downcast_ref::<SettingsMutationError>(),Some(SettingsMutationError::Conflict {actual}) if actual.get()==2)
    );
    let saved = core.metadata_store.load_app_settings().unwrap();
    assert_eq!(saved.revision.get(), 2);
    assert_eq!(
        core.effective_settings().await.unwrap(),
        saved.saved.values()
    );
}

#[tokio::test]
async fn final_kad_checkpoint_does_not_block_committed_runtime_settings() {
    use emulebb_kad_dht::{DhtConfig, RpcClassBudgetConfig, RpcWorkClass};
    use std::net::Ipv4Addr;

    let root = crate::unique_runtime_dir("settings-final-kad");
    let mut network =
        crate::tests::test_network_config_with_store(&root, Default::default(), Default::default());
    network.egress_route = emulebb_ed2k::networking::EgressRoute::DirectSystemRoute;
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.p2p_bind_ip = None;
    network.kad_bind_addr = "127.0.0.1:0".parse().unwrap();
    let core = EmulebbCore::new_with_network(
        "test",
        FileIndex::in_memory().unwrap(),
        &root,
        Some(network),
    )
    .unwrap();
    crate::tests::install_checkpoint_fixture(
        &core,
        DhtConfig {
            max_outbound_pps: 22,
            class_budgets: RpcClassBudgetConfig {
                publish_max_outbound_pps: 16,
                ..Default::default()
            },
            ..DhtConfig::default()
        },
        tokio::spawn(async {}),
    )
    .await;
    let owner = core
        .persistence_owner
        .owner(&core.metadata_store, &core.state)
        .unwrap();
    let gate = Arc::new(PublicationGate::default());
    *owner.publication_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let writer = {
        let core = core.clone();
        tokio::spawn(async move {
            let change = patch(
                "1",
                json!({
                    "sharing": {"kadBuddyMaxSlots": 0, "kadPublishMaxPacketsPerSecond": 2},
                    "network": {"hostnameLookup": {"enabled": true, "dnsServers": ["192.0.2.53:53"]}}
                }),
            );
            // Release the reply's byte lease independently of the checkpoint.
            core.update_settings(&change)
                .await
                .map(|reply| reply.value().revision().get())
        })
    };
    tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
        .await
        .expect("settings commit must reach the publication fence");

    // Stop after commit, start final persistence, then let the settings owner
    // apply its runtime changes. The checkpoint either queues behind that owner
    // or waits for its byte quota, depending on the target's type sizes.
    let checkpoint = core.finish_kad_persistence();
    tokio::pin!(checkpoint);
    tokio::select! {
        result = &mut checkpoint => panic!("unexpected early checkpoint: {result:?}"),
        () = wait_for_slots(&owner, 2) => {},
        () = owner.final_quota_wait.notified() => {},
    }
    *owner.publication_gate.lock().unwrap() = None;
    gate.release.notify_one();
    let (saved, finished) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(writer, checkpoint)
    })
    .await
    .expect("a final checkpoint cannot hold the runtime slot needed by a committed edit");
    assert_eq!(saved.unwrap().unwrap(), 2);
    finished.unwrap();
    assert!(core.hostname_lookup_context().is_some());
    assert_eq!(core.ed2k_transfers.kad_buddy_max_slots(), 0);
    {
        let slot = core.ed2k_runtime.lock().await;
        let runtime = slot.as_ref().unwrap();
        assert!(runtime.kad_persistence_finished);
        let rate = runtime
            .dht
            .rpc_observability()
            .work_classes
            .into_iter()
            .find(|row| row.class == RpcWorkClass::Publish)
            .unwrap()
            .max_outbound_pps;
        assert_eq!(rate, 2);
    }
    let snapshot = core.metadata_store.load_kad_routing_snapshot().unwrap();
    assert_eq!(snapshot.contacts.len(), 1);
    assert_eq!(snapshot.contacts[0].node_id, [78; 16]);
    core.disconnect_ed2k_after_persistence().await.unwrap();
    core.drain_persistence().await.unwrap();
}

#[tokio::test]
async fn caller_disconnect_after_commit_cannot_abandon_runtime_publication() {
    let core = core();
    let owner = core
        .persistence_owner
        .owner(&core.metadata_store, &core.state)
        .unwrap();
    let gate = Arc::new(PublicationGate::default());
    *owner.publication_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let writer = {
        let core = core.clone();
        tokio::spawn(async move {
            core.update_settings(&patch("1",json!({"transfers":{"uploadLimitBytesPerSecond":1048576,"downloadLimitBytesPerSecond":2097152}}))).await
        })
    };
    tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
        .await
        .unwrap();
    assert_eq!(
        core.metadata_store
            .load_app_settings()
            .unwrap()
            .revision
            .get(),
        2
    );
    assert_ne!(
        core.effective_settings()
            .await
            .unwrap()
            .transfers
            .upload_limit_bytes_per_second,
        1048576
    );
    writer.abort();
    assert!(writer.await.err().unwrap().is_cancelled());
    *owner.publication_gate.lock().unwrap() = None;
    gate.release.notify_one();
    let read = tokio::time::timeout(Duration::from_secs(5), core.settings())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.value().revision().get(), 2);
    assert_eq!(
        read.value()
            .data()
            .effective()
            .transfers
            .upload_limit_bytes_per_second,
        1048576
    );
    assert_eq!(
        core.ed2k_transfers
            .upload_queue_policy_snapshot()
            .await
            .upload_limit_bytes_per_sec,
        1048576
    );
    assert_eq!(
        core.ed2k_transfers.download_limit_bytes_per_sec().await,
        2097152
    );
    drop(read);
    wait_for_slots(&owner, 0).await;
}

#[cfg(feature = "persistence-qualification")]
#[tokio::test]
async fn unrelated_settings_patch_preserves_booked_download_pacing() {
    let core = core();
    let runtime = &core.ed2k_transfers;
    let initial_rate = runtime.download_limit_bytes_per_sec().await;
    assert!(initial_rate > 0);
    assert_ne!(runtime.source_supplement_cap(), 15);
    let now = std::time::Instant::now();
    assert_eq!(
        runtime
            .qualification_download_pacing_delay(initial_rate, now)
            .await,
        Duration::ZERO
    );

    let unrelated = core
        .update_settings(&patch("1", json!({"transfers":{"maxSourcesPerFile":20}})))
        .await
        .unwrap();
    assert_eq!(
        unrelated
            .value()
            .data()
            .effective()
            .transfers
            .max_sources_per_file,
        20
    );
    assert_eq!(runtime.source_supplement_cap(), 15);
    assert_eq!(runtime.download_limit_bytes_per_sec().await, initial_rate);
    assert_eq!(
        runtime
            .qualification_download_pacing_delay(initial_rate, now)
            .await,
        Duration::from_secs(1)
    );
    drop(unrelated);

    let new_rate = 1024;
    assert_ne!(initial_rate, new_rate);
    let changed = core
        .update_settings(&patch(
            "2",
            json!({"transfers":{"downloadLimitBytesPerSecond":new_rate}}),
        ))
        .await
        .unwrap();
    assert_eq!(
        changed
            .value()
            .data()
            .effective()
            .transfers
            .download_limit_bytes_per_second,
        new_rate
    );
    assert_eq!(runtime.download_limit_bytes_per_sec().await, new_rate);
    assert_eq!(
        runtime
            .qualification_download_pacing_delay(new_rate * 2, now)
            .await,
        Duration::ZERO
    );
    assert_eq!(
        runtime
            .qualification_download_pacing_delay(new_rate, now)
            .await,
        Duration::from_secs(2)
    );
}

#[tokio::test]
async fn live_source_limit_updates_the_active_supplementation_cap() {
    use crate::ed2k_sources::{
        should_query_kad_source_supplement, should_query_server_udp_source_supplement,
    };

    let core = core();
    assert_eq!(core.ed2k_transfers.source_supplement_cap(), 100);

    drop(
        core.update_settings(&patch("1", json!({"transfers":{"maxSourcesPerFile":20}})))
            .await
            .unwrap(),
    );
    let read = core.settings().await.unwrap();
    let values = read.value().data();
    assert_eq!(values.saved().values().transfers.max_sources_per_file, 20);
    assert_eq!(values.effective().transfers.max_sources_per_file, 20);
    assert!(values.application().pending_restart().is_empty());

    let cap = core.ed2k_transfers.source_supplement_cap();
    assert_eq!(cap, 15);
    assert!(should_query_server_udp_source_supplement(14, cap));
    assert!(should_query_kad_source_supplement(14, cap));
    assert!(!should_query_server_udp_source_supplement(15, cap));
    assert!(!should_query_kad_source_supplement(15, cap));
}

#[tokio::test]
async fn live_upload_credit_policy_matches_saved_and_effective_settings() {
    let core = core();
    let patch = patch(
        "1",
        json!({"transfers":{"upload":{"creditSystemEnabled":false}}}),
    );
    drop(core.update_settings(&patch).await.unwrap());
    let read = core.settings().await.unwrap();
    let values = read.value().data();
    assert!(
        !values
            .saved()
            .values()
            .transfers
            .upload
            .credit_system_enabled
    );
    assert!(!values.effective().transfers.upload.credit_system_enabled);
    assert!(values.application().pending_restart().is_empty());
    let policy = core.ed2k_transfers.upload_queue_policy_snapshot().await;
    assert!(!policy.credit_system_enabled);
}

#[tokio::test]
async fn incompatible_mixed_update_defers_every_change_until_explicit_update_or_restart() {
    let core = core();
    let before = core.effective_settings().await.unwrap();
    let updated=core.update_settings(&patch("1",json!({
        "network":{"connections":{"maxConnections":20,"maxNewConnectionsPerFiveSeconds":20,"maxHalfOpenConnections":5}},
        "transfers":{"uploadLimitBytesPerSecond":1048576}
    }))).await.unwrap();
    assert_eq!(updated.value().data().effective(), &before);
    assert_eq!(
        updated.value().data().application().pending_restart().len(),
        4
    );
    assert!(updated.value().data().application().failed().is_empty());
    drop(updated);
    assert_eq!(
        core.settings().await.unwrap().value().data().effective(),
        &before
    );
    assert_eq!(
        core.ed2k_transfers
            .upload_queue_policy_snapshot()
            .await
            .upload_limit_bytes_per_sec,
        before.transfers.upload_limit_bytes_per_second
    );
    let retry = core
        .update_settings(&patch(
            "2",
            json!({"network":{"connections":{"maxConnections":100}}}),
        ))
        .await
        .unwrap();
    assert_eq!(
        retry
            .value()
            .data()
            .effective()
            .network
            .connections
            .max_connections,
        100
    );
    assert_eq!(
        retry
            .value()
            .data()
            .effective()
            .network
            .connections
            .max_half_open_connections,
        50
    );
    assert_eq!(
        retry
            .value()
            .data()
            .effective()
            .transfers
            .upload_limit_bytes_per_second,
        1048576
    );
    let pending = retry.value().data().application().pending_restart();
    assert_eq!(
        pending.iter().map(|key| key.as_str()).collect::<Vec<_>>(),
        vec!["network.connections.maxHalfOpenConnections"]
    );
}

#[tokio::test]
async fn sql_rollback_preserves_runtime_and_allows_explicit_retry() {
    let (core, sql) = file_core();
    let before = core.effective_settings().await.unwrap();
    sql.execute_batch("CREATE TRIGGER synthetic_write_failure BEFORE UPDATE ON app_settings BEGIN SELECT RAISE(ABORT,'injected'); END;").unwrap();
    let change = patch(
        "1",
        json!({"transfers":{"downloadLimitBytesPerSecond":2097152}}),
    );
    assert!(core.update_settings(&change).await.is_err());
    assert_eq!(core.effective_settings().await.unwrap(), before);
    assert_eq!(
        core.metadata_store
            .load_app_settings()
            .unwrap()
            .revision
            .get(),
        1
    );
    sql.execute_batch("DROP TRIGGER synthetic_write_failure;")
        .unwrap();
    assert_eq!(
        core.update_settings(&change)
            .await
            .unwrap()
            .value()
            .revision()
            .get(),
        2
    );
}

#[tokio::test]
async fn nat_port_hints_retire_only_after_a_committed_scope_change() -> anyhow::Result<()> {
    use emulebb_metadata::{KadBuddyCandidate, NatHintTransport, NatPortHint};

    let (core, sql) = file_core();
    let store = &core.metadata_store;
    let owner = core.persistence_owner.owner(store, &core.state)?;
    let old = NatPortHint {
        transport: NatHintTransport::Tcp,
        scope: [1; 32],
        external_port: 41001,
        verified_at_s: 100,
    };
    core.update_settings(&patch("1", json!({"network":{"nickname":"Sample"}})))
        .await?;
    owner.save_nat_port_hints(&[old], false).await?;
    assert_eq!(store.load_nat_port_hints(100)?, [old]);
    let change = patch("2", json!({"network":{"p2p":{"tcpPort":4662}}}));
    sql.execute_batch(
        "CREATE TRIGGER deny_clear BEFORE DELETE ON nat_port_hints
         BEGIN SELECT RAISE(ABORT,'injected'); END;",
    )?;
    assert!(core.update_settings(&change).await.is_err());
    assert_eq!(store.load_nat_port_hints(100)?, [old]);
    sql.execute_batch("DROP TRIGGER deny_clear;")?;
    let renewed = NatPortHint {
        external_port: 41002,
        ..old
    };
    owner.save_nat_port_hints(&[renewed], false).await?;
    assert_eq!(store.load_nat_port_hints(100)?, [renewed]);

    // Both listener configurations allow automatic ports. Queue the old
    // listener's refresh behind the transaction that clears its scope.
    let (updated, delayed) = tokio::join!(
        biased;
        core.update_settings(&change),
        owner.save_nat_port_hints(std::slice::from_ref(&renewed), false),
    );
    assert_eq!(updated?.value().revision().get(), 3);
    delayed?;
    assert!(store.load_nat_port_hints(100)?.is_empty());
    core.update_settings(&patch("3", json!({"network":{"nickname":"Example"}})))
        .await?;
    core.stop_persistence_admission()?;
    owner.save_nat_port_hints(&[renewed], true).await?;
    assert!(store.load_nat_port_hints(100)?.is_empty());
    let buddy = KadBuddyCandidate {
        route_key: [3; 32],
        endpoint: "11.2.3.4:4672".parse()?,
        tcp_port: 4662,
        client_hash: [4; 16],
        verified_at_s: 100,
        retry_at_s: 0,
        unanswered: 0,
    };
    owner.finish_kad_buddy_candidates(&[buddy]).await?;
    assert_eq!(store.load_kad_buddy_candidates()?, [buddy]);
    core.drain_persistence().await?;

    let restarted = PersistenceOwner::start(store.clone(), Arc::clone(&core.state))?;
    let fresh = NatPortHint {
        scope: [2; 32],
        ..old
    };
    restarted.save_nat_port_hints(&[fresh], false).await?;
    assert_eq!(store.load_nat_port_hints(100)?, [fresh]);
    restarted.close_and_drain().await?;
    Ok(())
}

#[tokio::test]
async fn uncertain_sql_commit_stops_coherent_reads_and_further_mutation() {
    let (core, sql) = file_core();
    sql.execute_batch("CREATE TABLE synthetic_parent(id INTEGER PRIMARY KEY);
        CREATE TABLE synthetic_child(id INTEGER REFERENCES synthetic_parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER synthetic_commit_failure AFTER UPDATE ON app_settings BEGIN INSERT INTO synthetic_child VALUES(1); END;").unwrap();
    let change = patch(
        "1",
        json!({"transfers":{"downloadLimitBytesPerSecond":2097152}}),
    );
    let error = core.update_settings(&change).await.err().unwrap();
    assert!(matches!(
        error.downcast_ref::<PersistenceError>(),
        Some(PersistenceError::CommitUnknown)
    ));
    assert!(core.effective_settings().await.is_err());
    assert!(core.settings().await.is_err());
    assert!(core.update_settings(&change).await.is_err());
    assert_eq!(
        core.metadata_store
            .load_app_settings()
            .unwrap()
            .revision
            .get(),
        1
    );
}

#[tokio::test]
async fn revision_exhaustion_changes_neither_saved_values_nor_admitted_effective_values() {
    let (core, sql) = file_core();
    sql.execute("UPDATE app_settings SET revision=?1", [i64::MAX])
        .unwrap();
    let before = core.effective_settings().await.unwrap();
    let error = core
        .update_settings(&patch(
            &i64::MAX.to_string(),
            json!({"transfers":{"downloadLimitBytesPerSecond":2097152}}),
        ))
        .await
        .err()
        .unwrap();
    assert!(matches!(
        error.downcast_ref::<SettingsMutationError>(),
        Some(SettingsMutationError::RevisionExhausted)
    ));
    assert_eq!(
        core.metadata_store
            .load_app_settings()
            .unwrap()
            .revision
            .get(),
        i64::MAX
    );
    assert_eq!(core.effective_settings().await.unwrap(), before);
}
