use super::kad::{kad_charge, kad_import_charge, kad_runtime_charge, kad_scratch_tree_bound};
use super::tests::{kad_contact, setup, usage, wait_for_slots};

async fn import_kad(
    owner: &PersistenceOwner,
    bytes: &[u8],
    pending: bool,
) -> Result<Result<usize, String>, PersistenceError> {
    let mut ticket = owner.reserve_discovery_ingress(crate::NODES_DAT_MAX_BYTES)?;
    let bytes = bytes.to_vec();
    ticket.finish_preparation()?;
    owner.import_kad_owned(bytes, pending, ticket).await
}
use super::*;

async fn test_dht(owner: &PersistenceOwner) -> DhtNode {
    let id = owner.load_or_create_kad_node_id().await.unwrap();
    DhtNode::new(emulebb_kad_dht::DhtConfig {
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        node_id: emulebb_kad_proto::NodeId::from_bytes(*id.as_bytes()),
        ..Default::default()
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn final_kad_waits_for_cancelled_category_sql_and_reserved_probe_bytes() {
    let root = std::path::PathBuf::from(
        std::env::var_os("CARGO_TARGET_DIR").expect("CARGO_TARGET_DIR is required"),
    )
    .join("tmp")
    .join("category-kad-drain")
    .join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir_all(&root).unwrap();
    let category_path = root.join("category");
    let incoming = root.join("incoming");
    let uri = format!(
        "file:category-kad-{}?mode=memory&cache=shared",
        uuid::Uuid::new_v4()
    );
    let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE
        | rusqlite::OpenFlags::SQLITE_OPEN_CREATE
        | rusqlite::OpenFlags::SQLITE_OPEN_URI;
    let store =
        MetadataStore::from_connection(rusqlite::Connection::open_with_flags(&uri, flags).unwrap())
            .unwrap();
    let category = store
        .create_category(
            "Queued",
            None,
            Some(category_path.to_str().unwrap()),
            "",
            &incoming,
        )
        .unwrap();
    {
        let mut conn = rusqlite::Connection::open_with_flags(&uri, flags).unwrap();
        let tx = conn.transaction().unwrap();
        let root_native = emulebb_metadata::NativePath::from(category_path.as_path());
        let root_id: i64 = tx.query_row("SELECT r.id FROM shared_directory_roots r JOIN local_paths p ON p.id=r.path_id WHERE p.platform=?1 AND p.native_path=?2", rusqlite::params![emulebb_metadata::NativePath::platform(), root_native.storage_bytes()], |row| row.get(0)).unwrap();
        for index in 1..=129u8 {
            let hash = [index; 16];
            tx.execute("INSERT INTO known_files(ed2k_hash,size_bytes,display_name,first_seen_at_s,last_seen_at_s,updated_at_s) VALUES(?1,1,'sample',0,0,0)", [&hash[..]]).unwrap();
            let known_id = tx.last_insert_rowid();
            let path =
                emulebb_metadata::NativePath::from(category_path.join(format!("sample-{index}")));
            let display = path.display_path();
            tx.execute("INSERT INTO local_paths(display_path,native_path,search_key,sort_key,file_name_search_key,platform) VALUES(?1,?2,?1,?1,?1,?3)", rusqlite::params![display, path.storage_bytes(), emulebb_metadata::NativePath::platform()]).unwrap();
            let path_id = tx.last_insert_rowid();
            tx.execute("INSERT INTO local_file_instances(path_id,known_file_id,size_bytes,native_identity,verified_fingerprint,verified_at_s) VALUES(?1,?2,1,x'01',x'01',0)", rusqlite::params![path_id, known_id]).unwrap();
            tx.execute("INSERT INTO shared_file_memberships(root_id,path_id,known_file_id,relative_path,first_seen_at_s,last_seen_at_s) VALUES(?1,?2,?3,'sample',0,0)", rusqlite::params![root_id,path_id,known_id]).unwrap();
        }
        tx.commit().unwrap();
    }
    let state = Arc::new(Mutex::new(
        profile_state::load_core_state(&store, vec![]).unwrap(),
    ));
    let owner = PersistenceOwner::start(store.clone(), state).unwrap();
    let runtime = Arc::new(
        emulebb_ed2k::ed2k_transfer::Ed2kTransferRuntime::load_or_create_with_metadata(
            &root.join("transfers"),
            store.clone(),
        )
        .unwrap(),
    );
    let dht = test_dht(&owner).await;
    owner.attach_kad(&dht).await.unwrap().commit();
    wait_for_slots(&owner, 0).await;
    let (entered, entered_rx) = oneshot::channel();
    let (release, release_rx) = std::sync::mpsc::channel();
    *owner.category_page_gate.lock().unwrap() = Some((entered, release_rx));
    let deleting = {
        let owner = Arc::clone(&owner);
        let runtime = Arc::clone(&runtime);
        tokio::spawn(async move {
            owner
                .category(category::CategoryCommand::Delete {
                    id: category.id,
                    download_events: Arc::default(),
                    sharing: category::CategorySharingContext {
                        runtime,
                        incoming: Arc::new(incoming),
                        root_change: Arc::default(),
                        probe_sender: std::sync::Weak::new(),
                    },
                })
                .await
        })
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), entered_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(usage(&owner).1 + kad_runtime_charge().unwrap() > MAX_BYTES);
    let final_quota_wait = Arc::clone(&owner.final_quota_wait);
    let wait = final_quota_wait.notified();
    tokio::pin!(wait);
    wait.as_mut().enable();
    {
        let mut admission = owner.admission.lock().unwrap();
        admission.stopping = true;
        admission.cancel_ingress.cancel();
    }
    let final_kad = {
        let owner = Arc::clone(&owner);
        let dht = dht.clone();
        tokio::spawn(async move { owner.finish_kad(&dht).await })
    };
    tokio::time::timeout(std::time::Duration::from_secs(5), wait)
        .await
        .unwrap();
    assert!(!final_kad.is_finished());
    release.send(()).unwrap();
    assert!(matches!(
        deleting.await.unwrap(),
        Err(PersistenceError::CommittedPublicationFailed)
    ));
    final_kad.await.unwrap().unwrap();
    assert!(matches!(
        owner.close_and_drain().await,
        Err(PersistenceError::CommittedPublicationFailed)
    ));
    drop(runtime);
    drop(dht);
    drop(owner);
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(start_paused = true)]
async fn kad_runtime_checkpoints_only_changed_state_and_seals_on_finish() {
    let (store, _, owner) = setup();
    let dht = test_dht(&owner).await;
    owner.attach_kad(&dht).await.unwrap().commit();
    wait_for_slots(&owner, 0).await;
    dht.set_public_ip_for_udp_keys(Some("198.51.100.1".parse().unwrap()))
        .await;
    dht.register_peer_key("192.0.2.99:4672".parse().unwrap(), 19);
    owner.checkpoint_kad(&dht, false).await.unwrap();
    wait_for_slots(&owner, 0).await;
    assert_eq!(store.load_kad_routing_snapshot().unwrap().revision, 0);
    let peer = emulebb_kad_routing::Contact::new(
        emulebb_kad_proto::NodeId::from_bytes([8; 16]),
        "192.0.2.8".parse().unwrap(),
        4672,
        4662,
        9,
    );
    dht.add_contact(peer.clone()).await.unwrap();
    let start = tokio::time::Instant::now();
    let mut interval = crate::network_api::kad_checkpoint_interval().await;
    let period = std::time::Duration::from_secs(15 * 60);
    assert_eq!(interval.tick().await, start + period);
    owner.checkpoint_kad(&dht, false).await.unwrap();
    wait_for_slots(&owner, 0).await;
    let saved = store.load_kad_routing_snapshot().unwrap();
    assert_eq!(saved.revision, 1);
    assert_eq!(saved.contacts.len(), 1);
    assert_eq!(
        saved.initialization,
        emulebb_metadata::DiscoveryInitializationStatus::Pending
    );
    assert_eq!(interval.tick().await, start + 2 * period);
    owner.checkpoint_kad(&dht, false).await.unwrap();
    wait_for_slots(&owner, 0).await;
    assert_eq!(store.load_kad_routing_snapshot().unwrap(), saved);
    owner.finish_kad(&dht).await.unwrap();
    assert_eq!(
        store.load_kad_routing_snapshot().unwrap().initialization,
        emulebb_metadata::DiscoveryInitializationStatus::Pending
    );
    assert!(
        dht.add_contact(emulebb_kad_routing::Contact::new(
            emulebb_kad_proto::NodeId::from_bytes([9; 16]),
            "192.0.2.9".parse().unwrap(),
            4672,
            4662,
            9
        ))
        .await
        .is_err()
    );
    owner.finish_kad(&dht).await.unwrap();
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn abandoned_attach_releases_runtime_for_the_next_start() {
    let (_, _, owner) = setup();
    let first = test_dht(&owner).await;
    let guard = owner.attach_kad(&first).await.unwrap();
    drop(guard);
    let next = test_dht(&owner).await;
    owner.attach_kad(&next).await.unwrap().commit();
    wait_for_slots(&owner, 0).await;
    owner.finish_kad(&next).await.unwrap();
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn retired_runtime_cannot_checkpoint_over_replacement() {
    let (store, _, owner) = setup();
    let first = test_dht(&owner).await;
    owner.attach_kad(&first).await.unwrap().commit();
    wait_for_slots(&owner, 0).await;
    owner.finish_kad(&first).await.unwrap();
    let second = test_dht(&owner).await;
    owner.attach_kad(&second).await.unwrap().commit();
    wait_for_slots(&owner, 0).await;
    assert!(matches!(
        owner.checkpoint_kad(&first, false).await,
        Err(PersistenceError::Closing)
    ));
    assert_eq!(store.load_kad_routing_snapshot().unwrap().revision, 0);
    owner.finish_kad(&second).await.unwrap();
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn shutdown_closes_regular_admission_but_allows_final_kad_snapshot() {
    let (store, _, owner) = setup();
    let dht = test_dht(&owner).await;
    owner.attach_kad(&dht).await.unwrap().commit();
    wait_for_slots(&owner, 0).await;
    dht.add_contact(emulebb_kad_routing::Contact::new(
        emulebb_kad_proto::NodeId::from_bytes([31; 16]),
        "192.0.2.31".parse().unwrap(),
        4672,
        4662,
        9,
    ))
    .await
    .unwrap();
    owner.admission.lock().unwrap().stopping = true;
    assert!(matches!(
        owner.add("44".repeat(16), "sample".into()).await,
        Err(PersistenceError::Closing)
    ));
    owner.finish_kad(&dht).await.unwrap();
    assert_eq!(store.load_kad_routing_snapshot().unwrap().contacts.len(), 1);
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn cancelled_final_snapshot_remains_queued_and_drains() {
    let (store, state, owner) = setup();
    let dht = test_dht(&owner).await;
    owner.attach_kad(&dht).await.unwrap().commit();
    wait_for_slots(&owner, 0).await;
    let held = state.lock().await;
    let friend = {
        let owner = Arc::clone(&owner);
        tokio::spawn(async move { owner.add("44".repeat(16), "sample".into()).await })
    };
    wait_for_slots(&owner, 1).await;
    let finish = {
        let owner = Arc::clone(&owner);
        let dht = dht.clone();
        tokio::spawn(async move { owner.finish_kad(&dht).await })
    };
    wait_for_slots(&owner, 2).await;
    finish.abort();
    let _ = finish.await;
    dht.add_contact(emulebb_kad_routing::Contact::new(
        emulebb_kad_proto::NodeId::from_bytes([32; 16]),
        "192.0.2.32".parse().unwrap(),
        4672,
        4662,
        9,
    ))
    .await
    .unwrap();
    drop(held);
    friend.await.unwrap().unwrap();
    owner.close_and_drain().await.unwrap();
    assert_eq!(store.load_kad_routing_snapshot().unwrap().contacts.len(), 1);
}

#[tokio::test]
async fn final_snapshot_waits_for_ingress_reservations_and_then_drains() {
    let (store, _, owner) = setup();
    let dht = test_dht(&owner).await;
    owner.attach_kad(&dht).await.unwrap().commit();
    wait_for_slots(&owner, 0).await;
    dht.add_contact(emulebb_kad_routing::Contact::new(
        emulebb_kad_proto::NodeId::from_bytes([33; 16]),
        "192.0.2.33".parse().unwrap(),
        4672,
        4662,
        9,
    ))
    .await
    .unwrap();
    let mut tickets = Vec::new();
    while let Ok(ticket) = owner.reserve_discovery_ingress(crate::NODES_DAT_MAX_BYTES) {
        tickets.push(ticket);
    }
    assert!(!tickets.is_empty());
    let waiters: Vec<_> = tickets
        .into_iter()
        .map(|ticket| {
            tokio::spawn(async move {
                ticket.cancelled().await;
                drop(ticket);
            })
        })
        .collect();
    let finish = {
        let owner = Arc::clone(&owner);
        let dht = dht.clone();
        tokio::spawn(async move { owner.finish_kad(&dht).await })
    };
    tokio::task::yield_now().await;
    assert!(!finish.is_finished());
    {
        let mut admission = owner.admission.lock().unwrap();
        admission.stopping = true;
        admission.cancel_ingress.cancel();
    }
    for waiter in waiters {
        waiter.await.unwrap();
    }
    tokio::time::timeout(std::time::Duration::from_secs(5), finish)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(store.load_kad_routing_snapshot().unwrap().contacts.len(), 1);
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn final_snapshot_survives_cancelled_caller_and_last_owner_drop() {
    use emulebb_metadata::ProfileLeaseGuard;
    use std::{
        fs::{self, OpenOptions, TryLockError},
        path::PathBuf,
        time::Duration,
    };
    let root = PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").unwrap())
        .join("tmp/persistence-owner-tests")
        .join(uuid::Uuid::new_v4().to_string());
    fs::create_dir_all(&root).unwrap();
    let lock = || {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(root.join(".emulebb-profile.lock"))
            .unwrap()
    };
    let lease = Arc::new(ProfileLeaseGuard::try_lock(lock()).unwrap());
    let path = root.join("metadata.db");
    let store = MetadataStore::open_with_profile_lease(&path, Arc::clone(&lease)).unwrap();
    let state = Arc::new(Mutex::new(
        profile_state::load_core_state(&store, vec![]).unwrap(),
    ));
    let owner = PersistenceOwner::start(store.clone(), Arc::clone(&state)).unwrap();
    let dht = test_dht(&owner).await;
    owner.attach_kad(&dht).await.unwrap().commit();
    wait_for_slots(&owner, 0).await;
    dht.add_contact(emulebb_kad_routing::Contact::new(
        emulebb_kad_proto::NodeId::from_bytes([34; 16]),
        "192.0.2.34".parse().unwrap(),
        4672,
        4662,
        9,
    ))
    .await
    .unwrap();
    let held = state.lock().await;
    let friend = {
        let owner = Arc::clone(&owner);
        tokio::spawn(async move { owner.add("44".repeat(16), "sample".into()).await })
    };
    wait_for_slots(&owner, 1).await;
    let finish = {
        let owner = Arc::clone(&owner);
        let dht = dht.clone();
        tokio::spawn(async move { owner.finish_kad(&dht).await })
    };
    wait_for_slots(&owner, 2).await;
    finish.abort();
    let _ = finish.await;
    friend.abort();
    let _ = friend.await;
    drop(owner);
    drop(store);
    drop(lease);
    drop(held);
    drop(state);
    drop(dht);
    let next = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ProfileLeaseGuard::try_lock(lock()) {
                Ok(lease) => break lease,
                Err(TryLockError::WouldBlock) => {
                    tokio::time::sleep(Duration::from_millis(10)).await
                }
                Err(error) => panic!("unexpected lock error: {error:?}"),
            }
        }
    })
    .await
    .unwrap();
    let reopened = MetadataStore::open_with_profile_lease(&path, Arc::new(next)).unwrap();
    assert_eq!(
        reopened.load_kad_routing_snapshot().unwrap().contacts.len(),
        1
    );
    drop(reopened);
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn a_second_loss_before_bootstrap_keeps_ephemeral_hints_until_profile_replacement() {
    use emulebb_kad_dht::DhtError;
    use emulebb_kad_proto::{KadPacket, NodeId};
    use std::time::{Duration, SystemTime};
    let (store, _, owner) = setup();
    let first = test_dht(&owner).await;
    owner.attach_kad(&first).await.unwrap().commit();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let remote = peer.local_addr().unwrap();
    let mut contact = emulebb_kad_routing::Contact::new(
        NodeId::from_bytes([9; 16]),
        std::net::Ipv4Addr::LOCALHOST,
        remote.port(),
        4662,
        9,
    );
    contact.mark_alive();
    contact.verified = true;
    contact.created_at = SystemTime::now() - Duration::from_secs(4 * 3600);
    contact.last_seen = contact.created_at + Duration::from_secs(3600);
    contact.probe_type = 1;
    contact.expires_at = Some(contact.last_seen + Duration::from_secs(90 * 60));
    first.add_contact(contact).await.unwrap();
    owner.finish_kad(&first).await.unwrap();
    let expired = store.load_kad_routing_snapshot().unwrap();
    assert_eq!(expired.contacts.len(), 1);
    let second = test_dht(&owner).await;
    owner.attach_kad(&second).await.unwrap().commit();
    assert!(second.routing_contacts().await.is_empty());
    owner.finish_kad(&second).await.unwrap();
    let empty = store.load_kad_routing_snapshot().unwrap();
    assert!(empty.contacts.is_empty());
    let third = test_dht(&owner).await;
    owner.attach_kad(&third).await.unwrap().commit();
    assert!(third.routing_contacts().await.is_empty());
    {
        let bootstrap = third.bootstrap();
        let mut buf = [0; 512];
        tokio::select! {
            result = bootstrap => panic!("bootstrap ended before send {result:?}"),
            packet = peer.recv_from(&mut buf) => {
                let (n,from) = packet.unwrap();
                assert_eq!(from,third.bind_addr().unwrap());
                assert!(matches!(KadPacket::decode(&buf[..n]).unwrap(),KadPacket::BootstrapReq));
            }
        }
    }
    // Learning just one unrelated route before another drop must not
    // strand the next replacement with only that one unproven address.
    let mut live = emulebb_kad_routing::Contact::new(
        NodeId::from_bytes([7; 16]),
        "192.0.2.77".parse().unwrap(),
        4672,
        4662,
        9,
    );
    live.mark_alive();
    third.add_contact(live).await.unwrap();
    owner.finish_kad(&third).await.unwrap();
    let partial = test_dht(&owner).await;
    owner.attach_kad(&partial).await.unwrap().commit();
    assert_eq!(partial.routing_contacts().await.len(), 1);
    assert!(partial.pending_recovery_seeds() != Default::default());
    owner.finish_kad(&partial).await.unwrap();
    let current = store.load_kad_routing_snapshot().unwrap();
    store
        .replace_kad_routing_snapshot(current.revision, true, &expired.contacts)
        .unwrap();
    let fourth = test_dht(&owner).await;
    owner.attach_kad(&fourth).await.unwrap().commit();
    assert!(fourth.routing_contacts().await.is_empty());
    assert!(matches!(
        fourth.bootstrap().await,
        Err(DhtError::NoBootstrapNodes)
    ));
    owner.finish_kad(&fourth).await.unwrap();
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn kad_seed_and_url_imports_commit_before_shutdown_and_survive_restart() {
    use crate::tests::discovery_fixture::{Reply, server};
    use emulebb_kad_dht::bootstrap::{BootstrapContact, encode_nodes_dat};
    use emulebb_kad_proto::{KadUdpKey, NodeId};
    use std::{fs, net::Ipv4Addr};

    let root = crate::rust_test_tmp_root().join(uuid::Uuid::new_v4().to_string());
    fs::create_dir_all(root.parent().unwrap()).unwrap();
    fs::create_dir(&root).unwrap();
    let path = root.join("metadata.sqlite");
    let nodes = root.join("nodes.dat");
    let servers = root.join("server.met");
    let untouched = || {
        assert!(!nodes.try_exists().unwrap());
        assert!(!servers.try_exists().unwrap());
    };
    let mut network =
        crate::tests::test_network_config_with_store(&root, Default::default(), Default::default());
    network.egress_route = emulebb_ed2k::networking::EgressRoute::DirectSystemRoute;
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
    network.bind_ip = Ipv4Addr::LOCALHOST;
    network.p2p_bind_ip = None;
    let core = crate::EmulebbCore::new_with_network(
        "test",
        crate::FileIndex::open(&path).unwrap(),
        &root,
        Some(network),
    )
    .unwrap();
    let owner = core
        .persistence_owner
        .owner(&core.metadata_store, &core.state)
        .unwrap();
    let identity = owner.load_or_create_kad_node_id().await.unwrap();
    let binding = Some(Ipv4Addr::new(198, 51, 100, 17));
    let ips = [
        Ipv4Addr::new(192, 0, 2, 7),
        Ipv4Addr::new(198, 51, 100, 7),
        Ipv4Addr::new(203, 0, 113, 7),
    ];
    let document = |n: u8| {
        let mut id = [n; 16];
        id[3] = 255 - n;
        encode_nodes_dat(&[BootstrapContact {
            node_id: NodeId::from_bytes(id),
            ip: ips[usize::from(n - 1)],
            udp_port: 4672,
            tcp_port: 4662,
            version: 9,
            udp_key: KadUdpKey::new(0x1234_0000 + u32::from(n)),
            udp_key_ip: binding,
            verified: true,
        }])
        .unwrap()
    };
    let reader = MetadataStore::open(&path).unwrap();
    assert_eq!(
        import_kad(&owner, &document(1), true)
            .await
            .unwrap()
            .unwrap(),
        1
    );
    assert!(!core.kad_discovery_pending().await.unwrap());
    untouched();
    let source = server(vec![Reply::body(&document(2)), Reply::body(&document(3))]).await;
    assert!(core.import_kad_nodes_url(&source.url).await.unwrap());
    let stopped = reader.load_kad_routing_snapshot().unwrap();
    assert_eq!(stopped.revision, 2);
    assert_eq!(stopped.contacts.len(), 2);
    untouched();

    let dht = test_dht(&owner).await;
    dht.set_public_ip_for_udp_keys(binding).await;
    owner.attach_kad(&dht).await.unwrap().commit();
    wait_for_slots(&owner, 0).await;
    dht.set_running(true);
    assert!(dht.is_running());
    assert!(core.import_kad_nodes_url(&source.url).await.unwrap());
    let saved = reader.load_kad_routing_snapshot().unwrap();
    assert_eq!(saved.revision, 3);
    assert_eq!(saved.contacts.len(), 3);
    assert_eq!(&saved.contacts[..2], stopped.contacts.as_slice());
    for (n, row) in (1u8..=3).zip(&saved.contacts) {
        let mut id = [n; 16];
        id[3] = 255 - n;
        assert_eq!(row.node_id, id);
        assert_eq!(row.ip, u32::from(ips[usize::from(n - 1)]));
        assert_eq!((row.udp_port, row.tcp_port, row.version), (4672, 4662, 9));
        assert_eq!(row.udp_key, 0x1234_0000 + u32::from(n));
        assert_eq!(row.udp_key_ip, binding.map(u32::from));
        assert!(row.verified);
    }
    assert_eq!(dht.routing_contacts().await.len(), 3);
    untouched();
    owner.checkpoint_kad(&dht, false).await.unwrap();
    assert_eq!(reader.load_kad_routing_snapshot().unwrap(), saved);
    untouched();
    for file in [&nodes, &servers] {
        fs::write(file, b"operator input").unwrap();
    }
    dht.register_peer_key("203.0.113.7:4672".parse().unwrap(), 42);
    owner.checkpoint_kad(&dht, false).await.unwrap();
    let mut expected = saved;
    expected.revision += 1;
    expected.contacts[2].udp_key = 42;
    assert_eq!(reader.load_kad_routing_snapshot().unwrap(), expected);
    owner.finish_kad(&dht).await.unwrap();
    core.drain_persistence().await.unwrap();
    drop((reader, dht, owner, core));
    for file in [&nodes, &servers] {
        assert_eq!(fs::read(file).unwrap(), b"operator input");
    }

    let reopened = MetadataStore::open(&path).unwrap();
    assert_eq!(reopened.load_or_create_kad_node_id().unwrap(), identity);
    assert_eq!(reopened.load_kad_routing_snapshot().unwrap(), expected);
    drop(reopened);
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn attached_runtime_restores_all_saved_fields_and_bound_key() {
    let (store, _, owner) = setup();
    let record = kad_contact(42);
    store
        .replace_kad_routing_snapshot(0, true, std::slice::from_ref(&record))
        .unwrap();
    let dht = test_dht(&owner).await;
    dht.set_public_ip_for_udp_keys(Some(std::net::Ipv4Addr::from(record.udp_key_ip.unwrap())))
        .await;
    owner.attach_kad(&dht).await.unwrap().commit();
    wait_for_slots(&owner, 0).await;
    let (_, captured) = dht.capture_routing_bundle().await.unwrap();
    assert_eq!(captured.len(), 1);
    assert_eq!(kad_persistence::to_metadata(&captured[0]), record);
    owner.finish_kad(&dht).await.unwrap();
    assert_eq!(store.load_kad_routing_snapshot().unwrap().revision, 1);
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn queued_checkpoint_then_import_preserves_both_sources() {
    let (store, state, owner) = setup();
    let dht = test_dht(&owner).await;
    owner.attach_kad(&dht).await.unwrap().commit();
    wait_for_slots(&owner, 0).await;
    let live = emulebb_kad_routing::Contact::new(
        emulebb_kad_proto::NodeId::from_bytes([41; 16]),
        "192.0.2.41".parse().unwrap(),
        4672,
        4662,
        9,
    );
    dht.add_contact(live).await.unwrap();
    let held = state.lock().await;
    let friend = {
        let owner = Arc::clone(&owner);
        tokio::spawn(async move { owner.add("44".repeat(16), "sample".into()).await })
    };
    wait_for_slots(&owner, 1).await;
    let checkpoint = {
        let owner = Arc::clone(&owner);
        let dht = dht.clone();
        tokio::spawn(async move { owner.checkpoint_kad(&dht, false).await })
    };
    wait_for_slots(&owner, 2).await;
    let mut bytes = 1u32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[42; 16]);
    bytes.extend_from_slice(&u32::from_be_bytes([192, 0, 3, 42]).to_le_bytes());
    bytes.extend_from_slice(&4672u16.to_le_bytes());
    bytes.extend_from_slice(&4662u16.to_le_bytes());
    bytes.push(0);
    assert!(matches!(
        import_kad(&owner, &bytes, false).await,
        Err(PersistenceError::Busy)
    ));
    drop(held);
    friend.await.unwrap().unwrap();
    checkpoint.await.unwrap().unwrap();
    wait_for_slots(&owner, 0).await;
    assert_eq!(import_kad(&owner, &bytes, false).await.unwrap().unwrap(), 1);
    let saved = store.load_kad_routing_snapshot().unwrap();
    assert_eq!(saved.contacts.len(), 2);
    assert_eq!(saved.revision, 2);
    owner.finish_kad(&dht).await.unwrap();
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn live_changes_during_import_are_not_overwritten_or_marked_clean() {
    use std::{fs, path::PathBuf, time::Duration};
    let root = PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").unwrap())
        .join("tmp/persistence-owner-tests")
        .join(uuid::Uuid::new_v4().to_string());
    fs::create_dir_all(&root).unwrap();
    let path = root.join("metadata.db");
    let store = MetadataStore::open(&path).unwrap();
    let state = Arc::new(Mutex::new(
        profile_state::load_core_state(&store, vec![]).unwrap(),
    ));
    let owner = PersistenceOwner::start(store.clone(), state).unwrap();
    let dht = test_dht(&owner).await;
    dht.set_public_ip_for_udp_keys(Some("198.51.100.10".parse().unwrap()))
        .await;
    owner.attach_kad(&dht).await.unwrap().commit();
    wait_for_slots(&owner, 0).await;
    let mut old = emulebb_kad_routing::Contact::new(
        emulebb_kad_proto::NodeId::from_bytes([51; 16]),
        "192.0.2.51".parse().unwrap(),
        4672,
        4662,
        9,
    );
    old.mark_dead();
    old.expires_at = Some(std::time::SystemTime::now() + Duration::from_secs(2));
    dht.add_contact(old).await.unwrap();
    let blocker = rusqlite::Connection::open(&path).unwrap();
    blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
    let mut bytes = 1u32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[52; 16]);
    bytes.extend_from_slice(&u32::from_be_bytes([192, 0, 3, 52]).to_le_bytes());
    bytes.extend_from_slice(&4672u16.to_le_bytes());
    bytes.extend_from_slice(&4662u16.to_le_bytes());
    bytes.push(0);
    let mut ticket = owner
        .reserve_discovery_ingress(crate::NODES_DAT_MAX_BYTES)
        .unwrap();
    ticket.finish_preparation().unwrap();
    let import = {
        let owner = Arc::clone(&owner);
        tokio::spawn(async move { owner.import_kad_owned(bytes, false, ticket).await })
    };
    tokio::time::timeout(Duration::from_secs(5), owner.worker_started.notified())
        .await
        .unwrap();
    assert!(usage(&owner).1 >= kad_import_charge().unwrap());
    let fresh = emulebb_kad_routing::Contact::new(
        emulebb_kad_proto::NodeId::from_bytes([53; 16]),
        "192.0.4.53".parse().unwrap(),
        4672,
        4662,
        9,
    );
    dht.add_contact(fresh).await.unwrap();
    dht.register_peer_key("192.0.4.53:4672".parse().unwrap(), 0x55);
    tokio::time::sleep(Duration::from_millis(2200)).await;
    dht.routing_small_timer_maintenance().await;
    blocker.execute_batch("ROLLBACK").unwrap();
    drop(blocker);
    assert_eq!(import.await.unwrap().unwrap().unwrap(), 1);
    assert!(
        store
            .load_kad_routing_snapshot()
            .unwrap()
            .contacts
            .iter()
            .any(|c| c.node_id == [51; 16])
    );
    let live = dht.capture_routing_snapshot().await.unwrap();
    assert!(
        !live
            .iter()
            .any(|c| c.node_id == emulebb_kad_proto::NodeId::from_bytes([51; 16]))
    );
    assert!(
        live.iter()
            .any(|c| c.node_id == emulebb_kad_proto::NodeId::from_bytes([52; 16]))
    );
    assert!(live.iter().any(
        |c| c.node_id == emulebb_kad_proto::NodeId::from_bytes([53; 16])
            && c.udp_key.value() == 0x55
    ));
    owner.checkpoint_kad(&dht, false).await.unwrap();
    wait_for_slots(&owner, 0).await;
    let saved = store.load_kad_routing_snapshot().unwrap();
    assert!(!saved.contacts.iter().any(|c| c.node_id == [51; 16]));
    assert!(
        saved
            .contacts
            .iter()
            .any(|c| c.node_id == [53; 16] && c.udp_key == 0x55)
    );
    owner.finish_kad(&dht).await.unwrap();
    owner.close_and_drain().await.unwrap();
    drop(dht);
    drop(owner);
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn kad_full_runtime_and_import_reservations_fit_the_shared_budget() {
    let baseline =
        KAD_RESERVED_CAPACITY * std::mem::size_of::<emulebb_kad_dht::RoutingKeyProjection>();
    assert!(kad_runtime_charge().unwrap() + baseline <= MAX_BYTES);
    assert!(
        kad_runtime_charge().unwrap() + baseline + super::category::CATEGORY_PROBE_BYTES
            <= MAX_BYTES
    );
    assert!(kad_import_charge().unwrap() + baseline <= MAX_BYTES);
    let live_delta = KAD_RESERVED_CAPACITY * std::mem::size_of::<RoutingSnapshotContact>()
        + 2 * KAD_RESERVED_CAPACITY * (std::mem::size_of::<emulebb_kad_proto::NodeId>() + 1);
    assert!(kad_import_charge().unwrap() - crate::NODES_DAT_MAX_BYTES >= live_delta);
    assert!(
        std::mem::size_of::<KadRoutingContact>() * KAD_ROUTING_MAX_CONTACTS
            <= kad_charge().unwrap()
    );
    let mut table = emulebb_kad_routing::RoutingTable::new(emulebb_kad_proto::NodeId::ZERO);
    for i in 1..=12_000u32 {
        let mut id = [0; 16];
        id[..4].copy_from_slice(&i.wrapping_mul(2_654_435_761).to_be_bytes());
        let ip = std::net::Ipv4Addr::from(i.wrapping_mul(256) + 1);
        let contact = emulebb_kad_routing::Contact::new(
            emulebb_kad_proto::NodeId::from_bytes(id),
            ip,
            4672,
            4662,
            9,
        );
        let _ = table.add_contact(contact);
    }
    assert!(table.owned_bytes() <= kad_scratch_tree_bound().unwrap());
}

#[tokio::test]
async fn kad_import_preserves_valid_records_before_a_truncated_tail() {
    let (store, _, owner) = setup();
    let count = ((crate::NODES_DAT_MAX_BYTES - 4) / 25) as u32;
    let mut bytes = count.to_le_bytes().to_vec();
    for _ in 0..count {
        bytes.extend_from_slice(&[4; 16]);
        bytes.extend_from_slice(&u32::from_be_bytes([192, 0, 2, 4]).to_le_bytes());
        bytes.extend_from_slice(&4672u16.to_le_bytes());
        bytes.extend_from_slice(&4662u16.to_le_bytes());
        bytes.push(0);
    }
    assert_eq!(
        import_kad(&owner, &bytes[..bytes.len() - 1], true)
            .await
            .unwrap()
            .unwrap(),
        1
    );
    let saved = store.load_kad_routing_snapshot().unwrap();
    assert_eq!(saved.revision, 1);
    assert_eq!(saved.contacts.len(), 1);
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn kad_import_sql_failure_rolls_back_and_retry_succeeds() {
    let root = std::path::PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").unwrap())
        .join("tmp/persistence-owner-tests")
        .join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("metadata.db");
    drop(MetadataStore::open(&path).unwrap());
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch("CREATE TEMP TRIGGER fail_kad_import BEFORE INSERT ON main.kad_routing_contacts WHEN NEW.ip = 3221225988 BEGIN SELECT RAISE(ABORT, 'injected'); END;").unwrap();
    let store = MetadataStore::from_connection(conn).unwrap();
    let state = Arc::new(Mutex::new(
        profile_state::load_core_state(&store, vec![]).unwrap(),
    ));
    let owner = PersistenceOwner::start(store.clone(), state).unwrap();
    let source = |last: u8| {
        let mut bytes = 1u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(&[last; 16]);
        bytes.extend_from_slice(&u32::from_be_bytes([192, 0, 2, last]).to_le_bytes());
        bytes.extend_from_slice(&4672u16.to_le_bytes());
        bytes.extend_from_slice(&4662u16.to_le_bytes());
        bytes.push(0);
        bytes
    };
    assert!(matches!(
        import_kad(&owner, &source(4), true).await,
        Err(PersistenceError::Storage(_))
    ));
    let failed = store.load_kad_routing_snapshot().unwrap();
    assert_eq!(
        failed.initialization,
        emulebb_metadata::DiscoveryInitializationStatus::Pending
    );
    assert_eq!(failed.revision, 0);
    assert!(failed.contacts.is_empty());
    assert_eq!(
        import_kad(&owner, &source(5), true).await.unwrap().unwrap(),
        1
    );
    owner.close_and_drain().await.unwrap();
    drop(owner);
    drop(store);
    let reopened = MetadataStore::open(&path).unwrap();
    assert_eq!(
        reopened.load_kad_routing_snapshot().unwrap().contacts.len(),
        1
    );
    drop(reopened);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn provider_import_does_not_overwrite_initialized_empty_operator_state() {
    let (store, _, owner) = setup();
    let mut bytes = 1u32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[4; 16]);
    bytes.extend_from_slice(&u32::from_be_bytes([192, 0, 2, 4]).to_le_bytes());
    bytes.extend_from_slice(&4672u16.to_le_bytes());
    bytes.extend_from_slice(&4662u16.to_le_bytes());
    bytes.push(0);
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let pending = {
        let owner = Arc::clone(&owner);
        let entered = Arc::clone(&entered);
        let release = Arc::clone(&release);
        tokio::spawn(async move {
            entered.notify_one();
            release.notified().await;
            import_kad(&owner, &bytes, true).await.unwrap().unwrap()
        })
    };
    entered.notified().await;
    store.replace_kad_routing_snapshot(0, true, &[]).unwrap();
    release.notify_one();
    assert_eq!(pending.await.unwrap(), 0);
    let snapshot = store.load_kad_routing_snapshot().unwrap();
    assert!(snapshot.contacts.is_empty());
    assert_eq!(
        snapshot.initialization,
        emulebb_metadata::DiscoveryInitializationStatus::Initialized
    );
    assert_eq!(snapshot.revision, 1);
    owner.close_and_drain().await.unwrap();
}

#[tokio::test]
async fn provider_retry_merges_pending_contacts_without_weakening_them() {
    let root = std::path::PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").unwrap())
        .join("tmp/persistence-owner-tests")
        .join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("metadata.db");
    let store = MetadataStore::open(&path).unwrap();
    let mut existing = kad_contact(44);
    existing.ip = u32::from_be_bytes([192, 0, 2, 44]);
    store
        .checkpoint_kad_routing_snapshot(0, std::slice::from_ref(&existing))
        .unwrap();
    drop(store);
    let store = MetadataStore::open(&path).unwrap();
    assert_eq!(
        store.load_kad_routing_snapshot().unwrap().initialization,
        emulebb_metadata::DiscoveryInitializationStatus::Pending
    );
    let state = Arc::new(Mutex::new(
        profile_state::load_core_state(&store, vec![]).unwrap(),
    ));
    let owner = PersistenceOwner::start(store.clone(), state).unwrap();
    let mut bytes = 1u32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&existing.node_id);
    bytes.extend_from_slice(&existing.ip.to_le_bytes());
    bytes.extend_from_slice(&existing.udp_port.to_le_bytes());
    bytes.extend_from_slice(&existing.tcp_port.to_le_bytes());
    bytes.push(0);
    assert_eq!(import_kad(&owner, &bytes, true).await.unwrap().unwrap(), 1);
    let saved = store.load_kad_routing_snapshot().unwrap();
    assert_eq!(
        saved.initialization,
        emulebb_metadata::DiscoveryInitializationStatus::Initialized
    );
    assert_eq!(saved.contacts.len(), 1);
    let merged = &saved.contacts[0];
    assert_eq!(merged.node_id, existing.node_id);
    assert_eq!(merged.udp_key, existing.udp_key);
    assert_eq!(merged.udp_key_ip, existing.udp_key_ip);
    assert_eq!(merged.version, existing.version);
    assert_eq!(merged.probe_type, existing.probe_type);
    assert!(merged.verified);
    owner.close_and_drain().await.unwrap();
    drop(owner);
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn pending_empty_runtime_stays_pending_across_final_flush_and_reopen() {
    let root = std::path::PathBuf::from(std::env::var_os("CARGO_TARGET_DIR").unwrap())
        .join("tmp/persistence-owner-tests")
        .join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("metadata.db");
    let store = MetadataStore::open(&path).unwrap();
    let state = Arc::new(Mutex::new(
        profile_state::load_core_state(&store, vec![]).unwrap(),
    ));
    let owner = PersistenceOwner::start(store.clone(), state).unwrap();
    let dht = test_dht(&owner).await;
    owner.attach_kad(&dht).await.unwrap().commit();
    wait_for_slots(&owner, 0).await;
    owner.checkpoint_kad(&dht, false).await.unwrap();
    wait_for_slots(&owner, 0).await;
    owner.finish_kad(&dht).await.unwrap();
    owner.close_and_drain().await.unwrap();
    drop(dht);
    drop(owner);
    drop(store);
    let reopened = MetadataStore::open(&path).unwrap();
    let pending = reopened.load_kad_routing_snapshot().unwrap();
    assert_eq!(
        pending.initialization,
        emulebb_metadata::DiscoveryInitializationStatus::Pending
    );
    assert!(pending.contacts.is_empty());
    assert_eq!(pending.revision, 0);
    drop(reopened);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn attach_handoff_releases_payload_quota_but_fences_following_commands() {
    let (_, _, owner) = setup();
    let dht = test_dht(&owner).await;
    let handoff = owner.attach_kad(&dht).await.unwrap();
    assert_eq!(usage(&owner).0, 0);
    let ticket = owner
        .reserve_discovery_ingress(crate::NODES_DAT_MAX_BYTES)
        .unwrap();
    drop(ticket);
    let pending = {
        let owner = Arc::clone(&owner);
        tokio::spawn(async move { owner.load_kad().await })
    };
    wait_for_slots(&owner, 1).await;
    assert!(!pending.is_finished());
    handoff.commit();
    pending.await.unwrap().unwrap();
    owner.finish_kad(&dht).await.unwrap();
    owner.close_and_drain().await.unwrap();
}
