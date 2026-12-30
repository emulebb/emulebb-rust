//! Persist real admissions, restart the schedule and read the next STORE independently.
use super::*;
use crate::tests::kad_publish_candidates::ranked_publication_fixture;
use emulebb_ed2k::reachability::NatPortGrant;
use emulebb_kad_proto::Res;
use tokio::net::UdpSocket;

async fn read_open_source(peer: &UdpSocket, tcp: u16, udp: u16) -> NodeId {
    let mut buf = [0; 1024];
    let (n, from) = peer.recv_from(&mut buf).await.unwrap();
    let KadPacket::Req(lookup) = KadPacket::decode(&buf[..n]).unwrap() else {
        panic!("expected source lookup")
    };
    let reply = KadPacket::Res(Res {
        target: lookup.target,
        contacts: Vec::new(),
    });
    peer.send_to(&reply.encode().unwrap(), from).await.unwrap();
    let (n, sender) = peer.recv_from(&mut buf).await.unwrap();
    assert_eq!(from, sender);
    let KadPacket::PublishSourceReq(store) = KadPacket::decode(&buf[..n]).unwrap() else {
        panic!("expected a source record")
    };
    assert_eq!(store.target, lookup.target);
    for (name, value) in [
        (tag_name::SOURCETYPE, TagValue::U8(1)),
        (tag_name::SOURCEPORT, TagValue::U16(tcp)),
        (tag_name::SOURCEUPORT, TagValue::U16(udp)),
    ] {
        assert!(
            store
                .tags
                .iter()
                .any(|tag| tag.name == TagName::Short(name) && tag.value == value)
        );
    }
    let ack = KadPacket::PublishRes(PublishRes {
        target: store.target,
        load: 1,
        options: None,
    });
    peer.send_to(&ack.encode().unwrap(), sender).await.unwrap();
    store.target
}

#[tokio::test]
async fn partial_payload_loss_skips_due_source_until_verified_sparse_tail_returns() {
    use emulebb_ed2k::ed2k_transfer::{ED2K_PART_SIZE, new_transfer_job};
    use emulebb_metadata::{DownloadIntent, DownloadJobRequest};
    use std::fs;

    let mut runtime = publish_loop_fixture("kad-partial-payload").await;
    let root = unique_runtime_dir("kad-partial-allocation");
    let tail = b"tail";
    let hashes: Vec<[u8; 16]> = vec![Md4::digest(b"missing").into(), Md4::digest(tail).into()];
    let hash = Ed2kHash::from_bytes(Md4::digest(hashes.concat()).into());
    let size = ED2K_PART_SIZE + tail.len() as u64;
    let request = DownloadJobRequest {
        file_hash: hash.to_string(),
        display_name: "sparse.bin".into(),
        expected_size_bytes: Some(size),
        category_id: None,
        intent: DownloadIntent::Started,
        piece_size: ED2K_PART_SIZE,
    };
    let admitted = runtime
        .metadata_store
        .admit_download_job(&request)
        .unwrap()
        .job;
    let token = runtime
        .metadata_store
        .start_download_job(admitted.token, &root)
        .unwrap()
        .unwrap()
        .token;
    let transfer = &runtime.transfer_runtime;
    let job = new_transfer_job(token, hash, request.display_name, size);
    drop(transfer.ensure_job(&job).await.unwrap());
    drop(transfer.store_md4_hashset(token, hashes).await.unwrap());
    transfer.store_piece_data(token, 1, tail).await.unwrap();
    let path = transfer.payload_path(token.job_id).unwrap();

    let authority = ReachabilityRuntimeAuthority::new();
    let lease = authority.begin_runtime();
    runtime.reachability = authority.reader();
    lease
        .writer()
        .set_fallback_public_ip(Ipv4Addr::new(192, 0, 2, 1));
    lease
        .writer()
        .set_nat_mapped_ports(NatPortGrant::new(4762, None), None);
    runtime.server_state.write().await.client_id = Some(0x0102_0304);
    let udp = runtime.dht.bind_addr().unwrap().port();
    runtime.dht.set_running(true);
    let driver = runtime.dht.start();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    super::rotation::join_private_index(&runtime.dht, &peer).await;
    let mut tasks = JoinSet::new();
    let mut active = KadSharedPublishActiveCounts::default();
    for truncated in [false, true] {
        if truncated {
            fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(size - 1)
                .unwrap();
        } else {
            fs::remove_file(&path).unwrap();
        }
        // Let the due SOURCE probe discover the loss before any peer lookup.
        // A fresh schedule bypasses the short probe delay on the second pass.
        for regrown in [false, true] {
            if regrown {
                fs::File::create(&path).unwrap().set_len(size).unwrap();
            }
            let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
            publish_kad_due_shared_files(&runtime, &mut schedule, &mut tasks, &mut active)
                .await
                .unwrap();
            let snapshot = kad_publish_diagnostics::snapshot(&runtime.diagnostics);
            assert_eq!(snapshot.source_due_count, usize::from(!regrown));
            assert_eq!(snapshot.source_attempted, 0);
            assert!(tasks.is_empty());
            assert!(schedule.source_due(&request.file_hash, Instant::now(), None));
            if !regrown {
                assert!(!schedule.partial_probe_due(hash.0, Instant::now()));
            }
            assert_eq!(
                peer.try_recv_from(&mut [0; 1024]).unwrap_err().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
        let entry = transfer.local_entry(&hash).await.unwrap().unwrap();
        assert_eq!(entry.encode_part_status_body(), [2, 0, 0]);
        transfer.store_piece_data(token, 1, tail).await.unwrap();
    }
    assert_eq!(
        transfer
            .local_entry(&hash)
            .await
            .unwrap()
            .unwrap()
            .encode_part_status_body(),
        [2, 0, 2]
    );
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    publish_kad_due_shared_files(&runtime, &mut schedule, &mut tasks, &mut active)
        .await
        .unwrap();
    assert_eq!(tasks.len(), 1);
    assert!(!schedule.source_due(&request.file_hash, Instant::now(), None));
    tokio::time::timeout(Duration::from_secs(10), async {
        let target = read_open_source(&peer, 4762, udp).await;
        assert_eq!(target, NodeId::from_be_bytes(hash.0));
        assert_eq!(
            tasks
                .join_next()
                .await
                .unwrap()
                .unwrap()
                .result
                .unwrap()
                .acked_contacts,
            1
        );
    })
    .await
    .unwrap();
    runtime.dht.close_transport();
    driver.abort();
    let _ = driver.await;
}

#[tokio::test]
async fn restart_refreshes_only_stale_sources_within_the_normal_budget() {
    use SourcePublishReachability::{BuddyRelay, Open};
    let mut runtime = publish_loop_fixture("kad-restart-reader").await;
    let path = unique_runtime_dir("kad-restart-schedule").join("metadata.sqlite");
    let public = Ipv4Addr::new(192, 0, 2, 1);
    let other = Ipv4Addr::new(192, 0, 2, 2);
    let relay = BuddyRelay {
        buddy_ip: other,
        buddy_kad_port: 4680,
    };
    let udp = runtime.dht.bind_addr().unwrap().port();
    let external = if udp == 53000 { 53001 } else { 53000 };
    let now = Instant::now();
    let previous = unix_time_millis() - 600_000;
    let store = MetadataStore::open(&path).unwrap();
    let mut initial = kad_publish_schedule::KadPublishSchedule::new();
    let mut entries = Vec::new();
    // Simulate an interrupted rollout. Each file has its own endpoint history.
    for (ip, tcp, port, route) in [
        (public, 4662, udp, Open),
        (other, 4762, udp, Open),
        (public, 4762, udp, relay),
        (public, 4762, udp, Open),
        (public, 4762, external, Open),
    ] {
        let mut file = ranked_publication_fixture(entries.len() + 1);
        file.display_name = "archive.iso".into();
        file.comment = "still current".into();
        let hash = &file.file_hash;
        initial.observe_source_advertisement(
            route,
            Some(ip),
            tcp,
            udp,
            (route == Open).then_some(port),
        );
        let buddy = (route == relay).then_some(SocketAddrV4::new(other, 4680));
        mark_kad_source_publish_started(&store, &mut initial, hash, now, previous, buddy);
        mark_kad_keyword_publish_started(
            &store,
            &mut initial,
            std::slice::from_ref(hash),
            "archive",
            now,
            previous,
        );
        mark_kad_notes_publish_started(&store, &mut initial, hash, now, previous);
        entries.push(file);
    }
    drop(store);
    let hashes: Vec<_> = entries.iter().map(|file| file.file_hash.clone()).collect();
    runtime
        .transfer_runtime
        .shared_catalog()
        .write()
        .await
        .replace_with(entries);
    runtime.metadata_store = MetadataStore::open(&path).unwrap();
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    hydrate_kad_outbound_publish_schedule(&runtime.metadata_store, &mut schedule);
    assert_eq!(schedule.source_snapshot(), None);

    let authority = ReachabilityRuntimeAuthority::new();
    let lease = authority.begin_runtime();
    runtime.reachability = authority.reader();
    lease.writer().set_fallback_public_ip(public);
    lease
        .writer()
        .set_nat_mapped_ports(NatPortGrant::new(4762, None), None);
    runtime.dht.set_running(true);
    let driver = runtime.dht.start();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    super::rotation::join_private_index(&runtime.dht, &peer).await;
    let mut tasks = JoinSet::new();
    let mut active = KadSharedPublishActiveCounts::default();
    // An old Open or Buddy record cannot admit a STORE without fresh evidence.
    publish_kad_due_shared_files(&runtime, &mut schedule, &mut tasks, &mut active)
        .await
        .unwrap();
    assert!(tasks.is_empty());
    assert_eq!(schedule.source_snapshot(), None);
    runtime.server_state.write().await.client_id = Some(0x0102_0304);
    publish_kad_due_shared_files(&runtime, &mut schedule, &mut tasks, &mut active)
        .await
        .unwrap();
    let snapshot = kad_publish_diagnostics::snapshot(&runtime.diagnostics);
    assert_eq!(snapshot.source_due_count, 3);
    assert_eq!(snapshot.source_attempted, 1);
    assert_eq!(snapshot.source_skipped_by_budget, 2);
    assert_eq!(snapshot.keyword_attempted, 0);
    assert_eq!(snapshot.notes_attempted, 0);
    let target = tokio::time::timeout(Duration::from_secs(10), async {
        let target = read_open_source(&peer, 4762, udp).await;
        let result = tasks.join_next().await.unwrap().unwrap();
        assert_eq!(result.result.unwrap().acked_contacts, 1);
        target
    })
    .await
    .unwrap();
    runtime.dht.close_transport();
    driver.abort();
    let _ = driver.await;

    // A second restart during the refresh must not replay the first admission.
    let mut next = kad_publish_schedule::KadPublishSchedule::new();
    hydrate_kad_outbound_publish_schedule(&runtime.metadata_store, &mut next);
    next.observe_source_advertisement(Open, Some(public), 4762, udp, None);
    let now = Instant::now();
    let target_of = |hash: &str| NodeId::from_be_bytes(hash.parse::<Ed2kHash>().unwrap().0);
    assert!(hashes[..3].iter().any(|hash| target_of(hash) == target));
    for (index, hash) in hashes.iter().enumerate() {
        assert_eq!(
            next.source_due(hash, now, None),
            index < 3 && target_of(hash) != target
        );
        assert!(!next.keyword_due(hash, "archive", now));
        assert!(!next.notes_due(hash, now));
    }
}

#[test]
fn first_verified_address_and_udp_mapping_wake_a_quiet_restored_catalog() {
    use SourcePublishReachability::Open;
    use emulebb_ed2k::ed2k_transfer::IndexedSharedCatalog;
    let file = ranked_publication_fixture(1);
    let hash = file.file_hash.clone();
    let words = significant_keyword_words_unique(&file.display_name);
    let catalog = IndexedSharedCatalog::from_entries(vec![file]);
    let ip = Ipv4Addr::new(192, 0, 2, 1);
    let now = Instant::now();
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    schedule.hydrate_published(
        MetadataKadOutboundPublish {
            file_hash: hash.clone(),
            key: MetadataKadOutboundPublishKey::Source,
            published_at_s: 100,
            source_route: Some(MetadataKadSourceRoute {
                public_ip: Some(ip),
                tcp_port: 4662,
                udp_port: 53000,
                reachability: Open,
            }),
        },
        700,
        now,
    );
    schedule.sync_keyword_terms(&hash, &words);
    for word in &words {
        schedule.mark_keyword_published(&hash, word, now);
    }
    schedule.advance_cursor(0, 2, 5);
    schedule.observe_source_advertisement(Open, None, 4662, 4672, None);
    assert_eq!(schedule.quiet_population(&catalog, now, None, 1), Some(1));
    schedule.observe_source_advertisement(Open, None, 4662, 4672, Some(53000));
    assert_eq!(schedule.quiet_population(&catalog, now, None, 1), Some(1));
    schedule.observe_source_ip(Some(Ipv4Addr::new(192, 0, 2, 2)));
    assert_eq!(schedule.quiet_population(&catalog, now, None, 1), None);
    schedule.observe_source_ip(Some(ip));
    assert_eq!(schedule.quiet_population(&catalog, now, None, 1), Some(1));
    schedule.observe_source_advertisement(Open, Some(ip), 4662, 4672, Some(53001));
    assert_eq!(schedule.quiet_population(&catalog, now, None, 1), None);
    assert_eq!(schedule.cursor(5), 2);
}

#[test]
fn legacy_source_clock_ages_out_without_a_restart_burst() {
    let mut schedule = kad_publish_schedule::KadPublishSchedule::new();
    let now = Instant::now();
    schedule.hydrate_published(
        MetadataKadOutboundPublish {
            file_hash: "legacy".into(),
            key: MetadataKadOutboundPublishKey::Source,
            published_at_s: 100,
            source_route: None,
        },
        700,
        now,
    );
    let endpoint = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), 4680);
    schedule.observe_source_route(
        SourcePublishReachability::BuddyRelay {
            buddy_ip: *endpoint.ip(),
            buddy_kad_port: endpoint.port(),
        },
        4662,
        4672,
    );
    let due = now + kad_publish_schedule::KAD_SOURCE_REPUBLISH_INTERVAL - Duration::from_secs(600);
    assert!(!schedule.source_due("legacy", due - Duration::from_secs(1), Some(endpoint)));
    assert!(schedule.source_due("legacy", due, Some(endpoint)));
}
