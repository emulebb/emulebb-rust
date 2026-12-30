//! A usable peer should not wait for the global UDP walk to finish.
use super::*;
use crate::download_preparation::DownloadPreparation;
use emulebb_metadata::{DownloadDiscoverySource as Origin, MetadataServerCreate};
use tokio::{net::UdpSocket, time::timeout};

pub(super) async fn source_request(udp: &UdpSocket, hash: Ed2kHash) -> SocketAddr {
    let mut packet = [0; 128];
    loop {
        let (len, from) = udp.recv_from(&mut packet).await.unwrap();
        // A status probe may also arrive on the fixture's server UDP port.
        if packet[..len].starts_with(&[0xe3, 0x9a]) {
            assert_eq!(&packet[2..len], &hash.0);
            return from;
        }
    }
}

async fn source_reply(udp: &UdpSocket, to: SocketAddr, hash: Ed2kHash, port: u16) {
    let mut packet = vec![0xe3, 0x9b];
    packet.extend(hash.0);
    packet.extend([1, 127, 0, 0, 1]);
    packet.extend(port.to_le_bytes());
    udp.send_to(&packet, to).await.unwrap();
}

#[tokio::test]
async fn udp_supplement_uses_the_same_live_peers_for_the_requester_and_siblings() {
    use crate::ed2k_source_batch::{SourceDelivery, select_ed2k_udp_source_batch};
    // limit 3 gives a supplement cap of 2. The last two cases refresh
    // the same endpoint over TCP and disable the cap respectively.
    for (start_a, retained, fresh, limit, query_a) in [
        (true, 2, None, 3, false),
        (false, 2, None, 3, false),
        (true, 1, Some(4663), 3, false),
        (true, 1, None, 3, true),
        (true, 1, Some(4662), 3, true),
        (true, 2, None, 0, true),
    ] {
        let (core, mut stream) = connected_without_scheduler().await;
        core.ed2k_download_tasks.start();
        let (server, udp) = server_callback::owner_listeners().await;
        core.create_server_resource(&MetadataServerCreate {
            address: "localhost".into(),
            port: server.local_addr().unwrap().port(),
            priority: "normal".into(),
            static_server: false,
            enabled: true,
        })
        .await
        .unwrap();
        with_file_source_limit(&core, limit);
        let [first, second] = [0x41, 0x42].map(|byte| Ed2kHash([byte; 16]));
        let [a, b] = [first, second].map(|hash| {
            crate::tests::a4af_test_transfer_with_size(&core, hash, "downloading", 1024)
        });
        let (hash, job, silent) = if start_a {
            (first, &a, &b)
        } else {
            (second, &b, &a)
        };
        let current = DownloadSourceTarget::from(job);
        let other = silent.hash.clone();
        let guard = core
            .download_attempts
            .try_prepare(current.token, hash)
            .unwrap();
        {
            let mut state = core.state.lock().await;
            let now = Instant::now();
            // Only the initiator's TCP answer is due. The same peer is
            // known on both files but counts once on each.
            state.ed2k_server_source_last_queried.insert(other, now);
            state.transfers.extend([(first, a), (second, b)]);
            for (file, count) in [(first, retained), (second, 1)] {
                for port in 4662..4662 + count {
                    let peer = direct_test_source(file, Ipv4Addr::LOCALHOST, port);
                    EmulebbCore::observe_source_locked(&mut state, now, file, &peer);
                }
            }
        }
        let network = core.admitted_ed2k_network().unwrap();
        let cancel = guard.cancellation();
        let lookup = core.acquire_ed2k_sources(
            &network,
            &current,
            hash,
            &cancel,
            true,
            SourceDelivery::Merged,
        );
        let control = async {
            assert_eq!(request(&mut stream, 1024).await, hash);
            answer(&mut stream, hash, fresh).await;
            if query_a {
                source_request(&udp, first).await;
            }
            source_request(&udp, second).await;
            cancel.cancel();
        };
        let (result, ()) = timeout(Duration::from_secs(10), async {
            tokio::join!(lookup, control)
        })
        .await
        .expect("the uncapped sibling must progress");
        assert!(result.unwrap().is_empty());
        let drained = core
            .ed2k_download_tasks
            .stop_and_drain(async { Ok(0) })
            .await;
        assert_eq!(drained.forced_task_count, 0);
        {
            let mut walk = core.ed2k_udp_source_walk.try_lock().unwrap();
            let state = core.state.lock().await;
            let due =
                select_ed2k_udp_source_batch(&mut walk, &state, &current, hash, 0, Instant::now());
            assert_eq!(due.transfers.contains_key(&first), !query_a);
            assert!(!due.transfers.contains_key(&second));
        }
        core.disconnect_ed2k().await.unwrap();
    }
}

#[tokio::test]
async fn tcp_source_reaches_hello_while_udp_is_silent() {
    exercise(Origin::ServerTcp).await;
}

#[tokio::test]
async fn first_udp_source_reaches_hello_while_another_server_is_silent() {
    exercise(Origin::ServerUdp).await;
}

async fn exercise(first: Origin) {
    let bind = (Ipv4Addr::LOCALHOST, 0);
    let connected = TcpListener::bind(bind).await.unwrap();
    let (early, early_udp) = server_callback::owner_listeners().await;
    let (late, late_udp) = server_callback::owner_listeners().await;
    let peer = TcpListener::bind(bind).await.unwrap();
    let port = peer.local_addr().unwrap().port();
    let other = TcpListener::bind(bind).await.unwrap();
    let other_port = other.local_addr().unwrap().port();
    let mut servers = vec![connected.local_addr().unwrap()];
    if first == Origin::ServerUdp {
        servers.push(early.local_addr().unwrap());
    }
    let (core, _) = server_callback::requester_core("mixed-source-timing", &servers).await;
    // The added hostname has no status evidence. An ordinary file must
    // still be requested on its legacy UDP route, independently of TCP.
    core.create_server_resource(&MetadataServerCreate {
        address: "localhost".into(),
        port: late.local_addr().unwrap().port(),
        priority: "normal".into(),
        static_server: false,
        enabled: true,
    })
    .await
    .unwrap();
    let (hash, job) = admit(&core, 0x61, 1024);
    let guard = core.download_attempts.try_prepare(job.token, hash).unwrap();
    let startup = Instant::now();
    let mut stream = timeout(
        Duration::from_secs(10),
        server_callback::connect(&core, &connected),
    )
    .await
    .expect("connected server login");
    let stop = CancellationToken::new();
    let prepare = core.prepare_download_sources(&guard, &stop, false);
    let fixture = async {
        assert_eq!(request(&mut stream, 1024).await, hash);
        let requested = startup.elapsed();
        answer(
            &mut stream,
            hash,
            (first == Origin::ServerTcp).then_some(port),
        )
        .await;
        if first == Origin::ServerUdp {
            let from = source_request(&early_udp, hash).await;
            source_reply(&early_udp, from, hash, port).await;
        }
        let offered = Instant::now();
        // Neither skipping the supplement nor waiting out its 15 s receive
        // window is acceptable. The withheld reply depends on a real HELLO.
        let hello = async {
            let (mut socket, _) = peer.accept().await.unwrap();
            let (protocol, opcode, _) = read_sx2_fixture_frame(&mut socket).await;
            assert_eq!((protocol, opcode), (0xe3, 0x01));
            eprintln!(
                "{first:?} startup to GETSOURCES {requested:?}, first reply to HELLO {:?}",
                offered.elapsed()
            );
            socket
        };
        let (socket, from) = tokio::join!(hello, source_request(&late_udp, hash));
        source_reply(&late_udp, from, hash, other_port).await;
        loop {
            let page = core
                .metadata_store
                .download_job_sources_after(job.token, 0, 4)
                .unwrap();
            if page.sources.len() >= 2 {
                assert_eq!(page.sources.len(), 2);
                for (expected_port, origin) in [(port, first), (other_port, Origin::ServerUdp)] {
                    assert!(page.sources.iter().any(|row| {
                        row.source.tcp_port == expected_port && row.discovery_source == Some(origin)
                    }));
                }
                break;
            }
            tokio::task::yield_now().await;
        }
        stop.cancel();
        drop(socket);
    };
    let (prepared, ()) = timeout(Duration::from_secs(10), async {
        tokio::join!(prepare, fixture)
    })
    .await
    .expect("the first HELLO and the late source must precede the UDP timeout");
    assert!(matches!(prepared.unwrap(), DownloadPreparation::Waiting));
    core.disconnect_ed2k().await.unwrap();
}
