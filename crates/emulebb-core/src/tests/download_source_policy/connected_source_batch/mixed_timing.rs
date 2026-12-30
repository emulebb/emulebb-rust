//! A usable peer should not wait for the global UDP walk to finish.
use super::*;
use crate::download_preparation::DownloadPreparation;
use emulebb_metadata::{DownloadDiscoverySource as Origin, MetadataServerCreate};
use tokio::{net::UdpSocket, time::timeout};

async fn source_request(udp: &UdpSocket, hash: Ed2kHash) -> SocketAddr {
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
