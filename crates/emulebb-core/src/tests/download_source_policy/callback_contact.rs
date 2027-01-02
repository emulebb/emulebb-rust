//! Observe actual UDP writes at admission and across a pending FINDSOURCE walk.
use super::*;
use emulebb_ed2k::reachability::{NatPortGrant, RuntimeReachabilityWriter};
use emulebb_kad_proto::{KadPacket, Res};
use tokio::{net::UdpSocket, task::JoinSet, time::timeout};

const WINDOW: Duration = Duration::from_secs(30);

async fn private_kad(f: &mut CallbackFixture) -> (DhtNode, tokio::task::JoinHandle<()>) {
    let node = f.core.ed2k_dht_node().await.unwrap();
    let reader = node.start();
    let SocketAddr::V4(address) = f.receiver.local_addr().unwrap() else {
        unreachable!()
    };
    let response =
        answer_bootstrap_and_self_lookup(&f.receiver, &node, NodeId::from_bytes([0x56; 16]));
    let (result, ()) = timeout(Duration::from_secs(10), async {
        tokio::join!(node.bootstrap_from_endpoint(address), response)
    })
    .await
    .unwrap();
    result.unwrap();
    assert!(node.is_bootstrapped());
    f.source.buddy_id = Some([0x52; 16]);
    f.source.source_udp_port = None;
    f.source.obfuscation_options = None;
    (node, reader)
}

async fn writer(core: &EmulebbCore) -> RuntimeReachabilityWriter {
    core.ed2k_runtime
        .lock()
        .await
        .as_ref()
        .unwrap()
        .reachability
        .lock()
        .writer()
}

async fn packet(peer: &UdpSocket) -> (KadPacket, SocketAddr) {
    let mut bytes = [0; 512];
    let (len, from) = timeout(Duration::from_secs(10), peer.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    (KadPacket::decode(&bytes[..len]).unwrap(), from)
}

async fn request(f: &CallbackFixture, cancel: &CancellationToken, walks: &mut JoinSet<()>) -> bool {
    let sources = std::slice::from_ref(&f.source);
    if f.source.buddy_id.is_some() {
        f.core
            .send_kad_buddy_callbacks(&f.network, &f.target, sources, WINDOW, cancel, walks)
            .await
    } else {
        f.core
            .send_ed2k_direct_callbacks(&f.network, &f.target, sources, None, WINDOW, cancel)
            .await
    }
}

async fn check_admission(mut f: CallbackFixture) {
    let route = writer(&f.core).await;
    route.set_fallback_public_ip(Ipv4Addr::LOCALHOST);
    let cancel = CancellationToken::new();
    let mut walks = JoinSet::new();
    let ready = f
        .core
        .ed2k_transfers
        .prepare_callback_download(f.target.download_for_source(&f.source), WINDOW)
        .unwrap();
    f.target.preparation_id = ready.download().preparation_id;
    let mut bytes = [0; 256];
    {
        // Block the DHT selection after the attempt begins. The restored IPv4
        // value alone cannot establish that the original path still exists.
        let blocked = f.core.state.lock().await;
        let attempt = request(&f, &cancel, &mut walks);
        tokio::pin!(attempt);
        tokio::select! {
            biased;
            _ = &mut attempt => panic!("did not wait for the shared DHT"),
            () = std::future::ready(()) => {}
        }
        route.set_fallback_public_ip(Ipv4Addr::new(192, 0, 2, 77));
        route.set_fallback_public_ip(Ipv4Addr::LOCALHOST);
        drop(blocked);
        let armed = attempt.await;
        assert!(
            timeout(Duration::from_millis(40), f.receiver.recv_from(&mut bytes))
                .await
                .is_err(),
            "callback crossed a replaced address"
        );
        assert!(!armed);
    }
    // The same job and peer immediately reuse the uncharged route.
    route.set_nat_mapped_ports(NatPortGrant::new(45678, None), None);
    assert!(request(&f, &cancel, &mut walks).await);
    assert!(walks.is_empty());
    let (len, _) = timeout(Duration::from_secs(5), f.receiver.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    if f.source.buddy_id.is_some() {
        let KadPacket::CallbackReq(callback) = KadPacket::decode(&bytes[..len]).unwrap() else {
            panic!("expected a callback via the known Buddy")
        };
        assert_eq!(callback.tcp_port, 45678);
    } else {
        assert_eq!(&bytes[..2], &[0xc5, 0x95]);
        assert_eq!(&bytes[2..4], &45678_u16.to_le_bytes());
    }
}

#[tokio::test]
async fn reflected_callback_does_not_delay_an_independent_buddy_on_the_same_tcp_endpoint() {
    for direct_first in [false, true] {
        let mut f = callback_fixture().await;
        let (node, reader) = private_kad(&mut f).await;
        let route = writer(&f.core).await;
        route.set_fallback_public_ip(Ipv4Addr::LOCALHOST);
        route.set_nat_mapped_ports(NatPortGrant::new(f.source.tcp_port, None), None);
        let local = node.bind_addr().unwrap();
        let buddy = f.receiver.local_addr().unwrap().port();
        f.source.buddy_endpoint = Some((Ipv4Addr::LOCALHOST, buddy));
        let user_hash = f.source.user_hash.unwrap();
        let direct = kad_source_result_to_ed2k_found_source(SourceResult {
            file_hash: f.target.hash,
            source_id: Ed2kHash::from_bytes(user_hash),
            ip: Ipv4Addr::LOCALHOST,
            tcp_port: f.source.tcp_port,
            udp_port: local.port(),
            obfuscation_options: Some(0x08),
            source_type: 6,
            buddy_id: None,
            buddy_ip: None,
            buddy_port: 0,
        })
        .unwrap();
        let mut sources = [direct, f.source.clone()];
        if !direct_first {
            sources.swap(0, 1);
        }
        let routes = crate::download_preparation::kad_callback_routes(&sources);
        let [(primary, Some(alternate))] = routes.as_slice() else {
            panic!("expected both routes for one identity");
        };
        assert!(primary.is_direct_callback_source());
        f.source = (*primary).clone();
        let ready = f
            .core
            .ed2k_transfers
            .prepare_callback_download(f.target.download_for_source(&f.source), WINDOW)
            .unwrap();
        f.target.preparation_id = ready.download().preparation_id;
        let cancel = CancellationToken::new();
        let mut walks = JoinSet::new();
        assert!(
            !request(&f, &cancel, &mut walks).await,
            "armed a callback to our own UDP listener"
        );
        assert!(
            f.core
                .ed2k_transfers
                .pending_direct_callback_hashes(f.target.token, f.target.hash)
                .is_empty()
        );
        assert!(
            f.core
                .ed2k_transfers
                .claim_direct_callback(local, user_hash)
                .unwrap()
                .cancel()
        );

        f.source = (*alternate).clone();
        assert!(request(&f, &cancel, &mut walks).await);
        assert!(walks.is_empty());
        let (reply, _) = packet(&f.receiver).await;
        let KadPacket::CallbackReq(callback) = reply else {
            panic!("expected the Buddy without waiting out the direct ticket");
        };
        assert_eq!(callback.tcp_port, f.source.tcp_port);
        node.close_transport();
        reader.abort();
    }
}

#[tokio::test]
async fn direct_callback_rejects_a_replaced_address_before_dispatch() {
    let mut f = callback_fixture().await;
    f.source.obfuscation_options = Some(0x08);
    check_admission(f).await;
}

#[tokio::test]
async fn known_buddy_callback_rejects_a_replaced_address_before_dispatch() {
    let mut f = callback_fixture().await;
    let (node, reader) = private_kad(&mut f).await;
    f.source.buddy_endpoint = Some((Ipv4Addr::LOCALHOST, f.receiver.local_addr().unwrap().port()));
    check_admission(f).await;
    node.close_transport();
    reader.abort();
}

#[tokio::test]
async fn findsource_callback_withdraws_a_remapped_port_during_lookup() {
    let mut f = callback_fixture().await;
    let (node, reader) = private_kad(&mut f).await;
    let route = writer(&f.core).await;
    route.set_fallback_public_ip(Ipv4Addr::LOCALHOST);
    route.set_nat_mapped_ports(NatPortGrant::new(45000, None), None);
    let ready = f
        .core
        .ed2k_transfers
        .prepare_callback_download(f.target.download_for_source(&f.source), WINDOW)
        .unwrap();
    f.target.preparation_id = ready.download().preparation_id;
    let mut walks = JoinSet::new();
    for replace in [true, false] {
        let cancel = CancellationToken::new();
        assert!(request(&f, &cancel, &mut walks).await);
        assert_eq!(walks.len(), 1);
        let (KadPacket::Req(lookup), from) = packet(&f.receiver).await else {
            panic!("expected FINDSOURCE lookup")
        };
        assert_eq!(
            lookup.target,
            NodeId::from_bytes(f.source.buddy_id.unwrap())
        );
        if replace {
            route.set_nat_mapped_ports(NatPortGrant::new(45001, None), None);
        }
        let answer = KadPacket::Res(Res {
            target: lookup.target,
            contacts: Vec::new(),
        });
        f.receiver
            .send_to(&answer.encode().unwrap(), from)
            .await
            .unwrap();
        if replace {
            let mut buf = [0; 512];
            tokio::select! {
                biased;
                _ = f.receiver.recv_from(&mut buf) => panic!("FINDSOURCE sent a stale TCP grant"),
                result = timeout(Duration::from_secs(10), walks.join_next()) => result.unwrap().unwrap().unwrap(),
            }
            assert!(
                f.core
                    .state
                    .lock()
                    .await
                    .ed2k_kad_callback_last_sent
                    .is_empty()
            );
        } else {
            let (KadPacket::CallbackReq(callback), _) = packet(&f.receiver).await else {
                panic!("expected a fresh callback after the remap")
            };
            assert_eq!(callback.file_hash, f.target.hash);
            assert_eq!(callback.tcp_port, 45001);
            cancel.cancel();
            timeout(Duration::from_secs(5), walks.join_next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(
                f.core.state.lock().await.ed2k_kad_callback_last_sent.len(),
                1
            );
        }
    }
    node.close_transport();
    reader.abort();
}
