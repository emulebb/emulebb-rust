use super::*;
use crate::{
    ed2k_tcp::{
        codec::decode_client_id_change_payload,
        hello::ClientIdChangeReader::{AMuleGit320, Stock072a},
    },
    reachability::{NatPortGrant, ReachabilityRuntimeAuthority},
};

const SERVER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 11), 4661);
const VISIBLE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);
const LISTENER: u16 = 4662;

fn hello() -> Ed2kHelloIdentity {
    Ed2kHelloIdentity {
        advertisement: Default::default(),
        user_hash: [0x31; 16],
        client_id: 0x0012_3456,
        tcp_port: LISTENER,
        udp_port: 4672,
        server_ip: u32::from_le_bytes(SERVER.ip().octets()),
        server_port: SERVER.port(),
        connect_options: 0,
        direct_udp_callback: false,
    }
}

fn selected(authority: &ReachabilityRuntimeAuthority) -> Ed2kServerState {
    Ed2kServerState {
        endpoint: Some(SERVER.into()),
        client_id: Some(u32::from_le_bytes(VISIBLE.octets())),
        connected: true,
        login_callback: Some(authority.reader().callback_endpoint(LISTENER)),
        session_generation: 7,
        ..Default::default()
    }
}

#[test]
fn client_id_change_high_id_is_new_address_then_server_with_no_ports() {
    let authority = ReachabilityRuntimeAuthority::new();
    let _runtime = authority.begin_runtime();
    let state = selected(&authority);
    let promotion = ClientIdPromotion::from_hello(&hello()).unwrap();
    for reader in [Stock072a, AMuleGit320] {
        let frame = promotion.frame(reader, &state, VISIBLE).unwrap();
        assert_eq!(
            frame,
            [0xe3, 9, 0, 0, 0, 0x4d, 198, 51, 100, 20, 203, 0, 113, 11]
        );
        let decoded = decode_client_id_change_payload(&frame[6..]).unwrap();
        assert_eq!(decoded.new_user_id, 0x1464_33c6);
        assert_eq!(decoded.new_server_ip, 0x0b71_00cb);
        assert_eq!(decoded.trailing_len, 0);
    }
}

#[test]
fn client_id_change_requires_an_old_low_id_with_a_complete_route() {
    for client_id in [0, 0x0100_0000, 0x1464_33c6, u32::MAX] {
        assert!(
            ClientIdPromotion::from_hello(&Ed2kHelloIdentity {
                client_id,
                ..hello()
            })
            .is_none()
        );
    }
    for sent in [
        Ed2kHelloIdentity {
            server_ip: 0,
            ..hello()
        },
        Ed2kHelloIdentity {
            server_ip: u32::MAX,
            ..hello()
        },
        Ed2kHelloIdentity {
            server_port: 0,
            ..hello()
        },
        Ed2kHelloIdentity {
            tcp_port: 0,
            ..hello()
        },
    ] {
        assert!(ClientIdPromotion::from_hello(&sent).is_none());
    }
}

#[test]
fn client_id_change_suppresses_low_ids_mismatches_and_sentinels() {
    let authority = ReachabilityRuntimeAuthority::new();
    let _runtime = authority.begin_runtime();
    let mut state = selected(&authority);
    let promotion = ClientIdPromotion::from_hello(&hello()).unwrap();
    for id in [
        None,
        Some(0),
        Some(hello().client_id),
        Some(0x00ff_ffff),
        Some(u32::MAX),
        Some(0x1564_33c6),
    ] {
        state.client_id = id;
        assert!(promotion.frame(Stock072a, &state, VISIBLE).is_none());
    }
    for ip in [
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
        Ipv4Addr::new(239, 1, 2, 3),
        Ipv4Addr::new(198, 51, 100, 0),
    ] {
        state.client_id = Some(u32::from_le_bytes(ip.octets()));
        assert!(promotion.frame(Stock072a, &state, ip).is_none());
    }
}

#[test]
fn client_id_change_suppresses_server_or_listener_replacement() {
    let authority = ReachabilityRuntimeAuthority::new();
    let runtime = authority.begin_runtime();
    let state = selected(&authority);
    let promotion = ClientIdPromotion::from_hello(&hello()).unwrap();
    let rejected =
        |state: &Ed2kServerState| assert!(promotion.frame(Stock072a, state, VISIBLE).is_none());
    for endpoint in [
        None,
        Some(SocketAddr::from((*SERVER.ip(), 4663))),
        Some(SocketAddr::from(([203, 0, 113, 12], SERVER.port()))),
    ] {
        rejected(&Ed2kServerState {
            endpoint,
            ..state.clone()
        });
    }
    rejected(&Ed2kServerState {
        connected: false,
        ..state.clone()
    });
    rejected(&Ed2kServerState {
        session_generation: 0,
        ..state.clone()
    });
    rejected(&Ed2kServerState {
        login_callback: None,
        ..state.clone()
    });
    runtime
        .writer()
        .set_nat_mapped_ports(NatPortGrant::new(4900, None), None);
    rejected(&state);
    rejected(&selected(&authority));
    runtime.writer().set_nat_mapped_ports(None, None);
    rejected(&state); // the original assignment has not returned
    let current = selected(&authority);
    drop(runtime);
    rejected(&current);
}

struct LivePeer {
    runtime: crate::reachability::ReachabilityRuntimeLease,
    server: crate::reachability::ServerReachabilityLease,
    state: Arc<RwLock<Ed2kServerState>>,
}

impl LivePeer {
    fn new() -> Self {
        let authority = ReachabilityRuntimeAuthority::new();
        let runtime = authority.begin_runtime();
        let mut server = runtime.writer().begin_server_session().unwrap();
        server.activate();
        let mut state = selected(&authority);
        state.client_id = Some(hello().client_id);
        server
            .writer()
            .publish_peer_assignment(state.session_generation, state.client_id);
        Self {
            runtime,
            server,
            state: Arc::new(RwLock::new(state)),
        }
    }

    async fn follow(&self) -> Box<PromotionWatch> {
        PromotionWatch::subscribe(&hello(), Stock072a, &self.state)
            .await
            .unwrap()
    }

    async fn publish(&self, id: u32) {
        let mut state = self.state.write().await;
        state.client_id = Some(id);
        self.server
            .writer()
            .publish_peer_assignment(state.session_generation, state.client_id);
    }

    async fn promote(&self, pending: &mut PromotionWatch) {
        self.publish(u32::from_le_bytes(VISIBLE.octets())).await;
        tokio::time::timeout(Duration::from_secs(1), pending.wait())
            .await
            .unwrap();
        let request = pending.request().await.unwrap();
        assert_eq!(request, [OP_EMULEPROT, 1, 0, 0, 0, OP_PUBLICIP_REQ]);
    }
}

#[tokio::test(start_paused = true)]
async fn client_id_change_coalesces_duplicate_ids_and_checks_each_sockets_view() {
    let live = LivePeer::new();
    let mut pending = live.follow().await;
    let mut other = live.follow().await;
    assert!(pending.answer(VISIBLE).await.is_none());
    live.publish(hello().client_id).await;
    assert!(!pending.assignments.has_changed().unwrap());
    live.promote(&mut pending).await;
    live.promote(&mut other).await;
    assert!(pending.request().await.is_none());
    assert!(
        other
            .answer(Ipv4Addr::new(198, 51, 100, 21))
            .await
            .is_none()
    );
    assert_eq!(
        pending.answer(VISIBLE).await.unwrap()[6..],
        [198, 51, 100, 20, 203, 0, 113, 11]
    );
    assert!(
        PromotionWatch::subscribe(&hello(), AMuleGit320, &live.state)
            .await
            .is_none()
    );
    tokio::time::advance(Duration::from_secs(30)).await;
    assert!(pending.answer(VISIBLE).await.is_none());
}

#[tokio::test(start_paused = true)]
async fn client_id_change_cancels_when_the_proof_is_replaced_before_the_answer() {
    for event in 0..5 {
        let mut live = LivePeer::new();
        let mut pending = live.follow().await;
        live.promote(&mut pending).await;
        match event {
            0 => {
                live.runtime.retire();
            }
            1 => {
                live.server.retire();
            }
            2 => {
                live.publish(hello().client_id).await;
                live.publish(u32::from_le_bytes(VISIBLE.octets())).await;
            }
            3 => {
                let writer = live.runtime.writer();
                writer.set_nat_mapped_ports(NatPortGrant::new(51111, None), None);
                writer.set_nat_mapped_ports(None, None);
            }
            _ => {
                let mut replacement = live.runtime.writer().begin_server_session().unwrap();
                replacement.activate();
                live.state.write().await.session_generation += 1;
                let prior = std::mem::replace(&mut live.server, replacement);
                live.publish(u32::from_le_bytes(VISIBLE.octets())).await;
                prior
                    .writer()
                    .publish_peer_assignment(7, Some(hello().client_id));
                assert_eq!(pending.assignments.borrow().unwrap().generation, 8);
            }
        }
        assert!(pending.answer(VISIBLE).await.is_none(), "event {event}");
    }
}
