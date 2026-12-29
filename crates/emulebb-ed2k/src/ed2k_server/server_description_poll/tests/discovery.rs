use super::*;
use crate::ed2k_server::{Ed2kServerListEventReceiver, OP_SERVER_LIST_REQ2};

struct Poller {
    plan: watch::Sender<Ed2kServerConnectPlan>,
    sessions: watch::Sender<Option<PollSession>>,
    inbox: Ed2kServerListEventReceiver,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Poller {
    fn start(ports: &[u16]) -> Self {
        let config = Ed2kRuntimeConfig {
            obfuscation_enabled: false,
            add_servers_from_server: true,
            server_endpoints: std::iter::once(SELECTED_ENDPOINT.to_owned())
                .chain(ports.iter().map(|port| format!("127.0.0.1:{port}")))
                .collect(),
            ..Ed2kRuntimeConfig::default()
        };
        let (plan, receiver) = watch::channel(Ed2kServerConnectPlan::new(
            config,
            Ed2kServerConnectMode::Automatic,
        ));
        let (sessions, selected) = selected_poll_session();
        let (events, inbox) = ed2k_server_list_event_channel();
        let cancel = CancellationToken::new();
        let task = tokio::spawn(poll_server_descriptions(
            Ipv4Addr::LOCALHOST,
            receiver,
            selected,
            crate::reachability::ReachabilityRuntimeAuthority::new().reader(),
            Arc::default(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(true)),
            Some(events),
            cancel.clone(),
        ));
        Self {
            plan,
            sessions,
            inbox,
            cancel,
            task,
        }
    }

    async fn event(&mut self) -> Ed2kServerListEvent {
        tokio::time::timeout(Duration::from_secs(1), self.inbox.recv())
            .await
            .expect("verified metadata must not wait for the optional list")
            .unwrap()
    }

    async fn expect_metadata(&mut self, expected: &str) {
        assert!(matches!(
            self.event().await,
            Ed2kServerListEvent::StatusUpdated { users: 123, .. }
        ));
        assert!(matches!(
            self.event().await,
            Ed2kServerListEvent::MetadataUpdated { name: Some(name), .. } if name == expected
        ));
    }

    async fn stop(self) {
        self.cancel.cancel();
        tokio::time::timeout(Duration::from_secs(1), self.task)
            .await
            .expect("outstanding discovery should not hold shutdown")
            .unwrap();
    }
}

async fn begin_discovery(server: &UdpSocket) -> (u32, SocketAddr) {
    let (status, client) = receive_probe(server, OP_GLOBSERVSTATREQ).await;
    server
        .send_to(&status_reply(status, 123), client)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), async {
        let mut packet = [0; 64];
        let (len, peer) = server.recv_from(&mut packet).await.unwrap();
        assert_eq!(peer, client);
        assert_eq!(&packet[..len], &[OP_EDONKEYPROT, OP_SERVER_LIST_REQ2]);
        let (challenge, peer) = receive_probe(server, OP_SERVER_DESC_REQ).await;
        assert_eq!(peer, client);
        (challenge, peer)
    })
    .await
    .expect("send the description request before the list timeout")
}

async fn answer_description(server: &UdpSocket, name: &str) -> SocketAddr {
    let (challenge, client) = begin_discovery(server).await;
    server
        .send_to(&tagged_description_reply(challenge, name), client)
        .await
        .unwrap();
    client
}

fn list_reply(last_octet: u8) -> Vec<u8> {
    framed(
        OP_SERVER_LIST_RES,
        &[1, 198, 51, 100, last_octet, 0x35, 0x12],
    )
}

#[tokio::test]
async fn missing_lists_do_not_hold_metadata_or_the_next_paced_probe() {
    let (first, one, _one_crypt) = bind_plain_and_crypt_ports().await;
    let (second, two, _two_crypt) = bind_plain_and_crypt_ports().await;
    let mut poller = Poller::start(&[first, second]);
    let first_client = answer_description(&one, "First").await;
    poller.expect_metadata("First").await;

    // Only advance the mock clock between real socket operations.
    tokio::time::pause();
    tokio::time::advance(SERVER_METADATA_PACING / 2).await;
    tokio::task::yield_now().await;
    let mut packet = [0; 64];
    assert!(matches!(
        two.try_recv_from(&mut packet),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
    ));
    tokio::time::advance(SERVER_METADATA_PACING / 2 + Duration::from_millis(5)).await;
    tokio::task::yield_now().await;
    tokio::time::resume();
    tokio::time::timeout(Duration::from_secs(1), answer_description(&two, "Second"))
        .await
        .expect("the next server should be probed after the ordinary pacing interval");
    poller.expect_metadata("Second").await;

    tokio::time::pause();
    tokio::time::advance(SERVER_METADATA_RESPONSE_TIMEOUT).await;
    tokio::task::yield_now().await;
    tokio::time::resume();
    one.send_to(&list_reply(8), first_client).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), poller.inbox.recv())
            .await
            .is_err()
    );
    assert!(!poller.task.is_finished());
    poller.stop().await;
}

#[tokio::test]
async fn late_list_survives_feedback_and_does_not_consume_the_next_servers_reply() {
    let (first, one, _one_crypt) = bind_plain_and_crypt_ports().await;
    let (second, two, _two_crypt) = bind_plain_and_crypt_ports().await;
    let mut poller = Poller::start(&[first, second]);
    let first_client = answer_description(&one, "First").await;
    poller.expect_metadata("First").await;

    let mut config = poller.plan.borrow().config().clone();
    config.server_entries.push(Ed2kServerEntry {
        host: "127.0.0.1".into(),
        port: first,
        name: Some("First".into()),
        ..Ed2kServerEntry::default()
    });
    poller.plan.send_replace(Ed2kServerConnectPlan::new(
        config,
        Ed2kServerConnectMode::Automatic,
    ));
    let (challenge, client) = begin_discovery(&two).await;
    let unrelated = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    unrelated
        .send_to(&list_reply(99), first_client)
        .await
        .unwrap();
    unrelated.send_to(&list_reply(99), client).await.unwrap();
    two.send_to(
        &tagged_description_reply(challenge ^ (1 << 16), "Stale"),
        client,
    )
    .await
    .unwrap();
    one.send_to(&list_reply(8), first_client).await.unwrap();
    two.send_to(&tagged_description_reply(challenge, "Second"), client)
        .await
        .unwrap();
    poller.expect_metadata("Second").await;
    assert_eq!(
        poller.event().await,
        Ed2kServerListEvent::DiscoveredServers(vec![(Ipv4Addr::new(198, 51, 100, 8), 4661)])
    );
    poller.stop().await;
}

#[tokio::test]
async fn opting_out_retires_an_outstanding_list_and_skips_new_requests() {
    let (first, one, _one_crypt) = bind_plain_and_crypt_ports().await;
    let (second, two, _two_crypt) = bind_plain_and_crypt_ports().await;
    let mut poller = Poller::start(&[first]);
    let client = answer_description(&one, "First").await;
    poller.expect_metadata("First").await;
    poller
        .plan
        .send_replace(automatic_plan(Some(format!("127.0.0.1:{second}"))));
    one.send_to(&list_reply(8), client).await.unwrap();
    answer_metadata_poll(&two, "Second").await;
    poller.expect_metadata("Second").await;
    poller.stop().await;
}

#[tokio::test]
async fn retiring_the_login_discards_both_replies_and_buffered_status() {
    let (port, server, _crypt) = bind_plain_and_crypt_ports().await;
    let mut poller = Poller::start(&[port]);
    let (challenge, client) = begin_discovery(&server).await;
    poller.sessions.send_replace(None);
    server.send_to(&list_reply(8), client).await.unwrap();
    server
        .send_to(&tagged_description_reply(challenge, "Retired"), client)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(200), poller.inbox.recv())
            .await
            .is_err()
    );
    poller.stop().await;
}

#[tokio::test]
async fn route_replacement_discards_a_deferred_list_even_with_the_same_endpoints() {
    let (port, server, _crypt) = bind_plain_and_crypt_ports().await;
    let mut poller = Poller::start(&[port]);
    let client = answer_description(&server, "First").await;
    poller.expect_metadata("First").await;
    let mut config = poller.plan.borrow().config().clone();
    config.egress_route = crate::networking::EgressRoute::UnavailableInterface;
    poller.plan.send_replace(Ed2kServerConnectPlan::new(
        config,
        Ed2kServerConnectMode::Automatic,
    ));
    server.send_to(&list_reply(8), client).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(200), poller.inbox.recv())
            .await
            .is_err()
    );
    poller.stop().await;
}

#[tokio::test]
async fn valid_list_does_not_mask_a_missing_description() {
    let (port, peer, _crypt) = bind_plain_and_crypt_ports().await;
    let mut server = plain_server(port);
    let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let (events, mut inbox) = ed2k_server_list_event_channel();
    let (result, ()) = tokio::join!(
        poll_one_server_with_timeouts(
            &client,
            &mut server,
            || None,
            true,
            &events,
            Duration::from_secs(1),
            Duration::from_millis(500),
        ),
        async {
            let (_, source) = begin_discovery(&peer).await;
            peer.send_to(&list_reply(8), source).await.unwrap();
        }
    );
    assert_eq!(result.unwrap_err().to_string(), "response timed out");
    assert!(matches!(
        inbox.try_recv().unwrap(),
        Ed2kServerListEvent::StatusUpdated { .. }
    ));
    assert!(matches!(
        inbox.try_recv().unwrap(),
        Ed2kServerListEvent::DiscoveredServers(_)
    ));
    assert!(inbox.try_recv().is_err());
}
