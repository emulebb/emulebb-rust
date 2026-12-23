use super::*;
use crate::reachability::PublicIpObserver;
use std::sync::atomic::Ordering;

struct RevokeOnExit(Arc<AtomicBool>);

impl PublicIpObserver for RevokeOnExit {
    fn observed(&self, _: Ipv4Addr) {
        self.0.store(true, Ordering::Release);
    }
}

#[tokio::test]
async fn rejected_login_exit_stops_before_any_followup_frame_or_success_event() {
    for (client_id, reported) in [
        (0x4030_2010, None),
        (42, Some(Ipv4Addr::new(192, 0, 2, 44))),
    ] {
        let (mut session, mut peer, mut events, mut context, authority) =
            connected_id_change_fixture().await;
        context.add_servers_from_server = true;
        context.probe_search_term = Some("sample".to_owned());
        let active = active_server_reachability(&authority);
        let observer: Arc<dyn PublicIpObserver> =
            Arc::new(RevokeOnExit(Arc::clone(&context.shutdown)));
        active._runtime.observe_public_ips(&observer);
        let result = handle_server_packet(
            &mut session,
            id_change_packet(client_id, 0, reported),
            &context,
            &active.writer,
            true,
        )
        .await;
        assert!(result.is_err());
        assert!(context.shutdown.load(Ordering::Acquire));
        assert_eq!(context.last_client_id.load(Ordering::Relaxed), 0);
        assert!(events.try_recv().is_err());
        drop(session);
        let mut bytes = Vec::new();
        peer.read_to_end(&mut bytes).await.unwrap();
        assert!(bytes.is_empty(), "rejected login emitted a follow-up frame");
    }
}
