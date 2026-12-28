use super::*;
use crate::reachability::PublicIpObserver;
use std::sync::atomic::Ordering;

struct RevokeOnExit(Arc<AtomicBool>);

impl PublicIpObserver for RevokeOnExit {
    fn observed(&self, _: Ipv4Addr) {
        self.0.store(true, Ordering::Release);
    }
}

fn login_with_tail(client_id: u32, report: Option<Ipv4Addr>, trailer: bool) -> Ed2kPacket {
    let mut packet = id_change_packet(client_id, 0, report);
    if trailer {
        assert_eq!(packet.payload.len(), 16);
        // A nonzero extension must never become the address at offset 12.
        packet.payload.extend_from_slice(&[203, 0, 113, 19]);
    }
    packet
}

#[tokio::test]
async fn low_id_reports_after_route_replacement_preserve_independent_exit_evidence() {
    use crate::reachability::ReachabilityUpdate::{Changed, RejectedStale};

    let prior = Ipv4Addr::new(192, 0, 2, 1);
    let ordinary = Ipv4Addr::new(198, 51, 100, 26);
    let zero_tail = Ipv4Addr::new(198, 51, 100, 0);
    let other = Ipv4Addr::new(203, 0, 113, 44);
    for (reported, trailer, expected) in [
        (None, false, None),
        (Some(Ipv4Addr::UNSPECIFIED), false, None),
        (Some(Ipv4Addr::UNSPECIFIED), true, None),
        (Some(ordinary), false, Some(ordinary)),
        (Some(ordinary), true, Some(ordinary)),
        // Stock eMule ignores a LowID-shaped reported value. Test this
        // separately from an independently observed host ending in .0.
        (Some(zero_tail), false, None),
        (Some(zero_tail), true, None),
    ] {
        for fallback in [None, Some(zero_tail), Some(other)] {
            let (mut session, mut peer, _events, context, authority) =
                connected_id_change_fixture().await;
            let old = active_server_reachability(&authority);
            let prior_writer = old._runtime.writer();
            assert_eq!(prior_writer.set_fallback_public_ip(prior), Changed);
            assert_eq!(old.writer.set_server_public_ip(prior), Changed);
            let live = active_server_reachability(&authority);
            assert_eq!(context.public_ip.get(), None);
            if let Some(ip) = fallback {
                assert_eq!(live._runtime.writer().set_fallback_public_ip(ip), Changed);
            }
            let independent = context.public_ip.snapshot().stun_public_ip_observation();
            assert_eq!(independent.map(|seen| seen.address), fallback);
            // Simulate replacement of an earlier observation on this login.
            assert_eq!(live.writer.set_server_public_ip(prior), Changed);
            let observed = Arc::new(AtomicBool::new(false));
            let observer: Arc<dyn PublicIpObserver> = Arc::new(RevokeOnExit(Arc::clone(&observed)));
            live._runtime.observe_public_ips(&observer);
            handle_server_packet(
                &mut session,
                login_with_tail(42, reported, trailer),
                &context,
                &live.writer,
                false,
            )
            .await
            .unwrap();
            assert_eq!(session.assigned_client_id, Some(42));
            assert_eq!(context.last_client_id.load(Ordering::Relaxed), 42);
            read_single_offer_file(&mut peer, 0).await;
            let snapshot = context.public_ip.snapshot();
            assert_eq!(
                snapshot
                    .server_public_ip_observation()
                    .map(|seen| seen.address),
                expected
            );
            assert_eq!(snapshot.stun_public_ip_observation(), independent);
            assert_eq!(snapshot.public_ip(), expected.or(fallback));
            assert_eq!(observed.load(Ordering::Acquire), expected.is_some());

            assert_eq!(old.writer.set_server_public_ip(prior), RejectedStale);
            assert_eq!(old.writer.clear_server_public_ip(), RejectedStale);
            assert_eq!(prior_writer.set_fallback_public_ip(prior), RejectedStale);
            drop(old);
            assert_eq!(context.public_ip.snapshot(), snapshot);
        }
    }
}

#[tokio::test]
async fn rejected_login_exit_stops_before_any_followup_frame_or_success_event() {
    for (client_id, reported, trailer) in [
        (0x4030_2010, None, false),
        (42, Some(Ipv4Addr::new(192, 0, 2, 44)), false),
        (42, Some(Ipv4Addr::new(192, 0, 2, 44)), true),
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
            login_with_tail(client_id, reported, trailer),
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
