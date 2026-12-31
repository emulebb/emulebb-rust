use super::*;
use crate::kad_hello::kad_source_udp_advertisement;
use emulebb_ed2k::{
    kad_firewall::FirewallUdpPacketOutcome,
    reachability::{NatPortGrant, ReachabilityRuntimeAuthority, ReachabilityRuntimeLease},
};
use emulebb_kad_dht::DhtConfig;
use std::net::{IpAddr, Ipv4Addr};

const PUBLIC: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);
const FIRST: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 4));
const SECOND: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));

struct Fixture {
    dht: DhtNode,
    state: Mutex<KadFirewallState>,
    _lease: ReachabilityRuntimeLease,
    writer: RuntimeReachabilityWriter,
    reader: ExternalReachability,
    shutdown: AtomicBool,
    local: u16,
    external: u16,
}

impl Fixture {
    async fn new(translated: bool) -> Self {
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        dht.set_public_ip_for_udp_keys(Some(PUBLIC)).await;
        let authority = ReachabilityRuntimeAuthority::new();
        let lease = authority.begin_runtime();
        let writer = lease.writer();
        writer.set_fallback_public_ip(PUBLIC);
        writer.set_nat_mapped_ports(None, NatPortGrant::new(45000, None));
        let local = dht.bind_addr().unwrap().port();
        let external = if translated {
            if local == 51000 { 51001 } else { 51000 }
        } else {
            local
        };
        let mut state = KadFirewallState::default();
        let now = OffsetDateTime::now_utc();
        assert!(state.begin_udp_check_for_binding(
            [FIRST],
            [local, external],
            now,
            dht.udp_probe_binding(),
            Instant::now() + IDLE,
        ));
        let FirewallUdpPacketOutcome::Open(open) =
            state.record_firewall_udp_packet(FIRST, 0, external, now)
        else {
            panic!("initial route")
        };
        super::super::apply_kad_udp_firewall_check_result(
            &state,
            &writer,
            Some(PUBLIC),
            Some(open),
        );
        Self {
            dht,
            state: Mutex::new(state),
            _lease: lease,
            writer,
            reader: authority.reader(),
            shutdown: AtomicBool::new(false),
            local,
            external,
        }
    }

    async fn watch(&self) -> PortWatch<'_> {
        let mut watch = PortWatch::new(
            &self.dht,
            &self.state,
            &self.reader,
            &self.writer,
            &self.shutdown,
        );
        let mut state = self.state.lock().await;
        assert_eq!(
            watch.finish(&mut state, self.dht.udp_probe_binding(), Round::Completed),
            Round::Completed
        );
        watch
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.dht.close_transport();
    }
}

#[tokio::test(start_paused = true)]
async fn quiet_translation_expires_without_reporters_and_falls_back_to_a_live_grant() {
    let f = Fixture::new(true).await;
    let mut watch = f.watch().await;
    let start = Instant::now();
    let binding = f.dht.udp_probe_binding();
    assert_eq!(f.reader.advertised_udp_port(f.local), f.external);
    assert!(
        tokio::time::timeout(
            MAX_SILENCE - Duration::from_secs(1),
            watch.wait_for_change()
        )
        .await
        .is_err()
    );
    assert_eq!(f.reader.advertised_udp_port(f.local), f.external);
    assert_eq!(watch.wait_for_change().await, binding);
    assert_eq!(start.elapsed().as_secs(), MAX_SILENCE.as_secs());
    let mut state = f.state.lock().await;
    assert_eq!(
        state.current_udp_verdict(binding, OffsetDateTime::now_utc()),
        None
    );
    assert!(!state.is_udp_firewalled());
    assert_eq!(f.reader.advertised_udp_port(f.local), 45000);
    assert_eq!(
        watch.finish(&mut state, binding, Round::Completed),
        Round::DiscoveryFailed
    );
    f.writer.set_nat_mapped_ports(None, None);
    assert_eq!(f.reader.advertised_udp_port(f.local), f.local);
}

#[tokio::test(start_paused = true)]
async fn remap_blocks_direct_publication_until_two_independent_inbound_helpers_answer() {
    let f = Fixture::new(true).await;
    let mut watch = f.watch().await;
    let old = watch.route.as_ref().unwrap().proof;
    let binding = f.dht.udp_probe_binding();
    let mut state = f.state.lock().await;
    let tags = |s: &KadFirewallState| kad_source_udp_advertisement(&f.dht, &f.reader, s, f.local);
    assert_eq!(tags(&state).1, None);
    let new = if f.local == 52000 { 52001 } else { 52000 };
    watch.discovered(&mut state, binding, new);
    assert!(tags(&state) == (None, Some(f.local)));
    assert_eq!(f.reader.advertised_udp_port(f.local), 45000);
    let now = OffsetDateTime::now_utc();
    assert_eq!(
        state.record_firewall_udp_packet(FIRST, 0, f.local, now),
        FirewallUdpPacketOutcome::Ignored
    );
    assert!(state.begin_udp_check_for_binding(
        [FIRST, SECOND],
        [f.local, new],
        now,
        binding,
        Instant::now() + IDLE,
    ));
    assert_eq!(
        state.record_firewall_udp_packet(FIRST, 0, new, now),
        FirewallUdpPacketOutcome::Recorded
    );
    assert_eq!(
        state.record_firewall_udp_packet(FIRST, 0, new, now),
        FirewallUdpPacketOutcome::Ignored
    );
    assert!(tags(&state) == (None, Some(f.local)));
    let FirewallUdpPacketOutcome::Open(open) =
        state.record_firewall_udp_packet(SECOND, 0, new, now)
    else {
        panic!("second independent helper should restore the route")
    };
    super::super::apply_kad_udp_firewall_check_result(&state, &f.writer, Some(PUBLIC), Some(open));
    assert_eq!(
        watch.finish(&mut state, binding, Round::Completed),
        Round::Completed
    );
    assert!(!state.retire_udp_peer_verification(old));
    f.writer.retire_udp_peer_verification(old);
    assert_eq!(f.reader.advertised_udp_port(f.local), new);
    assert_eq!(tags(&state).0.unwrap().verified_port, Some(new));
    assert_eq!(tags(&state).1, None);
}

#[tokio::test(start_paused = true)]
async fn internal_port_and_replaced_socket_never_schedule_translation_checks() {
    let f = Fixture::new(false).await;
    let mut watch = f.watch().await;
    assert!(watch.route.is_none());
    assert!(
        tokio::time::timeout(MAX_SILENCE * 2, watch.wait_for_change())
            .await
            .is_err()
    );
    assert_eq!(f.reader.advertised_udp_port(f.local), f.local);

    let f = Fixture::new(true).await;
    let mut watch = f.watch().await;
    let old = f.dht.udp_probe_binding();
    f.dht.set_running(false);
    f.dht.set_running(true);
    assert_ne!(old, f.dht.udp_probe_binding());
    assert!(
        tokio::time::timeout(MAX_SILENCE * 2, watch.wait_for_change())
            .await
            .is_err()
    );
    let state = f.state.lock().await;
    assert!(
        kad_source_udp_advertisement(&f.dht, &f.reader, &state, f.local) == (None, Some(f.local))
    );
}

#[tokio::test(start_paused = true)]
async fn active_traffic_only_defers_one_slot_and_pongs_never_renew_inbound_evidence() {
    let f = Fixture::new(true).await;
    let mut watch = f.watch().await;
    let route = watch.route.as_mut().unwrap();
    let original = route.proof;
    assert!(route.defer_for_traffic(1));
    assert!(!route.defer_for_traffic(2));
    for counter in 3..=130 {
        tokio::time::advance(IDLE).await;
        f.writer.set_fallback_public_ip(PUBLIC);
        if counter == 127 {
            assert!(f.reader.udp_port_is_peer_confirmed());
        }
        route.confirmed(counter);
        assert!(!route.expired());
        assert!(!route.defer_for_traffic(counter));
    }
    assert_eq!(route.proof, original);
    assert!(!f.reader.udp_port_is_peer_confirmed());
    let state = f.state.lock().await;
    assert!(
        state
            .current_udp_peer_verification(
                f.dht.udp_probe_binding(),
                original.observed_at + time::SignedDuration::minutes(126)
            )
            .is_none()
    );
    route.confirmed_at -= time::SignedDuration::minutes(5);
    assert!(route.expired(), "suspend also ages the sample");
}

#[tokio::test]
async fn quiet_check_needs_one_pong_for_the_known_port_but_corroboration_for_change() {
    use Observation::{Changed, Missing, Same};
    for (answers, expected, packets) in [
        ([Some(51000), None, None], Same, 1),
        ([None, None, None], Missing, 1),
        ([Some(52000), None, None], Missing, 3),
        ([Some(52000), Some(52000), None], Changed, 2),
        ([Some(52000), Some(51000), Some(51000)], Same, 3),
        ([Some(52000), Some(51000), Some(53000)], Changed, 3),
    ] {
        let peers: Vec<_> = (1..=3)
            .map(|i| SocketAddr::from(([192, 0, 2, i], 4672)))
            .collect();
        let mut sent = 0;
        let result = corroborate(peers.clone(), 51000, |addr| {
            assert_eq!(addr, peers[sent]);
            sent += 1;
            std::future::ready(answers[sent - 1])
        })
        .await;
        assert_eq!((result, sent), (expected, packets));
    }
}
