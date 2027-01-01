use super::*;

#[path = "retry_tests/renewal.rs"]
mod renewal;
use std::sync::atomic::AtomicBool;

struct Gateway {
    fake: FakeProvider,
    restarted: AtomicBool,
    slow: AtomicBool,
    denied: AtomicBool,
    optional_attempts: AtomicUsize,
    missing: AtomicBool,
    optional_denied: AtomicBool,
    invalidated: AtomicBool,
    lost_tcp: AtomicBool,
    lost: AtomicBool,
    permanent: AtomicBool,
    releasing: tokio::sync::Notify,
    hold_release: AtomicBool,
    finish_release: tokio::sync::Notify,
}

impl Gateway {
    fn new(backend: NatBackend) -> Arc<Self> {
        Arc::new(Self {
            fake: FakeProvider {
                grant_secs: Some(120),
                backend,
                failures_before_success: AtomicUsize::new(0),
                reconcile_calls: AtomicUsize::new(0),
                release_calls: AtomicUsize::new(0),
            },
            restarted: AtomicBool::new(false),
            slow: AtomicBool::new(false),
            denied: AtomicBool::new(false),
            optional_attempts: AtomicUsize::new(0),
            missing: AtomicBool::new(false),
            optional_denied: AtomicBool::new(false),
            invalidated: AtomicBool::new(false),
            lost_tcp: AtomicBool::new(false),
            lost: AtomicBool::new(false),
            permanent: AtomicBool::new(false),
            releasing: Default::default(),
            hold_release: AtomicBool::new(false),
            finish_release: Default::default(),
        })
    }

    fn fail(&self, count: usize) {
        self.fake
            .failures_before_success
            .store(count, Ordering::SeqCst);
    }

    fn attempts(&self) -> usize {
        self.fake.reconcile_calls.load(Ordering::SeqCst)
    }

    fn udp_attempts(&self) -> usize {
        self.optional_attempts.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PortMappingProvider for Gateway {
    fn backend(&self) -> NatBackend {
        self.fake.backend
    }

    async fn reconcile(
        &self,
        config: &NatConfig,
        mappings: &[MappingSpec],
        status: Arc<RwLock<NatStatus>>,
    ) -> Result<()> {
        if self.restarted.load(Ordering::SeqCst) {
            let mut attempt = status.write().await;
            attempt.backend = Some(self.backend());
            attempt.gateway_generation = 1;
        }
        if self.slow.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_secs(21)).await;
        }
        if self.denied.load(Ordering::SeqCst)
            && mappings
                .iter()
                .any(|spec| spec.exposure == MappingExposure::Required)
        {
            self.fake.reconcile_calls.fetch_add(1, Ordering::SeqCst);
            return Err(emulebb_miniupnpc::AddPortMappingError {
                code: Some(606),
                description: "not authorized".into(),
            }
            .into());
        }
        self.fake
            .reconcile(config, mappings, Arc::clone(&status))
            .await?;
        if self.backend() == NatBackend::PcpNatpmp {
            // Only a successful MAP supplies a gateway and a fresh WAN tuple.
            // A failed renewal above can report an epoch without either.
            let mut attempt = status.write().await;
            let grant = &attempt.mappings[0];
            attempt.gateway = Some(SelectedGateway {
                backend: self.backend(),
                control_url: "pcp://192.0.2.1:5351".into(),
                local_ip: Some(grant.local_addr.ip().to_string()),
                gateway_ip: Some("192.0.2.1".into()),
                external_ip: Some(grant.external_addr.ip().to_string()),
            });
        }
        if self.lost_tcp.load(Ordering::SeqCst)
            && let Some(tcp) = mappings
                .iter()
                .find(|spec| spec.protocol == TransportProtocol::Tcp)
        {
            let mut snapshot = status.write().await;
            if self.backend() == NatBackend::Upnp {
                snapshot.mappings.clear();
                snapshot.invalidated_mappings.push(tcp.clone());
                bail!("mapping no longer belongs to this client");
            }
            let bad = snapshot
                .mappings
                .iter_mut()
                .find(|mapping| mapping.protocol == TransportProtocol::Tcp)
                .unwrap();
            bad.external_addr.set_port(0);
        }
        if self.permanent.load(Ordering::SeqCst) {
            for mapping in &mut status.write().await.mappings {
                mapping.lease = MappingLease::Permanent;
            }
        }
        if let Some(udp) = mappings
            .iter()
            .find(|spec| spec.exposure == MappingExposure::Preferred)
        {
            self.optional_attempts.fetch_add(1, Ordering::SeqCst);
            if self.missing.load(Ordering::SeqCst) {
                let mut guard = status.write().await;
                guard.mappings.retain(|mapping| mapping.name != udp.name);
                if self.optional_denied.load(Ordering::SeqCst) {
                    guard.refused_mappings.push(udp.clone());
                }
                if self.invalidated.load(Ordering::SeqCst) {
                    guard.invalidated_mappings.push(udp.clone());
                }
            }
        }
        Ok(())
    }

    fn request_route_loss(&self) {
        self.lost.store(true, Ordering::SeqCst);
    }

    async fn release(&self, config: &NatConfig) -> Result<()> {
        if self.hold_release.load(Ordering::SeqCst) {
            self.releasing.notify_one();
            self.finish_release.notified().await;
        }
        self.fake.release(config).await
    }
}

fn manager(history: NatRetryHistory, gateways: &[&Arc<Gateway>]) -> NatManager {
    let mut tcp = sample_mapping();
    tcp.name = "ed2k".into();
    tcp.protocol = TransportProtocol::Tcp;
    let mut udp = sample_mapping();
    udp.exposure = MappingExposure::Preferred;
    let mut builder = NatManagerBuilder::new(NatConfig {
        enabled: true,
        backend_order: gateways.iter().map(|gateway| gateway.backend()).collect(),
        ..NatConfig::default()
    })
    .with_retry_history(history)
    .with_mappings(vec![tcp, udp]);
    for gateway in gateways {
        builder = builder.with_provider((*gateway).clone());
    }
    builder.build()
}

async fn advance(seconds: u64) {
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::task::yield_now().await;
}

async fn automatic_attempt(
    nat: &NatManager,
    history: &mut retry::History,
) -> (Result<()>, retry::RefreshSchedule) {
    reconcile_once(
        &nat.config,
        &nat.mappings,
        &nat.providers,
        Arc::clone(&nat.status),
        &nat.retirement,
        history,
        false,
    )
    .await
}

#[tokio::test(start_paused = true)]
async fn full_and_udp_only_renewals_keep_their_deadline_before_the_first_wait() {
    let second = Duration::from_secs(1);
    for denied_tcp in [false, true] {
        let gateway = Gateway::new(NatBackend::PcpNatpmp);
        gateway.denied.store(denied_tcp, Ordering::SeqCst);
        let mut nat = manager(NatRetryHistory::default(), &[&gateway]);
        nat.config.require_initial_mapping = false;
        let mut history = retry::History::default();
        let (result, next) = automatic_attempt(&nat, &mut history).await;
        assert_eq!(result.is_err(), denied_tcp);
        assert_eq!(gateway.udp_attempts(), 1);
        assert_eq!(
            nat.status.read().await.mappings.len(),
            if denied_tcp { 1 } else { 2 }
        );

        // One monotonic second and 150 wall seconds pass between confirming
        // the 120-second grant and the manager's first poll of the timer.
        let resumed = Instant::now() + second;
        let wall = SystemTime::now() + 150 * second;
        assert_eq!(next.next_check(resumed, wall), Some(resumed));
        let attempts = if denied_tcp { 2 } else { 1 };
        assert_eq!(gateway.attempts(), attempts);
        if denied_tcp {
            // Reproduce the same jump in the partial owner's private timer.
            // Leave its monotonic deadline and the TCP refusal untouched.
            let wake = retry::partial_pcp_renewal(&mut history);
            let at = MappingLease::Finite(*wake).valid_until().unwrap();
            let (start, end) = wake.wall_confirmation();
            *wake =
                MappingDeadline::from_confirmation(at, start - 150 * second, end - 150 * second);
            tokio::time::advance(second).await;
            assert!(automatic_attempt(&nat, &mut history).await.0.is_err());
            assert_eq!(gateway.udp_attempts(), 2);
            assert_eq!(gateway.attempts(), attempts + 1);
            // The new grant re-arms the timer. An immediate wake is a no-op.
            assert!(automatic_attempt(&nat, &mut history).await.0.is_err());
            assert_eq!(gateway.attempts(), attempts + 1);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn sleep_does_not_clear_discovery_cooldowns_or_rearm_denied_transports() {
    for denied in [false, true] {
        let gateway = Gateway::new(NatBackend::Upnp);
        if denied {
            gateway.denied.store(true, Ordering::SeqCst);
            gateway.missing.store(true, Ordering::SeqCst);
            gateway.optional_denied.store(true, Ordering::SeqCst);
        } else {
            gateway.fail(1);
        }
        let mut nat = manager(NatRetryHistory::default(), &[&gateway]);
        nat.config.require_initial_mapping = false;
        let mut history = retry::History::default();
        let now = Instant::now();
        let (result, next) = automatic_attempt(&nat, &mut history).await;
        assert!(result.is_err());
        let wall = SystemTime::now() + Duration::from_secs(7200);
        assert_eq!(
            next.next_check(now, wall),
            (!denied).then_some(now + Duration::from_secs(3600)),
        );
        let attempts = gateway.attempts();
        assert!(automatic_attempt(&nat, &mut history).await.0.is_err());
        assert_eq!(gateway.attempts(), attempts);
    }
}

#[tokio::test(start_paused = true)]
async fn discovery_cooldown_survives_same_route_restart_but_not_a_new_route() {
    let history = NatRetryHistory::default();
    let upnp = Gateway::new(NatBackend::Upnp);
    let pcp = Gateway::new(NatBackend::PcpNatpmp);
    upnp.fail(2);
    pcp.fail(2);
    let first = manager(history.clone(), &[&upnp, &pcp]);
    first.start().await.unwrap_err();
    first.stop().await.unwrap();
    advance(900).await;
    let second = manager(history, &[&upnp, &pcp]);
    second.start().await.unwrap_err();
    advance(2699).await;
    assert_eq!((upnp.attempts(), pcp.attempts()), (1, 1));
    advance(1).await;
    assert_eq!((upnp.attempts(), pcp.attempts()), (2, 2));
    second.stop().await.unwrap();
    let third = manager(NatRetryHistory::default(), &[&upnp, &pcp]);
    third.start().await.unwrap();
    assert_eq!((upnp.attempts(), pcp.attempts()), (3, 2));
    third.stop().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn recovery_doubles_to_five_minutes_and_resets_on_success() {
    let pcp = Gateway::new(NatBackend::PcpNatpmp);
    let nat = manager(NatRetryHistory::default(), &[&pcp]);
    nat.start().await.unwrap();
    pcp.fail(6);
    advance(60).await;
    assert_eq!(pcp.attempts(), 2);
    for delay in [30, 60, 120, 240, 300, 300] {
        let before = pcp.attempts();
        advance(delay - 1).await;
        assert_eq!(pcp.attempts(), before);
        advance(1).await;
        assert_eq!(pcp.attempts(), before + 1);
    }
    assert_eq!(nat.status().await.mappings.len(), 2);
    pcp.fail(1);
    advance(60).await;
    advance(30).await;
    assert_eq!(pcp.attempts(), 10);
    nat.stop().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn healthy_fallback_owns_renewals_even_when_primary_is_due() {
    let upnp = Gateway::new(NatBackend::Upnp);
    let pcp = Gateway::new(NatBackend::PcpNatpmp);
    upnp.fail(1);
    let nat = manager(NatRetryHistory::default(), &[&upnp, &pcp]);
    nat.start().await.unwrap();
    for _ in 0..61 {
        advance(60).await;
    }
    assert_eq!((upnp.attempts(), pcp.attempts()), (1, 62));
    pcp.fail(1);
    advance(60).await;
    assert_eq!((upnp.attempts(), pcp.attempts()), (2, 63));
    assert_eq!(nat.status().await.backend, Some(NatBackend::Upnp));
    nat.stop().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn missing_udp_does_not_reprobe_or_starve_tcp_and_recovers_after_success() {
    let pcp = Gateway::new(NatBackend::PcpNatpmp);
    pcp.missing.store(true, Ordering::SeqCst);
    let nat = manager(NatRetryHistory::default(), &[&pcp]);
    nat.start().await.unwrap();
    for _ in 0..59 {
        advance(60).await;
        assert_eq!(nat.status().await.mappings.len(), 1);
    }
    assert_eq!((pcp.attempts(), pcp.udp_attempts()), (60, 1));
    pcp.missing.store(false, Ordering::SeqCst);
    advance(60).await;
    assert_eq!(nat.status().await.mappings.len(), 2);
    pcp.missing.store(true, Ordering::SeqCst);
    advance(60).await;
    assert_eq!(pcp.udp_attempts(), 3);
    advance(30).await;
    assert_eq!(pcp.udp_attempts(), 4);
    nat.stop().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn partial_renewal_keeps_the_original_udp_deadline_and_recovery_schedule() {
    let pcp = Gateway::new(NatBackend::PcpNatpmp);
    let mut nat = manager(NatRetryHistory::default(), &[&pcp]);
    let internal = nat.mappings[1].local_addr.port();
    let translated = 42_000;
    nat.mappings[0].preferred_external_port = Some(translated);
    nat.mappings[1].preferred_external_port = Some(translated);
    let authority = crate::reachability::ReachabilityRuntimeAuthority::new();
    let lease = authority.begin_runtime();
    let reader = authority.reader();
    nat.reachability = Arc::new(NatPortPublisher::new(lease.writer(), internal, internal));

    nat.start().await.unwrap();
    let udp = nat.status().await.mappings[1].clone();
    assert_eq!(reader.advertised_udp_port(internal), translated);
    assert_eq!(reader.advertised_tcp_port(internal), translated);
    pcp.missing.store(true, Ordering::SeqCst);
    advance(60).await;
    assert_eq!(nat.status().await.mappings[1], udp);
    advance(30).await;
    assert_eq!(pcp.udp_attempts(), 3);
    advance(29).await;
    assert_eq!(reader.advertised_udp_port(internal), translated);
    assert_eq!(nat.status().await.mappings[1], udp);
    advance(1).await;
    assert_eq!(reader.advertised_udp_port(internal), internal);
    assert_eq!(reader.advertised_tcp_port(internal), translated);
    assert_eq!(nat.status().await.mappings.len(), 1);

    pcp.missing.store(false, Ordering::SeqCst);
    advance(29).await;
    assert_eq!(pcp.udp_attempts(), 3);
    advance(1).await;
    assert_eq!(pcp.udp_attempts(), 4);
    assert_eq!(reader.advertised_udp_port(internal), translated);
    nat.stop().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn lost_tcp_grant_is_withdrawn_before_expiry_but_a_timeout_retains_it() {
    for backend in [NatBackend::Upnp, NatBackend::PcpNatpmp] {
        let gateway = Gateway::new(backend);
        let mut nat = manager(NatRetryHistory::default(), &[&gateway]);
        let internal = nat.mappings[0].local_addr.port();
        assert_eq!(internal, nat.mappings[1].local_addr.port());
        let mapped = 42_421;
        for spec in &mut nat.mappings {
            spec.preferred_external_port = Some(mapped);
        }
        let authority = crate::reachability::ReachabilityRuntimeAuthority::new();
        let lease = authority.begin_runtime();
        let reader = authority.reader();
        nat.reachability = Arc::new(NatPortPublisher::new(lease.writer(), internal, internal));
        let ports = || {
            (
                reader.advertised_tcp_port(internal),
                reader.advertised_udp_port(internal),
            )
        };
        nat.start().await.unwrap();
        assert_eq!(ports(), (mapped, mapped));
        gateway.fail(1);
        advance(60).await;
        assert_eq!(ports(), (mapped, mapped), "a timeout is not a revocation");
        gateway.lost_tcp.store(true, Ordering::SeqCst);
        advance(30).await;
        assert_eq!(
            ports(),
            (internal, mapped),
            "{backend} confirmed TCP removal"
        );
        let status = nat.status().await;
        assert!(status.last_error.is_some());
        assert_eq!(status.mappings.len(), 1);
        assert_eq!(status.mappings[0].protocol, TransportProtocol::Udp);
        gateway.lost_tcp.store(false, Ordering::SeqCst);
        nat.reconcile_now().await.unwrap();
        assert_eq!(ports(), (mapped, mapped));
        nat.stop().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn denied_tcp_does_not_starve_a_working_udp_or_rearm_tcp() {
    for backend in [NatBackend::Upnp, NatBackend::PcpNatpmp] {
        let gateway = Gateway::new(backend);
        let mut nat = manager(NatRetryHistory::default(), &[&gateway]);
        let internal = nat.mappings[0].local_addr.port();
        for spec in &mut nat.mappings {
            spec.preferred_external_port = Some(42_222);
        }
        let authority = crate::reachability::ReachabilityRuntimeAuthority::new();
        let lease = authority.begin_runtime();
        let reader = authority.reader();
        nat.reachability = Arc::new(NatPortPublisher::new(lease.writer(), internal, internal));
        nat.start().await.unwrap();
        gateway.denied.store(true, Ordering::SeqCst);
        advance(60).await;
        assert_eq!(gateway.udp_attempts(), 2);
        assert_eq!(
            reader.advertised_tcp_port(internal),
            42_222,
            "refusal alone does not revoke a current grant"
        );
        for round in 3..=6 {
            advance(60).await;
            assert_eq!(gateway.udp_attempts(), round);
            assert_eq!(
                gateway.attempts(),
                round + 1,
                "TCP refusal must stay latched"
            );
            let status = nat.status().await;
            assert!(status.last_error.is_some());
            assert_eq!(status.mappings.len(), 1);
            assert_eq!(reader.advertised_tcp_port(internal), internal);
            assert_eq!(reader.advertised_udp_port(internal), 42_222);
        }
        gateway.missing.store(true, Ordering::SeqCst);
        gateway.optional_denied.store(true, Ordering::SeqCst);
        advance(60).await;
        assert_eq!(gateway.udp_attempts(), 7);
        advance(7200).await;
        assert_eq!(gateway.attempts(), 8);
        assert!(nat.status().await.mappings.is_empty());
        assert_eq!(reader.advertised_udp_port(internal), internal);
        gateway.denied.store(false, Ordering::SeqCst);
        gateway.missing.store(false, Ordering::SeqCst);
        nat.reconcile_now().await.unwrap();
        assert_eq!(reader.advertised_tcp_port(internal), 42_222);
        assert_eq!(reader.advertised_udp_port(internal), 42_222);
        nat.stop().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn denied_tcp_prefers_a_full_fallback_and_respects_strict_startup() {
    let primary = Gateway::new(NatBackend::Upnp);
    let fallback = Gateway::new(NatBackend::PcpNatpmp);
    primary.denied.store(true, Ordering::SeqCst);
    let mut best_effort = manager(NatRetryHistory::default(), &[&primary, &fallback]);
    best_effort.config.require_initial_mapping = false;
    best_effort.start().await.unwrap();
    assert_eq!(
        best_effort.status().await.backend,
        Some(NatBackend::PcpNatpmp)
    );
    assert_eq!(primary.udp_attempts(), 0);
    best_effort.stop().await.unwrap();

    let strict = manager(NatRetryHistory::default(), &[&primary]);
    strict.start().await.unwrap_err();
    assert_eq!(primary.udp_attempts(), 0);
    strict.stop().await.unwrap();

    let mut optional = manager(NatRetryHistory::default(), &[&primary]);
    optional.config.require_initial_mapping = false;
    optional.start().await.unwrap_err();
    assert_eq!(primary.udp_attempts(), 1);
    assert_eq!(
        optional.status().await.mappings[0].protocol,
        TransportProtocol::Udp
    );
    advance(60).await;
    assert_eq!(primary.udp_attempts(), 2);
    optional.stop().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn denied_renewal_keeps_its_old_lease_without_rearming_the_add() {
    let upnp = Gateway::new(NatBackend::Upnp);
    let mut nat = manager(NatRetryHistory::default(), &[&upnp]);
    // Confirm TCP every 30 seconds while the original UDP lease lasts 120.
    nat.config.lease_duration_secs = 330;
    nat.start().await.unwrap();
    let udp = nat.status().await.mappings[1].clone();
    upnp.missing.store(true, Ordering::SeqCst);
    upnp.optional_denied.store(true, Ordering::SeqCst);
    for _ in 0..3 {
        advance(30).await;
        assert_eq!(nat.status().await.mappings[1], udp);
        assert_eq!(upnp.udp_attempts(), 2);
    }
    advance(30).await;
    assert_eq!(nat.status().await.mappings.len(), 1);
    assert_eq!((upnp.attempts(), upnp.udp_attempts()), (5, 2));
    upnp.missing.store(false, Ordering::SeqCst);
    assert_eq!(nat.refresh_now().await.mappings.len(), 2);
    assert_eq!(upnp.udp_attempts(), 3);
    nat.stop().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn confirmed_removal_retires_udp_before_its_original_expiry() {
    let upnp = Gateway::new(NatBackend::Upnp);
    let nat = manager(NatRetryHistory::default(), &[&upnp]);
    nat.start().await.unwrap();
    upnp.missing.store(true, Ordering::SeqCst);
    upnp.invalidated.store(true, Ordering::SeqCst);
    advance(60).await;
    assert_eq!(nat.status().await.mappings.len(), 1);
    upnp.missing.store(false, Ordering::SeqCst);
    advance(30).await;
    assert_eq!(nat.status().await.mappings.len(), 2);
    nat.stop().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn fallback_cannot_inherit_udp_and_released_owners_do_not_override_initial_order() {
    let history = NatRetryHistory::default();
    let upnp = Gateway::new(NatBackend::Upnp);
    let pcp = Gateway::new(NatBackend::PcpNatpmp);
    let first = manager(history.clone(), &[&upnp, &pcp]);
    first.start().await.unwrap();
    upnp.fail(1);
    pcp.missing.store(true, Ordering::SeqCst);
    advance(60).await;
    let current = first.status().await;
    assert_eq!(current.backend, Some(NatBackend::PcpNatpmp));
    assert_eq!(current.mappings.len(), 1);
    first.stop().await.unwrap();

    advance(30).await;
    let second = manager(history, &[&upnp, &pcp]);
    second.start().await.unwrap();
    assert_eq!(second.status().await.backend, Some(NatBackend::Upnp));
    assert_eq!((upnp.attempts(), pcp.attempts()), (3, 1));
    second.stop().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn explicit_refusal_waits_for_manual_refresh_on_each_transport() {
    let upnp = Gateway::new(NatBackend::Upnp);
    upnp.denied.store(true, Ordering::SeqCst);
    let nat = manager(NatRetryHistory::default(), &[&upnp]);
    nat.start().await.unwrap_err();
    advance(86400).await;
    assert_eq!(upnp.attempts(), 1);
    upnp.denied.store(false, Ordering::SeqCst);
    upnp.missing.store(true, Ordering::SeqCst);
    upnp.optional_denied.store(true, Ordering::SeqCst);
    nat.reconcile_now().await.unwrap();
    advance(7200).await;
    assert_eq!((upnp.attempts(), upnp.udp_attempts()), (3, 1));
    upnp.missing.store(false, Ordering::SeqCst);
    assert_eq!(nat.refresh_now().await.mappings.len(), 2);
    nat.stop().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn route_loss_revokes_providers_without_network_cleanup() {
    let upnp = Gateway::new(NatBackend::Upnp);
    let pcp = Gateway::new(NatBackend::PcpNatpmp);
    let nat = manager(NatRetryHistory::default(), &[&upnp, &pcp]);
    nat.start().await.unwrap();
    nat.request_route_loss();
    assert!(upnp.lost.load(Ordering::SeqCst) && pcp.lost.load(Ordering::SeqCst));
    nat.stop().await.unwrap();
    assert_eq!(upnp.fake.release_calls.load(Ordering::SeqCst), 0);
    assert_eq!(pcp.fake.release_calls.load(Ordering::SeqCst), 0);
    assert!(nat.status().await.mappings.is_empty());
}

#[tokio::test(start_paused = true)]
async fn permanent_grants_do_not_outlive_failed_gateway_verification() {
    let upnp = Gateway::new(NatBackend::Upnp);
    upnp.permanent.store(true, Ordering::SeqCst);
    let nat = manager(NatRetryHistory::default(), &[&upnp]);
    nat.start().await.unwrap();
    assert_eq!(nat.status().await.mappings.len(), 2);
    upnp.fail(1);
    advance(3300).await;
    assert!(nat.status().await.mappings.is_empty());
    advance(30).await;
    assert_eq!(nat.status().await.mappings.len(), 2);
    nat.stop().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_new_manager_cannot_remap_until_the_old_release_finishes() {
    let history = NatRetryHistory::default();
    let old = Gateway::new(NatBackend::Upnp);
    old.hold_release.store(true, Ordering::SeqCst);
    let first = manager(history.clone(), &[&old]);
    first.start().await.unwrap();
    first.request_stop();
    old.releasing.notified().await;

    let next = Gateway::new(NatBackend::Upnp);
    let second = manager(history, &[&next]);
    let start = tokio::spawn(async move {
        second.start().await.unwrap();
        second
    });
    advance(10).await;
    assert_eq!(next.attempts(), 0);
    old.finish_release.notify_one();
    first.stop().await.unwrap();
    let second = start.await.unwrap();
    assert_eq!(next.attempts(), 1);
    second.stop().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn strict_timeout_cools_only_the_slow_provider_even_if_it_grants_late() {
    for (worked, fails, delay) in [(false, false, 3600), (false, true, 3600), (true, false, 30)] {
        let history = NatRetryHistory::default();
        let upnp = Gateway::new(NatBackend::Upnp);
        let pcp = Gateway::new(NatBackend::PcpNatpmp);
        if worked {
            let prior = manager(history.clone(), &[&upnp]);
            prior.start().await.unwrap();
            prior.stop().await.unwrap();
        }
        upnp.slow.store(true, Ordering::SeqCst);
        upnp.fail(usize::from(fails));
        let first = manager(history.clone(), &[&upnp, &pcp]);
        tokio::time::timeout(Duration::from_secs(20), first.start())
            .await
            .unwrap_err();
        first.request_initial_timeout();
        first.stop().await.unwrap();
        assert!(first.status().await.mappings.is_empty());
        assert_eq!(pcp.attempts(), 0);
        let attempts = 1 + usize::from(worked);
        assert_eq!(upnp.fake.release_calls.load(Ordering::SeqCst), attempts);
        let mut primary_only = first.config.clone();
        primary_only.backend_order.truncate(1);
        assert_eq!(
            history.automatic_start_at(&primary_only),
            Some(Instant::now() + Duration::from_secs(delay))
        );
        assert_eq!(
            history.automatic_start_at(&first.config),
            Some(Instant::now())
        );

        let next = manager(history, &[&upnp, &pcp]);
        next.start().await.unwrap();
        assert_eq!((upnp.attempts(), pcp.attempts()), (attempts, 1));
        assert_eq!(next.status().await.backend, Some(NatBackend::PcpNatpmp));
        next.stop().await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn strict_start_waits_for_an_eligible_provider_or_operator() {
    let history = NatRetryHistory::default();
    let upnp = Gateway::new(NatBackend::Upnp);
    let pcp = Gateway::new(NatBackend::PcpNatpmp);
    upnp.denied.store(true, Ordering::SeqCst);
    pcp.fail(1);
    let first = manager(history.clone(), &[&upnp, &pcp]);
    let mut config = first.config.clone();
    config.require_initial_mapping = true;
    first.start().await.unwrap_err();
    first.stop().await.unwrap();
    assert_eq!(
        history.automatic_start_at(&config),
        Some(Instant::now() + Duration::from_secs(3600))
    );

    config.backend_order = vec![NatBackend::Upnp];
    assert!(history.automatic_start_at(&config).is_none());
    config.require_initial_mapping = false;
    assert_eq!(history.automatic_start_at(&config), Some(Instant::now()));
    config.require_initial_mapping = true;
    assert!(history.allow_manual_retry());
    assert_eq!(history.automatic_start_at(&config), Some(Instant::now()));
    assert_eq!(upnp.attempts(), 1, "refresh must not start an idle runtime");
    assert_eq!(pcp.attempts(), 1);
}
