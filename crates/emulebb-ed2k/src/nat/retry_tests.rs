use super::*;
use std::sync::atomic::AtomicBool;

struct Gateway {
    fake: FakeProvider,
    denied: AtomicBool,
    optional_attempts: AtomicUsize,
    missing: AtomicBool,
    optional_denied: AtomicBool,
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
            denied: AtomicBool::new(false),
            optional_attempts: AtomicUsize::new(0),
            missing: AtomicBool::new(false),
            optional_denied: AtomicBool::new(false),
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
        if self.denied.load(Ordering::SeqCst) {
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
