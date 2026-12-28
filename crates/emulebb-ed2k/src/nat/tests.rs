use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

struct FakeProvider {
    grant_secs: Option<u32>,
    backend: NatBackend,
    failures_before_success: AtomicUsize,
    reconcile_calls: AtomicUsize,
    release_calls: AtomicUsize,
}

#[async_trait]
impl PortMappingProvider for FakeProvider {
    fn backend(&self) -> NatBackend {
        self.backend
    }

    async fn reconcile(
        &self,
        config: &NatConfig,
        mappings: &[MappingSpec],
        status: Arc<RwLock<NatStatus>>,
    ) -> Result<()> {
        self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
        if self.failures_before_success.load(Ordering::SeqCst) > 0 {
            self.failures_before_success.fetch_sub(1, Ordering::SeqCst);
            return Err(anyhow!("boom"));
        }
        let mut guard = status.write().await;
        guard.enabled = config.enabled;
        guard.bind_ip = config.bind_ip.clone();
        guard.igd_ip = config.igd_ip.clone();
        guard.minissdpd_socket = config.minissdpd_socket.clone();
        guard.ssdp_local_port = config.ssdp_local_port;
        guard.external_ip_override = config.external_ip_override.clone();
        guard.gateway_discovered = config.igd_ip.is_some();
        guard.backend = Some(self.backend);
        guard.mappings = mappings
            .iter()
            .map(|spec| MappedEndpoint {
                name: spec.name.clone(),
                protocol: spec.protocol,
                local_addr: spec.local_addr,
                external_addr: std::net::SocketAddr::new(
                    spec.local_addr.ip(),
                    spec.preferred_external_port
                        .unwrap_or(spec.local_addr.port()),
                ),
                lease: MappingLease::finite(Duration::from_secs(
                    self.grant_secs.unwrap_or(config.lease_duration_secs).into(),
                )),
                backend: self.backend,
            })
            .collect();
        guard.observed_external_addresses = config
            .external_ip_override
            .clone()
            .into_iter()
            .collect::<Vec<_>>();
        Ok(())
    }

    async fn release(&self, _config: &NatConfig) -> Result<()> {
        self.release_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn sample_mapping() -> MappingSpec {
    MappingSpec {
        name: "kad".to_string(),
        local_addr: "192.0.2.10:41000".parse().unwrap(),
        protocol: TransportProtocol::Udp,
        exposure: MappingExposure::Required,
        preferred_external_port: None,
    }
}

#[tokio::test(start_paused = true)]
async fn resumed_tunnel_drops_only_expired_grants_for_status_hello_and_server_login() {
    // Model a clock that counted just one second of a 90-second suspend.
    // TCP was granted 60 seconds and UDP 120, on the same listener number.
    let second = Duration::from_secs(1);
    let start = Instant::now();
    let wall = SystemTime::now() - 90 * second;
    let deadline =
        |n: u32| MappingDeadline::from_confirmation(start + n * second, wall, wall + n * second);
    let short = deadline(60);
    assert_eq!(short.remaining_at(start, wall), 60 * second);
    assert_eq!(short.next_check(start, wall), start + 10 * second);
    assert_eq!(
        short.remaining_at(start + second, wall + 45 * second),
        15 * second
    );
    assert!(short.remaining_at(start + second, wall - second).is_zero());
    assert!(
        short
            .remaining_at(start + 60 * second, wall + second)
            .is_zero()
    );
    assert!(
        short
            .remaining_at(start + second, wall + 90 * second)
            .is_zero()
    );
    assert!(!MappingLease::Unknown(short).is_current_at(start, wall + 90 * second));
    assert!(MappingLease::Permanent.is_current_at(start, wall + 90 * second));

    let authority = crate::reachability::ReachabilityRuntimeAuthority::new();
    let reader = authority.reader();
    let runtime = authority.begin_runtime();
    let writer = runtime.writer();
    let mut session = writer.begin_server_session().unwrap();
    let _ = session.activate();
    let login = session.writer();
    let bound = 45678;
    writer.set_nat_mapped_ports(crate::reachability::NatPortGrant::new(51000, None), None);
    let mapped = reader.callback_endpoint(bound);
    let publisher = NatPortPublisher::new(writer, bound, bound);
    let mapping = |protocol: TransportProtocol, port: u16, seconds| MappedEndpoint {
        name: format!("{protocol:?}"),
        protocol,
        local_addr: ([192, 0, 2, 7], bound).into(),
        external_addr: ([203, 0, 113, 7], port).into(),
        lease: MappingLease::Finite(deadline(seconds)),
        backend: NatBackend::PcpNatpmp,
    };
    let mut status = NatStatus {
        mappings: vec![
            mapping(TransportProtocol::Tcp, 51000, 60),
            mapping(TransportProtocol::Udp, 51000, 120),
        ],
        ..NatStatus::default()
    };
    tokio::time::advance(second).await;
    let visible = status.snapshot().mappings;
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].protocol, TransportProtocol::Udp);
    assert!(visible[0].lease_expires_in_secs.unwrap() <= 30);
    // A delayed native reconcile completing after resume cannot reset either
    // deadline when the port publisher takes ownership.
    publisher.on_nat_status_changed(status.clone()).await;
    assert_eq!(reader.advertised_tcp_port(bound), bound);
    assert_eq!(reader.advertised_udp_port(bound), 51000);
    assert_eq!(
        tokio::time::timeout(second, login.wait_for_callback_port_change(&mapped, None))
            .await
            .unwrap(),
        Some(bound)
    );
    let fallback = reader.callback_endpoint(bound);
    status.mappings[0] = mapping(TransportProtocol::Tcp, 52000, 120);
    // A partially aged grant may still be useful, but scheduling from its
    // monotonic upper bound here would miss the remaining renewal window.
    assert_eq!(
        retry::next_mapping_refresh(
            &NatConfig::default(),
            &status,
            start + second,
            wall + 90 * second
        ),
        start + 16 * second
    );
    publisher.on_nat_status_changed(status).await;
    assert_eq!(reader.advertised_tcp_port(bound), 52000);
    assert_eq!(reader.advertised_udp_port(bound), 51000);
    assert_eq!(
        tokio::time::timeout(second, login.wait_for_callback_port_change(&fallback, None))
            .await
            .unwrap(),
        Some(52000)
    );
}

#[tokio::test(start_paused = true)]
async fn nat_port_publisher_keeps_renewed_short_grant_past_original_deadline() {
    let provider = Arc::new(FakeProvider {
        grant_secs: Some(6),
        backend: NatBackend::PcpNatpmp,
        failures_before_success: AtomicUsize::new(0),
        reconcile_calls: AtomicUsize::new(0),
        release_calls: AtomicUsize::new(0),
    });
    let authority = crate::reachability::ReachabilityRuntimeAuthority::new();
    let reader = authority.reader();
    let lease = authority.begin_runtime();
    let mut mapping = sample_mapping();
    let internal = mapping.local_addr.port();
    let translated = 42_000;
    mapping.preferred_external_port = Some(translated);
    let manager = NatManagerBuilder::new(NatConfig {
        enabled: true,
        backend_order: vec![NatBackend::PcpNatpmp],
        ..NatConfig::default()
    })
    .with_mappings(vec![mapping])
    .with_provider(provider.clone())
    .with_reachability(Arc::new(NatPortPublisher::new(
        lease.writer(),
        4662,
        internal,
    )))
    .build();
    manager.start().await.unwrap();
    assert_eq!(reader.advertised_udp_port(internal), translated);

    tokio::time::advance(Duration::from_secs(3)).await;
    tokio::task::yield_now().await;
    assert_eq!(provider.reconcile_calls.load(Ordering::SeqCst), 2);
    provider.failures_before_success.store(1, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(4)).await;
    assert_eq!(reader.advertised_udp_port(internal), translated);

    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(reader.advertised_udp_port(internal), internal);
    manager.stop().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn short_grant_renews_before_expiry_and_expires_after_renewal_failure() {
    let provider = Arc::new(FakeProvider {
        grant_secs: Some(10),
        backend: NatBackend::PcpNatpmp,
        failures_before_success: AtomicUsize::new(0),
        reconcile_calls: AtomicUsize::new(0),
        release_calls: AtomicUsize::new(0),
    });
    let manager = NatManagerBuilder::new(NatConfig {
        enabled: true,
        backend_order: vec![NatBackend::PcpNatpmp],
        lease_duration_secs: 3600,
        renew_margin_secs: 300,
        ..NatConfig::default()
    })
    .with_mappings(vec![sample_mapping()])
    .with_provider(provider.clone())
    .build();
    manager.start().await.unwrap();
    assert_eq!(
        manager.status().await.snapshot().mappings[0].lease_expires_in_secs,
        Some(10)
    );
    provider.failures_before_success.store(1, Ordering::SeqCst);

    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    assert_eq!(provider.reconcile_calls.load(Ordering::SeqCst), 2);
    let current = manager.status().await.snapshot();
    assert!(current.last_error.is_some());
    assert_eq!(current.mappings[0].lease_expires_in_secs, Some(5));

    tokio::time::advance(Duration::from_secs(5)).await;
    assert!(manager.status().await.mappings.is_empty());
    assert!(manager.status().await.snapshot().mappings.is_empty());
    assert_eq!(provider.release_calls.load(Ordering::SeqCst), 0);

    let recovered = manager.refresh_now().await;
    assert_eq!(recovered.mappings.len(), 1);
    assert_eq!(provider.reconcile_calls.load(Ordering::SeqCst), 3);
    manager.stop().await.unwrap();
    assert_eq!(provider.release_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn renewal_uses_earliest_grant() {
    let config = NatConfig::default();
    let now = Instant::now();
    let wall = SystemTime::now();
    let mut preferred = sample_mapping();
    preferred.exposure = MappingExposure::Preferred;
    let mut status = NatStatus::default();
    assert_eq!(
        retry::next_mapping_refresh(&config, &status, now, wall),
        now + Duration::from_secs(3300)
    );

    status.mappings.push(MappedEndpoint {
        name: preferred.name.clone(),
        protocol: preferred.protocol,
        local_addr: preferred.local_addr,
        external_addr: preferred.local_addr,
        lease: MappingLease::Finite(MappingDeadline::from_confirmation(
            now + Duration::from_secs(8),
            wall,
            wall + Duration::from_secs(8),
        )),
        backend: NatBackend::PcpNatpmp,
    });
    assert_eq!(
        retry::next_mapping_refresh(&config, &status, now, wall),
        now + Duration::from_secs(4)
    );
}

#[test]
fn default_nat_config_prefers_upnp_then_pcp_natpmp() {
    assert_eq!(
        NatConfig::default().backend_order,
        vec![NatBackend::Upnp, NatBackend::PcpNatpmp]
    );
}

#[test]
fn built_in_providers_use_explicit_backend_ids() {
    let provider_names = built_in_port_mapping_providers()
        .into_iter()
        .map(|provider| provider.backend())
        .collect::<Vec<_>>();

    assert_eq!(provider_names, [NatBackend::PcpNatpmp, NatBackend::Upnp]);
}

#[tokio::test]
async fn a_missing_selected_interface_cannot_fall_back_to_either_gateway() {
    use crate::networking::{EgressBinding, EgressRoute};
    let source = std::net::Ipv4Addr::LOCALHOST;
    let binding = EgressBinding::new(source, EgressRoute::UnavailableInterface);
    let config = NatConfig {
        enabled: true,
        bind_ip: Some(source.to_string()),
        pcp_server_ip: Some(source.to_string()),
        igd_ip: Some(source.to_string()),
        ..NatConfig::default()
    };
    let mut mapping = sample_mapping();
    mapping.local_addr.set_ip(source.into());
    for provider in port_mapping_providers_for(binding) {
        let status = Arc::new(RwLock::new(NatStatus::default()));
        let error = provider
            .reconcile(&config, std::slice::from_ref(&mapping), Arc::clone(&status))
            .await
            .unwrap_err();
        match provider.backend() {
            NatBackend::PcpNatpmp => {
                assert!(error.to_string().contains("not admitted"), "{error:#}")
            }
            NatBackend::Upnp => {
                assert!(error.is::<super::miniupnpc::UnpinnableUpnp>());
                assert!(retry::permanent_refusal(&error));
            }
        }
        assert!(status.read().await.mappings.is_empty());
        provider.release(&config).await.unwrap();
    }
}

#[tokio::test]
async fn disabled_start_records_config_status_without_task() {
    let provider = Arc::new(FakeProvider {
        grant_secs: None,
        backend: NatBackend::Upnp,
        failures_before_success: AtomicUsize::new(0),
        reconcile_calls: AtomicUsize::new(0),
        release_calls: AtomicUsize::new(0),
    });
    let manager = NatManagerBuilder::new(NatConfig {
        bind_ip: Some("192.0.2.10".to_string()),
        external_ip_override: Some("203.0.113.10".to_string()),
        ..NatConfig::default()
    })
    .with_mappings(vec![sample_mapping()])
    .with_provider(provider.clone())
    .build();

    manager.start().await.unwrap();
    manager.stop().await.unwrap();
    assert_eq!(provider.reconcile_calls.load(Ordering::SeqCst), 0);
    assert_eq!(provider.release_calls.load(Ordering::SeqCst), 0);
    let status = manager.status().await;

    assert!(!status.enabled);
    assert_eq!(status.bind_ip.as_deref(), Some("192.0.2.10"));
    assert_eq!(status.external_ip_override.as_deref(), Some("203.0.113.10"));
    assert!(status.last_error.is_none());
}

#[tokio::test]
async fn reconcile_once_uses_configured_default_order() {
    let pcp_natpmp = Arc::new(FakeProvider {
        grant_secs: None,
        backend: NatBackend::PcpNatpmp,
        failures_before_success: AtomicUsize::new(0),
        reconcile_calls: AtomicUsize::new(0),
        release_calls: AtomicUsize::new(0),
    });
    let upnp = Arc::new(FakeProvider {
        backend: NatBackend::Upnp,
        grant_secs: None,
        failures_before_success: AtomicUsize::new(0),
        reconcile_calls: AtomicUsize::new(0),
        release_calls: AtomicUsize::new(0),
    });
    let status = Arc::new(RwLock::new(NatStatus::default()));
    let config = NatConfig {
        enabled: true,
        bind_ip: Some("192.0.2.10".to_string()),
        igd_ip: Some("192.0.2.1".to_string()),
        external_ip_override: Some("203.0.113.10".to_string()),
        ..NatConfig::default()
    };

    reconcile_once(
        &config,
        &[sample_mapping()],
        &[pcp_natpmp.clone(), upnp.clone()],
        Arc::clone(&status),
        &ManagerRetirement::default(),
        &mut retry::History::default(),
        false,
    )
    .await
    .0
    .unwrap();

    let status = status.read().await.clone();
    assert_eq!(upnp.reconcile_calls.load(Ordering::SeqCst), 1);
    assert_eq!(pcp_natpmp.reconcile_calls.load(Ordering::SeqCst), 0);
    assert_eq!(status.backend, Some(NatBackend::Upnp));
    assert_eq!(status.bind_ip.as_deref(), Some("192.0.2.10"));
    assert_eq!(status.igd_ip.as_deref(), Some("192.0.2.1"));
    assert_eq!(status.observed_external_addresses, ["203.0.113.10"]);
    assert_eq!(status.mappings.len(), 1);
}

#[tokio::test]
async fn reconcile_once_falls_back_to_pcp_natpmp_backend() {
    let pcp_natpmp = Arc::new(FakeProvider {
        grant_secs: None,
        backend: NatBackend::PcpNatpmp,
        failures_before_success: AtomicUsize::new(0),
        reconcile_calls: AtomicUsize::new(0),
        release_calls: AtomicUsize::new(0),
    });
    let upnp = Arc::new(FakeProvider {
        grant_secs: None,
        backend: NatBackend::Upnp,
        failures_before_success: AtomicUsize::new(1),
        reconcile_calls: AtomicUsize::new(0),
        release_calls: AtomicUsize::new(0),
    });
    let status = Arc::new(RwLock::new(NatStatus::default()));

    reconcile_once(
        &NatConfig {
            enabled: true,
            ..NatConfig::default()
        },
        &[sample_mapping()],
        &[pcp_natpmp.clone(), upnp.clone()],
        Arc::clone(&status),
        &ManagerRetirement::default(),
        &mut retry::History::default(),
        false,
    )
    .await
    .0
    .unwrap();

    assert_eq!(pcp_natpmp.reconcile_calls.load(Ordering::SeqCst), 1);
    assert_eq!(upnp.reconcile_calls.load(Ordering::SeqCst), 1);
    assert_eq!(status.read().await.backend, Some(NatBackend::PcpNatpmp));
}

#[tokio::test]
async fn stop_releases_selected_miniupnpc_backend() {
    let selected_provider = Arc::new(FakeProvider {
        grant_secs: None,
        backend: NatBackend::Upnp,
        failures_before_success: AtomicUsize::new(0),
        reconcile_calls: AtomicUsize::new(0),
        release_calls: AtomicUsize::new(0),
    });
    let manager = NatManagerBuilder::new(NatConfig {
        enabled: true,
        backend_order: vec![NatBackend::Upnp],
        ..NatConfig::default()
    })
    .with_mappings(vec![sample_mapping()])
    .with_provider(selected_provider.clone())
    .build();

    manager.start().await.unwrap();
    manager.stop().await.unwrap();

    assert_eq!(selected_provider.release_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn reconcile_now_awaits_mapping_before_returning() {
    // Connection ordering: reconcile_now must run the reconcile synchronously so a
    // caller can await the forwarded port BEFORE sending the eD2k login (HighID on
    // first connect). On return the mapped external port is already in status.
    let provider = Arc::new(FakeProvider {
        grant_secs: None,
        backend: NatBackend::Upnp,
        failures_before_success: AtomicUsize::new(0),
        reconcile_calls: AtomicUsize::new(0),
        release_calls: AtomicUsize::new(0),
    });
    let manager = NatManagerBuilder::new(NatConfig {
        enabled: true,
        backend_order: vec![NatBackend::Upnp],
        bind_ip: Some("192.0.2.10".to_string()),
        ..NatConfig::default()
    })
    .with_mappings(vec![sample_mapping()])
    .with_provider(provider.clone())
    .build();

    manager.reconcile_now().await.unwrap();

    assert_eq!(provider.reconcile_calls.load(Ordering::SeqCst), 1);
    let status = manager.status().await;
    assert_eq!(status.mappings.len(), 1);
    assert_eq!(status.backend, Some(NatBackend::Upnp));
}

#[tokio::test]
async fn start_waits_for_exactly_one_background_initial_reconcile() {
    let provider = Arc::new(FakeProvider {
        grant_secs: None,
        backend: NatBackend::PcpNatpmp,
        failures_before_success: AtomicUsize::new(0),
        reconcile_calls: AtomicUsize::new(0),
        release_calls: AtomicUsize::new(0),
    });
    let manager = NatManagerBuilder::new(NatConfig {
        enabled: true,
        backend_order: vec![NatBackend::PcpNatpmp],
        lease_duration_secs: 3_600,
        ..NatConfig::default()
    })
    .with_mappings(vec![sample_mapping()])
    .with_provider(provider.clone())
    .build();

    manager.start().await.unwrap();

    assert_eq!(provider.reconcile_calls.load(Ordering::SeqCst), 1);
    assert_eq!(manager.status().await.backend, Some(NatBackend::PcpNatpmp));
    manager.stop().await.unwrap();
}

#[tokio::test]
async fn stop_waits_for_background_task_completion() {
    let provider = Arc::new(FakeProvider {
        grant_secs: None,
        backend: NatBackend::PcpNatpmp,
        failures_before_success: AtomicUsize::new(0),
        reconcile_calls: AtomicUsize::new(0),
        release_calls: AtomicUsize::new(0),
    });
    let manager = NatManagerBuilder::new(NatConfig {
        enabled: true,
        backend_order: vec![NatBackend::PcpNatpmp],
        lease_duration_secs: 3_600,
        ..NatConfig::default()
    })
    .with_mappings(vec![sample_mapping()])
    .with_provider(provider)
    .build();

    manager.start().await.unwrap();
    let task = manager
        .task
        .lock()
        .await
        .as_ref()
        .unwrap()
        .handle
        .abort_handle();

    manager.stop().await.unwrap();

    assert!(task.is_finished());
}

#[tokio::test]
async fn dropping_manager_finishes_background_cleanup() {
    let provider = Arc::new(FakeProvider {
        grant_secs: None,
        backend: NatBackend::PcpNatpmp,
        failures_before_success: AtomicUsize::new(0),
        reconcile_calls: AtomicUsize::new(0),
        release_calls: AtomicUsize::new(0),
    });
    let manager = NatManagerBuilder::new(NatConfig {
        enabled: true,
        backend_order: vec![NatBackend::PcpNatpmp],
        lease_duration_secs: 3_600,
        ..NatConfig::default()
    })
    .with_mappings(vec![sample_mapping()])
    .with_provider(provider.clone())
    .build();

    manager.start().await.unwrap();
    let task = manager
        .task
        .lock()
        .await
        .as_ref()
        .unwrap()
        .handle
        .abort_handle();

    drop(manager);
    tokio::time::timeout(Duration::from_secs(1), async {
        while !task.is_finished() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(provider.release_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cancelled_start_wait_does_not_orphan_an_in_flight_grant() {
    struct HeldProvider {
        entered: tokio::sync::Notify,
        finish: tokio::sync::Notify,
        added: std::sync::atomic::AtomicBool,
        releases: AtomicUsize,
    }

    #[async_trait]
    impl PortMappingProvider for HeldProvider {
        fn backend(&self) -> NatBackend {
            NatBackend::Upnp
        }

        async fn reconcile(
            &self,
            _config: &NatConfig,
            _mappings: &[MappingSpec],
            _status: Arc<RwLock<NatStatus>>,
        ) -> Result<()> {
            self.entered.notify_one();
            self.finish.notified().await;
            self.added.store(true, Ordering::SeqCst);
            Ok(())
        }

        async fn release(&self, _config: &NatConfig) -> Result<()> {
            assert!(self.added.load(Ordering::SeqCst));
            self.releases.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let provider = Arc::new(HeldProvider {
        entered: tokio::sync::Notify::new(),
        finish: tokio::sync::Notify::new(),
        added: std::sync::atomic::AtomicBool::new(false),
        releases: AtomicUsize::new(0),
    });
    let manager = Arc::new(
        NatManagerBuilder::new(NatConfig {
            enabled: true,
            backend_order: vec![NatBackend::Upnp],
            ..NatConfig::default()
        })
        .with_mappings(vec![sample_mapping()])
        .with_provider(provider.clone())
        .build(),
    );
    let starting = {
        let manager = Arc::clone(&manager);
        tokio::spawn(async move { manager.start().await })
    };
    provider.entered.notified().await;
    starting.abort();
    assert!(starting.await.unwrap_err().is_cancelled());

    let stopping = {
        let manager = Arc::clone(&manager);
        tokio::spawn(async move { manager.stop().await })
    };
    manager.retirement.requested.cancelled().await;
    assert_eq!(provider.releases.load(Ordering::SeqCst), 0);
    provider.finish.notify_one();
    stopping.await.unwrap().unwrap();
    assert_eq!(provider.releases.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn reconcile_now_is_noop_when_disabled() {
    // NAT disabled / no mappings is "definitively unavailable": reconcile_now
    // returns Ok immediately so connect proceeds without waiting and never calls a
    // backend.
    let provider = Arc::new(FakeProvider {
        grant_secs: None,
        backend: NatBackend::Upnp,
        failures_before_success: AtomicUsize::new(0),
        reconcile_calls: AtomicUsize::new(0),
        release_calls: AtomicUsize::new(0),
    });
    let manager = NatManagerBuilder::new(NatConfig {
        enabled: false,
        ..NatConfig::default()
    })
    .with_mappings(vec![sample_mapping()])
    .with_provider(provider.clone())
    .build();

    manager.reconcile_now().await.unwrap();

    assert_eq!(provider.reconcile_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn reconcile_now_propagates_backend_failure() {
    // Every backend failing surfaces as Err so the caller can log it and connect
    // best-effort with internal ports instead of blocking startup.
    let provider = Arc::new(FakeProvider {
        grant_secs: None,
        backend: NatBackend::Upnp,
        failures_before_success: AtomicUsize::new(1),
        reconcile_calls: AtomicUsize::new(0),
        release_calls: AtomicUsize::new(0),
    });
    let manager = NatManagerBuilder::new(NatConfig {
        enabled: true,
        backend_order: vec![NatBackend::Upnp],
        ..NatConfig::default()
    })
    .with_mappings(vec![sample_mapping()])
    .with_provider(provider.clone())
    .build();

    assert!(manager.reconcile_now().await.is_err());
    assert_eq!(provider.reconcile_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn status_snapshot_detaches_current_state() {
    let mut status = NatStatus {
        enabled: true,
        backend: Some(NatBackend::Upnp),
        observed_external_addresses: vec!["203.0.113.10".to_string()],
        ..NatStatus::default()
    };

    let snapshot = status.snapshot();
    status.observed_external_addresses.clear();

    assert!(snapshot.enabled);
    assert_eq!(snapshot.backend, Some(NatBackend::Upnp));
    assert_eq!(snapshot.observed_external_addresses, ["203.0.113.10"]);
}

#[path = "retry_tests.rs"]
mod retry_tests;
