use emulebb_ed2k::networking::{EgressBinding, EgressRoute};

use super::*;

fn loopback_core(root: &Path) -> EmulebbCore {
    loopback_core_with_servers(root, vec!["127.0.0.1:1".into()])
}

fn loopback_core_with_servers(root: &Path, endpoints: Vec<String>) -> EmulebbCore {
    let local = Ipv4Addr::LOCALHOST;
    let profile = profile_with_ed2k_network(root.to_path_buf(), Some(local));
    let metadata = metadata_store(&profile);
    let mut network = profile
        .ed2k_network_config_from_interfaces(&metadata, &[iface("loopback", "127.0.0.1")])
        .unwrap()
        .unwrap();
    network.egress_route = EgressRoute::DirectSystemRoute;
    network.vpn_guard.mode = emulebb_settings::product::VpnMode::Off;
    network.p2p_bind_ip = None;
    network.p2p_bind_interface = None;
    network.kad_bind_addr = SocketAddr::from((local, 0));
    network.listen_port = 0;
    network.nat_config.enabled = false;
    network.ed2k.server_endpoints = endpoints;
    EmulebbCore::new_with_network(
        "test",
        FileIndex::from_metadata_store(metadata),
        root,
        Some(network),
    )
    .unwrap()
}

fn readmit_loopback(core: &EmulebbCore) {
    core.publish_p2p_binding(
        Some(EgressBinding::new(
            Ipv4Addr::LOCALHOST,
            EgressRoute::DirectSystemRoute,
        )),
        None,
        false,
    );
}

#[tokio::test]
async fn automatic_startup_discovery_retry_preserves_initial_kad_intent_and_later_stop() {
    for stop_kad in [false, true] {
        let temporary = tempfile::tempdir().unwrap();
        let core = loopback_core_with_servers(temporary.path(), Vec::new());
        let generation = core.initial_p2p_generation();
        let error = core.auto_connect_ed2k(generation).await.unwrap_err();
        assert!(
            error.to_string().contains("at least one configured server"),
            "{error:#}"
        );
        if stop_kad {
            core.stop_kad().await.unwrap();
        }
        core.create_server_resource(&emulebb_metadata::MetadataServerCreate {
            address: "127.0.0.1".into(),
            port: 1,
            priority: "normal".into(),
            static_server: false,
            enabled: true,
        })
        .await
        .unwrap();
        assert!(
            core.retry_auto_connect_ed2k(generation)
                .await
                .unwrap()
                .running
        );
        assert_eq!(core.status().await.kad.running, !stop_kad);
        core.disconnect_ed2k().await.unwrap();
        core.drain_persistence().await.unwrap();
    }
}

#[tokio::test]
async fn automatic_startup_retries_after_repeated_route_loss_and_preserves_kad_stop() {
    let temporary = tempfile::tempdir().unwrap();
    let core = loopback_core(temporary.path());
    let stop_generation = core.initial_p2p_generation();
    tokio::time::timeout(Duration::from_secs(5), core.wait_for_vpn_guard_startup())
        .await
        .unwrap();
    core.publish_p2p_binding(None, None, false);
    let error = core.auto_connect_ed2k(stop_generation).await.unwrap_err();
    assert!(error.is::<AutomaticStartupRouteInterrupted>());
    assert!(!core.status().await.ed2k.running);
    core.stop_kad().await.unwrap();

    let (_sender, mut shutdown) = watch::channel(false);
    let attempts = std::cell::Cell::new(0);
    let revoked = tokio::sync::Notify::new();
    let retry = retry_automatic_after_route_loss(&core, stop_generation, &mut shutdown, || {
        let core = &core;
        let attempt = attempts.get() + 1;
        attempts.set(attempt);
        let revoked = &revoked;
        async move {
            if attempt <= 2 {
                core.publish_p2p_binding(None, None, false);
            }
            let result = core.retry_auto_connect_ed2k(stop_generation).await;
            if attempt <= 2 {
                assert!(
                    result
                        .as_ref()
                        .is_err_and(|error| error.is::<AutomaticStartupRouteInterrupted>())
                );
                revoked.notify_one();
            }
            result
        }
    });
    tokio::pin!(retry);
    std::future::poll_fn(|cx| {
        assert!(retry.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    for attempt in 1..=2 {
        readmit_loopback(&core);
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                () = revoked.notified() => {}
                _ = &mut retry => panic!("startup returned after route loss {attempt}"),
            }
        })
        .await
        .unwrap();
        assert_eq!(attempts.get(), attempt);
        assert!(!core.status().await.ed2k.running);
    }
    readmit_loopback(&core);
    let status = tokio::time::timeout(vpn_guard_monitor::BINDING_INTERVAL, retry)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(status.running);
    assert_eq!(attempts.get(), 3);
    assert!(!core.status().await.kad.running);
    core.disconnect_ed2k().await.unwrap();
}

#[tokio::test]
async fn shutdown_waits_for_in_flight_automatic_retry_retirement() {
    let temporary = tempfile::tempdir().unwrap();
    let core = loopback_core(temporary.path());
    let generation = core.initial_p2p_generation();
    let (sender, mut stop) = watch::channel(false);
    let (entered, started) = oneshot::channel();
    let (resume, held) = oneshot::channel();
    let mut workers = tokio::task::JoinSet::new();
    workers.spawn(async move {
        let mut signals = Some((entered, held));
        let result = retry_automatic_after_route_loss(&core, generation, &mut stop, || {
            let (entered, held) = signals.take().expect("no further retries after shutdown");
            async move {
                entered.send(()).unwrap();
                held.await.unwrap();
                Err(AutomaticStartupRouteInterrupted.into())
            }
        })
        .await;
        assert!(result.is_none());
    });
    tokio::time::timeout(Duration::from_secs(5), started)
        .await
        .unwrap()
        .unwrap();
    sender.send_replace(true);
    let drain = shutdown::join_workers(workers);
    tokio::pin!(drain);
    std::future::poll_fn(|cx| {
        assert!(drain.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    resume.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(5), drain)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn automatic_startup_retry_honors_operator_disconnect_and_shutdown() {
    for process_shutdown in [false, true] {
        let temporary = tempfile::tempdir().unwrap();
        let core = loopback_core(temporary.path());
        let stop_generation = core.initial_p2p_generation();
        core.publish_p2p_binding(None, None, false);
        let error = core.auto_connect_ed2k(stop_generation).await.unwrap_err();
        assert!(error.is::<AutomaticStartupRouteInterrupted>());

        let (sender, mut shutdown) = watch::channel(false);
        let retry = retry_automatic_after_route_loss(&core, stop_generation, &mut shutdown, || {
            core.retry_auto_connect_ed2k(stop_generation)
        });
        tokio::pin!(retry);
        std::future::poll_fn(|cx| {
            assert!(retry.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        if process_shutdown {
            sender.send_replace(true);
        } else {
            core.disconnect_ed2k_server().await.unwrap();
        }
        readmit_loopback(&core);
        assert!(
            tokio::time::timeout(Duration::from_secs(5), retry)
                .await
                .unwrap()
                .is_none()
        );
        assert!(!core.status().await.ed2k.running);
    }
}
