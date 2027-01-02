use std::net::SocketAddr;

use super::*;
use crate::config::Ed2kServerEntry;

fn refresh_description(runtime: &TestServerLoop, endpoint: SocketAddr, description: &str) {
    let current = runtime.plan.borrow().clone();
    let mut config = current.config().clone();
    config.server_entries = vec![Ed2kServerEntry {
        host: endpoint.ip().to_string(),
        port: endpoint.port(),
        description: Some(description.to_owned()),
        ..Ed2kServerEntry::default()
    }];
    runtime
        .plan
        .send_replace(current.with_updated_config(config));
}

async fn assert_no_connection(first: &TcpListener, second: &TcpListener) {
    tokio::select! {
        _ = first.accept() => panic!("unexpected reconnect to the original server"),
        _ = second.accept() => panic!("unexpected fallback after a successful login"),
        () = tokio::time::sleep(Duration::from_millis(200)) => {}
    }
}

enum Selection {
    Serial,
    Parallel,
    Directed,
}

async fn check_disabled_drop(selection: Selection, refresh_while_connected: bool) {
    let first = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let second = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let a = first.local_addr().unwrap();
    let b = second.local_addr().unwrap();
    let parallel = matches!(selection, Selection::Parallel);
    let mode = match selection {
        Selection::Serial | Selection::Parallel => Ed2kServerConnectMode::Automatic,
        Selection::Directed => Ed2kServerConnectMode::Directed(a.to_string()),
    };
    let mut config = test_config(vec![a.to_string(), b.to_string()], !parallel);
    config.reconnect_enabled = false;
    let mut runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(config, mode));
    let mut selected = accept_login_on(&first).await;
    // Consume the competing initial login so a new connection to B cannot
    // be confused with the original losing socket.
    let competitor = if parallel {
        Some(accept_login_on(&second).await)
    } else {
        None
    };
    establish_login(&mut selected).await;
    wait_for_connected_endpoint(&runtime.state, a).await;
    drop(competitor);
    if refresh_while_connected {
        refresh_description(&runtime, a, "Updated at login");
        send_server_status(&mut selected, 50, 100).await;
        wait_for_server_status(&runtime, 50, 100).await;
    }
    drop(selected);
    wait_for_connection_failures(&mut runtime.events, 1).await;
    assert_no_connection(&first, &second).await;
    refresh_description(&runtime, a, "Updated while idle");
    assert_no_connection(&first, &second).await;
    assert!(runtime.state.read().await.endpoint.is_none());

    let config = runtime.plan.borrow().config().clone();
    runtime.plan.send_replace(Ed2kServerConnectPlan::new(
        config,
        Ed2kServerConnectMode::Directed(b.to_string()),
    ));
    let mut replacement = accept_login_on(&second).await;
    establish_login(&mut replacement).await;
    wait_for_connected_endpoint(&runtime.state, b).await;
    stop_test_server_loop(runtime).await;
}

#[tokio::test]
async fn disabled_serial_drop_stops_the_sweep_after_login() {
    check_disabled_drop(Selection::Serial, false).await;
    check_disabled_drop(Selection::Serial, true).await;
}

#[tokio::test]
async fn disabled_parallel_drop_ignores_live_and_idle_metadata() {
    check_disabled_drop(Selection::Parallel, true).await;
}

#[tokio::test]
async fn disabled_directed_drop_ignores_live_and_idle_metadata() {
    check_disabled_drop(Selection::Directed, true).await;
}

#[tokio::test]
async fn same_target_retry_survives_a_coalesced_refresh() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let mut config = test_config(vec![endpoint.to_string()], true);
    config.reconnect_enabled = false;
    let mode = Ed2kServerConnectMode::Directed(endpoint.to_string());
    let mut runtime =
        spawn_test_server_loop(Ed2kServerConnectPlan::new(config.clone(), mode.clone()));
    let mut first = accept_login_on(&listener).await;
    establish_login(&mut first).await;
    wait_for_connected_endpoint(&runtime.state, endpoint).await;
    drop(first);
    wait_for_connection_failures(&mut runtime.events, 1).await;

    // No yield between writes: the watch receiver sees only the refresh.
    runtime
        .plan
        .send_replace(Ed2kServerConnectPlan::new(config, mode));
    refresh_description(&runtime, endpoint, "Pending retry");
    let mut second = accept_login_on(&listener).await;
    establish_login(&mut second).await;
    wait_for_connected_endpoint(&runtime.state, endpoint).await;
    stop_test_server_loop(runtime).await;
}

#[tokio::test]
async fn live_policy_can_disable_reconnect_without_disabling_explicit_retry() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let mut config = test_config(vec![endpoint.to_string()], true);
    config.reconnect_enabled = true;
    let mut runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
        config.clone(),
        Ed2kServerConnectMode::Manual,
    ));
    let mut first = accept_login_on(&listener).await;
    establish_login(&mut first).await;
    wait_for_connected_endpoint(&runtime.state, endpoint).await;
    config.reconnect_enabled = false;
    let updated = runtime.plan.borrow().with_updated_config(config);
    runtime.plan.send_replace(updated);
    send_server_status(&mut first, 55, 110).await;
    wait_for_server_status(&runtime, 55, 110).await;
    drop(first);
    wait_for_connection_failures(&mut runtime.events, 1).await;
    // Login deadlines come from std::time::Instant. Keep both clocks aligned
    // while waiting through the entire automatic reconnect window.
    assert!(
        timeout(
            ESTABLISHED_SESSION_RECONNECT_DELAY + Duration::from_millis(300),
            listener.accept()
        )
        .await
        .is_err()
    );

    runtime.server_control.request_reconnect();
    let mut second = accept_login_on(&listener).await;
    establish_login(&mut second).await;
    wait_for_connected_endpoint(&runtime.state, endpoint).await;
    stop_test_server_loop(runtime).await;
}

#[tokio::test]
async fn enabled_drop_keeps_the_fast_delay_across_directory_refreshes() {
    let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let mut config = test_config(vec![endpoint.to_string()], true);
    config.reconnect_enabled = true;
    let mut runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
        config,
        Ed2kServerConnectMode::Automatic,
    ));
    let mut first = accept_login_on(&listener).await;
    establish_login(&mut first).await;
    wait_for_connected_endpoint(&runtime.state, endpoint).await;
    refresh_description(&runtime, endpoint, "Live");
    send_server_status(&mut first, 25, 50).await;
    wait_for_server_status(&runtime, 25, 50).await;
    let start = tokio::time::Instant::now();
    drop(first);
    wait_for_connection_failures(&mut runtime.events, 1).await;
    refresh_description(&runtime, endpoint, "During backoff");
    let mut second = accept_login_on(&listener).await;
    assert!(
        start.elapsed() + PARALLEL_ATTEMPT_POLL_INTERVAL >= ESTABLISHED_SESSION_RECONNECT_DELAY
    );
    establish_login(&mut second).await;
    wait_for_connected_endpoint(&runtime.state, endpoint).await;
    stop_test_server_loop(runtime).await;
}

#[tokio::test]
async fn passive_removal_still_retires_an_ineligible_live_destination() {
    let first = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let second = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
    let a = first.local_addr().unwrap();
    let b = second.local_addr().unwrap();
    let mut config = test_config(vec![a.to_string(), b.to_string()], true);
    config.reconnect_enabled = false;
    let runtime = spawn_test_server_loop(Ed2kServerConnectPlan::new(
        config.clone(),
        Ed2kServerConnectMode::Automatic,
    ));
    let mut selected = accept_login_on(&first).await;
    establish_login(&mut selected).await;
    wait_for_connected_endpoint(&runtime.state, a).await;
    config.server_endpoints = vec![b.to_string()];
    let updated = runtime.plan.borrow().with_updated_config(config);
    runtime.plan.send_replace(updated);
    let mut replacement = accept_login_on(&second).await;
    establish_login(&mut replacement).await;
    wait_for_connected_endpoint(&runtime.state, b).await;
    timeout(Duration::from_secs(2), drain_until_closed(selected))
        .await
        .expect("the old server must be retired after removal");
    stop_test_server_loop(runtime).await;
}
