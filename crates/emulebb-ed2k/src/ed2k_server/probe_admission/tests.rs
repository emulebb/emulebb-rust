use std::{future::ready, net::Ipv4Addr};

use super::*;
use crate::{
    ed2k_server::new_ed2k_server_search_channel,
    ed2k_transfer::Ed2kDownloadCoordinatorConfig,
    networking::EgressRoute,
    paths::unique_test_dir,
    reachability::{NatPortGrant, ReachabilityRuntimeAuthority},
};

fn binding() -> EgressBinding {
    EgressBinding::new(Ipv4Addr::LOCALHOST, EgressRoute::DirectSystemRoute)
}

fn transfers(label: &str, cap: usize) -> Ed2kTransferRuntime {
    let transfers = Ed2kTransferRuntime::load_or_create(&unique_test_dir(label)).unwrap();
    set_cap(&transfers, cap);
    transfers
}

fn set_cap(transfers: &Ed2kTransferRuntime, max_connections: usize) {
    transfers.apply_download_coordinator_config(Ed2kDownloadCoordinatorConfig {
        max_connections,
        ..Default::default()
    });
}

async fn assert_pending(future: impl Future) {
    tokio::select! {
        biased;
        _ = future => panic!("accept bypassed the full listener"),
        () = ready(()) => {}
    }
}

#[tokio::test(start_paused = true)]
async fn login_interrupts_a_pending_accept_and_a_single_release_wakes_it() {
    let transfers = transfers("probe-login", 2);
    let first = transfers.try_admit_inbound_connection().unwrap();
    let second = transfers.try_admit_inbound_connection().unwrap();
    let authority = ReachabilityRuntimeAuthority::new();
    let (handle, inbox) = new_ed2k_server_search_channel(1);
    let listener = handle.probes.listener(binding(), 4662, authority.reader());
    let (send, receive) = tokio::sync::oneshot::channel();
    let accept = listener.accept(&transfers, None, async {
        receive.await.unwrap();
        transfers.try_admit_inbound_connection()
    });
    tokio::pin!(accept);
    assert_pending(&mut accept).await;

    // Both the login signal and the queued socket are ready on this poll.
    let start = Instant::now();
    let lease = inbox
        .probes
        .expect(
            &binding(),
            &authority.reader().callback_endpoint(4662),
            &CancellationToken::new(),
            start + Duration::from_secs(25),
        )
        .unwrap();
    send.send(()).unwrap();
    assert_pending(&mut accept).await;
    assert_eq!(transfers.inbound_connection_count(), 2);
    tokio::time::advance(Duration::from_millis(250)).await;
    drop(second);
    let admitted = accept.await.unwrap();
    assert_eq!(start.elapsed(), Duration::from_millis(250));
    assert_eq!(transfers.inbound_connection_count(), 2);
    assert!(transfers.try_admit_inbound_connection().is_none());

    // Completion restores the ordinary refusal path, even while still full.
    drop(lease);
    listener.accept(&transfers, None, ready(())).await;
    assert_eq!(start.elapsed(), Duration::from_millis(250));
    drop((first, admitted));
    assert_eq!(transfers.inbound_connection_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn sustained_pressure_preserves_the_cap_and_the_remaining_handshake_budget() {
    let transfers = transfers("probe-sustained", 1);
    let probes = Arc::new(ServerProbes::default());
    let reader = ReachabilityRuntimeAuthority::new().reader();
    let listener = probes.listener(binding(), 4662, reader.clone());
    for (budget, grace) in [
        (Duration::from_secs(25), MAX_BACKPRESSURE),
        (Duration::from_millis(200), Duration::from_millis(100)),
    ] {
        let start = Instant::now();
        let _lease = probes
            .expect(
                &binding(),
                &reader.callback_endpoint(4662),
                &CancellationToken::new(),
                start + budget,
            )
            .unwrap();
        // A competing ordinary connection can still take the only slot.
        let ordinary = listener
            .accept(&transfers, None, async {
                transfers.try_admit_inbound_connection()
            })
            .await
            .unwrap();
        assert_eq!(Instant::now(), start);
        let rejected = listener
            .accept(&transfers, None, async {
                transfers.try_admit_inbound_connection()
            })
            .await;
        assert!(rejected.is_none());
        assert_eq!(start.elapsed(), grace);
        assert!(probes.issued().is_empty());
        assert_eq!(transfers.inbound_connection_count(), 1);
        drop(ordinary);
    }
}

#[tokio::test(start_paused = true)]
async fn unlimited_connections_still_obey_descriptor_pressure_and_live_cap_edits() {
    let transfers = transfers("probe-limits", 1);
    let probes = Arc::new(ServerProbes::default());
    let reader = ReachabilityRuntimeAuthority::new().reader();
    let listener = probes.listener(binding(), 4662, reader.clone());
    let first = transfers.try_admit_inbound_connection().unwrap();
    let start = Instant::now();
    let _lease = probes
        .expect(
            &binding(),
            &reader.callback_endpoint(4662),
            &CancellationToken::new(),
            start + Duration::from_secs(25),
        )
        .unwrap();
    let edited = listener.accept(&transfers, None, ready(()));
    tokio::pin!(edited);
    assert_pending(&mut edited).await;
    set_cap(&transfers, 0);
    edited.await;
    assert_eq!(Instant::now(), start);

    let (send, receive) = tokio::sync::oneshot::channel();
    let reduced = listener.accept(&transfers, None, receive);
    tokio::pin!(reduced);
    assert_pending(&mut reduced).await;
    set_cap(&transfers, 1);
    send.send(()).unwrap();
    assert_pending(&mut reduced).await;
    set_cap(&transfers, 0);
    reduced.await.unwrap();
    assert_eq!(Instant::now(), start);

    let limited = listener.accept(&transfers, Some(1), ready(()));
    tokio::pin!(limited);
    assert_pending(&mut limited).await;
    drop(first);
    limited.await;
    assert_eq!(Instant::now(), start);
    listener.accept(&transfers, Some(0), ready(())).await;
    assert_eq!(start.elapsed(), MAX_BACKPRESSURE);
    assert_eq!(transfers.inbound_connection_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn overlapping_logins_retire_independently_and_an_old_drop_cannot_cancel_a_new_check() {
    let transfers = transfers("probe-overlap", 1);
    let _full = transfers.try_admit_inbound_connection().unwrap();
    let probes = Arc::new(ServerProbes::default());
    let reader = ReachabilityRuntimeAuthority::new().reader();
    let listener = probes.listener(binding(), 4662, reader.clone());
    let start = Instant::now();
    let open = |cancel: &CancellationToken| {
        probes.expect(
            &binding(),
            &reader.callback_endpoint(4662),
            cancel,
            start + Duration::from_secs(25),
        )
    };
    let first = CancellationToken::new();
    let stale = open(&first).unwrap();
    let other = open(&CancellationToken::new()).unwrap();
    assert!(open(&CancellationToken::new()).is_none());
    let accept = listener.accept(&transfers, None, ready(()));
    tokio::pin!(accept);
    assert_pending(&mut accept).await;
    first.cancel();
    assert_pending(&mut accept).await;
    let latest = CancellationToken::new();
    let _replacement = open(&latest).unwrap();
    drop((stale, other));
    assert_pending(&mut accept).await;
    latest.cancel();
    accept.await;
    assert_eq!(Instant::now(), start);
}

#[tokio::test(start_paused = true)]
async fn listener_replacement_mapping_changes_and_route_retirement_revoke_backpressure() {
    let transfers = transfers("probe-route", 1);
    let _full = transfers.try_admit_inbound_connection().unwrap();
    let probes = Arc::new(ServerProbes::default());
    let authority = ReachabilityRuntimeAuthority::new();
    let runtime = authority.begin_runtime();
    let reader = authority.reader();
    let listener = probes.listener(binding(), 4662, reader.clone());
    let start = Instant::now();
    let open = || {
        probes
            .expect(
                &binding(),
                &reader.callback_endpoint(4662),
                &CancellationToken::new(),
                start + Duration::from_secs(25),
            )
            .unwrap()
    };
    let _login = open();
    for unrelated in [
        probes.listener(binding(), 4663, reader.clone()),
        probes.listener(
            EgressBinding::new(Ipv4Addr::LOCALHOST, EgressRoute::StrictInterface),
            4662,
            reader.clone(),
        ),
        probes.listener(
            binding(),
            4662,
            ReachabilityRuntimeAuthority::new().reader(),
        ),
        Arc::new(ServerProbes::default()).listener(binding(), 4662, reader.clone()),
    ] {
        unrelated.accept(&transfers, None, ready(())).await;
    }
    let accept = listener.accept(&transfers, None, ready(()));
    tokio::pin!(accept);
    assert_pending(&mut accept).await;
    runtime
        .writer()
        .set_nat_mapped_ports(NatPortGrant::new(41001, None), None);
    accept.await;
    let _recheck = open();
    let after_mapping = listener.accept(&transfers, None, ready(()));
    tokio::pin!(after_mapping);
    assert_pending(&mut after_mapping).await;
    drop(runtime);
    after_mapping.await;
    assert_eq!(Instant::now(), start);
}
