//! Requester-side Kad TCP firewall recheck driver (oracle `FirewalledCheck` +
//! the `GetRecheckIP` budget in `CKademliaUDPListener`).
//!
//! eMule rechecks whether its eD2k/Kad TCP port is reachable by asking a small
//! set of open Kad v7+ helpers to connect back to it: it sends each a
//! `KADEMLIA2_FIREWALLED2_REQ` over UDP (carrying our TCP port + client hash +
//! connect options). A helper then TCP-connects to our eD2k listener and, on
//! success, sends `OP_KAD_FWTCPCHECK_ACK` (the open signal, oracle
//! `IncFirewalled`) and replies `KADEMLIA_FIREWALLED_RES` over UDP with our
//! externally observed IP. Two independent open acks settle the verdict as
//! "open"; otherwise, once the round ends, the verdict is "firewalled".
//!
//! The shared [`KadFirewallState`] holds the round + verdict; the inbound Kad
//! packet handler routes `FIREWALLED_RES` into `record_firewalled_response` and
//! the eD2k listener routes `OP_KAD_FWTCPCHECK_ACK` into `record_tcp_open_ack`.
//! This loop drives the rounds and finalizes the verdict, which then feeds the
//! buddy-seeking decision so a pure-Kad node (no eD2k server) still learns it is
//! TCP-firewalled and acquires a buddy. Gentle by design: a small helper count
//! and a wide interval, matching the oracle cadence.

use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use time::OffsetDateTime;
use tokio::{
    net::TcpListener,
    sync::{Mutex, watch},
};

use emulebb_ed2k::ed2k_tcp::emule_connect_options;
use emulebb_ed2k::kad_firewall::KadFirewallState;
use emulebb_ed2k::reachability::{
    CallbackEndpoint, ExternalReachability, RuntimeReachabilityWriter,
};
use emulebb_kad_dht::DhtNode;
use emulebb_kad_proto::{Ed2kHash, Firewalled2Req, KadPacket};

use crate::{
    Ed2kNetworkConfig,
    kad_firewall_schedule::{FirewallSchedule, ProbeBinding, Round},
};

/// Helpers asked per Kad TCP firewall recheck round. Two independent open acks
/// settle the verdict (oracle open threshold `m_uFirewalled >= 2`); a couple of
/// extra helpers cover non-responders without being noisy.
const KAD_TCP_FIREWALL_CHECK_HELPERS: usize = 4;
/// How long one round waits for the helpers' TCP connect-backs + replies before
/// finalizing the verdict.
const KAD_TCP_FIREWALL_CHECK_RESULT_WAIT_SECS: u64 = 30;
/// Seconds before the first round runs, giving the routing table time to learn
/// open v7+ helper contacts after bootstrap.
const KAD_TCP_FIREWALL_CHECK_WARMUP_SECS: u64 = 45;

/// Options for the requester-side Kad TCP firewall recheck driver.
pub(crate) struct KadTcpFirewallCheckOptions {
    pub(crate) dht: DhtNode,
    pub(crate) ed2k_listener: Arc<TcpListener>,
    pub(crate) kad_firewall: Arc<Mutex<KadFirewallState>>,
    pub(crate) reachability: ExternalReachability,
    pub(crate) reachability_writer: RuntimeReachabilityWriter,
    pub(crate) network: Ed2kNetworkConfig,
    pub(crate) shutdown: Arc<AtomicBool>,
    pub(crate) recheck_signal: watch::Receiver<u64>,
}

/// Drive the eMule requester TCP firewall recheck.
///
/// Periodically (once Kad is bootstrapped) starts a recheck round, asks open
/// v7+ helpers to connect back via `KADEMLIA2_FIREWALLED2_REQ`, waits for the
/// open acks / `FIREWALLED_RES` replies recorded by the inbound handlers, then
/// finalizes the TCP-firewalled verdict in the shared firewall state.
pub(crate) async fn run_kad_tcp_firewall_check_loop(options: KadTcpFirewallCheckOptions) {
    let KadTcpFirewallCheckOptions {
        dht,
        ed2k_listener,
        kad_firewall,
        reachability,
        reachability_writer,
        network,
        shutdown,
        recheck_signal,
    } = options;
    let mut schedule = FirewallSchedule::new(
        recheck_signal,
        KAD_TCP_FIREWALL_CHECK_WARMUP_SECS,
        network.kad_tcp_firewall_check_interval_secs,
    );
    let Ok(listener) = ed2k_listener.local_addr() else {
        tracing::warn!("Kad TCP recheck skipped: failed to read the listener address");
        return;
    };
    let mut endpoint = reachability.callback_endpoint(listener.port());
    while !shutdown.load(Ordering::Acquire) {
        let binding = tokio::select! {
            biased;
            () = endpoint.changed() => {
                // A quiet expiry can happen hours before the next ordinary
                // round. Do not wake the independent UDP requester.
                if kad_firewall.lock().await.retire_stale_tcp_endpoint() {
                    schedule.tcp_remapped();
                }
                endpoint = reachability.callback_endpoint(listener.port());
                continue;
            }
            next = schedule.next(&dht, &shutdown) => match next {
                Some(binding) => binding,
                None => break,
            }
        };
        let outcome = run_kad_tcp_firewall_check_round(
            &dht,
            &endpoint,
            &reachability_writer,
            &kad_firewall,
            &network,
            binding,
            &shutdown,
        )
        .await;
        schedule.finish(outcome, || {
            dht.is_running() && dht.udp_probe_binding() == binding
        });
    }
}

/// Run one requester TCP firewall recheck round end to end.
async fn run_kad_tcp_firewall_check_round(
    dht: &DhtNode,
    endpoint: &CallbackEndpoint,
    writer: &RuntimeReachabilityWriter,
    kad_firewall: &Arc<Mutex<KadFirewallState>>,
    network: &Ed2kNetworkConfig,
    binding: ProbeBinding,
    shutdown: &AtomicBool,
) -> Round {
    let current = || {
        !shutdown.load(Ordering::SeqCst)
            && dht.is_running()
            && dht.udp_probe_binding() == binding
            && endpoint.is_current()
    };

    let helpers = dht
        .tcp_firewall_check_helpers(KAD_TCP_FIREWALL_CHECK_HELPERS)
        .await;
    // WHY: a single independent callback can never meet the open threshold.
    // Wait for enough keyed contacts before spending the round or its verdict.
    let required = usize::from(KadFirewallState::TCP_FIREWALL_OPEN_THRESHOLD);
    if helpers.len() < required {
        tracing::debug!("Kad TCP firewall recheck pending: too few keyed helpers");
        return Round::AwaitingContact;
    }

    let connect_options = emule_connect_options(network.ed2k.obfuscation_enabled);
    {
        let mut firewall = kad_firewall.lock().await;
        if !current()
            || !firewall.begin_tcp_recheck_for_endpoint(endpoint, OffsetDateTime::now_utc())
        {
            return Round::AwaitingContact;
        }
    }
    let tcp_port = endpoint.tcp_port();

    // Ask each helper over UDP to TCP-connect back to our listener.
    let mut sent = 0;
    for helper in &helpers {
        let helper_ip = IpAddr::V4(helper.ip);
        let helper_udp = SocketAddr::new(helper_ip, helper.udp_port);
        let reserved = {
            let mut firewall = kad_firewall.lock().await;
            current() && firewall.try_begin_tcp_firewall_probe(helper_ip, OffsetDateTime::now_utc())
        };
        if !reserved {
            continue;
        }

        // WHY: The UDP sender proof is derived by the transport. Its receiver
        // key must remain the one learned from the helper for this binding.
        let request = Firewalled2Req {
            tcp_port,
            user_hash: Ed2kHash::from_bytes(network.user_hash),
            connect_options,
        };
        match dht
            .send_packet_for_probe_binding(helper_udp, &KadPacket::Firewalled2Req(request), binding)
            .await
        {
            Ok(()) => {
                sent += 1;
                tracing::debug!(
                    "sent KADEMLIA2_FIREWALLED2_REQ to firewall-check helper {helper_udp} (kad v{})",
                    helper.kad_version
                );
            }
            Err(error) => {
                tracing::debug!(
                    "Kad TCP firewall recheck request to {helper_udp} failed: {error:#}"
                );
                let mut firewall = kad_firewall.lock().await;
                if current() {
                    firewall.record_tcp_firewall_probe_failed(helper_ip, &error.to_string());
                }
            }
        }
    }
    if sent < required {
        kad_firewall.lock().await.cancel_tcp_recheck();
        return Round::DiscoveryFailed;
    }

    // Wait for the inbound open acks / FIREWALLED_RES replies to settle. The
    // listener + Kad handler update the shared state; poll for an open verdict.
    let deadline =
        tokio::time::Instant::now() + Duration::from_secs(KAD_TCP_FIREWALL_CHECK_RESULT_WAIT_SECS);
    while tokio::time::Instant::now() < deadline {
        if !kad_firewall.lock().await.tcp_recheck_in_progress() || !current() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    // Finalize: if the open threshold was not reached, the round concludes the
    // node is TCP-firewalled (oracle GetFirewalled after the recheck).
    let verdict = {
        let mut firewall = kad_firewall.lock().await;
        if !current() {
            firewall.cancel_tcp_recheck();
            return Round::AwaitingContact;
        }
        firewall.finish_tcp_recheck(OffsetDateTime::now_utc());
        let verdict = firewall.tcp_firewalled();
        // Only a settled helper round can corroborate the server's listener.
        // The writer checks the original assignment again under its own lock.
        if let Some(firewalled) = verdict {
            writer.record_tcp_verification(endpoint, !firewalled);
        }
        verdict
    };
    match verdict {
        Some(false) => tracing::info!("Kad TCP firewall recheck: open (helper connect-backs ok)"),
        Some(true) => tracing::info!("Kad TCP firewall recheck: firewalled (no open connect-back)"),
        None => tracing::debug!("Kad TCP firewall recheck produced no verdict"),
    }
    Round::Completed
}

#[cfg(test)]
#[path = "kad_tcp_firewall_check/tests.rs"]
mod tests;
