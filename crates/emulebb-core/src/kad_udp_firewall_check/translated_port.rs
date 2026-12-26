//! Keep a verified translated Kad route honest between full firewall rounds.
//! The serial requester owns the timer and the probes. Normal rechecks, manual
//! requests and shutdown retain priority over an idle sample.

use std::{
    future::pending,
    net::SocketAddr,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use emulebb_ed2k::{
    kad_firewall::{KadFirewallState, UdpPeerVerification},
    reachability::{ExternalReachability, RuntimeReachabilityWriter},
};
use emulebb_kad_dht::DhtNode;
use time::OffsetDateTime;
use tokio::{sync::Mutex, time::Instant};

use super::{
    EXTERNAL_PORT_REPORT_TIMEOUT, EXTERNAL_PORT_REPORTER_LIMIT, ProbeBinding, Round, port_reporters,
};

const IDLE: Duration = Duration::from_secs(60);
const MAX_SILENCE: Duration = Duration::from_secs(5 * 60);

/// A PONG can corroborate a port already verified by unsolicited probes.
/// It cannot establish an inbound route or renew the underlying verdict.
struct Confirmation {
    proof: UdpPeerVerification,
    confirmed_at: OffsetDateTime,
    deadline: Instant,
    next: Instant,
    matched: Option<u64>,
    cursor: usize,
}

impl Confirmation {
    fn new(proof: UdpPeerVerification, matched: u64) -> Self {
        let now = Instant::now();
        let age = Duration::try_from(OffsetDateTime::now_utc() - proof.observed_at)
            .unwrap_or(MAX_SILENCE);
        Self {
            proof,
            confirmed_at: proof.observed_at,
            deadline: now + MAX_SILENCE.saturating_sub(age),
            next: now + IDLE.saturating_sub(age),
            matched: Some(matched),
            cursor: 0,
        }
    }

    fn expired(&self) -> bool {
        let elapsed = OffsetDateTime::now_utc() - self.confirmed_at;
        Instant::now() >= self.deadline
            || Duration::try_from(elapsed).unwrap_or(MAX_SILENCE) >= MAX_SILENCE
    }

    fn defer_for_traffic(&mut self, matched: u64) -> bool {
        // Only the first quiet slot can be covered by actual RPC traffic.
        // Successful searches prove activity, not the translated port.
        self.matched
            .take()
            .is_some_and(|previous| previous != matched)
    }

    fn confirmed(&mut self, matched: u64) {
        let now = Instant::now();
        self.confirmed_at = OffsetDateTime::now_utc();
        self.deadline = now + MAX_SILENCE;
        self.next = now + IDLE;
        self.matched = Some(matched);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Observation {
    Same,
    Changed,
    Missing,
}

pub(super) struct PortWatch<'a> {
    dht: &'a DhtNode,
    firewall: &'a Mutex<KadFirewallState>,
    reachability: &'a ExternalReachability,
    writer: &'a RuntimeReachabilityWriter,
    shutdown: &'a AtomicBool,
    route: Option<Confirmation>,
    recovering: Option<ProbeBinding>,
}

impl<'a> PortWatch<'a> {
    pub(super) fn new(
        dht: &'a DhtNode,
        firewall: &'a Mutex<KadFirewallState>,
        reachability: &'a ExternalReachability,
        writer: &'a RuntimeReachabilityWriter,
        shutdown: &'a AtomicBool,
    ) -> Self {
        Self {
            dht,
            firewall,
            reachability,
            writer,
            shutdown,
            route: None,
            recovering: None,
        }
    }

    /// Reuse ordinary discovery before arming the next inbound testers. A
    /// changed port invalidates the old verdict even if those helpers fail.
    pub(super) fn discovered(
        &mut self,
        state: &mut KadFirewallState,
        binding: ProbeBinding,
        port: u16,
    ) {
        if let Some(route) = &mut self.route
            && route.proof.matches_binding(binding)
        {
            if route.expired() || (port != 0 && route.proof.external_address.port() != port) {
                self.withdraw(state, binding);
            } else if port != 0 {
                route.confirmed(self.dht.matched_response_count());
            }
        }
    }

    pub(super) fn finish(
        &mut self,
        state: &mut KadFirewallState,
        binding: ProbeBinding,
        outcome: Round,
    ) -> Round {
        let now = OffsetDateTime::now_utc();
        if state.current_udp_verdict(binding, now).is_some() {
            self.recovering = None;
        }
        let proof = state
            .current_udp_peer_verification(binding, now)
            .filter(|p| {
                self.dht
                    .bind_addr()
                    .is_ok_and(|addr| p.external_address.port() != addr.port())
            });
        if self.route.as_ref().map(|route| route.proof) != proof {
            self.route =
                proof.map(|proof| Confirmation::new(proof, self.dht.matched_response_count()));
        }
        if self.route.as_ref().is_some_and(Confirmation::expired) {
            self.withdraw(state, binding);
        }
        // A TCP send without an inbound verdict does not settle recovery.
        if self.recovering == Some(binding) && outcome == Round::Completed {
            Round::DiscoveryFailed
        } else {
            outcome
        }
    }

    fn withdraw(&mut self, state: &mut KadFirewallState, binding: ProbeBinding) -> bool {
        let Some(route) = self.route.take() else {
            return false;
        };
        if !route.proof.matches_binding(binding) || !state.retire_udp_peer_verification(route.proof)
        {
            return false;
        }
        self.writer.retire_udp_peer_verification(route.proof);
        self.recovering = Some(binding);
        tracing::info!(
            port = route.proof.external_address.port(),
            "Kad UDP translation changed or went silent; requesting fresh inbound evidence"
        );
        true
    }

    pub(super) async fn wait_for_change(&mut self) -> ProbeBinding {
        let binding = self.dht.udp_probe_binding();
        let dht = self.dht;
        let shutdown = self.shutdown;
        let reachability = self.reachability;
        let current = || {
            !shutdown.load(Ordering::SeqCst)
                && dht.is_running()
                && binding == dht.udp_probe_binding()
                && reachability.get() == binding.0
        };
        while let Some(route) = &mut self.route {
            if !route.proof.matches_binding(binding) {
                break;
            }
            tokio::time::sleep_until(route.next.min(route.deadline)).await;
            if !current() {
                break;
            }
            {
                let state = self.firewall.lock().await;
                if state.current_udp_peer_verification(binding, OffsetDateTime::now_utc())
                    != Some(route.proof)
                {
                    break;
                }
            }
            let mut result = Observation::Missing;
            if !route.expired() {
                route.next = Instant::now() + IDLE;
                if route.defer_for_traffic(dht.matched_response_count()) {
                    continue;
                }
                result = tokio::time::timeout_at(route.deadline, sample(dht, route, &current))
                    .await
                    .unwrap_or(Observation::Missing);
            }
            let mut state = self.firewall.lock().await;
            if !current() {
                break;
            }
            if route.expired() || result == Observation::Changed {
                if self.withdraw(&mut state, binding) {
                    return binding;
                }
                break;
            }
            if result == Observation::Same {
                route.confirmed(dht.matched_response_count());
            }
        }
        // No independent task or periodic wakeups for an unverified, closed,
        // internal or retired socket. Only the ordinary schedule can rearm us.
        pending().await
    }
}

async fn sample(
    dht: &DhtNode,
    route: &mut Confirmation,
    current: &(dyn Fn() -> bool + Send + Sync),
) -> Observation {
    let Ok(local) = dht.bind_addr() else {
        return Observation::Missing;
    };
    let mut reporters = port_reporters(dht, local.ip()).await;
    if reporters.is_empty() {
        return Observation::Missing;
    }
    let count = reporters.len();
    reporters.rotate_left(route.cursor % count);
    route.cursor = (route.cursor + 1) % count;
    corroborate(reporters, route.proof.external_address.port(), |peer| {
        dht.observe_udp_port(peer, EXTERNAL_PORT_REPORT_TIMEOUT, current)
    })
    .await
}

async fn corroborate<F: Future<Output = Option<u16>> + Send>(
    reporters: Vec<SocketAddr>,
    expected: u16,
    mut ask: impl FnMut(SocketAddr) -> F + Send,
) -> Observation {
    let mut answers = [0; EXTERNAL_PORT_REPORTER_LIMIT];
    let mut received = 0;
    for peer in reporters.into_iter().take(EXTERNAL_PORT_REPORTER_LIMIT) {
        let answer = ask(peer).await;
        let Some(port) = answer else {
            // A quiet or unreachable reporter costs only one datagram. Ask
            // for more votes immediately only if we saw a different port.
            if received == 0 {
                break;
            }
            continue;
        };
        if (received == 0 && port == expected) || answers[..received].contains(&port) {
            return if port == expected {
                Observation::Same
            } else {
                Observation::Changed
            };
        }
        answers[received] = port;
        received += 1;
    }
    if received == EXTERNAL_PORT_REPORTER_LIMIT {
        // Three incompatible mappings are unusable, as in initial discovery.
        Observation::Changed
    } else {
        Observation::Missing
    }
}

#[cfg(test)]
mod tests;
