use std::{
    net::Ipv4Addr,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

use tokio::sync::OnceCell;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use emulebb_ed2k::NetworkInterface;
use emulebb_ed2k::public_ip_probe::BoundProbeResult;
use emulebb_settings::product::{NetworkHostnameLookupValues, is_public_ipv4_range_only};

use crate::{Ed2kNetworkConfig, VpnGuardConfig, VpnGuardProbeStatus, VpnGuardStatus};

pub(crate) mod https_probe;

// Leave room for the five-minute refresh and its full provider failover.
// Both transports must still have fresh evidence when the round completes.
const EVIDENCE_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// Latest bound egress-probe outcomes (STUN UDP + HTTPS TCP), mirroring eMuleBB's
/// dual `PublicIpProbe`. Populated by the guard monitor's active egress probe and
/// consumed by [`status`] for the verdict + REST surface. Default = not yet probed.
#[derive(Debug, Clone, Default)]
pub struct EgressProbeReport {
    pub stun: BoundProbeResult,
    pub http: BoundProbeResult,
}

/// A binding transition or newer probe invalidates outstanding probe tickets.
#[derive(Default)]
pub(crate) struct EgressProbeState {
    generation: u64,
    active_probe: Weak<OnceCell<()>>,
    report: EgressProbeReport,
    round_started: Option<SystemTime>,
    // The older provider observation and the wall clock at the start of its round.
    evidence: Option<(Instant, SystemTime)>,
    pub(crate) binding_cancel: CancellationToken,
    pub(crate) retry_probe_at: Option<tokio::time::Instant>,
    pub(crate) hostname_lookup: NetworkHostnameLookupValues,
    /// Revokes standalone sockets even when there is no shared P2P runtime.
    pub(crate) standalone_p2p_cancel: CancellationToken,
    pub(crate) p2p: Option<GuardedP2p>,
    // Retry history outlives a failed strict startup, but never its local route.
    pub(crate) nat_history: emulebb_ed2k::nat::NatRetryHistory,
    pub(crate) route_nat: Weak<emulebb_ed2k::NatManager>,
    pub(crate) binding: crate::network_binding::CurrentP2pBinding,
    pub(crate) forwarded_port: crate::ForwardedPortDiagnostics,
}

pub(crate) struct GuardedP2p {
    pub(crate) cancel: Arc<CancellationToken>,
    pub(crate) shutdown: Arc<AtomicBool>,
    pub(crate) io: Option<GuardedP2pIo>,
}

pub(crate) struct GuardedP2pIo {
    pub(crate) dht: crate::DhtNode,
    pub(crate) reachability: Arc<parking_lot::Mutex<crate::ReachabilityRuntimeLease>>,
    pub(crate) nat: Arc<emulebb_ed2k::NatManager>,
    pub(crate) tasks: Vec<tokio::task::AbortHandle>,
    pub(crate) downloads: Arc<crate::DownloadTaskSupervisor>,
}

impl GuardedP2p {
    /// Cancel startup or installed I/O without waiting for the async runtime lock.
    pub(crate) fn revoke(&self) -> bool {
        if self.cancel.is_cancelled() {
            return false;
        }
        // WHY: A server can report a rejected exit in its first poll, before
        // installation publishes its abort handle. Fence that poll as well.
        self.shutdown.store(true, Ordering::Release);
        self.cancel.cancel();
        if let Some(io) = &self.io {
            io.nat.request_stop();
            io.downloads.quiesce_now();
            io.reachability.lock().retire();
            io.dht.close_transport();
            for task in &io.tasks {
                task.abort();
            }
        }
        true
    }
}

impl EgressProbeState {
    /// Let overlapping monitor and manual requests wait for the same verdict.
    /// Only callers retain the round, so an abandoned request cannot stall recovery.
    pub(crate) fn begin_or_join(&mut self) -> (u64, Arc<OnceCell<()>>) {
        if let Some(round) = self.active_probe.upgrade()
            && !round.initialized()
        {
            return (self.generation, round);
        }
        self.generation += 1;
        self.round_started = Some(SystemTime::now());
        let round = Arc::new(OnceCell::new());
        self.active_probe = Arc::downgrade(&round);
        (self.generation, round)
    }

    pub(crate) fn invalidate(&mut self) {
        self.generation += 1;
        self.active_probe = Weak::new();
        self.report = EgressProbeReport::default();
        self.round_started = None;
        self.evidence = None;
        self.retry_probe_at = None;
        self.binding_cancel.cancel();
        self.binding_cancel = CancellationToken::new();
        self.standalone_p2p_cancel.cancel();
    }

    pub(crate) fn finish(&mut self, ticket: u64, report: EgressProbeReport) -> bool {
        if ticket != self.generation {
            return false;
        }
        self.retry_probe_at = None;
        let now = Instant::now();
        let observed = |leg: &BoundProbeResult| {
            leg.observed_at.filter(|at| {
                leg.attempted && leg.succeeded && leg.public_ip.is_some() && *at <= now
            })
        };
        self.evidence = observed(&report.stun)
            .zip(observed(&report.http))
            .map(|(udp, tcp)| udp.min(tcp))
            .zip(self.round_started.take());
        // A late or malformed round is a failed refresh, with the ordinary
        // retry cadence. It must not install a timer already in the past.
        if self.evidence_expired() {
            self.evidence = None;
        }
        self.report = report;
        true
    }

    pub(crate) fn evidence_deadline(&self) -> Option<Instant> {
        let (oldest, started) = self.evidence?;
        // Instant may stop during sleep. Wall time can shorten the grant but
        // never extend it. A backwards jump past the start needs a fresh round.
        let remaining = started
            .elapsed()
            .ok()
            .and_then(|age| EVIDENCE_LIFETIME.checked_sub(age))
            .unwrap_or_default();
        Some((oldest + EVIDENCE_LIFETIME).min(Instant::now() + remaining))
    }

    pub(crate) fn evidence_expired(&self) -> bool {
        self.evidence_deadline()
            .is_some_and(|at| at <= Instant::now())
    }

    fn egress_block_reason(&self, guard: &VpnGuardConfig) -> Option<String> {
        if guard.allowed_public_ip_cidrs.is_empty() {
            return None;
        }
        egress_probe_block_reason(guard, &self.report).or_else(|| {
            (self.evidence.is_none() || self.evidence_expired())
                .then(|| "VPN Guard requires fresh bound STUN and HTTPS verification".to_owned())
        })
    }

    pub(crate) fn verified_report(&self, guard: &VpnGuardConfig) -> Option<&EgressProbeReport> {
        (guard.mode.is_blocking()
            && !guard.allowed_public_ip_cidrs.is_empty()
            && self.egress_block_reason(guard).is_none())
        .then_some(&self.report)
    }
}

pub(crate) fn requires_probe(network: &Ed2kNetworkConfig) -> bool {
    network.vpn_guard.mode.is_blocking()
        && !network.vpn_guard.allowed_public_ip_cidrs.is_empty()
        && interface_confirmed(network)
}

pub(crate) fn interface_confirmed(network: &Ed2kNetworkConfig) -> bool {
    network
        .vpn_interface_bound_runtime
        .as_ref()
        .map(|runtime| runtime.load(Ordering::SeqCst))
        .unwrap_or(network.vpn_interface_bound)
}

fn probe_status(probe: &BoundProbeResult) -> VpnGuardProbeStatus {
    VpnGuardProbeStatus {
        attempted: probe.attempted,
        succeeded: probe.succeeded,
        public_ip: probe.public_ip.map(|ip| ip.to_string()),
        provider: probe.provider.clone(),
        error: probe.error.clone(),
    }
}

pub(crate) fn status(
    network: &Ed2kNetworkConfig,
    public_ip: Option<Ipv4Addr>,
    state: &EgressProbeState,
) -> VpnGuardStatus {
    let report = &state.report;
    let guard = &network.vpn_guard;
    let blocking = guard.mode.is_blocking();
    let interface_block_reason = if blocking && !interface_confirmed(network) {
        Some("public P2P bind is not VPN-confirmed".to_string())
    } else {
        None
    };
    // The two pinned probe legs independently check the UDP and TCP exits.
    let egress_block = blocking.then(|| state.egress_block_reason(guard)).flatten();
    // Reachability learned by the live runtime may disprove earlier probe evidence.
    let learned_block = blocking
        .then(|| public_ip_block_reason(guard, public_ip))
        .flatten();
    let startup_block_reason = interface_block_reason
        .or(egress_block.clone())
        .or(learned_block)
        .unwrap_or_default();
    let egress_verified =
        blocking && !guard.allowed_public_ip_cidrs.is_empty() && startup_block_reason.is_empty();
    let probed_ip = report
        .http
        .public_ip
        .or(report.stun.public_ip)
        .or(public_ip)
        .map(|ip| ip.to_string());
    VpnGuardStatus {
        mode: guard.mode,
        allowed_public_ip_cidrs: guard.allowed_public_ip_cidrs.clone(),
        startup_blocked: !startup_block_reason.is_empty(),
        startup_block_reason,
        public_ip: probed_ip,
        egress_verified,
        egress_block_reason: egress_block.unwrap_or_default(),
        stun_probe: probe_status(&report.stun),
        http_probe: probe_status(&report.http),
    }
}

/// Bound egress verdict. With no CIDR gate there is nothing to verify (`None`).
/// CIDR enforcement requires both pinned legs to report an allowlisted exit.
/// The addresses may differ because TCP and UDP can use different allowed exits.
fn egress_probe_block_reason(guard: &VpnGuardConfig, report: &EgressProbeReport) -> Option<String> {
    if guard.allowed_public_ip_cidrs.is_empty() {
        return None;
    }
    if !report.stun.attempted && !report.http.attempted {
        return Some("VPN Guard is waiting for bound public IPv4 verification".to_string());
    }

    let mut unavailable = Vec::new();
    for (label, probe) in [("STUN", &report.stun), ("HTTPS", &report.http)] {
        let Some(ip) = probe
            .public_ip
            .filter(|_| probe.attempted && probe.succeeded)
        else {
            let detail = if probe.attempted {
                probe.error.as_deref().unwrap_or("no public IP resolved")
            } else {
                "not attempted"
            };
            unavailable.push(format!("{label}: {detail}"));
            continue;
        };
        if let Some(reason) = public_ip_block_reason(guard, Some(ip)) {
            return Some(format!("{label} egress {reason}"));
        }
    }

    (!unavailable.is_empty()).then(|| {
        format!(
            "VPN Guard requires bound STUN and HTTPS verification: {}",
            unavailable.join("; ")
        )
    })
}

pub fn binding_confirmed(
    binding: &emulebb_ed2k::networking::EgressBinding,
    bind_interface: Option<&str>,
    interfaces: &[NetworkInterface],
) -> bool {
    binding.interface_in(interfaces).is_some_and(|iface| {
        iface.is_vpn_candidate || bind_interface.is_some_and(|name| !name.trim().is_empty())
    })
}

pub(crate) fn public_ip_block_reason(
    guard: &VpnGuardConfig,
    public_ip: Option<Ipv4Addr>,
) -> Option<String> {
    let cidrs = &guard.allowed_public_ip_cidrs;
    if cidrs.is_empty() {
        return None;
    }

    // Settings validate these ranges before saving. Keep the runtime guard
    // fail-closed for callers that construct its typed configuration directly.
    if let Some(network) = cidrs
        .iter()
        .find(|network| !is_public_ipv4_range_only(network))
    {
        return Some(format!(
            "VPN Guard allowed public IP CIDR is not public IPv4: {network}"
        ));
    }

    let public_ip = public_ip?;
    (!cidrs.iter().any(|network| network.contains(&public_ip)))
        .then(|| format!("public IP {public_ip} is outside VPN Guard allowed public IP CIDRs"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn guard(cidrs: &str) -> VpnGuardConfig {
        VpnGuardConfig {
            mode: emulebb_settings::product::VpnMode::Block,
            allowed_public_ip_cidrs: cidrs
                .split_whitespace()
                .map(|cidr| cidr.parse().unwrap())
                .collect(),
        }
    }

    fn probe(succeeded: bool, ip: Option<Ipv4Addr>, attempted: bool) -> BoundProbeResult {
        BoundProbeResult {
            attempted,
            succeeded,
            public_ip: ip,
            observed_at: succeeded.then(tokio::time::Instant::now),
            provider: "http://test/".to_string(),
            error: (!succeeded).then(|| "unreachable".to_string()),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn vpn_guard_evidence_cannot_outlive_sleep_or_a_clock_reset() {
        let guard = guard("8.8.8.0/24");
        let report = || EgressProbeReport {
            stun: probe(true, Some(Ipv4Addr::new(8, 8, 8, 8)), true),
            http: probe(true, Some(Ipv4Addr::new(8, 8, 8, 9)), true),
        };
        let mut state = EgressProbeState::default();
        let (ticket, _) = state.begin_or_join();
        assert!(state.finish(ticket, report()));
        assert!(state.verified_report(&guard).is_some());
        let outage = Duration::from_secs(12 * 60 * 60);
        let wall = SystemTime::now();
        for start in [wall - outage, wall + outage] {
            // No monotonic time elapses on the simulated sleeping host.
            state.evidence.as_mut().unwrap().1 = start;
            assert!(state.evidence_expired());
            assert!(state.verified_report(&guard).is_none());
        }
        // A probe started before suspension cannot renew on wake.
        let (ticket, _) = state.begin_or_join();
        state.round_started = Some(wall - outage);
        assert!(state.finish(ticket, report()));
        assert!(state.verified_report(&guard).is_none());
        assert!(state.evidence_deadline().is_none());
        let (ticket, _) = state.begin_or_join();
        assert!(state.finish(ticket, report()));
        assert!(state.verified_report(&guard).is_some());
    }

    #[test]
    fn egress_verdict_none_without_cidr_gate() {
        // No CIDR gate → nothing to verify even if a probe resolved an odd IP.
        let report = EgressProbeReport {
            stun: probe(true, Some(Ipv4Addr::new(1, 1, 1, 1)), true),
            http: probe(true, Some(Ipv4Addr::new(1, 1, 1, 1)), true),
        };
        assert!(egress_probe_block_reason(&guard(""), &report).is_none());
    }

    #[test]
    fn egress_verdict_allows_in_range_and_blocks_out_of_range() {
        let guard = guard("176.10.104.0/22");
        let allowed = Ipv4Addr::new(176, 10, 104, 9);
        let leaked = Ipv4Addr::new(8, 8, 8, 8);
        // TCP and UDP may use different allowlisted exits.
        let ok = EgressProbeReport {
            stun: probe(true, Some(allowed), true),
            http: probe(true, Some(Ipv4Addr::new(176, 10, 104, 10)), true),
        };
        assert!(egress_probe_block_reason(&guard, &ok).is_none());
        // The HTTPS probe resolves an out-of-allowlist exit.
        let leak = EgressProbeReport {
            stun: probe(true, Some(allowed), true),
            http: probe(true, Some(leaked), true),
        };
        assert!(
            egress_probe_block_reason(&guard, &leak)
                .unwrap()
                .contains("HTTPS egress")
        );
        let leak = EgressProbeReport {
            stun: probe(true, Some(leaked), true),
            http: probe(true, Some(allowed), true),
        };
        assert!(
            egress_probe_block_reason(&guard, &leak)
                .unwrap()
                .contains("STUN egress")
        );
    }

    #[test]
    fn egress_verdict_requires_both_legs_even_during_an_outage() {
        let guard = guard("176.10.104.0/22");
        let allowed = Ipv4Addr::new(176, 10, 104, 9);
        let http_only = EgressProbeReport {
            stun: probe(false, None, true),
            http: probe(true, Some(allowed), true),
        };
        assert!(
            egress_probe_block_reason(&guard, &http_only)
                .unwrap()
                .contains("STUN: unreachable")
        );
        let stun_only = EgressProbeReport {
            stun: probe(true, Some(allowed), true),
            http: probe(false, None, false),
        };
        assert!(
            egress_probe_block_reason(&guard, &stun_only)
                .unwrap()
                .contains("HTTPS: not attempted")
        );
    }

    #[test]
    fn egress_verdict_blocks_while_pending() {
        let guard = guard("176.10.104.0/22");
        let pending = EgressProbeReport::default();
        assert!(
            egress_probe_block_reason(&guard, &pending)
                .unwrap()
                .contains("waiting for bound public IPv4 verification")
        );
    }

    #[test]
    fn public_ip_cidr_allows_matching_ip_and_blocks_mismatch() {
        let guard = guard("8.8.8.0/24");

        assert!(public_ip_block_reason(&guard, Some(Ipv4Addr::new(8, 8, 8, 8))).is_none());
        assert!(
            public_ip_block_reason(&guard, Some(Ipv4Addr::new(1, 1, 1, 1)))
                .unwrap()
                .contains("outside VPN Guard allowed public IP CIDRs")
        );
    }

    #[test]
    fn public_ip_cidr_waits_for_public_ip_observation() {
        assert!(public_ip_block_reason(&guard("8.8.8.0/24"), None).is_none());
    }

    #[test]
    fn direct_runtime_caller_cannot_allow_a_non_public_range() {
        assert!(
            public_ip_block_reason(
                &guard("8.8.8.0/24 10.0.0.0/8"),
                Some(Ipv4Addr::new(8, 8, 8, 8))
            )
            .unwrap()
            .contains("not public IPv4")
        );
    }
}
