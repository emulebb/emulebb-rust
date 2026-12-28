//! Minimal Kad UDP firewall-check state tracking.
//!
//! The oracle verifies UDP reachability by asking a small set of helper peers
//! to send `KADEMLIA2_FIREWALLUDP` packets back to us. This module keeps just
//! enough state to correlate those helper packets with an active verification
//! round and derive an "open", "firewalled", or "unverified" result.
//!
//! The same state object also tracks the oracle's separate TCP-oriented Kad
//! firewall recheck loop. That loop emits `KADEMLIA_FIREWALLED2_REQ` after
//! HELLO exchanges while the local runtime still believes it is TCP
//! firewalled, and it accepts up to four `KADEMLIA_FIREWALLED_RES` replies to
//! converge on the externally observed IP address.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
};

use time::OffsetDateTime;
use tokio::time::Instant;

/// Snapshot of one completed UDP firewall-check round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpFirewallCheckSummary {
    /// Whether the round established a verified open verdict.
    pub open: bool,
    /// Number of helper peers that were selected for the round.
    pub helpers_selected: usize,
    /// Number of helper peers whose TCP request could be sent successfully.
    pub helpers_requested: usize,
    /// Number of helper peers that replied with a positive UDP check.
    pub helpers_succeeded: usize,
    /// Number of helper peers whose completed UDP probe produced a negative result.
    pub helpers_failed: usize,
    /// Timestamp when the round started.
    pub started_at: OffsetDateTime,
    /// Timestamp when the round finished.
    pub completed_at: OffsetDateTime,
    /// External UDP port the helpers actually observed, when it differs from the
    /// internal port. `None` when the open result came in on the internal port
    /// (or the round did not open). Mirrors the oracle's `SetUseExternKadPort`.
    pub external_udp_port: Option<u16>,
    /// Positively verified destination port, including an internal port.
    pub verified_udp_port: Option<u16>,
}

/// Inbound UDP evidence captured when an armed helper reached one exact
/// destination during the current public-IP and Kad socket epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpPeerVerification {
    pub external_address: SocketAddrV4,
    pub observed_at: OffsetDateTime,
    epoch: u64,
}

impl UdpPeerVerification {
    #[must_use]
    pub fn matches_binding(self, binding: (Option<Ipv4Addr>, u64)) -> bool {
        binding == (Some(*self.external_address.ip()), self.epoch)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HelperOutcome {
    Pending,
    AwaitingResult,
    /// The TCP request could not be sent, so the helper did not actually run the test.
    RequestFailed,
    /// The helper ran the test and explicitly completed it with a negative result.
    TestFailed,
    /// The helper reported a remote-side error; MFC treats this as cancelled.
    RemoteError,
    /// The helper reported an unexpected port; MFC treats this as cancelled.
    WrongPort,
    Succeeded,
}

const TCP_FIREWALL_RECHECK_LIMIT: usize = 4;
const UDP_FIREWALL_CHECK_CLIENTS_TO_ASK: usize = 2;
/// Consecutive completed checks without a verdict after which the previous UDP
/// verification is no longer trustworthy. Mirrors aMule's bounded failed-round
/// allowance rather than retaining a successful observation indefinitely.
const UDP_VERIFICATION_INCONCLUSIVE_ROUND_LIMIT: u8 = 2;
/// Maximum lifetime of a UDP verdict: aMule's two-hour recheck horizon plus its
/// six-minute in-flight round deadline.
pub(crate) const UDP_VERIFICATION_MAX_AGE_SECS: i64 = 2 * 60 * 60 + 6 * 60;

pub(crate) fn udp_proof_is_current(verified_at: OffsetDateTime, now: OffsetDateTime) -> bool {
    now >= verified_at && (now - verified_at).whole_seconds() < UDP_VERIFICATION_MAX_AGE_SECS
}
const EXTERNAL_PORT_DISCOVERY_REPORTERS: usize = 3;
const INTERNAL_PORT_PREFERENCE_SECS: i64 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
struct UdpFirewallCheckRound {
    started_at: OffsetDateTime,
    deadline: Instant,
    expected_ports: HashSet<u16>,
    internal_udp_port: u16,
    helper_outcomes: HashMap<IpAddr, HelperOutcome>,
    required_successes: usize,
    preferred_port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecentExternalOpen {
    internal_udp_port: u16,
    testers: HashSet<IpAddr>,
    summary: UdpFirewallCheckSummary,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TcpOpenHelper {
    reserved_at: Instant,
    counted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TcpFirewallCheckRound {
    active_helpers: HashSet<IpAddr>,
    /// Requested TCP callbacks, including already-consumed acknowledgments.
    tcp_open_helpers: HashMap<IpAddr, TcpOpenHelper>,
    completed_checks: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExternalPortDiscoveryRound {
    reporter_ips: HashSet<IpAddr>,
    reported_ports: Vec<u16>,
}

/// Process-local Kad firewall verification state.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KadFirewallState {
    /// Whether we currently have a verified UDP-open result.
    pub udp_open: bool,
    /// Whether the current UDP-open/firewalled status has been verified.
    pub udp_verified: bool,
    /// Timestamp of the most recent UDP firewall-check start.
    pub last_udp_check_started_at: Option<OffsetDateTime>,
    /// Timestamp of the most recent successful UDP firewall-check.
    pub last_udp_check_succeeded_at: Option<OffsetDateTime>,
    /// Timestamp of the most recent failed UDP firewall-check.
    pub last_udp_check_failed_at: Option<OffsetDateTime>,
    /// Helper IP that last reported a UDP firewall-check result.
    pub last_helper_ip: Option<String>,
    /// UDP port most recently reported by a helper peer.
    pub last_reported_port: Option<u16>,
    /// Last firewall-check error captured by the runtime.
    pub last_error: Option<String>,
    /// Whether the oracle-style TCP firewall/IP recheck loop is currently active.
    pub tcp_recheck_active: bool,
    /// Timestamp of the most recent TCP firewall/IP recheck start.
    pub last_tcp_check_started_at: Option<OffsetDateTime>,
    /// Timestamp of the most recent completed TCP firewall/IP recheck response.
    pub last_tcp_check_completed_at: Option<OffsetDateTime>,
    /// External IP most recently reported by a `KADEMLIA_FIREWALLED_RES` helper.
    pub last_reported_external_ip: Option<String>,
    /// Timestamp of the most recent external Kad UDP port discovery start.
    pub last_external_port_probe_started_at: Option<OffsetDateTime>,
    /// Timestamp of the most recent completed external Kad UDP port discovery round.
    pub last_external_port_probe_completed_at: Option<OffsetDateTime>,
    /// Most recent external Kad UDP port candidate reported by a PONG responder.
    pub last_reported_external_udp_port: Option<u16>,
    /// Whether the most recent completed TCP firewall verdict is "firewalled".
    /// `None` until a verdict has ever been established (no eD2k server and no
    /// Kad recheck completed yet), so callers can fall back to other signals.
    pub tcp_firewalled_verdict: Option<bool>,
    /// Time at which the current UDP verdict was established.
    udp_verified_at: Option<OffsetDateTime>,
    /// Keep wall-clock adjustments from extending the original round.
    udp_verified_since: Option<Instant>,
    /// Address and socket epoch of the completed verdict, independent of a recheck.
    udp_verified_binding: Option<(Option<Ipv4Addr>, u64)>,
    udp_peer_verification: Option<UdpPeerVerification>,
    /// Consecutive completed UDP checks which could not establish a verdict.
    udp_inconclusive_rounds: u8,
    active_round: Option<UdpFirewallCheckRound>,
    udp_check_binding: Option<(Option<Ipv4Addr>, u64)>,
    recent_external_open: Option<RecentExternalOpen>,
    /// The same public address and TCP assignment own the active and last settled checks.
    tcp_endpoint: Option<crate::reachability::CallbackEndpoint>,
    active_tcp_round: Option<TcpFirewallCheckRound>,
    active_external_port_discovery: Option<ExternalPortDiscoveryRound>,
    discovered_external_udp_port: Option<u16>,
    /// Recently probed firewall-check helper IPs with their probe time (oracle
    /// `listFirewallCheckRequests`). Used to authenticate inbound TCP-check acks
    /// and `FIREWALLED_RES` replies within `TCP_FIREWALL_CHECK_IP_TTL_SECS`.
    tcp_firewall_check_ips: HashMap<IpAddr, OffsetDateTime>,
    /// Count of helper TCP connect-backs that succeeded this round (oracle
    /// `m_uFirewalled`); reset when a new recheck starts.
    tcp_open_acks: u8,
    /// Snapshot of the previous firewalled verdict taken when a recheck starts
    /// (oracle `m_bLastFirewallState`), reported while the recheck is in flight.
    tcp_firewall_last_state: bool,
}

/// Result of processing a `KADEMLIA2_FIREWALLUDP` packet for the active round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallUdpPacketOutcome {
    /// The packet completed the round with an "open" result.
    Open(UdpFirewallCheckSummary),
    /// The packet was associated with the active round but did not finish it.
    Recorded,
    /// The packet does not belong to the active round.
    Ignored,
}

/// Result of processing a `KADEMLIA_FIREWALLED_RES` packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewalledResponseOutcome {
    /// The reply was accepted and the TCP recheck loop is still active.
    Recorded,
    /// The reply completed the oracle's four-response recheck window.
    Completed,
    /// The reply did not match any active oracle-style TCP recheck.
    Ignored,
}

/// Result of processing one external Kad UDP port candidate from a PONG reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExternalPortDiscoveryOutcome {
    /// The candidate was recorded, but more reporter IPs are still needed.
    Recorded,
    /// Two unique reporters agreed on the same external UDP port.
    Resolved(u16),
    /// Three unique reporters disagreed, so the external port is treated as unreliable.
    Unreliable,
    /// The candidate did not apply to an active discovery round.
    Ignored,
}

impl KadFirewallState {
    /// Start one oracle-style external Kad UDP port discovery round.
    ///
    /// The oracle samples up to three unique `KADEMLIA2_PONG` reporters and
    /// accepts the external port once two reporters agree. Otherwise the
    /// external port is treated as unreliable for the current firewall-check
    /// round and helpers should only probe the internal UDP port.
    pub fn begin_external_port_discovery(&mut self, started_at: OffsetDateTime) {
        self.last_external_port_probe_started_at = Some(started_at);
        self.last_external_port_probe_completed_at = None;
        self.last_reported_external_udp_port = None;
        self.discovered_external_udp_port = None;
        self.active_external_port_discovery = Some(ExternalPortDiscoveryRound {
            reporter_ips: HashSet::new(),
            reported_ports: Vec::new(),
        });
    }

    /// Return whether the current firewall-check round is still waiting for
    /// enough unique PONG reporters to settle the external UDP port.
    #[must_use]
    pub fn needs_external_port_discovery(&self) -> bool {
        self.active_external_port_discovery.is_some()
    }

    /// Record one external UDP port candidate reported by a unique PONG responder.
    pub fn record_external_port_candidate(
        &mut self,
        reporter_ip: IpAddr,
        reported_port: u16,
        observed_at: OffsetDateTime,
    ) -> ExternalPortDiscoveryOutcome {
        if reported_port == 0 {
            return ExternalPortDiscoveryOutcome::Ignored;
        }
        let Some(round) = &mut self.active_external_port_discovery else {
            return ExternalPortDiscoveryOutcome::Ignored;
        };
        if !round.reporter_ips.insert(reporter_ip) {
            return ExternalPortDiscoveryOutcome::Ignored;
        }

        self.last_helper_ip = Some(reporter_ip.to_string());
        self.last_reported_external_udp_port = Some(reported_port);

        if round.reported_ports.contains(&reported_port) {
            self.discovered_external_udp_port = Some(reported_port);
            self.last_external_port_probe_completed_at = Some(observed_at);
            self.last_error = None;
            self.active_external_port_discovery = None;
            return ExternalPortDiscoveryOutcome::Resolved(reported_port);
        }

        round.reported_ports.push(reported_port);
        if round.reporter_ips.len() >= EXTERNAL_PORT_DISCOVERY_REPORTERS {
            self.discovered_external_udp_port = None;
            self.last_external_port_probe_completed_at = Some(observed_at);
            self.last_error =
                Some("external Kad UDP port discovery returned inconsistent ports".to_string());
            self.active_external_port_discovery = None;
            return ExternalPortDiscoveryOutcome::Unreliable;
        }

        ExternalPortDiscoveryOutcome::Recorded
    }

    /// Finalize one external Kad UDP port discovery round after the caller
    /// stops waiting for more PONG replies.
    pub fn finish_external_port_discovery(&mut self, completed_at: OffsetDateTime) {
        if self.active_external_port_discovery.is_none() {
            return;
        }
        self.last_external_port_probe_completed_at = Some(completed_at);
        if self.discovered_external_udp_port.is_none() {
            self.last_error = Some("external Kad UDP port discovery timed out".to_string());
        }
        self.active_external_port_discovery = None;
    }

    /// Return the external UDP port that should be written into
    /// `OP_FWCHECKUDPREQ`.
    ///
    /// Returns `0` when the current firewall-check round could not establish a
    /// reliable external UDP port, which matches the oracle's fallback.
    #[must_use]
    pub fn external_udp_port_for_request(&self) -> u16 {
        self.discovered_external_udp_port.unwrap_or_default()
    }

    /// Ensure the oracle-style TCP firewall/IP recheck loop matches the current
    /// local TCP-firewalled verdict.
    pub fn refresh_tcp_recheck(&mut self, tcp_firewalled: bool, started_at: OffsetDateTime) {
        if tcp_firewalled {
            self.begin_tcp_recheck(started_at);
        } else {
            self.cancel_tcp_recheck();
        }
    }

    /// Reserve one helper IP for an outbound Kad TCP firewall recheck.
    ///
    /// Mirrors the oracle's `GetRecheckIP()` budget: at most four helpers may
    /// contribute to one active TCP/IP recheck round.
    pub fn try_begin_tcp_firewall_probe(
        &mut self,
        helper_ip: IpAddr,
        started_at: OffsetDateTime,
    ) -> bool {
        if !self.tcp_endpoint_current() {
            return false;
        }
        let Some(round) = &mut self.active_tcp_round else {
            return false;
        };
        if round.tcp_open_helpers.len() >= TCP_FIREWALL_RECHECK_LIMIT
            || round.tcp_open_helpers.contains_key(&helper_ip)
        {
            return false;
        }
        self.tcp_recheck_active = true;
        self.last_tcp_check_started_at = Some(started_at);
        round.active_helpers.insert(helper_ip);
        round.tcp_open_helpers.insert(
            helper_ip,
            TcpOpenHelper {
                reserved_at: Instant::now(),
                counted: false,
            },
        );
        self.add_tcp_firewall_check_ip(helper_ip, started_at);
        true
    }

    /// Release one helper slot after an outbound Kad TCP firewall probe fails.
    pub fn record_tcp_firewall_probe_failed(&mut self, helper_ip: IpAddr, error: &str) {
        if let Some(round) = &mut self.active_tcp_round {
            round.active_helpers.remove(&helper_ip);
            round.tcp_open_helpers.remove(&helper_ip);
        }
        self.tcp_firewall_check_ips.remove(&helper_ip);
        self.last_helper_ip = Some(helper_ip.to_string());
        self.last_error = Some(error.to_string());
    }

    /// Record one inbound `KADEMLIA_FIREWALLED_RES` reply for the active
    /// oracle-style TCP firewall/IP recheck round.
    pub fn record_firewalled_response(
        &mut self,
        helper_ip: IpAddr,
        reported_ip: IpAddr,
        observed_at: OffsetDateTime,
    ) -> FirewalledResponseOutcome {
        if !self.tcp_endpoint_current() {
            return FirewalledResponseOutcome::Ignored;
        }
        let Some(round) = &mut self.active_tcp_round else {
            return FirewalledResponseOutcome::Ignored;
        };
        if !round.active_helpers.remove(&helper_ip) {
            return FirewalledResponseOutcome::Ignored;
        }

        round.completed_checks += 1;
        self.last_helper_ip = Some(helper_ip.to_string());
        self.last_reported_external_ip = Some(reported_ip.to_string());
        self.last_tcp_check_completed_at = Some(observed_at);
        self.last_error = None;

        if round.completed_checks >= TCP_FIREWALL_RECHECK_LIMIT {
            // UDP address reporting can finish before any TCP callback.
            FirewalledResponseOutcome::Completed
        } else {
            FirewalledResponseOutcome::Recorded
        }
    }

    /// Start a round whose replies must match the current public IP binding and deadline.
    pub fn begin_udp_check_for_binding(
        &mut self,
        helper_ips: impl IntoIterator<Item = IpAddr>,
        expected_ports: impl IntoIterator<Item = u16>,
        started_at: OffsetDateTime,
        binding: (Option<Ipv4Addr>, u64),
        deadline: Instant,
    ) -> bool {
        let helper_outcomes = helper_ips
            .into_iter()
            .map(|ip| (ip, HelperOutcome::Pending))
            .collect::<HashMap<_, _>>();
        if helper_outcomes.is_empty() {
            self.last_error = Some("no UDP firewall-check helpers available".to_string());
            return false;
        }

        let mut expected_ports = expected_ports.into_iter().filter(|port| *port != 0);
        let Some(internal_udp_port) = expected_ports.next() else {
            self.last_error = Some("UDP firewall-check has no expected ports".to_string());
            return false;
        };

        self.last_udp_check_started_at = Some(started_at);
        self.last_error = None;
        // Keep the public verdict from the previous round while this probe is in
        // flight. MFC's ReCheckFirewallUDP(false) preserves IsVerified() and
        // IsFirewalledUDP(true) reports the last state while testing, so a normal
        // recheck must not temporarily block Kad source publishing after a verified
        // open result.
        self.active_round = Some(UdpFirewallCheckRound {
            started_at,
            deadline,
            expected_ports: std::iter::once(internal_udp_port)
                .chain(expected_ports)
                .collect(),
            internal_udp_port,
            helper_outcomes,
            // Expiry makes a verdict unverified but does not erase its history.
            required_successes: if !self.udp_open && self.udp_verified_at.is_some() {
                UDP_FIREWALL_CHECK_CLIENTS_TO_ASK
            } else {
                1
            },
            preferred_port: None,
        });
        self.recent_external_open = None;
        self.udp_check_binding = Some(binding);
        true
    }

    /// Check the active round's binding before accepting an inbound probe.
    #[must_use]
    pub fn accepts_udp_check_binding(&self, current: (Option<Ipv4Addr>, u64)) -> bool {
        self.udp_check_binding
            .is_none_or(|binding| binding == current)
    }

    /// Retire a check whose runtime or address binding changed.
    pub fn cancel_udp_check(&mut self) {
        self.active_round = None;
        self.recent_external_open = None;
        self.udp_check_binding = None;
    }

    /// Whether a UDP firewall-check round is currently waiting for helper
    /// replies.
    #[must_use]
    pub fn udp_check_in_progress(&self) -> bool {
        self.active_round.is_some()
    }

    /// Keep testers isolated from ordinary UDP through the internal-port grace.
    #[must_use]
    pub fn waiting_for_udp_probes(&self, now: OffsetDateTime) -> bool {
        self.udp_check_in_progress()
            || self.recent_external_open.as_ref().is_some_and(|open| {
                now - open.summary.completed_at
                    < time::SignedDuration::seconds(INTERNAL_PORT_PREFERENCE_SECS)
            })
    }

    /// Arm an expected reply immediately before requesting a reserve tester.
    /// A reply from a candidate we have not asked yet remains unsolicited.
    pub fn add_udp_check_helper(&mut self, helper_ip: IpAddr) -> bool {
        if !self.udp_check_needs_helper() {
            return false;
        }
        self.active_round.as_mut().is_some_and(|round| {
            match round.helper_outcomes.entry(helper_ip) {
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(HelperOutcome::Pending);
                    true
                }
                std::collections::hash_map::Entry::Occupied(_) => false,
            }
        })
    }

    /// Cancelled tests and TCP failures leave room for reserve helpers.
    #[must_use]
    pub fn udp_check_needs_helper(&self) -> bool {
        self.active_round.as_ref().is_some_and(|round| {
            round
                .helper_outcomes
                .values()
                .filter(|outcome| {
                    matches!(
                        outcome,
                        HelperOutcome::Pending
                            | HelperOutcome::AwaitingResult
                            | HelperOutcome::TestFailed
                            | HelperOutcome::Succeeded
                    )
                })
                .count()
                < UDP_FIREWALL_CHECK_CLIENTS_TO_ASK
        })
    }

    /// Note that the TCP request was sent while waiting for its UDP reply.
    pub fn record_udp_check_request_sent(&mut self, helper_ip: IpAddr) {
        if let Some(round) = &mut self.active_round
            && let Some(outcome @ HelperOutcome::Pending) =
                round.helper_outcomes.get_mut(&helper_ip)
        {
            *outcome = HelperOutcome::AwaitingResult;
        }
    }

    /// Mark one helper request as failed before any UDP probe arrives.
    pub fn record_helper_request_failed(&mut self, helper_ip: IpAddr, error: &str) {
        if let Some(round) = &mut self.active_round
            && let Some(outcome @ HelperOutcome::Pending) =
                round.helper_outcomes.get_mut(&helper_ip)
        {
            *outcome = HelperOutcome::RequestFailed;
            self.last_helper_ip = Some(helper_ip.to_string());
            self.last_error = Some(error.to_string());
        }
    }

    /// Record a disconnect after the request was written to a helper.
    pub fn record_helper_test_failed(&mut self, helper_ip: IpAddr, error: &str) {
        if let Some(round) = &mut self.active_round
            && let Some(outcome @ HelperOutcome::AwaitingResult) =
                round.helper_outcomes.get_mut(&helper_ip)
        {
            *outcome = HelperOutcome::TestFailed;
            self.last_helper_ip = Some(helper_ip.to_string());
            self.last_error = Some(error.to_string());
        }
    }

    /// Record an inbound `KADEMLIA2_FIREWALLUDP` packet for the current round.
    pub fn record_firewall_udp_packet(
        &mut self,
        helper_ip: IpAddr,
        error_code: u8,
        incoming_port: u16,
        observed_at: OffsetDateTime,
    ) -> FirewallUdpPacketOutcome {
        let Some(round) = &mut self.active_round else {
            if let Some(open) = &self.recent_external_open
                && error_code == 0
                && incoming_port == open.internal_udp_port
                && open.testers.contains(&helper_ip)
                && observed_at >= open.summary.completed_at
                && observed_at - open.summary.completed_at
                    < time::SignedDuration::seconds(INTERNAL_PORT_PREFERENCE_SECS)
            {
                let mut open = self.recent_external_open.take().unwrap();
                open.summary.external_udp_port = None;
                open.summary.verified_udp_port = Some(incoming_port);
                self.capture_udp_peer_verification(Some(incoming_port), observed_at);
                return FirewallUdpPacketOutcome::Open(open.summary);
            }
            return FirewallUdpPacketOutcome::Ignored;
        };
        if Instant::now() >= round.deadline {
            return FirewallUdpPacketOutcome::Ignored;
        }
        let Some(outcome) = round.helper_outcomes.get_mut(&helper_ip) else {
            return FirewallUdpPacketOutcome::Ignored;
        };
        if *outcome == HelperOutcome::Succeeded {
            // A helper can send to both ports. Its second packet can improve
            // the preferred port but cannot add a second vote for recovery.
            if error_code == 0
                && incoming_port == round.internal_udp_port
                && round.preferred_port != Some(incoming_port)
            {
                round.preferred_port = Some(incoming_port);
                self.last_helper_ip = Some(helper_ip.to_string());
                self.last_reported_port = Some(incoming_port);
                return FirewallUdpPacketOutcome::Recorded;
            }
            return FirewallUdpPacketOutcome::Ignored;
        }
        // WHY: TCP shutdown can reach us before the helper's UDP probe. Keep
        // the armed helper eligible until the receive window closes.
        if !matches!(
            outcome,
            HelperOutcome::Pending | HelperOutcome::AwaitingResult | HelperOutcome::TestFailed
        ) {
            return FirewallUdpPacketOutcome::Ignored;
        }

        self.last_helper_ip = Some(helper_ip.to_string());
        self.last_reported_port = Some(incoming_port);

        if error_code == 0 && round.expected_ports.contains(&incoming_port) {
            *outcome = HelperOutcome::Succeeded;
            let internal_udp_port = round.internal_udp_port;
            if round.preferred_port.is_none() || incoming_port == internal_udp_port {
                round.preferred_port = Some(incoming_port);
            }
            if round
                .helper_outcomes
                .values()
                .filter(|outcome| matches!(outcome, HelperOutcome::Succeeded))
                .count()
                < round.required_successes
            {
                return FirewallUdpPacketOutcome::Recorded;
            }
            let external = round.preferred_port != Some(internal_udp_port);
            let testers = if external {
                round
                    .helper_outcomes
                    .iter()
                    .filter(|(_, status)| {
                        matches!(
                            status,
                            HelperOutcome::Pending
                                | HelperOutcome::AwaitingResult
                                | HelperOutcome::TestFailed
                                | HelperOutcome::Succeeded
                        )
                    })
                    .map(|(ip, _)| *ip)
                    .collect()
            } else {
                HashSet::new()
            };
            let summary = self
                .finalize_udp_round(true, observed_at)
                .expect("active round disappeared while marking success");
            self.last_error = None;
            if external {
                self.recent_external_open = Some(RecentExternalOpen {
                    internal_udp_port,
                    testers,
                    summary: summary.clone(),
                });
            }
            return FirewallUdpPacketOutcome::Open(summary);
        }

        // MFC treats wrong-port and remote-error FIREWALLUDP replies as cancelled
        // tests (`bTestCancelled=true`), not completed negative votes.
        *outcome = if error_code == 0 {
            HelperOutcome::WrongPort
        } else {
            HelperOutcome::RemoteError
        };
        FirewallUdpPacketOutcome::Recorded
    }

    /// Finalize the current round after the runtime wait timeout expires.
    pub fn finish_udp_check(
        &mut self,
        completed_at: OffsetDateTime,
    ) -> Option<UdpFirewallCheckSummary> {
        let round = self.active_round.as_ref()?;
        let no_requests_sent = round
            .helper_outcomes
            .values()
            .all(|outcome| matches!(outcome, HelperOutcome::RequestFailed));
        if no_requests_sent {
            self.record_udp_check_inconclusive("all UDP firewall-check TCP requests failed");
            return None;
        }

        // A positive recovery vote paired with a completed negative still
        // leaves the node firewalled. Silence and cancelled tests do not vote.
        let completed_helpers = round
            .helper_outcomes
            .values()
            .filter(|outcome| {
                matches!(
                    outcome,
                    HelperOutcome::TestFailed | HelperOutcome::Succeeded
                )
            })
            .count();
        if completed_helpers < UDP_FIREWALL_CHECK_CLIENTS_TO_ASK {
            self.record_udp_check_inconclusive(
                "UDP firewall-check timed out without enough helper replies",
            );
            return None;
        }

        self.last_error = Some("UDP firewall-check did not establish an open verdict".to_string());
        self.finalize_udp_round(false, completed_at)
    }

    /// Complete an attempted UDP check without a new open/closed verdict.
    ///
    /// The previous verdict remains usable briefly, matching the oracle during a
    /// normal recheck, but repeated inconclusive rounds are tracked so callers can
    /// invalidate it with [`Self::expire_udp_verification_if_stale`].
    pub fn record_udp_check_inconclusive(&mut self, error: impl Into<String>) {
        self.active_round = None;
        self.udp_inconclusive_rounds = self.udp_inconclusive_rounds.saturating_add(1);
        self.last_error = Some(error.into());
    }

    /// Retire exactly the translated route that went quiet or changed. This is
    /// provisional, not evidence that we are firewalled. Retain the completed
    /// round time so recovery requires two independent inbound helpers.
    pub fn retire_udp_peer_verification(&mut self, expected: UdpPeerVerification) -> bool {
        if self.udp_peer_verification != Some(expected) || self.active_round.is_some() {
            return false;
        }
        self.udp_open = false;
        self.udp_verified = false;
        self.udp_verified_binding = None;
        self.udp_peer_verification = None;
        self.recent_external_open = None;
        self.last_error =
            Some("translated Kad UDP mapping changed or its confirmation expired".into());
        true
    }

    /// Invalidate a UDP verdict once repeated checks are inconclusive or its
    /// absolute lifetime exceeds the aMule-derived freshness window.
    ///
    /// Returns `true` exactly when a verified verdict transitions to unverified,
    /// allowing the runtime to revoke any peer-confirmed advertised UDP port.
    pub fn expire_udp_verification_if_stale(&mut self, now: OffsetDateTime) -> bool {
        if !self.udp_verified || self.udp_verification_is_fresh(now) {
            return false;
        }

        self.udp_verified = false;
        self.udp_verified_binding = None;
        self.udp_peer_verification = None;
        self.last_error = Some(
            if self.udp_inconclusive_rounds >= UDP_VERIFICATION_INCONCLUSIVE_ROUND_LIMIT {
                "Kad UDP verification expired after repeated inconclusive checks".to_string()
            } else {
                "Kad UDP verification exceeded its maximum age".to_string()
            },
        );
        true
    }

    fn udp_verification_is_fresh(&self, now: OffsetDateTime) -> bool {
        self.udp_verified
            && self.udp_inconclusive_rounds < UDP_VERIFICATION_INCONCLUSIVE_ROUND_LIMIT
            && self.udp_verified_since.is_some_and(|start| {
                start.elapsed().as_secs() < UDP_VERIFICATION_MAX_AGE_SECS as u64
            })
            && self
                .udp_verified_at
                .is_some_and(|verified_at| udp_proof_is_current(verified_at, now))
    }

    /// A fresh open (`true`) or closed (`false`) verdict for this exact binding.
    /// A recheck on a new binding cannot reuse the previous public status.
    #[must_use]
    pub fn current_udp_verdict(
        &self,
        binding: (Option<Ipv4Addr>, u64),
        now: OffsetDateTime,
    ) -> Option<bool> {
        (self.udp_verified_binding == Some(binding) && self.udp_verification_is_fresh(now))
            .then_some(self.udp_open)
    }

    /// Proof survives an ordinary recheck only while its address and socket
    /// epoch still match and the existing verdict has not expired.
    #[must_use]
    pub fn current_udp_peer_verification(
        &self,
        binding: (Option<Ipv4Addr>, u64),
        now: OffsetDateTime,
    ) -> Option<UdpPeerVerification> {
        self.udp_peer_verification.filter(|proof| {
            self.udp_open && self.udp_verification_is_fresh(now) && proof.matches_binding(binding)
        })
    }

    fn capture_udp_peer_verification(&mut self, port: Option<u16>, observed_at: OffsetDateTime) {
        self.udp_peer_verification = match (self.udp_check_binding, port) {
            (Some((Some(ip), epoch)), Some(port)) => Some(UdpPeerVerification {
                external_address: SocketAddrV4::new(ip, port),
                observed_at,
                epoch,
            }),
            _ => None,
        };
    }

    /// Establish the exact reachable posture required to exercise the inbound
    /// Kad buddy-relay state machine in an isolated diagnostics campaign.
    ///
    /// This does not create a buddy, inject a packet, or bypass any callback
    /// handler. The harness must still drive the real FINDBUDDY request, held
    /// TCP buddy session, CALLBACK request, and OP_CALLBACK relay on wire.
    #[cfg(feature = "packet-diagnostics")]
    pub fn prepare_buddy_relay_fixture(
        &mut self,
        binding: (Option<Ipv4Addr>, u64),
        prepared_at: OffsetDateTime,
    ) {
        self.cancel_udp_check();
        self.udp_open = true;
        self.udp_verified = true;
        self.udp_verified_at = Some(prepared_at);
        self.udp_verified_since = Some(Instant::now());
        // Supply a current verdict for admission, never a peer's public
        // endpoint observation. The next socket epoch must prove itself.
        self.udp_verified_binding = Some(binding);
        self.udp_peer_verification = None;
        self.udp_inconclusive_rounds = 0;
        self.last_udp_check_succeeded_at = Some(prepared_at);
        self.last_udp_check_failed_at = None;

        self.tcp_endpoint = None;
        self.tcp_firewalled_verdict = Some(false);
        self.tcp_recheck_active = false;
        self.active_tcp_round = None;
        self.tcp_firewall_check_ips.clear();
        self.tcp_open_acks = 0;
        self.tcp_firewall_last_state = false;
        self.last_tcp_check_completed_at = Some(prepared_at);
        self.last_error = None;
    }

    fn finalize_udp_round(
        &mut self,
        open: bool,
        completed_at: OffsetDateTime,
    ) -> Option<UdpFirewallCheckSummary> {
        let round = self.active_round.take()?;
        let helpers_selected = round.helper_outcomes.len();
        let helpers_requested = round
            .helper_outcomes
            .values()
            .filter(|outcome| !matches!(outcome, HelperOutcome::RequestFailed))
            .count();
        let helpers_succeeded = round
            .helper_outcomes
            .values()
            .filter(|outcome| matches!(outcome, HelperOutcome::Succeeded))
            .count();
        let helpers_failed = round
            .helper_outcomes
            .values()
            .filter(|outcome| matches!(outcome, HelperOutcome::TestFailed))
            .count();

        self.udp_open = open;
        self.udp_verified = true;
        self.udp_verified_at = Some(completed_at);
        self.udp_verified_since = Some(Instant::now());
        self.udp_verified_binding = self.udp_check_binding;
        self.udp_inconclusive_rounds = 0;
        if open {
            self.last_udp_check_succeeded_at = Some(completed_at);
        } else {
            self.last_udp_check_failed_at = Some(completed_at);
        }

        let verified_udp_port = round.preferred_port.filter(|_| open);
        let external_udp_port = verified_udp_port.filter(|&port| port != round.internal_udp_port);
        self.capture_udp_peer_verification(verified_udp_port, completed_at);
        Some(UdpFirewallCheckSummary {
            open,
            helpers_selected,
            helpers_requested,
            helpers_succeeded,
            helpers_failed,
            started_at: round.started_at,
            completed_at,
            external_udp_port,
            verified_udp_port,
        })
    }

    /// Whether we should treat ourselves as UDP-firewalled for the purpose of
    /// responding to inbound publishes / buddy requests.
    ///
    /// Mirrors `CUDPFirewallTester::IsFirewalledUDP(true)`: an unknown/unverified
    /// state is treated as OPEN (returns false); we only report firewalled once a
    /// completed check has verified the UDP port is closed.
    #[must_use]
    pub fn is_udp_firewalled(&self) -> bool {
        self.udp_verified && !self.udp_open
    }
}

mod tcp_recheck;

#[cfg(test)]
mod tests;
