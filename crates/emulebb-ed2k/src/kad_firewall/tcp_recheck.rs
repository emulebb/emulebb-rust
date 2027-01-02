//! TCP firewall recheck verdict layer for [`KadFirewallState`].
//!
//! eMule rechecks whether its eD2k/Kad TCP port is reachable by asking open Kad
//! v7+ helpers to TCP-connect back to it (`KADEMLIA2_FIREWALLED2_REQ`). A helper
//! that connects back signals `OP_KAD_FWTCPCHECK_ACK` (oracle
//! `CPrefs::IncFirewalled`); two such open acks settle the verdict as open
//! (oracle `GetFirewalled`: `m_uFirewalled >= 2`). Otherwise, once the round
//! ends, the verdict is firewalled. A short TTL list of probed helper IPs
//! authenticates inbound acks / `FIREWALLED_RES` (oracle
//! `CClientList::AddKadFirewallRequest` / `IsKadFirewallCheckIP`).
//!
//! This lives in a child module so it can extend the parent `KadFirewallState`
//! (accessing its private fields) while keeping each file within budget.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use time::{OffsetDateTime, SignedDuration};

use super::{KadFirewallState, TcpFirewallCheckRound};
use crate::reachability::CallbackEndpoint;

/// How long a probed helper IP stays an accepted firewall-check responder
/// (oracle `CClientList::AddKadFirewallRequest` / `IsKadFirewallCheckIP`,
/// `SEC2MS(180)`): inbound `OP_KAD_FWTCPCHECK_ACK` / `KADEMLIA_FIREWALLED_RES`
/// from an IP we did not probe within this window are rejected.
const TCP_FIREWALL_CHECK_IP_TTL_SECS: i64 = 180;

impl KadFirewallState {
    /// Independent TCP connect-backs required for an open verdict (stock
    /// `GetFirewalled`). A requester needs at least this many distinct helpers.
    pub const TCP_FIREWALL_OPEN_THRESHOLD: u8 = 2;

    /// A same-address NAT remap need not replace the Kad socket. Gate reads
    /// and replies here as well as in the requester so a delayed task cannot
    /// accept proof for a previous external port.
    pub(super) fn tcp_endpoint_current(&self) -> bool {
        self.tcp_endpoint
            .as_ref()
            .is_none_or(CallbackEndpoint::is_current)
    }

    /// Invalidate only the TCP evidence. The independent UDP check, its
    /// deadlines and any peer-confirmed UDP port keep their original owner.
    pub fn retire_stale_tcp_endpoint(&mut self) -> bool {
        if self.tcp_endpoint_current() {
            return false;
        }
        self.clear_tcp_endpoint();
        true
    }

    fn clear_tcp_endpoint(&mut self) {
        self.tcp_endpoint = None;
        self.cancel_tcp_recheck();
        self.tcp_firewall_check_ips.clear();
        self.tcp_open_acks = 0;
        self.tcp_firewalled_verdict = None;
        self.tcp_firewall_last_state = false;
    }

    /// The requester and the listener must agree on the exact incarnation
    /// of the public TCP endpoint while waiting for independent helpers.
    pub fn begin_tcp_recheck_for_endpoint(
        &mut self,
        endpoint: &CallbackEndpoint,
        started_at: OffsetDateTime,
    ) -> bool {
        if !endpoint.is_current() {
            return false;
        }
        if self
            .tcp_endpoint
            .as_ref()
            .is_some_and(|previous| previous != endpoint)
        {
            self.clear_tcp_endpoint();
        }
        self.tcp_endpoint = Some(endpoint.clone());
        self.begin_tcp_recheck(started_at);
        true
    }

    /// Start a fresh TCP firewall recheck round (oracle `SetFirewalled` +
    /// `SetRecheckIP`): snapshot the previous verdict, reset the open-ack count,
    /// and open a new 4-helper budget round. Idempotent while a round is active.
    pub fn begin_tcp_recheck(&mut self, started_at: OffsetDateTime) {
        if self.active_tcp_round.is_some() {
            return;
        }
        // Retain the last settled state while fresh probes are in flight.
        self.tcp_firewall_last_state = self.tcp_firewalled_verdict.unwrap_or(true);
        self.tcp_open_acks = 0;
        self.tcp_recheck_active = true;
        self.last_tcp_check_started_at = Some(started_at);
        self.active_tcp_round = Some(TcpFirewallCheckRound {
            active_helpers: HashSet::new(),
            tcp_open_helpers: HashMap::new(),
            completed_checks: 0,
        });
    }

    /// Whether a TCP firewall recheck round is currently in flight.
    #[must_use]
    pub fn tcp_recheck_in_progress(&self) -> bool {
        self.active_tcp_round.is_some()
    }

    /// Remember an IP we just sent a `KADEMLIA2_FIREWALLED2_REQ` to, so its
    /// later TCP connect-back ack / `FIREWALLED_RES` is accepted (oracle
    /// `AddKadFirewallRequest`). Also prunes entries older than the 180s TTL.
    pub fn add_tcp_firewall_check_ip(&mut self, ip: IpAddr, now: OffsetDateTime) {
        self.prune_tcp_firewall_check_ips(now);
        self.tcp_firewall_check_ips.insert(ip, now);
    }

    /// Whether `ip` was probed for a firewall check within the TTL window
    /// (oracle `IsKadFirewallCheckIP`).
    #[must_use]
    pub fn is_tcp_firewall_check_ip(&self, ip: IpAddr, now: OffsetDateTime) -> bool {
        self.tcp_endpoint_current()
            && self
                .tcp_firewall_check_ips
                .get(&ip)
                .is_some_and(|probed_at| {
                    (now - *probed_at) < SignedDuration::seconds(TCP_FIREWALL_CHECK_IP_TTL_SECS)
                })
    }

    fn prune_tcp_firewall_check_ips(&mut self, now: OffsetDateTime) {
        let ttl = SignedDuration::seconds(TCP_FIREWALL_CHECK_IP_TTL_SECS);
        self.tcp_firewall_check_ips
            .retain(|_, probed_at| now - *probed_at < ttl);
    }

    /// Record an inbound `OP_KAD_FWTCPCHECK_ACK` from a helper that completed a
    /// TCP connect-back to our listener (oracle ListenSocket.cpp ->
    /// `IncFirewalled`). Only counts when the source IP was actually probed.
    /// Returns `true` when the ack was accepted.
    pub fn record_tcp_open_ack(
        &mut self,
        ip: IpAddr,
        accepted_at: tokio::time::Instant,
        now: OffsetDateTime,
    ) -> bool {
        if !self.is_tcp_firewall_check_ip(ip, now) {
            return false;
        }
        let Some(helper) = self
            .active_tcp_round
            .as_mut()
            .and_then(|round| round.tcp_open_helpers.get_mut(&ip))
        else {
            return false;
        };
        // A transfer already connected when we reserved the helper cannot
        // prove a new TCP path. A stale ACK must not consume the valid slot.
        if accepted_at < helper.reserved_at || std::mem::replace(&mut helper.counted, true) {
            return false;
        }
        self.tcp_open_acks = self.tcp_open_acks.saturating_add(1);
        self.last_helper_ip = Some(ip.to_string());
        self.last_tcp_check_completed_at = Some(now);
        // Reaching the open threshold settles the verdict immediately (oracle
        // GetFirewalled returns open as soon as m_uFirewalled >= 2).
        if self.tcp_open_acks >= Self::TCP_FIREWALL_OPEN_THRESHOLD {
            self.tcp_firewalled_verdict = Some(false);
            self.tcp_recheck_active = false;
            self.active_tcp_round = None;
            self.last_error = None;
        }
        true
    }

    /// The current TCP-firewalled verdict (oracle `CPrefs::GetFirewalled`),
    /// or `None` when no recheck has ever produced one (so callers fall back to
    /// the eD2k server / listener signal).
    ///
    /// Open as soon as the open-ack threshold is reached; otherwise, while a
    /// recheck is in flight, report the snapshot taken when it started; once a
    /// recheck has completed it reports the finalized verdict.
    #[must_use]
    pub fn tcp_firewalled(&self) -> Option<bool> {
        if !self.tcp_endpoint_current() {
            return None;
        }
        if self.tcp_open_acks >= Self::TCP_FIREWALL_OPEN_THRESHOLD {
            return Some(false);
        }
        if self.active_tcp_round.is_some() {
            // Recheck in progress: report the snapshot only if we already had a
            // verdict; otherwise stay unknown so other signals can decide.
            return self
                .tcp_firewalled_verdict
                .map(|_| self.tcp_firewall_last_state);
        }
        self.tcp_firewalled_verdict
    }

    /// Finalize the verdict for a recheck round that ended without reaching the
    /// open threshold: the node is TCP-firewalled. No-op if the threshold was
    /// already reached or no round is in flight.
    pub fn finish_tcp_recheck(&mut self, completed_at: OffsetDateTime) {
        if self.retire_stale_tcp_endpoint() || !self.tcp_recheck_in_progress() {
            return;
        }
        self.tcp_firewalled_verdict = Some(true);
        self.cancel_tcp_recheck();
        self.last_tcp_check_completed_at = Some(completed_at);
    }

    /// Retire a stopped or unsent round while preserving its previous verdict.
    pub fn cancel_tcp_recheck(&mut self) {
        self.tcp_recheck_active = false;
        self.active_tcp_round = None;
    }
}
