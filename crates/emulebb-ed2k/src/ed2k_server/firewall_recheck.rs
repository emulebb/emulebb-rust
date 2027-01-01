//! One IPv4 firewall recheck owner per selected, established server socket.
//! eNode-go's OP_IDCHANGE has no request number or verified listener field.
use std::{net::Ipv4Addr, time::Duration};

use tokio::time::Instant;

use crate::reachability::{CallbackEndpoint, ServerReachabilityWriter, TcpRecheckObservation};

use super::{SERVER_TCP_FLAG_FIREWALL_RECHECK, ipv4_from_client_id, is_low_id};

const OPCODE_INTERVAL: Duration = Duration::from_secs(120);
const ANSWER_WINDOW: Duration = Duration::from_secs(30);
pub(super) const RELOGIN_INTERVAL: Duration = Duration::from_secs(600);

#[derive(Debug)]
struct Pending {
    endpoint: CallbackEndpoint,
    sent: Instant,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RecheckAction {
    Wait,
    Request(u16),
    Confirmed,
    Relogin,
    AddressChanged,
}

#[derive(Debug)]
pub(super) struct FirewallRecheck {
    negotiated: bool,
    login_ip: Option<Ipv4Addr>,
    assigned: CallbackEndpoint,
    observed: TcpRecheckObservation,
    pending: Option<Pending>,
    awaiting_confirmation: Option<CallbackEndpoint>,
    queued: bool,
    ready_at: Instant,
    failures: u8,
    unanswered: u32,
    requests: u32,
}

impl FirewallRecheck {
    pub(super) fn selected(
        login: CallbackEndpoint,
        observed: TcpRecheckObservation,
        flags: Option<u32>,
        legacy_after: Option<Instant>,
        now: Instant,
    ) -> Self {
        // Capture only the accepted login's TCP word. A UDP response, an
        // earlier login or a later zero assignment cannot arm this socket.
        let negotiated = flags.unwrap_or_default() & SERVER_TCP_FLAG_FIREWALL_RECHECK != 0;
        let queued = !login.tcp_assignment_current() && (observed.mapped || observed.confirmed);
        Self {
            negotiated,
            login_ip: observed.endpoint.public_ip(),
            assigned: login,
            observed,
            pending: None,
            awaiting_confirmation: None,
            queued,
            ready_at: if negotiated {
                now
            } else {
                legacy_after.unwrap_or(now)
            },
            failures: 0,
            unanswered: 0,
            requests: 0,
        }
    }

    pub(super) fn assigned(&self) -> &CallbackEndpoint {
        &self.assigned
    }

    pub(super) fn observed(&self) -> &TcpRecheckObservation {
        &self.observed
    }

    pub(super) fn confirm_observed(&mut self) {
        self.assigned = self.observed.endpoint.clone();
        self.awaiting_confirmation = None;
    }

    // The selected server can revise its own view in a valid IDCHANGE.
    // Keep the TCP session and publication cursor, but no pending probe
    // may claim that a listener at the previous address was verified.
    pub(super) fn accepted_server_address(&mut self, ip: Ipv4Addr) {
        if self.login_ip.replace(ip).is_some_and(|old| old != ip) {
            self.queued = false;
            self.awaiting_confirmation = None;
            self.pending = None;
        }
    }

    pub(super) fn requests(&self) -> u32 {
        self.requests
    }

    pub(super) fn wakeup(&self) -> (TcpRecheckObservation, Option<Instant>) {
        let deadline = self
            .pending
            .as_ref()
            .map(|p| p.sent + ANSWER_WINDOW)
            .or_else(|| self.queued.then_some(self.ready_at));
        (self.observed.clone(), deadline)
    }

    fn back_off(&mut self, sent: Instant) {
        self.failures = (self.failures + 1).min(2);
        self.ready_at = sent + OPCODE_INTERVAL * (1 << self.failures);
    }

    fn expire(&mut self, now: Instant) {
        if let Some(pending) = self.pending.take_if(|p| now >= p.sent + ANSWER_WINDOW) {
            // Silence can be a throttle. Never record a negative test or
            // retransmit on the timer. A later untagged ID might be this one.
            self.unanswered = self.unanswered.saturating_add(1);
            self.back_off(pending.sent);
            tracing::debug!(
                listener_generation = pending.endpoint.tcp_revision(),
                recheck_count = self.requests,
                "ED2K firewall recheck unanswered"
            );
        }
    }

    pub(super) fn advance(
        &mut self,
        current: TcpRecheckObservation,
        low_id: bool,
        legacy_allowed: bool,
        idle: bool,
        now: Instant,
    ) -> RecheckAction {
        self.expire(now);
        if let Some(address) = current.endpoint.public_ip() {
            if self.login_ip.is_some_and(|ip| ip != address) {
                return RecheckAction::AddressChanged;
            }
            self.login_ip = Some(address);
        }
        let changed = self.observed.endpoint != current.endpoint;
        let mapping_changed = !self.observed.mapped
            || self.observed.endpoint.tcp_revision() != current.endpoint.tcp_revision()
            || self.observed.endpoint.tcp_port() != current.endpoint.tcp_port();
        let evidence = (current.mapped && mapping_changed)
            || (current.confirmed && (changed || !self.observed.confirmed));
        if changed {
            self.queued = false;
            self.awaiting_confirmation = None;
        }
        self.observed = current;
        let target = &self.observed.endpoint;
        if !low_id
            && self.observed.confirmed
            && (self.awaiting_confirmation.as_ref() == Some(target)
                || (target.tcp_port() == self.assigned.tcp_port()
                    && !self.assigned.tcp_assignment_current()))
        {
            self.queued = false;
            return RecheckAction::Confirmed;
        }
        // Keep just the newest listener. A new signal for the request already
        // on the wire is coalesced, including an independent helper verdict.
        if evidence && self.pending.as_ref().is_none_or(|p| p.endpoint != *target) {
            self.queued = true;
        }
        if !(self.observed.mapped || self.observed.confirmed)
            || (!low_id && target.tcp_port() == self.assigned.tcp_port())
        {
            self.queued = false;
        }
        if !self.queued || self.pending.is_some() || now < self.ready_at {
            return RecheckAction::Wait;
        }
        if !self.negotiated {
            if !legacy_allowed {
                self.queued = false;
                return RecheckAction::Wait;
            }
            if !idle {
                self.ready_at = now + Duration::from_secs(1);
                return RecheckAction::Wait;
            }
            self.queued = false;
            return RecheckAction::Relogin;
        }
        self.queued = false;
        self.ready_at = now + OPCODE_INTERVAL;
        self.pending = Some(Pending {
            endpoint: target.clone(),
            sent: now,
        });
        self.requests = self.requests.saturating_add(1);
        RecheckAction::Request(target.tcp_port())
    }

    /// Decide whether a valid ID also updates our tested listener. A later
    /// independent verdict can finish an unchanged HighID move separately.
    pub(super) fn assignment(
        &mut self,
        previous: u32,
        assigned: u32,
        current: &TcpRecheckObservation,
        now: Instant,
    ) -> bool {
        self.expire(now);
        let Some(pending) = self.pending.take() else {
            // A late answer drained before another request cannot identify a
            // new listener. It still updates the server's assigned ID.
            self.unanswered = self.unanswered.saturating_sub(1);
            return false;
        };
        if is_low_id(assigned) {
            self.back_off(pending.sent);
        } else {
            self.failures = 0;
        }
        if pending.endpoint != current.endpoint
            || !pending.endpoint.is_current()
            || !(current.mapped || current.confirmed)
            || self
                .login_ip
                .zip(current.endpoint.public_ip())
                .is_some_and(|(old, ip)| old != ip)
            || (!is_low_id(assigned)
                && current
                    .endpoint
                    .public_ip()
                    .is_some_and(|ip| ip != ipv4_from_client_id(assigned)))
        {
            return false;
        }
        // A LowID server keeps the requested port even when the probe fails.
        // HighID stays unchanged on both success and failure, so require
        // independent proof before switching its advertised port. A timeout
        // also makes a later untagged promotion insufficient by itself.
        if is_low_id(assigned) {
            if self.unanswered != 0 || !is_low_id(previous) {
                return false;
            }
        } else if (self.unanswered != 0 || !is_low_id(previous)) && !current.confirmed {
            self.awaiting_confirmation = Some(pending.endpoint);
            return false;
        }
        self.assigned = pending.endpoint;
        self.awaiting_confirmation = None;
        true
    }
}

pub(super) async fn wait_for_recheck(
    wakeup: Option<(TcpRecheckObservation, Option<Instant>)>,
    owner: &ServerReachabilityWriter,
) {
    let Some((previous, deadline)) = wakeup else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = owner.wait_for_tcp_recheck_change(&previous) => {}
        () = async {
            if let Some(deadline) = deadline {
                tokio::time::sleep_until(deadline).await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
    }
}

#[cfg(test)]
mod tests;
