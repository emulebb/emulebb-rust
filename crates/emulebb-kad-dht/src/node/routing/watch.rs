//! Infer probable route loss only from dispatched maintenance probes. The
//! existing Core queue, route guard and RPC class budgets still own all I/O.

use emulebb_kad_proto::NodeId;
use emulebb_kad_routing::{Contact, ProbeCandidate, RoutingTable};
use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};
use tokio::time::Instant;

const HISTORY: usize = 64; // Four normal 16-probe sweeps.
const SUBNETS: usize = 4;
const BATCH: usize = 4;
const MATURITY: Duration = Duration::from_secs(10);
const SILENCE: Duration = Duration::from_secs(120);
const OBSERVATION: Duration = Duration::from_secs(240);
const MAX_PAUSE: Duration = Duration::from_secs(20 * 60);

// A HELLO refresh, endpoint replacement or new grading invalidates any
// outstanding permission. No keys or packet data are retained.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Stamp {
    id: NodeId,
    ip: Ipv4Addr,
    port: u16,
    version: u8,
    grade: u8,
    created: SystemTime,
    checked: Option<SystemTime>,
    expiry: Option<SystemTime>,
}

impl From<&Contact> for Stamp {
    fn from(peer: &Contact) -> Self {
        Self {
            id: peer.id,
            ip: peer.ip,
            port: peer.udp_port,
            version: peer.kad_version,
            grade: peer.probe_type,
            created: peer.created_at,
            checked: peer.last_type_set_at,
            expiry: peer.expires_at,
        }
    }
}

struct Held {
    peer: Stamp,
    retry: Option<Instant>,
    resumed: Option<Instant>,
}

#[derive(Default)]
pub(in crate::node) struct ProbeWatch {
    epoch: u64,
    history: VecDeque<(Instant, Stamp)>,
    paused: Option<Instant>,
    pauses: u64,
    recovered: bool,
    probes_while_paused: u64,
    held: Vec<Held>,
    permits: Vec<Stamp>,
    cursor: usize,
}

impl ProbeWatch {
    pub(super) fn health(&self) -> super::RoutingProbeHealth {
        super::RoutingProbeHealth {
            paused: self.paused.is_some(),
            held_contacts: self.held.len(),
            pauses: self.pauses,
            probes_while_paused: self.probes_while_paused,
        }
    }

    pub(super) fn eligible(&self, peer: &Contact, epoch: u64) -> bool {
        if !peer.is_dead() && self.paused.is_none() {
            return true;
        }
        epoch == self.epoch && self.permits.contains(&Stamp::from(peer))
    }

    pub(super) fn sent(
        &mut self,
        table: &mut RoutingTable,
        probe: &Contact,
        epoch: u64,
        at: Instant,
    ) {
        if self.epoch != epoch {
            self.reset_route(epoch, at);
        }
        let stamp = Stamp::from(probe);
        self.permits.retain(|permit| *permit != stamp);
        if self.paused.is_some() {
            self.probes_while_paused = self.probes_while_paused.saturating_add(1);
            return;
        }
        let observed = if probe.is_dead() {
            let Some(held) = self.held.iter_mut().find(|held| held.peer == stamp) else {
                return;
            };
            held.retry = Some(at);
            // One matched reply may briefly restore service. If these are
            // the last routes, losing the entire retry batch is fresh outage
            // evidence. An expired pause alone must never re-arm itself.
            if !self.recovered || self.held.len() != table.len() {
                return;
            }
            stamp
        } else {
            if table.checking_type(&probe.id).is_none() {
                return;
            }
            let Some(current) = table.get(&probe.id) else {
                return;
            };
            Stamp::from(current)
        };
        if self.history.len() == HISTORY {
            self.history.pop_front();
        }
        self.history.push_back((at, observed));
    }

    fn reset_route(&mut self, epoch: u64, now: Instant) {
        self.epoch = epoch;
        self.recovered = false;
        self.history.clear();
        self.permits.clear();
        for held in &mut self.held {
            held.retry = None;
        }
        self.resume(now, "route_changed");
    }

    fn resume(&mut self, now: Instant, reason: &'static str) {
        if let Some(start) = self.paused.take() {
            self.cursor = 0;
            for held in &mut self.held {
                held.resumed.get_or_insert(now);
            }
            tracing::info!(
                reason,
                held = self.held.len(),
                elapsed_s = now.saturating_duration_since(start).as_secs(),
                "Kad routing probe grading resumed"
            );
        }
    }

    fn broad_silence(&self, now: Instant) -> bool {
        let mut subnets = [0; SUBNETS];
        let mut count = 0;
        let mut mature = false;
        for &(sent, peer) in &self.history {
            let age = now.saturating_duration_since(sent);
            mature |= age >= SILENCE;
            let subnet = u32::from(peer.ip) >> 8;
            if age >= MATURITY && count < SUBNETS && !subnets[..count].contains(&subnet) {
                subnets[count] = subnet;
                count += 1;
            }
        }
        mature && count == SUBNETS
    }

    fn observe(&mut self, table: &RoutingTable, reply: Option<Instant>, now: Instant) {
        self.history.retain(|&(at, peer)| {
            now.saturating_duration_since(at) <= OBSERVATION
                && reply.is_none_or(|last| last < at)
                && table.get(&peer.id).is_some_and(|c| peer == Stamp::from(c))
        });
        self.held.retain(|held| {
            table
                .get(&held.peer.id)
                .is_some_and(|c| held.peer == Stamp::from(c))
        });
        if let Some(start) = self.paused {
            if reply.is_some_and(|at| at >= start) {
                self.recovered = true;
                self.resume(now, "matched_reply");
            } else if now.saturating_duration_since(start) >= MAX_PAUSE {
                // No unbounded freeze on a genuinely dead routing table. Any
                // new suspension requires a fresh set of dispatched probes.
                self.resume(now, "observation_expired");
            }
        } else if self.broad_silence(now) {
            self.paused = Some(now);
            self.recovered = false;
            self.pauses = self.pauses.saturating_add(1);
            self.cursor = 0;
            for held in &mut self.held {
                held.retry = None;
            }
            for (_, peer) in self.history.drain(..) {
                if self.held.len() < HISTORY
                    && table.get(&peer.id).is_some_and(Contact::is_dead)
                    && !self.held.iter().any(|held| held.peer == peer)
                {
                    self.held.push(Held {
                        peer,
                        retry: None,
                        resumed: None,
                    });
                }
            }
            tracing::info!(
                subnets_min = SUBNETS,
                held = self.held.len(),
                "Kad routing probe grading paused after broad silence"
            );
        }
        if self.paused.is_none() {
            // Keep the stock two-minute response window after a real retry.
            // Even a long suspend may release only one batch at a time.
            let mut released = 0;
            self.held.retain(|held| {
                let due = match held.retry {
                    Some(retry) => now.saturating_duration_since(retry) >= SILENCE,
                    None => held
                        .resumed
                        .is_some_and(|start| now.saturating_duration_since(start) >= MAX_PAUSE),
                };
                if due && released < BATCH {
                    released += 1;
                    return false;
                }
                true
            });
        }
    }

    pub(super) fn sweep(
        &mut self,
        table: &mut RoutingTable,
        epoch: u64,
        reply: Option<Instant>,
        now: Instant,
        wall: SystemTime,
    ) -> Vec<ProbeCandidate> {
        if self.epoch != epoch {
            self.reset_route(epoch, now);
        }
        self.permits.clear();
        self.observe(table, reply, now);
        let mut ordinary = table
            .small_timer_retaining(wall, |contact| {
                self.held
                    .iter()
                    .any(|held| held.peer == Stamp::from(contact))
            })
            .probes;
        if self.paused.is_none() && self.held.is_empty() {
            return ordinary;
        }

        // Paused: rotate across all eligible contacts. After recovery, only
        // held rows have a separate batch limit. Core's overall cap still wins.
        let mut probes = Vec::new();
        for held in &self.held {
            if held.retry.is_none()
                && let Some(peer) = table.get(&held.peer.id)
                && peer.is_expired_at(wall)
            {
                probes.push(ProbeCandidate {
                    id: peer.id,
                    ip: peer.ip,
                    udp_port: peer.udp_port,
                    kad_version: peer.kad_version,
                    udp_key: peer.udp_key,
                });
            }
        }
        if self.paused.is_some() {
            probes.append(&mut ordinary);
        }
        if !probes.is_empty() {
            let offset = self.cursor % probes.len();
            probes.rotate_left(offset);
            self.cursor = (offset + BATCH) % probes.len();
            probes.truncate(BATCH);
            self.permits.extend(
                probes
                    .iter()
                    .filter_map(|probe| table.get(&probe.id).map(Stamp::from)),
            );
        }
        probes.append(&mut ordinary);
        probes
    }
}

#[cfg(test)]
mod tests;
