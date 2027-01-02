//! Outbound lookup and store pacing shared by every clone of an RPC manager.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use emulebb_kad_proto::{NodeId, opcode};
use parking_lot::Mutex;
use tokio::time::Instant;

use super::RpcWorkClass;
use crate::error::NetError;

/// Rolling interval for outbound destination and publication admission.
pub const DESTINATION_WINDOW: Duration = Duration::from_secs(60);
// More than 16 times the default global 8 pps over one window. Even an
// unlimited global configuration must not grow the ledger without bound.
const MAX_DATAGRAMS: usize = 8192;
// Even a campaign spanning thousands of distinct contacts must leave room
// for a minute of interactive searches and download discovery plus bursts.
const FOREGROUND_RESERVE: usize = 512;

/// Sustained publication ceiling for an otherwise idle IPv4 destination
/// ledger. Interactive work, maintenance and per-IP budgets can reduce it.
/// This is an upper bound for planning. Every datagram still needs a permit.
pub const PUBLICATION_WINDOW_PPS: u32 =
    ((MAX_DATAGRAMS - FOREGROUND_RESERVE) / DESTINATION_WINDOW.as_secs() as usize) as u32;

type Key = (Ipv4Addr, u8);

#[derive(Clone, Copy)]
pub(super) struct Limit {
    key: Key,
    cap: u8,
    window_capacity: usize,
    publication: Option<(u8, NodeId)>,
}

impl Limit {
    pub(super) fn with_response(mut self, response: Option<(u8, NodeId)>) -> Self {
        self.publication = response
            .filter(|&(op, _)| matches!(op, opcode::PUBLISH_RES | opcode::PUBLISH_RES_LEGACY));
        self
    }

    pub(super) fn for_request(ip: IpAddr, op: u8, class: RpcWorkClass) -> Option<Self> {
        let IpAddr::V4(ip) = ip else { return None };
        // Stock 0.72a PacketTracking.cpp allows bursts of 10/4/3/2.
        // Use aMule's tighter rolling lookup/key/source ceilings (349400b1)
        // and leave two lookup slots for search and source discovery when
        // a publication or maintenance campaign converges on this IP.
        // Kad v2/v3 source stores use 0x40 instead of 0x44. Charge both
        // against the same destination without changing the wire opcode.
        let op = match op {
            opcode::PUBLISH_REQ_LEGACY => opcode::PUBLISH_SOURCE_REQ,
            other => other,
        };
        let cap = match op {
            opcode::REQ => match class {
                RpcWorkClass::Publish | RpcWorkClass::Maintenance => 5,
                RpcWorkClass::Interactive | RpcWorkClass::Harvest => 7,
            },
            opcode::PUBLISH_KEY_REQ => 3,
            opcode::PUBLISH_SOURCE_REQ | opcode::PUBLISH_NOTES_REQ => 2,
            _ => return None,
        };
        let window_capacity = match class {
            RpcWorkClass::Publish | RpcWorkClass::Maintenance => MAX_DATAGRAMS - FOREGROUND_RESERVE,
            RpcWorkClass::Interactive | RpcWorkClass::Harvest => MAX_DATAGRAMS,
        };
        Some(Self {
            key: (ip, op),
            cap,
            window_capacity,
            publication: None,
        })
    }
}

#[derive(Default)]
pub(super) struct Destinations {
    counts: HashMap<Key, u8>,
    sent: VecDeque<(Instant, Key)>,
    in_flight: usize,
    // STORE replies carry a target, but no request ID. A cancelled
    // generation must not lend a late reply to its replacement.
    retired: HashMap<(Ipv4Addr, u8, NodeId), Instant>,
}

impl Destinations {
    pub(super) fn retire_store(&mut self, entry: &super::PendingEntry) {
        let (IpAddr::V4(ip), Some(sent), Some(target)) = (
            entry.remote_addr.ip(),
            entry.dispatched_at,
            entry.response_target,
        ) else {
            return;
        };
        if !matches!(
            entry.expected_opcode,
            opcode::PUBLISH_RES | opcode::PUBLISH_RES_LEGACY
        ) || entry.tx.is_none()
        {
            return;
        }
        let remaining = entry
            .timeout_duration
            .min(DESTINATION_WINDOW)
            .saturating_sub(sent.elapsed());
        if remaining.is_zero() {
            return;
        }
        let now = Instant::now();
        if self.retired.len() >= MAX_DATAGRAMS {
            self.retired.retain(|_, until| *until > now);
        }
        let key = (ip, entry.expected_opcode, target);
        // The rolling ledger already bounds accepted sends in this window.
        if self.retired.len() < MAX_DATAGRAMS || self.retired.contains_key(&key) {
            let deadline = now + remaining;
            self.retired
                .entry(key)
                .and_modify(|until| *until = (*until).max(deadline))
                .or_insert(deadline);
        }
    }

    pub(super) fn is_retired(&self, ip: IpAddr, op: u8, target: NodeId) -> bool {
        let IpAddr::V4(ip) = ip else {
            return false;
        };
        self.retired
            .get(&(ip, op, target))
            .is_some_and(|&until| Instant::now() < until)
    }

    fn release(&mut self, key: Key) {
        if let Some(count) = self.counts.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                self.counts.remove(&key);
            }
        }
    }

    pub(super) fn check(&mut self, limit: Limit) -> Result<(), NetError> {
        self.check_group(limit, 1)
    }

    fn check_group(&mut self, limit: Limit, count: u8) -> Result<(), NetError> {
        let now = Instant::now();
        while let Some(&(at, key)) = self.sent.front() {
            if now.duration_since(at) < DESTINATION_WINDOW {
                break;
            }
            self.sent.pop_front();
            self.release(key);
        }
        if limit
            .publication
            .is_some_and(|(op, target)| self.is_retired(limit.key.0.into(), op, target))
            || count == 0
            || self.sent.len() + self.in_flight + usize::from(count) > limit.window_capacity
            || count
                > limit
                    .cap
                    .saturating_sub(self.counts.get(&limit.key).copied().unwrap_or_default())
        {
            return Err(NetError::RateLimited);
        }
        Ok(())
    }
}

/// Reserve one datagram until the transport accepts it. Errors and dropped
/// send futures release the reservation without consuming a minute of credit.
pub(super) struct Permit {
    ledger: Arc<Mutex<Destinations>>,
    key: Key,
    sent: bool,
}

impl Permit {
    pub(super) fn reserve(
        ledger: &Arc<Mutex<Destinations>>,
        limit: Limit,
    ) -> Result<Self, NetError> {
        let mut state = ledger.lock();
        state.check(limit)?;
        Ok(Self::claim(ledger, &mut state, limit.key))
    }

    pub(super) fn reserve_group(
        ledger: &Arc<Mutex<Destinations>>,
        limit: Limit,
        count: u8,
    ) -> Result<Vec<Self>, NetError> {
        let mut state = ledger.lock();
        state.check_group(limit, count)?;
        Ok((0..count)
            .map(|_| Self::claim(ledger, &mut state, limit.key))
            .collect())
    }

    fn claim(ledger: &Arc<Mutex<Destinations>>, state: &mut Destinations, key: Key) -> Self {
        state.in_flight += 1;
        *state.counts.entry(key).or_default() += 1;
        Self {
            ledger: Arc::clone(ledger),
            key,
            sent: false,
        }
    }

    pub(super) fn sent(mut self) {
        self.sent = true;
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut state = self.ledger.lock();
        state.in_flight -= 1;
        if self.sent {
            state.sent.push_back((Instant::now(), self.key));
        } else {
            state.release(self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn keyword_group_respects_the_last_foreground_slots_without_a_partial_charge() {
        let ledger = Arc::new(Mutex::new(Destinations::default()));
        let ip = Ipv4Addr::LOCALHOST.into();
        let mut limit =
            Limit::for_request(ip, opcode::PUBLISH_KEY_REQ, RpcWorkClass::Publish).unwrap();
        assert_eq!(limit.window_capacity, MAX_DATAGRAMS - FOREGROUND_RESERVE);
        limit.window_capacity = 2;
        assert!(matches!(
            Permit::reserve_group(&ledger, limit, 3),
            Err(NetError::RateLimited)
        ));
        assert_eq!(ledger.lock().in_flight, 0);
        let granted = Permit::reserve_group(&ledger, limit, 2).unwrap();
        assert_eq!(ledger.lock().in_flight, 2);
        drop(granted);
        assert!(ledger.lock().counts.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn churn_cannot_displace_live_credit_or_exceed_the_bound() {
        let ledger = Arc::new(Mutex::new(Destinations::default()));
        let limit = |n| Limit {
            key: (Ipv4Addr::from(n), opcode::REQ),
            cap: 1,
            window_capacity: MAX_DATAGRAMS,
            publication: None,
        };
        for n in 0..u32::try_from(MAX_DATAGRAMS).unwrap() {
            if n as usize == MAX_DATAGRAMS - FOREGROUND_RESERVE {
                for class in [RpcWorkClass::Publish, RpcWorkClass::Maintenance] {
                    let background = Limit::for_request(
                        Ipv4Addr::LOCALHOST.into(),
                        opcode::PUBLISH_SOURCE_REQ,
                        class,
                    )
                    .unwrap();
                    assert!(matches!(
                        Permit::reserve(&ledger, background),
                        Err(NetError::RateLimited)
                    ));
                }
                for class in [RpcWorkClass::Interactive, RpcWorkClass::Harvest] {
                    let foreground =
                        Limit::for_request(Ipv4Addr::LOCALHOST.into(), opcode::REQ, class).unwrap();
                    drop(Permit::reserve(&ledger, foreground).unwrap());
                }
            }
            Permit::reserve(&ledger, limit(n)).unwrap().sent();
        }
        let extra = limit(u32::MAX);
        assert!(matches!(
            Permit::reserve(&ledger, extra),
            Err(NetError::RateLimited)
        ));
        tokio::time::advance(DESTINATION_WINDOW).await;
        let pending = Permit::reserve(&ledger, extra).unwrap();
        assert_eq!(ledger.lock().counts.len(), 1);
        assert!(matches!(
            Permit::reserve(&ledger, extra),
            Err(NetError::RateLimited)
        ));
        drop(pending);
        assert!(ledger.lock().counts.is_empty());
    }
}
