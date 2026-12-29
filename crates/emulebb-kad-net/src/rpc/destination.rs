//! Outbound lookup and store pacing shared by every clone of an RPC manager.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use emulebb_kad_proto::opcode;
use parking_lot::Mutex;
use tokio::time::Instant;

use super::RpcWorkClass;
use crate::error::NetError;

const WINDOW: Duration = Duration::from_secs(60);
// More than 16 times the default global 8 pps over one window. Even an
// unlimited global configuration must not grow the ledger without bound.
const MAX_DATAGRAMS: usize = 8192;

type Key = (Ipv4Addr, u8);

#[derive(Clone, Copy)]
pub(super) struct Limit {
    key: Key,
    cap: u8,
}

impl Limit {
    pub(super) fn for_request(ip: IpAddr, op: u8, class: RpcWorkClass) -> Option<Self> {
        let IpAddr::V4(ip) = ip else { return None };
        // Stock 0.72a PacketTracking.cpp allows bursts of 10/4/3/2.
        // Use aMule's tighter rolling lookup/key/source ceilings (349400b1)
        // and leave two lookup slots for search and source discovery when
        // a publication or maintenance campaign converges on this IP.
        let cap = match op {
            opcode::REQ => match class {
                RpcWorkClass::Publish | RpcWorkClass::Maintenance => 5,
                RpcWorkClass::Interactive | RpcWorkClass::Harvest => 7,
            },
            opcode::PUBLISH_KEY_REQ => 3,
            opcode::PUBLISH_SOURCE_REQ | opcode::PUBLISH_NOTES_REQ => 2,
            _ => return None,
        };
        Some(Self { key: (ip, op), cap })
    }
}

#[derive(Default)]
pub(super) struct Destinations {
    counts: HashMap<Key, u8>,
    sent: VecDeque<(Instant, Key)>,
    in_flight: usize,
}

impl Destinations {
    fn release(&mut self, key: Key) {
        if let Some(count) = self.counts.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                self.counts.remove(&key);
            }
        }
    }

    pub(super) fn check(&mut self, limit: Limit) -> Result<(), NetError> {
        let now = Instant::now();
        while let Some(&(at, key)) = self.sent.front() {
            if now.duration_since(at) < WINDOW {
                break;
            }
            self.sent.pop_front();
            self.release(key);
        }
        if self.sent.len() + self.in_flight >= MAX_DATAGRAMS
            || self.counts.get(&limit.key).copied().unwrap_or_default() >= limit.cap
        {
            return Err(NetError::RateLimited);
        }
        Ok(())
    }
}

/// Reserve one datagram until the transport accepts it. Errors and dropped
/// send futures release the reservation without consuming a minute of credit.
pub(super) struct Permit<'a> {
    ledger: &'a Mutex<Destinations>,
    key: Key,
    sent: bool,
}

impl<'a> Permit<'a> {
    pub(super) fn reserve(ledger: &'a Mutex<Destinations>, limit: Limit) -> Result<Self, NetError> {
        let mut state = ledger.lock();
        state.check(limit)?;
        state.in_flight += 1;
        *state.counts.entry(limit.key).or_default() += 1;
        Ok(Self {
            ledger,
            key: limit.key,
            sent: false,
        })
    }

    pub(super) fn sent(mut self) {
        self.sent = true;
    }
}

impl Drop for Permit<'_> {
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
    async fn churn_cannot_displace_live_credit_or_exceed_the_bound() {
        let ledger = Mutex::new(Destinations::default());
        let limit = |n| Limit {
            key: (Ipv4Addr::from(n), opcode::REQ),
            cap: 1,
        };
        for n in 0..u32::try_from(MAX_DATAGRAMS).unwrap() {
            Permit::reserve(&ledger, limit(n)).unwrap().sent();
        }
        let extra = limit(u32::MAX);
        assert!(matches!(
            Permit::reserve(&ledger, extra),
            Err(NetError::RateLimited)
        ));
        tokio::time::advance(WINDOW).await;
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
