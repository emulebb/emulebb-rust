//! Lightweight signalling budgets. These are cleared with the registry.
//! No port sweep, socket, payload stream or timer is owned by this layer.
use super::{ByteBudget, MAX_REQUESTERS, MAX_SERVED};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use tokio::time::Instant;

const ADDRESS_WINDOW: Duration = Duration::from_secs(30);
const RESEND_INTERVAL: Duration = Duration::from_secs(4);
const MAX_REQUESTS: u8 = 3;
const MAX_REPLIES: usize = MAX_SERVED * 96;
const MAX_REPLY_BYTES: usize = MAX_REPLIES * 96;

#[derive(Debug)]
struct Sender {
    ip: Ipv4Addr,
    since: Instant,
    last: Instant,
    attempts: u8,
    port: u16,
    credit: usize,
}

impl Sender {
    fn new(address: SocketAddrV4, now: Instant) -> Self {
        Self {
            ip: *address.ip(),
            since: now,
            last: now,
            attempts: 0,
            port: address.port(),
            credit: 0,
        }
    }

    fn expired(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.since) >= ADDRESS_WINDOW
    }
}

#[derive(Debug, Default)]
pub(super) struct Limits {
    recent: Vec<Sender>,
    replies: ByteBudget,
    bytes: ByteBudget,
}

impl Limits {
    pub(super) fn prune(&mut self, now: Instant) {
        self.recent.retain(|s| !s.expired(now));
    }

    /// One source cannot bounce identical control packets across every
    /// served identity. Keep a retransmission after the normal five seconds.
    pub(super) fn accept(&mut self, address: SocketAddrV4, received: usize, now: Instant) -> bool {
        let entry = if let Some(i) = self.recent.iter().position(|s| s.ip == *address.ip()) {
            &mut self.recent[i]
        } else {
            if self.recent.len() >= MAX_REQUESTERS {
                self.prune(now);
                if self.recent.len() >= MAX_REQUESTERS {
                    return false;
                }
            }
            self.recent.push(Sender::new(address, now));
            self.recent.last_mut().expect("newly inserted")
        };
        if entry.expired(now) {
            *entry = Sender::new(address, now);
        }
        if entry.attempts >= MAX_REQUESTS
            || (entry.attempts != 0 && now.saturating_duration_since(entry.last) < RESEND_INTERVAL)
        {
            return false;
        }
        if entry.port != address.port() {
            entry.credit = 0;
            entry.port = address.port();
        }
        entry.last = now;
        entry.attempts += 1;
        // A forged IP must not yield more UDP response bytes than arrived
        // from this exact source. Count headers in the application datagram,
        // including obfuscation, on both sides. Never refund a failed write.
        entry.credit = (entry.credit + received.min(256)).min(512);
        true
    }

    pub(super) fn remaining(&self, address: SocketAddrV4, now: Instant) -> usize {
        self.recent
            .iter()
            .find(|s| s.ip == *address.ip() && s.port == address.port() && !s.expired(now))
            .map_or(0, |s| s.credit)
    }

    pub(super) fn spend(&mut self, address: SocketAddrV4, length: usize, now: Instant) -> bool {
        let Some(entry) = self
            .recent
            .iter_mut()
            .find(|s| s.ip == *address.ip() && s.port == address.port() && !s.expired(now))
        else {
            return false;
        };
        if length > entry.credit
            || !self.replies.permits(now, 1, MAX_REPLIES)
            || !self.bytes.permits(now, length, MAX_REPLY_BYTES)
        {
            return false;
        }
        self.replies.used += 1;
        self.bytes.used += length;
        entry.credit -= length;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buddy_signalling_never_spends_traffic_from_another_socket() {
        let mut limits = Limits::default();
        let now = Instant::now();
        let a: SocketAddrV4 = "192.0.2.8:5678".parse().unwrap();
        let b = SocketAddrV4::new(*a.ip(), 5679);
        assert!(!limits.spend(a, 1, now));
        assert!(limits.accept(a, 68, now));
        assert!(!limits.accept(a, 68, now));
        assert!(!limits.accept(b, 68, now));
        assert!(!limits.spend(b, 1, now));
        assert!(limits.spend(a, 58, now));
        assert!(limits.spend(a, 2, now));
        assert!(!limits.spend(a, 9, now));
        for tick in [5, 10] {
            assert!(limits.accept(b, 68, now + Duration::from_secs(tick)));
        }
        let later = now + Duration::from_secs(15);
        assert!(!limits.accept(a, 68, later));
        assert!(!limits.spend(a, 1, later));
        assert!(!limits.spend(b, 137, later));
        assert!(limits.spend(b, 136, later));
        assert!(limits.accept(a, 68, now + ADDRESS_WINDOW));
        assert!(limits.spend(a, 68, now + ADDRESS_WINDOW));
    }

    #[test]
    fn buddy_address_and_response_budgets_are_bounded_and_recover() {
        let mut limits = Limits::default();
        let now = Instant::now();
        let make = |i: usize| {
            SocketAddrV4::new(
                Ipv4Addr::from(0xc612_0001 + u32::try_from(i).unwrap()),
                5678,
            )
        };
        for i in 0..MAX_REQUESTERS {
            assert!(limits.accept(make(i), 70, now));
        }
        assert!(!limits.accept(make(MAX_REQUESTERS), 70, now));
        assert_eq!(limits.recent.len(), MAX_REQUESTERS);
        for i in 0..MAX_REPLIES {
            assert!(limits.spend(make(i % MAX_REQUESTERS), 2, now));
        }
        assert!(!limits.spend(make(0), 2, now));
        limits.prune(now + ADDRESS_WINDOW);
        assert!(limits.recent.is_empty());
        let recovered = now + Duration::from_secs(60);
        assert!(limits.accept(make(MAX_REQUESTERS), 68, recovered));
        assert!(limits.spend(make(MAX_REQUESTERS), 68, recovered));
    }
}
