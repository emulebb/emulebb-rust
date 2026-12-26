//! A direct UDP callback asks a peer to connect back without naming a file.
//! All files and both transfer directions therefore share one wait per route.

use std::{
    collections::HashMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

use parking_lot::Mutex;

use super::Ed2kTransferRuntime;

const ED2K_DIRECT_CALLBACK_COOLDOWN: Duration = Duration::from_secs(45);
// As with Kad relay waits, never displace an active peer to admit another.
const MAX_RECENT_PEERS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct DirectPeer {
    source_endpoint: SocketAddr,
    user_hash: [u8; 16],
}

#[derive(Debug, Default)]
pub(super) struct DirectCallbacks {
    last_sent: Mutex<HashMap<DirectPeer, Instant>>,
}

/// The exact claim for one dispatch. An interrupted send leaves the original
/// wait in place because the datagram may have reached the socket.
#[must_use]
pub struct Ed2kDirectCallbackPermit<'a> {
    owner: &'a DirectCallbacks,
    peer: DirectPeer,
    claimed_at: Instant,
}

impl Ed2kTransferRuntime {
    /// Reserve the peer's direct route without holding a lock across the send.
    pub fn claim_direct_callback(
        &self,
        source_endpoint: SocketAddr,
        user_hash: [u8; 16],
    ) -> Option<Ed2kDirectCallbackPermit<'_>> {
        self.direct_callbacks
            .claim_at(source_endpoint, user_hash, Instant::now())
    }
}

impl DirectCallbacks {
    fn claim_at(
        &self,
        source_endpoint: SocketAddr,
        user_hash: [u8; 16],
        now: Instant,
    ) -> Option<Ed2kDirectCallbackPermit<'_>> {
        let peer = DirectPeer {
            source_endpoint,
            user_hash,
        };
        let mut last_sent = self.last_sent.lock();
        last_sent
            .retain(|_, at| now.saturating_duration_since(*at) < ED2K_DIRECT_CALLBACK_COOLDOWN);
        if last_sent.len() >= MAX_RECENT_PEERS || last_sent.contains_key(&peer) {
            return None;
        }
        last_sent.insert(peer, now);
        Some(Ed2kDirectCallbackPermit {
            owner: self,
            peer,
            claimed_at: now,
        })
    }
}

impl Ed2kDirectCallbackPermit<'_> {
    /// Release only a request known not to have reached the local UDP socket.
    pub fn cancel(self) -> bool {
        let mut last_sent = self.owner.last_sent.lock();
        if last_sent.get(&self.peer) != Some(&self.claimed_at) {
            return false;
        }
        last_sent.remove(&self.peer);
        true
    }

    /// Start the peer wait at successful or ambiguous dispatch settlement.
    pub fn commit(self) -> bool {
        self.commit_at(Instant::now())
    }

    fn commit_at(self, now: Instant) -> bool {
        let mut last_sent = self.owner.last_sent.lock();
        if last_sent.get(&self.peer) != Some(&self.claimed_at) {
            return false;
        }
        last_sent.insert(self.peer, now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_callback_budget_never_evicts_an_active_wait() {
        let callbacks = DirectCallbacks::default();
        let now = Instant::now();
        let udp = "198.51.100.40:4672".parse().unwrap();
        let mut first = None;
        for i in 1..=MAX_RECENT_PEERS {
            let claim = callbacks
                .claim_at(udp, (i as u128).to_le_bytes(), now)
                .unwrap();
            if i == 1 {
                first = Some(claim);
            }
        }
        let next = [0xFF; 16];
        assert!(callbacks.claim_at(udp, next, now).is_none());
        assert!(callbacks.claim_at(udp, 1_u128.to_le_bytes(), now).is_none());
        assert_eq!(callbacks.last_sent.lock().len(), MAX_RECENT_PEERS);
        assert!(first.unwrap().cancel());
        let old = callbacks.claim_at(udp, next, now).unwrap();
        let later = now + ED2K_DIRECT_CALLBACK_COOLDOWN;
        let replacement = callbacks.claim_at(udp, next, later).unwrap();
        assert_eq!(callbacks.last_sent.lock().len(), 1);
        assert!(!old.commit_at(later + Duration::from_secs(1)));
        assert!(replacement.cancel());
    }

    #[test]
    fn direct_callback_claim_is_peer_scoped_and_settles_from_dispatch_time() {
        let callbacks = DirectCallbacks::default();
        let now = Instant::now();
        let source_a = "198.51.100.40:4672".parse().unwrap();
        let source_b = "198.51.100.41:4672".parse().unwrap();
        let hash_a = [0x11; 16];
        let hash_b = [0x22; 16];

        let first = callbacks.claim_at(source_a, hash_a, now).unwrap();
        assert!(
            callbacks
                .claim_at(source_a, hash_a, now + Duration::from_secs(5),)
                .is_none(),
            "the same callback peer is one A4AF session regardless of file"
        );
        assert!(
            callbacks
                .claim_at(source_b, hash_a, now + Duration::from_secs(5),)
                .is_some(),
            "the UDP route is part of direct callback identity"
        );
        assert!(
            callbacks
                .claim_at(source_a, hash_b, now + Duration::from_secs(5),)
                .is_some(),
            "a different protocol user hash is a different peer"
        );

        let settled_at = now + Duration::from_secs(10);
        assert!(first.commit_at(settled_at));
        assert!(
            callbacks
                .claim_at(source_a, hash_a, now + ED2K_DIRECT_CALLBACK_COOLDOWN,)
                .is_none(),
            "cooldown starts at dispatch settlement rather than reservation"
        );
        assert!(
            callbacks
                .claim_at(source_a, hash_a, settled_at + ED2K_DIRECT_CALLBACK_COOLDOWN,)
                .is_some()
        );
    }

    #[test]
    fn direct_callback_cooldown_rollback_is_exact_and_linear() {
        let callbacks = DirectCallbacks::default();
        let now = Instant::now();
        let source = "198.51.100.40:4672".parse().unwrap();
        let user_hash = [0x11; 16];
        let first = callbacks.claim_at(source, user_hash, now).unwrap();

        assert!(first.cancel());
        let stale = callbacks
            .claim_at(source, user_hash, now + Duration::from_secs(1))
            .unwrap();
        let key = stale.peer;
        callbacks
            .last_sent
            .lock()
            .insert(key, now + Duration::from_secs(2));
        assert!(
            !stale.cancel(),
            "an old failure must not clear a newer callback claim"
        );
    }
}
