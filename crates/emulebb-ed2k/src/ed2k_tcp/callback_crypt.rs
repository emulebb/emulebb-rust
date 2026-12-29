//! Credentials and lifetime of one authorized Kad callback. Both the
//! listener and a held Buddy submit through the same admission path.
//! A route-supplied hash must still match the peer's first HELLO.

use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::has_usable_peer_user_hash;
use tokio_util::sync::CancellationToken;

use super::EMULE_CRYPT_REQUIRES;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Credentials {
    pub(super) hash: [u8; 16],
    pub(super) options: u8,
}

impl Credentials {
    pub(super) fn from_callback(suffix: &[u8]) -> Option<Self> {
        let (&options, bytes) = suffix.split_first()?;
        let hash = bytes.get(..16)?.try_into().ok()?;
        // A malformed mandatory record still forbids a clear dial.
        (has_usable_peer_user_hash(&hash) || options & EMULE_CRYPT_REQUIRES != 0)
            .then_some(Self { hash, options })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RequestKey {
    pub(super) endpoint: SocketAddrV4,
    pub(super) file: Ed2kHash,
}

impl RequestKey {
    pub(super) fn new(ip: Ipv4Addr, port: u16, file: Ed2kHash) -> Option<Self> {
        if file.0 == [0; 16]
            || port == 0
            || ip.octets()[0] == 0
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip.is_link_local()
        {
            return None;
        }
        Some(Self {
            endpoint: SocketAddrV4::new(ip, port),
            file,
        })
    }

    pub(super) fn companion(ip: Ipv4Addr, bytes: &[u8]) -> Option<(Self, Credentials)> {
        // A 0x9A carries the UDP source port before this slice. Only the
        // explicit TCP port in this control belongs in a callback key.
        let body = bytes.get(..56)?;
        if body[..16] != [0; 16] || body[16] != 0xad || bytes.len() > 56 + 256 {
            return None;
        }
        let hash = body[17..33].try_into().ok()?;
        let options = body[33];
        let file = Ed2kHash::from_bytes(body[34..50].try_into().ok()?);
        // Ignore the four-byte hint even if nonzero.
        let port = u16::from_le_bytes(body[54..56].try_into().ok()?);
        if !has_usable_peer_user_hash(&hash) {
            return None;
        }
        Some((Self::new(ip, port, file)?, Credentials { hash, options }))
    }
}

// The authorization expires at the first accepted HELLO. After that the
// ordinary listener exclusively owns the established session.
const PENDING: u8 = 0;
const ESTABLISHED: u8 = 1;
const RETIRED: u8 = 2;
const HANDSHAKE_LIFETIME: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub(super) struct Attempt {
    pub(super) file: Ed2kHash,
    state: Arc<AtomicU8>,
    generation: CancellationToken,
    cancel: CancellationToken,
    // Only the plain attempt and its one late upgrade share this gate.
    handoff: Option<Arc<tokio::sync::Mutex<()>>>,
    issued: Instant,
    wall: SystemTime,
}

impl Attempt {
    pub(super) fn new(file: Ed2kHash, generation: CancellationToken) -> Self {
        Self {
            file,
            state: Arc::new(AtomicU8::new(PENDING)),
            generation,
            cancel: CancellationToken::new(),
            handoff: None,
            issued: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    fn for_link(file: Ed2kHash, generation: CancellationToken, link: &CancellationToken) -> Self {
        Self {
            cancel: link.child_token(),
            ..Self::new(file, generation)
        }
    }

    fn replace(&self) -> bool {
        if !self.pending()
            || self
                .state
                .compare_exchange(PENDING, RETIRED, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return false;
        }
        self.cancel.cancel();
        true
    }

    pub(super) async fn begin_dial(&self) -> Option<tokio::sync::OwnedMutexGuard<()>> {
        let gate = self.handoff.as_ref()?;
        Some(Arc::clone(gate).lock_owned().await)
    }

    pub(super) fn pending(&self) -> bool {
        !self.generation.is_cancelled()
            && !self.cancel.is_cancelled()
            && self.state.load(Ordering::Acquire) == PENDING
            && self.issued.elapsed() < HANDSHAKE_LIFETIME
            && self
                .wall
                .elapsed()
                .is_ok_and(|age| age < HANDSHAKE_LIFETIME)
    }

    pub(super) fn establish(&self) -> bool {
        self.pending()
            && self
                .state
                .compare_exchange(PENDING, ESTABLISHED, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
    }

    pub(super) async fn retired(&self) {
        tokio::select! {
            () = self.generation.cancelled() => {}
            () = self.cancel.cancelled() => {}
            () = tokio::time::sleep_until((self.issued + HANDSHAKE_LIFETIME).into()) => {}
        }
        if self.state.load(Ordering::Acquire) == ESTABLISHED {
            // Never drop the listener in the middle of an established transfer.
            std::future::pending::<()>().await;
        }
    }
}

#[derive(Debug)]
pub(super) struct AuthorizedDial {
    pub(super) key: RequestKey,
    pub(super) identity: Option<Credentials>,
    pub(super) attempt: Attempt,
}

const MAX_PENDING: usize = 64;
const SUPPLEMENT_LIFETIME: Duration = Duration::from_secs(10);
const REQUIRED_WAIT: Duration = Duration::from_secs(3);

enum Entry {
    Early(Credentials),
    AwaitingIdentity,
    Plain(Attempt),
    Issued,
}

struct Pending {
    generation: CancellationToken,
    key: RequestKey,
    created: Instant,
    wall: SystemTime,
    state: Entry,
}

impl Pending {
    fn live(&self, now: Instant, wall: SystemTime) -> bool {
        let ttl = match self.state {
            Entry::AwaitingIdentity => REQUIRED_WAIT,
            _ => SUPPLEMENT_LIFETIME,
        };
        !self.generation.is_cancelled()
            && now.saturating_duration_since(self.created) < ttl
            && wall.duration_since(self.wall).is_ok_and(|age| age < ttl)
    }
}

/// A single held link owns this table. There is no shared requester cache.
/// Check the epoch and both clocks before linking any two observations.
pub(super) struct BuddyCallbacks {
    cancel: CancellationToken,
    relays_identity: bool,
    local_options: u8,
    entries: Vec<Pending>,
}

impl BuddyCallbacks {
    pub(super) fn new(cancel: CancellationToken, relays_identity: bool, local_options: u8) -> Self {
        Self {
            cancel,
            relays_identity,
            local_options,
            entries: Vec::new(),
        }
    }

    fn prune(&mut self) {
        let now = Instant::now();
        let wall = SystemTime::now();
        self.entries.retain(|entry| entry.live(now, wall));
    }

    fn record(&mut self, key: RequestKey, generation: CancellationToken, state: Entry) {
        self.entries.push(Pending {
            key,
            generation,
            state,
            created: Instant::now(),
            wall: SystemTime::now(),
        });
    }

    /// Both inputs are admitted by the same file and endpoint guards. A
    /// supplemental packet by itself is only an observation.
    pub(super) fn companion(
        &mut self,
        key: RequestKey,
        identity: Credentials,
        generation: CancellationToken,
    ) -> Option<AuthorizedDial> {
        self.prune();
        if self.cancel.is_cancelled() || generation.is_cancelled() {
            return None;
        }
        let Some(entry) = self.entries.iter_mut().find(|entry| entry.key == key) else {
            if self.entries.len() < MAX_PENDING {
                self.record(key, generation, Entry::Early(identity));
            }
            return None;
        };
        let handoff = match &entry.state {
            Entry::Early(_) | Entry::Issued => return None,
            Entry::Plain(first) if !first.replace() => return None,
            Entry::Plain(first) => first.handoff.clone(),
            Entry::AwaitingIdentity => None,
        };
        entry.state = Entry::Issued;
        Some(AuthorizedDial {
            key,
            identity: Some(identity),
            attempt: Attempt {
                handoff,
                ..Attempt::for_link(key.file, generation, &self.cancel)
            },
        })
    }

    pub(super) fn callback(
        &mut self,
        key: RequestKey,
        inline: Option<Credentials>,
        known: Option<Credentials>,
        generation: CancellationToken,
    ) -> Option<AuthorizedDial> {
        self.prune();
        if self.cancel.is_cancelled() || generation.is_cancelled() {
            return None;
        }
        let early = if let Some(i) = self.entries.iter().position(|e| e.key == key) {
            let Entry::Early(fields) = self.entries[i].state else {
                return None;
            };
            self.entries.swap_remove(i);
            Some(fields)
        } else {
            if self.entries.len() >= MAX_PENDING {
                return None;
            }
            None
        };
        let wire = inline.or(early);
        let identity = wire.or(known);
        if identity.is_none() && self.local_options & EMULE_CRYPT_REQUIRES != 0 {
            if !self.relays_identity {
                self.record(key, generation, Entry::AwaitingIdentity);
            }
            return None;
        }
        let mut attempt = Attempt::for_link(key.file, generation.clone(), &self.cancel);
        let entry = if identity.is_none() {
            attempt.handoff = Some(Arc::new(tokio::sync::Mutex::new(())));
            Entry::Plain(attempt.clone())
        } else {
            Entry::Issued
        };
        self.record(key, generation, entry);
        Some(AuthorizedDial {
            key,
            identity,
            attempt,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(port: u16) -> RequestKey {
        RequestKey::new(
            Ipv4Addr::new(203, 0, 113, 7),
            port,
            Ed2kHash::from_bytes(*b"ABCDEFGHIJKLMNOP"),
        )
        .unwrap()
    }

    const FIELDS: Credentials = Credentials {
        hash: *b"0123456789ABCDEF",
        options: 7,
    };

    #[tokio::test]
    async fn buddy_callback_replaces_only_an_unverified_plain_attempt_once() {
        let link = CancellationToken::new();
        let kad = CancellationToken::new();
        let mut pending = BuddyCallbacks::new(link.clone(), false, 3);
        for (port, accepted) in [(46001, false), (46002, true)] {
            let key = request(port);
            let first = pending.callback(key, None, None, kad.clone()).unwrap();
            assert_eq!(first.identity, None);
            assert!(
                pending
                    .callback(key, Some(FIELDS), None, kad.clone())
                    .is_none()
            );
            if accepted {
                assert!(first.attempt.establish());
            }
            let next = pending.companion(key, FIELDS, kad.clone());
            if accepted {
                assert!(next.is_none());
            } else {
                let next = next.unwrap();
                assert_eq!(next.identity, Some(FIELDS));
                assert_eq!(next.key, key);
                assert!(!first.attempt.establish());
                tokio::time::timeout(Duration::from_secs(1), first.attempt.retired())
                    .await
                    .unwrap();
                assert!(next.attempt.pending());
            }
            assert!(pending.companion(key, FIELDS, kad.clone()).is_none());
        }
        let last = pending
            .callback(request(46003), None, None, kad.clone())
            .unwrap();
        link.cancel();
        assert!(!last.attempt.establish());
        assert!(pending.companion(last.key, FIELDS, kad.clone()).is_none());
        assert!(
            pending
                .callback(request(46004), Some(FIELDS), None, kad)
                .is_none()
        );
    }

    #[test]
    fn buddy_callback_requires_matching_fields_and_a_live_generation() {
        let mut pending = BuddyCallbacks::new(CancellationToken::new(), false, 7);
        let key = request(46001);
        let kad = CancellationToken::new();
        let mut other_file = key;
        other_file.file.0[12] ^= 1;
        let mut other_ip = key;
        other_ip.endpoint.set_ip(Ipv4Addr::new(203, 0, 113, 8));
        assert!(pending.callback(key, None, None, kad.clone()).is_none());
        for mismatch in [request(46002), other_ip, other_file] {
            assert!(pending.companion(mismatch, FIELDS, kad.clone()).is_none());
        }
        assert_eq!(
            pending
                .companion(key, FIELDS, kad.clone())
                .unwrap()
                .identity,
            Some(FIELDS)
        );
        let inline = Credentials {
            hash: [0x32; 16],
            options: 3,
        };
        assert_eq!(
            pending
                .callback(other_file, Some(inline), Some(FIELDS), kad.clone())
                .unwrap()
                .identity,
            Some(inline)
        );
        assert_eq!(
            pending
                .callback(other_ip, None, Some(inline), kad.clone())
                .unwrap()
                .identity,
            Some(FIELDS)
        );
        kad.cancel();
        let next = CancellationToken::new();
        assert!(
            pending
                .callback(request(46002), None, None, next.clone())
                .is_none()
        );
        assert_eq!(pending.entries.len(), 1);
        pending.entries[0].wall -= REQUIRED_WAIT;
        assert!(
            pending
                .companion(request(46002), FIELDS, next.clone())
                .is_none()
        );
        pending.entries[0].created -= SUPPLEMENT_LIFETIME;
        assert!(
            pending
                .callback(request(46002), None, None, next.clone())
                .is_none()
        );

        let mut modern = BuddyCallbacks::new(CancellationToken::new(), true, 7);
        assert!(modern.callback(key, None, None, next.clone()).is_none());
        assert!(modern.entries.is_empty());
        assert!(modern.companion(key, FIELDS, next.clone()).is_none());
        assert_eq!(
            modern
                .callback(request(46003), None, Some(inline), next)
                .unwrap()
                .identity,
            Some(inline)
        );
    }

    #[test]
    fn buddy_callback_capacity_recovers_without_evicting_existing_requests() {
        let mut pending = BuddyCallbacks::new(CancellationToken::new(), false, 3);
        let kad = CancellationToken::new();
        for port in 1..=MAX_PENDING as u16 {
            assert!(
                pending
                    .companion(request(port), FIELDS, kad.clone())
                    .is_none()
            );
        }
        let full = request(46001);
        assert!(pending.callback(full, None, None, kad.clone()).is_none());
        assert!(pending.companion(full, FIELDS, kad.clone()).is_none());
        assert_eq!(
            pending
                .callback(request(1), None, None, kad.clone())
                .unwrap()
                .identity,
            Some(FIELDS)
        );
        assert_eq!(pending.entries.len(), MAX_PENDING);
        pending.entries[0].wall -= SUPPLEMENT_LIFETIME;
        assert_eq!(
            pending.callback(full, None, None, kad).unwrap().identity,
            None
        );
        assert_eq!(pending.entries.len(), MAX_PENDING);
    }

    #[test]
    fn buddy_callback_control_never_treats_tail_or_hint_as_fixed_fields() {
        let mut data = [0; 56];
        let key = request(46001);
        let ip = *key.endpoint.ip();
        data[16] = 0xad;
        data[17..33].copy_from_slice(&FIELDS.hash);
        data[33] = FIELDS.options;
        data[34..50].copy_from_slice(&key.file.0);
        data[50..54].fill(7);
        data[54..].copy_from_slice(&key.endpoint.port().to_le_bytes());
        for len in 0..56 {
            assert!(RequestKey::companion(ip, &data[..len]).is_none());
        }
        assert_eq!(RequestKey::companion(ip, &data), Some((key, FIELDS)));
        let mut tail = data.to_vec();
        tail.extend_from_slice(&[0; 256]);
        assert_eq!(RequestKey::companion(ip, &tail), Some((key, FIELDS)));
        tail.push(1);
        assert!(RequestKey::companion(ip, &tail).is_none());
        for range in [16..17, 17..33, 34..50, 54..56] {
            let mut invalid = data;
            invalid[range].fill(0);
            assert!(RequestKey::companion(ip, &invalid).is_none());
        }
        assert!(RequestKey::companion(Ipv4Addr::UNSPECIFIED, &data).is_none());
    }
}
