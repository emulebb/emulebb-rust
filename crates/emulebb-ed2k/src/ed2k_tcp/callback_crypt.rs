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
}

// The authorization expires at the first accepted HELLO. After that the
// ordinary listener exclusively owns the established session.
const PENDING: u8 = 0;
const ESTABLISHED: u8 = 1;
const HANDSHAKE_LIFETIME: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub(super) struct Attempt {
    pub(super) file: Ed2kHash,
    state: Arc<AtomicU8>,
    generation: CancellationToken,
    issued: Instant,
    wall: SystemTime,
}

impl Attempt {
    pub(super) fn new(file: Ed2kHash, generation: CancellationToken) -> Self {
        Self {
            file,
            state: Arc::new(AtomicU8::new(PENDING)),
            generation,
            issued: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    pub(super) fn pending(&self) -> bool {
        !self.generation.is_cancelled()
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
