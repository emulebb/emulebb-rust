//! In-memory client ban store mirroring the eMuleBB master `CClientList`
//! ban lists (`ClientList.cpp:356-409`).
//!
//! The master keeps two `CMap`s keyed by IP (`m_bannedList`) and by user hash
//! (`m_bannedHashList`), each storing the tick at which the ban was placed; a
//! client is banned while `GetTickCount64() - banTick < CLIENTBANTIME` (4h,
//! `Opcodes.h:118 CLIENTBANTIME = HR2MS(4)`). The ban list is **not** persisted
//! across a restart -- it is purely in-memory, expiry-driven state -- so this
//! store matches that exactly: a process restart clears all bans, and the only
//! durable parity point is the 4-hour TTL.
//!
//! Both keys are checked on lookup, exactly like `IsBannedClient(const
//! CUpDownClient*)` which returns true if *either* the user-hash entry or the IP
//! entry is an unexpired ban.

use std::{
    collections::{BTreeMap, HashMap},
    net::Ipv4Addr,
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use uuid::Uuid;

/// eMule `CLIENTBANTIME` -- the ban time-to-live (`Opcodes.h:118`,
/// `HR2MS(4)` = 4 hours).
pub const CLIENT_BAN_TIME: Duration = Duration::from_secs(4 * 60 * 60);

/// Number of entries physically retained by each in-memory ban index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BanStoreRetainedCounts {
    pub ip: usize,
    pub user_hash: usize,
}

/// The legacy operation selects all usable keys for a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BanScope {
    Peer,
    Ipv4,
    Both,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BanOrigin {
    Automatic,
    Upload,
    UploadQueue,
    DownloadSource,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BanKey {
    Peer([u8; 16]),
    Ipv4(Ipv4Addr),
}

#[derive(Debug, Clone, Copy)]
pub struct ClientBan {
    pub id: Uuid,
    pub key: BanKey,
    pub origin: BanOrigin,
    pub expires_in_seconds: u64,
}

#[derive(Debug)]
pub struct ClientBanPage {
    pub entries: Vec<ClientBan>,
    pub next_after: Option<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BanOutcome {
    pub scope: BanScope,
    pub banned: bool,
    pub changed: bool,
    pub retired_uploads: usize,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct BanKeys {
    pub(crate) ip: Option<Ipv4Addr>,
    pub(crate) peer: Option<[u8; 16]>,
}

impl BanKeys {
    pub(crate) fn new(ip: Option<Ipv4Addr>, peer: Option<[u8; 16]>) -> Self {
        Self {
            ip: ip.filter(|ip| !ip.is_unspecified()),
            peer: peer.filter(|hash| *hash != [0; 16]),
        }
    }

    pub(crate) fn select(self, scope: BanScope) -> anyhow::Result<Self> {
        match scope {
            BanScope::Both => {
                anyhow::ensure!(
                    self.ip.is_some() || self.peer.is_some(),
                    "client has no usable ban target"
                );
                Ok(self)
            }
            BanScope::Peer => {
                anyhow::ensure!(
                    self.peer
                        .as_ref()
                        .is_some_and(emulebb_metadata::has_usable_peer_user_hash),
                    "client has no usable peer identity"
                );
                Ok(Self { ip: None, ..self })
            }
            BanScope::Ipv4 => {
                anyhow::ensure!(self.ip.is_some(), "client has no usable IPv4 address");
                Ok(Self { peer: None, ..self })
            }
        }
    }

    fn targets(self) -> impl Iterator<Item = BanKey> {
        self.ip
            .map(BanKey::Ipv4)
            .into_iter()
            .chain(self.peer.map(BanKey::Peer))
    }

    fn scope(self) -> BanScope {
        match (self.ip, self.peer) {
            (Some(_), Some(_)) => BanScope::Both,
            (Some(_), None) => BanScope::Ipv4,
            _ => BanScope::Peer,
        }
    }
}

/// A removed row may revoke only the keys it placed. Keep this link only
/// for operator entries, and expire it with the exact placement.
#[derive(Clone, Copy, Debug)]
struct Placement {
    id: Uuid,
    until: Instant,
    origin: BanOrigin,
    upload: Option<Uuid>,
}

#[derive(Debug, Default)]
struct BanIndex {
    entries: HashMap<BanKey, Placement>,
    by_id: BTreeMap<Uuid, BanKey>,
    // Original keys let an operation on a retired upload report an
    // independent ban that still applies to the same peer.
    uploads: HashMap<Uuid, BanKeys>,
    address_count: usize,
    next_reclaim: Option<Instant>,
}

impl BanIndex {
    fn active(&self, key: BanKey, now: Instant) -> bool {
        self.entries
            .get(&key)
            .is_some_and(|entry| entry.until > now)
    }

    fn remove(&mut self, key: BanKey) -> Option<Placement> {
        let entry = self.entries.remove(&key)?;
        self.by_id.remove(&entry.id);
        self.address_count -= usize::from(matches!(key, BanKey::Ipv4(_)));
        if let Some(upload) = entry.upload
            && self.uploads.get(&upload).is_some_and(|original| {
                !original.targets().any(|other| {
                    self.entries
                        .get(&other)
                        .is_some_and(|ban| ban.upload == Some(upload))
                })
            })
        {
            self.uploads.remove(&upload);
        }
        Some(entry)
    }

    fn prune_expired(&mut self, now: Instant) {
        self.next_reclaim = Some(now + CLIENT_BAN_TIME);
        let BanIndex {
            entries,
            by_id,
            uploads,
            address_count,
            ..
        } = self;
        entries.retain(|key, entry| {
            if entry.until > now {
                return true;
            }
            by_id.remove(&entry.id);
            *address_count -= usize::from(matches!(key, BanKey::Ipv4(_)));
            false
        });
        uploads.retain(|row, original| {
            original.targets().any(|key| {
                entries
                    .get(&key)
                    .is_some_and(|entry| entry.upload == Some(*row))
            })
        });
    }

    fn place(
        &mut self,
        keys: BanKeys,
        origin: BanOrigin,
        upload: Option<(Uuid, BanKeys)>,
        now: Instant,
    ) {
        // Offline source controls outlive the network's maintenance loop.
        // Sweep at most once per TTL on writes, never on packet admission.
        if self.next_reclaim.is_none_or(|deadline| now >= deadline) {
            self.prune_expired(now);
        }
        for key in keys.targets() {
            self.remove(key);
            let id = Uuid::new_v4();
            self.entries.insert(
                key,
                Placement {
                    id,
                    until: now + CLIENT_BAN_TIME,
                    origin,
                    upload: upload.map(|(row, _)| row),
                },
            );
            self.address_count += usize::from(matches!(key, BanKey::Ipv4(_)));
            self.by_id.insert(id, key);
        }
        if let Some((id, original)) = upload {
            self.uploads.insert(id, original);
        }
    }
}

/// Every scope uses the same four-hour monotonic expiry. Only placement
/// changes touch the ordered index, peer lookups stay constant-time.
#[derive(Debug, Default)]
pub struct BanStore {
    inner: Mutex<BanIndex>,
}

impl BanStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ban a client by IP and/or user hash for `CLIENT_BAN_TIME` from now,
    /// mirroring `CClientList::AddBannedClient(const CUpDownClient*,
    /// clientBanScopeBoth)`: a valid user hash bans the hash, and a non-zero IP
    /// bans the IP. At least one of `ip` / `user_hash` should be `Some`.
    pub fn ban(&self, ip: Option<Ipv4Addr>, user_hash: Option<[u8; 16]>) {
        self.ban_at(ip, user_hash, Instant::now());
    }

    /// `ban`, parameterised on the placement instant for deterministic tests.
    pub fn ban_at(&self, ip: Option<Ipv4Addr>, user_hash: Option<[u8; 16]>, now: Instant) {
        self.inner
            .lock()
            .place(BanKeys::new(ip, user_hash), BanOrigin::Automatic, None, now);
    }

    /// Whether `ip` currently has an unexpired ban
    /// (`IsBannedClient(uint32 dwIP)`).
    #[must_use]
    pub fn is_ip_banned(&self, ip: Ipv4Addr) -> bool {
        self.is_ip_banned_at(ip, Instant::now())
    }

    #[must_use]
    pub fn is_ip_banned_at(&self, ip: Ipv4Addr, now: Instant) -> bool {
        self.inner.lock().active(BanKey::Ipv4(ip), now)
    }

    /// Whether `user_hash` currently has an unexpired ban
    /// (the `m_bannedHashList` half of `IsBannedClient(const CUpDownClient*)`).
    #[must_use]
    pub fn is_hash_banned(&self, user_hash: &[u8; 16]) -> bool {
        self.is_hash_banned_at(user_hash, Instant::now())
    }

    #[must_use]
    pub fn is_hash_banned_at(&self, user_hash: &[u8; 16], now: Instant) -> bool {
        self.inner.lock().active(BanKey::Peer(*user_hash), now)
    }

    /// Whether the client identified by `ip` and/or `user_hash` is banned by
    /// either key, mirroring `IsBannedClient(const CUpDownClient*)` (hash OR IP).
    #[must_use]
    pub fn is_banned(&self, ip: Option<Ipv4Addr>, user_hash: Option<&[u8; 16]>) -> bool {
        self.is_banned_at(ip, user_hash, Instant::now())
    }

    #[must_use]
    pub fn is_banned_at(
        &self,
        ip: Option<Ipv4Addr>,
        user_hash: Option<&[u8; 16]>,
        now: Instant,
    ) -> bool {
        let index = self.inner.lock();
        BanKeys::new(ip, user_hash.copied())
            .targets()
            .any(|key| index.active(key, now))
    }

    /// Lift any ban on `ip` and/or `user_hash` (the manual `UnBan` path).
    pub fn unban(&self, ip: Option<Ipv4Addr>, user_hash: Option<&[u8; 16]>) {
        let mut index = self.inner.lock();
        for key in BanKeys::new(ip, user_hash.copied()).targets() {
            index.remove(key);
        }
    }

    /// Drop every expired entry from both maps. Lookups already treat expired
    /// entries as not-banned (matching the master's tick comparison), so this is
    /// only a memory reclaim; it can be called periodically.
    pub fn prune_expired(&self, now: Instant) {
        self.inner.lock().prune_expired(now);
    }

    /// Return the number of entries physically retained by each ban index.
    #[must_use]
    pub fn retained_entry_counts(&self) -> BanStoreRetainedCounts {
        let index = self.inner.lock();
        BanStoreRetainedCounts {
            ip: index.address_count,
            user_hash: index.entries.len() - index.address_count,
        }
    }

    /// Upload rows may disappear as a result of this operation. An old
    /// row ID never grants authority over a subsequent placement.
    pub(crate) fn operator(
        &self,
        live: Option<BanKeys>,
        origin: BanOrigin,
        row: Option<Uuid>,
        scope: BanScope,
        ban: bool,
        now: Instant,
    ) -> anyhow::Result<Option<(BanKeys, BanOutcome)>> {
        let mut index = self.inner.lock();
        let original = match live {
            Some(keys) => keys,
            None if !ban => {
                let Some(keys) = row.and_then(|id| index.uploads.get(&id).copied()) else {
                    return Ok(None);
                };
                keys
            }
            None => return Ok(None),
        };
        let mut keys = original.select(scope)?;
        if live.is_none() {
            let owns = |key| {
                index.entries.get(&key).is_some_and(|entry| {
                    entry.upload == row && entry.origin == origin && entry.until > now
                })
            };
            keys.ip = keys.ip.filter(|ip| owns(BanKey::Ipv4(*ip)));
            keys.peer = keys.peer.filter(|peer| owns(BanKey::Peer(*peer)));
            if keys.ip.is_none() && keys.peer.is_none() {
                return Ok(None);
            }
        }
        let mut changed = false;
        if ban {
            index.place(keys, origin, row.map(|id| (id, original)), now);
            changed = true;
        } else {
            for key in keys.targets() {
                changed |= index.remove(key).is_some_and(|entry| entry.until > now);
            }
        }
        let banned = original.targets().any(|key| index.active(key, now));
        Ok(Some((
            keys,
            BanOutcome {
                scope: keys.scope(),
                banned,
                changed,
                retired_uploads: 0,
            },
        )))
    }

    /// Examine at most one bounded page, including expired records awaiting
    /// reclamation. A page with a continuation can contain no active bans.
    pub fn page(&self, after: Option<Uuid>, limit: usize) -> anyhow::Result<ClientBanPage> {
        use std::ops::Bound::{Excluded, Unbounded};
        anyhow::ensure!(
            (1..=100).contains(&limit),
            "ban page limit must be 1 to 100"
        );
        let index = self.inner.lock();
        let now = Instant::now();
        let mut rows = index
            .by_id
            .range((after.map_or(Unbounded, Excluded), Unbounded));
        let mut entries = Vec::with_capacity(limit);
        let mut last = None;
        for (&id, &key) in rows.by_ref().take(limit) {
            last = Some(id);
            let placement = index.entries[&key];
            if placement.until > now {
                let remaining = placement.until.duration_since(now);
                entries.push(ClientBan {
                    id,
                    key,
                    origin: placement.origin,
                    expires_in_seconds: remaining.as_secs()
                        + u64::from(remaining.subsec_nanos() != 0),
                });
            }
        }
        Ok(ClientBanPage {
            entries,
            next_after: if rows.next().is_some() { last } else { None },
        })
    }

    /// A refreshed ban has a different ID even for the same address.
    pub fn revoke(&self, id: Uuid) -> Option<BanKey> {
        let mut index = self.inner.lock();
        let key = *index.by_id.get(&id)?;
        let entry = index.remove(key)?;
        (entry.until > Instant::now()).then_some(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH_A: [u8; 16] = [1u8; 16];
    const HASH_B: [u8; 16] = [2u8; 16];

    #[test]
    fn ip_ban_is_active_then_expires_after_ttl() {
        let store = BanStore::new();
        let start = Instant::now();
        let ip = Ipv4Addr::new(203, 0, 113, 7);
        store.ban_at(Some(ip), None, start);

        assert!(store.is_ip_banned_at(ip, start + Duration::from_secs(1)));
        // Just before the 4h TTL: still banned.
        assert!(store.is_ip_banned_at(ip, start + CLIENT_BAN_TIME - Duration::from_secs(1)));
        // After the 4h TTL: no longer banned.
        assert!(!store.is_ip_banned_at(ip, start + CLIENT_BAN_TIME + Duration::from_secs(1)));
    }

    #[test]
    fn hash_ban_is_active_then_expires_after_ttl() {
        let store = BanStore::new();
        let start = Instant::now();
        store.ban_at(None, Some(HASH_A), start);

        assert!(store.is_hash_banned_at(&HASH_A, start));
        assert!(!store.is_hash_banned_at(&HASH_B, start));
        assert!(
            !store.is_hash_banned_at(&HASH_A, start + CLIENT_BAN_TIME + Duration::from_secs(1))
        );
    }

    #[test]
    fn is_banned_matches_either_key() {
        let store = BanStore::new();
        let start = Instant::now();
        let ip = Ipv4Addr::new(198, 51, 100, 4);
        store.ban_at(Some(ip), Some(HASH_A), start);

        // Banned by IP even with an unknown hash.
        assert!(store.is_banned_at(Some(ip), Some(&HASH_B), start));
        // Banned by hash even from a different IP.
        let other_ip = Ipv4Addr::new(198, 51, 100, 9);
        assert!(store.is_banned_at(Some(other_ip), Some(&HASH_A), start));
        // Unrelated client is not banned.
        assert!(!store.is_banned_at(Some(other_ip), Some(&HASH_B), start));
    }

    #[test]
    fn zero_keys_are_ignored() {
        let store = BanStore::new();
        let start = Instant::now();
        store.ban_at(Some(Ipv4Addr::UNSPECIFIED), Some([0u8; 16]), start);
        assert!(!store.is_ip_banned_at(Ipv4Addr::UNSPECIFIED, start));
        assert!(!store.is_hash_banned_at(&[0u8; 16], start));
    }

    #[test]
    fn unban_lifts_an_active_ban() {
        let store = BanStore::new();
        let start = Instant::now();
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        store.ban_at(Some(ip), Some(HASH_A), start);
        store.unban(Some(ip), Some(&HASH_A));
        assert!(!store.is_banned_at(Some(ip), Some(&HASH_A), start));
    }

    #[test]
    fn offline_operator_bans_reclaim_expired_placements_without_a_network_timer() {
        let bans = BanStore::new();
        let start = Instant::now();
        for batch in 0..4 {
            let now = start + CLIENT_BAN_TIME * batch;
            for i in 0..8_u8 {
                let ip = Ipv4Addr::new(192, 0, batch as u8, i + 1);
                let keys = BanKeys::new(Some(ip), None);
                bans.operator(
                    Some(keys),
                    BanOrigin::DownloadSource,
                    None,
                    BanScope::Ipv4,
                    true,
                    now,
                )
                .unwrap()
                .unwrap();
            }
            let index = bans.inner.lock();
            assert_eq!(index.entries.len(), 8);
            assert_eq!(index.by_id.len(), 8);
            assert_eq!(index.address_count, 8);
            assert!(index.uploads.is_empty());
        }
    }

    #[test]
    fn prune_expired_reclaims_only_expired_entries() {
        let store = BanStore::new();
        let start = Instant::now();
        let expired_ip = Ipv4Addr::new(192, 0, 2, 2);
        store.ban_at(Some(expired_ip), Some(HASH_A), start);
        let later = start + CLIENT_BAN_TIME - Duration::from_secs(10);
        let fresh_ip = Ipv4Addr::new(192, 0, 2, 3);
        store.ban_at(Some(fresh_ip), Some(HASH_B), later);
        assert_eq!(
            store.retained_entry_counts(),
            BanStoreRetainedCounts {
                ip: 2,
                user_hash: 2,
            }
        );

        let prune_at = start + CLIENT_BAN_TIME + Duration::from_secs(1);
        store.prune_expired(prune_at);

        assert_eq!(
            store.retained_entry_counts(),
            BanStoreRetainedCounts {
                ip: 1,
                user_hash: 1,
            }
        );
        {
            let index = store.inner.lock();
            assert_eq!(index.by_id.len(), 2);
            assert!(!index.entries.contains_key(&BanKey::Ipv4(expired_ip)));
            assert!(!index.entries.contains_key(&BanKey::Peer(HASH_A)));
            for key in [BanKey::Ipv4(fresh_ip), BanKey::Peer(HASH_B)] {
                assert_eq!(index.by_id.get(&index.entries[&key].id), Some(&key));
            }
        }
        assert!(store.is_banned_at(Some(fresh_ip), Some(&HASH_B), prune_at));
    }
}
