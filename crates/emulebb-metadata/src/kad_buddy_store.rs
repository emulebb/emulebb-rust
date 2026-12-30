//! Bounded, advisory history of our own previously authorized Buddy links.
//! This is separate from the routing table and never grants a socket or lease.
use crate::{MetadataStore, sql_value::unsigned};
use anyhow::{Result, ensure};
use rusqlite::params;
use sha2::{Digest, Sha256};
use std::net::{Ipv4Addr, SocketAddrV4};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KadBuddyCandidate {
    pub route_key: [u8; 32],
    pub endpoint: SocketAddrV4,
    pub tcp_port: u16,
    pub client_hash: [u8; 16],
    pub verified_at_s: i64,
    pub retry_at_s: i64,
    pub unanswered: u8,
}

impl KadBuddyCandidate {
    pub const CAPACITY: usize = 16;
    pub const MAX_UNANSWERED: u8 = 3;

    /// Scope a hint to one local identity and egress without storing the
    /// local addresses, user hash or interface name in the candidate table.
    #[must_use]
    pub fn route_key(
        own_id: &[u8; 16],
        own_hash: &[u8; 16],
        bind: Ipv4Addr,
        public: Ipv4Addr,
        route: &[u8],
        adapter: &str,
    ) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"kad-buddy-route-v1")
            .chain_update(own_id)
            .chain_update(own_hash)
            .chain_update(bind.octets())
            .chain_update(public.octets())
            .chain_update((route.len() as u64).to_be_bytes())
            .chain_update(route)
            .chain_update(adapter.as_bytes())
            .finalize()
            .into()
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.client_hash != [0; 16]
                && self.tcp_port != 0
                && self.endpoint.port() != 0
                && emulebb_settings::product::is_public_ipv4_range_only(
                    &(*self.endpoint.ip()).into()
                )
                && self.verified_at_s >= 0
                && self.retry_at_s >= 0
                && self.unanswered < Self::MAX_UNANSWERED,
            "invalid Kad Buddy candidate"
        );
        Ok(())
    }
}

impl MetadataStore {
    pub fn load_kad_buddy_candidates(&self) -> Result<Vec<KadBuddyCandidate>> {
        let conn = self.connection()?;
        let mut statement = conn.prepare(
            "SELECT route_key,ip,udp_port,tcp_port,client_hash,
            verified_at_s,retry_at_s,unanswered FROM kad_buddy_candidates ORDER BY slot LIMIT ?1",
        )?;
        let mut rows = statement.query([i64::try_from(KadBuddyCandidate::CAPACITY + 1)?])?;
        let mut candidates = Vec::with_capacity(KadBuddyCandidate::CAPACITY);
        while let Some(row) = rows.next()? {
            ensure!(
                candidates.len() < KadBuddyCandidate::CAPACITY,
                "too many Kad Buddy candidates"
            );
            let candidate = KadBuddyCandidate {
                route_key: row.get_ref(0)?.as_blob()?.try_into()?,
                endpoint: SocketAddrV4::new(
                    Ipv4Addr::from(unsigned::<u32>(row, 1)?),
                    unsigned(row, 2)?,
                ),
                tcp_port: unsigned(row, 3)?,
                client_hash: row.get_ref(4)?.as_blob()?.try_into()?,
                verified_at_s: row.get(5)?,
                retry_at_s: row.get(6)?,
                unanswered: unsigned(row, 7)?,
            };
            candidate.validate()?;
            candidates.push(candidate);
        }
        Ok(candidates)
    }

    /// Replace the small, newest-first checkpoint atomically. Unique IP and
    /// client hash constraints also reject an inconsistent caller snapshot.
    pub fn replace_kad_buddy_candidates(&self, candidates: &[KadBuddyCandidate]) -> Result<()> {
        ensure!(
            candidates.len() <= KadBuddyCandidate::CAPACITY,
            "too many Kad Buddy candidates"
        );
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM kad_buddy_candidates", [])?;
        // Recheck inside this transaction so a delayed shutdown checkpoint
        // cannot restore rows after a committed opt-out.
        if !candidates.is_empty() && crate::app_settings_store::remembers_kad_buddies(&tx)? {
            let mut insert = tx.prepare("INSERT INTO kad_buddy_candidates
                (slot,route_key,ip,udp_port,tcp_port,client_hash,verified_at_s,retry_at_s,unanswered)
                VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)")?;
            for (slot, candidate) in candidates.iter().enumerate() {
                candidate.validate()?;
                insert.execute(params![
                    i64::try_from(slot)?,
                    candidate.route_key.as_slice(),
                    u32::from(*candidate.endpoint.ip()),
                    candidate.endpoint.port(),
                    candidate.tcp_port,
                    candidate.client_hash.as_slice(),
                    candidate.verified_at_s,
                    candidate.retry_at_s,
                    candidate.unanswered
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> KadBuddyCandidate {
        KadBuddyCandidate {
            route_key: [17; 32],
            endpoint: SocketAddrV4::new(Ipv4Addr::new(11, 2, 3, 4), 4672),
            tcp_port: 4662,
            client_hash: [9; 16],
            verified_at_s: 300,
            retry_at_s: 1500,
            unanswered: 1,
        }
    }

    #[test]
    fn opting_out_erases_hints_and_rejects_late_checkpoints_across_reopen() {
        use emulebb_settings::product::{PartialValue, SettingsEdit};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profile.db");
        let store = MetadataStore::open(&path).unwrap();
        store.replace_kad_buddy_candidates(&[fixture()]).unwrap();
        let original = store.load_app_settings().unwrap();
        let mut edit = SettingsEdit::default();
        edit.set.network.remember_kad_buddies = PartialValue::Set(false);
        let update = store
            .prepare_app_settings(original.revision, &edit, dir.path())
            .unwrap();

        // If clearing the rows fails, the preference must roll back with them.
        store
            .connection()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER deny_clear BEFORE DELETE ON kad_buddy_candidates
             BEGIN SELECT RAISE(ABORT, 'hold'); END;",
            )
            .unwrap();
        assert!(store.commit_app_settings(&update).is_err());
        assert_eq!(store.load_app_settings().unwrap(), original);
        assert_eq!(store.load_kad_buddy_candidates().unwrap(), [fixture()]);
        // Reopen without the connection-local fault. This also verifies
        // durable rollback before retrying the same settings revision.
        drop(update);
        drop(store);
        let store = MetadataStore::open(&path).unwrap();
        assert_eq!(store.load_app_settings().unwrap(), original);
        assert_eq!(store.load_kad_buddy_candidates().unwrap(), [fixture()]);
        store
            .compare_and_set_app_settings(original.revision, &edit, dir.path())
            .unwrap();
        assert!(store.load_kad_buddy_candidates().unwrap().is_empty());
        store.replace_kad_buddy_candidates(&[fixture()]).unwrap();
        drop(store);

        let store = MetadataStore::open(&path).unwrap();
        let saved = store.load_app_settings().unwrap();
        assert!(!saved.saved.network.remember_kad_buddies.value);
        assert!(store.load_kad_buddy_candidates().unwrap().is_empty());
        edit.set.network.remember_kad_buddies = PartialValue::Set(true);
        store
            .compare_and_set_app_settings(saved.revision, &edit, dir.path())
            .unwrap();
        store.replace_kad_buddy_candidates(&[fixture()]).unwrap();
        assert_eq!(store.load_kad_buddy_candidates().unwrap(), [fixture()]);
    }

    #[test]
    fn kad_buddy_candidates_are_bounded_atomic_and_reopen_without_a_live_lease() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profile.db");
        let store = MetadataStore::open(&path).unwrap();
        assert!(store.load_kad_buddy_candidates().unwrap().is_empty());
        let candidate = fixture();
        store.replace_kad_buddy_candidates(&[candidate]).unwrap();
        drop(store);
        let store = MetadataStore::open(&path).unwrap();
        assert_eq!(store.load_kad_buddy_candidates().unwrap(), [candidate]);
        let other = KadBuddyCandidate {
            endpoint: SocketAddrV4::new(Ipv4Addr::new(11, 2, 4, 5), 4673),
            client_hash: [10; 16],
            ..candidate
        };
        for invalid in [
            KadBuddyCandidate {
                client_hash: candidate.client_hash,
                ..other
            },
            KadBuddyCandidate {
                endpoint: candidate.endpoint,
                ..other
            },
            KadBuddyCandidate {
                endpoint: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4672),
                ..other
            },
            KadBuddyCandidate {
                unanswered: KadBuddyCandidate::MAX_UNANSWERED,
                ..other
            },
            KadBuddyCandidate {
                tcp_port: 0,
                ..other
            },
        ] {
            assert!(
                store
                    .replace_kad_buddy_candidates(&[candidate, invalid])
                    .is_err()
            );
            assert_eq!(store.load_kad_buddy_candidates().unwrap(), [candidate]);
        }
        assert!(
            store
                .replace_kad_buddy_candidates(&[candidate; KadBuddyCandidate::CAPACITY + 1])
                .is_err()
        );
        store
            .replace_kad_buddy_candidates(&[other, candidate])
            .unwrap();
        assert_eq!(
            store.load_kad_buddy_candidates().unwrap(),
            [other, candidate]
        );
        store.replace_kad_buddy_candidates(&[]).unwrap();
        assert!(store.load_kad_buddy_candidates().unwrap().is_empty());
    }
}
