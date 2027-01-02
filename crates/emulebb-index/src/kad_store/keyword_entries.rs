//! Ordered keyword buckets and their global capacity and expiry index.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ops::Bound::{Excluded, Unbounded},
    time::Duration,
};

use emulebb_kad_proto::NodeId;
use time::OffsetDateTime;

use super::keyword::{KeywordPublishKey, StoredKeywordPublish, ttl_expired};

type Position = u64;
type BucketKey = ([u8; 16], Position);

#[derive(Debug, Clone, Default)]
pub(super) struct KeywordEntries {
    // WHY: Target ranges bound search to one bucket. Insertion positions preserve
    // page order on refresh and break ties when evicting equally old entries.
    buckets: BTreeMap<BucketKey, StoredKeywordPublish>,
    positions: HashMap<KeywordPublishKey, Position>,
    by_position: BTreeMap<Position, [u8; 16]>,
    by_age: BTreeSet<(OffsetDateTime, Position, [u8; 16])>,
    next_position: Position,
}

impl KeywordEntries {
    pub(super) fn target(&self, target: NodeId) -> impl Iterator<Item = &StoredKeywordPublish> {
        self.buckets
            .range((target.0, Position::MIN)..=(target.0, Position::MAX))
            .map(|(_, entry)| entry)
    }

    pub(super) fn in_insertion_order(&self) -> impl Iterator<Item = &StoredKeywordPublish> {
        self.after(None, self.next_position).map(|(_, entry)| entry)
    }

    pub(super) fn after(
        &self,
        cursor: Option<Position>,
        before: Position,
    ) -> impl Iterator<Item = (Position, &StoredKeywordPublish)> {
        self.by_position
            .range((cursor.map_or(Unbounded, Excluded), Excluded(before)))
            .map(|(&position, &target)| (position, &self.buckets[&(target, position)]))
    }

    pub(super) fn next_position(&self) -> Position {
        self.next_position
    }

    pub(super) fn len(&self) -> usize {
        self.buckets.len()
    }

    pub(super) fn contains(&self, key: &KeywordPublishKey) -> bool {
        self.positions.contains_key(key)
    }

    pub(super) fn get(&self, key: KeywordPublishKey) -> Option<&StoredKeywordPublish> {
        let position = self.positions.get(&key)?;
        self.buckets.get(&(key.0.0, *position))
    }

    /// Only recovery can replace an older row to fit a smaller cache.
    /// SQLite orders whole seconds, so recovered vote times can be out of
    /// order. Retain insertion order as the tie-breaker for equal times.
    pub(super) fn restore(
        &mut self,
        capacity: usize,
        entry: StoredKeywordPublish,
        remove: impl FnOnce(KeywordPublishKey),
    ) -> bool {
        if self.len() >= capacity && !self.contains(&entry.key()) {
            if self
                .by_age
                .first()
                .is_none_or(|(oldest, ..)| entry.observed_at < *oldest)
            {
                return false;
            }
            if let Some(evicted) = self.remove_oldest() {
                remove(evicted);
            }
        }
        self.upsert(entry);
        true
    }

    pub(super) fn upsert(&mut self, entry: StoredKeywordPublish) {
        let key = entry.key();
        let target = entry.target.0;
        let observed_at = entry.observed_at;
        if let Some(&position) = self.positions.get(&key) {
            let current = self.buckets.get_mut(&(target, position)).unwrap();
            // The publisher tracker also ignores stale refreshes. Keep the
            // row and its expiry index in step across a backward clock jump.
            if observed_at < current.observed_at {
                return;
            }
            if observed_at != current.observed_at {
                self.by_age.remove(&(current.observed_at, position, target));
                self.by_age.insert((observed_at, position, target));
            }
            *current = entry;
            return;
        }

        let position = self.next_position;
        self.next_position += 1;
        self.buckets.insert((target, position), entry);
        self.positions.insert(key, position);
        self.by_position.insert(position, target);
        self.by_age.insert((observed_at, position, target));
    }

    pub(super) fn purge_expired(
        &mut self,
        ttl: Duration,
        now: OffsetDateTime,
        mut on_remove: impl FnMut(KeywordPublishKey),
    ) {
        while let Some((observed_at, _, _)) = self.by_age.first() {
            if !ttl_expired(*observed_at, ttl, now) {
                break;
            }
            on_remove(self.remove_oldest().unwrap());
        }
    }

    fn remove_oldest(&mut self) -> Option<KeywordPublishKey> {
        let (_, position, target) = self.by_age.pop_first()?;
        let entry = self.buckets.remove(&(target, position)).unwrap();
        let key = entry.key();
        self.positions.remove(&key);
        self.by_position.remove(&position);
        Some(key)
    }
}
