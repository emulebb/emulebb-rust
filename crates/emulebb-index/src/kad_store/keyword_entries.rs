//! Ordered keyword buckets and their global capacity and expiry index.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    time::Duration,
};

use chrono::{DateTime, Utc};
use emulebb_kad_proto::NodeId;

use super::keyword::{KeywordPublishKey, StoredKeywordPublish, ttl_expired};

type Position = u64;
type BucketKey = ([u8; 16], Position);

#[derive(Debug, Clone, Default)]
pub(super) struct KeywordEntries {
    // WHY: Target ranges bound search to one bucket. Insertion positions preserve
    // page order on refresh and break ties when evicting equally old entries.
    buckets: BTreeMap<BucketKey, StoredKeywordPublish>,
    positions: HashMap<KeywordPublishKey, Position>,
    by_age: BTreeSet<(DateTime<Utc>, Position, [u8; 16])>,
    next_position: Position,
}

impl KeywordEntries {
    pub(super) fn target(&self, target: NodeId) -> impl Iterator<Item = &StoredKeywordPublish> {
        self.buckets
            .range((target.0, Position::MIN)..=(target.0, Position::MAX))
            .map(|(_, entry)| entry)
    }

    pub(super) fn in_insertion_order(&self) -> impl Iterator<Item = &StoredKeywordPublish> {
        let mut entries = self.buckets.iter().collect::<Vec<_>>();
        entries.sort_unstable_by_key(|((_, position), _)| *position);
        entries.into_iter().map(|(_, entry)| entry)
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

    pub(super) fn upsert(
        &mut self,
        capacity: usize,
        entry: StoredKeywordPublish,
    ) -> Option<KeywordPublishKey> {
        let key = entry.key();
        let target = entry.target.0;
        let observed_at = entry.observed_at;
        if let Some(&position) = self.positions.get(&key) {
            let previous = self.buckets.insert((target, position), entry).unwrap();
            self.by_age
                .remove(&(previous.observed_at, position, target));
            self.by_age.insert((observed_at, position, target));
            return None;
        }

        let evicted = if self.len() >= capacity {
            self.remove_oldest()
        } else {
            None
        };
        let position = self.next_position;
        self.next_position += 1;
        self.buckets.insert((target, position), entry);
        self.positions.insert(key, position);
        self.by_age.insert((observed_at, position, target));
        evicted
    }

    pub(super) fn purge_expired(
        &mut self,
        ttl: Duration,
        now: DateTime<Utc>,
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
        Some(key)
    }
}
