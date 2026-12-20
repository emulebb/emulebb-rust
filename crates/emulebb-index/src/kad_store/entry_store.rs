//! Target ranges, insertion order and expiry shared by source and notes publishes.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Bound::{Excluded, Unbounded},
    time::Duration,
};

use emulebb_kad_proto::NodeId;
use time::OffsetDateTime;

pub(super) trait FilePublish {
    fn observed_at(&self) -> OffsetDateTime;
    fn target(&self) -> NodeId;
    /// Compare publisher identities within the same file.
    fn replaces(&self, previous: &Self) -> bool;
}

type BucketKey = ([u8; 16], u64);

#[derive(Debug, Clone)]
pub(super) struct FileEntries<T> {
    buckets: BTreeMap<BucketKey, T>,
    by_position: BTreeMap<u64, [u8; 16]>,
    by_age: BTreeSet<(OffsetDateTime, u64)>,
}

impl<T: FilePublish> FileEntries<T> {
    pub(super) fn new() -> Self {
        Self {
            buckets: BTreeMap::new(),
            by_position: BTreeMap::new(),
            by_age: BTreeSet::new(),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.buckets.len()
    }

    pub(super) fn target(&self, target: NodeId) -> impl DoubleEndedIterator<Item = (u64, &T)> {
        self.buckets
            .range((target.0, u64::MIN)..=(target.0, u64::MAX))
            .map(|(&(_, position), entry)| (position, entry))
    }

    /// Walk global insertion order even when a page boundary has been removed.
    pub(super) fn after(
        &self,
        cursor: Option<u64>,
        before: u64,
    ) -> impl Iterator<Item = (u64, &T)> {
        self.by_position
            .range((cursor.map_or(Unbounded, Excluded), Unbounded))
            .take_while(move |&(&position, _)| position < before)
            .map(|(&position, &target)| (position, &self.buckets[&(target, position)]))
    }

    /// Return the stock load computed from the pre-admission target count.
    pub(super) fn upsert(
        &mut self,
        position: u64,
        per_file_capacity: usize,
        capacity: usize,
        entry: T,
        on_change: impl FnOnce(Option<&T>, &T),
    ) -> u8 {
        let target = entry.target();
        let mut count = 0;
        let mut oldest = None;
        let mut refresh = None;
        for (key, previous) in self.target(target) {
            oldest.get_or_insert(key);
            if refresh.is_none() && entry.replaces(previous) {
                refresh = Some(key);
            }
            count += 1;
        }
        let load = if count == 0 {
            1
        } else {
            (count * 100 / per_file_capacity.max(1)) as u8
        };
        if let Some(key) = refresh {
            let existing = self.buckets.get_mut(&(target.0, key)).unwrap();
            on_change(Some(existing), &entry);
            self.by_age.remove(&(existing.observed_at(), key));
            self.by_age.insert((entry.observed_at(), key));
            *existing = entry;
            return load;
        }

        // WHY: Stock recycles only once the target already exceeds its cap.
        // Global pressure must never displace a different file.
        let previous = if count > per_file_capacity {
            Some(self.remove(oldest.unwrap()))
        } else if self.len() >= capacity {
            return 100;
        } else {
            None
        };
        on_change(previous.as_ref(), &entry);
        self.by_age.insert((entry.observed_at(), position));
        self.by_position.insert(position, target.0);
        self.buckets.insert((target.0, position), entry);
        if previous.is_some() { 100 } else { load }
    }

    pub(super) fn purge_expired(
        &mut self,
        ttl: Duration,
        now: OffsetDateTime,
        mut on_expired: impl FnMut(&T),
    ) {
        // WHY: Refresh and restore can invert observation order. Visit only due
        // entries, but emit their journal deletions in original insertion order.
        let mut expired: Vec<_> = self
            .by_age
            .iter()
            .take_while(|&&(observed_at, _)| observed_at + ttl <= now)
            .map(|&(_, position)| position)
            .collect();
        expired.sort_unstable();
        for position in expired {
            on_expired(&self.remove(position));
        }
    }

    fn remove(&mut self, position: u64) -> T {
        let target = self.by_position.remove(&position).unwrap();
        let entry = self.buckets.remove(&(target, position)).unwrap();
        self.by_age.remove(&(entry.observed_at(), position));
        entry
    }
}
