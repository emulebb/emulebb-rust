//! Target ranges, insertion order and expiry shared by source and notes publishes.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Bound::{Excluded, Unbounded},
    time::Duration,
};

use emulebb_kad_proto::NodeId;
use emulebb_metadata::{MetadataKadPublishChange, MetadataKadPublishKey};
use time::OffsetDateTime;

use super::publish_journal::{MAX_PENDING_ROWS, PublishJournal};

/// Result of admitting a source or note to the local Kad index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KadFilePublishOutcome {
    /// Added a new publisher at the stock pre-insertion load.
    Inserted(u8),
    /// Updated an existing publisher in place at the current load.
    Refreshed(u8),
    /// Recycled the oldest slot for this file.
    Replaced,
    /// The store did not accept the publication.
    Refused,
}

impl KadFilePublishOutcome {
    /// Only accepted publications may produce a KADEMLIA2_PUBLISH_RES.
    #[must_use]
    pub fn reply_load(self) -> Option<u8> {
        match self {
            Self::Inserted(load) | Self::Refreshed(load) => Some(load),
            Self::Replaced => Some(100),
            Self::Refused => None,
        }
    }
}

pub(super) enum FileMatch {
    Refresh(u64),
    /// A second listener may use a spare slot, never recycle a live one.
    Additional {
        restored: bool,
    },
    Refuse,
}

pub(super) trait FilePublish: Sized {
    fn observed_at(&self) -> OffsetDateTime;
    fn target(&self) -> NodeId;
    /// Compare publisher identities within the same file.
    fn replaces(&self, previous: &Self) -> bool;

    /// A source can match more than one record behind a shared address.
    /// Notes retain the first matching publisher in insertion order.
    fn resolve_match(&self, _entries: &FileEntries<Self>, first: u64) -> FileMatch {
        FileMatch::Refresh(first)
    }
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

    pub(super) fn upsert(
        &mut self,
        next_position: &mut u64,
        per_file_capacity: usize,
        capacity: usize,
        entry: T,
        on_change: impl FnOnce(Option<&T>, &T),
    ) -> KadFilePublishOutcome {
        let target = entry.target();
        let mut count = 0;
        let mut oldest = None;
        let mut first_match = None;
        for (key, previous) in self.target(target) {
            oldest.get_or_insert(key);
            if first_match.is_none() && entry.replaces(previous) {
                first_match = Some(key);
            }
            count += 1;
        }
        let load = if count == 0 {
            1
        } else {
            (count * 100 / per_file_capacity.max(1)) as u8
        };
        if let Some(key) = first_match {
            match entry.resolve_match(self, key) {
                FileMatch::Refresh(key) => {
                    let existing = self.buckets.get_mut(&(target.0, key)).unwrap();
                    on_change(Some(existing), &entry);
                    self.by_age.remove(&(existing.observed_at(), key));
                    self.by_age.insert((entry.observed_at(), key));
                    *existing = entry;
                    return KadFilePublishOutcome::Refreshed(load);
                }
                FileMatch::Refuse => return KadFilePublishOutcome::Refused,
                FileMatch::Additional { restored } => {
                    // WHY: SQLite hydrates in observation order. A refreshed
                    // sibling may follow the last stock overflow slot on reload.
                    if count > per_file_capacity || (!restored && count == per_file_capacity) {
                        return KadFilePublishOutcome::Refused;
                    }
                }
            }
        }

        // WHY: Stock recycles only once this file exceeds its cap. A full
        // store must still allow that replacement, which reports load 100.
        let replace = count > per_file_capacity;
        if !replace && self.len() >= capacity {
            return KadFilePublishOutcome::Refused;
        }

        let position = *next_position;
        *next_position = position
            .checked_add(1)
            .expect("Kad publish position exhausted");
        let previous = replace.then(|| self.remove(oldest.unwrap()));
        on_change(previous.as_ref(), &entry);
        self.insert(position, entry);
        if replace {
            KadFilePublishOutcome::Replaced
        } else {
            KadFilePublishOutcome::Inserted(load)
        }
    }

    fn insert(&mut self, position: u64, entry: T) {
        let target = entry.target();
        self.by_age.insert((entry.observed_at(), position));
        self.by_position.insert(position, target.0);
        self.buckets.insert((target.0, position), entry);
    }

    pub(super) fn purge_expired(
        &mut self,
        ttl: Duration,
        now: OffsetDateTime,
        mut journal: Option<&mut PublishJournal>,
        key: fn(&T) -> MetadataKadPublishKey,
    ) {
        // One cutoff for the whole pass. A lifetime reaching beyond the start
        // of the representable interval cannot have expired any stored row.
        let Some(cutoff) = time::Duration::try_from(ttl)
            .ok()
            .and_then(|ttl| now.checked_sub(ttl))
        else {
            return;
        };
        // WHY: Refresh and restore can invert observation order. Visit only due
        // entries, but emit their journal deletions in original insertion order.
        let due = self
            .by_age
            .iter()
            .take_while(|&&(observed_at, _)| observed_at <= cutoff);
        let mut expired: Vec<_> = due
            .clone()
            .take(MAX_PENDING_ROWS + 1)
            .map(|&(_, p)| p)
            .collect();
        if expired.len() > MAX_PENDING_ROWS {
            // WHY: The journal would discard the entire batch on overflow.
            // Make that decision before sorting or materializing any deletions.
            if let Some(journal) = journal {
                journal.request_reconciliation();
            }
            if self.by_age.last().is_some_and(|&(last, _)| last <= cutoff) {
                self.buckets.clear();
                self.by_position.clear();
                self.by_age.clear();
            } else if due.count() >= self.len() - self.len() / 4 {
                // After a long pause, rebuilding a small survivor set avoids
                // three tree removals per expired row. Keep the cursor keys.
                self.by_position.clear();
                self.by_age.clear();
                for ((_, position), entry) in std::mem::take(&mut self.buckets) {
                    if entry.observed_at() > cutoff {
                        self.insert(position, entry);
                    }
                }
            } else {
                while let Some(&(observed_at, position)) = self.by_age.first()
                    && observed_at <= cutoff
                {
                    self.remove(position);
                }
            }
            return;
        }
        expired.sort_unstable();
        for position in expired {
            let entry = self.remove(position);
            if let Some(journal) = &mut journal {
                journal.record(|| Ok(MetadataKadPublishChange::Delete(key(&entry))));
            }
        }
    }

    fn remove(&mut self, position: u64) -> T {
        let target = self.by_position.remove(&position).unwrap();
        let entry = self.buckets.remove(&(target, position)).unwrap();
        self.by_age.remove(&(entry.observed_at(), position));
        entry
    }
}
