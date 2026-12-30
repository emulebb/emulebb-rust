//! Bounded views over currently advertised deadlines. A clock has exactly
//! one key per file, including during retries, withdrawal and replacement.

use super::{Duration, elapsed_since_publish};
use std::collections::BTreeSet;
use std::ops::Bound::{Excluded, Included};

pub(super) type Id = [u8; 16];
pub(super) type Key = (i64, Id);
// Real deadlines always add a positive interval to a signed clock.
pub(super) const FIRST: i64 = i64::MIN;
pub(super) const ABSENT: i64 = i64::MAX;
const FIRST_TURN: u8 = 10;
const END_FIRST: Key = (FIRST, [255; 16]);

#[derive(Debug, Clone, Copy)]
pub(super) struct Deadlines {
    pub source: i64,
    pub keyword: i64,
    pub notes: i64,
}

impl Default for Deadlines {
    fn default() -> Self {
        Self {
            source: ABSENT,
            keyword: ABSENT,
            notes: ABSENT,
        }
    }
}

#[derive(Debug)]
pub(super) struct Order {
    entries: BTreeSet<Key>,
    first: usize,
    overdue: usize,
    counted_through: Key,
    first_cursor: Key,
    refresh_cursor: Key,
    since_first: u8,
}

impl Default for Order {
    fn default() -> Self {
        Self {
            entries: BTreeSet::new(),
            first: 0,
            overdue: 0,
            counted_through: END_FIRST,
            first_cursor: END_FIRST,
            refresh_cursor: END_FIRST,
            since_first: 0,
        }
    }
}

impl Order {
    pub fn set(&mut self, id: Id, current: &mut i64, next: i64) {
        if *current == next {
            return;
        }
        let previous = (*current, id);
        if *current != ABSENT && self.entries.remove(&previous) {
            self.first -= usize::from(*current == FIRST);
            self.overdue -= usize::from(*current != FIRST && previous <= self.counted_through);
        }
        *current = next;
        if next != ABSENT && self.entries.insert((next, id)) {
            self.first += usize::from(next == FIRST);
            self.overdue += usize::from(next != FIRST && (next, id) <= self.counted_through);
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn any_refresh(&self, now: i64) -> bool {
        self.entries
            .range((Excluded(END_FIRST), Included((now, [255; 16]))))
            .next()
            .is_some()
    }

    // Advance a high-water mark without moving clocks between containers.
    // A simultaneous expiry of the entire library must not stall one tick.
    pub fn counts(&mut self, now: i64) -> (usize, usize, Duration, bool) {
        let through = (now, [255; 16]);
        if through > self.counted_through {
            let mut keys = self
                .entries
                .range((Excluded(self.counted_through), Included(through)));
            for &key in keys
                .by_ref()
                .take(4 * crate::KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET)
            {
                self.counted_through = key;
                self.overdue += 1;
            }
            if keys.next().is_none() {
                self.counted_through = through;
            }
        }
        let oldest = self
            .entries
            .range((Excluded(END_FIRST), Included(through)))
            .next()
            .map_or(Duration::ZERO, |&(due, _)| elapsed_since_publish(now, due));
        (
            self.first,
            self.overdue,
            oldest,
            self.counted_through == through,
        )
    }

    // aMule #2632: only successful *starts* consume a turn. A busy gate
    // leaves the reserved start available, even when no new files were due.
    pub fn started(&mut self, first: bool) {
        self.since_first = next_turn(self.since_first, first);
    }

    pub fn since_first(&self) -> u8 {
        self.since_first
    }

    pub fn window(&mut self, now: i64, budget: usize) -> Vec<Key> {
        if budget == 0 || self.entries.first().is_none_or(|key| key.0 > now) {
            return Vec::new();
        }
        let end = (now, [255; 16]);
        let mut keys: Vec<Key> = Vec::with_capacity(self.len().min(budget.saturating_mul(2)));
        // Always offer the oldest refresh. Keep a rolling suffix as well:
        // permanently unavailable parts or rows awaiting revalidation cannot
        // obscure the rest of the library.
        keys.extend(
            self.entries
                .range((Excluded(END_FIRST), Included(end)))
                .take(budget.div_ceil(2)),
        );
        if let Some(&last) = keys.last() {
            self.refresh_cursor = self.refresh_cursor.clamp(last, end);
            let offset = keys.len();
            keys.extend(
                self.entries
                    .range((Excluded(self.refresh_cursor), Included(end)))
                    .chain(
                        self.entries
                            .range((Excluded(last), Included(self.refresh_cursor))),
                    )
                    .take(budget - offset),
            );
            self.refresh_cursor = *keys.last().expect("oldest refresh present");
        }
        if self.first != 0 {
            keys.extend(
                self.entries
                    .range((Excluded(self.first_cursor), Included(END_FIRST)))
                    .chain(self.entries.range(..=self.first_cursor))
                    .take(budget),
            );
            self.first_cursor = *keys.last().expect("first publication present");
        }
        keys
    }
}

fn next_turn(previous: u8, first: bool) -> u8 {
    if first {
        0
    } else {
        (previous + 1).min(FIRST_TURN - 1)
    }
}

/// Plan multiple starts in one tick without spending a turn at selection.
pub(super) fn turns<T>(
    mut since_first: u8,
    first: Vec<T>,
    refresh: Vec<T>,
) -> impl Iterator<Item = T> {
    let mut first = first.into_iter();
    let mut refresh = refresh.into_iter();
    std::iter::from_fn(move || {
        let new = refresh.len() == 0 || (since_first + 1 == FIRST_TURN && first.len() != 0);
        since_first = next_turn(since_first, new);
        if new { first.next() } else { refresh.next() }
    })
}
