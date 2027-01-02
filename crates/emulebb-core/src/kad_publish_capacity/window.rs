//! Count distinct file hashes per lane without retaining a second catalog.
//! A file belongs to the cohort of its first admission in this interval.
//! Repeated publications and other terms for the same file cannot move it.
use super::{Ed2kHash, Kind, MAX_IDENTITIES, SOURCE_SECONDS};
use std::collections::{HashMap, hash_map::Entry};
use std::time::{Duration, Instant};

// Each lane uses three bits in the one byte already kept per tracked hash.
const ADMITTED: u8 = 1;
const REFRESH: u8 = 2;
const ACKNOWLEDGED: u8 = 4;

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Lane {
    pub attempted: usize,
    pub acknowledged: usize,
    pub refresh_attempted: usize,
    pub refresh_acknowledged: usize,
}

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Counts {
    pub source: Lane,
    pub keyword: Lane,
    pub truncated: bool,
}

impl Counts {
    fn lane(&mut self, kind: Kind) -> Option<(&mut Lane, u8)> {
        match kind {
            Kind::Source => Some((&mut self.source, 0)),
            Kind::Keyword => Some((&mut self.keyword, 3)),
            Kind::Notes => None,
        }
    }
}

#[derive(Debug)]
pub(super) struct Completed {
    pub index: u64,
    pub skipped: u64,
    pub counts: Counts,
}

impl Completed {
    pub(super) fn log(self) {
        let Counts {
            source,
            keyword,
            truncated,
        } = self.counts;
        // Keep this aggregate independent of the sampling interval and omit
        // file identities. The REST log and retained JSON log share the event.
        tracing::info!(
            target: "emulebb_core::kad_publish_capacity",
            window_seconds = SOURCE_SECONDS,
            window_index = self.index,
            skipped_windows = self.skipped,
            counts_truncated = truncated,
            source_attempted = source.attempted,
            source_acknowledged = source.acknowledged,
            source_refresh_attempted = source.refresh_attempted,
            source_refresh_acknowledged = source.refresh_acknowledged,
            keyword_attempted = keyword.attempted,
            keyword_acknowledged = keyword.acknowledged,
            keyword_refresh_attempted = keyword.refresh_attempted,
            keyword_refresh_acknowledged = keyword.refresh_acknowledged,
            "Kad publication window completed"
        );
    }
}

#[derive(Debug)]
pub(super) struct Window {
    pub start: Instant,
    pub counts: Counts,
    index: u64,
    files: HashMap<[u8; 16], u8>,
}

impl Window {
    pub(super) fn new(start: Instant) -> Self {
        Self {
            start,
            counts: Counts::default(),
            index: 1,
            files: HashMap::new(),
        }
    }

    /// Close at the monotonic boundary, even if the scheduler wakes late.
    /// A suspended process records the old interval once and skips empty ones.
    pub(super) fn advance(&mut self, now: Instant) -> Option<Completed> {
        let seconds = now.saturating_duration_since(self.start).as_secs();
        let periods = seconds / SOURCE_SECONDS as u64;
        if periods == 0 {
            return None;
        }
        let completed = Completed {
            index: self.index,
            skipped: periods - 1,
            counts: std::mem::take(&mut self.counts),
        };
        self.start += Duration::from_secs(periods * SOURCE_SECONDS as u64);
        self.index += periods;
        self.files = HashMap::new();
        Some(completed)
    }

    pub(super) fn admit(&mut self, kind: Kind, hash: Ed2kHash, refresh: bool) {
        let Some((lane, shift)) = self.counts.lane(kind) else {
            return;
        };
        let full = self.files.len() >= MAX_IDENTITIES;
        let flags = match self.files.entry(hash.0) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(_) if full => {
                self.counts.truncated = true;
                return;
            }
            Entry::Vacant(entry) => entry.insert(0),
        };
        if *flags & (ADMITTED << shift) == 0 {
            *flags |= ADMITTED << shift;
            lane.attempted += 1;
            if refresh {
                *flags |= REFRESH << shift;
                lane.refresh_attempted += 1;
            }
        }
    }

    pub(super) fn acknowledge(&mut self, kind: Kind, hash: Ed2kHash) {
        let Some(flags) = self.files.get_mut(&hash.0) else {
            return;
        };
        let Some((lane, shift)) = self.counts.lane(kind) else {
            return;
        };
        let state = *flags >> shift;
        if state & (ADMITTED | ACKNOWLEDGED) == ADMITTED {
            *flags |= ACKNOWLEDGED << shift;
            lane.acknowledged += 1;
            if state & REFRESH != 0 {
                lane.refresh_acknowledged += 1;
            }
        }
    }
}
