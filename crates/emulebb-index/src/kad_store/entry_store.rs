//! Storage primitives shared by the source and notes publish stores.

use std::time::Duration;

use chrono::{DateTime, Utc};
use emulebb_kad_proto::NodeId;

pub(super) trait TimedEntry {
    fn observed_at(&self) -> DateTime<Utc>;
}

pub(super) trait TargetedEntry {
    fn target(&self) -> NodeId;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AdmissionDisposition {
    Inserted,
    Refreshed,
    Recycled,
    RejectedGlobalCapacity,
}

impl AdmissionDisposition {
    pub(super) fn publish_load(self, accepted_load: u8) -> u8 {
        match self {
            Self::RejectedGlobalCapacity => 100,
            Self::Inserted | Self::Refreshed | Self::Recycled => accepted_load,
        }
    }
}

pub(super) fn purge_expired<T>(
    entries: &mut Vec<T>,
    ttl: Duration,
    now: DateTime<Utc>,
    mut on_expired: impl FnMut(&T),
) where
    T: TimedEntry,
{
    entries.retain(|entry| {
        if entry.observed_at() + ttl > now {
            return true;
        }
        on_expired(entry);
        false
    });
}

pub(super) fn oldest_target_entry_index<T>(entries: &[T], target: NodeId) -> Option<usize>
where
    T: TargetedEntry,
{
    entries
        .iter()
        .position(|candidate| candidate.target() == target)
}
