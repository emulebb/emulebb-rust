//! Decide how many clients may be offered service. Use admitted policy,
//! not recent payload throughput or queue pressure, so a quiet transfer or
//! a transient upload burst cannot oscillate the target.
use super::{MAX_SERVED, RELAY_WINDOW, SLOT_BYTES};
use crate::ed2k_transfer::Ed2kTransferRuntime;

/// One slot's existing 64 KiB window is at most 1/30 of 32 KiB/s over
/// the same minute. This sizes admissions, not an instantaneous wire rate.
/// The relay path keeps its independent per-slot and aggregate ceilings.
const UPLOAD_PER_SLOT: u64 = (SLOT_BYTES as u64 * 30).div_ceil(RELAY_WINDOW.as_secs());
/// The matched four-peer workload in #308 is the fallback when an internal
/// unmetered configuration provides no finite estimate of upload capacity.
const UNMETERED_SLOTS: usize = 4;

/// The constraint setting the target. Reachability and free listener slots
/// can still lower immediate availability without changing this policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum BuddyServingLimit {
    #[default]
    Disabled,
    Operator,
    HardCeiling,
    Connections,
    Upload,
    UploadUnspecified,
}

pub(super) struct ServingCapacity {
    pub(super) enabled: tokio_util::sync::CancellationToken,
    pub(super) slots: usize,
    pub(super) limiting_factor: BuddyServingLimit,
    pub(super) inbound_headroom: usize,
}

impl ServingCapacity {
    pub(super) fn current(transfers: &Ed2kTransferRuntime) -> Self {
        let policy = transfers.served_buddy_admission();
        let connections = policy.connections;
        let (slots, limiting_factor) =
            target(connections, policy.upload, usize::from(policy.max_slots));
        let inbound_headroom = if connections == 0 {
            usize::MAX
        } else {
            connections.saturating_sub(transfers.inbound_connection_count())
        };
        Self {
            enabled: policy.enabled,
            slots,
            limiting_factor,
            inbound_headroom,
        }
    }
}

fn target(connections: usize, upload: u64, operator: usize) -> (usize, BuddyServingLimit) {
    if operator == 0 {
        return (0, BuddyServingLimit::Disabled);
    }
    // Preserve the previous tenth-of-connections allowance. Zero is the
    // internal unlimited sentinel, independent of the upload setting.
    let by_connections = if connections == 0 {
        MAX_SERVED
    } else {
        (connections / 10).max(1)
    };
    let (by_upload, factor) = if upload == 0 {
        (UNMETERED_SLOTS, BuddyServingLimit::UploadUnspecified)
    } else {
        (
            usize::try_from(upload / UPLOAD_PER_SLOT).unwrap_or(MAX_SERVED),
            BuddyServingLimit::Upload,
        )
    };
    // Report the operator only for an actual reduction. For remaining
    // ties prefer the hard ceiling, then the connection limit.
    if operator < MAX_SERVED.min(by_connections).min(by_upload) {
        (operator, BuddyServingLimit::Operator)
    } else if MAX_SERVED <= by_connections.min(by_upload) {
        (MAX_SERVED, BuddyServingLimit::HardCeiling)
    } else if by_connections <= by_upload {
        (by_connections, BuddyServingLimit::Connections)
    } else {
        (by_upload, factor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn served_buddy_target_respects_both_budgets_and_the_hard_ceiling() {
        use BuddyServingLimit::{Connections, HardCeiling, Upload, UploadUnspecified};
        const UNIT: u64 = 32 * 1024;
        for (connections, upload, expected) in [
            (0, 0, (4, UploadUnspecified)),
            (40, 0, (4, Connections)),
            (0, 1, (0, Upload)),
            (80, UNIT - 1, (0, Upload)),
            (80, UNIT, (1, Upload)),
            (80, 4 * UNIT - 1, (3, Upload)),
            (40, 4 * UNIT, (4, Connections)),
            (80, 4 * UNIT, (4, Upload)),
            (1, 8 * UNIT, (1, Connections)),
            (79, 8 * UNIT, (7, Connections)),
            (80, 8 * UNIT, (8, HardCeiling)),
            (0, u64::MAX, (8, HardCeiling)),
            (usize::MAX, u64::MAX, (8, HardCeiling)),
        ] {
            let actual = target(connections, upload, MAX_SERVED);
            assert_eq!(
                actual, expected,
                "connections={connections}, upload={upload}"
            );
            let bytes = actual.0 * SLOT_BYTES;
            assert!(bytes <= super::super::AGGREGATE_RELAY_BYTES);
            if upload != 0 {
                assert!(bytes as u64 * 30 <= upload.saturating_mul(RELAY_WINDOW.as_secs()));
            }
        }
    }
}
