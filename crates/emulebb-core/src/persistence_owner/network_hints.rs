//! Ordered, bounded restart hints for the active network.

use super::{Command, FIXED_CHARGE, PersistenceError, PersistenceOwner, Response};
use emulebb_metadata::{KadBuddyCandidate, MetadataStore, NatPortHint};
use emulebb_settings::product::MAX_SAVED_BYTES;

pub(super) enum NetworkHints {
    Ports(Box<[NatPortHint]>),
    Buddy(Box<[KadBuddyCandidate]>),
}

impl NetworkHints {
    pub(super) fn apply(
        &self,
        store: &MetadataStore,
        nat_ports_retired: bool,
    ) -> anyhow::Result<()> {
        match self {
            Self::Ports(_) if nat_ports_retired => Ok(()),
            Self::Ports(hints) => store.replace_nat_port_hints(hints),
            Self::Buddy(candidates) => store.replace_kad_buddy_candidates(candidates),
        }
    }
}

impl PersistenceOwner {
    /// Replace both automatic port preferences. After a network settings change
    /// the worker discards old listener snapshots until the next daemon start.
    pub(crate) async fn save_nat_port_hints(
        &self,
        hints: Vec<NatPortHint>,
        final_write: bool,
    ) -> Result<(), PersistenceError> {
        if hints.len() > 2 {
            return Err(PersistenceError::TooLarge);
        }
        // Drop excess caller capacity before a shutdown save can wait for quota.
        let hints = hints.into_boxed_slice();
        self.save_network_hints(&hints, NetworkHints::Ports, final_write)
            .await
    }

    pub(crate) async fn finish_kad_buddy_candidates(
        &self,
        candidates: &[KadBuddyCandidate],
    ) -> Result<(), PersistenceError> {
        if candidates.len() > KadBuddyCandidate::CAPACITY {
            return Err(PersistenceError::TooLarge);
        }
        self.save_network_hints(candidates, NetworkHints::Buddy, true)
            .await
    }

    async fn save_network_hints<T: Copy>(
        &self,
        items: &[T],
        snapshot: fn(Box<[T]>) -> NetworkHints,
        final_write: bool,
    ) -> Result<(), PersistenceError> {
        // Both stores decode saved settings inside the replacement transaction.
        let charge = FIXED_CHARGE + 2 * MAX_SAVED_BYTES + 4 * std::mem::size_of_val(items);
        let available = self.quota_available()?;
        let receipt = loop {
            let notified = available.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self.try_submit_reserved(charge, final_write, || {
                Ok(Command::NetworkHints(snapshot(items.into())))
            }) {
                Err(PersistenceError::Busy) if final_write => notified.await,
                other => break other?,
            }
        };
        match receipt.finish().await? {
            Response::Checkpointed => Ok(()),
            _ => Err(PersistenceError::Worker),
        }
    }
}

#[cfg(test)]
mod tests;
