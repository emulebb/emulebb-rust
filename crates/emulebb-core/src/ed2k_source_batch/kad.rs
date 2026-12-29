//! A file owes the network a reask delay even if it is removed and re-added.
//! Keep one row and one review deadline per active file, recent obligation or
//! outstanding lookup. A review visits only the oldest expired page, including
//! on an idle daemon. No retained high-water hash allocation or lazy tombstones.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Weak},
    time::{Duration, Instant},
};

use emulebb_kad_proto::Ed2kHash;

use super::{ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN, ED2K_KAD_SOURCE_REASK_MAX_MULTIPLIER};
use crate::{CoreState, EmulebbCore};

const RECOVERY_DELAY: Duration = Duration::from_secs(30);
const REVIEW_PAGE: usize = 64;

#[derive(Debug, Default)]
pub(crate) struct KadSourceHistory {
    entries: BTreeMap<[u8; 16], Entry>,
    reviews: BTreeSet<(Instant, [u8; 16])>,
}

#[derive(Debug)]
struct Entry {
    eligible: Instant,
    review: Instant,
    multiplier: u8,
    // A dropped acquisition is ambiguous. Keep its conservative deadline
    // without leaking a permanently pending row when the worker disappears.
    owner: Weak<()>,
}

pub(crate) struct KadSourceReservation {
    hash: [u8; 16],
    owner: Arc<()>,
    previous_multiplier: u8,
}

impl KadSourceHistory {
    fn replace(&mut self, hash: [u8; 16], entry: Entry) {
        let review = entry.review;
        if let Some(previous) = self.entries.insert(hash, entry) {
            self.reviews.remove(&(previous.review, hash));
        }
        self.reviews.insert((review, hash));
    }

    fn claim(&mut self, hash: [u8; 16], now: Instant) -> Option<KadSourceReservation> {
        let previous = self.entries.get(&hash);
        if previous.is_some_and(|entry| now < entry.eligible) {
            return None;
        }
        let previous_multiplier = previous.map_or(0, |entry| entry.multiplier);
        let multiplier = previous_multiplier
            .saturating_add(1)
            .min(ED2K_KAD_SOURCE_REASK_MAX_MULTIPLIER);
        let eligible =
            now + ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN.saturating_mul(u32::from(multiplier));
        let owner = Arc::new(());
        self.replace(
            hash,
            Entry {
                eligible,
                review: eligible,
                multiplier,
                owner: Arc::downgrade(&owner),
            },
        );
        Some(KadSourceReservation {
            hash,
            owner,
            previous_multiplier,
        })
    }

    fn review_page(&mut self, now: Instant) -> Vec<Review> {
        let mut candidates = Vec::new();
        for _ in 0..REVIEW_PAGE {
            let Some(&(at, hash)) = self.reviews.first() else {
                break;
            };
            if at > now {
                break;
            }
            self.reviews.pop_first();
            let entry = self.entries.get_mut(&hash).expect("one review per file");
            // Defer before releasing the state lock, including on read failure
            // or cancellation. Rechecking a live file never delays a claim.
            entry.review = now + ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN;
            self.reviews.insert((entry.review, hash));
            if entry.owner.strong_count() == 0 {
                candidates.push(Review {
                    hash,
                    owner: entry.owner.clone(),
                });
            }
        }
        candidates
    }

    fn forget_inactive(&mut self, review: Review) {
        if let Some(entry) = self.entries.get(&review.hash)
            && entry.owner.ptr_eq(&review.owner)
        {
            self.reviews.remove(&(entry.review, review.hash));
            self.entries.remove(&review.hash);
        }
    }
}

struct Review {
    hash: [u8; 16],
    owner: Weak<()>,
}

impl KadSourceReservation {
    pub(crate) fn release_unsent(self, state: &mut CoreState, now: Instant) {
        let history = &mut state.kad_source_history;
        let owner = Arc::downgrade(&self.owner);
        if history
            .entries
            .get(&self.hash)
            .is_some_and(|entry| entry.owner.ptr_eq(&owner))
        {
            // Only the owner can undo the provisional multiplier. A short
            // recovery delay bounds retry traffic even on a disconnected DHT.
            let eligible = now + RECOVERY_DELAY;
            history.replace(
                self.hash,
                Entry {
                    eligible,
                    review: eligible,
                    multiplier: self.previous_multiplier,
                    owner,
                },
            );
        }
    }
}

pub(crate) fn claim_kad_source_refresh(
    state: &mut CoreState,
    file_hash: Ed2kHash,
    now: Instant,
) -> Option<KadSourceReservation> {
    state.kad_source_history.claim(file_hash.0, now)
}

impl EmulebbCore {
    /// Called by the serialized download cleanup turn. The resident transfer
    /// map omits queued downloads, so check the durable active hash using the
    /// existing indexed query. Hold no Core mutex across SQLite reads.
    pub(crate) async fn maintain_kad_source_history(&self, now: Instant) -> anyhow::Result<()> {
        let page = self.state.lock().await.kad_source_history.review_page(now);
        if page.is_empty() {
            return Ok(());
        }
        let metadata = self.metadata_store.clone();
        let expired = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let mut expired = Vec::new();
            for review in page {
                if metadata
                    .active_download_job(&Ed2kHash(review.hash).to_string())?
                    .is_none()
                {
                    expired.push(review);
                }
            }
            Ok(expired)
        })
        .await??;
        let mut state = self.state.lock().await;
        for review in expired {
            state.kad_source_history.forget_inactive(review);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
