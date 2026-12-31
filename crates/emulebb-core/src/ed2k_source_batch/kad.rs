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
const REVIEW_BACKLOG: Duration = Duration::from_secs(1);
const REVIEW_IDLE: Duration = Duration::from_secs(30);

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
            // WHY: an interrupted page must retain every obligation without
            // making an idle daemon wait an hour to retry a failed read.
            if entry.owner.strong_count() == 0 {
                entry.review = now + REVIEW_IDLE;
                candidates.push(Review {
                    hash,
                    owner: entry.owner.clone(),
                });
            } else {
                entry.review = now + ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN;
            }
            self.reviews.insert((entry.review, hash));
        }
        candidates
    }

    fn finish_review(&mut self, review: Review, active: bool, now: Instant) {
        if let Some(entry) = self.entries.get_mut(&review.hash)
            && entry.owner.ptr_eq(&review.owner)
        {
            self.reviews.remove(&(entry.review, review.hash));
            if active {
                entry.review = now + ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN;
                self.reviews.insert((entry.review, review.hash));
            } else {
                self.entries.remove(&review.hash);
            }
        }
    }

    fn next_delay(&self, now: Instant) -> Duration {
        // Even a page with no SQL candidates can leave more due reviews.
        if self.reviews.first().is_some_and(|(at, _)| *at <= now) {
            REVIEW_BACKLOG
        } else {
            REVIEW_IDLE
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
    /// The daemon owns one serial worker. Finish the current bounded page
    /// before shutdown so a blocking read never outlives its tracked owner.
    pub async fn run_kad_source_history_maintenance(
        &self,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        while !*shutdown.borrow_and_update() && shutdown.has_changed().is_ok() {
            let delay = self.maintain_kad_source_history(Instant::now()).await;
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|stopping| *stopping) => break,
                () = tokio::time::sleep(delay) => {}
            }
        }
    }

    async fn maintain_kad_source_history(&self, now: Instant) -> Duration {
        let metadata = self.metadata_store.clone();
        self.review_kad_source_history(now, move |hash| metadata.has_unfinished_download(hash))
            .await
    }

    async fn review_kad_source_history(
        &self,
        now: Instant,
        mut active: impl FnMut(&[u8; 16]) -> anyhow::Result<bool> + Send + 'static,
    ) -> Duration {
        let page = {
            let mut state = self.state.lock().await;
            let history = &mut state.kad_source_history;
            let page = history.review_page(now);
            if page.is_empty() {
                return history.next_delay(now);
            }
            page
        };
        // The resident map omits queued jobs. Only an expired obligation
        // absent at its committed read can retire, and a newer claim wins.
        let result = tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
            let mut checked = Vec::with_capacity(page.len());
            for review in page {
                let keep = active(&review.hash)?;
                checked.push((review, keep));
            }
            Ok(checked)
        })
        .await
        .map_err(anyhow::Error::from)
        .flatten();
        let checked = match result {
            Ok(checked) => checked,
            Err(error) => {
                tracing::warn!(%error, "Kad source history cleanup deferred");
                return REVIEW_IDLE;
            }
        };
        let mut state = self.state.lock().await;
        let history = &mut state.kad_source_history;
        for (review, active) in checked {
            history.finish_review(review, active, now);
        }
        history.next_delay(now.max(Instant::now()))
    }
}

#[cfg(test)]
mod tests;
