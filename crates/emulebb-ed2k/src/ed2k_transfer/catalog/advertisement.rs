//! In-flight advertisement lifetime. Only admitted rows are retained. The
//! catalog owner invalidates a row under its write lock, before a newly
//! admitted copy of the same hash can be mistaken for an old one.
use super::{
    Arc, AtomicBool, Ed2kHash, Ed2kMediaMetadata, Ed2kSharedEntry, HashMap, IndexedSharedCatalog,
    Ordering, ShareStripes, SharedEligibility,
};
use std::sync::Mutex;

#[derive(Clone, Copy, Debug)]
pub enum AdvertisementKind {
    Source,
    Keyword,
    Notes,
}

#[derive(Debug)]
enum Identity {
    Source,
    Keyword {
        name: String,
        media: Ed2kMediaMetadata,
        aich: Option<String>,
    },
    Notes {
        name: String,
        rating: u8,
        comment: String,
    },
}

#[derive(Debug)]
struct Pending {
    current: Arc<AtomicBool>,
    size: u64,
    identity: Identity,
}

impl Pending {
    fn matches(&self, row: &Ed2kSharedEntry) -> bool {
        row.is_share_source()
            && row.file_size == self.size
            && match &self.identity {
                Identity::Source => true,
                Identity::Keyword { name, media, aich } => {
                    row.verified_complete
                        && row.display_name == *name
                        && row.media == *media
                        && row.aich_root == *aich
                }
                Identity::Notes {
                    name,
                    rating,
                    comment,
                } => row.display_name == *name && row.rating == *rating && row.comment == *comment,
            }
    }
}

type InFlight = Arc<Mutex<HashMap<[u8; 16], Vec<Pending>>>>;

#[derive(Default, Debug)]
pub(super) struct Advertisements(InFlight);

// A detached catalog snapshot has no authority over the live sender.
impl Clone for Advertisements {
    fn clone(&self) -> Self {
        Self::default()
    }
}

#[derive(Debug)]
struct Registration {
    watches: InFlight,
    hash: [u8; 16],
    current: Arc<AtomicBool>,
    authority: Option<(Arc<SharedEligibility>, u64)>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let mut watches = self.watches.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(rows) = watches.get_mut(&self.hash) {
            rows.retain(|row| !Arc::ptr_eq(&self.current, &row.current));
            if rows.is_empty() {
                watches.remove(&self.hash);
            }
        }
    }
}

/// Valid while the admitted wire data is still offered. Clones refer to
/// one registration until dispatch and acknowledgement have both finished.
#[derive(Debug, Clone)]
pub struct Advertisement(Arc<Registration>);

impl Advertisement {
    #[must_use]
    pub fn is_current(&self) -> bool {
        let ticket = &self.0;
        if let Some((authority, epoch)) = &ticket.authority {
            // No socket or catalog lock is held. A write in progress has
            // yet to establish whether another eligible copy will survive.
            let Ok(state) = authority.stripes.lock() else {
                ticket.current.store(false, Ordering::Release);
                return false;
            };
            let stripe = state.stripes[usize::from(ShareStripes::index(&ticket.hash))];
            let active_epoch = authority.epoch();
            if authority.sealed.load(Ordering::Acquire)
                || authority.publication_is_faulted()
                || !active_epoch.is_multiple_of(2)
                || (active_epoch != *epoch && authority.requires_revalidation())
                || state.faulted
                || stripe.active != 0
            {
                // WHY: A sender can already have pruned this file from a
                // keyword packet. A temporary refusal must outlive the write,
                // or a sibling's reply can credit a file that was never sent.
                ticket.current.store(false, Ordering::Release);
                return false;
            }
        }
        ticket.current.load(Ordering::Acquire)
    }
}

impl IndexedSharedCatalog {
    /// Capture before validating the selected projection. The caller must
    /// still run ordinary share admission, including any required SQL reads.
    #[must_use]
    pub fn watch_advertisement(
        &self,
        hash: Ed2kHash,
        kind: AdvertisementKind,
    ) -> Option<Advertisement> {
        let entry = self
            .entry_by_hash(&hash)
            .filter(|row| row.is_share_source())?;
        let identity = match kind {
            AdvertisementKind::Source => Identity::Source,
            AdvertisementKind::Keyword if entry.verified_complete => Identity::Keyword {
                name: entry.display_name.clone(),
                media: entry.media.clone(),
                aich: entry.aich_root.clone(),
            },
            AdvertisementKind::Keyword => return None,
            AdvertisementKind::Notes => Identity::Notes {
                name: entry.display_name.clone(),
                rating: entry.rating,
                comment: entry.comment.clone(),
            },
        };
        let current = Arc::new(AtomicBool::new(true));
        let authority = self.eligibility().map(|provider| {
            let epoch = provider.epoch();
            (provider, epoch)
        });
        let watches = self.advertisements.0.clone();
        watches
            .lock()
            .ok()?
            .entry(hash.0)
            .or_default()
            .push(Pending {
                current: Arc::clone(&current),
                size: entry.file_size,
                identity,
            });
        Some(Advertisement(Arc::new(Registration {
            watches,
            hash: hash.0,
            current,
            authority,
        })))
    }

    pub(super) fn revalidate_advertisements(&self, changed: Option<[u8; 16]>) {
        let watches = self
            .advertisements
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let check = |hash, rows: &[Pending]| {
            let row = self.entry_by_hash(&Ed2kHash(hash));
            for pending in rows {
                if !row.is_some_and(|entry| pending.matches(entry)) {
                    pending.current.store(false, Ordering::Release);
                }
            }
        };
        if let Some(hash) = changed {
            if let Some(rows) = watches.get(&hash) {
                check(hash, rows);
            }
        } else {
            for (&hash, rows) in watches.iter() {
                check(hash, rows);
            }
        }
    }
}
