//! One reusable ordinal list per registry. Results and normalized filenames
//! never outlive a page read here. Peer traffic only takes the registry lock.
use super::*;
use emulebb_metadata::normalize_search_text;

const MAX_KEY_BYTES: usize = 8192;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Generation {
    search_id: u64,
    connection: Option<u64>,
    peer: Peer,
    revision: u64,
    status: PeerBrowseStatus,
}

impl Generation {
    fn new(search_id: u64, record: &Record, state: &RegistryState) -> Self {
        // A completed listing can outlive its socket. Reuse is scoped to
        // that listing and the continued presence or absence of its session.
        Self {
            search_id,
            connection: record
                .connection
                .filter(|id| state.connections.contains_key(id)),
            peer: record.peer,
            revision: record.revision,
            status: record.status,
        }
    }

    fn current(self, state: &RegistryState) -> bool {
        let lifetime = if self.status == PeerBrowseStatus::Pending {
            IDLE_TIMEOUT
        } else {
            RETENTION
        };
        state.searches.get(&self.search_id).is_some_and(|record| {
            self == Self::new(self.search_id, record, state) && record.touched.elapsed() < lifetime
        })
    }
}

pub(super) struct MatchIndex {
    generation: Generation,
    filter: Box<str>,
    directory: Option<Box<str>>,
    positions: Box<[u32]>,
    #[cfg(test)]
    pub(super) hits: usize,
}

impl MatchIndex {
    pub(super) fn current(&self, state: &RegistryState) -> bool {
        self.generation.current(state)
    }

    #[cfg(test)]
    pub(super) fn retained_bytes(&self) -> usize {
        self.filter.len()
            + self.directory.as_deref().map_or(0, str::len)
            + std::mem::size_of_val(self.positions.as_ref())
    }
}

struct Snapshot {
    generation: Generation,
    chunks: VecDeque<Arc<[PeerBrowseResult]>>,
    total: usize,
}

impl Snapshot {
    fn read(
        state: &RegistryState,
        hash: Option<[u8; 16]>,
        endpoint: SocketAddr,
        search_id: u64,
    ) -> Option<Self> {
        let record = state.searches.get(&search_id)?;
        record.matches_peer(hash, endpoint).then(|| Self {
            generation: Generation::new(search_id, record, state),
            chunks: record.chunks.clone(),
            total: record.total,
        })
    }

    fn page(&self, offset: usize, total: usize, files: Vec<PeerBrowseResult>) -> PeerBrowsePage {
        PeerBrowsePage {
            search_id: self.generation.search_id,
            status: self.generation.status,
            offset: offset.min(total),
            total,
            files,
        }
    }

    fn indexed(&self, query: &PeerBrowseQuery, positions: &[u32]) -> PeerBrowsePage {
        let mut files = Vec::with_capacity(
            positions
                .len()
                .saturating_sub(query.offset)
                .min(query.limit)
                .min(MAX_PAGE),
        );
        let mut chunks = self.chunks.iter();
        let mut current = chunks.next();
        let mut base = 0;
        for &position in positions
            .iter()
            .skip(query.offset)
            .take(query.limit.min(MAX_PAGE))
        {
            let position = position as usize;
            while let Some(rows) = current {
                if position < base + rows.len() {
                    files.push(rows[position - base].clone());
                    break;
                }
                base += rows.len();
                current = chunks.next();
            }
        }
        self.page(query.offset, positions.len(), files)
    }

    fn scan(
        &self,
        query: &PeerBrowseQuery,
        filter: &str,
        mut positions: Option<&mut Vec<u32>>,
    ) -> PeerBrowsePage {
        let limit = query.limit.min(MAX_PAGE);
        let mut files = Vec::new();
        let mut total = 0;
        let mut base = 0;
        for rows in &self.chunks {
            let chunk_start = base;
            base += rows.len();
            // Each retained reply has one directory shared by all its rows.
            let label = rows[0].directory.as_deref();
            if query.directory.is_some() && query.directory.as_deref() != label {
                continue;
            }
            if filter.is_empty() {
                files.extend(
                    rows.iter()
                        .skip(query.offset.saturating_sub(total))
                        .take(limit - files.len())
                        .cloned(),
                );
                total += rows.len();
                continue;
            }
            for (index, file) in rows.iter().enumerate() {
                if !normalize_search_text(&format!(
                    "{} {}",
                    file.file.display_name,
                    label.unwrap_or_default()
                ))
                .contains(filter)
                {
                    continue;
                }
                if let Some(list) = &mut positions {
                    // MAX_FILES bounds every ordinal in a wire listing.
                    list.push((chunk_start + index) as u32);
                }
                if total >= query.offset && files.len() < limit {
                    files.push(file.clone());
                }
                total += 1;
            }
        }
        self.page(query.offset, total, files)
    }
}

impl PeerBrowseRegistry {
    pub fn filtered_page_for_peer(
        &self,
        hash: Option<[u8; 16]>,
        endpoint: SocketAddr,
        search_id: u64,
        query: &PeerBrowseQuery,
    ) -> Option<PeerBrowsePage> {
        if query.filter.is_empty() && query.directory.is_none() {
            return self.page_for_peer(hash, endpoint, search_id, query.offset, query.limit);
        }
        let filter = normalize_search_text(&query.filter);
        let directory = query.directory.as_deref();
        // WHY: one worker may borrow or rebuild the index. Other blocking
        // readers scan their snapshot without waiting or allocating an index.
        let slot = if !filter.is_empty()
            && filter.len().saturating_add(directory.map_or(0, str::len)) <= MAX_KEY_BYTES
        {
            self.filter_slot.try_lock().ok()
        } else {
            None
        };
        let (snapshot, cached) = {
            let mut state = self.state.lock().ok()?;
            state.expire(Instant::now());
            let snapshot = Snapshot::read(&state, hash, endpoint, search_id)?;
            let cached = if slot.is_some() {
                state.matches.take()
            } else {
                None
            };
            (snapshot, cached)
        };
        if slot.is_none() {
            return Some(snapshot.scan(query, &filter, None));
        }
        let generation = snapshot.generation;
        let (page, index) = if let Some(index) = cached.filter(|index| {
            index.generation == generation
                && index.filter.as_ref() == filter
                && index.directory.as_deref() == directory
        }) {
            #[cfg(test)]
            let index = MatchIndex {
                hits: index.hits + 1,
                ..index
            };
            (snapshot.indexed(query, &index.positions), index)
        } else {
            let mut positions = Vec::with_capacity(snapshot.total);
            let page = snapshot.scan(query, &filter, Some(&mut positions));
            (
                page,
                MatchIndex {
                    generation,
                    filter: filter.into_boxed_str(),
                    directory: directory.map(Box::from),
                    positions: positions.into_boxed_slice(),
                    #[cfg(test)]
                    hits: 0,
                },
            )
        };
        drop(snapshot);
        let fresh = {
            let mut state = self.state.lock().ok()?;
            if index.current(&state) {
                state.matches = Some(index);
                return Some(page);
            }
            // An incoming chunk, changed identity or terminal status won the
            // race. Take one new point-in-time snapshot without a retry loop.
            state.expire(Instant::now());
            Snapshot::read(&state, hash, endpoint, search_id)?
        };
        drop(page);
        Some(fresh.scan(query, &index.filter, None))
    }
}
