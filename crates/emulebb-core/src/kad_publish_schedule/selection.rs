//! Incremental candidate selection. The catalog owns eligibility and payload;
//! the schedule owns clocks. Ordered keys are disposable hints only.

use super::order::{ABSENT, Deadlines, FIRST, Id, Key, Order, turns};
use super::{
    FilePublishState, KAD_KEYWORD_REPUBLISH_INTERVAL, KAD_NOTES_REPUBLISH_INTERVAL,
    KAD_SOURCE_REPUBLISH_INTERVAL, KadPublishSchedule, PublishDemand, duration_nanos,
    file_has_publishable_note,
};
use crate::{
    Ed2kSharedEntry, KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET, KadKeywordPublishCandidate,
    KadPublishCandidateSets, KadSourcePublishCandidate, RankedShare, compare_ranked_shares,
    compute_kad_publish_candidates, kad_keyword_publish_candidate_from_shared_entry,
    kad_keyword_publish_eligible, kad_publish_entry_from_shared_entry,
    select_best_notes_publish_candidate_from_shared_entries, select_kad_keyword_files,
    shared_entry_publish_rank, shared_file_publication::SharedKadFilePublication,
    significant_keyword_words_unique,
};
use emulebb_ed2k::ed2k_transfer::{IndexedSharedCatalog, ShareMembershipRevision};
use emulebb_kad_proto::Ed2kHash;
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};

#[derive(Default, Debug)]
pub(super) struct Index {
    source: Order,
    keyword: Order,
    notes: Order,
    revision: Option<ShareMembershipRevision>,
    cursor: usize,
    remaining: usize,
    retokenize: usize,
    pub(super) rescan: bool,
    pub(super) dirty: bool,
    #[cfg(test)]
    work: (usize, usize, usize),
    buddy: Option<SocketAddrV4>,
    now: Option<Instant>,
    last_batch: Option<Instant>,
    small_turn: u8,
}

impl Index {
    fn set(&mut self, id: Id, current: &mut Deadlines, next: Deadlines) {
        self.source.set(id, &mut current.source, next.source);
        self.keyword.set(id, &mut current.keyword, next.keyword);
        self.notes.set(id, &mut current.notes, next.notes);
    }

    pub(super) fn forget(&mut self, hash: &str, state: &mut FilePublishState) {
        if state.indexed.source != ABSENT
            && let Ok(key) = hash.parse::<Ed2kHash>()
        {
            self.set(key.0, &mut state.indexed, Deadlines::default());
        }
    }
}

fn after(last: i64, interval: Duration) -> i64 {
    last.saturating_add(duration_nanos(interval))
        .min(ABSENT - 1)
}

impl KadPublishSchedule {
    #[cfg(test)]
    pub(crate) fn candidate_work(&self) -> (usize, usize, usize) {
        self.index.work
    }

    pub(crate) fn demand(&mut self, now: Instant) -> PublishDemand {
        let at = self.monotonic_nanos(now);
        let eligible = self.source_count_hint();
        let index = &mut self.index;
        let (source_first, source_overdue, max_source_overdue, sources) = index.source.counts(at);
        let (keyword_first, keyword_overdue, max_keyword_overdue, keywords) =
            index.keyword.counts(at);
        PublishDemand {
            eligible,
            source_first,
            source_overdue,
            keyword_eligible: index.keyword.len(),
            keyword_first,
            keyword_overdue,
            max_source_overdue,
            max_keyword_overdue,
            complete: index.revision.is_some()
                && !index.rescan
                && !index.dirty
                && index.remaining == 0
                && eligible == index.source.len()
                && sources
                && keywords,
        }
    }

    // Keys follow admissions and busy rollbacks immediately. Files hydrated
    // before the first catalog observation have no key yet.
    pub(super) fn source_clock_changed(&mut self, hash: &str, started: Option<bool>) {
        let Some(state) = self.files.get_mut(hash) else {
            return;
        };
        if state.indexed.source == ABSENT {
            return;
        }
        if let Some(first) = started {
            self.index.source.started(first);
        }
        let stamp = state
            .last_source
            .map_or(FIRST, |p| after(p.at_nanos, KAD_SOURCE_REPUBLISH_INTERVAL));
        if let Ok(id) = hash.parse::<Ed2kHash>() {
            self.index
                .source
                .set(id.0, &mut state.indexed.source, stamp);
        }
    }

    pub(super) fn notes_clock_changed(&mut self, hash: &str) {
        if let Some(state) = self.files.get_mut(hash)
            && state.indexed.notes != ABSENT
            && let Ok(id) = hash.parse::<Ed2kHash>()
        {
            let stamp = state
                .last_notes
                .map_or(FIRST, |at| after(at, KAD_NOTES_REPUBLISH_INTERVAL));
            self.index.notes.set(id.0, &mut state.indexed.notes, stamp);
        }
    }

    pub(super) fn keyword_clock_changed(&mut self, hash: &str, start: Option<(Instant, bool)>) {
        let Some(state) = self.files.get(hash) else {
            return;
        };
        if let Some((now, first)) = start
            && self.index.now.is_some()
            && self.index.last_batch != Some(now)
        {
            // The triggering row is first. Other packet members share its start.
            self.index.last_batch = Some(now);
            self.index.keyword.started(first);
        }
        if state.indexed.keyword == ABSENT {
            return;
        }
        let now = self.index.now.unwrap_or(self.clock_epoch);
        let stamp = self
            .next_keyword(state, now)
            .map_or(ABSENT, |(stamp, _)| stamp);
        if let Some(state) = self.files.get_mut(hash)
            && let Ok(id) = hash.parse::<Ed2kHash>()
        {
            self.index
                .keyword
                .set(id.0, &mut state.indexed.keyword, stamp);
        }
    }

    fn next_keyword<'a>(
        &self,
        state: &'a FilePublishState,
        now: Instant,
    ) -> Option<(i64, &'a str)> {
        let at = self.monotonic_nanos(now);
        state
            .keyword_terms
            .iter()
            .map(|word| {
                let mut stamp = state
                    .keywords
                    .get(word)
                    .map_or(FIRST, |&t| after(t, KAD_KEYWORD_REPUBLISH_INTERVAL));
                let held = &self.keyword_load_deferrals.by_target;
                if !held.is_empty()
                    && let Some(&until) = held.get(&crate::keyword_target(word).to_be_bytes())
                    && until > now
                {
                    stamp = stamp.max(self.monotonic_nanos(until));
                }
                (stamp, word.as_str())
            })
            .min_by_key(|&(stamp, _)| (stamp > at, stamp == FIRST, stamp))
    }

    fn observe_row(
        &mut self,
        entry: &Ed2kSharedEntry,
        publication: &SharedKadFilePublication,
        now: Instant,
        names_changed: bool,
    ) {
        #[cfg(test)]
        {
            self.index.work.0 += 1;
        }
        if !entry.is_share_source() {
            return;
        }
        let Ok(id) = entry.parsed_hash() else { return };
        let hash = &entry.file_hash;
        if names_changed
            || self
                .files
                .get(hash)
                .is_none_or(|state| state.indexed.source == ABSENT)
        {
            #[cfg(test)]
            {
                self.index.work.1 += 1;
            }
            let terms = significant_keyword_words_unique(&entry.display_name);
            if self.sync_keyword_terms(hash, &terms) {
                publication.retain_keywords(hash, &terms);
            }
        }
        let state = &self.files[hash];
        let mut next = Deadlines {
            source: state.last_source.map_or(FIRST, |source| {
                let due = after(source.at_nanos, KAD_SOURCE_REPUBLISH_INTERVAL);
                if self.current_source(&source, self.index.buddy) {
                    due
                } else {
                    // A route change releases even an unexpired restored clock.
                    due.min(self.monotonic_nanos(now))
                }
            }),
            ..Deadlines::default()
        };
        if kad_keyword_publish_eligible(entry)
            && let Some((stamp, _)) = self.next_keyword(state, now)
        {
            next.keyword = stamp;
        }
        if file_has_publishable_note(&entry.comment, entry.rating) {
            next.notes = state
                .last_notes
                .map_or(FIRST, |at| after(at, KAD_NOTES_REPUBLISH_INTERVAL));
        }
        let clocks = &mut self.files.get_mut(hash).expect("observed file").indexed;
        self.index.set(id.0, clocks, next);
    }

    fn prepare(
        &mut self,
        catalog: &IndexedSharedCatalog,
        publication: &SharedKadFilePublication,
        buddy: Option<SocketAddrV4>,
        now: Instant,
    ) {
        self.reconcile_catalog(catalog, publication);
        self.index.now = Some(now);
        self.index.dirty = false;
        if self.index.buddy != buddy || self.index.rescan {
            self.index.rescan = false;
            self.index.buddy = buddy;
            self.index.remaining = catalog.len();
        }

        if let Some(changes) = self
            .index
            .revision
            .as_ref()
            .and_then(|rev| catalog.publication_changes(rev))
        {
            for entry in changes {
                self.observe_row(entry, publication, now, true);
            }
        } else {
            self.index.remaining = catalog.len();
            self.index.retokenize = if self.index.source.len() == 0 {
                0
            } else {
                catalog.len()
            };
        }
        self.index.revision = Some(catalog.source_membership_revision());

        // Keep the cursor through replacement or lost history. New rows and
        // the survivor of swap_remove are reconciled by the journal above.
        let width = self
            .index
            .remaining
            .min(catalog.len())
            .min(KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET);
        for _ in 0..width {
            self.index.cursor %= catalog.len();
            let entry = &catalog[self.index.cursor];
            self.observe_row(entry, publication, now, self.index.retokenize != 0);
            self.index.retokenize = self.index.retokenize.saturating_sub(1);
            self.index.cursor += 1;
        }
        self.index.remaining = self.index.remaining.min(catalog.len()) - width;
        self.index.retokenize = self.index.retokenize.min(self.index.remaining);
    }

    /// Prefer overdue refreshes, ranked within their deadline. The reserved
    /// turn is independent for sources and keywords. Preserve current ranking
    /// against the live upload counters, including on an unchanged catalog.
    pub(crate) fn candidates(
        &mut self,
        catalog: &IndexedSharedCatalog,
        publication: &SharedKadFilePublication,
        buddy: Option<SocketAddrV4>,
        now: Instant,
        now_unix_ms: i64,
        budget: usize,
    ) -> KadPublishCandidateSets {
        let at = self.monotonic_nanos(now);
        #[cfg(test)]
        {
            self.index.work = (0, 0, 0);
        }
        // Pacing is transient and independent of the per-file deadline index.
        self.keyword_pacing.prune(now);
        let budget = budget.min(KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET);
        let indexed = catalog.indexed_source_filter().is_some();
        if indexed {
            self.prepare(catalog, publication, buddy, now);
        } else {
            self.index.revision = None;
        }
        // Keep the exact small, uncongested walk and the existing exceptional
        // fallback for ambiguous hash sets which cannot use the raw index.
        if !indexed
            || (catalog.len() <= budget
                && !self.index.source.any_refresh(at)
                && !self.index.keyword.any_refresh(at))
        {
            if let Some(count) = self.quiet_population(catalog, now, buddy, budget) {
                return self.empty_selection(count);
            }
            let result = compute_kad_publish_candidates(catalog, self, now, now_unix_ms, budget);
            if !indexed {
                for row in &result.source_scan {
                    let entry = &row.entry;
                    let terms = significant_keyword_words_unique(&entry.display_name);
                    if self.sync_keyword_terms(&entry.file_hash, &terms) {
                        publication.retain_keywords(&entry.file_hash, &terms);
                    }
                }
            }
            return result;
        }

        let mut result = self.empty_selection(self.source_count_hint());
        if budget == 0 {
            return result;
        }
        let sources = self.index.source.window(at, budget);
        let keywords = self.index.keyword.window(at, budget);
        let notes = self.index.notes.window(at, budget);
        #[cfg(test)]
        {
            self.index.work.2 = sources.len() + keywords.len() + notes.len();
        }
        if self.index.retokenize > 0 {
            // During replacement even a retained key can have new terms. Finish
            // pruning before the caller starts a keyword batch from this window.
            for &(_, id) in sources.iter().chain(&keywords).chain(&notes) {
                if let Some(entry) = catalog.entry_by_hash(&Ed2kHash(id)) {
                    self.observe_row(entry, publication, now, true);
                }
            }
        }
        // A one-row host budget must still visit each active lane.
        let pick_keyword = budget == 1 && self.index.small_turn % 3 == 1;
        let pick_note = budget > 2 || self.index.small_turn % 3 == 2;
        self.index.small_turn = (self.index.small_turn + 1) % 3;
        let ranked = |(stamp, id): Key| {
            let sequence = catalog.index_by_hash(&Ed2kHash(id))?;
            let entry = &catalog[sequence];
            let last = self.source_last_publish_unix_ms(&entry.file_hash, now, now_unix_ms);
            Some((
                stamp,
                RankedShare {
                    entry,
                    rank: shared_entry_publish_rank(entry, sequence, last, now_unix_ms),
                },
            ))
        };
        let mut due_notes: Vec<_> = notes
            .into_iter()
            .filter_map(&ranked)
            .map(|(_, row)| row)
            .collect();
        due_notes.sort_unstable_by(compare_ranked_shares);
        result.best_notes_hash = select_best_notes_publish_candidate_from_shared_entries(
            due_notes.iter().map(|row| row.entry),
            self,
            now,
            now_unix_ms,
        );

        let source = ranked_turns(
            self.index.source.since_first(),
            sources
                .into_iter()
                .filter_map(&ranked)
                .filter(|(_, row)| self.source_due(&row.entry.file_hash, now, buddy)),
        );
        let keyword = ranked_turns(
            self.index.keyword.since_first(),
            keywords.into_iter().filter_map(ranked).filter(|(_, row)| {
                self.files
                    .get(&row.entry.file_hash)
                    .and_then(|state| self.next_keyword(state, now))
                    .is_some_and(|(stamp, _)| stamp <= at)
            }),
        );
        let mut source = source.peekable();
        let mut keyword = keyword.peekable();
        while result.source_scan.len() < budget {
            let a = source.peek().copied();
            let b = keyword.peek().copied();
            if a.is_none() && b.is_none() {
                break;
            }
            if let Some(entry) = a.filter(|_| !pick_keyword || b.is_none()) {
                let also_keyword = b.is_some_and(|other| other.file_hash == entry.file_hash);
                result
                    .source_scan
                    .push(self.candidate(entry, true, also_keyword, now));
                source.next();
                if also_keyword {
                    keyword.next();
                    continue;
                }
            }
            if result.source_scan.len() < budget
                && let Some(entry) = keyword.next()
            {
                result
                    .source_scan
                    .push(self.candidate(entry, false, true, now));
            }
        }
        if (pick_note || result.source_scan.len() < budget)
            && let Some(hash) = &result.best_notes_hash
            && !result
                .source_scan
                .iter()
                .any(|row| &row.entry.file_hash == hash)
            && let Some(row) = due_notes.iter().find(|row| &row.entry.file_hash == hash)
        {
            result.source_scan.truncate(budget - 1);
            result
                .source_scan
                .push(self.candidate(row.entry, false, false, now));
        }
        result
    }

    fn empty_selection(&self, count: usize) -> KadPublishCandidateSets {
        KadPublishCandidateSets {
            source_item_count: count,
            source_cursor_start: self.cursor(count),
            source_scan: Vec::new(),
            best_notes_hash: None,
        }
    }

    fn candidate(
        &self,
        entry: &Ed2kSharedEntry,
        source_selected: bool,
        keyword: bool,
        now: Instant,
    ) -> KadSourcePublishCandidate {
        KadSourcePublishCandidate {
            completed: entry.verified_complete,
            source_selected,
            entry: kad_publish_entry_from_shared_entry(entry),
            keyword_terms: keyword.then(|| {
                let state = &self.files[&entry.file_hash];
                let (_, word) = self.next_keyword(state, now).expect("selected keyword");
                // A sibling term can still start if another row has already
                // provided this packet's trigger on the same tick.
                std::iter::once(word.to_owned())
                    .chain(
                        state
                            .keyword_terms
                            .iter()
                            .filter(|other| {
                                other.as_str() != word
                                    && self.keyword_due(&entry.file_hash, other, now)
                            })
                            .cloned(),
                    )
                    .collect()
            }),
        }
    }

    /// Keep the triggering row first. Rotate from its physical slot and rank
    /// at most two packet widths of current complete files. The ordinary
    /// admission guard still checks every selected row's wire metadata.
    pub(crate) fn keyword_files(
        &self,
        catalog: &IndexedSharedCatalog,
        now: Instant,
        now_unix_ms: i64,
        trigger: &str,
        keyword: &str,
        limit: usize,
    ) -> Vec<KadKeywordPublishCandidate> {
        // The catalog scan can predate admission, or be absent for a fallback.
        // All rows in a packet share one target and one admission instant.
        if limit == 0 || !self.keyword_target_available(keyword, now) {
            return Vec::new();
        }
        let due = |entry: &Ed2kSharedEntry| self.keyword_file_due(&entry.file_hash, keyword, now);
        if catalog.len() <= KAD_SHARED_FILE_PUBLISH_SCAN_BUDGET
            || catalog.indexed_source_filter().is_none()
        {
            if !self.keyword_file_due(trigger, keyword, now) {
                return Vec::new();
            }
            return select_kad_keyword_files(catalog, now_unix_ms, trigger, keyword, limit, due);
        }
        let Some(start) = trigger
            .parse::<Ed2kHash>()
            .ok()
            .and_then(|id| catalog.index_by_hash(&id))
        else {
            return Vec::new();
        };
        // Priority and rank jitter can pick any slot in a keyword group.
        // Forward-only scans fragment a group when a later slot triggers it.
        // Inspect both sides in the same bounded row budget.
        // Limit the two arcs together so a short catalog cannot repeat a file.
        let len = catalog.len();
        let preceding = (limit - 1).min(len - 1);
        let following = limit.min(len - 1 - preceding);
        let before = (0..start).rev().chain((start + 1..len).rev());
        let after = (start + 1..len).chain(0..start);
        let mut selected = std::iter::once(start)
            .chain(before.take(preceding))
            .chain(after.take(following))
            .filter_map(|sequence| {
                let entry = &catalog[sequence];
                if !kad_keyword_publish_eligible(entry)
                    || !due(entry)
                    || !crate::ed2k_sources::contains_publish_keyword(&entry.display_name, keyword)
                {
                    return None;
                }
                Some(RankedShare {
                    rank: shared_entry_publish_rank(entry, sequence, 0, now_unix_ms),
                    entry,
                })
            })
            .collect::<Vec<_>>();
        let Some(first) = selected
            .first()
            .filter(|row| row.entry.file_hash == trigger)
        else {
            return Vec::new();
        };
        let rank = first.rank;
        let wrapped =
            |row: &RankedShare<'_>| crate::compare_shared_publish_rank(&row.rank, &rank).is_lt();
        selected.sort_unstable_by(|a, b| {
            wrapped(a)
                .cmp(&wrapped(b))
                .then_with(|| compare_ranked_shares(a, b))
        });
        selected
            .into_iter()
            .take(limit)
            .filter_map(|row| kad_keyword_publish_candidate_from_shared_entry(row.entry).ok())
            .collect()
    }
}

fn ranked_turns<'a>(
    since_first: u8,
    rows: impl Iterator<Item = (i64, RankedShare<'a>)>,
) -> impl Iterator<Item = &'a Ed2kSharedEntry> {
    let (mut first, mut refresh): (Vec<_>, Vec<_>) = rows.partition(|(stamp, _)| *stamp == FIRST);
    for group in [&mut first, &mut refresh] {
        group.sort_unstable_by(|(a, left), (b, right)| {
            a.cmp(b).then_with(|| compare_ranked_shares(left, right))
        });
    }
    turns(since_first, first, refresh).map(|(_, row)| row.entry)
}
