//! Per-file Kad (re)publish due-time scheduling (oracle `CSharedFileList::Publish`).
//!
//! The master does **not** republish every shared file on a flat interval. It
//! keeps a per-file timestamp for the next keyword publish and the next source
//! publish, and on each `Publish()` tick it only (re)publishes a file whose
//! per-file timer is due:
//!
//! - **Keyword**: `CPublishKeyword::SetNextPublishTime(tNow + KADEMLIAREPUBLISHTIMEK)`
//!   with `KADEMLIAREPUBLISHTIMEK = HR2S(24)` (24h) — SharedFileList.cpp:3150,
//!   Opcodes.h:78.
//! - **Source**: `CKnownFile::SetLastPublishTimeKadSrc(tNow + KADEMLIAREPUBLISHTIMES)`
//!   with `KADEMLIAREPUBLISHTIMES = HR2S(5)` (5h) — KnownFile.cpp:1839,
//!   Opcodes.h:76. Due when `tNow >= GetLastPublishTimeKadSrc()`
//!   (`IsKadSourcePublishDue`, SharedFileList.cpp:240).
//!
//! Previously the Rust publish loop republished every shared file's keyword AND
//! source on one flat `kad_republish_interval_secs` (default 30 min), which
//! over-publishes keywords ~48x and sources ~10x versus the master and risks a
//! live-network ban. This tracker restores the per-file, per-kind due gating.

mod order;
mod selection;

use crate::source_publish::SourcePublishReachability;
use emulebb_kad_proto::NodeId;
use emulebb_metadata::{
    KAD_KEYWORD_LOAD_DEFERRAL_LIMIT, MetadataKadKeywordLoadDeferral, MetadataKadOutboundPublish,
    MetadataKadOutboundPublishKey, MetadataKadSourceRoute,
};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};
use std::{net::SocketAddrV4, num::NonZeroU64};

/// Master keyword republish interval: `KADEMLIAREPUBLISHTIMEK = HR2S(24)` (24h),
/// Opcodes.h:78.
pub(crate) const KAD_KEYWORD_REPUBLISH_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Master source republish interval: `KADEMLIAREPUBLISHTIMES = HR2S(5)` (5h),
/// Opcodes.h:76.
pub(crate) const KAD_SOURCE_REPUBLISH_INTERVAL: Duration = Duration::from_secs(5 * 60 * 60);

/// Master notes (comment/rating) republish interval:
/// `KADEMLIAREPUBLISHTIMEN = HR2S(24)` (24h), Opcodes.h:77
/// (`CKnownFile::PublishNotes`).
pub(crate) const KAD_NOTES_REPUBLISH_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// Distinct files. A completed file contributes only its next keyword,
/// regardless of the number of words or the size of its last packet.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PublishDemand {
    pub eligible: usize,
    pub source_first: usize,
    pub source_overdue: usize,
    pub keyword_eligible: usize,
    pub keyword_first: usize,
    pub keyword_overdue: usize,
    pub max_source_overdue: Duration,
    pub max_keyword_overdue: Duration,
    pub complete: bool,
}

/// Inputs to the master `CSharedFileList::Publish` firewall/buddy gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KadPublishGateInput {
    /// Kad is connected/bootstrapped (`CKademlia::IsConnected()`).
    pub kad_connected: bool,
    /// We advertise the eD2k/Kad TCP-firewalled (LowID) bit (`IsFirewalled()`).
    pub tcp_firewalled: bool,
    /// We have an established outgoing buddy relay
    /// (`clientlist->GetBuddyStatus() == Connected`).
    pub buddy_connected: bool,
    /// Our Kad UDP port is verified open. The master's
    /// `(IsFirewalledUDP(true) || !IsVerified())` term is true (i.e. UDP not
    /// usable) exactly when the UDP port is *not* verified-open, so this single
    /// flag captures both sub-conditions.
    pub udp_open: bool,
}

/// Whether `CSharedFileList::Publish` would emit publishes now.
///
/// Mirrors the gate at SharedFileList.cpp:3066-3076:
/// publish only when connected, and *not* in the firewalled-and-unreachable
/// state (`IsFirewalled() && BuddyStatus != Connected &&
/// (IsFirewalledUDP(true) || !IsVerified())`). The `GetCount()` / `GetPublish()`
/// terms are handled by the caller (it skips when there is nothing to publish
/// and only runs post-bootstrap).
#[must_use]
pub(crate) fn kad_publish_allowed(input: KadPublishGateInput) -> bool {
    if !input.kad_connected {
        return false;
    }
    let firewalled_and_unreachable =
        input.tcp_firewalled && !input.buddy_connected && !input.udp_open;
    !firewalled_and_unreachable
}

/// Whether a file has any user-set comment/rating worth publishing as a Kad note
/// (master `CKnownFile::PublishNotes`: `!GetFileComment().IsEmpty() ||
/// GetFileRating() > 0`). Pure so the notes gating is unit-testable.
#[must_use]
pub(crate) fn file_has_publishable_note(comment: &str, rating: u8) -> bool {
    !comment.is_empty() || rating > 0
}

fn duration_nanos(duration: Duration) -> i64 {
    i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX)
}

fn elapsed_since_publish(now_nanos: i64, published_nanos: i64) -> Duration {
    Duration::from_nanos(now_nanos.saturating_sub(published_nanos).max(0) as u64)
}

/// A local refusal has a short retry deadline but no publication time or
/// attempt owner. Keep it in the existing per-file slot, out of SQLite.
#[derive(Debug, Clone, Copy, Default)]
enum FileClock<T> {
    #[default]
    Due,
    DeferredUntil(i64),
    Started(T),
}

impl<T: Copy> FileClock<T> {
    fn started(self) -> Option<T> {
        match self {
            Self::Started(value) => Some(value),
            Self::Due | Self::DeferredUntil(_) => None,
        }
    }

    fn deadline(self, next: impl FnOnce(T) -> i64) -> i64 {
        match self {
            Self::Due => order::FIRST,
            Self::DeferredUntil(at) => at,
            Self::Started(value) => next(value),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct FilePublishState {
    indexed: order::Deadlines,
    last_source: FileClock<SourcePublication>,
    mixed_lookup_retry_used: bool,
    last_notes: FileClock<i64>,
    keywords: HashMap<String, i64>,
    keyword_terms: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SourcePublishAttempt(NonZeroU64);

#[derive(Debug, Clone, Copy)]
struct SourcePublication {
    at_nanos: i64,
    origin: SourceOrigin,
}

#[derive(Debug, Clone, Copy)]
enum SourceOrigin {
    Restored(Option<MetadataKadSourceRoute>),
    Live {
        buddy_endpoint: Option<SocketAddrV4>,
        attempt: SourcePublishAttempt,
    },
}

impl SourcePublication {
    fn attempt(self) -> Option<SourcePublishAttempt> {
        match self.origin {
            SourceOrigin::Live { attempt, .. } => Some(attempt),
            SourceOrigin::Restored(_) => None,
        }
    }
}

/// Node-load average above which a completed keyword store defers that
/// keyword's republish (oracle `GetNodeLoad() > 20`, Search.cpp:166).
const KEYWORD_LOAD_DEFER_THRESHOLD: u32 = 20;

/// Full-scale keyword load deferral (oracle `DAY2S(7)`): a keyword whose
/// answering nodes average load 100 is not republished for 7 days; lower
/// averages defer proportionally (`DAY2S(7) * (load / 100.0)`).
const KEYWORD_LOAD_DEFER_FULL_SECS: u64 = 7 * 24 * 60 * 60;

#[derive(Debug, Default)]
struct KeywordDeferrals {
    by_target: HashMap<[u8; 16], Instant>,
    by_deadline: BTreeSet<(Instant, [u8; 16])>,
}

impl KeywordDeferrals {
    fn insert(&mut self, target: [u8; 16], deadline: Instant, limit: usize) -> bool {
        if let Some(&old_deadline) = self.by_target.get(&target) {
            if old_deadline >= deadline {
                return false;
            }
            self.by_deadline.remove(&(old_deadline, target));
        } else if self.by_target.len() >= limit
            && let Some(&(earliest, evicted)) = self.by_deadline.first()
        {
            if (deadline, target) <= (earliest, evicted) {
                return false;
            }
            self.by_deadline.pop_first();
            self.by_target.remove(&evicted);
        }
        self.by_target.insert(target, deadline);
        self.by_deadline.insert((deadline, target));
        true
    }

    fn prune(&mut self, now: Instant) {
        while let Some(&(deadline, target)) = self.by_deadline.first() {
            if deadline > now {
                break;
            }
            self.by_deadline.pop_first();
            self.by_target.remove(&target);
        }
    }
}

/// A conservative proof that a prefix of the current catalog cannot start
/// work before its earliest deadline. It owns no file list or rank cache.
#[derive(Debug)]
struct QuietScan {
    revision: emulebb_ed2k::ed2k_transfer::ShareMembershipRevision,
    buddy: Option<SocketAddrV4>,
    inspected: usize,
    eligible: usize,
    until_nanos: i64,
}

/// Tracks per-file keyword/source last-publish times so each kind is only
/// republished once its master interval has elapsed.
#[derive(Debug)]
pub(crate) struct KadPublishSchedule {
    // A signed offset keeps publish ages from before this process or boot.
    clock_epoch: Instant,
    index: selection::Index,
    files: HashMap<String, FilePublishState>,
    membership: Option<(emulebb_ed2k::ed2k_transfer::ShareMembershipRevision, usize)>,
    /// Per-keyword load deferrals (oracle `CIndexed::AddLoad` keyed by the
    /// keyword target id — global across files sharing the keyword).
    keyword_load_deferrals: KeywordDeferrals,
    // Local RPC admission resets with the process. Never persist this as
    // remote load or as a successful 24-hour publication.
    keyword_pacing: KeywordDeferrals,
    quiet: Option<QuietScan>,
    next_cursor: usize,
    last_source_attempt: u64,
    last_source_ip: Option<std::net::Ipv4Addr>,
    last_source_route: Option<MetadataKadSourceRoute>,
    source_udp_verified: bool,
    retired_source_attempt: Option<u64>,
    // At most one failed physical check per 2 s tick. Preserve a short
    // cooldown for missing partials, with no per-catalog-entry allocation.
    unavailable_partials: std::collections::VecDeque<([u8; 16], Instant)>,
}

impl KadPublishSchedule {
    pub(crate) fn new() -> Self {
        Self {
            clock_epoch: Instant::now(),
            index: selection::Index::default(),
            files: HashMap::new(),
            membership: None,
            keyword_load_deferrals: KeywordDeferrals::default(),
            keyword_pacing: KeywordDeferrals::default(),
            quiet: None,
            next_cursor: 0,
            last_source_attempt: 0,
            last_source_ip: None,
            last_source_route: None,
            source_udp_verified: false,
            retired_source_attempt: None,
            unavailable_partials: std::collections::VecDeque::new(),
        }
    }

    pub(crate) fn partial_probe_due(&self, hash: [u8; 16], now: Instant) -> bool {
        !self
            .unavailable_partials
            .iter()
            .any(|(other, until)| *other == hash && *until > now)
    }

    pub(crate) fn defer_unavailable_partial(&mut self, hash: [u8; 16], now: Instant) {
        self.unavailable_partials
            .retain(|(other, until)| *other != hash && *until > now);
        if self.unavailable_partials.len() == 16 {
            self.unavailable_partials.pop_front();
        }
        self.unavailable_partials
            .push_back((hash, now + Duration::from_secs(30)));
    }

    fn monotonic_nanos(&self, at: Instant) -> i64 {
        if at >= self.clock_epoch {
            duration_nanos(at.duration_since(self.clock_epoch))
        } else {
            -duration_nanos(self.clock_epoch.duration_since(at))
        }
    }

    fn publish_wall_ms(&self, last: i64, now: Instant, wall_now_ms: i64) -> i64 {
        let elapsed = elapsed_since_publish(self.monotonic_nanos(now), last);
        wall_now_ms.saturating_sub(i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX))
    }

    /// Whether the file's keyword publish is due (never published, or the 24h
    /// keyword interval has elapsed since the last keyword publish) and the
    /// keyword itself is not load-deferred (oracle `CIndexed::SendStoreRequest`
    /// refuses a keyword with a live load entry).
    pub(crate) fn keyword_due(&self, file_hash: &str, keyword: &str, now: Instant) -> bool {
        self.keyword_file_due(file_hash, keyword, now)
            && self.keyword_target_available(keyword, now)
    }

    fn last_keyword(&self, file_hash: &str, keyword: &str) -> Option<i64> {
        self.files
            .get(file_hash)
            .and_then(|state| state.keywords.get(keyword))
            .copied()
    }

    pub(super) fn has_keyword_clock(&self, file_hash: &str, keyword: &str) -> bool {
        self.last_keyword(file_hash, keyword).is_some()
    }

    fn keyword_file_due(&self, file_hash: &str, keyword: &str, now: Instant) -> bool {
        self.last_keyword(file_hash, keyword).is_none_or(|last| {
            elapsed_since_publish(self.monotonic_nanos(now), last) >= KAD_KEYWORD_REPUBLISH_INTERVAL
        })
    }

    fn keyword_target_available(&self, keyword: &str, now: Instant) -> bool {
        if self.keyword_load_deferrals.by_target.is_empty()
            && self.keyword_pacing.by_target.is_empty()
        {
            return true;
        }
        let target = crate::keyword_target(keyword).to_be_bytes();
        [&self.keyword_load_deferrals, &self.keyword_pacing]
            .into_iter()
            .all(|holds| {
                holds
                    .by_target
                    .get(&target)
                    .is_none_or(|&deadline| now >= deadline)
            })
    }

    /// Successive batches for a word converge on the same contacts. One
    /// 150-file batch already consumes their three KEY permits. Keep this
    /// independent of the per-file clocks so other terms remain eligible.
    pub(crate) fn pace_keyword(&mut self, target: NodeId, now: Instant) {
        // Ten starts per two seconds, plus up to 32 in-flight completions
        // over a minute. Keep a hard bound even if those limits change.
        const MAX_TARGETS: usize = 512;
        self.keyword_pacing.prune(now);
        self.keyword_pacing.insert(
            target.to_be_bytes(),
            now + emulebb_kad_dht::DESTINATION_WINDOW,
            MAX_TARGETS,
        );
    }

    /// A busy lookup never acquired a permit. Only the owner of this
    /// reservation may cancel it, even if the same target was reused.
    pub(crate) fn cancel_keyword_pacing(&mut self, target: NodeId, started_at: Instant) {
        let id = target.to_be_bytes();
        let until = started_at + emulebb_kad_dht::DESTINATION_WINDOW;
        if self.keyword_pacing.by_target.get(&id) == Some(&until) {
            self.keyword_pacing.by_target.remove(&id);
            self.keyword_pacing.by_deadline.remove(&(until, id));
        }
    }

    /// Apply the average `KADEMLIA2_PUBLISH_RES` load of a completed keyword
    /// store: above the oracle threshold the keyword is deferred
    /// proportionally, up to 7 days at load 100 (Search.cpp:166-167 →
    /// `CIndexed::AddLoad`). Return the wall-clock deadline for durable storage
    /// after applying the monotonic deadline in memory.
    pub(crate) fn defer_keyword_by_load(
        &mut self,
        target: NodeId,
        node_load: u32,
        now: Instant,
        wall_now_s: i64,
    ) -> Option<MetadataKadKeywordLoadDeferral> {
        if node_load <= KEYWORD_LOAD_DEFER_THRESHOLD {
            return None;
        }
        let seconds = KEYWORD_LOAD_DEFER_FULL_SECS * u64::from(node_load.min(100)) / 100;
        let target_node_id = target.to_be_bytes();
        self.prune_keyword_load_deferrals(now);
        let inserted = self.keyword_load_deferrals.insert(
            target_node_id,
            now + Duration::from_secs(seconds),
            KAD_KEYWORD_LOAD_DEFERRAL_LIMIT,
        );
        self.index.rescan |= inserted;
        inserted.then_some(MetadataKadKeywordLoadDeferral {
            target_node_id,
            deferred_until_s: wall_now_s.saturating_add(seconds as i64),
        })
    }

    pub(crate) fn hydrate_keyword_load_deferral(
        &mut self,
        deferral: MetadataKadKeywordLoadDeferral,
        now: Instant,
        wall_now_s: i64,
    ) {
        let remaining = deferral.deferred_until_s.saturating_sub(wall_now_s);
        if remaining > 0 {
            // WHY: A backward wall-clock adjustment must never restore more
            // than the original seven-day monotonic deferral.
            let seconds = (remaining as u64).min(KEYWORD_LOAD_DEFER_FULL_SECS);
            self.keyword_load_deferrals.insert(
                deferral.target_node_id,
                now + Duration::from_secs(seconds),
                KAD_KEYWORD_LOAD_DEFERRAL_LIMIT,
            );
        }
    }

    pub(crate) fn prune_keyword_load_deferrals(&mut self, now: Instant) {
        let count = self.keyword_load_deferrals.by_target.len();
        self.keyword_load_deferrals.prune(now);
        self.index.rescan |= self.keyword_load_deferrals.by_target.len() != count;
    }

    /// A changed public address invalidates old source attempts in constant
    /// time. Retain the normal scan cursor, send budgets and other clocks.
    pub(crate) fn observe_source_ip(&mut self, ip: Option<std::net::Ipv4Addr>) {
        if let Some(ip) = ip {
            match self.last_source_ip.replace(ip) {
                // The first address may differ from a restored advertisement.
                None => {
                    self.quiet = None;
                    self.index.rescan = true;
                }
                Some(old) if old != ip => self.retire_source_attempts(),
                Some(_) => {}
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn observe_source_route(
        &mut self,
        reachability: SourcePublishReachability,
        tcp_port: u16,
        udp_port: u16,
    ) {
        self.observe_source_advertisement(
            reachability,
            self.last_source_ip,
            tcp_port,
            udp_port,
            Some(udp_port),
        );
    }

    /// Keep the actual advertised port for a new admission. A bound socket
    /// alone cannot disprove a restored external mapping during startup.
    pub(crate) fn observe_source_advertisement(
        &mut self,
        reachability: SourcePublishReachability,
        public_ip: Option<std::net::Ipv4Addr>,
        tcp_port: u16,
        internal_udp_port: u16,
        verified_udp_port: Option<u16>,
    ) {
        self.observe_source_ip(public_ip);
        let route = MetadataKadSourceRoute {
            reachability,
            public_ip,
            tcp_port,
            udp_port: verified_udp_port.unwrap_or(internal_udp_port),
        };
        let verified = verified_udp_port.is_some();
        let previous = self.last_source_route.replace(route);
        if previous.is_none() || verified != self.source_udp_verified {
            self.quiet = None;
            self.index.rescan = true;
        }
        self.source_udp_verified = verified;
        if previous.is_some_and(|old| {
            old.reachability != route.reachability
                || old.tcp_port != tcp_port
                || old.udp_port != route.udp_port
        }) {
            self.retire_source_attempts();
        }
    }

    pub(crate) fn source_snapshot(&self) -> Option<MetadataKadSourceRoute> {
        self.last_source_route
    }

    fn retire_source_attempts(&mut self) {
        self.quiet = None;
        self.index.rescan = true;
        self.retired_source_attempt = Some(self.last_source_attempt);
    }

    fn current_source(&self, source: &SourcePublication, buddy: Option<SocketAddrV4>) -> bool {
        match source.origin {
            SourceOrigin::Live {
                attempt,
                buddy_endpoint,
            } => {
                self.retired_source_attempt
                    .is_none_or(|last| attempt.0.get() > last)
                    && (buddy.is_none() || buddy == buddy_endpoint)
            }
            // Pre-154 clocks expire normally within five hours. There is no
            // evidence for invalidating the entire library on upgrade.
            SourceOrigin::Restored(None) => true,
            // Restart can interrupt a bounded refresh. Compare each file at
            // selection time, without treating its history as a live attempt.
            SourceOrigin::Restored(Some(saved)) => {
                saved
                    .public_ip
                    .zip(self.last_source_ip)
                    .is_none_or(|(old, now)| old == now)
                    && self.last_source_route.is_none_or(|live| {
                        saved.reachability == live.reachability
                            && saved.tcp_port == live.tcp_port
                            && (!self.source_udp_verified || saved.udp_port == live.udp_port)
                    })
            }
        }
    }

    /// A verified Buddy endpoint change makes the source due before its usual interval.
    pub(crate) fn source_due(
        &self,
        file_hash: &str,
        now: Instant,
        current_buddy_endpoint: Option<SocketAddrV4>,
    ) -> bool {
        self.files.get(file_hash).is_none_or(|state| {
            let at = self.monotonic_nanos(now);
            state.last_source.deadline(|source| {
                if self.current_source(&source, current_buddy_endpoint) {
                    source
                        .at_nanos
                        .saturating_add(duration_nanos(KAD_SOURCE_REPUBLISH_INTERVAL))
                } else {
                    order::FIRST
                }
            }) <= at
        })
    }

    /// Record that the file's keyword was (re)published at `now`.
    pub(crate) fn mark_keyword_published(&mut self, file_hash: &str, keyword: &str, now: Instant) {
        let published_at = self.monotonic_nanos(now);
        let first = self
            .files
            .entry(file_hash.to_string())
            .or_default()
            .keywords
            .insert(keyword.to_string(), published_at)
            .is_none();
        self.keyword_clock_changed(file_hash, Some((now, first)));
    }

    // A withdrawal or filename change can release a file for a new start
    // while an older search is still finishing. Only its own clock can settle.
    pub(crate) fn owns_keyword_attempt(
        &self,
        file_hash: &str,
        keyword: &str,
        started_at: Instant,
    ) -> bool {
        self.last_keyword(file_hash, keyword) == Some(self.monotonic_nanos(started_at))
    }

    pub(crate) fn owns_notes_attempt(&self, file_hash: &str, started_at: Instant) -> bool {
        self.files
            .get(file_hash)
            .and_then(|state| state.last_notes.started())
            == Some(self.monotonic_nanos(started_at))
    }

    /// Record that the file's source was (re)published at `now`.
    pub(crate) fn mark_source_published(
        &mut self,
        file_hash: &str,
        now: Instant,
        buddy_endpoint: Option<SocketAddrV4>,
    ) -> SourcePublishAttempt {
        let generation = self
            .last_source_attempt
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .expect("source publish attempt counter exhausted");
        self.last_source_attempt = generation.get();
        let attempt = SourcePublishAttempt(generation);
        let at_nanos = self.monotonic_nanos(now);
        let state = self.files.entry(file_hash.to_string()).or_default();
        let first = state.last_source.started().is_none();
        // Replacing an elapsed or retired attempt starts a fresh interval.
        // Local deferral and a busy slot must preserve the retry limit.
        if !first {
            state.mixed_lookup_retry_used = false;
        }
        state.last_source = FileClock::Started(SourcePublication {
            at_nanos,
            origin: SourceOrigin::Live {
                buddy_endpoint,
                attempt,
            },
        });
        self.source_clock_changed(file_hash, Some(first));
        attempt
    }

    fn last_source(&self, file_hash: &str) -> Option<SourcePublication> {
        self.files
            .get(file_hash)
            .and_then(|state| state.last_source.started())
    }

    // A retired route can make a refresh due early. Its prior clock still
    // distinguishes the file from one without a source publication.
    pub(super) fn has_source_clock(&self, file_hash: &str) -> bool {
        self.last_source(file_hash).is_some()
    }

    pub(crate) fn owns_source_attempt(
        &self,
        file_hash: &str,
        attempt: SourcePublishAttempt,
    ) -> bool {
        self.last_source(file_hash)
            .filter(|source| self.current_source(source, None))
            .and_then(SourcePublication::attempt)
            == Some(attempt)
    }

    /// A retired result can end its own pending display, never a replacement.
    pub(crate) fn is_latest_source_attempt(
        &self,
        file_hash: &str,
        attempt: SourcePublishAttempt,
    ) -> bool {
        self.last_source(file_hash)
            .and_then(SourcePublication::attempt)
            == Some(attempt)
    }

    /// Whether the file's notes (comment/rating) publish is due (never published,
    /// or the 24h notes interval has elapsed). The caller additionally gates this
    /// on the file actually having a comment/rating (master
    /// `CKnownFile::PublishNotes`: only when `!comment.IsEmpty() || rating > 0`).
    pub(crate) fn notes_due(&self, file_hash: &str, now: Instant) -> bool {
        self.files.get(file_hash).is_none_or(|state| {
            state
                .last_notes
                .deadline(|last| last.saturating_add(duration_nanos(KAD_NOTES_REPUBLISH_INTERVAL)))
                <= self.monotonic_nanos(now)
        })
    }

    /// Reset NOTES for the next tick or the supplied local retry deadline.
    /// Editing a comment or rating uses the next tick, like the oracle
    /// from `CKnownFile::SetFileComment`/`SetFileRating` (KnownFile.cpp:1340,1360)
    /// when a comment/rating actually changes, so the edited note republishes
    /// promptly instead of waiting up to the 24h interval. Only the notes clock
    /// is touched; source/keyword timers are unaffected.
    pub(crate) fn reset_notes(&mut self, file_hash: &str, retry_at: Option<Instant>) {
        let retry = retry_at.map(|at| self.monotonic_nanos(at));
        self.quiet = None;
        if let Some(state) = self.files.get_mut(file_hash) {
            state.last_notes = retry.map_or(FileClock::Due, FileClock::DeferredUntil);
            self.notes_clock_changed(file_hash);
        }
    }

    /// Grant one extra source lookup when pacing and timeouts together
    /// prevented a STORE. The caller has checked the current attempt owner.
    pub(crate) fn take_source_lookup_retry(&mut self, file_hash: &str) -> bool {
        let Some(state) = self.files.get_mut(file_hash) else {
            return false;
        };
        state.last_source.started().is_some()
            && !std::mem::replace(&mut state.mixed_lookup_retry_used, true)
    }

    /// Reset SOURCE for the next tick or the supplied local retry deadline.
    /// A busy search retries immediately, like the oracle
    /// when the source store search could not be CREATED
    /// (`PrepareLookup(STOREFILE, ...) == NULL`, SharedFileList.cpp:3389-3390) —
    /// nothing was sent, so the advanced-at-admission clock is rolled back for an
    /// immediate retry instead of waiting the 5h interval. Only the source clock
    /// is touched; keyword/notes timers are unaffected.
    pub(crate) fn reset_source(&mut self, file_hash: &str, retry_at: Option<Instant>) {
        let retry = retry_at.map(|at| self.monotonic_nanos(at));
        self.quiet = None;
        if let Some(state) = self.files.get_mut(file_hash) {
            state.last_source = retry.map_or(FileClock::Due, FileClock::DeferredUntil);
            self.source_clock_changed(file_hash, None);
        }
    }

    /// Reset the file's KEYWORD publish clock for one keyword so `keyword_due`
    /// becomes true on the next tick. Used to roll back the advanced-at-admission
    /// keyword clock when the keyword store search could not be CREATED (no search
    /// permit — nothing was sent), the oracle `PrepareLookup == NULL` analog for
    /// the keyword kind. Only this (file, keyword) pair is affected; sibling
    /// keywords and the source/notes timers are unaffected.
    pub(crate) fn reset_keyword(&mut self, file_hash: &str, keyword: &str) {
        self.quiet = None;
        if let Some(state) = self.files.get_mut(file_hash) {
            state.keywords.remove(keyword);
            self.keyword_clock_changed(file_hash, None);
        }
    }

    /// Record that the file's notes were (re)published at `now`.
    pub(crate) fn mark_notes_published(&mut self, file_hash: &str, now: Instant) {
        let published_at = self.monotonic_nanos(now);
        self.files
            .entry(file_hash.to_string())
            .or_default()
            .last_notes = FileClock::Started(published_at);
        self.notes_clock_changed(file_hash);
    }

    /// Wall-clock ms of the file's last **source** publish (0 = never), for the
    /// balanced publish-rank age term. Mirrors the oracle source selection which
    /// ranks due files by `GetLastPublishTimeKadSrc()` (SharedFileList.cpp:3377);
    /// a never-published file returns 0 so `GetPublishAgeScore` treats it as
    /// most-overdue (max age boost). Reconstruct wall-clock ms from the elapsed
    /// monotonic interval relative to `now_instant` and `now_unix_ms`.
    pub(crate) fn source_last_publish_unix_ms(
        &self,
        file_hash: &str,
        now_instant: Instant,
        now_unix_ms: i64,
    ) -> i64 {
        self.last_source(file_hash)
            .filter(|source| self.current_source(source, None))
            .map(|source| self.publish_wall_ms(source.at_nanos, now_instant, now_unix_ms))
            .unwrap_or(0)
    }

    /// Wall-clock ms of the file's last **notes** publish (0 = never), for the
    /// balanced publish-rank age term. Mirrors the oracle notes selection which
    /// ranks due files by `GetLastPublishTimeKadNotes()` (SharedFileList.cpp:3424)
    /// — a clock distinct from the source clock above.
    pub(crate) fn notes_last_publish_unix_ms(
        &self,
        file_hash: &str,
        now_instant: Instant,
        now_unix_ms: i64,
    ) -> i64 {
        self.files
            .get(file_hash)
            .and_then(|state| state.last_notes.started())
            .map(|last| self.publish_wall_ms(last, now_instant, now_unix_ms))
            .unwrap_or(0)
    }

    pub(crate) fn hydrate_published(
        &mut self,
        publish: MetadataKadOutboundPublish,
        wall_now_s: i64,
        now: Instant,
    ) {
        self.quiet = None;
        self.index.rescan = true;
        let elapsed_s = wall_now_s.saturating_sub(publish.published_at_s).max(0);
        let age = Duration::from_secs(elapsed_s as u64);
        let published_at = self
            .monotonic_nanos(now)
            .saturating_sub(duration_nanos(age));
        let state = self.files.entry(publish.file_hash).or_default();
        match publish.key {
            MetadataKadOutboundPublishKey::Keyword(keyword) => {
                state
                    .keywords
                    .insert(keyword.as_str().to_owned(), published_at);
            }
            MetadataKadOutboundPublishKey::Source => {
                state.last_source = FileClock::Started(SourcePublication {
                    at_nanos: published_at,
                    origin: SourceOrigin::Restored(publish.source_route),
                });
            }
            MetadataKadOutboundPublishKey::Notes => {
                state.last_notes = FileClock::Started(published_at)
            }
        }
    }

    /// Drop bookkeeping for files no longer shared, so the map cannot grow
    /// without bound as transfers come and go. `keep` is the set of currently
    /// publishable file hashes.
    #[cfg(test)]
    pub(crate) fn retain_only<'a>(&mut self, keep: impl IntoIterator<Item = &'a str>) {
        let keep: HashSet<&str> = keep.into_iter().collect();
        self.files.retain(|hash, _| keep.contains(hash.as_str()));
    }

    /// Inspect at most one physical window. A due row, uncertain clock or
    /// incomplete scan always falls back to the ordinary ranked selection.
    /// Once the prefix covers the catalog, quiet ticks cost one revision
    /// check until the first deadline or an invalidation.
    pub(crate) fn quiet_population(
        &mut self,
        catalog: &emulebb_ed2k::ed2k_transfer::IndexedSharedCatalog,
        now: Instant,
        buddy: Option<SocketAddrV4>,
        budget: usize,
    ) -> Option<usize> {
        let at = self.monotonic_nanos(now);
        let mut scan = self
            .quiet
            .take()
            .filter(|scan| {
                scan.buddy == buddy
                    && at < scan.until_nanos
                    && catalog.publication_inputs_current(&scan.revision)
            })
            .unwrap_or_else(|| QuietScan {
                revision: catalog.source_membership_revision(),
                buddy,
                inspected: 0,
                eligible: 0,
                until_nanos: i64::MAX,
            });
        for entry in catalog.iter().skip(scan.inspected).take(budget) {
            if entry.is_share_source() {
                let Some(deadline) = self.earliest_publish(entry, buddy) else {
                    break;
                };
                if deadline <= at {
                    break;
                }
                scan.until_nanos = scan.until_nanos.min(deadline);
                scan.eligible += 1;
            }
            scan.inspected += 1;
        }
        let quiet = (scan.inspected == catalog.len()).then_some(scan.eligible);
        self.quiet = Some(scan);
        quiet
    }

    fn earliest_publish(
        &self,
        entry: &crate::Ed2kSharedEntry,
        buddy: Option<SocketAddrV4>,
    ) -> Option<i64> {
        let state = self.files.get(&entry.file_hash)?;
        let source = state.last_source.started()?;
        if !self.current_source(&source, buddy) {
            return None;
        }
        let mut deadline = source
            .at_nanos
            .saturating_add(duration_nanos(KAD_SOURCE_REPUBLISH_INTERVAL));
        if file_has_publishable_note(&entry.comment, entry.rating) {
            deadline = deadline.min(
                state
                    .last_notes
                    .started()?
                    .saturating_add(duration_nanos(KAD_NOTES_REPUBLISH_INTERVAL)),
            );
        }
        // Preserve normal pruning of old filename terms, including on partials.
        // A temporary global keyword deferral cannot be relied on after eviction.
        if state.keyword_terms != crate::significant_keyword_words_unique(&entry.display_name) {
            return None;
        }
        if entry.verified_complete {
            for term in &state.keyword_terms {
                let last = state.keywords.get(term)?;
                deadline = deadline
                    .min(last.saturating_add(duration_nanos(KAD_KEYWORD_REPUBLISH_INTERVAL)));
            }
        }
        Some(deadline)
    }

    pub(crate) fn source_count_hint(&self) -> usize {
        self.membership.as_ref().map_or(0, |(_, count)| *count)
    }

    /// Reconcile both publication maps even if today's tick cannot send.
    /// The count and revision describe exactly the same locked snapshot.
    pub(crate) fn reconcile_catalog(
        &mut self,
        catalog: &emulebb_ed2k::ed2k_transfer::IndexedSharedCatalog,
        publication: &crate::shared_file_publication::SharedKadFilePublication,
    ) -> usize {
        self.index.dirty |= self
            .membership
            .as_ref()
            .is_none_or(|(revision, _)| !catalog.publication_inputs_current(revision));
        if let Some((revision, count)) = &mut self.membership
            && let Some(changes) = catalog.source_membership_changes(revision)
        {
            for (hash, added) in changes {
                if added {
                    *count += 1;
                } else {
                    *count -= 1;
                    if let Some(mut state) = self.files.remove(hash) {
                        self.index.forget(hash, &mut state);
                    }
                    publication.forget(hash);
                }
            }
            *revision = catalog.source_membership_revision();
            return *count;
        }

        // A well-formed catalog already owns the exact source index. Do not
        // allocate a second whole-library set for an initial or bulk snapshot.
        let count = if let Some(keep) = catalog.indexed_source_filter() {
            let count = catalog
                .iter()
                .filter(|entry| entry.is_share_source())
                .count();
            self.files.retain(|hash, state| {
                let active = keep(hash);
                if !active {
                    self.index.forget(hash, state);
                }
                active
            });
            publication.retain_matching(keep);
            count
        } else {
            // First-occurrence indexing cannot represent these exceptional
            // rows. Preserve exact case-sensitive set semantics for them.
            let keep: HashSet<&str> = catalog
                .iter()
                .filter(|entry| entry.is_share_source())
                .map(|entry| entry.file_hash.as_str())
                .collect();
            self.files.retain(|hash, state| {
                let active = keep.contains(hash.as_str());
                if !active {
                    self.index.forget(hash, state);
                }
                active
            });
            publication.retain_matching(|hash| keep.contains(hash));
            keep.len()
        };
        self.membership = Some((catalog.source_membership_revision(), count));
        count
    }

    #[cfg(test)]
    pub(crate) fn retain_only_set(&mut self, keep: &HashSet<String>) {
        self.files.retain(|hash, _| keep.contains(hash));
    }

    /// Update remembered filename-derived keyword terms for one file, pruning only
    /// that file's keyword clocks when the derived set actually changed. Returns
    /// true when pruning ran.
    pub(crate) fn sync_keyword_terms(&mut self, file_hash: &str, keep_keywords: &[String]) -> bool {
        let state = self.files.entry(file_hash.to_string()).or_default();
        if state.keyword_terms.as_slice() == keep_keywords {
            return false;
        }

        let keep_set = keep_keywords
            .iter()
            .map(String::as_str)
            .collect::<std::collections::HashSet<_>>();
        state
            .keywords
            .retain(|keyword, _| keep_set.contains(keyword.as_str()));
        state.keyword_terms = keep_keywords.to_vec();
        true
    }

    /// Rotating scan cursor for budgeted publish rounds. The publish loop uses
    /// this to avoid revisiting the first files forever when a large shared
    /// library needs several cycles to drain.
    pub(crate) fn cursor(&self, item_count: usize) -> usize {
        if item_count == 0 {
            0
        } else {
            self.next_cursor % item_count
        }
    }

    /// Advance the rotating scan cursor by the number of entries inspected this
    /// round. `start` is passed back in so callers can use a local modulo view
    /// without exposing the stored cursor.
    pub(crate) fn advance_cursor(&mut self, start: usize, inspected: usize, item_count: usize) {
        if item_count == 0 {
            self.next_cursor = 0;
        } else {
            self.next_cursor = (start + inspected) % item_count;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "abc123";
    const KEYWORD: &str = "ubuntu";

    #[test]
    fn missing_partial_backoff_is_bounded_and_keeps_network_deadlines_free() {
        let start = Instant::now();
        let mut schedule = KadPublishSchedule::new();
        for id in 0..=20 {
            schedule.defer_unavailable_partial([id; 16], start);
        }
        assert_eq!(schedule.unavailable_partials.len(), 16);
        assert!(schedule.partial_probe_due([0; 16], start));
        assert!(!schedule.partial_probe_due([20; 16], start + Duration::from_secs(29)));
        assert!(schedule.partial_probe_due([20; 16], start + Duration::from_secs(30)));
        assert!(schedule.source_due(HASH, start, None));
        assert!(schedule.keyword_due(HASH, KEYWORD, start));
        assert!(schedule.notes_due(HASH, start));
    }

    fn gate(
        kad_connected: bool,
        tcp_firewalled: bool,
        buddy_connected: bool,
        udp_open: bool,
    ) -> bool {
        kad_publish_allowed(KadPublishGateInput {
            kad_connected,
            tcp_firewalled,
            buddy_connected,
            udp_open,
        })
    }

    #[test]
    fn gate_requires_kad_connected() {
        assert!(!gate(false, false, false, true));
        assert!(gate(true, false, false, true));
    }

    #[test]
    fn gate_blocks_firewalled_without_buddy_and_udp_closed() {
        // The exact master block state: firewalled, no buddy, UDP not usable.
        assert!(!gate(true, true, false, false));
    }

    #[test]
    fn gate_allows_firewalled_when_buddy_connected() {
        // A buddy relay satisfies the master's BuddyStatus == Connected term.
        assert!(gate(true, true, true, false));
    }

    #[test]
    fn gate_allows_firewalled_when_udp_open() {
        // Verified-open UDP makes (IsFirewalledUDP(true) || !IsVerified()) false.
        assert!(gate(true, true, false, true));
    }

    #[test]
    fn gate_allows_non_firewalled() {
        assert!(gate(true, false, false, false));
    }

    #[test]
    fn never_published_is_due_for_both_kinds() {
        let sched = KadPublishSchedule::new();
        let now = Instant::now();
        assert!(sched.keyword_due(HASH, KEYWORD, now));
        assert!(sched.source_due(HASH, now, None));
    }

    #[test]
    fn keyword_gated_by_24h_interval() {
        let mut sched = KadPublishSchedule::new();
        let t0 = Instant::now();
        sched.mark_keyword_published(HASH, KEYWORD, t0);

        // Just before the 24h interval: not due.
        let almost = t0 + KAD_KEYWORD_REPUBLISH_INTERVAL - Duration::from_secs(1);
        assert!(!sched.keyword_due(HASH, KEYWORD, almost));

        // At exactly the interval: due.
        let due = t0 + KAD_KEYWORD_REPUBLISH_INTERVAL;
        assert!(sched.keyword_due(HASH, KEYWORD, due));
    }

    #[test]
    fn keyword_load_defers_republish_proportionally_and_across_files() {
        let mut sched = KadPublishSchedule::new();
        let t0 = Instant::now();
        let wall_now_s = 1_700_000_000;
        let target = crate::keyword_target(KEYWORD);
        sched.mark_keyword_published(HASH, KEYWORD, t0);

        // Load at/below the oracle threshold (20): no deferral recorded.
        assert!(
            sched
                .defer_keyword_by_load(target, 20, t0, wall_now_s)
                .is_none()
        );
        let base_due = t0 + KAD_KEYWORD_REPUBLISH_INTERVAL;
        assert!(sched.keyword_due(HASH, KEYWORD, base_due));
        assert_eq!(
            sched
                .defer_keyword_by_load(target, 21, t0, wall_now_s)
                .unwrap()
                .deferred_until_s,
            wall_now_s + 127_008,
        );

        // Load 50 -> deferred 3.5 days from completion (7d * 50/100), which
        // outlasts the base 24h interval, and applies to EVERY file sharing
        // the keyword (oracle AddLoad keys on the keyword target).
        assert!(
            sched
                .defer_keyword_by_load(target, 50, t0, wall_now_s)
                .is_some()
        );
        assert!(!sched.keyword_due(HASH, KEYWORD, base_due));
        assert!(!sched.keyword_due("otherfilehash", KEYWORD, base_due));
        let after_deferral = t0 + Duration::from_secs(7 * 24 * 60 * 60 / 2);
        assert!(sched.keyword_due(HASH, KEYWORD, after_deferral));

        // Load is clamped at 100: never defers beyond 7 days.
        assert_eq!(
            sched
                .defer_keyword_by_load(target, 250, t0, wall_now_s)
                .unwrap()
                .deferred_until_s,
            wall_now_s + 604_800,
        );
        assert!(
            sched
                .defer_keyword_by_load(target, 50, t0, wall_now_s)
                .is_none()
        );
        assert!(!sched.keyword_due(HASH, KEYWORD, t0 + Duration::from_secs(6 * 24 * 60 * 60)));
        assert!(sched.keyword_due(HASH, KEYWORD, t0 + Duration::from_secs(7 * 24 * 60 * 60)));
    }

    #[test]
    fn keyword_load_deferrals_bound_capacity_and_prune_in_deadline_order() {
        let starts = KEYWORD_LOAD_DEFER_FULL_SECS as usize
            / crate::KAD_SHARED_FILE_PUBLISH_TICK_SECS as usize
            * crate::KAD_KEYWORD_PUBLISH_BUDGET;
        assert_eq!(
            KAD_KEYWORD_LOAD_DEFERRAL_LIMIT,
            starts + 1 + crate::KAD_KEYWORD_PUBLISH_IN_FLIGHT_CAP
        );

        let mut deferrals = KeywordDeferrals::default();
        let start = Instant::now();
        let earlier = start + Duration::from_secs(10);
        let later = start + Duration::from_secs(20);
        assert!(deferrals.insert([1; 16], earlier, 2));
        assert!(deferrals.insert([2; 16], later, 2));
        assert!(!deferrals.insert([3; 16], start, 2));
        assert!(deferrals.insert([3; 16], earlier, 2)); // ties retain higher canonical target
        assert!(!deferrals.by_target.contains_key(&[1; 16]));
        assert_eq!(deferrals.by_target.len(), 2);
        assert_eq!(deferrals.by_deadline.len(), 2);
        deferrals.prune(earlier);
        assert_eq!(deferrals.by_target.len(), 1);
        assert!(deferrals.by_target.contains_key(&[2; 16]));
        deferrals.prune(later);
        assert!(deferrals.by_target.is_empty());
        assert!(deferrals.by_deadline.is_empty());
    }

    #[test]
    fn source_gated_by_5h_interval() {
        let mut sched = KadPublishSchedule::new();
        let t0 = Instant::now();
        sched.mark_source_published(HASH, t0, None);

        let almost = t0 + KAD_SOURCE_REPUBLISH_INTERVAL - Duration::from_secs(1);
        assert!(!sched.source_due(HASH, almost, None));

        let due = t0 + KAD_SOURCE_REPUBLISH_INTERVAL;
        assert!(sched.source_due(HASH, due, None));
    }

    #[test]
    fn public_ip_replacement_retires_pending_source_acks_without_republishing_keywords() {
        let mut schedule = KadPublishSchedule::new();
        let now = Instant::now();
        let ip = "192.0.2.1".parse().unwrap();
        schedule.observe_source_ip(Some(ip));
        let first = schedule.mark_source_published("file", now, None);
        schedule.mark_keyword_published("file", "keyword", now);
        schedule.mark_notes_published("file", now);
        schedule.observe_source_ip(None);
        schedule.observe_source_ip(Some(ip));
        assert!(!schedule.source_due("file", now, None));
        schedule.observe_source_ip(Some("192.0.2.2".parse().unwrap()));
        assert!(schedule.source_due("file", now, None));
        assert!(!schedule.owns_source_attempt("file", first));
        assert!(!schedule.keyword_due("file", "keyword", now));
        assert!(!schedule.notes_due("file", now));
        let second = schedule.mark_source_published("file", now, None);
        assert!(schedule.owns_source_attempt("file", second));
        assert!(!schedule.source_due("file", now, None));
    }

    #[test]
    fn mixed_source_retry_survives_busy_and_paced_deferrals_only_once_per_interval() {
        let mut schedule = KadPublishSchedule::new();
        let now = Instant::now();
        let retry = now + emulebb_kad_dht::DESTINATION_WINDOW;
        assert!(!schedule.take_source_lookup_retry("file"));
        schedule.mark_source_published("file", now, None);
        assert!(schedule.take_source_lookup_retry("file"));
        schedule.reset_source("file", Some(retry));
        assert!(!schedule.take_source_lookup_retry("file"));

        // Losing a slot or finding all contacts paced does not buy
        // another retry for an unanswered lookup on this turn.
        schedule.mark_source_published("file", retry, None);
        schedule.reset_source("file", None);
        schedule.mark_source_published("file", retry, None);
        let next = retry + emulebb_kad_dht::DESTINATION_WINDOW;
        schedule.reset_source("file", Some(next));
        schedule.mark_source_published("file", next, None);
        assert!(!schedule.take_source_lookup_retry("file"));
        assert!(!schedule.source_due("file", next + emulebb_kad_dht::DESTINATION_WINDOW, None));

        let renewal = next + KAD_SOURCE_REPUBLISH_INTERVAL;
        assert!(schedule.source_due("file", renewal, None));
        schedule.mark_source_published("file", renewal, None);
        assert!(schedule.take_source_lookup_retry("file"));
    }

    #[test]
    fn route_change_retires_only_source_work_and_ignores_same_endpoint_refreshes() {
        use SourcePublishReachability::{BuddyRelay, DirectUdpCallback, Open};
        let mut schedule = KadPublishSchedule::new();
        let now = Instant::now();
        let relay = BuddyRelay {
            buddy_ip: "192.0.2.7".parse().unwrap(),
            buddy_kad_port: 4680,
        };
        let endpoint = "192.0.2.7:4680".parse().unwrap();
        schedule.mark_keyword_published(HASH, KEYWORD, now);
        schedule.mark_notes_published(HASH, now);
        schedule.observe_source_route(relay, 4662, 4672);
        let mut last = schedule.mark_source_published(HASH, now, Some(endpoint));

        for (route, tcp, udp) in [
            (DirectUdpCallback, 4662, 4672),
            (DirectUdpCallback, 4662, 53000),
            (DirectUdpCallback, 4662, 53001),
            (DirectUdpCallback, 4663, 53001),
            (Open, 4663, 53001),
            (relay, 4663, 53001),
            (Open, 4663, 53001),
        ] {
            let buddy = (route == relay).then_some(endpoint);
            schedule.observe_source_route(route, tcp, udp);
            assert!(!schedule.owns_source_attempt(HASH, last));
            assert!(schedule.is_latest_source_attempt(HASH, last));
            assert!(schedule.source_due(HASH, now, buddy));
            let new = schedule.mark_source_published(HASH, now, buddy);
            assert!(!schedule.is_latest_source_attempt(HASH, last));
            schedule.observe_source_route(route, tcp, udp);
            assert!(!schedule.source_due(HASH, now, buddy));
            assert!(schedule.owns_source_attempt(HASH, new));
            assert!(!schedule.keyword_due(HASH, KEYWORD, now));
            assert!(!schedule.notes_due(HASH, now));
            last = new;
        }
    }

    #[test]
    fn source_republishes_when_verified_buddy_endpoint_changes() {
        let mut sched = KadPublishSchedule::new();
        let t0 = Instant::now();
        let old_buddy = "198.51.100.10:4672".parse().unwrap();
        let new_buddy_port = "198.51.100.10:4680".parse().unwrap();
        let new_buddy_ip = "198.51.100.11:4672".parse().unwrap();
        let old_attempt = sched.mark_source_published(HASH, t0, Some(old_buddy));

        let almost = t0 + KAD_SOURCE_REPUBLISH_INTERVAL - Duration::from_secs(1);

        assert!(!sched.source_due(HASH, almost, Some(old_buddy)));
        assert!(sched.source_due(HASH, almost, Some(new_buddy_port)));
        assert!(sched.source_due(HASH, almost, Some(new_buddy_ip)));
        assert!(!sched.source_due(HASH, almost, None));
        let new_attempt = sched.mark_source_published(HASH, almost, Some(new_buddy_port));
        assert!(!sched.source_due(HASH, almost, Some(new_buddy_port)));
        assert!(!sched.owns_source_attempt(HASH, old_attempt));
        assert!(sched.owns_source_attempt(HASH, new_attempt));

        let mut previous = new_attempt;
        for port in 4681..4713 {
            let endpoint = SocketAddrV4::new(*new_buddy_port.ip(), port);
            assert!(sched.source_due(HASH, almost, Some(endpoint)));
            let current = sched.mark_source_published(HASH, almost, Some(endpoint));
            assert!(!sched.owns_source_attempt(HASH, previous));
            assert!(sched.owns_source_attempt(HASH, current));
            previous = current;
        }
        assert_eq!(sched.files.len(), 1);
    }

    #[test]
    fn buddy_port_reuse_rejects_pending_acks_and_preserves_other_publish_clocks() {
        let mut sched = KadPublishSchedule::new();
        let start = Instant::now();
        let first = "198.51.100.10:4672".parse().unwrap();
        let second = "198.51.100.10:4680".parse().unwrap();
        sched.mark_keyword_published(HASH, KEYWORD, start);
        sched.mark_notes_published(HASH, start);
        let pending = sched.mark_source_published(HASH, start, Some(first));

        // A delayed ACK can arrive after the original port is in use again.
        let mut latest = pending;
        let mut now = start;
        for endpoint in [second, first].into_iter().cycle().take(32) {
            now += Duration::from_secs(1);
            assert!(sched.source_due(HASH, now, Some(endpoint)));
            let previous = latest;
            latest = sched.mark_source_published(HASH, now, Some(endpoint));
            assert!(!sched.owns_source_attempt(HASH, pending));
            assert!(!sched.owns_source_attempt(HASH, previous));
            assert!(sched.owns_source_attempt(HASH, latest));
            assert!(!sched.source_due(HASH, now, Some(endpoint)));
        }
        assert_eq!(sched.files.len(), 1);

        // Losing evidence is not a confirmed route change. Only the
        // subsequent open verdict supersedes the last relay's publication.
        let tick = Duration::from_secs(1);
        let direct = now + tick;
        sched.observe_source_route(
            SourcePublishReachability::BuddyRelay {
                buddy_ip: *first.ip(),
                buddy_kad_port: first.port(),
            },
            4662,
            4672,
        );
        assert!(!sched.source_due(HASH, direct, None));
        sched.observe_source_route(SourcePublishReachability::Open, 4662, 4672);
        assert!(!sched.owns_source_attempt(HASH, latest));
        assert!(sched.source_due(HASH, direct, None));
        let open = sched.mark_source_published(HASH, direct, None);
        assert!(!sched.owns_source_attempt(HASH, latest));
        assert!(sched.owns_source_attempt(HASH, open));
        assert!(!sched.source_due(HASH, direct, None));

        let keyword = start + KAD_KEYWORD_REPUBLISH_INTERVAL;
        let notes = start + KAD_NOTES_REPUBLISH_INTERVAL;
        assert!(!sched.keyword_due(HASH, KEYWORD, keyword - tick));
        assert!(sched.keyword_due(HASH, KEYWORD, keyword));
        assert!(!sched.notes_due(HASH, notes - tick));
        assert!(sched.notes_due(HASH, notes));
    }

    #[test]
    fn keyword_and_source_track_independently() {
        // A source republish (5h) must not reset the keyword's 24h timer.
        let mut sched = KadPublishSchedule::new();
        let t0 = Instant::now();
        sched.mark_keyword_published(HASH, KEYWORD, t0);
        sched.mark_source_published(HASH, t0, None);

        // After 5h: source due again, keyword still gated.
        let t5h = t0 + KAD_SOURCE_REPUBLISH_INTERVAL;
        assert!(sched.source_due(HASH, t5h, None));
        assert!(!sched.keyword_due(HASH, KEYWORD, t5h));

        sched.mark_source_published(HASH, t5h, None);
        // Keyword remains gated until 24h from its own publish.
        let t10h = t0 + 2 * KAD_SOURCE_REPUBLISH_INTERVAL;
        assert!(!sched.keyword_due(HASH, KEYWORD, t10h));
    }

    #[test]
    fn notes_gated_by_24h_interval_and_track_independently() {
        let mut sched = KadPublishSchedule::new();
        let t0 = Instant::now();
        // Never published -> due.
        assert!(sched.notes_due(HASH, t0));
        sched.mark_notes_published(HASH, t0);

        let almost = t0 + KAD_NOTES_REPUBLISH_INTERVAL - Duration::from_secs(1);
        assert!(!sched.notes_due(HASH, almost));
        let due = t0 + KAD_NOTES_REPUBLISH_INTERVAL;
        assert!(sched.notes_due(HASH, due));

        // Notes track independently of keyword/source: a keyword publish does not
        // reset the notes timer.
        sched.mark_keyword_published(HASH, KEYWORD, almost);
        assert!(!sched.notes_due(HASH, almost));
    }

    #[test]
    fn reset_notes_makes_notes_due_again() {
        // A comment/rating edit resets the notes clock (SetLastPublishTimeKadNotes(0)),
        // so a just-published note becomes due again without waiting 24h. Only the
        // notes clock is affected -- the source clock is left intact.
        let mut sched = KadPublishSchedule::new();
        let t0 = Instant::now();
        sched.mark_notes_published(HASH, t0);
        sched.mark_source_published(HASH, t0, None);
        assert!(!sched.notes_due(HASH, t0));

        sched.reset_notes(HASH, None);
        assert!(sched.notes_due(HASH, t0));
        // Source timer untouched by a notes reset.
        assert!(!sched.source_due(HASH, t0, None));

        // Resetting an unknown file is a harmless no-op (stays due-by-default).
        sched.reset_notes("unknownhash", None);
        assert!(sched.notes_due("unknownhash", t0));
    }

    #[test]
    fn reset_source_makes_source_due_again() {
        // A source store that could not be CREATED (oracle PrepareLookup==NULL ->
        // SetLastPublishTimeKadSrc(0,0)) rolls the admission-advanced clock back to
        // due, without disturbing the notes clock.
        let mut sched = KadPublishSchedule::new();
        let t0 = Instant::now();
        sched.mark_source_published(HASH, t0, None);
        sched.mark_notes_published(HASH, t0);
        assert!(!sched.source_due(HASH, t0, None));

        sched.reset_source(HASH, None);
        assert!(sched.source_due(HASH, t0, None));
        // Notes timer untouched by a source reset.
        assert!(!sched.notes_due(HASH, t0));

        // Resetting an unknown file is a harmless no-op (stays due-by-default).
        sched.reset_source("unknownhash", None);
        assert!(sched.source_due("unknownhash", t0, None));
    }

    #[test]
    fn reset_keyword_makes_only_that_keyword_due_again() {
        // A keyword store that could not be CREATED rolls only that (file,keyword)
        // clock back to due; a sibling keyword on the same file keeps its clock.
        let mut sched = KadPublishSchedule::new();
        let t0 = Instant::now();
        sched.mark_keyword_published(HASH, "ubuntu", t0);
        sched.mark_keyword_published(HASH, "python", t0);
        assert!(!sched.keyword_due(HASH, "ubuntu", t0));
        assert!(!sched.keyword_due(HASH, "python", t0));

        sched.reset_keyword(HASH, "ubuntu");
        assert!(sched.keyword_due(HASH, "ubuntu", t0));
        assert!(!sched.keyword_due(HASH, "python", t0));
    }

    #[test]
    fn source_and_notes_last_publish_report_distinct_wall_times() {
        // The publish-rank age term reads the source clock for source publishes
        // and the notes clock for notes publishes; the two must not alias.
        let mut sched = KadPublishSchedule::new();
        let now = Instant::now();
        let now_unix_ms = 10_000_000i64;

        // Never published on either kind reads as 0 (most-overdue) for both.
        assert_eq!(sched.source_last_publish_unix_ms(HASH, now, now_unix_ms), 0);
        assert_eq!(sched.notes_last_publish_unix_ms(HASH, now, now_unix_ms), 0);

        // Source published 3h ago, notes published 1h ago: each clock reports its
        // own elapsed interval, independent of the other.
        let source_at = now - Duration::from_secs(3 * 60 * 60);
        let notes_at = now - Duration::from_secs(60 * 60);
        sched.mark_source_published(HASH, source_at, None);
        sched.mark_notes_published(HASH, notes_at);

        assert_eq!(
            sched.source_last_publish_unix_ms(HASH, now, now_unix_ms),
            now_unix_ms - 3 * 60 * 60 * 1000
        );
        assert_eq!(
            sched.notes_last_publish_unix_ms(HASH, now, now_unix_ms),
            now_unix_ms - 60 * 60 * 1000
        );
    }

    #[test]
    fn notes_publish_only_for_commented_or_rated_files() {
        // Master CKnownFile::PublishNotes gate: only when comment non-empty OR
        // rating > 0; an un-annotated file is never published as a note even when
        // its interval is due.
        assert!(file_has_publishable_note("nice file", 0));
        assert!(file_has_publishable_note("", 4));
        assert!(file_has_publishable_note("comment", 5));
        assert!(!file_has_publishable_note("", 0));
    }

    #[test]
    fn retain_only_drops_unshared_files() {
        let mut sched = KadPublishSchedule::new();
        let now = Instant::now();
        sched.mark_keyword_published("keep", KEYWORD, now);
        sched.mark_keyword_published("drop", KEYWORD, now);

        sched.retain_only(["keep"]);
        // "keep" still has state (not due right after publishing).
        assert!(!sched.keyword_due("keep", KEYWORD, now));
        // "drop" was forgotten, so it reads as due (never published).
        assert!(sched.keyword_due("drop", KEYWORD, now));
    }

    #[test]
    fn keyword_terms_track_independently() {
        let mut sched = KadPublishSchedule::new();
        let now = Instant::now();
        sched.mark_keyword_published(HASH, "ubuntu", now);

        assert!(!sched.keyword_due(HASH, "ubuntu", now));
        assert!(sched.keyword_due(HASH, "python", now));
    }

    #[test]
    fn sync_keyword_terms_drops_stale_filename_terms() {
        let mut sched = KadPublishSchedule::new();
        let now = Instant::now();
        sched.mark_keyword_published(HASH, "ubuntu", now);
        sched.mark_keyword_published(HASH, "python", now);

        sched.sync_keyword_terms(HASH, &["python".to_string()]);

        assert!(sched.keyword_due(HASH, "ubuntu", now));
        assert!(!sched.keyword_due(HASH, "python", now));
    }

    #[test]
    fn sync_keyword_terms_prunes_only_when_terms_change() {
        let mut sched = KadPublishSchedule::new();
        let now = Instant::now();
        sched.mark_keyword_published(HASH, "ubuntu", now);
        sched.mark_keyword_published(HASH, "python", now);
        sched.mark_keyword_published("otherhash", "ubuntu", now);

        let original_terms = vec!["ubuntu".to_string(), "python".to_string()];
        assert!(sched.sync_keyword_terms(HASH, &original_terms));
        assert!(!sched.sync_keyword_terms(HASH, &original_terms));
        assert!(!sched.keyword_due(HASH, "ubuntu", now));
        assert!(!sched.keyword_due(HASH, "python", now));

        let changed_terms = vec!["python".to_string()];
        assert!(sched.sync_keyword_terms(HASH, &changed_terms));
        assert!(sched.keyword_due(HASH, "ubuntu", now));
        assert!(!sched.keyword_due(HASH, "python", now));
        assert!(!sched.keyword_due("otherhash", "ubuntu", now));
    }

    #[test]
    fn cursor_rotates_through_budgeted_rounds() {
        let mut sched = KadPublishSchedule::new();
        assert_eq!(sched.cursor(10), 0);

        sched.advance_cursor(0, 3, 10);
        assert_eq!(sched.cursor(10), 3);

        sched.advance_cursor(8, 5, 10);
        assert_eq!(sched.cursor(10), 3);

        sched.advance_cursor(3, 0, 0);
        assert_eq!(sched.cursor(10), 0);
    }
}
