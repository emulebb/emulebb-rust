//! Keyword publish store: the stored keyword record plus the publish-decision,
//! dedup, restrictive-payload filtering, and result-tag materialisation logic
//! specific to keyword->file publishes.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use emulebb_kad_proto::{Ed2kHash, NodeId, Tag, TagName, TagValue, tag_name};

use crate::kad_publish_snapshot::{
    KadKeywordPublisherObservation, MAX_KEYWORD_FILENAME_BYTES, MAX_KEYWORD_PUBLISHERS,
};

use super::keyword_entries::KeywordEntries;
use super::size_tags::{
    stock_first_filename, stock_first_keyword_source_file_size, stock_stored_publish_tags,
};

/// Anti-spam publish points per publishing /24 subnet (oracle
/// `PUBLISHPOINTSSPERSUBNET`, Entry.cpp `RecalcualteTrustValue`).
const PUBLISH_POINTS_PER_SUBNET: f32 = 10.0;

/// A Kad BSOB tag carries one byte of length. Stock keeps the AICH result body
/// below 250 bytes, which permits eleven `<popularity, 20-byte-root>` records:
/// `1 + 11 * 21 = 232`; twelve would require 253 bytes.
const STOCK_MAX_AICH_RESULT_HASHES: usize = 11;

pub(super) type KeywordPublishKey = (NodeId, Ed2kHash, u64);

#[derive(Debug, Clone)]
struct PublisherFilename {
    name: Arc<str>,
    folded: String,
    since: DateTime<Utc>,
}

impl PublisherFilename {
    fn new(name: &str, since: DateTime<Utc>) -> Option<Self> {
        (!name.is_empty() && name.len() <= MAX_KEYWORD_FILENAME_BYTES).then(|| Self {
            name: Arc::from(name),
            folded: name.to_lowercase(),
            since,
        })
    }
}

#[derive(Debug, Clone)]
struct KeywordPublisher {
    last_seen: DateTime<Utc>,
    filename: Option<PublisherFilename>,
    aich_root: Option<[u8; 20]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct KeywordPublisherExpiry {
    last_seen: DateTime<Utc>,
    target: [u8; 16],
    file_hash: [u8; 16],
    size: u64,
    ip: Ipv4Addr,
}

impl KeywordPublisherExpiry {
    fn new(key: KeywordPublishKey, ip: Ipv4Addr, last_seen: DateTime<Utc>) -> Self {
        let (target, file_hash, size) = key;
        Self {
            last_seen,
            target: target.0,
            file_hash: file_hash.0,
            size,
            ip,
        }
    }

    fn key(&self) -> KeywordPublishKey {
        (
            NodeId::from_bytes(self.target),
            Ed2kHash::from_bytes(self.file_hash),
            self.size,
        )
    }
}

#[derive(Debug, Clone, Default)]
struct KeywordDiversity {
    publishers: HashMap<Ipv4Addr, KeywordPublisher>,
    leader: Option<Arc<str>>,
    distinct_names: u32,
}

impl KeywordDiversity {
    fn refresh_names(&mut self) {
        let mut variants = HashMap::new();
        for (&ip, publisher) in &self.publishers {
            if let Some(filename) = &publisher.filename {
                let (votes, first) = variants
                    .entry(&filename.folded)
                    .or_insert((0u8, (filename.since, ip, &filename.name)));
                *votes += 1;
                *first = (*first).min((filename.since, ip, &filename.name));
            }
        }
        self.distinct_names = u32::try_from(variants.len()).expect("bounded publisher count");
        self.leader = variants
            .into_iter()
            .min_by_key(|(folded, (votes, first))| (Reverse(*votes), first.0, *folded))
            .map(|(_, (_, (_, _, name)))| Arc::clone(name));
    }
}

/// Bounded publisher evidence for each indexed target, hash and size. Filename
/// votes survive a cache restart. AICH roots still require a live observation.
#[derive(Debug, Clone, Default)]
pub(super) struct KeywordPublishTracker {
    entries: HashMap<KeywordPublishKey, KeywordDiversity>,
    global_subnet_counts: HashMap<[u8; 3], u32>,
    // WHY: Trust depends on live publishers across all targets. Keep one expiry
    // record per publisher so searches can update it without scanning live buckets.
    by_age: BTreeSet<KeywordPublisherExpiry>,
}

fn subnet24(ip: Ipv4Addr) -> [u8; 3] {
    let [a, b, c, _] = ip.octets();
    [a, b, c]
}

impl KeywordPublishTracker {
    pub(super) fn record(
        &mut self,
        key: KeywordPublishKey,
        ip: Ipv4Addr,
        filename: Option<&str>,
        aich_root: Option<[u8; 20]>,
        observed_at: DateTime<Utc>,
    ) {
        let observation = KeywordPublisher {
            last_seen: observed_at,
            filename: filename.and_then(|filename| PublisherFilename::new(filename, observed_at)),
            aich_root,
        };
        self.update(key, ip, observation, false);
    }

    pub(super) fn restore(
        &mut self,
        key: KeywordPublishKey,
        votes: Vec<KadKeywordPublisherObservation>,
        ttl: Duration,
        now: DateTime<Utc>,
    ) {
        for vote in votes.into_iter().take(MAX_KEYWORD_PUBLISHERS) {
            if vote.first_seen > vote.last_seen || ttl_expired(vote.last_seen, ttl, now) {
                continue;
            }
            let filename = vote
                .name
                .as_deref()
                .and_then(|name| PublisherFilename::new(name, vote.first_seen));
            self.update(
                key,
                vote.publisher,
                KeywordPublisher {
                    last_seen: vote.last_seen,
                    filename,
                    aich_root: vote.aich_root,
                },
                true,
            );
        }
        if let Some(diversity) = self.entries.get_mut(&key) {
            diversity.refresh_names();
        }
    }

    fn update(
        &mut self,
        key: KeywordPublishKey,
        ip: Ipv4Addr,
        mut observation: KeywordPublisher,
        restoring: bool,
    ) {
        let diversity = self.entries.entry(key).or_default();
        let expiry = KeywordPublisherExpiry::new(key, ip, observation.last_seen);
        if let Some(previous) = diversity.publishers.get_mut(&ip) {
            if restoring || previous.last_seen > observation.last_seen {
                return;
            }
            if let (Some(current), Some(old)) = (&mut observation.filename, &previous.filename)
                && current.folded == old.folded
            {
                current.since = old.since;
            }
            self.by_age
                .remove(&KeywordPublisherExpiry::new(key, ip, previous.last_seen));
            *previous = observation;
        } else {
            if diversity.publishers.len() >= MAX_KEYWORD_PUBLISHERS
                && let Some(evicted) = diversity
                    .publishers
                    .iter()
                    .min_by_key(|(ip, publisher)| (publisher.last_seen, **ip))
                    .map(|(&ip, publisher)| {
                        KeywordPublisherExpiry::new(key, ip, publisher.last_seen)
                    })
            {
                diversity.publishers.remove(&evicted.ip);
                self.by_age.remove(&evicted);
                decrement_subnet_count(&mut self.global_subnet_counts, evicted.ip);
            }
            diversity.publishers.insert(ip, observation);
            *self.global_subnet_counts.entry(subnet24(ip)).or_insert(0) += 1;
        }
        self.by_age.insert(expiry);
        if !restoring {
            diversity.refresh_names();
        }
    }

    pub(super) fn snapshot_observations(
        &self,
        key: KeywordPublishKey,
    ) -> Vec<KadKeywordPublisherObservation> {
        let Some(entry) = self.entries.get(&key) else {
            return Vec::new();
        };
        let mut votes = entry
            .publishers
            .iter()
            .map(|(&ip, publisher)| {
                let filename = publisher.filename.as_ref();
                KadKeywordPublisherObservation {
                    publisher: ip,
                    name: filename.map(|filename| Arc::clone(&filename.name)),
                    first_seen: filename.map_or(publisher.last_seen, |filename| filename.since),
                    last_seen: publisher.last_seen,
                    aich_root: publisher.aich_root,
                }
            })
            .collect::<Vec<_>>();
        votes.sort_unstable_by_key(|vote| vote.publisher);
        votes
    }

    pub(super) fn leading_filename<'a>(
        &'a self,
        entry: &'a StoredKeywordPublish,
    ) -> Option<&'a str> {
        self.entries
            .get(&entry.key())
            .and_then(|diversity| diversity.leader.as_deref())
            .or_else(|| stock_first_filename(&entry.tags))
    }

    /// Expire individual publishers even when another publisher refreshed the
    /// enclosing stored file entry. This prevents stale AICH roots and
    /// `PUBLISHINFO` counts surviving for the full lifetime of a newer publish.
    pub(super) fn prune_expired(
        &mut self,
        ttl: Duration,
        now: DateTime<Utc>,
        mut on_change: impl FnMut(KeywordPublishKey, &Self),
    ) {
        let mut changed = HashSet::new();
        while let Some(&expiry) = self.by_age.first() {
            if !ttl_expired(expiry.last_seen, ttl, now) {
                break;
            }
            self.by_age.pop_first();
            let key = expiry.key();
            let entry = self.entries.get_mut(&key).unwrap();
            entry.publishers.remove(&expiry.ip);
            decrement_subnet_count(&mut self.global_subnet_counts, expiry.ip);
            changed.insert(key);
        }
        for key in changed {
            let entry = self.entries.get_mut(&key).unwrap();
            if entry.publishers.is_empty() {
                self.entries.remove(&key);
            } else {
                entry.refresh_names();
            }
            on_change(key, self);
        }
    }

    /// Release the publisher evidence and global /24 counts for a removed entry.
    pub(super) fn remove(&mut self, key: KeywordPublishKey) {
        if let Some(diversity) = self.entries.remove(&key) {
            for (ip, publisher) in diversity.publishers {
                self.by_age
                    .remove(&KeywordPublisherExpiry::new(key, ip, publisher.last_seen));
                decrement_subnet_count(&mut self.global_subnet_counts, ip);
            }
        }
    }

    /// Compute the `FT_PUBLISHINFO` payload `(names, publishers, trust*100)` for
    /// one entry (oracle `CKeyEntry::WriteTagList`): `names`/`publishers` are the
    /// distinct filename / publisher-IP counts (`% 256`), and `trust` is the sum
    /// over publisher IPs of `10 / (global /24 publish count)` (anti-spam:
    /// entries from busy — spammy — /24s score low). An entry with no live
    /// tracking (e.g. restored from cache, not yet republished) falls back to
    /// the single-trusted-publisher floor `(1, 1, 1000)`.
    fn publish_info(&self, key: KeywordPublishKey) -> (u32, u32, u32) {
        let Some(diversity) = self.entries.get(&key) else {
            return (1, 1, 1000);
        };
        if diversity.publishers.is_empty() {
            return (1, 1, 1000);
        }
        let names = diversity.distinct_names.max(1);
        let publishers = (diversity.publishers.len() % 256) as u32;
        let trust_times_100 = (self.trust(diversity) * 100.0) as u32;
        (names, publishers, trust_times_100)
    }

    fn trust(&self, diversity: &KeywordDiversity) -> f32 {
        diversity.publishers.keys().fold(0.0, |trust, ip| {
            let global = self
                .global_subnet_counts
                .get(&subnet24(*ip))
                .copied()
                .unwrap_or(1)
                .max(1);
            trust + PUBLISH_POINTS_PER_SUBNET / global as f32
        })
    }

    fn is_trusted(&self, entry: &StoredKeywordPublish) -> bool {
        self.entries
            .get(&entry.key())
            .is_none_or(|diversity| diversity.publishers.is_empty() || self.trust(diversity) >= 1.0)
    }

    fn aich_roots(&self, key: KeywordPublishKey) -> Vec<([u8; 20], u8)> {
        let Some(diversity) = self.entries.get(&key) else {
            return Vec::new();
        };
        let mut popularity = HashMap::<[u8; 20], u8>::new();
        for root in diversity
            .publishers
            .values()
            .filter_map(|publisher| publisher.aich_root)
        {
            let count = popularity.entry(root).or_default();
            *count = count.saturating_add(1);
        }
        let mut roots = popularity.into_iter().collect::<Vec<_>>();
        roots.sort_unstable_by(|(left_root, left_count), (right_root, right_count)| {
            right_count
                .cmp(left_count)
                .then_with(|| left_root.cmp(right_root))
        });
        roots.truncate(STOCK_MAX_AICH_RESULT_HASHES);
        roots
    }
}

pub(super) fn ttl_expired(observed_at: DateTime<Utc>, ttl: Duration, now: DateTime<Utc>) -> bool {
    now.signed_duration_since(observed_at)
        .to_std()
        .is_ok_and(|age| age >= ttl)
}

fn decrement_subnet_count(counts: &mut HashMap<[u8; 3], u32>, ip: Ipv4Addr) {
    let subnet = subnet24(ip);
    if let Some(count) = counts.get_mut(&subnet) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            counts.remove(&subnet);
        }
    }
}

// Stock per-keyword index cap (Opcodes.h KADEMLIAMAXINDEX): the maximum number
// of distinct files indexed under a single keyword target.
pub(super) const STOCK_MAX_KEYWORD_INDEX: usize = 50_000;
// Stock overall keyword-entry cap (Opcodes.h KADEMLIAMAXENTRIES): the global
// limit across *all* keywords. eMule keeps an equivalent overall index count
// (CIndexed m_uTotalIndexSource / m_uTotalIndexKeyword) but only the keyword
// path has a hard overall cap; for sources/notes the overall store size is
// bounded purely to keep memory finite. These defaults are deliberately larger
// than the per-file caps so the two semantics never coincide.
pub(super) const STOCK_MAX_KEYWORD_ENTRIES: usize = 60_000;
const STOCK_HOT_KEYWORD_REPUBLISH_MARGIN: usize = 5_000;

#[derive(Debug, Clone, PartialEq)]
pub(super) struct StoredKeywordPublish {
    pub(super) observed_at: DateTime<Utc>,
    pub(super) target: NodeId,
    pub(super) file_hash: Ed2kHash,
    pub(super) size: u64,
    pub(super) tags: Vec<Tag>,
}

impl StoredKeywordPublish {
    pub(super) fn key(&self) -> KeywordPublishKey {
        (self.target, self.file_hash, self.size)
    }
}

/// Stock searches trusted matches first. Retain only the lower-trust prefix that
/// can fill the page, so restrictive searches evaluate each candidate only once.
pub(super) struct KeywordResultPage<'a> {
    offset: usize,
    limit: usize,
    trusted: Vec<&'a StoredKeywordPublish>,
    fallback: Vec<&'a StoredKeywordPublish>,
}

impl<'a> KeywordResultPage<'a> {
    pub(super) fn new(offset: usize, limit: usize) -> Self {
        Self {
            offset,
            limit,
            trusted: Vec::new(),
            fallback: Vec::new(),
        }
    }

    /// Returns true when trusted entries alone fill the page.
    pub(super) fn push(
        &mut self,
        entry: &'a StoredKeywordPublish,
        tracker: &KeywordPublishTracker,
    ) -> bool {
        if tracker.is_trusted(entry) {
            if self.offset == 0 {
                self.trusted.push(entry);
            } else {
                self.offset -= 1;
            }
        } else if self.fallback.len() < self.offset.saturating_add(self.limit - self.trusted.len())
        {
            self.fallback.push(entry);
        }
        self.trusted.len() == self.limit
    }

    pub(super) fn into_entries(self) -> impl Iterator<Item = &'a StoredKeywordPublish> {
        self.trusted
            .into_iter()
            .chain(self.fallback.into_iter().skip(self.offset))
            .take(self.limit)
    }
}

pub(super) fn keyword_result_tags(
    entry: &StoredKeywordPublish,
    tracker: &KeywordPublishTracker,
) -> Vec<Tag> {
    let mut tags = Vec::new();
    if let Some(name) = tracker.leading_filename(entry) {
        tags.push(Tag::filename(name));
    }
    if let Some(size) = stock_first_keyword_source_file_size(&entry.tags).filter(|size| *size > 0) {
        tags.push(Tag::filesize(size));
    }

    for tag in &entry.tags {
        match tag.name {
            TagName::Short(name) if name == tag_name::FILENAME || name == tag_name::FILESIZE => {}
            TagName::Short(name) if name == tag_name::KADAICHHASHPUB => {}
            TagName::Short(name)
                if name == tag_name::PUBLISHINFO || name == tag_name::KADAICHHASHRESULT => {}
            _ => tags.push(tag.clone()),
        }
    }

    tags.push(keyword_publish_info_tag(entry, tracker));
    let roots = tracker.aich_roots(entry.key());
    if !roots.is_empty() {
        tags.push(keyword_aich_result_tag(&roots));
    }
    tags
}

fn keyword_publish_info_tag(entry: &StoredKeywordPublish, tracker: &KeywordPublishTracker) -> Tag {
    // 32-bit tag: <namecount u8><publishers u8><trust*100 u16> (oracle
    // CKeyEntry::WriteTagList). Computed from tracked publish diversity, not a
    // fabricated constant.
    let (names, publishers, trust_times_100) = tracker.publish_info(entry.key());
    let value = ((names & 0xFF) << 24)
        | ((publishers & 0xFF) << 16)
        | (trust_times_100.min(0xFFFF) & 0xFFFF);
    Tag::new_short(tag_name::PUBLISHINFO, TagValue::U32(value))
}

pub(super) fn stock_aich_publish_hash(tags: &[Tag]) -> Option<[u8; 20]> {
    tags.iter().find_map(|tag| {
        if tag.name != TagName::Short(tag_name::KADAICHHASHPUB) {
            return None;
        }
        let TagValue::SmallBlob(bytes) = &tag.value else {
            return None;
        };
        bytes.as_slice().try_into().ok()
    })
}

pub(super) fn stock_stored_keyword_publish_tags(tags: &[Tag]) -> Vec<Tag> {
    stock_stored_publish_tags(tags)
        .into_iter()
        .filter(|tag| tag.name != TagName::Short(tag_name::KADAICHHASHPUB))
        .collect()
}

fn keyword_aich_result_tag(roots: &[([u8; 20], u8)]) -> Tag {
    let mut payload = Vec::with_capacity(1 + roots.len() * 21);
    payload.push(roots.len() as u8);
    for (root, popularity) in roots {
        payload.push(*popularity);
        payload.extend_from_slice(root);
    }
    Tag::new_short(tag_name::KADAICHHASHRESULT, TagValue::SmallBlob(payload))
}

pub(super) fn stock_keyword_file_size(tags: &[Tag]) -> Option<u64> {
    stock_first_keyword_source_file_size(tags).filter(|size| *size > 0)
}

pub(super) fn has_stock_keyword_filename(tags: &[Tag]) -> bool {
    tags.iter().any(|tag| {
        matches!(
            (&tag.name, &tag.value),
            (TagName::Short(name), TagValue::String(value))
                if *name == tag_name::FILENAME && !value.is_empty()
        )
    })
}

pub(super) fn stock_keyword_publish_decision(
    entries: &KeywordEntries,
    target: NodeId,
    file_hash: Ed2kHash,
) -> (u8, bool) {
    if entries.len() > STOCK_MAX_KEYWORD_ENTRIES {
        return (100, false);
    }

    let source_hashes = entries
        .target(target)
        .map(|entry| entry.file_hash)
        .collect::<HashSet<_>>();
    let source_count = source_hashes.len();
    if source_count == 0 {
        return (1, true);
    }
    if source_count > STOCK_MAX_KEYWORD_INDEX {
        return (100, false);
    }
    if source_hashes.contains(&file_hash)
        && source_count > STOCK_MAX_KEYWORD_INDEX - STOCK_HOT_KEYWORD_REPUBLISH_MARGIN
    {
        return (100, false);
    }

    let load = (source_count * 100 / STOCK_MAX_KEYWORD_INDEX) as u8;
    (load, true)
}
