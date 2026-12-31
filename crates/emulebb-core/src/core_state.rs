use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    time::Instant,
};

const MAX_KAD_AICH_VOTES_PER_RESULT: usize = 64;

/// Protocol endpoint identity follows SQLite's ASCII case-insensitive address
/// rule. Display spelling remains on the server record, outside this set.
#[derive(Debug, Default)]
pub(crate) struct ServerEndpointSet(HashSet<String>);

impl ServerEndpointSet {
    pub(crate) fn insert(&mut self, mut endpoint: String) -> bool {
        endpoint.make_ascii_lowercase();
        self.0.insert(endpoint)
    }

    pub(crate) fn contains(&self, endpoint: &str) -> bool {
        self.0.contains(&endpoint.to_ascii_lowercase())
    }

    pub(crate) fn remove(&mut self, endpoint: &str) -> bool {
        self.0.remove(&endpoint.to_ascii_lowercase())
    }
}

/// Live Kad AICH evidence for one search result. The first candidate from each
/// actual responder wins, matching current aMule and preventing a responder
/// from multiplying or changing its vote. This state is deliberately absent
/// from persisted search metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct KadAichSearchVotes {
    votes: BTreeMap<Ipv4Addr, [u8; 20]>,
}

impl KadAichSearchVotes {
    pub(crate) fn record(&mut self, responder_ip: Ipv4Addr, root: [u8; 20]) {
        if self.votes.len() < MAX_KAD_AICH_VOTES_PER_RESULT {
            self.votes.entry(responder_ip).or_insert(root);
        }
    }

    pub(crate) fn payload_bytes(&self) -> usize {
        // Includes conservative B-tree node/link overhead per bounded vote.
        self.votes.len() * 128
    }

    pub(crate) fn observations(&self) -> Vec<([u8; 20], IpAddr)> {
        self.votes
            .iter()
            .map(|(ip, root)| (*root, IpAddr::V4(*ip)))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.votes.len()
    }
}

// Conservative accounting covers both key copies, map nodes and bounded FIFO
// capacity. This is an internal optional-evidence cache, not a daemon RAM limit.
const KAD_AICH_CACHE_BYTES: usize = 4 * 1024 * 1024;
const KAD_AICH_CACHE_HEADROOM: usize = 64 * 1024;
const KAD_AICH_CACHE_ENTRIES: usize = 512;
type AichVoteKey = (String, String);

/// Optional evidence for one running keyword search. Keep whole responder
/// groups under the same entry ceiling as the completed-search cache.
#[derive(Default)]
pub(crate) struct KadAichSearchEvidence {
    groups: BTreeMap<String, KadAichSearchVotes>,
    bytes: usize,
    excluded_from: Option<String>,
}

impl KadAichSearchEvidence {
    // The owner charges four copies. Leave half its envelope for the terminal
    // header, resident Kad projection and unrelated persistence work.
    pub(crate) const MAX_BYTES: usize = KAD_AICH_CACHE_BYTES / 4;

    fn group_bytes(hash: &String, votes: &KadAichSearchVotes) -> usize {
        // Conservative allowance for the ordered map node, links and hash key.
        256 + hash.capacity() + votes.payload_bytes()
    }

    pub(crate) fn record(&mut self, hash: String, responder_ip: Ipv4Addr, root: [u8; 20]) {
        if self
            .excluded_from
            .as_ref()
            .is_some_and(|limit| &hash >= limit)
        {
            return;
        }
        let votes = self.groups.entry(hash).or_insert_with_key(|hash| {
            let empty = KadAichSearchVotes::default();
            self.bytes += Self::group_bytes(hash, &empty);
            empty
        });
        self.bytes -= votes.payload_bytes();
        votes.record(responder_ip, root);
        self.bytes += votes.payload_bytes();

        // WHY: sample by content hash, independent of which responder was
        // fastest. Evict whole groups so losing a dissenting vote cannot
        // manufacture agreement. The cutoff only moves down, preventing a
        // later packet from restarting an evicted group with partial history.
        while self.bytes > Self::MAX_BYTES || self.groups.len() > KAD_AICH_CACHE_ENTRIES {
            let (hash, votes) = self
                .groups
                .pop_last()
                .expect("over-budget search has evidence");
            self.bytes -= Self::group_bytes(&hash, &votes);
            self.excluded_from = Some(hash);
        }
    }

    pub(crate) fn into_groups(self) -> BTreeMap<String, KadAichSearchVotes> {
        if self.excluded_from.is_some() {
            tracing::debug!(
                retained_hashes = self.groups.len(),
                retained_bytes = self.bytes,
                "limited optional Kad search votes"
            );
        }
        self.groups
    }

    /// Recheck the actual payload before admission, including callers that
    /// bypass live collection. Only optional evidence may be shed.
    pub(crate) fn bound_for_transition(groups: &mut BTreeMap<String, KadAichSearchVotes>) -> usize {
        let mut bytes = 0;
        let mut retained = 0;
        groups.retain(|hash, votes| {
            let cost = Self::group_bytes(hash, votes);
            if retained == KAD_AICH_CACHE_ENTRIES || cost > Self::MAX_BYTES - bytes {
                return false;
            }
            bytes += cost;
            retained += 1;
            true
        });
        bytes
    }
}

#[derive(Debug)]
struct CachedAichVotes {
    votes: KadAichSearchVotes,
    charged_bytes: usize,
}

/// Bounded process-local evidence for selected-download seeding. Eviction only
/// drops this optimization; persisted claims never become network trust votes.
#[derive(Debug, Default)]
pub(crate) struct KadAichVoteCache {
    entries: BTreeMap<AichVoteKey, CachedAichVotes>,
    fifo: VecDeque<AichVoteKey>,
    charged_bytes: usize,
}

impl KadAichVoteCache {
    pub(crate) fn insert(&mut self, hash: &str, session: &str, votes: KadAichSearchVotes) {
        let Some(bytes) = hash
            .len()
            .checked_add(session.len())
            .and_then(|n| n.checked_mul(2))
            .and_then(|n| n.checked_add(votes.payload_bytes()))
            .and_then(|n| n.checked_add(512))
        else {
            return;
        };
        let budget = KAD_AICH_CACHE_BYTES - KAD_AICH_CACHE_HEADROOM;
        if bytes > budget {
            return;
        }
        let key = (hash.to_owned(), session.to_owned());
        if let Some(old) = self.entries.remove(&key) {
            self.charged_bytes -= old.charged_bytes;
            self.fifo.retain(|entry| entry != &key);
        }
        if votes.votes.is_empty() {
            return;
        }
        // WHY: completed searches can accumulate indefinitely. Evict before
        // retaining the next allocation; both entry count and bytes are bounded.
        while self.entries.len() >= KAD_AICH_CACHE_ENTRIES || self.charged_bytes + bytes > budget {
            let oldest = self
                .fifo
                .pop_front()
                .expect("nonempty evidence cache has a FIFO entry");
            let old = self
                .entries
                .remove(&oldest)
                .expect("evidence cache indexes agree");
            self.charged_bytes -= old.charged_bytes;
        }
        self.fifo.push_back(key.clone());
        self.entries.insert(
            key,
            CachedAichVotes {
                votes,
                charged_bytes: bytes,
            },
        );
        self.charged_bytes += bytes;
    }

    pub(crate) fn remove_session(&mut self, session: &str) {
        self.entries.retain(|(_, id), entry| {
            if id == session {
                self.charged_bytes -= entry.charged_bytes;
                false
            } else {
                true
            }
        });
        self.fifo.retain(|(_, id)| id != session);
        if self.entries.is_empty() {
            self.clear();
        }
    }

    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }

    /// Seek only this hash and inspect at most four retained sessions. Each
    /// actual responder contributes once, up to 64 candidates for the download.
    pub(crate) fn observations_for_hash(&self, hash: &str) -> Vec<([u8; 20], IpAddr)> {
        let mut votes = BTreeMap::new();
        for (_, evidence) in self
            .entries
            .range((hash.to_owned(), String::new())..)
            .take_while(|((candidate, _), _)| candidate == hash)
            .take(4)
        {
            for (root, ip) in evidence.votes.observations() {
                if votes.len() == 64 {
                    break;
                }
                votes.entry(ip).or_insert(root);
            }
        }
        votes.into_iter().map(|(ip, root)| (root, ip)).collect()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

use tokio_util::sync::CancellationToken;

use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::NativeFileFingerprint;

use crate::{
    Category, Friend, Search, ServerInfo, Transfer,
    download_source_registry::DownloadSourceRegistry, ed2k_dead_source_list::DeadSourceList,
};

/// Last settled on-disk identity observed for one monitored shared path.
///
/// The live watcher can emit multiple events for one logical write. Retaining
/// the native file fingerprint prevents every duplicate event from
/// re-reading and re-hashing the payload, while the hash still lets a later
/// change or removal retire the previous catalog entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MonitoredSharedFile {
    pub(crate) hash: String,
    pub(crate) source_fingerprint: Option<NativeFileFingerprint>,
}

#[derive(Debug)]
pub(crate) struct CoreState {
    /// Execution metadata only. Retained sessions and results live in SQLite.
    pub(crate) searches: HashMap<String, Search>,
    pub(crate) settled_search_progress: crate::search_state::SettledProgress,
    /// Cancellation handles for queued or running network searches, keyed by
    /// public search id. Terminal settlement and deletion remove the handle.
    pub(crate) search_cancels: HashMap<String, CancellationToken>,
    pub(crate) kad_aich_search_votes: KadAichVoteCache,
    pub(crate) transfers: HashMap<Ed2kHash, Transfer>,
    pub(crate) settings: crate::settings::RuntimeSettings,
    pub(crate) categories: BTreeMap<i64, Category>,
    pub(crate) friends: BTreeMap<String, Friend>,
    pub(crate) servers: HashMap<String, ServerInfo>,
    pub(crate) server_control_overrides: HashMap<String, emulebb_metadata::MetadataServerUpdate>,
    pub(crate) disabled_servers: ServerEndpointSet,
    pub(crate) server_fail_counts: HashMap<String, u32>,

    pub(crate) active_download_peer_endpoints: HashMap<(Ipv4Addr, u16), emulebb_metadata::JobToken>,
    pub(crate) download_source_registry: DownloadSourceRegistry,
    /// Per-(file, source) dead-source list: sources that answered FNF are
    /// blocked from re-admission for 45 minutes (oracle
    /// `CPartFile::m_DeadSourceList`, see `ed2k_dead_source_list`).
    pub(crate) ed2k_dead_sources: DeadSourceList,
    pub(crate) ed2k_server_source_last_queried: HashMap<String, Instant>,
    pub(crate) ed2k_server_source_last_frame_at: Option<Instant>,
    pub(crate) kad_source_history: crate::ed2k_source_batch::KadSourceHistory,
    /// Last settled outbound Kad callback per firewalled peer/route. One inbound
    /// callback session can negotiate all A4AF files, while direct-buddy and
    /// FINDSOURCE routes remain distinct. Enforces the oracle
    /// `DS_WAITCALLBACKKAD` reap window without multiplying requests by file.
    pub(crate) ed2k_kad_callback_last_sent:
        HashMap<crate::kad_callback_initiator::KadCallbackKey, Instant>,
    /// Last time we sent a classic server callback for one server-local LowID
    /// peer, keyed by (server endpoint, client id). The peer-scoped gate covers
    /// every A4AF file joined to that callback session and mirrors eMule's
    /// per-client `MIN2MS(20)` retry gate.
    pub(crate) ed2k_server_callback_last_sent: crate::ed2k_sources::Ed2kServerCallbackCooldowns,
    pub(crate) shared_directories: Vec<emulebb_metadata::MetadataSharedDirectoryRoot>,
    pub(crate) monitor_shared_hashes: HashMap<PathBuf, MonitoredSharedFile>,
    /// Operator or startup intent, retained while the bound peer transport recovers.
    pub(crate) kad_requested: bool,
    /// Last time the periodic `sched:source_count` snapshot was emitted, so the
    /// download-source picture is throttled to roughly the MFC snapshot cadence
    /// instead of firing on every source-acquisition round.
    pub(crate) last_source_count_emit_at: Option<Instant>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kad_search_evidence_keeps_complete_groups_independent_of_arrival_order() {
        let collect = |files: usize, peers: u8, reverse: bool| {
            let mut evidence = KadAichSearchEvidence::default();
            for peer in 1..=peers {
                let ip = Ipv4Addr::new(192, 0, 2, peer);
                for index in 0..files {
                    let id = if reverse { files - index - 1 } else { index };
                    let hash = format!("{id:032x}");
                    evidence.record(hash.clone(), ip, [peer; 20]);
                    evidence.record(hash, ip, [0xff; 20]);
                    assert!(evidence.bytes <= KadAichSearchEvidence::MAX_BYTES);
                    assert!(evidence.groups.len() <= KAD_AICH_CACHE_ENTRIES);
                }
            }
            let bytes = evidence.bytes;
            let mut groups = evidence.into_groups();
            assert_eq!(
                KadAichSearchEvidence::bound_for_transition(&mut groups),
                bytes
            );
            assert!(groups.values().all(|votes| {
                votes.len() == usize::from(peers)
                    && votes
                        .votes
                        .iter()
                        .all(|(ip, root)| *root == [ip.octets()[3]; 20])
            }));
            groups
        };
        // Preserve all ten-way corroboration for a full ordinary cache.
        let groups = collect(KAD_AICH_CACHE_ENTRIES, 10, false);
        assert_eq!(groups.len(), KAD_AICH_CACHE_ENTRIES);
        // Dense replies hit the byte limit before the entry limit. Late
        // observations cannot resurrect evicted hashes with fewer voters.
        let dense = collect(1024, 50, false);
        assert!(!dense.is_empty() && dense.len() < KAD_AICH_CACHE_ENTRIES);
        assert_eq!(dense, collect(1024, 50, true));

        // A caller bypassing collection can exceed the byte cap even
        // without exceeding the cache's entry count.
        let votes = dense.first_key_value().unwrap().1;
        let mut raw = (0..KAD_AICH_CACHE_ENTRIES)
            .map(|id| (format!("{id:032x}"), votes.clone()))
            .collect();
        let bytes = KadAichSearchEvidence::bound_for_transition(&mut raw);
        assert!(bytes <= KadAichSearchEvidence::MAX_BYTES);
        assert_eq!(raw, dense);
    }

    #[test]
    fn kad_aich_votes_keep_first_root_per_responder_and_cap_state() {
        let mut votes = KadAichSearchVotes::default();
        let first_responder = Ipv4Addr::new(10, 0, 0, 1);
        votes.record(first_responder, [0xAA; 20]);
        votes.record(first_responder, [0xBB; 20]);
        for index in 1..80u8 {
            votes.record(Ipv4Addr::new(10, index, 0, 1), [0xAA; 20]);
        }

        assert_eq!(votes.len(), MAX_KAD_AICH_VOTES_PER_RESULT);
        assert_eq!(
            votes
                .observations()
                .into_iter()
                .find(|(_, ip)| *ip == IpAddr::V4(first_responder)),
            Some(([0xAA; 20], IpAddr::V4(first_responder)))
        );
    }
}

#[cfg(test)]
mod kad_aich_vote_cache_tests {
    use super::*;

    fn evidence(count: u8) -> KadAichSearchVotes {
        let mut votes = KadAichSearchVotes::default();
        for index in 0..count {
            votes.record(Ipv4Addr::new(192, 0, 2, index), [0xab; 20]);
        }
        votes
    }

    fn assert_accounting(cache: &KadAichVoteCache) {
        assert_eq!(cache.entries.len(), cache.fifo.len());
        assert_eq!(
            cache.charged_bytes,
            cache
                .entries
                .values()
                .map(|e| e.charged_bytes)
                .sum::<usize>()
        );
        assert!(cache.entries.len() <= KAD_AICH_CACHE_ENTRIES);
        assert!(cache.charged_bytes + KAD_AICH_CACHE_HEADROOM <= KAD_AICH_CACHE_BYTES);
        assert!(cache.fifo.iter().all(|key| cache.entries.contains_key(key)));
    }

    #[test]
    fn one_hundred_thousand_retained_results_stay_bounded_and_evict_oldest() {
        let mut cache = KadAichVoteCache::default();
        for id in 0..100000 {
            cache.insert(&format!("{id:032x}"), &id.to_string(), evidence(1));
            if id % 1000 == 0 {
                assert_accounting(&cache);
            }
        }
        assert_accounting(&cache);
        assert_eq!(cache.len(), KAD_AICH_CACHE_ENTRIES);
        assert!(
            cache
                .observations_for_hash(&format!("{:032x}", 0))
                .is_empty()
        );
        assert_eq!(
            cache
                .observations_for_hash(&format!("{:032x}", 99999))
                .len(),
            1
        );
        assert_eq!(
            cache.fifo.front().unwrap().1,
            (100000 - KAD_AICH_CACHE_ENTRIES).to_string()
        );
    }

    #[test]
    fn worst_case_votes_obey_byte_cap_and_session_removal_releases_charges() {
        let mut cache = KadAichVoteCache::default();
        for id in 0..1024 {
            cache.insert(&format!("{id:032x}"), "1", evidence(64));
        }
        assert_accounting(&cache);
        assert!(cache.len() < KAD_AICH_CACHE_ENTRIES);
        let first = cache.fifo.front().unwrap().clone();
        cache.insert(&first.0, &first.1, evidence(1));
        assert_accounting(&cache);
        assert_eq!(cache.fifo.back(), Some(&first));
        cache.insert(&"ff".repeat(16), "2", evidence(2));
        cache.remove_session("1");
        assert_accounting(&cache);
        assert_eq!(cache.len(), 1);
        cache.remove_session("2");
        assert_eq!(cache.charged_bytes, 0);
        assert_eq!(cache.fifo.capacity(), 0);
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn hash_selection_deduplicates_actual_reporters_and_clear_releases_cache() {
        let mut cache = KadAichVoteCache::default();
        let original = evidence(64);
        let hash = "11".repeat(16);
        cache.insert(&hash, "1", original.clone());
        let mut conflicting = evidence(64);
        // First candidate from each responder remains authoritative.
        conflicting.record(Ipv4Addr::new(192, 0, 2, 0), [0xcd; 20]);
        cache.insert(&hash, "2", conflicting);
        cache.insert(&"22".repeat(16), "3", evidence(1));
        let observations = cache.observations_for_hash(&hash);
        assert_eq!(observations.len(), 64);
        assert!(observations.iter().all(|(root, _)| *root == [0xab; 20]));
        cache.clear();
        assert_accounting(&cache);
        assert!(cache.observations_for_hash(&hash).is_empty());
        assert_eq!(original.len(), 64);
    }
}
