//! Join a live Kad discovery to a detached LowID upload waiter.
//!
//! A HELLO contains no Buddy ID or source file.  Both must come from the same
//! current download observation.  Keep those facts out of persistent peer
//! identity and discard them when the peer network retires.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant, SystemTime},
};

use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{JobToken, has_usable_peer_user_hash};

use super::{Ed2kTransferRuntime, Ed2kUploadPeerIdentity, KadCallbackSender};
use crate::{ed2k_server::Ed2kFoundSource, ipfilter::IpFilter};

// One ordinary source reask interval. A new lookup may refresh a route. An
// upload reask, callback attempt or the passage of a poll tick may not.
const SOURCE_LIFETIME: Duration = Duration::from_secs(30 * 60);
const MAX_PEERS: usize = 1024;
const MAX_FILES_PER_PEER: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UploadBuddySource {
    pub(crate) peer: SocketAddr,
    pub(crate) user_hash: [u8; 16],
    pub(crate) relay: SocketAddr,
    pub(crate) buddy_id: [u8; 16],
    pub(crate) source_file: Ed2kHash,
    pub(crate) connect_options: u8,
    job: JobToken,
}

impl UploadBuddySource {
    fn from_source(job: JobToken, source: &Ed2kFoundSource) -> Option<Self> {
        let (ip, port) = source.buddy_endpoint?;
        let buddy_id = source.buddy_id?;
        let user_hash = source.user_hash.filter(has_usable_peer_user_hash)?;
        if !source.low_id
            || source.source_server.is_some()
            || source.ip.is_unspecified()
            || source.tcp_port == 0
            || ip.is_unspecified()
            || port == 0
            || buddy_id == [0; 16]
            || source.file_hash.0 == [0; 16]
        {
            return None;
        }
        Some(Self {
            peer: (source.ip, source.tcp_port).into(),
            user_hash,
            relay: (ip, port).into(),
            buddy_id,
            source_file: source.file_hash,
            connect_options: source.obfuscation_options.unwrap_or_default(),
            job,
        })
    }

    pub(crate) fn matches(&self, peer: &Ed2kUploadPeerIdentity) -> bool {
        peer.user_hash == Some(self.user_hash)
            && self.peer == SocketAddr::new(peer.ip, peer.tcp_port)
            && peer.buddy_endpoint.is_none_or(|relay| relay == self.relay)
    }
}

#[derive(Debug, Clone)]
struct Observation {
    route: UploadBuddySource,
    seen: Instant,
    wall: SystemTime,
}

impl Observation {
    fn fresh(&self, now: Instant, wall: SystemTime) -> bool {
        now.saturating_duration_since(self.seen) < SOURCE_LIFETIME
            && wall
                .duration_since(self.wall)
                .is_ok_and(|age| age < SOURCE_LIFETIME)
    }
}

#[derive(Debug, Default)]
pub(super) struct BuddySources {
    generation: u64,
    peers: HashMap<[u8; 16], Vec<Observation>>,
    next_trim: Option<Instant>,
}

impl BuddySources {
    pub(super) fn retire(&mut self) {
        *self = Self {
            generation: self.generation.wrapping_add(1),
            ..Self::default()
        };
    }

    #[cfg(test)]
    fn remember(&mut self, route: UploadBuddySource, now: Instant, wall: SystemTime) {
        self.remember_observation(
            Observation {
                route,
                seen: now,
                wall,
            },
            now,
            wall,
        );
    }

    fn remember_observation(&mut self, item: Observation, now: Instant, wall: SystemTime) {
        if !item.fresh(now, wall) {
            return;
        }
        // Evaluate unrelated rows at publication time. A delayed discovery
        // must not make a newer observation look like a clock rollback.
        let route = item.route;
        if self.next_trim.is_none_or(|at| now >= at) {
            self.peers.retain(|_, entries| {
                entries.retain(|entry| entry.fresh(now, wall));
                !entries.is_empty()
            });
            self.next_trim = Some(now + Duration::from_secs(60));
        }
        if self.peers.len() >= MAX_PEERS && !self.peers.contains_key(&route.user_hash) {
            return;
        }
        let entries = self.peers.entry(route.user_hash).or_default();
        // A late discovery for a retired job may not evict evidence from
        // its successor. Two independent files remain separate candidates.
        if entries.iter().any(|entry| {
            entry.route.job.job_id == route.job.job_id
                && (entry.route.job.generation > route.job.generation
                    || entry.route.job == route.job && entry.seen > item.seen)
        }) {
            return;
        }
        entries
            .retain(|entry| entry.route.job.job_id != route.job.job_id && entry.fresh(now, wall));
        if entries.len() == MAX_FILES_PER_PEER {
            entries.remove(0);
        }
        entries.push(item);
    }

    fn select(
        &self,
        hash: [u8; 16],
        now: Instant,
        wall: SystemTime,
        mut eligible: impl FnMut(&UploadBuddySource) -> bool,
    ) -> Option<UploadBuddySource> {
        let entries = self.peers.get(&hash)?;
        let mut matches = entries
            .iter()
            .rev()
            .filter(|entry| entry.fresh(now, wall) && eligible(&entry.route))
            .map(|entry| entry.route);
        let candidate = matches.next()?;
        // Other active files can corroborate this relay, never resolve a
        // conflict by mixing fields or depending on discovery order.
        matches
            .all(|route| (route.relay, route.buddy_id) == (candidate.relay, candidate.buddy_id))
            .then_some(candidate)
    }
}

/// A Kad observation is provisional until its existing peer worker has
/// admitted both the job generation and its content hash. Only the small
/// identity delta enters SQLite. A Buddy route belongs to this network.
#[derive(Clone)]
pub(super) struct KadDiscovery {
    pub(super) file: Ed2kHash,
    buddy: Option<PendingBuddy>,
}

#[derive(Clone)]
struct PendingBuddy {
    sources: std::sync::Arc<parking_lot::Mutex<BuddySources>>,
    generation: u64,
    observation: Observation,
}

impl KadDiscovery {
    pub(super) fn publish(self) {
        let Some(pending) = self.buddy else { return };
        let mut sources = pending.sources.lock();
        let item = pending.observation;
        if sources.generation == pending.generation {
            sources.remember_observation(item, Instant::now(), SystemTime::now());
        }
    }
}

impl Ed2kTransferRuntime {
    pub(super) fn kad_discovery(&self, job: JobToken, source: &Ed2kFoundSource) -> KadDiscovery {
        let buddy = UploadBuddySource::from_source(job, source).map(|route| PendingBuddy {
            sources: std::sync::Arc::clone(&self.buddy_sources),
            generation: self.buddy_sources.lock().generation,
            observation: Observation {
                route,
                seen: Instant::now(),
                wall: SystemTime::now(),
            },
        });
        KadDiscovery {
            file: source.file_hash,
            buddy,
        }
    }

    pub(crate) fn has_upload_buddy_candidate(&self, peer: &Ed2kUploadPeerIdentity) -> bool {
        peer.user_hash.is_some_and(|hash| {
            self.buddy_sources
                .lock()
                .peers
                .get(&hash)
                .is_some_and(|entries| entries.iter().any(|entry| entry.route.matches(peer)))
        })
    }

    /// Check at most four observations for one actual promotion. No lookup
    /// in the poll loop or for every source in a discovery response.
    pub(crate) async fn upload_buddy_source(
        &self,
        peer: &Ed2kUploadPeerIdentity,
        filter: &IpFilter,
    ) -> Option<UploadBuddySource> {
        let IpAddr::V4(ip) = peer.ip else { return None };
        let hash = peer.user_hash?;
        let endpoint = SocketAddr::new(peer.ip, peer.tcp_port);
        let bans = self.ban_store();
        let allowed = || {
            !filter.is_filtered(ip)
                && !bans.is_banned(Some(ip), Some(&hash))
                && !peer.banned
                && !peer.ident_bad_guy
                && !self.peer_connections.endpoint_in_use(endpoint)
        };
        if !allowed() {
            return None;
        }
        let now = Instant::now();
        let wall = SystemTime::now();
        let mut checked: Vec<_> = self
            .buddy_sources
            .lock()
            .peers
            .get(&hash)?
            .iter()
            .filter(|entry| entry.fresh(now, wall) && entry.route.matches(peer))
            .map(|entry| (entry.route, false))
            .collect();
        for (route, current) in &mut checked {
            // The same hash can be removed and added again. A lookup by
            // content alone would give stale observations a new owner.
            *current = self
                .with_current_started_download(route.job, route.source_file, || ())
                .await
                .ok()?
                .is_some();
        }
        if !allowed() {
            return None;
        }
        let source = {
            let jobs = self.job_storage.lock().ok()?;
            let routes = self.buddy_sources.lock();
            let now = Instant::now();
            let wall = SystemTime::now();
            // Refuse a different or conflicting route arriving during a read.
            if routes.peers.get(&hash)?.iter().any(|entry| {
                entry.fresh(now, wall)
                    && entry.route.matches(peer)
                    && !checked.iter().any(|(route, _)| entry.route == *route)
            }) {
                return None;
            }
            routes.select(hash, now, wall, |route| {
                checked.contains(&(*route, true))
                    && jobs.get(&route.job.job_id).is_none_or(|session| {
                        session.token == route.job && !session.storage_unavailable
                    })
            })?
        };
        KadCallbackSender::relay_allowed(source.relay, ip, filter, &bans).then_some(source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulebb_metadata::JobId;

    fn buddy_source(id: u8) -> UploadBuddySource {
        UploadBuddySource {
            job: JobToken {
                job_id: JobId::new(i64::from(id)).unwrap(),
                generation: 1,
            },
            source_file: Ed2kHash::from_bytes([id; 16]),
            peer: ([192, 0, 2, 7], 4662).into(),
            relay: ([198, 51, 100, 5], 4672).into(),
            user_hash: [0x51; 16],
            buddy_id: [0x74; 16],
            connect_options: 1,
        }
    }

    #[test]
    fn buddy_source_delayed_admission_never_displaces_newer_evidence() {
        let mut routes = BuddySources::default();
        let now = Instant::now();
        let wall = SystemTime::now();
        let older = |route| Observation {
            route,
            seen: now,
            wall,
        };
        let current = buddy_source(1);
        let mut stale = current;
        stale.buddy_id = [0x59; 16];
        let delta = Duration::from_secs(1);
        routes.remember(current, now + delta, wall + delta);
        routes.remember_observation(older(stale), now + delta, wall + delta);
        routes.remember_observation(older(buddy_source(2)), now + delta, wall + delta);
        assert_eq!(routes.peers[&current.user_hash].len(), 2);
        assert_eq!(
            routes.select(current.user_hash, now + delta, wall + delta, |r| r.job
                == current.job),
            Some(current)
        );
        routes.remember_observation(
            older(buddy_source(3)),
            now + SOURCE_LIFETIME,
            wall + SOURCE_LIFETIME,
        );
        assert!(
            !routes.peers[&current.user_hash]
                .iter()
                .any(|row| row.route.job == buddy_source(3).job)
        );
    }

    #[test]
    fn buddy_source_requires_one_live_route_and_expires_across_suspend_or_clock_rollback() {
        let mut routes = BuddySources::default();
        let now = Instant::now();
        let wall = SystemTime::now();
        let first = buddy_source(1);
        let hash = first.user_hash;
        routes.remember(first, now, wall);
        let mut second = buddy_source(2);
        routes.remember(second, now, wall);
        assert_eq!(routes.select(hash, now, wall, |_| true), Some(second));
        assert_eq!(
            routes.select(hash, now, wall, |r| r.job == first.job),
            Some(first)
        );
        second.buddy_id = [0x73; 16];
        routes.remember(second, now, wall);
        assert!(routes.select(hash, now, wall, |_| true).is_none());
        assert_eq!(
            routes.select(hash, now, wall, |r| r.job != first.job),
            Some(second)
        );
        let replacement = UploadBuddySource {
            job: JobToken {
                generation: 2,
                ..first.job
            },
            relay: ([203, 0, 113, 5], 4672).into(),
            ..first
        };
        routes.remember(replacement, now, wall);
        assert!(
            routes
                .select(hash, now, wall, |r| r.job == first.job)
                .is_none()
        );
        assert!(routes.select(hash, now, wall, |_| true).is_none());
        let second_only = |r: &UploadBuddySource| r.job == second.job;
        assert!(
            routes
                .select(hash, now + SOURCE_LIFETIME, wall, second_only)
                .is_none()
        );
        assert!(
            routes
                .select(hash, now, wall + SOURCE_LIFETIME, second_only)
                .is_none()
        );
        assert!(
            routes
                .select(hash, now, wall - Duration::from_secs(1), second_only)
                .is_none()
        );
    }

    #[test]
    fn buddy_source_limits_churn_per_peer_and_across_jobs() {
        let mut routes = BuddySources::default();
        let now = Instant::now();
        let wall = SystemTime::now();
        for id in 1..=20 {
            routes.remember(buddy_source(id), now, wall);
        }
        let mut route = buddy_source(1);
        assert_eq!(routes.peers[&route.user_hash].len(), MAX_FILES_PER_PEER);
        assert!(
            routes
                .select(route.user_hash, now, wall, |r| r.job == route.job)
                .is_none()
        );
        for i in 0..=MAX_PEERS {
            route.user_hash[..8].copy_from_slice(&(i as u64).to_le_bytes());
            routes.remember(route, now, wall);
        }
        assert_eq!(routes.peers.len(), MAX_PEERS);
        assert!(!routes.peers.contains_key(&route.user_hash));
        routes.remember(route, now + SOURCE_LIFETIME, wall + SOURCE_LIFETIME);
        assert_eq!(routes.peers.len(), 1);
        assert!(routes.peers.contains_key(&route.user_hash));
    }

    #[tokio::test]
    async fn kad_source_admission_checks_file_before_identity_or_route_publication() {
        use emulebb_metadata::DownloadDiscoverySource::Kad;

        let root = tempfile::tempdir().unwrap();
        let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        let file = Ed2kHash([0x54; 16]);
        let job = crate::ed2k_transfer::test_support::admit_download_job(
            &runtime,
            file,
            "observed.bin".into(),
            16,
        );
        let token = job.token;
        let user = [0x47; 16];
        let source = |file_hash, id| Ed2kFoundSource {
            file_hash,
            ip: [192, 0, 2, 5].into(),
            tcp_port: 4662,
            client_id: 5,
            low_id: true,
            obfuscated: false,
            obfuscation_options: Some(1),
            user_hash: Some(user),
            source_server: None,
            buddy_id: Some([id; 16]),
            buddy_endpoint: Some(([198, 51, 100, id].into(), 4672)),
            source_udp_port: Some(4672),
        };
        let other = source(Ed2kHash([0x55; 16]), 3);
        let observe = async |value: &Ed2kFoundSource| {
            runtime
                .remember_discovered_source(token, value, Some(Kad))
                .await
                .unwrap();
        };
        let count = async || {
            runtime
                .download_sources_after(token, 0, 2)
                .await
                .unwrap()
                .sources
                .len()
        };
        let relay = || {
            runtime
                .buddy_sources
                .lock()
                .peers
                .get(&user)
                .and_then(|rows| rows.last())
                .map(|row| row.route.buddy_id)
        };
        observe(&other).await;
        assert_eq!(count().await, 0, "another file acquired a Kad identity");
        assert_eq!(relay(), None);
        observe(&source(file, 1)).await;
        observe(&other).await;
        assert_eq!(relay(), Some([1; 16]), "wrong file displaced a valid relay");
        assert_eq!(count().await, 1);

        // Pause after durable identity admission. The old network's relay
        // cannot be published early or reappear after its runtime retires.
        let (reached, ready) = tokio::sync::oneshot::channel();
        let (release, gate) = std::sync::mpsc::channel();
        runtime
            .local_mutations
            .install_publication_gate(reached, gate);
        let next = source(file, 2);
        tokio::join!(observe(&next), async {
            ready.await.unwrap();
            let before = relay();
            runtime.retire_callback_tickets();
            release.send(()).unwrap();
            assert_eq!(before, Some([1; 16]));
        });
        assert_eq!(relay(), None);
        // A duplicate durable identity can still refresh its live route.
        observe(&next).await;
        assert_eq!(relay(), Some([2; 16]));
        assert_eq!(count().await, 1);
    }
}
