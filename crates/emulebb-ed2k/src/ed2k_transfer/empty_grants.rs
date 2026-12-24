//! Soft preference only. Empty slots must never create a ban, a reask or
//! an eligibility decision. Keep this history separate from live leases.
use std::{
    collections::HashMap,
    net::{SocketAddr, SocketAddrV4},
    time::{Duration, Instant},
};

use emulebb_metadata::{JobId, JobToken};

use super::Ed2kTransferRuntime;
use crate::ed2k_server::Ed2kFoundSource;

const MAX_RECENT_EMPTY: usize = 256;
// Survive a normal source retry and subsequent reask, then forget the stall.
const EMPTY_LIFETIME: Duration = Duration::from_secs(60 * 60);

#[derive(Clone, Copy, Debug)]
struct EmptyGrant {
    user: Option<[u8; 16]>,
    last: Instant,
    repeated: bool,
}

fn different_users(left: Option<[u8; 16]>, right: Option<[u8; 16]>) -> bool {
    matches!((left, right), (Some(a),Some(b)) if a != b && a != [0;16] && b != [0;16])
}

/// Job IDs are monotonic across lifetimes. A generation retires its network
/// owners, while reselecting the same download retains its short history.
#[derive(Debug, Default)]
pub(super) struct EmptyGrants {
    records: HashMap<(JobId, SocketAddrV4), EmptyGrant>,
}

impl EmptyGrants {
    fn empty(&mut self, job: JobId, addr: SocketAddrV4, user: Option<[u8; 16]>, now: Instant) {
        let key = (job, addr);
        let user = user.filter(|hash| *hash != [0; 16]);
        if let Some(old) = self.records.get_mut(&key) {
            let repeated = now.saturating_duration_since(old.last) < EMPTY_LIFETIME
                && !different_users(old.user, user);
            *old = EmptyGrant {
                user: if repeated { user.or(old.user) } else { user },
                last: now,
                repeated,
            };
            return;
        }
        if self.records.len() >= MAX_RECENT_EMPTY
            && let Some(oldest) = self
                .records
                .iter()
                .min_by_key(|(_, v)| v.last)
                .map(|(k, _)| *k)
        {
            self.records.remove(&oldest);
        }
        self.records.insert(
            key,
            EmptyGrant {
                user,
                last: now,
                repeated: false,
            },
        );
    }

    pub(super) fn productive(&mut self, job: JobId, addr: SocketAddrV4) {
        self.records.remove(&(job, addr));
    }

    fn preferences(&self, job: JobId, now: Instant) -> DownloadSourcePreferences {
        let repeated = self
            .records
            .iter()
            .filter_map(|(&(owner, addr), grant)| {
                (owner == job
                    && grant.repeated
                    && now.saturating_duration_since(grant.last) < EMPTY_LIFETIME)
                    .then_some((addr, grant.user))
            })
            .collect();
        DownloadSourcePreferences { repeated }
    }
}

/// A consistent snapshot for one candidate walk, empty on the normal path.
#[derive(Default)]
pub struct DownloadSourcePreferences {
    repeated: HashMap<SocketAddrV4, Option<[u8; 16]>>,
}

impl DownloadSourcePreferences {
    #[must_use]
    pub fn repeatedly_empty(&self, source: &Ed2kFoundSource) -> bool {
        source.is_direct_dialable()
            && self
                .repeated
                .get(&SocketAddrV4::new(source.ip, source.tcp_port))
                .is_some_and(|&user| !different_users(user, source.user_hash))
    }

    pub fn prefer_alternatives(&self, sources: &mut [Ed2kFoundSource]) {
        if sources.len() > 1 && !self.repeated.is_empty() {
            sources.sort_by_key(|source| self.repeatedly_empty(source));
        }
    }
}

impl Ed2kTransferRuntime {
    pub(crate) fn note_empty_granted_slot(
        &self,
        token: JobToken,
        address: SocketAddr,
        user: Option<[u8; 16]>,
    ) {
        let SocketAddr::V4(endpoint) = address else {
            return;
        };
        let Some(sessions) = self.active_job_session(token) else {
            return;
        };
        if sessions[&token.job_id].scheduling_yield.is_cancelled() {
            return;
        }
        self.empty_grants
            .lock()
            .empty(token.job_id, endpoint, user, Instant::now());
    }

    #[must_use]
    pub fn download_source_preferences(&self, job: JobId) -> DownloadSourcePreferences {
        self.empty_grants.lock().preferences(job, Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_grant_history_separates_endpoints_files_and_known_users() {
        let mut history = EmptyGrants::default();
        let job = JobId::new(1).unwrap();
        let other = JobId::new(2).unwrap();
        let now = Instant::now();
        let addr = SocketAddrV4::new(crate::test_bind_ip(), 4662);
        let a = Some([1; 16]);
        let b = Some([2; 16]);
        history.empty(job, addr, a, now);
        history.empty(other, addr, a, now);
        history.empty(job, addr, b, now);
        assert!(history.preferences(job, now).repeated.is_empty());
        assert!(history.preferences(other, now).repeated.is_empty());
        let second = now + Duration::from_secs(29 * 60);
        history.empty(job, addr, b, second);
        assert_eq!(history.preferences(job, second).repeated[&addr], b);
        assert!(
            history
                .preferences(job, second + EMPTY_LIFETIME)
                .repeated
                .is_empty()
        );
        history.productive(job, addr);
        history.empty(job, addr, b, second);
        assert!(history.preferences(job, second).repeated.is_empty());
        history.empty(job, addr, b, second + EMPTY_LIFETIME);
        assert!(
            history
                .preferences(job, second + EMPTY_LIFETIME)
                .repeated
                .is_empty()
        );
    }

    #[test]
    fn empty_grant_budget_evicts_the_oldest_observation() {
        let mut history = EmptyGrants::default();
        let job = JobId::new(1).unwrap();
        let now = Instant::now();
        for n in 1..=MAX_RECENT_EMPTY + 1 {
            history.empty(
                job,
                SocketAddrV4::new(crate::test_bind_ip(), n as u16),
                None,
                now + Duration::from_secs(n as u64),
            );
        }
        assert_eq!(history.records.len(), MAX_RECENT_EMPTY);
        assert!(
            !history
                .records
                .contains_key(&(job, SocketAddrV4::new(crate::test_bind_ip(), 1)))
        );
    }
}
