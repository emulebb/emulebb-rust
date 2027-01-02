use std::{
    collections::BTreeMap,
    net::IpAddr,
    time::{Duration, Instant},
};

use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{
    MAX_UPLOAD_WAIT_OBSERVATIONS, MetadataStore, MetadataUploadWaitObservation,
};

use super::{
    Ed2kUploadQueueState, Ed2kUploadSessionEntry, Ed2kUploadSessionKey, Ed2kUploadSessionPhase,
    Ed2kUploadTcpAsk,
};

#[derive(Debug, Default)]
pub(super) struct UploadWaitCheckpointState {
    dormant: BTreeMap<[u8; 16], MetadataUploadWaitObservation>,
    sealed: bool,
}

#[derive(Debug, Clone)]
pub(super) struct WaitingCheckpointEvidence {
    file_hash: [u8; 16],
    public_key: Vec<u8>,
    restored_age: Duration,
    last_tcp_reask_at_s: i64,
}

impl Ed2kUploadSessionEntry {
    pub(super) fn reset_wait_evidence(&mut self, now: Instant) {
        self.file_wait_started_at = now;
        self.waiting_evidence = None;
    }

    pub(super) fn waiting_age_at(&self, now: Instant) -> Duration {
        let local_age = now.saturating_duration_since(self.queued_at);
        match &self.waiting_evidence {
            Some(evidence) => local_age.saturating_add(evidence.restored_age),
            None => local_age,
        }
    }
}

pub(super) fn wait_origin(now: Instant, ask: Option<&Ed2kUploadTcpAsk>) -> Instant {
    ask.map_or(now, |ask| ask.requested_at.min(now))
}

fn reask_is_current(reask_at_s: i64, now_s: i64, maximum_idle: Duration) -> bool {
    reask_at_s >= 0 && reask_at_s <= now_s && (now_s - reask_at_s) as u64 <= maximum_idle.as_secs()
}

impl Ed2kUploadQueueState {
    pub(in crate::ed2k_transfer) fn hydrate_upload_wait_observations(
        &mut self,
        metadata: &MetadataStore,
        now_s: i64,
    ) -> anyhow::Result<()> {
        self.wait_checkpoints.dormant = metadata
            .load_upload_wait_observations(now_s, self.config.waiting_timeout.as_secs())?
            .into_iter()
            .map(|observation| (observation.user_hash, observation))
            .collect();
        Ok(())
    }

    pub(in crate::ed2k_transfer) fn detached_wait(
        &self,
        user_hash: [u8; 16],
        file: &Ed2kHash,
        requested_at: Instant,
    ) -> Option<uuid::Uuid> {
        if self.wait_checkpoints.sealed || user_hash == [0; 16] {
            return None;
        }
        let (key, row) = self
            .sessions
            .iter()
            .find(|(key, _)| key.peer.user_hash == Some(user_hash))?;
        (key.peer.ident_verified
            && !row.connected
            && row.phase == Ed2kUploadSessionPhase::Waiting
            && row.callback_promotion.is_none()
            && row
                .waiting_evidence
                .as_ref()
                .is_some_and(|e| e.file_hash == file.0)
            && row.last_activity <= requested_at
            && !self.checkpoint_peer_is_banned(key, requested_at))
        .then_some(row.public_id)
    }

    /// A live waiting row may outlast its socket. Only the same verified TCP
    /// requester can resume that wait without a separate callback entitlement.
    pub(super) fn accepts_verified_reask(
        &self,
        session: &Ed2kUploadSessionEntry,
        previous: &Ed2kUploadSessionKey,
        incoming: &Ed2kUploadSessionKey,
        ask: Option<&Ed2kUploadTcpAsk>,
        now: Instant,
    ) -> bool {
        let (Some(evidence), Some(ask)) = (&session.waiting_evidence, ask) else {
            return false;
        };
        previous.peer.ident_verified
            && incoming.peer.ident_verified
            && previous.peer.user_hash == incoming.peer.user_hash
            && incoming.peer.user_hash.is_some_and(|hash| hash != [0; 16])
            && previous.file_hash == incoming.file_hash
            && ask.verified_public_key.as_ref() == Some(&evidence.public_key)
            && ask.requested_at >= session.last_activity
            && ask.requested_at <= now
            && ask.requested_at_s >= 0
            && !self.wait_checkpoints.sealed
            && !self.checkpoint_peer_is_banned(incoming, now)
            && self.catalog_allows_waiting_file(incoming)
    }

    pub(super) fn observe_authenticated_tcp_ask(
        &mut self,
        key: &Ed2kUploadSessionKey,
        ask: Option<Ed2kUploadTcpAsk>,
        now: Instant,
    ) {
        let Some(Ed2kUploadTcpAsk {
            requested_at,
            requested_at_s,
            verified_public_key: Some(public_key),
            ..
        }) = ask
        else {
            return;
        };
        let Some(ask_age) = now.checked_duration_since(requested_at) else {
            return;
        };
        let Some(user_hash) = key.peer.user_hash.filter(|hash| *hash != [0; 16]) else {
            return;
        };
        if self.wait_checkpoints.sealed
            || !key.peer.ident_verified
            || self.checkpoint_peer_is_banned(key, now)
            || !(1..=80).contains(&public_key.len())
            || requested_at_s < 0
            || ask_age > self.config.waiting_timeout
            || !self.catalog_allows_waiting_file(key)
        {
            return;
        }
        let Ok(file_hash) = key.file_hash.parse::<Ed2kHash>() else {
            return;
        };
        let Some(session) = self.sessions.get_mut(key) else {
            return;
        };
        if !session.connected {
            return;
        }
        // The first eligible ask consumes this peer's dormant observation.
        // A different file or key, or a direct grant, cannot bank it for later.
        let dormant = self.wait_checkpoints.dormant.remove(&user_hash);
        if session.phase != Ed2kUploadSessionPhase::Waiting
            || requested_at < session.file_wait_started_at
        {
            return;
        }
        if let Some(evidence) = &mut session.waiting_evidence
            && evidence.public_key == public_key
        {
            evidence.last_tcp_reask_at_s = requested_at_s;
            return;
        }
        let now_s =
            requested_at_s.saturating_add(i64::try_from(ask_age.as_secs()).unwrap_or(i64::MAX));
        let restored_age = dormant
            .filter(|row| {
                row.file_hash == file_hash.0
                    && row.secure_ident_public_key == public_key
                    && row.last_tcp_reask_at_s <= requested_at_s
                    && reask_is_current(row.last_tcp_reask_at_s, now_s, self.config.waiting_timeout)
            })
            .map_or(Duration::ZERO, |row| {
                Duration::from_secs(u64::from(row.elapsed_wait_s))
            });
        if session.waiting_evidence.is_some() {
            session.reset_wait_evidence(requested_at);
        }
        session.waiting_evidence = Some(WaitingCheckpointEvidence {
            file_hash: file_hash.0,
            public_key,
            restored_age,
            last_tcp_reask_at_s: requested_at_s,
        });
    }

    pub(in crate::ed2k_transfer) fn upload_wait_observations(
        &mut self,
        now: Instant,
        now_s: i64,
        seal: bool,
    ) -> Option<Vec<MetadataUploadWaitObservation>> {
        if self.wait_checkpoints.sealed {
            return None;
        }
        self.wait_checkpoints.sealed = seal;
        let maximum_idle = self.config.waiting_timeout;
        let mut rows = BTreeMap::new();
        // The live queue already deduplicates by user hash. Preserve admission
        // order when a configured queue exceeds the durable capacity.
        for key in &self.waiting_order {
            let Some(user_hash) = key.peer.user_hash.filter(|_| key.peer.ident_verified) else {
                continue;
            };
            let Some(session) = self.sessions.get(key) else {
                continue;
            };
            let Some(evidence) = session.waiting_evidence.as_ref() else {
                continue;
            };
            if session.phase != Ed2kUploadSessionPhase::Waiting
                || now.saturating_duration_since(session.last_activity) > maximum_idle
                || !reask_is_current(evidence.last_tcp_reask_at_s, now_s, maximum_idle)
                || self.checkpoint_peer_is_banned(key, now)
            {
                continue;
            }
            let file_wait = now
                .saturating_duration_since(session.file_wait_started_at)
                .saturating_add(evidence.restored_age);
            rows.insert(
                user_hash,
                MetadataUploadWaitObservation {
                    user_hash,
                    file_hash: evidence.file_hash,
                    secure_ident_public_key: evidence.public_key.clone(),
                    elapsed_wait_s: u32::try_from(file_wait.as_secs()).unwrap_or(u32::MAX),
                    last_tcp_reask_at_s: evidence.last_tcp_reask_at_s,
                },
            );
            if rows.len() == MAX_UPLOAD_WAIT_OBSERVATIONS {
                break;
            }
        }
        // Keep unclaimed startup rows until their original request expires.
        // An untouched row does not gain waiting time while dormant.
        self.wait_checkpoints.dormant.retain(|user_hash, row| {
            reask_is_current(row.last_tcp_reask_at_s, now_s, maximum_idle)
                && !self
                    .ban_store
                    .as_ref()
                    .is_some_and(|store| store.is_hash_banned_at(user_hash, now))
        });
        for (hash, row) in &self.wait_checkpoints.dormant {
            if rows.len() == MAX_UPLOAD_WAIT_OBSERVATIONS {
                break;
            }
            rows.entry(*hash).or_insert_with(|| row.clone());
        }
        Some(rows.into_values().collect())
    }

    fn checkpoint_peer_is_banned(&self, key: &Ed2kUploadSessionKey, now: Instant) -> bool {
        let IpAddr::V4(ip) = key.peer.ip else {
            return true;
        };
        key.peer.banned
            || key.peer.ident_bad_guy
            || self
                .ban_store
                .as_ref()
                .is_some_and(|store| store.is_banned_at(Some(ip), key.peer.user_hash.as_ref(), now))
    }
}

#[cfg(test)]
mod tests;
