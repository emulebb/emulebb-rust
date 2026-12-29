//! Live, one-shot server callback hints for newly admitted search downloads.
//! The retained search result remains evidence, never permission to call a
//! LowID after restart, a server switch or another login at the same address.

use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
};

use emulebb_ed2k::ed2k_server::Ed2kFoundSource;
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{
    JobToken, MetadataObservationOrigin, MetadataSearchDownloadSeed,
    MetadataSearchResultObservation,
};
use parking_lot::Mutex;
use time::OffsetDateTime;

use crate::{
    EmulebbCore,
    ed2k_source_batch::ED2K_CONNECTED_SERVER_SOURCE_COOLDOWN,
    search_queue::{SEARCH_QUEUE_CAP, SEARCH_QUEUE_DRAIN_SLOT},
};

// One connected server source refresh window, including a full queue of retries.
const MAX_LOGINS: usize = (ED2K_CONNECTED_SERVER_SOURCE_COOLDOWN.as_secs()
    / SEARCH_QUEUE_DRAIN_SLOT.as_secs()) as usize
    + SEARCH_QUEUE_CAP;
// Only the newest hint for a job gets a turn ahead of discovery. Bound the
// handoff independently of the number of waiting, stopped or removed jobs.
const MAX_PENDING: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Login {
    server: SocketAddrV4,
    generation: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct SearchCallback {
    login: Login,
    client_id: u32,
    port: u16,
    seen: i64,
}

impl SearchCallback {
    fn from_member(
        login: Login,
        member: &MetadataSearchResultObservation,
        now: i64,
    ) -> Option<Self> {
        let event = &member.observation.event;
        if event.origin != MetadataObservationOrigin::Server
            || event.reporter_endpoint != Some(login.server)
        {
            return None;
        }
        let callback = Self {
            login,
            client_id: event.metadata.source_client_id?,
            port: event.metadata.source_client_port?,
            // Use this search's occurrence, not the shared content history.
            seen: member.last_seen_at_s,
        };
        ((1..0x0100_0000).contains(&callback.client_id)
            && callback.port != 0
            && callback.fresh(now))
        .then_some(callback)
    }

    fn fresh(self, now: i64) -> bool {
        (0..ED2K_CONNECTED_SERVER_SOURCE_COOLDOWN.as_secs() as i64)
            .contains(&now.saturating_sub(self.seen))
    }

    pub(crate) fn source(self, file_hash: Ed2kHash) -> (Ed2kFoundSource, u64) {
        let source = Ed2kFoundSource {
            file_hash,
            ip: Ipv4Addr::from(self.client_id.to_le_bytes()),
            tcp_port: self.port,
            client_id: self.client_id,
            low_id: true,
            obfuscated: false,
            obfuscation_options: None,
            user_hash: None,
            source_server: Some(self.login.server.into()),
            buddy_id: None,
            buddy_endpoint: None,
            source_udp_port: None,
        };
        (source, self.login.generation)
    }
}

#[derive(Default)]
pub(crate) struct SearchCallbacks {
    logins: Mutex<BTreeMap<i64, Option<Login>>>,
    pending: Mutex<BTreeMap<JobToken, SearchCallback>>,
}

impl SearchCallbacks {
    fn dispatched(&self, search: i64, login: Option<Login>) {
        let mut logins = self.logins.lock();
        // WHY: a retry can append to the same search. If the login changed,
        // the stored membership alone cannot tell the two namespaces apart.
        let binding = logins.entry(search).or_insert(login);
        if *binding != login {
            *binding = None;
        }
        if logins.len() > MAX_LOGINS {
            logins.pop_first();
        }
    }

    pub(crate) fn retire(&self) {
        self.pending.lock().clear();
        // Keep invalidation across retries of searches still in the queue.
        for login in self.logins.lock().values_mut() {
            *login = None;
        }
    }

    pub(crate) fn admit(&self, token: JobToken, hint: SearchCallback) {
        let mut pending = self.pending.lock();
        pending.insert(token, hint);
        if pending.len() > MAX_PENDING {
            pending.pop_first();
        }
    }

    pub(crate) fn take(&self, token: JobToken) -> Option<SearchCallback> {
        self.pending
            .lock()
            .remove(&token)
            .filter(|hint| hint.fresh(OffsetDateTime::now_utc().unix_timestamp()))
    }
}

impl EmulebbCore {
    async fn search_callback_login(&self) -> Option<Login> {
        let shared = {
            let runtime = self.ed2k_runtime.lock().await;
            let runtime = runtime.as_ref()?;
            if !runtime.server_control.is_enabled() {
                return None;
            }
            std::sync::Arc::clone(&runtime.server_state)
        };
        let state = shared.read().await;
        let SocketAddr::V4(server) = state.endpoint? else {
            return None;
        };
        (state.connected
            && state.session_generation != 0
            && state.tcp_firewalled() == Some(false)
            && server.port() != 0
            && !server.ip().is_unspecified())
        .then_some(Login {
            server,
            generation: state.session_generation,
        })
    }

    pub(crate) async fn search_login_is_current(
        &self,
        server: SocketAddr,
        generation: u64,
    ) -> bool {
        self.search_callback_login().await.is_some_and(|login| {
            server == SocketAddr::V4(login.server) && generation == login.generation
        })
    }

    pub(crate) async fn bind_search_callback_login(&self, search: &str) {
        if let Ok(id) = search.parse() {
            let login = self.search_callback_login().await;
            self.download_attempts
                .search_callbacks
                .dispatched(id, login);
        }
    }

    pub(super) async fn search_callback_hint(
        &self,
        search: i64,
        seed: &MetadataSearchDownloadSeed,
    ) -> Option<SearchCallback> {
        let login = (*self
            .download_attempts
            .search_callbacks
            .logins
            .lock()
            .get(&search)?)?;
        if self.search_callback_login().await? != login {
            return None;
        }
        let now = OffsetDateTime::now_utc().unix_timestamp();
        seed.observations
            .iter()
            .filter_map(|member| SearchCallback::from_member(login, member, now))
            .max_by_key(|hint| hint.seen)
    }
}

#[cfg(test)]
mod tests;
