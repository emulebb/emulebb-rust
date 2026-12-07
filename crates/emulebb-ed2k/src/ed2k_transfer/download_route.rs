//! Live connection evidence owned by an admitted download session.
use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use emulebb_metadata::JobToken;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use super::Ed2kTransferRuntime;

/// Route associated with the current session for a remembered source.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DownloadConnectionRoute {
    #[default]
    Idle,
    Unknown,
    DirectTcp,
    ServerCallback,
    KadBuddyCallback,
    DirectUdpCallback,
}

/// A direct endpoint or a server-local LowID, scoped separately by job token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DownloadRouteSource {
    Endpoint(SocketAddr),
    ServerLowId { server: SocketAddr, client_id: u32 },
}

type RouteKey = (JobToken, DownloadRouteSource);
type ActiveRoutes = HashMap<RouteKey, Vec<(Arc<()>, DownloadConnectionRoute)>>;

#[derive(Debug, Default)]
pub(super) struct DownloadRoutes {
    active: Arc<Mutex<ActiveRoutes>>,
}

/// Releasing the session removes only its own route evidence.
pub(crate) struct DownloadRouteGuard {
    active: Arc<Mutex<ActiveRoutes>>,
    owner: Arc<()>,
    key: RouteKey,
}

impl Drop for DownloadRouteGuard {
    fn drop(&mut self) {
        let mut active = self.active.lock();
        if let std::collections::hash_map::Entry::Occupied(mut entry) = active.entry(self.key) {
            entry
                .get_mut()
                .retain(|(owner, _)| !Arc::ptr_eq(owner, &self.owner));
            if entry.get().is_empty() {
                entry.remove();
            }
        }
    }
}

impl Ed2kTransferRuntime {
    /// Read one source by its existing job and route identity.
    pub fn download_connection_route(
        &self,
        token: JobToken,
        source: DownloadRouteSource,
    ) -> DownloadConnectionRoute {
        self.download_routes
            .active
            .lock()
            .get(&(token, source))
            .and_then(|routes| routes.last())
            .map_or(DownloadConnectionRoute::Idle, |(_, route)| *route)
    }

    pub(crate) fn register_download_connection_route(
        &self,
        token: JobToken,
        source: DownloadRouteSource,
        route: DownloadConnectionRoute,
    ) -> DownloadRouteGuard {
        debug_assert_ne!(route, DownloadConnectionRoute::Idle);
        let key = (token, source);
        let owner = Arc::new(());
        let active = Arc::clone(&self.download_routes.active);
        active
            .lock()
            .entry(key)
            .or_default()
            .push((Arc::clone(&owner), route));
        DownloadRouteGuard { active, owner, key }
    }
}
