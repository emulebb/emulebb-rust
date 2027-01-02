//! Inbound-accept admission cap (eMule `CListenSocket::OnAccept` ->
//! `TooManySockets()`): the eD2k TCP listener admits a new inbound peer
//! connection only while the live inbound count is under the concurrent
//! connection cap (`thePrefs.GetMaxConnections()`), and frees the slot on every
//! handler exit path via an RAII guard.
//!
//! Kept in its own module so the connection-admission logic stays within the
//! per-file budget; it operates directly on the parent `Ed2kTransferRuntime`
//! state (a child module sees the parent's private fields).

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use super::{Ed2kDownloadCoordinatorConfig, Ed2kTransferRuntime, upload_queue_config_from_policy};
use crate::buddy_socket::MAX_SERVED_BUDDIES;
use crate::config::Ed2kUploadQueueRuntimeConfig;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

/// Each enabled period owns its pending and connected serving relationships.
/// A rapid disable and re-enable must never revive the previous generation.
#[derive(Debug)]
pub(super) struct ServedBuddyPolicy {
    max_slots: u8,
    pub(super) upload_bytes_per_sec: u64,
    generation: CancellationToken,
}

impl ServedBuddyPolicy {
    pub(super) fn new(upload_bytes_per_sec: u64) -> Self {
        Self {
            max_slots: MAX_SERVED_BUDDIES,
            upload_bytes_per_sec,
            generation: CancellationToken::new(),
        }
    }
}

pub(crate) struct ServedBuddyAdmission {
    pub(crate) connections: usize,
    pub(crate) upload: u64,
    pub(crate) max_slots: u8,
    pub(crate) enabled: CancellationToken,
}

#[derive(Debug, Default)]
pub(super) struct InboundConnections {
    live: AtomicUsize,
    pub(super) changed: Notify,
}

/// RAII guard for one admitted inbound (accepted) eD2k peer connection. Held by
/// the listener's per-connection handler task; its `Drop` decrements the live
/// inbound-connection counter so the admission slot is freed on EVERY handler
/// exit path (normal return, `?` error, or panic), mirroring the master where a
/// closed client socket no longer counts toward `GetOpenSockets()`.
#[derive(Debug)]
pub struct Ed2kInboundConnectionGuard {
    inbound_connections: Arc<InboundConnections>,
}

impl Drop for Ed2kInboundConnectionGuard {
    fn drop(&mut self) {
        // Saturating: never wrap below zero even under an unexpected double-drop.
        if self
            .inbound_connections
            .live
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                count.checked_sub(1)
            })
            .is_ok()
        {
            self.inbound_connections.changed.notify_waiters();
        }
    }
}

impl Ed2kTransferRuntime {
    /// A positive reduction lets existing offers and sockets drain. Zero
    /// revokes even an idle socket. The installation owner also clears its
    /// inbound registry on disable to release pending endpoint claims.
    pub fn apply_kad_buddy_max_slots(&self, max_slots: u8) {
        self.install_admission_limits(None, None, max_slots);
    }

    /// Install a settings edit as one coherent Buddy admission policy. Acquire
    /// the async queue first, so requests during that wait use the complete
    /// previous edit. No synchronous lock is held across an await.
    pub async fn apply_admission_limits(
        &self,
        upload: Option<&Ed2kUploadQueueRuntimeConfig>,
        coordinator: Option<Ed2kDownloadCoordinatorConfig>,
        max_slots: u8,
    ) {
        if let Some(upload) = upload {
            let mut queue = self.upload_queue.lock().await;
            queue.configure(upload_queue_config_from_policy(upload));
            self.install_admission_limits(
                Some(queue.config().upload_limit_bytes_per_sec),
                coordinator,
                max_slots,
            );
        } else {
            self.install_admission_limits(None, coordinator, max_slots);
        }
    }

    fn install_admission_limits(
        &self,
        upload: Option<u64>,
        coordinator: Option<Ed2kDownloadCoordinatorConfig>,
        max_slots: u8,
    ) {
        let mut policy = self.served_buddy_policy.lock();
        if let Some(upload) = upload {
            policy.upload_bytes_per_sec = upload;
        }
        if let Some(config) = coordinator {
            self.apply_download_coordinator_config(config);
        }
        let max_slots = max_slots.min(MAX_SERVED_BUDDIES);
        if policy.max_slots == max_slots {
            return;
        }
        policy.max_slots = max_slots;
        if max_slots == 0 {
            let previous = std::mem::take(&mut policy.generation);
            drop(policy);
            previous.cancel();
        }
    }

    #[must_use]
    pub fn kad_buddy_max_slots(&self) -> u8 {
        self.served_buddy_policy.lock().max_slots
    }

    pub(crate) fn served_buddy_admission(&self) -> ServedBuddyAdmission {
        let policy = self.served_buddy_policy.lock();
        ServedBuddyAdmission {
            connections: self.concurrent_connection_cap(),
            upload: policy.upload_bytes_per_sec,
            max_slots: policy.max_slots,
            enabled: policy.generation.clone(),
        }
    }

    /// Concurrent-connection cap (eMule `thePrefs.GetMaxConnections()`) read
    /// live from the shared coordinator config, so a settings update applies to
    /// the inbound-accept admission gate too. 0 means unlimited.
    pub(crate) fn concurrent_connection_cap(&self) -> usize {
        self.download_coordinator.lock().config().max_connections
    }

    /// Subscribe before reading so a release or cap edit cannot be lost,
    /// including a cap reduction while accept is pending. This grants no slot.
    pub(crate) fn inbound_capacity(
        &self,
        descriptor_ceiling: Option<usize>,
    ) -> (bool, impl Future<Output = ()> + '_) {
        let changed = self.inbound_connections.changed.notified();
        let cap = self.concurrent_connection_cap();
        let live = self.inbound_connection_count();
        let available = (cap == 0 || live < cap) && descriptor_ceiling.is_none_or(|n| live < n);
        (available, changed)
    }

    /// Try to admit one inbound (accepted) eD2k peer connection, mirroring the
    /// master `CListenSocket::OnAccept` -> `TooManySockets()` gate: an inbound
    /// connection is refused once the live inbound count is at/over the
    /// concurrent-connection cap (eMule `GetMaxConnections()`). On success an
    /// [`Ed2kInboundConnectionGuard`] is returned whose `Drop` decrements the
    /// counter, so EVERY handler exit path (return, `?`, panic) releases the
    /// slot. `None` means the listener must close the just-accepted socket.
    #[must_use]
    pub fn try_admit_inbound_connection(&self) -> Option<Ed2kInboundConnectionGuard> {
        let cap = self.concurrent_connection_cap();
        let mut current = self.inbound_connection_count();
        loop {
            if cap != 0 && current >= cap {
                return None;
            }
            match self.inbound_connections.live.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Ed2kInboundConnectionGuard {
                        inbound_connections: Arc::clone(&self.inbound_connections),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    /// Live count of inbound eD2k peer connections currently being handled,
    /// exposed for diagnostics / tests.
    #[must_use]
    pub fn inbound_connection_count(&self) -> usize {
        self.inbound_connections.live.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod policy_tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn composite_admission_change_never_combines_old_uplink_with_new_slots() {
        let runtime = Ed2kTransferRuntime::load_or_create(&crate::paths::unique_test_dir(
            "buddy-policy-handoff",
        ))
        .unwrap();
        let mut upload = runtime.upload_queue_policy_snapshot().await;
        upload.upload_limit_bytes_per_sec = 256 * 1024;
        let connections = |max_connections| Ed2kDownloadCoordinatorConfig {
            max_connections,
            ..Default::default()
        };
        runtime
            .apply_admission_limits(Some(&upload), Some(connections(80)), 1)
            .await;
        let before = runtime.served_buddy_admission();
        let held = runtime.upload_queue.lock().await;
        upload.upload_limit_bytes_per_sec = 32 * 1024;
        let edit = runtime.apply_admission_limits(Some(&upload), Some(connections(100)), 8);
        tokio::pin!(edit);
        tokio::select! {
            biased;
            () = &mut edit => panic!("edit bypassed the upload owner"),
            () = tokio::task::yield_now() => {}
        }
        let mid = runtime.served_buddy_admission();
        assert_eq!(
            (mid.connections, mid.upload, mid.max_slots),
            (80, 256 * 1024, 1)
        );
        drop(held);
        edit.await;
        let after = runtime.served_buddy_admission();
        assert_eq!(
            (after.connections, after.upload, after.max_slots),
            (100, 32 * 1024, 8)
        );
        assert!(!before.enabled.is_cancelled());
        runtime.apply_admission_limits(None, None, 0).await;
        assert!(after.enabled.is_cancelled());
    }
}
