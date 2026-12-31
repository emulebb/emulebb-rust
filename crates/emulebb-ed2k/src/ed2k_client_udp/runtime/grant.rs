//! Transfer a known direct waiter's lease to an accepted upload grant.
//! Only the serialized UDP owner decides which event wins. The listener
//! neither dials again nor releases the lease until the download ends.
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{Arc, Weak},
};

use emulebb_metadata::JobToken;
use parking_lot::Mutex;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::{CancellationToken, DropGuard};

use super::{
    ReaskCommand, ReaskEventSender, ReaskService, ReaskSource, ReaskSourceHandle, release_waiter,
};
use crate::ed2k_transfer::Ed2kTransferRuntime;

/// The transfer runtime outlives network replacements. It must not pin
/// a sender or a grant from a retired network.
#[derive(Debug, Default)]
pub(crate) struct GrantInbox(Mutex<Option<GrantRoute>>);

#[derive(Debug)]
struct GrantRoute {
    commands: mpsc::WeakSender<ReaskCommand>,
    active: Weak<ActiveGrants>,
}

impl ReaskSourceHandle {
    pub fn bind_incoming_grants(&self, transfers: &Ed2kTransferRuntime) {
        *transfers.queued_grants.0.lock() = Some(GrantRoute {
            commands: self.commands.downgrade(),
            active: Arc::downgrade(&self.grants),
        });
    }
}

#[derive(Debug, Default)]
pub(super) struct ActiveGrants(Mutex<HashMap<u64, Inbound>>);

#[derive(Debug)]
struct Inbound {
    job: JobToken,
    stop: DropGuard,
    drained: oneshot::Receiver<()>,
}

impl ActiveGrants {
    /// Ordered after the UDP retirement receipt. No later request can
    /// obtain the retired execution. Never hold a lock across socket I/O.
    pub(super) async fn retire(&self, token: JobToken) {
        let grants: Vec<_> = self.0.lock().extract_if(|_, g| g.job == token).collect();
        let drained: Vec<_> = grants
            .into_iter()
            .map(|(_, grant)| {
                drop(grant.stop);
                grant.drained
            })
            .collect();
        for finished in drained {
            let _ = finished.await;
        }
    }
}

#[derive(Debug)]
pub struct GrantRequest {
    endpoint: (Ipv4Addr, u16),
    hash: [u8; 16],
    active: Arc<ActiveGrants>,
    claimed: oneshot::Sender<QueuedGrant>,
}

impl GrantInbox {
    pub(crate) async fn claim(
        &self,
        endpoint: (Ipv4Addr, u16),
        hash: [u8; 16],
    ) -> Option<QueuedGrant> {
        if endpoint.1 == 0 || hash == [0; 16] {
            return None;
        }
        let (claimed, receipt) = oneshot::channel();
        {
            let route = self.0.lock();
            let route = route.as_ref()?;
            let active = route.active.upgrade()?;
            route
                .commands
                .upgrade()?
                .try_send(ReaskCommand::ClaimGrant(GrantRequest {
                    endpoint,
                    hash,
                    active,
                    claimed,
                }))
                .ok()?;
        }
        receipt.await.ok()
    }
}

impl GrantRequest {
    pub(super) fn handle(self, service: &mut ReaskService, events: &ReaskEventSender) {
        if self.claimed.is_closed() {
            return;
        }
        let Some((source, id)) = service.take_granted_waiter(self.endpoint, self.hash) else {
            return;
        };
        let stop = CancellationToken::new();
        let (done, drained) = oneshot::channel();
        self.active.0.lock().insert(
            id,
            Inbound {
                job: source.job_token,
                stop: stop.clone().drop_guard(),
                drained,
            },
        );
        // If a cancelled listener never takes delivery, Drop still settles
        // the exact old lease and unblocks any concurrent retirement.
        let _ = self.claimed.send(QueuedGrant {
            source,
            id,
            stop,
            events: events.clone(),
            active: Arc::downgrade(&self.active),
            _done: done,
        });
    }
}

#[derive(Debug)]
pub(crate) struct QueuedGrant {
    pub(crate) source: ReaskSource,
    pub(crate) stop: CancellationToken,
    events: ReaskEventSender,
    id: u64,
    active: Weak<ActiveGrants>,
    _done: oneshot::Sender<()>,
}

impl QueuedGrant {
    pub(crate) fn file_missing(&mut self) {
        let _ = self.events.send(super::ReaskEvent::SourceDead {
            job_token: self.source.job_token,
            file_hash: self.source.file_hash,
            source_tcp_endpoint: self.source.lease_endpoint,
            source_user_hash: self.source.user_hash,
            lease_id: Some(self.id),
        });
    }
}

impl Drop for QueuedGrant {
    fn drop(&mut self) {
        release_waiter(&self.events, &self.source, false, None);
        if let Some(active) = self.active.upgrade() {
            active.0.lock().remove(&self.id);
        }
    }
}
