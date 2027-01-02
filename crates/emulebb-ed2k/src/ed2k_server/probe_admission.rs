//! Backpressure for the peer listener while a background server checks us.
//! The server may send a normal peer HELLO from an unrelated endpoint. No
//! accepted socket can safely be identified as the check before admission.
use std::{
    future::Future,
    sync::{Arc, Weak},
    time::Duration,
};

use parking_lot::Mutex;
use tokio::{sync::Notify, time::Instant};
use tokio_util::sync::CancellationToken;

use super::loop_runtime::MAX_PARALLEL_LOGINS;
use crate::{
    ed2k_transfer::Ed2kTransferRuntime,
    networking::EgressBinding,
    reachability::{CallbackEndpoint, ExternalReachability},
};

// Leave time for HELLO inside the reference server's two-second default
// probe timeout. A shorter client handshake keeps half its remaining budget.
const MAX_BACKPRESSURE: Duration = Duration::from_secs(1);

#[derive(Debug)]
struct Probe {
    binding: EgressBinding,
    endpoint: CallbackEndpoint,
    cancel: CancellationToken,
    until: Instant,
}

impl Probe {
    fn live(&self) -> bool {
        Instant::now() < self.until && !self.cancel.is_cancelled() && self.endpoint.is_current()
    }

    async fn ended(&self) {
        tokio::select! {
            () = tokio::time::sleep_until(self.until) => {}
            () = self.cancel.cancelled() => {}
            () = self.endpoint.changed() => {}
        }
    }
}

/// One entry per possible concurrent login. Only the winner can recheck.
#[derive(Debug, Default)]
pub(crate) struct ServerProbes {
    active: Mutex<[Option<Arc<Probe>>; MAX_PARALLEL_LOGINS]>,
    changed: Notify,
}

#[derive(Debug)]
pub(super) struct ProbeLease {
    owner: Arc<ServerProbes>,
    probe: Weak<Probe>,
}

impl Drop for ProbeLease {
    fn drop(&mut self) {
        let Some(probe) = self.probe.upgrade() else {
            return;
        };
        let mut active = self.owner.active.lock();
        if let Some(slot) = active
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|p| Arc::ptr_eq(p, &probe)))
        {
            *slot = None;
            drop(active);
            self.owner.changed.notify_waiters();
        }
    }
}

impl ServerProbes {
    /// Arm immediately before writing the request, including after any
    /// obfuscation negotiation. A late drop cannot clear a replacement.
    pub(super) fn expect(
        self: &Arc<Self>,
        binding: &EgressBinding,
        endpoint: &CallbackEndpoint,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Option<ProbeLease> {
        let now = Instant::now();
        let until = now + MAX_BACKPRESSURE.min(deadline.saturating_duration_since(now) / 2);
        let probe = Arc::new(Probe {
            binding: binding.clone(),
            endpoint: endpoint.clone(),
            cancel: cancel.clone(),
            until,
        });
        if !probe.live() || endpoint.tcp_port() == 0 {
            return None;
        }
        let mut active = self.active.lock();
        let slot = active
            .iter_mut()
            .find(|slot| slot.as_ref().is_none_or(|p| !p.live()))?;
        *slot = Some(Arc::clone(&probe));
        drop(active);
        self.changed.notify_waiters();
        Some(ProbeLease {
            owner: Arc::clone(self),
            probe: Arc::downgrade(&probe),
        })
    }

    #[cfg(test)]
    pub(super) fn issued(&self) -> Vec<CallbackEndpoint> {
        self.active
            .lock()
            .iter()
            .flatten()
            .map(|p| p.endpoint.clone())
            .collect()
    }

    pub(crate) fn listener(
        self: &Arc<Self>,
        binding: EgressBinding,
        bound: u16,
        reader: ExternalReachability,
    ) -> ProbeListener {
        ProbeListener {
            owner: Arc::clone(self),
            binding,
            bound,
            reader,
        }
    }
}

pub(crate) struct ProbeListener {
    owner: Arc<ServerProbes>,
    binding: EgressBinding,
    bound: u16,
    reader: ExternalReachability,
}

impl ProbeListener {
    fn current(&self) -> Option<Arc<Probe>> {
        let mut active = self.owner.active.lock();
        for slot in &mut *active {
            slot.take_if(|p| !p.live());
        }
        active
            .iter()
            .flatten()
            .find(|p| {
                p.binding == self.binding && p.endpoint == self.reader.callback_endpoint(self.bound)
            })
            .cloned()
    }

    /// WHY: accepting and immediately closing a server's verification socket
    /// can turn a momentary local cap into LowID. Leave connects in the bounded
    /// kernel backlog only while full. The next free slot stays first-come,
    /// first-served, with the usual filters, hard caps and HELLO checks.
    pub(crate) async fn accept<T>(
        &self,
        runtime: &Ed2kTransferRuntime,
        descriptor_ceiling: Option<usize>,
        accept: impl Future<Output = T>,
    ) -> T {
        tokio::pin!(accept);
        loop {
            // Subscribe before checking. A login can start with an accept
            // already pending, or finish while the listener is at capacity.
            let changed = self.owner.changed.notified();
            if let Some(probe) = self.current() {
                let (available, capacity_changed) = runtime.inbound_capacity(descriptor_ceiling);
                tokio::select! {
                    biased;
                    () = changed => continue,
                    () = probe.ended() => continue,
                    () = capacity_changed => continue,
                    result = &mut accept, if available => return result,
                }
            } else {
                tokio::select! {
                    biased;
                    () = changed => continue,
                    result = &mut accept => return result,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
