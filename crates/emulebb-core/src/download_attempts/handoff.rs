//! One short opportunity to reuse a peer at a clean file boundary.
//! A registry hint can precede retirement of the preparing job that
//! published it. Only ordinary scheduler admission can acquire the file.
use super::{DownloadAttemptControl, Entry, HandoffRequest, JobToken, Kind, PeerHandoff};
use std::sync::{Arc, Weak};
use tokio_util::sync::CancellationToken;

/// At most one offer per donor. While an existing preparation drains, the
/// selector owns the request. Dropping that future releases the reservation
/// without a cleanup task, even if the scheduler has not woken up.
pub(super) enum Offer {
    Waiting(Weak<HandoffRequest>),
    Queued(Arc<HandoffRequest>),
}

impl HandoffRequest {
    pub(crate) fn live(&self) -> bool {
        !self.admitted.is_closed() && tokio::time::Instant::now() < self.deadline
    }
}

impl Entry {
    fn can_switch(&self, token: JobToken) -> bool {
        self.token == token
            && self.kind == Kind::Active
            && self.storage_reserved
            && !self.cancel.is_cancelled()
            && !self.yielding
            && !self
                .handoff
                .as_ref()
                .is_some_and(PeerHandoff::blocks_switch)
    }

    pub(super) fn has_pending_handoff(&self, token: JobToken) -> bool {
        let matches = |request: &HandoffRequest| {
            request.token == token && request.live() && self.can_switch(self.token)
        };
        match &self.request {
            Some(Offer::Waiting(waiter)) => waiter.upgrade().as_deref().is_some_and(matches),
            Some(Offer::Queued(request)) => matches(request),
            None => false,
        }
    }

    fn accepts_offer(&self, request: &Arc<HandoffRequest>, resuming: bool) -> bool {
        let waiter = match &self.request {
            Some(Offer::Queued(current)) => return !resuming && !current.live(),
            Some(Offer::Waiting(waiter)) => waiter.upgrade().filter(|offer| offer.live()),
            None => None,
        };
        // The same job token can acquire a new attempt. A wake for the old
        // donor must never install its request on the replacement.
        match waiter {
            Some(current) => Arc::ptr_eq(&current, request),
            None => !resuming,
        }
    }
}

impl DownloadAttemptControl {
    /// Wait only for the exact unready preparation we observed. The socket
    /// owner already has a deadline. Never queue for a slot, or extend that
    /// deadline while unrelated jobs come and go.
    pub(crate) async fn request_handoff(&self, from: JobToken, request: HandoffRequest) -> bool {
        let request = Arc::new(request);
        let mut observed = None;
        loop {
            // Register before inspecting ownership so Drop cannot be missed.
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let (donor, preparing) = {
                let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
                let Some(owner) = state.entries.get(&from.job_id) else {
                    return false;
                };
                if !owner.can_switch(from)
                    || !request.live()
                    || !owner.accepts_offer(&request, observed.is_some())
                {
                    return false;
                }
                let active = state
                    .entries
                    .values()
                    .filter(|entry| entry.kind == Kind::Active)
                    .count();
                let borrower = state.entries.get(&request.token.job_id);
                let occupied = state.entries.len() - usize::from(borrower.is_some());
                if active >= state.active_limit()
                    || occupied >= state.window.total
                    || occupied.saturating_sub(active) >= state.window.preparing
                {
                    return false;
                }
                let Some(entry) = borrower else {
                    // Atomic with the ownership check. Until collection an
                    // ordinary page scan must leave this same token alone.
                    state
                        .entries
                        .get_mut(&from.job_id)
                        .expect("checked donor")
                        .request = Some(Offer::Queued(request));
                    self.handoff_requested.notify_one();
                    return true;
                };
                if entry.kind != Kind::Preparation
                    || entry.token != request.token
                    || entry.hash != request.hash
                    || entry.ready.is_some()
                    || entry.cancel.is_cancelled()
                    || observed.is_some_and(|nonce| nonce != entry.nonce)
                {
                    return false;
                }
                let cancels = (owner.cancel.clone(), entry.cancel.clone());
                if observed.is_none() {
                    // Reserve before releasing the mutex. A page scan can
                    // run between preparation retirement and our next poll.
                    observed = Some(entry.nonce);
                    state
                        .entries
                        .get_mut(&from.job_id)
                        .expect("checked donor")
                        .request = Some(Offer::Waiting(Arc::downgrade(&request)));
                }
                cancels
            };
            tokio::select! {
                biased;
                () = donor.cancelled() => return false,
                () = preparing.cancelled() => return false,
                () = tokio::time::sleep_until(request.deadline) => return false,
                () = &mut changed => {}
            }
        }
    }

    pub(crate) fn take_handoff_requests(&self) -> Vec<HandoffRequest> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state
            .entries
            .values_mut()
            .filter_map(|entry| {
                let Offer::Queued(request) =
                    entry.request.take_if(|r| matches!(r, Offer::Queued(_)))?
                else {
                    return None;
                };
                // Only the queued slot owns a strong reference. Waiting
                // offers are inspected under this same mutex.
                let request = Arc::into_inner(request)?;
                (entry.can_switch(entry.token) && request.live()).then_some(request)
            })
            .collect()
    }

    pub(crate) fn begin_peer_handoff(
        &self,
        from: JobToken,
        to: JobToken,
    ) -> Option<([CancellationToken; 2], tokio::sync::watch::Sender<bool>)> {
        if from.job_id == to.job_id {
            return None;
        }
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let [Some(primary), Some(target)] =
            state.entries.get_disjoint_mut([&from.job_id, &to.job_id])
        else {
            return None;
        };
        if !primary.can_switch(from) || !target.can_switch(to) {
            return None;
        }
        let cancel = target.cancel.child_token();
        let (loan, switched) = tokio::sync::watch::channel(false);
        let handoff = PeerHandoff {
            cancel: cancel.clone(),
            switched,
        };
        primary.handoff = Some(handoff.clone());
        target.handoff = Some(handoff);
        Some(([primary.cancel.clone(), cancel], loan))
    }
}
