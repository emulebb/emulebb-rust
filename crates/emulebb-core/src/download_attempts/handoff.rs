//! One short opportunity to reuse a peer at a clean file boundary.
//! A registry hint can precede retirement of the preparing job that
//! published it. Only ordinary scheduler admission can acquire the file.
use super::{DownloadAttemptControl, Entry, HandoffRequest, JobToken, Kind, PeerHandoff};
use tokio_util::sync::CancellationToken;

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
        self.request.as_ref().is_some_and(|request| {
            request.token == token
                && !request.admitted.is_closed()
                && tokio::time::Instant::now() < request.deadline
                && self.can_switch(self.token)
        })
    }
}

impl DownloadAttemptControl {
    /// Wait only for the exact unready preparation we observed. The socket
    /// owner already has a deadline. Never queue for a slot, or extend that
    /// deadline while unrelated jobs come and go.
    pub(crate) async fn request_handoff(&self, from: JobToken, request: HandoffRequest) -> bool {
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
                    || owner.request.is_some()
                    || request.admitted.is_closed()
                    || tokio::time::Instant::now() >= request.deadline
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
                        .request = Some(Box::new(request));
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
                observed = Some(entry.nonce);
                (owner.cancel.clone(), entry.cancel.clone())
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
                let request = entry.request.take()?;
                (entry.can_switch(entry.token)
                    && !request.admitted.is_closed()
                    && tokio::time::Instant::now() < request.deadline)
                    .then_some(*request)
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
