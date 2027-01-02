//! At most one previously verified suggestion per transport. No ownership,
//! listener authorization or live reachability state crosses a restart.
use super::TransportProtocol;
use emulebb_metadata::{NatHintTransport, NatPortHint};
use parking_lot::Mutex;
use std::sync::Arc;
use tokio::sync::Notify;

#[derive(Default)]
struct State {
    rows: [Option<NatPortHint>; 2],
    dirty: bool,
}

#[derive(Default)]
pub struct AutomaticPortHints {
    state: Mutex<State>,
    changed: Notify,
}

impl std::fmt::Debug for AutomaticPortHints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AutomaticPortHints").finish_non_exhaustive()
    }
}

impl From<TransportProtocol> for NatHintTransport {
    fn from(protocol: TransportProtocol) -> Self {
        match protocol {
            TransportProtocol::Tcp => Self::Tcp,
            TransportProtocol::Udp => Self::Udp,
        }
    }
}

fn slot(transport: NatHintTransport) -> usize {
    match transport {
        NatHintTransport::Tcp => 0,
        NatHintTransport::Udp => 1,
    }
}

/// Evidence attached to the local grant. Never part of the public API snapshot.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct PortScopes([Option<[u8; 32]>; 2]);

impl std::fmt::Debug for PortScopes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortScopes")
            .field("tcp", &self.0[0].is_some())
            .field("udp", &self.0[1].is_some())
            .finish()
    }
}

impl PortScopes {
    pub(crate) fn set(&mut self, transport: TransportProtocol, scope: [u8; 32]) {
        self.0[slot(transport.into())] = Some(scope);
    }

    pub(crate) fn get(self, transport: TransportProtocol) -> Option<[u8; 32]> {
        self.0[slot(transport.into())]
    }
}

impl AutomaticPortHints {
    #[must_use]
    pub fn restored(hints: &[NatPortHint]) -> Arc<Self> {
        let mut state = State::default();
        for hint in hints {
            state.rows[slot(hint.transport)] = Some(*hint);
        }
        Arc::new(Self {
            state: Mutex::new(state),
            changed: Notify::new(),
        })
    }

    pub(super) fn preference(
        &self,
        protocol: TransportProtocol,
        scope: [u8; 32],
        now_s: i64,
    ) -> Option<u16> {
        let old = self.state.lock().rows[slot(protocol.into())]?;
        (old.scope == scope
            && old.external_port != 0
            && (0..=NatPortHint::MAX_AGE_S).contains(&now_s.saturating_sub(old.verified_at_s)))
        .then_some(old.external_port)
    }

    pub(crate) fn retain_current(&self, scopes: PortScopes, ports: [Option<u16>; 2]) {
        let mut state = self.state.lock();
        let mut changed = false;
        for (i, hint) in state.rows.iter_mut().enumerate() {
            if hint
                .is_some_and(|h| Some(h.scope) != scopes.0[i] || Some(h.external_port) != ports[i])
            {
                *hint = None;
                changed = true;
            }
        }
        if changed {
            state.dirty = true;
            self.changed.notify_one();
        }
    }

    pub(crate) fn verified(&self, hint: NatPortHint) {
        let mut state = self.state.lock();
        let cell = &mut state.rows[slot(hint.transport)];
        // Coalesce repeated checks of an unchanged lease to limit SQLite writes.
        // Persist a newly verified assignment immediately, even on a busy host.
        if cell.is_some_and(|prior| {
            prior.scope == hint.scope
                && prior.external_port == hint.external_port
                && (0..3600).contains(&hint.verified_at_s.saturating_sub(prior.verified_at_s))
        }) {
            return;
        }
        *cell = Some(hint);
        state.dirty = true;
        self.changed.notify_one();
    }

    /// Wait without polling. A pending notification survives writer startup.
    pub async fn changed(&self) {
        self.changed.notified().await;
    }

    #[must_use]
    pub fn pending(&self) -> Option<Vec<NatPortHint>> {
        let state = self.state.lock();
        state
            .dirty
            .then(|| state.rows.iter().flatten().copied().collect())
    }

    pub fn acknowledge(&self, saved: &[NatPortHint]) {
        let mut state = self.state.lock();
        if state.rows.iter().flatten().eq(saved.iter()) {
            state.dirty = false;
        }
    }
}

#[cfg(test)]
mod tests;
