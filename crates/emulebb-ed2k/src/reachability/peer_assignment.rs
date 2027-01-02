//! The selected server owns the assignment, including its lifetime. Peers
//! subscribe only while a compatible LowID HELLO is current. There is one
//! latest value per runtime, never a queue of jobs per connected peer.

use super::{CallbackEndpoint, ServerReachabilityWriter};
use tokio::sync::watch;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) struct PeerAssignment {
    pub generation: u64,
    pub client_id: u32,
}

#[derive(Debug)]
pub(super) struct Assignments(watch::Sender<Option<PeerAssignment>>);

impl Default for Assignments {
    fn default() -> Self {
        Self(watch::Sender::new(None))
    }
}

impl Assignments {
    pub(super) fn clear(&self) {
        self.replace(None);
    }

    fn replace(&self, next: Option<PeerAssignment>) {
        self.0.send_if_modified(|current| {
            if *current == next {
                return false;
            }
            *current = next;
            true
        });
    }
}

impl ServerReachabilityWriter {
    /// Publish only once the assignment has passed route and listener checks.
    pub(crate) fn publish_peer_assignment(&self, generation: u64, client_id: Option<u32>) {
        let state = self.inner.read();
        if state.active_runtime_generation == Some(self.runtime_generation)
            && state.active_server_generation == Some(self.server_generation)
        {
            state
                .peer_assignments
                .replace(
                    client_id
                        .filter(|id| *id != 0 && generation != 0)
                        .map(|client_id| PeerAssignment {
                            generation,
                            client_id,
                        }),
                );
        }
    }
}

impl CallbackEndpoint {
    pub(crate) fn peer_assignments(&self) -> watch::Receiver<Option<PeerAssignment>> {
        self.reader.inner.read().peer_assignments.0.subscribe()
    }
}
