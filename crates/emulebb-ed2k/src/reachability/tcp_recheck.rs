//! Evidence for the selected eD2K session. Keep callback ownership separate
//! from a gateway lease, a peer's inbound probe and the server's ID.
use super::{
    Arc, CallbackEndpoint, ExternalReachability, Instant, MappingDeadline, NatPortGrant,
    PublicIpCursor, ReachabilityState, ReachabilityUpdate, RuntimeReachabilityWriter,
    ServerReachabilityWriter, SystemTime, TcpGrantCursor, update_outcome,
};
use std::time::Duration;

// Cover the legacy reconnect cooldown and negotiated backoff, without
// allowing an old Kad verdict to confirm a much later server assignment.
const PROOF_TTL: Duration = Duration::from_secs(15 * 60);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TcpRecheckObservation {
    pub(crate) endpoint: CallbackEndpoint,
    pub(crate) mapped: bool,
    pub(crate) confirmed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Listener {
    address: PublicIpCursor,
    grant: TcpGrantCursor,
    bound: u16,
}

// No reader in the stored proof. Keeping a CallbackEndpoint here would
// make the reachability cell own a strong reference to itself.
#[derive(Clone, Copy, Debug)]
pub(super) struct TcpProof {
    listener: Listener,
    valid_until: MappingDeadline,
}

impl CallbackEndpoint {
    pub(crate) fn bound_port(&self) -> u16 {
        self.bound
    }

    pub(crate) fn tcp_revision(&self) -> u64 {
        self.grant.revision
    }
}

impl ReachabilityState {
    fn listener(
        &self,
        bound: u16,
        now: Instant,
        wall: SystemTime,
    ) -> (Listener, Option<NatPortGrant>) {
        let grant = self
            .snapshot
            .nat_mapped_tcp_port
            .filter(|g| g.is_current_at(now, wall));
        (
            Listener {
                address: PublicIpCursor {
                    address: self.snapshot.public_ip(),
                    revision: self.address_revision,
                },
                grant: TcpGrantCursor {
                    mapped: grant.map(NatPortGrant::port),
                    revision: self.tcp_revision,
                },
                bound,
            },
            grant,
        )
    }

    fn live_tcp_proof(
        &self,
        listener: Listener,
        now: Instant,
        wall: SystemTime,
    ) -> Option<MappingDeadline> {
        self.tcp_proof
            .filter(|proof| {
                proof.listener == listener && !proof.valid_until.remaining_at(now, wall).is_zero()
            })
            .map(|proof| proof.valid_until)
    }
}

impl RuntimeReachabilityWriter {
    /// Record only a completed independent inbound check of this assignment.
    /// A delayed failure cannot revoke a newer listener's proof.
    pub fn record_tcp_verification(
        &self,
        endpoint: &CallbackEndpoint,
        reachable: bool,
    ) -> ReachabilityUpdate {
        if endpoint.bound == 0 || !Arc::ptr_eq(&self.inner, &endpoint.reader.inner) {
            return ReachabilityUpdate::RejectedStale;
        }
        let mut state = self.inner.write();
        if state.active_runtime_generation != Some(self.runtime_generation) {
            return ReachabilityUpdate::RejectedStale;
        }
        let now = Instant::now();
        state.expire_fallback(now);
        let wall = SystemTime::now();
        let (listener, _) = state.listener(endpoint.bound, now, wall);
        if listener.address != endpoint.address || listener.grant != endpoint.grant {
            return ReachabilityUpdate::RejectedStale;
        }
        let changed = state.live_tcp_proof(listener, now, wall).is_some() != reachable;
        state.tcp_proof = reachable.then(|| TcpProof {
            listener,
            valid_until: MappingDeadline::after(now, PROOF_TTL),
        });
        if reachable {
            state.remember_verified_port(
                crate::nat::TransportProtocol::Tcp,
                endpoint.tcp_port(),
                time::OffsetDateTime::now_utc().unix_timestamp(),
            );
        }
        if changed {
            state.callback_changed.notify_waiters();
        }
        update_outcome(changed)
    }
}

impl ServerReachabilityWriter {
    fn observe_tcp(&self, bound: u16) -> Option<(TcpRecheckObservation, Option<Instant>)> {
        let state = self.inner.read();
        let now = Instant::now();
        // A busy server polls this future alongside packet reads. Take the
        // exclusive lock only when a quiet STUN expiry needs publishing.
        let state = if state.snapshot.address_expiry().is_some_and(|at| now >= at) {
            drop(state);
            let mut state = self.inner.write();
            state.expire_fallback(now);
            parking_lot::RwLockWriteGuard::downgrade(state)
        } else {
            state
        };
        if !self.owns_session(&state) || bound == 0 {
            return None;
        }
        let wall = SystemTime::now();
        let (listener, grant) = state.listener(bound, now, wall);
        let proof = state.live_tcp_proof(listener, now, wall);
        let endpoint = CallbackEndpoint {
            reader: ExternalReachability {
                inner: Arc::clone(&self.inner),
            },
            address: listener.address,
            bound,
            grant: listener.grant,
        };
        let mapped = grant.is_some_and(|g| g.supports_inbound_check(endpoint.public_ip()));
        Some((
            TcpRecheckObservation {
                endpoint,
                mapped,
                confirmed: proof.is_some(),
            },
            proof.map(|deadline| deadline.next_check(now, wall)),
        ))
    }

    pub(crate) fn tcp_recheck_observation(&self, bound: u16) -> Option<TcpRecheckObservation> {
        self.observe_tcp(bound).map(|(observation, _)| observation)
    }

    pub(crate) async fn wait_for_tcp_recheck_change(
        &self,
        previous: &TcpRecheckObservation,
    ) -> Option<TcpRecheckObservation> {
        if !Arc::ptr_eq(&self.inner, &previous.endpoint.reader.inner) {
            return None;
        }
        let signal = Arc::clone(&self.inner.read().callback_changed);
        loop {
            // Register before observing. A grant can also expire without a write.
            let notified = signal.notified();
            let (current, deadline) = self.observe_tcp(previous.endpoint.bound)?;
            if &current != previous {
                return Some(current);
            }
            tokio::select! {
                () = notified => {},
                () = previous.endpoint.changed() => {},
                () = async {
                    match deadline {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending::<()>().await,
                    }
                } => {},
            }
        }
    }
}

#[cfg(test)]
mod tests;
