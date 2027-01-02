//! LowID callback admission tickets.

use std::{
    collections::{HashSet, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant},
};

use super::{
    DownloadConnectionRoute, DownloadRouteSource, ED2K_CALLBACK_TICKET_MAX_LIFETIME,
    Ed2kCallbackClaim, Ed2kCallbackClaimError, Ed2kCallbackClaimToken, Ed2kCallbackDispatchOutcome,
    Ed2kCallbackDispatchPermit, Ed2kCallbackDownload, Ed2kCallbackHelloIdentity, Ed2kCallbackPeer,
    Ed2kCallbackPreparationId, Ed2kCallbackReservation, Ed2kCallbackRoute, Ed2kCallbackTicketError,
    Ed2kCallbackTicketId, Ed2kCallbackTicketRequest, Ed2kTransferRuntime,
};

const CALLBACK_TICKET_CAPACITY: usize = 1_024;
const CALLBACK_TICKET_DOWNLOAD_CAPACITY: usize = 256;
const CALLBACK_CLAIM_DOWNLOAD_CAPACITY: usize = 256;
const CALLBACK_CLAIM_LEASE: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallbackTicketState {
    Reserved,
    /// One linear dispatch guard owns the queued or in-progress wire request.
    /// The guard settles or rolls this state back synchronously on drop, so it
    /// must not be reaped at the reservation deadline while socket delivery is
    /// still being classified.
    Dispatching,
    Armed,
    Leased {
        generation: u64,
        lease_deadline: Instant,
        prior_state: CallbackTicketReadyState,
    },
    SessionOwned {
        generation: u64,
        prior_state: CallbackTicketReadyState,
    },
    /// A callback connection was consumed before these files could use it.
    /// The next matching scheduler reservation must originate a fresh callback.
    NeedsDispatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallbackTicketReadyState {
    Reserved,
    Dispatching,
    Armed,
}

impl From<CallbackTicketReadyState> for CallbackTicketState {
    fn from(state: CallbackTicketReadyState) -> Self {
        match state {
            CallbackTicketReadyState::Reserved => Self::Reserved,
            CallbackTicketReadyState::Dispatching => Self::Dispatching,
            CallbackTicketReadyState::Armed => Self::Armed,
        }
    }
}

/// One failure receipt for a download request which is also expected to
/// bring back a waiting uploader. Allocate it only on actual overlap.
/// Silence or an interrupted send cannot prove non-delivery.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct SharedCallback(Arc<std::sync::OnceLock<()>>);

impl SharedCallback {
    fn reject(self) {
        let _ = self.0.set(());
    }

    pub(super) fn rejected(&self) -> bool {
        self.0.get().is_some()
    }
}

/// A match is final for throttling, even if its HELLO lease is later
/// released. Missing, retired or cancelled tickets never prove silence.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ServerCallbackFact {
    PeerReturned,
    Expired {
        tcp_port: u16,
        user_hash: Option<[u8; 16]>,
    },
}

/// Read-only receipt for the exact server reservation. Only a completed
/// global send can place this receipt in the server-local retry gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed2kServerCallbackReceipt(Arc<std::sync::OnceLock<ServerCallbackFact>>);

impl Ed2kServerCallbackReceipt {
    fn for_route(route: &Ed2kCallbackRoute) -> Option<Self> {
        matches!(route, Ed2kCallbackRoute::Server { .. }).then(|| Self(Arc::default()))
    }

    #[must_use]
    pub fn peer_returned(&self) -> bool {
        self.0.get() == Some(&ServerCallbackFact::PeerReturned)
    }

    /// The caller also checks server and LowID. Do not reuse this opportunity
    /// for a reassigned ID or for a source with conflicting identity.
    #[must_use]
    pub fn expired_without_peer(&self, tcp_port: u16, user_hash: Option<[u8; 16]>) -> bool {
        self.0.get()
            == Some(&ServerCallbackFact::Expired {
                tcp_port,
                user_hash: user_hash.filter(|hash| *hash != [0; 16]),
            })
    }
}

impl Ed2kCallbackDispatchPermit {
    /// Only the original dispatch owner can observe a server ticket's end.
    #[must_use]
    pub fn server_receipt(&self) -> Option<Ed2kServerCallbackReceipt> {
        self.server_receipt.clone()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CallbackTicketRecord {
    id: Ed2kCallbackTicketId,
    route: Ed2kCallbackRoute,
    peer: Ed2kCallbackPeer,
    downloads: Vec<Ed2kCallbackDownload>,
    expires_at: Instant,
    redispatch_lifetime: Duration,
    cancel_restores_needs_dispatch: bool,
    shared_upload: Option<SharedCallback>,
    // The store keeps its copy through listener admission. A returned
    // receipt still here means the listener has not leased this work yet.
    server_receipt: Option<Ed2kServerCallbackReceipt>,
    state: CallbackTicketState,
}

impl CallbackTicketRecord {
    fn note_peer_returned(&self) {
        if let Some(receipt) = &self.server_receipt {
            let _ = receipt.0.set(ServerCallbackFact::PeerReturned);
        }
    }

    fn owns_alternate(&self, request: &Ed2kCallbackTicketRequest) -> bool {
        self.state != CallbackTicketState::NeedsDispatch
            && matches!(
                (&self.route, &request.route),
                (
                    Ed2kCallbackRoute::DirectUdp { .. },
                    Ed2kCallbackRoute::KadBuddy { .. }
                ) | (
                    Ed2kCallbackRoute::KadBuddy { .. },
                    Ed2kCallbackRoute::DirectUdp { .. }
                )
            )
            && self.peer.expected_user_hash.is_some()
            && self.peer.expected_user_hash == request.peer.expected_user_hash
            && self.downloads.iter().any(|owned| {
                owned.job_token == request.download.job_token
                    && owned.file_hash == request.download.file_hash
                    && owned.preparation_id == request.download.preparation_id
            })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallbackFallbackKey {
    Server {
        server_endpoint: SocketAddr,
        client_id: u32,
    },
    Endpoint {
        ip: Ipv4Addr,
        tcp_port: u16,
    },
}

#[derive(Debug)]
pub(super) struct CallbackTicketStore {
    next_ticket_id: u64,
    next_lease_generation: u64,
    ticket_capacity: usize,
    download_capacity: usize,
    tickets: VecDeque<CallbackTicketRecord>,
}

/// Cancellation-safe ownership of one callback request while its wire
/// delivery is queued or in progress.
///
/// Dispatching tickets remain claimable and cannot expire underneath the
/// socket write. Dropping this guard conservatively arms admission because an
/// aborted future cannot prove that delivery never began; explicit known-not-
/// sent cancellation remains available and consumes it exactly once.
#[derive(Debug)]
pub struct Ed2kCallbackDispatchGuard {
    store: Arc<StdMutex<CallbackTicketStore>>,
    permit: Option<Ed2kCallbackDispatchPermit>,
}

impl Ed2kCallbackDispatchGuard {
    /// Exact reservation that a later server response may settle.
    pub fn ticket_id(&self) -> Ed2kCallbackTicketId {
        self.permit
            .as_ref()
            .expect("live dispatch guard always owns a permit")
            .ticket_id
    }

    /// Exact pre-dispatch deadline established by ticket reservation.
    pub fn expires_at(&self) -> Instant {
        self.permit
            .as_ref()
            .expect("live dispatch guard always owns a permit")
            .expires_at()
    }

    /// Arm the ticket after the request was sent or delivery became ambiguous.
    pub fn mark_dispatched(mut self) -> Ed2kCallbackDispatchOutcome {
        let permit = self
            .permit
            .take()
            .expect("live dispatch guard always owns a permit");
        self.store
            .lock()
            .unwrap()
            .mark_dispatched(permit, Instant::now())
    }

    /// Roll back the exact reservation after delivery was proven not to start.
    pub fn cancel(mut self) -> bool {
        let permit = self
            .permit
            .take()
            .expect("live dispatch guard always owns a permit");
        self.store.lock().unwrap().cancel(permit, Instant::now())
    }
}

impl Drop for Ed2kCallbackDispatchGuard {
    fn drop(&mut self) {
        let Some(permit) = self.permit.take() else {
            return;
        };
        let _ = self
            .store
            .lock()
            .unwrap()
            .mark_dispatched(permit, Instant::now());
    }
}

#[derive(Debug)]
struct CallbackSessionToken {
    generation: u64,
    route: DownloadConnectionRoute,
}

/// Exclusive ownership of one admitted callback peer's pending file set.
///
/// Dropping the guard after cancellation, panic, or an early protocol outcome
/// returns every unacknowledged file to `NeedsDispatch` synchronously.
#[derive(Debug)]
pub(crate) struct Ed2kCallbackSessionClaim {
    store: Arc<StdMutex<CallbackTicketStore>>,
    token: Option<CallbackSessionToken>,
}

impl Default for CallbackTicketStore {
    fn default() -> Self {
        Self::new(CALLBACK_TICKET_CAPACITY, CALLBACK_TICKET_DOWNLOAD_CAPACITY)
    }
}

impl Ed2kCallbackTicketRequest {
    /// Build a ticket for a classic server callback.
    pub fn server(
        server_endpoint: SocketAddr,
        client_id: u32,
        expected_user_hash: Option<[u8; 16]>,
        source_tcp_port: u16,
        download: Ed2kCallbackDownload,
        valid_for: Duration,
    ) -> Result<Self, Ed2kCallbackTicketError> {
        validate_ticket_request(Self {
            route: Ed2kCallbackRoute::Server { server_endpoint },
            peer: Ed2kCallbackPeer {
                client_id,
                expected_user_hash,
                source_ip: None,
                source_tcp_port,
            },
            download,
            valid_for,
        })
    }

    /// Build a ticket for a Kad buddy-relayed callback.
    #[expect(
        clippy::too_many_arguments,
        reason = "typed protocol identity constructor"
    )]
    pub fn kad_buddy(
        buddy_id: [u8; 16],
        buddy_endpoint: Option<SocketAddr>,
        client_id: u32,
        user_hash: [u8; 16],
        source_ip: Ipv4Addr,
        source_tcp_port: u16,
        download: Ed2kCallbackDownload,
        valid_for: Duration,
    ) -> Result<Self, Ed2kCallbackTicketError> {
        validate_ticket_request(Self {
            route: Ed2kCallbackRoute::KadBuddy {
                buddy_id,
                buddy_endpoint,
            },
            peer: Ed2kCallbackPeer {
                client_id,
                expected_user_hash: Some(user_hash),
                source_ip: Some(source_ip),
                source_tcp_port,
            },
            download,
            valid_for,
        })
    }

    /// Build a ticket for a direct UDP callback to a firewalled Kad source.
    pub fn direct_udp(
        source_endpoint: SocketAddr,
        client_id: u32,
        user_hash: [u8; 16],
        source_tcp_port: u16,
        download: Ed2kCallbackDownload,
        valid_for: Duration,
    ) -> Result<Self, Ed2kCallbackTicketError> {
        let source_ip = if let IpAddr::V4(ip) = source_endpoint.ip() {
            Some(ip)
        } else {
            None
        };
        validate_ticket_request(Self {
            route: Ed2kCallbackRoute::DirectUdp { source_endpoint },
            peer: Ed2kCallbackPeer {
                client_id,
                expected_user_hash: Some(user_hash),
                source_ip,
                source_tcp_port,
            },
            download,
            valid_for,
        })
    }
}

fn validate_ticket_request(
    mut request: Ed2kCallbackTicketRequest,
) -> Result<Ed2kCallbackTicketRequest, Ed2kCallbackTicketError> {
    if request.valid_for.is_zero() {
        return Err(Ed2kCallbackTicketError::ZeroLifetime);
    }
    if request.valid_for > ED2K_CALLBACK_TICKET_MAX_LIFETIME {
        return Err(Ed2kCallbackTicketError::LifetimeTooLong);
    }
    if request.peer.source_tcp_port == 0 {
        return Err(Ed2kCallbackTicketError::ZeroTcpPort);
    }
    match request.route {
        Ed2kCallbackRoute::Server { server_endpoint } => {
            if !is_valid_ipv4_endpoint(server_endpoint) {
                return Err(Ed2kCallbackTicketError::InvalidServerEndpoint);
            }
            if request.peer.client_id == 0 || request.peer.client_id >= 0x0100_0000 {
                return Err(Ed2kCallbackTicketError::InvalidServerClientId);
            }
            if request.peer.expected_user_hash == Some([0; 16]) {
                request.peer.expected_user_hash = None;
            }
            request.peer.source_ip = None;
        }
        Ed2kCallbackRoute::KadBuddy {
            buddy_id,
            buddy_endpoint,
        } => {
            if buddy_id == [0; 16] {
                return Err(Ed2kCallbackTicketError::InvalidBuddyId);
            }
            if buddy_endpoint.is_some_and(|endpoint| !is_valid_ipv4_endpoint(endpoint)) {
                return Err(Ed2kCallbackTicketError::InvalidBuddyEndpoint);
            }
            if request
                .peer
                .expected_user_hash
                .is_none_or(|hash| hash == [0; 16])
            {
                return Err(Ed2kCallbackTicketError::MissingUserHash);
            }
            if request.peer.source_ip.is_none_or(|ip| ip.is_unspecified()) {
                return Err(Ed2kCallbackTicketError::InvalidBuddyEndpoint);
            }
        }
        Ed2kCallbackRoute::DirectUdp { source_endpoint } => {
            let IpAddr::V4(endpoint_ip) = source_endpoint.ip() else {
                return Err(Ed2kCallbackTicketError::InvalidDirectEndpoint);
            };
            if endpoint_ip.is_unspecified()
                || source_endpoint.port() == 0
                || request.peer.source_ip != Some(endpoint_ip)
            {
                return Err(Ed2kCallbackTicketError::InvalidDirectEndpoint);
            }
            if request
                .peer
                .expected_user_hash
                .is_none_or(|hash| hash == [0; 16])
            {
                return Err(Ed2kCallbackTicketError::MissingUserHash);
            }
        }
    }
    Ok(request)
}

fn is_valid_ipv4_endpoint(endpoint: SocketAddr) -> bool {
    matches!(endpoint.ip(), IpAddr::V4(ip) if !ip.is_unspecified()) && endpoint.port() != 0
}

fn merge_ticket_download(
    ticket: &mut CallbackTicketRecord,
    peer: &Ed2kCallbackPeer,
    download: Ed2kCallbackDownload,
    download_capacity: usize,
) -> Result<(), Ed2kCallbackTicketError> {
    let existing_index = ticket
        .downloads
        .iter()
        .position(|existing| existing.file_hash == download.file_hash);
    if existing_index.is_none() && ticket.downloads.len() >= download_capacity {
        return Err(Ed2kCallbackTicketError::DownloadCapacity);
    }

    ticket.peer.expected_user_hash = ticket.peer.expected_user_hash.or(peer.expected_user_hash);
    if let Some(index) = existing_index {
        ticket.downloads[index] = download;
    } else {
        ticket.downloads.push(download);
    }
    Ok(())
}

fn ticket_can_accept_download(
    ticket: &CallbackTicketRecord,
    download: &Ed2kCallbackDownload,
    download_capacity: usize,
) -> bool {
    ticket
        .downloads
        .iter()
        .any(|existing| existing.file_hash == download.file_hash)
        || ticket.downloads.len() < download_capacity
}

impl CallbackTicketStore {
    fn new(ticket_capacity: usize, download_capacity: usize) -> Self {
        Self {
            next_ticket_id: 1,
            next_lease_generation: 1,
            ticket_capacity,
            download_capacity,
            tickets: VecDeque::new(),
        }
    }

    fn reserve(
        &mut self,
        request: Ed2kCallbackTicketRequest,
        now: Instant,
    ) -> Result<Ed2kCallbackReservation, Ed2kCallbackTicketError> {
        self.reap(now);
        let request = validate_ticket_request(request)?;
        let expires_at = now
            .checked_add(request.valid_for)
            .ok_or(Ed2kCallbackTicketError::DeadlineOverflow)?;

        // A second advertisement for the same live request is not A4AF.
        // Keep the original dispatch, source hint and deadline unchanged.
        if let Some(owner) = self
            .tickets
            .iter()
            .find(|ticket| ticket.owns_alternate(&request))
        {
            return Ok(Ed2kCallbackReservation::Joined {
                ticket_id: owner.id,
            });
        }

        if let Some(generation) = self.active_session_generation_for(&request.route, &request.peer)
        {
            let candidate_index = self.tickets.iter().position(|ticket| {
                ticket.route == request.route
                    && peers_can_merge(&ticket.route, &ticket.peer, &request.peer)
                    && (matches!(
                        ticket.state,
                        CallbackTicketState::SessionOwned {
                            generation: owned_generation,
                            ..
                        } if owned_generation == generation
                    ) || ticket.state == CallbackTicketState::NeedsDispatch)
            });
            if self.session_can_accept_download(
                generation,
                candidate_index,
                request.download.file_hash,
            ) {
                if let Some(index) = candidate_index {
                    let ticket = &mut self.tickets[index];
                    merge_ticket_download(
                        ticket,
                        &request.peer,
                        request.download,
                        self.download_capacity,
                    )?;
                    ticket.redispatch_lifetime = ticket.redispatch_lifetime.max(request.valid_for);
                    ticket.cancel_restores_needs_dispatch = false;
                    ticket.state = CallbackTicketState::SessionOwned {
                        generation,
                        prior_state: CallbackTicketReadyState::Armed,
                    };
                    return Ok(Ed2kCallbackReservation::Joined {
                        ticket_id: ticket.id,
                    });
                }

                if self.tickets.len() >= self.ticket_capacity {
                    return Err(Ed2kCallbackTicketError::TicketCapacity);
                }
                let id = self.allocate_ticket_id()?;
                self.tickets.push_back(CallbackTicketRecord {
                    id,
                    route: request.route,
                    peer: request.peer,
                    downloads: vec![request.download],
                    expires_at,
                    redispatch_lifetime: request.valid_for,
                    cancel_restores_needs_dispatch: false,
                    shared_upload: None,
                    server_receipt: None,
                    state: CallbackTicketState::SessionOwned {
                        generation,
                        prior_state: CallbackTicketReadyState::Armed,
                    },
                });
                return Ok(Ed2kCallbackReservation::Joined { ticket_id: id });
            }
        }

        if let Some(index) = self.tickets.iter().position(|ticket| {
            ticket.state == CallbackTicketState::NeedsDispatch
                && ticket.route == request.route
                && peers_can_merge(&ticket.route, &ticket.peer, &request.peer)
        }) {
            if !ticket_can_accept_download(
                &self.tickets[index],
                &request.download,
                self.download_capacity,
            ) {
                return Err(Ed2kCallbackTicketError::DownloadCapacity);
            }
            let id = self.allocate_ticket_id()?;
            let ticket = &mut self.tickets[index];
            merge_ticket_download(
                ticket,
                &request.peer,
                request.download,
                self.download_capacity,
            )?;
            // A known hash can acquire a new LowID and port on this
            // server. Bind only this new dispatch to the current tuple.
            if matches!(ticket.route, Ed2kCallbackRoute::Server { .. }) {
                ticket.peer.client_id = request.peer.client_id;
                ticket.peer.source_tcp_port = request.peer.source_tcp_port;
            }
            ticket.id = id;
            ticket.shared_upload = None;
            ticket.server_receipt = Ed2kServerCallbackReceipt::for_route(&ticket.route);
            ticket.expires_at = expires_at;
            ticket.redispatch_lifetime = request.valid_for;
            ticket.cancel_restores_needs_dispatch = true;
            ticket.state = CallbackTicketState::Reserved;
            return Ok(Ed2kCallbackReservation::Dispatch(
                Ed2kCallbackDispatchPermit {
                    ticket_id: ticket.id,
                    expires_at: ticket.expires_at,
                    server_receipt: ticket.server_receipt.clone(),
                },
            ));
        }

        if let Some(ticket) = self.tickets.iter_mut().find(|ticket| {
            matches!(
                ticket.state,
                CallbackTicketState::Reserved
                    | CallbackTicketState::Dispatching
                    | CallbackTicketState::Armed
            ) && ticket.route == request.route
                && peers_can_merge(&ticket.route, &ticket.peer, &request.peer)
        }) {
            merge_ticket_download(
                ticket,
                &request.peer,
                request.download,
                self.download_capacity,
            )?;
            ticket.redispatch_lifetime = ticket.redispatch_lifetime.max(request.valid_for);
            return Ok(Ed2kCallbackReservation::Joined {
                ticket_id: ticket.id,
            });
        }

        if self.tickets.len() >= self.ticket_capacity {
            return Err(Ed2kCallbackTicketError::TicketCapacity);
        }
        let id = self.allocate_ticket_id()?;
        let server_receipt = Ed2kServerCallbackReceipt::for_route(&request.route);
        self.tickets.push_back(CallbackTicketRecord {
            id,
            route: request.route,
            peer: request.peer,
            downloads: vec![request.download],
            expires_at,
            redispatch_lifetime: request.valid_for,
            cancel_restores_needs_dispatch: false,
            shared_upload: None,
            server_receipt: server_receipt.clone(),
            state: CallbackTicketState::Reserved,
        });
        Ok(Ed2kCallbackReservation::Dispatch(
            Ed2kCallbackDispatchPermit {
                ticket_id: id,
                expires_at,
                server_receipt,
            },
        ))
    }

    fn allocate_ticket_id(&mut self) -> Result<Ed2kCallbackTicketId, Ed2kCallbackTicketError> {
        let id = Ed2kCallbackTicketId(self.next_ticket_id);
        self.next_ticket_id = self
            .next_ticket_id
            .checked_add(1)
            .ok_or(Ed2kCallbackTicketError::IdentifierExhausted)?;
        Ok(id)
    }

    fn active_session_generation_for(
        &self,
        route: &Ed2kCallbackRoute,
        peer: &Ed2kCallbackPeer,
    ) -> Option<u64> {
        self.tickets.iter().find_map(|ticket| {
            let CallbackTicketState::SessionOwned { generation, .. } = ticket.state else {
                return None;
            };
            let matches = if let Some(user_hash) = peer.expected_user_hash {
                ticket.peer.expected_user_hash == Some(user_hash)
            } else {
                ticket.route == *route && peers_can_merge(route, &ticket.peer, peer)
            };
            matches.then_some(generation)
        })
    }

    fn session_can_accept_download(
        &self,
        generation: u64,
        candidate_index: Option<usize>,
        file_hash: emulebb_kad_proto::Ed2kHash,
    ) -> bool {
        let mut hashes = self
            .tickets
            .iter()
            .filter(|ticket| {
                matches!(
                    ticket.state,
                    CallbackTicketState::SessionOwned {
                        generation: owned_generation,
                        ..
                    } if owned_generation == generation
                )
            })
            .flat_map(|ticket| ticket.downloads.iter().map(|download| download.file_hash))
            .collect::<HashSet<_>>();
        if let Some(index) = candidate_index
            && self.tickets[index].state == CallbackTicketState::NeedsDispatch
        {
            hashes.extend(
                self.tickets[index]
                    .downloads
                    .iter()
                    .map(|download| download.file_hash),
            );
        }
        hashes.insert(file_hash);
        hashes.len() <= CALLBACK_CLAIM_DOWNLOAD_CAPACITY
    }

    fn begin_dispatch(&mut self, permit: &Ed2kCallbackDispatchPermit, now: Instant) -> bool {
        self.reap(now);
        let Some(ticket) = self
            .tickets
            .iter_mut()
            .find(|ticket| ticket.id == permit.ticket_id)
        else {
            return false;
        };
        match &mut ticket.state {
            CallbackTicketState::Reserved => ticket.state = CallbackTicketState::Dispatching,
            CallbackTicketState::Leased { prior_state, .. }
                if *prior_state == CallbackTicketReadyState::Reserved =>
            {
                *prior_state = CallbackTicketReadyState::Dispatching;
            }
            CallbackTicketState::SessionOwned { prior_state, .. }
                if *prior_state == CallbackTicketReadyState::Reserved =>
            {
                *prior_state = CallbackTicketReadyState::Dispatching;
            }
            CallbackTicketState::Dispatching
            | CallbackTicketState::Armed
            | CallbackTicketState::Leased { .. }
            | CallbackTicketState::SessionOwned { .. }
            | CallbackTicketState::NeedsDispatch => return false,
        }
        true
    }

    fn mark_dispatched(
        &mut self,
        permit: Ed2kCallbackDispatchPermit,
        now: Instant,
    ) -> Ed2kCallbackDispatchOutcome {
        let Some(ticket) = self
            .tickets
            .iter_mut()
            .find(|ticket| ticket.id == permit.ticket_id)
        else {
            self.reap(now);
            return Ed2kCallbackDispatchOutcome::Settled;
        };
        match &mut ticket.state {
            CallbackTicketState::Reserved | CallbackTicketState::Dispatching => {
                ticket.state = CallbackTicketState::Armed;
            }
            CallbackTicketState::Leased { prior_state, .. }
                if matches!(
                    prior_state,
                    CallbackTicketReadyState::Reserved | CallbackTicketReadyState::Dispatching
                ) =>
            {
                *prior_state = CallbackTicketReadyState::Armed;
            }
            CallbackTicketState::SessionOwned { prior_state, .. }
                if matches!(
                    prior_state,
                    CallbackTicketReadyState::Reserved | CallbackTicketReadyState::Dispatching
                ) =>
            {
                *prior_state = CallbackTicketReadyState::Armed;
            }
            CallbackTicketState::Armed
            | CallbackTicketState::Leased { .. }
            | CallbackTicketState::SessionOwned { .. }
            | CallbackTicketState::NeedsDispatch => {
                return Ed2kCallbackDispatchOutcome::Settled;
            }
        }
        if let Some(deadline) = now.checked_add(ticket.redispatch_lifetime) {
            ticket.expires_at = deadline;
        }
        Ed2kCallbackDispatchOutcome::Armed
    }

    fn cancel(&mut self, permit: Ed2kCallbackDispatchPermit, now: Instant) -> bool {
        let mut index = self.tickets.iter().position(|ticket| {
            ticket.id == permit.ticket_id
                && matches!(
                    ticket.state,
                    CallbackTicketState::Reserved | CallbackTicketState::Dispatching
                )
        });
        if index.is_none() {
            self.reap(now);
            index = self.tickets.iter().position(|ticket| {
                ticket.id == permit.ticket_id
                    && matches!(
                        ticket.state,
                        CallbackTicketState::Reserved | CallbackTicketState::Dispatching
                    )
            });
        }
        let Some(index) = index else {
            if let Some(ticket) = self
                .tickets
                .iter_mut()
                .find(|ticket| ticket.id == permit.ticket_id)
            {
                match &mut ticket.state {
                    CallbackTicketState::Leased { prior_state, .. }
                    | CallbackTicketState::SessionOwned { prior_state, .. }
                        if *prior_state == CallbackTicketReadyState::Dispatching =>
                    {
                        if let Some(shared) = ticket.shared_upload.take() {
                            shared.reject();
                        }
                        *prior_state = CallbackTicketReadyState::Reserved;
                    }
                    _ => {}
                }
            }
            return false;
        };
        let ticket = &mut self.tickets[index];
        if ticket.state == CallbackTicketState::Dispatching
            && ticket
                .server_receipt
                .as_ref()
                .is_some_and(Ed2kServerCallbackReceipt::peer_returned)
        {
            // The listener may still be writing HELLOANSWER. Leave the
            // unsent work claimable up to its original deadline. It cannot
            // be credited as a wire send or used to solicit another peer.
            ticket.state = CallbackTicketState::Reserved;
            self.reap(now);
            return false;
        }
        self.cancel_unclaimed(index, now);
        true
    }

    fn refuse_server_callback(
        &mut self,
        ticket_id: Ed2kCallbackTicketId,
        now: Instant,
    ) -> Option<Vec<Ed2kCallbackPreparationId>> {
        let index = self.tickets.iter().position(|ticket| {
            ticket.id == ticket_id
                && matches!(ticket.route, Ed2kCallbackRoute::Server { .. })
                && ticket.state == CallbackTicketState::Armed
                && ticket.expires_at > now
        })?;
        let preparations = self.tickets[index]
            .downloads
            .iter()
            .filter_map(|download| download.preparation_id)
            .collect();
        self.cancel_unclaimed(index, now);
        Some(preparations)
    }

    fn cancel_unclaimed(&mut self, index: usize, now: Instant) {
        if let Some(shared) = self.tickets[index].shared_upload.take() {
            shared.reject();
        }
        if self.tickets[index].cancel_restores_needs_dispatch {
            if let Some(deadline) = now.checked_add(self.tickets[index].redispatch_lifetime) {
                self.tickets[index].expires_at = deadline;
            }
            self.tickets[index].state = CallbackTicketState::NeedsDispatch;
        } else {
            self.tickets.remove(index);
        }
        self.reap(now);
    }

    // The same identity rules apply even when a matching upload will own
    // the socket. Never fall back after a strong match or an ambiguity.
    fn matching_tickets(
        &self,
        hello: Ed2kCallbackHelloIdentity,
    ) -> Result<impl Iterator<Item = &CallbackTicketRecord>, Ed2kCallbackClaimError> {
        let claimable = self
            .tickets
            .iter()
            .filter(|ticket| ticket.state.is_claimable());
        let strong = hello.user_hash != [0; 16]
            && claimable
                .clone()
                .any(|ticket| ticket.peer.expected_user_hash == Some(hello.user_hash));
        let mut fallback = None;
        if !strong {
            for ticket in claimable.clone() {
                let Some(key) = fallback_match_key(ticket, hello) else {
                    continue;
                };
                if fallback
                    .replace(key)
                    .is_some_and(|previous| previous != key)
                {
                    return Err(Ed2kCallbackClaimError::AmbiguousPeer);
                }
            }
        }
        Ok(claimable.filter(move |ticket| {
            if strong {
                ticket.peer.expected_user_hash == Some(hello.user_hash)
            } else {
                fallback.is_some() && fallback_match_key(ticket, hello) == fallback
            }
        }))
    }

    fn observe_server_hello(&mut self, hello: Ed2kCallbackHelloIdentity, now: Instant) {
        self.reap(now);
        if let Ok(matching) = self.matching_tickets(hello) {
            for ticket in matching {
                ticket.note_peer_returned();
            }
        }
    }

    fn lease(
        &mut self,
        hello: Ed2kCallbackHelloIdentity,
        now: Instant,
    ) -> Result<Option<Ed2kCallbackClaim>, Ed2kCallbackClaimError> {
        self.reap(now);
        let mut matching = self.matching_tickets(hello)?.peekable();
        if matching.peek().is_none() {
            return Ok(None);
        }
        let mut selected_ids = Vec::new();
        let mut downloads = Vec::new();
        let mut seen_file_hashes = HashSet::new();
        for ticket in matching {
            ticket.note_peer_returned();
            let new_downloads = ticket
                .downloads
                .iter()
                .filter(|download| !seen_file_hashes.contains(&download.file_hash))
                .cloned()
                .collect::<Vec<_>>();
            if downloads.len() + new_downloads.len() > CALLBACK_CLAIM_DOWNLOAD_CAPACITY {
                continue;
            }
            selected_ids.push(ticket.id);
            for download in new_downloads {
                seen_file_hashes.insert(download.file_hash);
                downloads.push(download);
            }
        }
        if selected_ids.is_empty() {
            return Err(Ed2kCallbackClaimError::ClaimCapacity);
        }

        let generation = self.next_lease_generation;
        self.next_lease_generation = self
            .next_lease_generation
            .checked_add(1)
            .ok_or(Ed2kCallbackClaimError::IdentifierExhausted)?;
        let lease_deadline = now
            .checked_add(CALLBACK_CLAIM_LEASE)
            .ok_or(Ed2kCallbackClaimError::DeadlineOverflow)?;
        let selected_id_set = selected_ids.iter().copied().collect::<HashSet<_>>();
        for ticket in self
            .tickets
            .iter_mut()
            .filter(|ticket| selected_id_set.contains(&ticket.id))
        {
            let prior_state = match ticket.state {
                CallbackTicketState::Reserved => CallbackTicketReadyState::Reserved,
                CallbackTicketState::Dispatching => CallbackTicketReadyState::Dispatching,
                CallbackTicketState::Armed => CallbackTicketReadyState::Armed,
                CallbackTicketState::Leased { .. }
                | CallbackTicketState::SessionOwned { .. }
                | CallbackTicketState::NeedsDispatch => {
                    continue;
                }
            };
            // The permit and cooldown keep the final return evidence.
            // Once leased, ordinary release and cancellation apply again.
            ticket.server_receipt = None;
            ticket.state = CallbackTicketState::Leased {
                generation,
                lease_deadline,
                prior_state,
            };
        }
        Ok(Some(Ed2kCallbackClaim {
            token: Ed2kCallbackClaimToken {
                ticket_ids: selected_ids,
                generation,
            },
            downloads,
        }))
    }

    fn commit(
        &mut self,
        token: &Ed2kCallbackClaimToken,
        now: Instant,
    ) -> Result<(), Ed2kCallbackClaimError> {
        self.reap(now);
        if !self.lease_token_is_current(token) {
            return Err(Ed2kCallbackClaimError::StaleClaim);
        }
        self.tickets
            .retain(|ticket| !token.ticket_ids.contains(&ticket.id));
        Ok(())
    }

    fn claim_session(
        &mut self,
        hello: Ed2kCallbackHelloIdentity,
        now: Instant,
    ) -> Result<Option<CallbackSessionToken>, Ed2kCallbackClaimError> {
        let Some(claim) = self.lease(hello, now)? else {
            return Ok(None);
        };
        let token = claim.token;
        let ticket_ids = token.ticket_ids.iter().copied().collect::<HashSet<_>>();
        let mut route = None;
        for ticket in self
            .tickets
            .iter_mut()
            .filter(|ticket| ticket_ids.contains(&ticket.id))
        {
            let CallbackTicketState::Leased {
                generation,
                prior_state,
                ..
            } = ticket.state
            else {
                unreachable!("token validity requires every ticket to be leased")
            };
            // WHY: an unsent reservation can join the work but cannot explain
            // the incoming socket. Overlapping dispatch mechanisms are ambiguous.
            if prior_state != CallbackTicketReadyState::Reserved {
                let observed = match ticket.route {
                    Ed2kCallbackRoute::Server { .. } => DownloadConnectionRoute::ServerCallback,
                    Ed2kCallbackRoute::KadBuddy { .. } => DownloadConnectionRoute::KadBuddyCallback,
                    Ed2kCallbackRoute::DirectUdp { .. } => {
                        DownloadConnectionRoute::DirectUdpCallback
                    }
                };
                route = Some(match route {
                    None => observed,
                    Some(existing) if existing == observed => observed,
                    Some(_) => DownloadConnectionRoute::Unknown,
                });
            }
            if hello.user_hash != [0; 16] && ticket.peer.expected_user_hash.is_none() {
                ticket.peer.expected_user_hash = Some(hello.user_hash);
            }
            ticket.state = CallbackTicketState::SessionOwned {
                generation,
                prior_state,
            };
        }
        Ok(Some(CallbackSessionToken {
            generation: token.generation,
            route: route.unwrap_or(DownloadConnectionRoute::Unknown),
        }))
    }

    fn session_current(
        &mut self,
        token: &CallbackSessionToken,
        now: Instant,
    ) -> Result<Option<(Ed2kCallbackDownload, DownloadRouteSource)>, Ed2kCallbackClaimError> {
        self.reap(now);
        if !self.session_token_is_current(token) {
            return Err(Ed2kCallbackClaimError::StaleClaim);
        }
        Ok(self
            .tickets
            .iter()
            .filter(|ticket| {
                matches!(
                    ticket.state,
                    CallbackTicketState::SessionOwned { generation, .. }
                        if generation == token.generation
                )
            })
            .find_map(|ticket| {
                let download = ticket.downloads.first()?.clone();
                let source = match ticket.route {
                    Ed2kCallbackRoute::Server { server_endpoint } => {
                        DownloadRouteSource::ServerLowId {
                            server: server_endpoint,
                            client_id: ticket.peer.client_id,
                        }
                    }
                    // Both Kad routes require a matching hash at reservation
                    // and HELLO. Neither gives us a dialable TCP endpoint.
                    Ed2kCallbackRoute::KadBuddy { .. } | Ed2kCallbackRoute::DirectUdp { .. } => {
                        DownloadRouteSource::KadLowId(ticket.peer.expected_user_hash?)
                    }
                };
                Some((download, source))
            }))
    }

    fn acknowledge_session_download(
        &mut self,
        token: &CallbackSessionToken,
        completed: &Ed2kCallbackDownload,
        now: Instant,
    ) -> Result<(), Ed2kCallbackClaimError> {
        self.reap(now);
        if !self.session_token_is_current(token) {
            return Err(Ed2kCallbackClaimError::StaleClaim);
        }
        for ticket in self.tickets.iter_mut().filter(|ticket| {
            matches!(
                ticket.state,
                CallbackTicketState::SessionOwned { generation, .. }
                    if generation == token.generation
            )
        }) {
            // WHY: ticket refresh can replace the same hash during peer I/O.
            // Only the captured execution was served, never a replacement or
            // whichever unrelated file became the queue head in the meantime.
            ticket.downloads.retain(|download| {
                download.file_hash != completed.file_hash
                    || download.job_token != completed.job_token
                    || download.preparation_id != completed.preparation_id
            });
        }
        Ok(())
    }

    fn finish_session(
        &mut self,
        token: &CallbackSessionToken,
        now: Instant,
    ) -> Result<(), Ed2kCallbackClaimError> {
        self.reap(now);
        if !self.session_token_is_current(token) {
            return Err(Ed2kCallbackClaimError::StaleClaim);
        }
        let redispatch_deadlines = self
            .tickets
            .iter()
            .filter(|ticket| {
                matches!(
                    ticket.state,
                    CallbackTicketState::SessionOwned { generation, .. }
                        if generation == token.generation
                ) && !ticket.downloads.is_empty()
            })
            .map(|ticket| {
                now.checked_add(ticket.redispatch_lifetime)
                    .map(|deadline| (ticket.id, deadline))
                    .ok_or(Ed2kCallbackClaimError::DeadlineOverflow)
            })
            .collect::<Result<Vec<_>, _>>()?;
        for ticket in self.tickets.iter_mut().filter(|ticket| {
            matches!(
                ticket.state,
                CallbackTicketState::SessionOwned { generation, .. }
                    if generation == token.generation
            )
        }) {
            if let Some((_, deadline)) = redispatch_deadlines
                .iter()
                .find(|(ticket_id, _)| *ticket_id == ticket.id)
            {
                ticket.expires_at = *deadline;
                ticket.state = CallbackTicketState::NeedsDispatch;
            }
        }
        self.tickets.retain(|ticket| {
            !matches!(
                ticket.state,
                CallbackTicketState::SessionOwned { generation, .. }
                    if generation == token.generation
            ) || !ticket.downloads.is_empty()
        });
        Ok(())
    }

    fn release(
        &mut self,
        token: &Ed2kCallbackClaimToken,
        now: Instant,
    ) -> Result<(), Ed2kCallbackClaimError> {
        self.reap(now);
        if !self.lease_token_is_current(token) {
            return Err(Ed2kCallbackClaimError::StaleClaim);
        }
        for ticket in self
            .tickets
            .iter_mut()
            .filter(|ticket| token.ticket_ids.contains(&ticket.id))
        {
            let CallbackTicketState::Leased { prior_state, .. } = ticket.state else {
                unreachable!("token validity requires every ticket to be leased")
            };
            ticket.state = prior_state.into();
        }
        self.reap(now);
        Ok(())
    }

    fn lease_token_is_current(&self, token: &Ed2kCallbackClaimToken) -> bool {
        !token.ticket_ids.is_empty()
            && token.ticket_ids.iter().all(|ticket_id| {
                self.tickets.iter().any(|ticket| {
                    ticket.id == *ticket_id
                        && matches!(
                            ticket.state,
                            CallbackTicketState::Leased { generation, .. }
                                if generation == token.generation
                        )
                })
            })
    }

    fn session_token_is_current(&self, token: &CallbackSessionToken) -> bool {
        self.tickets.iter().any(|ticket| {
            matches!(
                ticket.state,
                CallbackTicketState::SessionOwned { generation, .. }
                    if generation == token.generation
            )
        })
    }

    fn reap(&mut self, now: Instant) {
        self.tickets.retain_mut(|ticket| match ticket.state {
            CallbackTicketState::Armed if ticket.expires_at <= now => {
                if let Some(receipt) = &ticket.server_receipt {
                    let _ = receipt.0.set(ServerCallbackFact::Expired {
                        tcp_port: ticket.peer.source_tcp_port,
                        user_hash: ticket.peer.expected_user_hash,
                    });
                }
                false
            }
            CallbackTicketState::Armed => true,
            CallbackTicketState::Reserved | CallbackTicketState::NeedsDispatch => {
                ticket.expires_at > now
            }
            CallbackTicketState::Dispatching => true,
            CallbackTicketState::Leased {
                lease_deadline,
                prior_state,
                ..
            } if lease_deadline <= now => {
                ticket.state = prior_state.into();
                prior_state == CallbackTicketReadyState::Dispatching || ticket.expires_at > now
            }
            CallbackTicketState::Leased { .. } => true,
            CallbackTicketState::SessionOwned { .. } => true,
        });
    }
}

impl CallbackTicketState {
    fn is_claimable(self) -> bool {
        matches!(self, Self::Reserved | Self::Dispatching | Self::Armed)
    }
}

fn peers_can_merge(
    route: &Ed2kCallbackRoute,
    existing: &Ed2kCallbackPeer,
    incoming: &Ed2kCallbackPeer,
) -> bool {
    if matches!(
        (existing.expected_user_hash, incoming.expected_user_hash),
        (Some(left), Some(right)) if left != right
    ) {
        return false;
    }
    if existing.expected_user_hash.is_some() && incoming.expected_user_hash.is_some() {
        return true;
    }
    match route {
        Ed2kCallbackRoute::Server { .. } => existing.client_id == incoming.client_id,
        Ed2kCallbackRoute::KadBuddy { .. } | Ed2kCallbackRoute::DirectUdp { .. } => {
            existing.source_ip == incoming.source_ip
                && existing.source_ip.is_some()
                && existing.source_tcp_port == incoming.source_tcp_port
        }
    }
}

fn fallback_match_key(
    ticket: &CallbackTicketRecord,
    hello: Ed2kCallbackHelloIdentity,
) -> Option<CallbackFallbackKey> {
    if ticket.peer.expected_user_hash.is_some() {
        return None;
    }
    match ticket.route {
        Ed2kCallbackRoute::Server { server_endpoint }
            if hello.server_endpoint == Some(server_endpoint)
                && hello.client_id == ticket.peer.client_id =>
        {
            Some(CallbackFallbackKey::Server {
                server_endpoint,
                client_id: ticket.peer.client_id,
            })
        }
        Ed2kCallbackRoute::KadBuddy { .. } | Ed2kCallbackRoute::DirectUdp { .. } => {
            let source_ip = ticket.peer.source_ip?;
            if hello.peer_ip != Some(source_ip) || ticket.peer.source_tcp_port != hello.tcp_port {
                return None;
            }
            Some(CallbackFallbackKey::Endpoint {
                ip: source_ip,
                tcp_port: hello.tcp_port,
            })
        }
        _ => None,
    }
}

impl Ed2kCallbackSessionClaim {
    pub(crate) fn connection_route(&self) -> DownloadConnectionRoute {
        self.token
            .as_ref()
            .expect("live callback claim owns a token")
            .route
    }

    /// Return the next peer-centric callback download without consuming it.
    pub(crate) fn current(
        &self,
    ) -> Result<Option<(Ed2kCallbackDownload, DownloadRouteSource)>, Ed2kCallbackClaimError> {
        let token = self
            .token
            .as_ref()
            .expect("live callback claim always owns a token");
        self.store
            .lock()
            .unwrap()
            .session_current(token, Instant::now())
    }

    /// Consume only the execution captured before peer I/O. Duplicate copies of
    /// that execution are removed across this session's selected tickets.
    pub(crate) fn acknowledge_download(
        &mut self,
        completed: &Ed2kCallbackDownload,
    ) -> Result<(), Ed2kCallbackClaimError> {
        let token = self
            .token
            .as_ref()
            .expect("live callback claim always owns a token");
        self.store
            .lock()
            .unwrap()
            .acknowledge_session_download(token, completed, Instant::now())
    }

    /// Finish session ownership explicitly. Dropping the guard provides the
    /// same cleanup for task cancellation and unwinding.
    pub(crate) fn finish(mut self) -> Result<(), Ed2kCallbackClaimError> {
        let token = self
            .token
            .take()
            .expect("live callback claim always owns a token");
        self.store
            .lock()
            .unwrap()
            .finish_session(&token, Instant::now())
    }
}

impl Drop for Ed2kCallbackSessionClaim {
    fn drop(&mut self) {
        let Some(token) = self.token.take() else {
            return;
        };
        let _ = self
            .store
            .lock()
            .unwrap()
            .finish_session(&token, Instant::now());
    }
}

impl Ed2kTransferRuntime {
    /// Retire callback admission after the old peer runtime drains. Keep
    /// the monotonic ticket and claim counters so an old dispatch, ACK or
    /// guard drop cannot settle a replacement with the same peer identity.
    /// Job authority, independently learned routes and peer throttles survive.
    pub fn retire_callback_tickets(&self) {
        self.callback_tickets.lock().unwrap().tickets.clear();
        self.buddy_sources.lock().retire();
        self.kad_callback_sender().retire_control_replies();
        self.callback_preparations.defer_pending();
    }

    /// Snapshot active direct UDP requests for this hydrated job. A known
    /// Buddy remains an alternative until the dispatch settles or expires.
    #[must_use]
    pub fn pending_direct_callback_hashes(
        &self,
        job_token: emulebb_metadata::JobToken,
        file_hash: emulebb_kad_proto::Ed2kHash,
    ) -> HashSet<[u8; 16]> {
        let mut store = self.callback_tickets.lock().unwrap();
        store.reap(Instant::now());
        store
            .tickets
            .iter()
            .filter_map(|ticket| {
                if !matches!(ticket.route, Ed2kCallbackRoute::DirectUdp { .. })
                    || ticket.state == CallbackTicketState::NeedsDispatch
                {
                    return None;
                }
                let user_hash = ticket.peer.expected_user_hash?;
                ticket
                    .downloads
                    .iter()
                    .any(|owned| {
                        owned.job_token == job_token
                            && owned.file_hash == file_hash
                            && owned.preparation_id.is_none()
                    })
                    .then_some(user_hash)
            })
            .collect()
    }

    /// A late HELLO can already own the download while the TCP request waits
    /// behind other server work. Validate the exact ticket at writer admission.
    pub(crate) fn server_callback_needs_dispatch(
        &self,
        id: Ed2kCallbackTicketId,
        server_endpoint: SocketAddr,
        client_id: u32,
        now: Instant,
    ) -> bool {
        self.callback_tickets
            .lock()
            .unwrap()
            .tickets
            .iter()
            .any(|ticket| {
                ticket.id == id
                    && ticket.expires_at > now
                    && ticket.state == CallbackTicketState::Dispatching
                    && ticket.route == Ed2kCallbackRoute::Server { server_endpoint }
                    && ticket.peer.client_id == client_id
                    && ticket
                        .server_receipt
                        .as_ref()
                        .is_some_and(|r| !r.peer_returned())
            })
    }

    /// A server refusal receipt is independent of the HELLO lease. Only an
    /// exact, unclaimed download can share its request with a waiting upload.
    pub(crate) fn matches_pending_server_callback(
        &self,
        id: Ed2kCallbackTicketId,
        server_endpoint: SocketAddr,
        client_id: u32,
        tcp_port: u16,
        user_hash: [u8; 16],
        now: Instant,
    ) -> bool {
        self.callback_tickets
            .lock()
            .unwrap()
            .tickets
            .iter()
            .any(|ticket| {
                ticket.id == id
                    && ticket.expires_at > now
                    && ticket.route == Ed2kCallbackRoute::Server { server_endpoint }
                    && ticket.peer.client_id == client_id
                    && ticket.peer.source_tcp_port == tcp_port
                    && ticket.peer.expected_user_hash == Some(user_hash)
                    && matches!(
                        ticket.state,
                        CallbackTicketState::Dispatching | CallbackTicketState::Armed
                    )
            })
    }

    /// A returning identified download peer can also collect a waiting
    /// upload. An expired or unsent reservation cannot stand in for a send.
    pub(crate) async fn share_callback_for_upload(
        &self,
        permit: &super::Ed2kUploadCallbackPermit,
        peer: SocketAddr,
        user_hash: [u8; 16],
        direct: Option<SocketAddr>,
    ) -> bool {
        let IpAddr::V4(ip) = peer.ip() else {
            return false;
        };
        // Serialize with HELLO admission. Never await with the ticket store locked.
        let mut queue = self.upload_queue.lock().await;
        let mut callbacks = self.callback_tickets.lock().unwrap();
        callbacks.reap(Instant::now());
        let Some(ticket) = callbacks.tickets.iter_mut().find(|ticket| {
            ticket.peer.source_ip == Some(ip)
                && ticket.peer.source_tcp_port == peer.port()
                && ticket.peer.expected_user_hash == Some(user_hash)
                // A new direct UDP port is an independent route even when
                // the peer's hash, address and advertised TCP port are unchanged.
                && direct.is_none_or(|source_endpoint| {
                    ticket.route == Ed2kCallbackRoute::DirectUdp { source_endpoint }
                })
                && matches!(
                    ticket.state,
                    CallbackTicketState::Dispatching
                        | CallbackTicketState::Armed
                        | CallbackTicketState::Leased { .. }
                        | CallbackTicketState::SessionOwned { .. }
                )
        }) else {
            return false;
        };
        if matches!(
            ticket.state,
            CallbackTicketState::Leased { .. } | CallbackTicketState::SessionOwned { .. }
        ) {
            // The listener has already given this HELLO to the download.
            // Do not dial again or let an unrelated HELLO collect the turn.
            drop(callbacks);
            queue.cancel_callback_known_not_sent(permit, Instant::now());
            return true;
        }
        let shared = ticket.shared_upload.get_or_insert_default().clone();
        queue.share_callback(permit, shared);
        true
    }

    /// IncomingBuddy also excludes a known client without a socket. Only
    /// the source's advertised endpoint identifies it. Servers, UDP ports
    /// and relay endpoints must never masquerade as the source.
    pub fn try_reserve_inbound_buddy(
        &self,
        endpoint: SocketAddr,
    ) -> Option<super::Ed2kPeerEndpointGuard> {
        let IpAddr::V4(ip) = endpoint.ip() else {
            return None;
        };
        if endpoint.port() == 0 {
            return None;
        }
        let mut callbacks = self.callback_tickets.lock().unwrap();
        callbacks.reap(Instant::now());
        if callbacks.tickets.iter().any(|ticket| {
            ticket.peer.source_ip == Some(ip) && ticket.peer.source_tcp_port == endpoint.port()
        }) {
            return None;
        }
        // Serialize admission with new ticket creation. No peer-registry
        // operation enters the callback store while holding its lock.
        self.peer_connections.buddy(endpoint)
    }

    /// Reserve callback work before dispatching the corresponding network request.
    pub async fn reserve_callback_ticket(
        &self,
        request: Ed2kCallbackTicketRequest,
    ) -> Result<Ed2kCallbackReservation, Ed2kCallbackTicketError> {
        self.reserve_callback_ticket_at(request, Instant::now())
            .await
    }

    async fn reserve_callback_ticket_at(
        &self,
        request: Ed2kCallbackTicketRequest,
        now: Instant,
    ) -> Result<Ed2kCallbackReservation, Ed2kCallbackTicketError> {
        self.callback_tickets.lock().unwrap().reserve(request, now)
    }

    /// Move a reservation under cancellation-safe dispatch ownership.
    ///
    /// `None` means a fast callback or expiry already settled the reservation,
    /// so the caller must not originate another wire request.
    pub fn begin_callback_ticket_dispatch(
        &self,
        permit: Ed2kCallbackDispatchPermit,
    ) -> Option<Ed2kCallbackDispatchGuard> {
        let began = self
            .callback_tickets
            .lock()
            .unwrap()
            .begin_dispatch(&permit, Instant::now());
        began.then(|| Ed2kCallbackDispatchGuard {
            store: Arc::clone(&self.callback_tickets),
            permit: Some(permit),
        })
    }

    /// Mark a callback dispatch successful. A fast inbound lease records this
    /// transition transactionally so a later release restores `Armed`.
    pub async fn mark_callback_ticket_dispatched(
        &self,
        permit: Ed2kCallbackDispatchPermit,
    ) -> Ed2kCallbackDispatchOutcome {
        self.mark_callback_ticket_dispatched_at(permit, Instant::now())
            .await
    }

    async fn mark_callback_ticket_dispatched_at(
        &self,
        permit: Ed2kCallbackDispatchPermit,
        now: Instant,
    ) -> Ed2kCallbackDispatchOutcome {
        self.callback_tickets
            .lock()
            .unwrap()
            .mark_dispatched(permit, now)
    }

    /// Cancel one exact reservation after a proven not-sent dispatch failure.
    /// Cancellation cannot invalidate a ticket already leased by a callback.
    pub async fn cancel_callback_ticket(&self, permit: Ed2kCallbackDispatchPermit) -> bool {
        self.cancel_callback_ticket_at(permit, Instant::now()).await
    }

    /// Settle a confirmed server refusal only while this dispatch still owns
    /// an unclaimed ticket. Wake all waiting preparations joined to this ticket.
    pub fn refuse_server_callback(&self, ticket_id: Ed2kCallbackTicketId) {
        let preparations = self
            .callback_tickets
            .lock()
            .unwrap()
            .refuse_server_callback(ticket_id, Instant::now());
        if let Some(preparations) = preparations {
            for preparation in preparations {
                self.callback_preparations.defer(preparation);
            }
        }
    }

    async fn cancel_callback_ticket_at(
        &self,
        permit: Ed2kCallbackDispatchPermit,
        now: Instant,
    ) -> bool {
        self.callback_tickets.lock().unwrap().cancel(permit, now)
    }

    /// Record a validated return before the upload and download drivers
    /// choose a socket owner. Observation alone never takes the download.
    pub(crate) fn observe_server_callback_hello(&self, hello: Ed2kCallbackHelloIdentity) {
        let mut tickets = self.callback_tickets.lock().unwrap();
        if !tickets.tickets.is_empty() {
            tickets.observe_server_hello(hello, Instant::now());
        }
    }

    /// Lease all pending A4AF work proven to belong to an inbound HELLO identity.
    pub(crate) async fn lease_callback_tickets(
        &self,
        hello: Ed2kCallbackHelloIdentity,
    ) -> Result<Option<Ed2kCallbackClaim>, Ed2kCallbackClaimError> {
        self.lease_callback_tickets_at(hello, Instant::now()).await
    }

    async fn lease_callback_tickets_at(
        &self,
        hello: Ed2kCallbackHelloIdentity,
        now: Instant,
    ) -> Result<Option<Ed2kCallbackClaim>, Ed2kCallbackClaimError> {
        self.callback_tickets.lock().unwrap().lease(hello, now)
    }

    /// Consume a callback claim after the admitted peer session has adopted it.
    pub(crate) async fn commit_callback_claim(
        &self,
        token: &Ed2kCallbackClaimToken,
    ) -> Result<(), Ed2kCallbackClaimError> {
        self.commit_callback_claim_at(token, Instant::now()).await
    }

    async fn commit_callback_claim_at(
        &self,
        token: &Ed2kCallbackClaimToken,
        now: Instant,
    ) -> Result<(), Ed2kCallbackClaimError> {
        self.callback_tickets.lock().unwrap().commit(token, now)
    }

    /// Atomically admit one matching HELLO into cancellation-safe live-session
    /// ownership. No short lease remains active across peer network I/O.
    pub(crate) fn claim_callback_session(
        &self,
        hello: Ed2kCallbackHelloIdentity,
    ) -> Result<Option<Ed2kCallbackSessionClaim>, Ed2kCallbackClaimError> {
        self.claim_callback_session_at(hello, Instant::now())
    }

    fn claim_callback_session_at(
        &self,
        hello: Ed2kCallbackHelloIdentity,
        now: Instant,
    ) -> Result<Option<Ed2kCallbackSessionClaim>, Ed2kCallbackClaimError> {
        let token = self
            .callback_tickets
            .lock()
            .unwrap()
            .claim_session(hello, now)?;
        Ok(token.map(|token| Ed2kCallbackSessionClaim {
            store: Arc::clone(&self.callback_tickets),
            token: Some(token),
        }))
    }

    /// Re-arm an admission claim which failed before the callback session adopted it.
    pub(crate) async fn release_callback_claim(
        &self,
        token: &Ed2kCallbackClaimToken,
    ) -> Result<(), Ed2kCallbackClaimError> {
        self.release_callback_claim_at(token, Instant::now()).await
    }

    async fn release_callback_claim_at(
        &self,
        token: &Ed2kCallbackClaimToken,
        now: Instant,
    ) -> Result<(), Ed2kCallbackClaimError> {
        self.callback_tickets.lock().unwrap().release(token, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ed2k_transfer::Ed2kSourceHint, paths::unique_test_dir};

    fn download_for_hash(
        metadata: &emulebb_metadata::MetadataStore,
        hash: emulebb_kad_proto::Ed2kHash,
        name: String,
        size: u64,
    ) -> Ed2kCallbackDownload {
        let job = metadata
            .admit_download_job(&emulebb_metadata::DownloadJobRequest {
                file_hash: hash.to_string(),
                display_name: name.clone(),
                expected_size_bytes: Some(size),
                category_id: None,
                intent: emulebb_metadata::DownloadIntent::Started,
                piece_size: super::super::ED2K_PART_SIZE,
            })
            .unwrap()
            .job;
        Ed2kCallbackDownload {
            preparation_id: None,
            job_token: job.token,
            file_hash: hash,
            display_name: name,
            file_size: size,
            source: Ed2kSourceHint {
                ip: "192.0.2.1".to_string(),
                tcp_port: 4662,
                user_hash: None,
                connect_options: None,
                file_comment: String::new(),
                file_rating: 0,
            },
        }
    }
    fn download(metadata: &emulebb_metadata::MetadataStore, hash_byte: u8) -> Ed2kCallbackDownload {
        download_for_hash(
            metadata,
            emulebb_kad_proto::Ed2kHash::from_bytes([hash_byte; 16]),
            format!("{hash_byte}.bin"),
            u64::from(hash_byte).max(1),
        )
    }
    fn indexed_download(
        metadata: &emulebb_metadata::MetadataStore,
        index: u16,
    ) -> Ed2kCallbackDownload {
        let mut hash = [0; 16];
        hash[..2].copy_from_slice(&index.to_le_bytes());
        download_for_hash(
            metadata,
            emulebb_kad_proto::Ed2kHash::from_bytes(hash),
            format!("{index}.bin"),
            u64::from(index).max(1),
        )
    }

    fn server_request(
        metadata: &emulebb_metadata::MetadataStore,
        server: SocketAddr,
        client_id: u32,
        hash_byte: u8,
    ) -> Ed2kCallbackTicketRequest {
        Ed2kCallbackTicketRequest::server(
            server,
            client_id,
            None,
            4662,
            download(metadata, hash_byte),
            Duration::from_secs(45),
        )
        .unwrap()
    }

    fn direct_request(
        metadata: &emulebb_metadata::MetadataStore,
        source_endpoint: SocketAddr,
        user_hash: [u8; 16],
        hash_byte: u8,
    ) -> Ed2kCallbackTicketRequest {
        Ed2kCallbackTicketRequest::direct_udp(
            source_endpoint,
            17,
            user_hash,
            4662,
            download(metadata, hash_byte),
            Duration::from_secs(45),
        )
        .unwrap()
    }

    fn dispatch_permit(reservation: Ed2kCallbackReservation) -> Ed2kCallbackDispatchPermit {
        match reservation {
            Ed2kCallbackReservation::Dispatch(permit) => permit,
            Ed2kCallbackReservation::Joined { .. } => {
                panic!("expected callback dispatch ownership")
            }
        }
    }

    fn hello(
        server: Option<SocketAddr>,
        client_id: u32,
        user_hash: [u8; 16],
    ) -> Ed2kCallbackHelloIdentity {
        Ed2kCallbackHelloIdentity {
            user_hash,
            client_id,
            server_endpoint: server,
            peer_ip: Some(Ipv4Addr::new(192, 0, 2, 1)),
            tcp_port: 4662,
        }
    }

    #[tokio::test]
    async fn callback_blocks_incoming_buddy_only_at_known_source_tcp_endpoint() {
        let runtime =
            Ed2kTransferRuntime::load_or_create(&unique_test_dir("buddy-callback")).unwrap();
        let udp = "192.0.2.1:4672".parse().unwrap();
        let tcp = "192.0.2.1:4662".parse().unwrap();
        let server = "192.0.2.10:4661".parse().unwrap();
        let permit = dispatch_permit(
            runtime
                .reserve_callback_ticket(direct_request(&runtime.metadata, udp, [0x48; 16], 1))
                .await
                .unwrap(),
        );
        runtime
            .reserve_callback_ticket(server_request(&runtime.metadata, server, 19, 2))
            .await
            .unwrap();
        assert!(runtime.try_reserve_inbound_buddy(udp).is_some());
        assert!(runtime.try_reserve_inbound_buddy(server).is_some());
        assert!(runtime.try_reserve_inbound_buddy(tcp).is_none());
        assert!(runtime.try_reserve_kad_tcp_helper(tcp).is_some());
        assert!(runtime.cancel_callback_ticket(permit).await);
        assert!(runtime.try_reserve_inbound_buddy(tcp).is_some());
    }

    #[tokio::test]
    async fn retiring_a_route_invalidates_late_hello_claim_and_dispatch_only_for_the_old_generation()
     {
        let runtime =
            Ed2kTransferRuntime::load_or_create(&unique_test_dir("callback-drain")).unwrap();
        let server = "192.0.2.10:4661".parse().unwrap();
        let remote = hello(Some(server), 17, [0x55; 16]);
        let ticket = || server_request(&runtime.metadata, server, 17, 1);
        let permit = dispatch_permit(runtime.reserve_callback_ticket(ticket()).await.unwrap());
        let late = runtime.begin_callback_ticket_dispatch(permit).unwrap();
        let old = runtime
            .lease_callback_tickets(remote)
            .await
            .unwrap()
            .unwrap();
        let mut pending = runtime
            .prepare_callback_download(download(&runtime.metadata, 2), Duration::from_secs(45))
            .unwrap();
        runtime.retire_callback_tickets();
        assert!(matches!(
            pending.availability().await.unwrap(),
            super::super::Ed2kCallbackPreparationOutcome::Deferred
        ));
        assert!(
            runtime
                .lease_callback_tickets(remote)
                .await
                .unwrap()
                .is_none()
        );

        let permit = dispatch_permit(runtime.reserve_callback_ticket(ticket()).await.unwrap());
        let next = runtime.begin_callback_ticket_dispatch(permit).unwrap();
        assert_ne!(late.ticket_id(), next.ticket_id());
        drop(late);
        assert_eq!(next.mark_dispatched(), Ed2kCallbackDispatchOutcome::Armed);
        let current = runtime
            .lease_callback_tickets(remote)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(old.token.generation, current.token.generation);
        assert!(runtime.release_callback_claim(&old.token).await.is_err());
        runtime.commit_callback_claim(&current.token).await.unwrap();
    }

    #[tokio::test]
    async fn ticket_claim_is_scoped_to_the_server_low_id_namespace() {
        let runtime = Ed2kTransferRuntime::load_or_create(&unique_test_dir(
            "ed2k-callback-ticket-server-scope",
        ))
        .unwrap();
        let metadata = runtime.metadata.clone();
        let now = Instant::now();
        let server_a = "192.0.2.10:4661".parse().unwrap();
        let server_b = "192.0.2.20:4661".parse().unwrap();
        runtime
            .reserve_callback_ticket_at(server_request(&metadata, server_a, 17, 1), now)
            .await
            .unwrap();
        runtime
            .reserve_callback_ticket_at(server_request(&metadata, server_b, 17, 2), now)
            .await
            .unwrap();

        assert!(
            runtime
                .lease_callback_tickets_at(hello(None, 17, [0x55; 16]), now)
                .await
                .unwrap()
                .is_none()
        );

        let claim = runtime
            .lease_callback_tickets_at(hello(Some(server_b), 17, [0x55; 16]), now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claim.downloads, vec![download(&metadata, 2)]);
        assert!(
            runtime
                .commit_callback_claim_at(&claim.token, now)
                .await
                .is_ok()
        );

        let remaining = runtime
            .lease_callback_tickets_at(hello(Some(server_a), 17, [0x66; 16]), now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(remaining.downloads, vec![download(&metadata, 1)]);
    }

    #[tokio::test]
    async fn known_user_hash_matches_before_route_fallback_and_mismatch_never_falls_back() {
        let runtime = Ed2kTransferRuntime::load_or_create(&unique_test_dir(
            "ed2k-callback-ticket-hash-first",
        ))
        .unwrap();
        let metadata = runtime.metadata.clone();
        let now = Instant::now();
        let server: SocketAddr = "192.0.2.10:4661".parse().unwrap();
        let mut request = server_request(&metadata, server, 17, 1);
        request.peer.expected_user_hash = Some([0x44; 16]);
        runtime
            .reserve_callback_ticket_at(request, now)
            .await
            .unwrap();

        assert!(
            runtime
                .lease_callback_tickets_at(hello(Some(server), 17, [0x45; 16]), now)
                .await
                .unwrap()
                .is_none()
        );
        let claim = runtime
            .lease_callback_tickets_at(hello(None, 999, [0x44; 16]), now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claim.downloads, vec![download(&metadata, 1)]);
    }

    #[tokio::test]
    async fn background_callback_refusal_defers_joined_downloads_on_one_server() {
        let runtime =
            Ed2kTransferRuntime::load_or_create(&unique_test_dir("ed2k-callback-refusal")).unwrap();
        let metadata = runtime.metadata.clone();
        let server = "192.0.2.10:4661".parse().unwrap();
        let alternate_server = "192.0.2.20:4661".parse().unwrap();
        let window = Duration::from_secs(45);
        let mut first = server_request(&metadata, server, 17, 1);
        let mut first_preparation = runtime
            .prepare_callback_download(first.download, window)
            .unwrap();
        first.download = first_preparation.download().clone();
        let permit = dispatch_permit(runtime.reserve_callback_ticket(first).await.unwrap());
        let dispatch = runtime.begin_callback_ticket_dispatch(permit).unwrap();
        let ticket_id = dispatch.ticket_id();
        assert_eq!(
            dispatch.mark_dispatched(),
            Ed2kCallbackDispatchOutcome::Armed
        );

        let mut joined = server_request(&metadata, server, 17, 2);
        let mut joined_preparation = runtime
            .prepare_callback_download(joined.download, window)
            .unwrap();
        joined.download = joined_preparation.download().clone();
        assert_eq!(
            runtime.reserve_callback_ticket(joined).await.unwrap(),
            Ed2kCallbackReservation::Joined { ticket_id }
        );
        runtime
            .reserve_callback_ticket(server_request(&metadata, alternate_server, 17, 3))
            .await
            .unwrap();

        runtime.refuse_server_callback(ticket_id);
        for preparation in [&mut first_preparation, &mut joined_preparation] {
            assert!(matches!(
                tokio::time::timeout(Duration::from_secs(1), preparation.availability())
                    .await
                    .unwrap()
                    .unwrap(),
                super::super::Ed2kCallbackPreparationOutcome::Deferred
            ));
        }
        assert!(
            runtime
                .lease_callback_tickets(hello(Some(server), 17, [0x55; 16]))
                .await
                .unwrap()
                .is_none()
        );
        let alternate = runtime
            .lease_callback_tickets(hello(Some(alternate_server), 17, [0x55; 16]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(alternate.downloads, vec![download(&metadata, 3)]);
    }

    #[tokio::test]
    async fn reservation_merges_a4af_without_extending_expiry() {
        let runtime =
            Ed2kTransferRuntime::load_or_create(&unique_test_dir("ed2k-callback-ticket-a4af"))
                .unwrap();
        let metadata = runtime.metadata.clone();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let first = dispatch_permit(
            runtime
                .reserve_callback_ticket_at(server_request(&metadata, server, 17, 1), now)
                .await
                .unwrap(),
        );
        let mut second_request = server_request(&metadata, server, 17, 2);
        second_request.peer.source_tcp_port = 4663;
        let second = runtime
            .reserve_callback_ticket_at(second_request, now + Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(
            second,
            Ed2kCallbackReservation::Joined {
                ticket_id: first.ticket_id,
            }
        );
        assert_eq!(
            runtime.mark_callback_ticket_dispatched_at(first, now).await,
            Ed2kCallbackDispatchOutcome::Armed
        );

        assert!(
            runtime
                .lease_callback_tickets_at(
                    hello(Some(server), 17, [0x55; 16]),
                    now + Duration::from_secs(45),
                )
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn cancellation_removes_only_the_dispatch_owners_ticket() {
        let runtime =
            Ed2kTransferRuntime::load_or_create(&unique_test_dir("ed2k-callback-ticket-cancel"))
                .unwrap();
        let metadata = runtime.metadata.clone();
        let now = Instant::now();
        let server_a = "192.0.2.10:4661".parse().unwrap();
        let server_b = "192.0.2.20:4661".parse().unwrap();
        let cancelled = dispatch_permit(
            runtime
                .reserve_callback_ticket_at(server_request(&metadata, server_a, 17, 1), now)
                .await
                .unwrap(),
        );
        let surviving = dispatch_permit(
            runtime
                .reserve_callback_ticket_at(server_request(&metadata, server_b, 17, 2), now)
                .await
                .unwrap(),
        );

        assert!(runtime.cancel_callback_ticket_at(cancelled, now).await);
        assert_eq!(
            runtime
                .mark_callback_ticket_dispatched_at(surviving, now)
                .await,
            Ed2kCallbackDispatchOutcome::Armed
        );
        let claim = runtime
            .lease_callback_tickets_at(hello(Some(server_b), 17, [0x55; 16]), now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claim.downloads, vec![download(&metadata, 2)]);
    }

    #[test]
    fn bounded_store_rejects_without_evicting_and_expiry_frees_capacity() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let server_a = "192.0.2.10:4661".parse().unwrap();
        let server_b = "192.0.2.20:4661".parse().unwrap();
        let mut store = CallbackTicketStore::new(1, 1);
        let mut first = server_request(&metadata, server_a, 17, 1);
        first.valid_for = Duration::from_secs(1);
        store.reserve(first, now).unwrap();
        assert_eq!(
            store.reserve(server_request(&metadata, server_b, 17, 2), now),
            Err(Ed2kCallbackTicketError::TicketCapacity)
        );
        assert!(
            store
                .reserve(
                    server_request(&metadata, server_b, 17, 2),
                    now + Duration::from_secs(1),
                )
                .is_ok()
        );
    }

    #[test]
    fn direct_udp_ticket_joins_a4af_only_on_the_same_route_and_peer_hash() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let source_a: SocketAddr = "192.0.2.1:4672".parse().unwrap();
        let source_b: SocketAddr = "192.0.2.1:4673".parse().unwrap();
        let mut store = CallbackTicketStore::default();

        assert!(matches!(
            store.reserve(direct_request(&metadata, source_a, [0x44; 16], 1), now),
            Ok(Ed2kCallbackReservation::Dispatch(_))
        ));
        assert!(matches!(
            store.reserve(direct_request(&metadata, source_a, [0x44; 16], 2), now),
            Ok(Ed2kCallbackReservation::Joined { .. })
        ));
        assert!(matches!(
            store.reserve(direct_request(&metadata, source_b, [0x44; 16], 3), now),
            Ok(Ed2kCallbackReservation::Dispatch(_))
        ));
        assert!(matches!(
            store.reserve(direct_request(&metadata, source_a, [0x55; 16], 4), now),
            Ok(Ed2kCallbackReservation::Dispatch(_))
        ));

        assert_eq!(store.tickets.len(), 3);
        assert_eq!(
            store.tickets[0].downloads,
            vec![download(&metadata, 1), download(&metadata, 2)]
        );
    }

    fn alternate_kad_requests(
        metadata: &emulebb_metadata::MetadataStore,
    ) -> [Ed2kCallbackTicketRequest; 2] {
        let peer = [0x44; 16];
        let direct = direct_request(metadata, "192.0.2.1:4672".parse().unwrap(), peer, 1);
        let mut via_buddy = direct.download.clone();
        via_buddy.source.ip = "198.51.100.4".to_string();
        via_buddy.source.tcp_port = 4663;
        via_buddy.source.connect_options = Some(0x07);
        let buddy = Ed2kCallbackTicketRequest::kad_buddy(
            [0x22; 16],
            Some("198.51.100.5:4673".parse().unwrap()),
            23,
            peer,
            Ipv4Addr::new(198, 51, 100, 4),
            4663,
            via_buddy,
            Duration::from_secs(45),
        )
        .unwrap();
        [direct, buddy]
    }

    #[test]
    fn kad_callback_at_a_shared_tcp_endpoint_requires_a_live_ticket_and_matching_hash() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let [direct, buddy] = alternate_kad_requests(&metadata);
        for (request, route) in [
            (direct, DownloadConnectionRoute::DirectUdpCallback),
            (buddy, DownloadConnectionRoute::KadBuddyCallback),
        ] {
            let hash = request.peer.expected_user_hash.unwrap();
            let observed = Ed2kCallbackHelloIdentity {
                peer_ip: request.peer.source_ip,
                tcp_port: request.peer.source_tcp_port,
                ..hello(None, request.peer.client_id, hash)
            };
            let mut store = CallbackTicketStore::default();
            let arm = |store: &mut CallbackTicketStore| {
                let permit = dispatch_permit(store.reserve(request.clone(), now).unwrap());
                assert_eq!(
                    store.mark_dispatched(permit, now),
                    Ed2kCallbackDispatchOutcome::Armed
                );
            };
            arm(&mut store);
            for user_hash in [[0x45; 16], [0; 16]] {
                let wrong = Ed2kCallbackHelloIdentity {
                    user_hash,
                    ..observed
                };
                assert!(store.claim_session(wrong, now).unwrap().is_none());
            }
            let owner = store.claim_session(observed, now).unwrap().unwrap();
            assert_eq!(owner.route, route);
            let expected = (
                request.download.clone(),
                DownloadRouteSource::KadLowId(hash),
            );
            assert_eq!(store.session_current(&owner, now).unwrap(), Some(expected));
            store
                .acknowledge_session_download(&owner, &request.download, now)
                .unwrap();
            store.finish_session(&owner, now).unwrap();
            assert!(store.claim_session(observed, now).unwrap().is_none());

            arm(&mut store);
            let deadline = now + request.valid_for;
            assert!(store.claim_session(observed, deadline).unwrap().is_none());
        }
    }

    #[test]
    fn alternate_kad_routes_preserve_one_live_claim_and_its_original_deadline() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let [direct, buddy] = alternate_kad_requests(&metadata);
        for (first, second) in [(&direct, &buddy), (&buddy, &direct)] {
            let mut store = CallbackTicketStore::default();
            let permit = dispatch_permit(store.reserve(first.clone(), now).unwrap());
            let id = permit.ticket_id;
            let join = |store: &mut CallbackTicketStore, at: Instant| {
                assert_eq!(
                    store.reserve(second.clone(), at).unwrap(),
                    Ed2kCallbackReservation::Joined { ticket_id: id },
                    "an alternate must not dispatch behind a live owner"
                );
                assert_eq!(store.tickets.len(), 1);
                assert_eq!(store.tickets[0].route, first.route);
                assert_eq!(store.tickets[0].peer, first.peer);
                assert_eq!(
                    store.tickets[0].downloads.as_slice(),
                    std::slice::from_ref(&first.download)
                );
            };
            join(&mut store, now);
            assert!(store.begin_dispatch(&permit, now));
            let settled = now + Duration::from_secs(50);
            join(&mut store, settled);
            assert_eq!(
                store.mark_dispatched(permit, settled),
                Ed2kCallbackDispatchOutcome::Armed
            );
            let deadline = settled + first.valid_for;
            join(&mut store, deadline - Duration::from_millis(1));
            let next = dispatch_permit(store.reserve(second.clone(), deadline).unwrap());
            assert_ne!(next.ticket_id, id);
            assert_eq!(store.tickets.len(), 1);
            assert_eq!(store.tickets[0].route, second.route);
            assert_eq!(
                store.tickets[0].downloads.as_slice(),
                std::slice::from_ref(&second.download)
            );
        }
    }

    #[test]
    fn alternate_kad_routes_respect_leases_and_leave_unrelated_requests_alone() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let [direct, buddy] = alternate_kad_requests(&metadata);
        let mut store = CallbackTicketStore::default();
        let first = dispatch_permit(store.reserve(direct, now).unwrap());
        assert!(
            store
                .lease(hello(None, 17, [0x45; 16]), now)
                .unwrap()
                .is_none()
        );
        let lease = store
            .lease(hello(None, 17, [0x44; 16]), now)
            .unwrap()
            .unwrap();
        assert_eq!(
            store.reserve(buddy.clone(), now).unwrap(),
            Ed2kCallbackReservation::Joined {
                ticket_id: first.ticket_id
            }
        );
        store.release(&lease.token, now).unwrap();
        let mut next_file = buddy.clone();
        next_file.download = download(&metadata, 2);
        let independent = dispatch_permit(store.reserve(next_file, now).unwrap());
        assert!(store.cancel(independent, now));
        let mut other_peer = buddy.clone();
        other_peer.peer.expected_user_hash = Some([0x45; 16]);
        let other = dispatch_permit(store.reserve(other_peer, now).unwrap());
        assert!(store.cancel(other, now));
        assert!(store.cancel(first, now));
        let _fallback = dispatch_permit(store.reserve(buddy, now).unwrap());
    }

    #[tokio::test]
    async fn alternate_kad_routes_end_pending_ownership_without_crossing_preparations() {
        let runtime =
            Ed2kTransferRuntime::load_or_create(&unique_test_dir("alternate-kad-owners")).unwrap();
        let [mut direct, mut buddy] = alternate_kad_requests(&runtime.metadata);
        let token = direct.download.job_token;
        let hash = direct.download.file_hash;
        let pending = || runtime.pending_direct_callback_hashes(token, hash);
        let first = dispatch_permit(
            runtime
                .reserve_callback_ticket(direct.clone())
                .await
                .unwrap(),
        );
        assert_eq!(pending(), HashSet::from([[0x44; 16]]));
        assert!(
            runtime
                .pending_direct_callback_hashes(token, download(&runtime.metadata, 2).file_hash)
                .is_empty()
        );
        assert!(runtime.cancel_callback_ticket(first).await);
        assert!(pending().is_empty());

        let first = runtime
            .prepare_callback_download(direct.download, direct.valid_for)
            .unwrap();
        direct.download = first.download().clone();
        let permit = dispatch_permit(runtime.reserve_callback_ticket(direct).await.unwrap());
        let guard = runtime.begin_callback_ticket_dispatch(permit).unwrap();
        assert_eq!(guard.mark_dispatched(), Ed2kCallbackDispatchOutcome::Armed);
        assert!(pending().is_empty());
        drop(first);
        let next = runtime
            .prepare_callback_download(buddy.download, buddy.valid_for)
            .unwrap();
        buddy.download = next.download().clone();
        let permit = dispatch_permit(runtime.reserve_callback_ticket(buddy).await.unwrap());
        assert!(runtime.cancel_callback_ticket(permit).await);
    }

    #[test]
    fn a_return_between_validation_and_upload_admission_cannot_lose_the_download() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let server = "192.0.2.10:4661".parse().unwrap();
        let hash = [0x55; 16];
        let now = Instant::now();
        let mut store = CallbackTicketStore::default();
        let mut request = server_request(&metadata, server, 17, 1);
        request.peer.expected_user_hash = Some(hash);
        let permit = dispatch_permit(store.reserve(request, now).unwrap());
        let receipt = permit.server_receipt().unwrap();
        let deadline = permit.expires_at();
        assert!(store.begin_dispatch(&permit, now));
        store.observe_server_hello(hello(Some(server), 17, [0x33; 16]), now);
        assert!(!receipt.peer_returned());
        let peer = hello(Some(server), 17, hash);
        store.observe_server_hello(peer, now);
        assert!(receipt.peer_returned());
        // The writer has proven the TCP request unnecessary before the
        // listener has decided which direction will own this socket.
        assert!(!store.cancel(permit, now));
        assert_eq!(store.tickets[0].state, CallbackTicketState::Reserved);
        assert_eq!(store.tickets[0].expires_at, deadline);
        let work = store.lease(peer, now).unwrap().unwrap();
        assert_eq!(work.downloads.len(), 1);
        store.release(&work.token, now).unwrap();
        store.reap(deadline);
        assert!(store.tickets.is_empty());
        assert!(!receipt.expired_without_peer(4662, Some(hash)));
    }

    #[test]
    fn server_expiry_receipt_requires_an_unanswered_armed_dispatch() {
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum End {
            Silent,
            EarlyHello,
            LateHello,
            Cancelled,
            Refused,
            Retired,
            Unsent,
        }
        use End::*;
        for end in [
            Silent, EarlyHello, LateHello, Cancelled, Refused, Retired, Unsent,
        ] {
            let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
            let mut store = CallbackTicketStore::default();
            let reserve = |store: &mut CallbackTicketStore, hash| {
                store
                    .reserve(server_request(&metadata, server, 17, hash), now)
                    .unwrap()
            };
            let permit = dispatch_permit(reserve(&mut store, 1));
            let ticket = permit.ticket_id;
            let observation = permit.server_receipt().unwrap();
            assert_eq!(
                reserve(&mut store, 2),
                Ed2kCallbackReservation::Joined { ticket_id: ticket }
            );
            let returned = |store: &mut CallbackTicketStore, at| {
                let claim = store
                    .lease(hello(Some(server), 17, [0x55; 16]), at)
                    .unwrap()
                    .unwrap();
                assert_eq!(claim.downloads.len(), 2);
                store.release(&claim.token, at).unwrap();
            };
            if end != Unsent {
                assert!(store.begin_dispatch(&permit, now));
                if end == EarlyHello {
                    returned(&mut store, now);
                }
                if end == Cancelled {
                    assert!(store.cancel(permit, now));
                } else {
                    let settled = now + Duration::from_secs(2);
                    assert_eq!(
                        store.mark_dispatched(permit, settled),
                        Ed2kCallbackDispatchOutcome::Armed
                    );
                    match end {
                        LateHello => returned(&mut store, settled),
                        Refused => assert!(store.refuse_server_callback(ticket, settled).is_some()),
                        Retired => store.tickets.clear(),
                        _ => {}
                    }
                }
            }
            store.reap(now + Duration::from_secs(46));
            assert!(!observation.expired_without_peer(4662, None));
            store.reap(now + Duration::from_secs(47));
            assert!(store.tickets.is_empty());
            assert_eq!(
                observation.expired_without_peer(4662, None),
                end == Silent,
                "{end:?}"
            );
            assert!(!observation.expired_without_peer(4662, Some([0x55; 16])));
            assert!(!observation.expired_without_peer(4663, None));
            assert_eq!(
                observation.peer_returned(),
                matches!(end, EarlyHello | LateHello)
            );
        }
    }

    #[test]
    fn dispatching_ticket_survives_its_queue_deadline_then_arms_from_settlement_time() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let mut store = CallbackTicketStore::default();
        let permit = dispatch_permit(
            store
                .reserve(server_request(&metadata, server, 17, 1), now)
                .unwrap(),
        );
        assert_eq!(permit.expires_at(), now + Duration::from_secs(45));
        assert!(store.begin_dispatch(&permit, now));

        let settled_at = now + Duration::from_secs(60);
        store.reap(settled_at);
        assert_eq!(store.tickets[0].state, CallbackTicketState::Dispatching);
        assert_eq!(
            store.mark_dispatched(permit, settled_at),
            Ed2kCallbackDispatchOutcome::Armed
        );
        store.reap(settled_at + Duration::from_secs(44));
        assert_eq!(store.tickets.len(), 1);
        store.reap(settled_at + Duration::from_secs(45));
        assert!(store.tickets.is_empty());
    }

    #[tokio::test]
    async fn dropped_dispatch_guard_conservatively_arms_the_reservation() {
        let runtime = Ed2kTransferRuntime::load_or_create(&unique_test_dir(
            "ed2k-callback-ticket-dispatch-guard-drop",
        ))
        .unwrap();
        let metadata = runtime.metadata.clone();
        let server = "192.0.2.10:4661".parse().unwrap();
        let permit = dispatch_permit(
            runtime
                .reserve_callback_ticket(server_request(&metadata, server, 17, 1))
                .await
                .unwrap(),
        );
        let guard = runtime.begin_callback_ticket_dispatch(permit).unwrap();
        drop(guard);

        let claim = runtime
            .lease_callback_tickets(hello(Some(server), 17, [0x55; 16]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(claim.downloads, vec![download(&metadata, 1)]);
    }

    #[tokio::test]
    async fn released_claim_rearms_but_committed_claim_is_consumed() {
        let runtime = Ed2kTransferRuntime::load_or_create(&unique_test_dir(
            "ed2k-callback-ticket-settlement",
        ))
        .unwrap();
        let metadata = runtime.metadata.clone();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        runtime
            .reserve_callback_ticket_at(server_request(&metadata, server, 17, 1), now)
            .await
            .unwrap();
        let observed = hello(Some(server), 17, [0x55; 16]);
        let first = runtime
            .lease_callback_tickets_at(observed, now)
            .await
            .unwrap()
            .unwrap();
        assert!(
            runtime
                .release_callback_claim_at(&first.token, now)
                .await
                .is_ok()
        );
        let second = runtime
            .lease_callback_tickets_at(observed, now)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(first.token.generation, second.token.generation);
        assert!(
            runtime
                .commit_callback_claim_at(&second.token, now)
                .await
                .is_ok()
        );
        assert!(
            runtime
                .lease_callback_tickets_at(observed, now)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn expired_lease_rearms_with_a_new_generation_and_rejects_the_stale_token() {
        let runtime = Ed2kTransferRuntime::load_or_create(&unique_test_dir(
            "ed2k-callback-ticket-stale-lease",
        ))
        .unwrap();
        let metadata = runtime.metadata.clone();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        runtime
            .reserve_callback_ticket_at(server_request(&metadata, server, 17, 1), now)
            .await
            .unwrap();
        let observed = hello(Some(server), 17, [0x55; 16]);
        let stale = runtime
            .lease_callback_tickets_at(observed, now)
            .await
            .unwrap()
            .unwrap();
        let replacement = runtime
            .lease_callback_tickets_at(observed, now + CALLBACK_CLAIM_LEASE)
            .await
            .unwrap()
            .unwrap();

        assert_ne!(stale.token.generation, replacement.token.generation);
        assert_eq!(
            runtime
                .commit_callback_claim_at(&stale.token, now + CALLBACK_CLAIM_LEASE)
                .await,
            Err(Ed2kCallbackClaimError::StaleClaim)
        );
        assert!(
            runtime
                .commit_callback_claim_at(&replacement.token, now + CALLBACK_CLAIM_LEASE)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn cancellation_cannot_invalidate_a_fast_inbound_claim() {
        let runtime = Ed2kTransferRuntime::load_or_create(&unique_test_dir(
            "ed2k-callback-ticket-cancel-race",
        ))
        .unwrap();
        let metadata = runtime.metadata.clone();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let permit = dispatch_permit(
            runtime
                .reserve_callback_ticket_at(server_request(&metadata, server, 17, 1), now)
                .await
                .unwrap(),
        );
        let claim = runtime
            .lease_callback_tickets_at(hello(Some(server), 17, [0x55; 16]), now)
            .await
            .unwrap()
            .unwrap();

        assert!(!runtime.cancel_callback_ticket_at(permit, now).await);
        assert!(
            runtime
                .commit_callback_claim_at(&claim.token, now)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn released_reserved_claim_restores_the_dispatch_permit() {
        let runtime = Ed2kTransferRuntime::load_or_create(&unique_test_dir(
            "ed2k-callback-ticket-release-reserved",
        ))
        .unwrap();
        let metadata = runtime.metadata.clone();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let permit = dispatch_permit(
            runtime
                .reserve_callback_ticket_at(server_request(&metadata, server, 17, 1), now)
                .await
                .unwrap(),
        );
        let claim = runtime
            .lease_callback_tickets_at(hello(Some(server), 17, [0x55; 16]), now)
            .await
            .unwrap()
            .unwrap();

        runtime
            .release_callback_claim_at(&claim.token, now)
            .await
            .unwrap();
        assert!(runtime.cancel_callback_ticket_at(permit, now).await);
    }

    #[tokio::test]
    async fn successful_dispatch_during_a_fast_lease_restores_armed_state() {
        let runtime =
            Ed2kTransferRuntime::load_or_create(&unique_test_dir("ed2k-callback-ticket-fast-arm"))
                .unwrap();
        let metadata = runtime.metadata.clone();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let permit = dispatch_permit(
            runtime
                .reserve_callback_ticket_at(server_request(&metadata, server, 17, 1), now)
                .await
                .unwrap(),
        );
        let claim = runtime
            .lease_callback_tickets_at(hello(Some(server), 17, [0x55; 16]), now)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(
            runtime
                .mark_callback_ticket_dispatched_at(permit, now)
                .await,
            Ed2kCallbackDispatchOutcome::Armed
        );
        runtime
            .release_callback_claim_at(&claim.token, now)
            .await
            .unwrap();
        assert_eq!(
            runtime.callback_tickets.lock().unwrap().tickets[0].state,
            CallbackTicketState::Armed
        );
    }

    #[tokio::test]
    async fn expired_reserved_lease_restores_the_dispatch_permit() {
        let runtime = Ed2kTransferRuntime::load_or_create(&unique_test_dir(
            "ed2k-callback-ticket-expired-reserved",
        ))
        .unwrap();
        let metadata = runtime.metadata.clone();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let permit = dispatch_permit(
            runtime
                .reserve_callback_ticket_at(server_request(&metadata, server, 17, 1), now)
                .await
                .unwrap(),
        );
        let claim = runtime
            .lease_callback_tickets_at(hello(Some(server), 17, [0x55; 16]), now)
            .await
            .unwrap()
            .unwrap();

        assert!(
            runtime
                .cancel_callback_ticket_at(permit, now + CALLBACK_CLAIM_LEASE)
                .await
        );
        assert_eq!(
            runtime
                .commit_callback_claim_at(&claim.token, now + CALLBACK_CLAIM_LEASE)
                .await,
            Err(Ed2kCallbackClaimError::StaleClaim)
        );
    }

    #[tokio::test]
    async fn releasing_after_original_expiry_removes_the_ticket() {
        let runtime = Ed2kTransferRuntime::load_or_create(&unique_test_dir(
            "ed2k-callback-ticket-release-expired",
        ))
        .unwrap();
        let metadata = runtime.metadata.clone();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let mut request = server_request(&metadata, server, 17, 1);
        request.valid_for = Duration::from_secs(1);
        runtime
            .reserve_callback_ticket_at(request, now)
            .await
            .unwrap();
        let observed = hello(Some(server), 17, [0x55; 16]);
        let claim = runtime
            .lease_callback_tickets_at(observed, now)
            .await
            .unwrap()
            .unwrap();

        assert!(
            runtime
                .release_callback_claim_at(&claim.token, now + Duration::from_secs(1))
                .await
                .is_ok()
        );
        assert!(
            runtime
                .lease_callback_tickets_at(observed, now + Duration::from_secs(1))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn dropped_session_claim_rearms_only_unacknowledged_a4af_work() {
        let runtime = Ed2kTransferRuntime::load_or_create(&unique_test_dir(
            "ed2k-callback-session-drop-a4af",
        ))
        .unwrap();
        let metadata = runtime.metadata.clone();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let permit = dispatch_permit(
            runtime
                .reserve_callback_ticket_at(server_request(&metadata, server, 17, 1), now)
                .await
                .unwrap(),
        );
        assert!(matches!(
            runtime
                .reserve_callback_ticket_at(server_request(&metadata, server, 17, 2), now)
                .await
                .unwrap(),
            Ed2kCallbackReservation::Joined { .. }
        ));
        assert_eq!(
            runtime
                .mark_callback_ticket_dispatched_at(permit, now)
                .await,
            Ed2kCallbackDispatchOutcome::Armed
        );

        let mut claim = runtime
            .claim_callback_session_at(hello(Some(server), 17, [0x55; 16]), now)
            .unwrap()
            .unwrap();
        let key = DownloadRouteSource::ServerLowId {
            server,
            client_id: 17,
        };
        assert_eq!(
            claim.connection_route(),
            DownloadConnectionRoute::ServerCallback
        );
        assert_eq!(
            claim.current().unwrap(),
            Some((download(&metadata, 1), key))
        );
        claim.acknowledge_download(&download(&metadata, 1)).unwrap();
        assert_eq!(
            claim.current().unwrap(),
            Some((download(&metadata, 2), key))
        );
        assert_eq!(
            claim.connection_route(),
            DownloadConnectionRoute::ServerCallback
        );
        drop(claim);

        let tickets = runtime.callback_tickets.lock().unwrap();
        assert_eq!(tickets.tickets.len(), 1);
        assert_eq!(tickets.tickets[0].state, CallbackTicketState::NeedsDispatch);
        assert_eq!(tickets.tickets[0].downloads, vec![download(&metadata, 2)]);
    }

    #[test]
    fn session_owned_work_cannot_be_reaped_or_reclaimed_after_the_short_lease() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let observed = hello(Some(server), 17, [0x55; 16]);
        let mut store = CallbackTicketStore::default();
        store
            .reserve(server_request(&metadata, server, 17, 1), now)
            .unwrap();
        let token = store.claim_session(observed, now).unwrap().unwrap();

        assert!(
            store
                .lease(observed, now + CALLBACK_CLAIM_LEASE)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store
                .session_current(&token, now + CALLBACK_CLAIM_LEASE)
                .map(|work| work.map(|(download, _)| download)),
            Ok(Some(download(&metadata, 1)))
        );
    }

    #[test]
    fn acknowledging_a_duplicate_hash_consumes_every_selected_ticket_copy() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let server_a = "192.0.2.10:4661".parse().unwrap();
        let server_b = "192.0.2.20:4661".parse().unwrap();
        let mut first = server_request(&metadata, server_a, 17, 1);
        first.peer.expected_user_hash = Some([0x44; 16]);
        let mut second = server_request(&metadata, server_b, 23, 1);
        second.peer.expected_user_hash = Some([0x44; 16]);
        let mut store = CallbackTicketStore::default();
        store.reserve(first, now).unwrap();
        store.reserve(second, now).unwrap();

        let token = store
            .claim_session(hello(None, 999, [0x44; 16]), now)
            .unwrap()
            .unwrap();
        store
            .acknowledge_session_download(&token, &download(&metadata, 1), now)
            .unwrap();
        store.finish_session(&token, now).unwrap();
        assert!(store.tickets.is_empty());
    }

    #[test]
    fn callback_acknowledgment_preserves_a_replacement_execution() {
        for replace_job_id in [false, true] {
            let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
            let now = Instant::now();
            let server = "192.0.2.10:4661".parse().unwrap();
            let request = server_request(&metadata, server, 17, 1);
            let mut store = CallbackTicketStore::default();
            store.reserve(request.clone(), now).unwrap();
            let owner = store
                .claim_session(hello(Some(server), 17, [0x55; 16]), now)
                .unwrap()
                .unwrap();
            let (captured, _) = store.session_current(&owner, now).unwrap().unwrap();
            let mut replacement = request;
            if replace_job_id {
                replacement.download.job_token.job_id = emulebb_metadata::JobId::new(99).unwrap();
            } else {
                replacement.download.job_token.generation += 1;
            }
            let expected = replacement.download.clone();
            assert!(matches!(
                store.reserve(replacement, now).unwrap(),
                Ed2kCallbackReservation::Joined { .. }
            ));
            store
                .acknowledge_session_download(&owner, &captured, now)
                .unwrap();
            assert_eq!(
                store
                    .session_current(&owner, now)
                    .unwrap()
                    .map(|(download, _)| download),
                Some(expected.clone())
            );
            store.finish_session(&owner, now).unwrap();
            assert_eq!(store.tickets[0].state, CallbackTicketState::NeedsDispatch);
            assert_eq!(store.tickets[0].downloads, [expected]);
        }
    }

    #[test]
    fn callback_acknowledgment_deduplicates_only_the_captured_execution_across_routes() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let mut first = server_request(&metadata, "192.0.2.10:4661".parse().unwrap(), 17, 1);
        let mut second = server_request(&metadata, "192.0.2.20:4661".parse().unwrap(), 23, 1);
        first.peer.expected_user_hash = Some([0x44; 16]);
        second.peer.expected_user_hash = Some([0x44; 16]);
        second.download.job_token.generation += 1;
        let expected = second.download.clone();
        let mut store = CallbackTicketStore::default();
        store.reserve(first, now).unwrap();
        store.reserve(second, now).unwrap();
        let owner = store
            .claim_session(hello(None, 999, [0x44; 16]), now)
            .unwrap()
            .unwrap();
        let (captured, _) = store.session_current(&owner, now).unwrap().unwrap();
        store
            .acknowledge_session_download(&owner, &captured, now)
            .unwrap();
        assert_eq!(
            store
                .session_current(&owner, now)
                .unwrap()
                .map(|(download, _)| download),
            Some(expected.clone())
        );
        store
            .acknowledge_session_download(&owner, &captured, now)
            .unwrap();
        assert_eq!(
            store
                .session_current(&owner, now)
                .unwrap()
                .map(|(download, _)| download),
            Some(expected.clone())
        );
        store.finish_session(&owner, now).unwrap();
        assert_eq!(store.tickets.len(), 1);
        assert_eq!(store.tickets[0].downloads, [expected]);
        assert_eq!(store.tickets[0].state, CallbackTicketState::NeedsDispatch);
    }

    #[test]
    fn work_joined_during_a_session_is_returned_for_fresh_dispatch() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let observed = hello(Some(server), 17, [0x55; 16]);
        let mut store = CallbackTicketStore::default();
        store
            .reserve(server_request(&metadata, server, 17, 1), now)
            .unwrap();
        let token = store.claim_session(observed, now).unwrap().unwrap();
        store
            .acknowledge_session_download(&token, &download(&metadata, 1), now)
            .unwrap();

        assert!(matches!(
            store.reserve(server_request(&metadata, server, 17, 2), now),
            Ok(Ed2kCallbackReservation::Joined { .. })
        ));
        assert_eq!(
            store
                .session_current(&token, now)
                .map(|work| work.map(|(download, _)| download)),
            Ok(Some(download(&metadata, 2)))
        );
        store.finish_session(&token, now).unwrap();
        let previous_ticket_id = store.tickets[0].id;
        assert_eq!(store.tickets[0].state, CallbackTicketState::NeedsDispatch);
        let permit = dispatch_permit(
            store
                .reserve(
                    server_request(&metadata, server, 17, 2),
                    now + Duration::from_secs(1),
                )
                .unwrap(),
        );
        assert_ne!(permit.ticket_id, previous_ticket_id);
    }

    #[test]
    fn residual_server_redispatch_tracks_the_peers_new_low_id_and_port() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let hash = [0x55; 16];
        let mut store = CallbackTicketStore::default();
        let old = dispatch_permit(
            store
                .reserve(server_request(&metadata, server, 17, 1), now)
                .unwrap(),
        );
        let owner = store
            .claim_session(hello(Some(server), 17, hash), now)
            .unwrap()
            .unwrap();
        store.finish_session(&owner, now).unwrap();
        assert!(old.server_receipt().unwrap().peer_returned());

        let mut next = server_request(&metadata, server, 21, 2);
        next.peer.expected_user_hash = Some(hash);
        next.peer.source_tcp_port = 5662;
        let fresh = dispatch_permit(store.reserve(next, now).unwrap());
        assert!(store.begin_dispatch(&fresh, now));
        assert_eq!(store.tickets.len(), 1);
        let ticket = &store.tickets[0];
        assert_eq!(ticket.id, fresh.ticket_id);
        assert_ne!(ticket.id, old.ticket_id);
        assert_eq!(ticket.peer.client_id, 21);
        assert_eq!(ticket.peer.source_tcp_port, 5662);
        assert_eq!(ticket.peer.expected_user_hash, Some(hash));
        assert_eq!(ticket.downloads.len(), 2);
        let receipt = fresh.server_receipt().unwrap();
        assert_eq!(
            store.mark_dispatched(fresh, now),
            Ed2kCallbackDispatchOutcome::Armed
        );
        store.reap(now + Duration::from_secs(45));
        assert!(receipt.expired_without_peer(5662, Some(hash)));
        assert!(!receipt.expired_without_peer(4662, Some(hash)));
    }

    #[test]
    fn stale_permits_cannot_mutate_a_fresh_redispatch_epoch() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let observed = hello(Some(server), 17, [0x55; 16]);

        let mut mark_store = CallbackTicketStore::default();
        let stale_mark = dispatch_permit(
            mark_store
                .reserve(server_request(&metadata, server, 17, 1), now)
                .unwrap(),
        );
        let owner = mark_store.claim_session(observed, now).unwrap().unwrap();
        mark_store.finish_session(&owner, now).unwrap();
        let fresh_mark = dispatch_permit(
            mark_store
                .reserve(server_request(&metadata, server, 17, 1), now)
                .unwrap(),
        );
        assert_ne!(stale_mark.ticket_id, fresh_mark.ticket_id);
        assert_eq!(
            mark_store.mark_dispatched(stale_mark, now),
            Ed2kCallbackDispatchOutcome::Settled
        );
        assert_eq!(
            mark_store.mark_dispatched(fresh_mark, now),
            Ed2kCallbackDispatchOutcome::Armed
        );

        let mut cancel_store = CallbackTicketStore::default();
        let stale_cancel = dispatch_permit(
            cancel_store
                .reserve(server_request(&metadata, server, 17, 1), now)
                .unwrap(),
        );
        let owner = cancel_store.claim_session(observed, now).unwrap().unwrap();
        cancel_store.finish_session(&owner, now).unwrap();
        let fresh_cancel = dispatch_permit(
            cancel_store
                .reserve(server_request(&metadata, server, 17, 1), now)
                .unwrap(),
        );
        assert_ne!(stale_cancel.ticket_id, fresh_cancel.ticket_id);
        assert!(!cancel_store.cancel(stale_cancel, now));
        assert!(cancel_store.cancel(fresh_cancel, now));
    }

    #[test]
    fn cancelled_residual_dispatch_preserves_the_complete_retry_set() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let observed = hello(Some(server), 17, [0x55; 16]);
        let mut store = CallbackTicketStore::default();
        store
            .reserve(server_request(&metadata, server, 17, 1), now)
            .unwrap();
        store
            .reserve(server_request(&metadata, server, 17, 2), now)
            .unwrap();
        let owner = store.claim_session(observed, now).unwrap().unwrap();
        store
            .acknowledge_session_download(&owner, &download(&metadata, 1), now)
            .unwrap();
        store.finish_session(&owner, now).unwrap();

        let failed = dispatch_permit(
            store
                .reserve(server_request(&metadata, server, 17, 2), now)
                .unwrap(),
        );
        assert!(store.cancel(failed, now));
        assert_eq!(store.tickets.len(), 1);
        assert_eq!(store.tickets[0].state, CallbackTicketState::NeedsDispatch);
        assert_eq!(store.tickets[0].downloads, vec![download(&metadata, 2)]);

        assert!(matches!(
            store.reserve(server_request(&metadata, server, 17, 2), now),
            Ok(Ed2kCallbackReservation::Dispatch(_))
        ));
    }

    #[test]
    fn same_hash_work_from_another_route_joins_the_active_peer_session() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let user_hash = [0x44; 16];
        let mut first = server_request(&metadata, server, 17, 1);
        first.peer.expected_user_hash = Some(user_hash);
        let mut store = CallbackTicketStore::default();
        store.reserve(first, now).unwrap();
        let owner = store
            .claim_session(hello(None, 999, user_hash), now)
            .unwrap()
            .unwrap();

        let joined = Ed2kCallbackTicketRequest::kad_buddy(
            [0x22; 16],
            None,
            23,
            user_hash,
            Ipv4Addr::new(192, 0, 2, 1),
            4662,
            download(&metadata, 2),
            Duration::from_secs(45),
        )
        .unwrap();
        assert!(matches!(
            store.reserve(joined, now),
            Ok(Ed2kCallbackReservation::Joined { .. })
        ));
        assert_eq!(
            store
                .session_current(&owner, now)
                .map(|work| work.map(|(download, _)| download)),
            Ok(Some(download(&metadata, 1)))
        );
        store
            .acknowledge_session_download(&owner, &download(&metadata, 1), now)
            .unwrap();
        assert_eq!(
            store
                .session_current(&owner, now)
                .map(|work| work.map(|(download, _)| download)),
            Ok(Some(download(&metadata, 2)))
        );
        store.finish_session(&owner, now).unwrap();

        assert_eq!(store.tickets.len(), 1);
        assert!(matches!(
            store.tickets[0].route,
            Ed2kCallbackRoute::KadBuddy { .. }
        ));
        assert_eq!(store.tickets[0].state, CallbackTicketState::NeedsDispatch);
        assert_eq!(store.tickets[0].downloads, vec![download(&metadata, 2)]);
    }

    #[test]
    fn same_route_join_cannot_bypass_the_live_session_file_bound() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let user_hash = [0x44; 16];
        let mut store = CallbackTicketStore::default();
        for index in 0..128u16 {
            let mut request = server_request(&metadata, server, 17, 1);
            request.peer.expected_user_hash = Some(user_hash);
            request.download = indexed_download(&metadata, index);
            store.reserve(request, now).unwrap();
        }
        for index in 128..256u16 {
            let request = Ed2kCallbackTicketRequest::kad_buddy(
                [0x22; 16],
                None,
                23,
                user_hash,
                Ipv4Addr::new(192, 0, 2, 1),
                4662,
                indexed_download(&metadata, index),
                Duration::from_secs(45),
            )
            .unwrap();
            store.reserve(request, now).unwrap();
        }
        let owner = store
            .claim_session(hello(None, 999, user_hash), now)
            .unwrap()
            .unwrap();
        assert_eq!(
            store
                .tickets
                .iter()
                .filter(|ticket| matches!(ticket.state, CallbackTicketState::SessionOwned { .. }))
                .flat_map(|ticket| ticket.downloads.iter().map(|download| download.file_hash))
                .collect::<HashSet<_>>()
                .len(),
            CALLBACK_CLAIM_DOWNLOAD_CAPACITY
        );

        let mut overflow = server_request(&metadata, server, 17, 1);
        overflow.peer.expected_user_hash = Some(user_hash);
        overflow.download = indexed_download(&metadata, 256);
        assert!(matches!(
            store.reserve(overflow, now),
            Ok(Ed2kCallbackReservation::Dispatch(_))
        ));
        assert!(store.session_current(&owner, now).unwrap().is_some());
        assert_eq!(
            store
                .tickets
                .iter()
                .filter(|ticket| matches!(ticket.state, CallbackTicketState::SessionOwned { .. }))
                .flat_map(|ticket| ticket.downloads.iter().map(|download| download.file_hash))
                .collect::<HashSet<_>>()
                .len(),
            CALLBACK_CLAIM_DOWNLOAD_CAPACITY
        );
    }

    #[test]
    fn live_session_cannot_absorb_an_oversized_residual_ticket() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let user_hash = [0x44; 16];
        let mut store = CallbackTicketStore::default();
        for index in 0..200u16 {
            let mut request = server_request(&metadata, server, 17, 1);
            request.peer.expected_user_hash = Some(user_hash);
            request.download = indexed_download(&metadata, index);
            store.reserve(request, now).unwrap();
        }
        for index in 200..300u16 {
            let request = Ed2kCallbackTicketRequest::kad_buddy(
                [0x22; 16],
                None,
                23,
                user_hash,
                Ipv4Addr::new(192, 0, 2, 1),
                4662,
                indexed_download(&metadata, index),
                Duration::from_secs(45),
            )
            .unwrap();
            store.reserve(request, now).unwrap();
        }
        let residual_index = store
            .tickets
            .iter()
            .position(|ticket| matches!(ticket.route, Ed2kCallbackRoute::KadBuddy { .. }))
            .unwrap();
        store.tickets[residual_index].state = CallbackTicketState::NeedsDispatch;
        let owner = store
            .claim_session(hello(None, 999, user_hash), now)
            .unwrap()
            .unwrap();

        let retry = Ed2kCallbackTicketRequest::kad_buddy(
            [0x22; 16],
            None,
            23,
            user_hash,
            Ipv4Addr::new(192, 0, 2, 1),
            4662,
            indexed_download(&metadata, 200),
            Duration::from_secs(45),
        )
        .unwrap();
        assert!(matches!(
            store.reserve(retry, now),
            Ok(Ed2kCallbackReservation::Dispatch(_))
        ));
        assert_eq!(store.tickets[residual_index].downloads.len(), 100);
        assert_eq!(
            store.tickets[residual_index].state,
            CallbackTicketState::Reserved
        );
        assert_eq!(
            store
                .tickets
                .iter()
                .filter(|ticket| matches!(ticket.state, CallbackTicketState::SessionOwned { .. }))
                .flat_map(|ticket| ticket.downloads.iter().map(|download| download.file_hash))
                .collect::<HashSet<_>>()
                .len(),
            200
        );
        assert!(store.session_current(&owner, now).unwrap().is_some());
    }

    #[test]
    fn fallback_admission_pins_the_observed_hash_before_concurrent_joins() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let admitted_hash = [0x44; 16];
        let mut store = CallbackTicketStore::default();
        store
            .reserve(server_request(&metadata, server, 17, 1), now)
            .unwrap();
        let owner = store
            .claim_session(hello(Some(server), 17, admitted_hash), now)
            .unwrap()
            .unwrap();
        assert_eq!(
            store.tickets[0].peer.expected_user_hash,
            Some(admitted_hash)
        );

        let mut conflicting = server_request(&metadata, server, 17, 2);
        conflicting.peer.expected_user_hash = Some([0x45; 16]);
        assert!(matches!(
            store.reserve(conflicting, now),
            Ok(Ed2kCallbackReservation::Dispatch(_))
        ));
        assert_eq!(
            store
                .session_current(&owner, now)
                .map(|work| work.map(|(download, _)| download)),
            Ok(Some(download(&metadata, 1)))
        );
    }

    #[test]
    fn late_dispatch_mark_after_complete_session_is_explicitly_settled() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let observed = hello(Some(server), 17, [0x55; 16]);
        let mut store = CallbackTicketStore::default();
        let permit = dispatch_permit(
            store
                .reserve(server_request(&metadata, server, 17, 1), now)
                .unwrap(),
        );
        let owner = store.claim_session(observed, now).unwrap().unwrap();
        store
            .acknowledge_session_download(&owner, &download(&metadata, 1), now)
            .unwrap();
        store.finish_session(&owner, now).unwrap();

        assert_eq!(
            store.mark_dispatched(permit, now),
            Ed2kCallbackDispatchOutcome::Settled
        );
    }

    #[test]
    fn session_residuals_receive_a_fresh_bounded_redispatch_deadline() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let after_original_expiry = now + Duration::from_secs(2);
        let server = "192.0.2.10:4661".parse().unwrap();
        let observed = hello(Some(server), 17, [0x55; 16]);
        let mut first = server_request(&metadata, server, 17, 1);
        first.valid_for = Duration::from_secs(1);
        let mut store = CallbackTicketStore::default();
        store.reserve(first, now).unwrap();
        let owner = store.claim_session(observed, now).unwrap().unwrap();

        assert!(matches!(
            store.reserve(
                server_request(&metadata, server, 17, 2),
                after_original_expiry
            ),
            Ok(Ed2kCallbackReservation::Joined { .. })
        ));
        store
            .acknowledge_session_download(&owner, &download(&metadata, 1), after_original_expiry)
            .unwrap();
        store.finish_session(&owner, after_original_expiry).unwrap();

        assert_eq!(store.tickets.len(), 1);
        assert_eq!(store.tickets[0].downloads, vec![download(&metadata, 2)]);
        assert_eq!(store.tickets[0].state, CallbackTicketState::NeedsDispatch);
        assert_eq!(
            store.tickets[0].expires_at,
            after_original_expiry + Duration::from_secs(45)
        );
    }

    #[test]
    fn capacity_failure_does_not_partially_strengthen_ticket_identity() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let mut store = CallbackTicketStore::new(2, 1);
        store
            .reserve(server_request(&metadata, server, 17, 1), now)
            .unwrap();
        let original = store.tickets[0].clone();
        let mut rejected = server_request(&metadata, server, 17, 2);
        rejected.peer.expected_user_hash = Some([0x44; 16]);

        assert_eq!(
            store.reserve(rejected, now),
            Err(Ed2kCallbackTicketError::DownloadCapacity)
        );
        assert_eq!(store.tickets[0], original);
    }

    #[test]
    fn fast_dispatch_completion_is_recorded_while_the_session_owns_the_ticket() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let server = "192.0.2.10:4661".parse().unwrap();
        let mut store = CallbackTicketStore::default();
        let permit = dispatch_permit(
            store
                .reserve(server_request(&metadata, server, 17, 1), now)
                .unwrap(),
        );
        let token = store
            .claim_session(hello(Some(server), 17, [0x55; 16]), now)
            .unwrap()
            .unwrap();

        assert_eq!(
            store.mark_dispatched(permit, now),
            Ed2kCallbackDispatchOutcome::Armed
        );
        assert!(matches!(
            store.tickets[0].state,
            CallbackTicketState::SessionOwned {
                prior_state: CallbackTicketReadyState::Armed,
                ..
            }
        ));
        store.finish_session(&token, now).unwrap();
        assert_eq!(store.tickets[0].state, CallbackTicketState::NeedsDispatch);
    }

    #[test]
    fn ticket_constructors_reject_unclaimable_protocol_identity() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let server: SocketAddr = "192.0.2.10:4661".parse().unwrap();
        let normalized = Ed2kCallbackTicketRequest::server(
            server,
            17,
            Some([0; 16]),
            4662,
            download(&metadata, 1),
            Duration::from_secs(45),
        )
        .unwrap();
        assert_eq!(normalized.peer.expected_user_hash, None);
        assert!(matches!(
            Ed2kCallbackTicketRequest::server(
                server,
                17,
                None,
                0,
                download(&metadata, 1),
                Duration::from_secs(45),
            ),
            Err(Ed2kCallbackTicketError::ZeroTcpPort)
        ));
        assert!(matches!(
            Ed2kCallbackTicketRequest::server(
                server,
                17,
                None,
                4662,
                download(&metadata, 1),
                ED2K_CALLBACK_TICKET_MAX_LIFETIME + Duration::from_secs(1),
            ),
            Err(Ed2kCallbackTicketError::LifetimeTooLong)
        ));
        assert!(matches!(
            Ed2kCallbackTicketRequest::kad_buddy(
                [0; 16],
                None,
                17,
                [0x33; 16],
                Ipv4Addr::new(192, 0, 2, 1),
                4662,
                download(&metadata, 1),
                Duration::from_secs(45),
            ),
            Err(Ed2kCallbackTicketError::InvalidBuddyId)
        ));
        assert!(matches!(
            Ed2kCallbackTicketRequest::kad_buddy(
                [0x22; 16],
                None,
                17,
                [0; 16],
                Ipv4Addr::new(192, 0, 2, 1),
                4662,
                download(&metadata, 1),
                Duration::from_secs(45),
            ),
            Err(Ed2kCallbackTicketError::MissingUserHash)
        ));
        assert!(matches!(
            Ed2kCallbackTicketRequest::direct_udp(
                "[2001:db8::1]:4672".parse().unwrap(),
                17,
                [0x33; 16],
                4662,
                download(&metadata, 1),
                Duration::from_secs(45),
            ),
            Err(Ed2kCallbackTicketError::InvalidDirectEndpoint)
        ));
    }

    #[test]
    fn oversized_hash_first_work_is_split_across_bounded_claims() {
        let metadata = emulebb_metadata::MetadataStore::in_memory().unwrap();
        let now = Instant::now();
        let server_a: SocketAddr = "192.0.2.10:4661".parse().unwrap();
        let server_b: SocketAddr = "192.0.2.20:4661".parse().unwrap();
        let mut store = CallbackTicketStore::default();
        for index in 0..258u16 {
            let mut request = server_request(
                &metadata,
                if index < 129 { server_a } else { server_b },
                17,
                1,
            );
            request.peer.expected_user_hash = Some([0x44; 16]);
            let mut hash = [0; 16];
            hash[..2].copy_from_slice(&index.to_le_bytes());
            request.download.file_hash = emulebb_kad_proto::Ed2kHash::from_bytes(hash);
            store.reserve(request, now).unwrap();
        }

        let first = store
            .lease(hello(None, 999, [0x44; 16]), now)
            .unwrap()
            .unwrap();
        assert_eq!(first.downloads.len(), 129);
        store.commit(&first.token, now).unwrap();
        let second = store
            .lease(hello(None, 999, [0x44; 16]), now)
            .unwrap()
            .unwrap();
        assert_eq!(second.downloads.len(), 129);
    }
}
