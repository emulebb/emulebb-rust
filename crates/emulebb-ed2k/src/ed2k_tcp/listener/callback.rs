use std::{
    fmt,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use tokio::{
    sync::{Mutex, RwLock, mpsc},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use emulebb_kad_dht::DhtNode;

use crate::{
    PortTestRegistry,
    buddy_socket::BuddySocketRegistry,
    ed2k_server::Ed2kServerState,
    ed2k_transfer::{Ed2kPeerConnectionRegistry, Ed2kPeerEndpointGuard, Ed2kTransferRuntime},
    ipfilter::IpFilter,
    kad_firewall::KadFirewallState,
    reachability::ExternalReachability,
};

use super::super::callback_crypt::{Attempt, AuthorizedDial};
use super::super::peer_upload::ConnectedPeer;
use super::super::{Ed2kHelloIdentity, Ed2kPeerDownloadOutcome, Ed2kSecureIdent, Ed2kTransport};
use super::session::{Ed2kConnectionContext, Ed2kSessionSource, handle_connection};
use crate::ed2k_transfer::{DownloadRouteSource, Ed2kCallbackDownload};
use std::pin::Pin;

/// Pending callback requests and active callback sessions are both bounded.
/// A callback session can live as long as an ordinary peer connection, so an
/// unbounded spawn-per-packet design would let control-plane traffic exhaust the
/// process even though each individual dial has a timeout.
const CALLBACK_SESSION_CAPACITY: usize = 64;

/// Which ED2K control-plane route requested a callback connect-out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ed2kCallbackSessionOrigin {
    Server,
    Kad,
    DirectUdp,
}

impl Ed2kCallbackSessionOrigin {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Kad => "kad",
            Self::DirectUdp => "direct_udp",
        }
    }
}

/// One callback connect-out request. The peer hash and connect-options byte are
/// transport metadata supplied by the route that learned the endpoint; the
/// session still binds its live peer identity from HELLOANSWER.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ed2kCallbackSessionRequest {
    pub peer_addr: SocketAddr,
    pub expected_user_hash: Option<[u8; 16]>,
    pub peer_connect_options: Option<u8>,
    pub timeout: Duration,
    pub origin: Ed2kCallbackSessionOrigin,
}

/// Fail-fast callback-dispatch error. Callers must never wait on a full queue
/// while holding a server, buddy, or UDP control-plane handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ed2kCallbackDispatchError {
    Full,
    Unavailable,
}

impl fmt::Display for Ed2kCallbackDispatchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full => formatter.write_str("callback session queue is full"),
            Self::Unavailable => formatter.write_str("callback session supervisor is unavailable"),
        }
    }
}

impl std::error::Error for Ed2kCallbackDispatchError {}

#[derive(Debug)]
struct PendingCallback {
    request: Ed2kCallbackSessionRequest,
    _queued: Ed2kPeerEndpointGuard,
    attempt: Option<Attempt>,
}

type Observation = dyn Fn(
        Ed2kCallbackDownload,
        DownloadRouteSource,
        Ed2kPeerDownloadOutcome,
    ) -> Pin<Box<dyn Future<Output = ()> + Send>>
    + Send
    + Sync;

#[derive(Clone)]
struct DownloadObserver(Arc<Observation>);

impl fmt::Debug for DownloadObserver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DownloadObserver")
    }
}
#[derive(Debug)]
struct UploadOwner {
    runtime: std::sync::Weak<Ed2kTransferRuntime>,
    capacity: Arc<tokio::sync::Semaphore>,
}

/// A reverse upload already has an admission and a socket. Keep handoffs
/// independent of callback dial capacity, and bound queued plus active work.
struct UploadHandoff {
    peer: Box<ConnectedPeer>,
    permit: tokio::sync::OwnedSemaphorePermit,
}

/// Cloneable producer for the listener-owned callback-session supervisor.
#[derive(Debug, Clone)]
pub struct Ed2kCallbackSessionHandle {
    sender: mpsc::Sender<PendingCallback>,
    uploads: mpsc::Sender<UploadHandoff>,
    upload_owner: Arc<std::sync::OnceLock<UploadOwner>>,
    registry: Ed2kPeerConnectionRegistry,
    observer: Option<DownloadObserver>,
}

impl Ed2kCallbackSessionHandle {
    pub(in crate::ed2k_tcp) fn try_continue_upload(
        &self,
        peer: Box<ConnectedPeer>,
        runtime: &Ed2kTransferRuntime,
    ) -> Result<(), Box<ConnectedPeer>> {
        // WHY: channels can outlive the listener. A slot belongs only to
        // the transfer runtime which issued its handle.
        let Some(owner) = self.upload_owner.get() else {
            return Err(peer);
        };
        if owner
            .runtime
            .upgrade()
            .is_none_or(|active| !std::ptr::eq(active.as_ref(), runtime))
        {
            return Err(peer);
        }
        let Ok(permit) = Arc::clone(&owner.capacity).try_acquire_owned() else {
            return Err(peer);
        };
        self.uploads
            .try_send(UploadHandoff { peer, permit })
            .map_err(|error| error.into_inner().peer)
    }

    /// Settle negative evidence inline on the listener after ticket acknowledgement.
    /// No additional task or unbounded notification queue outlives the session.
    #[must_use]
    pub fn with_download_observer<F, Fut>(mut self, observer: F) -> Self
    where
        F: Fn(Ed2kCallbackDownload, DownloadRouteSource, Ed2kPeerDownloadOutcome) -> Fut
            + Send
            + Sync
            + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.observer = Some(DownloadObserver(Arc::new(
            move |download, route, outcome| Box::pin(observer(download, route, outcome)),
        )));
        self
    }

    pub(super) async fn observe_download(
        &self,
        download: Ed2kCallbackDownload,
        route: DownloadRouteSource,
        outcome: Ed2kPeerDownloadOutcome,
    ) {
        if let Some(observer) = &self.observer
            && matches!(
                outcome,
                Ed2kPeerDownloadOutcome::FileNotFound | Ed2kPeerDownloadOutcome::NoNeededParts
            )
        {
            (observer.0)(download, route, outcome).await;
        }
    }

    /// Include callbacks queued on this listener in Kad Buddy admission.
    #[must_use]
    pub fn track_endpoints(mut self, runtime: &Ed2kTransferRuntime) -> Self {
        self.registry = runtime.peer_registry();
        self
    }

    pub fn try_start(
        &self,
        request: Ed2kCallbackSessionRequest,
    ) -> Result<(), Ed2kCallbackDispatchError> {
        self.enqueue(request, None)
    }

    pub(in crate::ed2k_tcp) fn try_start_kad(
        &self,
        dial: AuthorizedDial,
    ) -> Result<(), Ed2kCallbackDispatchError> {
        let request = Ed2kCallbackSessionRequest {
            peer_addr: SocketAddr::V4(dial.key.endpoint),
            expected_user_hash: dial.identity.map(|id| id.hash),
            peer_connect_options: dial.identity.map(|id| id.options),
            timeout: super::super::ED2K_CONNECTION_IDLE_TIMEOUT,
            origin: Ed2kCallbackSessionOrigin::Kad,
        };
        self.enqueue(request, Some(dial.attempt))
    }

    fn enqueue(
        &self,
        request: Ed2kCallbackSessionRequest,
        attempt: Option<Attempt>,
    ) -> Result<(), Ed2kCallbackDispatchError> {
        let queued = self.registry.known_client(request.peer_addr);
        self.sender
            .try_send(PendingCallback {
                request,
                _queued: queued,
                attempt,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => Ed2kCallbackDispatchError::Full,
                mpsc::error::TrySendError::Closed(_) => Ed2kCallbackDispatchError::Unavailable,
            })
    }
}

/// Single consumer half transferred to the ED2K listener runtime.
#[derive(Debug)]
pub struct Ed2kCallbackSessionInbox {
    receiver: mpsc::Receiver<PendingCallback>,
    uploads: mpsc::Receiver<UploadHandoff>,
    upload_owner: Arc<std::sync::OnceLock<UploadOwner>>,
}

#[cfg(test)]
impl Ed2kCallbackSessionInbox {
    pub(in crate::ed2k_tcp) fn try_recv_for_test(
        &mut self,
    ) -> Result<Ed2kCallbackSessionRequest, mpsc::error::TryRecvError> {
        self.receiver.try_recv().map(|pending| pending.request)
    }
}

/// Create the process callback-session command channel.
#[must_use]
pub fn ed2k_callback_session_channel() -> (Ed2kCallbackSessionHandle, Ed2kCallbackSessionInbox) {
    callback_session_channel_with_capacity(CALLBACK_SESSION_CAPACITY)
}

fn callback_session_channel_with_capacity(
    capacity: usize,
) -> (Ed2kCallbackSessionHandle, Ed2kCallbackSessionInbox) {
    let (sender, receiver) = mpsc::channel(capacity);
    let (uploads, upload_inbox) = mpsc::channel(capacity);
    let upload_owner = Arc::new(std::sync::OnceLock::new());
    (
        Ed2kCallbackSessionHandle {
            sender,
            uploads,
            upload_owner: Arc::clone(&upload_owner),
            registry: Ed2kPeerConnectionRegistry::default(),
            observer: None,
        },
        Ed2kCallbackSessionInbox {
            receiver,
            uploads: upload_inbox,
            upload_owner,
        },
    )
}

/// Long-lived dependencies cloned into each adopted callback session.
#[derive(Clone)]
pub(in crate::ed2k_tcp) struct Ed2kCallbackSessionRuntime {
    pub dht: DhtNode,
    pub server_state: Arc<RwLock<Ed2kServerState>>,
    pub kad_firewall: Arc<Mutex<KadFirewallState>>,
    pub secure_ident: Arc<Ed2kSecureIdent>,
    pub transfer_runtime: Arc<Ed2kTransferRuntime>,
    /// Live shared IP filter, checked immediately before every callback dial.
    pub ip_filter: IpFilter,
    pub hello_identity: Ed2kHelloIdentity,
    pub reachability: ExternalReachability,
    pub buddy_registry: BuddySocketRegistry,
    pub port_test_registry: PortTestRegistry,
    pub callback_sessions: Ed2kCallbackSessionHandle,
    pub bind_ip: Ipv4Addr,
    pub egress_route: crate::networking::EgressRoute,
    pub cancel: CancellationToken,
}

/// Drain callback commands while keeping both queued and active work bounded.
pub(in crate::ed2k_tcp) async fn run_callback_session_supervisor(
    mut inbox: Ed2kCallbackSessionInbox,
    runtime: Ed2kCallbackSessionRuntime,
) {
    let mut sessions = JoinSet::new();
    let mut uploads = JoinSet::new();
    let capacity = inbox.uploads.max_capacity();
    let owner = inbox.upload_owner.get_or_init(|| UploadOwner {
        runtime: Arc::downgrade(&runtime.transfer_runtime),
        capacity: Arc::new(tokio::sync::Semaphore::new(capacity)),
    });
    let mut inbox_open = true;

    loop {
        tokio::select! {
            biased;
            () = runtime.cancel.cancelled() => break,
            Some(joined) = sessions.join_next(), if !sessions.is_empty() => {
                record_callback_result(joined);
            }
            Some(joined) = uploads.join_next(), if !uploads.is_empty() => {
                record_callback_result(joined);
            }
            Some(handoff) = inbox.uploads.recv() => {
                let runtime = runtime.clone();
                uploads.spawn(async move {
                    let UploadHandoff { peer, permit: _permit } = handoff;
                    let peer_addr = peer.dispatcher.peer_addr();
                    serve_peer(runtime, Ed2kSessionSource::ContinuedUpload(peer), peer_addr).await
                });
            }
            command = inbox.receiver.recv(),
                if inbox_open && sessions.len() < CALLBACK_SESSION_CAPACITY =>
            {
                match command {
                    Some(command) => {
                        sessions.spawn(serve_pending(runtime.clone(), command));
                    }
                    None => inbox_open = false,
                }
            }
        }

        if !inbox_open && sessions.is_empty() && uploads.is_empty() {
            return;
        }
    }

    inbox.receiver.close();
    owner.capacity.close();
    inbox.uploads.close();
    while let Some(mut handoff) = inbox.uploads.recv().await {
        handoff
            .peer
            .upload
            .retire_locally(&runtime.transfer_runtime)
            .await;
    }
    while let Some(joined) = uploads.join_next().await {
        record_callback_result(joined);
    }
    while let Some(joined) = sessions.join_next().await {
        record_callback_result(joined);
    }
}

fn record_callback_result(joined: Result<anyhow::Result<()>, tokio::task::JoinError>) {
    match joined {
        Ok(Ok(())) => {}
        Ok(Err(error)) => debug!("ED2K callback session ended with error: {error:#}"),
        Err(error) => debug!("ED2K callback session task failed: {error}"),
    }
}

async fn serve_pending(
    runtime: Ed2kCallbackSessionRuntime,
    command: PendingCallback,
) -> anyhow::Result<()> {
    let PendingCallback {
        request,
        _queued,
        attempt,
    } = command;
    let Some(attempt) = attempt else {
        return serve_callback_session(runtime, request, None).await;
    };
    tokio::select! {
        biased;
        () = attempt.retired() => Ok(()),
        result = serve_callback_session(runtime, request, Some(attempt.clone())) => result,
    }
}

async fn serve_callback_session(
    runtime: Ed2kCallbackSessionRuntime,
    request: Ed2kCallbackSessionRequest,
    attempt: Option<Attempt>,
) -> anyhow::Result<()> {
    // A replacement may be scheduled before the old task observes
    // cancellation. Release its transport and endpoint before starting
    // the upgraded attempt, even across executor threads.
    let _handoff = match &attempt {
        Some(attempt) => attempt.begin_dial().await,
        None => None,
    };
    // A queued request can outlive the file, a Kad restart or the
    // authorization that permitted a pending handshake.
    if let Some(attempt) = &attempt
        && (!attempt.pending()
            || !runtime.transfer_runtime.owns_file(&attempt.file).await
            || !attempt.pending()
            || !runtime.dht.is_running())
    {
        return Ok(());
    }
    if let Err(rejection) =
        callback_request_admission(&runtime.ip_filter, &runtime.transfer_runtime, &request)
    {
        debug!(
            "dropping ED2K {} callback before connect peer={} reason={}",
            request.origin.as_str(),
            request.peer_addr,
            rejection.as_str()
        );
        return Ok(());
    }
    let _endpoint = if attempt.is_some() {
        let Some(claim) = runtime
            .transfer_runtime
            .try_reserve_kad_callback(request.peer_addr)
        else {
            return Ok(());
        };
        claim
    } else {
        runtime
            .transfer_runtime
            .track_peer_endpoint(request.peer_addr)
    };
    let transport = tokio::select! {
        biased;
        () = runtime.cancel.cancelled() => return Ok(()),
        result = Ed2kTransport::connect_outgoing(
            "listener_callback",
            crate::networking::EgressBinding::new(runtime.bind_ip, runtime.egress_route.clone()),
            request.peer_addr,
            runtime.hello_identity.connect_options,
            request.expected_user_hash,
            request.peer_connect_options,
            request.timeout,
        ) => result?,
    };
    debug!(
        "ED2K {} callback connected peer={} transport={}",
        request.origin.as_str(),
        request.peer_addr,
        transport.mode.as_str()
    );

    serve_peer(
        runtime,
        Ed2kSessionSource::CallbackUpload {
            transport: Box::new(transport),
            expected_user_hash: request.expected_user_hash,
            attempt,
        },
        request.peer_addr,
    )
    .await
}

async fn serve_peer(
    runtime: Ed2kCallbackSessionRuntime,
    source: Ed2kSessionSource,
    peer_addr: SocketAddr,
) -> anyhow::Result<()> {
    handle_connection(
        source,
        peer_addr,
        Ed2kConnectionContext {
            dht: &runtime.dht,
            server_state: &runtime.server_state,
            kad_firewall: &runtime.kad_firewall,
            secure_ident: &runtime.secure_ident,
            transfer_runtime: &runtime.transfer_runtime,
            hello_identity: runtime.hello_identity.clone(),
            reachability: &runtime.reachability,
            buddy_registry: &runtime.buddy_registry,
            port_test_registry: &runtime.port_test_registry,
            callback_sessions: runtime.callback_sessions,
            cancel: &runtime.cancel,
        },
    )
    .await
}

/// Shared callback connect-out admission. All server, Kad, and direct-UDP
/// callback routes converge here immediately before opening a TCP socket, so a
/// dynamically reloaded IP filter or newly recorded client ban cannot be
/// bypassed by a request which was already queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallbackAdmissionRejection {
    NonIpv4,
    IpFiltered,
    ClientBanned,
}

impl CallbackAdmissionRejection {
    const fn as_str(self) -> &'static str {
        match self {
            Self::NonIpv4 => "non-IPv4 endpoint",
            Self::IpFiltered => "IP-filtered endpoint",
            Self::ClientBanned => "banned client identity",
        }
    }
}

fn callback_request_admission(
    ip_filter: &IpFilter,
    transfer_runtime: &Ed2kTransferRuntime,
    request: &Ed2kCallbackSessionRequest,
) -> Result<(), CallbackAdmissionRejection> {
    let SocketAddr::V4(peer_addr) = request.peer_addr else {
        return Err(CallbackAdmissionRejection::NonIpv4);
    };
    let peer_ip = *peer_addr.ip();
    if ip_filter.is_filtered(peer_ip) {
        return Err(CallbackAdmissionRejection::IpFiltered);
    }
    if transfer_runtime.is_client_banned(Some(peer_ip), request.expected_user_hash.as_ref()) {
        return Err(CallbackAdmissionRejection::ClientBanned);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use emulebb_kad_dht::DhtConfig;
    use tokio::net::TcpListener;

    fn transfer_runtime() -> (tempfile::TempDir, Ed2kTransferRuntime) {
        let root = tempfile::tempdir().unwrap();
        let runtime = Ed2kTransferRuntime::load_or_create(root.path()).unwrap();
        (root, runtime)
    }

    async fn session_runtime(
        ip_filter: IpFilter,
    ) -> (tempfile::TempDir, Ed2kCallbackSessionRuntime) {
        let root = tempfile::tempdir().unwrap();
        let transfer_runtime = Arc::new(Ed2kTransferRuntime::load_or_create(root.path()).unwrap());
        let dht = DhtNode::new(DhtConfig {
            bind_addr: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            ..DhtConfig::default()
        })
        .await
        .unwrap();
        let (callback_sessions, _callback_inbox) = ed2k_callback_session_channel();
        let runtime = Ed2kCallbackSessionRuntime {
            dht,
            server_state: Arc::new(RwLock::new(Ed2kServerState::default())),
            kad_firewall: Arc::new(Mutex::new(KadFirewallState::default())),
            secure_ident: Arc::new(Ed2kSecureIdent::generate().unwrap()),
            transfer_runtime,
            ip_filter,
            hello_identity: Ed2kHelloIdentity {
                advertisement: Default::default(),
                user_hash: [0x11; 16],
                client_id: 0,
                tcp_port: 4662,
                udp_port: 4672,
                server_ip: 0,
                server_port: 0,
                connect_options: 0,
                direct_udp_callback: false,
            },
            reachability: crate::reachability::ReachabilityRuntimeAuthority::new().reader(),
            buddy_registry: BuddySocketRegistry::new(),
            port_test_registry: PortTestRegistry::new(),
            callback_sessions,
            bind_ip: Ipv4Addr::LOCALHOST,
            egress_route: crate::networking::EgressRoute::StrictInterface,
            cancel: CancellationToken::new(),
        };
        (root, runtime)
    }

    fn request() -> Ed2kCallbackSessionRequest {
        Ed2kCallbackSessionRequest {
            peer_addr: "127.0.0.1:4662".parse().unwrap(),
            expected_user_hash: None,
            peer_connect_options: None,
            timeout: Duration::from_secs(1),
            origin: Ed2kCallbackSessionOrigin::Server,
        }
    }

    #[test]
    fn callback_session_handle_rejects_a_full_queue() {
        let (handle, _inbox) = callback_session_channel_with_capacity(1);
        handle.try_start(request()).unwrap();
        assert_eq!(
            handle.try_start(request()),
            Err(Ed2kCallbackDispatchError::Full)
        );
    }

    #[test]
    fn callback_session_handle_rejects_a_closed_queue() {
        let (handle, inbox) = callback_session_channel_with_capacity(1);
        drop(inbox);
        assert_eq!(
            handle.try_start(request()),
            Err(Ed2kCallbackDispatchError::Unavailable)
        );
    }

    #[test]
    fn callback_admission_rejects_filtered_endpoint_before_dial() {
        let (_root, runtime) = transfer_runtime();
        let filter = IpFilter::parse("127.0.0.1 - 127.0.0.1 , 100 , blocked", 127);

        assert_eq!(
            callback_request_admission(&filter, &runtime, &request()),
            Err(CallbackAdmissionRejection::IpFiltered)
        );
    }

    #[test]
    fn callback_admission_rejects_ip_or_hash_ban_before_dial() {
        let (_root, runtime) = transfer_runtime();
        let banned_ip = Ipv4Addr::new(198, 51, 100, 7);
        let banned_hash = [0xA5; 16];
        runtime.ban_client(Some(banned_ip), Some(banned_hash));

        let mut by_ip = request();
        by_ip.peer_addr = SocketAddr::from((banned_ip, 4662));
        assert_eq!(
            callback_request_admission(&IpFilter::default(), &runtime, &by_ip),
            Err(CallbackAdmissionRejection::ClientBanned)
        );

        let mut by_hash = request();
        by_hash.peer_addr = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 8), 4662));
        by_hash.expected_user_hash = Some(banned_hash);
        assert_eq!(
            callback_request_admission(&IpFilter::default(), &runtime, &by_hash),
            Err(CallbackAdmissionRejection::ClientBanned)
        );
    }

    #[test]
    fn callback_admission_accepts_unfiltered_unbanned_ipv4() {
        let (_root, runtime) = transfer_runtime();
        assert_eq!(
            callback_request_admission(&IpFilter::default(), &runtime, &request()),
            Ok(())
        );
    }

    #[test]
    fn bounded_queue_holds_only_accepted_callback_endpoints_until_release() {
        let (_root, runtime) = transfer_runtime();
        let (handle, inbox) = callback_session_channel_with_capacity(1);
        let handle = handle.track_endpoints(&runtime);
        let first = request().peer_addr;
        let mut second = request();
        second.peer_addr.set_port(first.port() + 1);
        let other = second.peer_addr;
        handle.try_start(request()).unwrap();
        assert_eq!(
            handle.try_start(second),
            Err(Ed2kCallbackDispatchError::Full)
        );
        assert!(runtime.try_reserve_inbound_buddy(first).is_none());
        assert!(runtime.try_reserve_kad_tcp_helper(first).is_some());
        assert!(runtime.try_reserve_inbound_buddy(other).is_some());
        drop(inbox);
        assert!(runtime.try_reserve_inbound_buddy(first).is_some());
    }
    #[tokio::test]
    async fn kad_callback_upgrade_waits_for_plain_transport_and_rejects_a_second_dial() {
        use crate::ed2k_tcp::{
            Ed2kTransportMode, OP_HELLO,
            callback_crypt::{BuddyCallbacks, Credentials, RequestKey},
        };
        use emulebb_kad_proto::Ed2kHash;

        let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = peer.local_addr().unwrap().port();
        let (_root, mut runtime) = session_runtime(IpFilter::default()).await;
        runtime.egress_route = crate::networking::EgressRoute::DirectSystemRoute;
        runtime.hello_identity.connect_options = 3;
        let file = Ed2kHash::from_bytes(*b"ABCDEFGHIJKLMNOP");
        let job = crate::ed2k_transfer::test_support::admit_download_job(
            &runtime.transfer_runtime,
            file,
            "offered".into(),
            1,
        );
        drop(runtime.transfer_runtime.ensure_job(&job).await.unwrap());
        let key = RequestKey::new(Ipv4Addr::LOCALHOST, port, file).unwrap();
        let fields = Credentials {
            hash: *b"0123456789ABCDEF",
            options: 7,
        };
        let generation = || runtime.dht.running_lease().unwrap();
        let mut requests = BuddyCallbacks::new(CancellationToken::new(), false, 3);
        let (handle, mut inbox) = ed2k_callback_session_channel();
        let mut prepare = |dial| {
            handle.try_start_kad(dial).unwrap();
            Box::pin(serve_pending(
                runtime.clone(),
                inbox.receiver.try_recv().unwrap(),
            ))
        };
        let peer = &peer;
        let receive = |mode| async move {
            let (stream, _) = peer.accept().await.unwrap();
            let mut socket = Ed2kTransport::accept(stream, Some(fields.hash))
                .await
                .unwrap();
            assert_eq!(socket.mode, mode);
            assert_eq!(
                socket.read_packet().await.unwrap().unwrap().opcode,
                OP_HELLO
            );
            socket
        };

        let mut plain = prepare(requests.callback(key, None, None, generation()).unwrap());
        let first = tokio::select! {
            result = &mut plain => panic!("first callback ended early: {result:?}"),
            socket = tokio::time::timeout(Duration::from_secs(3),receive(Ed2kTransportMode::Plaintext)) => socket.unwrap(),
        };
        let mut replacement = prepare(requests.companion(key, fields, generation()).unwrap());
        // Leave the old task unpolled even though it has been cancelled.
        // The supervisor may run the replacement on another thread first.
        tokio::select! {
            result = &mut replacement => panic!("lost the encrypted upgrade: {result:?}"),
            result = tokio::time::timeout(Duration::from_millis(120), peer.accept()) =>
                assert!(result.is_err(), "old callback still owned a live socket"),
        }
        plain.await.unwrap();
        drop(first);
        let _current = tokio::select! {
            result = &mut replacement => panic!("encrypted callback ended early: {result:?}"),
            socket = tokio::time::timeout(Duration::from_secs(3),receive(Ed2kTransportMode::Obfuscated)) => socket.unwrap(),
        };

        // A different admission surface has no shared companion cache.
        // It must still respect the active dial at this endpoint.
        let duplicate = prepare(AuthorizedDial {
            key,
            identity: Some(fields),
            attempt: Attempt::new(key.file, generation()),
        });
        tokio::time::timeout(Duration::from_secs(2), duplicate)
            .await
            .unwrap()
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), peer.accept())
                .await
                .is_err()
        );
        runtime.dht.set_running(false);
        replacement.await.unwrap();
        assert!(
            runtime
                .transfer_runtime
                .try_reserve_kad_tcp_helper(SocketAddr::V4(key.endpoint))
                .is_some()
        );
    }

    #[tokio::test]
    async fn kad_callback_fences_queued_and_inflight_dials_but_releases_verified_hello() {
        use crate::ed2k_tcp::{
            Ed2kTransportMode, OP_EDONKEYPROT, OP_EMULEPROT, OP_HELLO, OP_PUBLICIP_ANSWER,
            OP_PUBLICIP_REQ,
            callback_crypt::{Credentials, RequestKey},
            encode_hello_answer,
        };
        use emulebb_kad_proto::Ed2kHash;

        async fn request_echo(transport: &mut Ed2kTransport) {
            transport
                .write_all(&[OP_EMULEPROT, 1, 0, 0, 0, OP_PUBLICIP_REQ])
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(3), async {
                while let Some(packet) = transport.read_packet().await.unwrap() {
                    if (packet.protocol, packet.opcode) == (OP_EMULEPROT, OP_PUBLICIP_ANSWER) {
                        return;
                    }
                }
                panic!("established client connection closed early")
            })
            .await
            .unwrap();
        }

        let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target = peer.local_addr().unwrap();
        let (_root, mut runtime) = session_runtime(IpFilter::default()).await;
        runtime.egress_route = crate::networking::EgressRoute::DirectSystemRoute;
        runtime.hello_identity.connect_options = 3;
        let hash = [0x75; 16];
        let file = Ed2kHash::from_bytes(*b"ABCDEFGHIJKLMNOP");
        let key = RequestKey::new(Ipv4Addr::LOCALHOST, target.port(), file).unwrap();
        let (handle, mut inbox) = ed2k_callback_session_channel();
        let dht = runtime.dht.clone();
        let enqueue = || {
            handle
                .try_start_kad(AuthorizedDial {
                    key,
                    identity: Some(Credentials { hash, options: 7 }),
                    attempt: Attempt::new(key.file, dht.running_lease().unwrap()),
                })
                .unwrap();
        };
        let pause = || {
            dht.set_running(false);
            dht.set_running(true);
        };

        // A file withdrawn after enqueue no longer authorizes a dial.
        enqueue();
        serve_pending(runtime.clone(), inbox.receiver.try_recv().unwrap())
            .await
            .unwrap();
        let transfer = &runtime.transfer_runtime;
        let job = crate::ed2k_transfer::test_support::admit_download_job(
            transfer,
            file,
            "offered".into(),
            1,
        );
        drop(transfer.ensure_job(&job).await.unwrap());
        enqueue();
        pause();
        serve_pending(runtime.clone(), inbox.receiver.try_recv().unwrap())
            .await
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), peer.accept())
                .await
                .is_err()
        );

        for established in [false, true] {
            enqueue();
            let task = tokio::spawn(serve_pending(
                runtime.clone(),
                inbox.receiver.try_recv().unwrap(),
            ));
            let mut transport = tokio::time::timeout(Duration::from_secs(3), async {
                let (stream, _) = peer.accept().await.unwrap();
                let mut client = Ed2kTransport::accept(stream, Some(hash)).await.unwrap();
                assert_eq!(client.mode, Ed2kTransportMode::Obfuscated);
                let hello = client.read_packet().await.unwrap().unwrap();
                assert_eq!((hello.protocol, hello.opcode), (OP_EDONKEYPROT, OP_HELLO));
                client
            })
            .await
            .unwrap();
            if established {
                transport
                    .write_all(&encode_hello_answer(&Ed2kHelloIdentity {
                        user_hash: hash,
                        tcp_port: target.port(),
                        ..runtime.hello_identity.clone()
                    }))
                    .await
                    .unwrap();
                request_echo(&mut transport).await;
            }
            pause();
            if established {
                request_echo(&mut transport).await;
                runtime.cancel.cancel();
            }
            tokio::time::timeout(Duration::from_secs(3), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn revoked_supervisor_closes_connected_callback_and_denies_queued_work() {
        use tokio::io::AsyncReadExt;

        let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let (_root, mut runtime) = session_runtime(IpFilter::default()).await;
        runtime.egress_route = crate::networking::EgressRoute::DirectSystemRoute;
        let (handle, inbox) = ed2k_callback_session_channel();
        let handle = handle.track_endpoints(&runtime.transfer_runtime);
        let transfers = runtime.transfer_runtime.clone();
        runtime.callback_sessions = handle.clone();
        let cancel = runtime.cancel.clone();
        let task = tokio::spawn(run_callback_session_supervisor(inbox, runtime));
        let mut work = request();
        work.peer_addr = peer.local_addr().unwrap();
        handle.try_start(work).unwrap();
        let (stream, _) = tokio::time::timeout(Duration::from_secs(2), peer.accept())
            .await
            .unwrap()
            .unwrap();
        let remote = peer.local_addr().unwrap();
        assert!(transfers.try_reserve_kad_tcp_helper(remote).is_none());
        assert!(transfers.try_reserve_inbound_buddy(remote).is_none());

        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            handle.try_start(work),
            Err(Ed2kCallbackDispatchError::Unavailable)
        );
        assert!(transfers.try_reserve_kad_tcp_helper(remote).is_some());
        assert!(transfers.try_reserve_inbound_buddy(remote).is_some());

        let mut buffer = Vec::new();
        let closed = tokio::time::timeout(
            Duration::from_secs(2),
            stream.take(4096).read_to_end(&mut buffer),
        )
        .await
        .expect("revoked callback socket must close");
        match closed {
            Ok(n) => assert!(n < 4096, "expected EOF, not the read cap"),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
        }
    }

    #[tokio::test]
    async fn callback_supervisor_never_dials_a_filtered_peer_for_any_route() {
        let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let filter = IpFilter::parse("127.0.0.1 - 127.0.0.1 , 100 , blocked", 127);
        let (_root, runtime) = session_runtime(filter).await;

        for origin in [
            Ed2kCallbackSessionOrigin::Server,
            Ed2kCallbackSessionOrigin::Kad,
            Ed2kCallbackSessionOrigin::DirectUdp,
        ] {
            let mut request = request();
            request.peer_addr = peer_addr;
            request.origin = origin;
            serve_callback_session(runtime.clone(), request, None)
                .await
                .unwrap();
        }

        assert!(
            tokio::time::timeout(Duration::from_millis(100), peer.accept())
                .await
                .is_err(),
            "no callback route may open a socket to an IP-filtered peer"
        );
    }

    #[tokio::test]
    async fn callback_supervisor_never_dials_a_hash_banned_peer() {
        let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let banned_hash = [0xA5; 16];
        let (_root, runtime) = session_runtime(IpFilter::default()).await;
        runtime.transfer_runtime.ban_client(None, Some(banned_hash));
        let mut request = request();
        request.peer_addr = peer_addr;
        request.expected_user_hash = Some(banned_hash);

        serve_callback_session(runtime, request, None)
            .await
            .unwrap();

        assert!(
            tokio::time::timeout(Duration::from_millis(100), peer.accept())
                .await
                .is_err(),
            "a user-hash ban must prevent the callback socket from opening"
        );
    }
}
