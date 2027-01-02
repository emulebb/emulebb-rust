use crate::error::NetError;
use async_trait::async_trait;
use parking_lot::Mutex as SocketMutex;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc};

/// Abstract UDP transport. Implemented by UdpTransport and MockTransport.
#[async_trait]
pub trait Transport: Send + Sync + 'static {
    /// Send raw bytes to addr.
    async fn send_raw(&self, addr: SocketAddr, data: &[u8]) -> Result<(), NetError>;
    /// Receive raw bytes. Blocks until a packet arrives.
    async fn recv_raw(&self) -> Result<(Vec<u8>, SocketAddr), NetError>;
    /// Local address.
    fn local_addr(&self) -> std::io::Result<SocketAddr>;
}

#[async_trait]
impl<T> Transport for Arc<T>
where
    T: Transport + ?Sized,
{
    async fn send_raw(&self, addr: SocketAddr, data: &[u8]) -> Result<(), NetError> {
        self.as_ref().send_raw(addr, data).await
    }

    async fn recv_raw(&self) -> Result<(Vec<u8>, SocketAddr), NetError> {
        self.as_ref().recv_raw().await
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.as_ref().local_addr()
    }
}

// ── UdpTransport ──────────────────────────────────────────────────────────────

/// Real UDP transport backed by one synchronously revocable socket.
#[derive(Clone)]
pub struct UdpTransport {
    inner: Arc<UdpTransportInner>,
}

struct UdpTransportInner {
    socket: SocketMutex<Option<UdpSocket>>,
    closed: Notify,
    // Tokio's per-direction UDP poll API retains only the last waker.
    send_gate: AsyncMutex<()>,
    recv_gate: AsyncMutex<()>,
}

impl UdpTransport {
    /// Bind to addr. Use `0.0.0.0:0` for random port.
    pub async fn bind(addr: SocketAddr) -> Result<Self, NetError> {
        Self::bind_pinned(addr, None).await
    }

    /// Bind and apply eMule-style P2P socket options: pin egress to the VPN
    /// interface `if_index` (`IP_UNICAST_IF`) so split-tunnel routing cannot leak
    /// Kad/reask UDP onto the LAN, and enlarge the receive buffer. `None` index =
    /// plain bind (no tunnel resolved). Fails closed if egress pinning cannot be
    /// applied, matching eMule's `ApplyConfiguredIpv4UnicastInterface`.
    pub async fn bind_pinned(addr: SocketAddr, if_index: Option<u32>) -> Result<Self, NetError> {
        let socket = UdpSocket::bind(addr).await.map_err(NetError::Bind)?;
        crate::socket_opts::apply_p2p_socket_options(
            socket2::SockRef::from(&socket),
            if_index,
            true,
        )?;
        Ok(Self {
            inner: Arc::new(UdpTransportInner {
                socket: SocketMutex::new(Some(socket)),
                closed: Notify::new(),
                send_gate: AsyncMutex::new(()),
                recv_gate: AsyncMutex::new(()),
            }),
        })
    }

    /// Close the underlying socket for every handle and wake blocked I/O.
    pub fn close(&self) {
        if self.inner.socket.lock().take().is_some() {
            self.inner.closed.notify_waiters();
        }
    }

    /// Whether the underlying UDP socket is permanently closed.
    pub fn is_closed(&self) -> bool {
        self.inner.socket.lock().is_none()
    }

    async fn poll_socket<T>(
        &self,
        mut poll: impl FnMut(&UdpSocket, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Result<T, NetError> {
        let mut closed = std::pin::pin!(self.inner.closed.notified());
        poll_fn(|cx| {
            if closed.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(NetError::ChannelClosed));
            }
            // WHY: take or poll the one socket under the same short lock so an
            // old handle cannot send after close() has released the endpoint.
            let socket = self.inner.socket.lock();
            let Some(socket) = socket.as_ref() else {
                return Poll::Ready(Err(NetError::ChannelClosed));
            };
            poll(socket, cx).map(|result| result.map_err(NetError::from))
        })
        .await
    }
}

#[async_trait]
impl Transport for UdpTransport {
    async fn send_raw(&self, addr: SocketAddr, data: &[u8]) -> Result<(), NetError> {
        let _send = self.inner.send_gate.lock().await;
        self.poll_socket(|socket, cx| socket.poll_send_to(cx, data, addr))
            .await?;
        Ok(())
    }

    async fn recv_raw(&self) -> Result<(Vec<u8>, SocketAddr), NetError> {
        // Receive into a stack scratch and return an exact-size Vec: the old
        // `vec![0u8; 8192]` + truncate kept the full 8 KB capacity alive for
        // every (typically well under 1 KB) datagram queued through the
        // unsolicited channel — a fresh heap alloc plus ~10x memory
        // amplification per packet.
        let _recv = self.inner.recv_gate.lock().await;
        let mut buf = [0u8; 8192];
        let mut received = ReadBuf::new(&mut buf);
        let addr = self
            .poll_socket(|socket, cx| socket.poll_recv_from(cx, &mut received))
            .await?;
        Ok((received.filled().to_vec(), addr))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        let socket = self.inner.socket.lock();
        socket
            .as_ref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "UDP transport closed"))?
            .local_addr()
    }
}

// ── MockTransport ─────────────────────────────────────────────────────────────

/// In-memory transport for testing. Inject packets via `inject()`, inspect
/// outgoing packets via `drain_outgoing()`.
pub struct MockTransport {
    local_addr: SocketAddr,
    outgoing: Mutex<Vec<(SocketAddr, Vec<u8>)>>,
    inject_tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
    inject_rx: tokio::sync::Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
}

impl MockTransport {
    pub fn new(local_addr: SocketAddr) -> Self {
        let (tx, rx) = mpsc::channel(256);
        Self {
            local_addr,
            outgoing: Mutex::new(Vec::new()),
            inject_tx: tx,
            inject_rx: tokio::sync::Mutex::new(rx),
        }
    }

    /// Inject a packet as if received from the network.
    pub async fn inject(&self, data: Vec<u8>, from: SocketAddr) {
        let _ = self.inject_tx.send((data, from)).await;
    }

    /// Get a sender handle for injecting packets (useful when the transport has been moved).
    pub fn injector(&self) -> mpsc::Sender<(Vec<u8>, SocketAddr)> {
        self.inject_tx.clone()
    }

    /// Drain all packets that were sent via this transport.
    pub fn drain_outgoing(&self) -> Vec<(SocketAddr, Vec<u8>)> {
        let mut guard = self.outgoing.lock().unwrap();
        std::mem::take(&mut *guard)
    }
}

#[async_trait]
impl Transport for MockTransport {
    async fn send_raw(&self, addr: SocketAddr, data: &[u8]) -> Result<(), NetError> {
        let mut guard = self.outgoing.lock().unwrap();
        guard.push((addr, data.to_vec()));
        Ok(())
    }

    async fn recv_raw(&self) -> Result<(Vec<u8>, SocketAddr), NetError> {
        let mut rx = self.inject_rx.lock().await;
        rx.recv().await.ok_or(NetError::ChannelClosed)
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.local_addr)
    }
}
