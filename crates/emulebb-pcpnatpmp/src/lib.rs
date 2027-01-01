//! Safe IPv4 ownership wrapper around the shared eMuleBB libpcpnatpmp fork.

mod epoch;
mod native;

use epoch::Clock;
pub use epoch::GatewayEpochs;
use native::{PublicAddress, Unconfirmed, wait_for_mapping};

use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4, UdpSocket},
    ptr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, anyhow, bail};
use emulebb_pcpnatpmp_sys as sys;
#[cfg(unix)]
use std::os::fd::AsFd;
#[cfg(windows)]
use std::os::windows::io::AsSocket;

/// Borrowed descriptor for configuring a mapping socket before its first packet.
#[cfg(unix)]
pub type ControlSocket<'a> = std::os::fd::BorrowedFd<'a>;
#[cfg(windows)]
pub type ControlSocket<'a> = std::os::windows::io::BorrowedSocket<'a>;

/// The admitted route owner applies the same pin as the peer listeners.
pub type ConfigureSocket = Arc<dyn Fn(ControlSocket<'_>) -> io::Result<()> + Send + Sync>;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

/// PCP server selection for one client context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerSelection {
    /// Discover default gateways, restricted to the route that uses the source IP.
    Automatic,
    /// Use one explicit PCP/NAT-PMP server after validating its selected route.
    Explicit(SocketAddrV4),
}

/// Transport protocol requested by a PCP MAP or NAT-PMP mapping operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportProtocol {
    Tcp,
    Udp,
}

impl TransportProtocol {
    const fn number(self) -> u8 {
        match self {
            Self::Tcp => IPPROTO_TCP,
            Self::Udp => IPPROTO_UDP,
        }
    }
}

/// Protocol version negotiated with the selected gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolVersion {
    PcpV2,
    PcpV1,
    NatPmpV0,
}

impl ProtocolVersion {
    /// Stable diagnostic and REST token for this protocol version.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PcpV2 => "pcp_v2",
            Self::PcpV1 => "pcp_v1",
            Self::NatPmpV0 => "nat_pmp_v0",
        }
    }
}

/// Desired port mapping sent to a PCP or NAT-PMP server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappingRequest {
    pub internal_addr: SocketAddrV4,
    pub protocol: TransportProtocol,
    pub preferred_external_port: u16,
    pub lifetime_secs: u32,
}

/// Confirmed mapping returned by a PCP or NAT-PMP server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappingInfo {
    pub server_ip: Ipv4Addr,
    pub internal_addr: SocketAddrV4,
    pub external_addr: SocketAddrV4,
    pub protocol: TransportProtocol,
    /// Request time plus the granted lifetime, including time spent waiting.
    pub expires_at: Instant,
    /// Wall time at the start of the request. Monotonic time can pause
    /// during a host suspend, including while waiting for the response.
    pub observed_wall: SystemTime,
    pub expires_wall: SystemTime,
    pub protocol_version: ProtocolVersion,
    pub result_code: u8,
}

/// Explicit gateway denial or unsupported protocol, distinct from transport failures.
#[derive(Debug)]
pub struct MappingRefusal(String);

impl std::fmt::Display for MappingRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for MappingRefusal {}

/// The native flow cannot be renewed again, but the gateway has not
/// permanently denied future requests. A fresh context can recover it.
#[derive(Debug)]
pub struct TerminalMappingFailure(String);

impl std::fmt::Display for TerminalMappingFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(formatter)
    }
}

impl std::error::Error for TerminalMappingFailure {}

fn nat_pmp_error(operation: &str, result: u16) -> anyhow::Error {
    let message = format!("NAT-PMP {operation} failed with result code {result}");
    // RFC 6886: unsupported version, not authorized, unsupported opcode.
    match result {
        1 | 2 | 5 => MappingRefusal(message).into(),
        _ => anyhow!(message),
    }
}

struct ActiveFlow {
    raw: *mut sys::pcp_flow_t,
    request: MappingRequest,
    address: Option<PublicAddress>,
}

struct NatPmpFallback {
    route_lost: Arc<AtomicBool>,
    socket: UdpSocket,
    server: SocketAddrV4,
    address: PublicAddress,
    flows: Vec<MappingRequest>,
}

/// Thread-confined libpcpnatpmp client context and its active flows.
pub struct Client {
    epochs: GatewayEpochs,
    route_lost: Arc<AtomicBool>,
    raw: *mut sys::pcp_ctx_t,
    flows: Vec<ActiveFlow>,
    source_ip: Ipv4Addr,
    explicit_server: Option<SocketAddrV4>,
    nat_pmp_fallback: Option<NatPmpFallback>,
    superseded: bool,
    configure: Option<ConfigureSocket>,
}

impl Client {
    /// Creates a route-filtered PCP/NAT-PMP client for `source_ip`.
    pub fn new(source_ip: Ipv4Addr, selection: ServerSelection) -> Result<Self> {
        Self::new_for_route(source_ip, selection, Arc::default())
    }

    /// The owner raises this flag before retiring a lost route. A replacement
    /// gateway can have exactly the same private address as its predecessor.
    pub fn new_for_route(
        source_ip: Ipv4Addr,
        selection: ServerSelection,
        route_lost: Arc<AtomicBool>,
    ) -> Result<Self> {
        Self::new_with_socket_config(source_ip, selection, route_lost, None)
    }

    /// Configure the native socket and any explicit fallback before use.
    pub fn new_with_socket_config(
        source_ip: Ipv4Addr,
        selection: ServerSelection,
        route_lost: Arc<AtomicBool>,
        configure: Option<ConfigureSocket>,
    ) -> Result<Self> {
        if route_lost.load(Ordering::Acquire) {
            bail!("PCP route retired");
        }
        winsock_startup()?;
        let autodiscovery = match selection {
            ServerSelection::Automatic => sys::ENABLE_AUTODISCOVERY,
            ServerSelection::Explicit(_) => sys::DISABLE_AUTODISCOVERY,
        };
        // SAFETY: The adapter builds the platform sockaddr from host-order
        // values. Ownership of the new context is transferred to this Client.
        let raw = unsafe { sys::emulebb_pcp_init(autodiscovery, source_ip.to_bits()) };
        if raw.is_null() {
            bail!("libpcpnatpmp failed to initialize a client context");
        }

        if let Some(setup) = &configure {
            // SAFETY: initialization succeeded with the default socket vtable.
            // The context owns its socket until termination. Borrow only for setup.
            let handle = unsafe { sys::pcp_get_socket(raw) };
            #[cfg(unix)]
            let invalid = handle < 0;
            #[cfg(windows)]
            let invalid = handle == usize::MAX;
            if invalid {
                // SAFETY: initialization transferred this context to us.
                unsafe { sys::pcp_terminate(raw, 0) };
                bail!("native PCP/NAT-PMP control socket unavailable");
            }
            // SAFETY: the validated handle stays live for the setup call.
            #[cfg(unix)]
            let socket = unsafe { ControlSocket::borrow_raw(handle) };
            // SAFETY: same ownership and lifetime as on Unix.
            #[cfg(windows)]
            let socket = unsafe { ControlSocket::borrow_raw(handle as _) };
            if let Err(error) = setup(socket) {
                // SAFETY: this context is still exclusively owned here. Do not
                // pulse native timers when the selected pin was rejected.
                unsafe { sys::pcp_terminate(raw, 0) };
                return Err(error).context("pin native PCP/NAT-PMP control socket");
            }
        }
        let client = Self {
            epochs: GatewayEpochs::default(),
            configure,
            route_lost,
            raw,
            flows: Vec::new(),
            source_ip,
            explicit_server: match selection {
                ServerSelection::Automatic => None,
                ServerSelection::Explicit(endpoint) => Some(endpoint),
            },
            nat_pmp_fallback: None,
            superseded: false,
        };
        if let ServerSelection::Explicit(endpoint) = selection {
            // SAFETY: This Client owns the live context. All addresses are values.
            let result = unsafe {
                sys::emulebb_pcp_add_server(
                    client.raw,
                    endpoint.ip().to_bits(),
                    endpoint.port(),
                    source_ip.to_bits(),
                )
            };
            if result < 0 {
                if result == sys::PCP_ERR_ROUTE_MISMATCH {
                    bail!(
                        "PCP server {endpoint} is not reachable through configured source {source_ip}"
                    );
                }
                bail!("libpcpnatpmp rejected PCP server {endpoint} with code {result}");
            }
        }
        Ok(client)
    }

    /// Creates one mapping and retains its flow for renewal and deletion.
    pub fn map(&mut self, request: MappingRequest, timeout: Duration) -> Result<MappingInfo> {
        let mut epochs = std::mem::take(&mut self.epochs);
        let result = self.map_tracked(request, timeout, &mut epochs);
        self.epochs = epochs;
        result
    }

    /// Map with the route's shared epoch history, including failed replies.
    /// Use the same tracker for all future operations on this route.
    pub fn map_tracked(
        &mut self,
        request: MappingRequest,
        timeout: Duration,
        epochs: &mut GatewayEpochs,
    ) -> Result<MappingInfo> {
        if self.route_lost.load(Ordering::Acquire) {
            bail!("PCP route retired");
        }
        if let Some(fallback) = self.nat_pmp_fallback.as_mut() {
            return fallback.map_and_retain(request, timeout, epochs);
        }
        // SAFETY: The context is live. The adapter constructs the native
        // addresses, and this Client owns the returned flow until deletion.
        let flow = unsafe {
            sys::emulebb_pcp_map(
                self.raw,
                request.internal_addr.ip().to_bits(),
                request.internal_addr.port(),
                request.preferred_external_port,
                request.protocol.number(),
                request.lifetime_secs,
            )
        };
        if flow.is_null() {
            bail!("no route-matching PCP/NAT-PMP server was discovered");
        }

        let revision = epochs.revision();
        let address = self.flows.iter().find_map(|flow| flow.address);
        let result = wait_for_mapping(flow, request.protocol, timeout, epochs, address);
        match result {
            Ok(info) => {
                let address =
                    (info.protocol_version == ProtocolVersion::NatPmpV0).then(|| PublicAddress {
                        server: info.server_ip,
                        ip: *info.external_addr.ip(),
                        generation: epochs.generation(info.server_ip),
                    });
                self.flows.push(ActiveFlow {
                    raw: flow,
                    request,
                    address,
                });
                Ok(info)
            }
            Err(error) => {
                if error.is::<Unconfirmed>() || revision != epochs.revision() {
                    // SAFETY: this Client still uniquely owns the unretained
                    // flow. Free it without deleting a replacement's tuple.
                    unsafe { sys::pcp_delete_flow(flow) };
                    return Err(error);
                }
                cleanup_flow(flow, Duration::from_millis(250), &self.route_lost);
                if self.route_lost.load(Ordering::Acquire) || error.is::<MappingRefusal>() {
                    return Err(error);
                }
                let Some(server) = self.explicit_server else {
                    return Err(error);
                };
                if !self.flows.is_empty() {
                    return Err(error).context(
                        "direct NAT-PMP fallback is unsafe after a native mapping succeeded",
                    );
                }
                let native_error = error.to_string();
                let mut fallback = NatPmpFallback::connect(self.source_ip, server, timeout, Arc::clone(&self.route_lost), self.configure.as_ref(), epochs)
                    .with_context(|| {
                        format!(
                            "native PCP/NAT-PMP failed ({native_error}); direct NAT-PMP fallback could not initialize"
                        )
                    })?;
                let info = fallback.map_and_retain(request, timeout, epochs).with_context(|| {
                    format!(
                        "native PCP/NAT-PMP failed ({native_error}); direct NAT-PMP fallback also failed"
                    )
                })?;
                self.nat_pmp_fallback = Some(fallback);
                Ok(info)
            }
        }
    }

    /// Attempts every retained renewal and returns one result per mapping,
    /// in the order in which the mappings were retained.
    pub fn renew_all(&mut self, lifetime_secs: u32, timeout: Duration) -> Vec<Result<MappingInfo>> {
        let count = self
            .nat_pmp_fallback
            .as_ref()
            .map_or(self.flows.len(), |fallback| fallback.flows.len());
        (0..count)
            .map(|index| self.renew(index, lifetime_secs, timeout))
            .collect()
    }

    /// Renew one retained grant by insertion order, leaving other grants alone.
    pub fn renew(
        &mut self,
        index: usize,
        lifetime_secs: u32,
        timeout: Duration,
    ) -> Result<MappingInfo> {
        let mut epochs = std::mem::take(&mut self.epochs);
        let result = self.renew_tracked(index, lifetime_secs, timeout, &mut epochs);
        self.epochs = epochs;
        result
    }

    /// Renew with the same route tracker used for `map_tracked`. A reset
    /// detected on a failed operation also invalidates the prior generation.
    pub fn renew_tracked(
        &mut self,
        index: usize,
        lifetime_secs: u32,
        timeout: Duration,
        epochs: &mut GatewayEpochs,
    ) -> Result<MappingInfo> {
        if self.route_lost.load(Ordering::Acquire) {
            bail!("PCP route retired");
        }
        // NAT-PMP mapping replies contain a port but no address. The native
        // implementation reuses the address from its initial announcement.
        // Recheck it on the same admitted gateway within the renewal budget.
        let mut refresh = |server| -> Result<_> {
            let start = Clock::now();
            let next = NatPmpFallback::connect(
                self.source_ip,
                server,
                timeout,
                Arc::clone(&self.route_lost),
                self.configure.as_ref(),
                epochs,
            )?;
            let remaining = start.remaining(timeout);
            if remaining.is_zero() || self.route_lost.load(Ordering::Acquire) {
                bail!("NAT-PMP renewal interrupted during public-address request");
            }
            Ok((next, remaining))
        };
        if let Some(fallback) = self.nat_pmp_fallback.as_mut() {
            let mut request = *fallback.flows.get(index).context("unknown NAT-PMP grant")?;
            request.lifetime_secs = lifetime_secs;
            // Retain the previous socket until completion. NAT-PMP has no
            // transaction ID, so late datagrams must go to the old socket.
            let (next, remaining) = refresh(fallback.server)?;
            let grant = next.map(request, remaining, epochs)?;
            fallback.socket = next.socket;
            fallback.address = next.address;
            request.preferred_external_port = grant.external_addr.port();
            fallback.flows[index] = request;
            return Ok(grant);
        }
        let flow = self.flows.get_mut(index).context("unknown PCP grant")?;
        let (confirmed, timeout) = match flow.address {
            Some(address) => {
                let server = self
                    .explicit_server
                    .unwrap_or_else(|| SocketAddrV4::new(address.server, 5351));
                let (query, remaining) = refresh(server)?;
                (Some(query.address), remaining)
            }
            None => (None, timeout),
        };
        flow.request.lifetime_secs = lifetime_secs;
        // SAFETY: this retained flow remains owned by the live context.
        unsafe { sys::pcp_flow_set_lifetime(flow.raw, lifetime_secs) };
        let grant = wait_for_mapping(flow.raw, flow.request.protocol, timeout, epochs, confirmed)?;
        if let Some(address) = confirmed {
            if grant.server_ip != address.server
                || grant.protocol_version != ProtocolVersion::NatPmpV0
            {
                bail!("NAT-PMP renewal changed gateway or protocol");
            }
            flow.address = Some(address);
        }
        Ok(grant)
    }

    /// Transfer ownership to a newly granted replacement. A final native
    /// delete could remove that replacement on the same NAT-PMP tuple.
    pub fn retire_replaced(mut self) {
        self.superseded = true;
    }

    /// Deletes every retained mapping and releases its native flow.
    pub fn release_all(&mut self, timeout: Duration) {
        if let Some(mut fallback) = self.nat_pmp_fallback.take() {
            fallback.release_all(timeout);
        }
        for flow in self.flows.drain(..).rev() {
            cleanup_flow(flow.raw, timeout, &self.route_lost);
        }
    }
}

impl NatPmpFallback {
    fn connect(
        source_ip: Ipv4Addr,
        server: SocketAddrV4,
        timeout: Duration,
        route_lost: Arc<AtomicBool>,
        configure: Option<&ConfigureSocket>,
        epochs: &mut GatewayEpochs,
    ) -> Result<Self> {
        let socket = UdpSocket::bind(SocketAddrV4::new(source_ip, 0)).with_context(|| {
            format!("failed to bind direct NAT-PMP socket to source {source_ip}")
        })?;
        if let Some(setup) = configure {
            #[cfg(unix)]
            let control = socket.as_fd();
            #[cfg(windows)]
            let control = socket.as_socket();
            setup(control).context("pin direct NAT-PMP control socket")?;
        }
        socket
            .connect(server)
            .with_context(|| format!("failed to connect direct NAT-PMP socket to {server}"))?;
        let (result, epoch, response) =
            exchange(&socket, &[0, 0], timeout, &route_lost, |packet| {
                if packet.len() != 12 || packet[0] != 0 || packet[1] != 0x80 {
                    return None;
                }
                Some((
                    u16::from_be_bytes([packet[2], packet[3]]),
                    u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]),
                    Ipv4Addr::new(packet[8], packet[9], packet[10], packet[11]),
                ))
            })?;
        let reset = epochs.observe(*server.ip(), ProtocolVersion::NatPmpV0, epoch, Clock::now())?;
        if result != 0 {
            return Err(nat_pmp_error("public-address request", result));
        }
        if reset {
            // Let the owner retire obsolete evidence and schedule recreation.
            bail!("NAT-PMP gateway restarted during public-address request");
        }
        if response.is_unspecified() || response.is_multicast() || response.is_broadcast() {
            bail!("NAT-PMP public-address response is unusable");
        }
        Ok(Self {
            route_lost,
            socket,
            server,
            address: PublicAddress {
                server: *server.ip(),
                ip: response,
                generation: epochs.generation(*server.ip()),
            },
            flows: Vec::new(),
        })
    }

    fn map_and_retain(
        &mut self,
        request: MappingRequest,
        timeout: Duration,
        epochs: &mut GatewayEpochs,
    ) -> Result<MappingInfo> {
        let info = self.map(request, timeout, epochs)?;
        // RFC 6886 §3.3: request the last external port when renewing.
        self.flows.push(MappingRequest {
            preferred_external_port: info.external_addr.port(),
            ..request
        });
        Ok(info)
    }

    fn map(
        &self,
        request: MappingRequest,
        timeout: Duration,
        epochs: &mut GatewayEpochs,
    ) -> Result<MappingInfo> {
        let sent = Clock::now();
        let (result, epoch, port, lifetime) = self.send_map(request, timeout)?;
        let now = Clock::now();
        epochs.observe(*self.server.ip(), ProtocolVersion::NatPmpV0, epoch, now)?;
        if result != 0 {
            return Err(nat_pmp_error("mapping", result));
        }
        if self.address.generation != epochs.generation(*self.server.ip()) {
            bail!("NAT-PMP address and MAP need the same gateway epoch");
        }
        if port == 0 {
            bail!("NAT-PMP gateway returned no usable port");
        }
        let expires = sent.deadline(lifetime, now)?;
        Ok(MappingInfo {
            server_ip: *self.server.ip(),
            internal_addr: request.internal_addr,
            external_addr: SocketAddrV4::new(self.address.ip, port),
            protocol: request.protocol,
            expires_at: expires.instant,
            observed_wall: sent.wall,
            expires_wall: expires.wall,
            protocol_version: ProtocolVersion::NatPmpV0,
            result_code: 0,
        })
    }

    fn send_map(&self, request: MappingRequest, timeout: Duration) -> Result<(u16, u32, u16, u32)> {
        let opcode = match request.protocol {
            TransportProtocol::Udp => 1,
            TransportProtocol::Tcp => 2,
        };
        let packet = nat_pmp_mapping_packet(request);
        exchange(&self.socket, &packet, timeout, &self.route_lost, |packet| {
            if packet.len() != 16 || packet[0] != 0 || packet[1] != (opcode | 0x80) {
                return None;
            }
            let internal_port = u16::from_be_bytes([packet[8], packet[9]]);
            if internal_port != request.internal_addr.port() {
                return None;
            }
            Some((
                u16::from_be_bytes([packet[2], packet[3]]),
                u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]),
                u16::from_be_bytes([packet[10], packet[11]]),
                u32::from_be_bytes([packet[12], packet[13], packet[14], packet[15]]),
            ))
        })
    }

    fn release_all(&mut self, timeout: Duration) {
        let flows = self.flows.drain(..).rev().collect::<Vec<_>>();
        for request in flows {
            let _ = self.send_map(
                MappingRequest {
                    // NAT-PMP reserves a zero internal port for deleting all mappings
                    // of this protocol. Delete only the retained internal port.
                    preferred_external_port: 0,
                    lifetime_secs: 0,
                    ..request
                },
                timeout,
            );
        }
    }
}

fn nat_pmp_mapping_packet(request: MappingRequest) -> [u8; 12] {
    let mut packet = [0_u8; 12];
    packet[1] = match request.protocol {
        TransportProtocol::Udp => 1,
        TransportProtocol::Tcp => 2,
    };
    packet[4..6].copy_from_slice(&request.internal_addr.port().to_be_bytes());
    packet[6..8].copy_from_slice(&request.preferred_external_port.to_be_bytes());
    packet[8..12].copy_from_slice(&request.lifetime_secs.to_be_bytes());
    packet
}

fn exchange<T>(
    socket: &UdpSocket,
    request: &[u8],
    timeout: Duration,
    route_lost: &AtomicBool,
    mut parse: impl FnMut(&[u8]) -> Option<T>,
) -> Result<T> {
    let start = Clock::now();
    let mut retry = Duration::from_millis(250);
    let mut buffer = [0_u8; 64];
    loop {
        if route_lost.load(Ordering::Acquire) {
            bail!("NAT-PMP route retired");
        }
        socket
            .send(request)
            .context("failed to send direct NAT-PMP request")?;
        let remaining = start.remaining(timeout);
        if remaining.is_zero() {
            bail!("direct NAT-PMP request timed out");
        }
        let wait = retry.min(remaining);
        socket
            .set_read_timeout(Some(wait))
            .context("failed to set direct NAT-PMP receive timeout")?;
        loop {
            match socket.recv(&mut buffer) {
                Ok(size) => {
                    if let Some(result) = parse(&buffer[..size]) {
                        return Ok(result);
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    break;
                }
                Err(error) => {
                    return Err(error).context("failed to receive direct NAT-PMP response");
                }
            }
            if start.remaining(timeout).is_zero() {
                bail!("direct NAT-PMP request timed out");
            }
        }
        if start.remaining(timeout).is_zero() {
            bail!("direct NAT-PMP request timed out");
        }
        retry = (retry * 2).min(Duration::from_secs(2));
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let close_flows = i32::from(!self.superseded && !self.route_lost.load(Ordering::Acquire));
        // SAFETY: the client uniquely owns this live context. Passing zero
        // frees the flows and sockets without a last network delete pulse.
        unsafe { sys::pcp_terminate(self.raw, close_flows) };
        self.raw = ptr::null_mut();
        self.flows.clear();
    }
}

fn cleanup_flow(flow: *mut sys::pcp_flow_t, timeout: Duration, route_lost: &AtomicBool) {
    // SAFETY: the flow is live and uniquely owned by the caller.
    unsafe {
        if !route_lost.load(Ordering::Acquire) {
            sys::pcp_close_flow(flow);
            let timeout_ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
            let _ = sys::emulebb_pcp_wait(flow, timeout_ms);
        }
        sys::pcp_delete_flow(flow);
    }
}

fn ipv4_from_in6(bytes: [u8; 16]) -> Option<Ipv4Addr> {
    if bytes[..10] == [0; 10] && bytes[10..12] == [0xff, 0xff] {
        return Some(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]));
    }
    if bytes[..12] == [0; 12] {
        return Some(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]));
    }
    None
}

#[cfg(windows)]
fn winsock_startup() -> Result<()> {
    use std::sync::OnceLock;

    static STARTUP: OnceLock<bool> = OnceLock::new();
    let started = *STARTUP.get_or_init(|| {
        // SAFETY: libpcpnatpmp exposes a process-wide WSAStartup wrapper. We
        // intentionally retain the matching Winsock reference for process life.
        unsafe { sys::pcp_win_sock_startup() == 0 }
    });
    if started {
        Ok(())
    } else {
        bail!("libpcpnatpmp failed to initialize Winsock")
    }
}

#[cfg(not(windows))]
fn winsock_startup() -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    mod epochs;

    use super::{
        Client, MappingRequest, ProtocolVersion, ServerSelection, TransportProtocol, ipv4_from_in6,
    };
    use std::{
        net::{Ipv4Addr, SocketAddrV4, UdpSocket},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        thread,
        time::Duration,
    };

    #[test]
    fn a_rejected_control_socket_pin_permits_neither_native_nor_direct_datagrams() {
        let witness = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let std::net::SocketAddr::V4(endpoint) = witness.local_addr().unwrap() else {
            unreachable!()
        };
        let reject: super::ConfigureSocket =
            Arc::new(|_| Err(std::io::ErrorKind::PermissionDenied.into()));
        for error in [
            Client::new_with_socket_config(
                Ipv4Addr::LOCALHOST,
                ServerSelection::Explicit(endpoint),
                Arc::default(),
                Some(Arc::clone(&reject)),
            )
            .err()
            .unwrap(),
            super::NatPmpFallback::connect(
                Ipv4Addr::LOCALHOST,
                endpoint,
                Duration::from_secs(1),
                Arc::default(),
                Some(&reject),
                &mut super::GatewayEpochs::default(),
            )
            .err()
            .unwrap(),
        ] {
            assert_eq!(
                error.downcast_ref::<std::io::Error>().unwrap().kind(),
                std::io::ErrorKind::PermissionDenied
            );
        }
        witness.set_nonblocking(true).unwrap();
        assert_eq!(
            witness.recv_from(&mut [0; 96]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn native_ipv4_result_keeps_distinct_ports_addresses_and_expiry() {
        let request = MappingRequest {
            internal_addr: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0x1234),
            preferred_external_port: 0x5678,
            ..mapping_request()
        };
        with_mock_server(MockProtocol::PcpV2, |endpoint, _| {
            let mut client =
                Client::new(Ipv4Addr::LOCALHOST, ServerSelection::Explicit(endpoint)).unwrap();
            let start = std::time::SystemTime::now();
            let grant = client.map(request, Duration::from_secs(2)).unwrap();
            assert!(client.nat_pmp_fallback.is_none());
            assert_eq!(grant.protocol_version, ProtocolVersion::PcpV2);
            assert_eq!(grant.result_code, 0);
            assert_eq!(grant.server_ip, *endpoint.ip());
            assert_eq!(grant.internal_addr, request.internal_addr);
            assert_eq!(
                grant.external_addr,
                SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 0x5678)
            );
            assert!((start..=std::time::SystemTime::now()).contains(&grant.observed_wall));
            assert_eq!(
                grant
                    .expires_wall
                    .duration_since(grant.observed_wall)
                    .unwrap(),
                Duration::from_secs(request.lifetime_secs.into())
            );
            client.release_all(Duration::from_millis(250));
        });
    }

    #[test]
    fn ipv4_mapped_address_is_decoded() {
        let mut bytes = [0_u8; 16];
        bytes[10..12].copy_from_slice(&[0xff, 0xff]);
        bytes[12..].copy_from_slice(&[198, 51, 100, 9]);
        assert_eq!(ipv4_from_in6(bytes), Some(Ipv4Addr::new(198, 51, 100, 9)));
    }

    #[test]
    fn nat_pmp_refusal_distinguishes_policy_from_network_and_resource_errors() {
        for code in [1, 2, 5] {
            assert!(super::nat_pmp_error("mapping", code).is::<super::MappingRefusal>());
        }
        for code in [3, 4] {
            assert!(!super::nat_pmp_error("mapping", code).is::<super::MappingRefusal>());
        }
    }

    #[test]
    fn lost_route_suppresses_release_and_native_drop_deletes() {
        for (protocol, explicit_release) in [
            (MockProtocol::NatPmpV0, false),
            (MockProtocol::NatPmpV0, true),
            (MockProtocol::NatPmpV0DirectOnly, true),
        ] {
            let deletes = with_mock_server(protocol, |endpoint, _| {
                let route_lost = Arc::new(AtomicBool::new(false));
                let mut client = Client::new_for_route(
                    Ipv4Addr::LOCALHOST,
                    ServerSelection::Explicit(endpoint),
                    Arc::clone(&route_lost),
                )
                .unwrap();
                let timeout = match protocol {
                    MockProtocol::NatPmpV0DirectOnly => Duration::from_millis(300),
                    _ => Duration::from_secs(2),
                };
                client.map(mapping_request(), timeout).unwrap();
                route_lost.store(true, Ordering::Release);
                assert!(client.renew(0, 120, timeout).is_err());
                if explicit_release {
                    client.release_all(timeout);
                }
                drop(client);
            });
            assert!(deletes.is_empty());
        }
    }

    #[test]
    fn deterministic_server_proves_pcp_v2_mapping() {
        let _ = with_mock_server(MockProtocol::PcpV2, |endpoint, _| {
            let mut client =
                Client::new(Ipv4Addr::LOCALHOST, ServerSelection::Explicit(endpoint)).unwrap();
            let info = client
                .map(mapping_request(), Duration::from_secs(2))
                .unwrap();

            assert_eq!(info.protocol_version, ProtocolVersion::PcpV2);
            assert_eq!(info.server_ip, Ipv4Addr::LOCALHOST);
            assert_eq!(*info.external_addr.ip(), Ipv4Addr::new(203, 0, 113, 9));
            assert_eq!(info.external_addr.port(), 41_000);
            client.release_all(Duration::from_millis(250));
        });
    }

    #[test]
    fn pcp_shared_peer_port_maps_and_deletes_each_transport_independently() {
        let observed = observe_mock_server(MockProtocol::PcpV2, |endpoint, _| {
            let client =
                || Client::new(Ipv4Addr::LOCALHOST, ServerSelection::Explicit(endpoint)).unwrap();
            let mut tcp = client();
            let mut udp = client();
            for (owner, protocol) in [
                (&mut tcp, TransportProtocol::Tcp),
                (&mut udp, TransportProtocol::Udp),
            ] {
                let grant = owner
                    .map(
                        MappingRequest {
                            protocol,
                            ..mapping_request()
                        },
                        Duration::from_secs(2),
                    )
                    .unwrap();
                assert_eq!(grant.protocol, protocol);
                assert_eq!(grant.protocol_version, ProtocolVersion::PcpV2);
                assert_eq!(grant.external_addr.port(), 41_000);
            }
            tcp.release_all(Duration::from_millis(250));
            let renewed = udp.renew(0, 180, Duration::from_secs(2)).unwrap();
            assert_eq!(renewed.external_addr.port(), 41_000);
            udp.release_all(Duration::from_millis(250));
        });
        assert!(observed.deletes.is_empty());
        let mut operations = observed.pcp;
        operations.dedup();
        assert_eq!(
            operations,
            [
                (6, 41_000, 120),
                (17, 41_000, 120),
                (6, 41_000, 0),
                (17, 41_000, 180),
                (17, 41_000, 0),
            ]
        );
    }

    #[test]
    fn deterministic_server_proves_nat_pmp_v0_fallback() {
        let _ = with_mock_server(MockProtocol::NatPmpV0, |endpoint, _| {
            let mut client =
                Client::new(Ipv4Addr::LOCALHOST, ServerSelection::Explicit(endpoint)).unwrap();
            let info = client
                .map(mapping_request(), Duration::from_secs(2))
                .unwrap();

            assert_eq!(info.protocol_version, ProtocolVersion::NatPmpV0);
            assert_eq!(*info.external_addr.ip(), Ipv4Addr::new(203, 0, 113, 9));
            assert_eq!(info.external_addr.port(), 41_000);
            client.release_all(Duration::from_millis(250));
        });
    }

    #[test]
    fn native_nat_pmp_renewal_recovers_after_transient_resource_refusal() {
        let deletes = with_mock_server(MockProtocol::NatPmpV0, |endpoint, refuse| {
            let mut client =
                Client::new(Ipv4Addr::LOCALHOST, ServerSelection::Explicit(endpoint)).unwrap();
            let initial = client
                .map(mapping_request(), Duration::from_secs(2))
                .unwrap();
            assert_eq!(initial.protocol_version, ProtocolVersion::NatPmpV0);
            assert!(client.nat_pmp_fallback.is_none());
            refuse.store(true, Ordering::SeqCst);
            assert!(client.renew_all(120, Duration::from_millis(200))[0].is_err());
            refuse.store(false, Ordering::SeqCst);
            let renewed = client
                .renew_all(120, Duration::from_secs(2))
                .pop()
                .unwrap()
                .unwrap();
            assert_eq!(renewed.external_addr, initial.external_addr);
            assert_eq!(renewed.protocol_version, ProtocolVersion::NatPmpV0);
            client.release_all(Duration::from_millis(250));
        });
        assert_eq!(deletes.len(), 1);
        assert_eq!(
            &deletes[0][4..6],
            &mapping_request().internal_addr.port().to_be_bytes()
        );
    }

    #[test]
    fn native_renewal_refreshes_the_public_address_and_translated_port() {
        check_nat_pmp_rotation(MockProtocol::RotatingNative);
    }

    #[test]
    fn direct_renewal_refreshes_the_public_address_and_translated_port() {
        check_nat_pmp_rotation(MockProtocol::RotatingDirect);
    }

    fn check_nat_pmp_rotation(protocol: MockProtocol) {
        let observed = observe_mock_server(protocol, |endpoint, _| {
            let mut client =
                Client::new(Ipv4Addr::LOCALHOST, ServerSelection::Explicit(endpoint)).unwrap();
            let grant = client
                .map(mapping_request(), Duration::from_millis(500))
                .unwrap();
            assert_eq!(
                client.nat_pmp_fallback.is_some(),
                matches!(protocol, MockProtocol::RotatingDirect)
            );
            assert_eq!(grant.external_addr.to_string(), "203.0.113.11:45001");
            let renewed = client.renew(0, 120, Duration::from_secs(1)).unwrap();
            assert_eq!(renewed.external_addr.to_string(), "203.0.113.12:45002");
            let again = client.renew(0, 120, Duration::from_secs(1)).unwrap();
            assert_eq!(again.external_addr.to_string(), "203.0.113.13:45003");
            client.release_all(Duration::from_millis(250));
        });
        assert_eq!(observed.suggested, [41000, 45001, 45002]);
        assert_eq!(observed.deletes.len(), 1);
        assert_eq!(&observed.deletes[0][4..8], &[0xa0, 0x28, 0, 0]);
    }

    #[test]
    fn direct_nat_pmp_fallback_releases_only_its_retained_mapping() {
        let delete_requests = with_mock_server(MockProtocol::NatPmpV0DirectOnly, |endpoint, _| {
            let mut client =
                Client::new(Ipv4Addr::LOCALHOST, ServerSelection::Explicit(endpoint)).unwrap();
            let info = client
                .map(mapping_request(), Duration::from_millis(300))
                .unwrap();

            assert_eq!(info.protocol_version, ProtocolVersion::NatPmpV0);
            assert_eq!(info.server_ip, Ipv4Addr::LOCALHOST);
            assert_eq!(*info.external_addr.ip(), Ipv4Addr::new(203, 0, 113, 9));
            assert_eq!(info.external_addr.port(), 41_000);
            client.release_all(Duration::from_millis(250));
        });

        assert!(!delete_requests.is_empty());
        for packet in delete_requests {
            assert_eq!(packet[1], 1); // UDP
            assert_eq!(
                u16::from_be_bytes([packet[4], packet[5]]),
                mapping_request().internal_addr.port()
            );
            assert_eq!(u16::from_be_bytes([packet[6], packet[7]]), 0);
            assert_eq!(u32::from_be_bytes(packet[8..12].try_into().unwrap()), 0);
        }
    }

    fn mapping_request() -> MappingRequest {
        MappingRequest {
            internal_addr: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 41_000),
            protocol: TransportProtocol::Udp,
            preferred_external_port: 41_000,
            lifetime_secs: 120,
        }
    }

    #[derive(Clone, Copy)]
    enum MockProtocol {
        PcpV2,
        NatPmpV0,
        NatPmpV0DirectOnly,
        RotatingDirect,
        RotatingNative,
    }

    fn with_mock_server(
        test_protocol: MockProtocol,
        test: impl FnOnce(SocketAddrV4, &AtomicBool),
    ) -> Vec<[u8; 12]> {
        observe_mock_server(test_protocol, test).deletes
    }

    #[derive(Default)]
    struct ObservedMappings {
        deletes: Vec<[u8; 12]>,
        pcp: Vec<(u8, u16, u32)>,
        suggested: Vec<u16>,
    }

    fn observe_mock_server(
        test_protocol: MockProtocol,
        test: impl FnOnce(SocketAddrV4, &AtomicBool),
    ) -> ObservedMappings {
        observe_replies(test_protocol, |_, _| {}, test)
    }

    fn observe_replies(
        test_protocol: MockProtocol,
        mut adjust: impl FnMut(&[u8], &mut [u8]) + Send + 'static,
        test: impl FnOnce(SocketAddrV4, &AtomicBool),
    ) -> ObservedMappings {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let endpoint = match socket.local_addr().unwrap() {
            std::net::SocketAddr::V4(endpoint) => endpoint,
            std::net::SocketAddr::V6(_) => unreachable!(),
        };
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let refuse = Arc::new(AtomicBool::new(false));
        let thread_refuse = Arc::clone(&refuse);
        let worker = thread::spawn(move || {
            let mut buffer = [0_u8; 1100];
            let mut observed = ObservedMappings::default();
            while !thread_stop.load(Ordering::Relaxed) {
                match socket.recv_from(&mut buffer) {
                    Ok((size, peer)) => {
                        let request = &buffer[..size];
                        if request.len() >= 60 && request[..2] == [2, 1] {
                            observed.pcp.push((
                                request[36],
                                u16::from_be_bytes([request[40], request[41]]),
                                u32::from_be_bytes(request[4..8].try_into().unwrap()),
                            ));
                        }
                        if let Ok(packet) = <[u8; 12]>::try_from(request)
                            && packet[0] == 0
                            && matches!(packet[1], 1 | 2)
                            && packet[8..12] == [0; 4]
                        {
                            observed.deletes.push(packet);
                        }
                        let mut response = mock_response(test_protocol, request);
                        if matches!(
                            test_protocol,
                            MockProtocol::RotatingDirect | MockProtocol::RotatingNative
                        ) {
                            if response.len() == 12 {
                                response[11] = 11 + observed.suggested.len() as u8;
                            } else if response.len() == 16 && request[8..12] != [0; 4] {
                                observed
                                    .suggested
                                    .push(u16::from_be_bytes([request[6], request[7]]));
                                response[10..12].copy_from_slice(
                                    &(45_000 + observed.suggested.len() as u16).to_be_bytes(),
                                );
                            }
                        }
                        if response.len() == 16
                            && response[0] == 0
                            && request[8..12] != [0; 4]
                            && thread_refuse.load(Ordering::SeqCst)
                        {
                            response[2..4].copy_from_slice(&4_u16.to_be_bytes());
                            response[10..].fill(0);
                        }
                        if !response.is_empty() {
                            adjust(request, &mut response);
                            socket.send_to(&response, peer).unwrap();
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                                | std::io::ErrorKind::ConnectionReset
                        ) => {}
                    Err(error) => panic!("mock PCP server receive failed: {error}"),
                }
            }
            observed
        });

        test(endpoint, &refuse);
        stop.store(true, Ordering::Relaxed);
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .send_to(&[0], endpoint)
            .unwrap();
        worker.join().unwrap()
    }

    fn mock_response(test_protocol: MockProtocol, request: &[u8]) -> Vec<u8> {
        match test_protocol {
            MockProtocol::PcpV2 => pcp_v2_response(request),
            MockProtocol::NatPmpV0 | MockProtocol::RotatingNative => nat_pmp_response(request),
            MockProtocol::NatPmpV0DirectOnly | MockProtocol::RotatingDirect => {
                if request.first() == Some(&0) {
                    nat_pmp_response(request)
                } else {
                    Vec::new()
                }
            }
        }
    }

    fn pcp_v2_response(request: &[u8]) -> Vec<u8> {
        if request.len() < 60 || request[0] != 2 {
            return Vec::new();
        }
        let mut response = request.to_vec();
        response[1] |= 0x80;
        response[2] = 0;
        response[3] = 0;
        response[4..8].copy_from_slice(&request[4..8]);
        response[8..12].copy_from_slice(&1_u32.to_be_bytes());
        response[12..24].fill(0);
        response[44..60].fill(0);
        response[54..56].copy_from_slice(&[0xff, 0xff]);
        response[56..60].copy_from_slice(&[203, 0, 113, 9]);
        response
    }

    fn nat_pmp_response(request: &[u8]) -> Vec<u8> {
        if request.len() >= 24 && request[0] == 2 {
            let mut response = vec![0_u8; 8];
            response[0] = 0;
            response[1] = request[1] | 0x80;
            response[2..4].copy_from_slice(&1_u16.to_be_bytes());
            response[4..8].copy_from_slice(&1_u32.to_be_bytes());
            return response;
        }
        if request.len() == 2 && request[0] == 0 && request[1] == 0 {
            let mut response = vec![0_u8; 12];
            response[1] = 0x80;
            response[4..8].copy_from_slice(&1_u32.to_be_bytes());
            response[8..12].copy_from_slice(&[203, 0, 113, 9]);
            return response;
        }
        if request.len() == 12 && request[0] == 0 && matches!(request[1], 1 | 2) {
            let mut response = vec![0_u8; 16];
            response[1] = request[1] | 0x80;
            response[4..8].copy_from_slice(&1_u32.to_be_bytes());
            response[8..12].copy_from_slice(&request[4..8]);
            response[12..16].copy_from_slice(&request[8..12]);
            return response;
        }
        Vec::new()
    }
}
