//! Forward IPv4 resolution on an admitted interface, with explicit nameservers.

use std::{
    fmt,
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    pin::Pin,
    sync::{Arc, Weak},
    time::Duration,
};

use emulebb_settings::product::{MAX_DNS_SERVERS, is_dns_server_endpoint};
use hickory_resolver::{
    Resolver,
    config::{ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig},
    net::runtime::{RuntimeProvider, Spawn, TokioTime, iocompat::AsyncIoTokioAsStd},
    proto::rr::RData,
};
use parking_lot::Mutex;
use socket2::SockRef;
use tokio::{
    net::{TcpSocket, TcpStream, UdpSocket},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_util::sync::CancellationToken;

use crate::networking::{EgressBinding, EgressRoute};

const MAX_IPV4_ENDPOINTS: usize = 4;
const MAX_IN_FLIGHT_LOOKUPS: usize = 16;
const DNS_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(2);
const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

type TaskOwner = Mutex<JoinSet<()>>;
type SocketFuture<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send>>;

/// Shared reference to a resolver owned by one P2P runtime generation.
/// Equality identifies the same live resolver instance in connect plans.
#[derive(Clone)]
pub struct BoundDnsHandle(Arc<BoundDnsResolver>);

impl BoundDnsHandle {
    /// Whether this binding currently has a resolver for hostname queries.
    #[must_use]
    pub fn can_resolve_hostnames(&self) -> bool {
        self.0.resolver.is_some() && !self.0.cancel.is_cancelled()
    }

    /// Observe retirement while using endpoints obtained from this resolver.
    pub(crate) fn cancellation_token(&self) -> CancellationToken {
        self.0.cancel.clone()
    }
}

impl From<BoundDnsResolver> for BoundDnsHandle {
    fn from(resolver: BoundDnsResolver) -> Self {
        Self(Arc::new(resolver))
    }
}

impl fmt::Debug for BoundDnsHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundDnsHandle").finish_non_exhaustive()
    }
}

impl PartialEq for BoundDnsHandle {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for BoundDnsHandle {}

/// Resolve a P2P destination with the same routing policy as its data socket.
///
/// IPv4 literals require no DNS I/O; the caller still owns data socket pinning.
/// Only an explicitly direct route may use the system resolver. Strict routes
/// must supply the resolver for this exact source binding.
pub async fn resolve_ipv4_endpoint(
    binding: &EgressBinding,
    dns: Option<&BoundDnsHandle>,
    host: &str,
    port: u16,
) -> io::Result<SocketAddrV4> {
    resolve_ipv4_endpoints(binding, dns, host, port)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no IPv4 address resolved"))
}

/// Resolve up to four distinct IPv4 endpoints in answer order under the same
/// routing rules as [`resolve_ipv4_endpoint`].
pub async fn resolve_ipv4_endpoints(
    binding: &EgressBinding,
    dns: Option<&BoundDnsHandle>,
    host: &str,
    port: u16,
) -> io::Result<Vec<SocketAddrV4>> {
    if port == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "zero target port",
        ));
    }
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        return Ok(vec![SocketAddrV4::new(address, port)]);
    }
    let endpoints = match dns {
        Some(dns) if &dns.0.binding == binding => dns.0.resolve(host, port).await?,
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "selected-interface DNS resolver belongs to a different binding",
            ));
        }
        None if binding.route == EgressRoute::DirectSystemRoute => ordered_endpoints(
            tokio::net::lookup_host((host, port))
                .await?
                .filter_map(|endpoint| match endpoint {
                    SocketAddr::V4(endpoint) => Some(endpoint),
                    SocketAddr::V6(_) => None,
                }),
        ),
        None => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "hostname lookup requires a selected-interface DNS resolver",
            ));
        }
    };
    if endpoints.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no IPv4 address resolved",
        ));
    }
    Ok(endpoints)
}

// WHY: Repeated A records must not displace a usable alternate within the
// shared per-destination budget for server dials and file-link admission.
fn ordered_endpoints(answers: impl Iterator<Item = SocketAddrV4>) -> Vec<SocketAddrV4> {
    let mut endpoints = Vec::with_capacity(MAX_IPV4_ENDPOINTS);
    for endpoint in answers {
        if !endpoints.contains(&endpoint) {
            endpoints.push(endpoint);
            if endpoints.len() == MAX_IPV4_ENDPOINTS {
                break;
            }
        }
    }
    endpoints
}

/// A selected-interface resolver owned by one P2P runtime generation.
///
/// Use a new resolver when the admitted binding or server list changes. Cancel
/// the runtime's token before retirement to stop lookups and close DNS sockets,
/// including idle TCP streams. Drop also revokes this resolver. Callers that
/// keep a returned endpoint still need to pin their own destination sockets.
pub struct BoundDnsResolver {
    binding: EgressBinding,
    cancel: CancellationToken,
    resolver: Option<Resolver<BoundDnsRuntime>>,
    tasks: Arc<TaskOwner>,
    query_slots: Semaphore,
}

impl BoundDnsResolver {
    /// Only explicitly supplied IPv4 DNS server endpoints are used. An empty
    /// list still permits numeric targets, but hostname queries fail locally.
    /// Local DNS stubs are rejected because their upstream route is independent
    /// of the application's interface pin.
    pub fn new(
        binding: EgressBinding,
        nameservers: &[SocketAddrV4],
        runtime_cancel: &CancellationToken,
    ) -> io::Result<Self> {
        if nameservers.len() > MAX_DNS_SERVERS
            || nameservers
                .iter()
                .any(|&server| !is_dns_server_endpoint(server))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bound DNS requires up to eight unicast, non-loopback IPv4 nameservers",
            ));
        }
        Self::build(binding, nameservers, runtime_cancel)
    }

    fn build(
        binding: EgressBinding,
        nameservers: &[SocketAddrV4],
        runtime_cancel: &CancellationToken,
    ) -> io::Result<Self> {
        let cancel = runtime_cancel.child_token();
        let tasks = Arc::new(Mutex::new(JoinSet::new()));
        let resolver = (!nameservers.is_empty())
            .then(|| {
                let servers = nameservers
                    .iter()
                    .map(|server| {
                        let mut udp = ConnectionConfig::udp();
                        let mut tcp = ConnectionConfig::tcp();
                        udp.port = server.port();
                        tcp.port = server.port();
                        NameServerConfig::new((*server.ip()).into(), true, vec![udp, tcp])
                    })
                    .collect::<Vec<_>>();
                let runtime = BoundDnsRuntime {
                    binding: binding.clone(),
                    handle: DnsTaskHandle {
                        cancel: cancel.clone(),
                        tasks: Arc::downgrade(&tasks),
                    },
                };
                let mut resolver = Resolver::builder_with_config(
                    ResolverConfig::from_name_servers(servers),
                    runtime,
                );
                let options = resolver.options_mut();
                options.use_hosts_file = ResolveHosts::Never;
                options.timeout = DNS_ATTEMPT_TIMEOUT;
                options.attempts = 1;
                options.num_concurrent_reqs = 1;
                resolver.build().map_err(io::Error::other)
            })
            .transpose()?;
        Ok(Self {
            binding,
            cancel,
            resolver,
            tasks,
            query_slots: Semaphore::new(MAX_IN_FLIGHT_LOOKUPS),
        })
    }

    /// Resolve up to four distinct IPv4 endpoints using only this runtime's selected interface.
    /// Literal IPv4 addresses perform no DNS I/O.
    pub async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddrV4>> {
        if self.cancel.is_cancelled() {
            return Err(cancelled());
        }
        selected_interface_index(&self.binding)?;
        if port == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero target port",
            ));
        }
        if let Ok(address) = host.parse::<Ipv4Addr>() {
            return Ok(vec![SocketAddrV4::new(address, port)]);
        }
        let resolver = self.resolver.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no selected-interface DNS nameserver",
            )
        })?;
        let pending = async {
            let _permit = self.query_slots.acquire().await.map_err(io::Error::other)?;
            let response = resolver.ipv4_lookup(host).await.map_err(io::Error::other)?;
            let answers = response
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::A(address) => Some(SocketAddrV4::new(address.0, port)),
                    _ => None,
                });
            let endpoints = ordered_endpoints(answers);
            if endpoints.is_empty() {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no DNS A records"));
            }
            Ok(endpoints)
        };
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(cancelled()),
            result = timeout(DNS_LOOKUP_TIMEOUT, pending) => result?,
        }
    }
}

impl Drop for BoundDnsResolver {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.tasks.lock().abort_all();
    }
}

#[derive(Clone)]
struct DnsTaskHandle {
    cancel: CancellationToken,
    // WHY: Hickory's UDP connection owns a cloned runtime provider. A strong
    // task owner here would keep the connection and its owner alive in a cycle.
    tasks: Weak<TaskOwner>,
}

impl Spawn for DnsTaskHandle {
    fn spawn_bg(&mut self, future: impl Future<Output = ()> + Send + 'static) {
        if let Some(tasks) = self.tasks.upgrade() {
            let cancel = self.cancel.clone();
            let mut tasks = tasks.lock();
            while tasks.try_join_next().is_some() {}
            tasks.spawn(async move {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => {}
                    _ = future => {}
                }
            });
        }
    }
}

#[derive(Clone)]
struct BoundDnsRuntime {
    binding: EgressBinding,
    handle: DnsTaskHandle,
}

impl RuntimeProvider for BoundDnsRuntime {
    type Handle = DnsTaskHandle;
    type Timer = TokioTime;
    type Udp = UdpSocket;
    type Tcp = AsyncIoTokioAsStd<TcpStream>;

    fn create_handle(&self) -> Self::Handle {
        self.handle.clone()
    }

    fn connect_tcp(
        &self,
        server: SocketAddr,
        _local: Option<SocketAddr>,
        timeout_override: Option<Duration>,
    ) -> SocketFuture<Self::Tcp> {
        let binding = self.binding.clone();
        let cancel = self.handle.cancel.clone();
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(cancelled());
            }
            let index = selected_interface_index(&binding)?;
            let socket = TcpSocket::new_v4()?;
            socket.bind(SocketAddr::V4(SocketAddrV4::new(binding.address, 0)))?;
            emulebb_kad_net::socket_opts::pin_egress_to_interface(
                SockRef::from(&socket),
                Some(index),
            )?;
            tokio::select! {
                biased;
                () = cancel.cancelled() => Err(cancelled()),
                result = timeout(timeout_override.unwrap_or(DNS_ATTEMPT_TIMEOUT), socket.connect(server)) => {
                    Ok(AsyncIoTokioAsStd(result??))
                }
            }
        })
    }

    fn bind_udp(&self, local: SocketAddr, _server: SocketAddr) -> SocketFuture<Self::Udp> {
        let binding = self.binding.clone();
        let cancel = self.handle.cancel.clone();
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(cancelled());
            }
            let index = selected_interface_index(&binding)?;
            // Preserve any source port Hickory selected while enforcing our own
            // source address and interface.
            let socket = UdpSocket::bind(SocketAddrV4::new(binding.address, local.port())).await?;
            emulebb_kad_net::socket_opts::pin_egress_to_interface(
                SockRef::from(&socket),
                Some(index),
            )?;
            Ok(socket)
        })
    }
}

/// Inspect only DNS servers assigned to the admitted adapter. Linux targets
/// currently require explicit resolver endpoints for an interface-bound route.
#[cfg(windows)]
pub fn selected_interface_nameservers(binding: &EgressBinding) -> Vec<SocketAddrV4> {
    let EgressRoute::AdmittedInterface(interface) = &binding.route else {
        return Vec::new();
    };
    let Ok(adapters) = ipconfig::get_adapters() else {
        return Vec::new();
    };
    let mut matching = adapters.iter().filter(|adapter| {
        adapter.adapter_name().eq_ignore_ascii_case(interface.key())
            && adapter.ip_addresses().contains(&binding.address.into())
    });
    let Some(adapter) = matching.next().filter(|_| matching.next().is_none()) else {
        return Vec::new();
    };
    let mut servers = Vec::new();
    for &address in adapter.dns_servers() {
        if let std::net::IpAddr::V4(address) = address {
            let server = SocketAddrV4::new(address, 53);
            if is_dns_server_endpoint(server)
                && !servers.contains(&server)
                && servers.len() < MAX_DNS_SERVERS
            {
                servers.push(server);
            }
        }
    }
    servers
}

#[cfg(not(windows))]
pub fn selected_interface_nameservers(_binding: &EgressBinding) -> Vec<SocketAddrV4> {
    Vec::new()
}

fn selected_interface_index(binding: &EgressBinding) -> io::Result<u32> {
    binding
        .interface_index("bound DNS")
        .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error.to_string()))?
        .filter(|index| *index != 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "no selected DNS interface"))
}

fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::Interrupted, "bound DNS runtime revoked")
}

#[cfg(test)]
mod tests;
