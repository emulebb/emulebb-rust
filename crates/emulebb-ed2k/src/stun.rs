//! RFC 5389 STUN Binding probe for active UDP egress verification.
//!
//! Counterpart to the eMuleBB (`StunProbeSeams.h` / `PublicIpProbe.cpp`) and
//! libtorrent (`aux::stun_probe`) implementations; the three share one design:
//!
//! * race a fixed set of public STUN servers concurrently and accept the first
//!   valid reflexive address (resilience comes from the fan-out, not retransmits);
//! * each per-server probe binds and egress-pins the socket to the data-plane
//!   interface (`IP_UNICAST_IF` via [`pin_egress_to_interface`]) so the reflexive
//!   address reflects the real UDP egress (e.g. a VPN tunnel);
//! * each probe `connect()`s to its server so the kernel drops datagrams from any
//!   other source — an off-path host cannot inject a spoofed Binding response;
//! * single send, no retransmit;
//! * IPv4 gate only (matching emulebb-rust's IPv4-only policy).
//!
//! Hostname lookups follow the same route policy as the probe socket.
//!
//! [`pin_egress_to_interface`]: emulebb_kad_dht::socket_opts::pin_egress_to_interface

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use rand::Rng;
use tokio::net::UdpSocket;

use crate::{
    bound_dns::{BoundDnsHandle, resolve_ipv4_endpoint},
    networking::EgressBinding,
};

const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_FAMILY_IPV4: u8 = 0x01;
const STUN_HEADER_LEN: usize = 20;

/// Default per-server probe timeout, matching the eMuleBB/libtorrent probes (5s).
pub const DEFAULT_STUN_TIMEOUT: Duration = Duration::from_secs(5);

/// Public STUN servers raced by [`stun_probe`]. Kept in sync (same set, same
/// order) with `StunProbeSeams::GetStunIpv4ProbeServers` (eMuleBB) and the
/// libtorrent default list. Google is UDP-only on 19302; the rest answer on the
/// IANA STUN port 3478.
pub const DEFAULT_STUN_SERVERS: &[(&str, u16)] = &[
    ("stun.l.google.com", 19302),
    ("stun1.l.google.com", 19302),
    ("stun.cloudflare.com", 3478),
    ("stun.nextcloud.com", 3478),
];

/// Detailed result for VPN Guard/reporting callers that need to name the winning
/// STUN server instead of only the reflexive IPv4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StunProbeOutcome {
    pub endpoint: SocketAddrV4,
    pub server: String,
}

/// Race [`DEFAULT_STUN_SERVERS`] from a socket bound to `bind_ip` and return the
/// first reflexive public IPv4 observed. Fails only if every server fails.
///
/// `bind_ip` should be the resolved data-plane bind address (the VPN tunnel IP)
/// so the probe is egress-pinned exactly like the eD2k/Kad sockets; pass an
/// unspecified address (`0.0.0.0`) for a default-route baseline probe.
pub async fn stun_probe(
    binding: EgressBinding,
    dns: Option<&BoundDnsHandle>,
    timeout: Duration,
) -> Result<Ipv4Addr> {
    stun_probe_servers_for_binding(DEFAULT_STUN_SERVERS, binding, dns, timeout)
        .await
        .map(|outcome| *outcome.endpoint.ip())
}

/// Race an explicit server set, returning the first reflexive endpoint (ip:port).
/// See [`stun_probe`] (which discards the port). The port is the source port of
/// this probe socket's mapping toward the winning server and cannot identify
/// the port of a peer listener.
pub async fn stun_probe_servers(
    servers: &[(&'static str, u16)],
    bind_ip: Ipv4Addr,
    dns: Option<&BoundDnsHandle>,
    timeout: Duration,
) -> Result<SocketAddrV4> {
    stun_probe_servers_detailed(servers, bind_ip, dns, timeout)
        .await
        .map(|outcome| outcome.endpoint)
}

/// Race an explicit server set, returning the first reflexive endpoint plus the
/// server label. The error contains every failed server attempt so operational
/// logs and REST errors show the real fallback behavior.
pub async fn stun_probe_servers_detailed(
    servers: &[(&'static str, u16)],
    bind_ip: Ipv4Addr,
    dns: Option<&BoundDnsHandle>,
    timeout: Duration,
) -> Result<StunProbeOutcome> {
    stun_probe_servers_for_binding(
        servers,
        crate::networking::EgressBinding::new(
            bind_ip,
            crate::networking::EgressRoute::StrictInterface,
        ),
        dns,
        timeout,
    )
    .await
}

pub(crate) async fn stun_probe_servers_for_binding(
    servers: &[(&'static str, u16)],
    binding: EgressBinding,
    dns: Option<&BoundDnsHandle>,
    timeout: Duration,
) -> Result<StunProbeOutcome> {
    let mut set = tokio::task::JoinSet::new();
    for &(host, port) in servers {
        let binding = binding.clone();
        let dns = dns.cloned();
        set.spawn(async move {
            // Bound the whole per-server probe (DNS + connect + send + recv) with
            // one deadline, consistent with the libtorrent/eMuleBB probes.
            let label = format!("{host}:{port}");
            let result =
                match tokio::time::timeout(timeout, probe_one(host, port, binding, dns.as_ref()))
                    .await
                {
                    Ok(result) => result,
                    Err(_) => Err(anyhow!("timed out")),
                };
            (label, result)
        });
    }

    let mut errors = Vec::new();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((label, Ok(endpoint))) => {
                set.abort_all();
                return Ok(StunProbeOutcome {
                    endpoint,
                    server: label,
                });
            }
            Ok((label, Err(err))) => {
                errors.push(format!("{label}: {err:#}"));
            }
            Err(err) => errors.push(format!("task: {err}")),
        }
    }
    if errors.is_empty() {
        Err(anyhow!("no STUN servers configured"))
    } else {
        Err(anyhow!("{}", errors.join("; ")))
    }
}

/// Comparison of the reflexive endpoints observed for one ephemeral UDP socket
/// toward two sampled STUN servers. It measures outbound mappings for those
/// destinations only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StunEndpointComparison {
    SameEndpoint,
    DifferentEndpoint,
    Inconclusive,
}

#[derive(Debug, Clone, Copy)]
struct StunEndpointSample {
    server: SocketAddr,
    endpoint: SocketAddrV4,
}

/// Compare responses from two STUN servers using one ephemeral UDP socket
/// bound to the P2P egress. An equal result does not establish how the socket
/// maps toward other destinations. Incoming reachability needs separate
/// evidence tied to the listener.
pub async fn stun_compare_reflexive_endpoints(
    binding: EgressBinding,
    dns: Option<&BoundDnsHandle>,
    timeout: Duration,
) -> StunEndpointComparison {
    let bind_ip = binding.address;
    let mut hosts = DEFAULT_STUN_SERVERS.iter();
    let Some(&first) = hosts.next() else {
        return StunEndpointComparison::Inconclusive;
    };
    let Some(&second) = hosts.find(|(host, _)| *host != first.0) else {
        return StunEndpointComparison::Inconclusive;
    };

    let bind_if_index = match binding.interface_index("STUN endpoint comparison") {
        Ok(index) => index,
        Err(error) => {
            tracing::debug!("STUN endpoint comparison blocked by bind policy: {error:#}");
            return StunEndpointComparison::Inconclusive;
        }
    };
    let socket = match UdpSocket::bind(SocketAddr::new(IpAddr::V4(bind_ip), 0)).await {
        Ok(socket) => socket,
        Err(_) => return StunEndpointComparison::Inconclusive,
    };
    if emulebb_kad_dht::socket_opts::pin_egress_to_interface(
        socket2::SockRef::from(&socket),
        bind_if_index,
    )
    .is_err()
    {
        return StunEndpointComparison::Inconclusive;
    }

    let first = probe_endpoint_unconnected(&socket, &binding, dns, first.0, first.1, timeout).await;
    let second =
        probe_endpoint_unconnected(&socket, &binding, dns, second.0, second.1, timeout).await;
    compare_reflexive_endpoints(first, second)
}

fn compare_reflexive_endpoints(
    first: Option<StunEndpointSample>,
    second: Option<StunEndpointSample>,
) -> StunEndpointComparison {
    let (Some(first), Some(second)) = (first, second) else {
        return StunEndpointComparison::Inconclusive;
    };
    // Different DNS names can resolve to the same destination IP.
    if first.server.ip() == second.server.ip() {
        return StunEndpointComparison::Inconclusive;
    }
    if first.endpoint == second.endpoint {
        StunEndpointComparison::SameEndpoint
    } else {
        StunEndpointComparison::DifferentEndpoint
    }
}

/// Send one Binding request to `host:port` over an already-bound *unconnected*
/// socket. Match the expected server and transaction while keeping the socket
/// reusable for the second server.
async fn probe_endpoint_unconnected(
    socket: &UdpSocket,
    binding: &EgressBinding,
    dns: Option<&BoundDnsHandle>,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Option<StunEndpointSample> {
    tokio::time::timeout(timeout, async {
        let server = SocketAddr::V4(resolve_ipv4_endpoint(binding, dns, host, port).await.ok()?);
        let mut txid = [0u8; 12];
        rand::rng().fill_bytes(&mut txid);
        socket.send_to(&build_request(&txid), server).await.ok()?;
        let mut buf = [0u8; 1500];
        loop {
            let (len, from) = socket.recv_from(&mut buf).await.ok()?;
            if from == server
                && let Ok(endpoint) = parse_response(&buf[..len], &txid)
            {
                return Some(StunEndpointSample { server, endpoint });
            }
        }
    })
    .await
    .ok()
    .flatten()
}

/// One server probe: resolve, bind + egress-pin, `connect()`, single send, parse.
/// The caller bounds the whole probe with a timeout (see `stun_probe_servers`).
async fn probe_one(
    host: &'static str,
    port: u16,
    binding: EgressBinding,
    dns: Option<&BoundDnsHandle>,
) -> Result<SocketAddrV4> {
    let bind_ip = binding.address;
    let bind_if_index = binding.interface_index("STUN public IP probe")?;
    let server = resolve_ipv4_endpoint(&binding, dns, host, port)
        .await
        .with_context(|| format!("STUN endpoint resolution failed for {host}:{port}"))?;

    let mut txid = [0u8; 12];
    rand::rng().fill_bytes(&mut txid);
    let request = build_request(&txid);

    let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(bind_ip), 0))
        .await
        .with_context(|| format!("failed to bind STUN probe socket on {bind_ip}"))?;
    // Egress-pin to the tunnel interface (IP_UNICAST_IF) so the reflexive address
    // reflects the real UDP egress — solid VPN binding, identical to the eD2k/Kad
    // data-plane sockets.
    emulebb_kad_dht::socket_opts::pin_egress_to_interface(
        socket2::SockRef::from(&socket),
        bind_if_index,
    )
    .with_context(|| format!("failed to pin STUN probe egress for {bind_ip}"))?;

    // connect() so the kernel drops datagrams from any source other than the
    // server: defends a security gate from spoofed responses and lets us use
    // send()/recv() without inspecting the sender.
    socket
        .connect(SocketAddr::V4(server))
        .await
        .with_context(|| format!("failed to connect STUN probe socket to {server}"))?;
    // Single send, no retransmit: resilience is the multi-server race.
    socket
        .send(&request)
        .await
        .with_context(|| format!("failed to send STUN binding request to {server}"))?;

    let mut buf = [0u8; 1500];
    let len = socket
        .recv(&mut buf)
        .await
        .with_context(|| format!("failed to receive STUN response from {server}"))?;

    parse_response(&buf[..len], &txid)
        .with_context(|| format!("invalid STUN binding response from {server}"))
}

/// Build the 20-byte STUN Binding Request: type, zero length, magic cookie, and
/// the 96-bit transaction id (no attributes).
fn build_request(txid: &[u8; 12]) -> [u8; STUN_HEADER_LEN] {
    let mut req = [0u8; STUN_HEADER_LEN];
    req[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    // bytes 2..4 (message length) stay 0 — the request carries no attributes.
    req[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    req[8..20].copy_from_slice(txid);
    req
}

/// Parse a STUN Binding Success response and extract the reflexive IPv4 endpoint
/// (address + port) from its `XOR-MAPPED-ADDRESS` (preferred) or legacy
/// `MAPPED-ADDRESS` attribute. IPv6 mapped addresses are skipped (project is
/// IPv4-only). The returned endpoint identifies the outbound probe socket's
/// mapping toward its STUN server. Peer listener endpoints come from their own
/// binding and reachability evidence.
fn parse_response(buf: &[u8], txid: &[u8; 12]) -> Result<SocketAddrV4> {
    if buf.len() < STUN_HEADER_LEN {
        bail!("response too short ({} bytes)", buf.len());
    }
    if u16::from_be_bytes([buf[0], buf[1]]) != STUN_BINDING_SUCCESS {
        bail!("not a STUN binding success response");
    }
    if u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) != STUN_MAGIC_COOKIE {
        bail!("bad STUN magic cookie");
    }
    if &buf[8..20] != txid {
        bail!("STUN transaction id mismatch");
    }

    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let total = buf.len().min(STUN_HEADER_LEN + msg_len);
    let mut pos = STUN_HEADER_LEN;
    while pos + 4 <= total {
        let attr_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let alen = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        let vpos = pos + 4;
        if vpos + alen > total {
            break;
        }

        if (attr_type == ATTR_XOR_MAPPED_ADDRESS || attr_type == ATTR_MAPPED_ADDRESS) && alen >= 8 {
            // value layout: reserved(1) family(1) port(2) address(4 for IPv4)
            let family = buf[vpos + 1];
            if family == STUN_FAMILY_IPV4 {
                let mut port = u16::from_be_bytes([buf[vpos + 2], buf[vpos + 3]]);
                let mut addr = u32::from_be_bytes([
                    buf[vpos + 4],
                    buf[vpos + 5],
                    buf[vpos + 6],
                    buf[vpos + 7],
                ]);
                if attr_type == ATTR_XOR_MAPPED_ADDRESS {
                    addr ^= STUN_MAGIC_COOKIE;
                    port ^= (STUN_MAGIC_COOKIE >> 16) as u16;
                }
                return Ok(SocketAddrV4::new(Ipv4Addr::from(addr), port));
            }
            // family 0x02 (IPv6): intentionally skipped, IPv4-only client.
        }
        // attributes are padded to a 4-byte boundary
        pos = vpos + ((alen + 3) & !3);
    }
    bail!("no IPv4 mapped-address attribute in response")
}

#[cfg(test)]
mod tests {
    use super::*;

    const TXID: [u8; 12] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];

    #[test]
    fn build_request_has_correct_header() {
        let req = build_request(&TXID);
        assert_eq!(u16::from_be_bytes([req[0], req[1]]), STUN_BINDING_REQUEST);
        // no attributes -> message length 0
        assert_eq!(u16::from_be_bytes([req[2], req[3]]), 0);
        assert_eq!(
            u32::from_be_bytes([req[4], req[5], req[6], req[7]]),
            STUN_MAGIC_COOKIE
        );
        assert_eq!(&req[8..20], &TXID);
    }

    /// Build a Binding Success response carrying a single mapped-address
    /// attribute (xor-encoded when `xor` is set) for `ip:port`.
    fn success_response(ip: Ipv4Addr, port: u16, xor: bool, txid: &[u8; 12]) -> Vec<u8> {
        let attr_type = if xor {
            ATTR_XOR_MAPPED_ADDRESS
        } else {
            ATTR_MAPPED_ADDRESS
        };
        let (enc_port, enc_addr) = if xor {
            (
                port ^ (STUN_MAGIC_COOKIE >> 16) as u16,
                u32::from(ip) ^ STUN_MAGIC_COOKIE,
            )
        } else {
            (port, u32::from(ip))
        };

        let mut attr = Vec::new();
        attr.push(0x00); // reserved
        attr.push(STUN_FAMILY_IPV4); // family
        attr.extend_from_slice(&enc_port.to_be_bytes());
        attr.extend_from_slice(&enc_addr.to_be_bytes());

        let mut msg = Vec::new();
        msg.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        msg.extend_from_slice(&(attr.len() as u16 + 4).to_be_bytes()); // attr header + value
        msg.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        msg.extend_from_slice(txid);
        msg.extend_from_slice(&attr_type.to_be_bytes());
        msg.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        msg.extend_from_slice(&attr);
        msg
    }

    #[test]
    fn parses_xor_mapped_address() {
        let ip = Ipv4Addr::new(203, 0, 113, 7);
        let msg = success_response(ip, 51413, true, &TXID);
        assert_eq!(
            parse_response(&msg, &TXID).unwrap(),
            SocketAddrV4::new(ip, 51413)
        );
    }

    #[tokio::test]
    async fn mapping_probe_waits_for_the_expected_endpoint_and_transaction() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let wrong_port = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let respond = async {
            let mut request = [0; STUN_HEADER_LEN];
            let (_, requester) = server.recv_from(&mut request).await.unwrap();
            let txid: [u8; 12] = request[8..20].try_into().unwrap();
            let mut stale = txid;
            stale[0] ^= 1;
            let mapped_ip = Ipv4Addr::new(203, 0, 113, 7);
            wrong_port
                .send_to(&success_response(mapped_ip, 10_000, true, &txid), requester)
                .await
                .unwrap();
            server
                .send_to(
                    &success_response(mapped_ip, 20_000, true, &stale),
                    requester,
                )
                .await
                .unwrap();
            server.send_to(&[0; 3], requester).await.unwrap();
            server
                .send_to(&success_response(mapped_ip, 30_000, true, &txid), requester)
                .await
                .unwrap();
        };
        let timeout = Duration::from_secs(5);
        let binding = EgressBinding::new(
            Ipv4Addr::LOCALHOST,
            crate::networking::EgressRoute::StrictInterface,
        );
        let (mapped, ()) = tokio::join!(
            probe_endpoint_unconnected(&client, &binding, None, "127.0.0.1", port, timeout),
            async { tokio::time::timeout(timeout, respond).await.unwrap() },
        );
        let mapped = mapped.expect("valid response from the expected server");
        assert_eq!(mapped.server, server.local_addr().unwrap());
        assert_eq!(
            mapped.endpoint,
            SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 30_000)
        );
    }

    #[tokio::test]
    async fn mapping_probe_keeps_its_original_deadline_after_an_invalid_reply() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        let timeout = Duration::from_millis(100);
        let respond = async {
            let mut request = [0; STUN_HEADER_LEN];
            let (_, requester) = server.recv_from(&mut request).await.unwrap();
            server.send_to(&[0; 3], requester).await.unwrap();
        };
        let started = tokio::time::Instant::now();
        let binding = EgressBinding::new(
            Ipv4Addr::LOCALHOST,
            crate::networking::EgressRoute::StrictInterface,
        );
        let (mapped, ()) = tokio::join!(
            probe_endpoint_unconnected(&client, &binding, None, "127.0.0.1", port, timeout),
            async {
                tokio::time::timeout(Duration::from_secs(5), respond)
                    .await
                    .unwrap()
            },
        );
        assert!(mapped.is_none());
        assert!(started.elapsed() >= timeout);
    }

    #[test]
    fn parses_legacy_mapped_address() {
        let ip = Ipv4Addr::new(198, 51, 100, 42);
        let msg = success_response(ip, 4662, false, &TXID);
        assert_eq!(
            parse_response(&msg, &TXID).unwrap(),
            SocketAddrV4::new(ip, 4662)
        );
    }

    #[test]
    fn compares_the_full_reflexive_endpoint_for_distinct_destinations() {
        let first = StunEndpointSample {
            server: "192.0.2.1:3478".parse().unwrap(),
            endpoint: "203.0.113.1:50000".parse().unwrap(),
        };
        let second = StunEndpointSample {
            server: "192.0.2.2:3478".parse().unwrap(),
            ..first
        };
        assert_eq!(
            compare_reflexive_endpoints(Some(first), Some(second)),
            StunEndpointComparison::SameEndpoint
        );

        for endpoint in ["203.0.113.2:50000", "203.0.113.1:50001"] {
            let changed = StunEndpointSample {
                endpoint: endpoint.parse().unwrap(),
                ..second
            };
            assert_eq!(
                compare_reflexive_endpoints(Some(first), Some(changed)),
                StunEndpointComparison::DifferentEndpoint
            );
        }

        assert_eq!(
            compare_reflexive_endpoints(Some(first), None),
            StunEndpointComparison::Inconclusive
        );
    }

    #[test]
    fn comparison_requires_distinct_destination_ips() {
        let first = StunEndpointSample {
            server: "192.0.2.1:3478".parse().unwrap(),
            endpoint: "203.0.113.1:50000".parse().unwrap(),
        };
        for server in ["192.0.2.1:3478", "192.0.2.1:19302"] {
            let second = StunEndpointSample {
                server: server.parse().unwrap(),
                ..first
            };
            assert_eq!(
                compare_reflexive_endpoints(Some(first), Some(second)),
                StunEndpointComparison::Inconclusive
            );
        }
    }

    #[tokio::test]
    async fn detailed_stun_probe_reports_every_failed_server() {
        let err = stun_probe_servers_detailed(
            &[("invalid.invalid", 3478), ("also.invalid", 3478)],
            Ipv4Addr::new(203, 0, 113, 234),
            None,
            Duration::from_millis(1),
        )
        .await
        .expect_err("unassigned bind IP must make every attempted server fail");
        let text = err.to_string();
        assert!(text.contains("invalid.invalid:3478"));
        assert!(text.contains("also.invalid:3478"));
    }

    #[tokio::test]
    async fn public_ip_probe_requires_resolved_bind_interface_index_before_dns() {
        let err = probe_one(
            "invalid.invalid",
            3478,
            crate::networking::EgressBinding::new(
                Ipv4Addr::new(203, 0, 113, 234),
                crate::networking::EgressRoute::StrictInterface,
            ),
            None,
        )
        .await
        .expect_err("unassigned bind IP must fail closed before STUN DNS lookup");

        assert!(
            err.to_string()
                .contains("not assigned to a local interface")
        );
    }

    #[test]
    fn rejects_transaction_id_mismatch() {
        let msg = success_response(Ipv4Addr::new(203, 0, 113, 7), 1234, true, &TXID);
        let mut wrong = TXID;
        wrong[0] ^= 0xff;
        assert!(parse_response(&msg, &wrong).is_err());
    }

    #[test]
    fn rejects_bad_magic_cookie() {
        let mut msg = success_response(Ipv4Addr::new(203, 0, 113, 7), 1234, true, &TXID);
        msg[4] ^= 0xff;
        assert!(parse_response(&msg, &TXID).is_err());
    }

    #[test]
    fn rejects_non_success_type() {
        let mut msg = success_response(Ipv4Addr::new(203, 0, 113, 7), 1234, true, &TXID);
        msg[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
        assert!(parse_response(&msg, &TXID).is_err());
    }

    #[test]
    fn rejects_short_response() {
        assert!(parse_response(&[0u8; 8], &TXID).is_err());
    }

    #[test]
    fn skips_ipv6_attribute_and_reports_missing() {
        // A success response whose only mapped-address attribute is IPv6 must be
        // reported as "no IPv4 address" rather than mis-parsed.
        let mut msg = Vec::new();
        msg.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        msg.extend_from_slice(&(24u16).to_be_bytes()); // attr header(4) + value(20)
        msg.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        msg.extend_from_slice(&TXID);
        msg.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        msg.extend_from_slice(&(20u16).to_be_bytes());
        msg.push(0x00); // reserved
        msg.push(0x02); // family = IPv6
        msg.extend_from_slice(&[0u8; 2]); // port
        msg.extend_from_slice(&[0u8; 16]); // 128-bit address
        assert!(parse_response(&msg, &TXID).is_err());
    }
}
