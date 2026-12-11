//! Bound public-IPv4 egress probes for the VPN Guard (eMuleBB `PublicIpProbe`).
//!
//! Verify the *observed* public exit of the P2P data plane two independent ways,
//! each from a socket bound **and** egress-pinned (`IP_UNICAST_IF`) to the active
//! tunnel interface — exactly the pin the eD2k/Kad data-plane sockets use — so we
//! check the real egress, not a routing assumption:
//!
//! * [`http_probe`] — the **TCP** leg: an HTTP/1.0 GET to a plain-text IP echo
//!   (parity with `PublicIpProbe::StartBoundPublicIpv4Probe`).
//! * [`stun_probe_bound`] — the **UDP** leg: a STUN Binding Request (parity with
//!   `PublicIpProbe::StartBoundStunIpv4Probe`), delegating to [`crate::stun`].
//!
//! The VPN Guard requires independently observed allowlisted addresses from both
//! bound legs. The TCP probe is plain HTTP and cannot authorize P2P by itself.
//! A provider outage or an out-of-range observation keeps the guard closed.
//! See `emulebb-core` `vpn_guard`. Provider/server lists mirror
//! `PublicIpProbeSeams.h` / `StunProbeSeams.h`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpSocket;
use tracing::{debug, warn};

use crate::{
    bound_dns::{BoundDnsHandle, resolve_ipv4_endpoint},
    networking::EgressBinding,
};

/// HTTP IPv4-echo providers (host, path), tried in order. Mirrors
/// `PublicIpProbeSeams::GetPublicIpv4ProbeProviders`. Plain HTTP (port 80),
/// bodies are the bare IPv4.
const HTTP_PROVIDERS: &[(&str, &str)] = &[
    ("api.ipify.org", "/"),
    ("ipv4.icanhazip.com", "/"),
    ("checkip.amazonaws.com", "/"),
    ("v4.ident.me", "/"),
    ("ipecho.net", "/plain"),
];

/// One bound egress-probe outcome. Field parity with eMuleBB
/// `PublicIpProbe::SBoundPublicIpv4ProbeResult` (the subset the guard verdict and
/// REST status need).
#[derive(Debug, Clone, Default)]
pub struct BoundProbeResult {
    /// Whether the probe was attempted (false only when it could not start).
    pub attempted: bool,
    /// Whether a public IPv4 was resolved.
    pub succeeded: bool,
    /// The resolved public IPv4, when `succeeded`.
    pub public_ip: Option<Ipv4Addr>,
    /// The provider URL / STUN server label that answered (or was last tried).
    pub provider: String,
    /// The failure detail when `!succeeded`.
    pub error: Option<String>,
}

impl BoundProbeResult {
    fn success(public_ip: Ipv4Addr, provider: String) -> Self {
        Self {
            attempted: true,
            succeeded: true,
            public_ip: Some(public_ip),
            provider,
            error: None,
        }
    }

    fn failure(provider: String, error: String) -> Self {
        Self {
            attempted: true,
            succeeded: false,
            public_ip: None,
            provider,
            error: Some(error),
        }
    }
}

/// TCP/HTTP egress leg: GET a bare-IPv4 echo from a socket bound + egress-pinned to
/// `bind_ip`'s tunnel interface. Tries each provider until one resolves an IPv4;
/// returns the last failure otherwise. Never `Err` (the outcome is the result).
pub async fn http_probe(
    binding: &EgressBinding,
    dns: Option<&BoundDnsHandle>,
    timeout: Duration,
) -> BoundProbeResult {
    let bind_ip = binding.address;
    let bind_if_index = match binding.interface_index("public IP HTTP probe") {
        Ok(index) => index,
        Err(err) => return BoundProbeResult::failure("http".to_string(), err.to_string()),
    };
    let mut attempts = Vec::new();
    for &(host, path) in HTTP_PROVIDERS {
        let provider = format!("http://{host}{path}");
        debug!(provider = %provider, bind_ip = %bind_ip, ?bind_if_index, "VPN Guard HTTP public IPv4 probe attempt");
        match tokio::time::timeout(timeout, http_probe_one(binding, dns, host, path)).await {
            Ok(Ok(ip)) => {
                debug!(provider = %provider, bind_ip = %bind_ip, ?bind_if_index, public_ip = %ip, "VPN Guard HTTP public IPv4 probe succeeded");
                return BoundProbeResult::success(ip, provider);
            }
            Ok(Err(err)) => {
                let detail = err.to_string();
                warn!(provider = %provider, bind_ip = %bind_ip, ?bind_if_index, error = %detail, "VPN Guard HTTP public IPv4 probe failed");
                attempts.push(format!("{provider}: {detail}"));
            }
            Err(_) => {
                warn!(provider = %provider, bind_ip = %bind_ip, ?bind_if_index, "VPN Guard HTTP public IPv4 probe timed out");
                attempts.push(format!("{provider}: HTTP probe timed out"));
            }
        }
    }
    BoundProbeResult::failure(
        "http".to_string(),
        if attempts.is_empty() {
            "no HTTP providers".to_string()
        } else {
            attempts.join("; ")
        },
    )
}

/// One provider: resolve, bind + egress-pin the TCP socket, connect(:80), send a
/// minimal GET, read the response, parse the first IPv4 from the body.
async fn http_probe_one(
    binding: &EgressBinding,
    dns: Option<&BoundDnsHandle>,
    host: &str,
    path: &str,
) -> Result<Ipv4Addr> {
    let server = resolve_ipv4_endpoint(binding, dns, host, 80)
        .await
        .with_context(|| format!("HTTP probe endpoint resolution failed for {host}"))?;

    let bind_ip = binding.address;
    let bind_if_index = binding.interface_index("public IP HTTP probe")?;
    let socket = TcpSocket::new_v4().context("failed to create HTTP probe socket")?;
    socket
        .bind(SocketAddr::new(IpAddr::V4(bind_ip), 0))
        .with_context(|| format!("failed to bind HTTP probe socket on {bind_ip}"))?;
    // Egress-pin to the tunnel interface before connect so the request leaves via
    // the tunnel — identical to the eD2k/Kad data-plane sockets.
    emulebb_kad_dht::socket_opts::pin_egress_to_interface(
        socket2::SockRef::from(&socket),
        bind_if_index,
    )
    .with_context(|| format!("failed to pin HTTP probe egress for {bind_ip}"))?;

    let mut stream = socket
        .connect(SocketAddr::V4(server))
        .await
        .with_context(|| format!("failed to connect HTTP probe to {server}"))?;

    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: eMuleBB/1\r\nAccept: text/plain\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .with_context(|| format!("failed to send HTTP probe request to {host}"))?;

    let mut response = Vec::with_capacity(1024);
    stream
        .take(64 * 1024)
        .read_to_end(&mut response)
        .await
        .with_context(|| format!("failed to read HTTP probe response from {host}"))?;

    parse_http_probe_response(&String::from_utf8_lossy(&response))
        .with_context(|| format!("invalid HTTP probe response from {host}"))
}

fn parse_http_probe_response(response: &str) -> Result<Ipv4Addr> {
    let (head, body) = response
        .split_once("\r\n\r\n")
        .context("incomplete HTTP response headers")?;
    let status_line = head.split("\r\n").next().unwrap_or_default();
    let mut status_fields = status_line.splitn(3, ' ');
    let version = status_fields.next().unwrap_or_default();
    let code = status_fields.next().unwrap_or_default();
    let reason = status_fields.next().context("invalid HTTP status line")?;
    anyhow::ensure!(
        matches!(version, "HTTP/1.0" | "HTTP/1.1")
            && code.len() == 3
            && code.bytes().all(|byte| byte.is_ascii_digit())
            && reason
                .bytes()
                .all(|byte| byte == b'\t' || byte >= b' ' && byte != 0x7f),
        "invalid HTTP status line"
    );
    let code: u16 = code.parse().context("invalid HTTP status code")?;
    anyhow::ensure!(
        (200..300).contains(&code),
        "HTTP probe returned status {code}"
    );
    first_ipv4_in(body).context("no IPv4 in HTTP response body")
}

/// UDP/STUN egress leg: delegate to the bound + egress-pinned STUN probe.
pub async fn stun_probe_bound(
    binding: EgressBinding,
    dns: Option<&BoundDnsHandle>,
    timeout: Duration,
) -> BoundProbeResult {
    let bind_ip = binding.address;
    debug!(bind_ip = %bind_ip, server_count = crate::stun::DEFAULT_STUN_SERVERS.len(), "VPN Guard STUN public IPv4 probe starting");
    match crate::stun::stun_probe_servers_for_binding(
        crate::stun::DEFAULT_STUN_SERVERS,
        binding,
        dns,
        timeout,
    )
    .await
    {
        Ok(outcome) => {
            let ip = *outcome.endpoint.ip();
            debug!(provider = %outcome.server, bind_ip = %bind_ip, public_ip = %ip, "VPN Guard STUN public IPv4 probe succeeded");
            BoundProbeResult::success(ip, outcome.server)
        }
        Err(err) => {
            let detail = err.to_string();
            warn!(bind_ip = %bind_ip, error = %detail, "VPN Guard STUN public IPv4 probe failed");
            BoundProbeResult::failure("stun".to_string(), detail)
        }
    }
}

/// First IPv4 dotted-quad appearing in `text` (echo bodies are the bare IP, maybe
/// with trailing whitespace; be tolerant of surrounding markup).
fn first_ipv4_in(text: &str) -> Option<Ipv4Addr> {
    let mut token = String::new();
    for ch in text.chars().chain(std::iter::once(' ')) {
        if ch.is_ascii_digit() || ch == '.' {
            token.push(ch);
        } else {
            if let Ok(ip) = token.parse::<Ipv4Addr>() {
                return Some(ip);
            }
            token.clear();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_probe_response_uses_ipv4_from_the_successful_body() {
        for version in ["HTTP/1.0", "HTTP/1.1"] {
            let response = format!("{version} 200 OK\r\nX-Other-IP: 1.1.1.1\r\n\r\n8.8.4.4\n");
            assert_eq!(
                parse_http_probe_response(&response).unwrap(),
                Ipv4Addr::new(8, 8, 4, 4)
            );
        }
        let header_only = "HTTP/1.1 200 OK\r\nX-Other-IP: 1.1.1.1\r\n\r\n";
        assert!(parse_http_probe_response(header_only).is_err());
    }

    #[test]
    fn http_probe_response_rejects_non_success_status() {
        for status in ["302 Found", "404 Not Found", "503 Service Unavailable"] {
            let response = format!("HTTP/1.1 {status}\r\n\r\n8.8.4.4");
            assert!(parse_http_probe_response(&response).is_err());
        }
    }

    #[test]
    fn http_probe_response_rejects_malformed_status_and_incomplete_headers() {
        for response in [
            "HTTP/1.1 200 OK\r\nX-Incomplete: 8.8.4.4",
            "HTTP/2 200 OK\r\n\r\n8.8.4.4",
            "HTTP/1.1 +200 OK\r\n\r\n8.8.4.4",
            "HTTP/1.1 200\tOK\r\n\r\n8.8.4.4",
            "8.8.4.4",
        ] {
            assert!(parse_http_probe_response(response).is_err(), "{response:?}");
        }
    }

    #[test]
    fn parses_bare_ipv4_body() {
        assert_eq!(
            first_ipv4_in("203.0.113.7\n"),
            Some(Ipv4Addr::new(203, 0, 113, 7))
        );
        assert_eq!(
            first_ipv4_in("  8.8.4.4  "),
            Some(Ipv4Addr::new(8, 8, 4, 4))
        );
    }

    #[test]
    fn parses_ipv4_amid_markup() {
        assert_eq!(
            first_ipv4_in("Current IP Address: 176.10.104.9</body>"),
            Some(Ipv4Addr::new(176, 10, 104, 9))
        );
    }

    #[test]
    fn rejects_non_ipv4_and_out_of_range_octets() {
        assert_eq!(first_ipv4_in("not-an-ip"), None);
        assert_eq!(first_ipv4_in(""), None);
        // 999 is not a valid octet; the token fails to parse.
        assert_eq!(first_ipv4_in("999.1.1.1"), None);
    }

    #[test]
    fn success_and_failure_result_shapes() {
        let ok = BoundProbeResult::success(Ipv4Addr::new(1, 2, 3, 4), "http://x/".to_string());
        assert!(ok.attempted && ok.succeeded && ok.error.is_none());
        assert_eq!(ok.public_ip, Some(Ipv4Addr::new(1, 2, 3, 4)));
        let bad = BoundProbeResult::failure("stun".to_string(), "boom".to_string());
        assert!(bad.attempted && !bad.succeeded && bad.public_ip.is_none());
        assert_eq!(bad.error.as_deref(), Some("boom"));
    }
}
