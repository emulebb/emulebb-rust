//! Bound STUN observation for the UDP leg of VPN Guard.
//!
//! The independent authenticated TCP observation is owned by the core Guard.

use std::{net::Ipv4Addr, time::Duration};

use tracing::{debug, warn};

use crate::{bound_dns::BoundDnsHandle, networking::EgressBinding};

/// One bound egress-probe outcome exposed through VPN Guard status.
#[derive(Debug, Clone, Default)]
pub struct BoundProbeResult {
    /// Whether the probe was attempted (false only when it could not start).
    pub attempted: bool,
    /// Whether a public IPv4 was resolved.
    pub succeeded: bool,
    /// The resolved public IPv4, when `succeeded`.
    pub public_ip: Option<Ipv4Addr>,
    /// Time of the individual provider reply, independent of the other leg.
    pub observed_at: Option<tokio::time::Instant>,
    /// The provider URL or STUN server that answered (or was last tried).
    pub provider: String,
    /// The failure detail when `!succeeded`.
    pub error: Option<String>,
}

/// UDP/STUN egress leg: delegate to the bound + egress-pinned STUN probe.
pub async fn stun_probe_bound(
    binding: EgressBinding,
    dns: Option<&BoundDnsHandle>,
    timeout: Duration,
) -> BoundProbeResult {
    stun_probe_bound_with_preference(binding, dns, timeout, None).await
}

/// Give a recently verified member of the built-in pool a brief head start.
pub async fn stun_probe_bound_with_preference(
    binding: EgressBinding,
    dns: Option<&BoundDnsHandle>,
    timeout: Duration,
    previous_provider: Option<&str>,
) -> BoundProbeResult {
    let bind_ip = binding.address;
    debug!(bind_ip = %bind_ip, server_count = crate::stun::DEFAULT_STUN_SERVERS.len(), "VPN Guard STUN public IPv4 probe starting");
    match crate::stun::stun_probe_servers_for_binding(
        crate::stun::DEFAULT_STUN_SERVERS,
        previous_provider,
        binding,
        dns,
        timeout,
    )
    .await
    {
        Ok(outcome) => {
            let ip = *outcome.endpoint.ip();
            debug!(provider = %outcome.server, bind_ip = %bind_ip, public_ip = %ip, "VPN Guard STUN public IPv4 probe succeeded");
            BoundProbeResult {
                attempted: true,
                succeeded: true,
                public_ip: Some(ip),
                observed_at: Some(tokio::time::Instant::now()),
                provider: outcome.server,
                error: None,
            }
        }
        Err(err) => {
            let detail = err.to_string();
            warn!(bind_ip = %bind_ip, error = %detail, "VPN Guard STUN public IPv4 probe failed");
            BoundProbeResult {
                attempted: true,
                provider: "stun".to_string(),
                error: Some(detail),
                ..Default::default()
            }
        }
    }
}
