//! Authenticated public IPv4 observation on VPN Guard's bound TCP route.

use std::{future::Future, net::Ipv4Addr, time::Duration};

use anyhow::{Context, Result, ensure};
use emulebb_ed2k::{
    bound_dns::BoundDnsHandle, networking::EgressBinding, public_ip_probe::BoundProbeResult,
};
use emulebb_settings::product::is_public_ipv4_range_only;
use tokio_util::sync::CancellationToken;

use crate::{
    discovery_fetch::{DiscoveryRouteInterrupted, DiscoveryUrlPolicy},
    discovery_fetch_bound::fetch_bound_discovery_bytes,
};

const HTTPS_PROVIDERS: [&str; 5] = [
    "https://api.ipify.org/",
    "https://ipv4.icanhazip.com/",
    "https://checkip.amazonaws.com/",
    "https://v4.ident.me/",
    "https://ipecho.net/plain",
];
const MAX_RESPONSE_BYTES: usize = 64;

pub(crate) async fn probe(
    binding: &EgressBinding,
    dns: Option<&BoundDnsHandle>,
    budget: Duration,
    cancel: &CancellationToken,
    previous_provider: Option<&str>,
) -> BoundProbeResult {
    if let Err(error) = binding
        .interface_index("VPN Guard HTTPS")
        .and_then(|index| {
            index
                .filter(|index| *index != 0)
                .context("VPN Guard HTTPS requires a selected interface")
        })
    {
        return BoundProbeResult {
            attempted: true,
            provider: "https".to_string(),
            error: Some(error.to_string()),
            ..Default::default()
        };
    }
    probe_providers(previous_provider, |provider| {
        // WHY: the Guard is still admitting the route. Use its selected binding
        // and generation token directly, not a fetch that requires prior approval.
        fetch_bound_discovery_bytes(
            provider,
            MAX_RESPONSE_BYTES,
            budget,
            DiscoveryUrlPolicy::TrustedBootstrap,
            binding,
            dns,
            cancel,
        )
    })
    .await
}

async fn probe_providers<F, Fetch>(
    previous_provider: Option<&str>,
    mut fetch: F,
) -> BoundProbeResult
where
    F: FnMut(&'static str) -> Fetch,
    Fetch: Future<Output = Result<Vec<u8>>>,
{
    let mut failures = Vec::new();
    let mut providers = HTTPS_PROVIDERS;
    if let Some(index) = providers
        .iter()
        .position(|&url| Some(url) == previous_provider)
    {
        providers[..=index].rotate_right(1);
    }
    for provider in providers {
        let result = fetch(provider)
            .await
            .and_then(|body| parse_public_ipv4(&body));
        match result {
            Ok(public_ip) => {
                return BoundProbeResult {
                    attempted: true,
                    succeeded: true,
                    public_ip: Some(public_ip),
                    observed_at: Some(tokio::time::Instant::now()),
                    provider: provider.to_owned(),
                    error: None,
                };
            }
            Err(error) => {
                failures.push(format!("{provider}: {error:#}"));
                if error
                    .downcast_ref::<DiscoveryRouteInterrupted>()
                    .is_some_and(|reason| matches!(reason, DiscoveryRouteInterrupted::Revoked))
                {
                    break;
                }
            }
        }
    }
    BoundProbeResult {
        attempted: true,
        provider: "https".to_string(),
        error: Some(failures.join("; ")),
        ..Default::default()
    }
}

fn parse_public_ipv4(body: &[u8]) -> Result<Ipv4Addr> {
    let body = std::str::from_utf8(body).context("IPv4 echo is not UTF-8")?;
    let ip: Ipv4Addr = body
        .trim_ascii()
        .parse()
        .context("IPv4 echo must contain exactly one IPv4 address")?;
    ensure!(
        is_public_ipv4_range_only(&ip.into()),
        "IPv4 echo is not a public address"
    );
    Ok(ip)
}

#[cfg(test)]
mod tests {
    use std::future::ready;

    use super::*;

    #[test]
    fn accepts_only_one_public_ipv4_echo() {
        assert_eq!(
            parse_public_ipv4(b" 8.8.4.4\r\n").unwrap(),
            Ipv4Addr::new(8, 8, 4, 4)
        );
        for body in [
            "",
            "::ffff:8.8.4.4",
            "Your IP: 8.8.4.4",
            "8.8.4.4\n1.1.1.1",
            "8.8.4.4/32",
            "8.8.4.4\0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "192.0.2.1",
            "224.0.0.1",
        ] {
            assert!(parse_public_ipv4(body.as_bytes()).is_err(), "{body:?}");
        }
        assert!(parse_public_ipv4(&[255]).is_err());
    }

    #[tokio::test]
    async fn tries_the_next_https_provider_after_failure_or_invalid_echo() {
        let mut attempts = Vec::new();
        let result = probe_providers(None, |provider| {
            attempts.push(provider.to_owned());
            ready(match attempts.len() {
                1 => Err(anyhow::anyhow!("certificate verification failed")),
                2 => Ok(b"8.8.4.4 extra".to_vec()),
                3 => Ok(b"8.8.4.4\n".to_vec()),
                _ => panic!("provider fallback continued after success"),
            })
        })
        .await;
        assert_eq!(attempts, HTTPS_PROVIDERS[..3]);
        assert!(result.succeeded);
        assert_eq!(result.public_ip, Some(Ipv4Addr::new(8, 8, 4, 4)));
        assert_eq!(result.provider, HTTPS_PROVIDERS[2]);
    }

    #[tokio::test]
    async fn promotes_only_a_known_https_provider_and_retains_every_fallback() {
        let [a, b, c, d, e] = HTTPS_PROVIDERS;
        for (previous, expected) in [
            (d, [d, a, b, c, e]),
            ("https://unknown.invalid/", HTTPS_PROVIDERS),
        ] {
            let mut attempts = Vec::new();
            let result = probe_providers(Some(previous), |provider| {
                attempts.push(provider);
                ready(Err(anyhow::anyhow!("unavailable")))
            })
            .await;
            assert!(!result.succeeded);
            assert_eq!(attempts, expected);
        }
    }

    #[tokio::test]
    async fn stops_provider_fallback_when_admission_is_revoked() {
        let mut attempts = Vec::new();
        let result = probe_providers(Some(HTTPS_PROVIDERS[2]), |provider| {
            attempts.push(provider.to_owned());
            ready(Err(DiscoveryRouteInterrupted::Revoked.into()))
        })
        .await;
        assert_eq!(attempts, [HTTPS_PROVIDERS[2]]);
        assert!(!result.succeeded);
        assert!(result.public_ip.is_none());
        assert!(result.error.unwrap().contains("route was revoked"));
    }
}
