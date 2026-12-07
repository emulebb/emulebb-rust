//! Resource and destination bounds shared by discovery bootstrap and imports.

use std::time::Duration;

use anyhow::{Result, bail, ensure};
use reqwest::{Client, ClientBuilder, Url, redirect::Policy};

pub const SERVER_MET_MAX_BYTES: usize = 8 * 1024;
pub const NODES_DAT_MAX_BYTES: usize = 8 * 1024;

/// A configured P2P route is unavailable or the fetch's admission was revoked.
#[derive(Debug)]
pub enum DiscoveryRouteInterrupted {
    Unavailable(&'static str),
    Revoked,
}

impl std::fmt::Display for DiscoveryRouteInterrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unavailable(reason) => reason,
            Self::Revoked => "discovery route was revoked",
        })
    }
}

impl std::error::Error for DiscoveryRouteInterrupted {}

/// Scheme contract for an operator-selected import or automatic trusted bootstrap.
#[derive(Clone, Copy)]
pub enum DiscoveryUrlPolicy {
    OperatorImport,
    TrustedBootstrap,
}

impl DiscoveryUrlPolicy {
    pub(crate) fn user_agent(self) -> &'static str {
        match self {
            Self::OperatorImport => {
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"
            }
            Self::TrustedBootstrap => concat!("eMuleBB-Rust/", env!("CARGO_PKG_VERSION")),
        }
    }

    fn accepts(self, url: &Url) -> bool {
        match self {
            Self::OperatorImport => matches!(url.scheme(), "http" | "https"),
            Self::TrustedBootstrap => url.scheme() == "https",
        }
    }
}

pub(crate) fn parse_discovery_url(url: &str, policy: DiscoveryUrlPolicy) -> Result<Url> {
    let parsed = Url::parse(url).map_err(|_| anyhow::anyhow!("invalid discovery URL"))?;
    ensure!(
        policy.accepts(&parsed),
        "discovery URL uses an unsupported scheme"
    );
    Ok(parsed)
}

/// Preserve normal proxy/trust selection while constraining redirects and decoding.
pub fn discovery_client_builder(policy: DiscoveryUrlPolicy) -> Result<ClientBuilder> {
    Ok(crate::http_client_builder()?
        .redirect(Policy::custom(move |attempt| {
            // WHY: checking only the final response permits an HTTP bootstrap
            // hop to be contacted before its eventual HTTPS response is rejected.
            if !policy.accepts(attempt.url()) {
                attempt.error("discovery redirect uses an unsupported scheme")
            } else {
                Policy::limited(3).redirect(attempt)
            }
        }))
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd())
}

/// Fetch a complete bounded document before callers parse or publish any state.
///
/// The single elapsed budget includes redirects, headers and all body chunks.
/// Caller-supplied clients must come from `discovery_client_builder` so every
/// redirect has the same pre-contact scheme policy and raw-body contract.
pub async fn fetch_discovery_bytes(
    client: &Client,
    url: &str,
    max_bytes: usize,
    budget: Duration,
    policy: DiscoveryUrlPolicy,
) -> Result<Vec<u8>> {
    let operation = async {
        let url = parse_discovery_url(url, policy)?;
        let mut response = client
            .get(url)
            .send()
            .await
            .map_err(reqwest::Error::without_url)?
            .error_for_status()
            .map_err(reqwest::Error::without_url)?;
        // WHY: reqwest can return the original 3xx without calling the custom
        // policy for an unsupported target. Such a response is not a document.
        ensure!(
            !response.status().is_redirection(),
            "discovery redirect did not reach a supported destination"
        );
        if response
            .content_length()
            .is_some_and(|length| length > max_bytes as u64)
        {
            bail!("discovery response exceeds {max_bytes} bytes");
        }
        // Discovery imports reserve body capacity and one accepted frame before
        // collection; startup bootstrap uses the same small document ceiling.
        // Transport, TLS and rejected oversized frames remain transport-owned.
        let mut body = Vec::new();
        body.try_reserve_exact(max_bytes)
            .map_err(|_| anyhow::anyhow!("cannot allocate bounded discovery response"))?;
        ensure!(
            body.capacity() <= max_bytes,
            "discovery response allocation exceeds limit"
        );
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(reqwest::Error::without_url)?
        {
            ensure!(
                chunk.len() <= max_bytes.saturating_sub(body.len()),
                "discovery response exceeds {max_bytes} bytes"
            );
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    };
    tokio::time::timeout(budget, operation)
        .await
        .map_err(|_| anyhow::anyhow!("discovery fetch exceeded its elapsed-time budget"))?
}

impl crate::EmulebbCore {
    /// Fetch discovery data through the current P2P route when one is configured.
    pub async fn fetch_p2p_discovery_bytes(
        &self,
        url: &str,
        max_bytes: usize,
        budget: Duration,
        policy: DiscoveryUrlPolicy,
    ) -> Result<Vec<u8>> {
        let egress = self
            .ed2k_network
            .as_ref()
            .map(|_| self.standalone_p2p_egress("discovery fetch"))
            .transpose()
            .map_err(DiscoveryRouteInterrupted::Unavailable)?;
        if egress.is_none() {
            let state = self.state.lock().await;
            let settings = state.settings.values();
            let p2p = &settings.network.p2p;
            ensure!(
                p2p.bind_ip.is_none()
                    && p2p.bind_interface.is_none()
                    && !settings.security.vpn_guard.mode.is_blocking(),
                "no admitted P2P route for discovery"
            );
        }
        if let Some((network, cancel)) = &egress {
            let binding = emulebb_ed2k::networking::EgressBinding::new(
                network.bind_ip,
                network.egress_route.clone(),
            );
            if binding.route != emulebb_ed2k::networking::EgressRoute::DirectSystemRoute {
                return crate::discovery_fetch_bound::fetch_bound_discovery_bytes(
                    url,
                    max_bytes,
                    budget,
                    policy,
                    &binding,
                    network.ed2k.dns.as_ref(),
                    cancel,
                )
                .await;
            }
        }
        let client = discovery_client_builder(policy)?
            .user_agent(policy.user_agent())
            .timeout(budget)
            .build()?;
        if let Some((_, cancel)) = egress {
            tokio::select! {
                biased;
                () = cancel.cancelled() => bail!(DiscoveryRouteInterrupted::Revoked),
                result = fetch_discovery_bytes(&client, url, max_bytes, budget, policy) => result,
            }
        } else {
            fetch_discovery_bytes(&client, url, max_bytes, budget, policy).await
        }
    }
}

#[cfg(test)]
#[path = "discovery_fetch_tests.rs"]
mod tests;
