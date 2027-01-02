use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

use crate::{
    bound_dns::{BoundDnsHandle, resolve_ipv4_endpoint, resolve_ipv4_endpoints},
    config::{Ed2kRuntimeConfig, Ed2kServerEntry, parse_server_endpoint},
    networking::EgressBinding,
};
use anyhow::{Context, Result};

use super::SERVER_UDP_FLAG_UDPOBFUSCATION;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ConfiguredServerEntry {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) name: Option<String>,
    pub(super) description: Option<String>,
    pub(super) dynamic_host: Option<String>,
    pub(super) udp_flags: u32,
    pub(super) udp_key: u32,
    pub(super) udp_key_ip: u32,
    /// Loop-local evidence, never written to the server profile.
    pub(super) tried_tcp_obfuscation: bool,
    pub(super) obfuscation_port_tcp: u16,
    pub(super) obfuscation_port_udp: u16,
    pub(super) soft_files: u32,
    pub(super) hard_files: u32,
    pub(super) priority: String,
    pub(super) static_server: bool,
}

/// Portable record ceiling for one legacy `OP_OFFERFILES` packet.
///
/// Stock caps a legacy packet at 200 records. Lugdunum rejects a plain packet
/// whose declared count is greater than or equal to `ST_HARDFILES`, so a client
/// must remain strictly below a known hard boundary for both plain and packed
/// transports.
pub(super) fn server_offer_file_packet_limit(hard_files: u32) -> usize {
    let stock_limit = 200;
    if hard_files == 0 {
        stock_limit
    } else {
        stock_limit.min(usize::try_from(hard_files.saturating_sub(1)).unwrap_or(usize::MAX))
    }
}

/// Only positive soft limits impose a cumulative distinct-file ceiling.
/// Missing and zero values still use the per-packet limit on every tick.
pub(super) fn server_offer_file_candidate_limit(soft_files: u32) -> Option<usize> {
    (soft_files > 0).then(|| usize::try_from(soft_files).unwrap_or(usize::MAX))
}

impl ConfiguredServerEntry {
    pub(super) fn from_endpoint_text(endpoint_text: &str) -> Result<Self> {
        let (host, port) = parse_server_endpoint(endpoint_text)
            .with_context(|| format!("invalid ED2K server endpoint {endpoint_text}"))?;
        Ok(Self {
            host,
            port,
            name: None,
            description: None,
            dynamic_host: None,
            udp_flags: 0,
            udp_key: 0,
            udp_key_ip: 0,
            tried_tcp_obfuscation: false,
            obfuscation_port_tcp: 0,
            obfuscation_port_udp: 0,
            soft_files: 0,
            hard_files: 0,
            priority: "normal".to_string(),
            // An endpoint-only row is an explicit operator bootstrap entry,
            // equivalent to a staticservers.dat member.
            static_server: true,
        })
    }

    fn from_metadata(entry: &Ed2kServerEntry) -> Result<Self> {
        if entry.host.trim().is_empty() || entry.port == 0 {
            anyhow::bail!("ED2K server entry requires a non-empty host and non-zero port");
        }
        Ok(Self {
            host: entry.host.clone(),
            port: entry.port,
            name: entry.name.clone(),
            description: entry.description.clone(),
            dynamic_host: entry.dynamic_host.clone(),
            udp_flags: entry.udp_flags,
            udp_key: entry.udp_key,
            udp_key_ip: entry.udp_key_ip,
            tried_tcp_obfuscation: false,
            obfuscation_port_tcp: entry.obfuscation_port_tcp,
            obfuscation_port_udp: entry.obfuscation_port_udp,
            soft_files: entry.soft_files,
            hard_files: entry.hard_files,
            priority: entry.normalized_priority().to_string(),
            static_server: entry.static_server,
        })
    }

    pub(super) fn display_name(&self) -> &str {
        self.name.as_deref().unwrap_or("-")
    }

    pub(super) fn base_endpoint_text(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    pub(super) fn endpoint_key(&self) -> String {
        let mut key = self.base_endpoint_text();
        key.make_ascii_lowercase();
        key
    }

    pub(super) fn supports_obfuscation_tcp(&self) -> bool {
        self.obfuscation_port_tcp != 0
    }

    pub(super) fn supports_obfuscation_udp(&self) -> bool {
        self.udp_flags & SERVER_UDP_FLAG_UDPOBFUSCATION != 0
    }

    /// A server UDP key is scoped to the public IPv4 which obtained it. This is
    /// stock's `GetServerKeyUDP(false)` gate and prevents stale persisted keys
    /// from being selected after the external address changes.
    pub(super) fn udp_key_is_valid_for(&self, public_ip: Option<Ipv4Addr>) -> bool {
        self.udp_key != 0
            && self.udp_key_ip != 0
            && public_ip.is_some_and(|ip| self.udp_key_ip == u32::from_le_bytes(ip.octets()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedServerEntry {
    pub(super) entry: ConfiguredServerEntry,
    pub(super) ip: Ipv4Addr,
    pub(super) udp_obfuscation_enabled: bool,
}

/// A single configured server row with ordered TCP alternatives.
pub(super) struct TcpServerCandidates {
    pub(super) primary: ResolvedServerEntry,
    pub(super) alternate_ips: Vec<Ipv4Addr>,
    pub(super) binding: EgressBinding,
    pub(super) dns_cancel: Option<tokio_util::sync::CancellationToken>,
}

impl ResolvedServerEntry {
    pub(super) fn base_endpoint(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(self.ip), self.entry.port)
    }

    pub(super) fn transport_endpoint(&self, use_obfuscation: bool) -> SocketAddr {
        let chosen_port = if use_obfuscation && self.entry.obfuscation_port_tcp != 0 {
            self.entry.obfuscation_port_tcp
        } else {
            self.entry.port
        };
        SocketAddr::new(IpAddr::V4(self.ip), chosen_port)
    }
}

pub(super) fn configured_server_entries(
    config: &Ed2kRuntimeConfig,
) -> Result<Vec<ConfiguredServerEntry>> {
    let metadata_entries = config
        .server_entries
        .iter()
        .map(ConfiguredServerEntry::from_metadata)
        .collect::<Result<Vec<_>>>()?;
    let mut ordered = Vec::with_capacity(config.server_endpoints.len() + metadata_entries.len());

    if metadata_entries.is_empty() {
        for text in &config.server_endpoints {
            ordered.push(ConfiguredServerEntry::from_endpoint_text(text)?);
        }
    } else {
        if !config.server_endpoints.is_empty() {
            // Match the first persisted row for each configured endpoint.
            let mut by_endpoint = HashMap::with_capacity(metadata_entries.len());
            for entry in &metadata_entries {
                by_endpoint.entry(entry.endpoint_key()).or_insert(entry);
            }
            for text in &config.server_endpoints {
                ordered.push(match by_endpoint.get(&text.to_ascii_lowercase()) {
                    Some(&entry) => entry.clone(),
                    None => ConfiguredServerEntry::from_endpoint_text(text)?,
                });
            }
        }

        // Keep explicit repetitions. Only appended directory entries are
        // deduplicated, using the parsed host and canonical port.
        let mut present = HashSet::with_capacity(ordered.len() + metadata_entries.len());
        present.extend(ordered.iter().map(ConfiguredServerEntry::endpoint_key));
        for entry in metadata_entries {
            if present.insert(entry.endpoint_key()) {
                ordered.push(entry);
            }
        }
    }

    if config.use_server_priorities {
        // `CServerList::Sort` is stable within each preference tier: HIGH rows
        // move to the head, LOW rows to the tail, and NORMAL rows retain their
        // relative list order. A stable key sort expresses the resulting
        // high -> normal -> low order directly.
        ordered.sort_by_key(|entry| match entry.priority.as_str() {
            "high" => 0,
            "low" => 2,
            _ => 1,
        });
    }

    Ok(ordered)
}

/// Drop configured servers whose endpoint is at or over the dead-server retry
/// threshold before a UDP source/keyword walk, mirroring eMule's skip of
/// `GetFailedCount() >= GetDeadServerRetries()` servers in the UDP source walk
/// (DownloadQueue.cpp:1798) and stat ping (ServerList.cpp:265). `dead_endpoints`
/// is the over-threshold set the core's fail-count store already tracks; the
/// match uses the same host/port comparison as the excluded-endpoint filter.
pub(super) fn retain_live_servers(
    servers: &mut Vec<ConfiguredServerEntry>,
    dead_endpoints: &[SocketAddr],
) {
    if dead_endpoints.is_empty() {
        return;
    }
    servers.retain(|entry| {
        !dead_endpoints
            .iter()
            .any(|dead| entry.port == dead.port() && entry.host == dead.ip().to_string())
    });
}

pub(super) async fn resolve_server_entry(
    entry: &ConfiguredServerEntry,
    bind_ip: Ipv4Addr,
    config: &Ed2kRuntimeConfig,
) -> Result<ResolvedServerEntry> {
    let host = entry.dynamic_host.as_deref().unwrap_or(&entry.host);
    let binding = EgressBinding::new(bind_ip, config.egress_route.clone());
    let endpoint = resolve_ipv4_endpoint(&binding, config.dns.as_ref(), host, entry.port)
        .await
        .with_context(|| format!("failed to resolve eD2K server {host}:{}", entry.port))?;
    let ip = *endpoint.ip();
    Ok(ResolvedServerEntry {
        entry: entry.clone(),
        ip,
        udp_obfuscation_enabled: config.obfuscation_enabled,
    })
}

pub(super) async fn resolve_tcp_server_candidates(
    entry: &ConfiguredServerEntry,
    bind_ip: Ipv4Addr,
    config: &Ed2kRuntimeConfig,
) -> Result<TcpServerCandidates> {
    let host = entry.dynamic_host.as_deref().unwrap_or(&entry.host);
    let binding = EgressBinding::new(bind_ip, config.egress_route.clone());
    let endpoints = resolve_ipv4_endpoints(&binding, config.dns.as_ref(), host, entry.port)
        .await
        .with_context(|| format!("failed to resolve eD2K server {host}:{}", entry.port))?;
    let mut addresses = endpoints.into_iter().map(|endpoint| *endpoint.ip());
    let ip = addresses.next().context("no IPv4 address resolved")?;
    Ok(TcpServerCandidates {
        primary: ResolvedServerEntry {
            entry: entry.clone(),
            ip,
            udp_obfuscation_enabled: config.obfuscation_enabled,
        },
        alternate_ips: addresses.collect(),
        binding,
        dns_cancel: if host.parse::<Ipv4Addr>().is_err() {
            config.dns.as_ref().map(BoundDnsHandle::cancellation_token)
        } else {
            None
        },
    })
}

pub(super) async fn resolve_callback_server_entry(
    config: &Ed2kRuntimeConfig,
    bind_ip: Ipv4Addr,
    server_endpoint: SocketAddr,
) -> Result<ResolvedServerEntry> {
    let endpoint_v4 = match server_endpoint {
        SocketAddr::V4(endpoint) => endpoint,
        SocketAddr::V6(_) => {
            anyhow::bail!("ED2K callback server endpoint must be IPv4, got {server_endpoint}")
        }
    };

    for configured_server in configured_server_entries(config)? {
        if let Ok(resolved_server) = resolve_server_entry(&configured_server, bind_ip, config).await
            && resolved_server.base_endpoint() == SocketAddr::V4(endpoint_v4)
        {
            return Ok(resolved_server);
        }
    }

    Ok(ResolvedServerEntry {
        entry: ConfiguredServerEntry::from_endpoint_text(&server_endpoint.to_string())?,
        ip: *endpoint_v4.ip(),
        udp_obfuscation_enabled: config.obfuscation_enabled,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn literal_callback_endpoint_survives_an_unresolved_configured_hostname() {
        let config = Ed2kRuntimeConfig {
            server_endpoints: vec!["unresolved.invalid:4661".to_owned()],
            ..Ed2kRuntimeConfig::default()
        };
        let endpoint = "192.0.2.66:4661".parse().unwrap();
        let resolved = resolve_callback_server_entry(&config, Ipv4Addr::LOCALHOST, endpoint)
            .await
            .unwrap();
        assert_eq!(resolved.base_endpoint(), endpoint);
    }

    fn metadata_entry(host: &str, port: u16, name: &str) -> Ed2kServerEntry {
        Ed2kServerEntry {
            host: host.to_string(),
            port,
            name: Some(name.to_string()),
            ..Ed2kServerEntry::default()
        }
    }

    #[test]
    fn configured_directory_preserves_explicit_order_and_first_case_insensitive_record() {
        let mut config = Ed2kRuntimeConfig {
            server_endpoints: vec![
                "A.example:4661".into(),
                "a.EXAMPLE:4661".into(),
                "b.example:4661".into(),
            ],
            server_entries: vec![
                metadata_entry("a.example", 4661, "first"),
                metadata_entry("A.example", 4661, "later"),
                metadata_entry("a.example", 4662, "other port"),
                metadata_entry("C.example", 4661, "extra"),
                metadata_entry("c.example", 4661, "duplicate"),
            ],
            use_server_priorities: false,
            ..Ed2kRuntimeConfig::default()
        };
        let entries = configured_server_entries(&config).unwrap();
        let names = entries
            .iter()
            .map(ConfiguredServerEntry::display_name)
            .collect::<Vec<_>>();
        assert_eq!(names, ["first", "first", "-", "other port", "extra"]);
        config
            .server_entries
            .push(metadata_entry("", 4661, "invalid"));
        assert!(configured_server_entries(&config).is_err());
    }

    #[test]
    fn configured_endpoints_are_ordered_before_same_priority_persisted_metadata() {
        let config = Ed2kRuntimeConfig {
            server_endpoints: vec!["203.0.113.20:4661".to_string()],
            server_entries: vec![
                metadata_entry("203.0.113.10", 4661, "persisted-a"),
                metadata_entry("203.0.113.20", 4661, "configured-with-metadata"),
            ],
            ..Ed2kRuntimeConfig::default()
        };

        let entries = configured_server_entries(&config).unwrap();

        assert_eq!(entries[0].base_endpoint_text(), "203.0.113.20:4661");
        assert_eq!(entries[0].display_name(), "configured-with-metadata");
        assert_eq!(entries[1].base_endpoint_text(), "203.0.113.10:4661");
    }

    #[test]
    fn configured_servers_use_stable_stock_priority_order() {
        let mut high_a = metadata_entry("203.0.113.40", 4661, "high-a");
        high_a.priority = "high".to_string();
        let mut high_b = metadata_entry("203.0.113.50", 4661, "high-b");
        high_b.priority = "high".to_string();
        let mut low = metadata_entry("203.0.113.10", 4661, "low");
        low.priority = "low".to_string();
        let config = Ed2kRuntimeConfig {
            server_entries: vec![
                low,
                metadata_entry("203.0.113.20", 4661, "normal-a"),
                high_a,
                metadata_entry("203.0.113.30", 4661, "normal-b"),
                high_b,
            ],
            ..Ed2kRuntimeConfig::default()
        };

        let entries = configured_server_entries(&config).unwrap();
        let names = entries
            .iter()
            .map(ConfiguredServerEntry::display_name)
            .collect::<Vec<_>>();

        assert_eq!(names, ["high-a", "high-b", "normal-a", "normal-b", "low"]);
    }

    #[test]
    fn disabling_server_priorities_preserves_configured_order() {
        let mut high = metadata_entry("203.0.113.20", 4661, "high");
        high.priority = "high".to_string();
        let mut low = metadata_entry("203.0.113.10", 4661, "low");
        low.priority = "low".to_string();
        let config = Ed2kRuntimeConfig {
            server_entries: vec![low, high],
            use_server_priorities: false,
            ..Ed2kRuntimeConfig::default()
        };

        let entries = configured_server_entries(&config).unwrap();

        assert_eq!(entries[0].display_name(), "low");
        assert_eq!(entries[1].display_name(), "high");
    }

    #[test]
    fn retain_live_servers_skips_dead_server_endpoints() {
        let config = Ed2kRuntimeConfig {
            server_entries: vec![
                metadata_entry("203.0.113.10", 4661, "alive"),
                metadata_entry("203.0.113.20", 4661, "dead"),
                metadata_entry("203.0.113.30", 5000, "alive-other-port"),
            ],
            ..Ed2kRuntimeConfig::default()
        };
        let mut entries = configured_server_entries(&config).unwrap();

        // Empty dead set is a no-op.
        retain_live_servers(&mut entries, &[]);
        assert_eq!(entries.len(), 3);

        // The over-threshold server (and only it) is dropped; a same-IP entry on
        // a different port is kept (endpoint, not host, must match).
        let dead = vec!["203.0.113.20:4661".parse::<SocketAddr>().unwrap()];
        retain_live_servers(&mut entries, &dead);
        let remaining: Vec<_> = entries
            .iter()
            .map(|entry| entry.base_endpoint_text())
            .collect();
        assert_eq!(remaining, ["203.0.113.10:4661", "203.0.113.30:5000"]);
    }

    #[test]
    fn metadata_entries_are_used_when_no_endpoints_are_configured() {
        let config = Ed2kRuntimeConfig {
            server_entries: vec![
                metadata_entry("203.0.113.10", 4661, "persisted-a"),
                metadata_entry("203.0.113.20", 4661, "persisted-b"),
            ],
            ..Ed2kRuntimeConfig::default()
        };

        let entries = configured_server_entries(&config).unwrap();

        assert_eq!(entries[0].base_endpoint_text(), "203.0.113.10:4661");
        assert_eq!(entries[1].base_endpoint_text(), "203.0.113.20:4661");
    }

    #[test]
    fn udp_key_is_usable_only_for_its_bound_public_ip() {
        let mut entry = metadata_entry("203.0.113.10", 4661, "keyed");
        entry.udp_key = 0x1122_3344;
        entry.udp_key_ip = u32::from_le_bytes([198, 51, 100, 9]);
        let configured = ConfiguredServerEntry::from_metadata(&entry).unwrap();

        assert!(configured.udp_key_is_valid_for(Some(Ipv4Addr::new(198, 51, 100, 9))));
        assert!(!configured.udp_key_is_valid_for(Some(Ipv4Addr::new(198, 51, 100, 10))));
        assert!(!configured.udp_key_is_valid_for(None));
    }
}
