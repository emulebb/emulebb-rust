use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, anyhow};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use time::OffsetDateTime;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

use crate::{Ed2kNetworkConfig, EmulebbCore, HostNameResolution, ServerInfo};

static DNS_QUERY_ID: AtomicU16 = AtomicU16::new(1);

#[derive(Debug, Clone)]
struct HostNameEntry {
    host_name: Option<String>,
    status: String,
    resolved_at: Option<OffsetDateTime>,
    expires_at: Option<OffsetDateTime>,
    error: Option<String>,
}

impl HostNameEntry {
    fn queued() -> Self {
        Self {
            host_name: None,
            status: "queued".to_string(),
            resolved_at: None,
            expires_at: None,
            error: None,
        }
    }

    fn blocked(error: String) -> Self {
        Self {
            host_name: None,
            status: "blockedByBindPolicy".to_string(),
            resolved_at: Some(OffsetDateTime::now_utc()),
            expires_at: None,
            error: Some(error),
        }
    }

    fn from_result(result: Result<Option<String>>, ttl_secs: u64) -> Self {
        let now = OffsetDateTime::now_utc();
        let expires_at = now + time::SignedDuration::seconds(ttl_secs.max(1) as i64);
        match result {
            Ok(Some(host_name)) => Self {
                host_name: Some(host_name),
                status: "resolved".to_string(),
                resolved_at: Some(now),
                expires_at: Some(expires_at),
                error: None,
            },
            Ok(None) => Self {
                host_name: None,
                status: "notFound".to_string(),
                resolved_at: Some(now),
                expires_at: Some(expires_at),
                error: None,
            },
            Err(error) => Self {
                host_name: None,
                status: "failed".to_string(),
                resolved_at: Some(now),
                expires_at: Some(expires_at),
                error: Some(error.to_string()),
            },
        }
    }

    fn fresh(&self) -> bool {
        self.expires_at
            .is_some_and(|expires_at| expires_at > OffsetDateTime::now_utc())
            || self.status == "blockedByBindPolicy"
    }

    fn to_resolution(&self) -> HostNameResolution {
        HostNameResolution {
            host_name: self.host_name.clone(),
            host_name_status: self.status.clone(),
            host_name_resolved_at: self.resolved_at,
            host_name_error: self.error.clone(),
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct HostNameLookupCache {
    state: parking_lot::Mutex<HostNameCacheState>,
}

#[derive(Debug, Default)]
struct HostNameCacheState {
    generation: CancellationToken,
    entries: BTreeMap<Ipv4Addr, HostNameEntry>,
}

pub(crate) struct HostNameLookupContext {
    pub(crate) dns_servers: Vec<SocketAddrV4>,
    pub(crate) network: Option<Arc<Ed2kNetworkConfig>>,
    pub(crate) generation: CancellationToken,
}

impl HostNameLookupCache {
    pub(crate) fn generation(&self) -> CancellationToken {
        self.state.lock().generation.clone()
    }

    pub(crate) fn invalidate(&self) {
        let mut state = self.state.lock();
        state.generation.cancel();
        *state = HostNameCacheState::default();
    }

    pub(crate) fn snapshot(&self, ip: Ipv4Addr) -> HostNameResolution {
        self.state
            .lock()
            .entries
            .get(&ip)
            .map(HostNameEntry::to_resolution)
            .unwrap_or_else(|| HostNameResolution {
                host_name: None,
                host_name_status: "unknown".to_string(),
                host_name_resolved_at: None,
                host_name_error: None,
            })
    }

    fn queue_candidates(
        &self,
        generation: &CancellationToken,
        ips: Vec<Ipv4Addr>,
        max_count: usize,
    ) -> Vec<Ipv4Addr> {
        let mut state = self.state.lock();
        if generation.is_cancelled() {
            return Vec::new();
        }
        let mut queued = Vec::new();
        for ip in ips {
            if queued.len() >= max_count {
                break;
            }
            if state.entries.get(&ip).is_some_and(HostNameEntry::fresh) {
                continue;
            }
            state.entries.insert(ip, HostNameEntry::queued());
            queued.push(ip);
        }
        queued
    }

    fn set_blocked(&self, generation: &CancellationToken, ips: Vec<Ipv4Addr>, error: String) {
        let mut state = self.state.lock();
        if generation.is_cancelled() {
            return;
        }
        for ip in ips {
            state
                .entries
                .insert(ip, HostNameEntry::blocked(error.clone()));
        }
    }

    fn set_result(
        &self,
        generation: &CancellationToken,
        ip: Ipv4Addr,
        result: Result<Option<String>>,
        ttl_secs: u64,
    ) {
        let mut state = self.state.lock();
        // WHY: retirement and publication share this lock so an old DNS reply
        // cannot repopulate the cache after the binding or resolver changes.
        if !generation.is_cancelled() {
            state
                .entries
                .insert(ip, HostNameEntry::from_result(result, ttl_secs));
        }
    }
}

pub(crate) async fn run_hostname_lookup_loop(core: EmulebbCore, shutdown: Arc<AtomicBool>) {
    let interval_secs = 30;
    let mut tick = hostname_lookup_interval(interval_secs);
    loop {
        tick.tick().await;
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        run_hostname_lookup_tick(&core).await;
    }
}

fn hostname_lookup_interval(interval_secs: u64) -> tokio::time::Interval {
    let mut tick = tokio::time::interval(Duration::from_secs(interval_secs));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tick
}

async fn run_hostname_lookup_tick(core: &EmulebbCore) {
    let Some(HostNameLookupContext {
        dns_servers,
        network,
        generation,
    }) = core.hostname_lookup_context()
    else {
        return;
    };
    let cache = &core.hostname_lookup_cache;
    let ips = core.hostname_lookup_candidate_ips().await;
    let queued = cache.queue_candidates(&generation, ips, 32);
    if queued.is_empty() {
        return;
    }
    let Some(network) = network else {
        cache.set_blocked(
            &generation,
            queued,
            "P2P network binding is not configured".to_string(),
        );
        return;
    };
    if dns_servers.is_empty() {
        cache.set_blocked(
            &generation,
            queued,
            "network.hostnameLookup.dnsServers is empty".to_string(),
        );
        return;
    }
    let bind_ip = network.bind_ip;
    let bind_if_index = match network
        .egress_route
        .interface_index(bind_ip, "hostname reverse DNS")
    {
        Ok(index) => index,
        Err(error) => {
            cache.set_blocked(&generation, queued, error.to_string());
            return;
        }
    };
    for ip in queued {
        let result = tokio::select! {
            biased;
            _ = generation.cancelled() => return,
            result = reverse_lookup(ip, bind_ip, bind_if_index, &dns_servers) => result,
        };
        cache.set_result(&generation, ip, result, 86_400);
    }
}

impl EmulebbCore {
    pub(crate) fn host_name_resolution_for_ip(&self, ip: Ipv4Addr) -> HostNameResolution {
        self.hostname_lookup_cache.snapshot(ip)
    }

    pub(crate) fn apply_hostname_to_server(&self, server: &mut ServerInfo) {
        let ip = server
            .ip
            .parse::<Ipv4Addr>()
            .ok()
            .or_else(|| server.address.parse::<Ipv4Addr>().ok())
            .or_else(|| server.dyn_ip.parse::<Ipv4Addr>().ok());
        let Some(ip) = ip else {
            return;
        };
        let resolution = self.host_name_resolution_for_ip(ip);
        server.host_name = resolution.host_name;
        server.host_name_status = Some(resolution.host_name_status);
        server.host_name_resolved_at = resolution.host_name_resolved_at;
        server.host_name_error = resolution.host_name_error;
    }

    pub(crate) async fn hostname_lookup_candidate_ips(&self) -> Vec<Ipv4Addr> {
        // Borrow rich records; retain only compact IP candidates for DNS work.
        let mut ips = {
            let state = self.state.lock().await;
            let mut ips = candidate_ips_from_servers(state.servers.values());
            if let Some(network) = self.ed2k_network.as_ref() {
                for entry in &network.ed2k.server_entries {
                    push_ip(&mut ips, &entry.host);
                }
                for endpoint in &network.ed2k.server_endpoints {
                    if let Ok((address, _)) = crate::parse_server_endpoint(endpoint) {
                        push_ip(&mut ips, &address);
                    }
                }
            }
            ips
        };
        let connection = self.ed2k_server_connection_view().await;
        if let Some(host) = connection.2.dynamic_host.as_deref() {
            push_ip(&mut ips, host);
        }
        if let Some(dht) = self.ed2k_dht_node().await {
            ips.extend(
                dht.routing_contacts_snapshot()
                    .await
                    .into_iter()
                    .map(|contact| contact.ip),
            );
        }
        ips.extend(self.ed2k_transfers.upload_peer_ipv4_addresses().await);
        ips.sort_unstable();
        ips.dedup();
        ips
    }
}

pub(crate) fn candidate_ips_from_servers<'a>(
    servers: impl IntoIterator<Item = &'a ServerInfo>,
) -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    for server in servers {
        push_ip(&mut ips, &server.address);
        push_ip(&mut ips, &server.ip);
        push_ip(&mut ips, &server.dyn_ip);
    }
    ips.sort_unstable();
    ips.dedup();
    ips
}

fn push_ip(ips: &mut Vec<Ipv4Addr>, value: &str) {
    if let Ok(ip) = value.parse::<Ipv4Addr>() {
        ips.push(ip);
    }
}

async fn reverse_lookup(
    ip: Ipv4Addr,
    bind_ip: Ipv4Addr,
    bind_if_index: Option<u32>,
    dns_servers: &[SocketAddrV4],
) -> Result<Option<String>> {
    let query = build_ptr_query(ip);
    let socket = bound_dns_socket(bind_ip, bind_if_index)?;
    for server in dns_servers {
        socket
            .send_to(&query, SocketAddr::V4(*server))
            .await
            .with_context(|| format!("failed to send reverse DNS query to {server}"))?;
        let mut response = [0u8; 1500];
        match tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut response)).await {
            Ok(Ok((len, _))) => {
                if let Some(name) = parse_ptr_response(&response[..len])? {
                    return Ok(Some(name));
                }
            }
            Ok(Err(error)) => return Err(error.into()),
            Err(_) => continue,
        }
    }
    Ok(None)
}

fn bound_dns_socket(bind_ip: Ipv4Addr, bind_if_index: Option<u32>) -> Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .context("failed to create DNS UDP socket")?;
    socket
        .bind(&SocketAddr::new(IpAddr::V4(bind_ip), 0).into())
        .with_context(|| format!("failed to bind DNS UDP socket on {bind_ip}"))?;
    emulebb_kad_dht::socket_opts::pin_egress_to_interface(SockRef::from(&socket), bind_if_index)
        .with_context(|| format!("failed to pin DNS egress for {bind_ip}"))?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into()).context("failed to adopt DNS UDP socket")
}

fn build_ptr_query(ip: Ipv4Addr) -> Vec<u8> {
    let id = DNS_QUERY_ID.fetch_add(1, Ordering::Relaxed);
    let octets = ip.octets();
    let qname = format!(
        "{}.{}.{}.{}.in-addr.arpa",
        octets[3], octets[2], octets[1], octets[0]
    );
    let mut bytes = Vec::with_capacity(64);
    bytes.extend_from_slice(&id.to_be_bytes());
    bytes.extend_from_slice(&0x0100u16.to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    bytes.extend_from_slice(&0u16.to_be_bytes());
    encode_dns_name(&qname, &mut bytes);
    bytes.extend_from_slice(&12u16.to_be_bytes());
    bytes.extend_from_slice(&1u16.to_be_bytes());
    bytes
}

fn encode_dns_name(name: &str, bytes: &mut Vec<u8>) {
    for label in name.split('.') {
        bytes.push(u8::try_from(label.len()).unwrap_or(0));
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
}

fn parse_ptr_response(bytes: &[u8]) -> Result<Option<String>> {
    if bytes.len() < 12 {
        return Err(anyhow!("short DNS response"));
    }
    let qdcount = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    let ancount = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;
    let mut offset = 12usize;
    for _ in 0..qdcount {
        skip_dns_name(bytes, &mut offset)?;
        offset = offset.saturating_add(4);
        if offset > bytes.len() {
            return Err(anyhow!("truncated DNS question"));
        }
    }
    for _ in 0..ancount {
        skip_dns_name(bytes, &mut offset)?;
        if offset + 10 > bytes.len() {
            return Err(anyhow!("truncated DNS answer"));
        }
        let rr_type = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        let rdlen = u16::from_be_bytes([bytes[offset + 8], bytes[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlen > bytes.len() {
            return Err(anyhow!("truncated DNS rdata"));
        }
        if rr_type == 12 {
            let mut rdata_offset = offset;
            return read_dns_name(bytes, &mut rdata_offset).map(Some);
        }
        offset += rdlen;
    }
    Ok(None)
}

fn skip_dns_name(bytes: &[u8], offset: &mut usize) -> Result<()> {
    let _ = read_dns_name(bytes, offset)?;
    Ok(())
}

fn read_dns_name(bytes: &[u8], offset: &mut usize) -> Result<String> {
    let mut labels = Vec::new();
    let mut cursor = *offset;
    let mut jumped = false;
    let mut jumps = 0usize;
    loop {
        if cursor >= bytes.len() {
            return Err(anyhow!("truncated DNS name"));
        }
        let len = bytes[cursor];
        if len & 0xC0 == 0xC0 {
            if cursor + 1 >= bytes.len() {
                return Err(anyhow!("truncated DNS compression pointer"));
            }
            let pointer = (((len & 0x3F) as usize) << 8) | bytes[cursor + 1] as usize;
            if !jumped {
                *offset = cursor + 2;
            }
            cursor = pointer;
            jumped = true;
            jumps += 1;
            if jumps > 16 {
                return Err(anyhow!("DNS compression pointer loop"));
            }
            continue;
        }
        cursor += 1;
        if len == 0 {
            if !jumped {
                *offset = cursor;
            }
            break;
        }
        let end = cursor + len as usize;
        if end > bytes.len() {
            return Err(anyhow!("truncated DNS label"));
        }
        labels.push(String::from_utf8_lossy(&bytes[cursor..end]).to_string());
        cursor = end;
    }
    Ok(labels.join(".").trim_end_matches('.').to_string())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{
        HostNameLookupCache, build_ptr_query, candidate_ips_from_servers, parse_ptr_response,
    };
    use crate::ServerInfo;

    #[test]
    fn retired_hostname_lookup_generation_cannot_publish_or_block_new_work() {
        let cache = HostNameLookupCache::default();
        let ip = Ipv4Addr::new(192, 0, 2, 8);
        let retired = cache.generation();
        cache.set_blocked(&retired, vec![ip], "waiting for an interface".into());
        assert!(cache.queue_candidates(&retired, vec![ip], 32).is_empty());

        cache.invalidate();
        assert!(retired.is_cancelled());
        assert_eq!(cache.snapshot(ip).host_name_status, "unknown");
        let current = cache.generation();
        assert_eq!(cache.queue_candidates(&current, vec![ip], 32), vec![ip]);
        cache.set_result(&retired, ip, Ok(Some("old.example.invalid".into())), 60);
        cache.set_blocked(&retired, vec![ip], "stale binding".into());
        assert_eq!(cache.snapshot(ip).host_name_status, "queued");
        cache.set_result(&current, ip, Ok(Some("new.example.invalid".into())), 60);
        assert_eq!(
            cache.snapshot(ip).host_name.as_deref(),
            Some("new.example.invalid")
        );
    }

    #[test]
    fn hostname_resolution_serializes_nullable_calendar_seconds() {
        for seconds in [None, Some(-1), Some(0), Some(1_800_000_000)] {
            let resolution = crate::HostNameResolution {
                host_name: None,
                host_name_status: "unknown".into(),
                host_name_error: None,
                host_name_resolved_at: seconds.map(|time| {
                    time::OffsetDateTime::from_unix_timestamp_nanos(
                        i128::from(time) * 1_000_000_000 + 123_000_000,
                    )
                    .unwrap()
                }),
            };
            let json = serde_json::to_value(&resolution).unwrap();
            assert_eq!(
                json["hostNameResolvedAt"],
                serde_json::to_value(seconds).unwrap()
            );
            let restored: crate::HostNameResolution = serde_json::from_value(json).unwrap();
            assert_eq!(
                restored
                    .host_name_resolved_at
                    .map(|time| time.unix_timestamp()),
                seconds
            );
        }
        let absent: crate::HostNameResolution = serde_json::from_value(serde_json::json!({
            "hostName":null,"hostNameStatus":"unknown","hostNameError":null
        }))
        .unwrap();
        assert!(absent.host_name_resolved_at.is_none());
        assert!(
            serde_json::from_value::<crate::HostNameResolution>(serde_json::json!({
                "hostName":null,"hostNameStatus":"resolved","hostNameError":null,
                "hostNameResolvedAt":i64::MAX
            }))
            .is_err()
        );
    }

    fn server(address: &str, ip: &str, dyn_ip: &str) -> ServerInfo {
        ServerInfo {
            endpoint: format!("{address}:4661"),
            name: "server".to_string(),
            address: address.to_string(),
            ip: ip.to_string(),
            dyn_ip: dyn_ip.to_string(),
            auxiliary_ports: Vec::new(),
            port: 4661,
            users: 0,
            files: 0,
            static_server: false,
            priority: "normal".to_string(),
            failed_count: 0,
            current: false,
            hard_files: 0,
            ping: 0,
            soft_files: 0,
            offer_files_mode: None,
            offer_files_batch_max: None,
            offer_files_min_interval_ms: None,
            offer_files_fallback_reason: None,
            offer_files_published_entries: 0,
            offer_files_pending_entries: 0,
            obfuscation_tcp_port: None,
            obfuscation_udp_port: None,
            udp_flags: None,
            udp_key: None,
            udp_key_ip: None,
            max_users: 0,
            low_id_users: 0,
            description: String::new(),
            version: String::new(),
            enabled: true,
            connected: false,
            connecting: false,
            host_name: None,
            host_name_status: None,
            host_name_resolved_at: None,
            host_name_error: None,
        }
    }

    #[test]
    fn server_candidates_are_ipv4_only_and_deduplicated() {
        let servers = [
            server("203.0.113.10", "198.51.100.20", ""),
            server("server.example.invalid", "198.51.100.20", "192.0.2.30"),
        ];

        assert_eq!(
            candidate_ips_from_servers(&servers),
            vec![
                Ipv4Addr::new(192, 0, 2, 30),
                Ipv4Addr::new(198, 51, 100, 20),
                Ipv4Addr::new(203, 0, 113, 10)
            ]
        );
    }

    #[test]
    fn ptr_response_parser_reads_compressed_answer_name() {
        let query = build_ptr_query(Ipv4Addr::new(203, 0, 113, 7));
        let mut response = query;
        response[2] = 0x81;
        response[3] = 0x80;
        response[6] = 0;
        response[7] = 1;
        response.extend_from_slice(&[0xC0, 0x0C]);
        response.extend_from_slice(&12u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        let mut rdata = Vec::new();
        for label in ["node", "example", "net"] {
            rdata.push(label.len() as u8);
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        response.extend_from_slice(&rdata);

        assert_eq!(
            parse_ptr_response(&response).unwrap().as_deref(),
            Some("node.example.net")
        );
    }
}
