use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use anyhow::Result;
use tokio::time::Instant as TokioInstant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::config::Ed2kRuntimeConfig;
use crate::ed2k_transfer::ED2K_LEGACY_FILE_SIZE_MAX;
use emulebb_kad_proto::Ed2kHash;

use super::{
    Ed2kFoundSource, Ed2kServerUdpEvidence, OP_GLOBFOUNDSOURCES, SERVER_UDP_FLAG_LARGEFILES,
    annotate_found_sources_server, bind_server_udp_socket, configured_server_entries,
    decode_udp_found_source_sets, merge_found_sources, read_server_udp_packet,
    read_server_udp_packet_from_any, resolve_server_entry, retain_live_servers,
    send_udp_source_search, send_udp_source_search_batch, validate_found_sources,
};

/// Inputs for an ED2K server UDP source search.
pub struct Ed2kUdpSourceSearchOptions<'a> {
    /// Local IPv4 address to bind for outbound server UDP traffic.
    pub bind_ip: Ipv4Addr,
    /// ED2K server configuration and search limits.
    pub config: &'a Ed2kRuntimeConfig,
    /// Server endpoint to try first when it is present in the configured list.
    pub preferred_endpoint: Option<SocketAddr>,
    /// Server endpoint to skip, usually because another source-search path is already using it.
    pub excluded_endpoint: Option<SocketAddr>,
    /// Servers at/over the dead-server retry threshold, skipped like eMule's UDP
    /// source walk (`GetFailedCount() >= GetDeadServerRetries()`).
    pub dead_server_endpoints: &'a [SocketAddr],
    /// Maximum number of configured servers to try.
    pub max_attempts: usize,
    /// Target ED2K file hash.
    pub file_hash: Ed2kHash,
    /// Target file size in bytes.
    pub file_size: u64,
    /// Per-server response wait budget.
    pub timeout: Duration,
    /// Cancellation signal for the owning search/download job.
    pub cancel: &'a CancellationToken,
}

/// One file included in an ED2K global UDP source-search batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ed2kUdpSourceBatchTarget {
    pub file_hash: Ed2kHash,
    pub file_size: u64,
}

/// Inputs for an ED2K server UDP source search over several file hashes.
pub struct Ed2kUdpSourceBatchSearchOptions<'a> {
    /// Local IPv4 address to bind for outbound server UDP traffic.
    pub bind_ip: Ipv4Addr,
    /// ED2K server configuration and search limits.
    pub config: &'a Ed2kRuntimeConfig,
    /// Server endpoint to try first when it is present in the configured list.
    pub preferred_endpoint: Option<SocketAddr>,
    /// Server endpoint to skip, usually because another source-search path is already using it.
    pub excluded_endpoint: Option<SocketAddr>,
    /// Servers at/over the dead-server retry threshold, skipped like eMule's UDP
    /// source walk (`GetFailedCount() >= GetDeadServerRetries()`).
    pub dead_server_endpoints: &'a [SocketAddr],
    /// Maximum number of configured servers to try.
    pub max_attempts: usize,
    /// Target ED2K files.
    pub targets: &'a [Ed2kUdpSourceBatchTarget],
    /// Per-server response wait budget.
    pub timeout: Duration,
    /// Cancellation signal for the owning search/download job.
    pub cancel: &'a CancellationToken,
}

/// One causally identified file result decoded from an ED2K server UDP source reply.
///
/// Keep receive provenance attached until core applies `sources` to its authoritative
/// per-file registry. Flattening these results into one source vector loses which
/// accepted packet caused each state mutation and makes parity claims non-auditable.
#[derive(Clone, Debug)]
pub struct Ed2kUdpSourceSearchResult {
    /// Configured server base endpoint (TCP port); source records use this endpoint too.
    pub server_endpoint: SocketAddr,
    /// Exact accepted UDP receive packet that carried this result.
    pub evidence: Ed2kServerUdpEvidence,
    /// Request opcode selected from the target server's advertised UDP capabilities.
    pub request_opcode: u8,
    /// Accepted reply opcode (`OP_GLOBFOUNDSOURCES`).
    pub response_opcode: u8,
    /// Validated sources for one file hash in the reply.
    pub sources: Vec<Ed2kFoundSource>,
}

/// Executes ED2K server UDP source searches for one file hash and size.
///
/// LowID live sessions can receive a server warning and disconnect before a
/// fresh TCP source-search login reaches `OP_IDCHANGE`. eMule can still use the
/// server UDP `GlobGetSources` family, so keep that path available as a
/// first-class source acquisition fallback.
#[expect(
    clippy::cognitive_complexity,
    reason = "linear protocol orchestration flow"
)]
pub async fn search_source_udp_servers(
    options: Ed2kUdpSourceSearchOptions<'_>,
) -> Result<Vec<Ed2kFoundSource>> {
    let Ed2kUdpSourceSearchOptions {
        bind_ip,
        config,
        preferred_endpoint,
        excluded_endpoint,
        dead_server_endpoints,
        max_attempts,
        file_hash,
        file_size,
        timeout,
        cancel,
    } = options;
    let mut configured_servers = configured_server_entries(config)?;
    // eMule skips servers at/over the dead-server retry threshold in the UDP
    // source walk (DownloadQueue.cpp:1798); drop them before the walk.
    retain_live_servers(&mut configured_servers, dead_server_endpoints);
    if configured_servers.is_empty() {
        anyhow::bail!("ED2K UDP source search requires at least one configured server");
    }
    if let Some(preferred_endpoint) = preferred_endpoint
        && let Some(index) = configured_servers.iter().position(|entry| {
            entry.host == preferred_endpoint.ip().to_string()
                && entry.port == preferred_endpoint.port()
        })
    {
        let preferred = configured_servers.remove(index);
        configured_servers.insert(0, preferred);
    }
    if let Some(excluded_endpoint) = excluded_endpoint {
        configured_servers.retain(|entry| {
            entry.host != excluded_endpoint.ip().to_string()
                || entry.port != excluded_endpoint.port()
        });
    }
    if configured_servers.is_empty() {
        return Ok(Vec::new());
    }

    let socket = bind_server_udp_socket(crate::networking::EgressBinding::new(
        bind_ip,
        config.egress_route.clone(),
    ))
    .await?;
    let mut aggregated_results = Vec::new();
    let mut last_error = None;
    let per_server_timeout = timeout.max(Duration::from_secs(5));

    for (attempt_index, configured_server) in configured_servers
        .into_iter()
        .take(max_attempts.max(1))
        .enumerate()
    {
        if cancel.is_cancelled() {
            return Ok(Vec::new());
        }
        let resolved_server = match resolve_server_entry(&configured_server, bind_ip, config).await
        {
            Ok(server) => server,
            Err(error) => {
                warn!(
                    "failed to resolve ED2K UDP source-search server {} name={}: {error}",
                    configured_server.base_endpoint_text(),
                    configured_server.display_name()
                );
                last_error = Some(error);
                continue;
            }
        };
        if resolved_server_matches_endpoint(&resolved_server, excluded_endpoint) {
            debug!(
                "skipping ED2K UDP source-search connected server endpoint={} file_hash={}",
                resolved_server.base_endpoint(),
                file_hash
            );
            continue;
        }
        debug!(
            "ED2K UDP source search attempt={}/{} endpoint={} name={} file_hash={}",
            attempt_index + 1,
            max_attempts.max(1),
            resolved_server.base_endpoint(),
            resolved_server.entry.display_name(),
            file_hash
        );
        match send_udp_source_search(&socket, &resolved_server, file_hash, file_size).await {
            Ok(true) => {}
            Ok(false) => continue,
            Err(error) => {
                warn!(
                    "failed to send ED2K UDP source search file_hash={} endpoint={}: {error}",
                    file_hash,
                    resolved_server.base_endpoint()
                );
                last_error = Some(error);
                continue;
            }
        }

        let deadline = TokioInstant::now() + per_server_timeout;
        loop {
            if cancel.is_cancelled() {
                return Ok(Vec::new());
            }
            let Some(remaining) = deadline.checked_duration_since(TokioInstant::now()) else {
                break;
            };
            match tokio::time::timeout(remaining, read_server_udp_packet(&socket, &resolved_server))
                .await
            {
                Ok(Ok(Some(packet))) => {
                    if packet.evidence.peer().ip() != IpAddr::V4(resolved_server.ip) {
                        continue;
                    }
                    if packet.opcode != OP_GLOBFOUNDSOURCES {
                        continue;
                    }
                    let source_sets = match decode_udp_found_source_sets(&packet.payload) {
                        Ok(source_sets) => source_sets,
                        Err(error) => {
                            // WHY: public ED2K UDP source replies are untrusted. Stock eMule
                            // drops malformed datagrams and keeps probing other servers.
                            warn!(
                                "discarding malformed ED2K UDP source-search response file_hash={} endpoint={}: {error}",
                                file_hash,
                                resolved_server.base_endpoint()
                            );
                            break;
                        }
                    };
                    for result in source_sets {
                        if result.file_hash != file_hash {
                            warn!(
                                "discarding mismatched ED2K UDP source-search response requested_hash={} response_hash={} endpoint={}",
                                file_hash,
                                result.file_hash,
                                resolved_server.base_endpoint()
                            );
                            continue;
                        }
                        let results = annotate_found_sources_server(
                            result.sources,
                            resolved_server.base_endpoint(),
                        );
                        if let Err(error) = validate_found_sources(&results, file_hash) {
                            warn!(
                                "discarding mismatched ED2K UDP source-search response file_hash={} endpoint={}: {error}",
                                file_hash,
                                resolved_server.base_endpoint()
                            );
                            continue;
                        }
                        merge_found_sources(&mut aggregated_results, results);
                    }
                    debug!(
                        "completed ED2K UDP source search file_hash={} endpoint={} source_count={} aggregated_source_count={}",
                        file_hash,
                        resolved_server.base_endpoint(),
                        aggregated_results.len(),
                        aggregated_results.len()
                    );
                    break;
                }
                Ok(Ok(None)) => continue,
                Ok(Err(error)) => {
                    last_error = Some(error);
                    break;
                }
                Err(_) => break,
            }
        }

        if !aggregated_results.is_empty() {
            return Ok(aggregated_results);
        }
    }

    if let Some(error) = last_error {
        return Err(error);
    }
    Ok(Vec::new())
}

/// Interval between successive per-server `OP_GLOBGETSOURCES*` sends during one UDP
/// source walk. Oracle `CDownloadQueue::SendNextUDPPacket` trickles exactly one server
/// per ~1s `Process` tick (driven by `m_udcounter >= 10`), never fanning out to every
/// configured server within a single tick. rust previously sent to all servers
/// back-to-back (a ~one-datagram-per-server burst); pacing at the oracle cadence
/// removes that spike while the socket keeps receiving replies in between.
const UDP_SOURCE_SERVER_WALK_INTERVAL: Duration = Duration::from_secs(1);

/// Drain inbound `OP_GLOBFOUNDSOURCES` datagrams from any already-queried server into
/// `results_by_hash` until `deadline`, discarding malformed / unrequested / mismatched
/// responses. Extracted so the server walk can interleave a paced send with response
/// collection (the OS keeps buffering replies for servers already queried while the walk
/// waits out the per-server interval). Returns a fatal socket-read error if one occurs.
async fn drain_source_udp_responses(
    socket: &tokio::net::UdpSocket,
    queried_servers: &[super::ResolvedServerEntry],
    sent_requests: &HashMap<(SocketAddr, Ed2kHash), u8>,
    deadline: TokioInstant,
    results_by_hash: &mut HashMap<Ed2kHash, Vec<Ed2kUdpSourceSearchResult>>,
    cancel: &CancellationToken,
) -> Option<anyhow::Error> {
    if queried_servers.is_empty() {
        return None;
    }
    loop {
        if cancel.is_cancelled() {
            return None;
        }
        let remaining = deadline.checked_duration_since(TokioInstant::now())?;
        match tokio::time::timeout(
            remaining,
            read_server_udp_packet_from_any(socket, queried_servers),
        )
        .await
        {
            Ok(Ok(Some((response_server, packet)))) => {
                if packet.opcode != OP_GLOBFOUNDSOURCES {
                    continue;
                }
                let server_endpoint = response_server.base_endpoint();
                let source_sets = match decode_udp_found_source_sets(&packet.payload) {
                    Ok(source_sets) => source_sets,
                    Err(error) => {
                        warn!(
                            "discarding malformed ED2K UDP source batch-search response endpoint={}: {error}",
                            response_server.base_endpoint()
                        );
                        continue;
                    }
                };
                for result in source_sets {
                    let file_hash = result.file_hash;
                    let Some(&request_opcode) = sent_requests.get(&(server_endpoint, file_hash))
                    else {
                        warn!(
                            "discarding unrequested ED2K UDP source batch-search response file_hash={} endpoint={}",
                            file_hash,
                            response_server.base_endpoint()
                        );
                        continue;
                    };
                    let results = annotate_found_sources_server(
                        result.sources,
                        response_server.base_endpoint(),
                    );
                    if let Err(error) = validate_found_sources(&results, file_hash) {
                        warn!(
                            "discarding mismatched ED2K UDP source batch-search response file_hash={} endpoint={}: {error}",
                            file_hash,
                            response_server.base_endpoint()
                        );
                        continue;
                    }
                    results_by_hash
                        .entry(file_hash)
                        .or_default()
                        .push(Ed2kUdpSourceSearchResult {
                            server_endpoint,
                            evidence: packet.evidence,
                            request_opcode,
                            response_opcode: packet.opcode,
                            sources: results,
                        });
                }
            }
            Ok(Ok(None)) => continue,
            Ok(Err(error)) => return Some(error),
            Err(_) => return None,
        }
    }
}

/// Executes ED2K server UDP source searches for several file hashes at once.
///
/// eMule's global source walk fills each `OP_GLOBGETSOURCES*` datagram with
/// multiple file IDs for the current server before rotating to the next server,
/// pacing one server per ~1s tick. This API preserves that packet shape *and*
/// cadence for callers that can coalesce scarce active transfers before issuing
/// the UDP walk.
/// Appends large-file hashes excluded by every usable server in a completed walk.
#[expect(
    clippy::cognitive_complexity,
    reason = "linear protocol orchestration flow"
)]
pub async fn search_source_udp_server_batches(
    options: Ed2kUdpSourceBatchSearchOptions<'_>,
    capability_skipped: &mut Vec<Ed2kHash>,
) -> Result<HashMap<Ed2kHash, Vec<Ed2kUdpSourceSearchResult>>> {
    let Ed2kUdpSourceBatchSearchOptions {
        bind_ip,
        config,
        preferred_endpoint,
        excluded_endpoint,
        dead_server_endpoints,
        max_attempts,
        targets,
        timeout,
        cancel,
    } = options;
    if targets.is_empty() {
        return Ok(HashMap::new());
    }
    let mut configured_servers = configured_server_entries(config)?;
    // eMule skips servers at/over the dead-server retry threshold in the UDP
    // source walk (DownloadQueue.cpp:1798); drop them before the walk.
    retain_live_servers(&mut configured_servers, dead_server_endpoints);
    if configured_servers.is_empty() {
        anyhow::bail!("ED2K UDP source batch search requires at least one configured server");
    }
    if let Some(preferred_endpoint) = preferred_endpoint
        && let Some(index) = configured_servers.iter().position(|entry| {
            entry.host == preferred_endpoint.ip().to_string()
                && entry.port == preferred_endpoint.port()
        })
    {
        let preferred = configured_servers.remove(index);
        configured_servers.insert(0, preferred);
    }
    if let Some(excluded_endpoint) = excluded_endpoint {
        configured_servers.retain(|entry| {
            entry.host != excluded_endpoint.ip().to_string()
                || entry.port != excluded_endpoint.port()
        });
    }
    if configured_servers.is_empty() {
        return Ok(HashMap::new());
    }

    let request_targets = targets
        .iter()
        .map(|target| super::Ed2kUdpSourceRequestTarget {
            file_hash: target.file_hash,
            file_size: target.file_size,
        })
        .collect::<Vec<_>>();
    let socket = bind_server_udp_socket(crate::networking::EgressBinding::new(
        bind_ip,
        config.egress_route.clone(),
    ))
    .await?;
    let mut results_by_hash: HashMap<Ed2kHash, Vec<Ed2kUdpSourceSearchResult>> = HashMap::new();
    let mut last_error = None;
    let per_server_timeout = timeout.max(Duration::from_secs(5));
    let mut queried_servers = Vec::new();
    let mut sent_requests = HashMap::new();
    let mut saw_legacy_server = false;
    let mut large_file_eligibility_unknown_or_supported = false;

    // Oracle `CDownloadQueue::SendNextUDPPacket`: trickle one server's batched request
    // per interval instead of fanning out to every configured server at once. After each
    // send, drain replies for the pacing window (the OS keeps buffering responses from the
    // servers already queried), then advance to the next server. This removes the previous
    // simultaneous per-server burst without dropping any reply.
    for (attempt_index, configured_server) in configured_servers
        .into_iter()
        .take(max_attempts.max(1))
        .enumerate()
    {
        if cancel.is_cancelled() {
            return Ok(HashMap::new());
        }
        let resolved_server = match resolve_server_entry(&configured_server, bind_ip, config).await
        {
            Ok(server) => server,
            Err(error) => {
                warn!(
                    "failed to resolve ED2K UDP source batch-search server {} name={}: {error}",
                    configured_server.base_endpoint_text(),
                    configured_server.display_name()
                );
                last_error = Some(error);
                large_file_eligibility_unknown_or_supported = true;
                continue;
            }
        };
        if resolved_server_matches_endpoint(&resolved_server, excluded_endpoint) {
            debug!(
                "skipping ED2K UDP source batch-search connected server endpoint={} target_count={}",
                resolved_server.base_endpoint(),
                targets.len()
            );
            continue;
        }
        if resolved_server.entry.udp_flags & SERVER_UDP_FLAG_LARGEFILES == 0 {
            saw_legacy_server = true;
        } else {
            large_file_eligibility_unknown_or_supported = true;
        }
        debug!(
            "ED2K UDP source batch search attempt={}/{} endpoint={} name={} target_count={}",
            attempt_index + 1,
            max_attempts.max(1),
            resolved_server.base_endpoint(),
            resolved_server.entry.display_name(),
            targets.len()
        );
        let sent =
            match send_udp_source_search_batch(&socket, &resolved_server, &request_targets).await {
                Ok(Some(sent)) => sent,
                Ok(None) => continue,
                Err(error) => {
                    warn!(
                        "failed to send ED2K UDP source batch search endpoint={}: {error}",
                        resolved_server.base_endpoint()
                    );
                    last_error = Some(error);
                    continue;
                }
            };
        sent_requests.extend(
            sent.hashes
                .into_iter()
                .map(|hash| ((resolved_server.base_endpoint(), hash), sent.opcode)),
        );
        queried_servers.push(resolved_server);
        // Pace before the next server, draining any replies that arrive meanwhile so no
        // early-server response is lost while we wait out the per-server interval.
        let pacing_deadline = TokioInstant::now() + UDP_SOURCE_SERVER_WALK_INTERVAL;
        if let Some(error) = drain_source_udp_responses(
            &socket,
            &queried_servers,
            &sent_requests,
            pacing_deadline,
            &mut results_by_hash,
            cancel,
        )
        .await
        {
            last_error = Some(error);
        }
    }

    // Final listen tail after the last server was queried (the reask response window is
    // independent of the send cadence).
    let deadline = TokioInstant::now() + per_server_timeout;
    if !queried_servers.is_empty()
        && let Some(error) = drain_source_udp_responses(
            &socket,
            &queried_servers,
            &sent_requests,
            deadline,
            &mut results_by_hash,
            cancel,
        )
        .await
    {
        last_error = Some(error);
    }

    if saw_legacy_server && !large_file_eligibility_unknown_or_supported && !cancel.is_cancelled() {
        capability_skipped.extend(
            targets
                .iter()
                .filter(|target| target.file_size > ED2K_LEGACY_FILE_SIZE_MAX)
                .map(|target| target.file_hash),
        );
    }

    if !results_by_hash.is_empty() {
        return Ok(results_by_hash);
    }
    if let Some(error) = last_error {
        return Err(error);
    }
    Ok(HashMap::new())
}

fn resolved_server_matches_endpoint(
    server: &super::ResolvedServerEntry,
    endpoint: Option<SocketAddr>,
) -> bool {
    endpoint.is_some_and(|endpoint| server.base_endpoint() == endpoint)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::*;

    #[tokio::test]
    async fn completed_legacy_server_walk_reports_large_file_capability_skip() {
        let bind_ip = crate::test_bind_ip();
        let config = Ed2kRuntimeConfig {
            server_endpoints: vec![SocketAddr::from((bind_ip, 4661)).to_string()],
            ..Ed2kRuntimeConfig::default()
        };
        let hash = Ed2kHash([0x55; 16]);
        let targets = [Ed2kUdpSourceBatchTarget {
            file_hash: hash,
            file_size: ED2K_LEGACY_FILE_SIZE_MAX + 1,
        }];
        let cancel = CancellationToken::new();
        let mut skipped = Vec::new();
        let results = search_source_udp_server_batches(
            Ed2kUdpSourceBatchSearchOptions {
                bind_ip,
                config: &config,
                preferred_endpoint: None,
                excluded_endpoint: None,
                dead_server_endpoints: &[],
                max_attempts: 1,
                targets: &targets,
                timeout: Duration::from_secs(1),
                cancel: &cancel,
            },
            &mut skipped,
        )
        .await
        .unwrap();
        assert!(results.is_empty());
        assert_eq!(skipped, [hash]);
    }

    #[tokio::test]
    async fn mixed_udp_source_batch_accepts_only_hashes_sent_to_each_server() {
        use super::super::{
            OP_EDONKEYPROT, OP_GLOBGETSOURCES, OP_GLOBGETSOURCES2, SERVER_UDP_FLAG_EXT_GETSOURCES2,
        };
        use tokio::net::UdpSocket;

        let ip = crate::test_bind_ip();
        let client = UdpSocket::bind((ip, 0)).await.unwrap();
        let legacy = UdpSocket::bind((ip, 0)).await.unwrap();
        let capable = UdpSocket::bind((ip, 0)).await.unwrap();
        let small = Ed2kHash([0x11; 16]);
        let large = Ed2kHash([0x22; 16]);
        let omitted_by_legacy_limit = Ed2kHash([0x33; 16]);
        let targets = [
            super::super::Ed2kUdpSourceRequestTarget {
                file_hash: large,
                file_size: ED2K_LEGACY_FILE_SIZE_MAX + 1,
            },
            super::super::Ed2kUdpSourceRequestTarget {
                file_hash: small,
                file_size: ED2K_LEGACY_FILE_SIZE_MAX,
            },
            super::super::Ed2kUdpSourceRequestTarget {
                file_hash: omitted_by_legacy_limit,
                file_size: 1,
            },
        ];
        let mut servers = Vec::new();
        let mut sent_requests = HashMap::new();
        for (socket, flags, opcode, sent, replies) in [
            (
                &legacy,
                0,
                OP_GLOBGETSOURCES,
                vec![small],
                vec![small, large, omitted_by_legacy_limit],
            ),
            (
                &capable,
                SERVER_UDP_FLAG_LARGEFILES | SERVER_UDP_FLAG_EXT_GETSOURCES2,
                OP_GLOBGETSOURCES2,
                vec![large, small, omitted_by_legacy_limit],
                vec![large, omitted_by_legacy_limit],
            ),
        ] {
            let config = Ed2kRuntimeConfig {
                server_endpoints: vec![
                    SocketAddr::from((ip, socket.local_addr().unwrap().port() - 4)).to_string(),
                ],
                ..Ed2kRuntimeConfig::default()
            };
            let mut server = resolve_server_entry(
                &configured_server_entries(&config).unwrap()[0],
                Ipv4Addr::LOCALHOST,
                &config,
            )
            .await
            .unwrap();
            server.entry.udp_flags = flags;
            let request = send_udp_source_search_batch(&client, &server, &targets)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                (request.opcode, request.hashes.as_slice()),
                (opcode, sent.as_slice())
            );
            let mut request_payload = [0; 128];
            let (_, from) = tokio::time::timeout(
                Duration::from_secs(2),
                socket.recv_from(&mut request_payload),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&request_payload[..2], &[OP_EDONKEYPROT, opcode]);
            sent_requests.extend(
                request
                    .hashes
                    .into_iter()
                    .map(|hash| ((server.base_endpoint(), hash), opcode)),
            );
            for hash in replies {
                let mut packet = vec![OP_EDONKEYPROT, OP_GLOBFOUNDSOURCES];
                packet.extend(hash.0);
                packet.extend([1, 10, 20, 30, 40]);
                packet.extend(4662u16.to_le_bytes());
                socket.send_to(&packet, from).await.unwrap();
            }
            servers.push(server);
        }

        let mut results = HashMap::new();
        let deadline = TokioInstant::now() + Duration::from_millis(500);
        assert!(
            drain_source_udp_responses(
                &client,
                &servers,
                &sent_requests,
                deadline,
                &mut results,
                &CancellationToken::new()
            )
            .await
            .is_none()
        );
        assert_eq!(results.len(), 3);
        for (hash, server, opcode) in [
            (small, &servers[0], OP_GLOBGETSOURCES),
            (large, &servers[1], OP_GLOBGETSOURCES2),
            (omitted_by_legacy_limit, &servers[1], OP_GLOBGETSOURCES2),
        ] {
            let [result] = results[&hash].as_slice() else {
                panic!("expected exactly one solicited reply for {hash}");
            };
            assert_eq!(result.server_endpoint, server.base_endpoint());
            assert_eq!(result.request_opcode, opcode);
            assert_eq!(result.sources[0].file_hash, hash);
        }
    }

    #[test]
    fn resolved_endpoint_exclusion_matches_ip_even_when_configured_host_differs() {
        let resolved = super::super::ResolvedServerEntry {
            udp_obfuscation_enabled: true,
            entry: super::super::ConfiguredServerEntry {
                host: "server.example.invalid".to_string(),
                port: 5687,
                name: None,
                description: None,
                dynamic_host: None,
                udp_flags: 0,
                udp_key: 0,
                udp_key_ip: 0,
                obfuscation_port_tcp: 0,
                obfuscation_port_udp: 0,
                soft_files: 0,
                hard_files: 0,
                priority: "normal".to_string(),
                static_server: false,
            },
            ip: Ipv4Addr::new(203, 0, 113, 10),
        };

        assert!(resolved_server_matches_endpoint(
            &resolved,
            Some(SocketAddr::from((Ipv4Addr::new(203, 0, 113, 10), 5687)))
        ));
        assert!(!resolved_server_matches_endpoint(
            &resolved,
            Some(SocketAddr::from((Ipv4Addr::new(203, 0, 113, 11), 5687)))
        ));
    }
}
