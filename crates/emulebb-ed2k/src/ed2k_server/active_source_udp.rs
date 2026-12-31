use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, Instant},
};

use anyhow::Result;
use tokio::time::Instant as TokioInstant;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::config::Ed2kRuntimeConfig;
use crate::ed2k_transfer::ED2K_LEGACY_FILE_SIZE_MAX;
use emulebb_kad_proto::Ed2kHash;

use super::startup::MAX_UDP_SOURCE_REQUESTS_PER_SERVER;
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
    /// Last successful send, to maintain pacing after a cancelled walk.
    pub last_sent_at: Option<Instant>,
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

type SourceBatch = HashMap<Ed2kHash, Vec<Ed2kUdpSourceSearchResult>>;
type ReplyStream = tokio::sync::mpsc::Sender<(Ed2kHash, Ed2kUdpSourceSearchResult)>;

/// Standalone callers collect a finite walk. The daemon consumes replies in
/// arrival order with backpressure, without retaining a second packet history.
#[derive(Default)]
struct SourceReplies {
    collected: SourceBatch,
    stream: Option<ReplyStream>,
    received: bool,
    receive_error: Option<std::io::ErrorKind>,
}

impl SourceReplies {
    async fn push(&mut self, hash: Ed2kHash, result: Ed2kUdpSourceSearchResult) -> Result<()> {
        if let Some(stream) = &self.stream {
            stream
                .send((hash, result))
                .await
                .map_err(|_| anyhow::anyhow!("UDP source consumer closed"))?;
        } else {
            self.collected.entry(hash).or_default().push(result);
        }
        self.received = true;
        Ok(())
    }

    fn finish(self, last_error: Option<anyhow::Error>) -> Result<SourceBatch> {
        if self.received {
            // WHY: a successful batch hides later receive failures from Core.
            // Report one interruption per walk without identifying a peer on
            // the shared socket or discarding already delivered replies.
            if let Some(kind) = self.receive_error {
                warn!("interrupted ED2K UDP source batch-search response window: {kind}");
            }
        } else if let Some(error) = last_error {
            return Err(error);
        }
        Ok(self.collected)
    }
}

/// Drain inbound `OP_GLOBFOUNDSOURCES` datagrams from any already-queried server
/// until `deadline`, discarding malformed / unrequested / mismatched
/// responses. Extracted so the server walk can interleave a paced send with response
/// collection (the OS keeps buffering replies for servers already queried while the walk
/// waits out the per-server interval). Returns a fatal socket-read error if one occurs.
async fn drain_source_udp_responses(
    socket: &impl super::udp_runtime::SearchDatagrams,
    queried_servers: &[super::ResolvedServerEntry],
    sent_requests: &HashMap<(SocketAddr, Ed2kHash), u8>,
    deadline: TokioInstant,
    replies: &mut SourceReplies,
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
        let received = tokio::select! {
            biased;
            _ = cancel.cancelled() => return None,
            result = tokio::time::timeout(
                remaining,
                read_server_udp_packet_from_any(socket, queried_servers),
            ) => result,
        };
        match received {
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
                    let reply = Ed2kUdpSourceSearchResult {
                        server_endpoint,
                        evidence: packet.evidence,
                        request_opcode,
                        response_opcode: packet.opcode,
                        sources: results,
                    };
                    if let Err(error) = replies.push(file_hash, reply).await {
                        return Some(error);
                    }
                }
            }
            Ok(Ok(None)) => continue,
            Ok(Err(error)) => {
                replies.receive_error = Some(
                    error
                        .downcast_ref::<std::io::Error>()
                        .map_or(std::io::ErrorKind::Other, std::io::Error::kind),
                );
                return Some(error);
            }
            Err(_) => return None,
        }
    }
}

/// Executes ED2K server UDP source searches for several file hashes at once.
///
/// Sends paced datagrams up to the per-server file budget. Reports each
/// successful datagram to the caller before waiting for replies.
pub async fn search_source_udp_server_batches(
    options: Ed2kUdpSourceBatchSearchOptions<'_>,
    on_sent: impl FnMut(&[Ed2kHash], Instant),
) -> Result<HashMap<Ed2kHash, Vec<Ed2kUdpSourceSearchResult>>> {
    search_source_batches(options, None, |_, _| true, on_sent, None).await
}

impl Ed2kUdpSourceBatchSearchOptions<'_> {
    /// Stop sending with the requester, but keep the original reply window
    /// for hashes already sent on behalf of other downloads.
    pub async fn search_with_sibling_drain(
        self,
        requester: Ed2kHash,
        shutdown: &CancellationToken,
        on_sent: impl FnMut(&[Ed2kHash], Instant),
    ) -> Result<HashMap<Ed2kHash, Vec<Ed2kUdpSourceSearchResult>>> {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => Ok(HashMap::new()),
            result = search_source_batches(self, Some((requester, shutdown)), |_, _| true, on_sent, None) => result,
        }
    }

    /// Only two capability windows can be selected: all sizes, or legacy
    /// sizes alone. Bound generation permits to their union even for a
    /// long queue. No packet will advance beyond its original file budget.
    pub fn admission_targets(&self) -> impl Iterator<Item = Ed2kUdpSourceBatchTarget> + '_ {
        let (first, tail) = self
            .targets
            .split_at(self.targets.len().min(MAX_UDP_SOURCE_REQUESTS_PER_SERVER));
        let large = first
            .iter()
            .filter(|t| t.file_size > ED2K_LEGACY_FILE_SIZE_MAX)
            .count();
        first
            .iter()
            .chain(
                tail.iter()
                    .filter(|t| t.file_size <= ED2K_LEGACY_FILE_SIZE_MAX)
                    .take(large),
            )
            .copied()
    }

    /// Deliver validated replies as they arrive while retaining the original
    /// send pacing and already-sent sibling window on requester cancellation.
    /// Recheck captured download permits after each wait, before encoding.
    pub async fn stream_with_sibling_drain(
        self,
        requester: Ed2kHash,
        shutdown: &CancellationToken,
        eligible: impl Fn(Ed2kHash, u64) -> bool,
        on_sent: impl FnMut(&[Ed2kHash], Instant),
        stream: ReplyStream,
    ) -> Result<()> {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => Ok(()),
            result = search_source_batches(self, Some((requester, shutdown)), eligible, on_sent, Some(stream)) => result.map(drop),
        }
    }
}

#[expect(
    clippy::cognitive_complexity,
    reason = "linear protocol orchestration flow"
)]
async fn search_source_batches(
    options: Ed2kUdpSourceBatchSearchOptions<'_>,
    siblings: Option<(Ed2kHash, &CancellationToken)>,
    eligible: impl Fn(Ed2kHash, u64) -> bool,
    mut on_sent: impl FnMut(&[Ed2kHash], Instant),
    stream: Option<ReplyStream>,
) -> Result<SourceBatch> {
    let Ed2kUdpSourceBatchSearchOptions {
        bind_ip,
        config,
        preferred_endpoint,
        excluded_endpoint,
        dead_server_endpoints,
        max_attempts,
        targets,
        last_sent_at,
        timeout,
        cancel,
    } = options;
    // A route can be revoked while the caller gathers the server list.
    // Do not open a UDP socket for a walk that is already cancelled.
    if targets.is_empty() || cancel.is_cancelled() {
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

    let socket = bind_server_udp_socket(crate::networking::EgressBinding::new(
        bind_ip,
        config.egress_route.clone(),
    ))
    .await?;
    let mut replies = SourceReplies {
        stream,
        ..Default::default()
    };
    let mut last_error = None;
    let per_server_timeout = timeout.max(Duration::from_secs(5));
    let mut queried_servers = Vec::new();
    let mut sent_requests = HashMap::new();
    let mut sibling_deadline = None;
    if let Some(last_sent_at) = last_sent_at {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(replies.collected),
            _ = tokio::time::sleep_until(TokioInstant::from_std(last_sent_at) + UDP_SOURCE_SERVER_WALK_INTERVAL) => {}
        }
    }

    // Stock keeps a file cursor on each server across paced datagrams.
    'servers: for (attempt_index, configured_server) in configured_servers
        .into_iter()
        .take(max_attempts.max(1))
        .enumerate()
    {
        let resolved = tokio::select! {
            biased;
            _ = cancel.cancelled() => break 'servers,
            result = resolve_server_entry(&configured_server, bind_ip, config) => result,
        };
        let resolved_server = match resolved {
            Ok(server) => server,
            Err(error) => {
                warn!(
                    "failed to resolve ED2K UDP source batch-search server {} name={}: {error}",
                    configured_server.base_endpoint_text(),
                    configured_server.display_name()
                );
                last_error = Some(error);
                continue;
            }
        };
        if resolved_server_matches_endpoint(&resolved_server, excluded_endpoint) {
            continue;
        }
        let mut remaining = udp_source_targets_for_server(&resolved_server, targets);
        let base_endpoint = resolved_server.base_endpoint();
        debug!(
            endpoint = %base_endpoint,
            attempt = attempt_index + 1,
            target_count = remaining.len(),
            "ED2K UDP source batch search"
        );
        let mut registered = false;
        while !remaining.is_empty() {
            // At most one server window. Compact revoked siblings before the
            // encoder chooses its opcode, byte budget and included hashes.
            remaining.retain(|target| eligible(target.file_hash, target.file_size));
            if remaining.is_empty() {
                break;
            }
            let send = tokio::select! {
                biased;
                _ = cancel.cancelled() => break 'servers,
                result = send_udp_source_search_batch(&socket, &resolved_server, &remaining) => result,
            };
            let sent = match send {
                Ok(Some(sent)) => sent,
                Ok(None) => break,
                Err(error) => {
                    warn!(endpoint = %base_endpoint, %error, "failed to send ED2K UDP source batch");
                    last_error = Some(error);
                    break;
                }
            };
            let sent_at = TokioInstant::now();
            on_sent(&sent.hashes, sent_at.into_std());
            if let Some((owner, shutdown)) = siblings
                && (sibling_deadline.is_some() || sent.hashes.iter().any(|hash| *hash != owner))
            {
                sibling_deadline = Some((
                    sent_at + UDP_SOURCE_SERVER_WALK_INTERVAL + per_server_timeout,
                    shutdown,
                ));
            }
            remaining.drain(..sent.hashes.len());
            sent_requests.extend(
                sent.hashes
                    .into_iter()
                    .map(|hash| ((base_endpoint, hash), sent.opcode)),
            );
            if !registered {
                queried_servers.push(resolved_server.clone());
                registered = true;
            }
            let deadline = sent_at + UDP_SOURCE_SERVER_WALK_INTERVAL;
            if let Some(error) = drain_source_udp_responses(
                &socket,
                &queried_servers,
                &sent_requests,
                deadline,
                &mut replies,
                cancel,
            )
            .await
            {
                last_error = Some(error);
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break 'servers,
                    _ = tokio::time::sleep_until(deadline) => {}
                }
            }
        }
    }

    // Final listen tail after the last server was queried (the reask response window is
    // independent of the send cadence).
    // WHY: the owner may have stopped in the middle of a paced walk.
    // Keep already-sent siblings, without starting a fresh timeout on stop.
    let (deadline, drain_cancel) =
        sibling_deadline.unwrap_or_else(|| (TokioInstant::now() + per_server_timeout, cancel));
    if !queried_servers.is_empty()
        && let Some(error) = drain_source_udp_responses(
            &socket,
            &queried_servers,
            &sent_requests,
            deadline,
            &mut replies,
            drain_cancel,
        )
        .await
    {
        last_error = Some(error);
    }

    replies.finish(last_error)
}

fn udp_source_targets_for_server(
    server: &super::ResolvedServerEntry,
    targets: &[Ed2kUdpSourceBatchTarget],
) -> Vec<super::Ed2kUdpSourceRequestTarget> {
    let supports_large_files = server.entry.udp_flags & SERVER_UDP_FLAG_LARGEFILES != 0;
    targets
        .iter()
        .filter(|target| supports_large_files || target.file_size <= ED2K_LEGACY_FILE_SIZE_MAX)
        .take(MAX_UDP_SOURCE_REQUESTS_PER_SERVER)
        .map(|target| super::Ed2kUdpSourceRequestTarget {
            file_hash: target.file_hash,
            file_size: target.file_size,
        })
        .collect()
}

fn resolved_server_matches_endpoint(
    server: &super::ResolvedServerEntry,
    endpoint: Option<SocketAddr>,
) -> bool {
    endpoint.is_some_and(|endpoint| server.base_endpoint() == endpoint)
}

#[cfg(test)]
mod response_tests;

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr};

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn source_walk_keeps_its_tick_and_final_window_through_a_reset() {
        use super::super::udp_runtime::search_tests::{Notifications, servers};
        let queried = servers();
        let hash = Ed2kHash([0x44; 16]);
        let sent = HashMap::from([(
            (queried[1].base_endpoint(), hash),
            super::super::OP_GLOBGETSOURCES,
        )]);
        for interval in [UDP_SOURCE_SERVER_WALK_INTERVAL, Duration::from_secs(5)] {
            let mut reply = vec![super::super::OP_EDONKEYPROT, OP_GLOBFOUNDSOURCES];
            reply.extend(hash.0);
            reply.extend([1, 10, 20, 30, 40]);
            reply.extend(4662_u16.to_le_bytes());
            let socket = Notifications::then_reply(reply);
            let mut results = SourceReplies::default();
            let deadline = TokioInstant::now() + interval;
            let error = drain_source_udp_responses(
                &socket,
                &queried,
                &sent,
                deadline,
                &mut results,
                &CancellationToken::new(),
            )
            .await;
            assert!(error.is_none());
            let extra = TokioInstant::now()
                .checked_duration_since(deadline)
                .expect("tick cut short");
            assert!(
                extra < Duration::from_millis(5),
                "source replies cannot extend the window"
            );
            let results = results.collected;
            assert_eq!(results[&hash].len(), 1);
            assert_eq!(
                results[&hash][0].server_endpoint,
                queried[1].base_endpoint()
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn source_cancel_interrupts_reset_backoff() {
        use super::super::udp_runtime::search_tests::{Notifications, servers};
        let socket = Notifications::failing(std::io::ErrorKind::ConnectionReset);
        let cancel = CancellationToken::new();
        let queried = servers();
        let requests = HashMap::new();
        let mut results = SourceReplies::default();
        let start = TokioInstant::now();
        let drain = drain_source_udp_responses(
            &socket,
            &queried,
            &requests,
            start + UDP_SOURCE_SERVER_WALK_INTERVAL,
            &mut results,
            &cancel,
        );
        let (error, ()) = tokio::join!(drain, async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            cancel.cancel();
        });
        assert!(error.is_none());
        assert!(start.elapsed() < Duration::from_millis(20));
        assert!(results.collected.is_empty());
    }

    #[test]
    fn udp_admission_covers_both_server_windows_without_scanning_every_job_for_permits() {
        let config = Ed2kRuntimeConfig::default();
        let cancel = CancellationToken::new();
        let targets: Vec<_> = (0..100_u8)
            .map(|byte| Ed2kUdpSourceBatchTarget {
                file_hash: Ed2kHash([byte; 16]),
                file_size: if byte.is_multiple_of(2) {
                    ED2K_LEGACY_FILE_SIZE_MAX + 1
                } else {
                    1024
                },
            })
            .collect();
        let options = Ed2kUdpSourceBatchSearchOptions {
            bind_ip: Ipv4Addr::LOCALHOST,
            config: &config,
            preferred_endpoint: None,
            excluded_endpoint: None,
            dead_server_endpoints: &[],
            max_attempts: 1,
            targets: &targets,
            last_sent_at: None,
            timeout: Duration::from_secs(1),
            cancel: &cancel,
        };
        let selected: Vec<_> = options.admission_targets().collect();
        let limit = MAX_UDP_SOURCE_REQUESTS_PER_SERVER;
        assert_eq!(&selected[..limit], &targets[..limit]);
        assert_eq!(
            selected.iter().filter(|t| t.file_size == 1024).count(),
            limit
        );
        assert_eq!(selected.last(), Some(&targets[2 * limit - 1]));
        assert!(selected.len() <= 2 * limit);
    }

    #[tokio::test]
    async fn legacy_server_walk_never_reports_an_ineligible_large_file_as_sent() {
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
        let mut sent = Vec::new();
        let results = search_source_udp_server_batches(
            Ed2kUdpSourceBatchSearchOptions {
                bind_ip,
                config: &config,
                preferred_endpoint: None,
                excluded_endpoint: None,
                dead_server_endpoints: &[],
                max_attempts: 1,
                targets: &targets,
                last_sent_at: None,
                timeout: Duration::from_secs(1),
                cancel: &cancel,
            },
            |hashes, _| sent.extend_from_slice(hashes),
        )
        .await
        .unwrap();
        assert!(results.is_empty());
        assert!(sent.is_empty());
    }

    #[tokio::test]
    async fn legacy_udp_source_walk_advances_and_reports_sends_before_cancellation() {
        use super::super::{OP_EDONKEYPROT, OP_GLOBGETSOURCES};

        let ip = crate::test_bind_ip();
        let (listener, server) = super::super::tests::bind_status_poll_test_server().await;
        let base = listener.local_addr().unwrap();
        let config = Ed2kRuntimeConfig {
            server_endpoints: vec![base.to_string()],
            ..Ed2kRuntimeConfig::default()
        };
        let targets = [1, 2, 3].map(|index| Ed2kUdpSourceBatchTarget {
            file_hash: Ed2kHash([index; 16]),
            file_size: 1024,
        });
        let cancel = CancellationToken::new();
        let mut sent = Vec::new();
        let search = search_source_udp_server_batches(
            Ed2kUdpSourceBatchSearchOptions {
                bind_ip: ip,
                config: &config,
                preferred_endpoint: None,
                excluded_endpoint: None,
                dead_server_endpoints: &[],
                max_attempts: 1,
                targets: &targets,
                last_sent_at: None,
                timeout: Duration::from_secs(1),
                cancel: &cancel,
            },
            |hashes, time| {
                let &[hash] = hashes else {
                    panic!("expected one legacy hash");
                };
                sent.push((hash, time));
                if sent.len() == 2 {
                    cancel.cancel();
                }
            },
        );
        let receive = async {
            let mut packet = [0; 32];
            for target in &targets[..2] {
                let (len, _) = server.recv_from(&mut packet).await.unwrap();
                assert_eq!(len, 18);
                assert_eq!(&packet[..2], &[OP_EDONKEYPROT, OP_GLOBGETSOURCES]);
                assert_eq!(&packet[2..len], target.file_hash.0);
            }
        };
        let (results, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(search, receive)
        })
        .await
        .unwrap();
        assert!(results.unwrap().is_empty());
        assert_eq!(sent.len(), 2);
        assert!(sent[1].1 - sent[0].1 >= UDP_SOURCE_SERVER_WALK_INTERVAL);
    }

    #[tokio::test]
    async fn sized_udp_source_walk_fills_two_datagrams_and_stops_at_the_server_file_budget() {
        use super::super::{
            OP_EDONKEYPROT, OP_GLOBGETSOURCES2, SERVER_UDP_FLAG_EXT_GETSOURCES,
            SERVER_UDP_FLAG_EXT_GETSOURCES2,
        };
        use crate::config::Ed2kServerEntry;

        let ip = crate::test_bind_ip();
        // Keep the TCP base reserved for this entire walk. An unrelated
        // listener on that port sends its status polls to our UDP port.
        let (listener, server) = super::super::tests::bind_status_poll_test_server().await;
        let config = Ed2kRuntimeConfig {
            server_entries: vec![Ed2kServerEntry {
                host: ip.to_string(),
                port: listener.local_addr().unwrap().port(),
                udp_flags: SERVER_UDP_FLAG_EXT_GETSOURCES
                    | SERVER_UDP_FLAG_EXT_GETSOURCES2
                    | SERVER_UDP_FLAG_LARGEFILES,
                ..Ed2kServerEntry::default()
            }],
            ..Ed2kRuntimeConfig::default()
        };
        let targets = (0..36)
            .map(|index| Ed2kUdpSourceBatchTarget {
                file_hash: Ed2kHash([index; 16]),
                file_size: if index == 0 {
                    ED2K_LEGACY_FILE_SIZE_MAX + 1
                } else {
                    1024
                },
            })
            .collect::<Vec<_>>();
        let cancel = CancellationToken::new();
        let mut sent = Vec::new();
        let search = search_source_udp_server_batches(
            Ed2kUdpSourceBatchSearchOptions {
                bind_ip: ip,
                config: &config,
                preferred_endpoint: None,
                excluded_endpoint: None,
                dead_server_endpoints: &[],
                max_attempts: 1,
                targets: &targets,
                last_sent_at: None,
                timeout: Duration::from_secs(1),
                cancel: &cancel,
            },
            |hashes, _| sent.extend_from_slice(hashes),
        );
        let receive = async {
            let mut packet = [0; 600];
            let (first, sender) = server.recv_from(&mut packet).await.unwrap();
            assert_eq!(&packet[..2], &[OP_EDONKEYPROT, OP_GLOBGETSOURCES2]);
            assert_eq!(first, 2 + 26 * 20 + 8);
            assert_eq!(&packet[18..22], &[0; 4]);
            assert_eq!(&packet[22..30], &targets[0].file_size.to_le_bytes());
            assert_eq!(&packet[first - 20..first - 4], &targets[25].file_hash.0);

            let (second, next_sender) = server.recv_from(&mut packet).await.unwrap();
            assert_eq!(next_sender, sender);
            assert_eq!(&packet[..2], &[OP_EDONKEYPROT, OP_GLOBGETSOURCES2]);
            assert_eq!(second, 2 + 9 * 20);
            assert_eq!(&packet[2..18], &targets[26].file_hash.0);
            assert_eq!(&packet[second - 20..second - 4], &targets[34].file_hash.0);
        };
        let (results, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(search, receive)
        })
        .await
        .unwrap();
        assert!(results.unwrap().is_empty());
        assert_eq!(sent.len(), MAX_UDP_SOURCE_REQUESTS_PER_SERVER);
        assert!(
            sent.iter()
                .copied()
                .eq(targets[..35].iter().map(|target| target.file_hash))
        );
        assert!(matches!(
            server.try_recv_from(&mut [0; 600]),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));
    }

    #[tokio::test]
    async fn udp_source_walk_uses_hash_only_datagram_for_unknown_size() {
        use super::super::{
            OP_EDONKEYPROT, OP_GLOBGETSOURCES, OP_GLOBGETSOURCES2, SERVER_UDP_FLAG_EXT_GETSOURCES,
            SERVER_UDP_FLAG_EXT_GETSOURCES2,
        };
        use crate::config::Ed2kServerEntry;

        let ip = crate::test_bind_ip();
        let (listener, server) = super::super::tests::bind_status_poll_test_server().await;
        let config = Ed2kRuntimeConfig {
            server_entries: vec![Ed2kServerEntry {
                host: ip.to_string(),
                port: listener.local_addr().unwrap().port(),
                udp_flags: SERVER_UDP_FLAG_EXT_GETSOURCES
                    | SERVER_UDP_FLAG_EXT_GETSOURCES2
                    | SERVER_UDP_FLAG_LARGEFILES,
                ..Ed2kServerEntry::default()
            }],
            ..Ed2kRuntimeConfig::default()
        };
        let unknown = Ed2kHash([1; 16]);
        let small = Ed2kHash([2; 16]);
        let large = Ed2kHash([3; 16]);
        let large_size = ED2K_LEGACY_FILE_SIZE_MAX + 1;
        let targets =
            [(unknown, 0), (small, 1024), (large, large_size)].map(|(file_hash, file_size)| {
                Ed2kUdpSourceBatchTarget {
                    file_hash,
                    file_size,
                }
            });
        let cancel = CancellationToken::new();
        let mut sent = Vec::new();
        let search = search_source_udp_server_batches(
            Ed2kUdpSourceBatchSearchOptions {
                bind_ip: ip,
                config: &config,
                preferred_endpoint: None,
                excluded_endpoint: None,
                dead_server_endpoints: &[],
                max_attempts: 1,
                targets: &targets,
                last_sent_at: None,
                timeout: Duration::from_secs(1),
                cancel: &cancel,
            },
            |hashes, _| sent.push(hashes.to_vec()),
        );
        let receive = async {
            let mut sized = Vec::from(small.0);
            sized.extend(1024u32.to_le_bytes());
            sized.extend(large.0);
            sized.extend(0u32.to_le_bytes());
            sized.extend(large_size.to_le_bytes());
            let mut packet = [0; 128];
            for (opcode, expected, hashes) in [
                (OP_GLOBGETSOURCES, unknown.0.as_slice(), &targets[..1]),
                (OP_GLOBGETSOURCES2, sized.as_slice(), &targets[1..]),
            ] {
                let (len, from) = server.recv_from(&mut packet).await.unwrap();
                assert_eq!(&packet[..2], &[OP_EDONKEYPROT, opcode]);
                assert_eq!(&packet[2..len], expected);
                for target in hashes {
                    let mut reply = vec![OP_EDONKEYPROT, OP_GLOBFOUNDSOURCES];
                    reply.extend(target.file_hash.0);
                    reply.extend([1, 10, 20, 30, 40]);
                    reply.extend(4662u16.to_le_bytes());
                    server.send_to(&reply, from).await.unwrap();
                }
            }
        };
        let (results, ()) = tokio::time::timeout(Duration::from_secs(12), async {
            tokio::join!(search, receive)
        })
        .await
        .unwrap();
        let results = results.unwrap();
        assert_eq!(sent, [vec![unknown], vec![small, large]]);
        assert_eq!(results.len(), targets.len());
        assert_eq!(results[&unknown][0].request_opcode, OP_GLOBGETSOURCES);
        for hash in [small, large] {
            assert_eq!(results[&hash][0].request_opcode, OP_GLOBGETSOURCES2);
        }
    }

    #[tokio::test]
    async fn mixed_udp_source_batch_accepts_only_hashes_sent_to_each_server() {
        use super::super::{
            OP_EDONKEYPROT, OP_GLOBGETSOURCES, OP_GLOBGETSOURCES2, SERVER_UDP_FLAG_EXT_GETSOURCES,
            SERVER_UDP_FLAG_EXT_GETSOURCES2,
        };
        use tokio::net::UdpSocket;

        let ip = crate::test_bind_ip();
        let client = UdpSocket::bind((ip, 0)).await.unwrap();
        let (legacy_listener, legacy) = super::super::tests::bind_status_poll_test_server().await;
        let (capable_listener, capable) = super::super::tests::bind_status_poll_test_server().await;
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
        for (listener, socket, flags, opcode, sent, replies) in [
            (
                &legacy_listener,
                &legacy,
                0,
                OP_GLOBGETSOURCES,
                vec![small],
                vec![small, large, omitted_by_legacy_limit],
            ),
            (
                &capable_listener,
                &capable,
                SERVER_UDP_FLAG_LARGEFILES
                    | SERVER_UDP_FLAG_EXT_GETSOURCES
                    | SERVER_UDP_FLAG_EXT_GETSOURCES2,
                OP_GLOBGETSOURCES2,
                vec![large, small, omitted_by_legacy_limit],
                vec![large, omitted_by_legacy_limit],
            ),
        ] {
            let config = Ed2kRuntimeConfig {
                server_endpoints: vec![listener.local_addr().unwrap().to_string()],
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

        let mut results = SourceReplies::default();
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
        let results = results.collected;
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
            assert_eq!(
                result.sources[0].source_server,
                Some(server.base_endpoint())
            );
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
                tried_tcp_obfuscation: false,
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
