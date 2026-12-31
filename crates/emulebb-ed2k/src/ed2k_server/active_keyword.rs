use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use tokio::{
    sync::{RwLock, mpsc},
    time::Instant as TokioInstant,
};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::{
    config::Ed2kRuntimeConfig,
    ed2k_tcp::Ed2kHelloIdentity,
    ed2k_transfer::{Ed2kSharedEntry, IndexedSharedCatalog},
};

use super::packet_handler::log_uncorrelated_server_reject;
use super::server_entry::ConfiguredServerEntry;
use super::session::OneShotLoginOutcome;
use super::{
    Ed2kSearchFile, Ed2kServerSearchObservation, Ed2kServerState, OP_GLOBSEARCHRES,
    OP_QUERY_MORE_RESULT, OP_REJECT, OP_SEARCHREQUEST, OP_SEARCHRESULT, ResolvedServerEntry,
    SERVER_UDP_FLAG_LARGEFILES, SearchCriteria, ServerSession, ServerSessionPhase,
    ServerSessionRole, bind_server_udp_socket, configured_server_entries,
    decode_search_result_page, decode_udp_search_result_pages, encode_login_request,
    encode_search_request, encode_search_request_with_criteria, read_server_udp_packet_from_any,
    resolve_server_entry, retain_live_servers, send_connected_server_startup,
    send_udp_keyword_search, should_use_server_obfuscation, wait_for_offer_files_settle,
};

/// Inputs for a one-shot ED2K keyword search across configured servers.
pub struct Ed2kKeywordSearchOptions<'a> {
    pub bind_ip: Ipv4Addr,
    pub config: &'a Ed2kRuntimeConfig,
    pub hello_identity: Ed2kHelloIdentity,
    pub shared_catalog: &'a [Ed2kSharedEntry],
    pub preferred_endpoint: Option<SocketAddr>,
    pub max_attempts: usize,
    pub query: &'a str,
    pub cancel: &'a CancellationToken,
}

/// Inputs for a stock-style global ED2K UDP keyword search.
pub struct Ed2kUdpKeywordSearchOptions<'a> {
    pub bind_ip: Ipv4Addr,
    pub config: &'a Ed2kRuntimeConfig,
    pub excluded_endpoint: Option<SocketAddr>,
    /// Servers at/over the dead-server retry threshold, skipped like eMule's UDP
    /// keyword/stat walk (`GetFailedCount() >= GetDeadServerRetries()`).
    pub dead_server_endpoints: &'a [SocketAddr],
    pub query: &'a str,
    pub criteria: &'a SearchCriteria,
    /// Optional mirror for [`search_keyword_udp_servers`]. Required as the
    /// sole destination for [`Self::stream`].
    pub result_sink: Option<mpsc::Sender<Ed2kServerSearchObservation>>,
    /// Optional `(completed, total)` server-walk progress sink.
    pub progress_sink: Option<&'a (dyn Fn(usize, usize) + Send + Sync + 'a)>,
    pub cancel: &'a CancellationToken,
}

/// eMule advances the global UDP server walk every 750 ms
/// (`SearchResultsWnd::TimerGlobalSearch`).
const UDP_KEYWORD_SERVER_WALK_INTERVAL: Duration = Duration::from_millis(750);

/// Keep the per-search socket alive until replies have been quiet for this long
/// after the last paced send. Stock eMule's shared UDP listener continues
/// accepting replies for the current search after the walk timer stops; a
/// one-shot socket otherwise loses late replies or the tail of a multi-datagram
/// response.
const UDP_KEYWORD_RESPONSE_GRACE: Duration = Duration::from_secs(5);

fn eligible_udp_keyword_search_servers(
    config: &Ed2kRuntimeConfig,
    excluded_endpoint: Option<SocketAddr>,
    dead_server_endpoints: &[SocketAddr],
) -> Result<Vec<ConfiguredServerEntry>> {
    let mut servers = configured_server_entries(config)?;
    // eMule skips servers at/over the dead-server retry threshold in the UDP
    // keyword/stat walk (ServerList.cpp:265); drop them before the walk.
    retain_live_servers(&mut servers, dead_server_endpoints);
    if let Some(excluded_endpoint) = excluded_endpoint {
        servers.retain(|entry| {
            entry.host != excluded_endpoint.ip().to_string()
                || entry.port != excluded_endpoint.port()
        });
    }
    Ok(servers)
}

/// Drain global-search replies from any server already contacted until
/// `deadline`. Returns a fatal socket error, if any; malformed or unrelated
/// public datagrams are discarded without ending the search.
async fn drain_keyword_udp_responses(
    socket: &impl super::udp_runtime::SearchDatagrams,
    queried_servers: &[ResolvedServerEntry],
    mut deadline: TokioInstant,
    response_quiet_grace: Option<Duration>,
    result_sink: Option<&mpsc::Sender<Ed2kServerSearchObservation>>,
    mut results: Option<&mut Vec<Ed2kServerSearchObservation>>,
    cancel: &CancellationToken,
) -> Option<anyhow::Error> {
    if queried_servers.is_empty() {
        // An incompatible destination still takes one walk tick. No permitted
        // sender exists yet, so wait without reading or starting a reply grace.
        if response_quiet_grace.is_none() {
            tokio::select! {
                () = cancel.cancelled() => {},
                () = tokio::time::sleep_until(deadline) => {},
            }
        }
        return None;
    }
    loop {
        let remaining = deadline.checked_duration_since(TokioInstant::now())?;
        let received = tokio::select! {
            biased;
            () = cancel.cancelled() => return None,
            received = tokio::time::timeout(
                remaining,
                read_server_udp_packet_from_any(socket, queried_servers),
            ) => received,
        };
        match received {
            Ok(Ok(Some((response_server, packet)))) => {
                if packet.opcode != OP_GLOBSEARCHRES {
                    continue;
                }
                let pages = match decode_udp_search_result_pages(&packet.payload) {
                    Ok(pages) => pages,
                    Err(error) => {
                        // WHY: public ED2K UDP search replies are untrusted. Stock eMule
                        // drops malformed datagrams and continues the global server walk.
                        warn!(
                            "discarding malformed ED2K UDP keyword-search response endpoint={}: {error}",
                            response_server.base_endpoint()
                        );
                        continue;
                    }
                };
                if let Some(response_quiet_grace) = response_quiet_grace {
                    deadline = TokioInstant::now() + response_quiet_grace;
                }
                for page in pages {
                    for file in page.files {
                        let observation = Ed2kServerSearchObservation {
                            server_endpoint: response_server.base_endpoint(),
                            file,
                        };
                        if let Some(sink) = result_sink {
                            let permit = tokio::select! {
                                biased;
                                () = cancel.cancelled() => return None,
                                permit = sink.reserve() => permit,
                            };
                            let Ok(permit) = permit else {
                                return Some(anyhow::anyhow!(
                                    "keyword search result consumer closed"
                                ));
                            };
                            // WHY: only a collecting caller with a live mirror needs
                            // two owners. Move the daemon's row into the bounded lane.
                            if let Some(rows) = results.as_mut() {
                                rows.push(observation.clone());
                            }
                            permit.send(observation);
                        } else if let Some(rows) = results.as_mut() {
                            rows.push(observation);
                        }
                    }
                }
            }
            Ok(Ok(None)) => continue,
            Ok(Err(error)) => return Some(error),
            Err(_) => return None,
        }
    }
}

async fn send_keyword_search_to_server(
    socket: &tokio::net::UdpSocket,
    server: &ResolvedServerEntry,
    search_payload: &[u8],
    attempt: usize,
    server_count: usize,
) -> Result<()> {
    debug!(
        "ED2K UDP keyword search attempt={}/{} endpoint={} name={}",
        attempt,
        server_count,
        server.base_endpoint(),
        server.entry.display_name()
    );
    send_udp_keyword_search(socket, server, search_payload)
        .await
        .inspect_err(|error| {
            warn!(
                "failed to send ED2K UDP keyword search endpoint={}: {error}",
                server.base_endpoint()
            );
        })
}

/// Local evidence about the global phase. Ineligible servers (including
/// aliases for the TCP server) count as neither successes nor failures.
/// A successful UDP send says nothing about delivery or the number of replies.
#[derive(Debug, Default)]
pub struct Ed2kUdpKeywordSearchReport {
    /// Collected replies. Always empty for streaming searches.
    pub results: Vec<Ed2kServerSearchObservation>,
    pub sent: usize,
    /// Destinations where resolution or dispatch failed.
    pub failed: usize,
    /// A response window ended on an unrecoverable local error.
    pub receive_interrupted: bool,
}

/// Executes ED2K global UDP keyword searches across configured servers.
///
/// Stock eMule sends the local keyword search through the connected server TCP
/// session and sends `OP_GLOBSEARCHREQ*` over UDP only to other servers. This
/// helper implements that global UDP part without opening any extra TCP server
/// login sessions.
pub async fn search_keyword_udp_servers(
    options: Ed2kUdpKeywordSearchOptions<'_>,
) -> Result<Ed2kUdpKeywordSearchReport> {
    search_keyword_udp_servers_with(options, KeywordDelivery::Collect, resolve_server_entry).await
}

enum KeywordDelivery {
    Collect,
    StreamOnly,
}

impl Ed2kUdpKeywordSearchOptions<'_> {
    /// Deliver replies in arrival order through the bounded result sink.
    /// Return dispatch and receive status without retaining a second history.
    pub async fn stream(self) -> Result<Ed2kUdpKeywordSearchReport> {
        search_keyword_udp_servers_with(self, KeywordDelivery::StreamOnly, resolve_server_entry)
            .await
    }
}

async fn search_keyword_udp_servers_with(
    options: Ed2kUdpKeywordSearchOptions<'_>,
    delivery: KeywordDelivery,
    resolve: impl AsyncFn(
        &ConfiguredServerEntry,
        Ipv4Addr,
        &Ed2kRuntimeConfig,
    ) -> Result<ResolvedServerEntry>,
) -> Result<Ed2kUdpKeywordSearchReport> {
    let Ed2kUdpKeywordSearchOptions {
        bind_ip,
        config,
        excluded_endpoint,
        dead_server_endpoints,
        query,
        criteria,
        result_sink,
        progress_sink,
        cancel,
    } = options;
    let mut report = Ed2kUdpKeywordSearchReport::default();
    let mut history = match delivery {
        KeywordDelivery::Collect => Some(&mut report.results),
        KeywordDelivery::StreamOnly => {
            anyhow::ensure!(
                result_sink.is_some(),
                "streaming keyword search requires a result sink"
            );
            None
        }
    };
    let configured_servers =
        eligible_udp_keyword_search_servers(config, excluded_endpoint, dead_server_endpoints)?;
    if let Some(progress_sink) = progress_sink {
        progress_sink(0, configured_servers.len());
    }
    if configured_servers.is_empty() || cancel.is_cancelled() {
        return Ok(Ed2kUdpKeywordSearchReport::default());
    }

    // WHY: clipping a minimum admits smaller files, while skipping a wide
    // maximum loses valid matches. Follow aMule #3130 per UDP destination,
    // independently of the connected TCP server's flags.
    let search_payload = encode_search_request_with_criteria(query, criteria, true)?;
    if search_payload.is_empty() {
        return Ok(Ed2kUdpKeywordSearchReport::default());
    }
    let large_files =
        |server: &ConfiguredServerEntry| server.udp_flags & SERVER_UDP_FLAG_LARGEFILES != 0;
    let legacy_ceiling = u64::from(u32::MAX);
    let include_legacy = criteria.min_size.is_none_or(|min| min <= legacy_ceiling);
    let server_count = configured_servers.len();
    if !include_legacy && !configured_servers.iter().any(large_files) {
        if let Some(progress_sink) = progress_sink {
            progress_sink(server_count, server_count);
        }
        return Ok(Ed2kUdpKeywordSearchReport::default());
    }
    // Ordinary searches share one encoding even on a mixed server list.
    let capped_payload = if include_legacy
        && criteria.max_size.is_some_and(|max| max > legacy_ceiling)
        && configured_servers.iter().any(|server| !large_files(server))
    {
        Some(encode_search_request_with_criteria(query, criteria, false)?)
    } else {
        None
    };

    let socket = bind_server_udp_socket(crate::networking::EgressBinding::new(
        bind_ip,
        config.egress_route.clone(),
    ))
    .await?;
    let mut queried_servers = Vec::new();

    for (attempt_index, configured_server) in configured_servers.into_iter().enumerate() {
        if let Some(progress_sink) = progress_sink {
            progress_sink(attempt_index, server_count);
        }
        if cancel.is_cancelled() {
            return Ok(Ed2kUdpKeywordSearchReport::default());
        }
        // Stock advances progress on skips but accepts replies only after a send.
        let supports_large_files = large_files(&configured_server);
        if supports_large_files || include_legacy {
            // WHY: the search lane belongs to this token, not to a possibly
            // stalled resolver. Retire the lookup on stop, remove or clear.
            let resolved = tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(Ed2kUdpKeywordSearchReport::default()),
                resolved = resolve(&configured_server, bind_ip, config) => resolved,
            };
            let resolved_server = match resolved {
                Ok(server) => server,
                Err(error) => {
                    warn!(
                        "failed to resolve ED2K UDP keyword-search server {} name={}: {error}",
                        configured_server.base_endpoint_text(),
                        configured_server.display_name()
                    );
                    report.failed += 1;
                    continue;
                }
            };
            if excluded_endpoint == Some(resolved_server.base_endpoint()) {
                continue;
            }
            let payload = match &capped_payload {
                Some(capped) if !supports_large_files => capped,
                _ => &search_payload,
            };
            let sent = tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(Ed2kUdpKeywordSearchReport::default()),
                sent = send_keyword_search_to_server(
                    &socket,
                    &resolved_server,
                    payload,
                    attempt_index + 1,
                    server_count,
                ) => sent,
            };
            if sent.is_err() {
                report.failed += 1;
                continue;
            }
            queried_servers.push(resolved_server);
        }

        let pacing_deadline = TokioInstant::now() + UDP_KEYWORD_SERVER_WALK_INTERVAL;
        if let Some(error) = drain_keyword_udp_responses(
            &socket,
            &queried_servers,
            pacing_deadline,
            None,
            result_sink.as_ref(),
            history.as_deref_mut(),
            cancel,
        )
        .await
        {
            report.receive_interrupted = true;
            warn!("interrupted ED2K global UDP search response window: {error}");
            // An exhausted or fatal receive error does not refund the send tick.
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(Ed2kUdpKeywordSearchReport::default()),
                () = tokio::time::sleep_until(pacing_deadline) => {}
            }
        }
    }

    if let Some(progress_sink) = progress_sink {
        progress_sink(server_count, server_count);
    }

    // The stock client leaves the current search's requested-server allowlist
    // installed after its send timer stops. Preserve a bounded equivalent for
    // this one-shot socket, resetting the quiet window after every valid reply
    // so the tail of a multi-datagram result train still lands.
    let response_deadline = TokioInstant::now() + UDP_KEYWORD_RESPONSE_GRACE;
    if let Some(error) = drain_keyword_udp_responses(
        &socket,
        &queried_servers,
        response_deadline,
        Some(UDP_KEYWORD_RESPONSE_GRACE),
        result_sink.as_ref(),
        history,
        cancel,
    )
    .await
    {
        report.receive_interrupted = true;
        warn!("interrupted ED2K global UDP search response window: {error}");
    }
    if cancel.is_cancelled() {
        return Ok(Ed2kUdpKeywordSearchReport::default());
    }

    report.sent = queried_servers.len();
    Ok(report)
}

/// Executes a one-shot ED2K keyword search against the configured servers.
///
/// This is a staging path used by active `SearchJob`s before the fuller ED2K
/// server connection pool exists. The function prefers the currently connected
/// background server when one is available, caps how many configured servers it
/// will probe, and returns the first non-empty result page it receives.
pub async fn search_keyword_servers(
    options: Ed2kKeywordSearchOptions<'_>,
) -> Result<Vec<Ed2kSearchFile>> {
    let Ed2kKeywordSearchOptions {
        bind_ip,
        config,
        hello_identity,
        shared_catalog,
        preferred_endpoint,
        max_attempts,
        query,
        cancel,
    } = options;
    let mut configured_servers = configured_server_entries(config)?;
    let nickname = config.server_nickname();
    if configured_servers.is_empty() {
        anyhow::bail!("ED2K keyword search requires at least one configured server");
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

    let search_payload = encode_search_request(query)?;
    if search_payload.is_empty() {
        return Ok(Vec::new());
    }

    // Live servers regularly take around 10 seconds to emit the LowID warning
    // plus OP_IDCHANGE before any source search can even start, so the generic
    // connect timeout floor is too short for real-world GETSOURCES sessions.
    let idle_timeout = Duration::from_secs(config.connect_timeout_secs.max(15));
    let mut last_error = None;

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
                    "failed to resolve ED2K search server {} name={}: {error}",
                    configured_server.base_endpoint_text(),
                    configured_server.display_name()
                );
                last_error = Some(error);
                continue;
            }
        };
        debug!(
            "ED2K keyword search attempt={}/{} endpoint={} name={}",
            attempt_index + 1,
            max_attempts.max(1),
            resolved_server.base_endpoint(),
            resolved_server.entry.display_name()
        );

        match search_keyword_on_server(
            crate::networking::EgressBinding::new(bind_ip, config.egress_route.clone()),
            &resolved_server,
            hello_identity.clone(),
            &nickname,
            shared_catalog,
            &search_payload,
            idle_timeout,
            cancel,
        )
        .await
        {
            Ok(results) if !results.is_empty() => return Ok(results),
            Ok(_) => continue,
            Err(error) => {
                warn!(
                    "ED2K keyword search failed for {} name={}: {error}",
                    resolved_server.base_endpoint(),
                    resolved_server.entry.display_name()
                );
                last_error = Some(error);
            }
        }
    }

    if let Some(error) = last_error {
        return Err(error);
    }

    Ok(Vec::new())
}

#[expect(
    clippy::too_many_arguments,
    reason = "single-call-site protocol session inputs stay explicit"
)]
async fn search_keyword_on_server(
    binding: crate::networking::EgressBinding,
    server: &ResolvedServerEntry,
    hello_identity: Ed2kHelloIdentity,
    nickname: &str,
    shared_catalog: &[Ed2kSharedEntry],
    search_payload: &[u8],
    idle_timeout: Duration,
    cancel: &CancellationToken,
) -> Result<Vec<Ed2kSearchFile>> {
    let bind_ip = binding.address;
    let use_server_obfuscation =
        should_use_server_obfuscation(hello_identity.connect_options, server);
    let transport_endpoint = server.transport_endpoint(use_server_obfuscation);
    let mut session = ServerSession::connect(
        binding,
        transport_endpoint,
        Arc::new(RwLock::new(Ed2kServerState::default())),
        "active_search",
        idle_timeout,
    )
    .await?;
    debug!(
        "ED2K active search session connected trace_id={} endpoint={} transport={} query_len={}",
        session.trace_id,
        transport_endpoint,
        if use_server_obfuscation {
            "obfuscated"
        } else {
            "plaintext"
        },
        search_payload.len()
    );
    let login_payload =
        encode_login_request(&hello_identity, nickname, ServerSessionRole::KeywordSearch);
    if !matches!(
        session
            .finish_one_shot_login(&login_payload, use_server_obfuscation, cancel)
            .await?,
        OneShotLoginOutcome::Accepted
    ) {
        return Ok(Vec::new());
    }

    let active_catalog = Arc::new(RwLock::new(IndexedSharedCatalog::from_entries(
        shared_catalog.to_vec(),
    )));
    // Stock solicits the server list only through its persistent session.
    send_connected_server_startup(
        &mut session,
        &active_catalog,
        bind_ip,
        hello_identity.tcp_port,
        false,
    )
    .await?;
    wait_for_offer_files_settle(&session).await;
    session.set_phase(
        ServerSessionPhase::SearchActive,
        "dispatching active keyword search request",
    );
    session
        .send_packet(OP_SEARCHREQUEST, search_payload)
        .await
        .with_context(|| {
            format!("failed to send ED2K keyword search request to {transport_endpoint}")
        })?;

    let mut results = Vec::new();
    let mut page_count = 0u32;
    let response_deadline = TokioInstant::now() + idle_timeout;

    loop {
        let received = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Ok(Vec::new()),
            received = tokio::time::timeout_at(response_deadline, session.read_packet()) => received,
        };
        if received.is_err() && page_count > 0 {
            session.set_phase(
                ServerSessionPhase::TimedOut,
                "returning received search pages",
            );
            break;
        }
        let packet = received.with_context(|| {
            format!("timed out waiting for ED2K server search reply from {transport_endpoint}")
        })??;
        let Some(packet) = packet else {
            break;
        };

        match packet.opcode {
            OP_SEARCHRESULT => {
                let page = match decode_search_result_page(&packet.payload) {
                    Ok(page) => page,
                    Err(error) => {
                        warn!(
                            "ignoring malformed ED2K one-shot OP_SEARCHRESULT from {} and preserving prior pages until the original deadline: {error}",
                            transport_endpoint
                        );
                        continue;
                    }
                };
                page_count += 1;
                let request_more = page.should_request_more(page_count);
                results.extend(page.files);
                if request_more {
                    session.set_phase(
                        ServerSessionPhase::AwaitingMore,
                        format!("received active result page {page_count}; requesting more"),
                    );
                    session.send_packet(OP_QUERY_MORE_RESULT, &[]).await?;
                } else {
                    session.set_phase(
                        ServerSessionPhase::Completed,
                        format!(
                            "completed active keyword search pages={page_count} results={}",
                            results.len()
                        ),
                    );
                    break;
                }
            }
            OP_REJECT => {
                log_uncorrelated_server_reject(transport_endpoint, packet.payload.len());
            }
            _ => {}
        }
    }

    Ok(results)
}

#[cfg(test)]
mod udp_tests;

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, SocketAddr},
        time::Duration,
    };

    use crate::config::Ed2kRuntimeConfig;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream, UdpSocket},
        time::Instant as TokioInstant,
    };
    use tokio_util::sync::CancellationToken;

    use super::{
        Ed2kUdpKeywordSearchOptions, SearchCriteria, drain_keyword_udp_responses,
        eligible_udp_keyword_search_servers, encode_search_request_with_criteria,
        search_keyword_on_server, search_keyword_udp_servers,
    };

    async fn read_active_keyword_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut header = [0u8; 6];
        stream.read_exact(&mut header).await.unwrap();
        assert_eq!(header[0], super::super::OP_EDONKEYPROT);
        let payload_len =
            u32::from_le_bytes(header[1..5].try_into().unwrap()).saturating_sub(1) as usize;
        let mut payload = vec![0u8; payload_len];
        stream.read_exact(&mut payload).await.unwrap();
        (header[5], payload)
    }

    fn active_keyword_identity() -> crate::ed2k_tcp::Ed2kHelloIdentity {
        crate::ed2k_tcp::Ed2kHelloIdentity {
            advertisement: Default::default(),
            user_hash: [0x11; 16],
            client_id: 0,
            tcp_port: 41001,
            udp_port: 41000,
            server_ip: 0,
            server_port: 0,
            connect_options: 0,
            direct_udp_callback: false,
        }
    }

    fn active_keyword_server(endpoint: SocketAddr) -> super::super::ResolvedServerEntry {
        let SocketAddr::V4(endpoint) = endpoint else {
            panic!("test server must be IPv4");
        };
        super::super::ResolvedServerEntry {
            udp_obfuscation_enabled: true,
            entry: super::super::ConfiguredServerEntry::from_endpoint_text(
                &SocketAddr::V4(endpoint).to_string(),
            )
            .unwrap(),
            ip: *endpoint.ip(),
        }
    }

    #[tokio::test]
    async fn one_shot_keyword_search_keeps_six_pages_and_requests_more_only_five_times() {
        use super::super::{
            OP_IDCHANGE, OP_LOGINREQUEST, OP_QUERY_MORE_RESULT, OP_SEARCHREQUEST, OP_SEARCHRESULT,
            encode_packet, encode_search_request, tests::search_result_page_fixture,
        };

        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            assert_eq!(
                read_active_keyword_frame(&mut stream).await.0,
                OP_LOGINREQUEST
            );
            let unsolicited = encode_packet(
                OP_SEARCHRESULT,
                &search_result_page_fixture(99, true),
                false,
            )
            .unwrap();
            stream.write_all(&unsolicited).await.unwrap();
            super::super::tests::write_zero_then_valid_id(&mut stream).await;
            loop {
                let (opcode, _) = read_active_keyword_frame(&mut stream).await;
                assert_ne!(
                    opcode, OP_QUERY_MORE_RESULT,
                    "unsolicited page requested continuation"
                );
                if opcode == OP_SEARCHREQUEST {
                    break;
                }
            }
            let repeat = encode_packet(OP_IDCHANGE, &0x40302010u32.to_le_bytes(), false).unwrap();
            stream.write_all(&repeat).await.unwrap();
            for page in 1..=6 {
                let reply = encode_packet(
                    OP_SEARCHRESULT,
                    &search_result_page_fixture(page, true),
                    false,
                )
                .unwrap();
                stream.write_all(&reply).await.unwrap();
                if page < 6 {
                    assert_eq!(
                        read_active_keyword_frame(&mut stream).await,
                        (OP_QUERY_MORE_RESULT, Vec::new())
                    );
                }
            }
            assert!(
                stream.read_u8().await.is_err(),
                "search sent a sixth More request"
            );
        });

        let payload = encode_search_request("six pages").unwrap();
        let results = search_keyword_on_server(
            crate::networking::EgressBinding::new(
                crate::test_bind_ip(),
                crate::networking::EgressRoute::StrictInterface,
            ),
            &active_keyword_server(endpoint),
            active_keyword_identity(),
            "eMule",
            &[],
            &payload,
            Duration::from_secs(3),
            &CancellationToken::new(),
        )
        .await
        .unwrap();

        assert_eq!(
            results
                .into_iter()
                .map(|row| row.file_hash.0[0])
                .collect::<Vec<_>>(),
            [1, 2, 3, 4, 5, 6]
        );
        tokio::time::timeout(Duration::from_secs(3), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn active_keyword_search_ignores_reject_and_malformed_result() {
        let listener = TcpListener::bind((crate::test_bind_ip(), 0)).await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (opcode, _) = read_active_keyword_frame(&mut stream).await;
            assert_eq!(opcode, super::super::OP_LOGINREQUEST);
            let high_id = u32::from_le_bytes([0x10, 0x20, 0x30, 0x40]);
            stream
                .write_all(
                    &super::super::encode_packet(
                        super::super::OP_IDCHANGE,
                        &high_id.to_le_bytes(),
                        false,
                    )
                    .unwrap(),
                )
                .await
                .unwrap();
            loop {
                let (opcode, _) = read_active_keyword_frame(&mut stream).await;
                if opcode == super::super::OP_SEARCHREQUEST {
                    break;
                }
            }
            let mut replies =
                super::super::encode_packet(super::super::OP_REJECT, &[], false).unwrap();
            replies.extend_from_slice(
                &super::super::encode_packet(super::super::OP_SEARCHRESULT, &[0x01], false)
                    .unwrap(),
            );
            replies.extend_from_slice(
                &super::super::encode_packet(
                    super::super::OP_SEARCHRESULT,
                    &0u32.to_le_bytes(),
                    false,
                )
                .unwrap(),
            );
            stream.write_all(&replies).await.unwrap();
        });
        let payload = super::super::encode_search_request("reject malformed then result").unwrap();
        let cancel = CancellationToken::new();

        let results = search_keyword_on_server(
            crate::networking::EgressBinding::new(
                crate::test_bind_ip(),
                crate::networking::EgressRoute::StrictInterface,
            ),
            &active_keyword_server(endpoint),
            active_keyword_identity(),
            "eMule",
            &[],
            &payload,
            Duration::from_secs(1),
            &cancel,
        )
        .await
        .unwrap();

        assert!(results.is_empty());
        server_task.await.unwrap();
    }

    #[test]
    fn udp_keyword_search_walk_keeps_every_eligible_server() {
        let config = Ed2kRuntimeConfig {
            server_endpoints: (1_u8..=100)
                .map(|host| format!("192.0.2.{host}:4661"))
                .collect(),
            ..Ed2kRuntimeConfig::default()
        };
        let excluded = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 40), 4661));
        let dead = [SocketAddr::from((Ipv4Addr::new(192, 0, 2, 70), 4661))];

        let servers = eligible_udp_keyword_search_servers(&config, Some(excluded), &dead).unwrap();

        assert_eq!(servers.len(), 98);
        assert_eq!(servers.first().unwrap().host, "192.0.2.1");
        assert_eq!(servers.last().unwrap().host, "192.0.2.100");
    }

    #[tokio::test]
    async fn udp_keyword_search_excludes_connected_server_after_dns_resolution() {
        let connected = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let other = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let connected_tcp_port = connected.local_addr().unwrap().port() - 4;
        let other_tcp_port = other.local_addr().unwrap().port() - 4;
        let config = Ed2kRuntimeConfig {
            server_entries: vec![
                crate::config::Ed2kServerEntry {
                    host: "localhost".into(),
                    port: connected_tcp_port,
                    ..Default::default()
                },
                crate::config::Ed2kServerEntry {
                    host: Ipv4Addr::LOCALHOST.to_string(),
                    port: other_tcp_port,
                    ..Default::default()
                },
            ],
            ..Ed2kRuntimeConfig::default()
        };
        let criteria = SearchCriteria::default();
        let cancel = CancellationToken::new();
        let (results, ()) = tokio::join!(
            search_keyword_udp_servers(Ed2kUdpKeywordSearchOptions {
                bind_ip: Ipv4Addr::LOCALHOST,
                config: &config,
                excluded_endpoint: Some(SocketAddr::from((
                    Ipv4Addr::LOCALHOST,
                    connected_tcp_port
                ))),
                dead_server_endpoints: &[],
                query: "sample",
                criteria: &criteria,
                result_sink: None,
                progress_sink: None,
                cancel: &cancel,
            }),
            async {
                let mut data = [0; 64];
                let received =
                    tokio::time::timeout(Duration::from_secs(5), other.recv(&mut data)).await;
                cancel.cancel();
                let len = received
                    .expect("eligible server must receive a search")
                    .unwrap();
                assert_eq!(
                    &data[..2],
                    &[super::super::OP_EDONKEYPROT, super::super::OP_GLOBSEARCHREQ]
                );
                assert_eq!(
                    &data[2..len],
                    encode_search_request_with_criteria("sample", &criteria, false)
                        .unwrap()
                        .as_slice()
                );
            },
        );
        assert!(results.unwrap().results.is_empty());
        let mut data = [0; 64];
        assert_eq!(
            connected.try_recv(&mut data).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[tokio::test]
    async fn udp_keyword_search_tail_accepts_delayed_queried_server_reply() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let destination = receiver.local_addr().unwrap();
        let server = super::super::ResolvedServerEntry {
            udp_obfuscation_enabled: true,
            entry: super::super::ConfiguredServerEntry::from_endpoint_text("127.0.0.1:4661")
                .unwrap(),
            ip: Ipv4Addr::LOCALHOST,
        };
        let mut datagram = vec![super::super::OP_EDONKEYPROT, super::super::OP_GLOBSEARCHRES];
        datagram.extend_from_slice(&[0x44; 16]);
        datagram.extend_from_slice(&0x0102_0304_u32.to_le_bytes());
        datagram.extend_from_slice(&4662_u16.to_le_bytes());
        datagram.extend_from_slice(&0_u32.to_le_bytes());
        let sender_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            sender.send_to(&datagram, destination).await.unwrap();
        });

        let mut results = Vec::new();
        let cancel = CancellationToken::new();
        let cancel_on_result = cancel.clone();
        let (result_sink, mut observed) = tokio::sync::mpsc::channel(1);
        let consumer = tokio::spawn(async move {
            observed.recv().await.unwrap();
            cancel_on_result.cancel();
        });
        // WHY: a 100 ms socket deadline races OS scheduling in the parallel
        // workspace suite. Stop on the observed reply instead of waiting out
        // the generous failure deadline; production response timers stay intact.
        let error = drain_keyword_udp_responses(
            &receiver,
            &[server],
            TokioInstant::now() + Duration::from_secs(2),
            None,
            Some(&result_sink),
            Some(&mut results),
            &cancel,
        )
        .await;

        assert!(error.is_none());
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].file.file_hash.0, [0x44; 16]);
        assert_eq!(results[0].file.client_id, 0x0102_0304);
        assert_eq!(results[0].file.client_port, 4662);
        consumer.await.unwrap();
        sender_task.await.unwrap();
    }

    #[tokio::test]
    async fn udp_keyword_search_tail_resets_after_each_valid_reply() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let destination = receiver.local_addr().unwrap();
        let server = super::super::ResolvedServerEntry {
            udp_obfuscation_enabled: true,
            entry: super::super::ConfiguredServerEntry::from_endpoint_text("127.0.0.1:4661")
                .unwrap(),
            ip: Ipv4Addr::LOCALHOST,
        };
        let response = |hash_byte| {
            let mut datagram = vec![super::super::OP_EDONKEYPROT, super::super::OP_GLOBSEARCHRES];
            datagram.extend_from_slice(&[hash_byte; 16]);
            datagram.extend_from_slice(&0x0102_0304_u32.to_le_bytes());
            datagram.extend_from_slice(&4662_u16.to_le_bytes());
            datagram.extend_from_slice(&0_u32.to_le_bytes());
            datagram
        };
        let (reply_observed, mut observations) = tokio::sync::mpsc::unbounded_channel();
        let sender_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            sender.send_to(&response(0x44), destination).await.unwrap();
            for hash_byte in [0x55, 0x66] {
                observations.recv().await.unwrap();
                tokio::time::sleep(Duration::from_millis(2500)).await;
                sender
                    .send_to(&response(hash_byte), destination)
                    .await
                    .unwrap();
            }
        });

        let mut results = Vec::new();
        let cancel = CancellationToken::new();
        let cancel_on_result = cancel.clone();
        let (result_sink, mut observed) =
            tokio::sync::mpsc::channel::<super::Ed2kServerSearchObservation>(1);
        let consumer = tokio::spawn(async move {
            while let Some(observation) = observed.recv().await {
                if observation.file.file_hash.0 == [0x66; 16] {
                    cancel_on_result.cancel();
                    break;
                } else {
                    reply_observed.send(()).unwrap();
                }
            }
        });
        // WHY: acknowledgements anchor each delayed send to an actual received
        // reply. The second reply exceeds the initial deadline, and the third
        // exceeds the first extension, proving that every reply renews it.
        let error = drain_keyword_udp_responses(
            &receiver,
            &[server],
            TokioInstant::now() + Duration::from_secs(2),
            Some(Duration::from_secs(4)),
            Some(&result_sink),
            Some(&mut results),
            &cancel,
        )
        .await;

        consumer.await.unwrap();
        assert!(error.is_none());
        assert_eq!(results.len(), 3);
        assert_eq!(results[0].file.file_hash.0, [0x44; 16]);
        assert_eq!(results[1].file.file_hash.0, [0x55; 16]);
        assert_eq!(results[2].file.file_hash.0, [0x66; 16]);
        sender_task.await.unwrap();
    }
}
