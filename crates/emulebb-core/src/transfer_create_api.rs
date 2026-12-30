use super::*;
use emulebb_ed2k::{Ed2kFileLinkSourceHost, ed2k_transfer::MAX_DOWNLOAD_NAME_BYTES};
use emulebb_metadata::{
    DownloadAdmissionEvidence, DownloadAichClaim, DownloadDiscoverySource, DownloadJobRequest,
    MAX_DOWNLOAD_HOSTNAME_HINTS, MetadataDownloadHostnameHint, MetadataDownloadInitialPeers,
    MetadataTransferFileNameObservation, MetadataTransferSource,
};

mod search_callbacks;
pub(crate) use search_callbacks::{SearchCallback, SearchCallbacks};

// A name byte can take six JSON bytes. The remaining fields, including the
// 64-byte ASCII category, decimal identities and success envelope, fit in 4 KiB.
pub(crate) const DOWNLOAD_CREATE_WIRE_BYTES: usize = 6 * MAX_DOWNLOAD_NAME_BYTES + 4096;

/// The typed download summary and its pre-admitted public reply capacity.
pub struct DownloadCreateReply(pub(crate) LibraryReply<RetainedRead<DownloadSummary>>);

impl DownloadCreateReply {
    pub fn into_json<T: serde::Serialize>(
        self,
        project: impl FnOnce(RetainedRead<DownloadSummary>) -> T,
    ) -> Result<bytes::Bytes, PersistenceError> {
        self.0
            .into_reserved_json(DOWNLOAD_CREATE_WIRE_BYTES, project)
    }
}

impl std::ops::Deref for DownloadCreateReply {
    type Target = DownloadSummary;

    fn deref(&self) -> &Self::Target {
        self.0.value()
    }
}

impl std::fmt::Debug for DownloadCreateReply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DownloadCreateReply")
            .field("download", &**self)
            .finish_non_exhaustive()
    }
}

/// Prepared content and peer evidence; no execution state or storage is allocated.
struct DownloadAdmissionInput {
    hash: String,
    name: String,
    size: Option<u64>,
    evidence: DownloadAdmissionEvidence,
}

impl EmulebbCore {
    /// Admit exactly one durable job without allocating or hydrating execution.
    pub async fn create_download(
        &self,
        request: DownloadCreate,
    ) -> Result<(bool, DownloadCreateReply)> {
        let input = match request.source {
            DownloadCreateSource::Ed2kLink { link } => {
                let parsed = parse_ed2k_link(&link)?;
                let mut sources = Vec::new();
                let mut hostname_hints = Vec::new();
                for hint in parsed.sources {
                    match hint.host {
                        Ed2kFileLinkSourceHost::Ipv4(ip) => {
                            sources.push(initial_source(Ed2kSourceHint {
                                ip: ip.to_string(),
                                tcp_port: hint.tcp_port.get(),
                                user_hash: hint.user_hash.map(hex::encode),
                                connect_options: hint.connect_options,
                                file_comment: String::new(),
                                file_rating: 0,
                            }));
                        }
                        Ed2kFileLinkSourceHost::Hostname(hostname)
                            if hostname_hints.len() < MAX_DOWNLOAD_HOSTNAME_HINTS =>
                        {
                            hostname_hints.push(MetadataDownloadHostnameHint {
                                hostname,
                                tcp_port: hint.tcp_port,
                                user_hash: hint.user_hash,
                                connect_options: hint.connect_options,
                            });
                        }
                        Ed2kFileLinkSourceHost::Hostname(_) => {}
                    }
                }
                DownloadAdmissionInput {
                    hash: parsed.file_hash,
                    name: parsed.name,
                    size: parsed.size_bytes,
                    evidence: DownloadAdmissionEvidence {
                        aich_claim: parsed.aich_root.map(DownloadAichClaim::OperatorLink),
                        md4_part_hashes: parsed.md4_part_hashes,
                        hostname_hints,
                        initial_peers: MetadataDownloadInitialPeers {
                            discovery_source: Some(DownloadDiscoverySource::FileLink),
                            sources,
                            observations: Vec::new(),
                        },
                    },
                }
            }
            DownloadCreateSource::Content {
                hash,
                name,
                size_bytes,
            } => DownloadAdmissionInput {
                hash,
                name,
                size: size_bytes,
                evidence: DownloadAdmissionEvidence::default(),
            },
            DownloadCreateSource::PeerBrowse {
                browse_id,
                hash,
                name,
                size_bytes,
            } => {
                let id = browse_id.parse::<u64>().context("invalid peer browse ID")?;
                ensure!(
                    id > 0 && id.to_string() == browse_id,
                    "invalid peer browse ID"
                );
                let digest = hash.parse::<Ed2kHash>()?;
                let registry = self.ed2k_transfers.peer_browse_registry().clone();
                let (name, peer) = tokio::task::spawn_blocking(move || {
                    registry
                        .selected_download_peer(id, digest.0, size_bytes, &name)
                        .map(|peer| (name, peer))
                })
                .await??;
                let mut evidence = DownloadAdmissionEvidence::default();
                if let Some((endpoint, user_hash)) = peer
                    && let Ok((network, revoke)) = self.standalone_p2p_egress("browse download")
                    && !revoke.is_cancelled()
                    && self.browse_endpoint_allowed(&network, endpoint, Some(user_hash))
                    && !self
                        .ed2k_transfers
                        .is_client_banned(Some(*endpoint.ip()), Some(&user_hash))
                {
                    // This is an ordinary remembered direct hint. Never grant
                    // availability, reset a cooldown or dial outside scheduling.
                    evidence.initial_peers.sources.push(MetadataTransferSource {
                        ip: endpoint.ip().to_string(),
                        tcp_port: endpoint.port(),
                        user_hash: Some(hex::encode(user_hash)),
                        connect_options: None,
                        file_comment: String::new(),
                        file_rating: 0,
                    });
                }
                DownloadAdmissionInput {
                    hash,
                    name,
                    size: Some(size_bytes),
                    evidence,
                }
            }
        };
        self.admit_download(
            input,
            request.category,
            request.intent,
            request.redownload,
            None,
        )
        .await
    }

    pub async fn download_search_result(
        &self,
        search_id: &str,
        result_id: &str,
        request: SearchResultDownloadCreate,
    ) -> Result<Option<(bool, DownloadCreateReply)>> {
        let session_id: i64 = search_id.parse().context("invalid search identity")?;
        let claim_id: i64 = result_id
            .parse()
            .context("invalid search result identity")?;
        ensure!(
            session_id > 0 && session_id.to_string() == search_id,
            "invalid search identity"
        );
        ensure!(
            claim_id > 0 && claim_id.to_string() == result_id,
            "invalid search result identity"
        );
        let owner = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        let crate::LibraryReply {
            value,
            lease: _seed_lease,
        } = owner.search_download_seed(session_id, claim_id).await?;
        let Some(seed) = value else { return Ok(None) };
        let search_callback = if request.intent == emulebb_metadata::DownloadIntent::Started {
            self.search_callback_hint(session_id, &seed).await
        } else {
            None
        };
        let sources = search_source_hints(
            seed.source_client_id.zip(seed.source_client_port),
            seed.observations.iter().filter_map(|member| {
                member
                    .observation
                    .event
                    .metadata
                    .source_client_id
                    .zip(member.observation.event.metadata.source_client_port)
            }),
        )
        .into_iter()
        .map(initial_source)
        .collect();
        let observations = seed
            .observations
            .into_iter()
            .map(|member| {
                let event = member.observation.event;
                let metadata = event.metadata;
                let endpoint = metadata
                    .source_client_id
                    .zip(metadata.source_client_port)
                    .and_then(|(id, port)| search_source_hint(id, port));
                let name = metadata.name.unwrap_or_default();
                MetadataTransferFileNameObservation {
                    source_ip: endpoint.as_ref().map(|v| v.ip.clone()),
                    source_tcp_port: endpoint.as_ref().map(|v| v.tcp_port),
                    user_hash: None,
                    client_software: String::new(),
                    origin: event.origin.as_str().into(),
                    reporter_endpoint: event.reporter_endpoint.map(|v| v.to_string()),
                    normalized_name: emulebb_ed2k::normalize_ed2k_file_name(&name),
                    raw_name: name,
                    observed_at_s: member.last_seen_at_s,
                }
            })
            .collect();
        // Compare the displayed root at admission. Only live evidence consumed
        // by the execution can establish a root for a search-origin download.
        self.admit_download(
            DownloadAdmissionInput {
                hash: seed.file_hash,
                name: seed.name,
                size: seed.size_bytes,
                evidence: DownloadAdmissionEvidence {
                    aich_claim: seed.aich_root.map(DownloadAichClaim::SearchResult),
                    initial_peers: MetadataDownloadInitialPeers {
                        discovery_source: Some(DownloadDiscoverySource::SearchResult),
                        sources,
                        observations,
                    },
                    ..Default::default()
                },
            },
            request.category,
            request.intent,
            request.redownload,
            search_callback,
        )
        .await
        .map(Some)
    }

    async fn admit_download(
        &self,
        input: DownloadAdmissionInput,
        category: Option<String>,
        intent: emulebb_metadata::DownloadIntent,
        redownload: bool,
        search_callback: Option<SearchCallback>,
    ) -> Result<(bool, DownloadCreateReply)> {
        let DownloadAdmissionInput {
            hash,
            name,
            size,
            evidence,
        } = input;
        self.persistence_owner.check_coherent_state()?;
        let hash = hash.parse::<Ed2kHash>()?.to_string();
        let request = DownloadJobRequest {
            file_hash: hash,
            display_name: name,
            expected_size_bytes: size,
            piece_size: ED2K_PART_SIZE,
            category_id: None,
            intent,
        };
        let owner = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        owner
            .create_download(crate::persistence_owner::DownloadCreateCommand {
                request,
                category,
                redownload,
                evidence,
                search_callback,
                runtime: Arc::clone(&self.ed2k_transfers),
                attempts: Arc::clone(&self.download_attempts),
                on_created: self.download_change_observer(),
                transport_available: self.download_transport_available(),
            })
            .await
    }

    /// Overlay live in-flight download state onto a (possibly stale) cached
    /// `Transfer`. The cache is only rebuilt on state changes, so an actively
    /// downloading transfer otherwise reports the last-persisted manifest
    /// snapshot (progress/sources 0 until whole 9.28 MB parts verify). The
    /// verified-part `completed_bytes` remains the durable floor; the live
    /// per-block session byte counter and live source set surface real in-flight
    /// progress, speed, and source counts to REST/UI while the transfer runs.
    pub(crate) fn apply_live_transfer_fields(&self, transfer: &mut Transfer) {
        let token = transfer.job_token();
        let live_bytes = self.ed2k_transfers.downloaded_session_bytes(token);
        transfer.completed_bytes = transfer
            .completed_bytes
            .max(live_bytes)
            .min(transfer.size_bytes);
        transfer.progress = if transfer.size_bytes == 0 {
            0.0
        } else {
            transfer.completed_bytes as f64 / transfer.size_bytes as f64
        };
        transfer.sources = transfer
            .sources
            .max(self.ed2k_transfers.live_download_source_count(token));
        transfer.sources_transferring = self.ed2k_transfers.transferring_source_count(token);
        let speed_bps = self.ed2k_transfers.download_speed_bytes_per_sec(token);
        transfer.download_speed_ki_bps = speed_bps as f64 / 1024.0;
        // Recompute ETA from the live speed + the overlaid completed_bytes (the
        // cached value was computed at manifest-build time and goes stale), and
        // refresh the live count of parts at least one source can serve.
        let remaining = transfer.size_bytes.saturating_sub(transfer.completed_bytes);
        transfer.eta = if speed_bps > 0 && remaining > 0 {
            Some(remaining / speed_bps)
        } else {
            None
        };
        transfer.parts_available = self
            .ed2k_transfers
            .available_part_count(token, transfer.parts_total);
    }
}

fn initial_source(source: Ed2kSourceHint) -> MetadataTransferSource {
    MetadataTransferSource {
        ip: source.ip,
        tcp_port: source.tcp_port,
        user_hash: source.user_hash,
        connect_options: source.connect_options,
        file_comment: source.file_comment,
        file_rating: source.file_rating,
    }
}

fn search_source_hints(
    aggregate: Option<(u32, u16)>,
    observations: impl IntoIterator<Item = (u32, u16)>,
) -> Vec<Ed2kSourceHint> {
    let mut sources = observations.into_iter().collect::<Vec<_>>();
    if sources.is_empty()
        && let Some(source) = aggregate
    {
        sources.push(source);
    }
    let mut seen = std::collections::HashSet::new();
    sources
        .into_iter()
        .filter(|source| seen.insert(*source))
        .filter_map(|(client_id, tcp_port)| search_source_hint(client_id, tcp_port))
        .collect()
}

fn search_source_hint(client_id: u32, tcp_port: u16) -> Option<Ed2kSourceHint> {
    if client_id < 0x0100_0000 || tcp_port == 0 {
        return None;
    }
    Some(Ed2kSourceHint {
        ip: std::net::Ipv4Addr::from(client_id.to_le_bytes()).to_string(),
        tcp_port,
        user_hash: None,
        connect_options: None,
        file_comment: String::new(),
        file_rating: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::search_source_hints;

    #[test]
    fn high_id_search_source_becomes_immediate_transfer_hint() {
        let hints = search_source_hints(Some((u32::from_le_bytes([10, 20, 30, 40]), 4662)), []);
        assert_eq!(hints[0].ip, "10.20.30.40");
        assert_eq!(hints[0].tcp_port, 4662);
        assert_eq!(hints[0].user_hash, None);
    }
    #[test]
    fn low_id_or_incomplete_search_source_is_not_dialed_directly() {
        assert!(search_source_hints(Some((42, 4662)), []).is_empty());
        assert!(search_source_hints(None, []).is_empty());
        assert!(search_source_hints(Some((0x2800_000A, 0)), []).is_empty());
    }
    #[test]
    fn every_distinct_observed_high_id_becomes_a_transfer_hint() {
        let observations = [
            ([10, 20, 30, 40], 4662),
            ([10, 20, 30, 41], 4663),
            ([10, 20, 30, 40], 4662),
        ]
        .map(|(ip, port)| (u32::from_le_bytes(ip), port));
        let hints = search_source_hints(None, observations);
        assert_eq!(hints.len(), 2);
        assert_eq!(hints[0].ip, "10.20.30.40");
        assert_eq!(hints[1].ip, "10.20.30.41");
    }
}
