//! Manifest metadata reconciliation and read views for ED2K transfers.

use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{
    DownloadDiscoverySource, DownloadRouteSource, JobToken, MetadataDownloadPeerDelta,
    MetadataDownloadSourceRoute, MetadataLocalShareEntry, MetadataSharedFilePage,
    MetadataSharedFileQuery, MetadataVerifiedLocalContent, NativeFileFingerprint,
};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::ed2k_server::Ed2kFoundSource;
use crate::{long_path::long_path, normalize_ed2k_file_name};

use super::hashset::{decode_aich_hash_hex, validate_aich_hashset};
use super::store::{ScopedLockGuard, ServingView};
use super::{
    Ed2kAichHashset, Ed2kAichRootOrigin, Ed2kSharedEntry, Ed2kSourceHint, Ed2kTransferJob,
    Ed2kTransferRuntime, ResidentManifest, RetainedRead,
};

pub(super) const SHARE_ELIGIBILITY_BACKOFF: [Duration; 3] = [
    Duration::from_millis(10),
    Duration::from_millis(30),
    Duration::from_millis(90),
];

enum ServingLookup {
    Ownership,
    FileRequest,
    Upload,
}

/// Packet admission for a single verified download generation. Keep a short
/// content revision, never a metadata page, content lock or resident transfer,
/// while the request waits for the connected server.
#[derive(Debug)]
pub struct DownloadSourcePermit {
    hash: Ed2kHash,
    size: u64,
    ownership: Arc<super::catalog::SharedEligibility>,
    revision: Vec<(u8, u64)>,
}

impl DownloadSourcePermit {
    pub fn admits(&self, hash: Ed2kHash, size: u64) -> bool {
        self.hash == hash
            && self.size == size
            && self.ownership.stripe_snapshot(&[hash.0]).as_ref() == Some(&self.revision)
    }
}

/// Keeps the selected execution current through the caller's cache update and
/// notification. Stop and Remove serialize on the same content lock.
pub struct DownloadExecutionProjection {
    pub job: RetainedRead<emulebb_metadata::DownloadJobRecord>,
    pub manifest: ResidentManifest,
    _category: tokio::sync::OwnedRwLockReadGuard<()>,
    _content: ScopedLockGuard<String>,
    _io: ScopedLockGuard<emulebb_metadata::JobId>,
}

fn file_name_observation(
    source: Option<&Ed2kSourceHint>,
    raw_name: &str,
    client_software: Option<&str>,
    origin: &str,
    reporter_endpoint: Option<&str>,
) -> Result<emulebb_metadata::MetadataTransferFileNameObservation> {
    ensure!(
        raw_name.len() <= 65_536
            && client_software.is_none_or(|value| value.len() <= 65_536)
            && origin.len() <= 64
            && reporter_endpoint.is_none_or(|value| value.len() <= 256),
        "source filename observation exceeds command allowance"
    );
    ensure!(
        source.is_none_or(|value| value.ip.len() <= 45
            && value.user_hash.as_ref().is_none_or(|hash| hash.len() == 32)
            && value.file_comment.len() <= 65_536),
        "source metadata exceeds command allowance"
    );
    let raw_name = raw_name.trim();
    let normalized_name = normalize_ed2k_file_name(raw_name);
    ensure!(
        !normalized_name.is_empty(),
        "source filename must not be empty"
    );
    Ok(emulebb_metadata::MetadataTransferFileNameObservation {
        source_ip: source.map(|value| value.ip.clone()),
        source_tcp_port: source.map(|value| value.tcp_port),
        user_hash: source.and_then(|value| value.user_hash.clone()),
        client_software: client_software.unwrap_or_default().to_owned(),
        origin: if origin.is_empty() { "peer" } else { origin }.to_owned(),
        reporter_endpoint: reporter_endpoint.map(str::to_owned),
        raw_name: raw_name.to_owned(),
        normalized_name,
        observed_at_s: OffsetDateTime::now_utc().unix_timestamp(),
    })
}

impl Ed2kTransferRuntime {
    /// Run a path-free peer browse fold on the blocking SQLite worker. The
    /// caller bounds retained state and can stop before the next result.
    pub(crate) async fn read_peer_browse_catalog<T: Send + 'static>(
        &self,
        view: emulebb_metadata::MetadataPeerBrowseView,
        ids: std::ops::RangeInclusive<i64>,
        max_file_size: u64,
        mut state: T,
        mut visit: impl FnMut(&mut T, emulebb_metadata::MetadataPeerBrowseFile) -> Result<bool>
        + Send
        + 'static,
    ) -> Result<(T, bool)> {
        let metadata = self.metadata.clone();
        let cancelled = tokio_util::sync::CancellationToken::new();
        let _cancel_on_drop = cancelled.clone().drop_guard();
        tokio::task::spawn_blocking(move || {
            if cancelled.is_cancelled() {
                return Ok((state, false));
            }
            let has_queue =
                metadata.visit_verified_peer_files(view, ids, max_file_size, |file| {
                    if cancelled.is_cancelled() {
                        return Ok(false);
                    }
                    visit(&mut state, file)
                })?;
            Ok((state, has_queue))
        })
        .await?
    }

    /// Return REST shared-file summaries without hydrating every manifest.
    pub async fn share_entries(&self) -> Result<Vec<MetadataLocalShareEntry>> {
        let metadata = self.metadata.clone();
        tokio::task::spawn_blocking(move || metadata.active_local_share_entries())
            .await
            .map_err(anyhow::Error::from)?
    }

    /// Return one REST shared-file summary by ED2K hash without scanning the catalog.
    pub async fn share_entry(&self, file_hash: &str) -> Result<Option<MetadataLocalShareEntry>> {
        let metadata = self.metadata.clone();
        let file_hash = file_hash.to_owned();
        tokio::task::spawn_blocking(move || metadata.active_local_share_entry(&file_hash))
            .await
            .map_err(anyhow::Error::from)?
    }

    /// Return one REST shared-file summary page without hydrating every manifest.
    pub async fn share_entries_page(
        &self,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<MetadataLocalShareEntry>, usize)> {
        let metadata = self.metadata.clone();
        let (entries, total) = tokio::task::spawn_blocking(move || {
            let entries = metadata
                .verified_local_share_page(None, offset.saturating_add(limit))?
                .into_iter()
                .skip(offset)
                .collect::<Vec<_>>();
            Ok::<_, anyhow::Error>((entries, metadata.verified_local_share_count()?))
        })
        .await
        .map_err(anyhow::Error::from)??;
        Ok((entries, total))
    }

    /// Return one filtered, path-ordered REST shared-file page.
    pub async fn query_share_entries(
        &self,
        query: MetadataSharedFileQuery,
    ) -> Result<MetadataSharedFilePage> {
        let metadata = self.metadata.clone();
        tokio::task::spawn_blocking(move || metadata.query_active_local_share_entries(&query))
            .await
            .map_err(anyhow::Error::from)?
    }

    /// Return a keyset page ordered by ED2K hash.
    pub async fn share_entries_after(
        &self,
        after_hash: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<MetadataLocalShareEntry>, usize, bool)> {
        let metadata = self.metadata.clone();
        let after_hash = after_hash.map(str::to_owned);
        let (entries, total, has_more) = tokio::task::spawn_blocking(move || {
            let entries = metadata
                .verified_local_share_page(after_hash.as_deref(), limit.saturating_add(1))?;
            let has_more = entries.len() > limit;
            let entries = entries.into_iter().take(limit).collect::<Vec<_>>();
            Ok::<_, anyhow::Error>((entries, metadata.verified_local_share_count()?, has_more))
        })
        .await
        .map_err(anyhow::Error::from)??;
        Ok((entries, total, has_more))
    }

    /// Compact live verification overlay; no geometry is copied or hydrated.
    pub async fn verifying_downloads(&self) -> Vec<JobToken> {
        self.manifest_cache
            .lock()
            .await
            .values()
            .filter(|manifest| manifest.final_rehash_pending)
            .map(|manifest| manifest.token)
            .collect()
    }

    /// Ensure a transfer manifest exists for the provided job.
    pub async fn ensure_job(&self, job: &Ed2kTransferJob) -> Result<super::ResidentManifest> {
        self.prepare_download_job_storage(job.token).await?;
        let _lifecycle_guard = self.lock_lifecycle(job.token.job_id).await;
        let _guard = self.lock_manifest(job.token).await;
        self.load_manifest_or_rebuild_unlocked(job, &_guard).await
    }

    /// A running execution already has an admitted size. Peer claims cannot
    /// change its geometry or its chosen name.
    pub async fn validate_execution_size(
        &self,
        token: JobToken,
        file_size: Option<u64>,
    ) -> Result<()> {
        let job = self
            .download_job(token.job_id)
            .await?
            .context("missing download job")?;
        ensure!(
            job.token == token && job.removed_at_s.is_none(),
            "stale download size callback"
        );
        if let Some(size) = file_size {
            ensure!(
                size > 0 && job.expected_size_bytes == Some(size),
                "peer size claim contradicts admitted execution"
            );
        }
        Ok(())
    }

    /// Explicit operator mutation; peer filename observations never call this.
    pub async fn rename_download_job(&self, token: JobToken, name: &str) -> Result<bool> {
        ensure!(
            name.len() <= 65_536,
            "download name exceeds command allowance"
        );
        let name = normalize_ed2k_file_name(name);
        self.apply_peer_delta(
            token,
            emulebb_metadata::MetadataDownloadPeerDelta::Rename(name),
        )
        .await
    }

    /// Retain a bounded diagnostic observation without changing the chosen name.
    pub async fn remember_source_file_name(
        &self,
        token: JobToken,
        source: Option<Ed2kSourceHint>,
        raw_name: &str,
        client_software: Option<&str>,
        origin: &str,
        reporter_endpoint: Option<&str>,
    ) -> Result<()> {
        let observation = file_name_observation(
            source.as_ref(),
            raw_name,
            client_software,
            origin,
            reporter_endpoint,
        )?;
        self.apply_peer_delta(
            token,
            emulebb_metadata::MetadataDownloadPeerDelta::ObserveName {
                observation,
                source: source.map(source_to_metadata),
            },
        )
        .await?;
        Ok(())
    }

    /// Callback reports belong to the admitted hash. Recording a source
    /// endpoint here would make the accepted TCP port a future dial target.
    pub(crate) async fn remember_callback_file_name(
        &self,
        token: JobToken,
        user_hash: Option<[u8; 16]>,
        raw_name: &str,
        software: Option<&str>,
    ) -> Result<()> {
        let mut observation = file_name_observation(None, raw_name, software, "peer", None)?;
        observation.user_hash = user_hash
            .filter(emulebb_metadata::has_usable_peer_user_hash)
            .map(hex::encode);
        self.apply_peer_delta(
            token,
            MetadataDownloadPeerDelta::ObserveName {
                observation,
                source: None,
            },
        )
        .await?;
        Ok(())
    }

    /// Persist the canonical ED2K MD4 hashset after validating it against the
    /// expected file hash.
    pub async fn store_md4_hashset(
        &self,
        token: JobToken,
        md4_hashset: Vec<[u8; 16]>,
    ) -> Result<super::ResidentManifest> {
        self.activate_md4_hashes(token, md4_hashset).await?;
        self.manifest(token).await
    }

    /// Activate a peer's part hashset only against an independently trusted
    /// master. Internal tree consistency never establishes content identity.
    #[cfg(test)]
    pub(crate) async fn store_aich_hashset(
        &self,
        token: JobToken,
        aich_hashset: Ed2kAichHashset,
    ) -> Result<super::ResidentManifest> {
        let generation = self.manifest(token).await?.aich_trust_generation;
        self.store_aich_hashset_for_generation(token, aich_hashset, generation)
            .await
    }

    /// A stale response cannot reactivate a retired decision, even if a later
    /// consensus selects the same master again.
    pub(crate) async fn store_aich_hashset_for_generation(
        &self,
        token: JobToken,
        aich_hashset: Ed2kAichHashset,
        expected_generation: u64,
    ) -> Result<super::ResidentManifest> {
        let guard = self.lock_manifest(token).await;
        let mut manifest = self.load_aich_manifest_unlocked(token).await?.edit()?;
        let hash = manifest.file_hash.clone();
        let file_hash = hash.as_str();
        if manifest.aich_trust_generation != expected_generation {
            return manifest.freeze();
        }
        validate_aich_hashset(manifest.file_size, &aich_hashset)?;
        let existing_root = manifest
            .aich_root
            .as_deref()
            .context("AICH hashset requires an independently trusted master")?;
        ensure!(
            decode_aich_hash_hex(existing_root)? == aich_hashset.master_hash,
            "refusing to replace AICH root for {} with conflicting data",
            file_hash
        );
        manifest.aich_hashset = aich_hashset.part_hashes.iter().map(hex::encode).collect();
        manifest.aich_hashset_acquired = true;
        let votes = self
            .aich_root_corroboration
            .lock()
            .expect("aich corroboration mutex poisoned")
            .get(&token)
            .cloned();
        let (manifest, _guard) = self
            .persist_aich_decision(guard, manifest, expected_generation, votes)
            .await?;
        Ok(manifest)
    }

    /// Accept an explicit operator-link AICH master. Local computation and
    /// stock import have separate authority and do not enter this network
    /// observation interface. For roots learned over the
    /// wire from a single peer, use [`record_network_aich_root`] instead, which
    /// requires corroboration before promotion.
    ///
    /// [`record_network_aich_root`]: Self::record_network_aich_root
    pub async fn reconcile_aich_root(
        &self,
        token: JobToken,
        aich_root: Option<[u8; 20]>,
    ) -> Result<super::ResidentManifest> {
        let guard = self.lock_manifest(token).await;
        let mut manifest = self.load_aich_manifest_unlocked(token).await?.edit()?;
        let hash = manifest.file_hash.clone();
        let file_hash = hash.as_str();
        let expected_generation = manifest.aich_trust_generation;
        if let Some(aich_root) = aich_root {
            let encoded = hex::encode(aich_root);
            if let Some(existing_root) = manifest.aich_root.as_deref()
                && existing_root != encoded
                && manifest.aich_root_origin != Some(Ed2kAichRootOrigin::NetworkConsensus)
            {
                anyhow::bail!(
                    "refusing to replace AICH root for {} with conflicting metadata",
                    file_hash
                );
            }
            let origin = match manifest.aich_root_origin {
                Some(
                    origin @ (Ed2kAichRootOrigin::LocalComputed | Ed2kAichRootOrigin::StockImport),
                ) => origin,
                _ => Ed2kAichRootOrigin::OperatorLink,
            };
            if super::aich_trust::set_identity(&mut manifest, Some(encoded), Some(origin))? {
                let (manifest, _guard) = self
                    .persist_aich_decision(guard, manifest, expected_generation, None)
                    .await?;
                return Ok(manifest);
            }
            self.aich_root_corroboration
                .lock()
                .expect("aich corroboration mutex poisoned")
                .remove(&token);
        }
        manifest.freeze()
    }

    /// Record a NETWORK-LEARNED AICH root proposed by one peer at `from_ip`.
    ///
    /// A single peer's word is not authoritative: trusting it blindly would let
    /// a hostile peer authorize ICH part salvage against attacker-chosen
    /// recovery data. Mirroring `CAICHRecoveryHashSet::AddHash`/`SetStatus`
    /// (`SHAHashSet.cpp:998-1018`), the proposed root is only promoted to the
    /// salvage-authorizing `manifest.aich_root` once `>= MINUNIQUEIPS_TOTRUST`
    /// (10) distinct IPs have proposed it AND it accounts for
    /// `>= MINPERCENTAGE_TOTRUST` (92%) of all proposing IPs. Until then the
    /// manifest's root is left unset, so salvage falls back to whole-part
    /// re-download.
    ///
    /// A live consensus keeps collecting votes and may lose trust. Explicit
    /// authority is stable. Stock resumes a persisted accepted root as VERIFIED
    /// (PartFile.cpp FT_AICH_HASH); retain its origin without recreating votes.
    pub async fn record_network_aich_root(
        &self,
        token: JobToken,
        aich_root: Option<[u8; 20]>,
        from_ip: std::net::IpAddr,
    ) -> Result<super::ResidentManifest> {
        let observations = aich_root
            .map(|root| vec![(root, from_ip)])
            .unwrap_or_default();
        self.record_network_aich_observations(token, &observations)
            .await
    }

    /// Record a bounded batch of live, provenance-bearing AICH observations.
    /// The manifest is locked and loaded once, and any resulting promotion is
    /// persisted once. Reported Kad popularity never enters this interface;
    /// every tuple represents one actual network responder.
    pub async fn record_network_aich_observations(
        &self,
        token: JobToken,
        observations: &[([u8; 20], std::net::IpAddr)],
    ) -> Result<super::ResidentManifest> {
        let guard = self.lock_manifest(token).await;
        let mut manifest = self.load_aich_manifest_unlocked(token).await?.edit()?;
        if observations.is_empty() {
            return manifest.freeze();
        }

        if manifest.aich_root.is_some()
            && manifest.aich_root_origin != Some(Ed2kAichRootOrigin::NetworkConsensus)
        {
            return manifest.freeze();
        }

        let mut accumulator = {
            let map = self
                .aich_root_corroboration
                .lock()
                .expect("aich corroboration mutex poisoned");
            // An accepted persisted consensus resumes VERIFIED exactly as
            // stock. Only this runtime's live accumulator is reconsiderable.
            if manifest.aich_root.is_some() && !map.contains_key(&token) {
                return manifest.freeze();
            }
            map.get(&token).cloned().unwrap_or_default()
        };

        for (aich_root, from_ip) in observations {
            let std::net::IpAddr::V4(from_ip) = from_ip else {
                continue;
            };
            accumulator.record(*aich_root, from_ip.octets());
        }
        let promoted = accumulator.trusted_root();

        let origin = promoted.map(|_| Ed2kAichRootOrigin::NetworkConsensus);
        let expected_generation = manifest.aich_trust_generation;
        if super::aich_trust::set_identity(&mut manifest, promoted.map(hex::encode), origin)? {
            let (manifest, _guard) = self
                .persist_aich_decision(guard, manifest, expected_generation, Some(accumulator))
                .await?;
            return Ok(manifest);
        }
        self.aich_root_corroboration
            .lock()
            .expect("aich corroboration mutex poisoned")
            .insert(token, accumulator);
        manifest.freeze()
    }

    /// Retain one endpoint hint without hydrating execution geometry.
    pub async fn remember_source(&self, token: JobToken, source: Ed2kSourceHint) -> Result<()> {
        self.apply_peer_delta(
            token,
            emulebb_metadata::MetadataDownloadPeerDelta::Source {
                source: source_to_metadata(source),
                description_only: false,
            },
        )
        .await?;
        Ok(())
    }

    /// Retain discovery separately from permission to dial or retry.
    pub async fn remember_discovered_source(
        &self,
        token: JobToken,
        source: &Ed2kFoundSource,
        discovery_source: Option<DownloadDiscoverySource>,
    ) -> Result<()> {
        if source.tcp_port == 0 {
            return Ok(());
        }
        let server = match source.source_server {
            Some(SocketAddr::V4(server)) if server.port() != 0 && !server.ip().is_unspecified() => {
                Some(server)
            }
            _ => None,
        };
        let route = if source.low_id {
            let Some(server) = server else {
                if discovery_source == Some(DownloadDiscoverySource::Kad)
                    && source.source_server.is_none()
                    && !source.ip.is_unspecified()
                    && (source.has_kad_buddy_reask_target() || source.is_direct_callback_source())
                    && let Some(user_hash) = source
                        .user_hash
                        .filter(emulebb_metadata::has_usable_peer_user_hash)
                {
                    let limit = self
                        .download_coordinator
                        .lock()
                        .config()
                        .max_source_per_file_soft();
                    // Zero disables scheduling limits, not the bound on
                    // remembered callback identities.
                    let limit = match limit {
                        0 => super::download_coordinator::MAX_SOURCES_FILE_SOFT,
                        soft => soft,
                    };
                    self.apply_peer_delta_checked(
                        token,
                        MetadataDownloadPeerDelta::KadLowId {
                            ip: source.ip,
                            tcp_port: source.tcp_port,
                            user_hash,
                            limit,
                        },
                        None,
                        Some(&self.kad_discovery(token, source)),
                    )
                    .await?;
                }
                return Ok(());
            };
            if source.client_id == 0 || source.client_id >= 0x0100_0000 {
                return Ok(());
            }
            Some(MetadataDownloadSourceRoute::ServerLowId {
                client_id: source.client_id,
                server,
            })
        } else {
            if !source.is_direct_dialable() || source.ip.is_unspecified() {
                return Ok(());
            }
            server.map(MetadataDownloadSourceRoute::DirectWithServer)
        };
        #[cfg(feature = "packet-diagnostics")]
        let endpoint = std::net::SocketAddr::from((source.ip, source.tcp_port));
        let source = Ed2kSourceHint {
            ip: source.ip.to_string(),
            tcp_port: source.tcp_port,
            user_hash: source.user_hash.map(hex::encode),
            connect_options: source.obfuscation_options,
            file_comment: String::new(),
            file_rating: 0,
        };
        let _changed = self
            .apply_peer_delta(
                token,
                MetadataDownloadPeerDelta::DiscoveredSource {
                    source: source_to_metadata(source),
                    route,
                    discovery_source,
                },
            )
            .await?;
        #[cfg(feature = "packet-diagnostics")]
        emulebb_diagnostics::emit_kad_overlap_fixture("sched", "discovered_source_write", || {
            (
                serde_json::json!({"downloadId": token.job_id.to_string(), "peer": endpoint}),
                serde_json::json!({"generation": token.generation, "changed": _changed, "discoverySource": discovery_source.map(|value| value as u8)}),
            )
        });
        Ok(())
    }

    /// Persist status from a validated peer reply, never from discovery hints.
    /// The owned peer-delta worker fences generation/intent and retains capacity
    /// through commit even if its observer disconnects.
    pub async fn remember_source_availability(
        &self,
        token: JobToken,
        source: Ed2kSourceHint,
        file_size_bytes: u64,
        available_parts: Vec<bool>,
        observed_at: std::time::Instant,
    ) -> Result<()> {
        let age = time::SignedDuration::try_from(observed_at.elapsed())?;
        let observed_at_s = (OffsetDateTime::now_utc() - age).unix_timestamp().max(0);
        self.apply_peer_delta(
            token,
            emulebb_metadata::MetadataDownloadPeerDelta::Availability {
                source: source_to_metadata(source),
                session_id: self.source_discovery_session,
                file_size_bytes,
                available_parts,
                observed_at_s,
            },
        )
        .await?;
        Ok(())
    }

    /// Only update the existing callback owner. The incoming remote port
    /// is an ephemeral transport detail and is intentionally absent here.
    pub(crate) async fn remember_callback_reply(
        &self,
        token: JobToken,
        owner: DownloadRouteSource,
        user_hash: Option<[u8; 16]>,
        connect_options: Option<u8>,
        description: Option<(String, u8)>,
    ) -> Result<()> {
        if let Some(user_hash) = user_hash.filter(emulebb_metadata::has_usable_peer_user_hash) {
            self.apply_peer_delta(
                token,
                MetadataDownloadPeerDelta::CallbackReply {
                    owner,
                    user_hash,
                    connect_options,
                    description,
                },
            )
            .await?;
        }
        Ok(())
    }

    pub async fn remember_source_file_description(
        &self,
        token: JobToken,
        source: Ed2kSourceHint,
    ) -> Result<()> {
        // An explicit empty OP_FILEDESC withdraws the peer's previous vote.
        // Route-only rediscovery goes through remember_source instead.
        self.apply_peer_delta(
            token,
            emulebb_metadata::MetadataDownloadPeerDelta::Source {
                source: source_to_metadata(source),
                description_only: true,
            },
        )
        .await?;
        Ok(())
    }

    pub async fn remove_source(
        &self,
        token: JobToken,
        id: emulebb_metadata::DownloadSourceId,
    ) -> Result<bool> {
        self.apply_peer_delta(
            token,
            emulebb_metadata::MetadataDownloadPeerDelta::RemoveSourceById(id),
        )
        .await
    }

    /// Remove only the observation that produced the negative peer response.
    pub async fn remove_discovered_source(
        &self,
        token: JobToken,
        source: &Ed2kFoundSource,
    ) -> Result<bool> {
        use crate::ed2k_server::Ed2kFoundSourceKey;
        use emulebb_metadata::{DownloadRouteSource, MetadataDownloadPeerDelta};
        let owner = match source.identity_key() {
            Ed2kFoundSourceKey::HighIdEndpoint { ip, tcp_port } => {
                return self
                    .remove_source_identity(token, ip, tcp_port, source.user_hash)
                    .await;
            }
            Ed2kFoundSourceKey::ServerLowId {
                server_endpoint,
                client_id,
            } => DownloadRouteSource::ServerLowId {
                server: server_endpoint,
                client_id,
            },
            Ed2kFoundSourceKey::HashedLowId { user_hash } => {
                DownloadRouteSource::KadLowId(user_hash)
            }
            Ed2kFoundSourceKey::AnonymousKadBuddy { .. }
            | Ed2kFoundSourceKey::UnscopedLowId { .. } => return Ok(false),
        };
        self.apply_peer_delta(
            token,
            MetadataDownloadPeerDelta::RemoveCallbackSource {
                owner,
                tcp_port: source.tcp_port,
                user_hash: source.user_hash,
            },
        )
        .await
    }

    pub async fn remove_source_identity(
        &self,
        token: JobToken,
        source_ip: Ipv4Addr,
        source_tcp_port: u16,
        source_user_hash: Option<[u8; 16]>,
    ) -> Result<bool> {
        self.apply_peer_delta(
            token,
            emulebb_metadata::MetadataDownloadPeerDelta::RemoveSource {
                endpoint: Some((source_ip, source_tcp_port)),
                user_hash: source_user_hash,
            },
        )
        .await
    }

    /// Persist the user-facing transfer control state across process restarts.
    /// Resolve the current assignment at the start of a delivery decision.
    pub async fn current_category_id(&self, token: JobToken) -> Result<Option<i64>> {
        let _fence = self.category_assignment_gate.read().await;
        self.current_category_id_fenced(token).await
    }

    /// Hold through authoritative category read and subsequent cache publication.
    pub async fn lock_category_publication(&self) -> tokio::sync::OwnedRwLockReadGuard<()> {
        Arc::clone(&self.category_assignment_gate)
            .read_owned()
            .await
    }

    /// Caller holds the category publication fence.
    pub async fn current_category_id_fenced(&self, token: JobToken) -> Result<Option<i64>> {
        if let Some(category) = self
            .manifest_cache
            .lock()
            .await
            .get(&token.job_id)
            .filter(|m| m.token == token)
            .map(|m| m.category_id)
        {
            return Ok(category);
        }
        let job = self
            .download_job(token.job_id)
            .await?
            .context("download job not found")?;
        ensure!(
            job.token == token,
            "category lookup belongs to a stale execution"
        );
        Ok(job.category_id)
    }

    /// Cache a delivered download as verified local content without rereading
    /// its payload. Root membership must be admitted separately by the caller.
    pub async fn register_delivered_local_content(
        &self,
        token: JobToken,
    ) -> Result<(PathBuf, NativeFileFingerprint)> {
        let _lifecycle_guard = self.lock_lifecycle(token.job_id).await;
        let _guard = self.lock_manifest(token).await;
        let manifest = self.load_manifest_unlocked(token).await?;
        ensure!(
            manifest.completed
                && !manifest.final_rehash_pending
                && manifest.delivery_state == super::Ed2kDeliveryState::Delivered,
            "download is not fully delivered"
        );
        let path = manifest
            .delivered_path
            .clone()
            .context("delivered download has no output path")?;
        let path = long_path(&path);
        let fingerprint = manifest
            .source_fingerprint
            .clone()
            .context("delivered download has no output fingerprint")?;
        let file = super::ingest::open_regular_file_without_follow(&path)?;
        let opened = file.metadata()?;
        let current = super::ingest::native_file_fingerprint_from_handle(&file, &opened)
            .context("delivered output has no stable native fingerprint")?;
        let evidence =
            super::ingest::native_file_identity_evidence_from_handle(&file, &opened, &current)?;
        ensure!(
            fingerprint.safely_matches(&current),
            "delivered output changed since its verified fingerprint was recorded"
        );
        ensure!(
            manifest.md4_hashset_acquired && manifest.aich_hashset_acquired,
            "delivered download has incomplete hashsets"
        );
        let content = MetadataVerifiedLocalContent {
            secondary_identity: evidence.secondary(),
            file_hash: manifest.file_hash.clone(),
            display_name: manifest.display_name.clone(),
            file_size: manifest.file_size,
            part_size: manifest.piece_size,
            md4_hashset: manifest.md4_hashset.clone(),
            aich_root: Some(
                manifest
                    .aich_root
                    .clone()
                    .context("delivered download has no AICH root")?,
            ),
            aich_hashset: manifest.aich_hashset.clone(),
            path: path.clone(),
            fingerprint: fingerprint.clone(),
            upload_priority: manifest.upload_priority.clone(),
            auto_upload_priority: manifest.auto_upload_priority,
            comment: manifest.comment.clone(),
            rating: manifest.rating,
        };
        let metadata = self.metadata.clone();
        tokio::task::spawn_blocking(move || {
            ensure!(
                !super::is_internal_download_file(&metadata, &content.path)?,
                "delivered output belongs to internal download storage"
            );
            metadata.upsert_verified_local_content(&content)
        })
        .await??;
        Ok((path, fingerprint))
    }

    /// Return local serving metadata even when only part of the
    /// payload has been verified already.
    pub async fn local_entry(&self, file_hash: &Ed2kHash) -> Result<Option<Ed2kSharedEntry>> {
        Ok(self
            .local_serving_view(file_hash)
            .await?
            .map(|view| Ed2kSharedEntry::from_serving_view(&view)))
    }

    pub(super) async fn local_serving_view(
        &self,
        file_hash: &Ed2kHash,
    ) -> Result<Option<super::Ed2kFileServingView>> {
        self.resolve_local_serving_view(file_hash, ServingLookup::Ownership)
            .await
    }

    async fn resolve_local_serving_view(
        &self,
        file_hash: &Ed2kHash,
        lookup: ServingLookup,
    ) -> Result<Option<super::Ed2kFileServingView>> {
        let hash_hex = file_hash.to_string();
        let include_request_progress = matches!(lookup, ServingLookup::FileRequest);
        let wait_for_eligibility =
            matches!(lookup, ServingLookup::FileRequest | ServingLookup::Upload);
        let mut retry_deadline = None;
        let mut eligibility_backoff = SHARE_ELIGIBILITY_BACKOFF.into_iter();
        loop {
            let mut capacity_revision = self.local_mutations.capacity_revision();
            let view = async {
                let token = self
                    .resolve_protocol_job(&hash_hex)
                    .await
                    .context("failed to resolve job for local serving view")?;
                let _guard = match token {
                    Some(token) => Some(self.lock_manifest(token).await),
                    None => None,
                };
                capacity_revision = self.local_mutations.capacity_revision();
                let mut view = self
                    .load_serving_view_with_progress_unlocked(
                        &hash_hex,
                        token,
                        include_request_progress,
                    )
                    .await
                    .context("failed to load local serving view")?;
                if let ServingView::Resolved(Some(partial)) = &mut view
                    && !partial.completed
                    && !partial.verified_ranges.is_empty()
                {
                    let token = partial
                        .job_token
                        .context("missing partial download token")?;
                    capacity_revision = self.local_mutations.capacity_revision();
                    if !self.partial_allocation_available(token).await? {
                        // WHY: a detached allocation still has verified checkpoints.
                        // Hide those parts before status replies and cached reader
                        // admission, retaining ownership and file-request progress.
                        partial.verified_ranges.clear();
                        partial.has_payload_authority = false;
                    }
                }
                Ok::<_, anyhow::Error>(view)
            }
            .await;
            let error = match view {
                Ok(ServingView::EligibilityPending) if wait_for_eligibility => {
                    let Some(delay) = eligibility_backoff.next() else {
                        return Ok(None);
                    };
                    // WHY: publication can briefly hide a served file during a wire
                    // request. Release the manifest guard and revalidate before replying.
                    #[cfg(test)]
                    if let Some(waiting) =
                        self.file_request_eligibility_waiting.lock().unwrap().take()
                    {
                        let _ = waiting.send(());
                    }
                    tokio::time::sleep(delay).await;
                    continue;
                }
                Ok(view) => return Ok(view.into_resolved()),
                Err(error)
                    if matches!(
                        error.downcast_ref::<super::LocalMutationError>(),
                        Some(super::LocalMutationError::Busy)
                    ) =>
                {
                    error
                }
                Err(error) => return Err(error),
            };
            // WHY: a scheduler read can briefly exhaust capacity during an
            // active upload. Wait without its manifest guard, then revalidate.
            let now = tokio::time::Instant::now();
            let deadline = *retry_deadline.get_or_insert(now + Duration::from_secs(5));
            if now >= deadline {
                return Err(error);
            }
            match tokio::time::timeout_at(
                deadline,
                self.local_mutations.wait_for_completion(capacity_revision),
            )
            .await
            {
                Ok(result) => result?,
                Err(_) => return Err(error),
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn signal_file_request_eligibility_wait(
        &self,
    ) -> tokio::sync::oneshot::Receiver<()> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        *self.file_request_eligibility_waiting.lock().unwrap() = Some(sender);
        receiver
    }

    /// Stock filename and multipacket requests check the shared list first.
    /// The download-queue fallback uses one part's worth of received bytes,
    /// including when that progress is scattered across unverified parts.
    pub(crate) async fn local_file_request_entry(
        &self,
        file_hash: &Ed2kHash,
    ) -> Result<Option<Ed2kSharedEntry>> {
        Ok(self
            .resolve_local_serving_view(file_hash, ServingLookup::FileRequest)
            .await?
            .and_then(|view| {
                let entry = Ed2kSharedEntry::from_serving_view(&view);
                (view.may_answer_file_request || entry.is_servable()).then_some(entry)
            }))
    }

    /// Like [`Self::local_entry`] but requires a fully verified file or a
    /// partfile holding at least one verified data part for upload admission.
    pub async fn local_servable_entry(
        &self,
        file_hash: &Ed2kHash,
    ) -> Result<Option<Ed2kSharedEntry>> {
        Ok(self
            .local_upload_serving_view(file_hash)
            .await?
            .map(|view| Ed2kSharedEntry::from_serving_view(&view))
            .filter(Ed2kSharedEntry::is_servable))
    }

    pub(crate) async fn local_upload_serving_view(
        &self,
        file_hash: &Ed2kHash,
    ) -> Result<Option<super::Ed2kFileServingView>> {
        self.resolve_local_serving_view(file_hash, ServingLookup::Upload)
            .await
    }

    /// Whether we share or are downloading the file with this hash.
    ///
    /// A serving view resolves shared files and in-progress downloads, mirroring
    /// the oracle ListenSocket.cpp OP_CALLBACK guard
    /// (`sharedfiles->GetFileByID(...) != NULL || downloadqueue->GetFileByID(...)
    /// != NULL`). Used to reject buddy-relayed callbacks for files we do not own.
    pub async fn owns_file(&self, file_hash: &Ed2kHash) -> bool {
        self.local_entry(file_hash)
            .await
            .map(|entry| entry.is_some())
            .unwrap_or(false)
    }

    /// Return the canonical MD4 hashset for this file when known.
    pub async fn md4_hashset(&self, file_hash: &Ed2kHash) -> Result<Option<Vec<[u8; 16]>>> {
        self.local_upload_serving_view(file_hash)
            .await?
            .map(|view| view.md4_parts())
            .transpose()
            .map(Option::flatten)
    }

    /// Return the canonical AICH root plus per-part hashes for this file when known.
    #[cfg(test)]
    pub(crate) async fn aich_hashset(
        &self,
        file_hash: &Ed2kHash,
    ) -> Result<Option<Ed2kAichHashset>> {
        self.local_upload_serving_view(file_hash)
            .await?
            .map(|view| view.aich_parts())
            .transpose()
            .map(Option::flatten)
    }

    /// Build the OP_AICHANSWER recovery-data body for `part` of a locally
    /// shared, fully verified file, mirroring `CUpDownClient::ProcessAICHRequest`
    /// -> `CAICHRecoveryHashSet::CreatePartRecoveryData`.
    ///
    /// Returns `None` when we cannot serve (file unknown, not fully verified, no
    /// trusted AICH root, requested master hash mismatch, or part too small),
    /// matching the master's always-failure fallback. The returned bytes are the
    /// recovery body that follows the answer header (file hash + part + master).
    pub(crate) async fn create_aich_recovery_data(
        &self,
        file_hash: &Ed2kHash,
        part: u16,
        requested_master_hash: [u8; 20],
    ) -> Result<Option<Vec<u8>>> {
        use super::{ED2K_EMBLOCK_SIZE, ED2K_PART_SIZE};

        let hash_hex = file_hash.to_string();
        let (file_size, aich_root) = {
            let _guard = self.lock_content(&hash_hex).await;
            let Some(manifest) = self
                .load_serving_view_optional_unlocked(&hash_hex, None)
                .await?
            else {
                return Ok(None);
            };
            // Only serve from a fully verified (shared) file.
            if !manifest.completed {
                return Ok(None);
            }
            let Some(root) = manifest.aich_root.as_deref() else {
                return Ok(None);
            };
            let master = decode_aich_hash_hex(root)?;
            (manifest.file_size, master)
        };

        // master ProcessAICHRequest guard: file size > PARTSIZE * nPart + EMBLOCKSIZE
        if aich_root != requested_master_hash {
            return Ok(None);
        }
        if file_size <= ED2K_PART_SIZE * u64::from(part) + ED2K_EMBLOCK_SIZE {
            return Ok(None);
        }

        let Some(permit) = super::aich_answer_cache::try_work() else {
            return Ok(None);
        };
        // WHY: native fingerprint checks still gate sharing, but a network
        // request must never cause payload hashing merely to rebuild metadata.
        let Some(_reader) = self.open_verified_range_reader(file_hash).await? else {
            return Ok(None);
        };
        let metadata = self.metadata.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            super::aich_answer_cache::answer(&metadata, aich_root, file_size, part)
        })
        .await;
        match result {
            Ok(Ok(answer)) => Ok(answer),
            other => {
                tracing::warn!(?other, "AICH recovery cache unavailable");
                Ok(None)
            }
        }
    }

    /// Exact job detail; protocol hashes are resolved only at explicit wire admission.
    pub async fn manifest(&self, token: JobToken) -> Result<super::ResidentManifest> {
        let _guard = self.lock_manifest(token).await;
        self.load_aich_manifest_unlocked(token).await
    }

    pub async fn manifest_optional(
        &self,
        token: JobToken,
    ) -> Result<Option<super::ResidentManifest>> {
        let _guard = self.lock_manifest(token).await;
        if self.load_manifest_optional_unlocked(token).await?.is_none() {
            return Ok(None);
        }
        self.load_aich_manifest_unlocked(token).await.map(Some)
    }

    pub async fn download_execution_projection(
        &self,
        token: JobToken,
        hash: Ed2kHash,
    ) -> Result<Option<DownloadExecutionProjection>> {
        let io = self.lock_manifest(token).await;
        let hash = hash.to_string();
        let content = self.lock_content(&hash).await;
        let category = self.lock_category_publication().await;
        let Some(job) = self.current_started_download(token, &hash).await? else {
            return Ok(None);
        };
        let Some(manifest) = self.load_manifest_optional_unlocked(token).await? else {
            return Ok(None);
        };
        Ok(Some(DownloadExecutionProjection {
            job,
            manifest,
            _category: category,
            _content: content,
            _io: io,
        }))
    }

    /// Stop, remove and execution replacement fence the same content stripe
    /// before committing. A collision can defer an unsent request, never
    /// authorize a different job. Re-read the job for incoming answers.
    pub async fn download_source_permit(
        &self,
        token: JobToken,
        hash: Ed2kHash,
        size: u64,
    ) -> Result<Option<DownloadSourcePermit>> {
        let key = hash.to_string();
        let _content = self.lock_content(&key).await;
        let Some(job) = self.current_started_download(token, &key).await? else {
            return Ok(None);
        };
        if job.payload_verified
            || job.expected_size_bytes.unwrap_or_default() != size
            || (size != 0 && job.checkpointed_bytes >= size)
        {
            return Ok(None);
        }
        Ok(self
            .share_eligibility
            .stripe_snapshot(&[hash.0])
            .map(|revision| DownloadSourcePermit {
                hash,
                size,
                ownership: Arc::clone(&self.share_eligibility),
                revision,
            }))
    }

    /// Publish a short runtime-only change while the exact durable generation
    /// is still started. Do slow work before entering this content lock.
    pub async fn with_current_started_download<R>(
        &self,
        token: JobToken,
        hash: Ed2kHash,
        publish: impl FnOnce() -> R + Send,
    ) -> Result<Option<R>> {
        let hash = hash.to_string();
        let _content = self.lock_content(&hash).await;
        Ok(self
            .current_started_download(token, &hash)
            .await?
            .map(|_| publish()))
    }

    async fn current_started_download(
        &self,
        token: JobToken,
        hash: &str,
    ) -> Result<Option<RetainedRead<emulebb_metadata::DownloadJobRecord>>> {
        Ok(self.download_job(token.job_id).await?.filter(|job| {
            job.token == token
                && job.file_hash == hash
                && job.intent == emulebb_metadata::DownloadIntent::Started
                && job.removed_at_s.is_none()
                && job.finalized_at_s.is_none()
                && job.storage_failure.is_none()
        }))
    }

    /// A content-only incoming protocol request resolves the sole current job
    /// once; every subsequent callback retains the returned generation.
    pub(crate) async fn resolve_protocol_job(&self, file_hash: &str) -> Result<Option<JobToken>> {
        let super::local_mutation::job_read::JobReadResult::Exact(job) = self
            .read_job_metadata(super::local_mutation::job_read::JobRead::Latest(
                file_hash.parse::<Ed2kHash>()?.0,
            ))
            .await?
        else {
            unreachable!()
        };
        Ok(job
            .filter(|job| job.removed_at_s.is_none() && job.finalized_at_s.is_none())
            .map(|job| job.token))
    }

    pub async fn serving_view(&self, file_hash: &str) -> Result<super::Ed2kFileServingView> {
        let token = self.resolve_protocol_job(file_hash).await?;
        let _job_guard = if let Some(token) = token {
            Some(self.lock_manifest(token).await)
        } else {
            None
        };
        let _content_guard = self.lock_content(file_hash).await;
        self.load_serving_view_optional_unlocked(file_hash, token)
            .await?
            .with_context(|| format!("missing ED2K transfer or shared file {file_hash}"))
    }
}

impl super::Ed2kFileServingView {
    pub(crate) fn md4_parts(&self) -> Result<Option<Vec<[u8; 16]>>> {
        if !self.md4_hashset_acquired {
            return Ok(None);
        }
        self.md4_hashset
            .iter()
            .map(|hash| {
                let bytes = hex::decode(hash).with_context(|| {
                    format!("invalid stored MD4 hashset entry for {}", self.file_hash)
                })?;
                let array: [u8; 16] = bytes
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("stored MD4 hashset entry has wrong length"))?;
                Ok(array)
            })
            .collect::<Result<Vec<_>>>()
            .map(Some)
    }

    pub(crate) fn aich_parts(&self) -> Result<Option<Ed2kAichHashset>> {
        if !self.aich_hashset_acquired {
            return Ok(None);
        }
        let Some(root) = self.aich_root.as_deref() else {
            return Ok(None);
        };
        let hashset = Ed2kAichHashset {
            master_hash: decode_aich_hash_hex(root)?,
            part_hashes: self
                .aich_hashset
                .iter()
                .map(|hash| decode_aich_hash_hex(hash))
                .collect::<Result<Vec<_>>>()?,
        };
        validate_aich_hashset(self.file_size, &hashset)?;
        Ok(Some(hashset))
    }
}

fn source_to_metadata(source: Ed2kSourceHint) -> emulebb_metadata::MetadataTransferSource {
    emulebb_metadata::MetadataTransferSource {
        ip: source.ip,
        tcp_port: source.tcp_port,
        user_hash: source.user_hash,
        connect_options: source.connect_options,
        file_comment: source.file_comment,
        file_rating: source.file_rating,
    }
}

pub(super) fn transfer_directory_authority_marker_path(
    transfer_dir: &std::path::Path,
    marker_id: Uuid,
) -> std::path::PathBuf {
    transfer_dir.join(format!(
        ".emulebb-delete-authority-{}.tmp",
        marker_id.hyphenated()
    ))
}
