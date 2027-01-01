use super::*;

/// Owned response allowance, including conservative JSON escaping headroom.
pub const UPLOAD_PAGE_BYTES: usize = 2 * 1024 * 1024;
pub(super) const EMPTY_UPLOAD_PAGE_BYTES: usize = 4 * 1024;

pub struct UploadPage {
    pub uploads: Vec<Upload>,
    pub next_after: Option<uuid::Uuid>,
    pub has_more: bool,
    pub total: Option<usize>,
}

impl EmulebbCore {
    /// Project only a bounded live waiting page. File-caption reads keep their
    /// independent worker charges; failures propagate instead of omitting facts.
    pub async fn upload_queue_page(
        &self,
        after: Option<uuid::Uuid>,
        limit: usize,
        count_total: bool,
    ) -> Result<emulebb_ed2k::ed2k_transfer::RetainedRead<UploadPage>> {
        let page = self
            .ed2k_transfers
            .upload_queue_page(after, limit, count_total)
            .await?;
        self.project_upload_page(page).await
    }

    pub async fn active_upload_page(
        &self,
        after: Option<uuid::Uuid>,
        limit: usize,
        count_total: bool,
    ) -> Result<emulebb_ed2k::ed2k_transfer::RetainedRead<UploadPage>> {
        let page = self
            .ed2k_transfers
            .active_upload_page(after, limit, count_total)
            .await?;
        self.project_upload_page(page).await
    }

    async fn project_upload_page(
        &self,
        page: emulebb_ed2k::ed2k_transfer::RetainedRead<
            emulebb_ed2k::ed2k_transfer::Ed2kUploadQueuePage,
        >,
    ) -> Result<emulebb_ed2k::ed2k_transfer::RetainedRead<UploadPage>> {
        if page.entries.is_empty() {
            return page.try_project(EMPTY_UPLOAD_PAGE_BYTES, |page| {
                Ok(UploadPage {
                    uploads: Vec::new(),
                    next_after: None,
                    has_more: page.has_more,
                    total: page.total,
                })
            });
        }
        // Input, caption batch and projection total 2 MiB per in-flight list.
        const PAGE_PROJECTION_BYTES: usize = 768 * 1024;
        let permit = page
            .upload_permit()
            .context("upload page missing admission")?;
        page.try_project_async(PAGE_PROJECTION_BYTES, |page| async move {
            let mut seen = std::collections::BTreeSet::new();
            let hashes = page
                .entries
                .iter()
                .map(|entry| {
                    entry
                        .file_hash
                        .parse::<emulebb_kad_proto::Ed2kHash>()
                        .map(|hash| hash.0)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let distinct = hashes
                .iter()
                .copied()
                .filter(|hash| seen.insert(*hash))
                .collect();
            let summaries = self
                .ed2k_transfers
                .upload_file_summaries(distinct, permit)
                .await
                .map_err(upload_read_error)?;
            let summaries_by_hash: std::collections::BTreeMap<_, _> = summaries
                .iter()
                .map(|(hash, summary)| (*hash, summary.as_ref()))
                .collect();
            let mut uploads = Vec::with_capacity(page.entries.len());
            let mut bytes = uploads.capacity() * std::mem::size_of::<Upload>();
            let mut has_more = page.has_more;
            let mut last = None;
            for (entry, hash) in page.entries.into_iter().zip(hashes) {
                let Some(summary) = summaries_by_hash.get(&hash).copied() else {
                    has_more = true;
                    break;
                };
                // Cover owned strings and variable text that may expand on the wire.
                let text = entry.client_software.as_ref().map_or(0, String::len)
                    + summary.map_or(0, |file| file.display_name.len())
                    + 256;
                let row_bytes = text.saturating_mul(7).saturating_add(4096);
                if bytes.saturating_add(row_bytes) > PAGE_PROJECTION_BYTES {
                    anyhow::ensure!(!uploads.is_empty(), LocalMutationError::TooLarge);
                    has_more = true;
                    break;
                }
                bytes += row_bytes;
                last = Some(entry.id);
                let mut upload = upload_from_snapshot(entry, summary);
                upload.score_breakdown = None;
                uploads.push(upload);
            }
            Ok(UploadPage {
                uploads,
                next_after: if has_more { last } else { None },
                has_more,
                total: page.total,
            })
        })
        .await
    }

    pub async fn upload_policy_metrics(&self) -> UploadPolicyMetrics {
        upload_policy_metrics_from_capacity(
            self.ed2k_transfers.upload_queue_capacity_snapshot().await,
        )
    }

    pub async fn download_source_metrics(&self) -> DownloadSourceMetrics {
        let state = self.state.lock().await;
        DownloadSourceMetrics {
            candidates: state.download_source_registry.candidate_count(),
            a4af_candidates: state.download_source_registry.a4af_candidate_count(),
            leased_peers: state.download_source_registry.leased_peer_count(),
        }
    }

    /// Live transfer throughput roll-up for the REST `stats` surface.
    pub fn transfer_throughput_stats(&self) -> TransferThroughputStats {
        TransferThroughputStats {
            download_rate_bytes_per_sec: self
                .ed2k_transfers
                .aggregate_download_speed_bytes_per_sec(),
            session_downloaded_bytes: self.ed2k_transfers.session_downloaded_bytes(),
            session_uploaded_bytes: self.ed2k_transfers.session_uploaded_bytes(),
        }
    }

    pub async fn upload(
        &self,
        client_id: &str,
        waiting_queue: bool,
    ) -> Result<Option<emulebb_ed2k::ed2k_transfer::RetainedRead<Upload>>> {
        let Some(entry) = self
            .ed2k_transfers
            .upload_client_snapshot(client_id, waiting_queue)
            .await?
        else {
            return Ok(None);
        };
        entry
            .try_project_async(UPLOAD_PAGE_BYTES, |entry| async move {
                let view = self
                    .ed2k_transfers
                    .upload_file_summary(&entry.file_hash)
                    .await
                    .map_err(upload_read_error)?;
                let text = entry.client_software.as_ref().map_or(0, String::len)
                    + view.as_deref().map_or(0, |file| file.display_name.len())
                    + 256;
                anyhow::ensure!(
                    text.saturating_mul(7).saturating_add(4096) <= UPLOAD_PAGE_BYTES,
                    LocalMutationError::TooLarge
                );
                Ok(upload_from_snapshot(entry, view.as_deref()))
            })
            .await
            .map(Some)
    }

    pub async fn add_upload_client_friend(&self, client_id: &str) -> Result<Option<Friend>> {
        let Some(upload) = self.upload_client_for_control(client_id).await else {
            return Ok(None);
        };
        let Some(user_hash) = upload.user_hash else {
            anyhow::bail!("upload client does not expose a userHash");
        };
        self.add_friend(FriendCreate {
            user_hash: hex::encode(user_hash),
            name: Some(std::net::SocketAddr::new(upload.ip, upload.tcp_port).to_string()),
            browse_key_sha256: None,
        })
        .await
        .map(Some)
    }

    pub async fn remove_upload_client_friend(&self, client_id: &str) -> Result<Option<Friend>> {
        let Some(upload) = self.upload_client_for_control(client_id).await else {
            return Ok(None);
        };
        let Some(user_hash) = upload.user_hash else {
            return Ok(None);
        };
        self.delete_friend(&hex::encode(user_hash)).await
    }

    /// Re-read the configured `ipfilter.dat` and swap it into the live shared
    /// `IpFilter`, mirroring `CIPFilter::Reload`. Because the `IpFilter` backing
    /// is shared across every clone (listener, Kad traversal closure, UDP reask
    /// loop, source-add gate), the new ranges take effect immediately without a
    /// restart. Returns the number of ranges loaded, or `None` when no eD2k
    /// network / ipfilter path is configured.
    pub fn reload_ip_filter(&self) -> Result<Option<usize>> {
        let _permit = self.ip_filter_reload.try_lock()?;
        self.reload_ip_filter_file()
    }

    pub(super) fn reload_ip_filter_file(&self) -> Result<Option<usize>> {
        let Some(network) = self.ed2k_network.as_ref() else {
            return Ok(None);
        };
        let Some(path) = network.ip_filter_path.as_ref() else {
            return Ok(None);
        };
        let body = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read ipfilter.dat at {}", path.display()))?;
        network
            .ip_filter
            .reload_from(&body, network.ip_filter_level);
        Ok(Some(network.ip_filter.len()))
    }

    pub fn client_bans(&self, after: Option<uuid::Uuid>, limit: usize) -> Result<ClientBanPage> {
        self.ed2k_transfers.ban_store().page(after, limit)
    }

    pub async fn revoke_client_ban(&self, id: uuid::Uuid) -> Option<BanKey> {
        self.ed2k_transfers.revoke_client_ban(id).await
    }

    pub async fn change_upload_ban(
        &self,
        client_id: &str,
        waiting: bool,
        scope: BanScope,
        ban: bool,
    ) -> Result<Option<BanOutcome>> {
        self.ed2k_transfers
            .change_upload_ban(client_id, waiting, scope, ban)
            .await
    }

    // The original Core methods accept IDs from either collection.
    async fn legacy_upload_ban(&self, id: &str, ban: bool) -> Result<Option<bool>> {
        for waiting in [false, true] {
            if let Some(applied) = self
                .change_upload_ban(id, waiting, BanScope::Both, ban)
                .await?
            {
                return Ok(Some(applied.banned));
            }
        }
        Ok(None)
    }

    pub async fn ban_upload_client(&self, client_id: &str) -> Result<Option<bool>> {
        self.legacy_upload_ban(client_id, true).await
    }

    pub async fn unban_upload_client(&self, client_id: &str) -> Result<Option<bool>> {
        self.legacy_upload_ban(client_id, false).await
    }

    pub async fn remove_upload_client(&self, client_id: &str) -> Result<Option<&'static str>> {
        if self
            .ed2k_transfers
            .release_upload_client(client_id, true)
            .await
        {
            return Ok(Some("queue"));
        }
        if self
            .ed2k_transfers
            .release_upload_client(client_id, false)
            .await
        {
            return Ok(Some("slot"));
        }
        if self.upload_client_for_control(client_id).await.is_none() {
            return Ok(None);
        }
        anyhow::bail!("upload client is not active or queued");
    }

    pub async fn release_upload_slot(&self, client_id: &str) -> Result<Option<()>> {
        let Some(identity) = self.upload_client_for_control(client_id).await else {
            return Ok(None);
        };
        if identity.phase != emulebb_ed2k::ed2k_transfer::Ed2kUploadSessionPhaseSnapshot::Waiting {
            if self
                .ed2k_transfers
                .release_upload_client(client_id, false)
                .await
            {
                return Ok(Some(()));
            }
            return Ok(None);
        }
        anyhow::bail!("client does not currently hold an upload slot")
    }
}

fn upload_read_error(error: anyhow::Error) -> anyhow::Error {
    if error.downcast_ref::<LocalMutationError>().is_some()
        || error.downcast_ref::<PersistenceError>().is_some()
    {
        return error;
    }
    tracing::warn!(%error,"upload caption read failed");
    PersistenceError::Storage("upload caption read failed".into()).into()
}
