use super::*;

use emulebb_ed2k::{
    ed2k_tcp::{PeerBrowseDialOptions, PeerBrowsePage, PeerBrowseStart, browse_disconnected_peer},
    networking::EgressBinding,
};

impl EmulebbCore {
    pub async fn browse_download_source(
        &self,
        id: emulebb_metadata::JobId,
        source_id: DownloadSourceId,
    ) -> Result<Option<PeerBrowseStart>> {
        let Some(source) = self.download_source(id, source_id).await? else {
            return Ok(None);
        };
        ensure!(
            !source.low_id,
            "server LowID source has no direct address for browsing"
        );
        let endpoint: std::net::SocketAddrV4 = source.endpoint.parse()?;
        let user_hash = parse_ban_hash(source.user_hash.as_deref());
        ensure!(!source.banned, "transfer source is banned");
        self.start_peer_browse(
            endpoint,
            user_hash,
            source.connect_options,
            Ed2kFoundSource::can_dial_directly(source.low_id, source.connect_options, user_hash),
        )
        .await
        .map(Some)
    }

    pub(crate) fn browse_endpoint_allowed(
        &self,
        network: &Ed2kNetworkConfig,
        endpoint: std::net::SocketAddrV4,
        user_hash: Option<[u8; 16]>,
    ) -> bool {
        let reachability = self.ed2k_reachability.snapshot();
        endpoint.port() != 0
            && !endpoint.ip().is_unspecified()
            && !endpoint.ip().is_multicast()
            && !endpoint.ip().is_broadcast()
            && !network.ip_filter.is_filtered(*endpoint.ip())
            && user_hash != Some(network.user_hash)
            && endpoint != std::net::SocketAddrV4::new(network.bind_ip, network.listen_port)
            && !reachability.public_ip().is_some_and(|public_ip| {
                endpoint
                    == std::net::SocketAddrV4::new(
                        public_ip,
                        reachability.advertised_tcp_port(network.listen_port),
                    )
            })
    }

    pub(crate) async fn start_peer_browse(
        &self,
        endpoint: std::net::SocketAddrV4,
        user_hash: Option<[u8; 16]>,
        peer_connect_options: Option<u8>,
        direct: bool,
    ) -> Result<PeerBrowseStart> {
        let registry = self.ed2k_transfers.peer_browse_registry();
        ensure!(
            !self
                .ed2k_transfers
                .is_client_banned(Some(*endpoint.ip()), user_hash.as_ref()),
            "peer is banned"
        );
        let (network, revoke) = self
            .standalone_p2p_egress("peer browse")
            .map_err(anyhow::Error::msg)?;
        // WHY: retirement can replace the supervisor's generation while we wait.
        // Never hand the old source/route to a newly accepting supervisor.
        let runtime = self.ed2k_runtime.lock().await;
        ensure!(!revoke.is_cancelled(), "peer browse route retired");
        let can_dial = runtime.is_some()
            && direct
            && self.browse_endpoint_allowed(&network, endpoint, user_hash);
        let (start, dial) = registry.start_or_dial(user_hash, endpoint.into(), can_dial)?;
        if let Some(dial) = dial {
            let hello = self.ed2k_hello_identity(&network);
            let server_state = runtime
                .as_ref()
                .map(|runtime| Arc::clone(&runtime.server_state));
            let hello_udp_reachability = runtime.as_ref().map(|runtime| {
                self.peer_hello_udp_reachability(runtime, network.kad_bind_addr.port())
            });
            let secure_ident = Arc::clone(&network.secure_ident);
            let transfers = Arc::clone(&self.ed2k_transfers);
            let binding = EgressBinding::new(network.bind_ip, network.egress_route.clone());
            let connect_timeout = Duration::from_secs(network.ed2k.connect_timeout_secs.max(10));
            self.ed2k_download_tasks.spawn(move |shutdown| async move {
                let options = PeerBrowseDialOptions {
                    binding,
                    endpoint,
                    expected_hash: user_hash,
                    peer_connect_options,
                    hello,
                    hello_udp_reachability,
                    server_state,
                    secure_ident: &secure_ident,
                    runtime: &transfers,
                    connect_timeout,
                };
                tokio::select! {
                    biased;
                    () = revoke.cancelled() => {},
                    () = shutdown.cancelled() => {},
                    () = browse_disconnected_peer(dial, options) => {},
                }
            });
        }
        Ok(start)
    }

    pub async fn download_source_browse_page(
        &self,
        id: emulebb_metadata::JobId,
        source_id: DownloadSourceId,
        search_id: u64,
        offset: usize,
        limit: usize,
    ) -> Result<Option<PeerBrowsePage>> {
        self.filtered_download_source_browse_page(
            id,
            source_id,
            search_id,
            PeerBrowseQuery {
                offset,
                limit,
                ..Default::default()
            },
        )
        .await
    }

    pub async fn filtered_download_source_browse_page(
        &self,
        id: emulebb_metadata::JobId,
        source_id: DownloadSourceId,
        search_id: u64,
        query: PeerBrowseQuery,
    ) -> Result<Option<PeerBrowsePage>> {
        ensure!(
            (1..=200).contains(&query.limit),
            "invalid peer browse page limit"
        );
        let Some(source) = self.download_source(id, source_id).await? else {
            return Ok(None);
        };
        if source.low_id {
            return Ok(None);
        }
        let registry = self.ed2k_transfers.peer_browse_registry().clone();
        let endpoint = source.endpoint.parse()?;
        Ok(tokio::task::spawn_blocking(move || {
            registry.filtered_page_for_peer(
                parse_ban_hash(source.user_hash.as_deref()),
                endpoint,
                search_id,
                &query,
            )
        })
        .await?)
    }

    pub async fn add_download_source_friend(
        &self,
        id: emulebb_metadata::JobId,
        source_id: DownloadSourceId,
    ) -> Result<Option<Friend>> {
        let Some(source) = self.download_source(id, source_id).await? else {
            return Ok(None);
        };
        let Some(user_hash) = source.user_hash.as_deref() else {
            anyhow::bail!("transfer source does not expose a userHash");
        };
        self.add_friend(FriendCreate {
            user_hash: user_hash.to_string(),
            name: Some(source_friend_name(&source)),
            browse_key_sha256: None,
        })
        .await
        .map(Some)
    }

    pub async fn remove_download_source_friend(
        &self,
        id: emulebb_metadata::JobId,
        source_id: DownloadSourceId,
    ) -> Result<Option<Friend>> {
        let Some(source) = self.download_source(id, source_id).await? else {
            return Ok(None);
        };
        let Some(user_hash) = source.user_hash.as_deref() else {
            return Ok(None);
        };
        self.delete_friend(user_hash).await
    }

    pub async fn change_download_source_ban(
        &self,
        id: emulebb_metadata::JobId,
        source_id: DownloadSourceId,
        scope: BanScope,
        ban: bool,
    ) -> Result<Option<BanOutcome>> {
        let Some(source) = self.download_source(id, source_id).await? else {
            return Ok(None);
        };
        let (ip, user_hash) = download_source_ban_keys(&source)?;
        self.ed2k_transfers
            .change_source_ban(ip, user_hash, scope, ban)
            .await
            .map(Some)
    }

    pub async fn ban_download_source(
        &self,
        id: emulebb_metadata::JobId,
        source_id: DownloadSourceId,
    ) -> Result<Option<bool>> {
        Ok(self
            .change_download_source_ban(id, source_id, BanScope::Both, true)
            .await?
            .map(|outcome| outcome.banned))
    }

    pub async fn unban_download_source(
        &self,
        id: emulebb_metadata::JobId,
        source_id: DownloadSourceId,
    ) -> Result<Option<bool>> {
        Ok(self
            .change_download_source_ban(id, source_id, BanScope::Both, false)
            .await?
            .map(|outcome| outcome.banned))
    }

    pub async fn remove_download_source(
        &self,
        id: emulebb_metadata::JobId,
        source_id: DownloadSourceId,
    ) -> Result<Option<()>> {
        let Some(job) = self.ed2k_transfers.download_job(id).await? else {
            return Ok(None);
        };
        if job.removed_at_s.is_some() {
            return Ok(None);
        }
        let token = job.token;
        drop(job);
        if !self.ed2k_transfers.remove_source(token, source_id).await? {
            return Ok(None);
        }
        Ok(Some(()))
    }
}

fn download_source_ban_keys(
    source: &DownloadSource,
) -> Result<(Option<Ipv4Addr>, Option<[u8; 16]>)> {
    // A stored server LowID address encodes the server's client ID.
    let ip = if source.low_id {
        None
    } else {
        parse_ban_ip(&source.ip)
    };
    let hash = parse_ban_hash(source.user_hash.as_deref());
    ensure!(
        ip.is_some() || hash.is_some(),
        "download source has no peer address or user hash to ban"
    );
    Ok((ip, hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn browse_waiting_for_runtime_rejects_a_retired_route() {
        let root = unique_runtime_dir("browse-retired-route");
        let (core, _) = crate::tests::download_preparation::local_preparation_core_with_port(
            &root, [0x52; 16], None, 0,
        );
        core.connect_ed2k().await.unwrap();
        let peer = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let SocketAddr::V4(endpoint) = peer.local_addr().unwrap() else {
            unreachable!();
        };
        let runtime = core.ed2k_runtime.lock().await;
        let mut browse = std::pin::pin!(core.start_peer_browse(endpoint, None, None, true));
        assert!(futures_util::poll!(browse.as_mut()).is_pending());
        core.publish_p2p_binding(None, None, false);
        drop(runtime);
        assert!(browse.await.is_err());
        core.disconnect_ed2k().await.unwrap();
        core.drain_persistence().await.unwrap();
    }
}
