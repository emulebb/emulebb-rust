use super::*;

use emulebb_ed2k::{
    ed2k_tcp::{PeerBrowseDialOptions, PeerBrowsePage, PeerBrowseStart, browse_disconnected_peer},
    networking::EgressBinding,
};

impl EmulebbCore {
    pub async fn browse_download_source(
        &self,
        id: emulebb_metadata::JobId,
        client_id: &str,
    ) -> Result<Option<PeerBrowseStart>> {
        let Some(source) = self.download_source(id, client_id).await? else {
            return Ok(None);
        };
        let endpoint: std::net::SocketAddrV4 = source.endpoint.parse()?;
        let user_hash = parse_ban_hash(source.user_hash.as_deref());
        let registry = self.ed2k_transfers.peer_browse_registry();
        ensure!(!source.banned, "transfer source is banned");
        let network = self.ed2k_network.as_ref().filter(|network| {
            let reachability = self.ed2k_reachability.snapshot();
            !self.vpn_guard_status().startup_blocked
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
        });
        // Keep the runtime generation live until the supervisor admits the
        // job-independent browse task. It then owns cancellation on disconnect.
        let runtime = self.ed2k_runtime.lock().await;
        let can_dial = network.is_some()
            && runtime.is_some()
            && Ed2kFoundSource::can_dial_directly(source.low_id, source.connect_options, user_hash)
            && endpoint.port() != 0
            && !endpoint.ip().is_unspecified()
            && !endpoint.ip().is_multicast()
            && !endpoint.ip().is_broadcast();
        let (start, dial) = registry.start_or_dial(user_hash, endpoint.into(), can_dial)?;
        if let Some(dial) = dial {
            let network = network.expect("direct browse requires the network configuration");
            let hello = self.ed2k_hello_identity(network);
            let secure_ident = Arc::clone(&network.secure_ident);
            let transfers = Arc::clone(&self.ed2k_transfers);
            let binding = EgressBinding::new(network.bind_ip, network.egress_route.clone());
            let connect_timeout = Duration::from_secs(network.ed2k.connect_timeout_secs.max(10));
            let peer_connect_options = source.connect_options;
            self.ed2k_download_tasks.spawn(move |shutdown| async move {
                let options = PeerBrowseDialOptions {
                    binding,
                    endpoint,
                    expected_hash: user_hash,
                    peer_connect_options,
                    hello,
                    secure_ident: &secure_ident,
                    runtime: &transfers,
                    connect_timeout,
                };
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => {},
                    () = browse_disconnected_peer(dial, options) => {},
                }
            });
        }
        Ok(Some(start))
    }

    pub async fn download_source_browse_page(
        &self,
        id: emulebb_metadata::JobId,
        client_id: &str,
        search_id: u64,
        offset: usize,
        limit: usize,
    ) -> Result<Option<PeerBrowsePage>> {
        ensure!((1..=200).contains(&limit), "invalid peer browse page limit");
        let Some(source) = self.download_source(id, client_id).await? else {
            return Ok(None);
        };
        Ok(self.ed2k_transfers.peer_browse_registry().page_for_peer(
            parse_ban_hash(source.user_hash.as_deref()),
            source.endpoint.parse()?,
            search_id,
            offset,
            limit,
        ))
    }

    pub async fn add_download_source_friend(
        &self,
        id: emulebb_metadata::JobId,
        client_id: &str,
    ) -> Result<Option<Friend>> {
        let Some(source) = self.download_source(id, client_id).await? else {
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
        client_id: &str,
    ) -> Result<Option<Friend>> {
        let Some(source) = self.download_source(id, client_id).await? else {
            return Ok(None);
        };
        let Some(user_hash) = source.user_hash.as_deref() else {
            return Ok(None);
        };
        self.delete_friend(user_hash).await
    }

    pub async fn ban_download_source(
        &self,
        id: emulebb_metadata::JobId,
        client_id: &str,
    ) -> Result<Option<bool>> {
        let Some(source) = self.download_source(id, client_id).await? else {
            return Ok(None);
        };
        // Back the manual source ban with the enforced ban store (IP + user
        // hash, 4h TTL) so the source is rejected on the next connect / source
        // add (eMule CUpDownClient::Ban).
        self.ed2k_transfers.ban_client(
            parse_ban_ip(&source.ip),
            parse_ban_hash(source.user_hash.as_deref()),
        );
        Ok(Some(true))
    }

    pub async fn unban_download_source(
        &self,
        id: emulebb_metadata::JobId,
        client_id: &str,
    ) -> Result<Option<bool>> {
        let Some(source) = self.download_source(id, client_id).await? else {
            return Ok(None);
        };
        let user_hash = parse_ban_hash(source.user_hash.as_deref());
        self.ed2k_transfers
            .ban_store()
            .unban(parse_ban_ip(&source.ip), user_hash.as_ref());
        Ok(Some(false))
    }

    pub async fn remove_download_source(
        &self,
        id: emulebb_metadata::JobId,
        client_id: &str,
    ) -> Result<Option<()>> {
        validate_source_client_id(client_id)?;
        let Some(job) = self.ed2k_transfers.download_job(id).await? else {
            return Ok(None);
        };
        if job.removed_at_s.is_some() {
            return Ok(None);
        }
        let token = job.token;
        drop(job);
        if !self.ed2k_transfers.remove_source(token, client_id).await? {
            return Ok(None);
        }
        Ok(Some(()))
    }
}
