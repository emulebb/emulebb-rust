use super::*;

impl EmulebbCore {
    pub async fn server(&self, endpoint: &str) -> Option<ServerInfo> {
        let mut server = self.server_directory_entry(endpoint).await?;
        let connection = self.ed2k_server_connection_view().await;
        crate::views::apply_server_connection_flags(
            &mut server,
            connection.0.as_deref(),
            connection.1.as_deref(),
        );
        if server.current {
            crate::views::apply_server_live_details(&mut server, &connection.2);
        }
        self.apply_hostname_to_server(&mut server);
        Some(server)
    }

    // Sparse events must merge with the saved row, without projecting a live
    // connection or a hostname lookup back into the persistent directory.
    async fn server_directory_entry(&self, endpoint: &str) -> Option<ServerInfo> {
        let (address, port) = parse_server_endpoint(endpoint).ok()?;
        let state = self.state.lock().await;
        // Common feedback reads clone one row, never the whole directory.
        let cached = state.servers.get(endpoint).or_else(|| {
            state
                .servers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(endpoint))
                .map(|(_, row)| row)
        });
        let mut server = if let Some(cached) = cached {
            cached.clone()
        } else {
            let network = self.ed2k_network.as_ref()?;
            let entry = network
                .ed2k
                .server_entries
                .iter()
                .find(|entry| entry.port == port && entry.host.eq_ignore_ascii_case(&address));
            if let Some(entry) = entry {
                crate::views::configured_server_info(entry)
            } else {
                let configured = network
                    .ed2k
                    .server_endpoints
                    .iter()
                    .find(|configured| configured.eq_ignore_ascii_case(endpoint))?;
                let (address, port) = parse_server_endpoint(configured).ok()?;
                server_info_from_parts(&address, port, None, None, true, None, None)
            }
        };
        server.enabled = !state.disabled_servers.contains(&server.endpoint);
        let update = state.server_control_overrides.get(&server.endpoint);
        crate::views::apply_server_update(&mut server, update);
        Some(server)
    }

    /// Merge servers discovered from an `OP_SERVERLIST` reply into the server
    /// store (eMule `CServerSocket::ProcessPacket` OP_SERVERLIST -> AddServer).
    /// New `(ip, port)` servers are added at low priority; existing ones (by
    /// endpoint, including config + dynamic + disabled) are skipped. A
    /// previously dead-dropped server is NOT silently re-added: it stays in
    /// `disabled_servers` so we do not re-add what we just dropped.
    pub(crate) async fn merge_discovered_ed2k_servers(&self, servers: Vec<(Ipv4Addr, u16)>) {
        let _server_mutation = self.server_mutation_gate.lock().await;
        if servers.is_empty() {
            return;
        }
        // eMule `CServerSocket::ProcessPacket` OP_SERVERLIST adds advertised
        // servers only when `thePrefs.GetAddServersFromServer()` is set. The
        // daemon-resolved eD2K runtime config is the sole owner of that policy.
        if !self
            .ed2k_network
            .as_ref()
            .is_some_and(|network| network.ed2k.add_servers_from_server)
        {
            return;
        }
        let mut added = 0usize;
        for (ip, port) in servers {
            if port == 0 {
                continue;
            }
            let endpoint = format!("{ip}:{port}");
            let disabled = self.state.lock().await.disabled_servers.contains(&endpoint);
            if disabled || self.server_directory_entry(&endpoint).await.is_some() {
                continue;
            }
            let mut server =
                server_info_from_parts(&ip.to_string(), port, None, None, false, None, None);
            server.priority = "low".to_string();
            if profile_state::persist_server(&self.metadata_store, &server, true).is_err() {
                continue;
            }
            let mut state = self.state.lock().await;
            state.disabled_servers.remove(&endpoint);
            state.servers.insert(endpoint, server);
            drop(state);
            added += 1;
        }
        if added > 0 {
            tracing::info!("added {added} ED2K server(s) discovered via OP_SERVERLIST");
            self.refresh_ed2k_server_connect_plan().await;
        }
    }

    // TCP and both UDP polling paths identify the configured server. A
    // resolved socket may belong to several records and cannot pick an owner.
    async fn server_for_feedback(&self, endpoint: &str) -> Option<ServerInfo> {
        let server = self.server_directory_entry(endpoint).await?;
        // A removed startup endpoint must not be recreated by delayed feedback.
        (server.enabled
            || self
                .state
                .lock()
                .await
                .servers
                .contains_key(&server.endpoint))
        .then_some(server)
    }

    /// Apply classified failure policy before touching durable server health.
    /// Unlike stock eMule's broad Winsock error bucket, local/VPN, timeout,
    /// protocol, and established-session failures remain eligible for retry.
    pub(crate) async fn note_ed2k_server_connection_failed(
        &self,
        endpoint: &str,
        failure: &emulebb_ed2k::ed2k_server::Ed2kServerFailure,
        dead_server_retries: u32,
    ) {
        if !failure.counts_toward_dead_server() {
            tracing::debug!(
                endpoint,
                phase = failure.phase.as_str(),
                reason = failure.reason.as_str(),
                action = "ignored",
                detail = %failure.detail,
                "ignored ED2K server failure for dead-server accounting"
            );
            return;
        }
        tracing::debug!(
            endpoint,
            phase = failure.phase.as_str(),
            reason = failure.reason.as_str(),
            action = "account",
            detail = %failure.detail,
            "accounting ED2K server failure"
        );
        self.note_ed2k_server_connect_failed(endpoint, dead_server_retries)
            .await;
    }

    /// Increment a confirmed-refusal count and drop a non-static dead server at
    /// the configured threshold. Static servers are retained.
    pub(crate) async fn note_ed2k_server_connect_failed(
        &self,
        endpoint: &str,
        dead_server_retries: u32,
    ) {
        let _server_mutation = self.server_mutation_gate.lock().await;
        let Some(mut server_info) = self.server_for_feedback(endpoint).await else {
            tracing::debug!(
                endpoint,
                action = "unknown_endpoint",
                "ED2K server failure ignored"
            );
            return;
        };
        let stored_endpoint = server_info.endpoint.clone();
        let threshold = dead_server_retries.max(1);
        let (fail_count, reached) = {
            let mut state = self.state.lock().await;
            let count = state
                .server_fail_counts
                .entry(stored_endpoint.clone())
                .or_insert(0);
            *count += 1;
            let fail_count = *count;
            // Reflect the live fail-count in the dynamic store / REST view.
            if let Some(server) = state.servers.get_mut(&stored_endpoint) {
                server.failed_count = fail_count;
            }
            (fail_count, fail_count >= threshold)
        };
        if reached && !server_info.static_server {
            // eMule drops a dead non-static server from the active list. Keep
            // the row visible as disabled so operators can inspect or re-enable it.
            server_info.failed_count = fail_count;
            server_info.enabled = false;
            let _ = profile_state::persist_server(&self.metadata_store, &server_info, false);
            let mut state = self.state.lock().await;
            state.servers.insert(stored_endpoint.clone(), server_info);
            state.server_control_overrides.remove(&stored_endpoint);
            state.server_fail_counts.remove(&stored_endpoint);
            state.disabled_servers.insert(stored_endpoint.clone());
            drop(state);
            tracing::info!(
                endpoint = %stored_endpoint,
                action = "disabled",
                fail_count,
                threshold,
                "dropped dead ED2K server"
            );
            self.refresh_ed2k_server_connect_plan().await;
        } else {
            tracing::debug!(
                endpoint = %stored_endpoint,
                action = if server_info.static_server { "counted_static" } else { "incremented" },
                fail_count,
                threshold,
                static_server = server_info.static_server,
                "recorded ED2K server refusal"
            );
        }
    }

    /// Clear a server's failure count after a successful connect (eMule resets the
    /// count on a successful response/connect).
    pub(crate) async fn note_ed2k_server_connect_succeeded(
        &self,
        endpoint: &str,
        obfuscation_tcp_port: Option<u16>,
    ) {
        let _server_mutation = self.server_mutation_gate.lock().await;
        let Some(mut server) = self.server_for_feedback(endpoint).await else {
            return;
        };
        let stored_endpoint = server.endpoint.clone();
        {
            let mut state = self.state.lock().await;
            state.server_fail_counts.remove(&stored_endpoint);
            if let Some(server) = state.servers.get_mut(&stored_endpoint) {
                server.failed_count = 0;
                if server.obfuscation_tcp_port == obfuscation_tcp_port {
                    return;
                }
            }
        }
        let Some(port) = obfuscation_tcp_port else {
            return;
        };
        server.failed_count = 0;
        self.persist_server_tcp_listener(server, port).await;
    }

    /// An IDCHANGE hint fills a missing listener only. Recheck the directory
    /// under the mutation gate because a verified login may have updated it
    /// since the plaintext session was started.
    pub(crate) async fn note_ed2k_server_tcp_listener(&self, endpoint: &str, port: u16) {
        let _server_mutation = self.server_mutation_gate.lock().await;
        let Some(server) = self.server_for_feedback(endpoint).await else {
            return;
        };
        if port != 0 && server.obfuscation_tcp_port.unwrap_or_default() == 0 {
            self.persist_server_tcp_listener(server, port).await;
        }
    }

    async fn persist_server_tcp_listener(&self, mut server: ServerInfo, port: u16) {
        let stored_endpoint = server.endpoint.clone();
        server.obfuscation_tcp_port = Some(port);
        if let Err(error) =
            profile_state::persist_server(&self.metadata_store, &server, server.enabled)
        {
            tracing::warn!(
                "failed to persist ED2K server TCP obfuscation port for {stored_endpoint}: {error}"
            );
            return;
        }
        self.state
            .lock()
            .await
            .servers
            .insert(stored_endpoint, server);
        self.refresh_ed2k_server_connect_plan().await;
    }

    pub(crate) async fn note_ed2k_server_metadata(
        &self,
        endpoint: &str,
        name: Option<String>,
        description: Option<String>,
        dynamic_host: Option<String>,
        version: Option<String>,
        auxiliary_ports: Vec<u16>,
    ) -> Option<String> {
        let _server_mutation = self.server_mutation_gate.lock().await;
        let mut server = self.server_for_feedback(endpoint).await?;
        let stored_endpoint = server.endpoint.clone();
        if let Some(name) = name {
            server.name = name;
        }
        if let Some(description) = description {
            server.description = description;
        }
        if let Some(dynamic_host) = dynamic_host {
            server.dyn_ip = dynamic_host;
        }
        if let Some(version) = version {
            server.version = version;
        }
        if !auxiliary_ports.is_empty() {
            server.auxiliary_ports = auxiliary_ports;
        }
        if let Err(error) =
            profile_state::persist_server(&self.metadata_store, &server, server.enabled)
        {
            tracing::warn!(
                "failed to persist ED2K server UDP description for {stored_endpoint}: {error}"
            );
            return None;
        }
        self.state
            .lock()
            .await
            .servers
            .insert(stored_endpoint.clone(), server);
        self.refresh_ed2k_server_connect_plan().await;
        Some(stored_endpoint)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "flat challenge-validated server status event"
    )]
    pub(crate) async fn note_ed2k_server_status(
        &self,
        endpoint: &str,
        users: u32,
        files: u32,
        max_users: u32,
        low_id_users: u32,
        ping_ms: u32,
        soft_files: u32,
        hard_files: u32,
        udp_flags: u32,
        udp_key: u32,
        udp_key_ip: u32,
        obfuscation_port_tcp: Option<u16>,
        obfuscation_port_udp: u16,
    ) -> Option<String> {
        let _server_mutation = self.server_mutation_gate.lock().await;
        let mut server = self.server_for_feedback(endpoint).await?;
        let stored_endpoint = server.endpoint.clone();
        server.users = u64::from(users);
        server.files = u64::from(files);
        server.max_users = u64::from(max_users);
        server.low_id_users = u64::from(low_id_users);
        server.ping = ping_ms;
        server.soft_files = u64::from(soft_files);
        server.hard_files = u64::from(hard_files);
        server.udp_flags = (udp_flags != 0).then_some(udp_flags);
        server.udp_key = (udp_key != 0).then_some(udp_key);
        server.udp_key_ip = (udp_key_ip != 0).then_some(udp_key_ip);
        if let Some(port) = obfuscation_port_tcp {
            server.obfuscation_tcp_port = (port != 0).then_some(port);
        }
        server.obfuscation_udp_port = (obfuscation_port_udp != 0).then_some(obfuscation_port_udp);
        if let Err(error) =
            profile_state::persist_server(&self.metadata_store, &server, server.enabled)
        {
            tracing::warn!(
                "failed to persist ED2K server UDP status for {stored_endpoint}: {error}"
            );
            return None;
        }
        self.state
            .lock()
            .await
            .servers
            .insert(stored_endpoint.clone(), server);
        self.refresh_ed2k_server_connect_plan().await;
        Some(stored_endpoint)
    }

    /// Endpoints whose consecutive-failure count is at or over the dead-server
    /// retry threshold, so a UDP source/keyword walk can skip them exactly like
    /// eMule (`GetFailedCount() >= GetDeadServerRetries()`, DownloadQueue.cpp:1798
    /// / ServerList.cpp:265). Non-static servers are dropped from the list on
    /// reaching the threshold, so in practice this surfaces static servers that
    /// keep accumulating failures. Endpoints that do not parse as `ip:port` are
    /// skipped (the walk matches configured entries by resolved address:port).
    pub(crate) async fn ed2k_dead_server_endpoints(
        &self,
        dead_server_retries: u32,
    ) -> Vec<SocketAddr> {
        let threshold = dead_server_retries.max(1);
        let state = self.state.lock().await;
        state
            .server_fail_counts
            .iter()
            .filter(|(_, count)| **count >= threshold)
            .filter_map(|(endpoint, _)| endpoint.parse::<SocketAddr>().ok())
            .collect()
    }
}
