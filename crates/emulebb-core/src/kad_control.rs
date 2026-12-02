use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};

use crate::{EmulebbCore, KadNode, NetworkStatus};

impl EmulebbCore {
    pub async fn set_kad_running(&self, running: bool) {
        self.state.lock().await.kad_running = running;
        if let Some(runtime) = self.ed2k_runtime.lock().await.as_ref() {
            let mut firewall = runtime.kad_firewall.lock().await;
            runtime.dht.set_running(running);
            if !running {
                firewall.cancel_tcp_recheck();
            }
        }
    }

    pub async fn start_kad(&self) -> Result<NetworkStatus> {
        tracing::info!("Kad start requested");
        // The Kademlia network must be enabled (eMule thePrefs.GetNetworkKademlia());
        // when off, Kad is refused / not started.
        ensure!(
            self.state
                .lock()
                .await
                .settings
                .values()
                .network
                .kad_enabled,
            "Kademlia network is disabled in effective settings"
        );
        let guard = self.vpn_guard_status();
        if guard.startup_blocked {
            tracing::warn!(
                reason = %guard.startup_block_reason,
                "Kad start blocked by VPN Guard"
            );
            anyhow::bail!("blocked by VPN guard: {}", guard.startup_block_reason);
        }
        if let Some(network) = self.admitted_ed2k_network() {
            network
                .egress_route
                .interface_index(network.bind_ip, "Kad startup")?;
        } else if self.ed2k_network.is_some() {
            anyhow::bail!("P2P has no admitted local route");
        }
        self.set_kad_running(true).await;
        let status = self.kad_status(true).await;
        tracing::info!(running = status.running, "Kad start accepted");
        Ok(status)
    }

    /// Stop Kad traffic and persist its current routing state.
    pub async fn stop_kad(&self) -> Result<NetworkStatus> {
        self.set_kad_running(false).await;
        if let Some(dht) = self.ed2k_dht_node().await {
            self.persistence_owner
                .owner(&self.metadata_store, &self.state)?
                .checkpoint_kad(&dht, false)
                .await?;
        }
        Ok(self.kad_status(false).await)
    }

    pub async fn bootstrap_kad(&self, address: &str, port: u16) -> Result<NetworkStatus> {
        ensure!(!address.trim().is_empty(), "address must not be empty");
        ensure!(port != 0, "port must be between 1 and 65535");
        self.start_kad().await?;
        let dht = self
            .ed2k_dht_node()
            .await
            .context("Kad network runtime is not running")?;
        let endpoint = tokio::net::lookup_host((address.trim(), port))
            .await?
            .find_map(|endpoint| match endpoint {
                std::net::SocketAddr::V4(endpoint) => Some(endpoint),
                std::net::SocketAddr::V6(_) => None,
            })
            .context("Kad bootstrap address has no IPv4 endpoint")?;
        dht.bootstrap_from_endpoint(endpoint).await?;
        Ok(self.kad_status(true).await)
    }

    pub async fn kad_nodes(&self) -> Result<Vec<KadNode>> {
        self.persistence_owner.check_coherent_state()?;
        let Some(dht) = self.ed2k_dht_node().await else {
            self.persistence_owner.check_coherent_state()?;
            return Ok(Vec::new());
        };
        let contacts = dht.routing_contacts_snapshot().await;
        self.persistence_owner.check_coherent_state()?;
        Ok(contacts
            .into_iter()
            .map(|contact| {
                let resolution = self.host_name_resolution_for_ip(contact.ip);
                KadNode {
                    node_id: contact.node_id,
                    ip: contact.ip.to_string(),
                    host_name: resolution.host_name,
                    host_name_status: resolution.host_name_status,
                    host_name_resolved_at: resolution.host_name_resolved_at,
                    host_name_error: resolution.host_name_error,
                    udp_port: contact.udp_port,
                    tcp_port: contact.tcp_port,
                    kad_version: contact.kad_version,
                    verified: contact.verified,
                    contact_type: contact.contact_type.to_string(),
                    probe_type: contact.probe_type,
                    udp_key_known: contact.udp_key_known,
                    hello_source_udp_port: contact.hello_source_udp_port,
                    udp_firewalled: contact.udp_firewalled,
                    tcp_firewalled: contact.tcp_firewalled,
                    received_hello_packet: contact.received_hello_packet,
                    bootstrap: contact.bootstrap,
                    created_at: DateTime::<Utc>::from(contact.created_at),
                    last_seen: DateTime::<Utc>::from(contact.last_seen),
                }
            })
            .collect())
    }
}
