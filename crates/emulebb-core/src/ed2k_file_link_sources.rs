//! Resolve retained file-link sources on the same route as peer traffic.
use std::{io::ErrorKind, net::Ipv4Addr, time::Duration};

use anyhow::Result;
use emulebb_ed2k::{
    bound_dns::{BoundDnsHandle, resolve_ipv4_endpoint},
    networking::{EgressBinding, EgressRoute},
};
use emulebb_metadata::{JobToken, MetadataDownloadHostnameHint};
use futures_util::stream::{FuturesUnordered, StreamExt};

use crate::{Ed2kNetworkConfig, EmulebbCore, OwnSourceIdentity};

const HOSTNAME_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

impl EmulebbCore {
    pub(super) fn own_ed2k_source_identity(
        &self,
        network: &Ed2kNetworkConfig,
    ) -> OwnSourceIdentity {
        let reachability = self.ed2k_reachability.snapshot();
        let mut endpoints = vec![(network.bind_ip, network.listen_port)];
        if let Some(ip) = reachability.public_ip() {
            endpoints.push((ip, reachability.advertised_tcp_port(network.listen_port)));
        }
        OwnSourceIdentity {
            user_hash: network.user_hash,
            endpoints,
        }
    }

    pub(super) async fn resolve_download_hostname_hints(
        &self,
        network: &Ed2kNetworkConfig,
        token: JobToken,
    ) -> Result<()> {
        let hints = self
            .ed2k_transfers
            .download_hostname_hints_after(token, None)
            .await?;
        if hints.is_empty() {
            return Ok(());
        }
        let Ok((admitted, cancel)) = self.standalone_p2p_egress("eD2K file-link source DNS") else {
            return Ok(());
        };
        let dns = admitted.ed2k.dns.as_ref();
        if admitted.bind_ip != network.bind_ip
            || admitted.egress_route != network.egress_route
            || (admitted.egress_route != EgressRoute::DirectSystemRoute
                && !dns.is_some_and(BoundDnsHandle::can_resolve_hostnames))
        {
            return Ok(());
        }

        let binding = EgressBinding::new(admitted.bind_ip, admitted.egress_route.clone());
        let binding = &binding;
        let mut lookups: FuturesUnordered<_> = hints
            .iter()
            .map(|hint| async move {
                let result = tokio::time::timeout(
                    HOSTNAME_LOOKUP_TIMEOUT,
                    resolve_ipv4_endpoint(binding, dns, &hint.hostname, hint.tcp_port.get()),
                )
                .await;
                (hint, result)
            })
            .collect();

        while let Some((hint, resolved)) = tokio::select! {
            biased;
            () = cancel.cancelled() => None,
            result = lookups.next() => result,
        } {
            let ip = match resolved {
                Ok(Ok(endpoint)) => {
                    self.accepted_file_link_source_ip(&admitted, hint, *endpoint.ip())
                }
                // A revoked or missing selected interface did not perform a usable lookup.
                Ok(Err(error))
                    if matches!(
                        error.kind(),
                        ErrorKind::Interrupted | ErrorKind::PermissionDenied
                    ) =>
                {
                    continue;
                }
                // Completed failed lookups are one-shot, as in the stock and aMule queues.
                _ => None,
            };
            self.ed2k_transfers
                .consume_download_hostname_hint(token, hint.clone(), ip, cancel.clone())
                .await?;
        }
        Ok(())
    }

    fn accepted_file_link_source_ip(
        &self,
        network: &Ed2kNetworkConfig,
        hint: &MetadataDownloadHostnameHint,
        ip: Ipv4Addr,
    ) -> Option<Ipv4Addr> {
        if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
            return None;
        }
        let hash = hint.user_hash.as_ref();
        let own = self.own_ed2k_source_identity(network);
        let bans = self.ed2k_transfers.ban_store();
        (!own.matches_endpoint(ip, hint.tcp_port.get(), hash)
            && !network.ip_filter.is_filtered(ip)
            && !bans.is_banned(Some(ip), hash))
        .then_some(ip)
    }
}
