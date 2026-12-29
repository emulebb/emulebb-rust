//! Translate wire observations once for both individual and batched writes.
use super::{Ed2kFoundSource, Ed2kHash, Ed2kTransferRuntime, JobToken};
use anyhow::{Result, ensure};
use emulebb_metadata::{
    DownloadDiscoverySource, MetadataDiscoveredSource, MetadataDownloadPeerDelta,
    MetadataDownloadSourceRoute, MetadataTransferSource,
};
use std::net::SocketAddr;
use tokio_util::sync::CancellationToken;

enum Discovery {
    Endpoint(MetadataDiscoveredSource),
    KadLowId([u8; 16]),
}

fn observation(
    source: &Ed2kFoundSource,
    discovery_source: Option<DownloadDiscoverySource>,
) -> Option<Discovery> {
    if source.tcp_port == 0 {
        return None;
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
            {
                return source
                    .user_hash
                    .filter(emulebb_metadata::has_usable_peer_user_hash)
                    .map(Discovery::KadLowId);
            }
            return None;
        };
        if source.client_id == 0 || source.client_id >= 0x0100_0000 {
            return None;
        }
        Some(MetadataDownloadSourceRoute::ServerLowId {
            client_id: source.client_id,
            server,
        })
    } else {
        if !source.is_direct_dialable() || source.ip.is_unspecified() {
            return None;
        }
        server.map(MetadataDownloadSourceRoute::DirectWithServer)
    };
    Some(Discovery::Endpoint(MetadataDiscoveredSource {
        source: MetadataTransferSource {
            ip: source.ip.to_string(),
            tcp_port: source.tcp_port,
            user_hash: source.user_hash.map(hex::encode),
            connect_options: source.obfuscation_options,
            file_comment: String::new(),
            file_rating: 0,
        },
        route,
        discovery_source,
    }))
}

impl Ed2kTransferRuntime {
    /// Retain discovery separately from permission to dial or retry.
    pub async fn remember_discovered_source(
        &self,
        token: JobToken,
        source: &Ed2kFoundSource,
        discovery_source: Option<DownloadDiscoverySource>,
    ) -> Result<()> {
        match observation(source, discovery_source) {
            None => {}
            Some(Discovery::KadLowId(user_hash)) => {
                self.remember_kad_identity(token, source, user_hash, None)
                    .await?;
            }
            Some(Discovery::Endpoint(row)) => {
                self.apply_peer_delta(
                    token,
                    MetadataDownloadPeerDelta::DiscoveredSource {
                        source: row.source,
                        route: row.route,
                        discovery_source: row.discovery_source,
                    },
                )
                .await?;
            }
        }
        Ok(())
    }

    /// Store one job in arrival order. False means stop applying this result
    /// (retired token or cancelled request). A committed prefix stays durable.
    pub async fn remember_discovered_sources(
        &self,
        token: JobToken,
        file_hash: Ed2kHash,
        sources: &[Ed2kFoundSource],
        origin: impl Fn(&Ed2kFoundSource) -> Option<DownloadDiscoverySource>,
        cancel: &CancellationToken,
    ) -> Result<bool> {
        for (index, chunk) in sources
            .chunks(MetadataDiscoveredSource::MAX_ROWS)
            .enumerate()
        {
            if index != 0 {
                // The previous receipt has released both job locks. Yield before
                // another admission so lifecycle/control writers can take a turn.
                tokio::task::yield_now().await;
            }
            if cancel.is_cancelled() {
                return Ok(false);
            }
            let mut rows = Vec::with_capacity(chunk.len());
            for source in chunk {
                ensure!(
                    source.file_hash == file_hash,
                    "discovery batch file mismatch"
                );
                match observation(source, origin(source)) {
                    None => {}
                    Some(Discovery::Endpoint(row)) => rows.push(row),
                    Some(Discovery::KadLowId(user_hash)) => {
                        // Kad relay publication has its own receipt and identity
                        // cap. Preserve ordering on both sides of that write.
                        if !self
                            .commit_discovery(token, file_hash, std::mem::take(&mut rows), cancel)
                            .await?
                        {
                            return Ok(false);
                        }
                        self.remember_kad_identity(token, source, user_hash, Some(cancel))
                            .await?;
                    }
                }
            }
            if !self
                .commit_discovery(token, file_hash, rows, cancel)
                .await?
            {
                return Ok(false);
            }
        }
        Ok(!cancel.is_cancelled())
    }

    async fn commit_discovery(
        &self,
        token: JobToken,
        file_hash: Ed2kHash,
        sources: Vec<MetadataDiscoveredSource>,
        cancel: &CancellationToken,
    ) -> Result<bool> {
        if sources.is_empty() {
            return Ok(!cancel.is_cancelled());
        }
        self.apply_peer_delta_checked(
            token,
            MetadataDownloadPeerDelta::DiscoveryBatch {
                file_hash: file_hash.0,
                sources,
            },
            Some(cancel),
            None,
        )
        .await
    }

    async fn remember_kad_identity(
        &self,
        token: JobToken,
        source: &Ed2kFoundSource,
        user_hash: [u8; 16],
        cancel: Option<&CancellationToken>,
    ) -> Result<()> {
        let limit = self
            .download_coordinator
            .lock()
            .config()
            .max_source_per_file_soft();
        // Zero disables scheduling limits, not the bound on remembered callback identities.
        let limit = match limit {
            0 => super::super::download_coordinator::MAX_SOURCES_FILE_SOFT,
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
            cancel,
            Some(&self.kad_discovery(token, source)),
        )
        .await?;
        Ok(())
    }
}
