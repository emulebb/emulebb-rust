//! Pure REST response/view builders.
//!
//! These free functions translate `emulebb-core` domain values into the exact
//! JSON shapes the eMuleBB REST contract publishes. They were extracted verbatim
//! from `lib.rs` during the maintainability restructuring; behavior is unchanged.

use anyhow::Result;
use emulebb_core::ed2k_file_extension;
use emulebb_core::{
    AppInfo, AppLifecycle, BUILD_ARCHITECTURE, BUILD_CHANNEL, BUILD_FLAVOR, BUILD_SOURCE_REVISION,
    EmulebbCore, KadFirewallVerdict, NatStatusSnapshot, NetworkBindingStatus, NetworkDiagnostics,
    NetworkStatus, Search, SearchSpec, ServerInfo, Status, TransferStats, TransferThroughputStats,
    UploadPolicyMetrics, VpnGuardProbeStatus, VpnGuardStatus,
};
use serde_json::{Value, json};

use crate::RestState;

pub(crate) const CONTRACT_VERSION: &str = "2.0.0";

pub(crate) fn lifecycle_response(lifecycle: &AppLifecycle) -> Value {
    let shutdown = lifecycle.state == "shuttingdown" || lifecycle.state == "done";
    json!({
        "state": lifecycle.state,
        "startupComplete": lifecycle.state == "running",
        "coreReady": lifecycle.state == "running",
        "sharedFilesReady": lifecycle.state == "running",
        "acceptingRest": !shutdown,
        "acceptingMutations": lifecycle.state == "running",
        "shutdownInProgress": shutdown
    })
}

pub(crate) fn app_info_response(app: AppInfo) -> Value {
    let capabilities = app
        .capabilities
        .into_iter()
        .map(|capability| (capability, Value::Bool(true)))
        .collect::<serde_json::Map<_, _>>();
    json!({
        "name": app.name,
        "version": app.version,
        "apiVersion": app.api_version,
        // Match the eMuleBB master app metadata: build flavor + platform token.
        "build": BUILD_FLAVOR,
        "platform": BUILD_ARCHITECTURE,
        "channel": BUILD_CHANNEL,
        "sourceRevision": BUILD_SOURCE_REVISION,
        "lifecycle": lifecycle_response(&app.lifecycle),
        "capabilities": capabilities
    })
}

pub(crate) fn capabilities_response(app: AppInfo) -> Value {
    json!({
        "contractVersion": CONTRACT_VERSION,
        "apiVersion": app.api_version,
        "capabilities": app.capabilities
    })
}

pub(crate) fn stats_response(
    status: &Status,
    transfers: &TransferStats,
    upload_policy: &UploadPolicyMetrics,
    throughput: &TransferThroughputStats,
    scan: &emulebb_core::LibraryScan,
) -> Value {
    let ed2k_connected = status.ed2k.connected;
    let kad_connected = status.kad.connected;
    let ed2k_high_id = ed2k_connected && status.ed2k.firewalled == Some(false);
    let shared_hashing_count = scan.hashing_count;
    let shared_hashing_active = shared_hashing_count > 0;
    let shared_files_complete =
        !shared_hashing_active && !scan.reload_progress.running && !scan.reload_progress.pending;
    json!({
        "connected": ed2k_connected || kad_connected,
        "downloadSpeedKiBps": throughput.download_rate_bytes_per_sec as f64 / 1024.0,
        "uploadSpeedKiBps": upload_policy.upload_rate_bytes_per_sec as f64 / 1024.0,
        "sessionDownloadedBytes": throughput.session_downloaded_bytes,
        "sessionUploadedBytes": throughput.session_uploaded_bytes,
        "downloadResources": transfers.resources,
        "activeUploads": upload_policy.active_sessions,
        "waitingUploads": upload_policy.waiting_sessions,
        "uploadBaseSlots": upload_policy.base_slots,
        "uploadElasticSlots": upload_policy.elastic_slots,
        "uploadEffectiveSlotCap": upload_policy.active_slots,
        "uploadLimitBytesPerSec": upload_policy.upload_limit_bytes_per_sec,
        "uploadElasticUnderfillBytesPerSec": upload_policy.elastic_underfill_bytes_per_sec,
        "uploadElasticUnderfill": upload_policy.elastic_underfill,
        "uploadUnderfillSinceMs": upload_policy.underfill_since_ms,
        "downloadCount": transfers.total,
        "sharedHashingActive": shared_hashing_active,
        "sharedHashingCount": shared_hashing_count,
        "sharedFilesReady": status.lifecycle.state == "running",
        "sharedFilesComplete": shared_files_complete,
        "ed2kConnected": ed2k_connected,
        "ed2kHighId": ed2k_high_id,
        "kadRunning": status.kad.running,
        "kadConnected": kad_connected,
        "kadFirewallState": KadFirewallVerdict::from_firewalled(status.kad.firewalled)
    })
}

pub(crate) async fn status_response(state: &RestState) -> Result<Value> {
    let status = state.core.status().await;
    let transfers = state.core.transfer_stats().await?;
    let guard = state.core.vpn_guard_status();
    let network = network_document_for(&state.core, &guard).await;
    let upload_policy = state.core.upload_policy_metrics().await;
    let throughput = state.core.transfer_throughput_stats();
    let scan = state.core.library_scan();
    let shared_hashing_count = scan.hashing_count;
    let shared_file_count = state.core.shared_catalog_count().await;
    let download_file_count = transfers.total;
    let stats = stats_response(&status, &transfers, &upload_policy, &throughput, &scan);
    drop(transfers);
    let runtime_diagnostics = runtime_diagnostics_response_with(
        state,
        shared_file_count,
        download_file_count,
        shared_hashing_count,
        scan.reload_progress,
        &upload_policy,
        guard.startup_blocked,
    )
    .await;
    Ok(json!({
        "lifecycle": lifecycle_response(&status.lifecycle),
        "stats": stats,
        "servers": server_status_response(state).await?,
        "kad": kad_response(&status.kad, &network, guard.startup_blocked),
        "network": network,
        "runtimeDiagnostics": runtime_diagnostics
    }))
}

pub(crate) async fn runtime_diagnostics_response(state: &RestState) -> Result<Value> {
    let download_file_count = state.core.transfer_stats().await?.total;
    let upload_policy = state.core.upload_policy_metrics().await;
    let scan = state.core.library_scan();
    let shared_file_count = state.core.shared_catalog_count().await;
    Ok(runtime_diagnostics_response_with(
        state,
        shared_file_count,
        download_file_count,
        scan.hashing_count,
        scan.reload_progress,
        &upload_policy,
        state.core.vpn_guard_status().startup_blocked,
    )
    .await)
}

async fn runtime_diagnostics_response_with(
    state: &RestState,
    shared_file_count: usize,
    download_file_count: usize,
    shared_hashing_count: i64,
    shared_directory_reload_progress: impl serde::Serialize,
    upload_policy: &UploadPolicyMetrics,
    p2p_egress_blocked: bool,
) -> Value {
    let process_resources = state.process_resources.snapshot().await;
    let writer = state.core.diagnostic_writer_health();
    let output_blocked = writer.storage_authority_faulted
        || writer.writer_io_faulted
        || writer.storage_block_reason.is_some();
    json!({
        "processId": std::process::id(),
        "processResources": process_resources,
        "knownFileCount": shared_file_count,
        "sharedFileCount": shared_file_count,
        "sharedHashingCount": shared_hashing_count,
        "sharedDirectoryReloadProgress": shared_directory_reload_progress,
        "p2pEgressBlocked": p2p_egress_blocked,
        "downloadsWaitingForStorage": state.core.download_storage_wait_count(),
        "diagnosticOutputBlocked": output_blocked,
        "persistence": state.core.persistence_diagnostics(),
        "diagnosticWriter": writer,
        "ed2kPublish": state.core.ed2k_publish_diagnostics(),
        "kadPublish": state.core.kad_publish_diagnostics(),
        "downloadEvents": state.core.download_event_diagnostics(),
        "downloadFileCount": download_file_count,
        "activeUploads": upload_policy.active_sessions,
        "waitingUploads": upload_policy.waiting_sessions,
        "geolocation": null
    })
}

pub(crate) async fn network_document(core: &EmulebbCore) -> Value {
    network_document_for(core, &core.vpn_guard_status()).await
}

async fn network_document_for(core: &EmulebbCore, guard: &VpnGuardStatus) -> Value {
    let binding = core.network_binding_status();
    let diagnostics = core.network_diagnostics().await;
    network_response(binding.as_ref(), guard, &diagnostics)
}

fn network_response(
    network: Option<&NetworkBindingStatus>,
    guard: &VpnGuardStatus,
    diagnostics: &NetworkDiagnostics,
) -> Value {
    let network = network.cloned().unwrap_or_else(|| NetworkBindingStatus {
        resolve_result: "default".to_string(),
        ..NetworkBindingStatus::default()
    });
    json!({
        "ports": {
            "tcp": network.tcp_port,
            "udp": network.udp_port,
            "serverUdp": network.server_udp_port
        },
        "binding": {
            "configuredAddress": network.configured_address,
            "configuredInterfaceId": network.configured_interface_id,
            "configuredInterfaceName": network.configured_interface_name,
            "activeConfiguredAddress": network.active_configured_address,
            "activeInterfaceId": network.active_interface_id,
            "activeInterfaceName": network.active_interface_name,
            "activeInterfaceIndex": network.active_interface_index,
            "resolveResult": network.resolve_result
        },
        "vpnGuard": vpn_guard_response(guard),
        "diagnostics": diagnostics
    })
}

/// The `vpnGuard` REST object incl. the bound dual-plane egress-probe results
/// (eMuleBB `PublicIpProbe`): `stunProbe` (UDP) + `httpProbe` (TCP), the
/// probe-confirmed `publicIp`, and the `egressVerified` verdict.
pub(crate) fn vpn_guard_response(guard: &VpnGuardStatus) -> Value {
    json!({
        "enabled": guard.mode.is_blocking(),
        "mode": guard.mode,
        "allowedPublicIpCidrs": guard.allowed_public_ip_cidrs,
        "startupBlocked": guard.startup_blocked,
        "startupBlockReason": guard.startup_block_reason,
        "publicIp": guard.public_ip,
        "egressVerified": guard.egress_verified,
        "egressBlockReason": guard.egress_block_reason,
        "stunProbe": probe_json(&guard.stun_probe),
        "httpProbe": probe_json(&guard.http_probe)
    })
}

pub(crate) fn nat_response(status: &NatStatusSnapshot) -> Value {
    json!({
        "enabled": status.enabled,
        "gatewayDiscovered": status.gateway_discovered,
        "backend": status.backend,
        "protocol": status.protocol,
        "bindIp": status.bind_ip,
        "pcpServerIp": status.pcp_server_ip,
        "igdIp": status.igd_ip,
        "minissdpdSocket": status.minissdpd_socket,
        "ssdpLocalPort": status.ssdp_local_port,
        "externalIpOverride": status.external_ip_override,
        "gateway": status.gateway.as_ref().map(|gateway| json!({
            "backend": gateway.backend,
            "controlUrl": gateway.control_url,
            "localIp": gateway.local_ip,
            "gatewayIp": gateway.gateway_ip,
            "externalIp": gateway.external_ip
        })),
        "mappings": status.mappings.iter().map(|mapping| json!({
            "name": mapping.name,
            "protocol": serde_json::to_value(mapping.protocol).expect("transport protocol serializes"),
            "localAddr": mapping.local_addr.to_string(),
            "externalAddr": mapping.external_addr.to_string(),
            "leaseKind": mapping.lease_kind,
            "leaseExpiresInSecs": mapping.lease_expires_in_secs,
            "backend": mapping.backend
        })).collect::<Vec<_>>(),
        "observedExternalAddresses": status.observed_external_addresses,
        "lastRefreshUnixSecs": status.last_refresh_unix_secs,
        "lastError": status.last_error
    })
}

fn probe_json(probe: &VpnGuardProbeStatus) -> Value {
    json!({
        "attempted": probe.attempted,
        "succeeded": probe.succeeded,
        "publicIp": probe.public_ip,
        "provider": probe.provider,
        "error": probe.error
    })
}

pub(crate) async fn kad_document(core: &EmulebbCore, kad: &NetworkStatus) -> Value {
    let guard = core.vpn_guard_status();
    let network = network_document_for(core, &guard).await;
    kad_response(kad, &network, guard.startup_blocked)
}

fn kad_response(kad: &NetworkStatus, network: &Value, blocked: bool) -> Value {
    let contact_count = kad.contact_count.unwrap_or(kad.peer_count);
    json!({
        "running": kad.running,
        "connected": kad.connected,
        "firewallState": KadFirewallVerdict::from_firewalled(kad.firewalled),
        "bootstrapping": kad.bootstrapping.unwrap_or(false),
        "bootstrapProgress": kad.bootstrap_progress,
        "contactCount": contact_count,
        "lanMode": kad.lan_mode.unwrap_or(false),
        "users": kad.users,
        "files": kad.files,
        "nodes": contact_count,
        "indexedSources": kad.indexed_sources.unwrap_or(0),
        "indexedKeywords": kad.indexed_keywords.unwrap_or(0),
        "operationQueued": kad.operation_queued.unwrap_or(false),
        "alreadyRunning": kad.already_running.unwrap_or(false),
        "blockedByVpnGuard": blocked,
        "network": network
    })
}

pub(crate) fn server_response(server: &ServerInfo) -> Value {
    let mut response = json!({
        "address": server.address,
        "port": server.port,
        "name": server.name,
        "priority": server.priority,
        "static": server.static_server,
        "enabled": server.enabled,
        "connected": server.connected,
        "connecting": server.connecting,
        "current": server.current,
        "description": server.description,
        "dynIp": server.dyn_ip,
        "auxiliaryPorts": server.auxiliary_ports,
        "failedCount": server.failed_count,
        "hardFiles": server.hard_files,
        "ip": server.ip,
        "ping": server.ping,
        "softFiles": server.soft_files,
        "offerFilesPublishedEntries": server.offer_files_published_entries,
        "offerFilesPendingEntries": server.offer_files_pending_entries,
        "version": server.version,
        "obfuscationTcpPort": server.obfuscation_tcp_port,
        "udpFlags": server.udp_flags,
        "users": server.users,
        "files": server.files,
        "hostName": server.host_name,
        "hostNameStatus": server.host_name_status,
        "hostNameResolvedAt": server.host_name_resolved_at.map(|time| time.unix_timestamp()),
        "hostNameError": server.host_name_error
    });
    let object = response
        .as_object_mut()
        .expect("server response is always a JSON object");
    if let Some(mode) = server.offer_files_mode.as_ref() {
        object.insert("offerFilesMode".to_string(), json!(mode));
    }
    if let Some(batch_max) = server.offer_files_batch_max {
        object.insert("offerFilesBatchMax".to_string(), json!(batch_max));
    }
    if let Some(min_interval_ms) = server.offer_files_min_interval_ms {
        object.insert(
            "offerFilesMinIntervalMs".to_string(),
            json!(min_interval_ms),
        );
    }
    if let Some(reason) = server.offer_files_fallback_reason.as_ref() {
        object.insert("offerFilesFallbackReason".to_string(), json!(reason));
    }
    response
}

pub(crate) async fn server_status_response(state: &RestState) -> Result<Value> {
    let status = state.core.status().await;
    let summary = state.core.server_connection_summary().await?;
    Ok(server_status_value(&status, &summary))
}

pub(crate) async fn server_connect_acknowledgement(state: &RestState) -> Result<Value> {
    let status = state.core.status().await;
    let summary = state.core.server_connection_summary().await?;
    Ok(server_connect_acknowledgement_value(&status, &summary))
}

fn server_connect_acknowledgement_value(
    status: &Status,
    summary: &emulebb_core::ServerConnectionSummary,
) -> Value {
    let mut response = server_status_value(status, summary);
    let connected = response["connected"].as_bool().unwrap_or(false);
    let object = response
        .as_object_mut()
        .expect("server status response must be an object");
    object.insert("operationQueued".to_string(), Value::Bool(true));
    if !connected {
        // The core accepted the command and launched/notified the asynchronous
        // server loop. That worker may not have published its first endpoint yet,
        // so its instantaneous telemetry must not turn a successful POST into a
        // misleading disconnected-and-idle acknowledgement.
        object.insert("connecting".to_string(), Value::Bool(true));
    }
    response
}

pub(crate) fn server_status_value(
    status: &Status,
    summary: &emulebb_core::ServerConnectionSummary,
) -> Value {
    let current_server = summary.current.as_ref().map(server_response);
    json!({
        "connected": status.ed2k.connected,
        "connecting": summary.connecting,
        "currentServer": current_server,
        "ed2kIdState": ed2k_id_state(status.ed2k.connected, status.ed2k.firewalled),
        "serverCount": summary.total
    })
}

fn ed2k_id_state(connected: bool, firewalled: Option<bool>) -> &'static str {
    match connected.then_some(firewalled).flatten() {
        Some(true) => "low",
        Some(false) => "high",
        None => "unknown",
    }
}

pub(crate) fn search_created_response(search: &Search) -> Value {
    json!({"id":search.id,"parentSearchId":search.spec.parent_search_id.map(|id|id.to_string()),"query":search.spec.query,"requestedMethod":search.spec.method,
        "resolvedMethod":search.resolved_method,"type":search.spec.r#type,"criteria":search_criteria_response(&search.spec),
        "status":search.status,"statusReason":search.status_reason,"progress":search.progress,
        "resultCount":0,"createdAt":search.created_at.unix_timestamp(),"updatedAt":search.updated_at.unix_timestamp(),"completedAt":null})
}
pub(crate) fn search_header_response(
    header: &emulebb_metadata::MetadataSearchHeader,
    progress: Option<&emulebb_core::SearchProgress>,
) -> Value {
    let data = &header.data;
    let spec = &data.spec;
    json!({"id":header.id.to_string(),"parentSearchId":data.parent_search_id.map(|id|id.to_string()),"query":spec.query,"requestedMethod":spec.method,
        "resolvedMethod":data.resolved_method,"type":spec.file_type,"status":data.status,"statusReason":data.status_reason,
        "progress":progress,"resultCount":header.result_count,"createdAt":data.created_at_s,"updatedAt":data.updated_at_s,"completedAt":data.completed_at_s,
        "criteria":{"extension":spec.extension,"minSizeBytes":spec.min_size_bytes.map(|size| size.to_string()),
            "maxSizeBytes":spec.max_size_bytes.map(|size| size.to_string()),"minAvailability":spec.min_availability,
            "minCompleteSources":spec.min_complete_sources,"minBitrateKbps":spec.min_bitrate_kbps,
            "minLengthSeconds":spec.min_length_seconds,"codec":spec.codec,"title":spec.title,"album":spec.album,"artist":spec.artist}})
}
pub(crate) fn search_summary_response(
    session: i64,
    row: &emulebb_metadata::MetadataSearchResultHeader,
) -> Value {
    let s = &row.summary;
    json!({"id":row.claim_id.to_string(),"searchId":session.to_string(),"hash":row.file_hash,"displayName":s.name,
        "sizeBytes":row.size_bytes.map(|size| size.to_string()),"sources":s.source_count,"completeSources":s.complete_source_count,
        "reportedSourceCounts":row.reported_source_counts.map(|counts|json!({"completeSources":counts.complete_sources,"partialSources":counts.partial_sources})),
        "fileType":s.file_type,"media":{"artist":s.media_artist,"album":s.media_album,"title":s.media_title,
            "lengthSeconds":s.media_length_seconds,"bitrateKbps":s.media_bitrate_kbps,"codec":s.media_codec},
        "rating":s.rating,"aichHash":(!s.aich_hash.is_empty()).then_some(&s.aich_hash),"complete":s.complete,"directory":s.directory,
        "extension":ed2k_file_extension(&s.name).unwrap_or_default(),
        "nameWarning":row.title_conflict.map(|evidence|json!({
            "reason":"conflicting-titles",
            "distinctTitles":evidence.titles, "reportingNetworks":evidence.reporting_networks,
            "observationsReviewed":evidence.observations_reviewed, "truncated":evidence.truncated,
        })),
        "local":{"inLibrary":row.local.in_library,"onDisk":row.local.on_disk,"shared":row.local.shared,
            "downloadId":row.local.download_id.map(|id|id.to_string()),
            "lastCompletedAt":row.local.last_completed_at_s,
            "lastCancellation":row.local.last_cancellation.map(|(id,at)|json!({"downloadId":id.to_string(),"cancelledAt":at}))}})
}

fn search_criteria_response(spec: &SearchSpec) -> Value {
    json!({
        "extension": spec.extension,
        "minSizeBytes": spec.min_size_bytes.map(|size| size.to_string()),
        "maxSizeBytes": spec.max_size_bytes.map(|size| size.to_string()),
        "minAvailability": spec.min_availability,
        "minCompleteSources": spec.min_complete_sources,
        "minBitrateKbps": spec.min_bitrate_kbps,
        "minLengthSeconds": spec.min_length_seconds,
        "codec": spec.codec,
        "title": spec.title,
        "album": spec.album,
        "artist": spec.artist,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use emulebb_core::{
        EmulebbCore, NetworkBindingStatus, NetworkDiagnostics, NetworkStatus, ServerInfo,
        TransferThroughputStats, VpnGuardStatus,
    };
    use emulebb_index::FileIndex;
    use serde_json::{Value, json};

    use super::{
        kad_response, nat_response, network_response, server_connect_acknowledgement_value,
        server_status_value, stats_response, vpn_guard_response,
    };

    fn empty_server_summary() -> emulebb_core::ServerConnectionSummary {
        emulebb_core::ServerConnectionSummary {
            total: 0,
            current: None,
            connecting: false,
        }
    }

    #[test]
    fn kad_response_surfaces_indexed_counts() {
        let guard = VpnGuardStatus::default();
        let mut kad = NetworkStatus {
            running: true,
            connected: true,
            peer_count: 7,
            firewalled: Some(false),
            bootstrapping: Some(false),
            bootstrap_progress: Some(1.0),
            contact_count: Some(7),
            lan_mode: Some(false),
            users: Some(0),
            files: Some(0),
            indexed_sources: Some(42),
            indexed_keywords: Some(13),
            operation_queued: None,
            already_running: None,
        };
        let value = kad_response(&kad, &Value::Null, guard.startup_blocked);
        assert_eq!(value["indexedSources"], 42);
        assert_eq!(value["indexedKeywords"], 13);
        assert_eq!(value["firewallState"], "open");
        assert_eq!(value["bootstrapProgress"], 1.0);

        kad.connected = false;
        kad.bootstrapping = Some(true);
        kad.bootstrap_progress = None;
        assert!(
            kad_response(&kad, &Value::Null, guard.startup_blocked)["bootstrapProgress"].is_null()
        );
        kad.running = false;
        kad.bootstrapping = Some(false);
        kad.bootstrap_progress = Some(0.0);
        assert_eq!(
            kad_response(&kad, &Value::Null, guard.startup_blocked)["bootstrapProgress"],
            0.0
        );

        // When Kad is not running the counts are unknown -> reported as 0.
        kad.firewalled = None;
        kad.indexed_sources = None;
        kad.indexed_keywords = None;
        let value = kad_response(&kad, &Value::Null, guard.startup_blocked);
        assert_eq!(value["indexedSources"], 0);
        assert_eq!(value["indexedKeywords"], 0);
        assert_eq!(value["firewallState"], "unknown");
    }

    #[test]
    fn vpn_guard_response_uses_canonical_mode_and_typed_allowlist() {
        let guard = VpnGuardStatus {
            mode: emulebb_settings::product::VpnMode::Block,
            allowed_public_ip_cidrs: vec!["8.8.8.0/24".parse().unwrap()],
            ..VpnGuardStatus::default()
        };
        let value = vpn_guard_response(&guard);
        assert_eq!(value["enabled"], true);
        assert_eq!(value["mode"], "block");
        assert_eq!(
            value["allowedPublicIpCidrs"],
            serde_json::json!(["8.8.8.0/24"])
        );
        assert_eq!(
            vpn_guard_response(&VpnGuardStatus::off())["allowedPublicIpCidrs"],
            serde_json::json!([])
        );
    }

    #[test]
    fn nat_response_uses_product_backend_tokens_at_every_level() {
        use emulebb_ed2k::{
            MappedEndpoint, MappingLease, NatBackend, NatStatus, SelectedGateway, TransportProtocol,
        };

        for (backend, token) in [
            (NatBackend::PcpNatpmp, "pcp-natpmp"),
            (NatBackend::Upnp, "upnp"),
        ] {
            let status = NatStatus {
                backend: Some(backend),
                gateway: Some(SelectedGateway {
                    backend,
                    control_url: "http://192.0.2.1".into(),
                    local_ip: None,
                    gateway_ip: None,
                    external_ip: None,
                }),
                mappings: vec![MappedEndpoint {
                    backend,
                    name: "ed2k_tcp".into(),
                    protocol: TransportProtocol::Tcp,
                    local_addr: "192.0.2.10:4662".parse().unwrap(),
                    external_addr: "203.0.113.10:4662".parse().unwrap(),
                    lease: MappingLease::finite(std::time::Duration::from_secs(60)),
                }],
                ..NatStatus::default()
            }
            .snapshot();
            let value = nat_response(&status);
            assert_eq!(value["backend"], token);
            assert_eq!(value["gateway"]["backend"], token);
            assert_eq!(value["mappings"][0]["backend"], token);
            assert_eq!(value["mappings"][0]["leaseKind"], "finite");
            assert!(
                value["mappings"][0]["leaseExpiresInSecs"]
                    .as_u64()
                    .is_some()
            );
        }
    }

    #[test]
    fn network_response_defaults_without_configured_ed2k_network() {
        let value = network_response(None, &VpnGuardStatus::off(), &NetworkDiagnostics::default());

        assert_eq!(value["ports"]["tcp"], 0);
        assert_eq!(value["ports"]["udp"], 0);
        assert_eq!(value["binding"]["resolveResult"], "default");
        assert_eq!(value["diagnostics"]["readiness"], "disabled");
        assert_eq!(value["diagnostics"]["ed2kCallbackRefreshPending"], false);
        assert_eq!(value["diagnostics"]["kadTcpVerdict"], "unknown");
        assert_eq!(value["diagnostics"]["kadUdpVerdict"], "unknown");
        assert_eq!(value["diagnostics"]["endpoints"], json!([]));
    }

    #[test]
    fn server_id_and_two_kad_verdicts_are_independent() {
        use emulebb_core::{Ed2kServerVerdict, KadFirewallVerdict};
        let diagnostics = NetworkDiagnostics {
            ed2k_server_verdict: Ed2kServerVerdict::HighId,
            ed2k_callback_refresh_pending: true,
            kad_tcp_verdict: KadFirewallVerdict::Firewalled,
            kad_udp_verdict: KadFirewallVerdict::Open,
            ..NetworkDiagnostics::default()
        };
        let value = network_response(None, &VpnGuardStatus::off(), &diagnostics);
        let fields = &value["diagnostics"];
        assert_eq!(fields["ed2kServerVerdict"], "high_id");
        assert_eq!(fields["ed2kCallbackRefreshPending"], true);
        assert_eq!(fields["kadTcpVerdict"], "firewalled");
        assert_eq!(fields["kadUdpVerdict"], "open");
    }

    #[test]
    fn network_response_reports_configured_ports_and_binding() {
        let network = NetworkBindingStatus {
            tcp_port: 4662,
            udp_port: 4672,
            server_udp_port: None,
            configured_address: "192.0.2.10".to_string(),
            configured_interface_id: "hide.me".to_string(),
            configured_interface_name: "hide.me".to_string(),
            active_configured_address: "192.0.2.10".to_string(),
            active_interface_id: "hide.me".to_string(),
            active_interface_name: "hide.me".to_string(),
            active_interface_index: 17,
            resolve_result: "resolved".to_string(),
        };

        let value = network_response(
            Some(&network),
            &VpnGuardStatus::off(),
            &NetworkDiagnostics::default(),
        );

        assert_eq!(value["ports"]["tcp"], 4662);
        assert_eq!(value["ports"]["udp"], 4672);
        assert!(value["ports"]["serverUdp"].is_null());
        assert_eq!(value["binding"]["configuredAddress"], "192.0.2.10");
        assert_eq!(value["binding"]["activeInterfaceIndex"], 17);
        assert_eq!(value["binding"]["resolveResult"], "resolved");
    }

    #[tokio::test]
    async fn stats_response_reports_real_throughput_and_omits_optional_totals() {
        let core =
            Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
        let status = core.status().await;
        let upload_policy = core.upload_policy_metrics().await;
        let throughput = TransferThroughputStats {
            download_rate_bytes_per_sec: 4096,
            session_downloaded_bytes: 1_048_576,
            session_uploaded_bytes: 524_288,
        };
        let value = stats_response(
            &status,
            &core.transfer_stats().await.unwrap(),
            &upload_policy,
            &throughput,
            &core.library_scan(),
        );
        assert_eq!(value["downloadSpeedKiBps"], 4.0);
        assert_eq!(value["sessionDownloadedBytes"], 1_048_576);
        assert_eq!(value["sessionUploadedBytes"], 524_288);
        assert_eq!(value["sharedHashingActive"], false);
        assert_eq!(value["sharedHashingCount"], 0);
        assert_eq!(value["sharedFilesReady"], true);
        assert_eq!(value["sharedFilesComplete"], true);
        // Lifetime totals are optional in the contract and eMuleBB omits them; we
        // omit rather than emit a misleading 0 (no lifetime persistence).
        assert!(value.get("totalDownloadedBytes").is_none());
        assert!(value.get("totalUploadedBytes").is_none());
    }

    #[tokio::test]
    async fn stats_response_reports_hashing_and_scan_quiescence() {
        let core =
            Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
        let status = core.status().await;
        let upload_policy = core.upload_policy_metrics().await;
        let throughput = TransferThroughputStats::default();
        let mut scan = core.library_scan();
        scan.hashing_count = 3;
        let value = stats_response(
            &status,
            &core.transfer_stats().await.unwrap(),
            &upload_policy,
            &throughput,
            &scan,
        );

        assert_eq!(value["sharedHashingActive"], true);
        assert_eq!(value["sharedHashingCount"], 3);
        assert_eq!(value["sharedFilesReady"], true);
        assert_eq!(value["sharedFilesComplete"], false);
        scan.hashing_count = 0;
        let transfers = core.transfer_stats().await.unwrap();
        for (running, pending, complete) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            scan.reload_progress.running = running;
            scan.reload_progress.pending = pending;
            let value = stats_response(&status, &transfers, &upload_policy, &throughput, &scan);
            assert_eq!(value["sharedFilesComplete"], complete);
            assert_eq!(value["sharedHashingActive"], false);
        }
    }

    #[tokio::test]
    async fn stats_response_reports_ed2k_low_id_as_not_high_id() {
        let core =
            Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
        let mut status = core.status().await;
        status.ed2k.connected = true;
        status.ed2k.firewalled = Some(true);
        let upload_policy = core.upload_policy_metrics().await;
        let throughput = TransferThroughputStats::default();

        let value = stats_response(
            &status,
            &core.transfer_stats().await.unwrap(),
            &upload_policy,
            &throughput,
            &core.library_scan(),
        );

        assert_eq!(value["ed2kConnected"], true);
        assert_eq!(value["ed2kHighId"], false);
        assert_eq!(value["kadFirewallState"], "unknown");
    }

    #[tokio::test]
    async fn server_status_reports_connected_low_id_verdict() {
        let core =
            Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
        let mut status = core.status().await;

        let disconnected = server_status_value(&status, &empty_server_summary());
        assert_eq!(disconnected["ed2kIdState"], "unknown");

        status.ed2k.connected = true;
        status.ed2k.firewalled = Some(true);
        let low_id = server_status_value(&status, &empty_server_summary());
        assert_eq!(low_id["ed2kIdState"], "low");

        status.ed2k.firewalled = Some(false);
        let high_id = server_status_value(&status, &empty_server_summary());
        assert_eq!(high_id["ed2kIdState"], "high");
    }

    #[tokio::test]
    async fn server_status_reports_connecting_current_server() {
        let core =
            Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
        let status = core.status().await;
        let mut summary = emulebb_core::ServerConnectionSummary {
            total: 17,
            connecting: true,
            current: Some(ServerInfo {
                address: "203.0.113.9".to_string(),
                port: 4661,
                endpoint: "203.0.113.9:4661".to_string(),
                name: "test server".to_string(),
                priority: "normal".to_string(),
                static_server: true,
                enabled: true,
                connected: false,
                connecting: true,
                current: true,
                description: String::new(),
                dyn_ip: String::new(),
                auxiliary_ports: vec![4662, 4663],
                failed_count: 0,
                hard_files: 0,
                ip: String::new(),
                ping: 0,
                soft_files: 0,
                offer_files_mode: Some("negotiatedV1".to_string()),
                offer_files_batch_max: Some(300),
                offer_files_min_interval_ms: Some(1_500),
                offer_files_fallback_reason: Some("none".to_string()),
                offer_files_published_entries: 400,
                offer_files_pending_entries: 25,
                version: String::new(),
                obfuscation_tcp_port: Some(4665),
                obfuscation_udp_port: Some(4675),
                udp_flags: Some(0x331),
                udp_key: Some(0x1122_3344),
                udp_key_ip: Some(0x5566_7788),
                max_users: 0,
                low_id_users: 0,
                users: 0,
                files: 0,
                host_name: None,
                host_name_status: None,
                host_name_resolved_at: None,
                host_name_error: None,
            }),
        };

        let value = server_status_value(&status, &summary);
        assert_eq!(value["serverCount"], 17);

        assert_eq!(value["connected"], false);
        assert_eq!(value["connecting"], true);
        assert_eq!(value["currentServer"]["connecting"], true);
        assert_eq!(value["currentServer"]["connected"], false);
        assert_eq!(value["currentServer"]["auxiliaryPorts"][0], 4662);
        assert_eq!(value["currentServer"]["auxiliaryPorts"][1], 4663);
        assert_eq!(value["currentServer"]["offerFilesMode"], "negotiatedV1");
        assert_eq!(value["currentServer"]["offerFilesBatchMax"], 300);
        assert_eq!(value["currentServer"]["offerFilesMinIntervalMs"], 1_500);
        assert_eq!(value["currentServer"]["offerFilesFallbackReason"], "none");
        assert_eq!(value["currentServer"]["offerFilesPublishedEntries"], 400);
        assert_eq!(value["currentServer"]["offerFilesPendingEntries"], 25);
        assert_eq!(value["currentServer"]["obfuscationTcpPort"], 4665);
        assert_eq!(value["currentServer"]["udpFlags"], 0x331);
        assert_eq!(value["ed2kIdState"], "unknown");
        assert_eq!(
            value["currentServer"]["hostNameResolvedAt"],
            serde_json::Value::Null
        );
        for seconds in [0, 1_800_000_000] {
            summary.current.as_mut().unwrap().host_name_resolved_at =
                time::OffsetDateTime::from_unix_timestamp_nanos(
                    i128::from(seconds) * 1_000_000_000 + 456_000_000,
                )
                .ok();
            let value = server_status_value(&status, &summary);
            assert_eq!(value["currentServer"]["hostNameResolvedAt"], seconds);
        }
    }

    #[tokio::test]
    async fn server_connect_acknowledges_queued_work_before_worker_state_updates() {
        let core =
            Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
        let status = core.status().await;

        let value = server_connect_acknowledgement_value(&status, &empty_server_summary());

        assert_eq!(value["connected"], false);
        assert_eq!(value["connecting"], true);
        assert_eq!(value["operationQueued"], true);
        assert!(value["currentServer"].is_null());
    }
}
