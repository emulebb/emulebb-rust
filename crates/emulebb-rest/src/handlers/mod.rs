//! Axum route handlers, grouped by REST domain.
//!
//! Each submodule holds the `async fn` handlers for one route family. They were
//! extracted verbatim from `lib.rs` during the maintainability restructuring;
//! behavior is unchanged. The handler functions are re-exported here so the
//! router wiring in `lib.rs` references them unqualified.

/// Items shared by every handler submodule: the shared state plus the crate's
/// dto/envelope/responses helper families (glob re-exports, so unused entries do
/// not warn). Submodules `use crate::handlers::prelude::*;` and add the exact
/// axum/serde_json imports and extra `emulebb_core` types each domain needs.
pub(crate) mod prelude {
    pub(crate) use crate::RestState;
    pub(crate) use crate::dto::*;
    pub(crate) use crate::envelope::*;
    pub(crate) use crate::responses::*;
}

pub(crate) mod app;
mod bans;
pub(crate) use bans::{
    client_bans, revoke_client_ban, upload_ban, upload_queue_ban, upload_queue_unban, upload_unban,
};
pub(crate) mod categories;
pub(crate) mod downloads;
pub(crate) mod friends;
mod peers;
pub(crate) use peers::{known_peers, peer_browse, peer_browse_page, peer_browse_snapshot};
pub(crate) mod ip_filter;
pub(crate) mod kad;
mod library_files;
pub(crate) use library_files::{library_file, library_files, update_library_file};
mod library_locations;
mod library_roots;
mod library_sharing;
mod library_tags;
pub(crate) use library_locations::library_file_locations;
pub(crate) use library_roots::{
    create_library_root, delete_library_root, library_root, library_roots, library_scan,
    scan_library, update_library_root,
};
pub(crate) use library_sharing::set_library_sharing;
pub(crate) mod logs;
pub(crate) mod persistence;
mod resource;
pub(crate) mod searches;
pub(crate) use library_tags::{
    add_library_file_tags, create_library_tag, delete_library_tag, library_file_tags, library_tag,
    library_tags, remove_library_file_tags,
};
mod settings;
pub(crate) use settings::{settings, settings_surface, update_settings};
pub(crate) mod servers;
pub(crate) mod shared_files;
mod storage;
pub(crate) use storage::{StorageProbePool, storage};
pub(crate) mod uploads;

pub(crate) use app::{
    app, capabilities, capture_diagnostic_bundle, diagnostics, event_status, events, nat, network,
    probe_vpn_guard, refresh_nat, shutdown_app, snapshot, stats, status, support_report,
    trigger_diagnostic_crash_test, vpn_guard,
};
pub(crate) use categories::{
    categories, category, create_category, delete_category, update_category,
};
pub(crate) use downloads::{
    create_download, download, download_comments, download_parts, download_remove, download_source,
    download_source_add_friend, download_source_ban, download_source_browse,
    download_source_browse_page, download_source_remove, download_source_remove_friend,
    download_source_unban, download_sources, download_start, download_stop, download_verify,
    downloads, update_download,
};
pub(crate) use friends::{create_friend, delete_friend, friends};
pub(crate) use ip_filter::{ip_filter, reload_ip_filter};
pub(crate) use kad::{
    kad, kad_bootstrap, kad_import_nodes_file, kad_import_nodes_url, kad_nodes,
    kad_recheck_firewall, kad_start, kad_stop,
};
pub(crate) use logs::{clear_logs, logs};
pub(crate) use searches::{
    create_search, delete_search, delete_searches, download_search_result, search, search_result,
    search_result_observations, search_results, searches, stop_search,
};
pub(crate) use servers::{
    connect_server, create_server, delete_server, server, servers, servers_connect,
    servers_disconnect, servers_import_met_file, servers_import_met_url, update_server,
};
pub(crate) use shared_files::{
    add_shared_file_ignore_pattern, remove_shared_file_ignore_pattern, shared_file_ignores,
    update_shared_file_ignore_rule,
};
pub(crate) use uploads::{
    upload, upload_add_friend, upload_queue, upload_queue_client, upload_release_slot,
    upload_remove, upload_remove_friend, uploads,
};

fn discovery_import_response(
    report: emulebb_core::DiscoveryImportReport,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    crate::envelope::api_ok(serde_json::json!({
        "ok": true,
        "recordsRead": report.records_read,
        "recordsAccepted": report.records_accepted,
        "bootstrapOnly": report.bootstrap_only,
    }))
    .into_response()
}
