use std::{path::PathBuf, sync::Arc};

use emulebb_core::EmulebbCore;
use tokio::sync::watch;

mod log_buffer;
pub use log_buffer::record_log;

#[cfg(feature = "packet-diagnostics")]
mod protocol_fixtures;

mod diagnostic_bundle;
mod dto;
mod envelope;
mod error_code;
pub use error_code::ErrorCode;
mod handlers;
pub use handlers::app::SupportReportCapture;
mod process_resources;
mod request_body_policy;
pub use request_body_policy::RemoteBodyDeadline;
mod responses;
mod route_body_metadata;
mod route_metadata;
mod routes;
pub use routes::{router, router_with_shutdown};
mod webui;

#[cfg(test)]
#[path = "tests/app.rs"]
mod app_tests;
#[cfg(test)]
#[path = "tests/logs.rs"]
mod logs_tests;
#[cfg(test)]
#[path = "tests/servers.rs"]
mod server_tests;
#[cfg(test)]
#[path = "tests/support_report.rs"]
mod support_report_tests;

// Re-exported at the crate root so the sibling modules can reach the shared
// dto types and the upload list helper via `crate::...` paths.
pub(crate) use dto::*;

#[derive(Debug, Clone)]
pub struct RestServerSettings {
    pub api_key: String,
    pub web_root_dir: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct RestState {
    core: Arc<EmulebbCore>,
    api_key: Arc<String>,
    shutdown: Option<watch::Sender<bool>>,
    process_resources: Arc<process_resources::ProcessResourceMonitor>,
    diagnostic_capture: Arc<tokio::sync::Semaphore>,
    storage_probe: Arc<handlers::StorageProbePool>,
    web_root_dir: Option<PathBuf>,
}
#[cfg(all(test, feature = "packet-diagnostics"))]
#[path = "tests/protocol_fixtures.rs"]
mod protocol_fixture_tests;
#[cfg(test)]
#[path = "tests/request_body_limit.rs"]
mod request_body_limit_tests;
#[cfg(test)]
#[path = "tests/support.rs"]
mod rest_test_support;
#[cfg(test)]
#[path = "tests/route_app.rs"]
mod route_app_tests;
#[cfg(test)]
#[path = "tests/route_body_category_validation.rs"]
mod route_body_category_validation_tests;
#[cfg(test)]
#[path = "tests/route_body_validation.rs"]
mod route_body_validation_tests;
#[cfg(test)]
#[path = "tests/route_downloads.rs"]
mod route_downloads_tests;
#[cfg(test)]
#[path = "tests/route_entities.rs"]
mod route_entities_tests;
#[cfg(test)]
#[path = "tests/route_kad_projection.rs"]
mod route_kad_projection_tests;
#[cfg(test)]
#[path = "tests/route_library_roots.rs"]
mod route_library_roots_tests;
#[cfg(test)]
#[path = "tests/route_library_tags.rs"]
mod route_library_tags_tests;
#[cfg(test)]
#[path = "tests/route_path_validation.rs"]
mod route_path_validation_tests;
#[cfg(test)]
#[path = "tests/route_query_validation.rs"]
mod route_query_validation_tests;
#[cfg(test)]
#[path = "tests/route_validation.rs"]
mod route_validation_tests;
