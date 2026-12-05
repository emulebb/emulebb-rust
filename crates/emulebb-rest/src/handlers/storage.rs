//! Authenticated, read-only storage capacity for the diagnostics screen.

use crate::{
    ErrorCode, RestState,
    envelope::{api_error, api_ok},
};
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use emulebb_core::StoragePaths;
use emulebb_diagnostics::{PROFILE_LOG_DIRECTORY_NAME, configured_writer_directory};
use emulebb_ed2k::{disk_space, long_path::normal_path_display};
use serde::Serialize;
use std::{collections::BTreeMap, path::PathBuf, time::Duration};

const PROBE_DEADLINE: Duration = Duration::from_secs(8);

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
enum RoleKind {
    Profile,
    Temp,
    Incoming,
    Shared,
    CategoryTemp,
    CategoryIncoming,
    WebUi,
    Diagnostics,
}

#[derive(PartialEq, Eq, Serialize)]
struct Role {
    kind: RoleKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Location {
    path: String,
    roles: Vec<Role>,
    total_bytes: Option<u64>,
    available_bytes: Option<u64>,
}

#[derive(Serialize)]
struct Storage {
    locations: Vec<Location>,
}

fn directory_roles(
    paths: StoragePaths,
    web_root: Option<PathBuf>,
    writer_directory: Option<PathBuf>,
) -> BTreeMap<PathBuf, Vec<Role>> {
    let mut directories = BTreeMap::<_, Vec<Role>>::new();
    let mut add = |path, kind, name| {
        let roles = directories.entry(path).or_default();
        let role = Role { kind, name };
        if !roles.contains(&role) {
            roles.push(role);
        }
    };
    add(
        paths.profile.join(PROFILE_LOG_DIRECTORY_NAME),
        RoleKind::Diagnostics,
        Some("Logs".into()),
    );
    add(paths.profile, RoleKind::Profile, None);
    for path in paths.temp {
        add(path, RoleKind::Temp, None);
    }
    add(paths.incoming, RoleKind::Incoming, None);
    for category in paths.categories {
        if let Some(path) = category.temp_dir {
            add(
                path.into(),
                RoleKind::CategoryTemp,
                Some(category.name.clone()),
            );
        }
        if let Some(path) = category.destination_dir {
            add(path.into(), RoleKind::CategoryIncoming, Some(category.name));
        }
    }
    for path in paths.shares {
        add(path, RoleKind::Shared, None);
    }
    if let Some(path) = web_root {
        add(path, RoleKind::WebUi, None);
    }
    if let Some(path) = writer_directory {
        add(path, RoleKind::Diagnostics, Some("Event logs".into()));
    }
    directories
}

fn measure(directories: BTreeMap<PathBuf, Vec<Role>>) -> Storage {
    let locations = directories
        .into_iter()
        .map(|(path, roles)| {
            let stats = disk_space::volume_probe_directory(&path)
                .and_then(|directory| disk_space::volume_space(&directory));
            Location {
                path: normal_path_display(&path),
                roles,
                total_bytes: stats.map(|space| space.total_bytes),
                available_bytes: stats.map(|space| space.available_bytes),
            }
        })
        .collect();
    Storage { locations }
}

fn unavailable(message: &'static str) -> Response {
    api_error(
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::EmuleError,
        message,
    )
    .into_response()
}

pub(crate) async fn storage(State(state): State<RestState>) -> Response {
    let Ok(permit) = state.storage_probe.try_acquire_owned() else {
        return unavailable("A storage capacity probe is already running");
    };
    let probe = async {
        let paths = state.core.storage_paths().await.ok()?;
        let web_root = state.web_root_dir;
        tokio::task::spawn_blocking(move || {
            // WHY: a network mount may outlive a timed-out client request. Keep
            // the permit with the native probe until the filesystem call returns.
            let _permit = permit;
            let writer_directory =
                configured_writer_directory().and_then(|path| std::path::absolute(path).ok());
            measure(directory_roles(paths, web_root, writer_directory))
        })
        .await
        .ok()
    };
    match tokio::time::timeout(PROBE_DEADLINE, probe).await {
        Ok(Some(storage)) => api_ok(storage).into_response(),
        Ok(None) => unavailable("Storage capacity is temporarily unavailable"),
        Err(_) => unavailable("Storage capacity probe timed out"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unusable_folder_remains_listed_without_invented_capacity() {
        let root = crate::rest_test_support::unique_test_dir("storage-unavailable");
        let path = root.join("not-a-directory");
        std::fs::write(&path, "").unwrap();
        let report = measure(BTreeMap::from([(
            path,
            vec![Role {
                kind: RoleKind::Shared,
                name: None,
            }],
        )]));
        assert_eq!(report.locations.len(), 1);
        assert_eq!(report.locations[0].total_bytes, None);
        assert_eq!(report.locations[0].available_bytes, None);
    }
}
