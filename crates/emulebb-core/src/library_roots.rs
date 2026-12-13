//! Cached library root resources; reads never inspect the filesystem.
use crate::{EmulebbCore, LibraryReply};
use anyhow::{Result, ensure};
use emulebb_metadata::{MetadataLibraryRoot, MetadataLibraryRootPage};
use serde::Serialize;

// The native path is bounded to 64 KiB at row decoding. JSON uses at most six
// bytes per native byte, with another KiB for the fixed fields and envelope.
const ROOT_WRITE_WIRE_BYTES: usize = 6 * 64 * 1024 + 1024;

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum LibraryRootWatchState {
    Disabled,
    Starting,
    Watching,
    Degraded,
    Reconciling,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LibraryRoot {
    pub id: String,
    pub path: String,
    pub watch_enabled: bool,
    pub watch_state: LibraryRootWatchState,
    pub scan_required: bool,
    pub managed: bool,
    pub accessible: bool,
    pub shareable: bool,
    /// Last completed scan as Unix seconds, independent of current accessibility.
    pub last_scanned_at: Option<i64>,
}

impl LibraryRoot {
    pub(crate) fn from_record(
        root: MetadataLibraryRoot,
        watch_state: LibraryRootWatchState,
    ) -> Self {
        Self {
            id: root.id.to_string(),
            path: emulebb_metadata::NativePath::from(root.path).display_path(),
            watch_enabled: root.watch_enabled,
            watch_state,
            scan_required: root.scan_required,
            managed: root.managed,
            accessible: root.accessible,
            shareable: root.shareable,
            last_scanned_at: root.last_scanned_at_s,
        }
    }
}

pub struct LibraryRootPage {
    pub roots: Vec<LibraryRoot>,
    pub total: u64,
    pub next_id: Option<i64>,
}

/// A committed root and the pre-admitted capacity for its response.
pub struct LibraryRootWriteReply(pub(crate) LibraryReply<MetadataLibraryRoot>);

impl LibraryRootWriteReply {
    pub fn value(&self) -> &MetadataLibraryRoot {
        self.0.value()
    }

    pub fn into_json<T: Serialize>(
        self,
        project: impl FnOnce(MetadataLibraryRoot) -> T,
    ) -> Result<bytes::Bytes, crate::PersistenceError> {
        self.0
            .into_reserved_json(ROOT_WRITE_WIRE_BYTES, project)
            .map_err(|_| crate::PersistenceError::CommittedReplyTooLarge)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LibraryScan {
    pub hashing_count: i64,
    pub reload_progress: crate::SharedDirectoryReloadProgress,
}

pub(crate) enum Query {
    Get(i64),
    Page { after: i64, limit: usize },
}
pub(crate) enum Value {
    Root(Option<MetadataLibraryRoot>),
    Page(MetadataLibraryRootPage),
}

impl EmulebbCore {
    /// Bounded cached scan status, independent of the configured root collection.
    pub fn library_scan(&self) -> LibraryScan {
        LibraryScan {
            hashing_count: crate::shared_directories::hashing_count_snapshot(self),
            reload_progress: self.shared_directory_reload_progress(),
        }
    }
    pub fn project_library_root(&self, root: MetadataLibraryRoot) -> LibraryRoot {
        let watch_state = crate::shared_dir_monitor::library_root_watch_state(self, &root);
        LibraryRoot::from_record(root, watch_state)
    }

    pub async fn library_root(&self, id: i64) -> Result<LibraryReply<Option<LibraryRoot>>> {
        Ok(self
            .native_library_root(id)
            .await?
            .map(|root| root.map(|record| self.project_library_root(record))))
    }

    pub(crate) async fn native_library_root(
        &self,
        id: i64,
    ) -> Result<LibraryReply<Option<MetadataLibraryRoot>>> {
        ensure!(id > 0, "root id must be positive");
        let owner = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        let reply = owner.read_library_roots(Query::Get(id)).await?;
        ensure!(
            matches!(reply.value(), Value::Root(_)),
            "unexpected root read response"
        );
        Ok(reply.map(|value| match value {
            Value::Root(root) => root,
            _ => unreachable!(),
        }))
    }

    pub async fn library_root_page(
        &self,
        after: i64,
        limit: usize,
    ) -> Result<LibraryReply<LibraryRootPage>> {
        Ok(self
            .native_library_root_page(after, limit)
            .await?
            .map(|page| LibraryRootPage {
                roots: page
                    .items
                    .into_iter()
                    .map(|root| self.project_library_root(root))
                    .collect(),
                total: page.total,
                next_id: page.next_id,
            }))
    }

    pub(crate) async fn native_library_root_page(
        &self,
        after: i64,
        limit: usize,
    ) -> Result<LibraryReply<MetadataLibraryRootPage>> {
        ensure!(after >= 0, "root continuation must be nonnegative");
        ensure!(
            (1..=100).contains(&limit),
            "root page limit must be between 1 and 100"
        );
        let owner = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        let reply = owner
            .read_library_roots(Query::Page { after, limit })
            .await?;
        ensure!(
            matches!(reply.value(), Value::Page(_)),
            "unexpected root page response"
        );
        Ok(reply.map(|value| match value {
            Value::Page(page) => page,
            _ => unreachable!(),
        }))
    }
}
