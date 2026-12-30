use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::fs::Metadata;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use emulebb_ed2k::ed2k_transfer::LocalIngestProgressEvent;
use emulebb_ed2k::long_path::{long_path, normal_path_display};
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{
    MetadataRootScanWatermark, MetadataSharedDirectoryRoot, MetadataStore, NativeFileFingerprint,
    NativePath, RootScanSuperseded, SharedIgnorePolicyChanged,
};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use walkdir::WalkDir;

mod hash_queue;
mod inventory;
use hash_queue::HashQueue;
#[cfg(test)]
use hash_queue::record_hash_queue;
mod watch_recovery;
use watch_recovery::WatchRecovery;
pub(crate) use watch_recovery::{WatchRejoin, queue_watch_recovery};

mod root_paths;
pub(crate) use root_paths::SharedRootPaths;

/// Display representation of a configured library root.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SharedDirectoryRoot {
    pub path: String,
    pub watch_enabled: bool,
    #[serde(skip)]
    pub monitor_owned: bool,
    pub shareable: bool,
    pub accessible: bool,
}

/// Consolidate recursive roots without inventing parents or altering native paths.
/// Configured ancestors cover descendants unless an unavailable ancestor would
/// hide an independently eligible child root, or the child has its own watch
/// opt-in beneath an unwatched ancestor.
/// Imports and every user-facing root mutation use this same policy.
pub fn consolidate_shared_directory_roots(
    roots: impl IntoIterator<Item = MetadataSharedDirectoryRoot>,
) -> Vec<MetadataSharedDirectoryRoot> {
    let mut combined: Vec<(MetadataSharedDirectoryRoot, PathBuf)> = Vec::new();
    let mut paths = SharedRootPaths::default();
    for root in roots {
        let native = long_path(&root.path);
        let eligible = root.shareable && root.accessible;
        if combined.iter().any(|(parent_root, parent)| {
            (!eligible || (parent_root.shareable && parent_root.accessible))
                && (!root.watch_enabled || parent_root.watch_enabled)
                && paths.covers(parent, &native)
        }) {
            continue;
        }
        combined.retain(|(child_root, child)| {
            (!eligible && child_root.shareable && child_root.accessible)
                || (child_root.watch_enabled && !root.watch_enabled)
                || !paths.covers(&native, child)
        });
        combined.push((root, native));
    }
    combined.into_iter().map(|(root, _)| root).collect()
}

/// Current shared-directory configuration plus lightweight hashing status.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedDirectories {
    pub roots: Vec<SharedDirectoryRoot>,
    pub hashing_count: i64,
    pub reload_progress: SharedDirectoryReloadProgress,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedFileIgnores {
    pub custom: Vec<SharedFileIgnorePattern>,
    pub defaults: Vec<SharedFileIgnoreRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedFileIgnorePattern {
    pub pattern: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedFileIgnoreRule {
    pub key: String,
    pub match_kind: String,
    pub pattern: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SharedFileIgnorePatternUpdate {
    pub pattern: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SharedFileIgnoreRuleUpdate {
    pub enabled: bool,
}

/// Live counters and file-level progress for the latest shared-directory reload.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedDirectoryReloadProgress {
    pub phase: String,
    pub error_code: Option<String>,
    pub running: bool,
    pub pending: bool,
    pub scanned_count: usize,
    pub planned_hash_count: usize,
    pub reused_count: usize,
    pub new_count: usize,
    pub changed_count: usize,
    pub escaped_display_path_count: usize,
    pub missing_fingerprint_count: usize,
    pub stat_failed_count: usize,
    pub skipped_failed_count: usize,
    pub skipped_intake_count: usize,
    pub pruned_count: usize,
    pub stale_hash_count: usize,
    pub disk_count: usize,
    pub active_hash_count: usize,
    pub hashed_count: usize,
    pub failed_hash_count: usize,
    pub planned_hash_bytes: u64,
    pub completed_hash_bytes: u64,
    pub planned_read_bytes: u64,
    pub completed_read_bytes: u64,
    pub read_rate_bytes_per_sec: u64,
    pub started_at: Option<i64>,
    #[serde(skip)]
    started: Option<Instant>,
    pub updated_at: Option<i64>,
    pub active: Vec<SharedDirectoryHashActiveFile>,
    pub recent: Vec<SharedDirectoryHashRecentFile>,
    pub upcoming: Vec<SharedDirectoryHashQueuedFile>,
    pub disks: Vec<SharedDirectoryHashDiskProgress>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedDirectoryHashActiveFile {
    pub id: String,
    pub disk_key: String,
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
    pub reason: String,
    pub stage: String,
    pub stage_read_bytes: u64,
    pub stage_total_bytes: u64,
    pub read_bytes: u64,
    pub read_bytes_total: u64,
    pub read_rate_bytes_per_sec: u64,
    pub started_at: i64,
    #[serde(skip)]
    started: Option<Instant>,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedDirectoryHashRecentFile {
    pub id: String,
    pub disk_key: String,
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
    pub reason: String,
    pub result: String,
    pub error: Option<String>,
    pub hash: Option<String>,
    pub read_bytes: u64,
    pub read_bytes_total: u64,
    pub duration_ms: i64,
    pub average_read_rate_bytes_per_sec: u64,
    pub finished_at: i64,
    #[serde(skip)]
    finished: Option<Instant>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedDirectoryHashQueuedFile {
    pub id: String,
    pub disk_key: String,
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
    pub reason: String,
    pub order: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SharedDirectoryHashDiskProgress {
    pub disk_key: String,
    pub planned_count: usize,
    pub active_count: usize,
    pub completed_count: usize,
    pub failed_count: usize,
    pub queued_count: usize,
    pub planned_read_bytes: u64,
    pub completed_read_bytes: u64,
    pub read_rate_bytes_per_sec: u64,
    pub current_path: Option<String>,
    pub current_name: Option<String>,
    pub current_stage: Option<String>,
}

impl Default for SharedDirectoryReloadProgress {
    fn default() -> Self {
        Self {
            phase: "idle".to_string(),
            error_code: None,
            running: false,
            pending: false,
            scanned_count: 0,
            planned_hash_count: 0,
            reused_count: 0,
            new_count: 0,
            changed_count: 0,
            escaped_display_path_count: 0,
            missing_fingerprint_count: 0,
            stat_failed_count: 0,
            skipped_failed_count: 0,
            skipped_intake_count: 0,
            pruned_count: 0,
            stale_hash_count: 0,
            disk_count: 0,
            active_hash_count: 0,
            hashed_count: 0,
            failed_hash_count: 0,
            planned_hash_bytes: 0,
            completed_hash_bytes: 0,
            planned_read_bytes: 0,
            completed_read_bytes: 0,
            read_rate_bytes_per_sec: 0,
            started_at: None,
            started: None,
            updated_at: None,
            active: Vec::new(),
            recent: Vec::new(),
            upcoming: Vec::new(),
            disks: Vec::new(),
        }
    }
}

impl From<&MetadataSharedDirectoryRoot> for SharedDirectoryRoot {
    fn from(root: &MetadataSharedDirectoryRoot) -> Self {
        Self {
            path: normal_path_display(&root.path),
            watch_enabled: root.watch_enabled,
            monitor_owned: root.monitor_owned,
            shareable: root.shareable,
            accessible: root.accessible,
        }
    }
}

/// Incoming and category destinations are mandatory recursive share roots.
/// They are derived from current settings rather than exposed as editable roots.
fn root_sql_failure(error: anyhow::Error) -> anyhow::Error {
    tracing::warn!(%error, "shared root database operation failed");
    crate::persistence_owner::PersistenceError::Storage("database operation failed".into()).into()
}

pub(crate) async fn implicit_shared_directory_roots(
    core: &EmulebbCore,
) -> Result<Vec<MetadataSharedDirectoryRoot>> {
    use crate::shared_dir_monitor::RootSqlResult;
    let mut slot = core.shared_root_sql.lock().await;
    if core.lifecycle_state_name() != "running" {
        return Err(crate::persistence_owner::PersistenceError::Closing.into());
    }
    if let Some(previous) = slot.as_mut() {
        let result = previous.await;
        slot.take();
        match result {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                core.shared_root_fault
                    .store(true, std::sync::atomic::Ordering::Release);
                return Err(root_sql_failure(error));
            }
            Err(error) => {
                core.shared_root_fault
                    .store(true, std::sync::atomic::Ordering::Release);
                tracing::warn!(%error, "shared root database worker failed");
                return Err(crate::persistence_owner::PersistenceError::Worker.into());
            }
        }
    }
    if core.lifecycle_state_name() != "running" {
        return Err(crate::persistence_owner::PersistenceError::Closing.into());
    }
    let metadata = core.metadata_store.clone();
    *slot = Some(tokio::task::spawn_blocking(move || {
        Ok(RootSqlResult::Descriptors(
            metadata.implicit_shared_directory_roots()?,
        ))
    }));
    let result = slot
        .as_mut()
        .expect("implicit root read is installed")
        .await;
    slot.take();
    match result {
        Ok(Ok(RootSqlResult::Descriptors(roots))) => Ok(roots),
        Ok(Ok(RootSqlResult::Mutation(_))) => unreachable!(),
        Ok(Err(error)) => Err(root_sql_failure(error)),
        Err(error) => {
            core.shared_root_fault
                .store(true, std::sync::atomic::Ordering::Release);
            tracing::warn!(%error, "shared root database worker failed");
            Err(crate::persistence_owner::PersistenceError::Worker.into())
        }
    }
}

pub(crate) async fn root_descriptors(
    core: &EmulebbCore,
) -> Result<Vec<MetadataSharedDirectoryRoot>> {
    let mut roots = implicit_shared_directory_roots(core).await?;
    roots.extend(core.state.lock().await.shared_directories.clone());
    Ok(roots)
}

pub(crate) async fn effective_shared_directory_roots(
    core: &EmulebbCore,
) -> Result<Vec<MetadataSharedDirectoryRoot>> {
    let roots = root_descriptors(core).await?;
    let crate::shared_dir_monitor::RootIoResult::Inspected(roots) =
        crate::shared_dir_monitor::run_root_io(
            core,
            crate::shared_dir_monitor::RootIoRequest::Inspect(roots),
        )
        .await?
    else {
        unreachable!()
    };
    Ok(roots.into_iter().map(|(root, _)| root).collect())
}

pub(crate) async fn sync_implicit_shared_directory_roots(core: &EmulebbCore) -> Result<()> {
    if core.lifecycle_state_name() != "running" {
        return Err(crate::persistence_owner::PersistenceError::Closing.into());
    }
    let incoming = core.incoming_dir.clone();
    let root_mutation = core.ed2k_transfers.begin_category_root_mutation().await?;
    let completion_epoch = root_mutation.completion_epoch();
    let mut slot = core.shared_root_sql.lock().await;
    if core.lifecycle_state_name() != "running" {
        return Err(crate::persistence_owner::PersistenceError::Closing.into());
    }
    if let Some(previous) = slot.as_mut() {
        let result = previous.await;
        slot.take();
        match result {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                core.shared_root_fault
                    .store(true, std::sync::atomic::Ordering::Release);
                return Err(root_sql_failure(error));
            }
            Err(error) => {
                core.shared_root_fault
                    .store(true, std::sync::atomic::Ordering::Release);
                tracing::warn!(%error, "shared root database worker failed");
                return Err(crate::persistence_owner::PersistenceError::Worker.into());
            }
        }
    }
    let was_unpublished = core
        .shared_root_unpublished
        .load(std::sync::atomic::Ordering::Acquire);
    if core.lifecycle_state_name() != "running" {
        return Err(crate::persistence_owner::PersistenceError::Closing.into());
    }
    let metadata = core.metadata_store.clone();
    let unpublished = std::sync::Arc::clone(&core.shared_root_unpublished);
    #[cfg(test)]
    let gate = core.shared_implicit_sql_gate.lock().unwrap().take();
    *slot = Some(tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        if let Some((entered, release)) = gate {
            let _ = entered.send(());
            let _ = release.recv();
        }
        let before = metadata.share_catalog_revision()?;
        metadata.sync_profile_category_roots(&incoming)?;
        unpublished.store(true, std::sync::atomic::Ordering::Release);
        let changed = before != metadata.share_catalog_revision()?;
        // A cancelled waiter leaves the same conservative dirty fence as
        // a changed commit. Only the matching live waiter may clear it.
        Ok(crate::shared_dir_monitor::RootSqlResult::Mutation(
            changed || root_mutation.finish().is_none(),
        ))
    }));
    let result = slot
        .as_mut()
        .expect("implicit root update is installed")
        .await;
    slot.take();
    let needs_publication = match result {
        Ok(Ok(crate::shared_dir_monitor::RootSqlResult::Mutation(pending))) => pending,
        Ok(Ok(crate::shared_dir_monitor::RootSqlResult::Descriptors(_))) => unreachable!(),
        Ok(Err(error)) => return Err(root_sql_failure(error)),
        Err(error) => {
            core.shared_root_fault
                .store(true, std::sync::atomic::Ordering::Release);
            tracing::warn!(%error, "shared root database worker failed");
            return Err(crate::persistence_owner::PersistenceError::Worker.into());
        }
    };
    if !was_unpublished {
        core.shared_root_unpublished
            .store(false, std::sync::atomic::Ordering::Release);
    }
    drop(slot);
    if !needs_publication {
        core.ed2k_transfers
            .finish_scoped_root_publication(completion_epoch)
            .await;
    }
    Ok(())
}

const MAX_EMULE_FILE_SIZE: u64 = 0x4000000000;
// Preserve the former walkdir default bound for deep directory trees.
const SHARED_SCAN_MAX_OPEN_DIRECTORIES: usize = 10;
/// Bound the metadata work used to find a useful cold-start publish cohort.
/// The exhaustive scan still follows; this pass exists only so a first-time
/// 100k-file profile can hash and advertise files before that walk completes.
const INITIAL_PUBLISH_SCAN_ENTRY_LIMIT: usize = 4_096;
const INITIAL_PUBLISH_CANDIDATE_LIMIT: usize = 2_048;
const INITIAL_PUBLISH_COHORT_FILE_LIMIT: usize = 200;
const INITIAL_PUBLISH_COHORT_BYTE_LIMIT: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Copy)]
enum SharedFileIgnoreMatch {
    Exact,
    Prefix,
    Suffix,
    LockFile,
}

impl SharedFileIgnoreMatch {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Exact => "exact",
            Self::Prefix => "prefix",
            Self::Suffix => "suffix",
            Self::LockFile => "lockFile",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct SharedFileIgnoreRuleDefinition {
    key: &'static str,
    match_kind: SharedFileIgnoreMatch,
    pattern: &'static str,
}

const DEFAULT_SHARED_FILE_IGNORE_RULES: &[SharedFileIgnoreRuleDefinition] = &[
    SharedFileIgnoreRuleDefinition {
        key: "emule.known-met",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: "known.met",
    },
    SharedFileIgnoreRuleDefinition {
        key: "emule.known2-met",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: "known2.met",
    },
    SharedFileIgnoreRuleDefinition {
        key: "emule.known2-64-met",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: "known2_64.met",
    },
    SharedFileIgnoreRuleDefinition {
        key: "emule.preferences-dat",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: "preferences.dat",
    },
    SharedFileIgnoreRuleDefinition {
        key: "emule.preferences-ini",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: "preferences.ini",
    },
    SharedFileIgnoreRuleDefinition {
        key: "emule.clients-met",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: "clients.met",
    },
    SharedFileIgnoreRuleDefinition {
        key: "emule.server-met",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: "server.met",
    },
    SharedFileIgnoreRuleDefinition {
        key: "emule.cryptkey-dat",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: "cryptkey.dat",
    },
    SharedFileIgnoreRuleDefinition {
        key: "emule.cancelled-met",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: "cancelled.met",
    },
    SharedFileIgnoreRuleDefinition {
        key: "emule.statistics-ini",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: "statistics.ini",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.thumbs-db",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: "thumbs.db",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.ehthumbs-db",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: "ehthumbs.db",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.desktop-ini",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: "desktop.ini",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.ds-store",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: ".ds_store",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.localized",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: ".localized",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.icon-cr",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: "Icon\r",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.directory",
        match_kind: SharedFileIgnoreMatch::Exact,
        pattern: ".directory",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.apple-double",
        match_kind: SharedFileIgnoreMatch::Prefix,
        pattern: "._",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.office-temp",
        match_kind: SharedFileIgnoreMatch::Prefix,
        pattern: "~$",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.nfs-temp",
        match_kind: SharedFileIgnoreMatch::Prefix,
        pattern: ".nfs",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.sandbox-temp",
        match_kind: SharedFileIgnoreMatch::Prefix,
        pattern: ".sb-",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.syncthing-temp",
        match_kind: SharedFileIgnoreMatch::Prefix,
        pattern: ".syncthing.",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.windows-shortcut",
        match_kind: SharedFileIgnoreMatch::Suffix,
        pattern: ".lnk",
    },
    SharedFileIgnoreRuleDefinition {
        key: "emule.part",
        match_kind: SharedFileIgnoreMatch::Suffix,
        pattern: ".part",
    },
    SharedFileIgnoreRuleDefinition {
        key: "emule.part-met",
        match_kind: SharedFileIgnoreMatch::Suffix,
        pattern: ".part.met",
    },
    SharedFileIgnoreRuleDefinition {
        key: "emule.part-met-bak",
        match_kind: SharedFileIgnoreMatch::Suffix,
        pattern: ".part.met.bak",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.chrome-download",
        match_kind: SharedFileIgnoreMatch::Suffix,
        pattern: ".crdownload",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.download",
        match_kind: SharedFileIgnoreMatch::Suffix,
        pattern: ".download",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.tmp",
        match_kind: SharedFileIgnoreMatch::Suffix,
        pattern: ".tmp",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.temp",
        match_kind: SharedFileIgnoreMatch::Suffix,
        pattern: ".temp",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.backup-tilde",
        match_kind: SharedFileIgnoreMatch::Suffix,
        pattern: "~",
    },
    SharedFileIgnoreRuleDefinition {
        key: "noise.libreoffice-lock",
        match_kind: SharedFileIgnoreMatch::LockFile,
        pattern: "~lock.*#",
    },
];

#[derive(Debug, Clone)]
pub(crate) struct SharedFileIgnorePolicy {
    revision: u64,
    custom_patterns: GlobSet,
    disabled_default_rules: HashSet<String>,
    #[cfg(test)]
    unreadable: Option<PathBuf>,
}

impl Default for SharedFileIgnorePolicy {
    fn default() -> Self {
        Self::new(0, Vec::new(), Vec::new()).expect("empty ignore policy is valid")
    }
}

impl SharedFileIgnorePolicy {
    fn new(
        revision: u64,
        patterns: Vec<String>,
        disabled_default_rules: Vec<String>,
    ) -> Result<Self> {
        let mut builder = GlobSetBuilder::new();
        for pattern in patterns {
            validate_shared_file_ignore_pattern(&pattern)?;
            builder.add(GlobBuilder::new(&pattern).case_insensitive(true).build()?);
        }
        Ok(Self {
            revision,
            custom_patterns: builder.build()?,
            disabled_default_rules: disabled_default_rules.into_iter().collect(),
            #[cfg(test)]
            unreadable: None,
        })
    }

    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }

    pub(crate) fn should_ignore(&self, path: &Path, metadata: &Metadata) -> bool {
        #[cfg(windows)]
        let ignored_attributes = {
            use std::os::windows::fs::MetadataExt;
            has_windows_ignored_file_attributes(metadata.file_attributes())
        };
        #[cfg(not(windows))]
        let ignored_attributes = false;
        self.should_ignore_candidate(path, metadata.len(), ignored_attributes)
    }

    fn should_ignore_candidate(&self, path: &Path, size: u64, ignored_attributes: bool) -> bool {
        let file_name = path.file_name().unwrap_or_default();
        size == 0
            || size > MAX_EMULE_FILE_SIZE
            || ignored_attributes
            // On Unix, GlobSet can distinguish native bytes from literal U+FFFD.
            || self.custom_patterns.is_match(Path::new(file_name))
            || self.should_ignore_file_name(&file_name.to_string_lossy())
    }

    fn should_ignore_file_name(&self, file_name: &str) -> bool {
        DEFAULT_SHARED_FILE_IGNORE_RULES
            .iter()
            .any(|rule| !self.disabled_default_rules.contains(rule.key) && rule.matches(file_name))
    }
}

pub(crate) fn validate_shared_file_ignore_pattern(pattern: &str) -> Result<()> {
    anyhow::ensure!(
        !pattern.is_empty() && pattern.len() <= 255 && pattern == pattern.trim(),
        "ignore pattern must be 1 to 255 UTF-8 bytes without surrounding whitespace"
    );
    anyhow::ensure!(
        !pattern.contains(['/', '\\']),
        "ignore pattern must match file names, not paths"
    );
    anyhow::ensure!(
        pattern.contains(['*', '?', '[']),
        "ignore pattern must contain a glob wildcard"
    );
    GlobBuilder::new(pattern).case_insensitive(true).build()?;
    Ok(())
}

impl SharedFileIgnoreRuleDefinition {
    fn matches(self, file_name: &str) -> bool {
        match self.match_kind {
            SharedFileIgnoreMatch::Exact => file_name.eq_ignore_ascii_case(self.pattern),
            SharedFileIgnoreMatch::Prefix => {
                starts_with_ascii_case_insensitive(file_name, self.pattern)
            }
            SharedFileIgnoreMatch::Suffix => {
                ends_with_ascii_case_insensitive(file_name, self.pattern)
            }
            SharedFileIgnoreMatch::LockFile => {
                starts_with_ascii_case_insensitive(file_name, "~lock.")
                    && ends_with_ascii_case_insensitive(file_name, "#")
                    && file_name.len() >= "~lock.".len() + "#".len()
            }
        }
    }
}

pub(crate) fn shared_file_ignore_rules(
    disabled_default_rules: &HashSet<String>,
) -> Vec<SharedFileIgnoreRule> {
    DEFAULT_SHARED_FILE_IGNORE_RULES
        .iter()
        .map(|rule| SharedFileIgnoreRule {
            key: rule.key.to_string(),
            match_kind: rule.match_kind.as_str().to_string(),
            pattern: rule.pattern.to_string(),
            enabled: !disabled_default_rules.contains(rule.key),
        })
        .collect()
}

pub(crate) fn is_shared_file_ignore_rule(rule_key: &str) -> bool {
    DEFAULT_SHARED_FILE_IGNORE_RULES
        .iter()
        .any(|rule| rule.key == rule_key)
}

fn should_ignore_shared_file_candidate_with_policy(
    path: &Path,
    metadata: &walkdir::Metadata,
    policy: &SharedFileIgnorePolicy,
) -> bool {
    #[cfg(windows)]
    let ignored_attributes = {
        use walkdir::os::windows::MetadataExt;
        has_windows_ignored_file_attributes(metadata.file_attributes())
    };
    #[cfg(not(windows))]
    let ignored_attributes = false;
    policy.should_ignore_candidate(path, metadata.len(), ignored_attributes)
}

#[cfg(test)]
fn should_ignore_shared_file_name(file_name: &str) -> bool {
    SharedFileIgnorePolicy::default().should_ignore_file_name(file_name)
}

#[cfg(windows)]
fn has_windows_ignored_file_attributes(attributes: u32) -> bool {
    const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
    const FILE_ATTRIBUTE_TEMPORARY: u32 = 0x0000_0100;
    attributes & (FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_TEMPORARY) != 0
}

fn should_ignore_shared_directory_name(directory_name: &str) -> bool {
    const EXACT: &[&str] = &[
        ".fseventsd",
        ".spotlight-v100",
        ".temporaryitems",
        ".trashes",
        ".git",
        ".svn",
        ".hg",
        "CVS",
    ];
    const PREFIXES: &[&str] = &["._", ".nfs", ".sb-", ".syncthing."];

    EXACT
        .iter()
        .any(|name| directory_name.eq_ignore_ascii_case(name))
        || PREFIXES
            .iter()
            .any(|prefix| starts_with_ascii_case_insensitive(directory_name, prefix))
}

fn starts_with_ascii_case_insensitive(value: &str, prefix: &str) -> bool {
    value
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn ends_with_ascii_case_insensitive(value: &str, suffix: &str) -> bool {
    value
        .get(value.len().saturating_sub(suffix.len())..)
        .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

/// Enumerate the regular files under a shared-directory root tree.
///
/// This walk is intentionally synchronous and recursive (via `walkdir`), so it
/// MUST NOT be invoked directly from an async context: async callers wrap it in
/// `tokio::task::spawn_blocking` so the (potentially large) blocking scan never
/// stalls a tokio worker thread.
///
/// `walkdir` descends the full tree and uses its own loop detection for symlink
/// cycles. A single unreadable entry (permissions, vanished file, broken
/// symlink) is logged and skipped instead of aborting the whole scan, so the
/// readable files are still collected.
#[cfg(test)]
pub(crate) fn collect_shared_directory_files(
    root: &Path,
    output: &mut Vec<ScannedSharedFile>,
) -> Result<usize> {
    collect_shared_directory_files_with_policy(
        root,
        output,
        &SharedFileIgnorePolicy::default(),
        false,
    )
}

fn collect_shared_directory_files_with_policy(
    root: &Path,
    output: &mut Vec<ScannedSharedFile>,
    policy: &SharedFileIgnorePolicy,
    strict: bool,
) -> Result<usize> {
    Ok(walk_shared_root(
        root,
        policy,
        strict,
        || Ok(()),
        |file| {
            output.push(file);
            Ok(())
        },
    )?
    .skipped)
}

struct WalkCoverage {
    skipped: usize,
    incomplete: bool,
}

fn walk_shared_root(
    root: &Path,
    policy: &SharedFileIgnorePolicy,
    strict: bool,
    check_active: impl Fn() -> Result<()>,
    mut visit: impl FnMut(ScannedSharedFile) -> Result<()>,
) -> Result<WalkCoverage> {
    let mut incomplete = false;
    let mut disk_key = scanned_disk_keys(root);
    // Operator-facing shared-directory boundary: walk the root through the
    // long-path helper so a shared tree deeper than the legacy MAX_PATH (260)
    // limit is still enumerated. The verbatim root flows into every entry path
    // walkdir produces, so the ingest read path inherits the long-path form.
    // (Operator-rule scope: shared-directory trees -- see long_path.rs.)
    let root = long_path(root);
    let root = root.as_path();
    let mut skipped = 0;
    let mut walker = WalkDir::new(root)
        .max_open(SHARED_SCAN_MAX_OPEN_DIRECTORIES)
        .follow_links(false)
        .into_iter();
    loop {
        // Check even directories and ignored entries. None of these reach
        // the file visitor, and an ignored tree can still be very wide.
        check_active()?;
        let Some(entry) = walker.next() else { break };
        if let Ok(item) = &entry
            && item.depth() != 0
            && item.file_type().is_dir()
            && should_ignore_shared_directory_name(&item.file_name().to_string_lossy())
        {
            walker.skip_current_dir();
            skipped += 1;
            continue;
        }
        #[cfg(test)]
        let entry = match entry {
            Ok(item)
                if policy
                    .unreadable
                    .as_deref()
                    .is_some_and(|path| item.path() != path && item.path().starts_with(path)) =>
            {
                continue;
            }
            Ok(item)
                if item.file_type().is_dir()
                    && policy.unreadable.as_deref() == Some(item.path()) =>
            {
                Err(anyhow::Error::from(std::io::Error::from(
                    std::io::ErrorKind::PermissionDenied,
                )))
            }
            other => other.map_err(anyhow::Error::from),
        };
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) if strict => return Err(error).context("incomplete watched-root walk"),
            Err(error) => {
                incomplete = true;
                skipped += 1;
                tracing::warn!(
                    root = %root.display(),
                    error = %error,
                    "skipping unreadable shared-directory entry",
                );
                continue;
            }
        };
        if entry.file_type().is_file() {
            let metadata = entry.metadata();
            #[cfg(test)]
            let metadata = if policy.unreadable.as_deref() == Some(entry.path()) {
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into())
            } else {
                metadata.map_err(anyhow::Error::from)
            };
            let metadata = match metadata {
                Ok(metadata) => metadata,
                Err(error) if strict => {
                    return Err(error).context("failed to stat watched-root candidate");
                }
                Err(error) => {
                    incomplete = true;
                    skipped += 1;
                    tracing::warn!(
                        path = %entry.path().display(),
                        error = %error,
                        "skipping unreadable shared file candidate",
                    );
                    continue;
                }
            };
            if should_ignore_shared_file_candidate_with_policy(entry.path(), &metadata, policy) {
                skipped += 1;
                continue;
            }
            let file = ScannedSharedFile::from_scan(
                entry.into_path(),
                metadata.len(),
                disk_key(&metadata),
            );
            anyhow::ensure!(
                !strict || file.source_fingerprint.is_some(),
                "failed to identify watched-root candidate"
            );
            if file.source_fingerprint.is_none() {
                incomplete = true;
            }
            visit(file)?;
        }
    }
    Ok(WalkCoverage {
        skipped,
        incomplete,
    })
}

/// Collect a bounded candidate window for a cold profile's first publishable
/// cohort. This deliberately repeats only a few thousand metadata entries; it
/// never performs payload reads and cannot turn into a second full-tree walk.
fn collect_initial_publish_candidates(
    root: &Path,
    output: &mut Vec<ScannedSharedFile>,
    policy: &SharedFileIgnorePolicy,
    storage: &mut DownloadStorageExclusions<'_>,
) -> Result<usize> {
    let mut disk_key = scanned_disk_keys(root);
    let root = long_path(root);
    let root = root.as_path();
    let skipped_intake_count = Cell::new(0usize);
    let starting_candidates = output.len();
    for entry in WalkDir::new(root)
        .max_open(SHARED_SCAN_MAX_OPEN_DIRECTORIES)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            if entry.depth() == 0 || !entry.file_type().is_dir() {
                return true;
            }
            if should_ignore_shared_directory_name(&entry.file_name().to_string_lossy()) {
                skipped_intake_count.set(skipped_intake_count.get() + 1);
                return false;
            }
            true
        })
        .take(INITIAL_PUBLISH_SCAN_ENTRY_LIMIT)
    {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                skipped_intake_count.set(skipped_intake_count.get() + 1);
                tracing::warn!(
                    root = %root.display(),
                    error = %error,
                    "skipping unreadable initial-publish candidate",
                );
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        if storage.contains_file(entry.path())? {
            skipped_intake_count.set(skipped_intake_count.get() + 1);
            continue;
        }
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                skipped_intake_count.set(skipped_intake_count.get() + 1);
                tracing::warn!(
                    path = %entry.path().display(),
                    error = %error,
                    "skipping unreadable initial-publish file candidate",
                );
                continue;
            }
        };
        if should_ignore_shared_file_candidate_with_policy(entry.path(), &metadata, policy) {
            skipped_intake_count.set(skipped_intake_count.get() + 1);
            continue;
        }
        output.push(ScannedSharedFile::from_scan(
            entry.into_path(),
            metadata.len(),
            disk_key(&metadata),
        ));
        if output.len().saturating_sub(starting_candidates) >= INITIAL_PUBLISH_CANDIDATE_LIMIT {
            break;
        }
    }
    Ok(skipped_intake_count.get())
}

fn select_initial_publish_cohort(mut candidates: Vec<ScannedSharedFile>) -> Vec<ScannedSharedFile> {
    candidates.sort_by(|left, right| left.path.cmp(&right.path));
    candidates.dedup_by(|left, right| left.path == right.path);
    candidates.sort_by(|left, right| {
        left.file_size
            .cmp(&right.file_size)
            .then_with(|| left.path.cmp(&right.path))
    });

    let mut selected = Vec::new();
    let mut selected_bytes = 0u64;
    for candidate in candidates {
        if selected.len() >= INITIAL_PUBLISH_COHORT_FILE_LIMIT {
            break;
        }
        let next_bytes = selected_bytes.saturating_add(candidate.file_size);
        // Always select the smallest candidate, even when a library contains
        // only very large media. At least one completed hash is required before
        // a cold profile has anything real to publish.
        if !selected.is_empty() && next_bytes > INITIAL_PUBLISH_COHORT_BYTE_LIMIT {
            continue;
        }
        selected_bytes = next_bytes;
        selected.push(candidate);
    }
    selected
}

async fn scan_initial_publish_cohort(core: &EmulebbCore) -> Result<(u64, Vec<ScannedSharedFile>)> {
    sync_implicit_shared_directory_roots(core).await?;
    let roots = root_descriptors(core).await?;
    let crate::shared_dir_monitor::RootIoResult::Inspected(roots) =
        crate::shared_dir_monitor::run_root_io(
            core,
            crate::shared_dir_monitor::RootIoRequest::Inspect(roots),
        )
        .await?
    else {
        unreachable!()
    };
    let policy = load_shared_file_ignore_policy(core)?;
    let metadata = core.metadata_store.clone();
    tokio::task::spawn_blocking(move || -> Result<_> {
        let mut candidates = Vec::new();
        let mut storage = DownloadStorageExclusions::new(&metadata)?;
        for (root, _) in roots.into_iter().filter(|(_, observed)| *observed) {
            collect_initial_publish_candidates(&root.path, &mut candidates, &policy, &mut storage)
                .with_context(|| {
                    format!(
                        "failed to scan initial publish candidates in {}",
                        root.path.display()
                    )
                })?;
        }
        Ok((policy.revision(), select_initial_publish_cohort(candidates)))
    })
    .await?
}

/// Async-safe wrapper around [`collect_shared_directory_files`] for every root.
///
/// The blocking `walkdir` scan is dispatched onto `tokio`'s blocking thread
/// pool via `spawn_blocking`, so async callers never run the (potentially large)
/// recursive filesystem walk on a runtime worker thread.
pub(crate) async fn scan_shared_directory_roots(
    roots: Vec<MetadataSharedDirectoryRoot>,
    policy: Arc<SharedFileIgnorePolicy>,
    metadata: MetadataStore,
    keep_running: impl Fn() -> bool + Send + 'static,
) -> Result<SharedScanResult> {
    let owner = Arc::new(());
    let waiter = Arc::downgrade(&owner);
    let result = tokio::task::spawn_blocking(move || -> Result<SharedScanResult> {
        let check_active = || ensure_scan_active(waiter.strong_count() != 0 && keep_running());
        // Claim before the walk even if every file will fit inline. This
        // reclaims interrupted stages and fences a late predecessor's flush.
        let stage = metadata.begin_scan_inventory(check_active)?;
        let mut scan = SharedScanResult {
            ignore_rules_revision: policy.revision(),
            stage: None,
            staged_payload_bytes: 0,
            files: Vec::new(),
            root_files: Vec::new(),
            inaccessible_roots: Vec::new(),
            skipped_intake_count: 0,
        };
        let mut inventory = inventory::Inventory::new(stage);
        let check_exclusions = metadata.delivery_output_exclusions_present()?;
        let mut storage = DownloadStorageExclusions::new(&metadata)?;
        for root in roots {
            check_active()?;
            let root_path = root.path;
            let watermark = metadata.shared_root_scan_watermark(&root_path)?;
            anyhow::ensure!(
                watermark.ignore_rules_revision() == policy.revision(),
                SharedIgnorePolicyChanged
            );
            if !std::fs::metadata(long_path(&root_path)).is_ok_and(|metadata| metadata.is_dir()) {
                scan.inaccessible_roots.push((root_path, watermark));
                continue;
            }
            let index = scan.root_files.len();
            let mut observations = 0;
            // A filesystem miss is represented by WalkCoverage. Errors from
            // the inventory itself must never masquerade as an offline root.
            let coverage = walk_shared_root(&root_path, &policy, false, check_active, |file| {
                check_active()?;
                if storage.contains_file(&file.path)?
                    || (check_exclusions && metadata.delivery_output_is_excluded(&file.path)?)
                {
                    return Ok(());
                }
                inventory.push(&metadata, index, watermark, file)?;
                observations += 1;
                Ok(())
            })?;
            scan.skipped_intake_count += coverage.skipped;
            scan.root_files.push(ScannedRootSnapshot {
                root: root_path,
                watermark,
                files: Vec::new(),
                observations,
                stage: None,
                incomplete: coverage.incomplete,
            });
        }
        check_active()?;
        inventory.finish(&metadata, &mut scan)?;
        Ok(scan)
    })
    .await?;
    drop(owner);
    result
}

fn ensure_scan_active(active: bool) -> Result<()> {
    anyhow::ensure!(active, crate::persistence_owner::PersistenceError::Closing);
    Ok(())
}

pub(crate) struct SharedScanResult {
    staged_payload_bytes: usize,
    stage: Option<(emulebb_metadata::MetadataScanInventory, usize)>,
    ignore_rules_revision: u64,
    files: Vec<ScannedSharedFile>,
    root_files: Vec<ScannedRootSnapshot>,
    inaccessible_roots: Vec<(PathBuf, MetadataRootScanWatermark)>,
    skipped_intake_count: usize,
}

async fn withdraw_failed_scan_roots(
    core: &EmulebbCore,
    roots: Vec<(PathBuf, MetadataRootScanWatermark)>,
) -> Result<bool> {
    use crate::shared_dir_monitor::RootSqlResult;
    if roots.is_empty() {
        return Ok(false);
    }

    let mut previously_withdrawn = false;
    let (mut slot, mutation) = loop {
        let epoch = core.ed2k_transfers.root_observation_epoch().await;
        let mut slot = core.shared_root_sql.lock().await;
        if let Some(task) = slot.as_mut() {
            let result = task.await;
            slot.take();
            match result {
                Ok(Ok(RootSqlResult::Mutation(changed))) => previously_withdrawn |= changed,
                Ok(Ok(RootSqlResult::Descriptors(_))) => {}
                Ok(Err(error)) => {
                    core.shared_root_fault.store(true, Ordering::Release);
                    return Err(error);
                }
                Err(error) => {
                    core.shared_root_fault.store(true, Ordering::Release);
                    return Err(error.into());
                }
            }
        }
        if core.lifecycle_state_name() != "running" {
            return Err(crate::persistence_owner::PersistenceError::Closing.into());
        }
        // WHY: settle the previous worker's clean fence first. Conditional
        // begin does not wait for an odd epoch while the SQL slot is held.
        if let Some(mutation) = core
            .ed2k_transfers
            .begin_observed_root_mutation(epoch)
            .await?
        {
            break (slot, mutation);
        }
    };
    if core.lifecycle_state_name() != "running" {
        let clean_epoch = mutation.finish();
        drop(slot);
        if let Some(epoch) = clean_epoch {
            core.ed2k_transfers
                .finish_scoped_root_publication(epoch)
                .await;
        }
        return Err(crate::persistence_owner::PersistenceError::Closing.into());
    }
    let metadata = core.metadata_store.clone();
    let runtime = Arc::clone(&core.ed2k_transfers);
    let unpublished = Arc::clone(&core.shared_root_unpublished);
    let fault = Arc::clone(&core.shared_root_fault);
    *slot = Some(tokio::spawn(async move {
        let result = tokio::task::spawn_blocking(move || {
            let result = metadata.withdraw_failed_root_scans(roots);
            if matches!(result, Ok(true)) {
                unpublished.store(true, Ordering::Release);
            }
            (result, mutation.finish())
        })
        .await;
        let (result, clean_epoch) = match result {
            Ok(result) => result,
            Err(error) => {
                fault.store(true, Ordering::Release);
                return Err(error.into());
            }
        };
        let changed = match result {
            Ok(changed) => changed,
            // WHY: a superseded scan rolled back the entire batch and is
            // normal even if its waiter is gone. The reload checks its own
            // generation again before continuing.
            Err(error) if error.is::<SharedIgnorePolicyChanged>() => false,
            Err(error) => return Err(error),
        };
        if !changed && let Some(epoch) = clean_epoch {
            runtime.finish_scoped_root_publication(epoch).await;
        }
        Ok(RootSqlResult::Mutation(changed))
    }));
    let settled = slot.as_mut().expect("failed scan batch is installed").await;
    slot.take();
    match settled {
        Ok(Ok(RootSqlResult::Mutation(changed))) => Ok(changed || previously_withdrawn),
        Ok(Ok(RootSqlResult::Descriptors(_))) => unreachable!(),
        Ok(Err(error)) => Err(error),
        Err(error) => {
            core.shared_root_fault.store(true, Ordering::Release);
            Err(error.into())
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReloadPublication {
    Reused,
    Rebuilt,
}

async fn publish_reload_catalog(
    core: &EmulebbCore,
    withdrawn: bool,
    keep_running: impl Fn() -> bool + Send + Sync + 'static,
) -> Result<Option<ReloadPublication>> {
    if !keep_running() {
        return Ok(None);
    }
    let pending_epoch = if withdrawn || core.shared_root_unpublished.load(Ordering::Acquire) {
        Some(core.ed2k_transfers.root_observation_epoch().await)
    } else {
        None
    };
    if pending_epoch.is_none()
        && !core.shared_root_fault.load(Ordering::Acquire)
        && core
            .ed2k_transfers
            .can_reuse_complete_shared_catalog()
            .await?
    {
        tracing::info!(
            catalog_reused = true,
            "reused current share catalog after reload"
        );
        return Ok(keep_running().then_some(ReloadPublication::Reused));
    }
    tracing::info!("shared-directory reload rebuilding complete catalog");
    let published = core
        .ed2k_transfers
        .refresh_complete_shared_catalog_while(keep_running)
        .await?
        .is_some();
    if published && let Some(epoch) = pending_epoch {
        crate::shared_dir_monitor::clear_published_root_sql(core, epoch).await;
    }
    Ok(published.then_some(ReloadPublication::Rebuilt))
}

async fn persist_scanned_roots(
    core: &EmulebbCore,
    root_files: Vec<ScannedRootSnapshot>,
) -> Result<()> {
    // Arm before the first blocking commit. A cancelled waiter or a failure
    // on another root must not strand a committed partial observation.
    let missed: HashSet<_> = root_files
        .iter()
        .filter(|scan| scan.incomplete)
        .map(|scan| scan.root.clone())
        .collect();
    let complete = missed.is_empty();
    if !complete {
        schedule_incomplete_roots(core, missed);
    }
    let inventory = root_files.first().and_then(|root| root.stage);
    let owner = Arc::new(());
    for ScannedRootSnapshot {
        root,
        watermark,
        files,
        stage,
        observations: _,
        incomplete,
    } in root_files
    {
        ensure_scan_active(!core.is_shutting_down())?;
        let normalized_root = long_path(&root);
        let metadata = core.metadata_store.clone();
        let waiter = Arc::downgrade(&owner);
        let runtime = core.clone();
        let root_mutation = core.ed2k_transfers.begin_category_root_mutation().await?;
        let result = tokio::task::spawn_blocking(move || {
            let check_active =
                || ensure_scan_active(waiter.strong_count() != 0 && !runtime.is_shutting_down());
            check_active()?;
            let before = metadata.share_catalog_revision()?;
            let mut storage = DownloadStorageExclusions::new(&metadata)?;
            if let Some(stage) = stage {
                inventory::validate_root(
                    &metadata,
                    stage,
                    watermark,
                    &normalized_root,
                    &mut storage,
                    check_active,
                )?;
                metadata.commit_scan_inventory_root(
                    &root,
                    &watermark,
                    stage,
                    incomplete,
                    check_active,
                )?;
                if incomplete {
                    return Ok(None);
                }
            } else {
                let mut members = Vec::with_capacity(files.len());
                for file in files {
                    check_active()?;
                    if let Some(fingerprint) = file.source_fingerprint
                        && let Ok(relative) = file.path.strip_prefix(&normalized_root)
                        && storage.verifies_public_file(&file.path, &fingerprint)?
                    {
                        let relative = relative.to_path_buf();
                        members.push((file.path, relative, fingerprint));
                    }
                }
                check_active()?;
                if incomplete {
                    metadata.apply_incomplete_root_scan(&root, &watermark, members)?;
                    return Ok(None);
                }
                metadata.replace_root_memberships(&root, &watermark, members)?;
            }
            // Compare the committed result, including session verification,
            // before releasing the root owner. A previous dirty epoch cannot
            // be cleared by an unchanged sibling.
            Ok::<_, anyhow::Error>(if before == metadata.share_catalog_revision()? {
                root_mutation.finish()
            } else {
                None
            })
        })
        .await?;
        // The loss owner schedules recovery when the root is ready again.
        // Finish the other roots and publish their committed catalog normally.
        match result {
            Err(error) if error.is::<RootScanSuperseded>() => continue,
            result => {
                if let Some(epoch) = result? {
                    core.ed2k_transfers
                        .finish_scoped_root_publication(epoch)
                        .await;
                }
            }
        }
    }
    if let Some(stage) = inventory {
        let metadata = core.metadata_store.clone();
        tokio::task::spawn_blocking(move || metadata.finish_scan_inventory(stage)).await??;
    }
    if complete {
        schedule_incomplete_roots(core, HashSet::new());
    }
    Ok(())
}

// WHY: root admission outlives hashing. Retain only its path and fingerprint,
// rather than a second copy of every planning key and disk identifier.
struct ScannedRootMember {
    path: PathBuf,
    source_fingerprint: Option<NativeFileFingerprint>,
}

struct ScannedRootSnapshot {
    root: PathBuf,
    watermark: MetadataRootScanWatermark,
    files: Vec<ScannedRootMember>,
    observations: usize,
    stage: Option<emulebb_metadata::MetadataScanInventory>,
    incomplete: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct ScannedSharedFile {
    path: PathBuf,
    key: PathBuf,
    disk_key: Arc<str>,
    file_size: u64,
    source_fingerprint: Option<NativeFileFingerprint>,
}

impl ScannedSharedFile {
    fn from_scan(path: PathBuf, observed_size: u64, disk_key: Arc<str>) -> Self {
        let (key, file_size, source_fingerprint) =
            Ed2kTransferRuntime::scanned_source_identity_with_size(&path, observed_size);
        Self {
            path,
            key,
            disk_key,
            file_size,
            source_fingerprint,
        }
    }
}

// ---------------------------------------------------------------------------
// Core orchestration (kept out of lib.rs to respect its frozen line budget).
//
// These free functions take `&EmulebbCore` and drive the full shared-directory
// scan + MD4/ed2k hash. A child module may read its ancestor's private items, so
// they touch the core's private `state` / `shared_hashing_count` fields directly
// and reuse the native-path ingest primitive so MD4/AICH/catalog stay consistent.
// `lib.rs` keeps only thin entry methods that delegate here.
// ---------------------------------------------------------------------------

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};

use emulebb_ed2k::ed2k_transfer::{DownloadStorageExclusions, Ed2kTransferRuntime};
use emulebb_metadata::MetadataSharedSourceFailure;

use crate::physical_disk::scanned_disk_keys;
use crate::{EmulebbCore, LocalShare};

#[cfg(test)]
use crate::LocalShareCreate;

/// Resets the live `hashingCount` to 0 on any exit path (success, hash error, or
/// panic unwind) so a failed/aborted reload never leaves a stale non-zero count.
struct HashingCountGuard(Arc<AtomicI64>);

impl Drop for HashingCountGuard {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Relaxed);
    }
}

/// Live `hashingCount` snapshot for the REST surface: files still pending the
/// initial hash in the background reload worker (0 when idle / fully indexed).
pub(crate) fn hashing_count_snapshot(core: &EmulebbCore) -> i64 {
    core.shared_hashing_count.load(Ordering::Relaxed).max(0)
}

/// Scan the configured shared roots and return the deduped, sorted file list.
async fn scan_shared_files(core: &EmulebbCore) -> Result<SharedScanResult> {
    sync_implicit_shared_directory_roots(core).await?;
    #[cfg(target_os = "linux")]
    crate::shared_dir_monitor::refresh_shared_watch_for_scan(core).await?;
    let roots = effective_shared_directory_roots(core).await?;
    scan_current_roots(core, roots).await
}

async fn scan_current_roots(
    core: &EmulebbCore,
    roots: Vec<MetadataSharedDirectoryRoot>,
) -> Result<SharedScanResult> {
    let policy = load_shared_file_ignore_policy(core)?;
    let runtime = core.clone();
    scan_shared_directory_roots(roots, policy, core.metadata_store.clone(), move || {
        !runtime.is_shutting_down()
    })
    .await
}

#[derive(Default)]
pub(crate) struct SharedFileIgnoreCache {
    policy: std::sync::Mutex<Option<Arc<SharedFileIgnorePolicy>>>,
}

pub(crate) fn load_shared_file_ignore_policy(
    core: &EmulebbCore,
) -> Result<Arc<SharedFileIgnorePolicy>> {
    let mut cache = core
        .shared_file_ignore_cache
        .policy
        .lock()
        .map_err(|_| anyhow::anyhow!("shared ignore cache lock poisoned"))?;
    if let Some(policy) = &*cache
        && policy.revision() == core.metadata_store.shared_ignore_rules_revision()
    {
        return Ok(Arc::clone(policy));
    }
    // WHY: a scan can keep an immutable snapshot, while every ingest admission
    // observes rule edits before opening a new file.
    let (revision, patterns, disabled) = core.metadata_store.shared_ignore_rules_snapshot()?;
    let policy = Arc::new(SharedFileIgnorePolicy::new(revision, patterns, disabled)?);
    *cache = Some(Arc::clone(&policy));
    Ok(policy)
}

fn check_scan_ignore_policy(core: &EmulebbCore, revision: u64) -> Result<()> {
    anyhow::ensure!(
        core.metadata_store.shared_ignore_rules_revision() == revision,
        SharedIgnorePolicyChanged
    );
    Ok(())
}

/// Outcome of partitioning a freshly scanned shared-file list against the
/// persisted share-in-place index: the files that still need (re)hashing plus a
/// count of unchanged files skipped (for logging / the live `hashingCount`).
#[derive(Clone)]
struct ReloadHashTarget {
    /// Runtime-only progress identity for this reload plan.
    id: String,
    /// Stable order inside the latest reload plan.
    order: usize,
    /// Backing storage key used to group hashing progress.
    disk_key: Arc<str>,
    /// The scanned file to (re)hash via `share_local_file`.
    path: PathBuf,
    /// Why this path needs hashing in the latest incremental plan.
    reason: String,
    /// Long-path-normalized source identity key used by the durable failure cache.
    key: PathBuf,
    /// File size captured at planning time.
    file_size: u64,
    /// Native file fingerprint captured at planning time, when available.
    source_fingerprint: Option<NativeFileFingerprint>,
}

struct ReusedReloadShare {
    /// File hash reused because the persisted native fingerprint safely matches.
    file_hash: String,
    /// The scanned source path this share was reused for. Registered in
    /// `monitor_shared_hashes` at reload time so the live directory monitor can
    /// resolve and de-offer this file if its source is later deleted (HASH-1).
    source_path: PathBuf,
    /// Native file fingerprint in the reused source identity.
    source_fingerprint: Option<NativeFileFingerprint>,
}

struct ReloadPlan<T = Vec<ReloadHashTarget>> {
    /// Files that are new, changed, coarse-timestamped, or lack a fingerprint.
    to_hash: T,
    /// Scanned files reused from the persisted index without rehashing. Used to
    /// resolve their `Localshare`s for the reload result so an unchanged file
    /// still appears in the returned set.
    reused_shares: Vec<ReusedReloadShare>,
    /// Live reload counters for REST/WebUI progress.
    stats: ReloadPlanStats,
}

#[derive(Debug, Clone, Default)]
struct ReloadPlanStats {
    scanned_count: usize,
    planned_hash_count: usize,
    reused_count: usize,
    new_count: usize,
    changed_count: usize,
    escaped_display_path_count: usize,
    missing_fingerprint_count: usize,
    stat_failed_count: usize,
    skipped_failed_count: usize,
    skipped_intake_count: usize,
    pruned_count: usize,
    stale_hash_count: usize,
    planned_hash_bytes: u64,
}

impl ReloadPlanStats {
    fn into_diagnostics(
        self,
        phase: &str,
        running: bool,
        pending: bool,
    ) -> SharedDirectoryReloadProgress {
        SharedDirectoryReloadProgress {
            phase: phase.to_string(),
            error_code: None,
            running,
            pending,
            scanned_count: self.scanned_count,
            planned_hash_count: self.planned_hash_count,
            reused_count: self.reused_count,
            new_count: self.new_count,
            changed_count: self.changed_count,
            escaped_display_path_count: self.escaped_display_path_count,
            missing_fingerprint_count: self.missing_fingerprint_count,
            stat_failed_count: self.stat_failed_count,
            skipped_failed_count: self.skipped_failed_count,
            skipped_intake_count: self.skipped_intake_count,
            pruned_count: self.pruned_count,
            stale_hash_count: self.stale_hash_count,
            disk_count: 0,
            active_hash_count: 0,
            hashed_count: 0,
            failed_hash_count: 0,
            planned_hash_bytes: self.planned_hash_bytes,
            completed_hash_bytes: 0,
            planned_read_bytes: self.planned_hash_bytes,
            completed_read_bytes: 0,
            read_rate_bytes_per_sec: 0,
            started_at: None,
            started: None,
            updated_at: None,
            active: Vec::new(),
            recent: Vec::new(),
            upcoming: Vec::new(),
            disks: Vec::new(),
        }
    }
}

pub(crate) fn reload_progress_snapshot(core: &EmulebbCore) -> SharedDirectoryReloadProgress {
    // WHY: independent atomic reads can combine an old idle worker with a
    // consumed pending bit and report false completion. Capture both flags from
    // one coordinator state while following the writer's control/progress order.
    let control = core
        .shared_reload_control
        .state
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let mut snapshot = match core.shared_directory_reload_progress.lock() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    };
    snapshot.running = control.running && !control.sleeping;
    snapshot.pending = control.pending;
    snapshot
}

fn record_reload_progress(
    core: &EmulebbCore,
    update: impl FnOnce(&mut SharedDirectoryReloadProgress),
) {
    let mut progress = match core.shared_directory_reload_progress.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    update(&mut progress);
    progress.running = core.shared_reload_running.load(Ordering::Acquire);
    progress.pending = core.shared_reload_pending.load(Ordering::Acquire);
}

fn current_time_s() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .unwrap_or(0)
}

fn target_read_bytes_total(file_size: u64) -> u64 {
    file_size
}

fn target_name(path: &Path) -> String {
    emulebb_metadata::NativePath::from(path)
        .display_file_name()
        .unwrap_or_default()
}

fn reload_hash_target(
    path: PathBuf,
    key: PathBuf,
    disk_key: Arc<str>,
    file_size: u64,
    source_fingerprint: Option<NativeFileFingerprint>,
    reason: &str,
) -> ReloadHashTarget {
    ReloadHashTarget {
        id: String::new(),
        order: 0,
        disk_key,
        path,
        reason: reason.to_string(),
        key,
        file_size,
        source_fingerprint,
    }
}

/// Decide which scanned files actually need (re)hashing on this reload.
///
/// A scanned file whose path and native fingerprint match a verified local
/// instance reuses its content identity without reading the payload again.
/// New or changed files are hashed.
///
/// The directory walk supplies the normalized path and fingerprint used here,
/// avoiding a second metadata lookup for every file. Files selected for hashing
/// are re-stat-ed by ingest immediately before their payload is read.
async fn plan_incremental_reload(
    core: &EmulebbCore,
    files: Vec<ScannedSharedFile>,
) -> Result<ReloadPlan> {
    plan_incremental_reload_for(core, files, ReloadScope::Full).await
}

enum ReloadScope {
    Inventory(emulebb_metadata::MetadataScanInventory),
    Full,
    Partial,
    Bootstrap,
    WatchRecovery,
}

async fn plan_incremental_reload_for(
    core: &EmulebbCore,
    files: Vec<ScannedSharedFile>,
    scope: ReloadScope,
) -> Result<ReloadPlan> {
    plan_incremental_reload_at(core, files, scope, current_time_s()).await
}

async fn plan_incremental_reload_at(
    core: &EmulebbCore,
    files: Vec<ScannedSharedFile>,
    scope: ReloadScope,
    now: i64,
) -> Result<ReloadPlan> {
    let metadata = core.metadata_store.clone();
    let failure_entries = if matches!(
        scope,
        ReloadScope::WatchRecovery | ReloadScope::Inventory(_)
    ) {
        // A recovery attempt can repair transient failures on unchanged
        // files. Reuse verified fingerprints before taking any payload reads.
        Vec::new()
    } else {
        load_shared_source_failures(core).await?
    };
    tokio::task::spawn_blocking(move || {
        // WHY: a warm scan already retains the catalog and current inventory.
        // Keep only compact pruning identities; read fingerprints by path.
        let original_identities = if matches!(scope, ReloadScope::Full) {
            metadata.local_reload_identities()?
        } else {
            Vec::new()
        };
        let failure_entries = if let ReloadScope::Inventory(stage) = scope {
            metadata.scan_inventory_failures(stage, files.iter().map(|file| &file.key))?
        } else {
            failure_entries
        };
        let failures = failure_entries
            .into_iter()
            .map(|failure| (failure.source_path.clone(), failure))
            .collect::<HashMap<_, _>>();
        let mut stats = ReloadPlanStats {
            scanned_count: files.len(),
            ..ReloadPlanStats::default()
        };
        let mut to_hash = Vec::new();
        let mut reused_shares = Vec::new();
        let mut scanned_source_ids = HashSet::with_capacity(files.len());
        let mut kept_hashes = HashSet::new();
        for file in files {
            let ScannedSharedFile {
                path,
                key,
                disk_key,
                file_size: size,
                source_fingerprint: fingerprint,
            } = file;
            let native_path = NativePath::from(path);
            if native_path.requires_escaped_display() {
                stats.escaped_display_path_count += 1;
                if matches!(scope, ReloadScope::Full | ReloadScope::Inventory(_)) {
                    tracing::warn!(
                        path = %native_path.display_path(),
                        "shared file path requires escaped Unicode display representation",
                    );
                }
            }
            let path = native_path.into_path_buf();
            let cached = metadata.local_reload_entry(&key)?;
            if let Some(entry) = &cached {
                scanned_source_ids.insert(entry.path_id);
            }
            if fingerprint.is_none() {
                // WHY: failure to inspect a file is not evidence of changed
                // bytes. Retry its metadata later without scheduling a payload read.
                stats.missing_fingerprint_count += 1;
                stats.stat_failed_count += 1;
                continue;
            }
            if unchanged_failure(&failures, &key, fingerprint.as_ref(), now) {
                stats.skipped_failed_count += 1;
                continue;
            }
            match cached {
                // Reuse only when the persisted native fingerprint safely
                // matches the current filesystem state.
                Some(entry) => {
                    kept_hashes.insert(entry.file_hash);
                    let file_hash = Ed2kHash::from_bytes(entry.file_hash).to_string();
                    if fingerprint
                        .as_ref()
                        .is_some_and(|current| entry.source_fingerprint.safely_matches(current))
                    {
                        stats.reused_count += 1;
                        reused_shares.push(ReusedReloadShare {
                            file_hash,
                            source_path: path,
                            source_fingerprint: fingerprint,
                        });
                    } else {
                        stats.planned_hash_count += 1;
                        stats.stale_hash_count += 1;
                        stats.changed_count += 1;
                        to_hash.push(reload_hash_target(
                            path,
                            key,
                            disk_key,
                            size,
                            fingerprint,
                            "changed",
                        ));
                    }
                }
                None => {
                    // WHY: an added root may expose an existing file through a
                    // directory alias. Reuse only the accepted live identity and
                    // its full safe fingerprint, never an imported name hint.
                    if let Some(current) = fingerprint.as_ref()
                        && let Some(existing) = metadata.reusable_local_file_by_identity(current)?
                    {
                        if !DownloadStorageExclusions::new(&metadata)?
                            .verifies_public_file(&key, current)?
                        {
                            continue;
                        }
                        let evidence = emulebb_metadata::NativeFileIdentityEvidence::new(
                            current.identity,
                            existing.secondary_identity,
                        )?;
                        metadata.upsert_local_file_instance(
                            &key,
                            &existing.file_hash,
                            current,
                            evidence,
                        )?;
                        kept_hashes.insert(existing.file_hash.parse::<Ed2kHash>()?.0);
                        stats.reused_count += 1;
                        reused_shares.push(ReusedReloadShare {
                            file_hash: existing.file_hash,
                            source_path: path,
                            source_fingerprint: fingerprint,
                        });
                        continue;
                    }
                    stats.planned_hash_count += 1;
                    stats.new_count += 1;
                    to_hash.push(reload_hash_target(
                        path,
                        key,
                        disk_key,
                        size,
                        fingerprint,
                        "new",
                    ));
                }
            }
        }
        stats.pruned_count = original_identities
            .iter()
            .filter(|(path_id, hash)| {
                !scanned_source_ids.contains(path_id) && !kept_hashes.contains(hash)
            })
            .count();
        if let ReloadScope::Inventory(stage) = scope {
            metadata.keep_scan_hashes(stage, kept_hashes)?;
        }
        stats.planned_hash_bytes = to_hash.iter().map(|target| target.file_size).sum();
        Ok::<_, anyhow::Error>(ReloadPlan {
            to_hash,
            reused_shares,
            stats,
        })
    })
    .await?
}

async fn load_shared_source_failures(
    core: &EmulebbCore,
) -> Result<Vec<MetadataSharedSourceFailure>> {
    let metadata = core.metadata_store.clone();
    tokio::task::spawn_blocking(move || metadata.shared_source_failures())
        .await
        .map_err(anyhow::Error::from)?
}

// Persistent sharing conflicts should cost at most one attempt per minute
// across normal reloads, including bootstrap and the following full walk.
const INGEST_IO_FAILURE: &str = "ingest I/O failed";
const INGEST_FAILURE: &str = "ingest failed";
const IO_RETRY_SECONDS: i64 = 60;
const INGEST_RETRY_SECONDS: i64 = 300;

fn unchanged_failure(
    failures: &HashMap<PathBuf, MetadataSharedSourceFailure>,
    key: &Path,
    source_fingerprint: Option<&NativeFileFingerprint>,
    now: i64,
) -> bool {
    let Some(failure) = failures.get(key) else {
        return false;
    };
    // WHY: a writer can release a sharing lock without changing any file
    // metadata. Legacy generic failures also include transient read errors.
    let delay = match failure.reason.as_str() {
        INGEST_IO_FAILURE => Some(IO_RETRY_SECONDS),
        INGEST_FAILURE => Some(INGEST_RETRY_SECONDS),
        _ => None,
    };
    if delay
        .is_some_and(|seconds| !(0..seconds).contains(&now.saturating_sub(failure.updated_at_s)))
    {
        return false;
    }
    failure
        .source_fingerprint
        .as_ref()
        .zip(source_fingerprint)
        .is_some_and(|(stored, current)| stored.safely_matches(current))
}

fn elapsed_millis(started: Option<Instant>, now: Instant) -> u64 {
    started.map_or(0, |started| {
        now.saturating_duration_since(started)
            .as_millis()
            .min(u128::from(u64::MAX)) as u64
    })
}

fn refresh_reload_rates(progress: &mut SharedDirectoryReloadProgress, now: Instant) {
    // WHY: wall-clock corrections must not change measured throughput. Keep
    // elapsed-time anchors private and independent of diagnostic calendar time.
    let rate = |bytes: u64, started: Option<Instant>| {
        if started.is_some() {
            bytes.saturating_mul(1000) / elapsed_millis(started, now).max(1)
        } else {
            0
        }
    };
    progress.read_rate_bytes_per_sec = rate(progress.completed_read_bytes, progress.started);
    for active in &mut progress.active {
        active.read_rate_bytes_per_sec = rate(active.read_bytes, active.started);
    }
    for disk in &mut progress.disks {
        disk.read_rate_bytes_per_sec = rate(disk.completed_read_bytes, progress.started);
    }
}

fn target_to_queued_file(target: &ReloadHashTarget) -> SharedDirectoryHashQueuedFile {
    SharedDirectoryHashQueuedFile {
        id: target.id.clone(),
        disk_key: target.disk_key.to_string(),
        path: display_path(&target.path),
        name: target_name(&target.path),
        size_bytes: target.file_size,
        reason: target.reason.clone(),
        order: target.order,
    }
}

fn display_path(path: &Path) -> String {
    normal_path_display(path)
}

fn record_hash_target_started(core: &EmulebbCore, target: &ReloadHashTarget) {
    let now = Instant::now();
    let now_s = current_time_s();
    record_reload_progress(core, |diagnostics| {
        diagnostics.updated_at = Some(now_s);
        diagnostics.upcoming.retain(|queued| queued.id != target.id);
        diagnostics.active.push(SharedDirectoryHashActiveFile {
            id: target.id.clone(),
            disk_key: target.disk_key.to_string(),
            path: display_path(&target.path),
            name: target_name(&target.path),
            size_bytes: target.file_size,
            reason: target.reason.clone(),
            stage: "md4".to_string(),
            stage_read_bytes: 0,
            stage_total_bytes: target.file_size,
            read_bytes: 0,
            read_bytes_total: target_read_bytes_total(target.file_size),
            read_rate_bytes_per_sec: 0,
            started_at: now_s,
            started: Some(now),
            updated_at: now_s,
        });
        diagnostics.active_hash_count = diagnostics.active.len();
        if let Some(disk) = diagnostics
            .disks
            .iter_mut()
            .find(|disk| disk.disk_key == target.disk_key.as_ref())
        {
            disk.active_count += 1;
            disk.queued_count = disk.queued_count.saturating_sub(1);
            disk.current_path = Some(display_path(&target.path));
            disk.current_name = Some(target_name(&target.path));
            disk.current_stage = Some("md4".to_string());
        }
        refresh_reload_rates(diagnostics, now);
    });
}

fn record_hash_target_progress(
    progress: &std::sync::Mutex<SharedDirectoryReloadProgress>,
    running: &AtomicBool,
    pending: &AtomicBool,
    target_id: &str,
    disk_key: &str,
    event: &LocalIngestProgressEvent,
) {
    let now = Instant::now();
    let now_s = current_time_s();
    let mut diagnostics = progress
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    {
        if let Some(active) = diagnostics
            .active
            .iter_mut()
            .find(|active| active.id == target_id)
        {
            let next_read = event.file_bytes_read.min(active.read_bytes_total);
            let delta = next_read.saturating_sub(active.read_bytes);
            active.stage = event.stage.as_str().to_string();
            active.stage_read_bytes = event.stage_bytes_read.min(event.stage_bytes_total);
            active.stage_total_bytes = event.stage_bytes_total;
            active.read_bytes = next_read;
            active.updated_at = now_s;
            diagnostics.completed_read_bytes =
                diagnostics.completed_read_bytes.saturating_add(delta);
            if let Some(disk) = diagnostics
                .disks
                .iter_mut()
                .find(|disk| disk.disk_key == disk_key)
            {
                disk.completed_read_bytes = disk.completed_read_bytes.saturating_add(delta);
                disk.current_stage = Some(event.stage.as_str().to_string());
            }
        }
        diagnostics.updated_at = Some(now_s);
        refresh_reload_rates(&mut diagnostics, now);
    }
    diagnostics.running = running.load(Ordering::Acquire);
    diagnostics.pending = pending.load(Ordering::Acquire);
}

fn record_hash_target_finished(
    core: &EmulebbCore,
    target: &ReloadHashTarget,
    hash: Option<&str>,
    error: Option<&str>,
) {
    const RECENT_HASH_LIMIT: usize = 20;
    let now = Instant::now();
    let now_s = current_time_s();
    record_reload_progress(core, |diagnostics| {
        let active = diagnostics
            .active
            .iter()
            .find(|active| active.id == target.id)
            .cloned();
        diagnostics.active.retain(|active| active.id != target.id);
        let read_bytes_total = target_read_bytes_total(target.file_size);
        let read_bytes = active
            .as_ref()
            .map(|active| active.read_bytes)
            .unwrap_or(0)
            .min(read_bytes_total);
        if hash.is_some() {
            let missing = read_bytes_total.saturating_sub(read_bytes);
            diagnostics.completed_read_bytes =
                diagnostics.completed_read_bytes.saturating_add(missing);
            diagnostics.completed_hash_bytes = diagnostics
                .completed_hash_bytes
                .saturating_add(target.file_size);
            diagnostics.hashed_count += 1;
        } else {
            diagnostics.failed_hash_count += 1;
        }
        if let Some(disk) = diagnostics
            .disks
            .iter_mut()
            .find(|disk| disk.disk_key == target.disk_key.as_ref())
        {
            disk.active_count = disk.active_count.saturating_sub(1);
            if hash.is_some() {
                disk.completed_count += 1;
                disk.completed_read_bytes = disk
                    .completed_read_bytes
                    .saturating_add(read_bytes_total.saturating_sub(read_bytes));
            } else {
                disk.failed_count += 1;
            }
            disk.current_path = None;
            disk.current_name = None;
            disk.current_stage = None;
        }
        let started = active
            .as_ref()
            .and_then(|active| active.started)
            .or(diagnostics.started);
        let duration_ms = elapsed_millis(started, now).min(i64::MAX as u64) as i64;
        let final_read_bytes = if hash.is_some() {
            read_bytes_total
        } else {
            read_bytes
        };
        let average_read_rate_bytes_per_sec = if duration_ms > 0 {
            final_read_bytes
                .saturating_mul(1000)
                .saturating_div(u64::try_from(duration_ms).unwrap_or(1))
        } else {
            0
        };
        diagnostics.recent.insert(
            0,
            SharedDirectoryHashRecentFile {
                id: target.id.clone(),
                disk_key: target.disk_key.to_string(),
                path: display_path(&target.path),
                name: target_name(&target.path),
                size_bytes: target.file_size,
                reason: target.reason.clone(),
                result: if hash.is_some() { "ok" } else { "failed" }.to_string(),
                error: error.map(str::to_string),
                hash: hash.map(str::to_string),
                read_bytes: final_read_bytes,
                read_bytes_total,
                duration_ms,
                average_read_rate_bytes_per_sec,
                finished_at: now_s,
                finished: Some(now),
            },
        );
        diagnostics.recent.truncate(RECENT_HASH_LIMIT);
        diagnostics.active_hash_count = diagnostics.active.len();
        diagnostics.updated_at = Some(now_s);
        refresh_reload_rates(diagnostics, now);
    });
}

/// Synchronous core primitive: scan + hash + share the whole library, returning
/// the full set of shares once it is fully indexed.
///
/// This drives the entire (potentially very large) MD4/ed2k hash to completion
/// before it resolves, so it MUST NOT be awaited directly from a short-lived HTTP
/// request: a client timeout that drops the request future would cancel the
/// in-progress hash loop mid-library, leaving most files un-indexed. The REST
/// surface instead uses [`reload_shared_directories_detached`], which runs the
/// hash on a detached background task so it always runs to completion independent
/// of the caller. The live `hashingCount` lets a controller watch progress: it is
/// set to the file count up front and decremented per file as the hash completes,
/// reaching 0 when the library is fully indexed.
pub(crate) async fn reload_shared_directories(core: &EmulebbCore) -> Result<Vec<LocalShare>> {
    let _reload_guard = core.shared_reload_gate.lock().await;
    record_reload_progress(core, |diagnostics| {
        diagnostics.phase = "scanning".to_string();
    });
    let scan = scan_shared_files(core).await?;
    let revision = scan.ignore_rules_revision;
    check_scan_ignore_policy(core, revision)?;
    record_reload_progress(core, |diagnostics| {
        diagnostics.phase = "planning".to_string();
        diagnostics.scanned_count = scan.stage.map_or(scan.files.len(), |(_, count)| count);
        diagnostics.skipped_intake_count = scan.skipped_intake_count;
    });
    // Incremental skip: only (re)hash files whose native fingerprint is not
    // safely reusable; unchanged files keep their persisted shares.
    let withdrawn = withdraw_failed_scan_roots(core, scan.inaccessible_roots).await?;
    check_scan_ignore_policy(core, revision)?;
    let root_files = scan.root_files;
    let mut plan =
        inventory::plan_scan(core, scan.files, scan.stage, ReloadScope::Full, revision).await?;
    plan.stats.skipped_intake_count = scan.skipped_intake_count;
    record_reload_progress(core, |diagnostics| {
        *diagnostics = plan.stats.clone().into_diagnostics("hashing", true, false);
    });
    // `hashingCount` reflects only the files actually being hashed, so an
    // unchanged library reports ~0 and REST stays responsive.
    core.shared_hashing_count
        .store(plan.to_hash.len() as i64, Ordering::Relaxed);
    let _guard = HashingCountGuard(core.shared_hashing_count.clone());

    for reused in plan.reused_shares {
        // Register the source path -> hash so the live directory monitor can
        // de-offer this file if its source is deleted at runtime (HASH-1).
        register_monitor_shared_hash(
            core,
            reused.source_path,
            &reused.file_hash,
            reused.source_fingerprint,
        )
        .await;
    }
    let mut queue = plan.to_hash;
    while let Some(target) = queue.next(core).await? {
        check_scan_ignore_policy(core, revision)?;
        let source_path = target.path.clone();
        let share = match core
            .share_native_local_file_with_progress(&target.path, None, None)
            .await
        {
            Ok(share) => share,
            Err(error) => {
                if check_scan_ignore_policy(core, revision).is_ok() {
                    record_reload_target_failure(core, &target, &error).await;
                }
                return Err(error);
            }
        };
        record_reload_progress(core, |progress| {
            progress.hashed_count += 1;
            progress.completed_hash_bytes += share.size_bytes;
            progress.completed_read_bytes += share.size_bytes;
        });
        // Same HASH-1 registration for a freshly (re)hashed startup share.
        register_monitor_shared_hash(core, source_path, &share.hash, target.source_fingerprint)
            .await;
        core.shared_hashing_count.fetch_sub(1, Ordering::Relaxed);
    }
    check_scan_ignore_policy(core, revision)?;
    persist_scanned_roots(core, root_files).await?;
    // A synchronous caller receives the catalog only after its memberships and
    // complete offer projection agree, including removal of vanished copies.
    anyhow::ensure!(
        publish_reload_catalog(core, withdrawn, || true)
            .await?
            .is_some(),
        "foreground catalog rebuild did not complete"
    );
    // WHY: a verified path can be reusable before it has active membership.
    // Resolve the result after admission so those files cannot disappear from
    // a successful synchronous reload, and propagate catalog read failures.
    let shares = core
        .ed2k_transfers
        .share_entries()
        .await?
        .into_iter()
        .map(|entry| core.local_share_from_entry(entry))
        .collect();
    record_reload_progress(core, |diagnostics| {
        diagnostics.phase = "idle".to_string();
        diagnostics.disk_count = 0;
    });
    core.queue_ed2k_shared_catalog_publish();
    Ok(shares)
}

/// Record a shared file's source path -> hash in the live monitor's tracking
/// map so a runtime deletion of a startup-shared file is de-offered/de-published
/// the same way a monitor-picked-up file already is (HASH-1). The live
/// directory monitor watches the same roots the startup reload scans, so its
/// `Remove` event for a vanished startup share resolves the hash here (the file
/// is gone and can no longer be re-hashed) and drops it from the catalog.
pub(crate) async fn register_monitor_shared_hash(
    core: &EmulebbCore,
    source_path: PathBuf,
    hash: &str,
    source_fingerprint: Option<NativeFileFingerprint>,
) -> Option<crate::core_state::MonitoredSharedFile> {
    // Normalize through `long_path` so the key matches the form the live monitor
    // resolves against (see `monitor_shared_key`): the scan already walks the
    // root through `long_path`, but normalize here too so the invariant is local
    // and holds even if a caller passes a raw path.
    let key = long_path(&source_path);
    core.state.lock().await.monitor_shared_hashes.insert(
        key,
        crate::core_state::MonitoredSharedFile {
            hash: hash.to_string(),
            source_fingerprint,
        },
    )
}

/// Refresh offers after a previous path-to-content identity loses its final
/// active root member. A changed local file must never delete a download job.
pub(crate) async fn forget_stale_shares(
    core: &EmulebbCore,
    stale_hashes: &[String],
    new_hash: &str,
) {
    for stale_hash in stale_hashes
        .iter()
        .filter(|hash| !hash.eq_ignore_ascii_case(new_hash))
    {
        if let Err(error) = core
            .ed2k_transfers
            .refresh_shared_catalog_entry(stale_hash)
            .await
        {
            tracing::warn!(stale_hash, %error, "failed to refresh shared catalog after path identity changed");
        } else {
            core.queue_ed2k_shared_catalog_publish();
        }
    }
}

/// Kick a full shared-directory scan + hash on a **detached** background task and
/// return immediately, so the work runs to completion independent of the HTTP
/// request/connection that triggered it.
///
/// The blocking issue this solves: hashing a large shared library (hundreds of
/// GB) takes far longer than any reasonable HTTP timeout. Awaiting
/// [`reload_shared_directories`] inside the request handler tied the hash to the
/// request lifetime, so a client timeout cancelled the handler future and stopped
/// hashing after only a handful of files. By spawning the hash on a detached
/// `tokio` task (the core is `Clone` / `Arc`-backed), the request returns
/// promptly while `hashingCount` climbs/drains in the background and
/// `shared-files` fills in on its own.
///
/// Returns immediately after enqueueing the reload job. The queued hash count is
/// only known after the background scan/stat planning phase, so callers should
/// observe `hashingCount` instead of relying on the return value. Unlike the
/// synchronous primitive, the background worker logs and skips a file that fails
/// to hash and continues, so one bad file never aborts indexing of the rest of
/// the library.
#[derive(Default)]
pub(crate) struct ReloadControl {
    state: std::sync::Mutex<ReloadState>,
    wake: tokio::sync::Notify,
}

#[derive(Default)]
struct ReloadState {
    retry: Option<(tokio::time::Instant, Arc<HashSet<PathBuf>>)>,
    sleeping: bool,
    reservations: usize,
    pending: bool,
    recovery: Option<WatchRecovery>,
    recovery_running: bool,
    running: bool,
    sealed: bool,
    join_failed: bool,
}

/// The Core owns task joins separately: a command's reservation must not reach
/// the worker's Core clone and, through it, the persistence owner.
#[derive(Default)]
pub(crate) struct ReloadTaskSlot {
    task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    join_gate: tokio::sync::Mutex<()>,
}

pub(crate) struct ReloadReservation {
    control: Arc<ReloadControl>,
    pending: Arc<std::sync::atomic::AtomicBool>,
}

impl ReloadReservation {
    pub(crate) fn arm(
        &self,
    ) -> std::result::Result<(), crate::persistence_owner::PersistenceError> {
        let mut state = self.control.state.lock().unwrap();
        if state.sealed {
            return Err(crate::persistence_owner::PersistenceError::Closing);
        }
        state.pending = true;
        self.pending.store(true, Ordering::Release);
        self.control.wake.notify_one();
        Ok(())
    }
}

impl Drop for ReloadReservation {
    fn drop(&mut self) {
        let mut state = self.control.state.lock().unwrap();
        state.reservations -= 1;
        self.control.wake.notify_one();
    }
}

const INCOMPLETE_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(60);

/// One coalesced deadline per scan owner. A fresh full scan supersedes the
/// previous retry set, including when a configured root has been retired.
fn schedule_incomplete_roots(core: &EmulebbCore, missed: HashSet<PathBuf>) {
    let mut state = core.shared_reload_control.state.lock().unwrap();
    if state.sealed || (state.retry.is_none() && missed.is_empty()) {
        return;
    }
    state.retry = (!missed.is_empty()).then(|| {
        (
            tokio::time::Instant::now() + INCOMPLETE_RETRY_DELAY,
            Arc::new(missed),
        )
    });
    if state.retry.is_some() {
        start_reload_worker(core, &mut state);
    }
    core.shared_reload_control.wake.notify_one();
}

enum ReloadWork {
    Scan(Option<Arc<HashSet<PathBuf>>>),
    Sleep(tokio::time::Instant),
    Recover(WatchRecovery),
    Idle,
    Wait,
}

fn start_reload_worker(core: &EmulebbCore, state: &mut ReloadState) {
    // Lock order is control state, then task slot. No join holds either lock
    // across an await; the async join gate only serializes drain callers.
    let mut slot = core.shared_reload_task.task.lock().unwrap();
    if state.running && slot.as_ref().is_some_and(|task| task.is_finished()) {
        state.running = false;
        state.recovery_running = false;
    }
    if state.running {
        state.sleeping = false;
        core.shared_reload_running.store(true, Ordering::Release);
        return;
    }
    let previous = slot.take();
    state.running = true;
    core.shared_reload_running.store(true, Ordering::Release);
    let core = core.clone();
    // An exiting predecessor is retained by its successor, which joins it
    // before doing work. There can be only one worker and one exiting task.
    *slot = Some(tokio::spawn(async move {
        if let Some(previous) = previous
            && let Err(error) = previous.await
        {
            tracing::warn!(%error, "previous shared reload worker failed");
            core.shared_reload_control.state.lock().unwrap().join_failed = true;
        }
        loop {
            let notified = core.shared_reload_control.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let run = {
                let mut state = core.shared_reload_control.state.lock().unwrap();
                state.sleeping = false;
                core.shared_reload_running.store(true, Ordering::Release);
                if state.sealed {
                    state.retry = None;
                    state.pending = false;
                    state.recovery.take();
                    core.shared_reload_pending.store(false, Ordering::Release);
                }
                if state.pending {
                    state.pending = false;
                    core.shared_reload_pending.store(false, Ordering::Release);
                    ReloadWork::Scan(None)
                } else if let Some(recovery) = state.recovery.take() {
                    state.recovery_running = true;
                    ReloadWork::Recover(recovery)
                } else if let Some((deadline, roots)) = state.retry.as_ref() {
                    let deadline = *deadline;
                    if deadline <= tokio::time::Instant::now() {
                        ReloadWork::Scan(Some(Arc::clone(roots)))
                    } else {
                        // WHY: a parked timer must not block health recovery,
                        // report hashing activity or hold the execution gate.
                        state.sleeping = true;
                        core.shared_reload_running.store(false, Ordering::Release);
                        ReloadWork::Sleep(deadline)
                    }
                } else if state.reservations == 0 {
                    state.running = false;
                    core.shared_reload_running.store(false, Ordering::Release);
                    ReloadWork::Idle
                } else {
                    ReloadWork::Wait
                }
            };
            match run {
                ReloadWork::Sleep(deadline) => {
                    tokio::select! {
                        _ = notified => {},
                        _ = tokio::time::sleep_until(deadline) => {},
                    }
                }
                ReloadWork::Scan(retry) => {
                    if let Err(error) = run_shared_directories_reload_job(core.clone(), retry).await
                    {
                        tracing::warn!(%error, "background shared-directory reload failed");
                    }
                }
                ReloadWork::Recover(recovery) => {
                    let (settlement, result) = recovery.run(&core).await;
                    core.shared_reload_control
                        .state
                        .lock()
                        .unwrap()
                        .recovery_running = false;
                    let _ = settlement.send(result);
                }
                ReloadWork::Idle => break,
                ReloadWork::Wait => notified.await,
            }
        }
    }));
}

pub(crate) fn reserve_root_reload(
    core: &EmulebbCore,
) -> std::result::Result<ReloadReservation, crate::persistence_owner::PersistenceError> {
    let control = Arc::clone(&core.shared_reload_control);
    let mut state = control.state.lock().unwrap();
    if state.sealed {
        return Err(crate::persistence_owner::PersistenceError::Closing);
    }
    state.reservations = state
        .reservations
        .checked_add(1)
        .ok_or(crate::persistence_owner::PersistenceError::Busy)?;
    start_reload_worker(core, &mut state);
    drop(state);
    Ok(ReloadReservation {
        control,
        pending: Arc::clone(&core.shared_reload_pending),
    })
}

pub(crate) fn seal_reload(core: &EmulebbCore) {
    let mut state = core.shared_reload_control.state.lock().unwrap();
    state.sealed = true;
    state.pending = false;
    state.recovery.take();
    core.shared_reload_pending.store(false, Ordering::Release);
    core.shared_reload_control.wake.notify_one();
}

pub(crate) async fn drain_reload(core: &EmulebbCore) -> Result<()> {
    use std::future::{Future, poll_fn};
    use std::pin::Pin;
    use std::task::Poll;
    // WHY: JoinHandle has one registered waker. Concurrent drain callers must
    // not replace each other's wakeup, even when the latest caller is canceled.
    let _gate = core.shared_reload_task.join_gate.lock().await;
    poll_fn(|cx| {
        let mut state = core.shared_reload_control.state.lock().unwrap();
        let mut slot = core.shared_reload_task.task.lock().unwrap();
        if let Some(task) = slot.as_mut() {
            match Pin::new(task).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => {
                    slot.take();
                    if result.is_err() {
                        state.join_failed = true;
                    }
                }
            }
        }
        if state.join_failed {
            Poll::Ready(Err(anyhow::anyhow!("shared reload worker failed")))
        } else {
            Poll::Ready(Ok(()))
        }
    })
    .await
}

pub(crate) async fn reload_shared_directories_detached(core: &EmulebbCore) -> Result<usize> {
    let mut state = core.shared_reload_control.state.lock().unwrap();
    if state.sealed {
        return Err(crate::persistence_owner::PersistenceError::Closing.into());
    }
    state.pending = true;
    core.shared_reload_pending.store(true, Ordering::Release);
    record_reload_progress(core, |diagnostics| {
        // WHY: a coalesced follow-up belongs to pending work. It must not
        // overwrite the active pass's phase or imply its progress restarted.
        if matches!(diagnostics.phase.as_str(), "idle" | "queued") {
            diagnostics.phase = "queued".to_string();
        }
    });
    start_reload_worker(core, &mut state);
    core.shared_reload_control.wake.notify_one();
    Ok(0)
}

/// Seed an empty, first-run catalog from a bounded small-first cohort before
/// the exhaustive tree walk. Every successful hash enters the live catalog and
/// queues ED2K publication immediately, while the normal Kad loop observes the
/// same catalog on its next two-second tick.
struct InitialPublishBootstrap {
    progress: SharedDirectoryReloadProgress,
}

async fn bootstrap_initial_publish_catalog(
    core: &EmulebbCore,
) -> Result<Option<InitialPublishBootstrap>> {
    if core.ed2k_transfers.shared_catalog_count().await > 0 {
        return Ok(None);
    }
    record_reload_progress(core, |diagnostics| {
        diagnostics.phase = "scanning".to_string();
    });
    let (revision, cohort) = scan_initial_publish_cohort(core).await?;
    check_scan_ignore_policy(core, revision)?;
    if cohort.is_empty() {
        return Ok(None);
    }
    let cohort_size = cohort.len();
    record_reload_progress(core, |diagnostics| {
        diagnostics.phase = "planning".to_string();
        diagnostics.scanned_count = cohort_size;
    });
    // A bounded cohort is not authoritative for absence. Never prune persisted
    // sources until the exhaustive scan has seen the complete configured tree.
    let plan = plan_incremental_reload_for(core, cohort.clone(), ReloadScope::Bootstrap).await?;
    let queued = plan.to_hash.len();
    let reused = plan.stats.reused_count;
    record_reload_progress(core, |diagnostics| {
        *diagnostics = plan.stats.clone().into_diagnostics("hashing", true, false);
    });

    let _ = hash_reload_targets(core, plan.to_hash, revision).await?;
    for file in cohort {
        if core.lifecycle_state_name() != "running" {
            break;
        }
        check_scan_ignore_policy(core, revision)?;
        if let Some(fingerprint) = file.source_fingerprint.as_ref() {
            let Some(instance) = core.metadata_store.local_file_instance(&file.path)? else {
                continue;
            };
            if crate::shared_dir_monitor::admit_monitored_path(
                core,
                &file.path,
                fingerprint,
                &instance.file_hash,
            )
            .await?
            {
                register_monitor_shared_hash(
                    core,
                    file.path,
                    &instance.file_hash,
                    file.source_fingerprint,
                )
                .await;
            }
        }
    }
    core.queue_ed2k_shared_catalog_publish();
    let published = core.ed2k_transfers.shared_catalog_count().await;
    tracing::info!(
        candidates = cohort_size,
        to_hash = queued,
        reused,
        publishable = published,
        "initial shared catalog cohort ready before exhaustive scan"
    );
    Ok(Some(InitialPublishBootstrap {
        progress: reload_progress_snapshot(core),
    }))
}

fn merge_initial_publish_progress(
    diagnostics: &mut SharedDirectoryReloadProgress,
    bootstrap: &InitialPublishBootstrap,
) {
    let prior = &bootstrap.progress;
    diagnostics.planned_hash_count = diagnostics
        .planned_hash_count
        .saturating_add(prior.planned_hash_count);
    diagnostics.reused_count = diagnostics
        .reused_count
        .saturating_sub(prior.hashed_count.saturating_add(prior.reused_count));
    diagnostics.new_count = diagnostics.new_count.saturating_add(prior.new_count);
    diagnostics.changed_count = diagnostics
        .changed_count
        .saturating_add(prior.changed_count);
    diagnostics.missing_fingerprint_count = diagnostics
        .missing_fingerprint_count
        .saturating_add(prior.missing_fingerprint_count);
    diagnostics.hashed_count = diagnostics.hashed_count.saturating_add(prior.hashed_count);
    diagnostics.failed_hash_count = diagnostics
        .failed_hash_count
        .saturating_add(prior.failed_hash_count);
    diagnostics.planned_hash_bytes = diagnostics
        .planned_hash_bytes
        .saturating_add(prior.planned_hash_bytes);
    diagnostics.completed_hash_bytes = diagnostics
        .completed_hash_bytes
        .saturating_add(prior.completed_hash_bytes);
    diagnostics.planned_read_bytes = diagnostics
        .planned_read_bytes
        .saturating_add(prior.planned_read_bytes);
    diagnostics.completed_read_bytes = diagnostics
        .completed_read_bytes
        .saturating_add(prior.completed_read_bytes);
    if let Some(prior_start) = prior.started
        && diagnostics
            .started
            .is_none_or(|current| prior_start < current)
    {
        diagnostics.started = Some(prior_start);
        diagnostics.started_at = prior.started_at;
    }
    diagnostics.recent.extend(prior.recent.iter().cloned());
    diagnostics.recent.sort_by(|left, right| {
        right
            .finished
            .cmp(&left.finished)
            .then_with(|| left.id.cmp(&right.id))
    });
    diagnostics.recent.truncate(20);
    for prior_disk in &prior.disks {
        if let Some(disk) = diagnostics
            .disks
            .iter_mut()
            .find(|disk| disk.disk_key == prior_disk.disk_key)
        {
            disk.planned_count = disk.planned_count.saturating_add(prior_disk.planned_count);
            disk.completed_count = disk
                .completed_count
                .saturating_add(prior_disk.completed_count);
            disk.failed_count = disk.failed_count.saturating_add(prior_disk.failed_count);
            disk.planned_read_bytes = disk
                .planned_read_bytes
                .saturating_add(prior_disk.planned_read_bytes);
            disk.completed_read_bytes = disk
                .completed_read_bytes
                .saturating_add(prior_disk.completed_read_bytes);
        } else {
            diagnostics.disks.push(prior_disk.clone());
        }
    }
    diagnostics
        .disks
        .sort_by(|left, right| left.disk_key.cmp(&right.disk_key));
    diagnostics.disk_count = diagnostics.disks.len();
    refresh_reload_rates(diagnostics, Instant::now());
}

async fn hash_reload_targets(
    core: &EmulebbCore,
    to_hash: impl Into<HashQueue>,
    revision: u64,
) -> Result<bool> {
    check_scan_ignore_policy(core, revision)?;
    let mut queue = to_hash.into();
    core.shared_hashing_count
        .store(queue.len() as i64, Ordering::Relaxed);
    let _guard = HashingCountGuard(core.shared_hashing_count.clone());
    queue.publish(core).await?;
    tracing::info!(
        files = queue.len(),
        "background shared-directory reload hashing started"
    );
    // The retained ingest owner admits one preparation across all paths.
    // Keep the remaining cold inventory in the bounded page stream.
    let mut complete = true;
    while let Some(target) = queue.next(core).await? {
        if core.lifecycle_state_name() != "running" {
            return Ok(false);
        }
        check_scan_ignore_policy(core, revision)?;
        complete &= hash_one_reload_target(core, target, revision).await;
        tokio::task::yield_now().await;
    }
    check_scan_ignore_policy(core, revision)?;
    Ok(complete)
}

async fn run_shared_directories_reload_job(
    core: EmulebbCore,
    retry: Option<Arc<HashSet<PathBuf>>>,
) -> Result<()> {
    let _reload_guard = core.shared_reload_gate.lock().await;
    if let Some(roots) = &retry {
        let mut state = core.shared_reload_control.state.lock().unwrap();
        let Some((deadline, current)) = state.retry.as_mut() else {
            return Ok(());
        };
        if !Arc::ptr_eq(current, roots) {
            return Ok(());
        }
        // Keep a bounded retry even if planning or persistence fails.
        *deadline = tokio::time::Instant::now() + INCOMPLETE_RETRY_DELAY;
    }
    if core.lifecycle_state_name() != "running" {
        return Ok(());
    }
    record_reload_progress(&core, |progress| {
        *progress = SharedDirectoryReloadProgress {
            phase: "scanning".to_string(),
            updated_at: Some(current_time_s()),
            ..SharedDirectoryReloadProgress::default()
        };
    });
    let result = run_shared_directories_reload_pass(&core, retry.as_deref()).await;
    if let Err(error) = &result {
        let superseded = error.is::<SharedIgnorePolicyChanged>()
            || (core.is_shutting_down()
                && matches!(
                    error.downcast_ref::<crate::persistence_owner::PersistenceError>(),
                    Some(crate::persistence_owner::PersistenceError::Closing)
                ));
        // WHY: keep the terminal result under the execution gate so a newer
        // pass cannot start and have its progress overwritten by this failure.
        record_reload_progress(&core, |progress| {
            progress.phase = if superseded { "idle" } else { "failed" }.to_string();
            progress.error_code = (!superseded).then(|| "SCAN_FAILED".to_string());
            finish_reload_progress(progress);
        });
        if superseded {
            // An ignore edit schedules another pass. Shutdown needs none.
            return Ok(());
        }
    }
    result
}

fn finish_reload_progress(progress: &mut SharedDirectoryReloadProgress) {
    progress.active.clear();
    progress.upcoming.clear();
    progress.active_hash_count = 0;
    progress.read_rate_bytes_per_sec = 0;
    for disk in &mut progress.disks {
        disk.active_count = 0;
        disk.queued_count = 0;
        disk.current_path = None;
        disk.current_name = None;
        disk.current_stage = None;
    }
    progress.updated_at = Some(current_time_s());
}

async fn run_shared_directories_reload_pass(
    core: &EmulebbCore,
    retry: Option<&HashSet<PathBuf>>,
) -> Result<()> {
    let bootstrap = if retry.is_some() {
        None
    } else {
        bootstrap_initial_publish_catalog(core).await?
    };
    if core.lifecycle_state_name() != "running" {
        return Ok(());
    }
    record_reload_progress(core, |diagnostics| {
        diagnostics.phase = "scanning".to_string();
    });
    let scan = if let Some(missed) = retry {
        let mut roots = effective_shared_directory_roots(core).await?;
        roots.retain(|root| missed.contains(&root.path));
        scan_current_roots(core, roots).await?
    } else {
        scan_shared_files(core).await?
    };
    if core.lifecycle_state_name() != "running" {
        return Ok(());
    }
    let revision = scan.ignore_rules_revision;
    check_scan_ignore_policy(core, revision)?;
    let inventory_staged = scan.stage.is_some();
    let staged_payload_bytes = scan.staged_payload_bytes;
    let scanned = scan.stage.map_or(scan.files.len(), |(_, count)| count);
    let skipped_intake_count = scan.skipped_intake_count;
    let withdrawn = withdraw_failed_scan_roots(core, scan.inaccessible_roots).await?;
    check_scan_ignore_policy(core, revision)?;
    let root_files = scan.root_files;
    record_reload_progress(core, |diagnostics| {
        diagnostics.phase = "planning".to_string();
        diagnostics.scanned_count = scanned;
        diagnostics.skipped_intake_count = skipped_intake_count;
    });
    // Incremental skip: a file with a safely matching native fingerprint is NOT
    // re-hashed, so a restart over an unchanged
    // library finishes near-instantly and `hashingCount` stays ~0.
    let scope = if retry.is_some() {
        ReloadScope::Partial
    } else {
        ReloadScope::Full
    };
    let mut plan = inventory::plan_scan(core, scan.files, scan.stage, scope, revision).await?;
    if core.lifecycle_state_name() != "running" {
        return Ok(());
    }
    plan.stats.skipped_intake_count = skipped_intake_count;
    record_reload_progress(core, |diagnostics| {
        *diagnostics = plan.stats.clone().into_diagnostics(
            "hashing",
            true,
            core.shared_reload_pending.load(Ordering::Acquire),
        );
    });
    let queued = plan.to_hash.len();
    let reused = plan.stats.reused_count;
    tracing::info!(
        scanned,
        to_hash = queued,
        reused_unchanged = reused,
        "shared-directory reload planned (incremental skip of unchanged files)"
    );

    for reused in plan.reused_shares {
        register_monitor_shared_hash(
            core,
            reused.source_path,
            &reused.file_hash,
            reused.source_fingerprint,
        )
        .await;
    }

    let _ = hash_reload_targets(core, plan.to_hash, revision).await?;
    if core.lifecycle_state_name() != "running" {
        return Ok(());
    }
    tracing::info!("shared-directory reload committing root memberships");
    let commit_started = Instant::now();
    persist_scanned_roots(core, root_files).await?;
    let root_commit_ms = u64::try_from(commit_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    tracing::info!("shared-directory reload committed root memberships");
    // WHY: shutdown must join the durable root transaction, but starting a full
    // catalog rebuild afterward delays profile release for an unused cache.
    // Startup revalidates the committed memberships before offering them.
    if core.lifecycle_state_name() != "running" {
        return Ok(());
    }
    let background_core = core.clone();
    record_reload_progress(core, |diagnostics| {
        diagnostics.phase = "rebuilding".to_string();
        diagnostics.updated_at = Some(current_time_s());
    });
    let publish_started = Instant::now();
    let Some(publication) = publish_reload_catalog(core, withdrawn, move || {
        background_core.lifecycle_state_name() == "running"
    })
    .await?
    else {
        return Ok(());
    };
    let publish_ms = u64::try_from(publish_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    record_reload_progress(core, |diagnostics| {
        diagnostics.phase = "idle".to_string();
        finish_reload_progress(diagnostics);
        if let Some(bootstrap) = bootstrap.as_ref() {
            merge_initial_publish_progress(diagnostics, bootstrap);
        }
        // WHY: a queued reload can immediately replace the live counters.
        // Retain completion facts in the existing structured log without paths.
        tracing::info!(
            scannedCount = diagnostics.scanned_count,
            plannedHashCount = diagnostics.planned_hash_count,
            hashedCount = diagnostics.hashed_count,
            reusedCount = diagnostics.reused_count,
            newCount = diagnostics.new_count,
            changedCount = diagnostics.changed_count,
            failedHashCount = diagnostics.failed_hash_count,
            missingFingerprintCount = diagnostics.missing_fingerprint_count,
            statFailedCount = diagnostics.stat_failed_count,
            skippedFailedCount = diagnostics.skipped_failed_count,
            skippedIntakeCount = diagnostics.skipped_intake_count,
            prunedCount = diagnostics.pruned_count,
            staleHashCount = diagnostics.stale_hash_count,
            diskCount = diagnostics.disk_count,
            activeHashCount = diagnostics.active_hash_count,
            plannedHashBytes = diagnostics.planned_hash_bytes,
            completedHashBytes = diagnostics.completed_hash_bytes,
            plannedReadBytes = diagnostics.planned_read_bytes,
            completedReadBytes = diagnostics.completed_read_bytes,
            startedAt = diagnostics.started_at.unwrap_or(0),
            updatedAt = diagnostics.updated_at.unwrap_or(0),
            catalogReused = publication == ReloadPublication::Reused,
            inventoryStaged = inventory_staged,
            stagedPayloadBytes = staged_payload_bytes as u64,
            inventoryPageRows = emulebb_metadata::MetadataScanInventory::PAGE_ROWS,
            inventoryPageBytes = emulebb_metadata::MetadataScanInventory::PAGE_BYTES,
            rootCommitMillis = root_commit_ms,
            catalogPublishMillis = publish_ms,
            "shared-directory reload completed"
        );
    });
    // A reused-only reload does not pass through `share_local_file`, so queue a
    // final server offer refresh explicitly once the catalog is known complete.
    core.queue_ed2k_shared_catalog_publish();
    Ok(())
}

/// Verify one candidate and update the live hash progress. A rule exclusion
/// can resolve on a later pass, so it must not enter the source-failure cache.
async fn hash_one_reload_target(
    core: &EmulebbCore,
    target: ReloadHashTarget,
    revision: u64,
) -> bool {
    record_hash_target_started(core, &target);
    let progress_state = Arc::clone(&core.shared_directory_reload_progress);
    let progress_running = Arc::clone(&core.shared_reload_running);
    let progress_pending = Arc::clone(&core.shared_reload_pending);
    let target_id = target.id.clone();
    let disk_key = target.disk_key.clone();
    let progress = Arc::new(move |event: LocalIngestProgressEvent| {
        record_hash_target_progress(
            &progress_state,
            &progress_running,
            &progress_pending,
            &target_id,
            &disk_key,
            &event,
        );
    });
    let source_path = target.path.clone();
    let succeeded = match core
        .share_native_local_file_with_progress(&target.path, None, Some(progress))
        .await
    {
        Ok(share) => {
            register_monitor_shared_hash(
                core,
                source_path,
                &share.hash,
                target.source_fingerprint.clone(),
            )
            .await;
            record_hash_target_finished(core, &target, Some(&share.hash), None);
            true
        }
        Err(error)
            if error.is::<SharedIgnorePolicyChanged>()
                || check_scan_ignore_policy(core, revision).is_err() =>
        {
            false
        }
        Err(error) => {
            let error_message = error.to_string();
            record_hash_target_finished(core, &target, None, Some(&error_message));
            if !error.is::<crate::shared_file_api::SharePathIgnored>() {
                record_reload_target_failure(core, &target, &error).await;
                tracing::warn!(
                    path = %target.path.display(),
                    error = %error,
                    "failed to hash/share file during background shared-directory reload (skipping)",
                );
            }
            false
        }
    };
    core.shared_hashing_count.fetch_sub(1, Ordering::Relaxed);
    succeeded
}

async fn record_reload_target_failure(
    core: &EmulebbCore,
    target: &ReloadHashTarget,
    error: &anyhow::Error,
) {
    if error.is::<crate::shared_file_api::SharePathIgnored>()
        || error.is::<SharedIgnorePolicyChanged>()
    {
        return;
    }
    let reason = if error.is::<std::io::Error>() {
        INGEST_IO_FAILURE
    } else {
        INGEST_FAILURE
    };
    let metadata = core.metadata_store.clone();
    let key = target.key.clone();
    let file_size = target.file_size;
    let source_fingerprint = target.source_fingerprint.clone();
    match tokio::task::spawn_blocking(move || {
        metadata.upsert_shared_source_failure(&key, file_size, source_fingerprint.as_ref(), reason)
    })
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::warn!(error = %error, "failed to persist shared-source reload failure");
        }
        Err(error) => {
            tracing::warn!(error = %error, "shared-source failure persistence task panicked");
        }
    }
}

#[cfg(test)]
mod tests;
