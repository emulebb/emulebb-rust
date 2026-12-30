//! The first bounded page stays inline. Larger walks spill to connection-local
//! SQLite storage and replay a distinct planning stream plus each root's own
//! observations. Nothing in the stage authorizes a share.

use super::*;
use emulebb_metadata::{MetadataScanFile, MetadataScanInventory};

pub(super) struct Inventory {
    pending: Vec<(usize, MetadataRootScanWatermark, ScannedSharedFile)>,
    bytes: usize,
    inventory_bytes: usize,
    stage: MetadataScanInventory,
    spilled: bool,
}

impl Inventory {
    pub(super) fn new(stage: MetadataScanInventory) -> Self {
        Self {
            pending: Vec::new(),
            bytes: 0,
            inventory_bytes: 0,
            stage,
            spilled: false,
        }
    }

    pub(super) fn push(
        &mut self,
        metadata: &MetadataStore,
        index: usize,
        cut: MetadataRootScanWatermark,
        file: ScannedSharedFile,
    ) -> Result<()> {
        // Two bytes per OsStr byte also covers native Windows UTF-16 storage.
        let charge = file.path.as_os_str().len() * 2 + file.disk_key.len() + 128;
        if self.pending.len() == MetadataScanInventory::PAGE_ROWS
            || self.bytes + charge > MetadataScanInventory::PAGE_BYTES
        {
            self.flush(metadata)?;
        }
        self.bytes += charge;
        self.pending.push((index, cut, file));
        Ok(())
    }

    fn flush(&mut self, metadata: &MetadataStore) -> Result<()> {
        self.spilled = true;
        self.inventory_bytes += metadata.append_scan_inventory(
            self.stage,
            self.pending.drain(..).map(|(_, cut, file)| {
                (
                    cut,
                    MetadataScanFile {
                        path: file.path,
                        disk_key: file.disk_key.to_string(),
                        file_size: file.file_size,
                        fingerprint: file.source_fingerprint,
                    },
                )
            }),
        )?;
        self.bytes = 0;
        Ok(())
    }

    pub(super) fn finish(
        mut self,
        metadata: &MetadataStore,
        scan: &mut SharedScanResult,
    ) -> Result<()> {
        if self.spilled {
            let stage = self.stage;
            self.flush(metadata)?;
            let count = metadata.seal_scan_inventory(
                stage,
                scan.root_files
                    .iter()
                    .map(|root| (root.watermark, root.observations, root.incomplete)),
            )?;
            for root in &mut scan.root_files {
                root.stage = Some(stage);
            }
            scan.stage = Some((stage, count));
            scan.staged_payload_bytes = self.inventory_bytes;
            tracing::info!(
                scanned = count,
                staged_payload_bytes = self.inventory_bytes,
                page_rows = MetadataScanInventory::PAGE_ROWS,
                page_bytes = MetadataScanInventory::PAGE_BYTES,
                "sealed shared scan inventory"
            );
        } else {
            for (index, _, file) in self.pending {
                scan.root_files[index].files.push(ScannedRootMember {
                    path: file.path.clone(),
                    source_fingerprint: file.source_fingerprint.clone(),
                });
                scan.files.push(file);
            }
            scan.files
                .sort_unstable_by(|left, right| left.key.cmp(&right.key));
            scan.files.dedup_by(|left, right| left.key == right.key);
            scan.files
                .sort_unstable_by(|left, right| left.path.cmp(&right.path));
        }
        Ok(())
    }
}

pub(super) async fn plan_scan(
    core: &EmulebbCore,
    files: Vec<ScannedSharedFile>,
    stage: Option<(MetadataScanInventory, usize)>,
    scope: ReloadScope,
    revision: u64,
) -> Result<ReloadPlan<HashQueue>> {
    let Some((stage, count)) = stage else {
        let inline = match scope {
            ReloadScope::Full => plan_incremental_reload(core, files).await?,
            _ => plan_incremental_reload_for(core, files, scope).await?,
        };
        return Ok(ReloadPlan {
            to_hash: inline.to_hash.into(),
            reused_shares: inline.reused_shares,
            stats: inline.stats,
        });
    };
    let mut plan = ReloadPlan {
        to_hash: HashQueue::staged(stage),
        reused_shares: Vec::new(),
        stats: ReloadPlanStats::default(),
    };
    let mut cursor: Option<PathBuf> = None;
    let now = current_time_s();
    loop {
        check_scan_ignore_policy(core, revision)?;
        anyhow::ensure!(
            core.lifecycle_state_name() == "running",
            crate::persistence_owner::PersistenceError::Closing
        );
        let metadata = core.metadata_store.clone();
        let previous = cursor.take();
        let page = tokio::task::spawn_blocking(move || {
            metadata.scan_inventory_page(stage, None, previous.as_deref())
        })
        .await??;
        let Some(last) = page.last() else { break };
        cursor = Some(last.path.clone());
        let files = page
            .into_iter()
            .map(|file| ScannedSharedFile {
                key: long_path(&file.path),
                path: file.path,
                file_size: file.file_size,
                source_fingerprint: file.fingerprint,
                disk_key: Arc::from(file.disk_key),
            })
            .collect();
        let page =
            plan_incremental_reload_at(core, files, ReloadScope::Inventory(stage), now).await?;
        check_scan_ignore_policy(core, revision)?;
        for reused in page.reused_shares {
            register_monitor_shared_hash(
                core,
                reused.source_path,
                &reused.file_hash,
                reused.source_fingerprint,
            )
            .await;
        }
        plan.stats.merge_page(page.stats);
        plan.to_hash.append(core, page.to_hash).await?;
    }
    anyhow::ensure!(
        plan.stats.scanned_count == count,
        "incomplete scan planning stream"
    );
    let metadata = core.metadata_store.clone();
    tokio::task::spawn_blocking(move || {
        if matches!(scope, ReloadScope::Full) {
            plan.stats.pruned_count = metadata.scan_pruned_count(stage)?;
        }
        anyhow::ensure!(
            plan.to_hash.len() == plan.stats.planned_hash_count,
            "incomplete staged hash plan"
        );
        Ok::<_, anyhow::Error>(plan)
    })
    .await?
}

impl ReloadPlanStats {
    fn merge_page(&mut self, page: Self) {
        self.scanned_count += page.scanned_count;
        self.planned_hash_count += page.planned_hash_count;
        self.reused_count += page.reused_count;
        self.new_count += page.new_count;
        self.changed_count += page.changed_count;
        self.escaped_display_path_count += page.escaped_display_path_count;
        self.missing_fingerprint_count += page.missing_fingerprint_count;
        self.stat_failed_count += page.stat_failed_count;
        self.skipped_failed_count += page.skipped_failed_count;
        self.stale_hash_count += page.stale_hash_count;
        self.planned_hash_bytes += page.planned_hash_bytes;
    }
}

/// File I/O and path validation run between bounded SQLite calls. Do not hold
/// the writer connection across the native observations.
pub(super) fn validate_root(
    metadata: &MetadataStore,
    stage: MetadataScanInventory,
    cut: MetadataRootScanWatermark,
    normalized_root: &Path,
    storage: &mut DownloadStorageExclusions<'_>,
    check_active: impl Fn() -> Result<()>,
) -> Result<()> {
    let mut cursor: Option<PathBuf> = None;
    loop {
        check_active()?;
        let page = metadata.scan_inventory_page(stage, Some(cut), cursor.as_deref())?;
        let Some(last) = page.last() else { break };
        cursor = Some(last.path.clone());
        let mut checks = Vec::with_capacity(page.len());
        for file in page {
            check_active()?;
            let relative = if let Some(fingerprint) = file.fingerprint
                && let Ok(relative) = file.path.strip_prefix(normalized_root)
                && storage.verifies_public_file(&file.path, &fingerprint)?
            {
                Some(relative.to_path_buf())
            } else {
                None
            };
            checks.push((file.path, relative));
        }
        check_active()?;
        metadata.validate_scan_inventory_page(stage, cut, &checks)?;
    }
    Ok(())
}
