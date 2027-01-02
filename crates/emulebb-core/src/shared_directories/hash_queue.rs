//! Keep the path workspace bounded when an entire root needs hashing.
//! A staged job retains per-disk totals and a single page of pending files.

use super::*;
use emulebb_metadata::MetadataScanInventory;

#[derive(Default)]
struct QueueProgress {
    bytes: u64,
    disks: HashMap<Arc<str>, SharedDirectoryHashDiskProgress>,
}

impl QueueProgress {
    fn observe(&mut self, targets: &[ReloadHashTarget]) {
        for target in targets {
            self.bytes = self.bytes.saturating_add(target.file_size);
            let entry = self
                .disks
                .entry(Arc::clone(&target.disk_key))
                .or_insert_with(|| SharedDirectoryHashDiskProgress {
                    disk_key: target.disk_key.to_string(),
                    planned_count: 0,
                    active_count: 0,
                    completed_count: 0,
                    failed_count: 0,
                    queued_count: 0,
                    planned_read_bytes: 0,
                    completed_read_bytes: 0,
                    read_rate_bytes_per_sec: 0,
                    current_path: None,
                    current_name: None,
                    current_stage: None,
                });
            entry.planned_count += 1;
            entry.queued_count += 1;
            entry.planned_read_bytes = entry
                .planned_read_bytes
                .saturating_add(target_read_bytes_total(target.file_size));
        }
    }

    fn publish(self, core: &EmulebbCore, targets: &[ReloadHashTarget]) {
        const UPCOMING_HASH_LIMIT: usize = 50;
        let now = Instant::now();
        let now_s = current_time_s();
        let planned_hash_bytes = self.bytes;
        let mut disks = self.disks.into_values().collect::<Vec<_>>();
        disks.sort_by(|left, right| left.disk_key.cmp(&right.disk_key));
        record_reload_progress(core, |diagnostics| {
            diagnostics.started_at = Some(now_s);
            diagnostics.started = Some(now);
            diagnostics.updated_at = Some(now_s);
            diagnostics.active_hash_count = 0;
            diagnostics.hashed_count = 0;
            diagnostics.failed_hash_count = 0;
            diagnostics.planned_hash_bytes = planned_hash_bytes;
            diagnostics.completed_hash_bytes = 0;
            diagnostics.planned_read_bytes = planned_hash_bytes;
            diagnostics.completed_read_bytes = 0;
            diagnostics.read_rate_bytes_per_sec = 0;
            diagnostics.active.clear();
            diagnostics.recent.clear();
            diagnostics.upcoming = targets
                .iter()
                .take(UPCOMING_HASH_LIMIT)
                .map(target_to_queued_file)
                .collect();
            diagnostics.disk_count = disks.len();
            diagnostics.disks = disks;
        });
    }
}

#[cfg(test)]
pub(super) fn record_hash_queue(core: &EmulebbCore, targets: &[ReloadHashTarget]) {
    let mut progress = QueueProgress::default();
    progress.observe(targets);
    progress.publish(core, targets);
}

#[derive(Default)]
pub(super) struct HashQueue {
    page: std::vec::IntoIter<ReloadHashTarget>,
    progress: QueueProgress,
    stage: Option<MetadataScanInventory>,
    cursor: Option<PathBuf>,
    loaded: usize,
    total: usize,
}

impl From<Vec<ReloadHashTarget>> for HashQueue {
    fn from(mut inline: Vec<ReloadHashTarget>) -> Self {
        let mut queue = Self {
            total: inline.len(),
            ..Self::default()
        };
        queue.progress.observe(&inline);
        queue.assign_ids(&mut inline);
        queue.page = inline.into_iter();
        queue
    }
}

impl HashQueue {
    pub(super) fn staged(stage: MetadataScanInventory) -> Self {
        Self {
            stage: Some(stage),
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(super) fn buffered(&self) -> usize {
        self.page.len()
    }

    pub(super) fn len(&self) -> usize {
        self.total
    }

    pub(super) async fn append(
        &mut self,
        core: &EmulebbCore,
        targets: Vec<ReloadHashTarget>,
    ) -> Result<()> {
        if targets.is_empty() {
            return Ok(());
        }
        let scan = self.stage.context("missing staged hash queue")?;
        self.total += targets.len();
        self.progress.observe(&targets);
        let metadata = core.metadata_store.clone();
        tokio::task::spawn_blocking(move || {
            metadata.enqueue_scan_hashes(
                scan,
                targets
                    .iter()
                    .map(|target| (target.path.as_path(), target.reason.as_str())),
            )
        })
        .await?
    }

    fn assign_ids(&mut self, targets: &mut [ReloadHashTarget]) {
        for target in targets {
            target.order = self.loaded;
            target.id = format!("hash-{:06}", self.loaded);
            self.loaded += 1;
        }
    }

    async fn fill(&mut self, core: &EmulebbCore) -> Result<()> {
        if !self.page.as_slice().is_empty() || self.loaded == self.len() {
            return Ok(());
        }
        let scan = self.stage.context("unexpected end of inline hash queue")?;
        let after = self.cursor.take();
        let metadata = core.metadata_store.clone();
        let mut targets = tokio::task::spawn_blocking(move || {
            let page = metadata.scan_hash_page(scan, after.as_deref())?;
            Ok::<_, anyhow::Error>(
                page.into_iter()
                    .map(|(file, reason)| {
                        let key = long_path(&file.path);
                        reload_hash_target(
                            file.path,
                            key,
                            file.disk_key.into(),
                            file.file_size,
                            file.fingerprint,
                            &reason,
                        )
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .await??;
        anyhow::ensure!(
            !targets.is_empty() && targets.len() <= self.len() - self.loaded,
            "invalid staged hash page"
        );
        self.cursor = targets.last().map(|target| target.path.clone());
        self.assign_ids(&mut targets);
        self.page = targets.into_iter();
        Ok(())
    }

    pub(super) async fn publish(&mut self, core: &EmulebbCore) -> Result<()> {
        self.fill(core).await?;
        let progress = std::mem::take(&mut self.progress);
        progress.publish(core, self.page.as_slice());
        Ok(())
    }

    pub(super) async fn next(&mut self, core: &EmulebbCore) -> Result<Option<ReloadHashTarget>> {
        self.fill(core).await?;
        Ok(self.page.next())
    }
}
