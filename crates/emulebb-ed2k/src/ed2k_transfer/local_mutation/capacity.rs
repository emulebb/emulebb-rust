//! Capacity ownership independent of the task set and runtime graph.
use super::*;
use std::sync::{
    Condvar,
    atomic::{AtomicU64, Ordering},
};

/// Immutable startup budget. The default is also used by isolated runtimes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransferPersistenceLimits {
    bytes: usize,
    work_units: usize,
}

impl Default for TransferPersistenceLimits {
    fn default() -> Self {
        Self {
            bytes: FALLBACK_TRANSIENT_BYTES,
            work_units: FALLBACK_WORK_UNITS,
        }
    }
}

impl TransferPersistenceLimits {
    pub fn for_resources(memory_bytes: u64, cpus: usize) -> Self {
        Self::for_resource_ceiling(memory_bytes, cpus, 12)
    }

    #[cfg(feature = "persistence-qualification")]
    #[doc(hidden)]
    pub fn for_eight_worker_qualification(memory_bytes: u64, cpus: usize) -> Self {
        Self::for_resource_ceiling(memory_bytes, cpus, 8)
    }

    fn for_resource_ceiling(memory_bytes: u64, cpus: usize, work_ceiling: usize) -> Self {
        if memory_bytes == 0 || cpus == 0 {
            return Self::default();
        }
        let bytes =
            (memory_bytes / 64).clamp(FALLBACK_TRANSIENT_BYTES as u64, 64 * 1024 * 1024) as usize;
        let work_units = work_ceiling
            .min(FALLBACK_WORK_UNITS.saturating_add(cpus - 1))
            .min(bytes / MAX_LONG_FS_BYTES);
        Self { bytes, work_units }
    }

    pub fn transient_bytes(self) -> usize {
        self.bytes
    }
    pub fn work_units(self) -> usize {
        self.work_units
    }
}

#[derive(Debug, Default)]
pub(in crate::ed2k_transfer) struct CapacityControl {
    pub(super) limits: TransferPersistenceLimits,
    state: Mutex<Usage>,
    available: Condvar,
    refusals: Mutex<std::collections::BTreeMap<(&'static str, &'static str), u64>>,
    pub(super) changed: tokio::sync::Notify,
    revision: AtomicU64,
    #[cfg(test)]
    phase_waiting: Mutex<Option<oneshot::Sender<()>>>,
    #[cfg(test)]
    probe_gate: Mutex<Option<(oneshot::Sender<()>, std::sync::mpsc::Receiver<()>)>>,
}
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct Usage {
    pub bytes: usize,
    pub long_fs_units: usize,
    pub long_fs_bytes: usize,
    resident_units: usize,
    workers: usize,
    peak_bytes: usize,
    peak_workers: usize,
    filesystem_waiters: usize,
    durable_waiters: usize,
    upload_reads: usize,
    upload_bytes: usize,
    memory_pressure: bool,
}
#[derive(Debug)]
pub(in crate::ed2k_transfer) struct CapacityLease {
    control: Arc<CapacityControl>,
    bytes: usize,
    fs_bytes: usize,
    eligible: bool,
    resident: bool,
    worker: bool,
    upload: Option<Arc<UploadReadPermit>>,
}
const MAX_UPLOAD_READS: usize = 2;
const MAX_UPLOAD_READ_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub struct UploadReadPermit(Arc<CapacityControl>);

impl Drop for UploadReadPermit {
    fn drop(&mut self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .upload_reads -= 1;
        self.0.wake();
    }
}

pub(super) struct DurableWaiter(Arc<CapacityControl>);
impl Drop for DurableWaiter {
    fn drop(&mut self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .durable_waiters -= 1;
    }
}

impl CapacityControl {
    pub(super) fn new(limits: TransferPersistenceLimits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }

    pub(super) fn durable_waiter(self: &Arc<Self>) -> Result<DurableWaiter> {
        let mut usage = self.state.lock().map_err(|_| LocalMutationError::Unknown)?;
        usage.durable_waiters += 1;
        Ok(DurableWaiter(Arc::clone(self)))
    }

    pub(super) fn set_memory_pressure(&self, pressure: bool) {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .memory_pressure = pressure;
    }

    pub(super) fn start_upload_read(self: &Arc<Self>) -> Result<Arc<UploadReadPermit>> {
        let mut usage = self.state.lock().map_err(|_| LocalMutationError::Unknown)?;
        let cause = if usage.memory_pressure {
            Some("memory_pressure")
        } else if usage.filesystem_waiters > 0 || usage.durable_waiters > 0 {
            Some("durable_work_waiting")
        } else if usage.upload_reads >= MAX_UPLOAD_READS {
            Some("request_limit")
        } else {
            None
        };
        if let Some(cause) = cause {
            self.refuse("upload_read", cause);
            return Err(LocalMutationError::Busy.into());
        }
        usage.upload_reads += 1;
        Ok(Arc::new(UploadReadPermit(Arc::clone(self))))
    }

    pub(super) fn reserve_upload(
        self: &Arc<Self>,
        bytes: usize,
        worker: bool,
        permit: Arc<UploadReadPermit>,
    ) -> Result<CapacityLease> {
        ensure!(
            Arc::ptr_eq(self, &permit.0),
            "upload read permit belongs to another runtime"
        );
        self.reserve_inner(bytes, false, false, worker, false, Some(permit))
    }

    pub(super) fn report(&self) {
        if let Ok(usage) = self.state.lock() {
            tracing::info!(target: "transfer_persistence", charged_bytes = usage.bytes,
                occupied_workers = usage.workers, peak_charged_bytes = usage.peak_bytes,
                peak_occupied_workers = usage.peak_workers, "transfer persistence usage");
        }
        if let Ok(counts) = self.refusals.lock() {
            for (&(stage, cause), &count) in counts.iter() {
                tracing::info!(target: "transfer_persistence", stage, cause, count, "transfer persistence refusals");
            }
        }
    }

    pub(super) fn refuse(&self, stage: &'static str, cause: &'static str) {
        if let Ok(mut counts) = self.refusals.lock() {
            let count = counts.entry((stage, cause)).or_default();
            *count = count.saturating_add(1);
        }
        tracing::debug!(target: "transfer_persistence", stage, cause, "transfer persistence refused");
    }

    pub(super) fn reserve_task(
        self: &Arc<Self>,
        bytes: usize,
        eligible: bool,
        physical: bool,
        resident: bool,
    ) -> Result<CapacityLease> {
        self.reserve_inner(bytes, eligible, physical, true, resident, None)
    }

    pub(super) fn used_bytes(&self) -> usize {
        self.state
            .lock()
            .map_or(self.limits.bytes, |usage| usage.bytes)
    }
    pub(super) fn reserve(
        self: &Arc<Self>,
        bytes: usize,
        eligible: bool,
        physical: bool,
    ) -> Result<CapacityLease> {
        self.reserve_inner(bytes, eligible, physical, false, false, None)
    }

    fn reserve_inner(
        self: &Arc<Self>,
        bytes: usize,
        eligible: bool,
        physical: bool,
        worker: bool,
        resident: bool,
        upload: Option<Arc<UploadReadPermit>>,
    ) -> Result<CapacityLease> {
        let mut usage = self.state.lock().map_err(|_| LocalMutationError::Unknown)?;
        let refusal = if !usage
            .bytes
            .checked_add(bytes)
            .is_some_and(|total| total <= self.limits.bytes)
        {
            Some("transient_bytes")
        } else if upload.is_some()
            && !usage
                .upload_bytes
                .checked_add(bytes)
                .is_some_and(|total| total <= MAX_UPLOAD_READ_BYTES)
        {
            Some("upload_bytes")
        } else if resident && usage.resident_units >= RESIDENT_WORK_UNITS {
            Some("resident_workers")
        } else if eligible
            && usage.long_fs_units >= (self.limits.work_units - 1).min(FALLBACK_WORK_UNITS - 1)
        {
            Some("filesystem_workers")
        } else if physical
            && !usage
                .long_fs_bytes
                .checked_add(bytes)
                .is_some_and(|total| total <= MAX_LONG_FS_BYTES)
        {
            Some("filesystem_bytes")
        } else {
            None
        };
        if let Some(cause) = refusal {
            self.refuse(
                if upload.is_some() {
                    "upload_read"
                } else {
                    "admission"
                },
                cause,
            );
            return Err(LocalMutationError::Busy.into());
        }
        usage.workers += usize::from(worker);
        usage.resident_units += usize::from(resident);
        usage.peak_bytes = usage.peak_bytes.max(usage.bytes + bytes);
        usage.peak_workers = usage.peak_workers.max(usage.workers);
        usage.bytes += bytes;
        if upload.is_some() {
            usage.upload_bytes += bytes;
        }
        usage.long_fs_units += usize::from(eligible);
        let fs_bytes = if physical { bytes } else { 0 };
        usage.long_fs_bytes += fs_bytes;
        Ok(CapacityLease {
            control: Arc::clone(self),
            bytes,
            fs_bytes,
            eligible,
            resident,
            worker,
            upload,
        })
    }
    pub(in crate::ed2k_transfer) fn wake(&self) {
        self.revision.fetch_add(1, Ordering::Release);
        self.available.notify_all();
        self.changed.notify_waiters();
    }
    #[cfg(test)]
    pub(super) fn install_probe_gate(
        &self,
        reached: oneshot::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    ) {
        *self.probe_gate.lock().unwrap() = Some((reached, release));
    }
    #[cfg(test)]
    pub(super) fn phase_wait_signal(&self) -> oneshot::Receiver<()> {
        let (sender, receiver) = oneshot::channel();
        *self.phase_waiting.lock().unwrap() = Some(sender);
        receiver
    }
    pub(super) fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }
    #[cfg(test)]
    pub(super) fn usage(&self) -> Usage {
        *self.state.lock().unwrap()
    }
}
impl CapacityLease {
    pub(super) fn upload_permit(&self) -> Option<Arc<UploadReadPermit>> {
        self.upload.clone()
    }
    pub(super) fn transient_limit(&self) -> usize {
        self.control.limits.bytes
    }
    /// Admit separately allocated result backing while the source stays charged.
    /// This reuses the same byte budget and grants no task or filesystem slot.
    pub(super) fn reserve_result(&self, bytes: usize) -> Result<Self> {
        ensure!(
            self.fs_bytes == 0 && !self.eligible,
            "result still owns filesystem admission"
        );
        if let Some(permit) = &self.upload {
            self.control
                .reserve_upload(bytes, false, Arc::clone(permit))
        } else {
            self.control.reserve(bytes, false, false)
        }
    }
    pub(super) fn is_filesystem(&self) -> bool {
        self.fs_bytes != 0
    }
    /// Keep the already admitted worker and small control state while an
    /// independent root writer settles. No physical proof survives that cut.
    pub(super) fn park_publication(&mut self, retained: usize) -> Result<()> {
        if self.is_filesystem() {
            self.try_enter_publication(retained)
        } else {
            self.shrink(retained)
        }
    }

    /// Re-admit scratch for an owned continuation, including during drain.
    /// This never waits while the caller owns job or content guards.
    pub(super) fn try_resume_publication(&mut self, workspace: usize) -> Result<bool> {
        ensure!(
            self.fs_bytes == 0 && self.bytes <= workspace && workspace <= self.control.limits.bytes,
            "invalid parked publication workspace"
        );
        let mut usage = self
            .control
            .state
            .lock()
            .map_err(|_| LocalMutationError::Unknown)?;
        let bytes = usage.bytes - self.bytes + workspace;
        if bytes > self.control.limits.bytes {
            return Ok(false);
        }
        usage.bytes = bytes;
        usage.peak_bytes = usage.peak_bytes.max(bytes);
        self.bytes = workspace;
        Ok(true)
    }

    pub(super) async fn wait_for_publication_capacity(&self, workspace: usize) -> Result<()> {
        let _priority = self.control.durable_waiter()?;
        loop {
            let changed = self.control.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let usage = self
                    .control
                    .state
                    .lock()
                    .map_err(|_| LocalMutationError::Unknown)?;
                if usage.bytes - self.bytes + workspace <= self.control.limits.bytes {
                    return Ok(());
                }
            }
            #[cfg(test)]
            if let Some(sender) = self.control.phase_waiting.lock().unwrap().take() {
                let _ = sender.send(());
            }
            changed.await;
        }
    }

    /// Caller must first drop the buffers represented by the released charge.
    /// This control contains no store, runtime, task handles or join gate.
    pub(super) fn shrink(&mut self, bytes: usize) -> Result<()> {
        ensure!(
            bytes <= self.bytes && self.fs_bytes == 0,
            "invalid capacity shrink"
        );
        let mut usage = self
            .control
            .state
            .lock()
            .map_err(|_| LocalMutationError::Unknown)?;
        usage.bytes -= self.bytes - bytes;
        if self.upload.is_some() {
            usage.upload_bytes -= self.bytes - bytes;
        }
        self.bytes = bytes;
        drop(usage);
        self.control.wake();
        Ok(())
    }
    /// Called only after releasing content/job guards and large SQL buffers.
    /// The original tracked worker and receipt remain owned while capacity waits.
    pub(super) fn enter_filesystem(&mut self, retained: usize, workspace: usize) -> Result<()> {
        ensure!(
            self.eligible
                && self.fs_bytes == 0
                && retained <= workspace
                && workspace <= MAX_LONG_FS_BYTES,
            "invalid filesystem capacity transition"
        );
        self.shrink(retained)?;
        let mut usage = self
            .control
            .state
            .lock()
            .map_err(|_| LocalMutationError::Unknown)?;
        usage.filesystem_waiters += 1;
        while usage.long_fs_bytes + workspace > MAX_LONG_FS_BYTES
            || usage.bytes - self.bytes + workspace > self.control.limits.bytes
        {
            #[cfg(test)]
            if let Some(sender) = self.control.phase_waiting.lock().unwrap().take() {
                let _ = sender.send(());
            }
            usage = self
                .control
                .available
                .wait(usage)
                .map_err(|_| LocalMutationError::Unknown)?;
        }
        usage.filesystem_waiters -= 1;
        usage.bytes = usage.bytes - self.bytes + workspace;
        usage.peak_bytes = usage.peak_bytes.max(usage.bytes);
        usage.long_fs_bytes += workspace;
        self.bytes = workspace;
        self.fs_bytes = workspace;
        drop(usage);
        Ok(())
    }
    #[cfg(test)]
    pub(super) fn pause_after_probe(&self) {
        let gate = self.control.probe_gate.lock().unwrap().take();
        if let Some((reached, release)) = gate {
            let _ = reached.send(());
            let _ = release.recv();
        }
    }
    /// Convert fresh admission evidence without waiting or releasing its physical
    /// allowance first. A refused transition has no side effects on the ledger.
    pub(super) fn try_enter_publication(&mut self, workspace: usize) -> Result<()> {
        ensure!(
            self.eligible && self.fs_bytes != 0 && workspace <= self.control.limits.bytes,
            "invalid publication capacity transition"
        );
        let mut usage = self
            .control
            .state
            .lock()
            .map_err(|_| LocalMutationError::Unknown)?;
        if usage.bytes - self.bytes + workspace > self.control.limits.bytes {
            self.control.refuse("publication", "transient_bytes");
            return Err(LocalMutationError::Busy.into());
        }
        usage.long_fs_bytes -= self.fs_bytes;
        usage.bytes = usage.bytes - self.bytes + workspace;
        usage.peak_bytes = usage.peak_bytes.max(usage.bytes);
        self.bytes = workspace;
        self.fs_bytes = 0;
        drop(usage);
        self.control.wake();
        Ok(())
    }
    /// Transfer already admitted backing to its longer-lived owner. This does
    /// not add capacity or transfer the worker's filesystem eligibility.
    pub(in crate::ed2k_transfer) fn split_retained_bytes(&mut self, bytes: usize) -> Result<Self> {
        ensure!(
            self.fs_bytes == 0 && bytes <= self.bytes,
            "invalid retained capacity transfer"
        );
        self.bytes -= bytes;
        Ok(Self {
            control: Arc::clone(&self.control),
            bytes,
            fs_bytes: 0,
            eligible: false,
            resident: false,
            worker: false,
            upload: self.upload.clone(),
        })
    }
    /// End the physical-work reservation while keeping returned buffers charged.
    /// The resulting lease can move with a result and survive consumer conversion.
    pub(super) fn take_result(&mut self) -> Self {
        let mut usage = self.control.state.lock().unwrap_or_else(|p| p.into_inner());
        usage.long_fs_bytes -= self.fs_bytes;
        usage.long_fs_units -= usize::from(self.eligible);
        let result = Self {
            control: Arc::clone(&self.control),
            bytes: self.bytes,
            fs_bytes: 0,
            eligible: false,
            resident: false,
            worker: false,
            upload: self.upload.take(),
        };
        self.bytes = 0;
        self.fs_bytes = 0;
        self.eligible = false;
        usage.resident_units -= usize::from(self.resident);
        usage.workers -= usize::from(self.worker);
        self.resident = false;
        self.worker = false;
        drop(usage);
        self.control.wake();
        result
    }
}
impl Drop for CapacityLease {
    fn drop(&mut self) {
        let mut usage = self.control.state.lock().unwrap_or_else(|p| p.into_inner());
        usage.bytes -= self.bytes;
        if self.upload.is_some() {
            usage.upload_bytes -= self.bytes;
        }
        usage.long_fs_bytes -= self.fs_bytes;
        usage.long_fs_units -= usize::from(self.eligible);
        usage.resident_units -= usize::from(self.resident);
        usage.workers -= usize::from(self.worker);
        drop(usage);
        self.control.wake();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aich_and_filesystem_workspace_take_turns_at_the_fallback_budget() {
        let capacity = Arc::new(CapacityControl::default());
        let aich = capacity
            .reserve_task(7 * 1024 * 1024, true, false, true)
            .unwrap();
        let mut filesystem = capacity.reserve_task(0, true, false, true).unwrap();
        let (observed, waiting) = oneshot::channel();
        *capacity.phase_waiting.lock().unwrap() = Some(observed);
        let worker = std::thread::spawn(move || {
            filesystem.enter_filesystem(0, MAX_LONG_FS_BYTES).unwrap();
            filesystem
        });
        waiting.blocking_recv().unwrap();
        assert!(capacity.start_upload_read().is_err());
        assert_eq!(capacity.used_bytes(), 7 * 1024 * 1024);
        drop(aich);
        let filesystem = worker.join().unwrap();
        assert_eq!(capacity.used_bytes(), MAX_LONG_FS_BYTES);
        assert!(
            capacity
                .reserve_task(7 * 1024 * 1024, true, false, true)
                .is_err()
        );
        drop(filesystem);
        assert_eq!(capacity.used_bytes(), 0);
    }
}
