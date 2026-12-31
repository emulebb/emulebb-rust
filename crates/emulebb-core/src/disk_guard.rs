//! Aggregate protected-volume policy for the bounded selected cohort.
use crate::{
    EmulebbCore, LocalMutationError, download_attempts::DownloadAttemptGuard,
    physical_disk::volume_key,
};
use anyhow::Result;
use emulebb_ed2k::{disk_space, ed2k_transfer::StorageSpaceReservation};
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{DownloadIntent, DownloadJobRecord, JobToken};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

mod allocation;

const MIB: u64 = 1024 * 1024;
const MIN_AUTOMATIC_FLOOR: u64 = 64 * MIB;
const MAX_AUTOMATIC_FLOOR: u64 = 1024 * MIB;
pub(crate) const STORAGE_ADMISSION_DEADLINE: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DownloadStoragePaths {
    temp: PathBuf,
    incoming: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DownloadStorageCapacity {
    Ready(DownloadStoragePaths),
    Waiting,
    Ineligible,
}

#[derive(Debug)]
struct ProtectedVolume {
    space: Option<disk_space::VolumeSpace>,
    reserved_bytes: u64,
    free_floor_bytes: u64,
    automatic_floor: bool,
    required: bool,
}
fn reserve_on_volume_key(
    volumes: &mut HashMap<String, ProtectedVolume>,
    key: String,
    space: Option<disk_space::VolumeSpace>,
    bytes: u64,
    floor: u64,
) {
    let volume = volumes.entry(key).or_insert(ProtectedVolume {
        space,
        reserved_bytes: 0,
        free_floor_bytes: 0,
        automatic_floor: false,
        required: false,
    });
    volume.space = volume
        .space
        .zip(space)
        .map(|(previous, current)| disk_space::VolumeSpace {
            available_bytes: previous.available_bytes.min(current.available_bytes),
            total_bytes: previous.total_bytes.min(current.total_bytes),
        });
    volume.reserved_bytes = volume.reserved_bytes.saturating_add(bytes);
    volume.free_floor_bytes = volume.free_floor_bytes.max(floor);
    volume.automatic_floor |= floor == 0;
}

fn volume_meets_reservation(available: u64, reserved: u64, floor: u64) -> bool {
    available
        .checked_sub(reserved)
        .is_some_and(|unreserved| unreserved >= floor)
}

fn volume_floor_bytes(total_bytes: u64, fixed_floor: u64, automatic: bool) -> u64 {
    if automatic {
        // WHY: total capacity keeps the reserve stable as downloads consume free space.
        fixed_floor.max((total_bytes / 100).clamp(MIN_AUTOMATIC_FLOOR, MAX_AUTOMATIC_FLOOR))
    } else {
        fixed_floor
    }
}

// Each successful check replaces the previous bounded cohort. Arc identity
// fences receipts without exposing a generation counter to native workers.
type VolumeKeys = HashMap<PathBuf, String>;
pub(crate) type StorageAdmission = tokio::sync::Mutex<Arc<VolumeKeys>>;
type StorageGate<'a> = tokio::sync::MutexGuard<'a, Arc<VolumeKeys>>;

#[derive(Clone, Copy)]
enum StorageProbe<'a> {
    Download,
    Retry(JobToken),
    Delivery(&'a Path),
}

enum StorageCheck<'a> {
    Ready(StorageGate<'a>),
    Superseded,
    Waiting,
}

/// Runs only inside the native filesystem owner. Volume identification may
/// touch unavailable mounts, so it cannot execute on an async Core worker.
fn inspect_volumes(input: &[StorageSpaceReservation], known: &VolumeKeys) -> Option<VolumeKeys> {
    inspect_volumes_with(input, known, |path| {
        let anchor = disk_space::volume_probe_directory(path)?;
        Some((volume_key(&anchor), disk_space::volume_space(&anchor)))
    })
}

fn inspect_volumes_with(
    input: &[StorageSpaceReservation],
    known: &VolumeKeys,
    inspect: impl Fn(&Path) -> Option<(String, Option<disk_space::VolumeSpace>)>,
) -> Option<VolumeKeys> {
    let mut volumes = HashMap::<String, ProtectedVolume>::new();
    let mut probes = HashMap::new();
    let mut current = VolumeKeys::new();
    // Resolve required paths first. A previous identity can exclude a disjoint
    // reservation, never supply free bytes. Recheck aliases on a shared volume
    // for the lowest observed space, combined bytes and highest floor.
    for item in input
        .iter()
        .filter(|item| item.required)
        .chain(input.iter().filter(|item| !item.required))
    {
        if !item.required
            && !probes.contains_key(item.path.as_path())
            && let Some(key) = known.get(&item.path)
            && volumes.get(key).is_none_or(|volume| !volume.required)
        {
            current.insert(item.path.clone(), key.clone());
            continue;
        }
        let probe = probes
            .entry(item.path.as_path())
            .or_insert_with(|| inspect(&item.path));
        let Some((key, space)) = probe else {
            if item.required {
                return None;
            }
            // A missing alias cannot erase the live claim on its admitted pool.
            if let Some(key) = known.get(&item.path)
                && let Some(volume) = volumes.get(key)
            {
                let space = volume.space;
                reserve_on_volume_key(&mut volumes, key.clone(), space, item.bytes, item.floor);
                current.insert(item.path.clone(), key.clone());
            }
            continue;
        };
        // Some platforms fall back to the complete native path. Never retain
        // a large fallback key; an uncached path gets the ordinary fresh probe.
        if key.len() <= 1024 {
            current.insert(item.path.clone(), key.clone());
        }
        reserve_on_volume_key(&mut volumes, key.clone(), *space, item.bytes, item.floor);
        if item.required {
            volumes.get_mut(key).expect("inserted volume").required = true;
        }
    }
    for (key, volume) in volumes.iter().filter(|(_, volume)| volume.required) {
        allocation::check_volume(key, volume, input, &probes, &inspect, |item| {
            item.fully_allocated_directory().map(volume_key)
        })?;
    }
    Some(current)
}
impl EmulebbCore {
    #[must_use]
    pub fn with_profile_dir(mut self, profile_dir: PathBuf) -> Self {
        self.profile_dir = profile_dir;
        self
    }

    pub(crate) async fn defer_download_for_storage(
        &self,
        token: JobToken,
        hash: Ed2kHash,
        record_wait: impl FnOnce() -> bool + Send,
    ) {
        if let Err(error) = self
            .ed2k_transfers
            .with_current_started_download(token, hash, || {
                if record_wait() {
                    self.download_events.changed(token.job_id);
                }
            })
            .await
        {
            tracing::debug!(job_id = %token.job_id, %error, "storage wait observation was deferred");
        }
    }

    pub(crate) async fn finish_download_for_storage(
        &self,
        guard: DownloadAttemptGuard,
        retired_to: Option<JobToken>,
    ) {
        let token = retired_to.unwrap_or_else(|| guard.token());
        self.defer_download_for_storage(token, guard.hash(), move || {
            let changed = guard.defer_for_storage(retired_to);
            // The observer must see the storage wait without the old active slot.
            drop(guard);
            changed
        })
        .await;
    }

    /// Preflight the candidate against already admitted storage reservations.
    /// Temporary lack of capacity never changes the durable download intent.
    pub(crate) async fn check_download_storage_space(
        &self,
        guard: &DownloadAttemptGuard,
        shutdown: &CancellationToken,
    ) -> Result<DownloadStorageCapacity> {
        let cancel = guard.cancellation();
        tokio::select! {
            biased;
            () = shutdown.cancelled() => Ok(DownloadStorageCapacity::Ineligible),
            () = cancel.cancelled() => Ok(DownloadStorageCapacity::Ineligible),
            result = tokio::time::timeout(
                STORAGE_ADMISSION_DEADLINE,
                self.probe_download_storage(guard),
            ) => match result {
                Err(_) => Ok(DownloadStorageCapacity::Waiting),
                Ok(Err(error)) if matches!(
                    error.downcast_ref::<LocalMutationError>(),
                    Some(LocalMutationError::Busy)
                ) => Ok(DownloadStorageCapacity::Waiting),
                Ok(result) => result,
            },
        }
    }

    /// The first probe precedes activation. Compare the actual fixed temp and
    /// current incoming after hydration, and repeat the physical probe only
    /// when either changed. A second change yields to the next attempt.
    pub(crate) async fn revalidate_download_storage_space(
        &self,
        guard: &DownloadAttemptGuard,
        shutdown: &CancellationToken,
        admitted: &DownloadStoragePaths,
    ) -> Result<DownloadStorageCapacity> {
        if shutdown.is_cancelled() {
            return Ok(DownloadStorageCapacity::Ineligible);
        }
        let Some(current) = self.current_download_storage_paths(guard).await? else {
            return Ok(DownloadStorageCapacity::Ineligible);
        };
        if &current == admitted {
            return Ok(DownloadStorageCapacity::Ready(current));
        }
        let result = self.check_download_storage_space(guard, shutdown).await?;
        if let DownloadStorageCapacity::Ready(checked) = &result {
            match self.current_download_storage_paths(guard).await? {
                Some(current) if &current == checked => {}
                Some(_) => return Ok(DownloadStorageCapacity::Waiting),
                None => return Ok(DownloadStorageCapacity::Ineligible),
            }
        }
        Ok(result)
    }

    async fn current_download_storage_paths(
        &self,
        guard: &DownloadAttemptGuard,
    ) -> Result<Option<DownloadStoragePaths>> {
        if guard.cancellation().is_cancelled() {
            return Ok(None);
        }
        let token = guard.token();
        let Some(job) = self.ed2k_transfers.download_job(token.job_id).await? else {
            return Ok(None);
        };
        if !accepts_storage(&job, token) {
            return Ok(None);
        }
        Ok(Some(self.resolve_download_storage_paths(&job).await))
    }

    async fn resolve_download_storage_paths(
        &self,
        job: &DownloadJobRecord,
    ) -> DownloadStoragePaths {
        let state = self.state.lock().await;
        let category = job.category_id.and_then(|id| state.categories.get(&id));
        DownloadStoragePaths {
            temp: job
                .selected_temp
                .clone()
                .or_else(|| {
                    category
                        .and_then(|category| category.temp_dir.as_ref())
                        .map(PathBuf::from)
                })
                .unwrap_or_else(|| self.transfer_root.clone()),
            incoming: category
                .and_then(|category| category.destination_dir.as_ref())
                .map(PathBuf::from)
                .unwrap_or_else(|| self.incoming_dir.clone()),
        }
    }

    /// Snapshot admitted writers while holding storage_admission. Delivery
    /// probes add their actual journal destination instead of a category guess.
    async fn storage_cohort(
        &self,
        candidate: Option<JobToken>,
        settings: &emulebb_settings::product::StorageValues,
    ) -> Result<(Vec<StorageSpaceReservation>, Option<DownloadStoragePaths>)> {
        let mut tokens = self.download_attempts.storage_reservations();
        if let Some(token) = candidate
            && !tokens.contains(&token)
        {
            tokens.push(token);
        }
        let mut input = Vec::with_capacity(1 + 2 * tokens.len());
        input.push(StorageSpaceReservation {
            payload: None,
            path: self.profile_dir.clone(),
            bytes: 0,
            floor: settings.min_free_profile_bytes,
            required: true,
        });
        let active = self.download_attempts.deliveries.snapshot();
        input.extend(active.values().flatten().cloned());
        let mut checked_paths = None;
        for selected in tokens {
            let Some(job) = self.ed2k_transfers.download_job(selected.job_id).await? else {
                continue;
            };
            if !accepts_storage(&job, selected) {
                continue;
            }
            let required = Some(selected) == candidate;
            // Verified payloads reserve only the next copy at delivery time.
            if !required && (job.payload_verified || active.contains_key(&selected)) {
                continue;
            }
            let paths = self.resolve_download_storage_paths(&job).await;
            if required {
                checked_paths = Some(paths.clone());
            }
            input.push(StorageSpaceReservation {
                payload: job.storage.as_ref().and_then(|storage| {
                    let expected = job.expected_size_bytes?;
                    (storage.identity.is_some() && job.checkpointed_bytes < expected)
                        .then(|| (storage.clone(), expected))
                }),
                path: paths.temp,
                bytes: job
                    .expected_size_bytes
                    .unwrap_or(0)
                    .saturating_sub(job.checkpointed_bytes),
                floor: settings.min_free_temp_bytes,
                required,
            });
            input.push(StorageSpaceReservation {
                payload: None,
                path: paths.incoming,
                bytes: job.expected_size_bytes.unwrap_or(0),
                floor: settings.min_free_incoming_bytes,
                required,
            });
        }
        Ok((input, checked_paths))
    }

    async fn inspect_storage_cohort<'a>(
        &'a self,
        admission: StorageGate<'_>,
        input: &[StorageSpaceReservation],
        probe: StorageProbe<'_>,
    ) -> Result<StorageCheck<'a>> {
        let previous = Arc::clone(&admission);
        drop(admission);
        let mut known = previous.clone();
        if let StorageProbe::Delivery(path) = probe
            && known.contains_key(path)
        {
            Arc::make_mut(&mut known).remove(path);
        }
        let Some(keys) = self
            .ed2k_transfers
            .inspect_storage_space(input, known, inspect_volumes)
            .await?
        else {
            return Ok(StorageCheck::Waiting);
        };
        #[cfg(test)]
        remount_tests::hold_receipt().await;
        // The mount can change while native space inspection is pending.
        // Check the durable allocation after every successful retry probe,
        // before reacquiring the gate. A superseded snapshot will try again.
        if let StorageProbe::Retry(token) = probe
            && !self
                .ed2k_transfers
                .download_storage_ready_for_retry(token)
                .await?
        {
            return Ok(StorageCheck::Waiting);
        }
        let mut current = self.download_attempts.storage_admission.lock().await;
        // Another successful admission can spend space measured by this probe,
        // even if its lease has already ended. Retry on a fresh cohort instead.
        if !Arc::ptr_eq(&current, &previous) {
            return Ok(StorageCheck::Superseded);
        }
        *current = Arc::new(keys);
        Ok(StorageCheck::Ready(current))
    }

    async fn probe_download_storage(
        &self,
        guard: &DownloadAttemptGuard,
    ) -> Result<DownloadStorageCapacity> {
        // Reject a known unavailable allocation before probing its volumes.
        let probe = if guard.was_waiting_for_storage() {
            let token = guard.token();
            if !self
                .ed2k_transfers
                .download_storage_ready_for_retry(token)
                .await?
            {
                return Ok(DownloadStorageCapacity::Waiting);
            }
            StorageProbe::Retry(token)
        } else {
            StorageProbe::Download
        };
        // One immediate retry covers competing admissions without extending the deadline.
        for _ in 0..2 {
            let admission = self.download_attempts.storage_admission.lock().await;
            if guard.cancellation().is_cancelled() {
                return Ok(DownloadStorageCapacity::Ineligible);
            }
            let token = guard.token();
            let settings = self.effective_settings().await?.storage;
            let (input, checked_paths) = self.storage_cohort(Some(token), &settings).await?;
            let Some(checked_paths) = checked_paths else {
                return Ok(DownloadStorageCapacity::Ineligible);
            };
            // If the caller times out, the native probe still owns its blocking
            // capacity until it returns. Only this live receipt can reserve space.
            let _admission = match self
                .inspect_storage_cohort(admission, &input, probe)
                .await?
            {
                StorageCheck::Ready(gate) => gate,
                StorageCheck::Superseded => continue,
                StorageCheck::Waiting => break,
            };
            if guard.cancellation().is_cancelled() {
                return Ok(DownloadStorageCapacity::Ineligible);
            }
            if self.current_download_storage_paths(guard).await?.as_ref() != Some(&checked_paths) {
                return Ok(DownloadStorageCapacity::Waiting);
            }
            let reserved = self
                .ed2k_transfers
                .with_current_started_download(token, guard.hash(), || {
                    let was_waiting = guard.reserve_storage()?;
                    if was_waiting {
                        self.download_events.changed(token.job_id);
                    }
                    Some(())
                })
                .await?
                .flatten()
                .is_some();
            return Ok(if reserved {
                DownloadStorageCapacity::Ready(checked_paths)
            } else {
                DownloadStorageCapacity::Ineligible
            });
        }
        Ok(DownloadStorageCapacity::Waiting)
    }
}

type Copies = HashMap<JobToken, [StorageSpaceReservation; 2]>;

#[derive(Default, Clone)]
pub(crate) struct DeliveryReservations(Arc<Mutex<Copies>>);

impl DeliveryReservations {
    // Only the admission owner inserts, while native workers can release.
    pub(crate) fn retain(
        &self,
        token: JobToken,
        temp: StorageSpaceReservation,
        mut copy: StorageSpaceReservation,
    ) -> CopyLease {
        copy.required = false;
        self.0
            .lock()
            .expect("delivery reservations")
            .insert(token, [temp, copy]);
        CopyLease {
            reservations: self.clone(),
            token,
        }
    }

    fn snapshot(&self) -> Copies {
        self.0.lock().expect("delivery reservations").clone()
    }
}

pub(crate) struct CopyLease {
    reservations: DeliveryReservations,
    token: JobToken,
}

impl Drop for CopyLease {
    fn drop(&mut self) {
        self.reservations
            .0
            .lock()
            .expect("delivery reservations")
            .remove(&self.token);
    }
}

pub(crate) struct DeliveryBudget<'a>(pub(crate) &'a EmulebbCore);

impl emulebb_ed2k::ed2k_transfer::DeliverySpace for DeliveryBudget<'_> {
    type Lease = CopyLease;

    async fn reserve_copy(
        &self,
        token: JobToken,
        directory: &Path,
        bytes: u64,
    ) -> Result<Option<CopyLease>> {
        let core = self.0;
        let reserve = async {
            for _ in 0..2 {
                let admission = core.download_attempts.storage_admission.lock().await;
                let reservations = &core.download_attempts.deliveries;
                {
                    let copies = reservations.0.lock().expect("delivery reservations");
                    if copies.len() >= 4 || copies.contains_key(&token) {
                        return Ok(None);
                    }
                }
                let settings = core.effective_settings().await?.storage;
                let (mut input, _) = core.storage_cohort(None, &settings).await?;
                // A shared temp volume keeps its floor, but the existing payload
                // needs no additional allocation on a separate temp volume.
                let Some(job) = core.ed2k_transfers.download_job(token.job_id).await? else {
                    return Ok(None);
                };
                if !accepts_storage(&job, token) || !job.payload_verified {
                    return Ok(None);
                }
                let paths = core.resolve_download_storage_paths(&job).await;
                drop(job);
                let temp = StorageSpaceReservation {
                    payload: None,
                    path: paths.temp,
                    bytes: 0,
                    floor: settings.min_free_temp_bytes,
                    required: false,
                };
                input.push(temp.clone());
                let copy = StorageSpaceReservation {
                    payload: None,
                    path: directory.to_owned(),
                    bytes,
                    floor: settings.min_free_incoming_bytes,
                    required: true,
                };
                input.push(copy.clone());
                let _admission = match core
                    .inspect_storage_cohort(admission, &input, StorageProbe::Delivery(&temp.path))
                    .await?
                {
                    StorageCheck::Ready(gate) => gate,
                    StorageCheck::Superseded => continue,
                    StorageCheck::Waiting => break,
                };
                let Some(job) = core.ed2k_transfers.download_job(token.job_id).await? else {
                    return Ok(None);
                };
                if !accepts_storage(&job, token) || !job.payload_verified {
                    return Ok(None);
                }
                // Other probes count this copy only when they share its volume.
                return Ok(Some(reservations.retain(token, temp, copy)));
            }
            Ok(None)
        };
        tokio::time::timeout(STORAGE_ADMISSION_DEADLINE, reserve)
            .await
            .unwrap_or(Ok(None))
    }
}

fn accepts_storage(job: &DownloadJobRecord, token: JobToken) -> bool {
    job.token == token
        && job.removed_at_s.is_none()
        && job.finalized_at_s.is_none()
        && job.storage_failure.is_none()
        && job.intent == DownloadIntent::Started
}
#[cfg(test)]
mod remount_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn sufficient_storage_with(
        input: &[StorageSpaceReservation],
        inspect: impl Fn(&Path) -> Option<(String, Option<disk_space::VolumeSpace>)>,
    ) -> bool {
        inspect_volumes_with(input, &VolumeKeys::new(), inspect).is_some()
    }

    #[tokio::test(start_paused = true)]
    async fn first_storage_admission_reprobes_changed_paths_before_payload() {
        use crate::{CategoryCreate, CategoryUpdate, DownloadCreate, DownloadCreateSource};

        let core = EmulebbCore::new_in_memory(
            "first-storage-paths",
            emulebb_index::FileIndex::in_memory().unwrap(),
        )
        .unwrap();
        let category = core
            .create_category(CategoryCreate {
                name: "Media".into(),
                temp_dir: Some(Some("initial-temp".into())),
                destination_dir: Some(Some("initial-incoming".into())),
                comment: None,
            })
            .await
            .unwrap();
        let hash = Ed2kHash::from_bytes([0x76; 16]);
        let (_, created) = core
            .create_download(DownloadCreate {
                source: DownloadCreateSource::Content {
                    hash: hash.to_string(),
                    name: "sample.bin".into(),
                    size_bytes: Some(4096),
                },
                category: Some(category.name),
                intent: DownloadIntent::Started,
                redownload: false,
            })
            .await
            .unwrap();
        let id = created.id;
        drop(created);
        let token = core.metadata_store.download_job(id).unwrap().unwrap().token;
        let mut guard = core.download_attempts.try_enter(token, hash).unwrap();
        let admitted = core
            .current_download_storage_paths(&guard)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(admitted.temp, core.profile_dir.join("initial-temp"));
        assert_eq!(admitted.incoming, core.profile_dir.join("initial-incoming"));

        let held = core.download_attempts.storage_admission.lock().await;
        let shutdown = CancellationToken::new();
        // A blocked physical admission owner does not affect an unchanged cut.
        assert_eq!(
            core.revalidate_download_storage_space(&guard, &shutdown, &admitted)
                .await
                .unwrap(),
            DownloadStorageCapacity::Ready(admitted.clone())
        );
        core.update_category(
            category.id,
            CategoryUpdate {
                temp_dir: Some(Some("changed-temp".into())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert!(
            core.begin_selected_download(&mut guard)
                .await
                .unwrap()
                .is_some()
        );
        let fixed = core
            .current_download_storage_paths(&guard)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fixed.temp, core.profile_dir.join("changed-temp"));
        assert_eq!(
            core.revalidate_download_storage_space(&guard, &shutdown, &admitted)
                .await
                .unwrap(),
            DownloadStorageCapacity::Waiting
        );

        core.update_category(
            category.id,
            CategoryUpdate {
                destination_dir: Some(Some("changed-incoming".into())),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            core.revalidate_download_storage_space(&guard, &shutdown, &fixed)
                .await
                .unwrap(),
            DownloadStorageCapacity::Waiting
        );
        drop(held);
        drop(guard);
        core.drain_persistence().await.unwrap();
    }

    #[tokio::test]
    async fn storage_wait_rejects_a_successor_retired_by_operator_control() {
        use crate::{
            DownloadChange, DownloadChanges, DownloadCreate, DownloadCreateSource, DownloadEvent,
        };

        let core = EmulebbCore::new_in_memory(
            "storage-observation-controls",
            emulebb_index::FileIndex::in_memory().unwrap(),
        )
        .unwrap();
        for value in [0x91, 0x92, 0x93] {
            let (_, download) = core
                .create_download(DownloadCreate {
                    source: DownloadCreateSource::Ed2kLink {
                        link: format!("ed2k://|file|Sample.bin|16|{}|/", hex::encode([value; 16])),
                    },
                    category: None,
                    intent: DownloadIntent::Started,
                    redownload: false,
                })
                .await
                .unwrap();
            let id = download.id;
            drop(download);
            let (guard, _) = core.select_download_execution(id).await.unwrap().unwrap();
            guard.cancellation().cancel();
            let successor = core
                .ed2k_transfers
                .release_download_job_execution(guard.token())
                .await
                .unwrap()
                .unwrap();
            let DownloadChanges::Reset { through } = core.download_changes(None) else {
                panic!("expected polling baseline");
            };
            match value {
                0x92 => assert_eq!(
                    core.stop_download(id).await.unwrap(),
                    DownloadChange::Changed
                ),
                0x93 => assert_eq!(
                    core.remove_download(id, false).await.unwrap(),
                    DownloadChange::Changed
                ),
                _ => {}
            }
            core.finish_download_for_storage(guard, Some(successor))
                .await;
            let waiting = core
                .download_attempts
                .resource_waiting_jobs()
                .contains(&successor);
            assert!(
                core.download_attempts
                    .snapshot()
                    .iter()
                    .all(|(token, _)| token.job_id != id)
            );
            let DownloadChanges::Delta { events, .. } = core.download_changes(Some(&through))
            else {
                panic!("expected the sole storage or operator event");
            };
            assert_eq!(waiting, value == 0x91);
            assert_eq!(events.len(), 1);
            match events[0].as_ref() {
                DownloadEvent::Changed { download_id, .. } if value != 0x93 => {
                    assert_eq!(*download_id, id)
                }
                DownloadEvent::Removed { download_id, .. } if value == 0x93 => {
                    assert_eq!(*download_id, id)
                }
                event => panic!("unexpected event {event:?}"),
            }
        }
    }

    #[tokio::test]
    async fn busy_native_storage_probe_defers_the_job_without_reserving_space() {
        use crate::{DownloadCreate, DownloadCreateSource};
        use emulebb_kad_proto::Ed2kHash;

        let core = EmulebbCore::new_in_memory(
            "storage-admission-busy",
            emulebb_index::FileIndex::in_memory().unwrap(),
        )
        .unwrap();
        let hash = Ed2kHash::from_bytes([0x74; 16]);
        let (_, created) = core
            .create_download(DownloadCreate {
                source: DownloadCreateSource::Content {
                    hash: hash.to_string(),
                    name: "sample.bin".into(),
                    size_bytes: Some(4096),
                },
                category: None,
                intent: DownloadIntent::Started,
                redownload: false,
            })
            .await
            .unwrap();
        let id = created.id;
        drop(created);
        let runtime = &core.ed2k_transfers;
        let job = runtime.download_job(id).await.unwrap().unwrap();
        let guard = core.download_attempts.try_enter(job.token, hash).unwrap();
        // Leave enough capacity for an exact job read, but not a filesystem probe.
        let limit = runtime.download_resource_snapshot().transient_limit;
        let held = job
            .try_project(limit - 2 * MIB as usize, |_| Ok(()))
            .unwrap();
        assert!(runtime.download_job(id).await.unwrap().is_some());

        let shutdown = CancellationToken::new();
        assert_eq!(
            core.check_download_storage_space(&guard, &shutdown)
                .await
                .unwrap(),
            DownloadStorageCapacity::Waiting
        );
        assert!(core.download_attempts.storage_reservations().is_empty());
        let job = runtime.download_job(id).await.unwrap().unwrap();
        assert_eq!(job.intent, DownloadIntent::Started);
        assert!(job.storage_failure.is_none());
        drop(held);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_storage_admission_defers_the_exact_job() {
        let core = EmulebbCore::new_in_memory(
            "storage-deadline",
            emulebb_index::FileIndex::in_memory().unwrap(),
        )
        .unwrap();
        let guard = core
            .download_attempts
            .try_enter(
                emulebb_metadata::JobToken {
                    job_id: emulebb_metadata::JobId::new(1).unwrap(),
                    generation: 1,
                },
                emulebb_kad_proto::Ed2kHash::from_bytes([1; 16]),
            )
            .unwrap();
        let _held = core.download_attempts.storage_admission.lock().await;
        let shutdown = CancellationToken::new();
        let started = tokio::time::Instant::now();
        assert_eq!(
            core.check_download_storage_space(&guard, &shutdown)
                .await
                .unwrap(),
            DownloadStorageCapacity::Waiting
        );
        assert_eq!(started.elapsed(), STORAGE_ADMISSION_DEADLINE);
        assert!(core.download_attempts.storage_reservations().is_empty());

        shutdown.cancel();
        assert_eq!(
            core.check_download_storage_space(&guard, &shutdown)
                .await
                .unwrap(),
            DownloadStorageCapacity::Ineligible
        );
        assert_eq!(started.elapsed(), STORAGE_ADMISSION_DEADLINE);
    }

    #[test]
    fn aggregate_reservation_honors_floor_and_overflow_fails_closed() {
        assert!(volume_meets_reservation(150, 100, 50));
        assert!(!volume_meets_reservation(149, 100, 50));
        assert!(!volume_meets_reservation(u64::MAX - 1, u64::MAX, 1));
        assert!(!volume_meets_reservation(u64::MAX, u64::MAX, 1));
    }

    #[test]
    fn automatic_floors_scale_with_capacity_and_honor_fixed_overrides() {
        assert_eq!(volume_floor_bytes(512 * MIB, 0, true), 64 * MIB);
        assert_eq!(
            volume_floor_bytes(8 * 1024 * MIB, 0, true),
            8 * 1024 * MIB / 100
        );
        assert_eq!(volume_floor_bytes(1024 * 1024 * MIB, 0, true), 1024 * MIB);
        assert_eq!(
            volume_floor_bytes(8 * 1024 * MIB, 200 * MIB, true),
            200 * MIB
        );
        assert_eq!(
            volume_floor_bytes(8 * 1024 * MIB, 32 * MIB, false),
            32 * MIB
        );
        let floor = volume_floor_bytes(8 * 1024 * MIB, 0, true);
        assert!(volume_meets_reservation(512 * MIB, 300 * MIB, floor));
        assert!(!volume_meets_reservation(350 * MIB, 300 * MIB, floor));
    }

    #[test]
    fn reservations_sum_payloads_and_keep_the_largest_shared_volume_floor() {
        let mut volumes = HashMap::new();
        reserve_on_volume_key(
            &mut volumes,
            "shared".to_string(),
            Some(disk_space::VolumeSpace {
                available_bytes: 500,
                total_bytes: 1000,
            }),
            0,
            0,
        );
        reserve_on_volume_key(
            &mut volumes,
            "shared".to_string(),
            Some(disk_space::VolumeSpace {
                available_bytes: 400,
                total_bytes: 900,
            }),
            100,
            50,
        );
        reserve_on_volume_key(
            &mut volumes,
            "incoming".to_string(),
            Some(disk_space::VolumeSpace {
                available_bytes: 300,
                total_bytes: 500,
            }),
            200,
            40,
        );

        assert_eq!(volumes.len(), 2);
        assert_eq!(volumes["shared"].reserved_bytes, 100);
        assert_eq!(volumes["shared"].free_floor_bytes, 50);
        assert!(volumes["shared"].automatic_floor);
        assert_eq!(volumes["shared"].space.unwrap().available_bytes, 400);
        assert_eq!(volumes["shared"].space.unwrap().total_bytes, 900);
        assert_eq!(volumes["incoming"].reserved_bytes, 200);
        assert_eq!(volumes["incoming"].free_floor_bytes, 40);
        assert!(!volumes["incoming"].automatic_floor);
    }

    #[test]
    fn a_disjoint_admitted_volume_is_skipped_but_aliases_still_share_capacity() {
        let reservation = |name: &str, bytes, required| StorageSpaceReservation {
            payload: None,
            path: name.into(),
            bytes,
            floor: 10,
            required,
        };
        let profile = reservation("profile", 0, true);
        let mut remote = reservation("remote", 60, true);
        let local = reservation("local", 60, true);
        let volume = |name: &str, available| {
            Some((
                name.to_owned(),
                Some(disk_space::VolumeSpace {
                    available_bytes: available,
                    total_bytes: 100,
                }),
            ))
        };
        let ready = |path: &Path| {
            volume(
                if path == Path::new("profile") {
                    "local"
                } else {
                    "remote"
                },
                100,
            )
        };
        let known = inspect_volumes_with(
            &[profile.clone(), remote.clone()],
            &VolumeKeys::new(),
            ready,
        )
        .unwrap();
        remote.required = false;
        let mut input = [profile, remote, local];
        let known = inspect_volumes_with(&input, &known, |path| {
            assert_ne!(path, Path::new("remote"), "stalled foreign probe");
            volume("local", 100)
        })
        .expect("healthy admission");
        // A new alias requiring that same remote pool must take a fresh sample.
        input[2] = reservation("remote-alias", 31, true);
        assert!(
            inspect_volumes_with(&input, &known, |path| {
                if path == Path::new("remote-alias") {
                    None
                } else {
                    ready(path)
                }
            })
            .is_none()
        );
        assert!(inspect_volumes_with(&input, &known, ready).is_none());
        assert!(
            inspect_volumes_with(&input, &known, |path| {
                if path == Path::new("remote") {
                    None
                } else {
                    ready(path)
                }
            })
            .is_none()
        );
        input[2].bytes = 30;
        assert!(inspect_volumes_with(&input, &known, ready).is_some());
        // Releasing the original owner makes its charge and cached key disappear.
        input[2].bytes = 90;
        let after =
            inspect_volumes_with(&[input[0].clone(), input[2].clone()], &known, ready).unwrap();
        assert!(!after.contains_key(Path::new("remote")));
    }

    #[tokio::test]
    async fn a_newer_reservation_fences_an_in_flight_capacity_probe() {
        let core = EmulebbCore::new_in_memory(
            "storage-generation",
            emulebb_index::FileIndex::in_memory().unwrap(),
        )
        .unwrap();
        let gate = &core.download_attempts.storage_admission;
        let admission = gate.lock().await;
        let input = [StorageSpaceReservation {
            payload: None,
            path: std::env::temp_dir(),
            bytes: 1,
            floor: 1,
            required: true,
        }];
        // Queue a second owner before the receipt can reacquire the FIFO gate.
        let competing = async {
            let mut current = gate.lock().await;
            *current = Arc::default();
        };
        let ((), receipt) = tokio::join!(biased; competing, core.inspect_storage_cohort(admission, &input, StorageProbe::Download));
        assert!(matches!(receipt.unwrap(), StorageCheck::Superseded));
    }

    #[test]
    fn delivery_budget_counts_only_incremental_copies_on_the_destination_volume() {
        const GIB: u64 = 1024 * MIB;
        let fits = |available: u64, bytes: u64, floor: u64, other: u64| {
            let input = [
                StorageSpaceReservation {
                    payload: None,
                    path: "incoming".into(),
                    bytes: bytes * GIB,
                    floor: floor * GIB,
                    required: true,
                },
                StorageSpaceReservation {
                    payload: None,
                    path: "category".into(),
                    bytes: other * GIB,
                    floor: GIB,
                    required: false,
                },
                StorageSpaceReservation {
                    payload: None,
                    path: "temp".into(),
                    bytes: 30 * GIB,
                    floor: GIB,
                    required: false,
                },
            ];
            sufficient_storage_with(&input, |path| {
                let key = if path == Path::new("temp") {
                    "temp"
                } else {
                    "destination"
                };
                Some((
                    key.to_owned(),
                    Some(disk_space::VolumeSpace {
                        available_bytes: available * GIB,
                        total_bytes: 100 * GIB,
                    }),
                ))
            })
        };
        assert!(!fits(7, 6, 2, 0));
        assert!(fits(15, 10, 1, 0));
        assert!(!fits(5, 10, 1, 0));
        assert!(fits(11, 10, 1, 0));
        assert!(!fits(11, 10, 1, 1));
        assert!(fits(12, 10, 1, 1));
    }

    #[test]
    fn delivery_retains_a_shared_temp_floor_until_the_native_writer_exits() {
        const GIB: u64 = 1024 * MIB;
        let reservations = DeliveryReservations::default();
        let token = JobToken {
            job_id: emulebb_metadata::JobId::new(1).unwrap(),
            generation: 1,
        };
        let path = |name: &str, bytes, floor| StorageSpaceReservation {
            payload: None,
            path: name.into(),
            bytes,
            floor,
            required: false,
        };
        let lease = reservations.retain(
            token,
            path("temp-a", 0, 20 * GIB),
            path("incoming-a", 10 * GIB, GIB),
        );
        let fits = || {
            let mut input = vec![
                path("temp-b", 0, 20 * GIB),
                path("incoming-b", 10 * GIB, GIB),
            ];
            input[1].required = true;
            input.extend(reservations.snapshot().into_values().flatten());
            sufficient_storage_with(&input, |p| {
                let volume = if p == Path::new("temp-b") {
                    "other"
                } else {
                    "shared"
                };
                Some((
                    volume.to_owned(),
                    Some(disk_space::VolumeSpace {
                        available_bytes: 31 * GIB,
                        total_bytes: 100 * GIB,
                    }),
                ))
            })
        };
        assert!(!fits());
        drop(lease);
        assert!(fits());
    }

    #[test]
    fn storage_inspection_fails_closed_at_an_unattainable_floor() {
        let input = [StorageSpaceReservation {
            payload: None,
            path: std::env::temp_dir(),
            bytes: 1,
            floor: u64::MAX,
            required: true,
        }];
        assert!(inspect_volumes(&input, &VolumeKeys::new()).is_none());
    }
}
