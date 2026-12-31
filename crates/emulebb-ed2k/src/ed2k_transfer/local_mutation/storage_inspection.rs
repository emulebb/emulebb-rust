//! Bounded filesystem execution for Core's aggregate free-space policy.
use super::*;
use crate::ed2k_transfer as transfer;
use emulebb_metadata::DownloadJobStorage;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

/// One protected path. Core owns reservation/floor policy; the native owner
/// owns blocking filesystem execution, admission, cancellation and shutdown.
#[derive(Debug, Clone)]
pub struct StorageSpaceReservation {
    pub path: PathBuf,
    pub bytes: u64,
    /// A positive fixed reserve in bytes, or zero to resolve it from volume capacity.
    pub floor: u64,
    pub required: bool,
    /// Established temp storage and expected payload length. Neither implies
    /// verified bytes or a physical reservation. Delivery copies never set this.
    pub payload: Option<(DownloadJobStorage, u64)>,
}

impl StorageSpaceReservation {
    /// Blocking. Only use on the filesystem owner when the uncredited claim
    /// would prevent admission. Recheck the directory authority on both sides.
    pub fn fully_allocated_directory(&self) -> Option<&Path> {
        let (storage, expected) = self.payload.as_ref()?;
        if self.bytes == 0
            || self.bytes > *expected
            || storage.path.parent() != Some(self.path.as_path())
        {
            return None;
        }
        job_storage::validate_storage(storage).ok()?;
        let path = transfer::piece_store::job_payload_path(storage.path.clone());
        if !crate::disk_space::fully_allocated_payload(
            &crate::long_path::long_path(&path),
            *expected,
        ) {
            return None;
        }
        job_storage::validate_storage(storage).ok()?;
        Some(&storage.path)
    }
}

const INPUT_BYTES: usize = 512 * 1024;
const WORKSPACE: usize = 2 * 1024 * 1024;
const SMALL_WORKSPACE: usize = 1024 * 1024;
type VolumeKeys = HashMap<PathBuf, String>;
type Inspect = fn(&[StorageSpaceReservation], &VolumeKeys) -> Option<VolumeKeys>;
impl LocalMutationRegistry {
    fn submit_storage_inspection(
        &self,
        input: &[StorageSpaceReservation],
        known: Arc<VolumeKeys>,
        evaluate: Inspect,
    ) -> Result<oneshot::Receiver<Result<Option<VolumeKeys>>>> {
        ensure!(
            // Profile, up to 18 temp/incoming pairs and four delivery pairs.
            (1..=45).contains(&input.len()),
            LocalMutationError::TooLarge
        );
        let bytes = input
            .iter()
            .try_fold(std::mem::size_of_val(input), |bytes, value| {
                ensure!(
                    value.path.is_absolute(),
                    "storage probe path must be absolute"
                );
                let storage_bytes = value
                    .payload
                    .as_ref()
                    .map_or(0, |(storage, _)| storage.path.capacity());
                bytes
                    .checked_add(storage_bytes)
                    .and_then(|bytes| bytes.checked_add(value.path.capacity()))
                    .ok_or_else(|| anyhow::anyhow!(LocalMutationError::TooLarge))
            })?;
        ensure!(bytes <= INPUT_BYTES, LocalMutationError::TooLarge);
        let mut state = self.state.lock().map_err(|_| LocalMutationError::Unknown)?;
        LocalMutationRegistry::reap(&mut state);
        let lease = LocalMutationRegistry::reserve_unit(
            &mut state,
            INPUT_BYTES * 2 + WORKSPACE,
            true,
            false,
        )?;
        let input = input.to_vec();
        let (sender, receipt) = oneshot::channel();
        LocalMutationRegistry::spawn_unit_reply(&mut state, lease, sender, move |lease| {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                || -> Result<Option<VolumeKeys>> {
                    // Retain the complete allowance for large path sets. With at most
                    // 64 KiB of paths, the native buffers and the volume-key map fit
                    // in one half. Keep the other half available to another volume.
                    let workspace = if bytes <= 64 * 1024 {
                        SMALL_WORKSPACE
                    } else {
                        WORKSPACE
                    };
                    lease.enter_filesystem(bytes, workspace)?;
                    let sufficient = evaluate(&input, &known);
                    #[cfg(test)]
                    lease.pause_after_probe();
                    Ok(sufficient)
                },
            ));
            let (result, outcome) = match result {
                Ok(result) => (result, 0),
                Err(_) => (Err(LocalMutationError::Unknown.into()), 2),
            };
            (result, outcome)
        });
        Ok(receipt)
    }
}
impl transfer::Ed2kTransferRuntime {
    /// Execute a static policy function under the existing filesystem owner.
    /// The evaluator must stay within the selected workspace, cannot capture Core/runtime
    /// handles and must not wait for another admission. A disconnected caller
    /// does not release capacity while native filesystem work is still running.
    pub async fn inspect_storage_space(
        &self,
        input: &[StorageSpaceReservation],
        known: Arc<VolumeKeys>,
        evaluate: Inspect,
    ) -> Result<Option<VolumeKeys>> {
        self.local_mutations
            .submit_storage_inspection(input, known, evaluate)?
            .await
            .map_err(|_| LocalMutationError::Unknown)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn probe_caller_disconnect_retains_filesystem_capacity_until_owner_finishes() {
        let root = tempfile::tempdir().unwrap();
        let runtime = Arc::new(transfer::Ed2kTransferRuntime::load_or_create(root.path()).unwrap());
        let capacity = Arc::clone(&runtime.local_mutations.state.lock().unwrap().capacity);
        let (reached, ready) = oneshot::channel();
        let (release, gate) = std::sync::mpsc::channel();
        capacity.install_probe_gate(reached, gate);
        let input = vec![StorageSpaceReservation {
            payload: None,
            path: root.path().to_owned(),
            bytes: 0,
            floor: 0,
            required: true,
        }];
        let worker_runtime = Arc::clone(&runtime);
        let held = input.clone();
        let mut caller = tokio::spawn(async move {
            worker_runtime
                .inspect_storage_space(&held, Arc::default(), |_, _| Some(VolumeKeys::new()))
                .await
        });
        tokio::select! {
            result=&mut caller => panic!("probe finished before reaching the filesystem gate: {result:?}"),
            result=ready => result.unwrap(),
        }
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert_eq!(capacity.usage().long_fs_units, 1);
        assert_eq!(capacity.usage().long_fs_bytes, SMALL_WORKSPACE);
        // A timed-out caller cannot strand the next capacity probe behind it.
        let other =
            runtime.inspect_storage_space(&input, Arc::default(), |_, _| Some(VolumeKeys::new()));
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(5), other)
                .await
                .expect("other volume stalled")
                .unwrap()
                .is_some()
        );
        assert_eq!(capacity.usage().long_fs_bytes, SMALL_WORKSPACE);
        release.send(()).unwrap();
        runtime.local_mutations.seal_and_drain().await.unwrap();
        assert_eq!(capacity.usage().bytes, 0);
        assert_eq!(capacity.usage().long_fs_units, 0);
    }
}
