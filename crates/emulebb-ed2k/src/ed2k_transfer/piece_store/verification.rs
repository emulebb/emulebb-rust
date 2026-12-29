//! Bounded blocking work for received parts and explicit incomplete rechecks.

use anyhow::{Context, Result};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::super::manifest::piece_verifier;
use super::{Ed2kResumeManifest, Ed2kTransferRuntime, PieceVerification};

#[derive(Debug)]
pub(in crate::ed2k_transfer) struct VerificationWorkers {
    parts: Arc<Semaphore>,
    partial: Arc<Semaphore>,
}

impl Default for VerificationWorkers {
    fn default() -> Self {
        // WHY: a long partial scan must leave room for foreground verification.
        // Recovery requests acquire their slot before the job lock, whereas
        // appends already own that lock. Sharing those permits could deadlock.
        Self {
            parts: Arc::new(Semaphore::new(2)),
            partial: Arc::new(Semaphore::new(1)),
        }
    }
}

impl VerificationWorkers {
    /// Admit before allocating a full part, so waiters retain no readback buffer.
    pub(in crate::ed2k_transfer) async fn part(&self) -> Result<VerificationPermit> {
        Ok(VerificationPermit(
            self.parts.clone().acquire_owned().await?,
        ))
    }

    pub(in crate::ed2k_transfer) async fn partial(&self) -> Result<VerificationPermit> {
        Ok(VerificationPermit(
            self.partial.clone().acquire_owned().await?,
        ))
    }
}

pub(in crate::ed2k_transfer) struct VerificationPermit(OwnedSemaphorePermit);

impl VerificationPermit {
    pub(in crate::ed2k_transfer) async fn run<T: Send + 'static>(
        self,
        operation: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        #[cfg(test)]
        let gate = WORKER_GATE.try_with(|slot| slot.take()).ok().flatten();
        tokio::task::spawn_blocking(move || {
            // WHY: dropping the async waiter cannot cancel a running blocking job.
            let _capacity = self.0;
            #[cfg(test)]
            if let Some((started, release)) = gate {
                let _ = started.send(());
                let _ = release.recv_timeout(std::time::Duration::from_secs(30));
            }
            operation()
        })
        .await
        .context("ED2K payload verification worker failed")?
    }
}

impl Ed2kTransferRuntime {
    /// The caller serializes this job through publication. Independent trust
    /// changes are checked again by the transaction that commits the verdict.
    pub(in crate::ed2k_transfer) async fn verify_received_part(
        &self,
        worker: VerificationPermit,
        manifest: &mut Ed2kResumeManifest,
        piece_index: u32,
        readback: impl FnOnce() -> Result<Vec<u8>> + Send + 'static,
    ) -> Result<PieceVerification> {
        self.refresh_payload_verification_identity(manifest).await?;
        let verify = piece_verifier(manifest, piece_index)?;
        worker.run(move || verify(&readback()?)).await
    }
}

#[cfg(test)]
tokio::task_local! {
    static WORKER_GATE: std::cell::Cell<Option<super::super::salvage::SalvageWorkerGate>>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed2k_transfer::{
        ED2K_PART_SIZE, PieceWriteOutcome, test_support::admit_download_job,
    };
    use crate::paths::unique_test_dir;
    use emulebb_kad_proto::Ed2kHash;
    use md4::{Digest, Md4};
    use std::time::Duration;
    use tokio::time::timeout;

    const LIMIT: Duration = Duration::from_secs(10);

    #[tokio::test]
    async fn cancelled_part_and_partial_checks_keep_capacity_without_publishing() {
        for partial in [false, true] {
            let root = unique_test_dir("ed2k-cancel-verification");
            let runtime = Arc::new(Ed2kTransferRuntime::load_or_create(&root).unwrap());
            // A tiny verified tail avoids allocating or reading the first part.
            let tail = b"tail";
            let hashes = vec![[0x45; 16], Md4::digest(tail).into()];
            let job = admit_download_job(
                &runtime,
                Ed2kHash::from_bytes(Md4::digest(hashes.concat()).into()),
                "sample.bin".to_owned(),
                ED2K_PART_SIZE + tail.len() as u64,
            );
            let token = job.token;
            runtime.ensure_job(&job).await.unwrap();
            runtime.store_md4_hashset(token, hashes).await.unwrap();
            if partial {
                runtime.store_piece_data(token, 1, tail).await.unwrap();
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(runtime.payload_path(token.job_id).unwrap())
                    .unwrap()
                    .set_len(0)
                    .unwrap();
            }
            let before = runtime.manifest(token).await.unwrap();
            let durable = runtime
                .metadata
                .download_job_manifest(token.job_id)
                .unwrap();
            let workers = &runtime.verification_workers;
            let lane = if partial {
                &workers.partial
            } else {
                &workers.parts
            };
            let capacity = lane.available_permits();
            let (started, ready) = tokio::sync::oneshot::channel();
            let (release, wait) = std::sync::mpsc::channel();
            let task = {
                let runtime = Arc::clone(&runtime);
                tokio::spawn(WORKER_GATE.scope(
                    std::cell::Cell::new(Some((started, wait))),
                    async move {
                        if partial {
                            runtime.recheck_transfer(token).await.unwrap();
                        } else {
                            runtime
                                .append_piece_block(
                                    token,
                                    1,
                                    ED2K_PART_SIZE,
                                    ED2K_PART_SIZE + tail.len() as u64,
                                    tail,
                                )
                                .await
                                .unwrap();
                        }
                    },
                ))
            };
            timeout(LIMIT, ready).await.unwrap().unwrap();
            // This test runs on a single cooperative executor thread.
            tokio::task::yield_now().await;
            assert_eq!(lane.available_permits(), capacity - 1);
            if partial {
                assert!(workers.parts.try_acquire().is_ok());
            }
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            assert_eq!(lane.available_permits(), capacity - 1);
            release.send(()).unwrap();
            let _drained = timeout(LIMIT, lane.acquire_many(capacity.try_into().unwrap()))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(runtime.manifest(token).await.unwrap(), before);
            assert_eq!(
                runtime
                    .metadata
                    .download_job_manifest(token.job_id)
                    .unwrap(),
                durable
            );
        }
    }

    #[tokio::test]
    async fn stale_failed_part_verdict_cannot_commit_corruption() {
        let root = unique_test_dir("ed2k-stale-verification-failure");
        let runtime = Ed2kTransferRuntime::load_or_create(&root).unwrap();
        let job = admit_download_job(
            &runtime,
            Ed2kHash::from_bytes([0x49; 16]),
            "sample.bin".to_owned(),
            16,
        );
        let token = job.token;
        runtime.ensure_job(&job).await.unwrap();
        runtime.store_md4_hashset(token, Vec::new()).await.unwrap();
        let mut draft = runtime.manifest(token).await.unwrap().edit().unwrap();
        draft.pieces[0].ich_corrupted = true;
        runtime
            .reconcile_aich_root(token, Some([0x64; 20]))
            .await
            .unwrap();
        let before = runtime
            .metadata
            .download_job_manifest(token.job_id)
            .unwrap();
        let guard = runtime.lock_manifest(token).await;
        let error = runtime
            .store_part_verdict_unlocked(
                &draft,
                guard,
                &PieceWriteOutcome::VerificationFailed { part_index: 0 },
                0..16,
            )
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("AICH authority changed during payload verification")
        );
        assert_eq!(
            runtime
                .metadata
                .download_job_manifest(token.job_id)
                .unwrap(),
            before
        );
    }
}
