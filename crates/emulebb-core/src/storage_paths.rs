//! Live directory inventory for the authenticated storage view.

use crate::{Category, EmulebbCore, shared_directories::root_descriptors};
use anyhow::Result;
use emulebb_ed2k::disk_space;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

pub struct StorageCapacity {
    pub total_bytes: u64,
    pub available_bytes: u64,
}

impl StorageCapacity {
    /// Read a configured directory's filesystem capacity on a blocking worker.
    #[must_use]
    pub fn probe(path: &Path) -> Option<Self> {
        let directory = disk_space::volume_probe_directory(path)?;
        let space = disk_space::volume_space(&directory)?;
        Some(Self {
            total_bytes: space.total_bytes,
            available_bytes: space.available_bytes,
        })
    }
}

pub struct StoragePaths {
    pub profile: PathBuf,
    pub temp: BTreeSet<PathBuf>,
    pub incoming: PathBuf,
    pub categories: Vec<Category>,
    pub shares: Vec<PathBuf>,
}

impl EmulebbCore {
    pub async fn storage_paths(&self) -> Result<StoragePaths> {
        let mut temp = BTreeSet::from([self.transfer_root.clone()]);
        // An admitted job may still be writing to its already selected temp
        // directory after its category's configured path changes.
        for (token, _) in self.download_attempts.snapshot() {
            if let Some(job) = self.ed2k_transfers.download_job(token.job_id).await?
                && job.token == token
                && let Some(path) = &job.selected_temp
            {
                temp.insert(path.clone());
            }
        }
        let mut categories = self.categories().await?;
        categories.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(StoragePaths {
            profile: self.profile_dir.clone(),
            temp,
            incoming: self.incoming_dir.clone(),
            categories,
            shares: root_descriptors(self)
                .await?
                .into_iter()
                .map(|root| root.path)
                .collect(),
        })
    }
}
