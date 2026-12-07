//! Live directory inventory for the authenticated storage view.

use crate::{Category, EmulebbCore, shared_directories::root_descriptors};
use anyhow::Result;
use emulebb_ed2k::{disk_space, ed2k_transfer::RetainedRead};
use emulebb_metadata::MetadataRetainedStoragePaths;
use std::path::{Path, PathBuf};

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
    pub temp: PathBuf,
    pub retained: RetainedRead<MetadataRetainedStoragePaths>,
    pub incoming: PathBuf,
    pub categories: Vec<Category>,
    pub shares: Vec<PathBuf>,
}

impl EmulebbCore {
    pub async fn storage_paths(&self) -> Result<StoragePaths> {
        let retained = self
            .ed2k_transfers
            .retained_download_storage_paths()
            .await?;
        let mut categories = self.categories().await?;
        categories.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(StoragePaths {
            profile: self.profile_dir.clone(),
            temp: self.transfer_root.clone(),
            retained,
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
