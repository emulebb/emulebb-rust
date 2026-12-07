//! Live directory inventory for the authenticated storage view.

use crate::EmulebbCore;
use anyhow::Result;
use emulebb_ed2k::{disk_space, ed2k_transfer::RetainedRead};
use emulebb_metadata::MetadataStorageInventory;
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
    pub retained: RetainedRead<MetadataStorageInventory>,
    pub incoming: PathBuf,
}

impl EmulebbCore {
    pub async fn storage_paths(&self) -> Result<StoragePaths> {
        self.persistence_owner.check_coherent_state()?;
        let retained = self.ed2k_transfers.storage_inventory().await?;
        self.persistence_owner.check_coherent_state()?;
        Ok(StoragePaths {
            profile: self.profile_dir.clone(),
            temp: self.transfer_root.clone(),
            retained,
            incoming: self.incoming_dir.clone(),
        })
    }
}
