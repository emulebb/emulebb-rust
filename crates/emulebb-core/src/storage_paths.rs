//! Live directory inventory for the authenticated storage view.

use crate::{Category, EmulebbCore, shared_directories::root_descriptors};
use anyhow::Result;
use std::{collections::BTreeSet, path::PathBuf};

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
