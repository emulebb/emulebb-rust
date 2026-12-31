//! Canonical saved/effective settings captured under the profile owner.
use crate::{EmulebbCore, LibraryReply, PersistenceError, persistence_owner::ByteLease};
use bytes::Bytes;
use emulebb_metadata::MetadataAppSettings;
use emulebb_settings::product::{
    MAX_SNAPSHOT_BYTES, SettingsApplicationStatus, SettingsError, SettingsPatch, SettingsReadData,
    SettingsRevision, SettingsValues,
};

// The capped snapshot plus the native API envelope and decimal revision.
pub(crate) const SETTINGS_WRITE_WIRE_BYTES: usize = MAX_SNAPSHOT_BYTES + 256;

/// One coherent read. The transport places the revision in native response meta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsSnapshot {
    revision: SettingsRevision,
    data: SettingsReadData,
}
impl SettingsSnapshot {
    pub(crate) fn new(
        saved: MetadataAppSettings,
        effective: SettingsValues,
        application: SettingsApplicationStatus,
    ) -> Result<Self, SettingsError> {
        Ok(Self {
            revision: saved.revision,
            data: SettingsReadData::new(saved.saved, effective, application)?,
        })
    }
    pub fn revision(&self) -> SettingsRevision {
        self.revision
    }
    pub fn data(&self) -> &SettingsReadData {
        &self.data
    }
    pub fn into_data(self) -> SettingsReadData {
        self.data
    }
}

/// A committed settings snapshot with reply bytes admitted before the write.
pub struct SettingsWriteReply {
    pub(crate) value: SettingsSnapshot,
    pub(crate) lease: ByteLease,
}

impl SettingsWriteReply {
    pub fn value(&self) -> &SettingsSnapshot {
        &self.value
    }

    pub fn into_json<T: serde::Serialize>(
        self,
        project: impl FnOnce(SettingsSnapshot) -> T,
    ) -> Result<Bytes, PersistenceError> {
        let Self { value, lease } = self;
        LibraryReply { value, lease }
            .into_reserved_json(SETTINGS_WRITE_WIRE_BYTES, project)
            .map_err(|error| match error {
                PersistenceError::TooLarge => PersistenceError::CommittedReplyTooLarge,
                _ => PersistenceError::CommittedAfterWorkerFailure,
            })
    }
}

/// Admitted runtime values only. SQLite remains the saved-document authority.
#[derive(Debug, Clone)]
pub(crate) struct RuntimeSettings {
    values: SettingsValues,
    application: SettingsApplicationStatus,
}
impl RuntimeSettings {
    pub(crate) fn startup(saved: MetadataAppSettings) -> Self {
        Self {
            values: saved.saved.values(),
            application: SettingsApplicationStatus::default(),
        }
    }
    pub(crate) fn values(&self) -> &SettingsValues {
        &self.values
    }
    pub(crate) fn application(&self) -> &SettingsApplicationStatus {
        &self.application
    }
    pub(crate) fn publish(
        &mut self,
        values: SettingsValues,
        application: SettingsApplicationStatus,
    ) {
        self.values = values;
        self.application = application;
    }
}

#[derive(Debug, Clone)]
pub enum SettingsMutationError {
    Invalid(SettingsError),
    Conflict { actual: SettingsRevision },
    RevisionExhausted,
}
impl std::fmt::Display for SettingsMutationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(error) => std::fmt::Display::fmt(error, f),
            Self::Conflict { .. } => {
                f.write_str("Saved settings changed; read the latest revision.")
            }
            Self::RevisionExhausted => f.write_str("Saved settings revision is exhausted."),
        }
    }
}
impl std::error::Error for SettingsMutationError {}

impl EmulebbCore {
    pub async fn settings(&self) -> anyhow::Result<LibraryReply<SettingsSnapshot>> {
        let owner = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        Ok(owner.read_settings().await?)
    }
    pub async fn update_settings(
        &self,
        patch: &SettingsPatch,
    ) -> anyhow::Result<SettingsWriteReply> {
        let owner = self
            .persistence_owner
            .owner(&self.metadata_store, &self.state)?;
        Ok(owner.write_settings(self, patch).await??)
    }
    /// Runtime owners read admitted values, never unadmitted desired settings.
    pub async fn effective_settings(&self) -> anyhow::Result<SettingsValues> {
        self.persistence_owner.check_coherent_state()?;
        let state = self.state.lock().await;
        self.persistence_owner.check_coherent_state()?;
        Ok(state.settings.values().clone())
    }
    pub(crate) async fn apply_live_settings(
        &self,
        previous: &SettingsValues,
        values: &SettingsValues,
    ) {
        if previous.network.remember_kad_buddies != values.network.remember_kad_buddies {
            tracing::info!(target: "kad_buddy", enabled = values.network.remember_kad_buddies,
                "Updated Kad Buddy candidate retention across restarts");
        }
        let sharing = &values.sharing;
        if sharing.kad_publish_max_packets_per_second
            != previous.sharing.kad_publish_max_packets_per_second
        {
            // The publisher samples the limit once per tick. Apply a reduction to
            // outstanding paced sends immediately, without minting fresh credit.
            let runtime = self.ed2k_runtime.lock().await;
            let mut current = self.kad_publish_ceiling.lock().unwrap();
            let next = sharing.kad_publish_max_packets_per_second;
            if next < *current
                && let Some(runtime) = runtime.as_ref()
            {
                let active = runtime
                    .dht
                    .rpc_observability()
                    .work_classes
                    .into_iter()
                    .find(|row| row.class == emulebb_kad_dht::RpcWorkClass::Publish)
                    .map_or(crate::KAD_PUBLISH_MAX_OUTBOUND_PPS, |row| {
                        row.max_outbound_pps
                    });
                runtime.dht.set_publish_rate(next.min(active));
            }
            *current = next;
            tracing::info!(target:"kad_capacity",operator_pps=next,"Updated Kad publication ceiling");
        }
        let upload_base = self
            .ed2k_network
            .as_ref()
            .map(|network| &network.ed2k.upload_queue);
        let upload_policy = crate::core_settings::ed2k_upload_queue_policy(upload_base, values);
        let upload_changed =
            upload_policy != crate::core_settings::ed2k_upload_queue_policy(upload_base, previous);
        let coordinator = crate::core_settings::ed2k_download_coordinator_config(values);
        let coordinator_changed =
            coordinator != crate::core_settings::ed2k_download_coordinator_config(previous);
        if upload_changed
            || coordinator_changed
            || sharing.kad_buddy_max_slots != previous.sharing.kad_buddy_max_slots
        {
            self.ed2k_transfers
                .apply_admission_limits(
                    upload_changed.then_some(&upload_policy),
                    coordinator_changed.then_some(coordinator),
                    sharing.kad_buddy_max_slots,
                )
                .await;
        }
        if sharing.kad_buddy_max_slots != previous.sharing.kad_buddy_max_slots {
            if sharing.kad_buddy_max_slots == 0
                && let Some(runtime) = self.ed2k_runtime.lock().await.as_ref()
            {
                runtime.buddy_registry.clear_inbound();
            }
            tracing::info!(target:"kad_capacity",operator_slots=sharing.kad_buddy_max_slots,"Updated served Buddy limit");
        }
        if values.transfers.download_limit_bytes_per_second
            != previous.transfers.download_limit_bytes_per_second
        {
            self.ed2k_transfers
                .apply_download_limit(values.transfers.download_limit_bytes_per_second)
                .await;
        }
        let visibility = values.transfers.upload.shared_files_visibility;
        if visibility != previous.transfers.upload.shared_files_visibility {
            self.ed2k_transfers.set_shared_files_visibility(visibility);
        }
        let browsing = &values.network.peer_browsing;
        if browsing != &previous.network.peer_browsing {
            self.ed2k_transfers.peer_browse_registry().set_auto_browse(
                browsing.auto_browse_enabled,
                browsing.auto_browse_interval_days,
            );
        }
        let concurrency = values.transfers.max_concurrent_downloads;
        if concurrency != previous.transfers.max_concurrent_downloads {
            self.download_attempts.apply_concurrency_limit(concurrency);
        }
        if values.network.hostname_lookup != previous.network.hostname_lookup
            && self.apply_hostname_lookup_settings(&values.network.hostname_lookup)
        {
            self.refresh_ed2k_server_connect_plan().await;
        }
    }
}
