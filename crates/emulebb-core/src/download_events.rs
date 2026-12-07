//! Bounded identity notifications. Subscribe and baseline share the publish lock.
use crate::{EmulebbCore, JobId};
use emulebb_ed2k::ed2k_transfer::{DownloadJobChangeObserver, RetainedRead};
use emulebb_metadata::{DOWNLOAD_CHANGE_BATCH_LIMIT, DownloadContentHead, DownloadContentPage};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use tokio::sync::broadcast;

const CHANNEL_CAPACITY: usize = DOWNLOAD_CHANGE_BATCH_LIMIT;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DownloadEventResetReason {
    Initial,
    Reconnect,
    Lagged,
    EpochChanged,
    BulkChange,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum DownloadEvent {
    #[serde(rename = "download.changed")]
    Changed {
        id: u64,
        epoch: String,
        #[serde(rename = "downloadId", with = "crate::rest_model_serde::job_id")]
        download_id: JobId,
    },
    #[serde(rename = "download.removed")]
    Removed {
        id: u64,
        epoch: String,
        #[serde(rename = "downloadId", with = "crate::rest_model_serde::job_id")]
        download_id: JobId,
    },
    #[serde(rename = "sync.reset")]
    SyncReset {
        id: u64,
        epoch: String,
        reason: DownloadEventResetReason,
        #[serde(skip_serializing_if = "Option::is_none")]
        missed: Option<u64>,
    },
}
impl DownloadEvent {
    pub fn id(&self) -> u64 {
        match self {
            Self::Changed { id, .. } | Self::Removed { id, .. } | Self::SyncReset { id, .. } => *id,
        }
    }
    pub fn epoch(&self) -> &str {
        match self {
            Self::Changed { epoch, .. }
            | Self::Removed { epoch, .. }
            | Self::SyncReset { epoch, .. } => epoch,
        }
    }
    pub fn cursor(&self) -> String {
        format!("{}:{}", self.epoch(), self.id())
    }
    pub fn sse_name(&self) -> &'static str {
        match self {
            Self::Changed { .. } => "download.changed",
            Self::Removed { .. } => "download.removed",
            Self::SyncReset { .. } => "sync.reset",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadEventDiagnostics {
    pub enabled: bool,
    pub stream: String,
    pub epoch: String,
    pub channel_capacity: usize,
    pub queued_event_count: usize,
    pub subscriber_count: usize,
    pub latest_event_id: u64,
    pub next_event_id: u64,
    pub resume_behavior: String,
}
pub struct DownloadEventSubscription {
    pub receiver: broadcast::Receiver<Arc<DownloadEvent>>,
    pub reset: DownloadEvent,
}

/// A baseline applies to one daemon event epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadEventPosition {
    pub epoch: String,
    pub revision: u64,
}

/// A bounded initial read. Replay changes from this baseline after loading
/// the pages, and restart the read if the baseline has expired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadContentBootstrap {
    pub baseline: DownloadEventPosition,
    upper_job: Option<JobId>,
}

/// Internal consumer result. A reset requires a fresh projection at the
/// returned baseline before requesting further changes.
#[derive(Debug)]
pub enum DownloadChanges {
    Delta {
        through: DownloadEventPosition,
        events: Vec<Arc<DownloadEvent>>,
    },
    Reset {
        through: DownloadEventPosition,
    },
}

/// Bounded content-level changes for consumers that track one job per hash.
#[derive(Debug)]
pub enum DownloadContentChanges {
    Unchanged {
        through: DownloadEventPosition,
    },
    Delta {
        through: DownloadEventPosition,
        heads: RetainedRead<Vec<DownloadContentHead>>,
    },
    Reset {
        through: DownloadEventPosition,
    },
}

struct State {
    epoch: String,
    revision: u64,
    history: VecDeque<Arc<DownloadEvent>>,
}
pub(crate) struct DownloadEvents {
    state: Mutex<State>,
    sender: broadcast::Sender<Arc<DownloadEvent>>,
}
impl Default for DownloadEvents {
    fn default() -> Self {
        let (sender, _) = broadcast::channel(CHANNEL_CAPACITY);
        Self {
            state: Mutex::new(State {
                epoch: uuid::Uuid::new_v4().to_string(),
                revision: 0,
                history: VecDeque::new(),
            }),
            sender,
        }
    }
}
impl DownloadEvents {
    pub(crate) fn changed(&self, id: JobId) {
        self.publish(|revision, epoch| DownloadEvent::Changed {
            id: revision,
            epoch,
            download_id: id,
        });
    }
    pub(crate) fn removed(&self, id: JobId) {
        self.publish(|revision, epoch| DownloadEvent::Removed {
            id: revision,
            epoch,
            download_id: id,
        });
    }
    pub(crate) fn bulk_changed(&self) {
        self.publish(|id, epoch| DownloadEvent::SyncReset {
            id,
            epoch,
            reason: DownloadEventResetReason::BulkChange,
            missed: None,
        });
    }
    fn publish(&self, event: impl FnOnce(u64, String) -> DownloadEvent) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.revision == u64::MAX {
            state.epoch = uuid::Uuid::new_v4().to_string();
            state.revision = 0;
            state.history.clear();
            let _ = self.sender.send(Arc::new(DownloadEvent::SyncReset {
                id: 0,
                epoch: state.epoch.clone(),
                reason: DownloadEventResetReason::EpochChanged,
                missed: None,
            }));
        }
        state.revision += 1;
        let event = Arc::new(event(state.revision, state.epoch.clone()));
        if state.history.len() == CHANNEL_CAPACITY {
            state.history.pop_front();
        }
        state.history.push_back(Arc::clone(&event));
        let _ = self.sender.send(event);
    }

    fn changes(&self, after: Option<&DownloadEventPosition>) -> DownloadChanges {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let through = DownloadEventPosition {
            epoch: state.epoch.clone(),
            revision: state.revision,
        };
        let Some(after) =
            after.filter(|after| after.epoch == state.epoch && after.revision <= state.revision)
        else {
            return DownloadChanges::Reset { through };
        };
        let count = state.revision - after.revision;
        if count > state.history.len() as u64 {
            return DownloadChanges::Reset { through };
        }
        // History is contiguous within the epoch. Exclude the caller's baseline.
        let events = state.history.range(state.history.len() - count as usize..);
        if events
            .clone()
            .any(|event| matches!(event.as_ref(), DownloadEvent::SyncReset { .. }))
        {
            return DownloadChanges::Reset { through };
        }
        DownloadChanges::Delta {
            through,
            events: events.cloned().collect(),
        }
    }
    fn subscribe(
        &self,
        reason: DownloadEventResetReason,
        missed: Option<u64>,
    ) -> DownloadEventSubscription {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        // Publish cannot cross receiver creation/baseline capture. A reset
        // discards the former receiver's older queued events before resuming.
        DownloadEventSubscription {
            receiver: self.sender.subscribe(),
            reset: DownloadEvent::SyncReset {
                id: state.revision,
                epoch: state.epoch.clone(),
                reason,
                missed,
            },
        }
    }
    fn diagnostics(&self) -> DownloadEventDiagnostics {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        DownloadEventDiagnostics {
            enabled: true,
            stream: "sse".into(),
            epoch: state.epoch.clone(),
            channel_capacity: CHANNEL_CAPACITY,
            queued_event_count: self.sender.len(),
            subscriber_count: self.sender.receiver_count(),
            latest_event_id: state.revision,
            next_event_id: state.revision.saturating_add(1),
            resume_behavior: "reset".into(),
        }
    }
}
impl EmulebbCore {
    pub(crate) fn download_change_observer(&self) -> DownloadJobChangeObserver {
        let events = Arc::clone(&self.download_events);
        Arc::new(move |id| events.changed(id))
    }

    pub fn subscribe_download_events(
        &self,
        reason: DownloadEventResetReason,
        missed: Option<u64>,
    ) -> DownloadEventSubscription {
        self.download_events.subscribe(reason, missed)
    }
    pub fn download_event_diagnostics(&self) -> DownloadEventDiagnostics {
        self.download_events.diagnostics()
    }

    /// Read published identity notifications, or acquire the baseline for a
    /// fresh projection. Capture the baseline before reading the projection so
    /// subsequent changes are not skipped.
    pub fn download_changes(&self, after: Option<&DownloadEventPosition>) -> DownloadChanges {
        self.download_events.changes(after)
    }

    pub async fn begin_download_content_bootstrap(
        &self,
    ) -> anyhow::Result<DownloadContentBootstrap> {
        self.persistence_owner.check_coherent_state()?;
        // Capture before the upper bound so the subsequent poll covers every
        // mutation overlapping the paged read, including later admissions.
        let DownloadChanges::Reset { through: baseline } = self.download_changes(None) else {
            unreachable!()
        };
        let upper_job = self.ed2k_transfers.download_content_upper_job().await?;
        self.persistence_owner.check_coherent_state()?;
        Ok(DownloadContentBootstrap {
            baseline,
            upper_job,
        })
    }

    pub async fn download_content_bootstrap_page(
        &self,
        bootstrap: &DownloadContentBootstrap,
        after: Option<JobId>,
        limit: usize,
    ) -> anyhow::Result<RetainedRead<DownloadContentPage>> {
        self.persistence_owner.check_coherent_state()?;
        let page = self
            .ed2k_transfers
            .download_content_page(after, bootstrap.upper_job, limit)
            .await?;
        self.persistence_owner.check_coherent_state()?;
        Ok(page)
    }

    /// Resolve the latest job for each changed content identity in one read.
    /// A missing head tells the consumer to remove that content from its view.
    pub async fn download_content_changes(
        &self,
        after: Option<&DownloadEventPosition>,
    ) -> anyhow::Result<DownloadContentChanges> {
        self.persistence_owner.check_coherent_state()?;
        let (through, events) = match self.download_changes(after) {
            DownloadChanges::Reset { through } => {
                return Ok(DownloadContentChanges::Reset { through });
            }
            DownloadChanges::Delta { through, events } if events.is_empty() => {
                return Ok(DownloadContentChanges::Unchanged { through });
            }
            DownloadChanges::Delta { through, events } => (through, events),
        };
        let mut jobs = Vec::with_capacity(events.len());
        for event in events {
            match event.as_ref() {
                DownloadEvent::Changed { download_id, .. }
                | DownloadEvent::Removed { download_id, .. } => {
                    jobs.push(*download_id);
                }
                DownloadEvent::SyncReset { .. } => {
                    return Ok(DownloadContentChanges::Reset { through });
                }
            }
        }
        let heads = self.ed2k_transfers.download_content_heads(jobs).await?;
        self.persistence_owner.check_coherent_state()?;
        Ok(match heads {
            Some(heads) => DownloadContentChanges::Delta { through, heads },
            None => DownloadContentChanges::Reset { through },
        })
    }
}

#[cfg(test)]
mod tests;
