//! Admission and scheduler publication share the existing profile owner.
use super::*;
use crate::{
    DownloadCreateReply, LibraryReply, download_attempts::DownloadAttemptControl,
    transfer_create_api::DOWNLOAD_CREATE_WIRE_BYTES,
};
use anyhow::Context;
use emulebb_ed2k::ed2k_transfer::{DownloadJobChangeObserver, Ed2kTransferRuntime};
use emulebb_metadata::{DownloadAdmissionEvidence, DownloadJobRequest};

pub(crate) struct DownloadCreateCommand {
    pub request: DownloadJobRequest,
    pub category: Option<String>,
    pub redownload: bool,
    pub evidence: DownloadAdmissionEvidence,
    pub search_callback: Option<crate::transfer_create_api::SearchCallback>,
    pub runtime: Arc<Ed2kTransferRuntime>,
    pub attempts: Arc<DownloadAttemptControl>,
    pub on_created: DownloadJobChangeObserver,
    pub transport_available: bool,
}

impl DownloadCreateCommand {
    pub(super) fn bytes(&self) -> usize {
        self.request
            .file_hash
            .capacity()
            .saturating_add(self.request.display_name.capacity())
            .saturating_add(self.category.as_ref().map_or(0, String::capacity))
            .saturating_add(self.evidence.payload_bytes().unwrap_or(usize::MAX))
    }
}

impl PersistenceOwner {
    pub(crate) async fn create_download(
        &self,
        command: DownloadCreateCommand,
    ) -> anyhow::Result<(bool, DownloadCreateReply)> {
        command.evidence.payload_bytes()?;
        let charge = command
            .bytes()
            .checked_mul(2)
            .and_then(|bytes| bytes.checked_add(FIXED_CHARGE + 1024 * 1024))
            .and_then(|bytes| bytes.checked_add(DOWNLOAD_CREATE_WIRE_BYTES))
            .ok_or(PersistenceError::TooLarge)?;
        match self
            .submit_reserved(charge, || {
                Ok(Command::Category(
                    category::CategoryCommand::CreateDownload(command),
                ))
            })
            .await?
        {
            Response::DownloadCreated(result) => result,
            _ => Err(PersistenceError::Worker.into()),
        }
    }
}

pub(super) async fn process(
    state: &Arc<Mutex<CoreState>>,
    mut command: DownloadCreateCommand,
    permit: &mut Permit,
    timing: &mut diagnostics::Timing,
    #[cfg(test)] publication_gate: &StdMutex<Option<Arc<PublicationGate>>>,
) -> anyhow::Result<(bool, DownloadCreateReply)> {
    // Category mutations use this same serialized owner. Resolve here so a
    // disconnected caller cannot drop a separate category guard midway.
    command.request.category_id = match command.category.as_deref() {
        None => None,
        Some(name) => {
            anyhow::ensure!(
                crate::valid_category_name(name),
                "category does not match a configured category"
            );
            let state = state.lock().await;
            Some(
                state
                    .categories
                    .values()
                    .find(|category| category.name.eq_ignore_ascii_case(name))
                    .context("category does not match a configured category")?
                    .id,
            )
        }
    };
    let lease = permit.transfer_bytes(DOWNLOAD_CREATE_WIRE_BYTES)?;
    let response = command
        .runtime
        .reserve_download_admission_response()
        .await?;
    let admitted = command
        .runtime
        .admit_download_job(
            &command.request,
            command.redownload,
            &command.evidence,
            Some(command.on_created),
        )
        .await?;
    timing.publish();
    #[cfg(test)]
    let gate = publication_gate.lock().unwrap().clone();
    #[cfg(test)]
    if let Some(gate) = gate {
        gate.entered.notify_one();
        gate.release.notified().await;
    }
    // The native admission owner already notified observers at commit.
    // Wake scheduling after successful catalog publication.
    if admitted.created {
        if let Some(hint) = command.search_callback {
            command
                .attempts
                .search_callbacks
                .admit(admitted.job.token, hint);
        }
        command.attempts.changed.notify_one();
    }
    let _fence = command.runtime.lock_category_publication().await;
    let running = command.attempts.snapshot();
    let mut verifying = command.runtime.verifying_downloads().await;
    verifying.extend(command.attempts.verifications());
    let state = state.lock().await;
    let waiting = crate::downloads::WaitingObservation::capture(
        command.transport_available,
        &state,
        &command.attempts,
    );
    let category = admitted
        .job
        .category_id
        .map(|id| {
            state
                .categories
                .get(&id)
                .context("admitted job category is missing from coherent Core state")
        })
        .transpose()?;
    let created = admitted.created;
    let projected = response.project(admitted, |admitted| {
        crate::downloads::live_download_summary(
            &command.runtime,
            admitted.job,
            category.map(|category| category.name.as_str()),
            &running,
            &verifying,
            &waiting,
        )
    });
    Ok((
        created,
        DownloadCreateReply(LibraryReply {
            value: projected,
            lease,
        }),
    ))
}

#[cfg(test)]
mod tests;
