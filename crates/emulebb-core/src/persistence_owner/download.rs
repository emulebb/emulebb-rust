//! Bounded admission and disconnect-independent completion of job controls.
use super::*;
use crate::download_controls::{DownloadControlContext, download_receipt_wire_limit};
use crate::{
    DownloadAction, DownloadControlBatch, DownloadControlError, DownloadControlResult, LibraryReply,
};
use emulebb_metadata::JobId;
use std::path::Path;

pub(super) struct DownloadCommand {
    action: DownloadAction,
    ids: Vec<JobId>,
    context: DownloadControlContext,
}

impl DownloadCommand {
    pub(super) fn is_bulk(&self) -> bool {
        self.is_verification() || self.ids.len() > 1
    }

    pub(super) fn is_verification(&self) -> bool {
        matches!(self.action, DownloadAction::Verify)
    }
}

/// Verification is still profile-owned and quota-bounded, but long filesystem
/// reads must not block unrelated profile commands. Closing the owner drains it.
pub(super) async fn finish(
    outcome: Result<(Request, Result<Response, PersistenceError>), tokio::task::JoinError>,
    state: &Mutex<CoreState>,
    admission: &Weak<StdMutex<Admission>>,
    quota: &StdMutex<Quota>,
) -> Result<bool, PersistenceError> {
    let (request, result) = match outcome {
        Ok(completed) => completed,
        Err(error) => {
            tracing::error!(%error, "owned download control task failed");
            fault_profile_admission(state, admission, quota).await?;
            return Ok(true);
        }
    };
    let failed = match &result {
        Err(PersistenceError::Worker | PersistenceError::CommitUnknown) => true,
        Ok(response) => response.has_uncertain_commit(),
        _ => false,
    };
    if failed {
        fault_profile_admission(state, admission, quota).await?;
    }
    let Request {
        response,
        permit,
        released,
        ..
    } = request;
    let _ = response.send(result);
    drop(permit);
    let _ = released.send(());
    Ok(failed)
}

impl PersistenceOwner {
    pub(crate) async fn downloads(
        &self,
        action: DownloadAction,
        ids: &[JobId],
        root: &Path,
        context: impl FnOnce() -> DownloadControlContext,
    ) -> Result<DownloadControlBatch, PersistenceError> {
        // Reserve both the typed receipt and its wire representation before
        // copying the request or applying any controls.
        let charge = ids
            .len()
            .checked_mul(
                2 * (std::mem::size_of::<JobId>() + std::mem::size_of::<DownloadControlResult>()),
            )
            .and_then(|bytes| {
                root.as_os_str()
                    .len()
                    .checked_mul(4)
                    .and_then(|path| bytes.checked_add(path))
            })
            .and_then(|bytes| {
                bytes.checked_add(FIXED_CHARGE + download_receipt_wire_limit(ids.len()))
            })
            .ok_or(PersistenceError::TooLarge)?;
        match self
            .submit_reserved(charge, || {
                Ok(Command::Downloads(DownloadCommand {
                    action,
                    ids: ids.to_vec(),
                    context: context(),
                }))
            })
            .await?
        {
            Response::Downloads(batch) => Ok(batch),
            _ => Err(PersistenceError::Worker),
        }
    }
}

pub(super) async fn process(
    request: &mut Request,
    #[cfg(test)] publication_gate: &StdMutex<Option<Arc<PublicationGate>>>,
) -> Result<Response, PersistenceError> {
    let Command::Downloads(command) = std::mem::replace(&mut request.command, Command::KadLoad)
    else {
        unreachable!()
    };
    let mut results = Vec::with_capacity(command.ids.len());
    let result_bytes = results
        .capacity()
        .checked_mul(std::mem::size_of::<DownloadControlResult>())
        .ok_or(PersistenceError::TooLarge)?;
    let reply_bytes = result_bytes
        .checked_add(download_receipt_wire_limit(command.ids.len()))
        .ok_or(PersistenceError::TooLarge)?;
    let lease = request.permit.transfer_bytes(reply_bytes)?;
    let mut uncertain = false;
    for id in command.ids {
        if uncertain {
            results.push(DownloadControlResult {
                id,
                verification: None,
                outcome: Err(DownloadControlError::NotAttempted),
            });
            continue;
        }
        #[cfg(test)]
        let gate = publication_gate.lock().unwrap().clone();
        #[cfg(test)]
        if let Some(gate) = gate {
            gate.entered.notify_one();
            gate.release.notified().await;
        }
        // A failed item ordinarily leaves later items independent. An unknown
        // commit instead makes further writes unsafe until the profile restarts.
        let result = command.context.apply(command.action, id).await;
        uncertain = result.outcome == Err(DownloadControlError::CommitUnknown);
        results.push(result);
    }
    Ok(Response::Downloads(DownloadControlBatch(LibraryReply {
        value: results,
        lease,
    })))
}
