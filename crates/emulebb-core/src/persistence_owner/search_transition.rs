//! Header-only search transitions owned through SQL and derived publication.
use super::*;
use crate::{KadAichSearchVotes, SearchProgress};
use emulebb_metadata::{
    MetadataResolvedSearchMethod, MetadataSearchStatus, MetadataSearchTransition,
};
use std::collections::HashMap;

#[derive(Clone, Copy)]
pub(crate) enum Phase {
    Queued,
    Running,
    Completed,
    Error,
}
impl Phase {
    fn status(self) -> MetadataSearchStatus {
        match self {
            Self::Queued => MetadataSearchStatus::Queued,
            Self::Running => MetadataSearchStatus::Running,
            Self::Completed => MetadataSearchStatus::Completed,
            Self::Error => MetadataSearchStatus::Error,
        }
    }
}

pub(crate) struct Transition {
    pub id: String,
    pub phase: Phase,
    pub reason: Option<String>,
    pub method: Option<String>,
    pub method_token: &'static str,
    pub votes: Option<HashMap<String, KadAichSearchVotes>>,
}

const MAX_ATTEMPTS: u8 = 3;
const FINALIZING: &str = "finalizing";
pub(super) const STORAGE_FAILURE: &str = "search-finalization-storage-failed";

pub(super) struct Attempt {
    transition: Transition,
    number: u8,
}

// The original permit bounds both the number and payload of deferred
// commands. Keep servicing stop/delete/clear and drain admitted retries
// even after the caller disconnects or the ingress channel closes.
#[derive(Default)]
pub(super) struct Retries(VecDeque<(tokio::time::Instant, Request)>);
impl Retries {
    pub(super) fn defer(&mut self, request: Request) {
        let due = tokio::time::Instant::now() + std::time::Duration::from_millis(100);
        self.0.push_back((due, request));
    }

    pub(super) async fn receive(
        &mut self,
        receiver: &mut async_mpsc::Receiver<Request>,
    ) -> Option<Request> {
        let Some(&(due, _)) = self.0.front() else {
            return receiver.recv().await;
        };
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(due) => self.0.pop_front().map(|(_, request)| request),
            Some(request) = receiver.recv() => Some(request),
        }
    }
}

pub(super) fn execute(
    store: &MetadataStore,
    id: i64,
    header: &MetadataSearchTransition,
    hashes: &[String],
    #[cfg(test)] injected: u8,
) -> Result<DbResponse, PersistenceError> {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let result = store.transition_search(id, header, hashes);
        #[cfg(test)]
        if injected != 0 && result.is_ok() {
            panic!("injected lost search commit receipt");
        }
        result
    }));
    match outcome {
        Ok(Ok(receipt)) => return Ok(DbResponse::SearchUpdated(receipt)),
        Ok(Err(error)) if !error.is::<emulebb_metadata::MetadataSearchCommitUncertain>() => {
            tracing::warn!(id, %error, "search status SQL failed before commit");
            return Err(PersistenceError::Storage(
                "search status write failed".into(),
            ));
        }
        Ok(Err(error)) => tracing::warn!(id, %error, "search commit outcome uncertain"),
        Err(_) => tracing::warn!(id, "search status worker lost its receipt"),
    }
    if !matches!(
        header.status,
        MetadataSearchStatus::Completed | MetadataSearchStatus::Error
    ) {
        return Err(PersistenceError::CommitUnknown);
    }
    // A lost receipt can already have committed. Recover the same count
    // and accepted votes on this worker before releasing serialization.
    #[cfg(test)]
    if injected == 2 {
        return Err(PersistenceError::CommitUnknown);
    }
    match catch_unwind(AssertUnwindSafe(|| {
        store.reconcile_search_transition(id, header, hashes)
    })) {
        Ok(Ok(Some(receipt))) => Ok(DbResponse::SearchUpdated(receipt)),
        Ok(Ok(None)) => Err(PersistenceError::Storage(
            "search status did not commit".into(),
        )),
        Ok(Err(_)) | Err(_) => Err(PersistenceError::CommitUnknown),
    }
}

impl PersistenceOwner {
    pub(crate) async fn transition_search(
        &self,
        transition: Transition,
    ) -> Result<(), PersistenceError> {
        let votes = transition
            .votes
            .as_ref()
            .map_or(Some(0usize), |votes| {
                votes.iter().try_fold(
                    votes
                        .capacity()
                        .checked_mul(std::mem::size_of::<(String, KadAichSearchVotes)>())?,
                    |bytes, (hash, votes)| {
                        bytes
                            .checked_add(hash.capacity())?
                            .checked_add(votes.payload_bytes())
                    },
                )
            })
            .ok_or(PersistenceError::TooLarge)?;
        let charge = transition
            .id
            .capacity()
            .checked_add(transition.reason.as_ref().map_or(0, String::capacity))
            .and_then(|bytes| {
                bytes.checked_add(transition.method.as_ref().map_or(0, String::capacity))
            })
            .and_then(|bytes| bytes.checked_add(votes))
            .and_then(|bytes| bytes.checked_mul(4))
            // Validated header strings, progress, and SQL/diagnostic copies.
            .and_then(|bytes| bytes.checked_add(FIXED_CHARGE + 64 * 1024))
            .ok_or(PersistenceError::TooLarge)?;
        let available = {
            let admission = self
                .admission
                .lock()
                .map_err(|_| PersistenceError::Worker)?;
            let quota = admission
                .quota
                .lock()
                .map_err(|_| PersistenceError::Worker)?;
            Arc::clone(&quota.available)
        };
        let mut transition = Some(transition);
        loop {
            let notified = available.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            match self
                .submit_reserved(charge, || {
                    Ok(Command::SearchTransition(Attempt {
                        transition: transition.take().ok_or(PersistenceError::Worker)?,
                        number: 1,
                    }))
                })
                .await
            {
                Err(PersistenceError::Busy) => notified.await,
                Ok(Response::SearchTransitioned) => return Ok(()),
                Ok(_) => return Err(PersistenceError::Worker),
                Err(error) => return Err(error),
            }
        }
    }
}

pub(super) async fn process(
    state: &Arc<Mutex<CoreState>>,
    db: &mpsc::SyncSender<DbRequest>,
    request: &mut Request,
    #[cfg(test)] publication_gate: &StdMutex<Option<Arc<PublicationGate>>>,
) -> Result<Response, PersistenceError> {
    let Command::SearchTransition(Attempt {
        transition: command,
        number,
    }) = std::mem::replace(&mut request.command, Command::KadLoad)
    else {
        unreachable!()
    };
    let mut state = state.lock().await;
    let Some(current) = state.searches.get_mut(&command.id) else {
        return Ok(Response::SearchTransitioned);
    };
    let eligible = if number == 1 {
        matches!(current.status.as_str(), "queued" | "running")
    } else {
        current.status == FINALIZING
    };
    if !eligible {
        return Ok(Response::SearchTransitioned);
    }
    let terminal = matches!(command.phase, Phase::Completed | Phase::Error);
    let updated_at = time::OffsetDateTime::now_utc();
    let status = command.phase.status();
    let transition = MetadataSearchTransition {
        status,
        status_reason: command.reason.clone(),
        resolved_method: command
            .method
            .as_deref()
            .map(|method| {
                MetadataResolvedSearchMethod::parse(method).ok_or(PersistenceError::Worker)
            })
            .transpose()?,
        updated_at_s: updated_at.unix_timestamp(),
    };
    let id = command.id.parse().map_err(|_| PersistenceError::Worker)?;
    let (response, receive) = oneshot::channel();
    let outcome = if db
        .send(DbRequest {
            command: DbCommand::SearchUpdate(
                id,
                transition,
                command
                    .votes
                    .as_ref()
                    .map(|votes| votes.keys().cloned().collect())
                    .unwrap_or_default(),
            ),
            response,
        })
        .is_err()
    {
        Err(PersistenceError::Worker)
    } else {
        receive
            .await
            .unwrap_or(Err(PersistenceError::CommitUnknown))
    };
    request.timing.publish();
    #[cfg(test)]
    let gate = publication_gate.lock().unwrap().clone();
    #[cfg(test)]
    if let Some(gate) = gate {
        gate.entered.notify_one();
        gate.release.notified().await;
    }
    let receipt = match outcome {
        Ok(DbResponse::SearchUpdated(receipt)) => receipt,
        Ok(_) => return Err(PersistenceError::Worker),
        Err(PersistenceError::Storage(_)) if terminal && number < MAX_ATTEMPTS => {
            // Block late observations and stale status commands while the
            // request waits. Stop/remove can still retire this identity.
            current.status = FINALIZING.into();
            request.command = Command::SearchTransition(Attempt {
                transition: command,
                number: number + 1,
            });
            return Ok(Response::RetrySearchTransition);
        }
        Err(error) => {
            if terminal {
                tracing::error!(id, number, %error, reason = STORAGE_FAILURE,
                    "could not finalize search; check profile storage before retrying");
                state.searches.remove(&command.id);
                state.kad_aich_search_votes.remove_session(&command.id);
                if let Some(cancel) = state.search_cancels.remove(&command.id) {
                    cancel.cancel();
                }
            }
            return Err(error);
        }
    };
    current.status = status.as_str().into();
    current.status_reason = command.reason;
    if let Some(method) = command.method {
        current.resolved_method = Some(method);
    }
    match command.phase {
        Phase::Queued => current
            .progress
            .change_phase(SearchProgress::new("queued", 0, None, "")),
        Phase::Running => current
            .progress
            .change_phase(SearchProgress::new("starting", 0, None, "")),
        Phase::Completed => {
            current.progress.phase = "completed".into();
            if let Some(total) = current.progress.total_units {
                current.progress.completed_units = total;
            }
        }
        Phase::Error => current.progress.phase = "failed".into(),
    }
    current.updated_at = updated_at;
    if terminal {
        crate::diag_sched::keyword_search(
            &command.id,
            &current.spec.query,
            command.method_token,
            usize::try_from(receipt.result_count).unwrap_or(usize::MAX),
            &current.status,
            current.status_reason.as_deref(),
        );
        state.kad_aich_search_votes.remove_session(&command.id);
        if let Some(mut votes) = command.votes {
            for hash in receipt.accepted_hashes {
                if let Some(votes) = votes.remove(&hash) {
                    state
                        .kad_aich_search_votes
                        .insert(&hash, &command.id, votes);
                }
            }
        }
        // Drop the session itself. Keep bounded progress only after commit.
        if let Some(search) = state.searches.remove(&command.id) {
            state
                .settled_search_progress
                .remember(search.id, search.progress);
        }
        if let Some(cancel) = state.search_cancels.remove(&command.id)
            && matches!(command.phase, Phase::Error)
        {
            cancel.cancel();
        }
    }
    Ok(Response::SearchTransitioned)
}

#[cfg(test)]
mod recovery_tests;
#[cfg(test)]
mod tests;
