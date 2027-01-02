//! Canonical settings share the profile queue, SQL worker and retained quota.
use std::path::PathBuf;

use super::*;
use crate::settings::{
    SETTINGS_WRITE_WIRE_BYTES, SettingsMutationError, SettingsSnapshot, SettingsWriteReply,
};
use emulebb_metadata::{MetadataAppSettings, MetadataSettingsWriteError, PreparedAppSettings};
use emulebb_settings::product::{
    MAX_SAVED_BYTES, SettingsApplicationPlan, SettingsApplicationStatus, SettingsEdit,
    SettingsError, SettingsPatch, SettingsRevision, SettingsRevisionError,
};

pub(super) const RESULT_BYTES: usize = 1024 * 1024;
pub(super) type WriteOutcome = Result<SettingsWriteReply, SettingsMutationError>;

pub(super) enum SettingsCommand {
    Read,
    Write(Box<SettingsUpdate>),
}
pub(super) struct SettingsUpdate {
    core: crate::EmulebbCore,
    patch: SettingsPatch,
}
pub(super) enum SqlCommand {
    Read,
    Prepare {
        expected: SettingsRevision,
        edit: Box<SettingsEdit>,
        profile: PathBuf,
    },
    Commit(Box<PreparedAppSettings>),
}
impl SqlCommand {
    pub(super) fn writes(&self) -> bool {
        matches!(self, Self::Commit(_))
    }
}
pub(super) enum SqlOutcome {
    Read(Box<MetadataAppSettings>),
    Prepared(Result<Box<PreparedAppSettings>, SettingsMutationError>),
    Committed(Result<(), SettingsMutationError>),
}

fn storage(error: anyhow::Error) -> PersistenceError {
    tracing::warn!(%error, "canonical settings persistence failed");
    PersistenceError::Storage("database operation failed".into())
}

fn write_error(error: anyhow::Error) -> Result<SettingsMutationError, PersistenceError> {
    match error.downcast_ref::<MetadataSettingsWriteError>() {
        Some(MetadataSettingsWriteError::Conflict { actual }) => {
            return Ok(SettingsMutationError::Conflict { actual: *actual });
        }
        Some(MetadataSettingsWriteError::CommitUncertain(_)) => {
            return Err(PersistenceError::CommitUnknown);
        }
        None => {}
    }
    if let Some(domain) = error.downcast_ref::<SettingsError>() {
        return Ok(SettingsMutationError::Invalid(domain.clone()));
    }
    if error.downcast_ref::<SettingsRevisionError>() == Some(&SettingsRevisionError::Exhausted) {
        return Ok(SettingsMutationError::RevisionExhausted);
    }
    Err(storage(error))
}

pub(super) fn execute(
    store: &MetadataStore,
    command: &SqlCommand,
    nat_ports_retired: &mut bool,
) -> Result<SqlOutcome, PersistenceError> {
    match command {
        SqlCommand::Read => store
            .load_app_settings()
            .map(|settings| SqlOutcome::Read(Box::new(settings)))
            .map_err(storage),
        SqlCommand::Prepare {
            expected,
            edit,
            profile,
        } => Ok(SqlOutcome::Prepared(
            match store.prepare_app_settings(*expected, edit, profile) {
                Ok(prepared) => Ok(Box::new(prepared)),
                Err(error) => Err(write_error(error)?),
            },
        )),
        SqlCommand::Commit(prepared) => Ok(SqlOutcome::Committed(
            match store.commit_app_settings(prepared) {
                Ok(()) => {
                    // WHY: The running listeners can submit a late snapshot even
                    // when the next settings also allow automatic ports. Only
                    // this SQL worker orders the committed clear with those saves.
                    *nat_ports_retired |= prepared.clears_nat_port_hints();
                    Ok(())
                }
                Err(error) => Err(write_error(error)?),
            },
        )),
    }
}

async fn sql(
    db: &mpsc::SyncSender<DbRequest>,
    command: SqlCommand,
) -> Result<SqlOutcome, PersistenceError> {
    let writing = command.writes();
    let (response, receive) = oneshot::channel();
    db.send(DbRequest {
        command: DbCommand::Settings(command),
        response,
    })
    .map_err(|_| PersistenceError::Worker)?;
    let result = receive.await.map_err(|_| {
        if writing {
            PersistenceError::CommitUnknown
        } else {
            PersistenceError::Worker
        }
    })??;
    match result {
        DbResponse::Settings(value) => Ok(*value),
        _ => Err(if writing {
            PersistenceError::CommitUnknown
        } else {
            PersistenceError::Worker
        }),
    }
}

impl PersistenceOwner {
    pub(crate) async fn read_settings(
        &self,
    ) -> Result<crate::LibraryReply<SettingsSnapshot>, PersistenceError> {
        match self
            .submit_reserved(FIXED_CHARGE + RESULT_BYTES + 2 * MAX_SAVED_BYTES, || {
                Ok(Command::Settings(SettingsCommand::Read))
            })
            .await?
        {
            Response::SettingsRead(value) => Ok(*value),
            _ => Err(PersistenceError::Worker),
        }
    }
    pub(crate) async fn write_settings(
        &self,
        core: &crate::EmulebbCore,
        patch: &SettingsPatch,
    ) -> Result<WriteOutcome, PersistenceError> {
        let bytes = match patch.payload_bytes() {
            Ok(bytes) => bytes,
            Err(error) => return Ok(Err(SettingsMutationError::Invalid(error))),
        };
        let charge = bytes
            .checked_mul(4)
            .and_then(|bytes| {
                bytes.checked_add(
                    FIXED_CHARGE + RESULT_BYTES + 4 * MAX_SAVED_BYTES + SETTINGS_WRITE_WIRE_BYTES,
                )
            })
            .ok_or(PersistenceError::TooLarge)?;
        match self
            .submit_reserved(charge, || {
                Ok(Command::Settings(SettingsCommand::Write(Box::new(
                    SettingsUpdate {
                        core: core.clone(),
                        patch: patch.clone(),
                    },
                ))))
            })
            .await?
        {
            Response::SettingsWrite(value) => Ok(*value),
            _ => Err(PersistenceError::Worker),
        }
    }
}

fn invalid(error: SettingsError) -> Result<Response, PersistenceError> {
    Ok(Response::SettingsWrite(Box::new(Err(
        SettingsMutationError::Invalid(error),
    ))))
}

pub(super) async fn process(
    state: &Arc<Mutex<CoreState>>,
    db: &mpsc::SyncSender<DbRequest>,
    request: &mut Request,
    #[cfg(test)] publication_gate: &StdMutex<Option<Arc<PublicationGate>>>,
) -> Result<Response, PersistenceError> {
    let Command::Settings(command) = std::mem::replace(&mut request.command, Command::KadLoad)
    else {
        unreachable!()
    };
    match command {
        SettingsCommand::Read => {
            let SqlOutcome::Read(current) = sql(db, SqlCommand::Read).await? else {
                return Err(PersistenceError::Worker);
            };
            request.timing.publish();
            let admitted = state.lock().await.settings.clone();
            let lease = request.permit.transfer_bytes(RESULT_BYTES)?;
            let desired = current.saved.values();
            let application = SettingsApplicationStatus::new(
                desired.differing_keys(admitted.values()),
                admitted.application().failed().to_vec(),
            )
            .map_err(|_| PersistenceError::Worker)?;
            let value = SettingsSnapshot::new(*current, admitted.values().clone(), application)
                .map_err(|_| PersistenceError::Worker)?;
            Ok(Response::SettingsRead(Box::new(crate::LibraryReply {
                value,
                lease,
            })))
        }
        SettingsCommand::Write(update) => {
            let SettingsUpdate { core, patch } = *update;
            let (expected, edit) = patch.into_parts();
            let prepared = match sql(
                db,
                SqlCommand::Prepare {
                    expected,
                    edit: Box::new(edit),
                    profile: core.profile_dir.clone(),
                },
            )
            .await?
            {
                SqlOutcome::Prepared(Ok(prepared)) => prepared,
                SqlOutcome::Prepared(Err(error)) => {
                    return Ok(Response::SettingsWrite(Box::new(Err(error))));
                }
                _ => return Err(PersistenceError::Worker),
            };
            let admitted = state.lock().await.settings.clone();
            let plan = match SettingsApplicationPlan::new(
                admitted.values(),
                &prepared.snapshot().saved.values(),
            ) {
                Ok(value) => value,
                Err(error) => return invalid(error),
            };
            let application =
                SettingsApplicationStatus::new(plan.pending_restart().to_vec(), Vec::new())
                    .map_err(|_| PersistenceError::Worker)?;
            let lease = request
                .permit
                .transfer_bytes(RESULT_BYTES + SETTINGS_WRITE_WIRE_BYTES)?;
            // Exact read sizing completes before SQL. A committed write never
            // waits for another response reservation or snapshot allocation check.
            let value = match SettingsSnapshot::new(
                prepared.snapshot().clone(),
                plan.candidate().clone(),
                application.clone(),
            ) {
                Ok(value) => value,
                Err(error) => return invalid(error),
            };
            match sql(db, SqlCommand::Commit(prepared)).await? {
                SqlOutcome::Committed(Ok(())) => {}
                SqlOutcome::Committed(Err(error)) => {
                    return Ok(Response::SettingsWrite(Box::new(Err(error))));
                }
                _ => return Err(PersistenceError::CommitUnknown),
            }
            request.timing.publish();
            #[cfg(test)]
            let gate = publication_gate.lock().unwrap().clone();
            #[cfg(test)]
            if let Some(gate) = gate {
                gate.entered.notify_one();
                gate.release.notified().await;
            }
            if plan.candidate() != admitted.values() {
                core.apply_live_settings(admitted.values(), plan.candidate())
                    .await;
            }
            state
                .lock()
                .await
                .settings
                .publish(plan.candidate().clone(), application);
            Ok(Response::SettingsWrite(Box::new(Ok(SettingsWriteReply {
                value,
                lease,
            }))))
        }
    }
}

#[cfg(test)]
mod tests;
