//! Sharing exclusions and their scanner publication share one retained request.
use super::*;
use crate::{
    LibraryReply, SharedFileIgnorePattern, SharedFileIgnores, SharedFileIgnoresReply,
    library_policy::RESULT_BYTES,
    shared_directories::{ReloadReservation, reserve_root_reload, shared_file_ignore_rules},
    shared_file_api::IGNORE_WIRE_BYTES,
};
use emulebb_metadata::{SharedIgnoreCommitUncertain, SharedIgnoreEdit, SharedIgnoreSnapshot};

// The built-in rule projection has a fixed number of short records.
const SNAPSHOT_BYTES: usize = RESULT_BYTES - 8 * 1024;
const REPLY_BYTES: usize = RESULT_BYTES + IGNORE_WIRE_BYTES;

pub(crate) enum IgnoreRuleRequest {
    List,
    Add(String),
    Remove(String),
    SetDefault { key: String, enabled: bool },
}

impl IgnoreRuleRequest {
    pub(super) fn writes(&self) -> bool {
        !matches!(self, Self::List)
    }

    fn edit(&self) -> Option<SharedIgnoreEdit<'_>> {
        match self {
            Self::List => None,
            Self::Add(pattern) => Some(SharedIgnoreEdit::Add(pattern)),
            Self::Remove(pattern) => Some(SharedIgnoreEdit::Remove(pattern)),
            Self::SetDefault { key, enabled } => Some(SharedIgnoreEdit::SetDefault {
                key,
                enabled: *enabled,
            }),
        }
    }
}

pub(super) struct IgnoreRuleCommand {
    request: IgnoreRuleRequest,
    reload: Option<ReloadReservation>,
}

impl PersistenceOwner {
    pub(crate) async fn ignore_rules(
        &self,
        core: &crate::EmulebbCore,
        request: IgnoreRuleRequest,
    ) -> Result<SharedFileIgnoresReply, PersistenceError> {
        let reload_needed = request.writes();
        let charge = match &request {
            IgnoreRuleRequest::List => 0,
            IgnoreRuleRequest::Add(pattern) | IgnoreRuleRequest::Remove(pattern) => {
                pattern.capacity()
            }
            IgnoreRuleRequest::SetDefault { key, .. } => key.capacity(),
        };
        let charge = charge
            .checked_mul(4)
            .and_then(|bytes| bytes.checked_add(FIXED_CHARGE + REPLY_BYTES))
            .ok_or(PersistenceError::TooLarge)?;
        match self
            .submit_reserved(charge, || {
                let reload = reload_needed
                    .then(|| reserve_root_reload(core))
                    .transpose()?;
                Ok(Command::IgnoreRules(IgnoreRuleCommand { request, reload }))
            })
            .await?
        {
            Response::IgnoreRules(Some(rules)) => Ok(rules),
            Response::IgnoreRules(None) => Err(PersistenceError::CommittedReplyTooLarge),
            _ => Err(PersistenceError::Worker),
        }
    }
}

pub(super) fn execute(
    store: &MetadataStore,
    request: IgnoreRuleRequest,
) -> Result<(bool, Option<SharedIgnoreSnapshot>), PersistenceError> {
    let editing = request.edit();
    let result = match editing {
        Some(edit) => store.edit_shared_ignore_rules(edit, SNAPSHOT_BYTES),
        None => store
            .bounded_shared_ignore_rules(SNAPSHOT_BYTES)
            .map(|rules| (false, rules)),
    };
    result.map_err(|error| {
        tracing::warn!(%error, "sharing ignore rule persistence failed");
        if error.is::<SharedIgnoreCommitUncertain>() {
            PersistenceError::CommitUnknown
        } else {
            PersistenceError::Storage("shared ignore rules could not be read or saved".into())
        }
    })
}

pub(super) async fn process(
    db: &mpsc::SyncSender<DbRequest>,
    request: &mut Request,
    #[cfg(test)] publication_gate: &StdMutex<Option<Arc<PublicationGate>>>,
) -> Result<Response, PersistenceError> {
    let Command::IgnoreRules(command) = std::mem::replace(&mut request.command, Command::KadLoad)
    else {
        unreachable!()
    };
    let lease = request.permit.transfer_bytes(REPLY_BYTES)?;
    let (response, receive) = oneshot::channel();
    db.send(DbRequest {
        command: DbCommand::IgnoreRules(command.request),
        response,
    })
    .map_err(|_| PersistenceError::Worker)?;
    let result = receive
        .await
        .map_err(|_| {
            if command.reload.is_some() {
                PersistenceError::CommitUnknown
            } else {
                PersistenceError::Worker
            }
        })
        .flatten();
    if matches!(&result, Err(PersistenceError::CommitUnknown)) {
        // Reconcile a possibly committed policy while preserving the unknown
        // result for the caller. A shutting-down profile reconciles on restart.
        if let Some(reload) = command.reload {
            let _ = reload.arm();
        }
        return Err(PersistenceError::CommitUnknown);
    }
    let DbResponse::IgnoreRules(changed, rules) = result? else {
        return Err(PersistenceError::Worker);
    };
    if changed {
        request.timing.publish();
        #[cfg(test)]
        {
            let gate = publication_gate.lock().unwrap().clone();
            if let Some(gate) = gate {
                gate.entered.notify_one();
                gate.release.notified().await;
            }
        }
        command
            .reload
            .ok_or(PersistenceError::CommittedPublicationFailed)?
            .arm()
            .map_err(|_| PersistenceError::CommittedPublicationFailed)?;
    }
    let Some(rules) = rules else {
        return if changed {
            Ok(Response::IgnoreRules(None))
        } else {
            Err(PersistenceError::TooLarge)
        };
    };
    let defaults = shared_file_ignore_rules(&rules.disabled_defaults.into_iter().collect());
    let custom = rules
        .custom
        .into_iter()
        .map(|pattern| SharedFileIgnorePattern { pattern })
        .collect();
    Ok(Response::IgnoreRules(Some(SharedFileIgnoresReply {
        reply: LibraryReply {
            value: SharedFileIgnores { custom, defaults },
            lease,
        },
        changed,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persistence_owner::tests::usage;
    use std::time::Duration;

    #[tokio::test]
    async fn shared_file_ignore_reply_retains_wire_bytes_under_pressure() {
        let core =
            crate::EmulebbCore::new_in_memory("test", crate::FileIndex::in_memory().unwrap())
                .unwrap();
        let owner = core
            .persistence_owner
            .owner(&core.metadata_store, &core.state)
            .unwrap();
        let pattern = format!("{}*", "é".repeat(127));
        assert_eq!(pattern.len(), 255);
        assert!(
            core.add_shared_file_ignore_pattern(&format!("{pattern}x"))
                .await
                .is_err()
        );
        let reply = core.add_shared_file_ignore_pattern(&pattern).await.unwrap();
        crate::shared_directories::drain_reload(&core)
            .await
            .unwrap();
        assert_eq!(usage(&owner), (0, REPLY_BYTES));
        let pressure = reply
            .reply
            .lease
            .reserve_output(reply.reply.lease.output_limit())
            .unwrap();
        let body = reply.into_json(|rules| rules).unwrap();
        let rules: SharedFileIgnores = serde_json::from_slice(&body).unwrap();
        assert_eq!(rules.custom[0].pattern, pattern);
        let size = body.len();
        let frame = body.slice(0..1);
        drop(body);
        drop(pressure);
        assert_eq!(usage(&owner), (0, size));
        drop(frame);
        assert_eq!(usage(&owner), (0, 0));
        core.drain_persistence().await.unwrap();
    }

    #[tokio::test]
    async fn shared_ignore_rules_reload_after_the_committed_caller_disconnects() {
        let root = crate::unique_runtime_dir("ignore-rule-reload");
        std::fs::write(root.join("Sample.private"), b"payload").unwrap();
        let core =
            crate::EmulebbCore::new_in_memory("test", crate::FileIndex::in_memory().unwrap())
                .unwrap();
        core.create_library_root(root.to_str().unwrap(), false)
            .await
            .unwrap();
        crate::shared_directories::drain_reload(&core)
            .await
            .unwrap();
        assert_eq!(core.shares().await.len(), 1);

        let owner = core
            .persistence_owner
            .owner(&core.metadata_store, &core.state)
            .unwrap();
        let gate = Arc::new(PublicationGate::default());
        *owner.publication_gate.lock().unwrap() = Some(Arc::clone(&gate));
        let caller = tokio::spawn({
            let core = core.clone();
            async move { core.add_shared_file_ignore_pattern("*.private").await }
        });
        tokio::time::timeout(Duration::from_secs(5), gate.entered.notified())
            .await
            .unwrap();
        caller.abort();
        assert!(caller.await.is_err_and(|error| error.is_cancelled()));
        *owner.publication_gate.lock().unwrap() = None;
        gate.release.notify_one();

        let rules = core.shared_file_ignores().await.unwrap();
        assert_eq!(rules.value().custom[0].pattern, "*.private");
        crate::shared_directories::drain_reload(&core)
            .await
            .unwrap();
        assert!(core.shares().await.is_empty());
        core.drain_persistence().await.unwrap();
    }
}
