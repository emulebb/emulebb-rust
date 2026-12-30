//! One connected-server source frame budget. Bind the inbox before reading
//! jobs and release only writes the connection owner could not have started.

use super::{
    BackgroundSearchFailure, BackgroundServerSearchRequest, Ed2kServerSearchHandle,
    Ed2kServerSourceBatchTarget, Ed2kServerSourceSearchResult, SourceBatchProgress,
    interrupted_error,
};
use crate::ed2k_transfer::DownloadSourcePermit;
use anyhow::Result;
use emulebb_kad_proto::Ed2kHash;
use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

pub struct Ed2kServerSourceBatch {
    sender: mpsc::Sender<BackgroundServerSearchRequest>,
    admission: SourceBatchAdmission,
    requester: Option<(Ed2kHash, CancellationToken)>,
}

#[derive(Debug)]
pub(in crate::ed2k_server) enum SourceBatchAdmission {
    Downloads {
        generation: u64,
        permits: HashMap<Ed2kHash, DownloadSourcePermit>,
    },
    #[cfg(test)]
    WireFixture,
}

impl SourceBatchAdmission {
    pub(super) fn permits(&self, session: u64, target: &Ed2kServerSourceBatchTarget) -> bool {
        match self {
            Self::Downloads {
                generation,
                permits,
            } => {
                *generation == session
                    && permits
                        .get(&target.file_hash)
                        .is_some_and(|permit| permit.admits(target.file_hash, target.file_size))
            }
            #[cfg(test)]
            Self::WireFixture => true,
        }
    }
}

impl Ed2kServerSearchHandle {
    /// Capture exactly one inbox. Reconnecting cannot migrate a pending batch.
    pub fn source_batch(&self, generation: u64) -> Ed2kServerSourceBatch {
        Ed2kServerSourceBatch {
            sender: self.searches(),
            requester: None,
            admission: SourceBatchAdmission::Downloads {
                generation,
                permits: HashMap::new(),
            },
        }
    }
}

impl Ed2kServerSourceBatch {
    /// Stop further writes with the requesting job. The network supervisor
    /// still owns delivery of replies for other hashes already sent.
    #[must_use]
    pub fn with_requester(mut self, hash: Ed2kHash, cancel: &CancellationToken) -> Self {
        self.requester = Some((hash, cancel.clone()));
        self
    }

    pub fn admit(&mut self, hash: Ed2kHash, permit: DownloadSourcePermit) {
        match &mut self.admission {
            SourceBatchAdmission::Downloads { permits, .. } => {
                permits.insert(hash, permit);
            }
            #[cfg(test)]
            SourceBatchAdmission::WireFixture => unreachable!(),
        }
    }

    /// Apply validated replies as they arrive. The connection owner can always
    /// publish every marker and reply without waiting for the metadata consumer.
    pub async fn search<F: Future<Output = ()>>(
        self,
        targets: &[Ed2kServerSourceBatchTarget],
        timeout: Duration,
        cancel: &CancellationToken,
        unsent: &mut Vec<Ed2kHash>,
        mut apply: impl FnMut(Ed2kHash, Ed2kServerSourceSearchResult) -> F,
    ) -> Result<()> {
        if targets.is_empty() {
            return Ok(());
        }
        let (response, mut receive_response) = oneshot::channel();
        let (progress, mut received) = mpsc::channel(2 * targets.len());
        let dispatch = self.requester.as_ref().map_or(cancel, |(_, signal)| signal);
        let request = BackgroundServerSearchRequest::SourceBatch {
            targets: targets.to_vec(),
            admission: self.admission,
            cancel: dispatch.clone(),
            timeout,
            progress,
            response,
        };
        let mut attempted = HashSet::new();
        let mut delivered = 0;
        let mut record = |event| match event {
            SourceBatchProgress::Writing(hash) => {
                attempted.insert(hash);
                None
            }
            SourceBatchProgress::Replied(hash, reply) => {
                if self
                    .requester
                    .as_ref()
                    .is_some_and(|(owner, signal)| *owner == hash && signal.is_cancelled())
                {
                    return None;
                }
                delivered += 1;
                Some(apply(hash, reply))
            }
        };
        let result = async {
            tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(()),
                () = dispatch.cancelled() => return Ok(()),
                sent = self.sender.send(request) => {
                    sent.map_err(|_| interrupted_error("ED2K background search channel is closed"))?;
                }
            }
            loop {
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Ok(()),
                    response = &mut receive_response => return response
                        .map_err(|_| interrupted_error("ED2K background source-batch responder dropped"))?
                        .map_err(BackgroundSearchFailure::into_anyhow),
                    Some(event) = received.recv() => {
                        if let Some(apply) = record(event) { apply.await; }
                    }
                }
            }
        }.await;
        // Close before classification. A racing writer either published its
        // marker (possibly in this final drain) or cannot start that write.
        received.close();
        while let Some(event) = received.recv().await {
            if let Some(apply) = record(event) {
                apply.await;
            }
        }
        unsent.extend(
            targets
                .iter()
                .map(|target| target.file_hash)
                .filter(|hash| !attempted.contains(hash)),
        );
        tracing::debug!(
            result_sets = delivered,
            interrupted = result.is_err(),
            "received ED2K background source batch"
        );
        if delivered == 0 {
            result?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(in crate::ed2k_server) async fn search_source_batch_via_background_session(
    handle: &Ed2kServerSearchHandle,
    targets: &[Ed2kServerSourceBatchTarget],
    timeout: Duration,
    cancel: &CancellationToken,
    unsent: &mut Vec<Ed2kHash>,
) -> Result<HashMap<Ed2kHash, Ed2kServerSourceSearchResult>> {
    let mut replies = HashMap::new();
    let batch = Ed2kServerSourceBatch {
        sender: handle.searches(),
        requester: None,
        admission: SourceBatchAdmission::WireFixture,
    };
    batch
        .search(targets, timeout, cancel, unsent, |hash, reply| {
            replies.insert(hash, reply);
            std::future::ready(())
        })
        .await?;
    Ok(replies)
}
