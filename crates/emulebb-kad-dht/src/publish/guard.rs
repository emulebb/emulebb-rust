//! Publication guards refer to the generation admitted by the scheduler.
use super::{
    PUBLISH_RESPONSE_TIMEOUT, SourcePublishGuard, acknowledge_publish_response,
    publish_response_opcode,
};
use crate::DhtError;
use emulebb_kad_net::{NetError, RpcManager, RpcWorkClass};
use emulebb_kad_proto::{Ed2kHash, KadPacket};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Once withdrawn, a file must remain ineligible for this attempt even
/// when a subsequent generation shares the same hash.
#[derive(Clone)]
pub struct KeywordPublishGuard(Arc<dyn Fn(Ed2kHash) -> bool + Send + Sync>);

impl KeywordPublishGuard {
    #[must_use]
    pub fn new(check: impl Fn(Ed2kHash) -> bool + Send + Sync + 'static) -> Self {
        Self(Arc::new(check))
    }

    pub(super) fn is_current(&self, hash: Ed2kHash) -> bool {
        (self.0)(hash)
    }

    pub(crate) fn batch(&self, entries: &[super::KeywordPublishEntry]) -> SourcePublishGuard {
        let hashes = entries
            .iter()
            .map(|entry| entry.file_hash)
            .collect::<Vec<_>>();
        let guard = self.clone();
        SourcePublishGuard::new(move || hashes.iter().any(|&hash| guard.is_current(hash)))
    }
}

/// Keep the node permit only while at least one admitted entry remains.
/// Dropping a traversal or fanout aborts its JoinSet and its pending RPCs.
/// The periodic check bounds idle time. Actual UDP sends have a separate
/// last-moment check after pacing.
pub(crate) async fn while_current<T>(
    guard: Option<SourcePublishGuard>,
    attempt: impl Future<Output = Result<T, DhtError>>,
) -> Result<T, DhtError> {
    let Some(guard) = guard else {
        return attempt.await;
    };
    let withdrawn = async {
        while guard.is_current() {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    };
    tokio::select! {
        biased;
        ()=withdrawn => Err(DhtError::SearchBusy),
        result=attempt => if guard.is_current() {result} else {Err(DhtError::SearchBusy)},
    }
}

pub(super) async fn keyword_chunk(
    rpc: &RpcManager,
    addr: SocketAddr,
    mut packet: KadPacket,
    work_class: RpcWorkClass,
    guard: Option<&KeywordPublishGuard>,
) -> Result<KadPacket, NetError> {
    let prune = |packet: &mut KadPacket| {
        if let Some(guard) = guard
            && let KadPacket::PublishKeyReq(request) = packet
        {
            let before = request.entries.len();
            request.entries.retain(|entry| guard.is_current(entry.hash));
            if request.entries.is_empty() {
                return Err(NetError::RequestCancelled);
            }
            return Ok(request.entries.len() < before);
        }
        Ok(false)
    };
    prune(&mut packet)?;
    loop {
        let current = || match (&packet, guard) {
            (KadPacket::PublishKeyReq(request), Some(guard)) => request
                .entries
                .iter()
                .all(|entry| guard.is_current(entry.hash)),
            _ => true,
        };
        let response = rpc
            .request_with_class_and_metadata_when(
                addr,
                &packet,
                publish_response_opcode(&packet),
                PUBLISH_RESPONSE_TIMEOUT,
                work_class,
                &current,
            )
            .await;
        // Only retry a locally cancelled packet that lost an entry while
        // pacing. The next iteration strictly shrinks this <=50-file chunk.
        if matches!(response, Err(NetError::RequestCancelled)) && prune(&mut packet)? {
            continue;
        }
        return acknowledge_publish_response(rpc, work_class, response).await;
    }
}
