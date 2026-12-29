//! Optional list discovery shares the description socket until metadata
//! completes. Only then can a late reply need its own receive task.

use tokio::task::JoinSet;

use super::super::server_description::ServerDescription;
use super::{
    Duration, Ed2kServerListEvent, Ed2kServerListEventSender, Ed2kServerUdpEvidence, Instant,
    OP_SERVER_DESC_RES, OP_SERVER_LIST_RES, ResolvedServerEntry, StatusSocket, UdpSocket, debug,
    decode_server_description_response, decode_server_list, receive_until, warn,
};

#[derive(Debug)]
pub(super) enum PollCompletion {
    Complete,
    AwaitingList(Instant),
}

pub(super) async fn receive_description(
    socket: &UdpSocket,
    server: &ResolvedServerEntry,
    challenge: u32,
    timeout: Duration,
    mut list_deadline: Option<Instant>,
    events: &Ed2kServerListEventSender,
) -> anyhow::Result<(ServerDescription, Ed2kServerUdpEvidence, PollCompletion)> {
    // One reader dispatches both opcodes. The list has no challenge, so
    // accept at most one response from the verified peer after opting in.
    let (metadata, evidence) = receive_until(
        socket,
        server,
        None,
        Instant::now() + timeout,
        |opcode, payload| {
            if opcode == OP_SERVER_DESC_RES {
                return decode_server_description_response(payload, challenge);
            }
            if opcode == OP_SERVER_LIST_RES
                && list_deadline
                    .take()
                    .is_some_and(|until| Instant::now() < until)
            {
                let entries = decode_server_list(payload);
                if !entries.is_empty() {
                    let _ = events.send(Ed2kServerListEvent::DiscoveredServers(entries));
                }
            }
            Ok(None)
        },
    )
    .await?;
    let completion = match list_deadline {
        Some(until) if Instant::now() < until => PollCompletion::AwaitingList(until),
        _ => PollCompletion::Complete,
    };
    Ok((metadata, evidence, completion))
}

// The three-second response window and one-second pacing permit at most
// three outstanding list replies. Explicitly cap sockets even under load.
const MAX_PENDING_LISTS: usize = 3;

#[derive(Default)]
pub(super) struct PendingLists {
    tasks: JoinSet<Option<Ed2kServerListEvent>>,
}

impl PendingLists {
    pub(super) fn is_empty(&self) -> bool {
        self.tasks.is_empty()
    }

    pub(super) fn has_capacity(&self) -> bool {
        self.tasks.len() < MAX_PENDING_LISTS
    }

    pub(super) fn clear(&mut self) {
        // Dropping the set cancels its reads and discards any completed
        // results. Workers cannot publish events independently.
        self.tasks = JoinSet::new();
    }

    pub(super) fn defer(
        &mut self,
        transport: StatusSocket,
        server: ResolvedServerEntry,
        deadline: Instant,
    ) {
        debug_assert!(self.has_capacity());
        self.tasks.spawn(async move {
            let result = receive_until(
                transport.socket()?,
                &server,
                None,
                deadline,
                |opcode, payload| {
                    Ok((opcode == OP_SERVER_LIST_RES).then(|| decode_server_list(payload)))
                },
            )
            .await;
            match result {
                Ok((entries, _)) if !entries.is_empty() => {
                    Some(Ed2kServerListEvent::DiscoveredServers(entries))
                }
                Ok(_) => None,
                Err(error) => {
                    debug!(
                        "optional UDP server-list request for {}: {error}",
                        server.base_endpoint()
                    );
                    None
                }
            }
        });
    }

    // Publish between metadata transactions so a plan refresh from a
    // discovery event cannot interrupt another server's description.
    pub(super) async fn wait_until(
        &mut self,
        deadline: Instant,
        current: &impl Fn() -> bool,
        events: &Ed2kServerListEventSender,
    ) -> bool {
        loop {
            tokio::select! {
                biased;
                Some(result) = self.tasks.join_next(), if !self.tasks.is_empty() => {
                    match result {
                        Ok(Some(event)) if current() => {
                            if events.send(event).is_err() {
                                return false;
                            }
                        }
                        Ok(_) => {}
                        Err(error) => warn!("UDP discovery task failed: {error}"),
                    }
                }
                () = tokio::time::sleep_until(deadline) => return true,
            }
        }
    }
}
