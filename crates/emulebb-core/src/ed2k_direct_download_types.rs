use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::Result;
use emulebb_ed2k::{
    ed2k_server::Ed2kFoundSource,
    ed2k_tcp::{
        Ed2kHelloIdentity, Ed2kPeerDownloadOutcome, Ed2kPeerDownloadReport, Ed2kSecureIdent,
    },
    ed2k_transfer::Ed2kTransferRuntime,
};
use emulebb_kad_proto::Ed2kHash;

pub(crate) type DirectDownloadJoin = (SocketAddr, Ed2kFoundSource, Result<Ed2kPeerDownloadReport>);

#[derive(Debug, Clone)]
pub(crate) struct DirectDownloadAlternateOutcome {
    pub(crate) job_token: emulebb_metadata::JobToken,
    pub(crate) file_hash: Ed2kHash,
    pub(crate) source: Ed2kFoundSource,
    pub(crate) outcome: Ed2kPeerDownloadOutcome,
}

#[derive(Debug)]
pub(crate) struct DirectDownloadOutcome {
    pub(crate) completed: bool,
    pub(crate) accepted_incomplete_peers: u32,
    pub(crate) last_error: Option<anyhow::Error>,
    /// Endpoints that detached their TCP socket onto the UDP reask loop. Their
    /// source leases are deliberately NOT released so the next download cycle
    /// does not re-connect them over TCP while the reask loop holds them.
    pub(crate) detached_reask_endpoints: Vec<(Ipv4Addr, u16)>,
    /// Ordinary sources that need to retry without a peer cooldown after local refusal.
    pub(crate) local_retry_endpoints: std::collections::HashSet<(Ipv4Addr, u16)>,
    /// Sources that reported No Needed Parts for this file. The driver applies
    /// the A4AF source-set transition and NNP hold to each relation.
    pub(crate) no_needed_parts_sources: Vec<Ed2kFoundSource>,
    /// Sources that answered the file request with `OP_FILEREQANSNOFIL` (or an
    /// AICH-root mismatch treated like FNF). The driver dead-lists each for the
    /// oracle 45-minute block and drops it from the source registry
    /// (`ListenSocket.cpp:645-661`).
    pub(crate) file_not_found_sources: Vec<Ed2kFoundSource>,
    /// Per-file results produced after the physical peer connection was A4AF-
    /// switched away from this attempt's primary file. Core applies NNP/FNF to
    /// the named relation and re-drives target manifests without reconnecting.
    pub(crate) alternate_file_outcomes: Vec<DirectDownloadAlternateOutcome>,
}

pub(crate) struct DirectDownloadOptions {
    #[cfg(test)]
    pub(crate) completion_read_busy: bool,
    pub(crate) prepared: Option<PreparedDirectDownload>,
    pub(crate) job_token: emulebb_metadata::JobToken,
    pub(crate) bind_ip: Ipv4Addr,
    pub(crate) hello_identity: Ed2kHelloIdentity,
    pub(crate) secure_ident: Arc<Ed2kSecureIdent>,
    pub(crate) transfer_runtime: Arc<Ed2kTransferRuntime>,
    pub(crate) file_hash_hex: String,
    pub(crate) file_name: String,
    pub(crate) file_size: u64,
    pub(crate) sources: Vec<Ed2kFoundSource>,
    pub(crate) connect_timeout: Duration,
    pub(crate) max_parallel_download_peers: usize,
}

/// One already-admitted connection's execution; its future owns the Native peer
/// and permits. Core neither clones it nor retries it through a fresh dial.
pub(crate) struct PreparedDirectDownload {
    pub(crate) source: Ed2kFoundSource,
    pub(crate) download: futures_util::future::BoxFuture<'static, Result<Ed2kPeerDownloadReport>>,
}

pub(crate) struct DirectDownloadSpawnContext<'a, DownloadFn> {
    pub(crate) job_token: emulebb_metadata::JobToken,
    pub(crate) bind_ip: Ipv4Addr,
    pub(crate) hello_identity: &'a Ed2kHelloIdentity,
    pub(crate) secure_ident: &'a Arc<Ed2kSecureIdent>,
    pub(crate) transfer_runtime: &'a Arc<Ed2kTransferRuntime>,
    pub(crate) file_hash_hex: &'a str,
    pub(crate) file_name: &'a str,
    pub(crate) file_size: u64,
    pub(crate) connect_timeout: Duration,
    pub(crate) retry_round: u32,
    pub(crate) download_peer: &'a DownloadFn,
}
