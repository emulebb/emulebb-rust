use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use emulebb_kad_proto::Ed2kHash;

use crate::ed2k_server::Ed2kFoundSource;
use crate::ed2k_tcp::peer_upload::{ConnectedPeer, PeerConnectionGuards};
use crate::ed2k_transfer::{Ed2kSourceHint, Ed2kTransferRuntime, new_transfer_job};

use super::super::{
    Ed2kEstablishedPeerContext, Ed2kHelloIdentity, Ed2kPeerConnectionOrigin, Ed2kPeerDispatcher,
    Ed2kPeerUploadContext, Ed2kSecureIdent, Ed2kTransport, PeerHelloUdpReachability,
    PeerUploadFacet, dump_ed2k_tcp_download_meta, encode_hello_request_with_share_policy,
};
use super::session::{
    DirectPeerStop, DownloadConnectionState, DownloadSessionOptions, Ed2kPeerDownloadOutcome,
    drive_download_session_with_stop,
};
mod connected;
pub(super) use connected::{
    ConnectedDownloadOptions, drive_connected_download_files, prepare_peer_download_files,
};
/// Executes a minimal outbound native ED2K download session against one peer.
///
/// A successful public-peer oracle capture showed a startup sequence that
/// public peers accept more readily than our earlier minimal flow:
///
/// `OP_HELLO -> OP_HELLOANSWER -> secure-ident -> OP_REQUESTFILENAME ->
/// OP_SETREQFILEID -> OP_HASHSETREQUEST2/ANSWER2 -> OP_STARTUPLOADREQ ->
/// OP_ACCEPTUPLOADREQ -> OP_REQUESTPARTS`
///
/// Public peers that the oracle downloaded from were closing on our earlier
/// startup sequence, so the downloader now follows the observed file-startup
/// shape instead of the more speculative minimal flow.
///
/// Some real peers still acknowledge upload intent before they return a
/// hashset. The downloader keeps the captured hashset-first path as the
/// default, but falls back to `OP_STARTUPLOADREQ` after a short stall so
/// queue-oriented peers are not discarded prematurely.
/// Inputs for one outbound native ED2K peer download attempt.
pub struct Ed2kPeerDownloadOptions<'a> {
    pub job_token: emulebb_metadata::JobToken,
    pub bind_ip: Ipv4Addr,
    pub egress_route: crate::networking::EgressRoute,
    pub peer: &'a Ed2kFoundSource,
    pub hello_identity: Ed2kHelloIdentity,
    pub hello_udp_reachability: Option<PeerHelloUdpReachability>,
    pub secure_ident: &'a Arc<Ed2kSecureIdent>,
    pub transfer_runtime: &'a Ed2kTransferRuntime,
    pub display_name: String,
    pub file_size: u64,
    pub current_source_count: usize,
    pub timeout: Duration,
    /// Live server/Kad posture used when this outbound-established connection
    /// also receives upload requests. Production callers should always supply
    /// it; protocol tests may omit it when LowID admission is irrelevant.
    pub upload_context: Option<Ed2kPeerUploadContext>,
    /// Established-session callback, firewall-ACK, and server-route context.
    /// Production callers supply it; focused protocol tests may omit it.
    pub established_context: Option<Ed2kEstablishedPeerContext>,
    /// When set (UDP reask enabled), a queued + UDP-eligible source detaches onto
    /// UDP reask via this handle. `None` keeps the legacy TCP-only queued path.
    pub reask_register: Option<crate::ed2k_client_udp::ReaskSourceHandle>,
}

/// One additional wanted file served by the same peer. Full A4AF uses these
/// plans to switch the already-open TCP session after NNP, FNF, or completion,
/// instead of reconnecting merely to ask the same peer for another file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed2kPeerDownloadFile {
    pub job_token: emulebb_metadata::JobToken,
    pub file_hash: Ed2kHash,
    pub display_name: String,
    pub file_size: u64,
    pub current_source_count: usize,
}

/// A clean point at which the existing dispatcher could negotiate one more file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ed2kPeerFileBoundary {
    Completed,
    /// All useful gaps are leased elsewhere. The remote grant has been released.
    Contended,
}

/// One decision shared by the physical source lease and the dispatcher.
/// Revocation before the switch consumes neither the loan nor a reask.
#[derive(Clone, Debug, Default)]
pub struct Ed2kPeerFileReservation(Arc<std::sync::OnceLock<bool>>);

impl Ed2kPeerFileReservation {
    /// Only the dispatcher can commit a switch, after its last route check.
    #[must_use]
    pub fn commit(&self, loan: &tokio::sync::watch::Sender<bool>) -> bool {
        let mut admitted = false;
        self.0.get_or_init(|| {
            admitted = loan.send(true).is_ok();
            admitted
        });
        admitted
    }

    /// Seal an abandoned reservation and report whether the switch took place.
    #[must_use]
    pub fn close(&self) -> bool {
        *self.0.get_or_init(|| false)
    }
}

/// The target's scheduler owns cancellation and waits for the loan to drop
/// before closing its storage. No socket or grant is transferred to the target.
pub struct Ed2kPeerFileChoice {
    pub file: Ed2kPeerDownloadFile,
    pub permit: crate::ed2k_transfer::DownloadSourcePermit,
    pub cancel: [tokio_util::sync::CancellationToken; 2],
    /// Signal once when switching to the new file. Dropping before that
    /// point releases the reservation without using either job's switch.
    pub loan: tokio::sync::watch::Sender<bool>,
    pub reservation: Ed2kPeerFileReservation,
}

pub trait Ed2kPeerFileSelector: Send + Sync {
    /// Recheck the admitted route after releasing the previous grant.
    fn route_current(&self, peer: SocketAddr, identity: [u8; 16]) -> bool;

    /// Select only a currently admitted transfer for the observed peer.
    fn select(
        &self,
        peer: SocketAddr,
        identity: [u8; 16],
        boundary: Ed2kPeerFileBoundary,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Ed2kPeerFileChoice>> + Send + '_>>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed2kPeerFileDownloadOutcome {
    /// Actual connected endpoint and decoded hello identity, absent when no
    /// hello was observed. Discovery hints cannot populate this proof.
    pub observed_peer: Option<(SocketAddr, [u8; 16])>,
    pub job_token: emulebb_metadata::JobToken,
    pub file_hash: Ed2kHash,
    pub outcome: Ed2kPeerDownloadOutcome,
}

/// Outcomes produced by one physical peer connection. A full A4AF connection
/// may visit several files before it becomes queued, closes, or times out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed2kPeerDownloadReport {
    pub file_outcomes: Vec<Ed2kPeerFileDownloadOutcome>,
    /// A later-file error after at least one useful outcome. The earlier
    /// outcomes still need applying (NNP holds/FNF dead-listing), so it is
    /// carried instead of discarding the whole report as `Err`.
    pub terminal_error: Option<String>,
}

impl Ed2kPeerDownloadReport {
    #[must_use]
    pub fn single(
        job_token: emulebb_metadata::JobToken,
        file_hash: Ed2kHash,
        outcome: Ed2kPeerDownloadOutcome,
    ) -> Self {
        Self {
            file_outcomes: vec![Ed2kPeerFileDownloadOutcome {
                observed_peer: None,
                job_token,
                file_hash,
                outcome,
            }],
            terminal_error: None,
        }
    }
}

pub async fn download_file_from_peer(
    options: Ed2kPeerDownloadOptions<'_>,
) -> Result<Ed2kPeerDownloadOutcome> {
    let report = download_files_from_peer(options, Vec::new()).await?;
    report
        .file_outcomes
        .first()
        .map(|result| result.outcome)
        .ok_or_else(|| anyhow::anyhow!("ED2K peer download returned no file outcome"))
}

pub async fn download_files_from_peer(
    options: Ed2kPeerDownloadOptions<'_>,
    alternate_files: Vec<Ed2kPeerDownloadFile>,
) -> Result<Ed2kPeerDownloadReport> {
    download_files_from_peer_with_selector(options, alternate_files, None).await
}

/// Direct downloads retain the scheduler's source lease until this returns.
pub async fn download_files_from_peer_with_selector(
    options: Ed2kPeerDownloadOptions<'_>,
    alternate_files: Vec<Ed2kPeerDownloadFile>,
    selector: Option<&dyn Ed2kPeerFileSelector>,
) -> Result<Ed2kPeerDownloadReport> {
    let Ed2kPeerDownloadOptions {
        job_token,
        bind_ip,
        egress_route,
        peer,
        hello_identity,
        hello_udp_reachability,
        secure_ident,
        transfer_runtime,
        display_name,
        file_size,
        current_source_count,
        timeout,
        upload_context,
        established_context,
        reask_register,
    } = options;
    let first_file_hash = peer.file_hash;
    let first_file_hash_hex = first_file_hash.to_string();
    let mut files = Vec::with_capacity(alternate_files.len().saturating_add(1));
    files.push(Ed2kPeerDownloadFile {
        job_token,
        file_hash: first_file_hash,
        display_name,
        file_size,
        current_source_count,
    });
    files.extend(alternate_files);
    prepare_peer_download_files(
        transfer_runtime,
        &files,
        Ed2kSourceHint {
            ip: peer.ip.to_string(),
            tcp_port: peer.tcp_port,
            user_hash: peer.user_hash.map(hex::encode),
            connect_options: peer.obfuscation_options,
            file_comment: String::new(),
            file_rating: 0,
        },
    )
    .await?;
    let peer_addr = SocketAddr::new(IpAddr::V4(peer.ip), peer.tcp_port);
    let crypt_options = peer
        .obfuscation_options
        .map(|options| format!("0x{options:02x}"))
        .unwrap_or_else(|| "none".to_string());
    dump_ed2k_tcp_download_meta(peer_addr, None, "connect_start", || {
        format!(
            "file_hash={first_file_hash_hex} file_size={file_size} client_id={} obfuscated={} crypt_options={} has_user_hash={}",
            peer.client_id,
            peer.obfuscated,
            crypt_options,
            peer.user_hash.is_some()
        )
    });
    async {
        let endpoint = transfer_runtime.track_peer_endpoint(peer_addr);
        let transport = Ed2kTransport::connect_outgoing(
            "native_download",
            crate::networking::EgressBinding::new(bind_ip, egress_route),
            peer_addr,
            hello_identity.connect_options,
            peer.user_hash,
            peer.obfuscation_options,
            timeout,
        )
        .await?;
        let mut transport = Ed2kPeerDispatcher::new(
            transport,
            peer_addr,
            Ed2kPeerConnectionOrigin::OutboundEstablished,
        )
        .with_hello_udp_reachability(hello_udp_reachability);

        let peer_connection = transfer_runtime.register_peer_connection(peer_addr.ip());
        dump_ed2k_tcp_download_meta(peer_addr, Some(transport.mode), "connect_ready", || {
            format!("file_hash={first_file_hash_hex}")
        });
        // The outbound TCP connect + hello handshake has completed, so the global
        // connection-budget slot acquired for this source transitions from
        // half-open to established (eMule `m_nHalfOpen` decrement on OnConnect),
        // freeing the half-open budget for the next pending source connect.
        transfer_runtime.mark_connection_established();
        let wire_identity = transport.current_hello_identity(&hello_identity).await;
        let hello = encode_hello_request_with_share_policy(
            &wire_identity,
            !transfer_runtime.advertises_shared_files(),
        );
        transport
            .write_all_diagnostic("native_download", peer_addr, "hello", &hello)
            .await
            .with_context(|| format!("failed to send OP_HELLO to {peer_addr}"))?;
        drive_connected_download_files(
            ConnectedDownloadOptions {
                peer: Box::new(ConnectedPeer {
                    dispatcher: transport,
                    upload: PeerUploadFacet::new(peer_addr),
                    connection: DownloadConnectionState::default(),
                    guards: PeerConnectionGuards {
                        _peer: peer_connection,
                        endpoint: Some(endpoint),
                        _source: None,
                    },
                }),
                hello_identity,
                secure_ident: secure_ident.as_ref(),
                transfer_runtime,
                timeout,
                peer_user_hash: peer.user_hash,
                peer_connect_options: peer.obfuscation_options,
                prepared: None,
                selector,
                upload_context: upload_context.as_ref(),
                established_context: established_context.as_ref(),
                reask_register,
            },
            files,
        )
        .await
    }
    .await
}
