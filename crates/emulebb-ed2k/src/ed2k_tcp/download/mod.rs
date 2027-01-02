//! Active eD2k peer download support.

pub(in crate::ed2k_tcp) mod aich_request;
pub(in crate::ed2k_tcp) mod blocks;
pub(in crate::ed2k_tcp) mod session;
pub(in crate::ed2k_tcp) mod stale_guard;
pub(in crate::ed2k_tcp) mod startup;
pub(in crate::ed2k_tcp) mod window;

pub(in crate::ed2k_tcp) use aich_request::{
    AichRecoveryRequestState, AichRequestHistory, pump_aich_recovery_requests,
};
pub(in crate::ed2k_tcp) use blocks::{
    PendingCompressedPart, ReadyDownloadBlocks, flush_buffered_download_prefixes,
    flush_ready_download_blocks, reconcile_download_manifest_metadata,
};
pub use session::Ed2kPeerDownloadOutcome;
pub(in crate::ed2k_tcp) use session::{
    AcceptedFileProbeOptions, AcceptedFileProbeOutcome, DownloadConnectionState,
    DownloadSessionOptions, drive_download_session, probe_accepted_file,
};
pub use session::{
    Ed2kPeerAvailability, Ed2kPeerProbeOptions, Ed2kPeerProbeOutcome, Ed2kPreparedDownloadOptions,
    Ed2kPreparedPeer, probe_file_from_peer,
};
pub use startup::{
    Ed2kPeerDownloadFile, Ed2kPeerDownloadOptions, Ed2kPeerDownloadReport, Ed2kPeerFileBoundary,
    Ed2kPeerFileChoice, Ed2kPeerFileDownloadOutcome, Ed2kPeerFileReservation, Ed2kPeerFileSelector,
    download_file_from_peer, download_files_from_peer, download_files_from_peer_with_selector,
};
pub(in crate::ed2k_tcp) use window::{
    ActiveDownloadPiece, DownloadRequestWindowOutcome, DownloadRequestWindowState,
    PendingPartRequest, next_download_read_timeout, pump_download_request_window,
};
#[cfg(test)]
pub(in crate::ed2k_tcp) use window::{DownloadWindowLimits, select_download_window_limits};
