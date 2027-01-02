//! Download-session decode-and-log handlers for inbound eMule notification
//! opcodes that carry no download-state effect (public-IP answer, Kad
//! callback/reask-callback, chat captcha req/res, Kad firewall TCP ack, buddy
//! ping/pong, preview request/answer). Most decode only for diagnostics;
//! file descriptions additionally update durable per-source metadata.

use std::net::SocketAddr;

use anyhow::Result;

use crate::{
    ed2k_string::Ed2kStringEncoding,
    ed2k_tcp::{
        Ed2kTransport, decode_chat_captcha_request_payload, decode_chat_captcha_result_payload,
        decode_file_description_payload, decode_kad_callback_payload,
        decode_preview_answer_payload, decode_preview_request_payload,
        decode_public_ip_answer_payload, decode_reask_callback_tcp_payload,
        dump_ed2k_tcp_download_meta,
    },
    ed2k_transfer::{DownloadRouteSource, Ed2kTransferRuntime},
};

const MAX_FILE_COMMENT_CHARS: usize = 128;

/// OP_PUBLICIP_ANSWER: the peer reported the external IP it sees for us.
pub(super) fn handle_public_ip_answer(
    transport: &Ed2kTransport,
    peer_addr: SocketAddr,
    payload: &[u8],
) -> Result<std::net::Ipv4Addr> {
    let public_ip = decode_public_ip_answer_payload(payload)?;
    dump_ed2k_tcp_download_meta(peer_addr, Some(transport.mode), "public_ip_answer", || {
        format!("public_ip={public_ip}")
    });
    Ok(public_ip)
}

/// OP_CALLBACK: a Kad firewalled-callback request relayed to us.
pub(super) fn handle_kad_callback(
    transport: &Ed2kTransport,
    peer_addr: SocketAddr,
    payload: &[u8],
) -> Result<()> {
    let callback = decode_kad_callback_payload(payload)?;
    dump_ed2k_tcp_download_meta(peer_addr, Some(transport.mode), "kad_callback", || {
        format!(
            "file_hash={} callback_peer={}:{} buddy_check={} trailing_len={}",
            callback.file_hash,
            callback.peer_ip,
            callback.peer_tcp_port,
            hex::encode(callback.buddy_check),
            callback.trailing_len
        )
    });
    Ok(())
}

/// OP_REASKCALLBACKTCP: a TCP-relayed reask callback.
pub(super) fn handle_reask_callback_tcp(
    transport: &Ed2kTransport,
    peer_addr: SocketAddr,
    payload: &[u8],
) -> Result<()> {
    let reask = decode_reask_callback_tcp_payload(payload)?;
    dump_ed2k_tcp_download_meta(
        peer_addr,
        Some(transport.mode),
        "reask_callback_tcp",
        || {
            format!(
                "file_hash={} dest={}:{} extended_info_len={}",
                reask.file_hash, reask.dest_ip, reask.dest_port, reask.extended_info_len
            )
        },
    );
    Ok(())
}

/// OP_CHATCAPTCHAREQ: an inbound chat captcha challenge.
pub(super) fn handle_chat_captcha_request(
    transport: &Ed2kTransport,
    peer_addr: SocketAddr,
    payload: &[u8],
) -> Result<()> {
    let request = decode_chat_captcha_request_payload(payload)?;
    dump_ed2k_tcp_download_meta(
        peer_addr,
        Some(transport.mode),
        "chat_captcha_request",
        || {
            format!(
                "tag_count={} data_len={}",
                request.tag_count, request.data_len
            )
        },
    );
    Ok(())
}

/// OP_CHATCAPTCHARES: a chat captcha verification result.
pub(super) fn handle_chat_captcha_result(
    transport: &Ed2kTransport,
    peer_addr: SocketAddr,
    payload: &[u8],
) -> Result<()> {
    let status = decode_chat_captcha_result_payload(payload)?;
    dump_ed2k_tcp_download_meta(
        peer_addr,
        Some(transport.mode),
        "chat_captcha_result",
        || format!("status={status}"),
    );
    Ok(())
}

/// OP_KAD_FWTCPCHECK_ACK: a Kad TCP firewall-check acknowledgement.
pub(super) fn handle_kad_firewall_tcp_ack(
    transport: &Ed2kTransport,
    peer_addr: SocketAddr,
    accepted: bool,
) {
    dump_ed2k_tcp_download_meta(
        peer_addr,
        Some(transport.mode),
        "kad_firewall_tcp_ack",
        || format!("received=true accepted={accepted}"),
    );
}

/// OP_BUDDYPING / OP_BUDDYPONG: a Kad buddy keep-alive.
pub(super) fn handle_buddy_ping_pong(transport: &Ed2kTransport, peer_addr: SocketAddr, opcode: u8) {
    dump_ed2k_tcp_download_meta(
        peer_addr,
        Some(transport.mode),
        "kad_buddy_ping_pong",
        || format!("opcode=0x{opcode:02X}"),
    );
}

pub(super) struct FileDescriptionTarget<'a> {
    pub hash: &'a str,
    pub job: emulebb_metadata::JobToken,
    pub owner: DownloadRouteSource,
    pub user_hash: Option<[u8; 16]>,
    pub connect_options: Option<u8>,
}

/// OP_FILEDESC: the peer's file rating/comment description.
pub(super) async fn handle_file_desc(
    transport: &Ed2kTransport,
    peer_addr: SocketAddr,
    transfer_runtime: &Ed2kTransferRuntime,
    target: FileDescriptionTarget<'_>,
    payload: &[u8],
    encoding: Ed2kStringEncoding,
) -> Result<()> {
    let file_desc = decode_file_description_payload(payload, encoding)?;
    let comment: String = file_desc
        .comment
        .chars()
        .take(MAX_FILE_COMMENT_CHARS)
        .collect();
    dump_ed2k_tcp_download_meta(peer_addr, Some(transport.mode), "file_desc", || {
        format!(
            "file_hash={} rating={} comment_len={}",
            target.hash,
            file_desc.rating,
            comment.chars().count()
        )
    });
    if let DownloadRouteSource::Endpoint(address) = target.owner {
        let mut source =
            super::connected_peer_source(address, target.user_hash, target.connect_options);
        source.file_comment = comment;
        source.file_rating = file_desc.rating;
        transfer_runtime
            .remember_source_file_description(target.job, source)
            .await
    } else {
        transfer_runtime
            .remember_callback_reply(
                target.job,
                target.owner,
                target.user_hash,
                target.connect_options,
                Some((comment, file_desc.rating)),
            )
            .await
    }
}

/// OP_REQUESTPREVIEW: a preview request from the peer.
pub(super) fn handle_preview_request(
    transport: &Ed2kTransport,
    peer_addr: SocketAddr,
    payload: &[u8],
) -> Result<()> {
    let preview_request = decode_preview_request_payload(payload)?;
    dump_ed2k_tcp_download_meta(peer_addr, Some(transport.mode), "preview_request", || {
        format!(
            "file_hash={} trailing_len={}",
            preview_request.file_hash, preview_request.trailing_len
        )
    });
    Ok(())
}

/// OP_PREVIEWANSWER: a preview answer from the peer.
pub(super) fn handle_preview_answer(
    transport: &Ed2kTransport,
    peer_addr: SocketAddr,
    payload: &[u8],
) -> Result<()> {
    let preview_answer = decode_preview_answer_payload(payload)?;
    dump_ed2k_tcp_download_meta(peer_addr, Some(transport.mode), "preview_answer", || {
        format!(
            "file_hash={} frame_count={} frame_payload_bytes={} trailing_len={}",
            preview_answer.file_hash,
            preview_answer.frame_count,
            preview_answer.frame_payload_bytes,
            preview_answer.trailing_len
        )
    });
    Ok(())
}
