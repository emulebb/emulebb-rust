use super::codec::encode_port_test_result;
use super::dump;
use super::identity::generate_stock_ed2k_ident_keypair;
use super::{
    CT_EMULE_BUDDYIP, CT_EMULE_BUDDYUDP, CT_EMULE_MISCOPTIONS1, CT_EMULE_MISCOPTIONS2,
    CT_EMULE_UDPPORTS, CT_EMULE_VERSION, CT_NAME, CT_VERSION, DownloadSessionOptions,
    DownloadWindowLimits, ED2K_EMBLOCK_SIZE, ED2K_SECURE_IDENT_KEY_AND_SIGNATURE_NEEDED,
    ED2K_SOURCE_EXCHANGE2_VERSION, EDONKEY_VERSION, EMULE_ADVERTISED_KAD_VERSION,
    EMULE_CRYPT_REQUESTS, EMULE_CRYPT_SUPPORTS, EMULE_ENCRYPTION_METHOD_OBFUSCATION,
    EMULE_INFO_FEATURES, EMULE_PROTOCOL_VERSION, EMULE_SECURE_IDENT_VERSION,
    EMULE_TCP_CRYPT_MAGIC_REQUESTER, EMULE_TCP_CRYPT_MAGIC_SERVER, EMULE_TCP_CRYPT_MAGIC_SYNC,
    EMULE_VERSION_SHORT, ET_COMMENTS, ET_FEATURES, ET_SOURCEEXCHANGE, Ed2kAichHashset,
    Ed2kCallbackSessionHandle, Ed2kCallbackSessionOrigin, Ed2kCallbackSessionRequest,
    Ed2kConnectionContext, Ed2kEstablishedPeerContext, Ed2kFileIdentifier,
    Ed2kHashsetRequestOptions, Ed2kHelloIdentity, Ed2kPeerConnectMode, Ed2kPeerDownloadFile,
    Ed2kPeerDownloadOptions, Ed2kPeerDownloadOutcome, Ed2kPeerFileDownloadOutcome,
    Ed2kPeerSecureIdentState, Ed2kSecureIdent, Ed2kSessionSource, Ed2kTransport, Ed2kTransportMode,
    EmuleTcpPacket, FirewallCheckUdpRequest, HelloBuddySnapshot, KadHelloIdentityState,
    OP_ACCEPTUPLOADREQ, OP_AICHANSWER, OP_AICHFILEHASHANS, OP_AICHFILEHASHREQ, OP_AICHREQUEST,
    OP_ANSWERSOURCES, OP_ANSWERSOURCES2, OP_ASKSHAREDDENIEDANS, OP_ASKSHAREDDIRS,
    OP_ASKSHAREDFILES, OP_ASKSHAREDFILESANSWER, OP_ASKSHAREDFILESDIR, OP_BUDDYPING, OP_BUDDYPONG,
    OP_CALLBACK, OP_CANCELTRANSFER, OP_CHANGE_CLIENT_ID, OP_CHANGE_SLOT, OP_CHATCAPTCHAREQ,
    OP_CHATCAPTCHARES, OP_COMPRESSEDPART, OP_COMPRESSEDPART_I64, OP_EDONKEYPROT, OP_EMULEINFO,
    OP_EMULEINFOANSWER, OP_EMULEPROT, OP_END_OF_DOWNLOAD, OP_FILEDESC, OP_FILEREQANSNOFIL,
    OP_FILESTATUS, OP_FWCHECKUDPREQ, OP_HASHSETANSWER2, OP_HASHSETREQUEST2, OP_HELLO,
    OP_HELLOANSWER, OP_KAD_FWTCPCHECK_ACK, OP_MESSAGE, OP_MULTIPACKET, OP_MULTIPACKET_EXT,
    OP_MULTIPACKET_EXT2, OP_MULTIPACKETANSWER, OP_MULTIPACKETANSWER_EXT2, OP_OUTOFPARTREQS,
    OP_PACKEDPROT, OP_PEERCACHE_ACK, OP_PEERCACHE_ANSWER, OP_PEERCACHE_QUERY, OP_PORTTEST,
    OP_PREVIEWANSWER, OP_PUBLICIP_ANSWER, OP_PUBLICIP_REQ, OP_PUBLICKEY, OP_QUEUERANK,
    OP_QUEUERANKING, OP_REASKCALLBACKTCP, OP_REQFILENAMEANSWER, OP_REQUESTFILENAME,
    OP_REQUESTPARTS, OP_REQUESTPARTS_I64, OP_REQUESTPREVIEW, OP_REQUESTSOURCES, OP_REQUESTSOURCES2,
    OP_SECIDENTSTATE, OP_SENDINGPART, OP_SENDINGPART_I64, OP_SETREQFILEID, OP_SIGNATURE,
    OP_STARTUPLOADREQ, PeerSourceExchangeRequest, PendingCompressedPart, SourceExchangePeer,
    TAGTYPE_STRING, TAGTYPE_UINT32, begin_secure_ident_probe, build_hello_responses,
    build_upload_part_packets, decode_aich_file_hash_answer, decode_aich_recovery_answer_payload,
    decode_aich_recovery_request_payload, decode_answer_sources_payload,
    decode_chat_captcha_request_payload, decode_chat_captcha_result_payload,
    decode_client_id_change_payload, decode_client_message_payload,
    decode_compressed_part_fragment, decode_edonkey_queue_rank_payload, decode_emule_info_profile,
    decode_emule_queue_ranking_payload, decode_exact_file_hash_payload,
    decode_file_description_payload, decode_file_hash_payload, decode_file_status_payload,
    decode_hashset_answer, decode_hashset_answer2, decode_hashset_request2,
    decode_hello_answer_profile, decode_hello_profile, decode_incoming_obfuscation_header,
    decode_kad_callback_payload, decode_optional_file_hash_payload, decode_peer_payload,
    decode_preview_answer_payload, decode_preview_request_payload, decode_public_ip_answer_payload,
    decode_public_key_payload, decode_reask_callback_tcp_payload, decode_request_filename_answer,
    decode_request_filename_ext_info, decode_request_parts_payload, decode_request_sources_payload,
    decode_secident_state, decode_sending_part_payload, decode_shared_dirs_answer_payload,
    decode_shared_files_answer_payload, decode_shared_files_dir_answer_payload,
    decode_shared_files_dir_request_payload, decode_signature_payload, derive_obfuscation_key,
    download_file_from_peer, download_files_from_peer, drive_download_session,
    ed2k_callback_session_channel, emule_connect_options, emule_misc_options1, emule_misc_options2,
    emule_version_tag, encode_accept_upload_req, encode_aich_file_hash_answer,
    encode_aich_file_hash_request, encode_aich_recovery_failure_answer,
    encode_aich_recovery_request, encode_answer_sources, encode_answer_sources2,
    encode_compressed_part_fragment, encode_empty_shared_files_answer, encode_emule_info_answer,
    encode_emule_info_request, encode_file_req_ans_nofil, encode_hashset_answer2,
    encode_hashset_request2, encode_hello_answer, encode_hello_request,
    encode_incoming_obfuscation_response, encode_multipacket_answer,
    encode_multipacket_ext2_request, encode_multipacket_request, encode_packed_packet,
    encode_packet, encode_port_test_answer, encode_public_ip_answer, encode_queue_ranking,
    encode_request_filename, encode_request_filename_answer, encode_request_parts_batch,
    encode_request_sources2, encode_request_sources2_subpayload, encode_secident_state,
    encode_sending_part, encode_shared_browse_denied_answer, encode_start_upload_req,
    enrich_hello_identity, handle_connection, inflate_compressed_part_fragment, is_mule_hello,
    next_download_read_timeout, request_udp_firewall_check, select_download_window_limits,
    set_hello_buddy_snapshot, validate_file_status_part_count,
};
use crate::{
    ed2k_server::{Ed2kFoundSource, Ed2kServerState},
    ed2k_transfer::{
        ED2K_PART_SIZE, Ed2kCallbackDispatchOutcome, Ed2kCallbackDownload,
        Ed2kCallbackHelloIdentity, Ed2kCallbackReservation, Ed2kCallbackTicketRequest,
        Ed2kResumeManifest, Ed2kSourceHint, Ed2kTransferRuntime, Ed2kUploadQueueConfig,
    },
    kad_firewall::KadFirewallState,
    paths::unique_test_dir,
};
use emulebb_kad_dht::{DhtConfig, DhtNode};
use emulebb_kad_proto::{Ed2kHash, FirewallUdp, KadPacket, NodeId};
use flate2::Decompress;
use hex::decode;
use md4::{Digest, Md4};
use rsa::{
    PublicKey,
    pkcs1v15::{Signature, VerifyingKey},
    pkcs8::EncodePublicKey,
    signature::Verifier,
};
use sha1::Sha1;
use std::collections::VecDeque;
use std::io::{self, Write as _};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, RwLock},
};

async fn read_firewall_udp_reply(socket: &tokio::net::UdpSocket) -> FirewallUdp {
    let mut datagram = [0; 64];
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut datagram))
        .await
        .expect("missing Kad UDP firewall reply")
        .unwrap();
    match KadPacket::decode(&datagram[..len]).unwrap() {
        KadPacket::FirewallUdp(reply) => reply,
        other => panic!("unexpected Kad reply: {other:?}"),
    }
}

fn peer_signature_payload() -> Vec<u8> {
    let mut payload = vec![0xAA; 49];
    payload[0] = 48;
    payload
}

macro_rules! download_file_from_peer_test {
    (
            $bind_ip:expr,
            $peer:expr,
            $hello_identity:expr,
            $secure_ident:expr,
            $transfer_runtime:expr,
            $display_name:expr,
            $file_size:expr,
            $timeout:expr,
            established_context: $established_context:expr $(,)?
        ) => {
        async {
        let peer = $peer;
        let runtime = $transfer_runtime;
            let display_name: String = $display_name;
            let file_size: u64 = $file_size;
        let job = crate::ed2k_transfer::test_support::admit_download_job(
            runtime, peer.file_hash, display_name.clone(), file_size,
        );
            download_file_from_peer(Ed2kPeerDownloadOptions {
            hello_udp_reachability: None,
            job_token: job.token,
            egress_route: crate::networking::EgressRoute::StrictInterface,
            bind_ip: $bind_ip,
            peer,
            hello_identity: $hello_identity,
            secure_ident: $secure_ident,
            transfer_runtime: runtime,
            display_name,
            file_size,
            current_source_count: 0,
            timeout: $timeout,
            upload_context: None,
            established_context: $established_context,
            reask_register: None,
            }).await
        }
    };
    (
            $bind_ip:expr,
            $peer:expr,
            $hello_identity:expr,
            $secure_ident:expr,
            $transfer_runtime:expr,
            $display_name:expr,
            $file_size:expr,
            $timeout:expr $(,)?
        ) => {
        download_file_from_peer_test!(
            $bind_ip,
            $peer,
            $hello_identity,
            $secure_ident,
            $transfer_runtime,
            $display_name,
            $file_size,
            $timeout,
            established_context: None,
        )
    };
}

macro_rules! handle_connection_test {
    (
            $stream:expr,
            $peer_addr:expr,
            $dht:expr,
            $server_state:expr,
            $kad_firewall:expr,
            $secure_ident:expr,
            $transfer_runtime:expr,
            $hello_identity:expr $(, $buddy_registry:expr)? $(,)?
        ) => {
        super::handle_connection(
            super::Ed2kSessionSource::Inbound($stream, tokio::time::Instant::now()),
            $peer_addr,
            super::Ed2kConnectionContext {
                cancel: &tokio_util::sync::CancellationToken::new(),
                dht: $dht,
                server_state: $server_state,
                kad_firewall: $kad_firewall,
                secure_ident: $secure_ident,
                transfer_runtime: $transfer_runtime,
                hello_identity: $hello_identity,
                reachability: &crate::reachability::ReachabilityRuntimeAuthority::new().reader(),
                buddy_registry: handle_connection_test!(@registry $($buddy_registry)?),
                port_test_registry: &crate::PortTestRegistry::new(),
                callback_sessions: callback_session_handle_for_test(),
            },
        )
    };
    (@registry $registry:expr) => { $registry };
    (@registry) => { &crate::buddy_socket::BuddySocketRegistry::new() };
}

fn callback_session_handle_for_test() -> Ed2kCallbackSessionHandle {
    let (handle, _inbox) = ed2k_callback_session_channel();
    handle
}

fn assert_startup_multipacket_ext2(
    protocol: u8,
    opcode: u8,
    payload: &[u8],
    file_hash: &Ed2kHash,
    file_size: u64,
    expect_set_req_file_id: bool,
) {
    assert_startup_multipacket_ext2_with_source_exchange(
        protocol,
        opcode,
        payload,
        file_hash,
        file_size,
        expect_set_req_file_id,
        true,
    );
}

fn assert_startup_multipacket_ext2_with_source_exchange(
    protocol: u8,
    opcode: u8,
    payload: &[u8],
    file_hash: &Ed2kHash,
    file_size: u64,
    expect_set_req_file_id: bool,
    expect_request_sources2: bool,
) {
    assert_eq!(protocol, OP_EMULEPROT);
    assert_eq!(opcode, super::OP_MULTIPACKET_EXT2);
    let (identifier, mut remaining) = super::Ed2kFileIdentifier::decode(payload).unwrap();
    assert_eq!(identifier.file_hash, *file_hash);
    assert_eq!(
        identifier.file_size,
        Some(file_size).filter(|size| *size != 0)
    );

    let mut saw_request_filename = false;
    let mut saw_request_sources2 = false;
    let mut saw_set_req_file_id = false;
    while let Some((&sub_opcode, rest)) = remaining.split_first() {
        remaining = rest;
        match sub_opcode {
            super::OP_REQUESTFILENAME => {
                remaining =
                    super::codec::decode_multipacket_filename_ext_info(remaining, file_size, 2)
                        .unwrap()
                        .1;
                saw_request_filename = true;
            }
            super::OP_SETREQFILEID => {
                saw_set_req_file_id = true;
            }
            super::OP_REQUESTSOURCES2 => {
                assert!(remaining.len() >= 3, "short OP_REQUESTSOURCES2 sub-payload");
                assert_eq!(
                    &remaining[..3],
                    &super::encode_request_sources2_subpayload()
                );
                remaining = &remaining[3..];
                saw_request_sources2 = true;
            }
            unexpected => panic!("unexpected startup sub-op 0x{unexpected:02X}"),
        }
    }

    assert!(saw_request_filename);
    assert_eq!(saw_request_sources2, expect_request_sources2);
    assert_eq!(saw_set_req_file_id, expect_set_req_file_id);
}

fn encode_startup_multipacket_ext2_answer_with_identifier(
    file_identifier: &super::Ed2kFileIdentifier,
    file_name: &str,
    include_file_status: bool,
) -> Vec<u8> {
    // The startup/answer fixtures cover complete-file shares, so a requested
    // status maps to the master "complete" body (`WriteUInt16(0)`).
    let status_body = include_file_status.then(|| 0u16.to_le_bytes().to_vec());
    super::encode_multipacket_ext2_answer(
        file_identifier,
        file_name,
        crate::ed2k_string::Ed2kStringEncoding::Utf8,
        true,
        status_body.as_deref(),
    )
    .unwrap()
}

fn encode_startup_multipacket_ext2_answer(
    file_hash: &Ed2kHash,
    file_size: u64,
    file_name: &str,
    include_file_status: bool,
) -> Vec<u8> {
    encode_startup_multipacket_ext2_answer_with_identifier(
        &super::Ed2kFileIdentifier {
            file_hash: *file_hash,
            file_size: Some(file_size).filter(|size| *size != 0),
            aich_root: None,
        },
        file_name,
        include_file_status,
    )
}

mod common;
mod download;
mod download_fixture;
mod hashset_peer;
mod listener;
mod listener_fixture;
const FILENAME_EXTENSION_V2: super::codec::FilenameRequestExtension =
    super::codec::FilenameRequestExtension {
        version: 2,
        complete_source_count: 0,
    };
mod protocol;

use common::*;
use download_fixture::*;
use hashset_peer::*;
use listener_fixture::*;
