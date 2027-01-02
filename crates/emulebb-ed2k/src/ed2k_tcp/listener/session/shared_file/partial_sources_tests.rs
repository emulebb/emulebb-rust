//! Classic SX2 answers for a two-part download with only the first part shared.
use super::*;
use crate::ed2k_tcp::{
    OP_ANSWERSOURCES2, OP_EMULEPROT, OP_PACKEDPROT, decode_answer_sources2_payload,
    decode_peer_payload,
};
use emulebb_metadata::{
    DownloadDiscoverySource, JobToken, MetadataDownloadPeerDelta, MetadataPartialShare,
    MetadataStore, MetadataTransferRange, MetadataTransferSource,
};

const IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 17);
const FILE: Ed2kHash = Ed2kHash([0x72; 16]);
const REQUESTER: u16 = 6000;

fn user(port: u16) -> [u8; 16] {
    let mut hash = [0x42; 16];
    hash[..2].copy_from_slice(&port.to_le_bytes());
    hash
}

struct PartialFile {
    runtime: Ed2kTransferRuntime,
    store: MetadataStore,
    token: JobToken,
    shared: Ed2kSharedEntry,
}

impl PartialFile {
    async fn new() -> Self {
        let root = crate::paths::unique_test_dir("partial-sx2");
        let store = MetadataStore::in_memory().unwrap();
        let runtime =
            Ed2kTransferRuntime::load_or_create_with_metadata(&root, store.clone()).unwrap();
        let job = crate::ed2k_transfer::test_support::admit_download_job(
            &runtime,
            FILE,
            "Sample.bin".into(),
            ED2K_PART_SIZE + 1,
        );
        drop(runtime.ensure_job(&job).await.unwrap());
        let shared = Ed2kSharedEntry::from_partial_share(MetadataPartialShare {
            job_token: job.token,
            file_hash: FILE.to_string(),
            display_name: job.display_name,
            file_size: job.file_size,
            aich_root: None,
            upload_priority: "normal".into(),
            auto_upload_priority: false,
            comment: String::new(),
            rating: 0,
            ranges: vec![MetadataTransferRange {
                start: 0,
                end: ED2K_PART_SIZE,
            }],
        });
        Self {
            runtime,
            store,
            token: job.token,
            shared,
        }
    }

    fn remember(&self, port: u16, hash: Option<[u8; 16]>) {
        self.store
            .apply_download_peer_delta(
                self.token,
                &MetadataDownloadPeerDelta::DiscoveredSource {
                    source: MetadataTransferSource {
                        ip: IP.to_string(),
                        tcp_port: port,
                        user_hash: hash.map(hex::encode),
                        connect_options: Some(3),
                        file_comment: String::new(),
                        file_rating: 0,
                    },
                    route: Some(MetadataDownloadSourceRoute::DirectWithServer(
                        "203.0.113.9:4661".parse().unwrap(),
                    )),
                    discovery_source: Some(DownloadDiscoverySource::ServerTcp),
                },
            )
            .unwrap();
    }

    fn live(&self, port: u16, hash: Option<[u8; 16]>, options: Option<u8>, parts: &[bool]) {
        assert!(self.runtime.note_download_source_part_bitmap(
            self.token,
            SocketAddr::from((IP, port)),
            hash,
            options,
            parts.to_vec(),
        ));
    }

    async fn reply(&self, version: u8) -> Vec<SourceExchangePeer> {
        let requester = SourceExchangeRequester {
            peer_addr: SocketAddr::from((IP, 32100)),
            direct_endpoint: Some((IP, REQUESTER)),
            user_hash: Some(user(REQUESTER)),
        };
        let request = RequesterFileState {
            file_hash: FILE,
            part_status: Some(vec![true, false]),
            complete_source_count: 0,
            pending_observation: false,
            observation: None,
        };
        let peers = source_exchange_peers(
            &self.runtime,
            &FILE,
            &self.shared,
            version,
            requester,
            Some(&request),
        )
        .await
        .unwrap();
        let frame = encode_answer_sources2(&FILE, version, &peers).unwrap();
        assert_eq!(frame[5], OP_ANSWERSOURCES2);
        if peers.len() == MAX_SOURCE_EXCHANGE_ENTRIES {
            assert_eq!(frame[0], OP_PACKEDPROT);
        }
        let (protocol, payload) = decode_peer_payload(frame[0], frame[6..].to_vec()).unwrap();
        assert_eq!(protocol, OP_EMULEPROT);
        assert_eq!(payload[0], version);
        let (hash, decoded) = decode_answer_sources2_payload(&payload).unwrap();
        assert_eq!(hash, FILE);
        assert_eq!(decoded.len(), peers.len());
        assert!(
            decoded
                .iter()
                .all(|peer| peer.ip == IP.octets() && peer.low_client_id.is_none())
        );
        let ports = decoded
            .iter()
            .map(|peer| peer.tcp_port)
            .collect::<HashSet<_>>();
        assert_eq!(ports.len(), decoded.len());
        decoded
    }
}

#[tokio::test]
async fn partial_sx2_saturated_reply_keeps_useful_live_routes_in_both_orders() {
    for live_first in [false, true] {
        let file = PartialFile::new().await;
        let cap = u16::try_from(MAX_SOURCE_EXCHANGE_ENTRIES).unwrap();
        let live = || {
            file.live(4662, Some(user(4662)), Some(7), &[false, true]);
            file.live(4663, Some(user(4663)), Some(1), &[true, true]);
        };
        if live_first {
            live();
        }
        for index in 0..cap {
            let port = 1000 + if live_first { cap - 1 - index } else { index };
            file.remember(port, Some(user(port)));
        }
        // A duplicate after the first 501 eligible entries must not take
        // another slot or hide the live-only listener on the same public IP.
        file.remember(4663, Some(user(4663)));
        if !live_first {
            live();
        }
        let answer = file.reply(4).await;
        assert_eq!(answer.len(), MAX_SOURCE_EXCHANGE_ENTRIES);
        for (port, options) in [(4662, 7), (4663, 1)] {
            assert!(
                answer[..2].iter().any(|peer| peer.tcp_port == port
                    && peer.user_hash == Some(user(port))
                    && peer.connect_options == Some(options)),
                "missing useful listener {port}, live_first={live_first}"
            );
        }
        assert!(answer[2..].iter().all(|peer| peer.server_port == 4661));
    }
}

#[tokio::test]
async fn partial_sx2_live_identity_owns_the_route_across_classic_versions() {
    let file = PartialFile::new().await;
    for port in [4600, 4601, 4602] {
        file.remember(port, Some(user(port)));
    }
    // Port reuse, an anonymous live reporter, and an unambiguous refresh.
    file.live(4600, Some(user(4700)), None, &[false, true]);
    file.live(4601, None, None, &[false, true]);
    file.live(4602, Some(user(4602)), Some(7), &[false, true]);
    // A live peer without a bitmap and a recorded hint are still fallbacks.
    file.runtime.note_download_source_bytes(
        file.token,
        SocketAddr::from((IP, 4603)),
        Some(user(4603)),
        Some(1),
        1,
    );
    file.remember(4604, None);
    for version in 1..=4 {
        let answer = file.reply(version).await;
        let by_port = |port| answer.iter().find(|peer| peer.tcp_port == port);
        assert_eq!(answer.len(), if version == 1 { 5 } else { 3 });
        let replaced = by_port(4600).unwrap();
        assert_eq!(replaced.user_hash, (version >= 2).then_some(user(4700)));
        assert_eq!((replaced.server_ip, replaced.server_port), (0, 0));
        assert_eq!(replaced.connect_options, (version == 4).then_some(0));
        assert_eq!(by_port(4601).is_some(), version == 1);
        if let Some(anonymous) = by_port(4601) {
            assert_eq!((anonymous.server_ip, anonymous.server_port), (0, 0));
        }
        let refreshed = by_port(4602).unwrap();
        assert_eq!(refreshed.server_port, 4661);
        assert_eq!(refreshed.connect_options, (version == 4).then_some(7));
        assert!(by_port(4603).is_some());
        assert_eq!(by_port(4604).is_some(), version == 1);
    }
}

#[tokio::test]
async fn partial_sx2_rejected_live_routes_cannot_return_as_saved_hints() {
    let file = PartialFile::new().await;
    for port in 1000..1550 {
        file.remember(port, Some(user(port)));
        file.live(port, Some(user(port)), Some(1), &[true, false]);
    }
    for port in [REQUESTER, 6001, 6002, 6003, 6004] {
        file.remember(port, Some(user(port)));
    }
    file.live(6001, Some(user(REQUESTER)), Some(1), &[false, true]);
    file.live(6002, Some(user(7002)), Some(1), &[false, true]);
    file.runtime.ban_client(None, Some(user(7002)));
    file.live(6003, Some(user(6003)), Some(1), &[true]);
    file.live(6004, Some(user(6004)), Some(1), &[false, false]);
    file.remember(6005, Some(user(6005)));
    let answer = file.reply(4).await;
    assert_eq!(answer.len(), 1);
    assert_eq!(answer[0].tcp_port, 6005);
}

#[tokio::test]
async fn partial_sx2_known_useful_parts_outrank_a_full_set_of_unknown_bitmaps() {
    let file = PartialFile::new().await;
    for port in 2000..2550 {
        file.runtime.note_download_source_bytes(
            file.token,
            SocketAddr::from((IP, port)),
            Some(user(port)),
            Some(1),
            1,
        );
    }
    let mut marker = [0; 16];
    marker[5] = 14;
    marker[14] = 111;
    file.live(4661, Some(marker), Some(1), &[false, true]);
    file.live(4662, Some(user(4662)), Some(7), &[false, true]);
    let answer = file.reply(4).await;
    assert_eq!(answer.len(), MAX_SOURCE_EXCHANGE_ENTRIES);
    assert_eq!(answer[0].tcp_port, 4662);
    assert_eq!(answer[0].connect_options, Some(7));
    assert!(
        answer[1..]
            .iter()
            .all(|peer| (2000..2550).contains(&peer.tcp_port))
    );
}

#[tokio::test]
async fn partial_sx2_retains_same_identity_options_beyond_the_full_page() {
    let file = PartialFile::new().await;
    for port in 1000..1513 {
        file.remember(port, Some(user(port)));
    }
    file.remember(4662, Some(user(4662)));
    file.live(4662, Some(user(4662)), None, &[false, true]);
    let answer = file.reply(4).await;
    assert_eq!(answer.len(), MAX_SOURCE_EXCHANGE_ENTRIES);
    assert_eq!(answer[0].tcp_port, 4662);
    assert_eq!(answer[0].connect_options, Some(3));
    assert_eq!(answer[0].server_port, 4661);
}
