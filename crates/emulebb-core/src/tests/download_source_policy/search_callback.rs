//! Feed a real OP_SEARCHRESULT into admission and hold rediscovery until
//! the owner's TCP callback has already brought back the peer.

use super::*;
use crate::{
    download_callback::{CallbackCandidate, CallbackDownloadTarget},
    download_preparation::DownloadPreparation,
    ed2k_source_batch::DownloadSourceTarget,
};
use tokio::net::TcpStream;

const LOW_ID: u32 = 77;
const PORT: u16 = 4662;
const SIZE: u32 = 1024;
const HASH: Ed2kHash = Ed2kHash([0x51; 16]);

struct SearchFixture {
    core: EmulebbCore,
    stream: TcpStream,
    requester: SocketAddr,
    search_id: String,
    result_id: String,
}

impl SearchFixture {
    async fn run() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server = listener.local_addr().unwrap();
        let (core, requester) = server_callback::requester_core("search-low-id", &[server]).await;
        let mut stream = server_callback::connect(&core, &listener).await;
        // Keep the actual server, listener and source supervisor. Drive only
        // the preparation clock ourselves so discovery cannot win the race.
        let drained = core
            .ed2k_download_tasks
            .stop_and_drain(async { Ok(0) })
            .await;
        assert_eq!(drained.forced_task_count, 0);
        drained.checkpoint.unwrap();
        core.ed2k_download_tasks.start();

        let search = core
            .create_search(SearchCreate {
                query: "sample callback".into(),
                method: "server".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        while read_sx2_fixture_frame(&mut stream).await.1 != 0x16 {}
        let mut payload = 1_u32.to_le_bytes().to_vec();
        payload.extend_from_slice(&HASH.0);
        payload.extend_from_slice(&LOW_ID.to_le_bytes());
        payload.extend_from_slice(&PORT.to_le_bytes());
        payload.extend_from_slice(&3_u32.to_le_bytes());
        let name = b"Sample Callback.bin";
        payload.extend_from_slice(&[0x82, 0x01]);
        payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
        payload.extend_from_slice(name);
        for (tag, value) in [(0x02, SIZE), (0x15, 1)] {
            payload.extend_from_slice(&[0x83, tag]);
            payload.extend_from_slice(&value.to_le_bytes());
        }
        payload.push(0);
        write_sx2_fixture_frame(&mut stream, 0xE3, 0x33, &payload).await;
        let id = search.id.parse().unwrap();
        while core
            .metadata_store
            .search_header(id)
            .unwrap()
            .unwrap()
            .data
            .status
            != "completed"
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let results = core
            .metadata_store
            .search_result_headers_page(id, 0, 1)
            .unwrap()
            .unwrap();
        assert_eq!(results.items.len(), 1);
        Self {
            core,
            stream,
            requester,
            search_id: search.id,
            result_id: results.items[0].claim_id.to_string(),
        }
    }

    async fn admit(&self) -> emulebb_metadata::JobToken {
        let (created, reply) = self
            .core
            .download_search_result(
                &self.search_id,
                &self.result_id,
                SearchResultDownloadCreate::default(),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(created);
        let job = self
            .core
            .ed2k_transfers
            .download_job(reply.id)
            .await
            .unwrap()
            .unwrap();
        assert!(job.storage.is_none());
        let token = job.token;
        drop(job);
        assert!(
            self.core
                .ed2k_transfers
                .download_source_endpoints_after(token, 0, 1)
                .await
                .unwrap()
                .is_empty()
        );
        token
    }
}

#[tokio::test]
async fn search_callback_requires_the_original_reachable_login() {
    tokio::time::timeout(Duration::from_secs(20), async {
        for reconnected in [false, true] {
            let fixture = SearchFixture::run().await;
            let core = &fixture.core;
            let state = Arc::clone(
                &core
                    .ed2k_runtime
                    .lock()
                    .await
                    .as_ref()
                    .unwrap()
                    .server_state,
            );
            let (id, generation) = {
                let mut state = state.write().await;
                let original = (state.client_id, state.session_generation);
                if reconnected {
                    state.session_generation += 1;
                } else {
                    state.client_id = Some(23);
                }
                original
            };
            let token = fixture.admit().await;
            assert!(
                core.download_attempts
                    .search_callbacks
                    .take(token)
                    .is_none()
            );
            {
                let mut state = state.write().await;
                state.client_id = id;
                state.session_generation = generation;
            }
            core.disconnect_ed2k().await.unwrap();
        }
    })
    .await
    .expect("negative LowID search controls");
}

#[tokio::test]
async fn search_callback_precedes_getsources_and_rediscovery_keeps_the_cooldown() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let fixture = SearchFixture::run().await;
        let token = fixture.admit().await;
        let SearchFixture {
            core,
            mut stream,
            requester,
            search_id,
            result_id,
        } = fixture;
        let server = stream.local_addr().unwrap();
        let guard = core.download_attempts.try_prepare(token, HASH).unwrap();
        let cancel = CancellationToken::new();
        let target = CallbackDownloadTarget {
            token,
            hash: HASH,
            name: "Sample Callback.bin".into(),
            size_bytes: u64::from(SIZE),
            preparation_id: None,
        };
        let (handle, _, flags, generation) = core.connected_ed2k_search_session().await.unwrap();
        let network = core.admitted_ed2k_network().unwrap();
        let config = core.effective_ed2k_config(&network.ed2k).await;
        let stale = Ed2kFoundSource {
            client_id: LOW_ID,
            low_id: true,
            source_server: Some(server),
            ..direct_test_source(HASH, Ipv4Addr::from(LOW_ID.to_le_bytes()), PORT)
        };
        assert!(
            !core
                .send_ed2k_server_callback(
                    &network,
                    &target,
                    CallbackCandidate {
                        source: &stale,
                        required_login: Some(generation + 1)
                    },
                    Duration::from_secs(5),
                    &cancel,
                    &config,
                )
                .await
        );
        assert!(
            core.state
                .lock()
                .await
                .ed2k_server_callback_last_sent
                .is_empty()
        );
        let script = async {
            loop {
                let (protocol, opcode, payload) = read_sx2_fixture_frame(&mut stream).await;
                assert!(
                    !matches!(opcode, 0x19 | 0x23),
                    "GETSOURCES preceded the search hint"
                );
                if opcode == 0x1C {
                    assert_eq!(protocol, 0xE3);
                    assert_eq!(payload, LOW_ID.to_le_bytes());
                    break;
                }
            }
            server_callback::return_peer(requester, server, LOW_ID, [0x77; 16], PORT, HASH).await
        };
        let (result, peer) = tokio::join!(
            core.prepare_download_sources(&guard, &cancel, false),
            script
        );
        let DownloadPreparation::Callback(prepared) = result.unwrap() else {
            panic!("the search publisher never reached the callback scheduler");
        };
        assert_eq!(prepared.user_hash, [0x77; 16]);
        prepared.cancel_and_settle().await;
        drop(peer);
        let (created, duplicate) = core
            .download_search_result(
                &search_id,
                &result_id,
                SearchResultDownloadCreate::default(),
            )
            .await
            .unwrap()
            .unwrap();
        assert!(!created);
        assert_eq!(duplicate.id, token.job_id);
        drop(duplicate);
        assert!(
            core.download_attempts
                .search_callbacks
                .take(token)
                .is_none()
        );
        let query = DownloadSourceTarget {
            token,
            hash: HASH.to_string(),
            size_bytes: u64::from(SIZE),
        };
        let answer = async {
            loop {
                let (_, opcode, payload) = read_sx2_fixture_frame(&mut stream).await;
                assert_ne!(opcode, 0x1C, "a duplicate callback was sent");
                if matches!(opcode, 0x19 | 0x23) {
                    assert_eq!(&payload[..16], &HASH.0);
                    break;
                }
            }
            let mut payload = HASH.0.to_vec();
            payload.push(1);
            payload.extend_from_slice(&LOW_ID.to_le_bytes());
            payload.extend_from_slice(&PORT.to_le_bytes());
            write_sx2_fixture_frame(&mut stream, 0xE3, 0x42, &payload).await;
        };
        let (sources, ()) = tokio::join!(
            core.connected_source_results(
                handle.source_batch(generation),
                flags,
                &query,
                HASH,
                Duration::from_secs(5),
                &cancel,
            ),
            answer,
        );
        let sources = sources.expect("source reply for the current job");
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].identity_key(), stale.identity_key());
        assert!(
            !core
                .send_ed2k_server_callback(
                    &network,
                    &target,
                    &sources[0],
                    Duration::from_secs(5),
                    &cancel,
                    &config,
                )
                .await
        );
        assert_eq!(
            core.state.lock().await.ed2k_server_callback_last_sent.len(),
            1
        );
        drop(guard);
        core.disconnect_ed2k().await.unwrap();
    })
    .await
    .expect("search callback and subsequent connected GETSOURCES");
}
