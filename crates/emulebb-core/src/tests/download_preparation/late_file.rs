//! A late link must go through ordinary admission even when its only peer is busy.
use super::super::download_source_policy::{
    read_sx2_fixture_frame as read_frame, write_sx2_fixture_frame as send,
};
use super::*;
use emulebb_metadata::{DownloadIntent, JobId};
use tokio::{io::AsyncReadExt, net::TcpStream};

const ED2K: u8 = 0xe3;
const REQUESTER: [u8; 16] = [0x71; 16];
const PEER: [u8; 16] = [0x72; 16];

async fn expect(peer: &mut TcpStream, opcode: u8) -> Vec<u8> {
    let (protocol, actual, body) = read_frame(peer).await;
    assert_eq!((protocol, actual), (ED2K, opcode));
    body
}

struct Sample {
    name: &'static str,
    bytes: &'static [u8],
    hash: Ed2kHash,
}

impl Sample {
    fn new(name: &'static str, bytes: &'static [u8]) -> Self {
        Self {
            name,
            bytes,
            hash: Ed2kHash::from_bytes(Md4::digest(bytes).into()),
        }
    }

    async fn enqueue(&self, core: &EmulebbCore, endpoint: SocketAddr) -> Result<JobId> {
        let (created, job) = core
            .create_download(DownloadCreate {
                source: DownloadCreateSource::Ed2kLink {
                    link: format!(
                        "ed2k://|file|{}|{}|{}|sources,{endpoint}|/",
                        self.name,
                        self.bytes.len(),
                        self.hash,
                    ),
                },
                intent: DownloadIntent::Started,
                category: None,
                redownload: false,
            })
            .await?;
        assert!(created);
        Ok(job.id)
    }

    async fn negotiate(&self, peer: &mut TcpStream) {
        assert_eq!(expect(peer, 0x58).await, self.hash.0); // OP_REQUESTFILENAME
        let mut name = self.hash.0.to_vec();
        name.extend((self.name.len() as u16).to_le_bytes());
        name.extend(self.name.as_bytes());
        send(peer, ED2K, 0x59, &name).await; // OP_REQFILENAMEANSWER

        assert_eq!(expect(peer, 0x54).await, self.hash.0); // OP_STARTUPLOADREQ
        send(peer, ED2K, 0x55, &[]).await; // OP_ACCEPTUPLOADREQ
        // OP_REQUESTPARTS has three starts followed by three exclusive ends.
        let mut request = self.hash.0.to_vec();
        request.extend([0; 12]);
        request.extend((self.bytes.len() as u32).to_le_bytes());
        request.extend([0; 8]);
        assert_eq!(expect(peer, 0x47).await, request);
    }

    async fn send_part(&self, peer: &mut TcpStream) {
        let mut part = self.hash.0.to_vec();
        part.extend(0_u32.to_le_bytes());
        part.extend((self.bytes.len() as u32).to_le_bytes());
        part.extend(self.bytes);
        send(peer, ED2K, 0x46, &part).await; // OP_SENDINGPART
    }
}

/// Keep the positive exchange independent of host I/O latency. A live
/// blocking task prevents Tokio from jumping to the next timer while the
/// socket or SQLite is pending. Its real-time limit also covers a lost wake.
async fn finish_first_file(file: &Sample, peer: &mut TcpStream) -> Result<usize> {
    struct Resume;
    impl Drop for Resume {
        fn drop(&mut self) {
            tokio::time::resume();
        }
    }

    let (release, wait) = std::sync::mpsc::channel::<()>();
    let mut watchdog =
        tokio::task::spawn_blocking(move || wait.recv_timeout(Duration::from_secs(15)));
    tokio::time::pause();
    let _resume = Resume;
    let received = tokio::select! {
        result = async {
            file.send_part(peer).await;
            peer.peek(&mut [0]).await
        } => result?,
        _ = &mut watchdog => anyhow::bail!("late file admission stalled with the scheduler clock held"),
    };
    drop(release);
    let _ = watchdog.await?;
    Ok(received)
}

#[tokio::test]
async fn scheduler_reuses_one_greeting_for_a_late_explicit_link() {
    // This current-thread runtime includes the scheduler and the dispatcher.
    // Capture only their decision points in libtest's failure output.
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter("emulebb_core::direct_file_selector=trace,emulebb_ed2k::ed2k_tcp::download::startup::connected=trace")
        .with_test_writer()
        .without_time()
        .with_ansi(false)
        .finish();
    let _trace = tracing::subscriber::set_default(subscriber);
    let root = unique_runtime_dir("late-link");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let (core, _) = local_preparation_core(&root, REQUESTER, Some(2));
    assert_eq!(core.incoming_dir(), root.join("incoming"));
    let result = tokio::time::timeout(Duration::from_secs(45), exercise(&core, &listener)).await;
    core.disconnect_ed2k().await.unwrap();
    core.drain_persistence().await.unwrap();
    assert!(core.ed2k_download_tasks.is_empty());
    assert_eq!(core.download_attempts.admission_counts().1, 0);
    assert_eq!(
        core.ed2k_transfers.download_resource_snapshot().connections,
        0
    );
    result
        .expect("late link exchange or publication stalled")
        .unwrap();
    drop(core);
    std::fs::remove_dir_all(root).unwrap();
}

async fn exercise(core: &EmulebbCore, listener: &TcpListener) -> Result<()> {
    let first = Sample::new("one.bin", &[0x5a; 4096]);
    let second = Sample::new("two.bin", &[0x6b; 2048]);
    let endpoint = listener.local_addr()?;
    let key = (Ipv4Addr::LOCALHOST, endpoint.port());
    let a = first.enqueue(core, endpoint).await?;
    core.connect_ed2k().await?;
    let (mut peer, _) = listener.accept().await?;
    let session = async {
        let hello = expect(&mut peer, 0x01).await; // OP_HELLO
        assert_eq!(&hello[1..17], &REQUESTER);
        let mut answer = PEER.to_vec();
        answer.extend(Ipv4Addr::LOCALHOST.octets());
        answer.extend(endpoint.port().to_le_bytes());
        answer.extend([0; 10]); // No extension tags or server endpoint.
        send(&mut peer, ED2K, 0x4c, &answer).await; // OP_HELLOANSWER

        first.negotiate(&mut peer).await;
        let b = second.enqueue(core, endpoint).await?;
        let queued = core.ed2k_transfers.download_job(b).await?.unwrap().token;
        // Hold A's block until the only other job has finished its source
        // scan. The registry hint precedes the end of preparation. The
        // paused-clock attempt tests force the overlapping case separately.
        let observed = async {
            loop {
                let state = core.state.lock().await;
                assert_eq!(state.active_download_peer_endpoints[&key].job_id, a);
                let registry = &state.download_source_registry;
                let waiting = registry
                    .sole_candidate_source_by_endpoint(key, Some(PEER), first.hash)
                    .and_then(|source| registry.source_lease_id(&source, first.hash))
                    .and_then(|lease| registry.waiting_job(key, lease));
                if waiting == Some((queued, second.hash))
                    && core.download_attempts.resource_stats().preparing == 0
                    && registry
                        .sole_candidate_source_by_endpoint(key, Some(PEER), second.hash)
                        .is_some()
                {
                    break;
                }
                drop(state);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(15), observed)
            .await
            .context("scheduler did not observe B on A's busy endpoint")?;

        let started = std::time::Instant::now();
        if finish_first_file(&first, &mut peer).await? == 0 {
            let stats = core.download_attempts.resource_stats();
            anyhow::bail!(
                "scheduler closed the socket before requesting file B after {:?} (active={}, preparing={}, target={})",
                started.elapsed(),
                stats.active,
                stats.preparing,
                stats.target
            );
        }
        assert!(expect(&mut peer, 0x56).await.is_empty()); // OP_CANCELTRANSFER
        second.negotiate(&mut peer).await;
        second.send_part(&mut peer).await;
        assert_eq!(peer.read(&mut [0]).await?, 0, "unexpected trailing packet");

        for (id, file) in [(a, first), (b, second)] {
            let hash = file.hash.to_string();
            assert_ready_job_published(core, id, &hash).await;
            let job = core.ed2k_transfers.download_job(id).await?.unwrap();
            assert_eq!(job.file_hash, hash);
            assert!(job.payload_verified);
            drop(job);
            let share = core.share(&hash).await.unwrap();
            assert_eq!(std::fs::read(&share.path)?, file.bytes);
        }
        let state = core.state.lock().await;
        assert!(state.active_download_peer_endpoints.is_empty());
        assert_eq!(state.download_source_registry.leased_peer_count(), 0);
        Ok(())
    };
    // The ordered frames exclude a second HELLO on this socket. Also reject
    // a parallel dial or reconnect through publication of both jobs.
    tokio::select! {
        biased;
        _ = listener.accept() => anyhow::bail!("the late link opened a second connection"),
        result = session => result,
    }
}
