use super::{Duration, Ed2kFoundSource, Ipv4Addr, kad_source};
use crate::ed2k_sources::{KadSourceLookup, collect_source_walk, settle_source_dispatch};
use crate::{ED2K_DOWNLOAD_KAD_SOURCE_CAP, EmulebbCore, FileIndex};
use emulebb_kad_dht::traversal::Phase2DispatchStats;
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;

#[tokio::test(start_paused = true)]
async fn first_reply_never_shortens_an_unfinished_source_walk() {
    let core = EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap();
    let mut network = crate::tests::test_network_config_with_store(
        &crate::unique_runtime_dir("source-walk"),
        Default::default(),
        Default::default(),
    );
    network.ip_filter = emulebb_ed2k::ipfilter::IpFilter::parse("192.0.2.1 - 192.0.2.1", 127);
    let filtered = Ipv4Addr::new(192, 0, 2, 1);
    let banned = Ipv4Addr::new(192, 0, 2, 2);
    core.ed2k_transfers.ban_store().ban(Some(banned), None);
    for (index, ip) in [
        network.bind_ip,
        filtered,
        banned,
        Ipv4Addr::new(192, 0, 2, 3),
    ]
    .into_iter()
    .enumerate()
    {
        let mut a = kad_source(4672);
        a.file_hash.0[0] = index as u8 + 1;
        a.ip = ip;
        let hash = a.file_hash;
        let mut b = a.clone();
        b.ip = Ipv4Addr::new(192, 0, 2, 4);
        b.source_id.0[0] = 8;
        let expected_first = usize::from(index == 3);
        let (observations, receive) = mpsc::channel(4);
        let (dispatch, done) = oneshot::channel();
        let mut sources = Vec::new();
        let cancel = CancellationToken::new();
        let mut stream = ReceiverStream::new(receive);
        let token = emulebb_metadata::JobToken {
            job_id: emulebb_metadata::JobId::new(1).unwrap(),
            generation: index as u64,
        };
        let guard = core.download_attempts.try_prepare(token, hash).unwrap();
        let mut accept =
            |source| core.register_kad_source_observation(&network, &cancel, token, hash, source);
        let start = Instant::now();
        {
            let pending = collect_source_walk(
                &mut stream,
                done,
                &mut sources,
                start + Duration::from_secs(10),
                &cancel,
                &mut accept,
            );
            tokio::pin!(pending);
            tokio::time::sleep(Duration::from_millis(50)).await;
            observations.send(a).await.unwrap();
            tokio::select! {
                _ = &mut pending => panic!("collector cancelled a scheduled responder"),
                () = tokio::time::sleep_until(start + Duration::from_millis(900)) => {}
            }
            assert_eq!(
                core.state
                    .lock()
                    .await
                    .download_source_registry
                    .candidate_count_for_file(std::time::Instant::now(), hash),
                expected_first
            );
            tokio::time::sleep_until(start + Duration::from_secs(1)).await;
            dispatch
                .send(Phase2DispatchStats {
                    attempted: 2,
                    sent: 2,
                })
                .unwrap();
            tokio::select! {
                _ = &mut pending => panic!("no reply window for last responder"),
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
            observations.send(b.clone()).await.unwrap();
            observations.send(b.clone()).await.unwrap();
            assert_eq!(pending.await, Some(2));
        }
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(sources.len(), expected_first + 1);
        assert_eq!(sources.last().unwrap().ip, b.ip);
        drop(guard);
        let next = emulebb_metadata::JobToken {
            generation: token.generation + 1,
            ..token
        };
        let _next = core.download_attempts.try_prepare(next, hash).unwrap();
        let mut stale = sources.last().unwrap().clone();
        stale.ip = Ipv4Addr::new(192, 0, 2, 5);
        assert!(!accept(stale).await);
        assert_eq!(
            core.state
                .lock()
                .await
                .download_source_registry
                .candidate_count_for_file(std::time::Instant::now(), hash),
            sources.len()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn cap_and_cancellation_do_not_wait_for_pending_contacts() {
    let cancel = CancellationToken::new();
    let mut sources = Vec::new();
    let mut accept = |_: Ed2kFoundSource| std::future::ready(true);
    let mut stream = tokio_stream::iter((1..=100).map(|index| {
        let mut result = kad_source(4672);
        result.ip = Ipv4Addr::new(192, 0, 2, index);
        result
    }));
    let start = Instant::now();
    let deadline = start + Duration::from_secs(10);
    let (_dispatch, done) = oneshot::channel();
    assert_eq!(
        collect_source_walk(
            &mut stream,
            done,
            &mut sources,
            deadline,
            &cancel,
            &mut accept
        )
        .await,
        None
    );
    assert_eq!(sources.len(), ED2K_DOWNLOAD_KAD_SOURCE_CAP);
    sources.clear();
    cancel.cancel();
    let (_dispatch, done) = oneshot::channel();
    assert_eq!(
        collect_source_walk(
            &mut stream,
            done,
            &mut sources,
            deadline,
            &cancel,
            &mut accept
        )
        .await,
        None
    );
    assert!(sources.is_empty());
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn single_eligible_contact_can_finish_before_the_outer_deadline() {
    let cancel = CancellationToken::new();
    let mut sources = Vec::new();
    let (tx, rx) = mpsc::channel(1);
    tx.send(kad_source(4672)).await.unwrap();
    let mut stream = ReceiverStream::new(rx);
    let (dispatch, done) = oneshot::channel();
    dispatch
        .send(Phase2DispatchStats {
            attempted: 1,
            sent: 1,
        })
        .unwrap();
    let start = Instant::now();
    let count = collect_source_walk(
        &mut stream,
        done,
        &mut sources,
        start + Duration::from_secs(45),
        &cancel,
        &mut |_: Ed2kFoundSource| std::future::ready(true),
    )
    .await;
    assert_eq!(count, Some(1));
    assert_eq!(sources.len(), 1);
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn lost_completion_is_bounded_and_cannot_erase_wire_evidence() {
    let now = Instant::now();
    for count in [None, Some(1), Some(0)] {
        assert_eq!(
            settle_source_dispatch(count, std::future::pending()).await,
            count
        );
    }
    assert!(now.elapsed() < Duration::from_secs(1));
}

#[test]
fn zero_reply_send_and_lost_receipt_survive_subsequent_unsent_attempts() {
    for (first, unsent) in [(Some(0), true), (Some(1), false), (None, false)] {
        let mut lookup = KadSourceLookup::default();
        lookup.record_dispatch(first);
        lookup.record_dispatch(Some(0));
        assert_eq!(lookup.confirmed_unsent(), unsent);
        assert_eq!(lookup.sent, first.unwrap_or_default());
        assert!(lookup.sources.is_empty());
    }
}
