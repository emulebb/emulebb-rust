//! One loopback index exercises keyword admission through the public search path.
use super::*;
use emulebb_kad_dht::DhtConfig;
use emulebb_kad_proto::{KadPacket, Res, SearchRes, SearchResultEntry};
use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{net::UdpSocket, time::timeout};

async fn answer_keyword(peer: &UdpSocket, client: SocketAddr, sender_id: NodeId, hit: Ed2kHash) {
    let target = keyword_hash_target("rain");
    let mut buf = [0; 512];
    loop {
        let (n, from) = peer.recv_from(&mut buf).await.unwrap();
        assert_eq!(from, client);
        match KadPacket::decode(&buf[..n]).unwrap() {
            KadPacket::Req(req) => {
                // The same index can receive both ordinary and wider lookups.
                assert_eq!(req.target, target);
                assert_eq!(req.recipient_id, sender_id);
                let reply = KadPacket::Res(Res {
                    target,
                    contacts: vec![],
                });
                peer.send_to(&reply.encode().unwrap(), client)
                    .await
                    .unwrap();
            }
            KadPacket::SearchKeyReq(req) => {
                assert_eq!(req.target, target);
                assert_eq!(req.restrictive_payload, b"\x01\x04\x00rain");
                break;
            }
            other => panic!("unexpected Kad opcode {:?}", other.opcode()),
        }
    }

    let reply = KadPacket::SearchRes(SearchRes {
        sender_id,
        target,
        results: vec![
            SearchResultEntry {
                entry_id: Ed2kHash::from_bytes([1; 16]),
                tags: vec![Tag::filename("Train.bin"), Tag::filesize(4096)],
            },
            SearchResultEntry {
                entry_id: hit,
                tags: vec![
                    Tag::filename("Brain.bin"),
                    Tag::filename("Rain.bin"),
                    Tag::filesize(4096),
                ],
            },
            // A second valid hash exceeds the cap without counting as filtered.
            SearchResultEntry {
                entry_id: Ed2kHash::from_bytes([3; 16]),
                tags: vec![Tag::filename("Rain extra.bin"), Tag::filesize(4096)],
            },
        ],
    });
    peer.send_to(&reply.encode().unwrap(), client)
        .await
        .unwrap();
}

#[tokio::test]
async fn primary_keyword_exclusions_do_not_spend_the_unique_hash_budget() {
    let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let dht = DhtNode::new(DhtConfig {
        bind_addr: Some(bind),
        bootstrap_min_routing_contacts: 1,
        obfuscation_enabled: false,
        keyword_result_cap: 1,
        keyword_search_timeout: Duration::from_secs(5),
        ..Default::default()
    })
    .await
    .unwrap();
    let reader = dht.start();
    let peer = UdpSocket::bind(bind).await.unwrap();
    let SocketAddr::V4(address) = peer.local_addr().unwrap() else {
        unreachable!()
    };
    let peer_id = NodeId::from_bytes([0x56; 16]);
    let (bootstrap, ()) = timeout(Duration::from_secs(5), async {
        tokio::join!(
            dht.bootstrap_from_endpoint(address),
            crate::tests::answer_bootstrap_and_self_lookup(&peer, &dht, peer_id),
        )
    })
    .await
    .expect("loopback bootstrap");
    bootstrap.unwrap();
    assert!(dht.is_bootstrapped());

    let client = dht.bind_addr().unwrap();
    let hit = Ed2kHash::from_bytes([2; 16]);
    let (tx, mut rx) = mpsc::channel(4);
    let search = async move {
        let spec = request("rain");
        let cancel = CancellationToken::new();
        search_kad_keywords(dht, "1", &spec, &cancel, Some(&tx)).await
    };
    let respond = async {
        let first = timeout(Duration::from_secs(5), async {
            answer_keyword(&peer, client, peer_id, hit).await;
            rx.recv().await.unwrap()
        })
        .await
        .expect("expected a live update from the loopback keyword page");
        // Only skip the reply grace after real UDP delivery has been observed.
        tokio::time::pause();
        let mut updates = vec![first];
        while let Some(update) = rx.recv().await {
            updates.push(update);
        }
        updates
    };
    let (outcome, updates) = tokio::join!(search, respond);
    tokio::time::resume();
    reader.abort();
    assert!(matches!(
        outcome.unwrap(),
        KadKeywordSearchDispatchOutcome::Completed(_)
    ));

    let mut accepted = Vec::new();
    let mut exclusions = Vec::new();
    for update in updates {
        match update {
            SearchLiveUpdate::Result {
                result,
                observations,
            } => {
                assert_eq!(result.name, "Rain.bin");
                assert_eq!(result.observations.len(), 1);
                assert_eq!(result.observations[0].name, "Rain.bin");
                assert_eq!(observations.len(), 1);
                assert_eq!(observations[0].claim.hash, hit.0);
                assert_eq!(observations[0].metadata.name.as_deref(), Some("Rain.bin"));
                accepted.push(result.hash);
            }
            SearchLiveUpdate::LocallyFiltered(count) => exclusions.push(count),
            SearchLiveUpdate::Progress(_) => {}
        }
    }
    assert_eq!(exclusions, [1]);
    assert_eq!(accepted, [hit.to_string()]);
}
