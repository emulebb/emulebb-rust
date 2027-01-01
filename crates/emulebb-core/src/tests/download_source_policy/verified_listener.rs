use super::*;

#[tokio::test]
async fn verified_direct_listener_precedes_an_older_hint_and_leaves_a_fallback() {
    for first_fails in [false, true] {
        let CallbackFixture { core, target, .. } = callback_fixture().await;
        let hint = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let user_hash = [0xa3; 16];
        for (peer, verified) in [(&hint, false), (&listener, true), (&hint, false)] {
            core.ed2k_transfers
                .remember_source(
                    target.token,
                    Ed2kSourceHint {
                        ip: Ipv4Addr::LOCALHOST.to_string(),
                        tcp_port: peer.local_addr().unwrap().port(),
                        user_hash: Some(hex::encode(user_hash)),
                        connect_options: None,
                        file_comment: String::new(),
                        file_rating: 0,
                    },
                )
                .await
                .unwrap();
            if verified {
                let endpoint = std::net::SocketAddrV4::new(
                    Ipv4Addr::LOCALHOST,
                    peer.local_addr().unwrap().port(),
                );
                assert!(
                    core.metadata_store
                        .apply_download_peer_delta(
                            target.token,
                            &emulebb_metadata::MetadataDownloadPeerDelta::VerifiedDirect {
                                endpoint,
                                user_hash,
                                connect_options: None
                            },
                        )
                        .unwrap()
                        .changed
                );
            }
        }
        let guard = core
            .download_attempts
            .try_prepare(target.token, target.hash)
            .unwrap();
        let shutdown = CancellationToken::new();
        let preparation = core.prepare_download_sources(&guard, &shutdown, true);
        tokio::pin!(preparation);
        let contact = async {
            let accepted = tokio::select! {
                result = listener.accept() => result.unwrap().0,
                _ = hint.accept() => panic!("an unconfirmed hint displaced a verified listener"),
            };
            if first_fails {
                drop(accepted);
                hint.accept().await.unwrap().0
            } else {
                accepted
            }
        };
        let _socket = tokio::time::timeout(Duration::from_secs(5),async {
            tokio::select! {
                result = &mut preparation => panic!("unexpected result before contact: {:?}", result.err()),
                accepted = contact => accepted,
            }
        }).await.expect("remembered listener did not receive the probe");
        shutdown.cancel();
        assert!(matches!(
            preparation.await.unwrap(),
            crate::download_preparation::DownloadPreparation::Waiting
        ));
    }
}
