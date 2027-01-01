use super::*;

pub(crate) fn raw_file() -> Ed2kSearchFile {
    Ed2kSearchFile {
        file_hash: emulebb_kad_proto::Ed2kHash::from_bytes([0x42; 16]),
        client_id: 0,
        client_port: 0,
        file_name: Some("Sample.bin".into()),
        file_size: None,
        file_type: None,
        media_artist: None,
        media_album: None,
        media_title: None,
        media_length_seconds: None,
        media_bitrate_kbps: None,
        media_codec: None,
        source_count: None,
        complete_source_count: None,
        rating: None,
        aich_hash: Some(data_encoding::BASE32.encode(&[0x12; 20])),
        directory: None,
    }
}

#[test]
fn raw_evidence_retains_absence_and_decodes_the_wire_aich_representation() {
    let raw = raw_file();
    let request = SearchCreate::default();
    let reporter = "192.0.2.4:4661".parse().unwrap();
    let SearchLiveUpdate::Result {
        result,
        observations,
    } = ed2k(
        "1",
        &request,
        MetadataObservationOrigin::Server,
        Some(reporter),
        raw,
    )
    else {
        panic!("expected result");
    };
    assert_eq!(result.sources, 0);
    assert_eq!(result.observations[0].origin, "server");
    assert_eq!(
        result.observations[0].reporter_endpoint,
        Some(reporter.to_string())
    );
    let event = &observations[0];
    assert_eq!(event.claim.size_bytes, None);
    assert_eq!(event.metadata.source_count, None);
    assert_eq!(event.metadata.complete, None);
    assert_eq!(event.metadata.source_client_id, None);
    assert_eq!(event.metadata.source_client_port, None);
    assert_eq!(event.metadata.aich_root, Some([0x12; 20]));
    assert_eq!(
        event.reporter_endpoint.unwrap().to_string(),
        reporter.to_string()
    );
}

#[test]
fn media_terms_use_raw_fields_per_server_reply_and_never_infer_kad_metadata() {
    use MetadataObservationOrigin::{Global, Server};
    use emulebb_kad_proto::Tag;

    let matches = |request: &SearchCreate, update| {
        let SearchLiveUpdate::Result {
            result,
            observations,
        } = update
        else {
            panic!("expected a result");
        };
        crate::search_query::matches_search_filters(&result, request, &observations)
    };
    let request = SearchCreate {
        method: "automatic".into(),
        artist: " EXAMPLE ".into(),
        album: "été  Live".into(),
        title: "Sample".into(),
        codec: "flac".into(),
        min_bitrate_kbps: Some(256),
        ..Default::default()
    };
    let mut file = raw_file();
    file.file_name = Some("Example_Artist-Live (Été) Sample.flac".into());
    file.media_bitrate_kbps = Some(256);
    file.media_codec = Some("FLAC".into());
    for origin in [Server, Global] {
        let accepts = |file| matches(&request, ed2k("1", &request, origin, None, file));
        assert!(accepts(file.clone()));
        let mut tagged = file.clone();
        tagged.file_name = Some("Sample.flac".into());
        tagged.media_artist = Some("Example Artist".into());
        tagged.media_album = Some("Live à Paris • Été".into());
        assert!(accepts(tagged));
        for field in [
            "album", "title", "artist", "codec", "bitrate", "term", "name",
        ] {
            let mut invalid = file.clone();
            match field {
                "album" => invalid.media_album = Some("Live".into()),
                "title" => invalid.media_title = Some("Samples".into()),
                "artist" => invalid.media_artist = Some("Unrelated".into()),
                "codec" => invalid.media_codec = Some("FLAC 24".into()),
                "bitrate" => invalid.media_bitrate_kbps = Some(255),
                "term" => invalid.file_name = Some("Example Live Sample.flac".into()),
                "name" => invalid.file_name = None,
                _ => unreachable!(),
            }
            assert!(!accepts(invalid), "{origin:?} {field}");
        }
    }

    let request = SearchCreate {
        method: "automatic".into(),
        artist: file.file_hash.to_string(),
        ..Default::default()
    };
    file.file_name = None;
    assert!(!matches(
        &request,
        ed2k("1", &request, Server, None, file.clone())
    ));
    let raw = KadSearchResult::from_tags(file.file_hash, vec![Tag::filename(&request.artist)]);
    assert!(!matches(&request, kad("1", &request, raw)));
}

#[test]
fn kad_events_preserve_reported_spelling_before_combining_aliases() {
    use emulebb_kad_proto::{Ed2kHash, Tag};

    let request = SearchCreate::default();
    let hash = Ed2kHash::from_bytes([0x42; 16]);
    for (names, expected) in [
        (vec![], vec![None]),
        (vec!["Sample.bin"], vec![Some("Sample.bin")]),
        (
            vec!["Sample.bin", "Sample.bin", "SAMPLE.bin"],
            vec![Some("Sample.bin"), Some("SAMPLE.bin")],
        ),
    ] {
        let tags = names.into_iter().map(Tag::filename).collect();
        let raw = KadSearchResult::from_tags(hash, tags);
        let SearchLiveUpdate::Result {
            result,
            observations,
        } = kad("1", &request, raw)
        else {
            panic!("expected a Kad result");
        };
        let reported: Vec<_> = observations
            .iter()
            .map(|event| event.metadata.name.as_deref())
            .collect();
        assert_eq!(reported, expected);
        assert_eq!(result.observations.len(), 1);
        assert_eq!(result.hash, hash.to_string());
    }
}

#[tokio::test]
async fn settled_request_drains_all_750_occurrences_until_the_decoder_closes() {
    let (raw_tx, raw_rx) = tokio::sync::mpsc::channel(2);
    let (live_tx, mut live_rx) = tokio::sync::mpsc::channel(2);
    let request = SearchCreate::default();
    let producer = tokio::spawn(async move {
        for index in 0u32..750 {
            let mut raw = raw_file();
            raw.file_hash.0[..4].copy_from_slice(&index.to_be_bytes());
            raw_tx
                .send(emulebb_ed2k::ed2k_server::Ed2kServerSearchObservation {
                    server_endpoint: "192.0.2.4:4661".parse().unwrap(),
                    file: raw,
                })
                .await
                .unwrap();
        }
    });
    let forward = forward_ed2k(
        "1",
        &request,
        MetadataObservationOrigin::Server,
        Some(&live_tx),
        raw_rx,
        std::future::ready(()),
    );
    let consume = async {
        for index in 0u32..750 {
            let update = live_rx.recv().await.unwrap();
            let SearchLiveUpdate::Result { observations, .. } = update else {
                panic!("expected result");
            };
            assert_eq!(&observations[0].claim.hash[..4], &index.to_be_bytes());
        }
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(forward, consume);
    })
    .await
    .unwrap();
    producer.await.unwrap();
}
