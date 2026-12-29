use super::*;

fn row(last: u8) -> MetadataDiscoveredSource {
    MetadataDiscoveredSource {
        source: source(last, String::new()),
        route: None,
        discovery_source: Some(DownloadDiscoverySource::ServerUdp),
    }
}

fn batch(sources: Vec<MetadataDiscoveredSource>) -> MetadataDownloadPeerDelta {
    MetadataDownloadPeerDelta::DiscoveryBatch {
        file_hash: [0x45; 16],
        sources,
    }
}

#[test]
fn discovery_batch_checks_allocated_bytes_and_rows_before_cloning() {
    let full = vec![row(1); MetadataDiscoveredSource::MAX_ROWS];
    assert!(batch(full.clone()).payload_bytes().unwrap() <= MetadataDiscoveredSource::MAX_BYTES);
    assert!(batch(Vec::new()).payload_bytes().is_err());
    let mut overflow = full;
    overflow.push(row(2));
    assert!(batch(overflow).payload_bytes().is_err());
    let mut oversized = row(1);
    oversized
        .source
        .file_comment
        .reserve(MetadataDiscoveredSource::MAX_BYTES);
    assert!(batch(vec![oversized]).payload_bytes().is_err());
    let mut slots = Vec::with_capacity(
        MetadataDiscoveredSource::MAX_BYTES / std::mem::size_of::<MetadataDiscoveredSource>() + 1,
    );
    slots.push(row(1));
    assert!(batch(slots).payload_bytes().is_err());
}

#[test]
fn discovery_batch_rechecks_hash_and_generation_and_rolls_back_sql_errors() {
    let store = MetadataStore::in_memory().unwrap();
    let token = job(&store).token;
    let delta = MetadataDownloadPeerDelta::DiscoveryBatch {
        file_hash: [0x46; 16],
        sources: vec![row(1)],
    };
    assert!(
        !store
            .apply_download_peer_delta(token, &delta)
            .unwrap()
            .changed
    );
    let delta = batch(vec![row(1), row(2), row(3)]);
    store
        .connection()
        .unwrap()
        .execute_batch(
            "CREATE TEMP TRIGGER reject_second BEFORE INSERT ON download_job_sources
         WHEN NEW.ip='192.0.2.2' BEGIN SELECT RAISE(ABORT,'injected source error'); END;",
        )
        .unwrap();
    let error = store.apply_download_peer_delta(token, &delta).unwrap_err();
    assert!(
        error.to_string().contains("injected source error"),
        "{error:#}"
    );
    assert!(
        store
            .download_job_sources_after(token, 0, 3)
            .unwrap()
            .sources
            .is_empty()
    );

    // Simulate a lifecycle commit after the caller inspected the job.
    store
        .connection()
        .unwrap()
        .execute_batch(
            "DROP TRIGGER reject_second;
         UPDATE download_jobs SET execution_generation=execution_generation+1;",
        )
        .unwrap();
    assert!(
        !store
            .apply_download_peer_delta(token, &delta)
            .unwrap()
            .changed
    );
    let fresh = store.download_job(token.job_id).unwrap().unwrap().token;
    assert_ne!(fresh, token);
    assert!(
        store
            .download_job_sources_after(fresh, 0, 3)
            .unwrap()
            .sources
            .is_empty()
    );
    assert!(
        store
            .apply_download_peer_delta(fresh, &delta)
            .unwrap()
            .changed
    );
}

#[test]
fn discovery_batch_surfaces_sqlite_full_without_partial_rows() {
    let store = MetadataStore::in_memory().unwrap();
    let token = job(&store).token;
    {
        let conn = store.connection().unwrap();
        let pages: i64 = conn
            .pragma_query_value(None, "page_count", |r| r.get(0))
            .unwrap();
        conn.pragma_update(None, "max_page_count", pages).unwrap();
    }
    // Exhaust only this fixture's SQLite page budget. Do not fill a real disk.
    let width = MetadataDiscoveredSource::MAX_ROWS;
    for chunk in 0..32 {
        let rows = (0..width)
            .map(|index| {
                let mut value = row(1);
                value.source.tcp_port = u16::try_from(1 + chunk * width + index).unwrap();
                value
            })
            .collect();
        match store.apply_download_peer_delta(token, &batch(rows)) {
            Ok(receipt) => assert!(receipt.changed),
            Err(error) => {
                assert_eq!(
                    error
                        .downcast_ref::<rusqlite::Error>()
                        .and_then(rusqlite::Error::sqlite_error_code),
                    Some(rusqlite::ErrorCode::DiskFull),
                    "{error:#}"
                );
                let count: i64 = store
                    .connection()
                    .unwrap()
                    .query_row("SELECT COUNT(*) FROM download_job_sources", [], |r| {
                        r.get(0)
                    })
                    .unwrap();
                assert_eq!(count, i64::try_from(chunk * width).unwrap());
                return;
            }
        }
    }
    panic!("source writes did not hit the constrained page budget");
}
