//! Read committed rows from the disposable two-job fixture without touching its writer.

use std::{net::SocketAddr, path::Path, time::Duration};

use emulebb_metadata::JobId;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};

pub async fn watch_persisted_sources(database: &Path, jobs: [(JobId, &str); 2], seed: SocketAddr) {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .expect("open read-only Kad fixture database");
    connection
        .busy_timeout(Duration::ZERO)
        .expect("never wait on the fixture writer");
    let mut previous = [Value::Null, Value::Null];
    loop {
        for ((job, hash), last) in jobs.into_iter().zip(&mut previous) {
            let snapshot = match persisted_sources(&connection, job) {
                Ok(rows) => json!({"outcome": "read", "rows": rows}),
                Err(error) => match error.sqlite_error_code() {
                    Some(
                        rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked,
                    ) => {
                        json!({"outcome": "busy"})
                    }
                    _ => panic!("read Kad fixture source rows: {error}"),
                },
            };
            if *last != snapshot {
                emulebb_diagnostics::emit(
                    "sched",
                    "fixture_persisted_sources",
                    "info",
                    json!({"downloadId": job.to_string(), "fileHash": hash, "peer": seed}),
                    snapshot.clone(),
                );
                *last = snapshot;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn persisted_sources(connection: &Connection, job: JobId) -> rusqlite::Result<Vec<Value>> {
    let mut statement = connection.prepare_cached("SELECT id, ip, tcp_port, discovery_source,
                  first_seen_at_s, last_seen_at_s FROM download_job_sources WHERE job_id=?1 ORDER BY id LIMIT 8")?;
    statement
        .query_map([job], |row| {
            Ok(json!({
                "rowId": row.get::<_, i64>(0)?,
                "peer": format!("{}:{}", row.get::<_, String>(1)?, row.get::<_, u16>(2)?),
                "discoverySource": row.get::<_, Option<u8>>(3)?,
                "firstSeenUnixSeconds": row.get::<_, i64>(4)?,
                "lastSeenUnixSeconds": row.get::<_, i64>(5)?,
            }))
        })?
        .collect()
}

#[test]
fn persisted_source_projection_is_job_scoped_and_keeps_database_timestamps() {
    let connection = Connection::open_in_memory().unwrap();
    connection.execute_batch("CREATE TABLE download_job_sources (id INTEGER PRIMARY KEY, job_id INTEGER,
        ip TEXT, tcp_port INTEGER, discovery_source INTEGER, first_seen_at_s INTEGER, last_seen_at_s INTEGER);
        INSERT INTO download_job_sources VALUES (11, 1, '192.0.2.1', 4662, 3, 31, 37),
            (22, 2, '192.0.2.1', 4662, NULL, 43, 47);").unwrap();
    assert_eq!(
        persisted_sources(&connection, JobId::new(1).unwrap()).unwrap(),
        vec![json!({
            "rowId": 11, "peer": "192.0.2.1:4662", "discoverySource": 3,
            "firstSeenUnixSeconds": 31, "lastSeenUnixSeconds": 37,
        })]
    );
    assert!(
        persisted_sources(&connection, JobId::new(3).unwrap())
            .unwrap()
            .is_empty()
    );
}
