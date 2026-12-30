use crate::rest_test_support::*;
use emulebb_settings::product::{DEFAULT_NICKNAME, WireIdentity};

fn atomic_settings_router() -> (
    Router,
    Arc<EmulebbCore>,
    std::path::PathBuf,
    rusqlite::Connection,
) {
    let root = unique_test_dir("atomic-settings");
    let database = root.join("metadata.sqlite");
    let core = Arc::new(
        EmulebbCore::new(
            "test",
            FileIndex::open(&database).unwrap(),
            root.join("transfers"),
        )
        .unwrap(),
    );
    let app = router(
        Arc::clone(&core),
        RestServerSettings {
            api_key: "secret".to_owned(),
            web_root_dir: None,
        },
    );
    let connection = rusqlite::Connection::open(&database).unwrap();
    (app, core, database, connection)
}

async fn atomic_settings_response(app: &Router, method: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri("/api/v1/settings")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(if method == "GET" {
                    Body::empty()
                } else {
                    Body::from(body.to_string())
                })
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

fn saved_settings_row(connection: &rusqlite::Connection) -> (i64, String) {
    connection
        .query_row(
            "SELECT revision,overrides_json FROM app_settings WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
}

fn large_settings_storage(wire_bytes_per_path: usize) -> Value {
    #[cfg(windows)]
    let segment = "界界\\";
    #[cfg(unix)]
    let segment = "x\\/";
    let segment_wire_bytes = serde_json::to_string(segment).unwrap().len() - 2;
    let path = |leaf| {
        std::path::PathBuf::from(segment.repeat(wire_bytes_per_path / segment_wire_bytes))
            .join(leaf)
    };
    let incoming = path("incoming");
    let temp = path("temp");
    emulebb_metadata::validate_settings_storage_paths(
        std::path::Path::new("profile"),
        &incoming,
        &temp,
    )
    .unwrap();
    json!({"incomingDirectory": incoming, "tempDirectory": temp})
}

#[tokio::test]
async fn settings_get_captures_complete_saved_effective_and_application_state() {
    let (app, core, _, sql) = atomic_settings_router();
    let before = saved_settings_row(&sql);
    let (status, read) = atomic_settings_response(&app, "GET", Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read["meta"]["settingsRevision"], "1");
    assert_eq!(
        read["data"]["saved"]["network"]["nickname"],
        json!({"mode":"default","value":DEFAULT_NICKNAME})
    );
    assert_eq!(
        read["data"]["saved"]["network"]["wireIdentity"],
        json!({"mode":"default","value":"emulebbRust"})
    );
    assert_eq!(
        read["data"]["effective"],
        serde_json::to_value(core.effective_settings().await.unwrap()).unwrap()
    );
    assert_eq!(
        read["data"]["application"],
        json!({"pendingRestart":[],"failed":[]})
    );
    assert_eq!(read["data"].as_object().unwrap().len(), 3);
    assert_eq!(read["data"]["saved"].as_object().unwrap().len(), 5);
    assert_eq!(saved_settings_row(&sql), before);
}

#[tokio::test]
async fn settings_response_frames_hold_profile_capacity_until_final_drop() {
    use http_body_util::BodyExt;

    let (app, _, _, sql) = atomic_settings_router();
    let (status, written) = atomic_settings_response(
        &app,
        "PATCH",
        json!({"expectedRevision":"1","set":{"storage":large_settings_storage(60_000)}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{written}");
    assert_eq!(written["meta"]["settingsRevision"], "2");
    let saved = saved_settings_row(&sql);
    let request = || {
        Request::builder()
            .uri("/api/v1/settings")
            .header("X-API-Key", "secret")
            .body(Body::empty())
            .unwrap()
    };
    let mut retained = Vec::new();
    let mut refused = false;
    for _ in 0..96 {
        let response = app.clone().oneshot(request()).await.unwrap();
        if response.status() == StatusCode::SERVICE_UNAVAILABLE {
            let error: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                    .unwrap();
            assert_eq!(error["error"]["code"], "PERSISTENCE_BUSY");
            refused = true;
            break;
        }
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert!(frame.len() >= 120_000);
        if retained.is_empty() {
            let document: Value = serde_json::from_slice(&frame).unwrap();
            assert_eq!(document["meta"]["settingsRevision"], "2");
            assert_eq!(document["data"], written["data"]);
        }
        retained.push(frame.clone());
        drop(frame);
        drop(body);
    }

    assert!(!retained.is_empty());
    assert!(
        refused,
        "queued Settings response frames must exhaust the profile quota"
    );
    drop(retained);

    let (status, read) = atomic_settings_response(&app, "GET", Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read["meta"]["settingsRevision"], "2");
    assert_eq!(saved_settings_row(&sql), saved);
}

#[tokio::test]
async fn settings_patch_reserves_wire_capacity_before_commit() {
    use http_body_util::BodyExt;

    let (app, _, _, sql) = atomic_settings_router();
    let (status, _) = atomic_settings_response(
        &app,
        "PATCH",
        json!({"expectedRevision":"1","set":{"storage":large_settings_storage(60_000)}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let edit = |revision: i64| json!({"expectedRevision":revision.to_string(),"set":{"network":{"nickname":"Retained response"}}});
    let mut revision = 2;
    let mut retained = Vec::new();
    let mut refused = false;
    for _ in 0..96 {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/api/v1/settings")
                    .header("X-API-Key", "secret")
                    .header("Content-Type", "application/json")
                    .body(Body::from(edit(revision).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let mut body = response.into_body();
        let frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
        let document: Value = serde_json::from_slice(&frame).unwrap();
        if status == StatusCode::SERVICE_UNAVAILABLE {
            assert_eq!(document["error"]["code"], "PERSISTENCE_BUSY");
            refused = true;
            break;
        }
        assert_eq!(status, StatusCode::OK);
        revision += 1;
        assert_eq!(document["meta"]["settingsRevision"], revision.to_string());
        assert!(frame.len() >= 120_000);
        retained.push(frame.slice(..1));
    }

    assert!(!retained.is_empty());
    assert!(
        refused,
        "retained PATCH bodies must exhaust the profile quota"
    );
    assert_eq!(saved_settings_row(&sql).0, revision);
    drop(retained);

    let (status, document) = atomic_settings_response(&app, "PATCH", edit(revision)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        document["meta"]["settingsRevision"],
        (revision + 1).to_string()
    );
    assert_eq!(saved_settings_row(&sql).0, revision + 1);
}

#[tokio::test]
async fn settings_patch_saves_restart_values_and_applies_only_admitted_live_values() {
    let (app, core, database, _) = atomic_settings_router();
    let (status,updated)=atomic_settings_response(&app,"PATCH",json!({"expectedRevision":"1","set":{
        "network":{"nickname":"Sample Client","wireIdentity":"stockEmule072a","servers":{"usePriorities":false,"staticOnly":true}},
        "transfers":{"uploadLimitBytesPerSecond":2097152,"upload":{"baseSlots":4,"queueCapacity":3000}}
    }})).await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(updated["meta"]["settingsRevision"], "2");
    assert_eq!(
        updated["data"]["saved"]["network"]["nickname"],
        json!({"mode":"custom","value":"Sample Client"})
    );
    assert_eq!(
        updated["data"]["effective"]["network"]["nickname"],
        DEFAULT_NICKNAME
    );
    assert_eq!(
        updated["data"]["effective"]["network"]["wireIdentity"],
        "emulebbRust"
    );
    assert_eq!(
        updated["data"]["saved"]["network"]["wireIdentity"],
        json!({"mode":"custom","value":"stockEmule072a"})
    );
    assert_eq!(
        updated["data"]["effective"]["transfers"]["uploadLimitBytesPerSecond"],
        2097152
    );
    assert_eq!(
        updated["data"]["application"]["pendingRestart"],
        json!([
            "network.nickname",
            "network.wireIdentity",
            "network.servers.usePriorities",
            "network.servers.staticOnly"
        ])
    );
    drop(app);
    core.drain_persistence().await.unwrap();
    drop(core);
    let restored = EmulebbCore::new(
        "test",
        FileIndex::open(database).unwrap(),
        unique_test_dir("settings-restart"),
    )
    .unwrap();
    let values = restored.effective_settings().await.unwrap();
    assert_eq!(values.network.nickname, "Sample Client");
    assert_eq!(values.network.wire_identity, WireIdentity::StockEmule072a);
    assert!(!values.network.servers.use_priorities);
    assert!(values.network.servers.static_only);
    assert_eq!(values.transfers.upload.base_slots, 4);
    assert_eq!(values.transfers.upload.queue_capacity, 3000);
}

#[tokio::test]
async fn settings_keep_shared_and_distinct_peer_ports_after_restart() {
    for udp in [45678, 45679] {
        let (app, core, database, _) = atomic_settings_router();
        let (status, updated) = atomic_settings_response(
            &app,
            "PATCH",
            json!({
                "expectedRevision": "1", "set": {"network": {
                    "p2p": {"tcpPort": 45678, "udpPort": udp},
                    "nat": {"enabled": false}
                }}
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{updated}");
        assert_eq!(updated["meta"]["settingsRevision"], "2");
        let network = &updated["data"]["saved"]["network"];
        assert_eq!(
            network["p2p"]["tcpPort"],
            json!({"mode": "custom", "value": 45678})
        );
        assert_eq!(
            network["p2p"]["udpPort"],
            json!({"mode": "custom", "value": udp})
        );
        assert_eq!(network["nat"]["enabled"]["value"], false);
        let effective = &updated["data"]["effective"]["network"]["p2p"];
        assert_eq!(effective["tcpPort"], 20019);
        assert_eq!(effective["udpPort"], 20020);
        let pending = updated["data"]["application"]["pendingRestart"]
            .as_array()
            .unwrap();
        for key in [
            "network.p2p.tcpPort",
            "network.p2p.udpPort",
            "network.nat.enabled",
        ] {
            assert!(pending.contains(&json!(key)));
        }
        drop(app);
        core.drain_persistence().await.unwrap();
        drop(core);
        let restored = EmulebbCore::new(
            "test",
            FileIndex::open(database).unwrap(),
            unique_test_dir("ports-restart"),
        )
        .unwrap();
        let values = restored.effective_settings().await.unwrap().network;
        assert_eq!((values.p2p.tcp_port, values.p2p.udp_port), (45678, udp));
        assert!(!values.nat.enabled);
        restored.drain_persistence().await.unwrap();
    }
}

#[tokio::test]
async fn stale_settings_revision_returns_conflict_without_mutation() {
    let (app, core, _, sql) = atomic_settings_router();
    let change = json!({"expectedRevision":"1","set":{"transfers":{"upload":{"baseSlots":4}}}});
    assert_eq!(
        atomic_settings_response(&app, "PATCH", change.clone())
            .await
            .0,
        StatusCode::OK
    );
    let before = saved_settings_row(&sql);
    let effective = core.effective_settings().await.unwrap();
    let (status, error) = atomic_settings_response(&app, "PATCH", change).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"]["code"], "SETTINGS_CONFLICT");
    assert_eq!(error["error"]["details"]["actualRevision"], "2");
    assert_eq!(saved_settings_row(&sql), before);
    assert_eq!(core.effective_settings().await.unwrap(), effective);
}

#[tokio::test]
async fn settings_external_port_source_requires_an_atomic_guarded_configuration() {
    for source in ["gluetun", "leaseFile"] {
        let (app, core, database, sql) = atomic_settings_router();
        let before = saved_settings_row(&sql);
        for invalid in [source, "unknown"] {
            let (status, _) = atomic_settings_response(
                &app,
                "PATCH",
                json!({"expectedRevision":"1",
                    "set":{"network":{"p2p":{"forwardedPortSource":invalid}}}
                }),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(saved_settings_row(&sql), before);
        }
        let (status, updated) = atomic_settings_response(&app, "PATCH", json!({"expectedRevision":"1","set":{
            "network":{"p2p":{"forwardedPortSource":source,"bindInterface":"tun0"},"nat":{"enabled":false}},
            "security":{"vpnGuard":{"mode":"block"}}
        }})).await;
        assert_eq!(status, StatusCode::OK, "{updated}");
        assert_eq!(
            updated["data"]["effective"]["network"]["p2p"]["forwardedPortSource"],
            "configured"
        );
        assert_eq!(
            updated["data"]["saved"]["network"]["p2p"]["forwardedPortSource"],
            json!({"mode":"custom","value":source})
        );
        drop(app);
        core.drain_persistence().await.unwrap();
        drop(core);
        let restored = EmulebbCore::new(
            "test",
            FileIndex::open(database).unwrap(),
            unique_test_dir("external-port-restart"),
        )
        .unwrap();
        let values = restored.effective_settings().await.unwrap();
        assert_eq!(json!(values.network.p2p.forwarded_port_source), source);
        assert_eq!(
            (values.network.p2p.tcp_port, values.network.p2p.udp_port),
            (20019, 20020)
        );
        restored.drain_persistence().await.unwrap();
    }
}

#[tokio::test]
async fn settings_wire_identity_rejects_unknown_values_and_resets_independently() {
    let (app, _, _, sql) = atomic_settings_router();
    let before = saved_settings_row(&sql);
    let (status, error) = atomic_settings_response(
        &app,
        "PATCH",
        json!({"expectedRevision":"1","set":{"network":{"wireIdentity":"unrecognized"}}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        error["error"]["details"]["issues"][0]["key"],
        "network.wireIdentity"
    );
    assert_eq!(saved_settings_row(&sql), before);

    let (status, _) = atomic_settings_response(
        &app,
        "PATCH",
        json!({"expectedRevision":"1","set":{"network":{
            "wireIdentity":"stockEmule072a","nickname":"Custom Peer"
        }}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, reset) = atomic_settings_response(
        &app,
        "PATCH",
        json!({"expectedRevision":"2","reset":["network.wireIdentity"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        reset["data"]["saved"]["network"]["wireIdentity"],
        json!({"mode":"default","value":"emulebbRust"})
    );
    assert_eq!(
        reset["data"]["saved"]["network"]["nickname"],
        json!({"mode":"custom","value":"Custom Peer"})
    );
    assert_eq!(
        reset["data"]["application"]["pendingRestart"],
        json!(["network.nickname"])
    );
}

#[tokio::test]
async fn nullable_values_arrays_omission_and_explicit_resets_preserve_saved_modes() {
    let (app, _, _, _) = atomic_settings_router();
    let (status,first)=atomic_settings_response(&app,"PATCH",json!({"expectedRevision":"1","set":{
        "network":{"nat":{"pcpServerIp":"192.0.2.1","igdIp":"192.0.2.2","backendOrder":["upnp"]}}
    }})).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let (status, second) = atomic_settings_response(
        &app,
        "PATCH",
        json!({"expectedRevision":"2","set":{
        "network":{"nat":{"pcpServerIp":null}}
    },"reset":["network.nat.backendOrder"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    let nat = &second["data"]["saved"]["network"]["nat"];
    assert_eq!(nat["pcpServerIp"], json!({"mode":"default","value":null}));
    assert_eq!(
        nat["igdIp"],
        first["data"]["saved"]["network"]["nat"]["igdIp"]
    );
    assert_eq!(
        nat["backendOrder"],
        json!({"mode":"default","value":["upnp","pcp-natpmp"]})
    );
    let (status, third) = atomic_settings_response(
        &app,
        "PATCH",
        json!({"expectedRevision":"3","set":{"network":{"nat":{"igdIp":"192.0.2.2"}}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{third}");
    assert_eq!(third["meta"]["settingsRevision"], "4");
    assert_eq!(third["data"], second["data"]);
}

#[tokio::test]
async fn settings_validation_reports_independent_issues_and_preserves_saved_and_effective_state() {
    let (app, core, _, sql) = atomic_settings_router();
    let before = saved_settings_row(&sql);
    let effective = core.effective_settings().await.unwrap();
    let (status, error) = atomic_settings_response(
        &app,
        "PATCH",
        json!({"expectedRevision":"1","set":{
            "network":{"nickname":"","nat":{"enabled":"private-input"}},
            "transfers":{"upload":{"baseSlots":0}},
            "security":{"vpnGuard":{"allowedPublicIpCidrs":["240.0.0.0/4"]}}
        }}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["error"]["code"], "INVALID_ARGUMENT");
    let issues = error["error"]["details"]["issues"].as_array().unwrap();
    assert_eq!(
        issues
            .iter()
            .map(|v| v["key"].as_str().unwrap())
            .collect::<Vec<_>>(),
        vec![
            "network.nickname",
            "network.nat.enabled",
            "transfers.upload.baseSlots",
            "security.vpnGuard.allowedPublicIpCidrs"
        ]
    );
    assert!(!error.to_string().contains("private-input"));
    assert_eq!(saved_settings_row(&sql), before);
    assert_eq!(core.effective_settings().await.unwrap(), effective);
}

#[tokio::test]
async fn settings_rejects_a_blank_bind_interface_and_preserves_the_saved_revision() {
    let (app, core, _, sql) = atomic_settings_router();
    let before = saved_settings_row(&sql);
    let effective = core.effective_settings().await.unwrap();
    let (status, error) = atomic_settings_response(
        &app,
        "PATCH",
        json!({"expectedRevision":"1","set":{
            "network":{"p2p":{"bindInterface":" \t\u{00a0}"}},
            "security":{"vpnGuard":{"mode":"block"}}
        }}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(error["error"]["code"], "INVALID_ARGUMENT");
    let issue = &error["error"]["details"]["issues"][0];
    assert_eq!(issue["key"], "network.p2p.bindInterface");
    assert_eq!(issue["code"], "invalid-value");
    assert_eq!(saved_settings_row(&sql), before);
    assert_eq!(core.effective_settings().await.unwrap(), effective);

    for (revision, selector) in [("1", Some("Local VPN")), ("2", None)] {
        let (status, updated) = atomic_settings_response(
            &app,
            "PATCH",
            json!({"expectedRevision":revision,"set":{"network":{"p2p":{"bindInterface":selector}}}}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{updated}");
        assert_eq!(
            updated["data"]["saved"]["network"]["p2p"]["bindInterface"]["value"],
            json!(selector)
        );
    }
}

#[cfg(windows)]
#[tokio::test]
async fn settings_windows_paths_require_profile_relative_or_fully_qualified_forms() {
    let (app, core, _, sql) = atomic_settings_router();
    let before = saved_settings_row(&sql);
    let effective_before = core.effective_settings().await.unwrap();
    for settings in [
        json!({
            "storage":{
                "incomingDirectory":r"\Incoming",
                "tempDirectory":r"C:Temp"
            },
            "security":{"ipFilter":{"filePath":r"\ipfilter.dat"}}
        }),
        json!({
            "storage":{
                "incomingDirectory":r"\\.\pipe\Incoming",
                "tempDirectory":r"C:\media\bad*name"
            },
            "security":{"ipFilter":{"filePath":r"\\server\bad?share\ipfilter.dat"}}
        }),
    ] {
        let (status, error) = atomic_settings_response(
            &app,
            "PATCH",
            json!({"expectedRevision":"1","set":settings}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert_eq!(error["error"]["code"], "INVALID_ARGUMENT");
        let issues = error["error"]["details"]["issues"].as_array().unwrap();
        assert_eq!(issues.len(), 3);
        for key in [
            "storage.incomingDirectory",
            "storage.tempDirectory",
            "security.ipFilter.filePath",
        ] {
            assert!(
                issues.iter().any(|issue| issue["key"] == key),
                "{key}: {error}"
            );
        }
    }
    assert_eq!(saved_settings_row(&sql), before);
    assert_eq!(core.effective_settings().await.unwrap(), effective_before);

    let (status, saved) = atomic_settings_response(
        &app,
        "PATCH",
        json!({"expectedRevision":"1","set":{
            "storage":{
                "incomingDirectory":r"media\incoming",
                "tempDirectory":r"C:\media\temp"
            },
            "security":{"ipFilter":{"filePath":r"\\server\share\ipfilter.dat"}}
        }}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["meta"]["settingsRevision"], "2");
    assert_eq!(
        saved["data"]["saved"]["storage"]["incomingDirectory"]["value"],
        r"media\incoming"
    );
    assert_eq!(
        saved["data"]["saved"]["storage"]["tempDirectory"]["value"],
        r"C:\media\temp"
    );
    assert_eq!(
        saved["data"]["saved"]["security"]["ipFilter"]["filePath"]["value"],
        r"\\server\share\ipfilter.dat"
    );

    let volume_path = r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\Incoming";
    let (status, saved) = atomic_settings_response(
        &app,
        "PATCH",
        json!({"expectedRevision":"2","set":{"storage":{"incomingDirectory":volume_path}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["meta"]["settingsRevision"], "3");
    assert_eq!(
        saved["data"]["saved"]["storage"]["incomingDirectory"]["value"],
        volume_path
    );
    assert_eq!(core.effective_settings().await.unwrap(), effective_before);
}

#[tokio::test]
async fn settings_sql_failure_is_http_500_and_an_explicit_retry_can_commit() {
    let (app, core, _, sql) = atomic_settings_router();
    let before = saved_settings_row(&sql);
    let effective = core.effective_settings().await.unwrap();
    let request = json!({"expectedRevision":"1","set":{"network":{"nickname":"Sample Client"},"transfers":{"uploadLimitBytesPerSecond":1048576}}});
    sql.execute_batch("CREATE TRIGGER synthetic_settings_failure BEFORE UPDATE ON app_settings BEGIN SELECT RAISE(ABORT,'injected'); END;").unwrap();
    let (status, error) = atomic_settings_response(&app, "PATCH", request.clone()).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{error}");
    assert_eq!(error["error"]["code"], "PERSISTENCE_FAILED");
    assert_eq!(saved_settings_row(&sql), before);
    assert_eq!(core.effective_settings().await.unwrap(), effective);
    sql.execute_batch("DROP TRIGGER synthetic_settings_failure;")
        .unwrap();
    let (status, success) = atomic_settings_response(&app, "PATCH", request).await;
    assert_eq!(status, StatusCode::OK, "{success}");
    assert_eq!(success["meta"]["settingsRevision"], "2");
}

#[tokio::test]
async fn uncertain_settings_commit_returns_http_503_and_blocks_further_coherent_reads() {
    let (app, _, _, sql) = atomic_settings_router();
    sql.execute_batch("CREATE TABLE synthetic_parent(id INTEGER PRIMARY KEY);
        CREATE TABLE synthetic_child(id INTEGER REFERENCES synthetic_parent(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER synthetic_commit_failure AFTER UPDATE ON app_settings BEGIN INSERT INTO synthetic_child VALUES(1); END;").unwrap();
    let (status, error) = atomic_settings_response(
        &app,
        "PATCH",
        json!({"expectedRevision":"1","set":{"network":{"nickname":"Sample Client"}}}),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{error}");
    assert_eq!(error["error"]["code"], "PERSISTENCE_UNAVAILABLE");
    assert_eq!(
        atomic_settings_response(&app, "GET", Value::Null).await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn settings_revision_exhaustion_has_an_explicit_http_conflict_code() {
    let (app, _, _, sql) = atomic_settings_router();
    sql.execute("UPDATE app_settings SET revision=?1", [i64::MAX])
        .unwrap();
    let before = saved_settings_row(&sql);
    let (status,error)=atomic_settings_response(&app,"PATCH",json!({"expectedRevision":i64::MAX.to_string(),"set":{"network":{"nickname":"Sample Client"}}})).await;
    assert_eq!(status, StatusCode::CONFLICT, "{error}");
    assert_eq!(error["error"]["code"], "SETTINGS_REVISION_EXHAUSTED");
    assert_eq!(saved_settings_row(&sql), before);
}

#[tokio::test]
async fn restart_directory_settings_save_without_probing_or_creating_target_paths() {
    let (app, _, _, _) = atomic_settings_router();
    let target = unique_test_dir("settings-path").join("not-created");
    assert!(!target.exists());
    let (status, updated) = atomic_settings_response(
        &app,
        "PATCH",
        json!({"expectedRevision":"1","set":{"storage":{"incomingDirectory":target}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{updated}");
    assert_eq!(
        updated["data"]["application"]["pendingRestart"],
        json!(["storage.incomingDirectory"])
    );
    assert_eq!(
        updated["data"]["effective"]["storage"]["incomingDirectory"],
        "incoming"
    );
    assert!(!target.exists());
}

#[tokio::test]
async fn settings_oversized_saved_candidate_returns_http_413_before_any_sql_write() {
    let (app, core, _, sql) = atomic_settings_router();
    let before = saved_settings_row(&sql);
    let effective = core.effective_settings().await.unwrap();
    let body = json!({"expectedRevision":"1","set":{"storage":large_settings_storage(70_000)}});
    assert!(body.to_string().len() < emulebb_settings::product::MAX_PATCH_BYTES);
    let (status, error) = atomic_settings_response(&app, "PATCH", body).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{error}");
    assert_eq!(error["error"]["code"], "PAYLOAD_TOO_LARGE");
    assert_eq!(saved_settings_row(&sql), before);
    assert_eq!(core.effective_settings().await.unwrap(), effective);
}

#[tokio::test]
async fn settings_storage_path_bounds_use_the_resolved_profile_and_preserve_the_revision() {
    use emulebb_metadata::NativePath;

    let (app, _, database, sql) = atomic_settings_router();
    let relative = "media-e\u{301}";
    let (status, saved) = atomic_settings_response(
        &app,
        "PATCH",
        json!({"expectedRevision":"1","set":{"storage":{"tempDirectory":relative}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        saved["data"]["saved"]["storage"]["tempDirectory"]["value"],
        relative
    );
    let before = saved_settings_row(&sql);
    assert_eq!(before.0, 2);
    assert_eq!(
        serde_json::from_str::<Value>(&before.1).unwrap()["storage"]["tempDirectory"],
        relative
    );

    let native_unit_width = if cfg!(windows) { 2 } else { 1 };
    let path = format!(
        "{}xx",
        "d/".repeat(NativePath::STORAGE_BYTE_LIMIT / native_unit_width / 2 - 1)
    );
    assert!(NativePath::fits_storage_byte_limit(std::path::Path::new(
        &path
    )));
    assert!(!NativePath::fits_storage_byte_limit(
        &database.parent().unwrap().join(&path)
    ));
    let patch = |revision: &str, key: &str| json!({"expectedRevision":revision,"set":{"storage":{(key):path}}});
    let (status, stale) =
        atomic_settings_response(&app, "PATCH", patch("1", "incomingDirectory")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(stale["error"]["code"], "SETTINGS_CONFLICT");
    assert_eq!(stale["error"]["details"]["actualRevision"], "2");

    for key in ["incomingDirectory", "tempDirectory"] {
        let (status, invalid) = atomic_settings_response(&app, "PATCH", patch("2", key)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(invalid["error"]["code"], "INVALID_ARGUMENT");
        let issues = invalid["error"]["details"]["issues"].as_array().unwrap();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0]["key"], format!("storage.{key}"));
        assert_eq!(issues[0]["code"], "invalid-value");
        assert_eq!(saved_settings_row(&sql), before);
    }
}

#[tokio::test]
async fn settings_after_persistence_shutdown_return_http_503() {
    let (app, core, _, _) = atomic_settings_router();
    assert_eq!(
        atomic_settings_response(&app, "GET", Value::Null).await.0,
        StatusCode::OK
    );
    core.drain_persistence().await.unwrap();
    for (method, body) in [
        ("GET", Value::Null),
        (
            "PATCH",
            json!({"expectedRevision":"1","set":{"network":{"nickname":"Sample Client"}}}),
        ),
    ] {
        let (status, error) = atomic_settings_response(&app, method, body).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{error}");
        assert_eq!(error["error"]["code"], "PERSISTENCE_CLOSING");
    }
}

#[tokio::test]
async fn admitted_event_stream_closes_without_replay_when_shutdown_precedes_its_first_poll() {
    let core =
        Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
    let (shutdown, _) = watch::channel(false);
    let app = router_with_shutdown(
        core,
        RestServerSettings {
            api_key: "secret".to_owned(),
            web_root_dir: None,
        },
        Some(shutdown.clone()),
    );
    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/events")
                .header("X-API-Key", "secret")
                .header("Last-Event-ID", "0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    shutdown.send_replace(true);
    assert_eq!(response.status(), StatusCode::OK);
    let body = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        to_bytes(response.into_body(), 4096),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(body.is_empty());
}

#[tokio::test]
async fn shared_root_mutations_report_closed_persistence() {
    let root = unique_test_dir("closed-root-owner");
    let core =
        Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
    core.drain_persistence().await.unwrap();
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".into(),
            web_root_dir: None,
        },
    );
    for (method, uri, body) in [
        (
            "PATCH",
            "/api/v1/library/roots/1".to_owned(),
            json!({"watchEnabled":true}).to_string(),
        ),
        (
            "POST",
            "/api/v1/library/roots".to_owned(),
            json!({"path":root}).to_string(),
        ),
        (
            "DELETE",
            "/api/v1/library/roots/1".to_owned(),
            String::new(),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("X-API-Key", "secret")
                    .header("Content-Type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let value: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(value["error"]["code"], "PERSISTENCE_CLOSING");
    }
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test]
async fn app_shutdown_requires_confirmation_and_signals_daemon() {
    let core =
        Arc::new(EmulebbCore::new_in_memory("test", FileIndex::in_memory().unwrap()).unwrap());
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let app = router_with_shutdown(
        core,
        RestServerSettings {
            api_key: "secret".to_string(),
            web_root_dir: None,
        },
        Some(shutdown_tx),
    );

    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/app/shutdown")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"confirmShutdown":false}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
    assert!(!*shutdown_rx.borrow());

    let accepted = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/app/shutdown")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"confirmShutdown":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::OK);
    let body = to_bytes(accepted.into_body(), usize::MAX).await.unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value["data"]["ok"], true);
    assert!(shutdown_rx.changed().await.is_ok());
    assert!(*shutdown_rx.borrow());
    for (uri, key, expected) in [
        ("/healthz", "", StatusCode::SERVICE_UNAVAILABLE),
        ("/api/v1/events", "secret", StatusCode::SERVICE_UNAVAILABLE),
        ("/api/v1/app", "secret", StatusCode::SERVICE_UNAVAILABLE),
        ("/api/v1/app", "wrong", StatusCode::UNAUTHORIZED),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("X-API-Key", key)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected, "{uri}");
    }
}

#[tokio::test]
async fn diagnostic_bundle_is_returned_inline_without_daemon_persistence() {
    let capture_started_at = time::OffsetDateTime::now_utc().unix_timestamp();
    let runtime_dir = unique_test_dir("diagnostic-bundle");
    let transfer_root = runtime_dir.join("transfers");
    let core = Arc::new(
        EmulebbCore::new("test", FileIndex::in_memory().unwrap(), &transfer_root).unwrap(),
    );
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".to_string(),
            web_root_dir: None,
        },
    );

    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/diagnostics/bundles")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"confirmCapture":false,"maxBytes":4194304}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::BAD_REQUEST);

    let invalid_budget = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/diagnostics/bundles")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"confirmCapture":true,"maxBytes":65535}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(invalid_budget.status(), StatusCode::BAD_REQUEST);

    let accepted = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/diagnostics/bundles")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"confirmCapture":true,"maxBytes":4194304}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::OK);
    assert_eq!(
        accepted.headers().get("content-type").unwrap(),
        "application/json"
    );
    let content_length = accepted
        .headers()
        .get("content-length")
        .unwrap()
        .to_str()
        .unwrap()
        .parse::<usize>()
        .unwrap();
    let body = to_bytes(accepted.into_body(), usize::MAX).await.unwrap();
    assert_eq!(content_length, body.len());
    assert!(body.len() <= 4_194_304);
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert!(value.get("fullMemory").is_none());
    assert!(value.get("fullMemoryIncluded").is_none());
    assert!(value.get("path").is_none());
    assert!(value.get("byteCount").is_none());
    assert_eq!(value["schema"], "emulebb.diagnostic-bundle.v8");
    let captured_at = value["capturedAt"].as_i64().unwrap();
    assert!(
        (capture_started_at..=time::OffsetDateTime::now_utc().unix_timestamp())
            .contains(&captured_at)
    );
    assert_eq!(value["budget"]["maxBytes"], 4_194_304);
    assert_eq!(value["budget"]["encodedBytes"], body.len());
    assert_eq!(value["summary"]["artifactFileCount"], 0);
    assert_eq!(
        value["summary"]["missingArtifactFamilies"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(!runtime_dir.join("diagnostics").exists());

    let bundle = &value;
    assert_eq!(bundle["schema"], "emulebb.diagnostic-bundle.v8");
    assert!(bundle.get("memory").is_none());
    assert_eq!(bundle["settingsProvenance"]["apiKeyIncluded"], true);
    assert_eq!(bundle["settingsProvenance"]["sensitiveValues"], "exact");
    assert_eq!(bundle["settingsProvenance"]["apiKey"], "secret");
    assert!(bundle["status"].is_object());
    assert!(bundle.get("runtimeDiagnostics").is_none());
    let writer = &bundle["status"]["runtimeDiagnostics"]["diagnosticWriter"];
    let enabled = cfg!(feature = "packet-diagnostics");
    assert_eq!(writer["enabled"], enabled);
    assert_eq!(writer["configured"], false);
    assert_eq!(writer["initialized"], false);
    let issues = &bundle["diagnosticHealth"]["writerIssues"];
    if enabled {
        assert_eq!(issues, &json!([{"code": "diagnosticWriterNotConfigured"}]));
    } else {
        assert_eq!(issues, &json!([]));
    }
    assert!(bundle["settings"].is_object());
    assert!(bundle["recentLogs"]["items"].is_array());
    assert!(bundle["operationalSnapshots"]["servers"]["items"].is_array());
    assert!(bundle["operationalSnapshots"]["libraryFiles"]["items"].is_array());
    assert!(bundle["operationalSnapshots"]["searches"]["items"].is_array());
    assert!(bundle["operationalSnapshots"]["downloads"]["items"].is_array());
    assert!(bundle["operationalSnapshots"]["uploads"]["items"].is_array());
    assert!(bundle["operationalSnapshots"]["uploadQueue"]["items"].is_array());
    assert!(bundle["diagnosticArtifacts"]["families"].is_array());
    assert_eq!(bundle["limits"]["artifactFamilies"], 1);
    assert_eq!(bundle["limits"]["serverSnapshots"], 512);
    assert_eq!(bundle["limits"]["libraryFileSnapshots"], 200);
    assert_eq!(bundle["limits"]["searchSnapshots"], 64);
    assert_eq!(bundle["limits"]["searchResultsPerSnapshot"], 128);
    assert_eq!(bundle["limits"]["downloadSnapshots"], 200);
    assert_eq!(bundle["limits"]["uploadSnapshots"], 200);
    assert_eq!(bundle["limits"]["uploadQueueSnapshots"], 200);
    assert!(serde_json::to_string(&bundle).unwrap().contains("secret"));
}

#[tokio::test]
async fn diagnostic_crash_test_requires_confirmation() {
    let denied = test_router()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/diagnostics/crash-tests")
                .header("X-API-Key", "secret")
                .header("Content-Type", "application/json")
                .body(Body::from(r#"{"confirmCrash":false}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn diagnostic_capture_slot_follows_response_frames_and_their_clones() {
    use http_body_util::BodyExt;
    let app = test_router();
    let request = || {
        Request::builder()
            .method("POST")
            .uri("/api/v1/diagnostics/bundles")
            .header("X-API-Key", "secret")
            .header("Content-Type", "application/json")
            .body(Body::from(r#"{"confirmCapture":true,"maxBytes":4194304}"#))
            .unwrap()
    };
    let response = app.clone().oneshot(request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key("retry-after"));
    let mut body = response.into_body();
    let frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert!(!frame.is_empty());
    let retained = frame.clone();
    drop(frame);
    drop(body);
    let blocked = app.clone().oneshot(request()).await.unwrap();
    assert_eq!(blocked.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(blocked.headers().get_all("retry-after").iter().count(), 1);
    assert_eq!(blocked.headers()["retry-after"], "1");
    assert_eq!(blocked.headers()["cache-control"], "no-store");
    assert_eq!(blocked.headers()["x-contract-version"], "2.0.0");
    let rejected: Value =
        serde_json::from_slice(&to_bytes(blocked.into_body(), usize::MAX).await.unwrap()).unwrap();
    assert_eq!(rejected["error"]["code"], "SERVICE_BUSY");
    let status = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/status")
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(status.status(), StatusCode::OK);
    drop(status);
    drop(retained);
    let next = app.oneshot(request()).await.unwrap();
    assert_eq!(next.status(), StatusCode::OK);
    assert!(!next.headers().contains_key("retry-after"));
}

#[tokio::test]
async fn failed_diagnostic_capture_releases_its_slot() {
    let (app, core, _, _) = atomic_settings_router();
    core.drain_persistence().await.unwrap();
    for _ in 0..2 {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/diagnostics/bundles")
                    .header("X-API-Key", "secret")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"confirmCapture":true,"maxBytes":4194304}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(!response.headers().contains_key("retry-after"));
        let value: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(value["error"]["code"], "PERSISTENCE_CLOSING");
    }
}

#[tokio::test]
async fn snapshot_returns_bounded_emulebb_polling_shape() {
    let runtime_dir = unique_test_dir("snapshot");
    let transfer_root = runtime_dir.join("transfers");
    let library_dir = runtime_dir.join("library");
    std::fs::create_dir_all(&library_dir).unwrap();
    let first_file = library_dir.join("First.Snapshot.bin");
    let second_file = library_dir.join("Second.Snapshot.bin");
    std::fs::write(&first_file, b"first snapshot payload").unwrap();
    std::fs::write(&second_file, b"second snapshot payload").unwrap();
    let core = Arc::new(
        EmulebbCore::new("test", FileIndex::in_memory().unwrap(), &transfer_root).unwrap(),
    );
    core.create_library_root(&library_dir.display().to_string(), false)
        .await
        .unwrap()
        .unwrap();
    core.share_local_file(LocalShareCreate {
        path: first_file.display().to_string(),
        name: None,
    })
    .await
    .unwrap();
    core.share_local_file(LocalShareCreate {
        path: second_file.display().to_string(),
        name: None,
    })
    .await
    .unwrap();
    // The root creates an independent scan. This shape test needs a settled
    // fixture; retained-capacity refusal has its own response-level regression.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let scan = core.library_scan();
            if !scan.reload_progress.running
                && !scan.reload_progress.pending
                && scan.hashing_count == 0
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let definition = emulebb_metadata::MetadataServerCreate {
        address: "192.0.2.20".to_string(),
        port: 4661,
        priority: "normal".into(),
        static_server: true,
        enabled: true,
    };
    core.create_server_resource(&definition).await.unwrap();
    core.import_server_resource(&emulebb_metadata::MetadataServerImport {
        address: definition.address,
        port: definition.port,
        name: Some("snapshot-server".to_string()),
    })
    .await
    .unwrap();
    let app = router(
        core,
        RestServerSettings {
            api_key: "secret".to_string(),
            web_root_dir: None,
        },
    );

    let upload_request = |uri: &'static str| {
        app.clone().oneshot(
            Request::builder()
                .uri(uri)
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
    };
    let active = upload_request("/api/v1/uploads").await.unwrap();
    assert_eq!(active.status(), StatusCode::OK);
    let waiting = upload_request("/api/v1/upload-queue").await.unwrap();
    assert_eq!(waiting.status(), StatusCode::OK);
    let saturated = upload_request("/api/v1/uploads").await.unwrap();
    assert_eq!(saturated.status(), StatusCode::SERVICE_UNAVAILABLE);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/snapshot?limit=1")
                .header("X-API-Key", "secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let value: Value = serde_json::from_slice(&body).unwrap();
    let data = &value["data"];
    assert_eq!(data["app"]["name"], "eMuleBB");
    assert_eq!(data["status"]["lifecycle"]["state"], "running");
    assert_eq!(data["downloads"], json!({"unfinished":0,"completed":0}));
    assert_eq!(data["status"]["servers"]["serverCount"], 1);
    assert!(data.get("uploads").is_none());
    assert!(data.get("uploadQueue").is_none());
    assert!(data["kad"].is_object());
    assert!(data["network"]["ports"].is_object());
    assert!(data["network"]["binding"].is_object());
    assert!(data["network"]["vpnGuard"].is_object());
    assert!(data["logs"].as_array().unwrap().len() <= 1);
    drop(active);
    let recovered = upload_request("/api/v1/uploads").await.unwrap();
    assert_eq!(recovered.status(), StatusCode::OK);
    drop(waiting);
}

#[tokio::test]
async fn ban_management_requires_authentication_and_never_widens_malformed_scope() {
    let app = test_router();
    let id = "12345678-1234-4234-8234-123456789abc";
    let revoke = format!("/api/v1/bans/{id}/operations/revoke");
    for (method, uri) in [("GET", "/api/v1/bans"), ("POST", &revoke)] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
    for query in [
        "limit=0",
        "limit=101",
        "limit=1&limit=2",
        "countTotal=true",
        "cursor=bad",
        &format!("cursor={}", hex::encode(format!("uploads|{id}"))),
    ] {
        let (status, _) = request(&app, "GET", &format!("/api/v1/bans?{query}"), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
    }
    for bad in ["not-a-uuid", &id.to_ascii_uppercase(), &id.replace('-', "")] {
        let path = format!("/api/v1/bans/{bad}/operations/revoke");
        assert_eq!(
            request(&app, "POST", &path, None).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        request(&app, "POST", &revoke, Some(json!({"scope":"ipv4"})))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    for collection in ["uploads", "upload-queue"] {
        for operation in ["ban", "unban"] {
            let url = format!("/api/v1/{collection}/{id}/operations/{operation}");
            assert_eq!(
                request(&app, "POST", &format!("{url}?scope=peer"), None)
                    .await
                    .0,
                StatusCode::BAD_REQUEST
            );
            for body in [
                " \r\n\t",
                "\x0c",
                "[]",
                r#"["peer"]"#,
                "{}{}",
                r#"{"unknown":"peer"}"#,
                r#"{"scope":"peer","scope":"ipv4"}"#,
                r#"{"scope":null}"#,
                r#"{"scope":"both"}"#,
                r#"{"scope":"legacy"}"#,
                r#"{"scope":{"ipv4":null}}"#,
                r#"{"scope":["peer"]}"#,
                r#"{"scope":""}"#,
            ] {
                let response = app
                    .clone()
                    .oneshot(
                        Request::builder()
                            .method("POST")
                            .uri(&url)
                            .header("X-API-Key", "secret")
                            .header("Content-Type", "application/json")
                            .body(Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
            }
            for payload in [json!({}), json!({"scope":"peer"}), json!({"scope":"ipv4"})] {
                assert_eq!(
                    request(&app, "POST", &url, Some(payload)).await.0,
                    StatusCode::NOT_FOUND
                );
            }
        }
    }
}

#[tokio::test]
async fn upload_queue_cursors_are_scoped_and_departed_anchors_require_refresh() {
    let app = test_router();
    let id = "12345678-1234-4234-8234-123456789abc";
    for (uri, status) in [
        (
            "/api/v1/upload-queue?limit=0".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/api/v1/upload-queue?limit=201".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!(
                "/api/v1/upload-queue?cursor={}",
                hex::encode(format!("other-collection|{id}"))
            ),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!(
                "/api/v1/upload-queue?cursor={}",
                hex::encode(format!("upload-queue|{id}"))
            ),
            StatusCode::CONFLICT,
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&uri)
                    .header("X-API-Key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status, "{uri}");
        if status == StatusCode::CONFLICT {
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            let value: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(value["error"]["code"], "CURSOR_EXPIRED");
            assert!(
                value["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("refresh")
            );
        }
    }
}

#[tokio::test]
async fn uploads_and_upload_queue_use_canonical_envelopes() {
    let app = test_router();
    for path in ["/api/v1/uploads", "/api/v1/upload-queue"] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("X-API-Key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["data"].as_array().unwrap().len(), 0);
        assert!(value["meta"].get("total").is_none());
        assert_eq!(value["meta"]["hasMore"], false);
        assert!(value["meta"]["nextCursor"].is_null());
    }

    for collection in ["uploads", "upload-queue"] {
        let cursor = hex::encode(format!("{collection}|12345678-1234-4234-8234-123456789abc"));
        let other = if collection == "uploads" {
            "upload-queue"
        } else {
            "uploads"
        };
        let foreign = hex::encode(format!("{other}|12345678-1234-4234-8234-123456789abc"));
        for (query, expected) in [
            ("limit=1&countTotal=true".to_owned(), StatusCode::OK),
            ("limit=0".to_owned(), StatusCode::BAD_REQUEST),
            ("limit=201".to_owned(), StatusCode::BAD_REQUEST),
            (format!("cursor={foreign}"), StatusCode::BAD_REQUEST),
            (format!("cursor={cursor}"), StatusCode::CONFLICT),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/v1/{collection}?{query}"))
                        .header("X-API-Key", "secret")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            assert_eq!(status, expected, "{}", String::from_utf8_lossy(&body));
            let value: Value = serde_json::from_slice(&body).unwrap();
            if expected == StatusCode::OK {
                assert_eq!(value["meta"]["total"], 0);
                assert_eq!(value["meta"]["hasMore"], false);
                assert!(value["meta"]["nextCursor"].is_null());
            }
        }
    }

    for (path, expected_message) in [
        (
            "/api/v1/uploads/12345678-1234-4234-8234-123456789abc",
            "active upload client not found",
        ),
        (
            "/api/v1/upload-queue/12345678-1234-4234-8234-123456789abc",
            "upload queue client not found",
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("X-API-Key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["error"]["message"], expected_message);
    }

    for path in [
        "/api/v1/uploads/12345678-1234-4234-8234-123456789abc/operations/remove",
        "/api/v1/uploads/12345678-1234-4234-8234-123456789abc/operations/release-slot",
        "/api/v1/uploads/12345678-1234-4234-8234-123456789abc/operations/add-friend",
        "/api/v1/uploads/12345678-1234-4234-8234-123456789abc/operations/remove-friend",
        "/api/v1/uploads/12345678-1234-4234-8234-123456789abc/operations/ban",
        "/api/v1/uploads/12345678-1234-4234-8234-123456789abc/operations/unban",
        "/api/v1/upload-queue/12345678-1234-4234-8234-123456789abc/operations/remove",
        "/api/v1/upload-queue/12345678-1234-4234-8234-123456789abc/operations/release-slot",
        "/api/v1/upload-queue/12345678-1234-4234-8234-123456789abc/operations/add-friend",
        "/api/v1/upload-queue/12345678-1234-4234-8234-123456789abc/operations/remove-friend",
        "/api/v1/upload-queue/12345678-1234-4234-8234-123456789abc/operations/ban",
        "/api/v1/upload-queue/12345678-1234-4234-8234-123456789abc/operations/unban",
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("X-API-Key", "secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}
