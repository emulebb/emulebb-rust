use super::*;
use emulebb_metadata::{
    JobId, MetadataContentClaim, MetadataContentMetadata, MetadataContentObservation,
    MetadataContentObservationEvent, MetadataContentObservationReceipt,
};

fn login() -> Login {
    Login {
        server: "192.0.2.1:4661".parse().unwrap(),
        generation: 7,
    }
}

fn occurrence() -> MetadataSearchResultObservation {
    MetadataSearchResultObservation {
        first_seen_at_s: 10,
        last_seen_at_s: 12,
        observation_count: 2,
        observation: MetadataContentObservation {
            receipt: MetadataContentObservationReceipt {
                claim_id: 1,
                observation_id: 1,
                first_seen_at_s: 10,
                last_seen_at_s: 2000,
                observation_count: 3,
            },
            event: MetadataContentObservationEvent {
                claim: MetadataContentClaim {
                    hash: [5; 16],
                    size_bytes: Some(1024),
                },
                origin: MetadataObservationOrigin::Server,
                reporter_endpoint: Some(login().server),
                metadata: MetadataContentMetadata {
                    source_client_id: Some(77),
                    source_client_port: Some(4662),
                    ..Default::default()
                },
                observed_at_s: 2000,
            },
        },
    }
}

#[test]
fn only_a_fresh_complete_same_server_occurrence_can_name_a_callback() {
    let valid = occurrence();
    let hint =
        |row: &MetadataSearchResultObservation, now| SearchCallback::from_member(login(), row, now);
    let (source, generation) = hint(&valid, 12).unwrap().source(Ed2kHash([5; 16]));
    assert_eq!(generation, 7);
    assert_eq!(source.client_id, 77);
    assert_eq!(source.tcp_port, 4662);
    assert_eq!(source.source_server, Some(login().server.into()));
    assert!(!source.is_direct_dialable());
    assert!(hint(&valid, 11).is_none());
    assert!(
        hint(&valid, 2000).is_none(),
        "newer global history cannot refresh membership"
    );
    for reporter in [
        None,
        Some("192.0.2.2:4661".parse().unwrap()),
        Some("192.0.2.1:4662".parse().unwrap()),
    ] {
        let mut row = valid.clone();
        row.observation.event.reporter_endpoint = reporter;
        assert!(hint(&row, 12).is_none());
    }
    for origin in [
        MetadataObservationOrigin::Global,
        MetadataObservationOrigin::Kad,
    ] {
        let mut row = valid.clone();
        row.observation.event.origin = origin;
        assert!(hint(&row, 12).is_none());
    }
    for id in [None, Some(0), Some(0x0100_0000)] {
        let mut row = valid.clone();
        row.observation.event.metadata.source_client_id = id;
        assert!(hint(&row, 12).is_none());
    }
    for port in [None, Some(0)] {
        let mut row = valid.clone();
        row.observation.event.metadata.source_client_port = port;
        assert!(hint(&row, 12).is_none());
    }
}

#[test]
fn login_and_job_generations_are_independent_and_bounded() {
    let routes = SearchCallbacks::default();
    routes.dispatched(1, Some(login()));
    routes.dispatched(
        1,
        Some(Login {
            generation: 8,
            ..login()
        }),
    );
    routes.dispatched(1, Some(login()));
    assert_eq!(routes.logins.lock()[&1], None);
    for id in 2..=MAX_LOGINS as i64 + 2 {
        routes.dispatched(id, Some(login()));
    }
    assert_eq!(routes.logins.lock().len(), MAX_LOGINS);
    assert!(!routes.logins.lock().contains_key(&1));

    let token = |id| JobToken {
        job_id: JobId::new(id).unwrap(),
        generation: 1,
    };
    let mut hint = SearchCallback::from_member(login(), &occurrence(), 12).unwrap();
    routes.admit(token(1), hint);
    assert!(routes.take(token(1)).is_none(), "expired at selection");
    hint.seen = OffsetDateTime::now_utc().unix_timestamp();
    for id in 1..=MAX_PENDING as i64 + 1 {
        routes.admit(token(id), hint);
    }
    assert_eq!(routes.pending.lock().len(), MAX_PENDING);
    assert!(routes.take(token(1)).is_none());
    assert!(
        routes
            .take(JobToken {
                generation: 2,
                ..token(2)
            })
            .is_none()
    );
    assert!(routes.take(token(2)).is_some());
    assert!(routes.take(token(2)).is_none());
    routes.retire();
    assert!(routes.pending.lock().is_empty());
    assert!(routes.logins.lock().values().all(Option::is_none));
}
