//! Late OP_SERVERIDENT must not turn local socket writes into phantom offers.

use std::time::Instant;

use super::*;
use crate::ed2k_server::{Ed2kOfferFilePublishPhase, send_due_offer_files_advertisement};

struct Publisher {
    session: ServerSession,
    peer: TcpStream,
    context: BackgroundTestContext,
    route: TestServerReachability,
    expected: HashSet<[u8; 16]>,
    indexed: HashSet<[u8; 16]>,
    packets: Vec<usize>,
}

impl Publisher {
    async fn login(count: usize) -> Self {
        let (mut session, peer) = connected_background_test_session().await;
        session.trace_role = "background";
        let context = background_test_context(Arc::clone(&session.state), Duration::from_secs(5));
        let route = active_server_reachability(&context.reachability_authority);
        let entries: Vec<_> = (1..=count)
            .map(|n| Ed2kSharedEntry {
                file_hash: format!("{n:032x}"),
                display_name: format!("sample-{n}.bin"),
                ..background_offer_file()
            })
            .collect();
        let expected = entries.iter().map(|f| f.parsed_hash().unwrap().0).collect();
        *context.shared_catalog.write().await = IndexedSharedCatalog::from_entries(entries);
        let mut test = Self {
            session,
            peer,
            context,
            route,
            expected,
            indexed: HashSet::new(),
            packets: Vec::new(),
        };
        test.receive(OP_IDCHANGE, &[192, 0, 2, 1]).await;
        assert!(test.session.login_accepted);
        assert!(!test.session.offer_files_publish_due());
        test
    }

    async fn receive(&mut self, opcode: u8, payload: &[u8]) {
        self.peer
            .write_all(&encode_packet(opcode, payload, false).unwrap())
            .await
            .unwrap();
        let packet = self.session.read_packet().await.unwrap().unwrap();
        handle_server_packet(
            &mut self.session,
            packet,
            &self.context,
            &self.route.writer,
            false,
        )
        .await
        .unwrap();
    }

    async fn ident(&mut self, batch: u32, soft: u32) {
        self.ident_with_interval(batch, soft, 500).await;
    }

    async fn ident_with_interval(&mut self, batch: u32, soft: u32, interval_ms: u32) {
        let mut payload = vec![0u8; 22];
        payload.extend_from_slice(&5u32.to_le_bytes());
        push_server_ident_named_u32(&mut payload, "offerfiles_v", 1);
        push_server_ident_named_u32(&mut payload, "offerfiles_batch_max", batch);
        push_server_ident_named_u32(&mut payload, "offerfiles_min_interval_ms", interval_ms);
        push_server_ident_numeric_u32(&mut payload, ST_SOFTFILES, soft);
        push_server_ident_numeric_u32(&mut payload, ST_HARDFILES, 5000);
        self.receive(OP_SERVERIDENT, &payload).await;
    }

    async fn timeout(&mut self) {
        // Use the same timeout transition as the background driver.
        self.session.offer_files_negotiation_deadline = Some(Instant::now());
        assert!(self.session.offer_files_negotiation_timeout_due());
        self.session
            .request_offer_files_negotiation_fallback()
            .await;
    }

    async fn tick(&mut self, cap: usize) {
        if let Some(sent) = self.session.offer_files_sent_at {
            let spacing = match self.session.offer_files_pacing {
                OfferFilesPacingMode::Legacy { .. } => Duration::from_secs(60),
                OfferFilesPacingMode::Negotiated(_) => Duration::from_millis(500),
                OfferFilesPacingMode::AwaitingCapability => panic!("negotiation restarted"),
            };
            assert_eq!(self.session.offer_files_wakeup_at(), Some(sent + spacing));
            // Advance only the next due tick, after checking its actual wire anchor.
            self.session.offer_files_next_publish_at = Some(Instant::now());
        }
        let stats = send_due_offer_files_advertisement(
            &mut self.session,
            &self.context.shared_catalog,
            self.context.bind_ip,
            self.context.hello_identity.tcp_port,
        )
        .await
        .unwrap()
        .expect("scheduled offer");
        if stats.entries_sent == 0 {
            assert!(!stats.session_pump_active);
            return;
        }
        let (opcode, payload) = read_client_frame(&mut self.peer).await;
        assert_eq!(opcode, OP_OFFERFILES);
        // These two stock packet types share the counted file record format.
        let files = decode_search_result_page(&payload).unwrap().files;
        assert_eq!(stats.entries_sent, files.len());
        self.packets.push(files.len());
        // Both maintained servers ignore the entire packet above batch_max
        // but below the hard limit, without an acknowledgement or disconnect.
        assert!(files.len() < 5000);
        if files.len() <= cap {
            for file in files {
                assert!(self.expected.contains(&file.file_hash.0));
                assert!(
                    self.indexed.insert(file.file_hash.0),
                    "repeated accepted hash"
                );
            }
        }
    }

    async fn drain(&mut self, cap: usize) {
        self.check_index().await;
        while self.session.offer_files_wakeup_at().is_some() {
            assert!(self.packets.len() < 16, "unbounded retry");
            self.tick(cap).await;
            self.check_index().await;
        }
    }

    async fn check_index(&self) {
        let state = self.session.state.read().await;
        assert!(state.connected);
        let progress = state.offer_files_progress;
        assert_eq!(
            progress.published_entries,
            self.indexed.len(),
            "credited {} but indexed {} after {:?} on the same session",
            progress.published_entries,
            self.indexed.len(),
            self.packets
        );
        // Totals are first measured by the offer pump, not by login.
        let selected = if self.packets.is_empty() {
            0
        } else {
            self.expected.len()
        };
        assert_eq!(progress.total_entries, selected);
        assert_eq!(progress.pending_entries, selected - self.indexed.len());
        assert_eq!(self.session.offer_files_published_hashes, self.indexed);
        assert_eq!(
            self.session.offer_files_distinct_published_hashes.len(),
            self.indexed.len()
        );
        let publication = state.offer_files_publication.clone();
        drop(state);
        let catalog = self.context.shared_catalog.read().await;
        for hash in &self.expected {
            let key = Ed2kHash(*hash);
            let status = publication.status(&key);
            let recorded = status.as_ref().and_then(|s| s.last_success_at_ms);
            let indexed = self.indexed.contains(hash);
            assert_eq!(
                status.is_some_and(|s| s.phase == Ed2kOfferFilePublishPhase::Published),
                indexed
            );
            assert_eq!(recorded.is_some(), indexed);
            let entry = catalog.entry_by_hash(&key).unwrap();
            assert_eq!(entry.publish.last_ed2k_publish_unix_ms > 0, indexed);
        }
    }
}

#[tokio::test]
async fn standalone_ident_limits_bound_classic_offers_without_negotiation_tags() {
    // Same six-file catalogs and independent limits as aMule #3107.
    for (soft, hard, batches) in [(4, 100, &[4][..]), (5, 3, &[2, 2, 1][..])] {
        let mut test = Publisher::login(6).await;
        let mut payload = vec![0u8; 22];
        payload.extend_from_slice(&2u32.to_le_bytes());
        push_server_ident_numeric_u32(&mut payload, ST_SOFTFILES, soft);
        push_server_ident_numeric_u32(&mut payload, ST_HARDFILES, hard);
        test.receive(OP_SERVERIDENT, &payload).await;
        assert!(test.session.offer_files_publish_due());
        test.drain((hard - 1) as usize).await;
        assert_eq!(test.packets, batches);
        assert_eq!(test.indexed.len(), soft as usize);
        let state = test.session.state.read().await;
        assert_eq!(state.offer_files_mode.as_deref(), Some("legacy"));
        assert_eq!(state.server_soft_files, Some(soft));
        assert_eq!(state.server_hard_files, Some(hard));
    }
}

#[tokio::test]
async fn late_small_limit_recovers_every_hash_without_accelerating() {
    let mut test = Publisher::login(401).await;
    let deadline = test.session.offer_files_negotiation_deadline.unwrap();
    tokio::time::sleep_until(deadline.into()).await;
    assert!(test.session.offer_files_negotiation_timeout_due());
    test.session
        .request_offer_files_negotiation_fallback()
        .await;
    test.tick(50).await;
    assert_eq!(test.packets, [200]);
    assert!(test.indexed.is_empty());
    tokio::time::sleep_until((deadline + Duration::from_secs(1)).into()).await;
    test.ident(50, 1000).await;
    test.drain(50).await;
    assert_eq!(test.packets, [200, 50, 50, 50, 50, 50, 50, 50, 50, 1]);
    assert_eq!(test.indexed, test.expected);
    assert_eq!(
        test.session.state.read().await.offer_files_mode.as_deref(),
        Some("legacy")
    );
}

#[tokio::test]
async fn timely_absent_and_late_compatible_limits_keep_their_original_pacing() {
    for (early, late, cap) in [(true, false, 50), (false, false, 200), (false, true, 200)] {
        let mut test = Publisher::login(401).await;
        if early {
            test.ident(50, 1000).await;
        } else {
            test.timeout().await;
        }
        test.tick(cap).await;
        if late {
            test.ident(200, 1000).await;
            test.ident(50, 1000).await;
        }
        test.drain(cap).await;
        assert_eq!(test.indexed, test.expected);
        assert_eq!(test.packets.len(), 401_usize.div_ceil(cap));
        let mode = if early { "negotiatedV1" } else { "legacy" };
        assert_eq!(
            test.session.state.read().await.offer_files_mode.as_deref(),
            Some(mode)
        );
    }
}

#[tokio::test]
async fn late_ident_extends_a_pending_deadline_from_the_actual_send() {
    let mut test = Publisher::login(401).await;
    test.timeout().await;
    test.tick(200).await;
    let sent = test.session.offer_files_sent_at.unwrap();
    assert_eq!(
        test.session.offer_files_wakeup_at(),
        Some(sent + Duration::from_secs(60))
    );

    // The first packet fit. Nothing is requeued to recalculate the deadline.
    test.ident_with_interval(200, 1000, 120_000).await;
    let due = sent + Duration::from_secs(120);
    assert_eq!(test.session.offer_files_wakeup_at(), Some(due));
    test.ident(50, 1000).await;
    test.session.request_offer_files_publish();
    assert_eq!(test.session.offer_files_wakeup_at(), Some(due));
    assert!(!test.session.offer_files_publish_due());
    test.check_index().await;
    let state = test.session.state.read().await;
    assert_eq!(state.offer_files_mode.as_deref(), Some("legacy"));
    assert_eq!(state.offer_files_min_interval_ms, Some(120_000));
    assert_eq!(state.offer_files_batch_max, Some(200));
}

#[tokio::test]
async fn late_ident_does_not_start_idle_work_or_relax_a_stricter_wait() {
    for (opt_in, batch, seconds) in [(true, 200, 120), (true, 0, 60), (false, 200, 60)] {
        let mut test = Publisher::login(1).await;
        if opt_in {
            test.timeout().await;
        } else {
            test.session.configure_offer_files_capability(false);
            test.session.begin_offer_files_publishing().await;
        }
        test.tick(200).await;
        assert!(test.session.offer_files_wakeup_at().is_none());
        let sent = test.session.offer_files_sent_at.unwrap();
        test.ident_with_interval(batch, 1000, 120_000).await;
        assert!(test.session.offer_files_wakeup_at().is_none());
        test.session.request_offer_files_publish();
        assert_eq!(
            test.session.offer_files_wakeup_at(),
            Some(sent + Duration::from_secs(seconds))
        );
        let later = sent + Duration::from_secs(150);
        test.session.offer_files_next_publish_at = Some(later);
        test.session.request_offer_files_publish();
        assert_eq!(test.session.offer_files_wakeup_at(), Some(later));
    }
}

#[tokio::test]
async fn late_limit_after_exhaustion_requeues_only_unindexed_batches_once() {
    let mut test = Publisher::login(401).await;
    test.timeout().await;
    for _ in 0..3 {
        test.tick(50).await;
    }
    assert_eq!(test.packets, [200, 200, 1]);
    assert_eq!(test.indexed.len(), 1);
    assert!(test.session.offer_files_wakeup_at().is_none());
    test.ident(50, 1000).await;
    test.check_index().await;
    test.tick(50).await;
    test.ident(200, 1000).await;
    test.drain(50).await;
    assert_eq!(test.indexed, test.expected);
    assert_eq!(test.packets, [200, 200, 1, 50, 50, 50, 50, 50, 50, 50, 50]);
}

#[tokio::test]
async fn late_batch_repair_obeys_distinct_and_hard_limits_and_resets_on_reconnect() {
    let mut test = Publisher::login(401).await;
    test.timeout().await;
    test.session
        .apply_legacy_server_offer_limits(Some(155), Some(101));
    test.tick(50).await;
    assert_eq!(test.packets, [100]);
    test.ident(50, 1000).await;
    test.drain(50).await;
    assert_eq!(test.packets, [100, 50, 50, 50, 5]);
    assert_eq!(test.indexed.len(), 155);
    let state = test.session.state.read().await;
    assert_eq!(state.offer_files_batch_max, Some(50));
    assert_eq!(state.offer_files_min_interval_ms, Some(60_000));
    assert_eq!(state.offer_files_progress.pending_entries, 246);
    drop(state);
    drop(test);

    let mut next = Publisher::login(401).await;
    next.ident(200, 1000).await;
    next.drain(200).await;
    assert_eq!(next.packets, [200, 200, 1]);
    assert_eq!(next.indexed, next.expected);
}

#[tokio::test]
async fn late_limit_before_any_write_cannot_override_a_known_hard_boundary() {
    let mut test = Publisher::login(79).await;
    test.session.server_hard_files = 31;
    test.session.offer_files_negotiation_deadline = Some(Instant::now());
    test.ident(50, 1000).await;
    test.drain(50).await;
    assert_eq!(test.packets, [30, 30, 19]);
    assert_eq!(test.indexed, test.expected);
}
