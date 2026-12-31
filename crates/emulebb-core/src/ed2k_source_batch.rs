use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use emulebb_ed2k::ed2k_server::{
    Ed2kServerSourceBatchTarget, Ed2kUdpSourceBatchTarget, supports_tcp_source_size,
};
use emulebb_kad_proto::Ed2kHash;

use crate::{CoreState, Transfer};

mod connected;
mod kad;
mod settlement;
pub(crate) use connected::ConnectedSourceWalk;
pub(crate) use kad::{KadSourceHistory, claim_kad_source_refresh};
pub(crate) use settlement::{SourceDelivery, UdpSourceRequest};

/// Discovery needs scalar job authority, not a hydrated execution or UI row.
#[derive(Clone, Debug)]
pub(crate) struct DownloadSourceTarget {
    pub token: emulebb_metadata::JobToken,
    pub hash: String,
    pub size_bytes: u64,
}
impl From<&Transfer> for DownloadSourceTarget {
    fn from(transfer: &Transfer) -> Self {
        Self {
            token: transfer.job_token(),
            hash: transfer.hash.clone(),
            size_bytes: transfer.size_bytes,
        }
    }
}

pub(crate) const ED2K_SERVER_UDP_SOURCE_BATCH_COOLDOWN: Duration = Duration::from_secs(30 * 60);
pub(crate) const ED2K_CONNECTED_SERVER_SOURCE_COOLDOWN: Duration = Duration::from_secs(15 * 60);
pub(crate) const ED2K_CONNECTED_SERVER_SOURCE_FRAME_INTERVAL: Duration =
    Duration::from_secs(15 * (16 + 4));
pub(crate) const ED2K_CONNECTED_SERVER_SOURCE_FRAME_MAX_FILES: usize = 15;
pub(crate) const ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN: Duration = Duration::from_secs(60 * 60);
const ED2K_KAD_SOURCE_REASK_MAX_MULTIPLIER: u8 = 7;

#[derive(Default)]
pub(crate) struct Ed2kUdpSourceWalk {
    last_queried: HashMap<Ed2kHash, Instant>,
    cursor: Option<Ed2kHash>,
    pub(crate) last_sent_at: Option<Instant>,
}

pub(crate) struct Ed2kUdpSourceBatch {
    pub targets: Vec<Ed2kUdpSourceBatchTarget>,
    pub transfers: HashMap<Ed2kHash, DownloadSourceTarget>,
}

#[derive(Clone, Debug)]
pub(crate) struct ClaimedConnectedServerSourceBatch {
    pub targets: Vec<Ed2kServerSourceBatchTarget>,
    pub transfers: HashMap<Ed2kHash, DownloadSourceTarget>,
    claimed_at: Instant,
}

impl Ed2kUdpSourceWalk {
    pub(crate) fn record_send(&mut self, hashes: &[Ed2kHash], sent_at: Instant) {
        self.last_queried
            .extend(hashes.iter().map(|&hash| (hash, sent_at)));
        self.cursor = hashes.last().copied();
        self.last_sent_at = Some(sent_at);
    }
}

impl ClaimedConnectedServerSourceBatch {
    /// A closed inbox and a capability skip both leave a provably unsent
    /// target. Never refund a frame that may have reached the server.
    pub(crate) fn release_unsent(&self, state: &mut CoreState, unsent: &[Ed2kHash]) {
        release_unsent_reservations(
            &mut state.ed2k_server_source_last_queried,
            &self.transfers,
            self.claimed_at,
            unsent,
        );
        if !self.targets.is_empty()
            && state.ed2k_server_source_last_frame_at == Some(self.claimed_at)
            && self
                .targets
                .iter()
                .all(|target| unsent.contains(&target.file_hash))
        {
            state.ed2k_server_source_last_frame_at = None;
        }
    }
}

fn release_unsent_reservations(
    reservations: &mut HashMap<String, Instant>,
    transfers: &HashMap<Ed2kHash, DownloadSourceTarget>,
    claimed_at: Instant,
    unsent: &[Ed2kHash],
) {
    for hash in unsent {
        if let Some(transfer) = transfers.get(hash)
            && reservations.get(&transfer.hash) == Some(&claimed_at)
        {
            reservations.remove(&transfer.hash);
        }
    }
}

pub(crate) fn select_ed2k_udp_source_batch(
    walk: &mut Ed2kUdpSourceWalk,
    state: &CoreState,
    current_transfer: &DownloadSourceTarget,
    current_file_hash: Ed2kHash,
    udp_source_cap: usize,
    now: Instant,
) -> Ed2kUdpSourceBatch {
    walk.last_queried.retain(|_, last_queried| {
        now.saturating_duration_since(*last_queried) < ED2K_SERVER_UDP_SOURCE_BATCH_COOLDOWN
    });

    // TCP and UDP settlement register accepted arrivals before returning
    // them. Count the same live peer identities for the requester and its
    // siblings in one registry pass, without loading historical endpoints.
    let mut counts = HashMap::new();
    if !walk.last_queried.contains_key(&current_file_hash) {
        counts.insert(current_file_hash, 0usize);
    }
    for (&hash, transfer) in &state.transfers {
        if hash != current_file_hash
            && !walk.last_queried.contains_key(&hash)
            && is_server_source_batch_transfer_candidate(transfer)
            && transfer.size_bytes != 0
        {
            counts.insert(hash, 0);
        }
    }
    if udp_source_cap != 0 && !counts.is_empty() {
        for hash in state.download_source_registry.live_candidate_files(now) {
            if let Some(count) = counts.get_mut(&hash) {
                *count += 1;
            }
        }
    }

    let mut targets = Vec::new();
    let mut transfers = HashMap::new();
    for (file_hash, count) in counts {
        if !crate::should_query_server_udp_source_supplement(count, udp_source_cap) {
            continue;
        }
        let transfer = if file_hash == current_file_hash {
            current_transfer.clone()
        } else {
            DownloadSourceTarget::from(&state.transfers[&file_hash])
        };
        targets.push(Ed2kUdpSourceBatchTarget {
            file_hash,
            file_size: transfer.size_bytes,
        });
        transfers.insert(file_hash, transfer);
    }

    targets.sort_unstable_by_key(|target| {
        (
            walk.cursor.is_some_and(|cursor| target.file_hash <= cursor),
            target.file_hash,
        )
    });
    Ed2kUdpSourceBatch { targets, transfers }
}

impl ClaimedConnectedServerSourceBatch {
    fn empty(claimed_at: Instant) -> Self {
        Self {
            targets: Vec::new(),
            transfers: HashMap::new(),
            claimed_at,
        }
    }
}

fn frame_due(state: &CoreState, now: Instant) -> bool {
    state.ed2k_server_source_last_frame_at.is_none_or(|last| {
        now.saturating_duration_since(last) >= ED2K_CONNECTED_SERVER_SOURCE_FRAME_INTERVAL
    })
}

fn claim_connected_server_source_batch(
    state: &mut CoreState,
    current_transfer: &DownloadSourceTarget,
    current_file_hash: Ed2kHash,
    server_flags: Option<u32>,
    now: Instant,
    pending: &[(Ed2kHash, DownloadSourceTarget)],
) -> ClaimedConnectedServerSourceBatch {
    let mut batch = ClaimedConnectedServerSourceBatch::empty(now);
    if !frame_due(state, now) {
        return batch;
    }
    let reserved = &mut state.ed2k_server_source_last_queried;
    reserved
        .retain(|_, at| now.saturating_duration_since(*at) < ED2K_CONNECTED_SERVER_SOURCE_COOLDOWN);

    // Prefer the scheduler's current selection, then rotate all runnable jobs
    // (active or waiting) in keyset order. Use the remaining active transfers
    // only to fill gaps in the bounded page.
    let runnable = pending
        .iter()
        .filter(|(hash, target)| {
            *hash != current_file_hash
                && state.transfers.get(hash).is_none_or(|active| {
                    active.job_token() == target.token
                        && is_server_source_batch_transfer_candidate(active)
                })
        })
        .cloned();
    let active = state
        .transfers
        .iter()
        .filter(|(hash, transfer)| {
            **hash != current_file_hash
                && transfer.size_bytes != 0
                && is_server_source_batch_transfer_candidate(transfer)
        })
        .map(|(&hash, transfer)| (hash, DownloadSourceTarget::from(transfer)));
    let selected = std::iter::once((current_file_hash, current_transfer.clone()));
    for (file_hash, transfer) in selected.chain(runnable).chain(active) {
        if !supports_tcp_source_size(server_flags, transfer.size_bytes)
            || reserved.contains_key(&transfer.hash)
        {
            continue;
        }
        reserved.insert(transfer.hash.clone(), now);
        batch.targets.push(Ed2kServerSourceBatchTarget {
            file_hash,
            file_size: transfer.size_bytes,
        });
        batch.transfers.insert(file_hash, transfer);
        if batch.targets.len() == ED2K_CONNECTED_SERVER_SOURCE_FRAME_MAX_FILES {
            break;
        }
    }
    if !batch.targets.is_empty() {
        state.ed2k_server_source_last_frame_at = Some(now);
    }
    batch
}

fn is_server_source_batch_transfer_candidate(transfer: &Transfer) -> bool {
    !matches!(
        transfer.state.as_str(),
        "completed" | "completing" | "paused" | "stopped" | "hashing" | "insufficient"
    )
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};

    use super::*;
    use crate::{CoreState, download_source_registry::DownloadSourceRegistry};

    #[test]
    fn waiting_job_can_claim_discovery_without_a_hydrated_transfer() {
        let hash = Ed2kHash::from_bytes([0x93; 16]);
        let mut state = core_state_with_transfers([]);
        let target = DownloadSourceTarget {
            token: emulebb_metadata::JobToken {
                job_id: emulebb_metadata::JobId::new(41).unwrap(),
                generation: 7,
            },
            hash: hash.to_string(),
            size_bytes: 4096,
        };
        let batch = claim_connected_server_source_batch(
            &mut state,
            &target,
            hash,
            None,
            Instant::now(),
            &[],
        );
        assert_eq!(batch.targets.len(), 1);
        assert_eq!(batch.transfers[&hash].token, target.token);
        assert!(state.transfers.is_empty());
    }

    fn observe_peer(state: &mut CoreState, hash: Ed2kHash, port: u16, now: Instant) {
        let peer =
            crate::tests::direct_test_source(hash, std::net::Ipv4Addr::new(203, 0, 113, 9), port);
        crate::EmulebbCore::observe_source_locked(state, now, hash, &peer);
    }

    #[test]
    fn udp_cooldown_starts_only_for_successfully_sent_hashes() {
        let now = Instant::now();
        let current_hash = Ed2kHash::from_bytes([0x11; 16]);
        let other_hash = Ed2kHash::from_bytes([0x22; 16]);
        let current = transfer(current_hash, "downloading", 1024);
        let other = transfer(other_hash, "queued", 2048);
        let mut state = core_state_with_transfers([current.clone(), other.clone()]);
        observe_peer(&mut state, current_hash, 4662, now);

        let mut walk = Ed2kUdpSourceWalk::default();
        let claimed = select_ed2k_udp_source_batch(
            &mut walk,
            &state,
            &DownloadSourceTarget::from(&current),
            current_hash,
            2,
            now,
        );

        assert_eq!(claimed.targets.len(), 2);
        assert!(claimed.transfers.contains_key(&current_hash));
        assert!(claimed.transfers.contains_key(&other_hash));

        assert!(walk.last_queried.is_empty());
        let sent_at = now + Duration::from_secs(1);
        walk.record_send(&[current_hash], sent_at);
        let repeated = select_ed2k_udp_source_batch(
            &mut walk,
            &state,
            &DownloadSourceTarget::from(&current),
            current_hash,
            2,
            now + ED2K_SERVER_UDP_SOURCE_BATCH_COOLDOWN,
        );
        assert_eq!(repeated.targets.len(), 1);
        assert_eq!(repeated.targets[0].file_hash, other_hash);
        let next = select_ed2k_udp_source_batch(
            &mut walk,
            &state,
            &DownloadSourceTarget::from(&current),
            current_hash,
            2,
            sent_at + ED2K_SERVER_UDP_SOURCE_BATCH_COOLDOWN,
        );
        assert_eq!(
            next.targets
                .iter()
                .map(|target| target.file_hash)
                .collect::<Vec<_>>(),
            [other_hash, current_hash]
        );
    }

    #[test]
    fn direct_source_reload_keeps_sibling_under_udp_cap() {
        let now = Instant::now();
        let current_hash = Ed2kHash([0x33; 16]);
        let sibling = Ed2kHash([0x34; 16]);
        let current = transfer(current_hash, "downloading", 1024);
        let mut state =
            core_state_with_transfers([current.clone(), transfer(sibling, "queued", 2048)]);
        observe_peer(&mut state, current_hash, 4662, now);
        observe_peer(&mut state, current_hash, 4663, now);
        let remembered = crate::tests::direct_test_source(
            sibling,
            std::net::Ipv4Addr::new(203, 0, 113, 9),
            4662,
        );
        let mut server = remembered.clone();
        server.client_id = u32::from_le_bytes(server.ip.octets());
        server.user_hash = Some([0x81; 16]);
        for source in [server, remembered] {
            state.download_source_registry.add_candidate(
                now,
                crate::download_source_registry::DownloadSourceCandidate {
                    file_hash: sibling,
                    source,
                    last_seen: now,
                },
            );
        }
        let batch = select_ed2k_udp_source_batch(
            &mut Ed2kUdpSourceWalk::default(),
            &state,
            &DownloadSourceTarget::from(&current),
            current_hash,
            2,
            now,
        );
        assert_eq!(batch.targets.len(), 1);
        assert_eq!(batch.targets[0].file_hash, sibling);
    }

    #[test]
    fn expired_peer_no_longer_counts_for_either_file() {
        let first = Ed2kHash([0x71; 16]);
        let second = Ed2kHash([0x72; 16]);
        let a = transfer(first, "downloading", 1024);
        let b = transfer(second, "downloading", 1024);
        let mut state = core_state_with_transfers([a.clone(), b.clone()]);
        let initial = Instant::now();
        let now = initial + Duration::from_secs(2 * 60 * 60);
        for hash in [first, second] {
            observe_peer(&mut state, hash, 4662, initial);
            observe_peer(&mut state, hash, 4663, now);
        }
        for (hash, transfer) in [(first, &a), (second, &b)] {
            let batch = select_ed2k_udp_source_batch(
                &mut Ed2kUdpSourceWalk::default(),
                &state,
                &DownloadSourceTarget::from(transfer),
                hash,
                2,
                now,
            );
            assert_eq!(batch.targets.len(), 2);
            assert_eq!(
                state
                    .download_source_registry
                    .candidate_count_for_file(now, hash),
                1
            );
        }
    }

    #[test]
    fn claim_skips_terminal_or_rich_transfers() {
        let now = Instant::now();
        let current_hash = Ed2kHash::from_bytes([0x33; 16]);
        let completed_hash = Ed2kHash::from_bytes([0x44; 16]);
        let insufficient_hash = Ed2kHash::from_bytes([0x45; 16]);
        let current = transfer(current_hash, "downloading", 1024);
        let completed = transfer(completed_hash, "completed", 2048);
        let insufficient = transfer(insufficient_hash, "insufficient", 2048);
        let mut state = core_state_with_transfers([current.clone(), completed, insufficient]);
        for port in 4662..=4664 {
            observe_peer(&mut state, current_hash, port, now);
        }

        let mut walk = Ed2kUdpSourceWalk::default();
        let claimed = select_ed2k_udp_source_batch(
            &mut walk,
            &state,
            &DownloadSourceTarget::from(&current),
            current_hash,
            2,
            now,
        );

        assert!(claimed.targets.is_empty());
    }

    #[test]
    fn connected_server_source_batch_paces_frames_and_per_file_reasks() {
        let now = Instant::now();
        let current_hash = Ed2kHash::from_bytes([0x55; 16]);
        let other_hash = Ed2kHash::from_bytes([0x66; 16]);
        let current = transfer(current_hash, "downloading", 1024);
        let other = transfer(other_hash, "queued", 2048);
        let mut state = core_state_with_transfers([current.clone(), other.clone()]);

        let first = claim_connected_server_source_batch(
            &mut state,
            &DownloadSourceTarget::from(&current),
            current_hash,
            None,
            now,
            &[],
        );
        assert_eq!(first.targets.len(), 2);
        assert!(first.transfers.contains_key(&current_hash));
        assert!(first.transfers.contains_key(&other_hash));

        let frame_blocked = claim_connected_server_source_batch(
            &mut state,
            &DownloadSourceTarget::from(&current),
            current_hash,
            None,
            now + Duration::from_secs(5),
            &[],
        );
        assert!(frame_blocked.targets.is_empty());

        let per_file_blocked = claim_connected_server_source_batch(
            &mut state,
            &DownloadSourceTarget::from(&current),
            current_hash,
            None,
            now + ED2K_CONNECTED_SERVER_SOURCE_FRAME_INTERVAL + Duration::from_secs(1),
            &[],
        );
        assert!(per_file_blocked.targets.is_empty());

        let refreshed = claim_connected_server_source_batch(
            &mut state,
            &DownloadSourceTarget::from(&current),
            current_hash,
            None,
            now + ED2K_CONNECTED_SERVER_SOURCE_COOLDOWN + Duration::from_secs(1),
            &[],
        );
        assert!(
            refreshed
                .targets
                .iter()
                .any(|target| target.file_hash == current_hash)
        );
    }

    #[test]
    fn legacy_server_claim_skips_large_files_without_charging_their_cooldown() {
        let hash = Ed2kHash::from_bytes([0x42; 16]);
        let file_size = emulebb_ed2k::ed2k_transfer::ED2K_LEGACY_FILE_SIZE_MAX + 1;
        let transfer = transfer(hash, "downloading", file_size);
        let mut state = core_state_with_transfers([transfer.clone()]);
        let target = DownloadSourceTarget::from(&transfer);
        let now = Instant::now();
        let legacy =
            claim_connected_server_source_batch(&mut state, &target, hash, Some(0), now, &[]);
        assert!(legacy.targets.is_empty());
        assert!(state.ed2k_server_source_last_queried.is_empty());
        assert!(state.ed2k_server_source_last_frame_at.is_none());

        let capable =
            claim_connected_server_source_batch(&mut state, &target, hash, Some(0x100), now, &[]);
        assert_eq!(capable.targets.len(), 1);
        assert_eq!(capable.targets[0].file_size, file_size);
    }

    #[test]
    fn unsent_sources_release_only_the_original_file_and_frame_reservations() {
        let hash = Ed2kHash::from_bytes([0x43; 16]);
        let other_hash = Ed2kHash::from_bytes([0x44; 16]);
        let file_size = emulebb_ed2k::ed2k_transfer::ED2K_LEGACY_FILE_SIZE_MAX + 1;
        let current = transfer(hash, "downloading", file_size);
        let other = transfer(other_hash, "queued", 1024);
        let target = DownloadSourceTarget::from(&current);
        let mut state = core_state_with_transfers([current, other]);
        let now = Instant::now();
        let tcp =
            claim_connected_server_source_batch(&mut state, &target, hash, Some(0x100), now, &[]);
        tcp.release_unsent(&mut state, &[hash]);
        assert!(
            !state
                .ed2k_server_source_last_queried
                .contains_key(&target.hash)
        );
        assert_eq!(state.ed2k_server_source_last_frame_at, Some(now));
        assert_eq!(
            state.ed2k_server_source_last_queried[&other_hash.to_string()],
            now
        );

        let later = now + ED2K_SERVER_UDP_SOURCE_BATCH_COOLDOWN;
        let tcp_later =
            claim_connected_server_source_batch(&mut state, &target, hash, Some(0x100), later, &[]);
        tcp.release_unsent(&mut state, &[hash, other_hash]);
        assert_eq!(state.ed2k_server_source_last_frame_at, Some(later));
        assert_eq!(state.ed2k_server_source_last_queried[&target.hash], later);

        tcp_later.release_unsent(&mut state, &[hash, other_hash]);
        assert_eq!(state.ed2k_server_source_last_frame_at, None);
        assert!(state.ed2k_server_source_last_queried.is_empty());
        let retry =
            claim_connected_server_source_batch(&mut state, &target, hash, Some(0x100), later, &[]);
        assert_eq!(retry.targets.len(), 2);
    }

    #[test]
    fn connected_server_source_batch_limits_frame_to_mfc_size() {
        let now = Instant::now();
        let current_hash = Ed2kHash::from_bytes([0x91; 16]);
        let current = transfer(current_hash, "downloading", 1024);
        let mut transfers = vec![current.clone()];
        for byte in 0x92..0xB0 {
            transfers.push(transfer(Ed2kHash::from_bytes([byte; 16]), "queued", 1024));
        }
        let mut state = core_state_with_transfers(transfers);

        let claimed = claim_connected_server_source_batch(
            &mut state,
            &DownloadSourceTarget::from(&current),
            current_hash,
            None,
            now,
            &[],
        );

        assert_eq!(
            claimed.targets.len(),
            ED2K_CONNECTED_SERVER_SOURCE_FRAME_MAX_FILES
        );
    }

    #[test]
    fn kad_source_refresh_uses_mfc_backoff_per_file() {
        let now = Instant::now();
        let current_hash = Ed2kHash::from_bytes([0x77; 16]);
        let other_hash = Ed2kHash::from_bytes([0x88; 16]);
        let current = transfer(current_hash, "downloading", 1024);
        let mut state = core_state_with_transfers([current]);

        assert!(claim_kad_source_refresh(&mut state, current_hash, now).is_some());
        assert!(
            claim_kad_source_refresh(&mut state, current_hash, now + Duration::from_secs(5 * 60))
                .is_none()
        );
        assert!(
            claim_kad_source_refresh(&mut state, other_hash, now + Duration::from_secs(5 * 60))
                .is_some()
        );
        assert!(
            claim_kad_source_refresh(
                &mut state,
                current_hash,
                now + ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN + Duration::from_secs(1)
            )
            .is_some()
        );
        assert!(
            claim_kad_source_refresh(
                &mut state,
                current_hash,
                now + ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN + Duration::from_secs(10 * 60)
            )
            .is_none()
        );
        assert!(
            claim_kad_source_refresh(
                &mut state,
                current_hash,
                now + ED2K_KAD_SOURCE_REASK_BASE_COOLDOWN.saturating_mul(3)
                    + Duration::from_secs(2)
            )
            .is_some()
        );
    }

    pub(super) fn core_state_with_transfers(
        transfers: impl IntoIterator<Item = Transfer>,
    ) -> CoreState {
        let transfers = transfers
            .into_iter()
            .map(|transfer| (transfer.hash.parse::<Ed2kHash>().unwrap(), transfer))
            .collect();
        CoreState {
            searches: HashMap::new(),
            settled_search_progress: Default::default(),
            search_cancels: HashMap::new(),
            kad_aich_search_votes: Default::default(),
            transfers,
            settings: crate::settings::RuntimeSettings::startup(
                emulebb_metadata::MetadataAppSettings {
                    revision: emulebb_settings::product::SettingsRevision::INITIAL,
                    saved: emulebb_settings::product::SavedSettings::default(),
                },
            ),
            categories: BTreeMap::new(),
            friends: BTreeMap::new(),
            servers: HashMap::new(),
            server_control_overrides: HashMap::new(),
            disabled_servers: Default::default(),
            server_fail_counts: HashMap::new(),

            active_download_peer_endpoints: std::collections::HashMap::new(),
            download_source_registry: DownloadSourceRegistry::default(),
            ed2k_dead_sources: crate::ed2k_dead_source_list::DeadSourceList::default(),
            ed2k_server_source_last_queried: HashMap::new(),
            ed2k_server_source_last_frame_at: None,
            kad_source_history: Default::default(),
            ed2k_kad_callback_last_sent: HashMap::new(),
            ed2k_server_callback_last_sent: HashMap::new(),
            shared_directories: Vec::new(),
            monitor_shared_hashes: HashMap::new(),
            kad_requested: false,
            last_source_count_emit_at: None,
        }
    }

    fn transfer(file_hash: Ed2kHash, state: &str, size_bytes: u64) -> Transfer {
        // Pure projection fixtures have distinct opaque IDs, never hash-derived IDs.
        static NEXT_ID: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(1);
        Transfer {
            id: emulebb_metadata::JobId::new(
                NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            )
            .unwrap(),
            execution_generation: 0,
            hash: file_hash.to_string(),
            name: "Sample File.bin".to_string(),
            path: String::new(),
            delivered_path: None,
            delivery_error: None,
            size_bytes,
            completed_bytes: 0,
            state: state.to_string(),
            progress: 0.0,
            sources: 0,
            sources_transferring: 0,
            download_speed_ki_bps: 0.0,
            upload_speed_ki_bps: 0.0,
            stopped: false,
            ed2k_link: String::new(),
            category_id: None,
            category_name: None,
            eta: None,
            added_at: None,
            completed_at: None,
            parts_total: 1,
            parts_obtained: 0,
            parts_progress_text: "0".to_string(),
            parts_available: 0,
            in_incoming: false,
        }
    }
}
