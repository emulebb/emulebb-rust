//! Routing a firewalled LowID Kad source onto the UDP reask loop via its Kad
//! buddy.
//!
//! A Kad source of `FT_SOURCETYPE` 3 or 5 is a firewalled LowID peer reachable
//! only through its Kad **buddy** (oracle `CDownloadQueue::KademliaSearchFile`).
//! Such a source never gets a direct TCP session to detach from, so it is
//! registered straight onto the UDP reask loop here: the loop then originates an
//! `OP_REASKCALLBACKUDP` to the buddy on the normal reask cadence (oracle
//! `UDPReaskForDownload`'s LowID/buddy branch). The buddy id + buddy relay
//! endpoint ride on [`Ed2kFoundSource`] from the Kad source result (see
//! [`crate::ed2k_sources::kad_source_result_to_ed2k_found_source`]). Pure routing
//! glue: it builds the [`ReaskDetachArgs`] and hands them to the reask handle.

use std::collections::HashSet;
use std::time::Duration;

use emulebb_ed2k::{
    ReaskDetachArgs, ReaskSourceHandle,
    ed2k_server::{Ed2kFoundSource, Ed2kFoundSourceKey},
};
use emulebb_kad_proto::Ed2kHash;

use crate::ed2k_sources::source_key;

/// Our eD2k client-UDP protocol version (oracle current `KADEMLIA_VERSION`-era
/// reask shape). Used to frame buddy-relayed reasks for Kad sources whose own UDP
/// version is unknown (only learned over a TCP `OP_EMULEINFO`, which never happens
/// for a firewalled-buddy Kad source).
const ED2K_DEFAULT_UDP_VERSION: u8 = 4;

type RequestedCallbackSources = HashSet<Ed2kFoundSourceKey>;

/// Detach every firewalled LowID Kad source with a known buddy onto the UDP reask
/// loop so it originates an `OP_REASKCALLBACKUDP` to its buddy on the normal
/// cadence (oracle `CDownloadQueue::KademliaSearchFile` source types 3/5, reasked
/// via `UDPReaskForDownload`'s LowID/buddy branch). Each source is registered once:
/// it shares the `requested_callback_sources` dedup set with the eD2k-server
/// callback path so a buddy source is never also `OP_CALLBACKREQUEST`'d. Does
/// nothing when UDP reask is disabled (`reask_handle` is `None`).
pub(crate) fn detach_kad_buddy_sources_for_reask<'a>(
    reask_handle: Option<&ReaskSourceHandle>,
    job_token: emulebb_metadata::JobToken,
    file_hash: Ed2kHash,
    sources: impl IntoIterator<Item = &'a Ed2kFoundSource>,
    requested_callback_sources: &mut RequestedCallbackSources,
) {
    let Some(reask_handle) = reask_handle else {
        return; // UDP reask disabled
    };
    for source in sources
        .into_iter()
        .filter(|source| source.has_kad_buddy_reask_target())
    {
        register_kad_buddy_source_for_reask(
            reask_handle,
            job_token,
            file_hash,
            source,
            ED2K_DEFAULT_UDP_VERSION,
            requested_callback_sources,
        );
    }
}

/// Register one already-discovered Kad buddy source through the same eligibility,
/// deduplication, and command-channel path used by the production source loop.
/// The diagnostics fixture supplies the observed UDP version explicitly because
/// a synthetic local source has no preceding hello from which to learn it.
pub(crate) fn register_kad_buddy_source_for_reask(
    reask_handle: &ReaskSourceHandle,
    job_token: emulebb_metadata::JobToken,
    file_hash: Ed2kHash,
    source: &Ed2kFoundSource,
    source_udp_version: u8,
    requested_callback_sources: &mut RequestedCallbackSources,
) -> bool {
    let (Some(buddy_id), Some(buddy_endpoint)) = (source.buddy_id, source.buddy_endpoint) else {
        return false;
    };
    let Some(endpoint) = source.kad_buddy_reask_reply_endpoint() else {
        return false;
    };
    let key = source_key(source);
    if requested_callback_sources.contains(&key) {
        return false;
    }
    let registered = reask_handle.register_kad_buddy_source(ReaskDetachArgs {
        job_token,
        file_hash,
        endpoint,
        // Core's lease key port (source_endpoint_key). A buddy source holds no
        // direct-download lease, but release events still use the TCP key.
        tcp_port: source.tcp_port,
        udp_version: source_udp_version,
        // Kad buddy sources have no direct TCP file request to timestamp, so the
        // first buddy-relayed UDP reask is due immediately.
        source_exchange: None,
        last_tcp_file_request: None,
        lease_id: None,
        initial_reask_delay: Duration::ZERO,
        user_hash: source.user_hash,
        should_crypt: source.obfuscation_options.is_some(),
        low_id: true,
        buddy_endpoint: Some(buddy_endpoint),
        buddy_id: Some(buddy_id),
    });
    // A full or closed inbox owns no work. Retry only on a later source
    // observation, without displacing a callback already in the set.
    if registered {
        requested_callback_sources.insert(key);
    }
    registered
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ed2k_sources::kad_source_result_to_ed2k_found_source;
    use emulebb_ed2k::{ReaskCommand, reask_command_channel};
    use emulebb_kad_dht::SourceResult;
    use std::net::Ipv4Addr;

    fn job_token() -> emulebb_metadata::JobToken {
        emulebb_metadata::JobToken {
            job_id: "1".parse().unwrap(),
            generation: 3,
        }
    }

    fn buddy_source(file_hash: Ed2kHash) -> Ed2kFoundSource {
        Ed2kFoundSource {
            file_hash,
            ip: Ipv4Addr::new(192, 0, 2, 77),
            tcp_port: 4662,
            client_id: u32::from(Ipv4Addr::new(192, 0, 2, 77)),
            low_id: true,
            obfuscated: false,
            obfuscation_options: None,
            user_hash: None,
            source_server: None,
            buddy_id: Some([0x5a; 16]),
            buddy_endpoint: Some((Ipv4Addr::new(198, 51, 100, 9), 5000)),
            source_udp_port: Some(4672),
        }
    }

    #[test]
    fn kad_firewalled_buddy_source_maps_to_low_id_with_buddy_target() {
        // Oracle Kad source type 3: a firewalled LowID source carrying its buddy
        // id + buddy relay endpoint maps to a LowID source with a buddy reask target.
        let file_hash = Ed2kHash::from_bytes([0x4b; 16]);
        let source_id = Ed2kHash::from_bytes([0x4c; 16]);
        let buddy_id = [0x5a; 16];
        let source = kad_source_result_to_ed2k_found_source(SourceResult {
            file_hash,
            source_id,
            ip: Ipv4Addr::new(192, 0, 2, 77),
            tcp_port: 4662,
            udp_port: 4672,
            obfuscation_options: None,
            source_type: 3,
            buddy_id: Some(buddy_id),
            buddy_ip: Some(Ipv4Addr::new(198, 51, 100, 9)),
            buddy_port: 5000,
        })
        .expect("mapped source");

        assert!(source.low_id);
        assert_eq!(source.buddy_id, Some(buddy_id));
        assert_eq!(
            source.buddy_endpoint,
            Some((Ipv4Addr::new(198, 51, 100, 9), 5000))
        );
        assert_eq!(source.source_udp_port, Some(4672));
        assert!(source.has_kad_buddy_reask_target());
        assert!(!source.is_direct_dialable());
    }

    #[test]
    fn detaches_kad_buddy_source_with_buddy_args_and_dedups() {
        let file_hash = Ed2kHash::from_bytes([0x4d; 16]);
        let (handle, mut rx) = reask_command_channel();
        let sources = vec![buddy_source(file_hash)];
        let mut requested = HashSet::new();

        detach_kad_buddy_sources_for_reask(
            Some(&handle),
            job_token(),
            file_hash,
            &sources,
            &mut requested,
        );

        // Exactly one Register command carrying the buddy id + endpoint, keyed on
        // the source's own eD2k UDP endpoint.
        match rx.try_recv().expect("a buddy registration") {
            ReaskCommand::Register(args) => {
                assert_eq!(args.job_token, job_token());
                assert_eq!(args.file_hash, file_hash);
                assert!(args.low_id);
                assert_eq!(args.endpoint, (Ipv4Addr::new(192, 0, 2, 77), 4672));
                assert_eq!(args.tcp_port, 4662);
                assert_eq!(args.buddy_id, Some([0x5a; 16]));
                assert_eq!(
                    args.buddy_endpoint,
                    Some((Ipv4Addr::new(198, 51, 100, 9), 5000))
                );
            }
            other => panic!("expected Register, got {other:?}"),
        }
        // The source is now in the dedup set, so a second pass registers nothing.
        detach_kad_buddy_sources_for_reask(
            Some(&handle),
            job_token(),
            file_hash,
            &sources,
            &mut requested,
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn rejected_buddy_registration_can_be_rediscovered_without_counting_a_retry() {
        let hash = Ed2kHash::from_bytes([0x4f; 16]);
        let source = buddy_source(hash);
        let (handle, mut rx) = reask_command_channel();
        let mut requested = HashSet::new();
        let observe = |requested: &mut RequestedCallbackSources| {
            detach_kad_buddy_sources_for_reask(
                Some(&handle),
                job_token(),
                hash,
                [&source],
                requested,
            );
        };
        for _ in 0..rx.max_capacity() {
            handle.mark_no_needed_parts(job_token(), (source.ip, source.tcp_port));
        }
        assert_eq!(rx.capacity(), 0);
        observe(&mut requested);
        assert_eq!(handle.buddy_reask_admissions().full, 1);
        assert_eq!(handle.buddy_reask_admissions().accepted, 0);
        assert!(requested.is_empty());
        while let Ok(command) = rx.try_recv() {
            assert!(matches!(command, ReaskCommand::MarkNoNeededParts { .. }));
        }

        observe(&mut requested);
        observe(&mut requested);
        let counts = handle.buddy_reask_admissions();
        assert_eq!((counts.accepted, counts.full, counts.closed), (1, 1, 0));
        assert_eq!(requested, HashSet::from([source_key(&source)]));
        assert!(
            matches!(rx.try_recv(), Ok(ReaskCommand::Register(args)) if args.job_token == job_token() && args.file_hash == hash)
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn closed_reask_inbox_neither_claims_a_source_nor_revokes_a_prior_callback() {
        let hash = Ed2kHash::from_bytes([0x50; 16]);
        let mut source = buddy_source(hash);
        source.client_id = 7;
        source.source_server = Some("192.0.2.1:4661".parse().unwrap());
        let (handle, rx) = reask_command_channel();
        drop(rx);
        let mut requested = HashSet::new();
        assert!(!register_kad_buddy_source_for_reask(
            &handle,
            job_token(),
            hash,
            &source,
            ED2K_DEFAULT_UDP_VERSION,
            &mut requested,
        ));
        assert!(requested.is_empty());

        assert_eq!(handle.buddy_reask_admissions().closed, 1);
        assert_eq!(handle.buddy_reask_admissions().accepted, 0);

        // The server path already requested this LowID before the Buddy
        // metadata arrived. Even a fresh receiver must not duplicate it.
        let mut callback = source.clone();
        callback.buddy_id = None;
        callback.buddy_endpoint = None;
        requested.insert(source_key(&callback));
        let (available, mut commands) = reask_command_channel();
        for channel in [&handle, &available] {
            assert!(!register_kad_buddy_source_for_reask(
                channel,
                job_token(),
                hash,
                &source,
                ED2K_DEFAULT_UDP_VERSION,
                &mut requested,
            ));
            assert_eq!(requested, HashSet::from([source_key(&callback)]));
        }
        assert!(commands.try_recv().is_err());
    }

    #[test]
    fn skips_non_buddy_sources_and_a_disabled_reask_loop() {
        let file_hash = Ed2kHash::from_bytes([0x4e; 16]);
        let mut requested = HashSet::new();

        // A HighID source (no buddy) is never detached onto reask.
        let mut high_id = buddy_source(file_hash);
        high_id.low_id = false;
        high_id.buddy_id = None;
        high_id.buddy_endpoint = None;
        let (handle, mut rx) = reask_command_channel();
        detach_kad_buddy_sources_for_reask(
            Some(&handle),
            job_token(),
            file_hash,
            &[high_id],
            &mut requested,
        );
        assert!(rx.try_recv().is_err());
        assert!(requested.is_empty());

        // A buddy source is a no-op when UDP reask is disabled (no handle).
        detach_kad_buddy_sources_for_reask(
            None,
            job_token(),
            file_hash,
            &[buddy_source(file_hash)],
            &mut requested,
        );
        assert!(requested.is_empty());
    }
}
