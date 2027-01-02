//! Direct download sources for classic SX2, including a completed job's
//! fallback when its current uploaders do not fill the answer.
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    hash::{BuildHasher, RandomState},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
};

use anyhow::Result;
use emulebb_kad_proto::Ed2kHash;
use emulebb_metadata::{JobToken, MetadataDownloadSourceRoute, has_usable_peer_user_hash};

use super::{
    Ed2kTransferRuntime, MAX_SOURCE_EXCHANGE_ENTRIES, SourceExchangePeer, SourceExchangeRequester,
    source_exchange_eligible, source_is_useful_to_requester,
};

fn direct_peer(
    endpoint: SocketAddrV4,
    user_hash: Option<[u8; 16]>,
    connect_options: Option<u8>,
    server: Option<SocketAddrV4>,
) -> SourceExchangePeer {
    SourceExchangePeer {
        ip: endpoint.ip().octets(),
        low_client_id: None,
        tcp_port: endpoint.port(),
        server_ip: server.map_or(0, |addr| u32::from_le_bytes(addr.ip().octets())),
        server_port: server.map_or(0, |addr| addr.port()),
        user_hash: user_hash.filter(has_usable_peer_user_hash),
        connect_options,
    }
}

fn live_sources(
    runtime: &Ed2kTransferRuntime,
    token: JobToken,
    requester_parts: Option<&[bool]>,
    eligible: impl Fn(&SourceExchangePeer) -> bool,
) -> (Vec<SourceExchangePeer>, HashSet<SocketAddrV4>) {
    let mut selected = BTreeMap::new();
    let mut rejected = HashSet::new();
    let order = RandomState::new();
    runtime.visit_live_source_protocol(token, |endpoint, hash, options, bitmap| {
        let SocketAddr::V4(endpoint) = endpoint else {
            return true;
        };
        let peer = direct_peer(endpoint, hash, options, None);
        if !eligible(&peer) || !source_is_useful_to_requester(requester_parts, bitmap) {
            if rejected.len() < MAX_SOURCE_EXCHANGE_ENTRIES {
                rejected.insert(endpoint);
            }
            return true;
        }

        // WHY: Prefer known useful parts over unknown bitmaps. Randomize ties
        // per answer so a busy file does not always publish the same listeners.
        // The exact endpoint breaks hash collisions and keeps sibling ports.
        let priority = (bitmap.is_some(), order.hash_one(endpoint), endpoint);
        selected.insert(priority, peer);
        if selected.len() > MAX_SOURCE_EXCHANGE_ENTRIES {
            selected.pop_first();
        }
        true
    });
    let mut peers = Vec::with_capacity(MAX_SOURCE_EXCHANGE_ENTRIES);
    peers.extend(selected.into_values().rev());
    (peers, rejected)
}

pub(super) async fn source_exchange_peers_excluding(
    runtime: &Ed2kTransferRuntime,
    requested: &Ed2kHash,
    version: u8,
    requester: Option<SourceExchangeRequester>,
    requester_part_status: Option<&[bool]>,
) -> Result<Vec<SourceExchangePeer>> {
    let Some(token) = runtime.resolve_protocol_job(&requested.to_string()).await? else {
        return Ok(Vec::new());
    };
    let bans = runtime.ban_store();
    let eligible = |peer: &SourceExchangePeer| {
        let ip = Ipv4Addr::from(peer.ip);
        source_exchange_eligible(ip, peer.tcp_port)
            && peer.can_advertise(version)
            && !requester.is_some_and(|r| r.excludes((ip, peer.tcp_port), peer.user_hash))
            && !bans.is_banned(Some(ip), peer.user_hash.as_ref())
    };
    let (mut peers, rejected) = live_sources(runtime, token, requester_part_status, eligible);
    let live_count = peers.len();
    let mut selected = HashMap::new();
    let mut missing_options = HashSet::new();
    for (index, peer) in peers.iter().enumerate() {
        let endpoint = SocketAddrV4::new(Ipv4Addr::from(peer.ip), peer.tcp_port);
        selected.insert(endpoint, index);
        if version >= 4 && peer.connect_options.is_none() {
            missing_options.insert(endpoint);
        }
    }

    // Stored hints fill only vacant slots. A matching row later in the job
    // can still supply a known crypt requirement for a selected listener.
    let mut after = 0;
    while peers.len() < MAX_SOURCE_EXCHANGE_ENTRIES || !missing_options.is_empty() {
        let page = runtime
            .download_source_endpoints_after(token, after, 256)
            .await?;
        if page.is_empty() {
            break;
        }
        for entry in &page {
            after = entry.id;
            let server = match entry.route {
                Some(MetadataDownloadSourceRoute::DirectWithServer(server)) => Some(server),
                Some(MetadataDownloadSourceRoute::ServerLowId { .. }) => continue,
                None => None,
            };
            let endpoint = SocketAddrV4::new(entry.ip, entry.tcp_port);
            let saved = direct_peer(endpoint, entry.user_hash, entry.connect_options, server);
            if let Some(&index) = selected.get(&endpoint) {
                missing_options.remove(&endpoint);
                let live = &mut peers[index];
                // WHY: Reusing a port does not transfer the previous peer's
                // identity, crypt flags or server. Two unknown hashes prove nothing.
                if index < live_count
                    && live.user_hash.is_some()
                    && live.user_hash == saved.user_hash
                {
                    live.connect_options = live.connect_options.or(saved.connect_options);
                    live.server_ip = saved.server_ip;
                    live.server_port = saved.server_port;
                }
                continue;
            }
            if peers.len() == MAX_SOURCE_EXCHANGE_ENTRIES
                || rejected.contains(&endpoint)
                || !eligible(&saved)
            {
                continue;
            }
            // A rejected live observation shadows its saved hint. On overflow,
            // check that exact owner instead of growing a job-sized exclusion set.
            if rejected.len() == MAX_SOURCE_EXCHANGE_ENTRIES
                && runtime.with_live_download_source_stats(
                    token,
                    SocketAddr::V4(endpoint).into(),
                    |stats| stats.is_some(),
                )
            {
                continue;
            }
            selected.insert(endpoint, peers.len());
            peers.push(saved);
        }
    }
    peers.retain(|peer| !bans.is_banned(Some(peer.ip.into()), peer.user_hash.as_ref()));
    Ok(peers)
}
