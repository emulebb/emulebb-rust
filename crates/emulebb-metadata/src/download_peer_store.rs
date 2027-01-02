//! Small peer/name deltas and byte-bounded diagnostic pages, independent of geometry.
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::{
    DownloadSourceId, JobToken, MetadataStore, MetadataTransferFileNameObservation,
    MetadataTransferSource,
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

mod availability;
mod callback;
pub use callback::DownloadRouteSource;
pub(crate) mod hostname;
mod useful;
pub use availability::{
    MetadataDownloadAvailabilityQuery, MetadataDownloadScarcityQuery,
    MetadataDownloadSourceAvailability,
};

/// An endpoint observation. Availability, peer descriptions and Kad callback
/// publication have separate ownership and must never be folded into a batch.
#[derive(Debug, Clone)]
pub struct MetadataDiscoveredSource {
    pub source: MetadataTransferSource,
    pub route: Option<MetadataDownloadSourceRoute>,
    pub discovery_source: Option<DownloadDiscoverySource>,
}

impl MetadataDiscoveredSource {
    pub const MAX_ROWS: usize = 32;
    pub const MAX_BYTES: usize = 8 * 1024;
}

#[derive(Debug, Clone)]
pub enum MetadataDownloadPeerDelta {
    /// A verified part received from the authenticated outbound listener.
    VerifiedDirect {
        endpoint: SocketAddrV4,
        user_hash: [u8; 16],
        connect_options: Option<u8>,
    },
    Availability {
        source: MetadataTransferSource,
        session_id: [u8; 16],
        file_size_bytes: u64,
        available_parts: Vec<bool>,
        observed_at_s: i64,
    },
    Source {
        source: MetadataTransferSource,
        description_only: bool,
    },
    DiscoveredSource {
        source: MetadataTransferSource,
        route: Option<MetadataDownloadSourceRoute>,
        discovery_source: Option<DownloadDiscoverySource>,
    },
    /// Ordered upserts for exactly one live job. A false receipt denotes
    /// retirement, never an ignored write or a storage failure.
    DiscoveryBatch {
        file_hash: [u8; 16],
        sources: Vec<MetadataDiscoveredSource>,
    },
    /// Display identity only. No stored endpoint can reconstruct a Kad callback.
    KadLowId {
        ip: Ipv4Addr,
        tcp_port: u16,
        user_hash: [u8; 16],
        limit: usize,
    },
    CallbackReply {
        owner: DownloadRouteSource,
        user_hash: [u8; 16],
        connect_options: Option<u8>,
        description: Option<(String, u8)>,
    },
    ConsumeHostnameHint {
        hint: hostname::MetadataDownloadHostnameHint,
        accepted_ipv4: Option<Ipv4Addr>,
    },
    ObserveName {
        observation: MetadataTransferFileNameObservation,
        source: Option<MetadataTransferSource>,
    },
    RemoveSource {
        endpoint: Option<(std::net::Ipv4Addr, u16)>,
        user_hash: Option<[u8; 16]>,
    },
    /// A negative response applies only to the original callback route.
    RemoveCallbackSource {
        owner: DownloadRouteSource,
        tcp_port: u16,
        user_hash: Option<[u8; 16]>,
    },
    RemoveSourceById(DownloadSourceId),
    Rename(String),
}
#[derive(Debug)]
pub struct MetadataDownloadPeerChange {
    pub changed: bool,
    pub display_name: Option<String>,
}
#[derive(Debug)]
pub struct MetadataDownloadSourceEntry {
    pub id: DownloadSourceId,
    pub identity: Option<DownloadRouteSource>,
    pub source: MetadataTransferSource,
    pub route: Option<MetadataDownloadSourceRoute>,
    pub discovery_source: Option<DownloadDiscoverySource>,
    pub reported_file_names: Vec<MetadataTransferFileNameObservation>,
    pub reported_file_names_has_more: bool,
}

/// One byte-capped source window and its lookahead from the same SQLite read.
#[derive(Debug)]
pub struct MetadataDownloadSourcePage {
    pub sources: Vec<MetadataDownloadSourceEntry>,
    pub has_more: bool,
}

/// Comment evidence without source-name windows or execution geometry.
#[derive(Debug)]
pub struct MetadataDownloadCommentEntry {
    pub id: i64,
    pub low_id: bool,
    pub ip: String,
    pub tcp_port: u16,
    pub user_hash: Option<String>,
    pub comment: String,
    pub rating: u8,
}

#[derive(Debug)]
pub struct MetadataDownloadCommentPage {
    pub comments: Vec<MetadataDownloadCommentEntry>,
    pub has_more: bool,
}

// Match the partial index first, then skip legacy rows with neither a
// usable rating nor a comment before applying the page limit.
const COMMENTS_SQL: &str = "SELECT s.id,s.ip,s.tcp_port,s.user_hash,s.file_comment,s.file_rating,
           (s.low_client_id IS NOT NULL OR s.kad_low_id=1)
    FROM download_job_sources s INDEXED BY download_job_sources_comments_idx
    JOIN download_jobs j ON j.id=s.job_id
    WHERE s.job_id=?1 AND s.id>?2 AND j.execution_generation=?3 AND j.removed_at_s IS NULL
    AND (s.file_comment<>'' OR s.file_rating>0)
    AND (s.file_comment<>'' OR s.file_rating<=5) ORDER BY s.id LIMIT ?4";
/// Server provenance for a direct peer or the callback identity of a LowID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataDownloadSourceRoute {
    DirectWithServer(SocketAddrV4),
    ServerLowId {
        client_id: u32,
        server: SocketAddrV4,
    },
}

/// First known discovery mechanism for a source within one download job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[repr(u8)]
pub enum DownloadDiscoverySource {
    ServerTcp = 1,
    ServerUdp = 2,
    Kad = 3,
    SourceExchange = 4,
    SearchResult = 5,
    FileLink = 6,
}

impl TryFrom<u8> for DownloadDiscoverySource {
    type Error = anyhow::Error;

    fn try_from(value: u8) -> Result<Self> {
        Ok(match value {
            1 => Self::ServerTcp,
            2 => Self::ServerUdp,
            3 => Self::Kad,
            4 => Self::SourceExchange,
            5 => Self::SearchResult,
            6 => Self::FileLink,
            _ => anyhow::bail!("invalid stored download source discovery mechanism"),
        })
    }
}

fn download_source_route(
    row: &rusqlite::Row<'_>,
    first: usize,
) -> rusqlite::Result<Option<MetadataDownloadSourceRoute>> {
    let Some(server_ip) = row.get::<_, Option<u32>>(first + 1)? else {
        return Ok(None);
    };
    let server = SocketAddrV4::new(Ipv4Addr::from(server_ip), row.get(first + 2)?);
    Ok(Some(match row.get::<_, Option<u32>>(first)? {
        Some(client_id) => MetadataDownloadSourceRoute::ServerLowId { client_id, server },
        None => MetadataDownloadSourceRoute::DirectWithServer(server),
    }))
}

#[derive(Debug)]
pub struct MetadataDownloadSourceEndpoint {
    /// A different direct listener for this same job and peer has fresh proof.
    pub has_verified_alternative: bool,
    pub id: i64,
    pub ip: std::net::Ipv4Addr,
    pub tcp_port: u16,
    pub user_hash: Option<[u8; 16]>,
    pub connect_options: Option<u8>,
    pub route: Option<MetadataDownloadSourceRoute>,
}
#[derive(Debug)]
pub struct MetadataDownloadNameEntry {
    pub id: i64,
    pub observation: MetadataTransferFileNameObservation,
}
const PAGE_BYTES: usize = 1024 * 1024;
const SOURCE_NAME_WINDOW: usize = 16;
// Leave room for the consumer's live scalars and sixfold JSON escaping under
// the existing eight-MiB work budget. This is a projection cap, not retention.
const SOURCE_NAMES_PAGE_BYTES: usize = 512 * 1024;
const SOURCE_HASH_NAMES_SQL: &str = "SELECT id,source_ip,source_tcp_port,user_hash,
    client_software,origin,reporter_endpoint,raw_name,normalized_name,observed_at_s
    FROM download_job_file_name_observations INDEXED BY download_job_names_hash_window_idx
    WHERE job_id=?1 AND user_hash=?2 AND user_hash IS NOT NULL
    ORDER BY observed_at_s DESC,id DESC LIMIT 17";
const SOURCE_ENDPOINT_NAMES_SQL: &str = "SELECT id,source_ip,source_tcp_port,user_hash,
    client_software,origin,reporter_endpoint,raw_name,normalized_name,observed_at_s
    FROM download_job_file_name_observations INDEXED BY download_job_names_endpoint_window_idx
    WHERE job_id=?1 AND source_ip=?2 AND source_tcp_port=?3 AND user_hash IS NULL
    ORDER BY observed_at_s DESC,id DESC LIMIT 17";

/// Charge text before copying it. Oversized observations are omitted from the
/// source window, with an explicit flag, rather than rewritten or truncated.
fn source_name_charge(row: &rusqlite::Row<'_>) -> Result<Option<usize>> {
    let mut bytes = 32;
    for (column, cap) in [
        (1, 45),
        (4, 65_536),
        (5, 64),
        (6, 256),
        (7, 65_536),
        (8, 65_536),
    ] {
        let value = row.get_ref(column)?;
        if !matches!(value, rusqlite::types::ValueRef::Null) {
            let text = value.as_str()?;
            if text.len() > cap {
                return Ok(None);
            }
            bytes += text.len();
        }
    }
    if row.get_ref(8)?.as_str()?.chars().count() > 4096 {
        return Ok(None);
    }
    Ok(Some(bytes))
}

fn source_name_from_row(row: &rusqlite::Row<'_>) -> Result<MetadataTransferFileNameObservation> {
    Ok(MetadataTransferFileNameObservation {
        source_ip: row.get(1)?,
        source_tcp_port: row.get(2)?,
        user_hash: row.get::<_, Option<Vec<u8>>>(3)?.map(hex::encode),
        client_software: row.get(4)?,
        origin: row.get(5)?,
        reporter_endpoint: row.get(6)?,
        raw_name: row.get(7)?,
        normalized_name: row.get(8)?,
        observed_at_s: row.get(9)?,
    })
}

fn decode_source_user_hash(hash: Option<&str>) -> Result<Option<[u8; 16]>> {
    Ok(hash
        .map(|hash| {
            let mut bytes = [0; 16];
            let hash = hash.trim();
            ensure!(
                hash.len() == bytes.len() * 2,
                "source user hash must be 32 hex characters"
            );
            hex::decode_to_slice(hash, &mut bytes).context("invalid source user hash")?;
            Ok::<_, anyhow::Error>(bytes)
        })
        .transpose()?
        .filter(crate::has_usable_peer_user_hash))
}

fn source_name_window(
    conn: &Connection,
    token: JobToken,
    source: &MetadataTransferSource,
    route: Option<MetadataDownloadSourceRoute>,
    bytes: &mut usize,
    name_bytes: &mut usize,
) -> Result<(Vec<MetadataTransferFileNameObservation>, bool)> {
    let hash = decode_source_user_hash(source.user_hash.as_deref())?;
    // The stored address of a server LowID is a client ID in that server's
    // namespace. Only a user hash can match name evidence for this route.
    if hash.is_none() && matches!(route, Some(MetadataDownloadSourceRoute::ServerLowId { .. })) {
        return Ok((Vec::new(), false));
    }
    let mut stmt = conn.prepare_cached(if hash.is_some() {
        SOURCE_HASH_NAMES_SQL
    } else {
        SOURCE_ENDPOINT_NAMES_SQL
    })?;
    let mut rows = if let Some(hash) = &hash {
        stmt.query(params![token.job_id, hash])?
    } else {
        stmt.query(params![token.job_id, source.ip, source.tcp_port])?
    };
    let mut names = Vec::new();
    let mut has_more = false;
    let backing = SOURCE_NAME_WINDOW * std::mem::size_of::<MetadataTransferFileNameObservation>();
    let mut visited = 0;
    while let Some(row) = rows.next()? {
        visited += 1;
        if visited > SOURCE_NAME_WINDOW {
            has_more = true;
            break;
        }
        let Some(charge) = source_name_charge(row)? else {
            has_more = true;
            continue;
        };
        let required = charge + if names.capacity() == 0 { backing } else { 0 };
        if *bytes + required > PAGE_BYTES || *name_bytes + required > SOURCE_NAMES_PAGE_BYTES {
            has_more = true;
            continue;
        }
        if names.capacity() == 0 {
            names.reserve_exact(SOURCE_NAME_WINDOW);
            ensure!(
                names.capacity() == SOURCE_NAME_WINDOW,
                "source name allocation exceeds allowance"
            );
            *bytes += backing;
            *name_bytes += backing;
        }
        *bytes += charge;
        *name_bytes += charge;
        names.push(source_name_from_row(row)?);
    }
    Ok((names, has_more))
}

fn validate_source(source: &MetadataTransferSource) -> Result<()> {
    source.ip.parse::<std::net::Ipv4Addr>()?;
    ensure!(
        source.tcp_port != 0 && source.file_comment.len() <= 65_536,
        "invalid source description"
    );
    decode_source_user_hash(source.user_hash.as_deref())?;
    Ok(())
}
fn source_bytes(source: &MetadataTransferSource) -> Result<usize> {
    validate_source(source)?;
    Ok(std::mem::size_of::<MetadataTransferSource>()
        + source.ip.capacity()
        + source.file_comment.capacity()
        + source.user_hash.as_ref().map_or(0, String::capacity))
}

fn observation_bytes(value: &MetadataTransferFileNameObservation) -> Result<usize> {
    ensure!(
        !value.raw_name.trim().is_empty()
            && !value.normalized_name.trim().is_empty()
            && value.raw_name.len() <= 65_536
            && value.normalized_name.len() <= 65_536
            && value.client_software.len() <= 65_536
            && value.origin.len() <= 64
            && value
                .reporter_endpoint
                .as_ref()
                .is_none_or(|v| v.len() <= 256)
            && value.observed_at_s >= 0
            && value.source_ip.is_some() == value.source_tcp_port.is_some(),
        "filename observation exceeds bounded diagnostic fields"
    );
    if let Some(ip) = &value.source_ip {
        ip.parse::<std::net::Ipv4Addr>()?;
    }
    decode_source_user_hash(value.user_hash.as_deref())?;
    Ok(std::mem::size_of::<MetadataTransferFileNameObservation>()
        + value.raw_name.capacity()
        + value.normalized_name.capacity()
        + value.client_software.capacity()
        + value.origin.capacity()
        + value.source_ip.as_ref().map_or(0, String::capacity)
        + value.user_hash.as_ref().map_or(0, String::capacity)
        + value.reporter_endpoint.as_ref().map_or(0, String::capacity))
}

/// Source hints and diagnostic names committed with a newly admitted job.
/// Duplicate admission never modifies the existing job's peer state.
#[derive(Debug, Clone, Default)]
pub struct MetadataDownloadInitialPeers {
    pub discovery_source: Option<DownloadDiscoverySource>,
    pub sources: Vec<MetadataTransferSource>,
    pub observations: Vec<MetadataTransferFileNameObservation>,
}
impl MetadataDownloadInitialPeers {
    /// Validate caller backing before the native owner clones the command.
    pub fn payload_bytes(&self) -> Result<usize> {
        let mut bytes = std::mem::size_of::<Self>()
            + self.sources.capacity() * std::mem::size_of::<MetadataTransferSource>()
            + self.observations.capacity()
                * std::mem::size_of::<MetadataTransferFileNameObservation>();
        for source in &self.sources {
            bytes = bytes
                .checked_add(source_bytes(source)?)
                .ok_or_else(|| anyhow::anyhow!("initial peer size overflow"))?;
        }
        for observation in &self.observations {
            bytes = bytes
                .checked_add(observation_bytes(observation)?)
                .ok_or_else(|| anyhow::anyhow!("initial peer size overflow"))?;
        }
        ensure!(
            bytes <= 512 * 1024,
            "initial peers exceed command allowance"
        );
        Ok(bytes)
    }
    pub(crate) fn insert(&self, conn: &Connection, token: JobToken) -> Result<()> {
        for source in &self.sources {
            upsert_source(conn, token, source, false, None, self.discovery_source)?;
        }
        for observation in &self.observations {
            insert_observation(conn, token, observation)?;
        }
        Ok(())
    }
}

impl MetadataDownloadPeerDelta {
    /// Validate before command cloning/admission. This is the owned text size,
    /// not a claim about SQLite's separate connection/page cache.
    pub fn payload_bytes(&self) -> Result<usize> {
        Ok(match self {
            Self::Availability {
                source,
                file_size_bytes,
                available_parts,
                observed_at_s,
                ..
            } => {
                ensure!(
                    *file_size_bytes > 0
                        && *file_size_bytes <= i64::MAX as u64
                        && (1..=65534).contains(&available_parts.len())
                        && *observed_at_s >= 0,
                    "invalid peer availability geometry or time"
                );
                source_bytes(source)? + available_parts.capacity() + 128
            }
            Self::KadLowId { .. } | Self::VerifiedDirect { .. } => 128,
            Self::CallbackReply { description, .. } => {
                let mut bytes = 128;
                if let Some((comment, _)) = description {
                    ensure!(comment.len() <= 65_536, "invalid callback description");
                    bytes += comment.capacity();
                }
                bytes
            }
            Self::Source { source, .. } | Self::DiscoveredSource { source, .. } => {
                source_bytes(source)?
            }
            Self::DiscoveryBatch { sources, .. } => {
                ensure!(
                    (1..=MetadataDiscoveredSource::MAX_ROWS).contains(&sources.len()),
                    "invalid discovery batch row count"
                );
                // Charge unused slots too, before the owner clones the command.
                let mut bytes = std::mem::size_of::<Self>().saturating_add(
                    sources
                        .capacity()
                        .saturating_mul(std::mem::size_of::<MetadataDiscoveredSource>()),
                );
                for row in sources {
                    ensure!(
                        row.source.file_comment.is_empty() && row.source.file_rating == 0,
                        "description in discovery batch"
                    );
                    bytes = bytes.saturating_add(
                        source_bytes(&row.source)? - std::mem::size_of::<MetadataTransferSource>(),
                    );
                }
                ensure!(
                    bytes <= MetadataDiscoveredSource::MAX_BYTES,
                    "discovery batch exceeds byte allowance"
                );
                bytes
            }
            Self::ConsumeHostnameHint { hint, .. } => hint.payload_bytes()?,
            Self::ObserveName {
                observation: value,
                source,
            } => {
                observation_bytes(value)?
                    + source.as_ref().map(source_bytes).transpose()?.unwrap_or(0)
            }
            Self::RemoveSource { .. }
            | Self::RemoveCallbackSource { .. }
            | Self::RemoveSourceById(_) => 128,
            Self::Rename(name) => {
                ensure!(
                    !name.is_empty() && name.len() <= 65_536,
                    "invalid chosen download name"
                );
                name.capacity()
            }
        })
    }
}

fn direct_proof_cutoff(now: i64) -> i64 {
    now.saturating_sub(crate::store::TRANSFER_SOURCE_TTL_MS / 1000)
}

/// The immediate writer transaction fences both steps. A late result for a
/// removed or replaced candidate must never demote the previous listener.
fn verify_direct(
    conn: &Connection,
    token: JobToken,
    endpoint: SocketAddrV4,
    user_hash: &[u8; 16],
    connect_options: Option<u8>,
) -> Result<bool> {
    use rusqlite::OptionalExtension;

    ensure!(
        crate::has_usable_peer_user_hash(user_hash) && endpoint.port() != 0,
        "invalid verified direct source"
    );
    let Some(id) = conn
        .prepare_cached(
            "SELECT id FROM download_job_sources
         WHERE job_id=?1 AND ip=?2 AND tcp_port=?3 AND low_client_id IS NULL
           AND kad_low_id=0 AND user_hash=?4",
        )?
        .query_row(
            params![
                token.job_id,
                endpoint.ip().to_string(),
                endpoint.port(),
                user_hash
            ],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
    else {
        return Ok(false);
    };
    conn.prepare_cached(
        "UPDATE download_job_sources SET verified_direct_at_s=NULL
         WHERE job_id=?1 AND user_hash=?2 AND verified_direct_at_s IS NOT NULL AND id<>?3",
    )?
    .execute(params![token.job_id, user_hash, id])?;
    ensure!(
        conn.prepare_cached(
            "UPDATE download_job_sources SET verified_direct_at_s=?2,last_seen_at_s=?2,
               connect_options=coalesce(?3,connect_options) WHERE id=?1"
        )?
        .execute(params![id, crate::store::unix_s(), connect_options])?
            == 1,
        "verified direct source update was ignored"
    );
    Ok(true)
}

fn upsert_source(
    conn: &Connection,
    token: JobToken,
    source: &MetadataTransferSource,
    description: bool,
    route: Option<MetadataDownloadSourceRoute>,
    discovery_source: Option<DownloadDiscoverySource>,
) -> Result<bool> {
    let hash = decode_source_user_hash(source.user_hash.as_deref())?;
    let now = crate::store::unix_s();
    let rating = crate::normalize_peer_file_rating(source.file_rating);
    if description {
        // Direct replies may identify a peer at a new address. Callback
        // descriptions use the independently admitted identity instead.
        let existing: Option<i64> = conn.query_row(
            "SELECT coalesce(
                (SELECT id FROM download_job_sources WHERE job_id=?1 AND user_hash=?4 AND low_client_id IS NULL AND kad_low_id=0
                 ORDER BY (ip=?2 AND tcp_port=?3) DESC,id LIMIT 1),
                (SELECT id FROM download_job_sources
                 WHERE job_id=?1 AND ip=?2 AND tcp_port=?3 AND low_client_id IS NULL AND kad_low_id=0 LIMIT 1))",
            params![token.job_id, source.ip, source.tcp_port, hash], |row| row.get(0),
        )?;
        if let Some(id) = existing {
            return Ok(conn.execute("UPDATE download_job_sources SET file_comment=?2,file_rating=?3,
                user_hash=coalesce(user_hash,?4),
                connect_options=CASE WHEN ip=?7 AND tcp_port=?8 THEN coalesce(connect_options,?5) ELSE connect_options END,
                last_seen_at_s=CASE WHEN ip=?7 AND tcp_port=?8 THEN ?6 ELSE last_seen_at_s END WHERE id=?1
                AND (?4 IS NULL OR user_hash IS NULL OR user_hash=?4)
                AND (?2<>'' OR ?3<>0 OR file_comment<>'' OR file_rating<>0)",
                params![id, source.file_comment, rating, hash, source.connect_options, now, source.ip, source.tcp_port])? != 0);
        }
        if source.file_comment.is_empty() && rating == 0 {
            return Ok(false);
        }
    }
    let (low_client_id, server) = match route {
        Some(MetadataDownloadSourceRoute::DirectWithServer(server)) => (None, Some(server)),
        Some(MetadataDownloadSourceRoute::ServerLowId { client_id, server }) => {
            (Some(client_id), Some(server))
        }
        None => (None, None),
    };
    // A different known hash starts a new route at this address. SQL NULL
    // keeps partial rediscovery eligible to enrich the existing observation.
    // Rediscovery is a hint. It cannot replace the identity, options or
    // service address of a listener proven by an authenticated transfer.
    Ok(conn.prepare_cached("INSERT INTO download_job_sources(job_id,ip,tcp_port,user_hash,connect_options,file_comment,file_rating,first_seen_at_s,last_seen_at_s,
            low_client_id,server_ip,server_port,discovery_source)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?8,?9,?10,?11,?12)
        ON CONFLICT DO UPDATE SET
            tcp_port=excluded.tcp_port,
            server_ip=CASE WHEN excluded.user_hash<>download_job_sources.user_hash
                THEN excluded.server_ip ELSE coalesce(excluded.server_ip,download_job_sources.server_ip) END,
            server_port=CASE WHEN excluded.user_hash<>download_job_sources.user_hash
                THEN excluded.server_port ELSE coalesce(excluded.server_port,download_job_sources.server_port) END,
            user_hash=coalesce(excluded.user_hash,download_job_sources.user_hash),
            connect_options=CASE WHEN excluded.user_hash<>download_job_sources.user_hash
                THEN excluded.connect_options ELSE coalesce(excluded.connect_options,download_job_sources.connect_options) END,
            discovery_source=coalesce(download_job_sources.discovery_source,excluded.discovery_source),
            file_comment=CASE WHEN excluded.file_comment<>'' OR excluded.file_rating<>0
                OR excluded.user_hash<>download_job_sources.user_hash
                THEN excluded.file_comment ELSE download_job_sources.file_comment END,
            file_rating=CASE WHEN excluded.file_comment<>'' OR excluded.file_rating<>0
                OR excluded.user_hash<>download_job_sources.user_hash
                THEN excluded.file_rating ELSE download_job_sources.file_rating END,
            verified_direct_at_s=NULL,
            last_seen_at_s=excluded.last_seen_at_s
        WHERE download_job_sources.verified_direct_at_s IS NULL
           OR download_job_sources.verified_direct_at_s NOT BETWEEN ?13 AND ?8")?.execute(
        params![token.job_id, source.ip, source.tcp_port, hash, source.connect_options, source.file_comment,
            rating, now, low_client_id, server.map(|addr| u32::from(*addr.ip())),
            server.map(|addr| addr.port()), discovery_source.map(|source| source as u8), direct_proof_cutoff(now)])? != 0)
}

fn insert_observation(
    conn: &Connection,
    token: JobToken,
    value: &MetadataTransferFileNameObservation,
) -> Result<()> {
    let hash = decode_source_user_hash(value.user_hash.as_deref())?;
    conn.execute("INSERT INTO download_job_file_name_observations(job_id,position,source_ip,source_tcp_port,user_hash,
                    client_software,origin,reporter_endpoint,raw_name,normalized_name,observed_at_s)
                    VALUES(?1,(SELECT coalesce(max(position)+1,0) FROM download_job_file_name_observations WHERE job_id=?1),?2,?3,?4,?5,?6,?7,?8,?9,?10)",
                    params![token.job_id,value.source_ip,value.source_tcp_port,hash,value.client_software,value.origin,
                        value.reporter_endpoint,value.raw_name,value.normalized_name,value.observed_at_s])?;
    // Diagnostic history keeps the existing latest 512-observation
    // window in SQL; it is never an automatic name-selection policy.
    conn.execute("DELETE FROM download_job_file_name_observations WHERE job_id=?1 AND id<(
                    SELECT id FROM download_job_file_name_observations WHERE job_id=?1 ORDER BY id DESC LIMIT 1 OFFSET 511)", [token.job_id])?;
    Ok(())
}

impl MetadataStore {
    pub fn apply_download_peer_delta(
        &self,
        token: JobToken,
        delta: &MetadataDownloadPeerDelta,
    ) -> Result<MetadataDownloadPeerChange> {
        ensure!(
            delta.payload_bytes()? <= 512 * 1024,
            "peer delta exceeds command allowance"
        );
        let mut connection = self.connection()?;
        let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rename = matches!(delta, MetadataDownloadPeerDelta::Rename(_));
        let discovery_hash = match delta {
            MetadataDownloadPeerDelta::DiscoveryBatch { file_hash, .. } => {
                Some(file_hash.as_slice())
            }
            _ => None,
        };
        let current: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM download_jobs
            WHERE id=?1 AND execution_generation=?2 AND removed_at_s IS NULL
              AND finalized_at_s IS NULL AND delete_requested_at_s IS NULL
              AND (?3 OR intent='started')
              AND (?4 IS NULL OR (storage_failure_code IS NULL AND (payload_complete=0 OR final_rehash_pending=1)
                  AND (expected_size_bytes IS NULL OR checkpointed_bytes<expected_size_bytes)
                  AND known_file_id=(SELECT id FROM known_files WHERE ed2k_hash=?4))))",
            params![token.job_id, i64::try_from(token.generation)?, rename, discovery_hash],
            |row| row.get(0),
        )?;
        if !current
            && (discovery_hash.is_some()
                || matches!(delta, MetadataDownloadPeerDelta::VerifiedDirect { .. }))
        {
            return Ok(MetadataDownloadPeerChange {
                changed: false,
                display_name: None,
            });
        }
        ensure!(current, "stale download peer callback");
        let mut name = None;
        let changed = match delta {
            MetadataDownloadPeerDelta::VerifiedDirect {
                endpoint,
                user_hash,
                connect_options,
            } => verify_direct(&tx, token, *endpoint, user_hash, *connect_options)?,
            MetadataDownloadPeerDelta::Availability {
                source,
                session_id,
                file_size_bytes,
                available_parts,
                observed_at_s,
            } => availability::store(
                &tx,
                token,
                source,
                *session_id,
                *file_size_bytes,
                available_parts,
                *observed_at_s,
            )?,
            MetadataDownloadPeerDelta::KadLowId {
                ip,
                tcp_port,
                user_hash,
                limit,
            } => callback::discover(&tx, token, *ip, *tcp_port, user_hash, *limit)?,
            MetadataDownloadPeerDelta::CallbackReply {
                owner,
                user_hash,
                connect_options,
                description,
            } => callback::reply(
                &tx,
                token,
                *owner,
                user_hash,
                *connect_options,
                description.as_ref(),
            )?,
            MetadataDownloadPeerDelta::Source {
                source,
                description_only,
            } => upsert_source(&tx, token, source, *description_only, None, None)?,
            MetadataDownloadPeerDelta::DiscoveredSource {
                source,
                route,
                discovery_source,
            } => upsert_source(&tx, token, source, false, *route, *discovery_source)?,
            MetadataDownloadPeerDelta::DiscoveryBatch { sources, .. } => {
                // Keep wire order. Later reports can enrich an endpoint while
                // the first known discovery mechanism stays authoritative.
                let now = crate::store::unix_s();
                for row in sources {
                    ensure!(
                        upsert_source(
                            &tx,
                            token,
                            &row.source,
                            false,
                            row.route,
                            row.discovery_source
                        )? || !matches!(
                            row.route,
                            Some(MetadataDownloadSourceRoute::ServerLowId { .. })
                        ) && tx
                            .prepare_cached(
                                "SELECT EXISTS(SELECT 1 FROM download_job_sources
                                 WHERE job_id=?1 AND ip=?2 AND tcp_port=?3 AND low_client_id IS NULL
                                   AND kad_low_id=0 AND verified_direct_at_s BETWEEN ?4 AND ?5)"
                            )?
                            .query_row(
                                params![
                                    token.job_id,
                                    row.source.ip,
                                    row.source.tcp_port,
                                    direct_proof_cutoff(now),
                                    now
                                ],
                                |row| row.get::<_, bool>(0),
                            )?,
                        "discovered source upsert was ignored"
                    );
                }
                true
            }
            MetadataDownloadPeerDelta::ConsumeHostnameHint {
                hint,
                accepted_ipv4,
            } => hostname::consume(&tx, token, hint, *accepted_ipv4)?,
            MetadataDownloadPeerDelta::ObserveName {
                observation: value,
                source,
            } => {
                if let Some(source) = source {
                    upsert_source(&tx, token, source, false, None, None)?;
                }
                insert_observation(&tx, token, value)?;
                true
            }
            MetadataDownloadPeerDelta::RemoveSource {
                endpoint,
                user_hash,
            } => {
                let endpoint = endpoint.map(|(ip, port)| (ip.to_string(), port));
                tx.execute(
                    "DELETE FROM download_job_sources WHERE job_id=?1 AND
                    low_client_id IS NULL AND kad_low_id=0 AND
                    ((ip=?2 AND tcp_port=?3 AND (?4 IS NULL OR user_hash IS NULL OR user_hash=?4))
                     OR (?2 IS NULL AND user_hash=?4))",
                    params![
                        token.job_id,
                        endpoint.as_ref().map(|v| &v.0),
                        endpoint.as_ref().map(|v| v.1),
                        user_hash.as_ref().map(|v| v.as_slice())
                    ],
                )? != 0
            }
            MetadataDownloadPeerDelta::RemoveCallbackSource {
                owner,
                tcp_port,
                user_hash,
            } => callback::remove(&tx, token, *owner, *tcp_port, *user_hash)?,
            MetadataDownloadPeerDelta::RemoveSourceById(id) => {
                tx.execute(
                    "DELETE FROM download_job_sources WHERE job_id=?1 AND id=?2",
                    params![token.job_id, id],
                )? != 0
            }
            MetadataDownloadPeerDelta::Rename(value) => {
                ensure!(tx.execute("UPDATE download_jobs SET display_name=?3,updated_at_s=?4
                    WHERE id=?1 AND execution_generation=?2 AND finalized_at_s IS NULL AND removed_at_s IS NULL
                      AND delete_requested_at_s IS NULL AND delivery_state='pending'
                      AND NOT EXISTS(SELECT 1 FROM download_delivery_attempts WHERE job_id=?1)",
                    params![token.job_id,i64::try_from(token.generation)?,value,crate::store::unix_s()])? == 1,
                    "only unfinished jobs without a delivery attempt may be renamed");
                name = Some(value.clone());
                true
            }
        };
        tx.commit()?;
        Ok(MetadataDownloadPeerChange {
            changed,
            display_name: name,
        })
    }

    /// Fixed-size wire/scheduler source candidates; descriptions stay in the
    /// diagnostic page and cannot truncate a rarity-count or protocol batch.
    pub fn download_job_source_endpoints_after(
        &self,
        token: JobToken,
        after: i64,
        limit: usize,
    ) -> Result<Vec<MetadataDownloadSourceEndpoint>> {
        self.source_endpoints_after(token, after, limit, false)
    }

    pub fn download_job_server_callback_endpoints_after(
        &self,
        token: JobToken,
        after: i64,
        limit: usize,
    ) -> Result<Vec<MetadataDownloadSourceEndpoint>> {
        self.source_endpoints_after(token, after, limit, true)
    }

    fn source_endpoints_after(
        &self,
        token: JobToken,
        after: i64,
        limit: usize,
        server_callbacks_only: bool,
    ) -> Result<Vec<MetadataDownloadSourceEndpoint>> {
        ensure!(
            after >= 0 && (1..=256).contains(&limit),
            "invalid source endpoint page"
        );
        let conn = self.connection()?;
        let predicate = if server_callbacks_only {
            "AND s.low_client_id IS NOT NULL"
        } else {
            "AND s.kad_low_id=0"
        };
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT s.id,s.ip,s.tcp_port,s.user_hash,s.connect_options,
                    s.low_client_id,s.server_ip,s.server_port,
                    s.low_client_id IS NULL AND s.user_hash IS NOT NULL AND EXISTS(
                        SELECT 1 FROM download_job_sources v
                        WHERE v.job_id=s.job_id AND v.user_hash=s.user_hash AND v.id<>s.id
                          AND v.verified_direct_at_s IS NOT NULL
                          AND v.verified_direct_at_s BETWEEN ?5 AND ?6)
            FROM download_job_sources s JOIN download_jobs j ON j.id=s.job_id
            WHERE s.job_id=?1 AND s.id>?2 AND j.execution_generation=?3 AND j.removed_at_s IS NULL
            {predicate} ORDER BY s.id LIMIT ?4"
        ))?;
        let now = crate::store::unix_s();
        let mut rows = stmt.query(params![
            token.job_id,
            after,
            i64::try_from(token.generation)?,
            i64::try_from(limit)?,
            direct_proof_cutoff(now),
            now
        ])?;
        let mut result = Vec::with_capacity(limit);
        while let Some(row) = rows.next()? {
            let ip = row.get_ref(1)?.as_str()?;
            ensure!(ip.len() <= 45, "source address exceeds field allowance");
            let hash = row.get_ref(3)?;
            let hash = if matches!(hash, rusqlite::types::ValueRef::Null) {
                None
            } else {
                Some(hash.as_blob()?.try_into()?)
            };
            result.push(MetadataDownloadSourceEndpoint {
                id: row.get(0)?,
                ip: ip.parse()?,
                tcp_port: row.get(2)?,
                user_hash: hash,
                connect_options: row.get(4)?,
                route: download_source_route(row, 5)?,
                has_verified_alternative: row.get(8)?,
            });
        }
        Ok(result)
    }

    /// Seek only comment/rating rows. The extra row establishes continuation
    /// without copying another page or fetching reported filenames.
    pub fn download_job_comments_after(
        &self,
        token: JobToken,
        after: i64,
        limit: usize,
    ) -> Result<MetadataDownloadCommentPage> {
        ensure!(
            after >= 0 && (1..=256).contains(&limit),
            "invalid comment page"
        );
        let conn = self.connection()?;
        let mut stmt = conn.prepare_cached(COMMENTS_SQL)?;
        let mut rows = stmt.query(params![
            token.job_id,
            after,
            i64::try_from(token.generation)?,
            i64::try_from(limit + 1)?
        ])?;
        let mut comments = Vec::with_capacity(limit);
        let mut bytes = comments.capacity() * std::mem::size_of::<MetadataDownloadCommentEntry>();
        let mut has_more = false;
        while let Some(row) = rows.next()? {
            if comments.len() == limit {
                has_more = true;
                break;
            }
            let ip = row.get_ref(1)?.as_str()?;
            let comment = row.get_ref(4)?.as_str()?;
            ensure!(
                ip.len() <= 45 && comment.len() <= 65_536,
                "comment row exceeds field allowance"
            );
            let charge = ip.len() + comment.len() + 32;
            if bytes + charge > PAGE_BYTES {
                ensure!(!comments.is_empty(), "comment exceeds page allowance");
                has_more = true;
                break;
            }
            bytes += charge;
            comments.push(MetadataDownloadCommentEntry {
                id: row.get(0)?,
                ip: ip.to_owned(),
                tcp_port: row.get(2)?,
                user_hash: row.get::<_, Option<Vec<u8>>>(3)?.map(hex::encode),
                comment: comment.to_owned(),
                low_id: row.get(6)?,
                rating: crate::normalize_peer_file_rating(row.get(5)?),
            });
        }
        Ok(MetadataDownloadCommentPage { comments, has_more })
    }

    /// Byte-capped keyset source page. When more rows exist, continue from
    /// the last returned ID even if the byte limit shortened the page.
    pub fn download_job_sources_after(
        &self,
        token: JobToken,
        after: i64,
        limit: usize,
    ) -> Result<MetadataDownloadSourcePage> {
        self.download_source_rows(token, after, limit, None)
    }

    /// The same bounded projection as the source collection, selected through
    /// its identity index rather than searching or hydrating the collection.
    pub fn download_job_source(
        &self,
        token: JobToken,
        id: DownloadSourceId,
    ) -> Result<Option<MetadataDownloadSourceEntry>> {
        Ok(self
            .download_source_rows(token, 0, 1, Some(id))?
            .sources
            .into_iter()
            .next())
    }

    fn download_source_rows(
        &self,
        token: JobToken,
        after: i64,
        limit: usize,
        id: Option<DownloadSourceId>,
    ) -> Result<MetadataDownloadSourcePage> {
        ensure!(
            after >= 0 && (1..=256).contains(&limit),
            "invalid source page"
        );
        let conn = self.connection()?;
        let predicate = if id.is_some() {
            "AND s.id=?5"
        } else {
            "AND ?5 IS NULL"
        };
        let sql = format!(
            "SELECT s.id,s.ip,s.tcp_port,s.user_hash,s.connect_options,s.file_comment,s.file_rating,
                    s.low_client_id,s.server_ip,s.server_port,s.discovery_source,s.kad_low_id
            FROM download_job_sources s INDEXED BY download_job_sources_page_idx JOIN download_jobs j ON j.id=s.job_id
            WHERE s.job_id=?1 AND s.id>?2 AND j.execution_generation=?3 AND j.removed_at_s IS NULL
            {predicate} ORDER BY s.id LIMIT ?4"
        );
        let mut stmt = conn.prepare_cached(&sql)?;
        let mut rows = stmt.query(params![
            token.job_id,
            after,
            i64::try_from(token.generation)?,
            i64::try_from(limit + 1)?,
            id
        ])?;
        let mut result = Vec::with_capacity(limit);
        let mut bytes = result.capacity() * std::mem::size_of::<MetadataDownloadSourceEntry>();
        let mut name_bytes = 0;
        let mut has_more = false;
        while let Some(row) = rows.next()? {
            // Lookahead must not allocate a source or hydrate its name evidence.
            if result.len() == limit {
                has_more = true;
                break;
            }
            let ip = row.get_ref(1)?.as_str()?;
            let comment = row.get_ref(5)?.as_str()?;
            ensure!(
                ip.len() <= 45 && comment.len() <= 65_536,
                "source row exceeds field allowance"
            );
            let charge = ip.len() + comment.len() + 32;
            if bytes + charge > PAGE_BYTES {
                ensure!(!result.is_empty(), "source exceeds page allowance");
                has_more = true;
                break;
            }
            bytes += charge;
            let source = MetadataTransferSource {
                ip: ip.to_owned(),
                tcp_port: row.get(2)?,
                user_hash: row.get::<_, Option<Vec<u8>>>(3)?.map(hex::encode),
                connect_options: row.get(4)?,
                file_comment: comment.to_owned(),
                file_rating: crate::normalize_peer_file_rating(row.get(6)?),
            };
            // The outer source cursor keeps this connection's read snapshot
            // alive while the two indexed identity windows are queried.
            let route = download_source_route(row, 7)?;
            let identity = if row.get::<_, bool>(11)? {
                Some(DownloadRouteSource::KadLowId(
                    decode_source_user_hash(source.user_hash.as_deref())?
                        .context("missing Kad LowID identity")?,
                ))
            } else if let Some(MetadataDownloadSourceRoute::ServerLowId { client_id, server }) =
                route
            {
                Some(DownloadRouteSource::ServerLowId {
                    server: server.into(),
                    client_id,
                })
            } else {
                ip.parse().ok().map(|ip| {
                    DownloadRouteSource::Endpoint(std::net::SocketAddr::new(ip, source.tcp_port))
                })
            };
            let (reported_file_names, reported_file_names_has_more) =
                source_name_window(&conn, token, &source, route, &mut bytes, &mut name_bytes)?;
            result.push(MetadataDownloadSourceEntry {
                id: row.get(0)?,
                identity,
                source,
                route,
                discovery_source: row
                    .get::<_, Option<u8>>(10)?
                    .map(DownloadDiscoverySource::try_from)
                    .transpose()?,
                reported_file_names,
                reported_file_names_has_more,
            });
        }
        Ok(MetadataDownloadSourcePage {
            sources: result,
            has_more,
        })
    }

    /// Latest-window diagnostic observations, with a stable row-ID cursor.
    pub fn download_job_names_after(
        &self,
        token: JobToken,
        after: i64,
        limit: usize,
    ) -> Result<Vec<MetadataDownloadNameEntry>> {
        ensure!(
            after >= 0 && (1..=256).contains(&limit),
            "invalid observation page"
        );
        let conn = self.connection()?;
        let mut stmt = conn.prepare_cached("SELECT n.id,n.source_ip,n.source_tcp_port,n.user_hash,n.client_software,
            n.origin,n.reporter_endpoint,n.raw_name,n.normalized_name,n.observed_at_s
            FROM download_job_file_name_observations n JOIN download_jobs j ON j.id=n.job_id
            WHERE n.job_id=?1 AND n.id>?2 AND j.execution_generation=?3 AND j.removed_at_s IS NULL ORDER BY n.id LIMIT ?4")?;
        let mut rows = stmt.query(params![
            token.job_id,
            after,
            i64::try_from(token.generation)?,
            i64::try_from(limit)?
        ])?;
        let mut result = Vec::with_capacity(limit);
        let mut bytes = result.capacity() * std::mem::size_of::<MetadataDownloadNameEntry>();
        while let Some(row) = rows.next()? {
            let mut charge = 32;
            for (column, cap) in [
                (1, 45),
                (4, 65536),
                (5, 64),
                (6, 256),
                (7, 65536),
                (8, 65536),
            ] {
                let value = row.get_ref(column)?;
                if !matches!(value, rusqlite::types::ValueRef::Null) {
                    let text = value.as_str()?;
                    ensure!(text.len() <= cap, "observation field exceeds allowance");
                    charge += text.len();
                }
            }
            if bytes + charge > PAGE_BYTES {
                ensure!(!result.is_empty(), "observation exceeds page allowance");
                break;
            }
            bytes += charge;
            result.push(MetadataDownloadNameEntry {
                id: row.get(0)?,
                observation: MetadataTransferFileNameObservation {
                    source_ip: row.get(1)?,
                    source_tcp_port: row.get(2)?,
                    user_hash: row.get::<_, Option<Vec<u8>>>(3)?.map(hex::encode),
                    client_software: row.get(4)?,
                    origin: row.get(5)?,
                    reporter_endpoint: row.get(6)?,
                    raw_name: row.get(7)?,
                    normalized_name: row.get(8)?,
                    observed_at_s: row.get(9)?,
                },
            });
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests;
