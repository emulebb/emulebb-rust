//! A callback identifies a peer without granting permission to dial its socket.
use std::net::{Ipv4Addr, SocketAddr};

use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};

use crate::{JobToken, has_usable_peer_user_hash};

/// The owner of a source observation, scoped by the download job. Only
/// Endpoint is a direct TCP destination. Neither LowID key is a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DownloadRouteSource {
    Endpoint(SocketAddr),
    ServerLowId { server: SocketAddr, client_id: u32 },
    KadLowId([u8; 16]),
}

impl From<SocketAddr> for DownloadRouteSource {
    fn from(endpoint: SocketAddr) -> Self {
        Self::Endpoint(endpoint)
    }
}

/// Save only discovery and the peer's own reported address. The contact
/// route, Buddy ID, UDP port and admission stay in the active generation.
pub(super) fn discover(
    conn: &Connection,
    token: JobToken,
    ip: Ipv4Addr,
    port: u16,
    user: &[u8; 16],
    limit: usize,
) -> Result<bool> {
    ensure!(
        has_usable_peer_user_hash(user) && !ip.is_unspecified() && port != 0 && limit > 0,
        "invalid Kad callback source"
    );
    let now = crate::store::unix_s();
    let args = params![token.job_id, user, ip.to_string(), port, now];
    // Updating a known reporter must work even at capacity. Never evict
    // another relationship or allocate another ID on a changed address.
    if conn.execute(
        "UPDATE download_job_sources SET ip=?3,tcp_port=?4,last_seen_at_s=?5
         WHERE job_id=?1 AND user_hash=?2 AND kad_low_id=1",
        args,
    )? != 0
    {
        return Ok(true);
    }
    // Bound newly reported, non-dialable identities by the per-file budget.
    // Reaching the diagnostic budget does not discard the live opportunity.
    let full: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM download_job_sources
            WHERE job_id=?1 AND kad_low_id=1 LIMIT 1 OFFSET ?2)",
        params![token.job_id, i64::try_from(limit - 1)?],
        |row| row.get(0),
    )?;
    if full {
        return Ok(false);
    }
    conn.execute(
        "INSERT INTO download_job_sources(job_id,user_hash,ip,tcp_port,
             first_seen_at_s,last_seen_at_s,kad_low_id,discovery_source)
         VALUES(?1,?2,?3,?4,?5,?5,1,3)",
        args,
    )?;
    Ok(true)
}

/// Keep server namespaces separate even when HELLO supplied the same hash.
/// A server may refresh the TCP port while the old ticket is returning.
pub(super) fn remove(
    conn: &Connection,
    token: JobToken,
    owner: DownloadRouteSource,
    tcp_port: u16,
    user_hash: Option<[u8; 16]>,
) -> Result<bool> {
    let removed = match owner {
        DownloadRouteSource::KadLowId(expected) if user_hash == Some(expected) => conn.execute(
            "DELETE FROM download_job_sources WHERE job_id=?1 AND kad_low_id=1 AND user_hash=?2",
            params![token.job_id, expected],
        )?,
        DownloadRouteSource::ServerLowId {
            server: SocketAddr::V4(server),
            client_id,
        } => conn.execute(
            "DELETE FROM download_job_sources WHERE job_id=?1 AND server_ip=?2 AND server_port=?3
             AND low_client_id=?4 AND tcp_port=?5 AND kad_low_id=0
             AND (?6 IS NULL OR user_hash IS NULL OR user_hash=?6)",
            params![
                token.job_id,
                u32::from(*server.ip()),
                server.port(),
                client_id,
                tcp_port,
                user_hash
            ],
        )?,
        _ => 0,
    };
    Ok(removed != 0)
}

/// Apply HELLO or OP_FILEDESC to the admitted owner only. A removed source,
/// stale server identity or conflicting hash cannot create a replacement.
pub(super) fn reply(
    conn: &Connection,
    token: JobToken,
    owner: DownloadRouteSource,
    user: &[u8; 16],
    options: Option<u8>,
    description: Option<&(String, u8)>,
) -> Result<bool> {
    if !has_usable_peer_user_hash(user) {
        return Ok(false);
    }
    let id: Option<i64> = match owner {
        DownloadRouteSource::KadLowId(expected) if expected == *user => conn.query_row(
            "SELECT id FROM download_job_sources WHERE job_id=?1 AND user_hash=?2 AND kad_low_id=1",
            params![token.job_id, user], |row| row.get(0),
        ).optional()?,
        DownloadRouteSource::ServerLowId { server: SocketAddr::V4(server), client_id } => conn.query_row(
            "SELECT id FROM download_job_sources WHERE job_id=?1 AND server_ip=?2
             AND server_port=?3 AND low_client_id=?4",
            params![token.job_id, u32::from(*server.ip()),server.port(),client_id], |row| row.get(0),
        ).optional()?,
        _ => None,
    };
    let Some(id) = id else { return Ok(false) };
    let comment = description.map(|(comment, _)| comment.as_str());
    let rating = description.map(|(_, rating)| crate::normalize_peer_file_rating(*rating));
    Ok(conn.execute(
        "UPDATE download_job_sources SET user_hash=?2,connect_options=coalesce(?3,connect_options),
             file_comment=coalesce(?4,file_comment),file_rating=coalesce(?5,file_rating),last_seen_at_s=?6
         WHERE id=?1 AND (user_hash IS NULL OR user_hash=?2)",
        params![id,user,options,comment,rating,crate::store::unix_s()],
    )? != 0)
}
