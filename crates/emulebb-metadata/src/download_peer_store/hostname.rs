//! Pending file-link endpoints. A DNS name never occupies a numeric source row.
use std::{net::Ipv4Addr, num::NonZeroU16};

use anyhow::{Result, ensure};
use rusqlite::{Connection, OptionalExtension, params, types::ValueRef};

use super::{DownloadDiscoverySource, upsert_source};
use crate::{JobId, JobToken, MetadataStore, MetadataTransferSource};

pub const MAX_DOWNLOAD_HOSTNAME_HINTS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataDownloadHostnameHint {
    pub hostname: String,
    pub tcp_port: NonZeroU16,
    pub user_hash: Option<[u8; 16]>,
    pub connect_options: Option<u8>,
}

fn validate_hostname(hostname: &str) -> Result<()> {
    let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
    ensure!(
        hostname.len() <= 253
            && hostname.parse::<Ipv4Addr>().is_err()
            && hostname.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            }),
        "invalid canonical download hostname"
    );
    Ok(())
}

impl MetadataDownloadHostnameHint {
    pub(crate) fn payload_bytes(&self) -> Result<usize> {
        validate_hostname(&self.hostname)?;
        Ok(self.hostname.capacity())
    }

    fn usable_user_hash(&self) -> Option<&[u8]> {
        self.user_hash
            .as_ref()
            .filter(|hash| crate::has_usable_peer_user_hash(hash))
            .map(|hash| hash.as_slice())
    }
}

pub(crate) fn insert(
    connection: &Connection,
    job_id: JobId,
    hints: &[MetadataDownloadHostnameHint],
) -> Result<()> {
    if hints.is_empty() {
        return Ok(());
    }
    let mut insert = connection.prepare_cached(
        "INSERT INTO download_job_hostname_hints(job_id,hostname,tcp_port,user_hash,connect_options)
         VALUES(?1,?2,?3,?4,?5)
         ON CONFLICT(job_id,hostname,tcp_port) DO NOTHING",
    )?;
    for hint in hints {
        insert.execute(params![
            job_id,
            hint.hostname,
            hint.tcp_port.get(),
            hint.usable_user_hash(),
            hint.connect_options,
        ])?;
    }
    Ok(())
}

impl MetadataStore {
    /// Read one bounded page for the active job. The final returned hint is the next key.
    pub fn download_hostname_hints_after(
        &self,
        token: JobToken,
        after: Option<(&str, NonZeroU16)>,
        limit: usize,
    ) -> Result<Vec<MetadataDownloadHostnameHint>> {
        ensure!(
            (1..=MAX_DOWNLOAD_HOSTNAME_HINTS).contains(&limit),
            "invalid hostname hint page size"
        );
        if let Some((hostname, _)) = after {
            validate_hostname(hostname)?;
        }
        let (after_host, after_port) =
            after.map_or(("", 0), |(hostname, port)| (hostname, port.get()));
        let conn = self.connection()?;
        let mut query = conn.prepare_cached(
            "SELECT h.hostname,h.tcp_port,h.user_hash,h.connect_options
             FROM download_job_hostname_hints h
             WHERE h.job_id=?1 AND (h.hostname,h.tcp_port)>(?3,?4)
               AND EXISTS(SELECT 1 FROM download_jobs j WHERE j.id=?1 AND j.execution_generation=?2
                 AND j.intent='started' AND j.storage_failure_code IS NULL
                 AND j.payload_complete=0 AND j.delivery_state='pending'
                 AND j.removed_at_s IS NULL AND j.finalized_at_s IS NULL AND j.delete_requested_at_s IS NULL)
             ORDER BY h.hostname,h.tcp_port LIMIT ?5",
        )?;
        let mut rows = query.query(params![
            token.job_id,
            i64::try_from(token.generation)?,
            after_host,
            after_port,
            i64::try_from(limit)?
        ])?;
        let mut hints = Vec::with_capacity(limit);
        while let Some(row) = rows.next()? {
            let hostname = row.get_ref(0)?.as_str()?;
            validate_hostname(hostname)?;
            let hash = row.get_ref(2)?;
            hints.push(MetadataDownloadHostnameHint {
                hostname: hostname.to_owned(),
                tcp_port: NonZeroU16::try_from(row.get::<_, u16>(1)?)?,
                user_hash: match hash {
                    ValueRef::Null => None,
                    _ => Some(hash.as_blob()?.try_into()?),
                },
                connect_options: row.get(3)?,
            });
        }
        Ok(hints)
    }
}

/// The peer owner holds the write transaction. A missing hint never authorizes a source.
pub(super) fn consume(
    connection: &Connection,
    token: JobToken,
    hint: &MetadataDownloadHostnameHint,
    accepted_ipv4: Option<Ipv4Addr>,
) -> Result<bool> {
    if let Some(ip) = accepted_ipv4 {
        ensure!(
            !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast(),
            "invalid resolved download source address"
        );
    }
    let removed = connection.execute(
        "DELETE FROM download_job_hostname_hints WHERE job_id=?1 AND hostname=?2 AND tcp_port=?3
         AND user_hash IS ?4 AND connect_options IS ?5
         AND EXISTS(SELECT 1 FROM download_jobs j WHERE j.id=?1 AND j.execution_generation=?6
           AND j.intent='started' AND j.storage_failure_code IS NULL
           AND j.payload_complete=0 AND j.delivery_state='pending'
           AND j.removed_at_s IS NULL AND j.finalized_at_s IS NULL AND j.delete_requested_at_s IS NULL)",
        params![token.job_id, hint.hostname, hint.tcp_port.get(),
            hint.usable_user_hash(), hint.connect_options,
            i64::try_from(token.generation)?],
    )?;
    if removed == 0 {
        return Ok(false);
    }
    if let Some(ip) = accepted_ipv4 {
        promote_source(connection, token, hint, ip)?;
    }
    Ok(true)
}

fn promote_source(
    connection: &Connection,
    token: JobToken,
    hint: &MetadataDownloadHostnameHint,
    ip: Ipv4Addr,
) -> Result<()> {
    let mut source = MetadataTransferSource {
        ip: ip.to_string(),
        tcp_port: hint.tcp_port.get(),
        user_hash: hint.usable_user_hash().map(hex::encode),
        connect_options: hint.connect_options,
        file_comment: String::new(),
        file_rating: 0,
    };
    let existing = connection
        .query_row(
            "SELECT user_hash,connect_options FROM download_job_sources
         WHERE job_id=?1 AND ip=?2 AND tcp_port=?3 AND low_client_id IS NULL AND kad_low_id=0",
            params![token.job_id, source.ip, source.tcp_port],
            |row| {
                Ok((
                    row.get::<_, Option<Vec<u8>>>(0)?,
                    row.get::<_, Option<u8>>(1)?,
                ))
            },
        )
        .optional()?;
    if let Some((hash, options)) = existing {
        // The endpoint already has authority. A matching hint may fill missing fields.
        match (
            hash.as_deref(),
            hint.user_hash.as_ref().map(|hash| hash.as_slice()),
        ) {
            (Some(current), incoming) => {
                source.user_hash = None;
                if incoming != Some(current) || options.is_some() {
                    source.connect_options = None;
                }
            }
            (None, None) if options.is_some() => source.connect_options = None,
            _ => {}
        }
    }
    upsert_source(
        connection,
        token,
        &source,
        false,
        None,
        Some(DownloadDiscoverySource::FileLink),
    )?;
    Ok(())
}
