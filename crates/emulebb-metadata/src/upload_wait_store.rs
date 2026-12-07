//! Durable observations of authenticated upload waiters, without live queue state.

use std::collections::HashSet;

use anyhow::{Result, ensure};
use rusqlite::params;

use crate::{MetadataStore, snapshot::SnapshotTable};

/// The default upload queue hard limit bounds the checkpoint independently of runtime state.
pub const MAX_UPLOAD_WAIT_OBSERVATIONS: usize = 12_500;
const MAX_SECURE_IDENT_KEY_BYTES: usize = 80;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataUploadWaitObservation {
    pub user_hash: [u8; 16],
    pub file_hash: [u8; 16],
    pub secure_ident_public_key: Vec<u8>,
    pub elapsed_wait_s: u32,
    pub last_tcp_reask_at_s: i64,
}

impl MetadataStore {
    /// Replace the last complete snapshot, retaining only still-pinned, enabled identities.
    pub fn replace_upload_wait_observations(
        &self,
        observations: &[MetadataUploadWaitObservation],
    ) -> Result<()> {
        ensure!(
            observations.len() <= MAX_UPLOAD_WAIT_OBSERVATIONS,
            "upload wait snapshot exceeds its peer limit"
        );
        let mut peers = HashSet::with_capacity(observations.len());
        for observation in observations {
            ensure!(
                observation.user_hash != [0; 16],
                "invalid upload waiter user hash"
            );
            ensure!(
                peers.insert(observation.user_hash),
                "duplicate upload waiter user hash"
            );
            ensure!(
                (1..=MAX_SECURE_IDENT_KEY_BYTES)
                    .contains(&observation.secure_ident_public_key.len()),
                "invalid upload waiter secure-ident key length"
            );
            ensure!(
                observation.last_tcp_reask_at_s >= 0,
                "invalid upload waiter reask time"
            );
        }

        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        let snapshot = SnapshotTable::begin(&tx, "upload_wait_observations", &["user_hash"])?;
        {
            let mut insert = tx.prepare_cached(
                "INSERT INTO temp.incoming_upload_wait_observations(
                    user_hash, known_file_id, secure_ident_public_key, elapsed_wait_s, last_tcp_reask_at_s)
                 SELECT p.user_hash, k.id, p.secure_ident_pubkey, ?4, ?5
                 FROM peer_credits p CROSS JOIN known_files k
                 WHERE p.user_hash=?1 AND k.ed2k_hash=?2
                   AND p.secure_ident_pubkey=?3 AND k.sharing_enabled=1",
            )?;
            for observation in observations {
                insert.execute(params![
                    observation.user_hash.as_slice(),
                    observation.file_hash.as_slice(),
                    &observation.secure_ident_public_key,
                    observation.elapsed_wait_s,
                    observation.last_tcp_reask_at_s,
                ])?;
            }
        }
        snapshot.finish(&tx, None)?;
        tx.commit()?;
        Ok(())
    }

    /// Read dormant observations within the allowed TCP reask age.
    /// Live TCP identity and upload eligibility are checked by the queue owner.
    pub fn load_upload_wait_observations(
        &self,
        now_s: i64,
        max_idle_s: u64,
    ) -> Result<Vec<MetadataUploadWaitObservation>> {
        ensure!(now_s >= 0, "invalid upload wait restore time");
        let cutoff_s = now_s
            .saturating_sub(i64::try_from(max_idle_s).unwrap_or(i64::MAX))
            .max(0);
        let conn = self.connection()?;
        let mut stmt = conn.prepare_cached(
            "SELECT o.user_hash, k.ed2k_hash, o.secure_ident_public_key,
                    o.elapsed_wait_s, o.last_tcp_reask_at_s
             FROM upload_wait_observations o
             JOIN peer_credits p ON p.user_hash=o.user_hash
             JOIN known_files k ON k.id=o.known_file_id
             WHERE p.secure_ident_pubkey=o.secure_ident_public_key AND k.sharing_enabled=1
               AND o.last_tcp_reask_at_s BETWEEN ?1 AND ?2
             ORDER BY o.user_hash LIMIT ?3",
        )?;
        let mut rows = stmt.query(params![
            cutoff_s,
            now_s,
            i64::try_from(MAX_UPLOAD_WAIT_OBSERVATIONS)?,
        ])?;
        let mut observations = Vec::new();
        while let Some(row) = rows.next()? {
            let key = row.get_ref(2)?.as_blob()?;
            ensure!(
                (1..=MAX_SECURE_IDENT_KEY_BYTES).contains(&key.len()),
                "invalid stored upload waiter secure-ident key length"
            );
            observations.push(MetadataUploadWaitObservation {
                user_hash: row.get_ref(0)?.as_blob()?.try_into()?,
                file_hash: row.get_ref(1)?.as_blob()?.try_into()?,
                secure_ident_public_key: key.to_vec(),
                elapsed_wait_s: row.get(3)?,
                last_tcp_reask_at_s: row.get(4)?,
            });
        }
        Ok(observations)
    }
}

#[cfg(test)]
mod tests;
