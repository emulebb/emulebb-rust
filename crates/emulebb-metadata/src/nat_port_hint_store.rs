//! Restart preferences for automatic mappings. A saved port grants no lease or reachability.

use crate::{MetadataStore, sql_value::unsigned};
use anyhow::{Result, bail, ensure};
use rusqlite::params;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NatHintTransport {
    Tcp,
    Udp,
}

impl NatHintTransport {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// The last independently verified automatic grant for one transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatPortHint {
    pub transport: NatHintTransport,
    /// SHA-256 of the authorized network, gateway, provider and listener configuration.
    pub scope: [u8; 32],
    pub external_port: u16,
    pub verified_at_s: i64,
}

impl NatPortHint {
    pub const MAX_AGE_S: i64 = 24 * 60 * 60;

    fn validate(&self) -> Result<()> {
        ensure!(
            self.external_port != 0 && self.verified_at_s >= 0,
            "invalid NAT port hint"
        );
        Ok(())
    }
}

impl MetadataStore {
    /// Discard expired or future-dated preferences and return the remaining snapshot.
    /// The caller must establish an exact current scope match before suggesting a port.
    pub fn load_nat_port_hints(&self, now_s: i64) -> Result<Vec<NatPortHint>> {
        ensure!(now_s >= 0, "invalid NAT port hint clock");
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        // WHY: Removing expired entries on read prevents a later clock correction
        // from reviving a preference already rejected at startup.
        tx.execute(
            "DELETE FROM nat_port_hints WHERE verified_at_s < ?1 OR verified_at_s > ?2",
            [now_s - NatPortHint::MAX_AGE_S, now_s],
        )?;
        let mut hints = Vec::with_capacity(2);
        {
            let mut select = tx.prepare(
                "SELECT transport,scope_sha256,external_port,verified_at_s
                 FROM nat_port_hints ORDER BY transport",
            )?;
            let mut rows = select.query([])?;
            while let Some(row) = rows.next()? {
                let hint = NatPortHint {
                    transport: match row.get_ref(0)?.as_str()? {
                        "tcp" => NatHintTransport::Tcp,
                        "udp" => NatHintTransport::Udp,
                        _ => bail!("invalid NAT hint transport"),
                    },
                    scope: row.get_ref(1)?.as_blob()?.try_into()?,
                    external_port: unsigned(row, 2)?,
                    verified_at_s: row.get(3)?,
                };
                hint.validate()?;
                hints.push(hint);
            }
        }
        tx.commit()?;
        Ok(hints)
    }

    /// Replace both transport preferences atomically. Omitted transports are forgotten.
    /// If saved settings preclude automatic selection, leave the checkpoint empty.
    pub fn replace_nat_port_hints(&self, hints: &[NatPortHint]) -> Result<()> {
        ensure!(hints.len() <= 2, "too many NAT port hints");
        if let [first, second] = hints {
            ensure!(
                first.transport != second.transport,
                "duplicate NAT hint transport"
            );
        }
        for hint in hints {
            hint.validate()?;
        }
        let mut conn = self.connection()?;
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM nat_port_hints", [])?;
        // A late checkpoint cannot restore hints after opting out of automatic mapping.
        if !hints.is_empty() && crate::app_settings_store::permits_nat_port_hints(&tx)? {
            let mut insert = tx.prepare(
                "INSERT INTO nat_port_hints(transport,scope_sha256,external_port,verified_at_s)
                 VALUES (?1,?2,?3,?4)",
            )?;
            for hint in hints {
                insert.execute(params![
                    hint.transport.as_str(),
                    hint.scope.as_slice(),
                    hint.external_port,
                    hint.verified_at_s,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}
