//! Coalesce verified automatic port preferences through the existing SQL owner.
//! No gateway or peer task waits for SQLite. At most two rows are pending.
use crate::{
    Ed2kNetworkConfig,
    persistence_owner::{PersistenceError, PersistenceOwner},
};
use emulebb_ed2k::{
    nat::{AutomaticPortHints, NatBackend},
    networking::EgressRoute,
};
use emulebb_metadata::MetadataStore;
use std::sync::Arc;
use tokio::sync::Mutex;

pub(super) struct Checkpoint {
    hints: Arc<AutomaticPortHints>,
    saving: Mutex<()>,
}

fn eligible(network: &Ed2kNetworkConfig, external: bool) -> bool {
    let nat = &network.nat_config;
    nat.enabled
        && !external
        && matches!(network.egress_route, EgressRoute::DirectSystemRoute)
        && nat.backend_order.contains(&NatBackend::Upnp)
        && nat.igd_ip.is_none()
        && !crate::ed2k_net_drivers::requires_fixed_external_port(network)
}

impl Checkpoint {
    pub(super) fn open(
        store: &MetadataStore,
        network: Option<&Ed2kNetworkConfig>,
        external: bool,
    ) -> Option<Arc<Self>> {
        let _ = network.filter(|network| eligible(network, external))?;
        let rows = store
            .load_nat_port_hints(time::OffsetDateTime::now_utc().unix_timestamp())
            .unwrap_or_else(|_| {
                tracing::warn!("automatic port preferences unavailable, using ordinary mapping");
                Vec::new()
            });
        Some(Arc::new(Self {
            hints: AutomaticPortHints::restored(&rows),
            saving: Mutex::new(()),
        }))
    }

    /// Recheck the admitted route, including VPN detection after startup.
    pub(super) fn for_route(
        &self,
        network: &Ed2kNetworkConfig,
        external: bool,
    ) -> Option<Arc<AutomaticPortHints>> {
        eligible(network, external).then(|| Arc::clone(&self.hints))
    }

    pub(super) async fn run(self: Arc<Self>, owner: Arc<PersistenceOwner>) {
        // A cancelled writer may have consumed the notification before the
        // last save. Recheck the dirty bit once when the next runtime starts.
        loop {
            match self.save(&owner, false).await {
                Ok(()) => {}
                Err(PersistenceError::Closing) => return,
                Err(error) => {
                    tracing::warn!(%error, "automatic port checkpoint failed, retaining for the next update or shutdown");
                }
            }
            self.hints.changed().await;
        }
    }

    pub(super) async fn save(
        &self,
        owner: &PersistenceOwner,
        final_write: bool,
    ) -> Result<(), PersistenceError> {
        // Serialize only the cache writers. The final snapshot cannot be
        // overwritten by a background save delayed before queue admission.
        let _saving = self.saving.lock().await;
        if let Some(rows) = self.hints.pending() {
            owner.save_nat_port_hints(rows.clone(), final_write).await?;
            self.hints.acknowledge(&rows);
        }
        Ok(())
    }
}
