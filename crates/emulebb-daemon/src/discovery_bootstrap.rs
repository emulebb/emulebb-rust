use std::{future::Future, time::Duration};

use anyhow::Result;
use emulebb_core::{
    DiscoveryRouteInterrupted, DiscoveryUrlPolicy, EmulebbCore, SERVER_MET_MAX_BYTES,
};
use tokio::sync::watch;

use tracing::{info, warn};

pub(crate) const TRUSTED_SERVER_MET_URLS: &[&str] = &[
    "https://upd.emule-security.org/server.met",
    "https://emuling.gitlab.io/server.met",
    "https://www.gruk.org/server.met",
];
pub(crate) const TRUSTED_NODES_DAT_URL: &str = "https://upd.emule-security.org/nodes.dat";

const DISCOVERY_FETCH_TIMEOUT: Duration = Duration::from_secs(10);

const FIRST_RETRY: Duration = Duration::from_secs(30);
const MAX_RETRY: Duration = Duration::from_secs(60 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seed {
    Skipped,
    Ready,
    Imported,
    Pending,
}

#[derive(Clone, Copy)]
struct Discovery {
    servers: Seed,
    kad: Seed,
}

impl Discovery {
    fn pending(self) -> bool {
        self.servers == Seed::Pending || self.kad == Seed::Pending
    }

    async fn seed(self, core: &EmulebbCore) -> Result<Self> {
        let mut next = self;
        if self.servers == Seed::Pending {
            next.servers = match seed_empty_discovery(core).await {
                Ok(status) => status,
                Err(error) if error.is::<DiscoveryRouteInterrupted>() => return Err(error),
                Err(error) => {
                    warn!(%error, "server discovery unavailable");
                    Seed::Pending
                }
            };
        }
        if self.kad == Seed::Pending {
            next.kad = match seed_pending_kad(core).await {
                Ok(status) => status,
                Err(error) if error.is::<DiscoveryRouteInterrupted>() => return Err(error),
                Err(error) => {
                    warn!(%error, "Kad discovery unavailable");
                    Seed::Pending
                }
            };
        }
        Ok(next)
    }
}

/// The owning daemon worker joins both the initial connect and any discovery
/// retries. A revoked attachment may still be retiring a gateway lease.
pub(super) async fn run_with_automatic_startup(
    core: &EmulebbCore,
    stop_generation: u64,
    shutdown: &mut watch::Receiver<bool>,
    connect: impl Future<Output = ()>,
) {
    let initial = Discovery {
        servers: Seed::Pending,
        kad: Seed::Pending,
    };
    let Some(pending) =
        initialize_with(core, stop_generation, shutdown, || initial.seed(core)).await
    else {
        return;
    };
    // A pending source must not hold up an already usable server list or Kad.
    let retry = retry_pending(
        core,
        stop_generation,
        shutdown,
        pending,
        FIRST_RETRY,
        |state| state.seed(core),
    );
    tokio::join!(connect, retry);
}

async fn retry_pending<F, Fut>(
    core: &EmulebbCore,
    stop_generation: u64,
    shutdown: &mut watch::Receiver<bool>,
    mut pending: Discovery,
    mut delay: Duration,
    mut seed: F,
) where
    F: FnMut(Discovery) -> Fut,
    Fut: Future<Output = Result<Discovery>>,
{
    while pending.pending() {
        if !super::wait_for_automatic_p2p_route(core, stop_generation, shutdown, delay).await {
            break;
        }
        let Some(next) = initialize_with(core, stop_generation, shutdown, || seed(pending)).await
        else {
            break;
        };
        if pending.servers == Seed::Pending
            && matches!(next.servers, Seed::Ready | Seed::Imported)
            && core
                .effective_settings()
                .await
                .is_ok_and(|s| s.network.auto_connect && s.network.ed2k_enabled)
        {
            // The initial attempt can have found no servers. A manual session
            // or disconnect during the wait always takes precedence.
            if let Some(Err(error)) =
                super::retry_automatic_after_route_loss(core, stop_generation, shutdown, || {
                    core.retry_auto_connect_ed2k(stop_generation)
                })
                .await
            {
                warn!(%error, "automatic connection after server discovery failed");
            }
        }
        pending = next;
        delay = delay.saturating_mul(2).min(MAX_RETRY);
    }
}

async fn initialize_with<F, Fut, T>(
    core: &EmulebbCore,
    stop_generation: u64,
    shutdown: &mut watch::Receiver<bool>,
    mut seed: F,
) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let mut delay = Duration::ZERO;
    loop {
        if !super::wait_for_automatic_p2p_route(core, stop_generation, shutdown, delay).await {
            return None;
        }
        let result = tokio::select! {
            biased;
            _ = shutdown.wait_for(|stopping| *stopping) => return None,
            () = core.wait_for_p2p_stop(stop_generation) => return None,
            result = seed() => result,
        };
        match result {
            Ok(result) => return Some(result),
            Err(error) if error.is::<DiscoveryRouteInterrupted>() => {
                delay = super::P2P_ROUTE_RETRY_DELAY;
                info!("discovery initialization waiting for route readmission");
            }
            Err(error) => {
                warn!(%error, "discovery initialization interrupted");
                return None;
            }
        }
    }
}

/// Seeds discovery data only where the profile has no usable data already.
async fn seed_empty_discovery(core: &EmulebbCore) -> Result<Seed> {
    seed_servers_with(core, |url| {
        core.fetch_p2p_discovery_bytes(
            url,
            SERVER_MET_MAX_BYTES,
            DISCOVERY_FETCH_TIMEOUT,
            DiscoveryUrlPolicy::TrustedBootstrap,
        )
    })
    .await
}

async fn seed_pending_kad(core: &EmulebbCore) -> Result<Seed> {
    seed_kad_with(core, || {
        core.initialize_kad_discovery_url(TRUSTED_NODES_DAT_URL)
    })
    .await
}

async fn seed_kad_with<F, Fut>(core: &EmulebbCore, fetch: F) -> Result<Seed>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<usize>>,
{
    let network = core.effective_settings().await?.network;
    if !network.auto_seed_discovery || !network.kad_enabled {
        return Ok(Seed::Skipped);
    }
    if !core.kad_discovery_pending().await? {
        return Ok(Seed::Ready);
    }
    match fetch().await {
        Ok(count) if count > 0 => info!(count, "Kad discovery initialized"),
        Ok(_) => info!("Kad discovery source admitted no contacts"),
        Err(error) if error.is::<DiscoveryRouteInterrupted>() => return Err(error),
        Err(error) => {
            warn!(%error, "Kad discovery import deferred");
            return Ok(Seed::Pending);
        }
    }
    Ok(Seed::Imported)
}

async fn seed_servers_with<F, Fut>(core: &EmulebbCore, fetch: F) -> Result<Seed>
where
    F: Fn(&'static str) -> Fut,
    Fut: Future<Output = Result<Vec<u8>>>,
{
    for url in TRUSTED_SERVER_MET_URLS {
        // WHY: every provider attempt must respect admitted permissions.
        // A local import can also initialize the list during a slow fallback.
        let network = core.effective_settings().await?.network;
        if !network.auto_seed_discovery || !network.ed2k_enabled {
            return Ok(Seed::Skipped);
        }
        if !core.server_discovery_pending()? {
            return Ok(Seed::Ready);
        }
        match core.initialize_server_discovery(fetch(url)).await {
            Ok(count) => {
                if count > 0 {
                    info!(
                        url,
                        count, "initialized server list from trusted server.met"
                    );
                    return Ok(Seed::Imported);
                }
                return Ok(Seed::Ready);
            }
            Err(error) if error.is::<DiscoveryRouteInterrupted>() => return Err(error),
            Err(error) => warn!(url, %error, "trusted server.met initialization failed"),
        }
    }
    warn!("empty server list remains available for manual WebUI import");
    Ok(Seed::Pending)
}

#[cfg(test)]
mod tests {
    mod tls_fixture {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../emulebb-core/tests/support/tls_fixture.rs"
        ));
    }

    #[tokio::test]
    async fn discovery_https_uses_verified_client_and_rejects_private_ca() {
        let (address, server) = tls_fixture::serve(tls_fixture::VALID).await;
        let policy = DiscoveryUrlPolicy::TrustedBootstrap;
        let client = emulebb_core::discovery_client_builder(policy)
            .unwrap()
            .no_proxy()
            .timeout(tls_fixture::TIMEOUT)
            .build()
            .unwrap();
        let error = emulebb_core::fetch_discovery_bytes(
            &client,
            &format!("https://{address}/"),
            2,
            tls_fixture::TIMEOUT,
            policy,
        )
        .await
        .unwrap_err();
        let request_error = error.downcast_ref::<reqwest::Error>().unwrap();
        assert!(!request_error.is_timeout());
        assert_eq!(
            server.await.unwrap(),
            tls_fixture::Outcome::CertificateRejected
        );
    }

    use super::*;
    use emulebb_metadata::{
        DiscoveryDomain, DiscoveryInitializationStatus, MetadataServerCreate, MetadataStore,
    };

    fn profile_core(metadata: &MetadataStore) -> EmulebbCore {
        EmulebbCore::new_in_memory(
            "test",
            emulebb_index::FileIndex::from_metadata_store(metadata.clone()),
        )
        .unwrap()
    }

    // Tests exercising providers opt in explicitly on every platform.
    fn opted_in_core(metadata: &MetadataStore) -> EmulebbCore {
        set_automatic(metadata, true);
        profile_core(metadata)
    }

    fn set_automatic(metadata: &MetadataStore, enabled: bool) {
        let edit = serde_json::from_value(serde_json::json!({
            "set": {"network": {"autoSeedDiscovery": enabled}}
        }))
        .unwrap();
        metadata
            .edit_app_settings(&edit, std::path::Path::new("."))
            .unwrap();
    }

    fn one_server_met() -> Vec<u8> {
        let mut data = vec![0x0e];
        data.extend_from_slice(&1u32.to_le_bytes());
        data.extend_from_slice(&[203, 0, 113, 8]);
        data.extend_from_slice(&4661u16.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        data
    }

    fn one_nodes_dat() -> Vec<u8> {
        let mut bytes = 1u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(&[7; 16]);
        bytes.extend_from_slice(&u32::from_be_bytes([192, 0, 2, 7]).to_le_bytes());
        bytes.extend_from_slice(&4672u16.to_le_bytes());
        bytes.extend_from_slice(&4662u16.to_le_bytes());
        bytes.push(0);
        bytes
    }

    async fn assert_discovery_attempts(metadata: &MetadataStore, servers: bool, kad: bool) {
        use std::cell::Cell;
        let core = profile_core(metadata);
        let server_calls = Cell::new(0);
        let kad_calls = Cell::new(0);
        for _ in 0..2 {
            let server_result = seed_servers_with(&core, |_| async {
                server_calls.set(server_calls.get() + 1);
                anyhow::bail!("offline")
            })
            .await
            .unwrap();
            let kad_result = seed_kad_with(&core, || async {
                kad_calls.set(kad_calls.get() + 1);
                anyhow::bail!("offline")
            })
            .await
            .unwrap();
            assert_eq!(
                server_result,
                if servers {
                    Seed::Pending
                } else {
                    Seed::Skipped
                }
            );
            assert_eq!(kad_result, if kad { Seed::Pending } else { Seed::Skipped });
        }
        assert_eq!(
            server_calls.get(),
            usize::from(servers) * 2 * TRUSTED_SERVER_MET_URLS.len()
        );
        assert_eq!(kad_calls.get(), usize::from(kad) * 2);
        assert!(core.server_discovery_pending().unwrap());
        assert!(core.kad_discovery_pending().await.unwrap());
        core.drain_persistence().await.unwrap();
    }

    #[tokio::test]
    async fn discovery_permissions_survive_startup_retries_and_reopen() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("metadata.db");
        for choice in [None, Some(true), Some(false)] {
            if let Some(enabled) = choice {
                set_automatic(&MetadataStore::open(&path).unwrap(), enabled);
            }
            let permitted = choice.unwrap_or(cfg!(not(target_os = "android")));
            for _ in 0..2 {
                let metadata = MetadataStore::open(&path).unwrap();
                assert_discovery_attempts(&metadata, permitted, permitted).await;
            }
        }
    }

    #[tokio::test]
    async fn discovery_permissions_gate_each_provider_on_initial_and_retry_attempts() {
        for (automatic, servers, kad) in [
            (false, true, true),
            (true, false, true),
            (true, true, false),
            (true, false, false),
        ] {
            let metadata = MetadataStore::in_memory().unwrap();
            metadata.edit_app_settings(&emulebb_settings::product::SettingsEdit {
                set: serde_json::from_value(serde_json::json!({"network":{
                    "autoSeedDiscovery": automatic, "ed2kEnabled": servers, "kadEnabled": kad
                }})).unwrap(), ..Default::default()
            }, std::path::Path::new(".")).unwrap();
            assert_discovery_attempts(&metadata, automatic && servers, automatic && kad).await;
        }
    }

    #[tokio::test]
    async fn local_empty_discovery_survives_restart_without_fetching() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("metadata.db");
        {
            let metadata = MetadataStore::open(&path).unwrap();
            let core = opted_in_core(&metadata);
            let mut servers = one_server_met();
            servers[9..11].fill(0);
            let mut nodes = one_nodes_dat();
            nodes[4..20].fill(0);
            for report in [
                core.import_server_met_file(&servers).await.unwrap(),
                core.import_kad_nodes_file(&nodes).await.unwrap(),
            ] {
                assert_eq!((report.records_read, report.records_accepted), (1, 0));
            }
            assert!(core.server_discovery_pending().unwrap());
            assert!(core.kad_discovery_pending().await.unwrap());
            core.import_server_met_file(&[0x0e, 0, 0, 0, 0])
                .await
                .unwrap();
            core.import_kad_nodes_file(&[0; 4]).await.unwrap();
            core.drain_persistence().await.unwrap();
        }
        let metadata = MetadataStore::open(&path).unwrap();
        let core = opted_in_core(&metadata);
        assert_eq!(
            seed_servers_with(&core, |_| async { panic!("unexpected server fetch") })
                .await
                .unwrap(),
            Seed::Ready
        );
        assert_eq!(
            seed_kad_with(&core, || async { panic!("unexpected Kad fetch") })
                .await
                .unwrap(),
            Seed::Ready
        );
        assert!(metadata.load_servers().unwrap().is_empty());
        assert!(
            metadata
                .load_kad_routing_snapshot()
                .unwrap()
                .contacts
                .is_empty()
        );
        core.drain_persistence().await.unwrap();
    }

    #[tokio::test]
    async fn retry_only_uninitialized_domains_and_stop_after_success_or_disconnect() {
        use std::cell::Cell;

        let metadata = MetadataStore::in_memory().unwrap();
        let core = opted_in_core(&metadata);
        let (stop, mut shutdown) = watch::channel(false);
        let pending = Discovery {
            servers: Seed::Ready,
            kad: Seed::Pending,
        };
        let generation = core.initial_p2p_generation();
        let attempts = Cell::new(0);
        retry_pending(
            &core,
            generation,
            &mut shutdown,
            pending,
            Duration::from_millis(1),
            |state| {
                assert_eq!(state.servers, Seed::Ready);
                async {
                    let kad = seed_kad_with(&core, || async {
                        attempts.set(attempts.get() + 1);
                        if attempts.get() == 1 {
                            anyhow::bail!("offline")
                        }
                        core.import_kad_nodes_bytes(one_nodes_dat()).await
                    })
                    .await?;
                    Ok(Discovery {
                        servers: Seed::Ready,
                        kad,
                    })
                }
            },
        )
        .await;
        assert_eq!(attempts.get(), 2);
        assert!(!core.kad_discovery_pending().await.unwrap());

        core.disconnect_ed2k_server().await.unwrap();
        retry_pending(
            &core,
            generation,
            &mut shutdown,
            pending,
            FIRST_RETRY,
            |_| async { panic!("disconnect must cancel pending discovery") },
        )
        .await;
        stop.send_replace(true);
        retry_pending(
            &core,
            core.initial_p2p_generation(),
            &mut shutdown,
            pending,
            FIRST_RETRY,
            |_| async { panic!("shutdown must cancel pending discovery") },
        )
        .await;
        core.drain_persistence().await.unwrap();
    }

    #[tokio::test]
    async fn pending_kad_retries_until_initialized() {
        let core = opted_in_core(&MetadataStore::in_memory().unwrap());
        seed_kad_with(&core, || async {
            Err(anyhow::anyhow!("source unavailable"))
        })
        .await
        .unwrap();
        assert!(core.kad_discovery_pending().await.unwrap());
        seed_kad_with(&core, || core.import_kad_nodes_bytes(one_nodes_dat()))
            .await
            .unwrap();
        assert!(!core.kad_discovery_pending().await.unwrap());
        seed_kad_with(&core, || async {
            panic!("initialized domain fetched again")
        })
        .await
        .unwrap();
        core.drain_persistence().await.unwrap();
    }

    #[tokio::test]
    async fn route_interruption_retries_only_pending_discovery_after_readmission() {
        use std::cell::Cell;

        for interrupted in [DiscoveryDomain::Servers, DiscoveryDomain::Kad] {
            let metadata = MetadataStore::in_memory().unwrap();
            let core = opted_in_core(&metadata);
            // The old fetch can report revocation after the current route is
            // already ready. Only the typed error can distinguish that case.
            let (_sender, mut shutdown) = watch::channel(false);
            let server_fetches = Cell::new(0);
            let kad_fetches = Cell::new(0);
            let started = tokio::time::Instant::now();
            assert!(
                initialize_with(
                    &core,
                    core.initial_p2p_generation(),
                    &mut shutdown,
                    || async {
                        seed_servers_with(&core, |url| {
                            let fetches = &server_fetches;
                            async move {
                                assert_eq!(url, TRUSTED_SERVER_MET_URLS[0]);
                                let attempt = fetches.get();
                                fetches.set(attempt + 1);
                                if interrupted == DiscoveryDomain::Servers && attempt < 2 {
                                    return Err(DiscoveryRouteInterrupted::Revoked.into());
                                }
                                Ok(one_server_met())
                            }
                        })
                        .await?;
                        seed_kad_with(&core, || async {
                            let attempt = kad_fetches.get();
                            kad_fetches.set(attempt + 1);
                            if interrupted == DiscoveryDomain::Kad && attempt < 2 {
                                return Err(DiscoveryRouteInterrupted::Revoked.into());
                            }
                            core.import_kad_nodes_bytes(one_nodes_dat()).await
                        })
                        .await
                    }
                )
                .await
                .is_some()
            );
            assert!(started.elapsed() >= 2 * crate::P2P_ROUTE_RETRY_DELAY);
            assert_eq!(
                server_fetches.get(),
                1 + 2 * usize::from(interrupted == DiscoveryDomain::Servers)
            );
            assert_eq!(
                kad_fetches.get(),
                1 + 2 * usize::from(interrupted == DiscoveryDomain::Kad)
            );
            assert_eq!(core.servers().await.len(), 1);
            assert!(!core.kad_discovery_pending().await.unwrap());
            core.drain_persistence().await.unwrap();
        }
    }

    #[tokio::test]
    async fn server_seed_publishes_into_the_live_list() {
        let metadata = MetadataStore::in_memory().unwrap();
        let core = opted_in_core(&metadata);
        assert_eq!(
            core.initialize_server_discovery(async { Ok(one_server_met()) })
                .await
                .unwrap(),
            1
        );
        let saved = metadata.load_servers().unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].endpoint(), "203.0.113.8:4661");
        assert!(saved[0].enabled);
        assert_eq!(core.servers().await.len(), 1);
        core.drain_persistence().await.unwrap();
    }

    #[tokio::test]
    async fn server_initialization_retries_after_reopen_and_uses_first_valid_source() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("metadata.db");
        let metadata = MetadataStore::open(&path).unwrap();
        let core = opted_in_core(&metadata);
        let calls = AtomicUsize::new(0);
        seed_servers_with(&core, |_| {
            calls.fetch_add(1, Ordering::SeqCst);
            async { Ok(b"invalid".to_vec()) }
        })
        .await
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            metadata
                .discovery_initialization_status(DiscoveryDomain::Servers)
                .unwrap(),
            DiscoveryInitializationStatus::Pending
        );
        assert_eq!(
            metadata
                .discovery_initialization_status(DiscoveryDomain::Kad)
                .unwrap(),
            DiscoveryInitializationStatus::Pending
        );
        // A restart before the next retry must keep the pending marker.
        core.drain_persistence().await.unwrap();
        drop(core);
        drop(metadata);
        let metadata = MetadataStore::open(&path).unwrap();
        let core = opted_in_core(&metadata);
        calls.store(0, Ordering::SeqCst);
        seed_servers_with(&core, |url| {
            let attempt = calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(url, TRUSTED_SERVER_MET_URLS[attempt]);
            async move {
                if attempt < 2 {
                    Ok(b"invalid".to_vec())
                } else {
                    Ok(one_server_met())
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(metadata.load_servers().unwrap().len(), 1);
        assert_eq!(
            metadata
                .discovery_initialization_status(DiscoveryDomain::Servers)
                .unwrap(),
            DiscoveryInitializationStatus::Initialized
        );
        seed_servers_with(&core, |_| async { panic!("initialized list was fetched") })
            .await
            .unwrap();
        core.drain_persistence().await.unwrap();
    }

    #[tokio::test]
    async fn concurrent_server_mutation_wins_over_bootstrap_response() {
        let metadata = MetadataStore::in_memory().unwrap();
        let core = opted_in_core(&metadata);
        seed_servers_with(&core, |_| async {
            core.create_server_resource(&MetadataServerCreate {
                address: "203.0.113.8".into(),
                port: 4661,
                priority: "normal".into(),
                static_server: false,
                enabled: false,
            })
            .await?;
            let mut bytes = one_server_met();
            bytes[5..9].copy_from_slice(&[203, 0, 113, 10]);
            Ok(bytes)
        })
        .await
        .unwrap();
        let servers = metadata.load_servers().unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].endpoint(), "203.0.113.8:4661");
        assert!(!servers[0].enabled);
        assert_eq!(
            metadata
                .discovery_initialization_status(DiscoveryDomain::Servers)
                .unwrap(),
            DiscoveryInitializationStatus::Initialized
        );
        seed_servers_with(&core, |_| async { panic!("disabled list was fetched") })
            .await
            .unwrap();
        core.drain_persistence().await.unwrap();
    }

    #[tokio::test]
    async fn first_valid_server_source_stops_fallbacks() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let metadata = MetadataStore::in_memory().unwrap();
        let core = opted_in_core(&metadata);
        let calls = AtomicUsize::new(0);
        seed_servers_with(&core, |url| {
            let attempt = calls.fetch_add(1, Ordering::SeqCst);
            assert_eq!(url, TRUSTED_SERVER_MET_URLS[attempt]);
            async move {
                if attempt == 0 {
                    Ok(b"invalid".to_vec())
                } else {
                    Ok(one_server_met())
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(metadata.load_servers().unwrap().len(), 1);
        core.drain_persistence().await.unwrap();
    }
}
