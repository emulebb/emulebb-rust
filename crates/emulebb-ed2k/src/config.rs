use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use emulebb_settings::product::DEFAULT_NICKNAME;
use serde::{Deserialize, Serialize};

use crate::ed2k_tcp::PeerAdvertisement;

/// Parse an eD2K server identity without resolving its host.
pub fn parse_server_endpoint(endpoint: &str) -> Result<(String, u16)> {
    let Some((address, port)) = endpoint.rsplit_once(':') else {
        anyhow::bail!("server id must use address:port");
    };
    ensure!(
        !address.trim().is_empty(),
        "server id must use address:port"
    );
    let port = port
        .parse::<u16>()
        .with_context(|| format!("invalid server endpoint port in {endpoint}"))?;
    ensure!(port != 0, "port must be in the range 1..65535");
    Ok((address.to_string(), port))
}

/// eMule `MAX_PURGEQUEUETIME` (`Opcodes.h`) for stale waiting upload clients.
const DEFAULT_UPLOAD_QUEUE_WAITING_TIMEOUT_SECS: u64 = 60 * 60;
/// Oracle default upload session-transfer cap percent
/// (`PreferenceValidationSeams::kDefaultSessionTransferPercent`).
const DEFAULT_UPLOAD_SESSION_TRANSFER_PERCENT: u32 = 90;
/// Oracle default upload session time cap seconds
/// (`PreferenceValidationSeams::kDefaultSessionTimeLimitSeconds`).
const DEFAULT_UPLOAD_SESSION_TIME_LIMIT_SECS: u64 = 7_200;

pub(crate) fn normalize_nickname(value: &str) -> String {
    let value = value.trim();
    if value.is_empty() {
        DEFAULT_NICKNAME.to_owned()
    } else {
        value.chars().take(50).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Ed2kRuntimeConfig {
    /// Internal route intent, derived from the active profile rather than persisted settings.
    #[serde(skip)]
    pub egress_route: crate::networking::EgressRoute,
    /// Forward resolver for the admitted P2P binding; owned by the live runtime.
    #[serde(skip)]
    pub dns: Option<crate::bound_dns::BoundDnsHandle>,
    /// Startup-resolved transient admission policy.
    #[serde(skip)]
    pub persistence_limits: crate::ed2k_transfer::TransferPersistenceLimits,
    /// Local ED2K peer TCP listener port, resolved by the daemon from config.
    pub listen_port: Option<u16>,
    /// Ordered ED2K server bootstrap entries mirrored from `server.met`.
    pub server_entries: Vec<Ed2kServerEntry>,
    /// Ordered ED2K server bootstrap endpoints in `host:port` form.
    pub server_endpoints: Vec<String>,
    /// Immutable wire advertisement built from the selected profile.
    #[serde(skip)]
    pub advertisement: Arc<PeerAdvertisement>,
    /// Whether to advertise eD2K obfuscation and use it on eligible transports.
    pub obfuscation_enabled: bool,
    /// Optional connected-session ED2K server search probe term used for parity runs.
    pub probe_search_term: Option<String>,
    /// Timeout for one outbound direct ED2K *peer* connection attempt (the
    /// connect + handshake budget for a download source). eMule reaps a pending
    /// peer connection at `SEC2MS(45)` (ClientList.cpp:1059) but keeps the direct
    /// connect budget conservative (~15-20s); this is the direct-peer floor.
    pub connect_timeout_secs: u64,
    /// Timeout for one outbound ED2K *server* connection attempt. eMule ages a
    /// pending server connection out at `CONSERVTIMEOUT = SEC2MS(25)`
    /// (Opcodes.h:109); this is the server-connect floor (default 25).
    pub server_connect_timeout_secs: u64,
    /// Budget for a LowID source *callback* round-trip (request a callback via
    /// the server and wait for the peer to connect back). eMule reaps a pending
    /// connecting client — including a LowID callback wait — at `SEC2MS(45)`
    /// (ClientList.cpp:1059); this is the callback-wait floor (default 45).
    pub callback_timeout_secs: u64,
    /// Delay before retrying the next ED2K server endpoint.
    pub reconnect_interval_secs: u64,
    /// Whether the background ED2K server session should reconnect after the
    /// initial configured-server pass. Mirrors eMule's `Reconnect` preference.
    pub reconnect_enabled: bool,
    /// Limit automatic server connection attempts to one at a time. When
    /// disabled, MFC keeps up to two attempts in flight.
    pub safe_server_connect: bool,
    /// Honor each server's user-selected high/normal/low priority when choosing
    /// automatic connection candidates. Mirrors eMule's `Scoresystem`
    /// preference, which defaults to enabled.
    pub use_server_priorities: bool,
    /// Restrict automatic connection attempts to servers marked static.
    /// Explicitly targeted REST/UI connections remain allowed. Mirrors eMule's
    /// `AutoConnectStaticOnly` preference, which defaults to disabled.
    pub auto_connect_static_only: bool,
    /// Idle interval before the client refreshes the ED2K server session with an
    /// empty OP_OFFERFILES keepalive (eMule `ServerKeepAliveTimeout`,
    /// ServerConnect.cpp:672-674). 0 disables the keepalive. Stock defaults this
    /// to 0/disabled and, when enabled, uses a minutes-scale value (cap 1440 min,
    /// Preferences.cpp:80).
    pub server_keepalive_minutes: u64,
    /// Maximum lifetime of one ED2K server session before rotating endpoints.
    pub session_rotation_secs: u64,
    /// Overall cap on concurrent outgoing source connections across all
    /// transfers, consulted by the shared download coordinator before opening a
    /// new peer connection (eMule `thePrefs.GetMaxConnections()`, default 500
    /// from `GetRecommendedMaxConnections`). 0 disables the concurrent cap.
    pub max_connections: usize,
    /// Maximum new outgoing source connections admitted per 5s window (eMule
    /// `thePrefs.GetMaxConperFive()`, default 50). 0 disables the rate limiter.
    pub max_new_connections_per_five_seconds: usize,
    /// Maximum number of simultaneously half-open outgoing source connections
    /// (granted a slot but TCP+hello handshake not yet complete), consulted by
    /// the shared download coordinator as the third `CListenSocket::TooManySockets`
    /// term (eMule `thePrefs.GetMaxHalfConnections()`, default 50,
    /// `GetDefaultMaxHalfConnections`). 0 disables the half-open cap.
    pub max_half_open_connections: usize,
    /// Configured `maxSources` per file. The eMuleBB MFC broadband policy sets
    /// the default to 600 and the soft/UDP ceilings to 1,000/100; the caps use
    /// the stock-compatible `*9/10` and `*3/4` derivation. 0 disables the cap.
    pub max_sources_per_file: usize,
    /// Maximum number of direct ED2K peers one download may keep in flight.
    pub max_parallel_download_peers: usize,
    /// Legacy diagnostic budget for the inactive one-shot keyword helper.
    ///
    /// Normal core keyword searches use the connected ED2K server session.
    pub keyword_server_attempt_budget: usize,
    /// Legacy diagnostic budget for the inactive one-shot exact-hash helper.
    ///
    /// Normal core metadata resolution uses the connected server session and Kad.
    pub exact_hash_keyword_server_attempt_budget: usize,
    /// Maximum number of ED2K servers to probe while acquiring sources.
    ///
    /// This applies only to the initial source acquisition round; short source
    /// requery rounds do not open extra server source probes.
    pub source_server_attempt_budget: usize,
    /// Deterministic inbound upload queue policy for peer download sessions.
    pub upload_queue: Ed2kUploadQueueRuntimeConfig,
    /// Global (cross-transfer) download payload budget in bytes per second.
    /// Zero (the default) disables throttling: aggregate inbound bandwidth is
    /// unbounded, matching today's behavior. When non-zero, a single shared
    /// token bucket paces every transfer task's inbound block reads so their
    /// SUM respects this cap (eMule `CDownloadQueue::Process` `downspeed`
    /// budget). The download-side counterpart to
    /// `upload_queue.upload_limit_bytes_per_sec`.
    pub download_limit_bytes_per_sec: u64,
    /// Detect repeated TCP-layer session failures from one peer IP and apply an
    /// IP-only client ban when the configured interval threshold is reached.
    pub detect_tcp_error_flooder: bool,
    pub tcp_error_flooder_interval_minutes: u32,
    pub tcp_error_flooder_threshold: u32,
    /// Enable client-to-client UDP source reask on the shared Kad UDP port.
    /// The Rust client's experimental transfer profile keeps queued sources warm
    /// over UDP and falls back to TCP when a peer cannot be reasked reliably.
    pub enable_udp_reask: bool,
    /// Honor the connection-scoped `offerfiles_v=1` server capability and use
    /// its advertised batch/interval envelope. Invalid, incomplete, disabled,
    /// or absent advertisements always retain conservative legacy pacing.
    pub offer_files_capability_enabled: bool,
    /// Whether to request the server's server list on connect (OP_GETSERVERLIST)
    /// and merge unsolicited OP_SERVERLIST replies into the local server list.
    /// Mirrors eMule `thePrefs.GetAddServersFromServer()` (`AddServersFromServer`
    /// ini key), which DEFAULTS TO FALSE (Preferences.cpp:3207). Stock gates both
    /// the OP_GETSERVERLIST send (ServerConnect.cpp:307-313) and acceptance of
    /// discovered servers on this preference, so a default-config client sends no
    /// such packet and adds no servers from the server.
    pub add_servers_from_server: bool,
    /// Number of consecutive connect/ping failures after which a non-static
    /// server is dropped from the list (eMule `thePrefs.GetDeadServerRetries`,
    /// `DeadServerRetry` ini key). Master default is 1 (range 1..=10,
    /// `MAX_SERVERFAILCOUNT`); a successful connect clears the count. Static
    /// servers are never dropped.
    pub dead_server_retries: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Ed2kUploadQueueRuntimeConfig {
    pub base_slots: usize,
    pub elastic_percent: u32,
    pub upload_limit_bytes_per_sec: u64,
    pub elastic_underfill_bytes_per_sec: u64,
    pub elastic_underfill_secs: u64,
    pub waiting_capacity: usize,
    pub waiting_timeout_secs: u64,
    pub granted_timeout_secs: u64,
    pub upload_timeout_secs: u64,
    /// Percent of the requested file's size one upload session may transfer
    /// before the slot rotates back to the waiting queue (oracle
    /// session-transfer limit, percent-of-file mode, default 90). 0 disables.
    pub session_transfer_percent: u32,
    /// Wall-clock seconds one upload session may hold a slot before it rotates
    /// back to the waiting queue (oracle session time limit, default 7200).
    /// 0 disables.
    pub session_time_limit_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, rename_all = "camelCase")]
pub struct Ed2kServerEntry {
    pub host: String,
    pub port: u16,
    pub name: Option<String>,
    pub description: Option<String>,
    /// Dynamic DNS name learned from the server. The stable `host:port` remains
    /// the list identity while outbound resolution follows this name.
    pub dynamic_host: Option<String>,
    pub udp_flags: u32,
    pub udp_key: u32,
    pub udp_key_ip: u32,
    pub obfuscation_port_tcp: u16,
    pub obfuscation_port_udp: u16,
    /// Server-reported soft file limit (server.met / status). 0 = unknown.
    pub soft_files: u32,
    /// Server-reported hard file limit (server.met / status). 0 = unknown.
    pub hard_files: u32,
    /// User-selected server priority (`high`, `normal`, or `low`). Empty or
    /// unknown values are treated as `normal` for backward-compatible config.
    #[serde(default = "default_server_priority")]
    pub priority: String,
    /// Membership in the operator's static server list. Static servers survive
    /// dead-server pruning and may be selected by static-only auto-connect.
    pub static_server: bool,
}

fn default_server_priority() -> String {
    "normal".to_string()
}

impl Ed2kServerEntry {
    /// Return a validated stock server-priority spelling. Programmatically
    /// constructed legacy entries may still contain an empty value even though
    /// serde supplies `normal` when the field is absent.
    #[must_use]
    pub fn normalized_priority(&self) -> &str {
        match self.priority.as_str() {
            "high" => "high",
            "low" => "low",
            _ => "normal",
        }
    }
}

impl Ed2kRuntimeConfig {
    /// Stock-compatible bounded nickname used by server logins.
    #[must_use]
    pub fn server_nickname(&self) -> String {
        self.advertisement.nickname().to_owned()
    }

    /// Idle TCP keepalive interval, or `None` when disabled. Mirrors eMule's
    /// `ServerKeepAliveTimeout` gate (`if (dwServerKeepAliveTimeout && ...)`,
    /// ServerConnect.cpp:673): a zero value disables the empty-OP_OFFERFILES
    /// keepalive entirely. The validated persisted minute value is converted to
    /// a runtime duration at this boundary.
    #[must_use]
    pub fn keepalive_interval(&self) -> Option<std::time::Duration> {
        (self.server_keepalive_minutes > 0).then(|| {
            std::time::Duration::from_secs(self.server_keepalive_minutes.saturating_mul(60))
        })
    }

    /// Per-file UDP source cap (`GetMaxSourcePerFileUDP` =
    /// `min(maxSources * 3 / 4, MAX_SOURCES_FILE_UDP)`, eMuleBB MFC default
    /// 100): global
    /// UDP server walks and Kad source searches keep supplementing a file
    /// until it holds this many sources. 0 means uncapped (like the derived
    /// caps in `Ed2kDownloadCoordinatorConfig`).
    #[must_use]
    pub fn max_source_per_file_udp(&self) -> usize {
        if self.max_sources_per_file == 0 {
            return 0;
        }
        ((self.max_sources_per_file * 3) / 4).min(crate::ed2k_transfer::MAX_SOURCES_FILE_UDP)
    }
}

impl Default for Ed2kRuntimeConfig {
    fn default() -> Self {
        Self {
            egress_route: crate::networking::EgressRoute::StrictInterface,
            dns: None,
            persistence_limits: Default::default(),
            listen_port: None,
            server_entries: Vec::new(),
            server_endpoints: Vec::new(),
            advertisement: Arc::default(),
            obfuscation_enabled: true,
            probe_search_term: None,
            connect_timeout_secs: 30,
            // eMule CONSERVTIMEOUT (Opcodes.h:109) = SEC2MS(25) for a pending
            // server connection attempt.
            server_connect_timeout_secs: 25,
            // eMule ClientList.cpp:1059 reaps a pending connecting client
            // (incl. a LowID callback wait) at SEC2MS(45).
            callback_timeout_secs: 45,
            reconnect_interval_secs: 30,
            reconnect_enabled: true,
            safe_server_connect: false,
            // eMule Scoresystem defaults on; priority sorting is stable within
            // high/normal/low tiers (ServerList::Sort).
            use_server_priorities: true,
            // eMule AutoConnectStaticOnly defaults off.
            auto_connect_static_only: false,
            // eMule ServerKeepAliveTimeout is 0/disabled by default and, when
            // enabled, minutes-scale (cap 1440 min).
            server_keepalive_minutes: 0,
            session_rotation_secs: 0,
            // eMuleBB MFC broadband connection/source defaults.
            max_connections: 500,
            max_new_connections_per_five_seconds: 50,
            // eMule GetDefaultMaxHalfConnections (Preferences.h:1132).
            max_half_open_connections: 50,
            max_sources_per_file: 600,
            max_parallel_download_peers: 2,
            keyword_server_attempt_budget: 3,
            exact_hash_keyword_server_attempt_budget: 4,
            source_server_attempt_budget: 3,
            upload_queue: Ed2kUploadQueueRuntimeConfig::default(),
            download_limit_bytes_per_sec: 0,
            detect_tcp_error_flooder: true,
            tcp_error_flooder_interval_minutes: 60,
            tcp_error_flooder_threshold: 10,
            enable_udp_reask: true,
            offer_files_capability_enabled: true,
            // eMule AddServersFromServer default is FALSE (Preferences.cpp:3207):
            // a stock client neither requests OP_GETSERVERLIST nor adds servers
            // reported by the server.
            add_servers_from_server: false,
            // eMule `CPreferences` DeadServerRetry default (NormalizeRetryCount
            // default 1, min 1, max MAX_SERVERFAILCOUNT=10).
            dead_server_retries: 1,
        }
    }
}

impl Default for Ed2kUploadQueueRuntimeConfig {
    fn default() -> Self {
        Self {
            base_slots: 12,
            elastic_percent: 80,
            upload_limit_bytes_per_sec: 6_200 * 1024,
            elastic_underfill_bytes_per_sec: 32 * 1024,
            elastic_underfill_secs: 10,
            waiting_capacity: 10_000,
            waiting_timeout_secs: DEFAULT_UPLOAD_QUEUE_WAITING_TIMEOUT_SECS,
            granted_timeout_secs: 5,
            upload_timeout_secs: 30,
            session_transfer_percent: DEFAULT_UPLOAD_SESSION_TRANSFER_PERCENT,
            session_time_limit_secs: DEFAULT_UPLOAD_SESSION_TIME_LIMIT_SECS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ed2k_runtime_config_limits_active_download_fanout() {
        let config = Ed2kRuntimeConfig::default();

        // Global download coordinator caps follow the eMuleBB MFC broadband
        // operational profile.
        assert_eq!(config.max_connections, 500);
        assert_eq!(config.max_new_connections_per_five_seconds, 50);
        // eMule GetDefaultMaxHalfConnections (Preferences.h:1132).
        assert_eq!(config.max_half_open_connections, 50);
        assert_eq!(config.max_sources_per_file, 600);
        assert_eq!(config.max_parallel_download_peers, 2);
        assert_eq!(config.keyword_server_attempt_budget, 3);
        assert_eq!(config.exact_hash_keyword_server_attempt_budget, 4);
        assert_eq!(config.source_server_attempt_budget, 3);
        assert_eq!(config.max_source_per_file_udp(), 100);
        assert!(config.enable_udp_reask);
        assert!(config.offer_files_capability_enabled);
        // Download throttle is unlimited (0) by default, matching today's
        // unbounded aggregate inbound behavior.
        assert_eq!(config.download_limit_bytes_per_sec, 0);
        // eMule MAX_PURGEQUEUETIME (Opcodes.h) = HR2MS(1).
        assert_eq!(config.upload_queue.waiting_timeout_secs, 60 * 60);
        // Oracle upload session rotation defaults: 90% of the file
        // (PreferenceValidationSeams.h:48) or 7200 s (:53).
        assert_eq!(config.upload_queue.session_transfer_percent, 90);
        assert_eq!(config.upload_queue.session_time_limit_secs, 7_200);
        // eMule DeadServerRetry default is 1.
        assert_eq!(config.dead_server_retries, 1);
        assert!(config.use_server_priorities);
        assert!(!config.auto_connect_static_only);
        // Stock AddServersFromServer defaults to false (Preferences.cpp:3207).
        assert!(!config.add_servers_from_server);
        assert_eq!(config.server_nickname(), DEFAULT_NICKNAME);
    }

    #[test]
    fn server_nickname_trims_defaults_and_bounds_operator_input() {
        let mut config = Ed2kRuntimeConfig {
            advertisement: Arc::new(PeerAdvertisement::new("  Alice  ".into(), None)),
            ..Ed2kRuntimeConfig::default()
        };
        assert_eq!(config.server_nickname(), "Alice");
        config.advertisement = Arc::new(PeerAdvertisement::new(" ".into(), None));
        assert_eq!(config.server_nickname(), DEFAULT_NICKNAME);
        config.advertisement = Arc::new(PeerAdvertisement::new("x".repeat(80), None));
        assert_eq!(config.server_nickname().len(), 50);
    }

    #[test]
    fn default_server_keepalive_matches_stock_disabled_posture() {
        let config = Ed2kRuntimeConfig::default();
        assert_eq!(config.server_keepalive_minutes, 0);
        assert_eq!(config.keepalive_interval(), None);
    }

    #[test]
    fn server_keepalive_minutes_convert_once_to_runtime_duration() {
        // eMule ServerConnect.cpp:673 guards the ping on a non-zero timeout: 0
        // disables the keepalive entirely (no empty-OP_OFFERFILES ping).
        let mut config = Ed2kRuntimeConfig {
            server_keepalive_minutes: 0,
            ..Ed2kRuntimeConfig::default()
        };
        assert_eq!(config.keepalive_interval(), None);
        config.server_keepalive_minutes = 45;
        assert_eq!(
            config.keepalive_interval(),
            Some(std::time::Duration::from_secs(45 * 60))
        );
    }

    #[test]
    fn default_connect_timeout_budgets_match_emule_reach() {
        let config = Ed2kRuntimeConfig::default();
        // Direct peer connect matches eMule's default ConnectionTimeout.
        assert_eq!(config.connect_timeout_secs, 30);
        // eMule CONSERVTIMEOUT (Opcodes.h:109) = SEC2MS(25) for server connect.
        assert_eq!(config.server_connect_timeout_secs, 25);
        // eMule ClientList.cpp:1059 reaps a LowID callback wait at SEC2MS(45).
        assert_eq!(config.callback_timeout_secs, 45);
    }

    #[test]
    fn default_upload_queue_policy_matches_core_owned_beta_defaults() {
        let queue = Ed2kUploadQueueRuntimeConfig::default();
        assert_eq!(queue.base_slots, 12);
        assert_eq!(queue.elastic_percent, 80);
        assert_eq!(queue.upload_limit_bytes_per_sec, 6_200 * 1024);
        assert_eq!(queue.elastic_underfill_bytes_per_sec, 32 * 1024);
        assert_eq!(queue.waiting_capacity, 10_000);
        assert_eq!(queue.granted_timeout_secs, 5);
        assert_eq!(queue.upload_timeout_secs, 30);
    }

    #[test]
    fn upload_queue_config_uses_base_slot_semantics() {
        let value = serde_json::to_value(Ed2kUploadQueueRuntimeConfig::default()).unwrap();
        assert_eq!(value["baseSlots"], 12);
        assert!(value.get("activeSlots").is_none());

        let error = serde_json::from_value::<Ed2kUploadQueueRuntimeConfig>(serde_json::json!({
            "activeSlots": 12
        }))
        .unwrap_err();
        assert!(error.to_string().contains("unknown field `activeSlots`"));
    }
}
