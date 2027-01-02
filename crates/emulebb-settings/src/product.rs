//! Typed product settings: declaration-derived values, saved modes and edits.
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::{
    collections::HashSet,
    fmt,
    io::Write,
    net::{Ipv4Addr, SocketAddrV4},
    path::PathBuf,
    sync::OnceLock,
};

#[macro_use]
mod groups;
mod catalog;
mod patch;
mod revision;
mod schema;
mod snapshot;
pub use catalog::*;
pub use patch::{SettingsPatch, json_size};
pub use revision::{SettingsRevision, SettingsRevisionError};
pub use schema::settings_schemas;
pub use snapshot::{
    MAX_APPLY_MESSAGE_BYTES, SettingApplyFailure, SettingsApplicationPlan,
    SettingsApplicationStatus, SettingsReadData,
};

pub const MAX_SAVED_BYTES: usize = 131_072;
pub const MAX_PATCH_BYTES: usize = 262_144;
pub const MAX_SNAPSHOT_BYTES: usize = 524_288;
pub const MAX_DNS_SERVERS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ValueMode {
    Default,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedValue<T> {
    pub mode: ValueMode,
    pub value: T,
}

impl<T: Clone + Eq> SavedValue<T> {
    fn from_default(value: &T) -> Self {
        Self {
            mode: ValueMode::Default,
            value: value.clone(),
        }
    }
    fn set(&mut self, value: T, default: &T) {
        self.mode = if &value == default {
            ValueMode::Default
        } else {
            ValueMode::Custom
        };
        self.value = value;
    }
    fn custom_override(&self) -> PartialValue<T> {
        match self.mode {
            ValueMode::Default => PartialValue::Unchanged,
            ValueMode::Custom => PartialValue::Set(self.value.clone()),
        }
    }
    fn resolve(&mut self, default: &T) {
        if self.mode == ValueMode::Default {
            self.value.clone_from(default);
        }
    }
}

/// Presence is separate from T: null means Set(None) for nullable leaves;
/// omitted fields remain Unchanged. Required leaves use normal typed errors.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PartialValue<T> {
    #[default]
    Unchanged,
    Set(T),
}
impl<T> PartialValue<T> {
    pub fn is_unchanged(&self) -> bool {
        matches!(self, Self::Unchanged)
    }
}
impl<'de, T: Deserialize<'de>> Deserialize<'de> for PartialValue<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(Self::Set)
    }
}
impl<T: Serialize> Serialize for PartialValue<T> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Unchanged => serializer.serialize_none(),
            Self::Set(value) => value.serialize(serializer),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NatBackend {
    PcpNatpmp,
    Upnp,
}

impl NatBackend {
    const ALL: [Self; 2] = [Self::PcpNatpmp, Self::Upnp];
    pub const DEFAULT_ORDER: [Self; 2] = [Self::Upnp, Self::PcpNatpmp];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PcpNatpmp => "pcp-natpmp",
            Self::Upnp => "upnp",
        }
    }
}

impl fmt::Display for NatBackend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl std::str::FromStr for NatBackend {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|backend| backend.as_str() == value)
            .ok_or("invalid NAT backend")
    }
}

impl Serialize for NatBackend {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for NatBackend {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VpnMode {
    #[default]
    Off,
    Block,
}

impl VpnMode {
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Block)
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum SharedFilesVisibility {
    Everyone,
    Friends,
    Off,
}

pub const DEFAULT_NICKNAME: &str = "https://emulebb.org";

/// Product identity advertised in eD2K peer handshakes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum WireIdentity {
    #[default]
    EmulebbRust,
    StockEmule072a,
}

/// Selects who assigns the local peer listeners. Gateway mappings may
/// translate a configured listener without changing the bound port.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ForwardedPortSource {
    #[default]
    Configured,
    Gluetun,
    LeaseFile,
}

impl ForwardedPortSource {
    pub const fn is_external(self) -> bool {
        !matches!(self, Self::Configured)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ApplyMode {
    Live,
    Restart,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(
    tag = "kind",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Rule {
    Boolean,
    Integer {
        min: u64,
        max: u64,
        step: u64,
    },
    Text {
        min_bytes: usize,
        max_bytes: usize,
        forbid_controls: bool,
        require_nonblank: bool,
    },
    Path,
    Ipv4,
    DnsServers,
    NatBackends,
    Ipv4Cidrs,
    VpnMode,
    SharedFilesVisibility,
    WireIdentity,
    ForwardedPortSource,
}

impl Rule {
    fn list_bounds(self) -> Option<(usize, usize)> {
        match self {
            Self::NatBackends => Some((1, NatBackend::ALL.len())),
            Self::DnsServers => Some((0, MAX_DNS_SERVERS)),
            Self::Ipv4Cidrs => Some((0, 256)),
            _ => None,
        }
    }
}

trait SettingType: Clone + Eq + Serialize + DeserializeOwned {
    const NULLABLE: bool = false;
}
macro_rules! setting_types { ($($ty:ty),*) => { $(impl SettingType for $ty {})* }; }
setting_types!(
    bool,
    u8,
    u16,
    u32,
    u64,
    String,
    PathBuf,
    Ipv4Addr,
    Vec<SocketAddrV4>,
    Vec<NatBackend>,
    Vec<Ipv4Net>,
    VpnMode,
    SharedFilesVisibility,
    WireIdentity,
    ForwardedPortSource
);
impl<T: SettingType> SettingType for Option<T> {
    const NULLABLE: bool = true;
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingSpec {
    pub key: &'static str,
    pub nullable: bool,
    pub default_value: Value,
    pub application: ApplyMode,
    pub unit: &'static str,
    pub rule: Rule,
}
fn spec<T: SettingType>(
    key: &'static str,
    default: T,
    application: ApplyMode,
    unit: &'static str,
    rule: Rule,
) -> SettingSpec {
    SettingSpec {
        key,
        nullable: T::NULLABLE,
        default_value: serde_json::to_value(default).expect("compiled setting default serializes"),
        application,
        unit,
        rule,
    }
}
pub fn setting_specs() -> &'static [SettingSpec] {
    static SPECS: OnceLock<Vec<SettingSpec>> = OnceLock::new();
    SPECS.get_or_init(|| {
        let mut specs = Vec::new();
        SettingsValues::append_specs(&mut specs);
        specs
    })
}

/// Closed canonical key. Parsing performs only current-catalog lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct SettingKey(&'static str);
impl SettingKey {
    pub fn parse(value: &str) -> Result<Self, SettingsError> {
        setting_specs()
            .iter()
            .find(|spec| spec.key == value)
            .map(|spec| Self(spec.key))
            .ok_or(SettingsError::UnknownKey)
    }
    pub fn as_str(self) -> &'static str {
        self.0
    }
}
impl<'de> Deserialize<'de> for SettingKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationCode {
    InvalidType,
    InvalidValue,
    Dependency,
    Required,
}

impl ValidationCode {
    const ALL: [Self; 4] = [
        Self::InvalidType,
        Self::InvalidValue,
        Self::Dependency,
        Self::Required,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidType => "invalid-type",
            Self::InvalidValue => "invalid-value",
            Self::Dependency => "dependency",
            Self::Required => "required",
        }
    }
}

impl Serialize for ValidationCode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidationIssue {
    pub key: SettingKey,
    pub code: ValidationCode,
    pub message: &'static str,
}
fn issue(
    issues: &mut Vec<ValidationIssue>,
    key: SettingKey,
    code: ValidationCode,
    message: &'static str,
) {
    if !issues.iter().any(|issue| issue.key == key) {
        issues.push(ValidationIssue { key, code, message });
    }
}
fn unicast(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast()
}

/// Accept endpoints that can be used by an interface-bound DNS resolver.
pub fn is_dns_server_endpoint(endpoint: SocketAddrV4) -> bool {
    let ip = *endpoint.ip();
    // WHY: a local DNS stub can forward outside the application's pinned route.
    unicast(ip) && !ip.is_loopback() && endpoint.port() != 0
}
/// Validate that every address in a configured VPN allowlist range is public IPv4.
pub fn is_public_ipv4_range_only(network: &Ipv4Net) -> bool {
    let non_public = [
        (0x0000_0000, 8),
        (0x0a00_0000, 8),
        (0x6440_0000, 10),
        (0x7f00_0000, 8),
        (0xa9fe_0000, 16),
        (0xac10_0000, 12),
        (0xc000_0000, 24),
        (0xc000_0200, 24),
        (0xc0a8_0000, 16),
        (0xc612_0000, 15),
        (0xc633_6400, 24),
        (0xcb00_7100, 24),
        (0xe000_0000, 4),
        (0xf000_0000, 4), // Reserved IPv4 space includes limited broadcast.
    ];
    non_public.iter().all(|(base, prefix)| {
        !ipv4_ranges_overlap(
            u32::from(network.network()),
            network.prefix_len(),
            *base,
            *prefix,
        )
    })
}

fn ipv4_ranges_overlap(
    first_base: u32,
    first_prefix: u8,
    second_base: u32,
    second_prefix: u8,
) -> bool {
    let shared_prefix = first_prefix.min(second_prefix);
    let mask = if shared_prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(shared_prefix))
    };
    (first_base & mask) == (second_base & mask)
}

fn valid_product_path(value: &str) -> bool {
    #[cfg(windows)]
    if !is_windows_filesystem_path(std::path::Path::new(value)) {
        return false;
    }
    !value.is_empty() && !value.contains('\0')
}

/// Check the native path syntax shared by Settings and category storage.
#[cfg(windows)]
#[must_use]
pub fn is_windows_filesystem_path(path: &std::path::Path) -> bool {
    use std::path::{Component, Prefix};

    // A rooted or drive-relative path can replace the base when joined even
    // though it has no fully qualified Windows location.
    if !path.is_absolute()
        && (path.has_root() || matches!(path.components().next(), Some(Component::Prefix(_))))
    {
        return false;
    }
    let valid_component = |value: &std::ffi::OsStr| {
        !value
            .as_encoded_bytes()
            .iter()
            .any(|byte| *byte < b' ' || b"<>:\"/\\|?*".contains(byte))
    };
    path.components().all(|component| match component {
        Component::Prefix(prefix) => match prefix.kind() {
            Prefix::DeviceNS(_) => false,
            Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                valid_component(server) && valid_component(share)
            }
            _ => true,
        },
        Component::Normal(name) => valid_component(name),
        _ => true,
    })
}

fn validate_field<T: SettingType>(
    value: &T,
    key: SettingKey,
    rule: Rule,
    issues: &mut Vec<ValidationIssue>,
) {
    let Ok(value) = serde_json::to_value(value) else {
        issue(
            issues,
            key,
            ValidationCode::InvalidValue,
            "Value cannot be represented as UTF-8 JSON.",
        );
        return;
    };
    if value.is_null() && T::NULLABLE {
        return;
    }
    let valid = match rule {
        Rule::Boolean
        | Rule::VpnMode
        | Rule::SharedFilesVisibility
        | Rule::WireIdentity
        | Rule::ForwardedPortSource => true,
        Rule::Integer { min, max, step } => value
            .as_u64()
            .is_some_and(|n| n >= min && n <= max && n % step == 0),
        Rule::Text {
            min_bytes,
            max_bytes,
            forbid_controls,
            require_nonblank,
        } => value.as_str().is_some_and(|v| {
            v.len() >= min_bytes
                && v.len() <= max_bytes
                && !v.contains('\0')
                && (!forbid_controls || !v.chars().any(char::is_control))
                && (!require_nonblank || !v.trim().is_empty())
        }),
        Rule::Path => value.as_str().is_some_and(valid_product_path),
        Rule::Ipv4 => value
            .as_str()
            .and_then(|v| v.parse::<Ipv4Addr>().ok())
            .is_some_and(unicast),
        Rule::DnsServers | Rule::NatBackends | Rule::Ipv4Cidrs => {
            let Some(items) = value.as_array() else {
                issue(
                    issues,
                    key,
                    ValidationCode::InvalidValue,
                    "Expected a typed list.",
                );
                return;
            };
            let (min, max) = rule.list_bounds().expect("list rule has bounds");
            let mut seen = HashSet::new();
            items.len() >= min
                && items.len() <= max
                && items.iter().all(|item| {
                    let Some(item) = item.as_str() else {
                        return false;
                    };
                    seen.insert(item)
                        && match rule {
                            Rule::DnsServers => item
                                .parse::<SocketAddrV4>()
                                .is_ok_and(is_dns_server_endpoint),
                            Rule::Ipv4Cidrs => item.parse::<Ipv4Net>().is_ok_and(|net| {
                                net.addr() == net.network() && is_public_ipv4_range_only(&net)
                            }),
                            _ => true,
                        }
                })
        }
    };
    if !valid {
        issue(
            issues,
            key,
            ValidationCode::InvalidValue,
            match rule {
                Rule::Integer { .. } => "Value is outside the supported integer range or step.",
                Rule::Text {
                    require_nonblank: true,
                    ..
                } => {
                    "Text must contain a non-whitespace character and satisfy the UTF-8 byte and character bounds."
                }
                Rule::Text { .. } => {
                    "Text is outside the supported UTF-8 byte bounds or contains forbidden control characters."
                }
                Rule::Path if cfg!(windows) => {
                    "Use a valid Windows filesystem path relative to the profile or fully qualified."
                }
                Rule::Path => "Path must be nonempty UTF-8 without NUL.",
                Rule::Ipv4 => "Address must be unicast IPv4.",
                Rule::DnsServers => {
                    "Use at most eight distinct non-loopback unicast IPv4 resolvers with nonzero ports."
                }
                Rule::NatBackends => "Select one or two distinct supported NAT backends.",
                Rule::Ipv4Cidrs => "Use at most 256 distinct canonical public IPv4 CIDRs.",
                _ => "Value is invalid.",
            },
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsError {
    UnknownKey,
    InvalidValue,
    EmptyOperation,
    DuplicateReset,
    OverlappingEdit,
    DocumentTooLarge,
    InvalidDocument,
    Validation(Vec<ValidationIssue>),
}
impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownKey => "Unknown setting key.",
            Self::InvalidValue => "Value does not match the setting type.",
            Self::EmptyOperation => "Settings operation is empty.",
            Self::DuplicateReset => "A reset key occurs more than once.",
            Self::OverlappingEdit => "A key cannot be set and reset together.",
            Self::DocumentTooLarge => "Settings document exceeds its serialized byte limit.",
            Self::InvalidDocument => "Settings document is invalid.",
            Self::Validation(issues) => {
                f.write_str("Settings validation failed:")?;
                for issue in issues {
                    write!(
                        f,
                        "\n{} [{}]: {}",
                        issue.key.as_str(),
                        issue.code.as_str(),
                        issue.message
                    )?;
                }
                return Ok(());
            }
        })
    }
}
impl std::error::Error for SettingsError {}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsEdit {
    #[serde(default)]
    pub set: SettingsPartial,
    #[serde(default)]
    pub reset: Vec<SettingKey>,
}

impl SettingsValues {
    pub fn validate(&self) -> Vec<ValidationIssue> {
        let mut issues = Vec::new();
        self.validate_fields(&mut issues);
        let cap = self.network.connections.max_connections;
        let cap_valid = !issues
            .iter()
            .any(|issue| issue.key == NetworkConnectionsValues::MAX_CONNECTIONS);
        for (key, value) in [
            (
                NetworkConnectionsValues::MAX_HALF_OPEN_CONNECTIONS,
                self.network.connections.max_half_open_connections,
            ),
            (
                TransfersValues::MAX_PARALLEL_DOWNLOAD_PEERS,
                self.transfers.max_parallel_download_peers,
            ),
            (
                TransfersUploadValues::BASE_SLOTS,
                self.transfers.upload.base_slots,
            ),
        ] {
            if cap_valid && value > cap {
                issue(
                    &mut issues,
                    key,
                    ValidationCode::Dependency,
                    "Value must not exceed the connection cap.",
                );
            }
        }
        if self.network.hostname_lookup.enabled
            && self.network.hostname_lookup.dns_servers.is_empty()
        {
            issue(
                &mut issues,
                NetworkHostnameLookupValues::DNS_SERVERS,
                ValidationCode::Required,
                "Hostname lookup requires a configured resolver.",
            );
        }
        if self.security.vpn_guard.mode == VpnMode::Block
            && self.network.p2p.bind_ip.is_none()
            && self.network.p2p.bind_interface.is_none()
        {
            issue(
                &mut issues,
                SecurityVpnGuardValues::MODE,
                ValidationCode::Dependency,
                "Blocking VPN guard requires an explicit bind address or interface.",
            );
        }
        if self.network.p2p.forwarded_port_source.is_external() {
            let key = NetworkP2pValues::FORWARDED_PORT_SOURCE;
            if !self.security.vpn_guard.mode.is_blocking()
                || self.network.p2p.bind_interface.is_none()
            {
                issue(
                    &mut issues,
                    key,
                    ValidationCode::Dependency,
                    "Choose a P2P interface and set VPN Guard to Block for externally assigned ports.",
                );
            }
            if self.network.nat.enabled
                || self.network.nat.require_initial_mapping
                || self.network.nat.external_ip_override.is_some()
            {
                issue(
                    &mut issues,
                    key,
                    ValidationCode::Dependency,
                    "Turn off automatic port mapping and its initial requirement and clear the external IP override when another service owns forwarding.",
                );
            }
        }
        if self.security.ip_filter.enabled && self.security.ip_filter.file_path.is_none() {
            issue(
                &mut issues,
                SecurityIpFilterValues::FILE_PATH,
                ValidationCode::Required,
                "Enabled IP filtering requires a source path.",
            );
        }
        issues
    }
}
impl SavedSettings {
    pub fn resolve(&mut self) {
        self.resolve_with(&SettingsValues::default());
    }
    pub fn resolved(&self) -> Result<Self, SettingsError> {
        let mut saved = self.clone();
        saved.resolve();
        saved.check()?;
        Ok(saved)
    }
    fn check(&self) -> Result<(), SettingsError> {
        let issues = self.values().validate();
        if !issues.is_empty() {
            return Err(SettingsError::Validation(issues));
        }
        json_size(self, MAX_SAVED_BYTES).map(|_| ())
    }
    /// Apply the whole edit to a private candidate. The receiver never changes
    /// on validation, overlap, or size failure; persistence owns revision CAS.
    pub fn edited(&self, edit: &SettingsEdit) -> Result<Self, SettingsError> {
        let mut touched = Vec::new();
        edit.set.touched_keys(&mut touched);
        if touched.is_empty() && edit.reset.is_empty() {
            return Err(SettingsError::EmptyOperation);
        }
        let mut reset = HashSet::new();
        for key in &edit.reset {
            if !reset.insert(*key) {
                return Err(SettingsError::DuplicateReset);
            }
            if touched.contains(key) {
                return Err(SettingsError::OverlappingEdit);
            }
        }
        let defaults = SettingsValues::default();
        let mut candidate = self.clone();
        candidate.resolve_with(&defaults);
        candidate.apply_partial(&edit.set, &defaults);
        for key in &edit.reset {
            if !candidate.reset_key(key.0, &defaults) {
                return Err(SettingsError::UnknownKey);
            }
        }
        candidate.check()?;
        Ok(candidate)
    }
    /// Read typed custom overrides and derive the complete saved view.
    /// Explicit edits validate the resulting candidate so they can restore a
    /// combination that became invalid when a compiled default changed.
    pub fn decode_overrides(bytes: &[u8]) -> Result<Self, SettingsError> {
        if bytes.len() > MAX_SAVED_BYTES {
            return Err(SettingsError::DocumentTooLarge);
        }
        let overrides: SettingsPartial =
            serde_json::from_slice(bytes).map_err(|_| SettingsError::InvalidDocument)?;
        let mut saved = Self::default();
        saved.apply_overrides(overrides);
        Ok(saved)
    }

    /// Encode the durable document, omitting default leaves and empty groups.
    pub fn to_overrides_json_bytes(&self) -> Result<Vec<u8>, SettingsError> {
        encode_settings_document(&self.custom_overrides())
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>, SettingsError> {
        encode_settings_document(self)
    }
}

fn encode_settings_document(document: &impl Serialize) -> Result<Vec<u8>, SettingsError> {
    let mut writer = LimitedJson {
        bytes: Vec::new(),
        exceeded: false,
    };
    if serde_json::to_writer(&mut writer, document).is_err() {
        return Err(if writer.exceeded {
            SettingsError::DocumentTooLarge
        } else {
            SettingsError::InvalidDocument
        });
    }
    Ok(writer.bytes)
}
struct LimitedJson {
    bytes: Vec<u8>,
    exceeded: bool,
}
impl Write for LimitedJson {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > MAX_SAVED_BYTES - self.bytes.len() {
            self.exceeded = true;
            return Err(std::io::Error::other("settings document limit"));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
