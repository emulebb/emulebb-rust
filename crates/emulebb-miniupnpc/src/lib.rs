use std::{
    ffi::{CStr, CString},
    net::IpAddr,
    os::raw::{c_char, c_int},
    path::PathBuf,
    ptr,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use emulebb_miniupnpc_sys as sys;
use tracing::debug;
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{WSACleanup, WSADATA, WSAStartup};

mod upnp_urls {
    use super::sys;

    type ReleaseUpnpUrls = unsafe extern "C" fn(*mut sys::UPNPUrls);

    pub(super) struct UpnpUrlsOutput {
        raw: sys::UPNPUrls,
    }

    impl UpnpUrlsOutput {
        pub(super) fn empty() -> Self {
            Self {
                // SAFETY: MiniUPnPc defines UPNPUrls as a plain C aggregate whose
                // zero representation is its required output initialization state.
                raw: unsafe { std::mem::zeroed() },
            }
        }

        pub(super) fn as_mut_ptr(&mut self) -> *mut sys::UPNPUrls {
            &mut self.raw
        }

        pub(super) unsafe fn assume_initialized(self) -> OwnedUpnpUrls {
            OwnedUpnpUrls::with_release(self.raw, sys::FreeUPNPUrls)
        }
    }

    pub(super) struct OwnedUpnpUrls {
        raw: sys::UPNPUrls,
        release: ReleaseUpnpUrls,
    }

    impl OwnedUpnpUrls {
        fn with_release(raw: sys::UPNPUrls, release: ReleaseUpnpUrls) -> Self {
            Self { raw, release }
        }

        pub(super) fn raw(&self) -> &sys::UPNPUrls {
            &self.raw
        }

        pub(super) fn raw_mut(&mut self) -> &mut sys::UPNPUrls {
            &mut self.raw
        }

        #[cfg(test)]
        pub(super) fn with_test_release(raw: sys::UPNPUrls, release: ReleaseUpnpUrls) -> Self {
            Self::with_release(raw, release)
        }
    }

    impl Drop for OwnedUpnpUrls {
        fn drop(&mut self) {
            // SAFETY: construction is restricted to initialized MiniUPnPc URL
            // outputs, and this owner invokes the matching release exactly once.
            unsafe {
                (self.release)(&mut self.raw);
            }
        }
    }
}

use upnp_urls::{OwnedUpnpUrls, UpnpUrlsOutput};

const DEFAULT_TTL: u8 = 2;
const DEFAULT_DEVICE_TYPES: [&str; 6] = [
    "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
    "upnp:rootdevice",
];
const LANADDR_CAPACITY: usize = 64;
const WANADDR_CAPACITY: usize = 64;
const EXTERNAL_IP_CAPACITY: usize = 64;
const MAPPING_CLIENT_CAPACITY: usize = 16;
const MAPPING_PORT_CAPACITY: usize = 6;
const MAPPING_DESC_CAPACITY: usize = 80;
const MAPPING_ENABLED_CAPACITY: usize = 4;
const MAPPING_LEASE_CAPACITY: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceSearchTarget {
    InternetGatewayDeviceV2,
    WanIpConnectionV2,
    InternetGatewayDeviceV1,
    WanIpConnectionV1,
    WanPppConnectionV1,
    RootDevice,
    SsdpAll,
    Custom(String),
}

impl DeviceSearchTarget {
    fn as_str(&self) -> &str {
        match self {
            Self::InternetGatewayDeviceV2 => "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
            Self::WanIpConnectionV2 => "urn:schemas-upnp-org:service:WANIPConnection:2",
            Self::InternetGatewayDeviceV1 => "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            Self::WanIpConnectionV1 => "urn:schemas-upnp-org:service:WANIPConnection:1",
            Self::WanPppConnectionV1 => "urn:schemas-upnp-org:service:WANPPPConnection:1",
            Self::RootDevice => "upnp:rootdevice",
            Self::SsdpAll => "ssdp:all",
            Self::Custom(value) => value.as_str(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryOptions {
    pub timeout: Duration,
    pub multicast_interface: Option<String>,
    pub minissdpd_socket: Option<PathBuf>,
    pub local_port: Option<u16>,
    pub ipv6: bool,
    pub ttl: u8,
    pub search_targets: Vec<DeviceSearchTarget>,
    pub search_all_types: bool,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            multicast_interface: None,
            minissdpd_socket: None,
            local_port: None,
            ipv6: false,
            ttl: DEFAULT_TTL,
            search_targets: default_search_targets(),
            search_all_types: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredDevice {
    pub description_url: String,
    pub search_target: Option<String>,
    pub usn: Option<String>,
    pub scope_id: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayStatus {
    Connected,
    PrivateIp,
    Disconnected,
    UnknownDevice,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryResult {
    pub devices: Vec<DiscoveredDevice>,
    pub gateway: Option<GatewaySummary>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewaySummary {
    pub status: GatewayStatus,
    pub root_description_url: String,
    pub control_url: String,
    pub service_type: String,
    pub local_ip: Option<String>,
    pub gateway_ip: Option<String>,
    pub external_ip: Option<String>,
}

pub struct Gateway {
    summary: GatewaySummary,
    urls: OwnedUpnpUrls,
    data: sys::IGDdatas,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortMappingEntry {
    /// LAN client currently bound to the external port.
    pub internal_client: String,
    /// LAN port currently bound to the external port.
    pub internal_port: u16,
    /// Router-side description when one is exposed by the IGD.
    pub description: Option<String>,
    /// Whether the mapping is enabled when reported by the IGD.
    pub enabled: Option<bool>,
    /// Remaining lease duration in seconds when reported by the IGD.
    pub lease_duration_secs: Option<u32>,
}

/// The gateway explicitly rejects port lookup as unsupported or unauthorized.
#[derive(Debug)]
pub struct MappingLookupRefusal(i32);

impl std::fmt::Display for MappingLookupRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "UPNP_GetSpecificPortMappingEntry failed: IGD result code {} ({})",
            self.0,
            upnp_error_string(self.0)
        )
    }
}

impl std::error::Error for MappingLookupRefusal {}

/// Error returned by the fixed and IGDv2 automatic mapping actions. When the IGD rejects the
/// mapping, `code` holds the raw miniupnpc/SOAP result code (e.g. `718`, `725`,
/// `606`) and `description` its decoded text, so the real refusal reason is
/// logged instead of a generic "failed to add" message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddPortMappingError {
    /// Raw miniupnpc/IGD result code, when the failure originated from the IGD.
    pub code: Option<c_int>,
    /// Decoded description of the failure.
    pub description: String,
}

impl AddPortMappingError {
    fn igd(status: c_int) -> Self {
        Self {
            code: Some(status),
            description: upnp_error_string(status),
        }
    }

    fn setup(error: anyhow::Error) -> Self {
        Self {
            code: None,
            description: error.to_string(),
        }
    }

    /// Returns true when the IGD reported `725 OnlyPermanentLeasesSupported`.
    #[must_use]
    pub fn is_only_permanent_leases_supported(&self) -> bool {
        self.code == Some(725)
    }

    /// Returns true when the IGD reported `718 ConflictInMappingEntry`.
    #[must_use]
    pub fn is_conflict_in_mapping_entry(&self) -> bool {
        self.code == Some(718)
    }
}

impl std::fmt::Display for AddPortMappingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.code {
            Some(code) => write!(
                f,
                "UPnP port mapping failed: IGD result code {code} ({})",
                self.description
            ),
            None => write!(f, "UPnP port mapping failed: {}", self.description),
        }
    }
}

impl std::error::Error for AddPortMappingError {}

impl std::fmt::Debug for Gateway {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Gateway")
            .field("summary", &self.summary)
            .finish()
    }
}

impl Gateway {
    pub fn summary(&self) -> &GatewaySummary {
        &self.summary
    }

    pub fn root_description_url(&self) -> &str {
        &self.summary.root_description_url
    }

    pub fn control_url(&self) -> &str {
        &self.summary.control_url
    }

    pub fn service_type(&self) -> &str {
        &self.summary.service_type
    }

    pub fn status(&self) -> GatewayStatus {
        self.summary.status
    }

    pub fn local_ip(&self) -> Option<&str> {
        self.summary.local_ip.as_deref()
    }

    pub fn gateway_ip(&self) -> Option<&str> {
        self.summary.gateway_ip.as_deref()
    }

    pub fn external_ip(&self) -> Option<&str> {
        self.summary.external_ip.as_deref()
    }

    pub fn fetch_external_ip(&self) -> Result<Option<String>> {
        let _winsock = WinsockGuard::init()?;
        external_ip_from_raw(self.urls.raw(), &self.data)
    }

    /// Adds (or replaces) an IGD port mapping, mirroring eMuleBB MFC's
    /// `CUPnPImplMiniLib::OpenPort` call shape: `remoteHost` is always `NULL`
    /// (not an empty string) and `leaseDuration` is `NULL` when
    /// `lease_duration_secs` is `None` (indefinite/permanent lease). Restrictive
    /// IGDs (e.g. the hide.me VPN gateway) reject finite leases with `725`, so
    /// MFC-parity callers pass `None`. On failure the [`AddPortMappingError`]
    /// carries the raw IGD result code and description.
    pub fn add_port_mapping(
        &self,
        external_port: u16,
        internal_port: u16,
        internal_ip: &str,
        description: &str,
        protocol: &str,
        lease_duration_secs: Option<u32>,
    ) -> Result<(), AddPortMappingError> {
        self.add_mapping(
            Some(external_port),
            internal_port,
            internal_ip,
            description,
            protocol,
            lease_duration_secs,
        )
        .map(|_| ())
    }

    /// IGDv2 defines AddAnyPortMapping only for the WANIPConnection:2 service.
    #[must_use]
    pub fn supports_add_any_port_mapping(&self) -> bool {
        self.service_type() == DeviceSearchTarget::WanIpConnectionV2.as_str()
    }

    /// Ask the gateway to allocate a free external port without naming the occupied one.
    /// A reserved port still needs a GetSpecificPortMappingEntry ownership check.
    pub fn add_any_port_mapping(
        &self,
        internal_port: u16,
        internal_ip: &str,
        description: &str,
        protocol: &str,
        lease_duration_secs: u32,
    ) -> Result<u16, AddPortMappingError> {
        if !self.supports_add_any_port_mapping() {
            return Err(AddPortMappingError::setup(anyhow!(
                "AddAnyPortMapping requires WANIPConnection:2"
            )));
        }
        self.add_mapping(
            None,
            internal_port,
            internal_ip,
            description,
            protocol,
            Some(lease_duration_secs),
        )
    }

    fn add_mapping(
        &self,
        external_port: Option<u16>,
        internal_port: u16,
        internal_ip: &str,
        description: &str,
        protocol: &str,
        lease_duration_secs: Option<u32>,
    ) -> Result<u16, AddPortMappingError> {
        let _winsock = WinsockGuard::init().map_err(AddPortMappingError::setup)?;
        let control_url = c_string(&self.summary.control_url, "control_url")
            .map_err(AddPortMappingError::setup)?;
        let service_type = c_string(&self.summary.service_type, "service_type")
            .map_err(AddPortMappingError::setup)?;
        let requested = CString::new(external_port.unwrap_or_default().to_string()).unwrap();
        let internal_port = CString::new(internal_port.to_string()).unwrap();
        let internal_ip =
            c_string(internal_ip, "internal_ip").map_err(AddPortMappingError::setup)?;
        let description =
            c_string(description, "description").map_err(AddPortMappingError::setup)?;
        let protocol = c_string(protocol, "protocol").map_err(AddPortMappingError::setup)?;
        // MFC passes remoteHost=NULL and leaseDuration=NULL (indefinite). Mirror
        // that exactly: a real null pointer, never an empty CString.
        let lease_duration =
            lease_duration_secs.map(|secs| CString::new(secs.to_string()).unwrap());

        let lease = lease_duration
            .as_ref()
            .map_or(ptr::null(), |value| value.as_ptr());
        let mut reserved = [0 as c_char; MAPPING_PORT_CAPACITY];
        // SAFETY: all input CStrings live through the synchronous call. Both
        // actions allow null remote host and lease. AddAny writes at most the
        // six bytes provided by reserved, including the terminating NUL.
        let status = unsafe {
            if external_port.is_some() {
                sys::UPNP_AddPortMapping(
                    control_url.as_ptr(),
                    service_type.as_ptr(),
                    requested.as_ptr(),
                    internal_port.as_ptr(),
                    internal_ip.as_ptr(),
                    description.as_ptr(),
                    protocol.as_ptr(),
                    ptr::null(),
                    lease,
                )
            } else {
                sys::UPNP_AddAnyPortMapping(
                    control_url.as_ptr(),
                    service_type.as_ptr(),
                    requested.as_ptr(),
                    internal_port.as_ptr(),
                    internal_ip.as_ptr(),
                    description.as_ptr(),
                    protocol.as_ptr(),
                    ptr::null(),
                    lease,
                    reserved.as_mut_ptr(),
                )
            }
        };
        if status != sys::UPNPCOMMAND_SUCCESS {
            return Err(AddPortMappingError::igd(status));
        }
        if let Some(port) = external_port {
            return Ok(port);
        }
        buffer_to_string(&reserved)
            .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|value| value.parse::<u16>().ok())
            .filter(|port| *port != 0)
            .ok_or_else(|| AddPortMappingError::igd(sys::UPNPCOMMAND_INVALID_RESPONSE))
    }

    pub fn delete_port_mapping(&self, external_port: u16, protocol: &str) -> Result<()> {
        let _winsock = WinsockGuard::init()?;
        let control_url = c_string(&self.summary.control_url, "control_url")?;
        let service_type = c_string(&self.summary.service_type, "service_type")?;
        let external_port = CString::new(external_port.to_string()).unwrap();
        let protocol = c_string(protocol, "protocol")?;
        let remote_host = CString::new("").unwrap();

        // SAFETY: all arguments are live NUL-terminated CStrings and MiniUPnPc
        // retains none of their pointers after this synchronous call.
        let status = unsafe {
            sys::UPNP_DeletePortMapping(
                control_url.as_ptr(),
                service_type.as_ptr(),
                external_port.as_ptr(),
                protocol.as_ptr(),
                remote_host.as_ptr(),
            )
        };
        ensure_command_success("UPNP_DeletePortMapping", status)
    }

    /// Reads the current IGD mapping for a specific external port and protocol.
    pub fn get_specific_port_mapping(
        &self,
        external_port: u16,
        protocol: &str,
    ) -> Result<Option<PortMappingEntry>> {
        let _winsock = WinsockGuard::init()?;
        let control_url = c_string(&self.summary.control_url, "control_url")?;
        let service_type = c_string(&self.summary.service_type, "service_type")?;
        let external_port = CString::new(external_port.to_string()).unwrap();
        let protocol = c_string(protocol, "protocol")?;
        let remote_host = CString::new("").unwrap();
        let mut internal_client = [0 as c_char; MAPPING_CLIENT_CAPACITY];
        let mut internal_port = [0 as c_char; MAPPING_PORT_CAPACITY];
        let mut description = [0 as c_char; MAPPING_DESC_CAPACITY];
        let mut enabled = [0 as c_char; MAPPING_ENABLED_CAPACITY];
        let mut lease_duration = [0 as c_char; MAPPING_LEASE_CAPACITY];

        // SAFETY: input CStrings remain live and every mutable output buffer is
        // writable for the fixed capacity required by MiniUPnPc's API.
        let status = unsafe {
            sys::UPNP_GetSpecificPortMappingEntry(
                control_url.as_ptr(),
                service_type.as_ptr(),
                external_port.as_ptr(),
                protocol.as_ptr(),
                remote_host.as_ptr(),
                internal_client.as_mut_ptr(),
                internal_port.as_mut_ptr(),
                description.as_mut_ptr(),
                enabled.as_mut_ptr(),
                lease_duration.as_mut_ptr(),
            )
        };

        if status == sys::UPNPCOMMAND_SUCCESS {
            let internal_client = buffer_to_string(&internal_client)
                .ok_or_else(|| anyhow!("miniupnpc did not return an internal client"))?;
            let internal_port = buffer_to_string(&internal_port)
                .ok_or_else(|| anyhow!("miniupnpc did not return an internal port"))?
                .parse()
                .context("miniupnpc returned an invalid internal port")?;
            return Ok(Some(PortMappingEntry {
                internal_client,
                internal_port,
                description: buffer_to_string(&description),
                enabled: buffer_to_string(&enabled).map(|value| value == "1"),
                lease_duration_secs: buffer_to_string(&lease_duration)
                    .map(|value| {
                        value
                            .parse()
                            .context("miniupnpc returned an invalid lease duration")
                    })
                    .transpose()?,
            }));
        }

        if status == sys::UPNPERR_NO_SUCH_ENTRY_IN_ARRAY {
            return Ok(None);
        }

        if matches!(status, 401 | 606) {
            return Err(MappingLookupRefusal(status).into());
        }
        bail!(
            "UPNP_GetSpecificPortMappingEntry failed: {}",
            upnp_error_string(status)
        )
    }
}

pub fn default_search_targets() -> Vec<DeviceSearchTarget> {
    vec![
        DeviceSearchTarget::InternetGatewayDeviceV2,
        DeviceSearchTarget::WanIpConnectionV2,
        DeviceSearchTarget::InternetGatewayDeviceV1,
        DeviceSearchTarget::WanIpConnectionV1,
        DeviceSearchTarget::WanPppConnectionV1,
        DeviceSearchTarget::RootDevice,
    ]
}

pub fn discover(options: &DiscoveryOptions) -> Result<(DiscoveryResult, Option<Gateway>)> {
    let _winsock = WinsockGuard::init()?;
    let multicast_interface = options
        .multicast_interface
        .as_deref()
        .map(|value| c_string(value, "multicast_interface"))
        .transpose()?;
    let minissdpd_socket = minissdpd_socket_cstring(options.minissdpd_socket.as_ref())?;
    let device_types = build_device_type_list(&options.search_targets)?;
    let mut error = sys::UPNPDISCOVER_UNKNOWN_ERROR;
    let delay_ms = duration_to_millis(options.timeout)?;
    let local_port = options
        .local_port
        .map(c_int::from)
        .unwrap_or(sys::UPNP_LOCAL_PORT_ANY);

    debug!(
        "miniupnpc discover delay_ms={} multicast_if={:?} minissdpd_socket={:?} local_port={} ipv6={} ttl={} search_all_types={} device_types={:?}",
        delay_ms,
        options.multicast_interface,
        options.minissdpd_socket,
        local_port,
        options.ipv6,
        options.ttl,
        options.search_all_types,
        options
            .search_targets
            .iter()
            .map(DeviceSearchTarget::as_str)
            .collect::<Vec<_>>()
    );

    // SAFETY: the pointer array is null-terminated, each CString backing it and
    // every optional CString remain live, and `error` is a valid output pointer.
    let raw_devlist = unsafe {
        sys::upnpDiscoverDevices(
            device_types.pointers.as_ptr(),
            delay_ms,
            multicast_interface
                .as_ref()
                .map_or(ptr::null(), |value| value.as_ptr()),
            minissdpd_socket
                .as_ref()
                .map_or(ptr::null(), |value| value.as_ptr()),
            local_port,
            if options.ipv6 { 1 } else { 0 },
            options.ttl,
            &mut error,
            if options.search_all_types { 1 } else { 0 },
        )
    };

    if raw_devlist.is_null() && error != sys::UPNPDISCOVER_SUCCESS {
        bail!("miniupnpc discovery failed: {}", upnp_error_string(error));
    }

    let devlist = UpnpDevList(raw_devlist);
    let devices = collect_devices(devlist.0);
    let gateway = build_gateway_from_devlist(devlist.0)?;
    Ok((
        DiscoveryResult {
            devices,
            gateway: gateway.as_ref().map(|gateway| gateway.summary.clone()),
        },
        gateway,
    ))
}

pub fn gateway_from_url(root_description_url: &str) -> Result<Option<Gateway>> {
    let _winsock = WinsockGuard::init()?;
    let root_description_url = c_string(root_description_url, "root_description_url")?;
    let mut urls = UpnpUrlsOutput::empty();
    let mut data = zeroed_data();
    let mut local_ip = [0 as c_char; LANADDR_CAPACITY];

    // SAFETY: the URL CString and all mutable C structs/buffers remain valid and
    // writable for the duration of this synchronous MiniUPnPc call.
    let status = unsafe {
        sys::UPNP_GetIGDFromUrl(
            root_description_url.as_ptr(),
            urls.as_mut_ptr(),
            &mut data,
            local_ip.as_mut_ptr(),
            local_ip.len() as c_int,
        )
    };
    if status == 0 {
        return Ok(None);
    }

    // SAFETY: MiniUPnPc documents every nonzero UPNP_GetIGDFromUrl result as
    // having initialized UPNPUrls via GetUPNPUrls.
    let mut urls = unsafe { urls.assume_initialized() };
    // SAFETY: `urls` and `data` were initialized by UPNP_GetIGDFromUrl above.
    let connected = unsafe { sys::UPNPIGD_IsConnected(urls.raw_mut(), &mut data) == 1 };
    let external_ip = external_ip_from_raw(urls.raw(), &data)?;
    let gateway_status = match external_ip.as_deref().and_then(parse_ip_addr) {
        Some(IpAddr::V4(ip)) if ip.is_private() || ip.is_link_local() => GatewayStatus::PrivateIp,
        Some(_) if connected => GatewayStatus::Connected,
        _ if connected => GatewayStatus::Connected,
        _ => GatewayStatus::Disconnected,
    };

    Ok(Some(build_gateway(
        gateway_status,
        urls,
        data,
        buffer_to_string(&local_ip),
        external_ip,
    )?))
}

fn build_gateway_from_devlist(devlist: *mut sys::UPNPDev) -> Result<Option<Gateway>> {
    if devlist.is_null() {
        return Ok(None);
    }

    let mut urls = UpnpUrlsOutput::empty();
    let mut data = zeroed_data();
    let mut local_ip = [0 as c_char; LANADDR_CAPACITY];
    let mut external_ip = [0 as c_char; WANADDR_CAPACITY];
    // SAFETY: `devlist` is a live MiniUPnPc list and the output structs and
    // buffers are valid and writable for the duration of the call.
    let status = unsafe {
        sys::UPNP_GetValidIGD(
            devlist,
            urls.as_mut_ptr(),
            &mut data,
            local_ip.as_mut_ptr(),
            local_ip.len() as c_int,
            external_ip.as_mut_ptr(),
            external_ip.len() as c_int,
        )
    };

    if status == sys::UPNP_NO_IGD {
        return Ok(None);
    }

    // SAFETY: MiniUPnPc documents every nonzero UPNP_GetValidIGD result as
    // having initialized UPNPUrls and requiring FreeUPNPUrls.
    let urls = unsafe { urls.assume_initialized() };
    Ok(Some(build_gateway_from_initialized_devlist(
        status,
        urls,
        data,
        buffer_to_string(&local_ip),
        buffer_to_string(&external_ip),
    )?))
}

fn build_gateway_from_initialized_devlist(
    status: c_int,
    urls: OwnedUpnpUrls,
    data: sys::IGDdatas,
    local_ip: Option<String>,
    external_ip: Option<String>,
) -> Result<Gateway> {
    let gateway_status = match status {
        sys::UPNP_CONNECTED_IGD => GatewayStatus::Connected,
        sys::UPNP_PRIVATEIP_IGD => GatewayStatus::PrivateIp,
        sys::UPNP_DISCONNECTED_IGD => GatewayStatus::Disconnected,
        sys::UPNP_UNKNOWN_DEVICE => GatewayStatus::UnknownDevice,
        other => bail!("miniupnpc returned unexpected IGD status {other}"),
    };

    build_gateway(gateway_status, urls, data, local_ip, external_ip)
}

fn build_gateway(
    status: GatewayStatus,
    urls: OwnedUpnpUrls,
    data: sys::IGDdatas,
    local_ip: Option<String>,
    external_ip: Option<String>,
) -> Result<Gateway> {
    let root_description_url = pointer_to_string(urls.raw().rootdescURL)
        .ok_or_else(|| anyhow!("miniupnpc did not provide rootdescURL"))?;
    let control_url = pointer_to_string(urls.raw().controlURL)
        .ok_or_else(|| anyhow!("miniupnpc did not provide controlURL"))?;
    let service_type = service_type_from_data(&data)
        .ok_or_else(|| anyhow!("miniupnpc did not provide a usable service type"))?;
    let summary = GatewaySummary {
        status,
        gateway_ip: host_from_url(&root_description_url),
        root_description_url,
        control_url,
        service_type,
        local_ip,
        external_ip,
    };
    Ok(Gateway {
        summary,
        urls,
        data,
    })
}

fn collect_devices(mut current: *mut sys::UPNPDev) -> Vec<DiscoveredDevice> {
    let mut devices = Vec::new();
    while !current.is_null() {
        // SAFETY: `current` is either the list head returned by MiniUPnPc or a
        // pNext read from that live list, which remains owned until collection ends.
        let device = unsafe { &*current };
        devices.push(DiscoveredDevice {
            description_url: pointer_to_string(device.descURL).unwrap_or_default(),
            search_target: pointer_to_string(device.st),
            usn: pointer_to_string(device.usn),
            scope_id: device.scope_id,
        });
        current = device.pNext;
    }
    devices
}

fn external_ip_from_raw(urls: &sys::UPNPUrls, data: &sys::IGDdatas) -> Result<Option<String>> {
    let control_url = match pointer_to_string(urls.controlURL) {
        Some(value) => c_string(&value, "control_url")?,
        None => return Ok(None),
    };
    let service_type = match service_type_from_data(data) {
        Some(value) => c_string(&value, "service_type")?,
        None => return Ok(None),
    };
    let mut buffer = [0 as c_char; EXTERNAL_IP_CAPACITY];
    // SAFETY: the CStrings are live and `buffer` is writable at the capacity
    // required by UPNP_GetExternalIPAddress.
    let status = unsafe {
        sys::UPNP_GetExternalIPAddress(
            control_url.as_ptr(),
            service_type.as_ptr(),
            buffer.as_mut_ptr(),
        )
    };
    if status == sys::UPNPCOMMAND_SUCCESS {
        return Ok(buffer_to_string(&buffer));
    }
    if matches!(
        status,
        sys::UPNPCOMMAND_HTTP_ERROR
            | sys::UPNPCOMMAND_INVALID_RESPONSE
            | sys::UPNPCOMMAND_UNKNOWN_ERROR
    ) {
        debug!(
            "miniupnpc external IP lookup failed with code {} ({})",
            status,
            upnp_error_string(status)
        );
        return Ok(None);
    }
    bail!(
        "miniupnpc external IP lookup failed: {}",
        upnp_error_string(status)
    )
}

fn service_type_from_data(data: &sys::IGDdatas) -> Option<String> {
    buffer_to_string(&data.first.servicetype).or_else(|| buffer_to_string(&data.second.servicetype))
}

fn build_device_type_list(search_targets: &[DeviceSearchTarget]) -> Result<DeviceTypeList> {
    let values = if search_targets.is_empty() {
        DEFAULT_DEVICE_TYPES
            .iter()
            .map(|value| CString::new(*value).unwrap())
            .collect::<Vec<_>>()
    } else {
        search_targets
            .iter()
            .map(|target| c_string(target.as_str(), "search_target"))
            .collect::<Result<Vec<_>>>()?
    };
    let mut pointers = values
        .iter()
        .map(|value| value.as_ptr())
        .collect::<Vec<_>>();
    pointers.push(ptr::null());
    Ok(DeviceTypeList {
        _values: values,
        pointers,
    })
}

fn minissdpd_socket_cstring(path: Option<&PathBuf>) -> Result<Option<CString>> {
    #[cfg(windows)]
    {
        if path.is_some() {
            bail!("minissdpd is not supported on Windows for miniupnpc discovery");
        }
        Ok(None)
    }

    #[cfg(not(windows))]
    {
        path.map(|value| {
            let socket = value
                .to_str()
                .ok_or_else(|| anyhow!("minissdpd socket path is not valid UTF-8"))?;
            c_string(socket, "minissdpd_socket")
        })
        .transpose()
    }
}

fn duration_to_millis(duration: Duration) -> Result<c_int> {
    let millis = duration.as_millis();
    c_int::try_from(millis).context("discovery timeout is too large for miniupnpc")
}

fn c_string(value: &str, field: &str) -> Result<CString> {
    CString::new(value).with_context(|| format!("{field} contains an interior NUL byte"))
}

fn pointer_to_string(pointer: *const c_char) -> Option<String> {
    if pointer.is_null() {
        return None;
    }
    // SAFETY: callers pass MiniUPnPc-owned pointers whose API contract guarantees
    // NUL termination; null was rejected above and the owner remains live.
    let value = unsafe { CStr::from_ptr(pointer) }
        .to_string_lossy()
        .trim()
        .to_string();
    (!value.is_empty()).then_some(value)
}

fn buffer_to_string(buffer: &[c_char]) -> Option<String> {
    let nul = buffer
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(buffer.len());
    if nul == 0 {
        return None;
    }
    // WHY: c_char signedness varies by target. Preserve its byte representation
    // so UTF-8 survives both signed and unsigned C character buffers.
    let bytes = buffer[..nul]
        .iter()
        .map(|byte| byte.to_ne_bytes()[0])
        .collect::<Vec<_>>();
    let value = String::from_utf8_lossy(&bytes).trim().to_string();
    (!value.is_empty()).then_some(value)
}

fn host_from_url(url: &str) -> Option<String> {
    let authority = url
        .split_once("://")
        .map_or(url, |(_, remainder)| remainder);
    let authority = authority.split('/').next()?;
    if authority.starts_with('[') {
        return authority
            .split(']')
            .next()
            .map(|value| value.trim_start_matches('[').to_string());
    }
    Some(authority.split(':').next()?.to_string())
}

fn ensure_command_success(action: &str, status: c_int) -> Result<()> {
    if status == sys::UPNPCOMMAND_SUCCESS {
        return Ok(());
    }
    bail!("{action} failed: {}", upnp_error_string(status))
}

fn upnp_error_string(status: c_int) -> String {
    // SAFETY: MiniUPnPc accepts every status value and returns a static C string
    // or null; pointer_to_string handles the null case.
    let text = unsafe { sys::strupnperror(status) };
    pointer_to_string(text).unwrap_or_else(|| format!("unknown miniupnpc error {status}"))
}

fn zeroed_data() -> sys::IGDdatas {
    // SAFETY: IGDdatas is a plain C character-buffer aggregate and all-zero is
    // the required empty state before MiniUPnPc fills it.
    unsafe { std::mem::zeroed() }
}

fn parse_ip_addr(value: &str) -> Option<IpAddr> {
    value.parse().ok()
}

struct UpnpDevList(*mut sys::UPNPDev);

struct DeviceTypeList {
    _values: Vec<CString>,
    pointers: Vec<*const c_char>,
}

struct WinsockGuard;

impl WinsockGuard {
    #[cfg(windows)]
    fn init() -> Result<Self> {
        // SAFETY: WSADATA is a Windows C output aggregate for which zeroed is a
        // valid initial state before WSAStartup writes it.
        let mut data = unsafe { std::mem::zeroed::<WSADATA>() };
        // SAFETY: `data` is valid and writable; the requested version word is 2.2.
        let status = unsafe { WSAStartup(make_word(2, 2), &mut data) };
        if status != 0 {
            bail!("WSAStartup failed with code {status}");
        }
        Ok(Self)
    }

    #[cfg(not(windows))]
    fn init() -> Result<Self> {
        Ok(Self)
    }
}

impl Drop for WinsockGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        // SAFETY: this guard exists only after a successful WSAStartup, and Drop
        // executes the single matching cleanup call.
        unsafe {
            let _ = WSACleanup();
        }
    }
}

#[cfg(windows)]
const fn make_word(low: u8, high: u8) -> u16 {
    (low as u16) | ((high as u16) << 8)
}

impl Drop for UpnpDevList {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this wrapper uniquely owns the list returned by MiniUPnPc
            // and frees it exactly once after all traversal has ended.
            unsafe {
                sys::freeUPNPDevlist(self.0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        ffi::CString,
        os::raw::c_char,
        ptr,
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use super::{
        AddPortMappingError, DeviceSearchTarget, GatewayStatus, OwnedUpnpUrls, buffer_to_string,
        build_gateway, build_gateway_from_initialized_devlist, default_search_targets,
        host_from_url, sys, zeroed_data,
    };

    static URL_RELEASE_TEST: Mutex<()> = Mutex::new(());
    static URL_RELEASE_CALLS: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn release_test_urls(urls: *mut sys::UPNPUrls) {
        URL_RELEASE_CALLS.fetch_add(1, Ordering::SeqCst);
        // SAFETY: tests pass a unique live UPNPUrls allocation to this release
        // function exactly as the production owner passes MiniUPnPc storage.
        let urls = unsafe { &mut *urls };
        release_test_url(&mut urls.controlURL);
        release_test_url(&mut urls.ipcondescURL);
        release_test_url(&mut urls.controlURL_CIF);
        release_test_url(&mut urls.controlURL_6FC);
        release_test_url(&mut urls.rootdescURL);
    }

    fn release_test_url(url: &mut *mut c_char) {
        if url.is_null() {
            return;
        }
        // SAFETY: test URL pointers are created exclusively by CString::into_raw
        // and this fake MiniUPnPc release function consumes each pointer once.
        unsafe {
            drop(CString::from_raw(*url));
        }
        *url = ptr::null_mut();
    }

    fn test_urls(root_description_url: Option<&str>, control_url: Option<&str>) -> OwnedUpnpUrls {
        // SAFETY: UPNPUrls is a plain C pointer aggregate and zero is its empty state.
        let mut urls = unsafe { std::mem::zeroed::<sys::UPNPUrls>() };
        urls.rootdescURL = root_description_url
            .map(|value| CString::new(value).unwrap().into_raw())
            .unwrap_or(ptr::null_mut());
        urls.controlURL = control_url
            .map(|value| CString::new(value).unwrap().into_raw())
            .unwrap_or(ptr::null_mut());
        OwnedUpnpUrls::with_test_release(urls, release_test_urls)
    }

    fn test_data(service_type: Option<&str>) -> sys::IGDdatas {
        let mut data = zeroed_data();
        if let Some(service_type) = service_type {
            for (destination, source) in data
                .first
                .servicetype
                .iter_mut()
                .zip(service_type.as_bytes())
            {
                *destination = c_char::from_ne_bytes([*source]);
            }
        }
        data
    }

    fn reset_url_release_calls() {
        URL_RELEASE_CALLS.store(0, Ordering::SeqCst);
    }

    fn url_release_calls() -> usize {
        URL_RELEASE_CALLS.load(Ordering::SeqCst)
    }

    #[test]
    fn add_port_mapping_error_decodes_known_igd_codes() {
        let only_permanent = AddPortMappingError::igd(725);
        assert!(only_permanent.is_only_permanent_leases_supported());
        assert!(!only_permanent.is_conflict_in_mapping_entry());
        assert!(
            only_permanent
                .description
                .contains("OnlyPermanentLeasesSupported")
        );
        assert!(only_permanent.to_string().contains("725"));

        let conflict = AddPortMappingError::igd(718);
        assert!(conflict.is_conflict_in_mapping_entry());
        assert!(conflict.description.contains("ConflictInMappingEntry"));

        let not_authorized = AddPortMappingError::igd(606);
        assert!(not_authorized.description.contains("not authorized"));
    }

    #[test]
    fn default_search_targets_include_igd_and_rootdevice() {
        let targets = default_search_targets()
            .into_iter()
            .map(|target| target.as_str().to_string())
            .collect::<Vec<_>>();

        assert!(targets.contains(&DeviceSearchTarget::RootDevice.as_str().to_string()));
        assert!(
            targets.contains(
                &DeviceSearchTarget::InternetGatewayDeviceV1
                    .as_str()
                    .to_string()
            )
        );
    }

    #[test]
    fn host_from_url_handles_ipv4() {
        assert_eq!(
            host_from_url("http://10.255.255.250:1900/gateDesc.xml").as_deref(),
            Some("10.255.255.250")
        );
    }

    #[test]
    fn buffer_to_string_ignores_empty_values() {
        assert_eq!(buffer_to_string(&[0; 4]), None);
    }

    #[test]
    fn buffer_to_string_preserves_utf8_and_bounds_on_every_c_char_target() {
        let buffer = [b' ', 0xc3, 0xa9, b' ', 0, b'x'].map(|byte| c_char::from_ne_bytes([byte]));
        assert_eq!(buffer_to_string(&buffer).as_deref(), Some("\u{e9}"));
        assert_eq!(buffer_to_string(&buffer[..4]).as_deref(), Some("\u{e9}"));
        let invalid = [0xff, 0].map(|byte| c_char::from_ne_bytes([byte]));
        assert_eq!(buffer_to_string(&invalid).as_deref(), Some("\u{fffd}"));
    }

    #[test]
    fn gateway_status_debug_is_stable() {
        assert_eq!(format!("{:?}", GatewayStatus::Connected), "Connected");
    }

    #[test]
    fn successful_gateway_keeps_urls_owned_until_drop() {
        let _guard = URL_RELEASE_TEST.lock().unwrap();
        reset_url_release_calls();

        let gateway = build_gateway(
            GatewayStatus::Connected,
            test_urls(
                Some("http://192.0.2.1/root.xml"),
                Some("http://192.0.2.1/control"),
            ),
            test_data(Some("urn:schemas-upnp-org:service:WANIPConnection:1")),
            Some("192.0.2.2".to_string()),
            None,
        )
        .unwrap();

        assert_eq!(url_release_calls(), 0);
        drop(gateway);
        assert_eq!(url_release_calls(), 1);
    }

    #[test]
    fn partial_gateway_urls_are_released_on_validation_error() {
        let _guard = URL_RELEASE_TEST.lock().unwrap();
        reset_url_release_calls();

        let error = build_gateway(
            GatewayStatus::Connected,
            test_urls(Some("http://192.0.2.1/root.xml"), None),
            test_data(Some("urn:schemas-upnp-org:service:WANIPConnection:1")),
            None,
            None,
        )
        .unwrap_err();

        assert!(error.to_string().contains("controlURL"));
        assert_eq!(url_release_calls(), 1);
    }

    #[test]
    fn unusable_gateway_metadata_releases_urls_on_constructor_error() {
        let _guard = URL_RELEASE_TEST.lock().unwrap();
        reset_url_release_calls();

        let error = build_gateway(
            GatewayStatus::Connected,
            test_urls(
                Some("http://192.0.2.1/root.xml"),
                Some("http://192.0.2.1/control"),
            ),
            test_data(None),
            None,
            None,
        )
        .unwrap_err();

        assert!(error.to_string().contains("service type"));
        assert_eq!(url_release_calls(), 1);
    }

    #[test]
    fn unexpected_discovery_status_releases_initialized_urls() {
        let _guard = URL_RELEASE_TEST.lock().unwrap();
        reset_url_release_calls();

        let error = build_gateway_from_initialized_devlist(
            99,
            test_urls(
                Some("http://192.0.2.1/root.xml"),
                Some("http://192.0.2.1/control"),
            ),
            test_data(Some("urn:schemas-upnp-org:service:WANIPConnection:1")),
            None,
            None,
        )
        .unwrap_err();

        assert!(error.to_string().contains("unexpected IGD status 99"));
        assert_eq!(url_release_calls(), 1);
    }
}
