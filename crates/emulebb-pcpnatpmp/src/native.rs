//! Native waits and the matched response that actually confirmed a lease.

use std::{
    ffi::c_void,
    net::{Ipv4Addr, SocketAddrV4},
    ptr,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use emulebb_pcpnatpmp_sys as sys;

use crate::{
    GatewayEpochs, MappingInfo, MappingRefusal, ProtocolVersion, TerminalMappingFailure,
    TransportProtocol, epoch::Clock, ipv4_from_in6,
};

/// A native "success" without usable confirmation must never trigger an
/// automatic delete or an immediate new mapping via another protocol.
#[derive(Debug)]
pub(super) struct Unconfirmed;

impl std::fmt::Display for Unconfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("native PCP/NAT-PMP mapping could not be confirmed")
    }
}

#[derive(Clone, Copy)]
pub(super) struct PublicAddress {
    pub server: Ipv4Addr,
    pub ip: Ipv4Addr,
    pub generation: u64,
}

struct Replies<'a> {
    epochs: &'a mut GatewayEpochs,
    address: Option<PublicAddress>,
    grant: Option<(Ipv4Addr, ProtocolVersion, u32)>,
    failure: Option<(ProtocolVersion, u8)>,
    rejected: Option<anyhow::Error>,
}

fn decode_version(version: u8) -> Option<ProtocolVersion> {
    match version {
        0 => Some(ProtocolVersion::NatPmpV0),
        1 => Some(ProtocolVersion::PcpV1),
        2 => Some(ProtocolVersion::PcpV2),
        _ => None,
    }
}

unsafe extern "C" fn matched_reply(
    data: *mut c_void,
    server: u32,
    epoch: u32,
    value: u32,
    version: u8,
    result: u8,
    map: u8,
) {
    // SAFETY: wait_for_mapping provides this exclusive borrow for the
    // synchronous native wait. The adapter removes the callback before return.
    let replies = unsafe { &mut *data.cast::<Replies<'_>>() };
    let server = Ipv4Addr::from_bits(server);
    let Some(version) = decode_version(version) else {
        return;
    };
    if let Err(error) = replies.epochs.observe(server, version, epoch, Clock::now()) {
        replies.rejected = Some(error);
        return;
    }
    if result != 0 {
        replies.failure = Some((version, result));
        return;
    }
    if map == 0 {
        replies.address = Some(PublicAddress {
            server,
            ip: Ipv4Addr::from_bits(value),
            generation: replies.epochs.generation(server),
        });
    } else {
        replies.grant = Some((server, version, value));
    }
}

pub(super) fn wait_for_mapping(
    flow: *mut sys::pcp_flow_t,
    protocol: TransportProtocol,
    timeout: Duration,
    epochs: &mut GatewayEpochs,
    address: Option<PublicAddress>,
) -> Result<MappingInfo> {
    let mut replies = Replies {
        epochs,
        address,
        grant: None,
        failure: None,
        rejected: None,
    };
    let timeout_ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    let sent = Clock::now();
    // SAFETY: the caller's Client owns the live flow. The exclusive
    // replies pointer is used only during this synchronous call.
    let state = unsafe {
        sys::emulebb_pcp_wait_observed(
            flow,
            timeout_ms,
            matched_reply,
            ptr::from_mut(&mut replies).cast(),
        )
    };
    if let Some(error) = replies.rejected.take() {
        return Err(error.context(Unconfirmed));
    }
    let infos = flow_info(flow).context(Unconfirmed)?;
    // The pinned library passes NAT-PMP result codes through unchanged.
    // After a restart it can also leave a failed trigger in a success state.
    if let Some((version, code)) = replies.failure
        && infos.len() == 1
        && replies.grant.is_none()
    {
        let message = format!("{} gateway returned result code {code}", version.as_str());
        let refused = match version {
            ProtocolVersion::NatPmpV0 => matches!(code, 1 | 2 | 5),
            _ => matches!(code, 1 | 2 | 4 | 5 | 9),
        };
        if refused {
            return Err(MappingRefusal(message).into());
        }
        if state == sys::PCP_STATE_FAILED {
            return Err(TerminalMappingFailure(message).into());
        }
        return Err(anyhow!(message));
    }
    if let Some(info) = infos
        .iter()
        .find(|info| i32::from(info.result) == sys::PCP_STATE_SUCCEEDED)
    {
        return mapping_info(info, protocol, sent, &replies).context(Unconfirmed);
    }

    let result_codes = infos
        .iter()
        .map(|info| info.pcp_result_code.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let state_name = match state {
        sys::PCP_STATE_PROCESSING => "timed out",
        sys::PCP_STATE_PARTIAL_RESULT => "returned only partial results",
        sys::PCP_STATE_SHORT_LIFETIME_ERROR => "rejected the requested lifetime",
        sys::PCP_STATE_FAILED => "failed",
        other => return Err(anyhow!("libpcpnatpmp returned unknown flow state {other}")),
    };
    let message = format!(
        "PCP/NAT-PMP mapping {state_name}; gateway result codes: {}",
        if result_codes.is_empty() {
            "none"
        } else {
            &result_codes
        }
    );
    // A timeout or ambiguous multi-gateway failure cannot prove refusal.
    if state == sys::PCP_STATE_FAILED {
        return Err(TerminalMappingFailure(message).into());
    }
    Err(anyhow!(message))
}

fn flow_info(flow: *mut sys::pcp_flow_t) -> Result<Vec<sys::Mapping>> {
    struct NativeResults(ptr::NonNull<sys::pcp_flow_info_t>);

    impl Drop for NativeResults {
        fn drop(&mut self) {
            // SAFETY: This is the unique owner of the library allocation.
            unsafe { sys::pcp_free_flow_info(self.0.as_ptr()) };
        }
    }

    let mut count = 0_usize;
    // SAFETY: The flow is live and count is a writable output parameter.
    let raw = unsafe { sys::pcp_flow_get_info(flow, &mut count) };
    let results = NativeResults(
        ptr::NonNull::new(raw).context("libpcpnatpmp did not return flow diagnostics")?,
    );
    let mut infos = Vec::new();
    infos
        .try_reserve_exact(count)
        .context("allocate PCP mapping results")?;
    infos.resize(count, sys::Mapping::default());
    // SAFETY: The native allocation holds count rows and stays alive during
    // conversion. Only C indexes it. The output has exactly count writable rows.
    unsafe { sys::emulebb_pcp_copy_info(results.0.as_ptr(), count, infos.as_mut_ptr()) };
    Ok(infos)
}

fn mapping_info(
    info: &sys::Mapping,
    protocol: TransportProtocol,
    sent: Clock,
    replies: &Replies<'_>,
) -> Result<MappingInfo> {
    let (server_ip, protocol_version, lifetime) = replies.grant.context("no matching MAP reply")?;
    if Some(server_ip) != ipv4_from_in6(info.pcp_server_ip)
        || info.pcp_result_code != 0
        || Some(protocol_version) != decode_version(info.pcp_version)
        || info.ext_port == 0
        || info.int_port == 0
    {
        bail!("gateway MAP result differs from the matched response");
    }
    let internal_ip = ipv4_from_in6(info.int_ip).context("PCP internal address was not IPv4")?;
    let external_ip = if protocol_version == ProtocolVersion::NatPmpV0 {
        let address = replies
            .address
            .filter(|a| {
                a.server == server_ip && a.generation == replies.epochs.generation(server_ip)
            })
            .context("NAT-PMP address and MAP need the same gateway epoch")?;
        address.ip
    } else {
        ipv4_from_in6(info.ext_ip).context("PCP external address was not IPv4")?
    };
    if external_ip.is_unspecified() || external_ip.is_multicast() || external_ip.is_broadcast() {
        bail!("gateway MAP address is unusable");
    }
    let expires = sent.deadline(lifetime, Clock::now())?;
    Ok(MappingInfo {
        server_ip,
        internal_addr: SocketAddrV4::new(internal_ip, info.int_port),
        external_addr: SocketAddrV4::new(external_ip, info.ext_port),
        protocol,
        expires_at: expires.instant,
        observed_wall: sent.wall,
        expires_wall: expires.wall,
        protocol_version,
        result_code: info.pcp_result_code,
    })
}
