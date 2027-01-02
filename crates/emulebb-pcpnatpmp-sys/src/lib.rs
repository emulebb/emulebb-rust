#![allow(non_camel_case_types)]

use std::os::raw::c_int;

/// Called synchronously during a wait with host-order server IPv4, epoch,
/// granted seconds or announced IPv4, version, result and MAP (1) or address (0).
pub type ReplyObserver = unsafe extern "C" fn(*mut std::ffi::c_void, u32, u32, u32, u8, u8, u8);

pub const ENABLE_AUTODISCOVERY: u8 = 1;
pub const DISABLE_AUTODISCOVERY: u8 = 0;
pub const PCP_ERR_ROUTE_MISMATCH: c_int = -15;

pub const PCP_STATE_PROCESSING: c_int = 0;
pub const PCP_STATE_SUCCEEDED: c_int = 1;
pub const PCP_STATE_PARTIAL_RESULT: c_int = 2;
pub const PCP_STATE_SHORT_LIFETIME_ERROR: c_int = 3;
pub const PCP_STATE_FAILED: c_int = 4;

#[repr(C)]
pub struct pcp_ctx_t {
    _private: [u8; 0],
}

#[repr(C)]
pub struct pcp_flow_t {
    _private: [u8; 0],
}

/// The library allocates an array of native results. Only its C compiler
/// interprets the elements, including the two platform-specific time_t fields.
#[repr(C)]
pub struct pcp_flow_info_t {
    _private: [u8; 0],
}

/// Fixed-width copy of one gateway result. Ports are in host byte order.
/// Keep the assertions paired with the target compiler checks in ipv4.c.
#[repr(C, align(8))]
#[derive(Clone, Copy, Default)]
pub struct Mapping {
    pub recv_lifetime_end: i64,
    pub ext_port: u16,
    pub int_port: u16,
    pub result: u8,
    pub pcp_result_code: u8,
    pub pcp_version: u8,
    reserved: u8,
    pub pcp_server_ip: [u8; 16],
    pub ext_ip: [u8; 16],
    pub int_ip: [u8; 16],
}

const _: () = {
    use std::mem::{align_of, offset_of, size_of};
    assert!(align_of::<Mapping>() == 8);
    assert!(offset_of!(Mapping, recv_lifetime_end) == 0);
    assert!(offset_of!(Mapping, ext_port) == 8);
    assert!(offset_of!(Mapping, int_port) == 10);
    assert!(offset_of!(Mapping, result) == 12);
    assert!(offset_of!(Mapping, pcp_result_code) == 13);
    assert!(offset_of!(Mapping, pcp_version) == 14);
    assert!(offset_of!(Mapping, reserved) == 15);
    assert!(offset_of!(Mapping, pcp_server_ip) == 16);
    assert!(offset_of!(Mapping, ext_ip) == 32);
    assert!(offset_of!(Mapping, int_ip) == 48);
    assert!(size_of::<Mapping>() == 64);
};

unsafe extern "C" {
    #[cfg(windows)]
    pub fn pcp_get_socket(ctx: *mut pcp_ctx_t) -> usize;
    #[cfg(unix)]
    pub fn pcp_get_socket(ctx: *mut pcp_ctx_t) -> c_int;
    pub fn emulebb_pcp_init(discover: u8, ip: u32) -> *mut pcp_ctx_t;
    pub fn emulebb_pcp_add_server(ctx: *mut pcp_ctx_t, ip: u32, port: u16, source_ip: u32)
    -> c_int;
    pub fn pcp_terminate(ctx: *mut pcp_ctx_t, close_flows: c_int);
    pub fn emulebb_pcp_map(
        ctx: *mut pcp_ctx_t,
        ip: u32,
        port: u16,
        external_port: u16,
        protocol: u8,
        lifetime: u32,
    ) -> *mut pcp_flow_t;
    pub fn pcp_flow_set_lifetime(flow: *mut pcp_flow_t, lifetime: u32);
    pub fn emulebb_pcp_wait(flow: *mut pcp_flow_t, timeout_ms: c_int) -> c_int;
    pub fn emulebb_pcp_wait_observed(
        flow: *mut pcp_flow_t,
        timeout_ms: c_int,
        observer: ReplyObserver,
        data: *mut std::ffi::c_void,
    ) -> c_int;
    pub fn emulebb_pcp_copy_info(input: *const pcp_flow_info_t, count: usize, output: *mut Mapping);
    pub fn pcp_flow_get_info(flow: *mut pcp_flow_t, info_count: *mut usize)
    -> *mut pcp_flow_info_t;
    pub fn pcp_free_flow_info(flow_info: *mut pcp_flow_info_t);
    pub fn pcp_close_flow(flow: *mut pcp_flow_t);
    pub fn pcp_delete_flow(flow: *mut pcp_flow_t);

    #[cfg(windows)]
    pub fn pcp_win_sock_startup() -> c_int;
}
