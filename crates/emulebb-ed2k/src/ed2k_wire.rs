//! Wire constants shared by the server and peer protocol paths.

pub(crate) const OP_EDONKEYPROT: u8 = 0xE3;
pub(crate) const OP_EMULEPROT: u8 = 0xC5;
pub(crate) const OP_PACKEDPROT: u8 = 0xD4;

/// The buddy emits this peer TCP opcode when relaying a peer UDP reask.
pub(crate) const OP_REASKCALLBACKTCP: u8 = 0x9A;
/// The stock listener test spans peer TCP and UDP.
pub(crate) const OP_PORTTEST: u8 = 0xFE;

/// Client capabilities sent in the login's CT_SERVER_FLAGS tag.
pub(crate) mod client_login {
    pub(crate) const SRVCAP_ZLIB: u32 = 0x0001;
    pub(crate) const SRVCAP_NEWTAGS: u32 = 0x0008;
    pub(crate) const SRVCAP_UNICODE: u32 = 0x0010;
    pub(crate) const SRVCAP_LARGEFILES: u32 = 0x0100;
    pub(crate) const SRVCAP_SUPPORTCRYPT: u32 = 0x0200;
    pub(crate) const SRVCAP_REQUESTCRYPT: u32 = 0x0400;
    pub(crate) const SRVCAP_REQUIRECRYPT: u32 = 0x0800;
}

/// Client capability sent in the tagged UDP search request.
pub(crate) mod client_udp_search {
    pub(crate) const SRVCAP_UDP_NEWTAGS_LARGEFILES: u32 = 0x0001;
}

/// Server capabilities returned by TCP IDCHANGE.
pub(crate) mod server_tcp {
    pub(crate) const SERVER_TCP_FLAG_COMPRESSION: u32 = 0x0000_0001;
    pub(crate) const SERVER_TCP_FLAG_NEWTAGS: u32 = 0x0000_0008;
    pub(crate) const SERVER_TCP_FLAG_UNICODE: u32 = 0x0000_0010;
    pub(crate) const SERVER_TCP_FLAG_RELATEDSEARCH: u32 = 0x0000_0040;
    pub(crate) const SERVER_TCP_FLAG_TYPETAGINTEGER: u32 = 0x0000_0080;
    pub(crate) const SERVER_TCP_FLAG_LARGEFILES: u32 = 0x0000_0100;
    pub(crate) const SERVER_TCP_FLAG_TCPOBFUSCATION: u32 = 0x0000_0400;
    /// eNode-go TCP IDCHANGE. Only bit 23 advertises the IPv4 listener check.
    pub(crate) const SERVER_TCP_FLAG_FIREWALL_RECHECK: u32 = 0x0080_0000;
}

/// Server capabilities in the UDP status reply and ST_UDPFLAGS server metadata.
pub(crate) mod server_udp {
    pub(crate) const SERVER_UDP_FLAG_EXT_GETSOURCES: u32 = 0x0000_0001;
    pub(crate) const SERVER_UDP_FLAG_EXT_GETFILES: u32 = 0x0000_0002;
    pub(crate) const SERVER_UDP_FLAG_EXT_GETSOURCES2: u32 = 0x0000_0020;
    pub(crate) const SERVER_UDP_FLAG_LARGEFILES: u32 = 0x0000_0100;
    pub(crate) const SERVER_UDP_FLAG_UDPOBFUSCATION: u32 = 0x0000_0200;
    pub(crate) const SERVER_UDP_FLAG_TCPOBFUSCATION: u32 = 0x0000_0400;
}
