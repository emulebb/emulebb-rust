#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataPeerCredit {
    pub user_hash: String,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
}

/// Credit earned during a transfer, with its secure-ident verification status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataPeerCreditDelta {
    pub user_hash: String,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    /// Whether the transfer earned these bytes under a verified identity.
    pub verified: bool,
}

/// Whether an eD2K user hash can identify an individual peer.
///
/// The client software marker positions alone are not identity evidence
/// (aMule `IsBadUserHash`).
#[must_use]
pub fn has_usable_peer_user_hash(user_hash: &[u8; 16]) -> bool {
    user_hash
        .iter()
        .enumerate()
        .any(|(index, byte)| !matches!(index, 5 | 14) && *byte != 0)
}
