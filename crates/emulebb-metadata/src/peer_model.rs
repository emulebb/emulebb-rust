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

/// OP_FILEDESC uses 0 for no vote and 1 through 5 for real votes.
/// Like aMule, retain the comment when a peer reports an unknown value.
#[must_use]
pub const fn normalize_peer_file_rating(raw: u8) -> u8 {
    if raw <= 5 { raw } else { 0 }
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
