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
