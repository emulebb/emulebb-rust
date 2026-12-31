use anyhow::Result;
use md5::compute as md5_compute;
use num_bigint::BigUint;
use rand::Rng;

use crate::ed2k_tcp::EMULE_CRYPT_REQUIRES;

use super::server_entry::ConfiguredServerEntry;
use super::{
    EMULE_TCP_CRYPT_DISCARD_LEN, OP_EDONKEYPROT, OP_EMULEPROT, OP_PACKEDPROT, ResolvedServerEntry,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ServerTransportMode {
    Plaintext,
    Obfuscated,
}

impl ServerTransportMode {
    pub(super) fn is_obfuscated(self) -> bool {
        matches!(self, Self::Obfuscated)
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Plaintext => "plaintext",
            Self::Obfuscated => "obfuscated",
        }
    }
}

#[derive(Debug)]
pub(super) struct Rc4KeyStream {
    s: [u8; 256],
    i: usize,
    j: usize,
}

impl Rc4KeyStream {
    fn new(key: &[u8]) -> Self {
        Self::new_with_discard(key, EMULE_TCP_CRYPT_DISCARD_LEN)
    }

    pub(super) fn new_without_discard(key: &[u8]) -> Self {
        Self::new_with_discard(key, 0)
    }

    fn new_with_discard(key: &[u8], discard_len: usize) -> Self {
        let mut s = [0u8; 256];
        for (index, value) in s.iter_mut().enumerate() {
            *value = index as u8;
        }
        let mut j = 0usize;
        for i in 0..256usize {
            j = (j + s[i] as usize + key[i % key.len()] as usize) & 0xFF;
            s.swap(i, j);
        }
        let mut stream = Self { s, i: 0, j: 0 };
        for _ in 0..discard_len {
            let mut discard = [0u8; 1];
            stream.apply(&mut discard);
        }
        stream
    }

    pub(super) fn apply(&mut self, bytes: &mut [u8]) {
        for byte in bytes {
            self.i = (self.i + 1) & 0xFF;
            self.j = (self.j + self.s[self.i] as usize) & 0xFF;
            self.s.swap(self.i, self.j);
            *byte ^= self.s[(self.s[self.i] as usize + self.s[self.j] as usize) & 0xFF];
        }
    }
}

/// Transport observations belong to this server loop. The key is the
/// configured host and ordinary TCP port, never the DNS result, alternate
/// crypt port, UDP endpoint, or temporary address of the dialling socket.
#[derive(Debug, Default)]
pub(super) struct ServerTcpHistory {
    entries: parking_lot::Mutex<std::collections::HashMap<String, TcpObservation>>,
}

#[derive(Clone, Copy, Debug)]
enum TcpObservation {
    Tried,
    Advertised(u16),
    Accepted(u16),
}

impl ServerTcpHistory {
    /// Refresh from a new configuration snapshot between connection cycles.
    /// Forget removed targets. A positive port is always eligible, including
    /// when learnt while an older plan was still in use.
    pub(super) fn apply(&self, servers: &mut [ConfiguredServerEntry]) {
        let mut entries = self.entries.lock();
        if entries.is_empty() {
            return;
        }
        let mut retained =
            std::collections::HashMap::with_capacity(entries.len().min(servers.len()));
        for server in servers {
            let key = server.base_endpoint_text().to_ascii_lowercase();
            let Some(observation) = entries.get(&key).copied() else {
                continue;
            };
            if server.supports_obfuscation_tcp() {
                // The directory now supplies its own positive evidence.
                continue;
            }
            match observation {
                TcpObservation::Tried => server.tried_tcp_obfuscation = true,
                TcpObservation::Advertised(port) | TcpObservation::Accepted(port) => {
                    server.obfuscation_port_tcp = port;
                }
            }
            retained.insert(key, observation);
        }
        *entries = retained;
    }

    pub(super) fn record_dial(&self, key: &str) {
        self.entries
            .lock()
            .entry(key.to_ascii_lowercase())
            .or_insert(TcpObservation::Tried);
    }

    /// A selected plaintext login can restore eligibility after a failed
    /// probe, but it cannot displace a positive observation for this row.
    pub(super) fn record_advertised(&self, key: &str, port: u16) -> bool {
        let mut entries = self.entries.lock();
        let observation = entries
            .entry(key.to_ascii_lowercase())
            .or_insert(TcpObservation::Tried);
        if !matches!(observation, TcpObservation::Tried) {
            return false;
        }
        *observation = TcpObservation::Advertised(port);
        true
    }

    pub(super) fn record_accepted(&self, key: &str, port: u16) {
        self.entries
            .lock()
            .insert(key.to_ascii_lowercase(), TcpObservation::Accepted(port));
    }
}

/// A fresh target gets one preferred TCP probe regardless of UDP metadata.
/// Only a positive TCP port or required policy bypasses a prior attempt.
pub(super) fn should_use_server_obfuscation(
    connect_options: u8,
    server: &ResolvedServerEntry,
) -> bool {
    eligible_for_obfuscated_pass(connect_options, &server.entry)
}

pub(super) fn eligible_for_obfuscated_pass(
    connect_options: u8,
    server: &ConfiguredServerEntry,
) -> bool {
    connect_options != 0
        && (connect_options & EMULE_CRYPT_REQUIRES != 0
            || server.supports_obfuscation_tcp()
            || !server.tried_tcp_obfuscation)
}

/// Returns the bounded transport order for a directed session.
///
/// Probe a fresh or proven server before the optional same-target fallback.
/// A required transport must never be downgraded.
pub(super) fn server_transport_attempts(
    connect_options: u8,
    server: &ResolvedServerEntry,
) -> Vec<ServerTransportMode> {
    if connect_options & EMULE_CRYPT_REQUIRES != 0 {
        return vec![ServerTransportMode::Obfuscated];
    }
    if !should_use_server_obfuscation(connect_options, server) {
        return vec![ServerTransportMode::Plaintext];
    }
    vec![
        ServerTransportMode::Obfuscated,
        ServerTransportMode::Plaintext,
    ]
}

/// Runs one bounded transport plan, stopping immediately after the first
/// successful attempt and returning the final failure only after exhaustion.
pub(super) async fn run_server_transport_attempts<T, E, F, Fut, N>(
    attempts: &[ServerTransportMode],
    mut attempt: F,
    mut note_failure: N,
) -> std::result::Result<(T, ServerTransportMode), E>
where
    F: FnMut(ServerTransportMode) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<T, E>>,
    N: FnMut(ServerTransportMode, &E, bool),
{
    let mut last_error = None;
    for (index, mode) in attempts.iter().copied().enumerate() {
        match attempt(mode).await {
            Ok(value) => return Ok((value, mode)),
            Err(error) => {
                let will_retry = index + 1 < attempts.len();
                note_failure(mode, &error, will_retry);
                last_error = Some(error);
            }
        }
    }
    Err(last_error.expect("server transport attempt plan must not be empty"))
}

pub(super) fn random_nonzero_biguint(byte_len: usize) -> BigUint {
    let mut bytes = vec![0u8; byte_len];
    rand::rng().fill_bytes(&mut bytes);
    if bytes.iter().all(|byte| *byte == 0) {
        bytes[byte_len - 1] = 1;
    }
    BigUint::from_bytes_be(&bytes)
}

pub(super) fn biguint_to_fixed_be(value: &BigUint, byte_len: usize) -> Result<Vec<u8>> {
    let bytes = value.to_bytes_be();
    if bytes.len() > byte_len {
        anyhow::bail!(
            "big integer requires {} bytes, expected at most {}",
            bytes.len(),
            byte_len
        );
    }
    let mut fixed = vec![0u8; byte_len];
    fixed[byte_len - bytes.len()..].copy_from_slice(&bytes);
    Ok(fixed)
}

pub(super) fn derive_server_cipher(shared_secret: &[u8], magic: u8) -> Rc4KeyStream {
    let mut key_material = Vec::with_capacity(shared_secret.len() + 1);
    key_material.extend_from_slice(shared_secret);
    key_material.push(magic);
    Rc4KeyStream::new(&md5_compute(key_material).0)
}

pub(super) fn random_non_protocol_marker() -> u8 {
    loop {
        let mut marker = [0u8; 1];
        rand::rng().fill_bytes(&mut marker);
        let marker = marker[0];
        if !matches!(marker, OP_EDONKEYPROT | OP_EMULEPROT | OP_PACKEDPROT) {
            return marker;
        }
    }
}
