//! Syntax and identity for an explicit source in an eD2K file link.

use std::{net::Ipv4Addr, num::NonZeroU16};

use emulebb_metadata::has_usable_peer_user_hash;

const LINK_USER_HASH_PRESENT: u8 = 0x80;
const MAX_HOSTNAME_BYTES: usize = 253;
const MAX_LABEL_BYTES: usize = 63;

/// The address advertised by an explicit file-link source.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Ed2kFileLinkSourceHost {
    Ipv4(Ipv4Addr),
    /// Lowercase ASCII DNS name, retaining an explicitly supplied root dot.
    Hostname(String),
}

/// A parsed source claim. An optional user hash is a hint from the link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ed2kFileLinkSourceHint {
    pub host: Ed2kFileLinkSourceHost,
    pub tcp_port: NonZeroU16,
    pub user_hash: Option<[u8; 16]>,
    pub connect_options: Option<u8>,
}

/// Parse one comma-separated source entry from the `sources,` section.
///
/// Stock emits `host:port`. aMule also emits decimal connection options
/// followed by a peer hash when bit 7 is set. This parser only validates syntax.
#[must_use]
pub fn parse_ed2k_file_link_source_hint(item: &str) -> Option<Ed2kFileLinkSourceHint> {
    let mut fields = item.split(':');
    let host = parse_source_host(fields.next()?)?;
    let tcp_port = fields.next()?.parse().ok()?;
    let connect_options = fields.next().map(str::parse::<u8>).transpose().ok()?;
    let has_user_hash =
        connect_options.is_some_and(|options| options & LINK_USER_HASH_PRESENT != 0);
    let user_hash = match (has_user_hash, fields.next()) {
        (false, None) => None,
        (true, Some(value)) => {
            let mut hash = [0; 16];
            hex::decode_to_slice(value, &mut hash).ok()?;
            has_usable_peer_user_hash(&hash).then_some(hash)
        }
        _ => return None,
    };
    if fields.next().is_some() {
        return None;
    }
    Some(Ed2kFileLinkSourceHint {
        host,
        tcp_port,
        user_hash,
        connect_options,
    })
}

fn parse_source_host(host: &str) -> Option<Ed2kFileLinkSourceHost> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return (!ip.is_unspecified()).then_some(Ed2kFileLinkSourceHost::Ipv4(ip));
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.len() > MAX_HOSTNAME_BYTES {
        return None;
    }
    let mut labels = name.rsplit('.');
    let last = labels.next()?;
    let hex_address_field = last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit()));
    // Prevent noncanonical numeric addresses from being reinterpreted by the
    // operating system resolver. A DNS host's final label contains a letter.
    if !last.bytes().any(|byte| byte.is_ascii_alphabetic())
        || hex_address_field
        || !valid_host_label(last)
        || !labels.all(valid_host_label)
    {
        return None;
    }
    Some(Ed2kFileLinkSourceHost::Hostname(host.to_ascii_lowercase()))
}

fn valid_host_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL_BYTES
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_link_source_parses_stock_hostname_and_ipv4() {
        // CAbstractFile::GetED2kLink writes host:port for either source format.
        assert_eq!(
            parse_ed2k_file_link_source_hint("Peer.Example.org:4662"),
            Some(Ed2kFileLinkSourceHint {
                host: Ed2kFileLinkSourceHost::Hostname("peer.example.org".into()),
                tcp_port: NonZeroU16::new(4662).unwrap(),
                user_hash: None,
                connect_options: None,
            })
        );
        assert_eq!(
            parse_ed2k_file_link_source_hint("192.0.2.10:4662"),
            Some(Ed2kFileLinkSourceHint {
                host: Ed2kFileLinkSourceHost::Ipv4(Ipv4Addr::new(192, 0, 2, 10)),
                tcp_port: NonZeroU16::new(4662).unwrap(),
                user_hash: None,
                connect_options: None,
            })
        );
    }

    #[test]
    fn file_link_source_parses_amule_crypt_options_and_optional_hash() {
        let host = Ed2kFileLinkSourceHost::Hostname("peer.example.org.".into());
        assert_eq!(
            parse_ed2k_file_link_source_hint(
                "Peer.Example.org.:4662:135:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            ),
            Some(Ed2kFileLinkSourceHint {
                host: host.clone(),
                tcp_port: NonZeroU16::new(4662).unwrap(),
                user_hash: Some([0xaa; 16]),
                connect_options: Some(135),
            })
        );
        assert_eq!(
            parse_ed2k_file_link_source_hint("Peer.Example.org.:4662:0"),
            Some(Ed2kFileLinkSourceHint {
                host: host.clone(),
                tcp_port: NonZeroU16::new(4662).unwrap(),
                user_hash: None,
                connect_options: Some(0),
            })
        );
        for anonymous_hash in [
            "00000000000000000000000000000000",
            "00000000000e00000000000000006f00",
        ] {
            let hint = parse_ed2k_file_link_source_hint(&format!(
                "Peer.Example.org.:4662:135:{anonymous_hash}"
            ))
            .unwrap();
            assert_eq!(hint.host, host);
            assert_eq!(hint.user_hash, None);
            assert_eq!(hint.connect_options, Some(135));
        }
    }

    #[test]
    fn file_link_source_rejects_malformed_hostname_and_suffix() {
        for item in [
            ".peer.example:4662",
            "peer..example:4662",
            "peer.example..:4662",
            "-peer.example:4662",
            "peer-.example:4662",
            "bad_peer.example:4662",
            "peer%2Eexample:4662",
            "peer@example:4662",
            "peer.example/path:4662",
            "peer .example:4662",
            "0.0.0.0:4662",
            "127.1:4662",
            "127.0.0.01:4662",
            "0x7f000001:4662",
            "0x7f.0x1:4662",
            "2130706433:4662",
            "[::1]:4662",
            "peer.example:0",
            "peer.example:65536",
            "peer.example:4662:135",
            "peer.example:4662:135:xyz",
            "peer.example:4662:7:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "peer.example:4662:AAAAAAAABBBBBBBBCCCCCCCCDDDDDDDD:7",
            "peer.example:4662:0:extra",
        ] {
            assert_eq!(parse_ed2k_file_link_source_hint(item), None, "{item}");
        }
    }

    #[test]
    fn file_link_source_bounds_hostname_and_label_lengths() {
        let longest = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        assert_eq!(longest.len(), 253);
        assert!(parse_ed2k_file_link_source_hint(&format!("{longest}.:4662")).is_some());
        assert!(parse_ed2k_file_link_source_hint(&format!("{longest}d:4662")).is_none());
        let long_label = "a".repeat(64);
        assert!(parse_ed2k_file_link_source_hint(&format!("{long_label}.example:4662")).is_none());
    }
}
