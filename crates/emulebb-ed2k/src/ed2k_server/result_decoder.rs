use anyhow::Result;
use emulebb_kad_proto::Ed2kHash;

use crate::ed2k_string::Ed2kStringEncoding;

use super::flags::is_low_id;
use super::tag_codec::{DecodedTagName, DecodedTagValue, decode_tag_details};
use super::{
    Ed2kFoundSource, Ed2kSearchFile, FT_AICH_HASH, FT_COMPLETE_SOURCES, FT_FILENAME, FT_FILERATING,
    FT_FILESIZE, FT_FILESIZE_HI, FT_FILETYPE, FT_FOLDERNAME, FT_MEDIA_ALBUM, FT_MEDIA_ARTIST,
    FT_MEDIA_BITRATE, FT_MEDIA_CODEC, FT_MEDIA_LENGTH, FT_MEDIA_TITLE, FT_SOURCES, OP_EDONKEYPROT,
    OP_GLOBFOUNDSOURCES, OP_GLOBSEARCHRES, SOURCE_OBFUSCATION_USER_HASH_PRESENT, TAGTYPE_UINT64,
    ipv4_from_client_id,
};

#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SearchResultSummary {
    pub(super) count: u32,
    pub(super) sample_names: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SearchResultPage {
    pub(super) files: Vec<Ed2kSearchFile>,
    pub(super) more_results_available: bool,
}

impl SearchResultPage {
    pub(super) fn should_request_more(&self, received_pages: u32) -> bool {
        // Stock SearchResultsWnd allows at most MAX_MORE_SEARCH_REQ follow-ups.
        const MAX_MORE_SEARCH_REQ: u32 = 5;
        self.more_results_available && received_pages <= MAX_MORE_SEARCH_REQ
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DecodedFoundSources {
    /// File identity carried by the response envelope, including count-zero replies.
    pub(super) file_hash: Ed2kHash,
    pub(super) sources: Vec<Ed2kFoundSource>,
    /// Stock parsers consume the declared entries and tolerate extension/diagnostic bytes.
    pub(super) trailing_len: usize,
}

#[cfg(test)]
pub(super) fn decode_search_results(payload: &[u8]) -> Result<SearchResultSummary> {
    let page = decode_search_result_page(payload)?;
    let sample_names = page
        .files
        .iter()
        .filter_map(|file| file.file_name.clone())
        .take(3)
        .collect::<Vec<_>>();
    Ok(SearchResultSummary {
        count: u32::try_from(page.files.len()).expect("search result count fits in u32"),
        sample_names,
    })
}

pub(super) fn decode_search_result_page(payload: &[u8]) -> Result<SearchResultPage> {
    let (page, _) = decode_search_result_page_from(payload)?;
    Ok(page)
}

pub(super) fn decode_udp_search_result_pages(payload: &[u8]) -> Result<Vec<SearchResultPage>> {
    if payload.is_empty() {
        return Ok(Vec::new());
    }
    // Unlike TCP OP_SEARCHRESULT, each UDP response segment contains exactly
    // one entry and no count prefix. Additional entries must be separated by
    // an embedded OP_EDONKEYPROT/OP_GLOBSEARCHRES marker. Stock eMule commits
    // each decoded entry before inspecting that marker and ignores an unknown
    // tail, so valid prefix results survive server-specific add-data or a
    // malformed later segment.
    let (first, mut cursor) = decode_search_result_entry(payload)?;
    let mut files = vec![first];
    while udp_chain_matches(cursor, OP_GLOBSEARCHRES) {
        cursor = &cursor[2..];
        if cursor.is_empty() {
            break;
        }
        let Ok((file, rest)) = decode_search_result_entry(cursor) else {
            break;
        };
        files.push(file);
        cursor = rest;
    }
    Ok(vec![SearchResultPage {
        files,
        more_results_available: false,
    }])
}

pub(super) fn decode_udp_found_source_sets(payload: &[u8]) -> Result<Vec<DecodedFoundSources>> {
    if payload.is_empty() {
        return Ok(Vec::new());
    }
    // Lugdunum concatenates additional file source-sets behind an embedded
    // E3/OP_GLOBFOUNDSOURCES marker. Commit the first valid set before parsing
    // a marked continuation: stock clients keep that prefix if a later segment
    // is malformed, and bytes without the marker are server-specific trailing
    // data rather than another source-set.
    let (first_sources, mut cursor) = decode_found_sources_from(payload, false)?;
    let mut sets = vec![DecodedFoundSources {
        file_hash: Ed2kHash(payload[..16].try_into().unwrap()),
        sources: first_sources,
        trailing_len: cursor.len(),
    }];
    while udp_chain_matches(cursor, OP_GLOBFOUNDSOURCES) {
        cursor = &cursor[2..];
        if cursor.is_empty() {
            break;
        }
        let segment = cursor;
        let Ok((sources, rest)) = decode_found_sources_from(segment, false) else {
            break;
        };
        sets.push(DecodedFoundSources {
            file_hash: Ed2kHash(segment[..16].try_into().unwrap()),
            sources,
            trailing_len: rest.len(),
        });
        cursor = rest;
    }
    Ok(sets)
}

pub(super) fn decode_found_sources(
    payload: &[u8],
    obfuscated: bool,
) -> Result<DecodedFoundSources> {
    let (results, rest) = decode_found_sources_from(payload, obfuscated)?;
    Ok(DecodedFoundSources {
        file_hash: Ed2kHash(payload[..16].try_into().unwrap()),
        sources: results,
        trailing_len: rest.len(),
    })
}

fn decode_search_result_page_from(payload: &[u8]) -> Result<(SearchResultPage, &[u8])> {
    if payload.len() < 4 {
        anyhow::bail!("short ED2K search results payload");
    }
    let count = u32::from_le_bytes(payload[..4].try_into().unwrap());
    let mut cursor = &payload[4..];
    // `count` is attacker-controlled (it heads an OP_SEARCHRESULT /
    // OP_GLOBSEARCHRES payload). The smallest possible result entry is
    // MIN_SEARCH_ENTRY_SIZE bytes (the per-entry short-input guard below), so a
    // payload can never carry more than `cursor.len() / MIN_SEARCH_ENTRY_SIZE`
    // entries. Cap the pre-allocation to that bound so a bogus count (e.g.
    // 0xFFFFFFFF) cannot trigger a multi-hundred-GB `Vec::with_capacity` reserve
    // that would abort the process. Legitimate packets are unaffected: their real
    // entries always fit within the bound, so nothing is dropped.
    const MIN_SEARCH_ENTRY_SIZE: usize = 26;
    let mut files = Vec::with_capacity((count as usize).min(cursor.len() / MIN_SEARCH_ENTRY_SIZE));

    for _ in 0..count {
        let (file, rest) = decode_search_result_entry(cursor)?;
        files.push(file);
        cursor = rest;
    }

    // Stock treats the tail as a More flag only when exactly one byte remains
    // and that byte is 0 or 1. A different one-byte value or any longer tail is
    // diagnostic add-data: it is ignored and the page completes normally.
    let more_results_available = match cursor {
        [0x00] => false,
        [0x01] => true,
        _ => false,
    };

    Ok((
        SearchResultPage {
            files,
            more_results_available,
        },
        &[][..],
    ))
}

fn decode_search_result_entry(payload: &[u8]) -> Result<(Ed2kSearchFile, &[u8])> {
    const MIN_SEARCH_ENTRY_SIZE: usize = 26;
    if payload.len() < MIN_SEARCH_ENTRY_SIZE {
        anyhow::bail!("short ED2K search result entry");
    }
    let file_hash = Ed2kHash(payload[..16].try_into().unwrap());
    let client_id = u32::from_le_bytes(payload[16..20].try_into().unwrap());
    let client_port = u16::from_le_bytes(payload[20..22].try_into().unwrap());
    let mut cursor = &payload[22..];
    let tag_count = u32::from_le_bytes(cursor[..4].try_into().unwrap());
    cursor = &cursor[4..];
    let mut name = None;
    let mut size_full = None;
    let mut size_low = None;
    let mut size_high = Some(0);
    let mut file_type = None;
    let mut media_artist = None;
    let mut media_album = None;
    let mut media_title = None;
    let mut media_length_seconds = None;
    let mut media_bitrate_kbps = None;
    let mut media_codec = None;
    let mut source_count = None;
    let mut complete_source_count = None;
    let mut rating = None;
    let mut aich_hash = None;
    let mut directory = None;
    for _ in 0..tag_count {
        let (tag, rest) = decode_tag_details(cursor, Ed2kStringEncoding::Utf8)?;
        cursor = rest;
        match (&tag.name, &tag.value) {
            (DecodedTagName::Numeric(FT_FILENAME), Some(DecodedTagValue::String(value)))
                if name.is_none() =>
            {
                name = Some(value.clone());
            }
            (DecodedTagName::Numeric(FT_FILESIZE), Some(DecodedTagValue::Unsigned(value)))
                if tag.base_type == TAGTYPE_UINT64 =>
            {
                size_full = Some(*value);
            }
            (DecodedTagName::Numeric(FT_FILESIZE), Some(DecodedTagValue::Unsigned(value))) => {
                size_low = u32::try_from(*value).ok();
            }
            (DecodedTagName::Numeric(FT_FILESIZE_HI), value) => {
                size_high = match value {
                    Some(DecodedTagValue::Unsigned(value)) => u32::try_from(*value).ok(),
                    _ => None,
                };
            }
            (DecodedTagName::Numeric(FT_FILETYPE), Some(DecodedTagValue::String(value)))
                if file_type.is_none() =>
            {
                file_type = Some(value.clone());
            }
            (DecodedTagName::Numeric(FT_MEDIA_ARTIST), Some(DecodedTagValue::String(value)))
                if media_artist.is_none() && !value.is_empty() =>
            {
                media_artist = Some(value.clone());
            }
            (DecodedTagName::Text(tag_name), Some(DecodedTagValue::String(value)))
                if tag_name.eq_ignore_ascii_case("artist")
                    && media_artist.is_none()
                    && !value.is_empty() =>
            {
                media_artist = Some(value.clone());
            }
            (DecodedTagName::Numeric(FT_MEDIA_ALBUM), Some(DecodedTagValue::String(value)))
                if media_album.is_none() && !value.is_empty() =>
            {
                media_album = Some(value.clone());
            }
            (DecodedTagName::Text(tag_name), Some(DecodedTagValue::String(value)))
                if tag_name.eq_ignore_ascii_case("album")
                    && media_album.is_none()
                    && !value.is_empty() =>
            {
                media_album = Some(value.clone());
            }
            (DecodedTagName::Numeric(FT_MEDIA_TITLE), Some(DecodedTagValue::String(value)))
                if media_title.is_none() && !value.is_empty() =>
            {
                media_title = Some(value.clone());
            }
            (DecodedTagName::Text(tag_name), Some(DecodedTagValue::String(value)))
                if tag_name.eq_ignore_ascii_case("title")
                    && media_title.is_none()
                    && !value.is_empty() =>
            {
                media_title = Some(value.clone());
            }
            (DecodedTagName::Numeric(FT_MEDIA_LENGTH), Some(value))
                if media_length_seconds.is_none() =>
            {
                media_length_seconds = decode_media_length(value);
            }
            (DecodedTagName::Text(tag_name), Some(value))
                if tag_name.eq_ignore_ascii_case("length") && media_length_seconds.is_none() =>
            {
                media_length_seconds = decode_media_length(value);
            }
            (DecodedTagName::Numeric(FT_MEDIA_BITRATE), Some(value))
                if media_bitrate_kbps.is_none() =>
            {
                media_bitrate_kbps = decode_media_u32(value);
            }
            (DecodedTagName::Text(tag_name), Some(value))
                if tag_name.eq_ignore_ascii_case("bitrate") && media_bitrate_kbps.is_none() =>
            {
                media_bitrate_kbps = decode_media_u32(value);
            }
            (DecodedTagName::Numeric(FT_MEDIA_CODEC), Some(DecodedTagValue::String(value)))
                if media_codec.is_none() && !value.is_empty() =>
            {
                media_codec = Some(value.clone());
            }
            (DecodedTagName::Text(tag_name), Some(DecodedTagValue::String(value)))
                if tag_name.eq_ignore_ascii_case("codec")
                    && media_codec.is_none()
                    && !value.is_empty() =>
            {
                media_codec = Some(value.clone());
            }
            (DecodedTagName::Numeric(FT_SOURCES), Some(DecodedTagValue::Unsigned(value))) => {
                if let Ok(value) = u32::try_from(*value) {
                    source_count = Some(value);
                }
            }
            (
                DecodedTagName::Numeric(FT_COMPLETE_SOURCES),
                Some(DecodedTagValue::Unsigned(value)),
            ) => {
                if let Ok(value) = u32::try_from(*value) {
                    complete_source_count = Some(value);
                }
            }
            (DecodedTagName::Numeric(FT_FILERATING), Some(DecodedTagValue::Unsigned(value))) => {
                let packed_average = (*value & u64::from(u8::MAX)) as u8;
                rating = Some((packed_average / (u8::MAX / 5)).min(5));
            }
            (DecodedTagName::Numeric(FT_AICH_HASH), Some(DecodedTagValue::String(value))) => {
                aich_hash = canonical_aich_hash(value);
            }
            (DecodedTagName::Numeric(FT_FOLDERNAME), Some(DecodedTagValue::String(value)))
                if directory.is_none() && !value.is_empty() =>
            {
                directory = Some(value.clone());
            }
            _ => {}
        }
    }
    // WHY: An explicitly overwide high word is not an omitted high word.
    // Substituting zero would fabricate an exact size for the split encoding.
    let file_size = size_full.or_else(|| {
        let (low, high) = (size_low?, size_high?);
        Some((u64::from(high) << 32) | u64::from(low))
    });
    Ok((
        Ed2kSearchFile {
            file_hash,
            client_id,
            client_port,
            file_name: name,
            file_size,
            file_type,
            media_artist,
            media_album,
            media_title,
            media_length_seconds,
            media_bitrate_kbps,
            media_codec,
            source_count,
            complete_source_count,
            rating,
            aich_hash,
            directory,
        },
        cursor,
    ))
}

pub(crate) fn decode_media_length(value: &DecodedTagValue) -> Option<u32> {
    match value {
        DecodedTagValue::String(value) => parse_media_length(value),
        _ => decode_media_u32(value),
    }
}

pub(crate) fn decode_media_u32(value: &DecodedTagValue) -> Option<u32> {
    match value {
        DecodedTagValue::Unsigned(value) => u32::try_from(*value).ok(),
        DecodedTagValue::String(value) => value.trim().parse().ok(),
        _ => None,
    }
}

fn parse_media_length(value: &str) -> Option<u32> {
    let parts = value
        .trim()
        .split(':')
        .map(str::parse::<u32>)
        .collect::<std::result::Result<Vec<_>, _>>()
        .ok()?;
    match parts.as_slice() {
        [seconds] => Some(*seconds),
        [minutes, seconds] if *seconds < 60 => minutes.checked_mul(60)?.checked_add(*seconds),
        [hours, minutes, seconds] if *minutes < 60 && *seconds < 60 => hours
            .checked_mul(3_600)?
            .checked_add(minutes.checked_mul(60)?)?
            .checked_add(*seconds),
        _ => None,
    }
}

fn canonical_aich_hash(value: &str) -> Option<String> {
    let value = value.trim();
    (value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphabetic() || (b'2'..=b'7').contains(&byte)))
    .then(|| value.to_ascii_uppercase())
}

fn decode_found_sources_from(
    payload: &[u8],
    obfuscated: bool,
) -> Result<(Vec<Ed2kFoundSource>, &[u8])> {
    if payload.len() < 17 {
        anyhow::bail!("short ED2K found-sources payload");
    }
    let file_hash = Ed2kHash(payload[..16].try_into().unwrap());
    let count = usize::from(payload[16]);
    let mut cursor = &payload[17..];
    let mut results = Vec::with_capacity(count);
    for _ in 0..count {
        if cursor.len() < 6 {
            anyhow::bail!("short ED2K found-sources entry");
        }
        let client_id = u32::from_le_bytes(cursor[..4].try_into().unwrap());
        let ip = ipv4_from_client_id(client_id);
        let tcp_port = u16::from_le_bytes(cursor[4..6].try_into().unwrap());
        let low_id = is_low_id(client_id);
        cursor = &cursor[6..];
        let mut obfuscation_options = None;
        let mut user_hash = None;
        if obfuscated {
            if cursor.is_empty() {
                anyhow::bail!("short ED2K obfuscated source options");
            }
            let options = cursor[0];
            cursor = &cursor[1..];
            obfuscation_options = Some(options);
            if options & SOURCE_OBFUSCATION_USER_HASH_PRESENT != 0 {
                if cursor.len() < 16 {
                    anyhow::bail!("short ED2K obfuscated source user hash");
                }
                let mut hash = [0u8; 16];
                hash.copy_from_slice(&cursor[..16]);
                cursor = &cursor[16..];
                user_hash = Some(hash);
            }
        }
        results.push(Ed2kFoundSource {
            file_hash,
            ip,
            tcp_port,
            client_id,
            low_id,
            obfuscated,
            obfuscation_options,
            user_hash,
            source_server: None,
            buddy_id: None,
            buddy_endpoint: None,
            source_udp_port: None,
        });
    }

    Ok((results, cursor))
}

fn udp_chain_matches(payload: &[u8], opcode: u8) -> bool {
    payload.len() >= 2 && payload[0] == OP_EDONKEYPROT && payload[1] == opcode
}

#[cfg(test)]
mod tests {
    use super::super::tag_codec::{
        push_named_int_tag, push_named_string_tag, push_short_int_tag, push_short_string_tag,
    };
    use super::*;

    #[test]
    fn huge_search_count_does_not_over_allocate() {
        // A malicious server sends a 4-byte payload claiming 0xFFFFFFFF results.
        // Without the pre-allocation cap this would request ~378 GB via
        // `Vec::with_capacity` and abort the process. With the cap it must decode
        // to a clean error (the very first entry is short) and never abort.
        let payload = [0xFFu8, 0xFF, 0xFF, 0xFF];
        let result = decode_search_result_page(&payload);
        assert!(
            result.is_err(),
            "tiny payload with a bogus count must error, not panic/abort"
        );
    }

    #[test]
    fn legitimate_search_count_still_decodes() {
        // Header count=1 followed by one well-formed entry with a single
        // filename tag. The cap must not drop the legitimate result.
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u32.to_le_bytes()); // count
        payload.extend_from_slice(&[0u8; 16]); // file hash
        payload.extend_from_slice(&[0u8; 4]); // client id
        payload.extend_from_slice(&[0u8; 2]); // port
        payload.extend_from_slice(&1u32.to_le_bytes()); // tag count = 1
        push_short_string_tag(&mut payload, FT_FILENAME, "a.txt", Ed2kStringEncoding::Utf8); // one filename tag
        payload.push(0x00); // more-results marker

        let page = decode_search_result_page(&payload).expect("legitimate page decodes");
        assert_eq!(page.files.len(), 1);
        assert_eq!(page.files[0].file_name.as_deref(), Some("a.txt"));
    }

    #[test]
    fn search_result_overwide_optional_numbers_leave_the_page_and_other_fields_intact() {
        let mut payload = 2_u32.to_le_bytes().to_vec();
        for (hash, tag_count) in [(0x11, 6_u32), (0x22, 6_u32)] {
            payload.extend_from_slice(&[hash; 16]);
            payload.extend_from_slice(&[0; 6]);
            payload.extend_from_slice(&tag_count.to_le_bytes());
            push_short_string_tag(
                &mut payload,
                FT_FILENAME,
                "Sample.bin",
                Ed2kStringEncoding::Utf8,
            );
            let overwide = u64::from(u32::MAX) + 1;
            if hash == 0x11 {
                push_short_int_tag(&mut payload, FT_FILESIZE, 17);
                push_short_int_tag(&mut payload, FT_FILESIZE_HI, overwide);
                push_short_int_tag(&mut payload, FT_SOURCES, overwide);
                push_short_int_tag(&mut payload, FT_COMPLETE_SOURCES, overwide);
                push_short_int_tag(&mut payload, FT_MEDIA_LENGTH, overwide);
            } else {
                push_short_int_tag(&mut payload, FT_FILESIZE, u64::MAX);
                push_short_int_tag(&mut payload, FT_SOURCES, 0);
                push_short_int_tag(&mut payload, FT_COMPLETE_SOURCES, u64::from(u32::MAX));
                push_named_int_tag(&mut payload, "bitrate", overwide);
                push_short_int_tag(&mut payload, FT_FILERATING, 0);
            }
        }
        payload.push(1);
        let page = decode_search_result_page(&payload).unwrap();
        assert!(page.more_results_available);
        assert_eq!(page.files.len(), 2);
        let [first, second] = page.files.as_slice() else {
            unreachable!()
        };
        assert_eq!(first.file_name.as_deref(), Some("Sample.bin"));
        assert_eq!(first.file_size, None);
        assert_eq!(first.source_count, None);
        assert_eq!(first.complete_source_count, None);
        assert_eq!(first.media_length_seconds, None);
        assert_eq!(first.rating, None);
        assert_eq!(second.file_size, Some(u64::MAX));
        assert_eq!(second.source_count, Some(0));
        assert_eq!(second.complete_source_count, Some(u32::MAX));
        assert_eq!(second.media_bitrate_kbps, None);
        assert_eq!(second.rating, Some(0));
    }

    #[test]
    fn search_result_accepts_complete_split_size_and_rejects_high_without_low() {
        use super::super::tag_codec::push_short_u32_tag;

        let mut entry = vec![0; 22];
        entry.extend_from_slice(&1_u32.to_le_bytes());
        push_short_u32_tag(&mut entry, FT_FILESIZE_HI, 2);
        assert_eq!(
            decode_search_result_entry(&entry).unwrap().0.file_size,
            None
        );

        entry[22] = 2;
        push_short_u32_tag(&mut entry, FT_FILESIZE, 7);
        assert_eq!(
            decode_search_result_entry(&entry).unwrap().0.file_size,
            Some((2_u64 << 32) | 7)
        );
    }

    #[test]
    fn tcp_and_udp_preserve_exactly_four_gib_with_high_word_first() {
        use super::super::tag_codec::{push_string_tag, push_u32_tag};

        // aMule #3103: a zero low word is present and must not erase the high word.
        for compact in [false, true] {
            let mut entry = vec![0x11; 16];
            entry.extend_from_slice(&[0; 6]);
            entry.extend_from_slice(&3u32.to_le_bytes());
            let encoding = Ed2kStringEncoding::Utf8;
            if compact {
                push_short_string_tag(&mut entry, FT_FILENAME, "Sample.iso", encoding);
                push_short_int_tag(&mut entry, FT_FILESIZE_HI, 1);
                push_short_int_tag(&mut entry, FT_FILESIZE, 0);
            } else {
                push_string_tag(&mut entry, FT_FILENAME, "Sample.iso", encoding);
                push_u32_tag(&mut entry, FT_FILESIZE_HI, 1);
                push_u32_tag(&mut entry, FT_FILESIZE, 0);
            }
            let mut tcp = 1u32.to_le_bytes().to_vec();
            tcp.extend_from_slice(&entry);
            let page = decode_search_result_page(&tcp).unwrap();
            let udp = decode_udp_search_result_pages(&entry).unwrap();
            assert_eq!(page.files.len(), 1);
            assert_eq!(page.files[0].file_size, Some(1u64 << 32));
            assert_eq!(udp.len(), 1);
            assert_eq!(page.files, udp[0].files);
        }
    }

    fn udp_found_source_set(hash_byte: u8, client_id: u32, tcp_port: u16) -> Vec<u8> {
        let mut payload = vec![hash_byte; 16];
        payload.push(1);
        payload.extend_from_slice(&client_id.to_le_bytes());
        payload.extend_from_slice(&tcp_port.to_le_bytes());
        payload
    }

    #[test]
    fn udp_found_sources_requires_lugdunum_chain_marker() {
        let first = udp_found_source_set(0x11, 0x0102_0304, 4662);
        let second = udp_found_source_set(0x22, 0x0506_0708, 4663);

        let mut marked = first.clone();
        marked.extend_from_slice(&[OP_EDONKEYPROT, OP_GLOBFOUNDSOURCES]);
        marked.extend_from_slice(&second);
        let sets = decode_udp_found_source_sets(&marked).expect("marked chain decodes");
        assert_eq!(sets.len(), 2);
        assert_eq!(sets[0].file_hash, Ed2kHash([0x11; 16]));
        assert_eq!(sets[0].sources[0].file_hash, Ed2kHash([0x11; 16]));
        assert_eq!(sets[1].file_hash, Ed2kHash([0x22; 16]));
        assert_eq!(sets[1].sources[0].file_hash, Ed2kHash([0x22; 16]));

        let mut unmarked = first;
        unmarked.extend_from_slice(&second);
        let sets = decode_udp_found_source_sets(&unmarked).expect("valid prefix decodes");
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].file_hash, Ed2kHash([0x11; 16]));
    }

    #[test]
    fn udp_found_sources_retains_prefix_before_malformed_marked_tail() {
        let mut payload = udp_found_source_set(0x33, 0x0102_0304, 4662);
        payload.extend_from_slice(&[OP_EDONKEYPROT, OP_GLOBFOUNDSOURCES]);
        payload.extend_from_slice(&[0x44; 8]);

        let sets = decode_udp_found_source_sets(&payload).expect("valid prefix survives");
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].file_hash, Ed2kHash([0x33; 16]));
    }

    #[test]
    fn udp_found_sources_preserves_zero_count_file_identity() {
        let mut payload = vec![0x55; 16];
        payload.push(0);

        let sets = decode_udp_found_source_sets(&payload).expect("zero-source reply decodes");

        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].file_hash, Ed2kHash([0x55; 16]));
        assert!(sets[0].sources.is_empty());
    }

    #[test]
    fn tcp_and_udp_file_type_tags_leave_numeric_or_missing_results_to_filename_inference() {
        use super::super::tag_codec::{push_short_u8_tag, push_string_tag};
        for (name, id, text) in [
            ("Sample.xlsx", Some(5), None),
            ("Sample.xlsx", None, None),
            ("Sample.xlsx", None, Some("Doc")),
            ("Sample.xlsx", None, Some("Audio")),
            ("Sample.m4b", Some(1), None),
            ("Sample.m4b", None, None),
            ("Sample.m4b", None, Some("Video")),
            ("Sample.msi", Some(4), None),
            ("Sample.msi", None, None),
            ("Sample.msi", None, Some("Pro")),
            ("Sample.xpi", Some(4), None),
            ("Sample.xpi", None, None),
            ("Sample.xpi", None, Some("Pro")),
            ("Sample.xpi", None, Some("Doc")),
            ("Sample.zip", Some(6), None),
            ("Sample.iso", Some(7), None),
            ("Sample.emulecollection", Some(8), None),
            ("Sample", None, None),
            ("Sample.payload", Some(8), None),
            ("Sample.raw", Some(3), None),
            ("Sample.run", Some(4), None),
            ("Sample.unrecognized", Some(255), None),
        ] {
            let mut entry = vec![0x11; 16];
            entry.extend_from_slice(&[0; 6]);
            let tags = 2u32 + u32::from(id.is_some() || text.is_some());
            entry.extend_from_slice(&tags.to_le_bytes());
            push_short_string_tag(&mut entry, FT_FILENAME, name, Ed2kStringEncoding::Utf8);
            push_short_int_tag(&mut entry, FT_FILESIZE, 4096);
            if let Some(value) = id {
                push_short_u8_tag(&mut entry, FT_FILETYPE, value);
            }
            if let Some(value) = text {
                push_string_tag(&mut entry, FT_FILETYPE, value, Ed2kStringEncoding::Utf8);
            }
            let mut tcp = 1u32.to_le_bytes().to_vec();
            tcp.extend_from_slice(&entry);
            let page = decode_search_result_page(&tcp).unwrap();
            let udp = decode_udp_search_result_pages(&entry).unwrap();
            assert_eq!(udp.len(), 1);
            assert_eq!(page.files.len(), 1);
            assert_eq!(page.files, udp[0].files);
            assert_eq!(page.files[0].file_name.as_deref(), Some(name));
            assert_eq!(page.files[0].file_type.as_deref(), text);
        }
    }

    #[test]
    fn packed_ratings_match_on_tcp_and_udp_with_classic_and_compact_tags() {
        use super::super::tag_codec::push_u32_tag;

        // ed2k-server #81 (7968016e). The high byte measures participation.
        // Only the low byte contributes to the displayed whole-star rating.
        for (packed, stars) in [(0x42E5, 4), (0x64FF, 5), (0x1933, 1)] {
            for compact in [false, true] {
                let mut entry = vec![0x11; 16];
                entry.extend_from_slice(&[0; 6]);
                entry.extend_from_slice(&1u32.to_le_bytes());
                if compact {
                    push_short_int_tag(&mut entry, FT_FILERATING, u64::from(packed));
                } else {
                    push_u32_tag(&mut entry, FT_FILERATING, packed);
                }
                let mut tcp = 1u32.to_le_bytes().to_vec();
                tcp.extend_from_slice(&entry);
                let page = decode_search_result_page(&tcp).unwrap();
                let udp = decode_udp_search_result_pages(&entry).unwrap();
                assert_eq!(page.files[0].rating, Some(stars));
                assert_eq!(udp.len(), 1);
                assert_eq!(page.files, udp[0].files);
            }
        }
    }

    #[test]
    fn udp_search_result_decodes_single_entry_without_count_prefix() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&[0x11; 16]); // file hash
        payload.extend_from_slice(&[0u8; 4]); // client id
        payload.extend_from_slice(&[0u8; 2]); // port
        payload.extend_from_slice(&2u32.to_le_bytes()); // tag count
        push_short_string_tag(
            &mut payload,
            FT_FILENAME,
            "Sample Payload.bin",
            Ed2kStringEncoding::Utf8,
        );
        super::super::tag_codec::push_u32_tag(&mut payload, FT_FILESIZE, 12345);

        let pages = decode_udp_search_result_pages(&payload).expect("UDP result decodes");

        assert_eq!(pages.len(), 1);
        assert_eq!(pages[0].files.len(), 1);
        assert_eq!(
            pages[0].files[0].file_name.as_deref(),
            Some("Sample Payload.bin")
        );
        assert_eq!(pages[0].files[0].file_size, Some(12345));
    }

    #[test]
    fn udp_search_result_decodes_only_explicitly_chained_entries() {
        fn entry(hash_byte: u8) -> Vec<u8> {
            let mut payload = Vec::new();
            payload.extend_from_slice(&[hash_byte; 16]);
            payload.extend_from_slice(&[0u8; 4]);
            payload.extend_from_slice(&[0u8; 2]);
            payload.extend_from_slice(&0u32.to_le_bytes());
            payload
        }

        let first = entry(0x11);
        let second = entry(0x22);
        let mut unmarked = first.clone();
        unmarked.extend_from_slice(&second);
        let pages = decode_udp_search_result_pages(&unmarked).expect("valid prefix decodes");
        assert_eq!(pages[0].files.len(), 1);
        assert_eq!(pages[0].files[0].file_hash, Ed2kHash([0x11; 16]));

        let mut chained = first;
        chained.extend_from_slice(&[OP_EDONKEYPROT, OP_GLOBSEARCHRES]);
        chained.extend_from_slice(&second);
        let pages = decode_udp_search_result_pages(&chained).expect("chained entries decode");
        assert_eq!(pages[0].files.len(), 2);
        assert_eq!(pages[0].files[1].file_hash, Ed2kHash([0x22; 16]));
    }

    #[test]
    fn udp_search_result_preserves_valid_prefix_before_bad_tail() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&[0x33; 16]);
        payload.extend_from_slice(&[0u8; 4]);
        payload.extend_from_slice(&[0u8; 2]);
        payload.extend_from_slice(&0u32.to_le_bytes());
        payload.extend_from_slice(&[OP_EDONKEYPROT, OP_GLOBSEARCHRES, 0xFF]);

        let pages = decode_udp_search_result_pages(&payload).expect("valid prefix survives");

        assert_eq!(pages[0].files.len(), 1);
        assert_eq!(pages[0].files[0].file_hash, Ed2kHash([0x33; 16]));
    }

    #[test]
    fn search_result_decodes_stock_media_tags() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.extend_from_slice(&[0x22; 16]);
        payload.extend_from_slice(&[0u8; 4]);
        payload.extend_from_slice(&[0u8; 2]);
        payload.extend_from_slice(&7u32.to_le_bytes());
        push_short_string_tag(
            &mut payload,
            FT_FILENAME,
            "Example.mp3",
            Ed2kStringEncoding::Utf8,
        );
        push_short_string_tag(
            &mut payload,
            FT_MEDIA_ARTIST,
            "Example Artist",
            Ed2kStringEncoding::Utf8,
        );
        push_short_string_tag(
            &mut payload,
            FT_MEDIA_ALBUM,
            "Example Album",
            Ed2kStringEncoding::Utf8,
        );
        push_short_string_tag(
            &mut payload,
            FT_MEDIA_TITLE,
            "Example Title",
            Ed2kStringEncoding::Utf8,
        );
        push_short_int_tag(&mut payload, FT_MEDIA_LENGTH, 321);
        push_short_int_tag(&mut payload, FT_MEDIA_BITRATE, 192);
        push_short_string_tag(
            &mut payload,
            FT_MEDIA_CODEC,
            "MP3",
            Ed2kStringEncoding::Utf8,
        );
        payload.push(0x00);

        let page = decode_search_result_page(&payload).expect("media result decodes");
        let file = &page.files[0];
        assert_eq!(file.media_artist.as_deref(), Some("Example Artist"));
        assert_eq!(file.media_album.as_deref(), Some("Example Album"));
        assert_eq!(file.media_title.as_deref(), Some("Example Title"));
        assert_eq!(file.media_length_seconds, Some(321));
        assert_eq!(file.media_bitrate_kbps, Some(192));
        assert_eq!(file.media_codec.as_deref(), Some("MP3"));
    }

    #[test]
    fn legacy_media_length_text_parses_stock_clock_formats() {
        assert_eq!(parse_media_length("321"), Some(321));
        assert_eq!(parse_media_length("05:21"), Some(321));
        assert_eq!(parse_media_length("01:05:21"), Some(3_921));
        assert_eq!(parse_media_length("05:99"), None);
        assert_eq!(parse_media_length("not-a-duration"), None);
    }

    #[test]
    fn search_result_decodes_legacy_named_media_tags() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.extend_from_slice(&[0x33; 16]);
        payload.extend_from_slice(&[0u8; 4]);
        payload.extend_from_slice(&[0u8; 2]);
        payload.extend_from_slice(&7u32.to_le_bytes());
        push_short_string_tag(
            &mut payload,
            FT_FILENAME,
            "Legacy.mp3",
            Ed2kStringEncoding::Utf8,
        );
        push_named_string_tag(
            &mut payload,
            "artist",
            "Example Artist",
            Ed2kStringEncoding::Utf8,
            true,
        );
        push_named_string_tag(
            &mut payload,
            "album",
            "Example Album",
            Ed2kStringEncoding::Utf8,
            true,
        );
        push_named_string_tag(
            &mut payload,
            "title",
            "Example Title",
            Ed2kStringEncoding::Utf8,
            true,
        );
        push_named_string_tag(
            &mut payload,
            "length",
            "05:21",
            Ed2kStringEncoding::Utf8,
            true,
        );
        push_named_int_tag(&mut payload, "bitrate", 192);
        push_named_string_tag(&mut payload, "codec", "MP3", Ed2kStringEncoding::Utf8, true);
        payload.push(0x00);

        let page = decode_search_result_page(&payload).expect("legacy media result decodes");
        let file = &page.files[0];
        assert_eq!(file.media_artist.as_deref(), Some("Example Artist"));
        assert_eq!(file.media_album.as_deref(), Some("Example Album"));
        assert_eq!(file.media_title.as_deref(), Some("Example Title"));
        assert_eq!(file.media_length_seconds, Some(321));
        assert_eq!(file.media_bitrate_kbps, Some(192));
        assert_eq!(file.media_codec.as_deref(), Some("MP3"));
    }
}
