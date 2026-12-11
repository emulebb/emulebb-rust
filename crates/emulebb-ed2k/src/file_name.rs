use encoding_rs::WINDOWS_1252;
use unicode_normalization::UnicodeNormalization;

const MAX_FILE_NAME_BYTES: usize = 4096;
const MAX_MOJIBAKE_REPAIR_PASSES: usize = 3;

fn ed2k_file_leaf(name: &str) -> &str {
    name.rsplit_once(['/', '\\']).map_or(name, |(_, leaf)| leaf)
}

/// The final extension of a network filename, using both path separators.
pub fn ed2k_file_extension(name: &str) -> Option<&str> {
    let leaf = ed2k_file_leaf(name);
    let (stem, extension) = leaf.rsplit_once('.')?;
    (!stem.is_empty() && !extension.is_empty()).then_some(extension)
}

/// Match a single extension or a compound suffix such as `tar.gz`.
pub fn ed2k_file_matches_extension(name: &str, extension: &str) -> bool {
    if extension.is_empty() {
        return false;
    }
    let leaf = ed2k_file_leaf(name);
    let Some((stem, suffix)) = leaf
        .len()
        .checked_sub(extension.len())
        .and_then(|offset| leaf.split_at_checked(offset))
    else {
        return false;
    };
    stem.strip_suffix('.').is_some_and(|stem| !stem.is_empty())
        && suffix.eq_ignore_ascii_case(extension)
}

/// Repair the bounded legacy encodings commonly observed in ED2K file names.
///
/// The order is intentional and shared by every network intake path: HTML
/// entities, percent-encoded UTF-8, Windows-1252/UTF-8 mojibake, then Unicode
/// NFC. Unknown entities and invalid encodings are preserved verbatim.
pub fn normalize_ed2k_file_name(raw: &str) -> String {
    let bounded = bounded_utf8(raw.trim(), MAX_FILE_NAME_BYTES);
    let html_decoded = decode_html_entities(&decode_html_entities(bounded));
    let percent_decoded = decode_percent_utf8(&html_decoded);
    let repaired = repair_windows_1252_mojibake(percent_decoded);
    repaired.nfc().collect()
}

fn bounded_utf8(value: &str, max_bytes: usize) -> &str {
    if value.len() <= max_bytes {
        return value;
    }
    let mut end = max_bytes;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}

fn decode_html_entities(value: &str) -> String {
    let mut output = String::with_capacity(value.len());
    let mut remaining = value;
    while let Some(entity_start) = remaining.find('&') {
        output.push_str(&remaining[..entity_start]);
        remaining = &remaining[entity_start..];
        let Some(entity_end) = remaining.bytes().take(17).position(|byte| byte == b';') else {
            output.push('&');
            remaining = &remaining[1..];
            continue;
        };
        let entity = &remaining[1..entity_end];
        if let Some(decoded) = decode_html_entity(entity) {
            output.push(decoded);
            remaining = &remaining[entity_end + 1..];
        } else {
            output.push('&');
            remaining = &remaining[1..];
        }
    }
    output.push_str(remaining);
    output
}

fn decode_html_entity(entity: &str) -> Option<char> {
    let character = match entity {
        "amp" => Some('&'),
        "apos" => Some('\''),
        "gt" => Some('>'),
        "lt" => Some('<'),
        "nbsp" => Some('\u{00a0}'),
        "quot" => Some('"'),
        "agrave" => Some('à'),
        "eacute" => Some('é'),
        "Eacute" => Some('É'),
        "egrave" => Some('è'),
        "igrave" => Some('ì'),
        "ograve" => Some('ò'),
        "ugrave" => Some('ù'),
        "ntilde" => Some('ñ'),
        "ndash" => Some('–'),
        "mdash" => Some('—'),
        "lsquo" => Some('‘'),
        "rsquo" => Some('’'),
        "ldquo" => Some('“'),
        "rdquo" => Some('”'),
        "hellip" => Some('…'),
        _ => entity
            .strip_prefix("#x")
            .or_else(|| entity.strip_prefix("#X"))
            .and_then(|digits| u32::from_str_radix(digits, 16).ok())
            .or_else(|| {
                entity
                    .strip_prefix('#')
                    .and_then(|digits| digits.parse::<u32>().ok())
            })
            .and_then(char::from_u32),
    }?;
    (!character.is_control()).then_some(character)
}

fn decode_percent_utf8(mut remaining: &str) -> String {
    let mut output = String::with_capacity(remaining.len());
    let mut bytes = Vec::new();
    while let Some(start) = remaining.find('%') {
        output.push_str(&remaining[..start]);
        remaining = &remaining[start..];
        bytes.clear();
        while let Some([b'%', high, low]) = remaining
            .as_bytes()
            .get(bytes.len() * 3..bytes.len() * 3 + 3)
        {
            let (Some(high), Some(low)) = (hex_nibble(*high), hex_nibble(*low)) else {
                break;
            };
            bytes.push((high << 4) | low);
        }
        if bytes.is_empty() {
            output.push('%');
            remaining = &remaining[1..];
            continue;
        }
        // WHY: a filename is not a URL. Match the MFC repair boundary by
        // keeping ASCII-only escapes literal and isolating malformed UTF-8.
        for chunk in bytes.utf8_chunks() {
            let valid = chunk.valid();
            let (encoded, rest) = remaining.split_at(valid.len() * 3);
            if !valid.is_ascii() && !valid.chars().any(char::is_control) {
                output.push_str(valid);
            } else {
                output.push_str(encoded);
            }
            let (invalid, rest) = rest.split_at(chunk.invalid().len() * 3);
            output.push_str(invalid);
            remaining = rest;
        }
    }
    output.push_str(remaining);
    output
}

fn hex_nibble(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn repair_windows_1252_mojibake(mut value: String) -> String {
    if value.is_ascii() {
        return value;
    }
    for _ in 0..MAX_MOJIBAKE_REPAIR_PASSES {
        let mut output = String::with_capacity(value.len());
        let mut remaining = value.as_str();
        while let Some(first) = remaining.chars().next() {
            if let Some((character, consumed)) = decode_mojibake_character(remaining, first) {
                output.push(character);
                remaining = &remaining[consumed..];
            } else {
                output.push(first);
                remaining = &remaining[first.len_utf8()..];
            }
        }
        if output == value {
            break;
        }
        value = output;
    }
    value
}

/// Decode exactly one apparent UTF-8 sequence, leaving its neighbors intact.
fn decode_mojibake_character(input: &str, first: char) -> Option<(char, usize)> {
    // Windows-1252 maps these lead bytes to the same Unicode code points.
    let width = match first {
        '\u{00c2}'..='\u{00df}' => 2,
        '\u{00e0}'..='\u{00ef}' => 3,
        '\u{00f0}'..='\u{00f4}' => 4,
        _ => return None,
    };
    let (character, end) =
        decode_legacy_utf8_sequence(input, first as u8, width).or_else(|| {
            // Legacy lowercasing can turn the two-byte lead 'Ã' into 'ã'.
            if first == 'ã' {
                decode_legacy_utf8_sequence(input, 0xc3, 2)
            } else {
                None
            }
        })?;
    // Strict UTF-8 plus the lead-derived width requires exactly one scalar.
    (!character.is_control() && character != char::REPLACEMENT_CHARACTER)
        .then_some((character, end))
}

fn decode_legacy_utf8_sequence(input: &str, lead: u8, width: usize) -> Option<(char, usize)> {
    let mut bytes = [0; 4];
    bytes[0] = lead;
    let mut chars = input.chars();
    let mut consumed = chars.next()?.len_utf8();
    for byte in &mut bytes[1..width] {
        let ch = chars.next()?;
        consumed += ch.len_utf8();
        *byte = if matches!(ch, '\u{0080}'..='\u{009f}') {
            ch as u8
        } else {
            let mut utf8 = [0; 4];
            let (encoded, _, had_errors) = WINDOWS_1252.encode(ch.encode_utf8(&mut utf8));
            if had_errors || encoded.len() != 1 || !(0x80..=0xbf).contains(&encoded[0]) {
                return None;
            }
            encoded[0]
        };
    }
    Some((
        std::str::from_utf8(&bytes[..width]).ok()?.chars().next()?,
        consumed,
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        WINDOWS_1252, ed2k_file_extension, ed2k_file_matches_extension, normalize_ed2k_file_name,
    };

    #[test]
    fn network_extensions_use_the_final_component_on_every_platform() {
        for (name, expected) in [
            (r"Folder.v1\Readme", None),
            ("Folder.v1/Readme", None),
            (r"Folder.v1\Archive.tar.GZ", Some("GZ")),
            (r"Folder.v1\Archive.", None),
            (r"Folder.v1\.profile", None),
            (".release.txt", Some("txt")),
        ] {
            assert_eq!(ed2k_file_extension(name), expected, "{name}");
        }
        let repaired = normalize_ed2k_file_name(r" Folder.v1\Readme ");
        assert_eq!(repaired, r"Folder.v1\Readme");
        assert_eq!(ed2k_file_extension(&repaired), None);
        assert!(ed2k_file_matches_extension(
            r"Folder.v1\Archive.tar.GZ",
            "tar.gz"
        ));
        assert!(ed2k_file_matches_extension(
            r"Folder.v1\Archive.tar.GZ",
            "gz"
        ));
        assert!(!ed2k_file_matches_extension(
            r"Folder.v1\.profile",
            "profile"
        ));
        assert!(!ed2k_file_matches_extension(&repaired, r"v1\Readme"));
    }

    #[test]
    fn repairs_entities_percent_encoding_mojibake_and_nfc() {
        assert_eq!(
            normalize_ed2k_file_name("  Caf&amp;e%CC%81%20%E2%80%93%20FranÃ§ais.mkv  "),
            "Caf&é – Français.mkv"
        );
        assert_eq!(normalize_ed2k_file_name("Cafe\u{301}.mkv"), "Café.mkv");
        assert_eq!(
            normalize_ed2k_file_name("Caf&eacute; &mdash; &#0; %00.bin"),
            "Café — &#0; %00.bin"
        );
    }

    #[test]
    fn preserves_unknown_or_invalid_encodings() {
        assert_eq!(
            normalize_ed2k_file_name("A&future;B%ZZ.bin"),
            "A&future;B%ZZ.bin"
        );
        assert_eq!(normalize_ed2k_file_name("中文-🚀.bin"), "中文-🚀.bin");
        assert_eq!(
            normalize_ed2k_file_name("Ãmalformed-é.bin"),
            "Ãmalformed-é.bin"
        );
        assert_eq!(
            normalize_ed2k_file_name("badÂ\u{0085}.bin"),
            "badÂ\u{0085}.bin"
        );
    }

    #[test]
    fn repairs_mixed_scripts_and_double_encoded_names() {
        let garbled = WINDOWS_1252.decode("中文🚀".as_bytes()).0;
        assert_eq!(
            normalize_ed2k_file_name(&format!("é-{garbled}-FranÃ§ais-中文.bin")),
            "é-中文🚀-Français-中文.bin"
        );
        assert_eq!(normalize_ed2k_file_name("FranÃƒÂ§ais.bin"), "Français.bin");
    }

    #[test]
    fn repairs_legacy_text_without_consuming_literal_or_invalid_escapes() {
        assert_eq!(
            normalize_ed2k_file_name("A & B &amp;#233; 100%25 %FF%C3%A9 %20.bin"),
            "A & B é 100%25 %FFé %20.bin"
        );
        assert_eq!(
            normalize_ed2k_file_name("cafã©-\u{00e6}\u{0096}\u{0087}-São.bin"),
            "café-文-São.bin"
        );
        assert_eq!(normalize_ed2k_file_name("ã©"), "é");
        let triple = (0..3).fold("é".to_owned(), |name, _| {
            WINDOWS_1252.decode(name.as_bytes()).0.into_owned()
        });
        assert_eq!(normalize_ed2k_file_name(&triple), "é");
    }
}
