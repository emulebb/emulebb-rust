use encoding_rs::WINDOWS_1252;
use unicode_normalization::UnicodeNormalization;

const MAX_FILE_NAME_BYTES: usize = 4096;
const MAX_MOJIBAKE_REPAIR_PASSES: usize = 2;

/// Repair the bounded legacy encodings commonly observed in ED2K file names.
///
/// The order is intentional and shared by every network intake path: HTML
/// entities, percent-encoded UTF-8, Windows-1252/UTF-8 mojibake, then Unicode
/// NFC. Unknown entities and invalid encodings are preserved verbatim.
pub fn normalize_ed2k_file_name(raw: &str) -> String {
    let bounded = bounded_utf8(raw.trim(), MAX_FILE_NAME_BYTES);
    let html_decoded = decode_html_entities(bounded);
    let percent_decoded = decode_percent_utf8(&html_decoded).unwrap_or(html_decoded);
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
        let Some(entity_end) = remaining.find(';').filter(|end| *end <= 16) else {
            output.push('&');
            remaining = &remaining[1..];
            continue;
        };
        let entity = &remaining[1..entity_end];
        if let Some(decoded) = decode_html_entity(entity) {
            output.push(decoded);
            remaining = &remaining[entity_end + 1..];
        } else {
            output.push_str(&remaining[..=entity_end]);
            remaining = &remaining[entity_end + 1..];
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

fn decode_percent_utf8(value: &str) -> Option<String> {
    if !value.as_bytes().contains(&b'%') {
        return None;
    }
    let input = value.as_bytes();
    let mut output = Vec::with_capacity(input.len());
    let mut index = 0;
    let mut decoded_any = false;
    while index < input.len() {
        if input[index] == b'%'
            && index + 2 < input.len()
            && let (Some(high), Some(low)) =
                (hex_nibble(input[index + 1]), hex_nibble(input[index + 2]))
        {
            output.push((high << 4) | low);
            index += 3;
            decoded_any = true;
        } else {
            output.push(input[index]);
            index += 1;
        }
    }
    decoded_any
        .then(|| String::from_utf8(output).ok())
        .flatten()
        .filter(|decoded| !decoded.chars().any(char::is_control))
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
    let end = input
        .char_indices()
        .nth(width)
        .map_or(input.len(), |(end, _)| end);
    let (bytes, _, had_errors) = WINDOWS_1252.encode(&input[..end]);
    if had_errors || bytes.len() != width {
        return None;
    }
    let character = std::str::from_utf8(&bytes).ok()?.chars().next()?;
    // Strict UTF-8 plus the lead-derived width requires exactly one scalar.
    (!character.is_control() && character != char::REPLACEMENT_CHARACTER)
        .then_some((character, end))
}

#[cfg(test)]
mod tests {
    use super::{WINDOWS_1252, normalize_ed2k_file_name};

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
}
