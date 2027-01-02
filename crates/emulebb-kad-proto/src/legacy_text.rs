use encoding_rs::WINDOWS_1252;

/// Decode legacy eD2K and Kad text after the caller applies its UTF-8 rules.
/// Windows uses the active ANSI code page. Other hosts and failed Windows
/// conversions use Windows-1252.
#[must_use]
pub fn decode_legacy_text(bytes: &[u8]) -> String {
    #[cfg(windows)]
    if let Some(value) = decode_acp(bytes) {
        return value;
    }
    decode_windows_1252(bytes)
}

fn decode_windows_1252(bytes: &[u8]) -> String {
    // WHY: These are already legacy bytes. BOM detection would reinterpret
    // names starting with FF FE or FE FF as UTF-16 and discard the prefix.
    WINDOWS_1252
        .decode_without_bom_handling(bytes)
        .0
        .into_owned()
}

#[cfg(windows)]
fn decode_acp(bytes: &[u8]) -> Option<String> {
    use windows_sys::Win32::Globalization::{CP_ACP, MultiByteToWideChar};

    if bytes.is_empty() {
        return Some(String::new());
    }
    let source_len = i32::try_from(bytes.len()).ok()?;
    // SAFETY: the source slice is valid for `source_len` bytes and a null
    // destination with length zero requests the required UTF-16 capacity.
    let wide_len = unsafe {
        MultiByteToWideChar(
            CP_ACP,
            0,
            bytes.as_ptr(),
            source_len,
            std::ptr::null_mut(),
            0,
        )
    };
    if wide_len <= 0 {
        return None;
    }
    let wide_capacity = usize::try_from(wide_len).expect("positive UTF-16 length fits usize");
    let mut wide = vec![0u16; wide_capacity];
    // SAFETY: `wide` has exactly the positive capacity returned by the query
    // above and both buffers remain valid for the duration of the call.
    let converted = unsafe {
        MultiByteToWideChar(
            CP_ACP,
            0,
            bytes.as_ptr(),
            source_len,
            wide.as_mut_ptr(),
            wide_len,
        )
    };
    if converted <= 0 {
        return None;
    }
    let converted = usize::try_from(converted).expect("positive UTF-16 length fits usize");
    Some(String::from_utf16_lossy(&wide[..converted]))
}

#[cfg(test)]
mod tests {
    use super::decode_windows_1252;

    #[test]
    fn windows_1252_preserves_legacy_prefixes() {
        for (bytes, expected) in [
            (b"caf\xE9 \x80.txt".as_slice(), "café €.txt"),
            (b"\xFF\xFEAB", "ÿþAB"),
            (b"\xFE\xFFAB", "þÿAB"),
            (b"\xEF\xBB\xBFAB", "ï»¿AB"),
        ] {
            assert_eq!(decode_windows_1252(bytes), expected);
        }
    }
}
