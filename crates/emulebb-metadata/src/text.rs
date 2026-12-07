use std::borrow::Cow;

use unicode_normalization::{UnicodeNormalization, is_nfc};

/// Canonical Unicode comparison for stock profile filenames.
pub fn canonical_profile_filename(value: &str) -> Cow<'_, str> {
    if is_nfc(value) {
        Cow::Borrowed(value)
    } else {
        Cow::Owned(value.nfc().collect())
    }
}

pub fn normalize_search_text(value: &str) -> String {
    value
        .nfkc()
        .flat_map(char::to_lowercase)
        .map(|ch| if ch.is_alphanumeric() { ch } else { ' ' })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Normalize the same words as `normalize_search_text`, enforcing a byte limit
/// after Unicode expansion without retaining an intermediate string.
pub(crate) fn normalize_bounded_search_text(
    value: impl Iterator<Item = char>,
    max_bytes: usize,
) -> Option<String> {
    let mut text = String::new();
    let mut space = false;
    for ch in value.nfkc().flat_map(char::to_lowercase) {
        if !ch.is_alphanumeric() {
            space = !text.is_empty();
            continue;
        }
        if ch.len_utf8() + usize::from(space) > max_bytes - text.len() {
            return None;
        }
        if space {
            text.push(' ');
            space = false;
        }
        text.push(ch);
    }
    Some(text)
}

pub(crate) fn normalize_path_key(value: &str) -> String {
    let normalized = value.nfkc().collect::<String>();
    if cfg!(windows) {
        normalized
            .chars()
            .flat_map(char::to_lowercase)
            .collect::<String>()
    } else {
        normalized
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_search_normalization_matches_unlimited_output() {
        for source in [
            "Ｃafé • ㍻ — ŁÓDŹ 中文",
            "  Cafe\u{301}... I\u{307}\u{301}\tnaïve  ",
            "?! / 🗃 — …",
            "",
        ] {
            let expected = normalize_search_text(source);
            let bounded = normalize_bounded_search_text(source.chars(), expected.len());
            assert_eq!(bounded.as_deref(), Some(expected.as_str()), "{source:?}");
        }
    }
}
