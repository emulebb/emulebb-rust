//! Stock Kad filename words shared by publication and interactive search.

use crate::{KAD_KEYWORD_SEPARATORS, kad_lowercase};

/// Return the stock Kad keyword list, without a fallback for empty input.
pub fn kad_keyword_words(query: &str) -> Vec<String> {
    // Mirror `CSearchManager::GetWords` (SearchManager.cpp:260-287): split on the
    // `KAD_KEYWORD_SEPARATORS` separators only, keep tokens whose UTF-8 byte
    // length is >= 3 (the oracle's `KadGetKeywordBytes(sWord).GetLength() >= 3`
    // gate, measured before lower-casing), then lower-case them with the frozen
    // `KadTagStrMakeLower` table. All other
    // characters stay inside the word.
    //
    // De-duplicate keeping the LAST occurrence: for every surviving token the
    // oracle does `rlistWords.remove(sWord); rlistWords.push_back(sWord);`, so a
    // repeated word is moved to the end of the list (and the first word of the
    // list — the primary keyword hashed by `keyword_target`/GetWords `front()` —
    // becomes the first word that is not later repeated).
    let mut words: Vec<String> = Vec::new();
    for word in query
        .split(|character: char| KAD_KEYWORD_SEPARATORS.contains(character))
        .filter(|word| word.len() >= 3)
        .map(kad_lowercase)
    {
        words.retain(|existing| existing != &word);
        words.push(word);
    }
    // Trailing extension drop (SearchManager.cpp:284-286): when more than one
    // word survived and the query's final token is exactly 3 chars and 3 bytes
    // (a single-byte 3-char run, "in almost all cases a file's extension"), pop
    // it. The oracle keys the drop off `uChars`/`uBytes` of the last raw token
    // in the string, so a trailing separator (empty last token) never triggers
    // it. It runs AFTER the remove+push_back de-duplication, so the popped word
    // is the last word of the already-de-duplicated list (which is that surviving
    // final token).
    if words.len() > 1
        && let Some(last_token) = query
            .split(|character: char| KAD_KEYWORD_SEPARATORS.contains(character))
            .next_back()
        && last_token.len() == 3
        && last_token.chars().count() == 3
    {
        words.pop();
    }
    words
}

/// Return true only for a complete, eligible Kad word in the filename.
pub fn contains_kad_keyword(name: &str, keyword: &str) -> bool {
    matches_keyword(name, keyword, false)
}

/// Publication alone falls back to the complete folded name when it has no
/// eligible words. A search for a two-byte key must never match by fallback.
pub fn contains_publish_keyword(name: &str, keyword: &str) -> bool {
    matches_keyword(name, keyword, true)
}

// Ordinary ASCII names need no allocated strings on either hot path.
fn matches_keyword(name: &str, keyword: &str, allow_fallback: bool) -> bool {
    if !name.is_ascii()
        || !keyword.is_ascii()
        || keyword.bytes().any(|byte| byte.is_ascii_uppercase())
    {
        let words = kad_keyword_words(name);
        if words.is_empty() {
            return allow_fallback && kad_lowercase(name) == keyword;
        }
        return words.iter().any(|word| word == keyword);
    }
    let fields = name.split(|ch: char| KAD_KEYWORD_SEPARATORS.contains(ch));
    let last = fields.clone().next_back().unwrap_or_default();
    let mut matched = false;
    let mut other = false;
    for word in fields.filter(|word| word.len() >= 3) {
        if word.eq_ignore_ascii_case(keyword) {
            matched = true;
        } else {
            other = true;
        }
    }
    if !matched && !other {
        return allow_fallback && name.eq_ignore_ascii_case(keyword);
    }
    // Repeated words keep their last occurrence. Dropping a three-byte
    // extension removes every occurrence of that term only if another survives.
    matched && !(other && last.len() == 3 && last.eq_ignore_ascii_case(keyword))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_and_publication_follow_the_same_words_except_for_empty_lists() {
        for name in [
            "",
            "a",
            "HD",
            "TV HD",
            "a.+",
            "HD.MP3",
            "Rain.bin",
            "T.Rain+Rain.b",
            "Rain-Rain",
            "rain.bin.",
            "Rain BIN sample.bin",
            "bin.rain.bin",
            "BIN.bin",
            "竹.bin",
            "雨 竹",
            "Åäö",
        ] {
            let words = kad_keyword_words(name);
            let fallback = kad_lowercase(name);
            for key in [
                "",
                "a",
                "hd",
                "HD",
                "X",
                "bin",
                "Bin",
                "mp3",
                "rain",
                "rain+rain",
                "竹",
                "雨",
                fallback.as_str(),
            ] {
                let expected = words.iter().any(|word| word == key);
                assert_eq!(
                    contains_kad_keyword(name, key),
                    expected,
                    "{name:?} {key:?}"
                );
                assert_eq!(
                    contains_publish_keyword(name, key),
                    expected || (words.is_empty() && fallback == key),
                    "{name:?} {key:?}"
                );
            }
        }
    }
}
