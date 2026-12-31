pub(crate) use emulebb_ed2k::Ed2kFileType;

/// Resolve a received result to the internal family used by eMule's result
/// list. A broad `Pro` tag is refined from the filename. A specific tag remains
/// authoritative. If no recognized tag exists, the filename is the fallback.
pub(crate) fn ed2k_result_file_type(claimed: &str, name: &str) -> Option<Ed2kFileType> {
    let claimed = Ed2kFileType::from_public_token(claimed);
    match claimed {
        Some(Ed2kFileType::Program) | None => Ed2kFileType::from_file_name(name).or(claimed),
        specific => specific,
    }
}

pub(crate) fn ed2k_file_type_search_term(name: &str) -> Option<&'static str> {
    Ed2kFileType::kad_publish_term(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_uses_the_filename_while_specific_result_tags_take_precedence() {
        for (name, expected) in [
            ("Sample.XLSX", Ed2kFileType::Document),
            ("Sample.heic", Ed2kFileType::Image),
            ("letter.odt", Ed2kFileType::Document),
            ("slides.pptx", Ed2kFileType::Document),
            ("recording.wv", Ed2kFileType::Audio),
            ("camera.cr2", Ed2kFileType::Image),
            ("capture.hevc", Ed2kFileType::Video),
            ("install.msix", Ed2kFileType::Program),
            ("archive.zst", Ed2kFileType::Archive),
            ("disc.cdi", Ed2kFileType::CdImage),
        ] {
            assert_eq!(ed2k_result_file_type("", name), Some(expected));
            assert_eq!(ed2k_result_file_type("Pro", name), Some(expected));
            assert_eq!(
                ed2k_file_type_search_term(name),
                Some(expected.search_term()),
                "{name}"
            );
        }
        assert_eq!(
            ed2k_result_file_type("Audio", "Sample.xlsx"),
            Some(Ed2kFileType::Audio)
        );
        assert_eq!(ed2k_result_file_type("255", "Sample.unrecognized"), None);
    }

    #[test]
    fn audiobooks_and_installers_publish_stock_search_terms() {
        let names = ["book.m4b", "setup.msi", "plugin.xpi"];
        for tag in ["", "Pro"] {
            assert_eq!(
                names.map(|name| ed2k_result_file_type(tag, name)),
                [
                    Some(Ed2kFileType::Audio),
                    Some(Ed2kFileType::Program),
                    Some(Ed2kFileType::Program),
                ]
            );
        }
        assert_eq!(
            names.map(ed2k_file_type_search_term),
            [Some("Audio"), Some("Pro"), Some("Pro")]
        );
    }

    #[test]
    fn stock_broad_program_tag_is_refined_from_the_filename() {
        assert_eq!(
            ed2k_result_file_type("Pro", "release.7z"),
            Some(Ed2kFileType::Archive)
        );
        assert_eq!(
            ed2k_result_file_type("Pro", "release.iso"),
            Some(Ed2kFileType::CdImage)
        );
        assert_eq!(
            ed2k_result_file_type("Pro", "setup.exe"),
            Some(Ed2kFileType::Program)
        );
        assert_eq!(
            ed2k_result_file_type("Pro", "unclassified.payload"),
            Some(Ed2kFileType::Program)
        );
    }

    #[test]
    fn representative_stock_extensions_keep_their_exact_families() {
        for (name, expected) in [
            ("track.ac3", Ed2kFileType::Audio),
            ("movie.rmvb", Ed2kFileType::Video),
            ("scan.psd", Ed2kFileType::Image),
            ("bundle.cbz", Ed2kFileType::Archive),
            ("script.vbs", Ed2kFileType::Program),
            ("disc.nrg", Ed2kFileType::CdImage),
            ("manual.html", Ed2kFileType::Document),
            ("set.emulecollection", Ed2kFileType::EmuleCollection),
        ] {
            assert_eq!(Ed2kFileType::from_file_name(name), Some(expected), "{name}");
        }
    }

    #[test]
    fn broad_wire_terms_do_not_erase_internal_families() {
        assert_eq!(Ed2kFileType::Archive.search_term(), "Pro");
        assert_eq!(Ed2kFileType::Archive.internal_name(), "Arc");
        assert_eq!(Ed2kFileType::CdImage.search_term(), "Pro");
        assert_eq!(Ed2kFileType::CdImage.internal_name(), "Iso");
    }
}
