//! Stock eMule 0.72a file families and their eD2K wire representations.

use crate::ed2k_file_extension;

/// eMule's internal file families. Archive and CD-image are intentionally
/// distinct here even though both are published and searched as `Pro` on the
/// wire. Stock eMule refines that broad wire family from the filename before
/// presenting or filtering results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ed2kFileType {
    Audio,
    Video,
    Image,
    Archive,
    Program,
    CdImage,
    Document,
    EmuleCollection,
}

impl Ed2kFileType {
    /// Accept internal family names, public query tokens and string type tags.
    pub fn from_public_token(token: &str) -> Option<Self> {
        match token.trim().to_ascii_lowercase().as_str() {
            "audio" => Some(Self::Audio),
            "video" => Some(Self::Video),
            "image" => Some(Self::Image),
            "arc" | "archive" => Some(Self::Archive),
            "pro" | "program" => Some(Self::Program),
            "iso" => Some(Self::CdImage),
            "doc" | "document" => Some(Self::Document),
            "emulecollection" => Some(Self::EmuleCollection),
            _ => None,
        }
    }

    /// Name used to distinguish local result filters.
    pub const fn internal_name(self) -> &'static str {
        match self {
            Self::Audio => "Audio",
            Self::Video => "Video",
            Self::Image => "Image",
            Self::Archive => "Arc",
            Self::Program => "Pro",
            Self::CdImage => "Iso",
            Self::Document => "Doc",
            Self::EmuleCollection => "EmuleCollection",
        }
    }

    /// Broad text term used in searches, peer browse replies and server offers.
    pub const fn search_term(self) -> &'static str {
        match self {
            Self::Archive | Self::Program | Self::CdImage => "Pro",
            other => other.internal_name(),
        }
    }

    /// Stock GetED2KFileTypeSearchID for negotiated OFFERFILES only.
    /// Collections still use their string term. Server reply IDs are independent.
    pub(crate) const fn offer_id(self) -> Option<u8> {
        match self {
            Self::Audio => Some(1),
            Self::Video => Some(2),
            Self::Image => Some(3),
            Self::Archive | Self::Program | Self::CdImage => Some(4),
            Self::Document => Some(5),
            Self::EmuleCollection => None,
        }
    }

    /// Classify the final extension of a result or the actual name being offered.
    pub fn from_file_name(name: &str) -> Option<Self> {
        let extension = ed2k_file_extension(name)?.to_ascii_lowercase();
        match extension.as_str() {
            "669" | "aa" | "aax" | "amf" | "ams" | "caf" | "dbm" | "dff" | "dsf" | "kar"
            | "m3u" | "mol" | "mpp" | "nst" | "okt" | "ult" | "wow" | "wv" => Some(Self::Audio),
            "f4v" | "h264" | "h265" | "hevc" | "mps" | "mts" | "mxf" | "rv9" | "vivo" => {
                Some(Self::Video)
            }
            "apng" | "arw" | "avif" | "cr2" | "cr3" | "dcx" | "dng" | "heic" | "heif" | "j2k"
            | "jp2" | "jxl" | "nef" | "orf" | "pbk" | "raf" | "rw2" | "wbmp" | "xcf" | "xpm" => {
                Some(Self::Image)
            }
            "cb7" | "cba" | "cbt" | "lz" | "lz4" | "lzma" | "sea" | "tlz" | "txz" | "uc2"
            | "xz" | "zoo" | "zst" => Some(Self::Archive),
            "app" | "appimage" | "cpl" | "dll" | "flatpak" | "jar" | "msix" | "ps1" | "psd1"
            | "psm1" | "scr" | "sh" | "snap" | "sys" => Some(Self::Program),
            "b5t" | "b6t" | "cdi" | "daa" | "dmz" | "isz" | "mdx" | "nra" | "qcow2" | "uif"
            | "vcd" | "vdi" | "vhd" | "vhdx" | "vmdk" | "wim" => Some(Self::CdImage),
            "azw" | "azw3" | "csv" | "djvu" | "docm" | "dotx" | "fb2" | "ini" | "json" | "key"
            | "kfx" | "markdown" | "md" | "numbers" | "odp" | "ods" | "odt" | "otp" | "ots"
            | "ott" | "oxps" | "pages" | "potx" | "ppsx" | "pptm" | "pptx" | "srt" | "stc"
            | "sti" | "stw" | "sxc" | "sxi" | "sxw" | "tex" | "xlsm" | "xlsx" | "xlt" | "xltx"
            | "xps" | "yaml" | "yml" => Some(Self::Document),
            _ => shared_type_by_extension(&extension),
        }
    }

    /// Retain the narrower existing Kad publication and local keyword index.
    pub fn kad_publish_term(name: &str) -> Option<&'static str> {
        let extension = ed2k_file_extension(name)?.to_ascii_lowercase();
        if extension == "m4b" {
            return Some("Video");
        }
        shared_type_by_extension(&extension).map(Self::search_term)
    }
}

// Entries common to eD2K and the original Kad publication set.
fn shared_type_by_extension(extension: &str) -> Option<Ed2kFileType> {
    match extension {
        "aac" | "ac3" | "aif" | "aifc" | "aiff" | "amr" | "ape" | "au" | "aud" | "audio"
        | "cda" | "dmf" | "dsm" | "dts" | "far" | "flac" | "it" | "m1a" | "m2a" | "m4a" | "m4b"
        | "mdl" | "med" | "mid" | "midi" | "mka" | "mod" | "mp1" | "mp2" | "mp3" | "mpa"
        | "mpc" | "mtm" | "oga" | "ogg" | "opus" | "psm" | "ptm" | "ra" | "rmi" | "s3m" | "snd"
        | "stm" | "umx" | "wav" | "weba" | "wma" | "xm" => Some(Ed2kFileType::Audio),
        "3g2" | "3gp" | "3gp2" | "3gpp" | "amv" | "asf" | "avi" | "bik" | "divx" | "dvr-ms"
        | "flc" | "fli" | "flic" | "flv" | "hdmov" | "ifo" | "m1v" | "m2t" | "m2ts" | "m2v"
        | "m4v" | "mkv" | "mov" | "movie" | "mp1v" | "mp2v" | "mp4" | "mpe" | "mpeg" | "mpg"
        | "mpv" | "mpv1" | "mpv2" | "ogm" | "ogv" | "pva" | "qt" | "ram" | "ratdvd" | "rm"
        | "rmm" | "rmvb" | "rv" | "smil" | "smk" | "swf" | "tp" | "ts" | "vid" | "video"
        | "vob" | "vp6" | "webm" | "wm" | "wmv" | "xvid" => Some(Ed2kFileType::Video),
        "bmp" | "emf" | "gif" | "ico" | "jfif" | "jpe" | "jpeg" | "jpg" | "pct" | "pcx" | "pic"
        | "pict" | "png" | "psd" | "psp" | "svg" | "tga" | "tif" | "tiff" | "webp" | "wmf"
        | "wmp" | "xif" => Some(Ed2kFileType::Image),
        "7z" | "ace" | "alz" | "arc" | "arj" | "bz2" | "cab" | "cbr" | "cbz" | "gz" | "hqx"
        | "lha" | "lzh" | "pak" | "par" | "par2" | "rar" | "sit" | "sitx" | "tar" | "tbz2"
        | "tgz" | "z" | "zip" => Some(Ed2kFileType::Archive),
        "apk" | "appx" | "bat" | "cmd" | "com" | "deb" | "exe" | "hta" | "js" | "jse" | "msc"
        | "msi" | "rpm" | "vbe" | "vbs" | "wsf" | "wsh" | "xpi" => Some(Ed2kFileType::Program),
        "bin" | "bwa" | "bwi" | "bws" | "bwt" | "ccd" | "cue" | "dmg" | "img" | "iso" | "mdf"
        | "mds" | "nrg" | "sub" | "toast" => Some(Ed2kFileType::CdImage),
        "chm" | "css" | "diz" | "doc" | "docx" | "dot" | "epub" | "hlp" | "htm" | "html"
        | "mobi" | "nfo" | "pdf" | "pps" | "ppt" | "ps" | "rtf" | "text" | "txt" | "wri"
        | "xls" | "xml" => Some(Ed2kFileType::Document),
        "emulecollection" => Some(Ed2kFileType::EmuleCollection),
        _ => None,
    }
}
