//! Stock eMule 0.72a file families and their eD2K and Kad wire representations.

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

    /// Classify the final extension of a received or shared filename.
    pub fn from_file_name(name: &str) -> Option<Self> {
        let extension = ed2k_file_extension(name)?.to_ascii_lowercase();
        match extension.as_str() {
            "669" | "aa" | "aac" | "aax" | "ac3" | "aif" | "aifc" | "aiff" | "amf" | "amr"
            | "ams" | "ape" | "au" | "aud" | "audio" | "caf" | "cda" | "dbm" | "dff" | "dmf"
            | "dsf" | "dsm" | "dts" | "far" | "flac" | "it" | "kar" | "m1a" | "m2a" | "m3u"
            | "m4a" | "m4b" | "mdl" | "med" | "mid" | "midi" | "mka" | "mod" | "mol" | "mp1"
            | "mp2" | "mp3" | "mpa" | "mpc" | "mpp" | "mtm" | "nst" | "oga" | "ogg" | "okt"
            | "opus" | "psm" | "ptm" | "ra" | "rmi" | "s3m" | "snd" | "stm" | "ult" | "umx"
            | "wav" | "weba" | "wma" | "wow" | "wv" | "xm" => Some(Self::Audio),
            "3g2" | "3gp" | "3gp2" | "3gpp" | "amv" | "asf" | "avi" | "bik" | "divx" | "dvr-ms"
            | "f4v" | "flc" | "fli" | "flic" | "flv" | "h264" | "h265" | "hdmov" | "hevc"
            | "ifo" | "m1v" | "m2t" | "m2ts" | "m2v" | "m4v" | "mkv" | "mov" | "movie" | "mp1v"
            | "mp2v" | "mp4" | "mpe" | "mpeg" | "mpg" | "mps" | "mpv" | "mpv1" | "mpv2" | "mts"
            | "mxf" | "ogm" | "ogv" | "pva" | "qt" | "ram" | "ratdvd" | "rm" | "rmm" | "rmvb"
            | "rv" | "rv9" | "smil" | "smk" | "swf" | "tp" | "ts" | "vid" | "video" | "vivo"
            | "vob" | "vp6" | "webm" | "wm" | "wmv" | "xvid" => Some(Self::Video),
            "apng" | "arw" | "avif" | "bmp" | "cr2" | "cr3" | "dcx" | "dng" | "emf" | "gif"
            | "heic" | "heif" | "ico" | "j2k" | "jfif" | "jp2" | "jpe" | "jpeg" | "jpg" | "jxl"
            | "nef" | "orf" | "pbk" | "pct" | "pcx" | "pic" | "pict" | "png" | "psd" | "psp"
            | "raf" | "rw2" | "svg" | "tga" | "tif" | "tiff" | "wbmp" | "webp" | "wmf" | "wmp"
            | "xcf" | "xif" | "xpm" => Some(Self::Image),
            "7z" | "ace" | "alz" | "arc" | "arj" | "bz2" | "cab" | "cb7" | "cba" | "cbr"
            | "cbt" | "cbz" | "gz" | "hqx" | "lha" | "lz" | "lz4" | "lzh" | "lzma" | "pak"
            | "par" | "par2" | "rar" | "sea" | "sit" | "sitx" | "tar" | "tbz2" | "tgz" | "tlz"
            | "txz" | "uc2" | "xz" | "z" | "zip" | "zoo" | "zst" => Some(Self::Archive),
            "apk" | "app" | "appimage" | "appx" | "bat" | "cmd" | "com" | "cpl" | "deb" | "dll"
            | "exe" | "flatpak" | "hta" | "jar" | "js" | "jse" | "msc" | "msi" | "msix" | "ps1"
            | "psd1" | "psm1" | "rpm" | "scr" | "sh" | "snap" | "sys" | "vbe" | "vbs" | "wsf"
            | "wsh" | "xpi" => Some(Self::Program),
            "b5t" | "b6t" | "bin" | "bwa" | "bwi" | "bws" | "bwt" | "ccd" | "cdi" | "cue"
            | "daa" | "dmg" | "dmz" | "img" | "iso" | "isz" | "mdf" | "mds" | "mdx" | "nra"
            | "nrg" | "qcow2" | "sub" | "toast" | "uif" | "vcd" | "vdi" | "vhd" | "vhdx"
            | "vmdk" | "wim" => Some(Self::CdImage),
            "azw" | "azw3" | "chm" | "css" | "csv" | "diz" | "djvu" | "doc" | "docm" | "docx"
            | "dot" | "dotx" | "epub" | "fb2" | "hlp" | "htm" | "html" | "ini" | "json" | "key"
            | "kfx" | "markdown" | "md" | "mobi" | "nfo" | "numbers" | "odp" | "ods" | "odt"
            | "otp" | "ots" | "ott" | "oxps" | "pages" | "pdf" | "potx" | "pps" | "ppsx"
            | "ppt" | "pptm" | "pptx" | "ps" | "rtf" | "srt" | "stc" | "sti" | "stw" | "sxc"
            | "sxi" | "sxw" | "tex" | "text" | "txt" | "wri" | "xls" | "xlsm" | "xlsx" | "xlt"
            | "xltx" | "xml" | "xps" | "yaml" | "yml" => Some(Self::Document),
            "emulecollection" => Some(Self::EmuleCollection),
            _ => None,
        }
    }

    /// Stock eMule and aMule publish the search term as a Kad string tag.
    /// Unknown extensions omit TAG_FILETYPE.
    pub fn kad_publish_term(name: &str) -> Option<&'static str> {
        Self::from_file_name(name).map(Self::search_term)
    }
}
