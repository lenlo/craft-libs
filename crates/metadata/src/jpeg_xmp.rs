//! Writing the XMP of a JPEG file, leaving every other byte as it was.
//!
//! XMP lives in APP1 segments (Adobe XMP Specification Part 3, 1.1.3). The standard packet is one
//! segment that starts with `http://ns.adobe.com/xap/1.0/\0`, so it holds at most
//! [`MAX_JPEG_XMP_BYTES`]. Anything larger goes into Extended XMP: a second packet, split into
//! `http://ns.adobe.com/xmp/extension/\0` segments, which the standard packet links by the MD5 of
//! its bytes (`xmpNote:HasExtendedXMP`, 32 upper-case hex digits).
//!
//! - [`replace_jpeg_xmp`] puts one standard packet into a file that has no Extended XMP.
//! - [`JpegXmp`] reads both parts, merges a fresh packet into them with [`crate::merge_xmp`] (each
//!   property staying in the part it was in, unless an [`XmpPlacement`] says otherwise), links them
//!   and writes them back.
//!
//! Nothing is decoded or re-encoded: the other APPn segments (Exif, ICC, IPTC, MPF), the tables,
//! the scan data and anything after EOI are copied byte for byte.

use std::fmt;
use std::ops::Range;

use md5::{Digest, Md5};

use crate::container::{MAX_EXTENDED_XMP_BYTES, XMP_EXT_SIG, XMP_SIG};
use crate::xmp_merge::{listed, merge_xmp_taking, property_names};
use crate::{MergeRules, XmpNamespace};

/// Most bytes of XMP one standard APP1 segment can carry (Adobe XMP Specification Part 3).
pub const MAX_JPEG_XMP_BYTES: usize = 65_502;

/// Most marker segments the writers here accept before the first scan.
pub const MAX_JPEG_SEGMENTS: usize = 65_536;

/// Most Extended XMP bytes in one segment: 65,535, less the length (2), signature (35), GUID
/// (32), full length (4) and offset (4).
const EXTENDED_CHUNK: usize = 65_458;

/// Why reading or writing a JPEG's XMP was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum JpegXmpError {
    /// The standard packet would be longer than [`MAX_JPEG_XMP_BYTES`].
    PacketTooLarge { len: usize },
    /// The bytes do not start with a JPEG SOI marker.
    NotJpeg,
    /// The marker segments cannot be walked: something that is not a marker where one belongs, a
    /// segment length below 2, or a segment that runs past the end of the file, or the file ends
    /// before its first scan.
    Malformed,
    /// The file reaches EOI before its first scan (SOS).
    NoScan,
    /// More than [`MAX_JPEG_SEGMENTS`] segments before the first scan.
    TooManySegments,
    /// The file carries Extended XMP, which [`replace_jpeg_xmp`] neither rewrites nor drops: use
    /// [`JpegXmp`].
    ExtendedXmp,
    /// The file has a Multi-Picture (MPF) index, whose offsets and primary-image size would go
    /// stale if the file's length changed. Only a standard packet of exactly `packet_len` bytes,
    /// with no Extended XMP before or after, can replace the file's single standard XMP segment;
    /// pad the packet (XMP padding is whitespace before `<?xpacket end`) to that length. `None`
    /// when the file has no single XMP segment to replace in place.
    MultiPicture { packet_len: Option<usize> },
    /// A packet is not well-formed XMP, or its link to the extension is malformed.
    InvalidXmp { message: String },
    /// The standard packet links an extension that is missing, incomplete or unreadable; writing
    /// would lose it.
    UnreadableExtension { message: String },
    /// The extension would be larger than the 16 MiB a reader accepts.
    ExtensionTooLarge { len: usize },
}

impl fmt::Display for JpegXmpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PacketTooLarge { len } => {
                write!(f, "the standard XMP packet has {len} bytes; one JPEG segment holds at most {MAX_JPEG_XMP_BYTES}")
            }
            Self::NotJpeg => f.write_str("not a JPEG file: no SOI marker"),
            Self::Malformed => f.write_str("the JPEG marker segments are damaged or cut off"),
            Self::NoScan => f.write_str("the JPEG file has no image scan"),
            Self::TooManySegments => write!(f, "the JPEG file has more than {MAX_JPEG_SEGMENTS} marker segments"),
            Self::ExtendedXmp => f.write_str("the JPEG file carries Extended XMP, which a single packet cannot replace"),
            Self::MultiPicture { packet_len: Some(n) } => {
                write!(f, "the JPEG file has a Multi-Picture index; its XMP can only be replaced by a packet of exactly {n} bytes")
            }
            Self::MultiPicture { packet_len: None } => {
                f.write_str("the JPEG file has a Multi-Picture index and no single XMP segment to replace in place")
            }
            Self::InvalidXmp { message } => write!(f, "invalid XMP: {message}"),
            Self::UnreadableExtension { message } => write!(f, "the Extended XMP cannot be read: {message}"),
            Self::ExtensionTooLarge { len } => {
                write!(f, "the Extended XMP has {len} bytes; a reader accepts at most {MAX_EXTENDED_XMP_BYTES}")
            }
        }
    }
}

impl std::error::Error for JpegXmpError {}

fn invalid(error: impl fmt::Display) -> JpegXmpError {
    JpegXmpError::InvalidXmp { message: error.to_string() }
}

/// `jpeg` with `xmp` as its standard XMP packet; no other byte changes.
///
/// - The first standard XMP APP1 segment is replaced where it stands. Further standard XMP
///   segments are removed, so every reader sees the new packet and no stale one.
/// - With no XMP, the new segment goes after SOI and the leading APP0 (JFIF) and APP1 Exif
///   segments, before any other segment.
/// - Refused: a packet over [`MAX_JPEG_XMP_BYTES`]; a file with Extended XMP (use [`JpegXmp`]);
///   a file with a Multi-Picture index unless the packet has exactly the old packet's length (see
///   [`JpegXmpError::MultiPicture`]); and a file whose segments up to the first scan cannot be
///   walked strictly.
///
/// The packet is written as given, so [`crate::jpeg_segments`] reads it back unchanged.
pub fn replace_jpeg_xmp(jpeg: &[u8], xmp: &str) -> Result<Vec<u8>, JpegXmpError> {
    if xmp.len() > MAX_JPEG_XMP_BYTES {
        return Err(JpegXmpError::PacketTooLarge { len: xmp.len() });
    }
    let layout = walk(jpeg)?;
    if !layout.extended.is_empty() {
        return Err(JpegXmpError::ExtendedXmp);
    }
    rewrite(jpeg, &layout, Some(xmp), None)
}

/// Which part of a JPEG's XMP a property is in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XmpPart {
    /// The standard packet, which every XMP reader sees.
    Standard,
    /// Extended XMP, which some readers ignore.
    Extended,
}

/// Where [`JpegXmp::merge`] writes the properties it takes from the fresh packet. Names are as in
/// [`MergeRules`]: canonical `prefix:name`, `prefix:*` for a whole namespace. A property in none
/// of the lists stays in the part it was in; a new one goes into the standard packet.
#[derive(Clone, Copy, Debug, Default)]
pub struct XmpPlacement<'a> {
    /// Always written to the standard packet (moved there if it was in the extension).
    pub standard: &'a [&'a str],
    /// Always written to the extension (moved there if it was in the standard packet).
    pub extended: &'a [&'a str],
    /// Written to the standard packet when it then fits in [`MAX_JPEG_XMP_BYTES`], else to the
    /// extension: for large values that need not be seen by readers of the standard packet only.
    pub overflow: &'a [&'a str],
}

/// The XMP of a JPEG in its two parts: the standard packet and, when it links one, the Extended
/// XMP. Made by [`JpegXmp::read`] and [`JpegXmp::merge`], written by [`JpegXmp::write_into`]; the
/// default has no XMP at all.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JpegXmp {
    standard: Option<String>,
    extended: Option<String>,
}

/// A standard packet with nothing in it, to merge into when a file has none.
const EMPTY_STANDARD: &str = "<?xpacket begin=\"\u{feff}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>
<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">
 <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">
 </rdf:RDF>
</x:xmpmeta>
<?xpacket end=\"w\"?>";

/// An extension with nothing in it. Extended XMP has no packet wrapper (Part 3, 1.1.3.1).
const EMPTY_EXTENDED: &str = "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">
 <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">
 </rdf:RDF>
</x:xmpmeta>";

const NOTE: &str = "xmpNote:HasExtendedXMP";

impl JpegXmp {
    /// The XMP of `jpeg`: its first standard packet and the extension that packet links.
    ///
    /// Refused when the segments cannot be walked, when the standard packet is not XMP or its link
    /// is malformed, and when the linked extension cannot be read whole
    /// ([`JpegXmpError::UnreadableExtension`]), since writing would then lose it. Extended XMP
    /// segments nothing links are orphans: they are not read, and [`JpegXmp::write_into`] removes
    /// them.
    pub fn read(jpeg: &[u8]) -> Result<Self, JpegXmpError> {
        walk(jpeg)?;
        let found = crate::jpeg_segments(jpeg);
        let Some(standard) = found.xmp else { return Ok(Self::default()) };
        let reference = link(&standard)?;
        let extended = match reference {
            None => None,
            Some(guid) if found.xmp_extended_guid.as_deref().is_some_and(|g| g.eq_ignore_ascii_case(&guid)) => found.xmp_extended,
            Some(_) => {
                let message = found.xmp_extended_error.unwrap_or_else(|| "the linked Extended XMP is missing".into());
                return Err(JpegXmpError::UnreadableExtension { message });
            }
        };
        if let Some(e) = &extended {
            crate::parse_xmp(e).map_err(invalid)?;
        }
        Ok(Self { standard: Some(standard), extended })
    }

    /// The standard packet.
    pub fn standard(&self) -> Option<&str> {
        self.standard.as_deref()
    }

    /// The Extended XMP packet.
    pub fn extended(&self) -> Option<&str> {
        self.extended.as_deref()
    }

    /// Which part holds the top-level property `name` (canonical `prefix:name`; `namespaces` as
    /// for [`crate::parse_xmp_with`]). The standard packet wins when both hold it.
    pub fn part_of(&self, name: &str, namespaces: &[XmpNamespace]) -> Option<XmpPart> {
        let holds = |packet: Option<&str>| packet.and_then(|p| property_names(p, namespaces).ok()).is_some_and(|names| names.contains(name));
        if holds(self.standard()) {
            Some(XmpPart::Standard)
        } else if holds(self.extended()) {
            Some(XmpPart::Extended)
        } else {
            None
        }
    }

    /// `fresh` merged into both parts as [`crate::merge_xmp`] merges into one packet: the owned
    /// properties are removed from whichever part holds them and written where `placement` puts
    /// them; every other property stays in its part, byte for byte. The extension is linked from
    /// the standard packet by its MD5 and left out when it ends up empty.
    ///
    /// Refused when a packet is not XMP ([`JpegXmpError::InvalidXmp`]), when the standard packet
    /// does not fit in one segment even with every `overflow` property in the extension
    /// ([`JpegXmpError::PacketTooLarge`]), and when the extension is over 16 MiB.
    pub fn merge(&self, fresh: &str, rules: MergeRules, placement: XmpPlacement) -> Result<Self, JpegXmpError> {
        let standard = self.standard.as_deref().unwrap_or(EMPTY_STANDARD);
        let extended = self.extended.as_deref().unwrap_or(EMPTY_EXTENDED);
        let in_standard = property_names(standard, rules.namespaces).map_err(invalid)?;
        let in_extended = property_names(extended, rules.namespaces).map_err(invalid)?;
        let part = |name: &str, overflowed: bool| {
            if listed(placement.standard, name) {
                XmpPart::Standard
            } else if listed(placement.extended, name) {
                XmpPart::Extended
            } else if listed(placement.overflow, name) {
                if overflowed { XmpPart::Extended } else { XmpPart::Standard }
            } else if in_extended.contains(name) && !in_standard.contains(name) {
                XmpPart::Extended
            } else {
                XmpPart::Standard
            }
        };
        let mut too_large = 0;
        for overflowed in [false, true] {
            let extended = merge_xmp_taking(extended, fresh, rules, &|n| part(n, overflowed) == XmpPart::Extended).map_err(invalid)?;
            let extended = (!property_names(&extended, rules.namespaces).map_err(invalid)?.is_empty()).then_some(extended);
            if let Some(e) = &extended
                && e.len() > MAX_EXTENDED_XMP_BYTES
            {
                return Err(JpegXmpError::ExtensionTooLarge { len: e.len() });
            }
            let standard = merge_xmp_taking(standard, fresh, rules, &|n| part(n, overflowed) == XmpPart::Standard).map_err(invalid)?;
            let standard = with_link(&standard, extended.as_deref().map(guid).as_deref())?;
            if standard.len() <= MAX_JPEG_XMP_BYTES {
                return Ok(Self { standard: Some(standard), extended });
            }
            too_large = standard.len();
        }
        Err(JpegXmpError::PacketTooLarge { len: too_large })
    }

    /// `jpeg` with this XMP and no other byte changed: the standard packet replaces the file's
    /// first standard XMP segment (or goes where [`replace_jpeg_xmp`] puts a new one), the
    /// extension's segments follow it, and every other XMP segment, Extended XMP included, is
    /// removed. With no XMP, all of it is removed.
    ///
    /// The extension is written under the GUID the standard packet links. Refused as
    /// [`replace_jpeg_xmp`] refuses, except for Extended XMP, and when a Multi-Picture file would
    /// change length or gain or lose Extended XMP.
    pub fn write_into(&self, jpeg: &[u8]) -> Result<Vec<u8>, JpegXmpError> {
        let layout = walk(jpeg)?;
        let standard = self.standard.as_deref();
        if standard.is_some_and(|s| s.len() > MAX_JPEG_XMP_BYTES) {
            return Err(JpegXmpError::PacketTooLarge { len: standard.map_or(0, str::len) });
        }
        let extended = match (standard, self.extended.as_deref()) {
            (Some(s), Some(e)) => Some((link(s)?.ok_or_else(|| invalid("the standard packet does not link its extension"))?, e)),
            _ => None,
        };
        let extended = extended.as_ref().map(|(g, e)| (g.as_str(), *e));
        rewrite(jpeg, &layout, standard, extended)
    }
}

/// The GUID `packet` links in `xmpNote:HasExtendedXMP`, upper-case.
fn link(packet: &str) -> Result<Option<String>, JpegXmpError> {
    let data = crate::parse_xmp(packet).map_err(invalid)?;
    crate::xmp::extended_xmp_reference(&data).map_err(invalid)
}

/// The GUID of an extension: the MD5 of its bytes, in upper-case hex (Part 3, 1.1.3.1).
fn guid(extended: &str) -> String {
    Md5::digest(extended.as_bytes()).iter().map(|b| format!("{b:02X}")).collect()
}

/// `standard` linking the extension `guid`, or linking none.
fn with_link(standard: &str, guid: Option<&str>) -> Result<String, JpegXmpError> {
    let note = guid.map(|g| format!("\n   <{NOTE}>{g}</{NOTE}>")).unwrap_or_default();
    let fresh = format!(
        "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
         <rdf:Description rdf:about=\"\" xmlns:xmpNote=\"http://ns.adobe.com/xmp/note/\">{note}\n  </rdf:Description></rdf:RDF></x:xmpmeta>"
    );
    crate::merge_xmp(standard, &fresh, MergeRules { owned: &[NOTE], ..Default::default() }).map_err(invalid)
}

/// An APP1 segment whose payload is `parts`, appended to `out`.
fn segment(out: &mut Vec<u8>, parts: &[&[u8]]) {
    let len: usize = 2 + parts.iter().map(|p| p.len()).sum::<usize>();
    out.extend_from_slice(&[0xff, 0xe1]);
    out.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_be_bytes());
    for p in parts {
        out.extend_from_slice(p);
    }
}

/// `jpeg` with its XMP segments replaced by `standard` and the segments of `extended` (GUID,
/// packet), checked against a Multi-Picture index.
fn rewrite(jpeg: &[u8], layout: &Layout, standard: Option<&str>, extended: Option<(&str, &str)>) -> Result<Vec<u8>, JpegXmpError> {
    let mut new = Vec::new();
    if let Some(s) = standard {
        segment(&mut new, &[XMP_SIG, s.as_bytes()]);
        if let Some((guid, e)) = extended {
            let full = u32::try_from(e.len()).map_err(|_| JpegXmpError::ExtensionTooLarge { len: e.len() })?;
            for (i, chunk) in e.as_bytes().chunks(EXTENDED_CHUNK).enumerate() {
                let offset = u32::try_from(i * EXTENDED_CHUNK).map_err(|_| JpegXmpError::ExtensionTooLarge { len: e.len() })?;
                segment(&mut new, &[XMP_EXT_SIG, guid.as_bytes(), &full.to_be_bytes(), &offset.to_be_bytes(), chunk]);
            }
        }
    }

    if layout.has_mpf {
        let same = match (layout.standard.as_slice(), layout.extended.is_empty(), extended.is_none()) {
            ([only], true, true) => Some(only.len().saturating_sub(4 + XMP_SIG.len())),
            _ => None,
        };
        if same.is_none() || same != standard.map(str::len) {
            return Err(JpegXmpError::MultiPicture { packet_len: same });
        }
    }

    // every old XMP segment goes; the new ones take the first standard segment's place
    let mut old: Vec<&Range<usize>> = layout.standard.iter().chain(&layout.extended).collect();
    old.sort_by_key(|r| r.start);
    let at = layout.standard.first().map_or(layout.insert_at, |r| r.start);
    let mut out = Vec::with_capacity(jpeg.len().saturating_add(new.len()));
    let mut copied = 0;
    let mut placed = false;
    for range in old {
        if !placed && at <= range.start {
            out.extend_from_slice(jpeg.get(copied..at).unwrap_or_default());
            out.extend_from_slice(&new);
            copied = at;
            placed = true;
        }
        out.extend_from_slice(jpeg.get(copied..range.start).unwrap_or_default());
        copied = range.end;
    }
    if !placed {
        out.extend_from_slice(jpeg.get(copied..at.max(copied)).unwrap_or_default());
        out.extend_from_slice(&new);
        copied = at.max(copied);
    }
    out.extend_from_slice(jpeg.get(copied..).unwrap_or_default());
    Ok(out)
}

/// What the writers need to know about a JPEG's segments before the first scan.
struct Layout {
    /// Every standard XMP APP1 segment, marker included, in file order.
    standard: Vec<Range<usize>>,
    /// Every Extended XMP APP1 segment, marker included, in file order.
    extended: Vec<Range<usize>>,
    /// Where a new XMP segment goes: after SOI and the leading APP0 and APP1 Exif segments.
    insert_at: usize,
    /// An APP2 `MPF\0` segment is present.
    has_mpf: bool,
}

/// The segments from SOI to the first SOS, walked strictly by [`crate::mpf::segments_to_scan`].
fn walk(b: &[u8]) -> Result<Layout, JpegXmpError> {
    if !b.starts_with(&[0xff, 0xd8]) {
        return Err(JpegXmpError::NotJpeg);
    }
    let (segments, reached_scan) = crate::mpf::segments_to_scan(b).ok_or(JpegXmpError::Malformed)?;
    if !reached_scan {
        return Err(JpegXmpError::NoScan);
    }
    if segments.len() > MAX_JPEG_SEGMENTS {
        return Err(JpegXmpError::TooManySegments);
    }
    let mut layout = Layout { standard: Vec::new(), extended: Vec::new(), insert_at: 2, has_mpf: false };
    let mut leading = true;
    for (marker, start, end) in segments {
        let payload = b.get(start..end).unwrap_or_default();
        // the segment starts at its marker, 4 bytes before the payload
        let whole = start.saturating_sub(4)..end;
        let is_app1 = marker == 0xe1;
        if leading && (marker == 0xe0 || (is_app1 && payload.starts_with(b"Exif\0"))) {
            layout.insert_at = end;
        } else {
            leading = false;
        }
        if is_app1 && payload.starts_with(XMP_SIG) {
            layout.standard.push(whole);
        } else if is_app1 && payload.starts_with(XMP_EXT_SIG) {
            layout.extended.push(whole);
        } else if marker == 0xe2 && payload.starts_with(crate::mpf::SIGNATURE) {
            layout.has_mpf = true;
        }
    }
    Ok(layout)
}
