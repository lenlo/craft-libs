//! Replacing the XMP packet inside a JPEG file, leaving every other byte as it was.
//!
//! The packet goes in one APP1 segment that starts with `http://ns.adobe.com/xap/1.0/\0` (Adobe XMP
//! Specification Part 3, 1.1.3). Nothing is decoded or re-encoded: the other APPn segments (Exif,
//! ICC, IPTC, MPF), the tables, the scan data and anything after EOI are copied byte for byte.

use std::fmt;
use std::ops::Range;

use crate::container::{XMP_EXT_SIG, XMP_SIG};

/// Most bytes of XMP one standard APP1 segment can carry (Adobe XMP Specification Part 3). A larger
/// packet needs Extended XMP, which [`replace_jpeg_xmp`] does not write.
pub const MAX_JPEG_XMP_BYTES: usize = 65_502;

/// Most marker segments [`replace_jpeg_xmp`] accepts before the first scan.
pub const MAX_JPEG_SEGMENTS: usize = 65_536;

/// Why [`replace_jpeg_xmp`] refused.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum JpegXmpError {
    /// The packet is longer than [`MAX_JPEG_XMP_BYTES`].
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
    /// The file carries Extended XMP (`http://ns.adobe.com/xmp/extension/\0` segments), which this
    /// function neither rewrites nor drops.
    ExtendedXmp,
    /// The file has a Multi-Picture (MPF) index, whose offsets and primary-image size would go
    /// stale if the file's length changed. Only a packet of exactly `packet_len` bytes can replace
    /// the file's single standard XMP segment; pad the packet (XMP padding is whitespace before
    /// `<?xpacket end`) to that length. `None` when the file has no single XMP segment to
    /// replace in place.
    MultiPicture { packet_len: Option<usize> },
}

impl fmt::Display for JpegXmpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PacketTooLarge { len } => {
                write!(f, "the XMP packet has {len} bytes; one JPEG segment holds at most {MAX_JPEG_XMP_BYTES}")
            }
            Self::NotJpeg => f.write_str("not a JPEG file: no SOI marker"),
            Self::Malformed => f.write_str("the JPEG marker segments are damaged or cut off"),
            Self::NoScan => f.write_str("the JPEG file has no image scan"),
            Self::TooManySegments => write!(f, "the JPEG file has more than {MAX_JPEG_SEGMENTS} marker segments"),
            Self::ExtendedXmp => f.write_str("the JPEG file carries Extended XMP, which cannot be replaced yet"),
            Self::MultiPicture { packet_len: Some(n) } => {
                write!(f, "the JPEG file has a Multi-Picture index; its XMP can only be replaced by a packet of exactly {n} bytes")
            }
            Self::MultiPicture { packet_len: None } => {
                f.write_str("the JPEG file has a Multi-Picture index and no single XMP segment to replace in place")
            }
        }
    }
}

impl std::error::Error for JpegXmpError {}

/// `jpeg` with `xmp` as its standard XMP packet; no other byte changes.
///
/// - The first standard XMP APP1 segment is replaced where it stands. Further standard XMP
///   segments are removed, so every reader sees the new packet and no stale one.
/// - With no XMP, the new segment goes after SOI and the leading APP0 (JFIF) and APP1 Exif
///   segments, before any other segment.
/// - Refused: a packet over [`MAX_JPEG_XMP_BYTES`]; a file with Extended XMP; a file with a
///   Multi-Picture index unless the packet has exactly the old packet's length (see
///   [`JpegXmpError::MultiPicture`]); and a file whose segments up to the first scan cannot be
///   walked strictly.
///
/// The packet is written as given, so [`crate::jpeg_segments`] reads it back unchanged.
pub fn replace_jpeg_xmp(jpeg: &[u8], xmp: &str) -> Result<Vec<u8>, JpegXmpError> {
    if xmp.len() > MAX_JPEG_XMP_BYTES {
        return Err(JpegXmpError::PacketTooLarge { len: xmp.len() });
    }
    let layout = walk(jpeg)?;
    let mut segment = Vec::with_capacity(4 + XMP_SIG.len() + xmp.len());
    let len = u16::try_from(2 + XMP_SIG.len() + xmp.len()).map_err(|_| JpegXmpError::PacketTooLarge { len: xmp.len() })?;
    segment.extend_from_slice(&[0xff, 0xe1]);
    segment.extend_from_slice(&len.to_be_bytes());
    segment.extend_from_slice(XMP_SIG);
    segment.extend_from_slice(xmp.as_bytes());

    if layout.has_mpf {
        let same = match layout.xmp.as_slice() {
            [only] => Some(only.len().saturating_sub(4 + XMP_SIG.len())),
            _ => None,
        };
        if same != Some(xmp.len()) {
            return Err(JpegXmpError::MultiPicture { packet_len: same });
        }
    }

    // `layout.xmp` is in file order, so the replacement and removals are too.
    let (replace, remove) = match layout.xmp.split_first() {
        Some((first, rest)) => (first.clone(), rest),
        None => (layout.insert_at..layout.insert_at, &[][..]),
    };
    let mut out = Vec::with_capacity(jpeg.len().saturating_add(segment.len()));
    let mut copied = 0;
    for (i, range) in std::iter::once(&replace).chain(remove).enumerate() {
        out.extend_from_slice(jpeg.get(copied..range.start).unwrap_or_default());
        if i == 0 {
            out.extend_from_slice(&segment);
        }
        copied = range.end;
    }
    out.extend_from_slice(jpeg.get(copied..).unwrap_or_default());
    Ok(out)
}

/// What [`replace_jpeg_xmp`] needs to know about a JPEG's segments before the first scan.
struct Layout {
    /// Every standard XMP APP1 segment, marker included, in file order.
    xmp: Vec<Range<usize>>,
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
    let mut layout = Layout { xmp: Vec::new(), insert_at: 2, has_mpf: false };
    let mut leading = true;
    for (marker, start, end) in segments {
        let payload = b.get(start..end).unwrap_or_default();
        let is_app1 = marker == 0xe1;
        if leading && (marker == 0xe0 || (is_app1 && payload.starts_with(b"Exif\0"))) {
            layout.insert_at = end;
        } else {
            leading = false;
        }
        if is_app1 && payload.starts_with(XMP_SIG) {
            // the segment starts at its marker, 4 bytes before the payload
            layout.xmp.push(start.saturating_sub(4)..end);
        } else if is_app1 && payload.starts_with(XMP_EXT_SIG) {
            return Err(JpegXmpError::ExtendedXmp);
        } else if marker == 0xe2 && payload.starts_with(crate::mpf::SIGNATURE) {
            layout.has_mpf = true;
        }
    }
    Ok(layout)
}
