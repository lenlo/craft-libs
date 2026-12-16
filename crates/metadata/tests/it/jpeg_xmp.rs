use craft_metadata::{
    JpegXmp, JpegXmpError, MAX_JPEG_SEGMENTS, MAX_JPEG_XMP_BYTES, MergeRules, Metadata, XmpNamespace, XmpPart, XmpPlacement, XmpWrite, jpeg_segments,
    jpeg_segments_with_all_xmp, mpf, replace_jpeg_xmp, write_xmp, write_xmp_with,
};

const XMP_SIG: &[u8] = b"http://ns.adobe.com/xap/1.0/\0";

fn seg(marker: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0xff, marker];
    v.extend_from_slice(&u16::try_from(payload.len() + 2).unwrap().to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn xmp_seg(packet: &str) -> Vec<u8> {
    seg(0xe1, &[XMP_SIG, packet.as_bytes()].concat())
}

fn packet(title: &str) -> String {
    write_xmp(&Metadata { title: Some(title.into()), ..Default::default() })
}

fn jfif() -> Vec<u8> {
    seg(0xe0, b"JFIF\0\x01\x02\0\0\x01\0\x01\0\0")
}

fn exif() -> Vec<u8> {
    seg(0xe1, b"Exif\0\0MM\0\x2a\0\0\0\x08\0\0\0\0\0\0")
}

/// ICC, IPTC, tables, frame, a scan with a stuffed 0xFF and a restart marker, EOI, then a trailer.
fn tail() -> Vec<u8> {
    let mut v = seg(0xe2, b"ICC_PROFILE\0\x01\x01icc-data");
    v.extend(seg(0xed, b"Photoshop 3.0\08BIM\x04\x04\0\0\0\0\0\x05\x1c\x02\x05\0\0"));
    v.extend(seg(0xdb, &[0; 65]));
    v.extend(seg(0xc0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
    v.extend(seg(0xda, &[1, 1, 0, 0, 0x3f, 0]));
    v.extend_from_slice(&[0x12, 0xff, 0x00, 0x34, 0xff, 0xd0, 0x56, 0xff, 0xd9]);
    v.extend_from_slice(b"trailing bytes after EOI");
    v
}

fn jpeg(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut v = vec![0xff, 0xd8];
    for p in parts {
        v.extend_from_slice(p);
    }
    v
}

#[test]
fn replaces_the_packet_in_place_and_keeps_every_other_byte() {
    let old = packet("old");
    let (head, rest) = (jpeg(&[jfif(), exif()]), tail());
    let original = [head.clone(), xmp_seg(&old), rest.clone()].concat();
    let new = packet("a much longer new title than the old one had");

    let out = replace_jpeg_xmp(&original, &new).unwrap();

    assert!(out.starts_with(&head) && out.ends_with(&rest), "bytes outside the XMP segment changed");
    assert_eq!(out.len(), head.len() + xmp_seg(&new).len() + rest.len());
    let before = jpeg_segments(&original);
    let after = jpeg_segments(&out);
    assert_eq!(after.xmp.as_deref(), Some(new.as_str()));
    assert_eq!((after.exif, after.icc, after.iptc), (before.exif, before.icc, before.iptc));
    assert_eq!(
        craft_metadata::parse_xmp(after.xmp.as_deref().unwrap()).unwrap().metadata.title,
        Some("a much longer new title than the old one had".into())
    );
}

#[test]
fn inserts_after_jfif_and_exif_when_there_is_no_packet() {
    let head = jpeg(&[jfif(), exif()]);
    let original = [head.clone(), tail()].concat();
    let new = packet("added");

    let out = replace_jpeg_xmp(&original, &new).unwrap();

    assert_eq!(out, [head, xmp_seg(&new), tail()].concat());
    // without JFIF or Exif it goes right after SOI
    let bare = jpeg(&[tail()]);
    assert_eq!(replace_jpeg_xmp(&bare, &new).unwrap(), [jpeg(&[xmp_seg(&new)]), tail()].concat());
}

#[test]
fn later_duplicate_packets_are_removed() {
    let original = jpeg(&[xmp_seg(&packet("one")), exif(), xmp_seg(&packet("two")), tail()]);
    let new = packet("new");

    let out = replace_jpeg_xmp(&original, &new).unwrap();

    assert_eq!(jpeg_segments_with_all_xmp(&out).1, vec![new.clone()]);
    assert_eq!(out, jpeg(&[xmp_seg(&new), exif(), tail()]));
}

#[test]
fn a_packet_larger_than_one_segment_is_refused() {
    let original = jpeg(&[exif(), tail()]);
    let largest = " ".repeat(MAX_JPEG_XMP_BYTES);
    assert_eq!(jpeg_segments(&replace_jpeg_xmp(&original, &largest).unwrap()).xmp.as_deref(), Some(largest.as_str()));

    let too_large = " ".repeat(MAX_JPEG_XMP_BYTES + 1);
    assert_eq!(replace_jpeg_xmp(&original, &too_large), Err(JpegXmpError::PacketTooLarge { len: MAX_JPEG_XMP_BYTES + 1 }));
}

#[test]
fn files_with_extended_xmp_are_refused() {
    let mut ext = b"http://ns.adobe.com/xmp/extension/\0".to_vec();
    ext.extend_from_slice(&[b'A'; 32]);
    ext.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, b'x']);
    let original = jpeg(&[xmp_seg(&packet("std")), seg(0xe1, &ext), tail()]);
    assert_eq!(replace_jpeg_xmp(&original, &packet("new")), Err(JpegXmpError::ExtendedXmp));
}

/// The MPF index locates the further images by offset, so only a same-length packet may go in.
#[test]
fn multi_picture_files_take_only_a_same_length_packet() {
    let old = packet("old");
    let primary = jpeg(&[exif(), xmp_seg(&old), tail()]);
    let gain_map = jpeg(&[tail()]);
    let original = mpf::write(&primary, &[(mpf::GAIN_MAP, &gain_map)]).unwrap();

    let longer = packet("a longer title");
    assert_eq!(replace_jpeg_xmp(&original, &longer), Err(JpegXmpError::MultiPicture { packet_len: Some(old.len()) }));

    // padded by bytes: the packet starts with a byte-order mark
    let mut same = packet("new");
    same.push_str(&" ".repeat(old.len() - same.len()));
    let out = replace_jpeg_xmp(&original, &same).unwrap();
    let images = mpf::images(&out);
    assert_eq!(images.len(), 1);
    assert_eq!(out.get(images[0].offset..images[0].offset + images[0].len), Some(gain_map.as_slice()));
    assert_eq!(jpeg_segments(&out).xmp.as_deref(), Some(same.as_str()));
}

#[test]
fn damaged_files_are_refused_without_panicking() {
    let new = packet("new");
    let good = jpeg(&[jfif(), exif(), xmp_seg(&packet("old")), tail()]);
    let scan = good.windows(2).position(|w| w == [0xff, 0xda]).unwrap();
    for n in 0..good.len() {
        let result = replace_jpeg_xmp(&good[..n], &new);
        // every cut before the scan marker is refused; cuts inside the scan data keep it as is
        assert_eq!(result.is_err(), n < scan + 2, "cut at {n}");
    }

    let refused = |b: &[u8]| replace_jpeg_xmp(b, &new).unwrap_err();
    assert_eq!(refused(&tail()), JpegXmpError::NotJpeg);
    assert_eq!(refused(&jpeg(&[exif(), vec![0xff, 0xd9]])), JpegXmpError::NoScan);
    assert_eq!(refused(&jpeg(&[vec![0xff, 0xe1, 0, 1], tail()])), JpegXmpError::Malformed);
    assert_eq!(refused(&jpeg(&[vec![0xff, 0xe1, 0xff, 0xff, 0], tail()])), JpegXmpError::Malformed);
    assert_eq!(refused(&jpeg(&[exif(), vec![0x00], tail()])), JpegXmpError::Malformed);
    let many = jpeg(&[[0xff, 0xe5, 0, 2].repeat(MAX_JPEG_SEGMENTS + 1), tail()]);
    assert_eq!(refused(&many), JpegXmpError::TooManySegments);
}

// ---- both parts: the standard packet and Extended XMP ----

const LC: XmpNamespace = XmpNamespace { prefix: "lc", uri: "http://ns.example.com/lc/1.0/" };
const RULES: MergeRules = MergeRules { owned: &["dc:title", "lc:*"], owned_if_present: &[], namespaces: &[LC] };
const OVERFLOW: XmpPlacement = XmpPlacement { standard: &[], extended: &[], overflow: &["lc:settings"] };

/// A packet as an application writes it: a title and its develop settings.
fn fresh(title: &str, settings: &str) -> String {
    write_xmp_with(
        &Metadata { title: Some(title.into()), ..Default::default() },
        &XmpWrite { toolkit: "Editor", namespace: Some(LC), properties: &[("settings", settings)] },
    )
}

/// Settings about `n` bytes long, with quotes that grow when escaped, as JSON brush strokes do.
fn settings(n: usize) -> String {
    let point = "{\"x\":0.123456,\"y\":0.654321},";
    format!("[{}]", point.repeat(n / point.len()))
}

/// What a reader of both parts sees: the title and the settings, from whichever part has them.
fn read_back(jpeg: &[u8]) -> (Option<String>, Option<String>) {
    let xmp = JpegXmp::read(jpeg).unwrap();
    let parts: Vec<_> = [xmp.standard(), xmp.extended()].into_iter().flatten().map(|p| craft_metadata::parse_xmp_with(p, &[LC]).unwrap()).collect();
    let title = parts.iter().find_map(|d| d.metadata.title.clone());
    let settings = parts.iter().find_map(|d| d.properties.get("lc:settings").and_then(|v| v.first()).cloned());
    (title, settings)
}

fn extension_segments(jpeg: &[u8]) -> usize {
    mpf::markers(jpeg).iter().filter(|(m, p)| *m == 0xe1 && p.starts_with(b"http://ns.adobe.com/xmp/extension/\0")).count()
}

#[test]
fn settings_too_large_for_one_segment_overflow_into_the_extension() {
    let original = jpeg(&[jfif(), exif(), xmp_seg(&packet("old")), tail()]);
    let big = settings(300_000);

    let xmp = JpegXmp::read(&original).unwrap().merge(&fresh("new", &big), RULES, OVERFLOW).unwrap();
    let out = xmp.write_into(&original).unwrap();

    assert_eq!(xmp.part_of("lc:settings", &[LC]), Some(XmpPart::Extended));
    assert_eq!(xmp.part_of("dc:title", &[LC]), Some(XmpPart::Standard));
    assert!(xmp.standard().unwrap().len() <= MAX_JPEG_XMP_BYTES);
    assert!(extension_segments(&out) > 1, "the extension spans several segments");
    assert_eq!(read_back(&out), (Some("new".into()), Some(big)));
    // the bytes around the XMP are as they were
    let head = jpeg(&[jfif(), exif()]);
    assert!(out.starts_with(&head) && out.ends_with(&tail()));
    // the strict reader accepts the link: the GUID is the extension's and the chunks tile it
    assert!(jpeg_segments(&out).xmp_extended_error.is_none());
    assert!(craft_metadata::embedded_xmp(&jpeg_segments(&out)).is_ok());
}

#[test]
fn small_overflow_settings_stay_in_the_standard_packet_and_move_back_when_they_shrink() {
    let original = jpeg(&[exif(), tail()]);
    let large = JpegXmp::read(&original).unwrap().merge(&fresh("t", &settings(100_000)), RULES, OVERFLOW).unwrap();
    let large_file = large.write_into(&original).unwrap();

    let small = JpegXmp::read(&large_file).unwrap().merge(&fresh("t", "{}"), RULES, OVERFLOW).unwrap();
    let out = small.write_into(&large_file).unwrap();

    assert_eq!(small.part_of("lc:settings", &[LC]), Some(XmpPart::Standard));
    assert_eq!(small.extended(), None, "an emptied extension is left out");
    assert_eq!(extension_segments(&out), 0);
    assert_eq!(read_back(&out), (Some("t".into()), Some("{}".into())));
}

/// A property stays in the part it was found in, unless the placement names it.
#[test]
fn properties_keep_their_part_unless_placement_moves_them() {
    let to_extension = XmpPlacement { extended: &["lc:settings"], ..Default::default() };
    let first = JpegXmp::read(&jpeg(&[tail()])).unwrap().merge(&fresh("a", "{\"v\":1}"), RULES, to_extension).unwrap();
    assert_eq!(first.part_of("lc:settings", &[LC]), Some(XmpPart::Extended));

    // the default placement keeps lc:settings where it is
    let again = first.merge(&fresh("b", "{\"v\":2}"), RULES, XmpPlacement::default()).unwrap();
    assert_eq!(again.part_of("lc:settings", &[LC]), Some(XmpPart::Extended));
    // naming it in `standard` moves it
    let back = again.merge(&fresh("c", "{\"v\":3}"), RULES, XmpPlacement { standard: &["lc:settings"], ..Default::default() }).unwrap();
    assert_eq!(back.part_of("lc:settings", &[LC]), Some(XmpPart::Standard));
    assert_eq!(back.extended(), None);
}

#[test]
fn foreign_properties_in_the_extension_survive_byte_for_byte() {
    let to_extension = XmpPlacement { extended: &["lc:settings"], ..Default::default() };
    let first = JpegXmp::read(&jpeg(&[tail()])).unwrap().merge(&fresh("a", "{\"v\":1}"), RULES, to_extension).unwrap();
    let foreign = "foo:Thing=\"kept &amp; unchanged\"";
    // the extension as another program left it: a description of its own beside ours
    let theirs = first.extended().unwrap().replacen(
        "</rdf:RDF>",
        &format!("<rdf:Description rdf:about=\"\" xmlns:foo=\"http://example.com/foo/\" {foreign}/>\n </rdf:RDF>"),
        1,
    );
    let file = write_pair(&jpeg(&[tail()]), &first, &theirs);

    let next = JpegXmp::read(&file).unwrap().merge(&fresh("b", "{\"v\":2}"), RULES, XmpPlacement::default()).unwrap();

    assert!(next.extended().unwrap().contains(foreign));
    assert_eq!(next.part_of("lc:settings", &[LC]), Some(XmpPart::Extended));
    assert_eq!(read_back(&next.write_into(&file).unwrap()).1, Some("{\"v\":2}".into()));
}

/// A file whose extension is `extended`, linked from `xmp`'s standard packet by its MD5, written
/// with the public API: the standard packet's link is replaced by merging a link to `extended`.
fn write_pair(base: &[u8], xmp: &JpegXmp, extended: &str) -> Vec<u8> {
    use md5::{Digest, Md5};
    let guid: String = Md5::digest(extended.as_bytes()).iter().map(|b| format!("{b:02X}")).collect();
    let note = format!(
        "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
         <rdf:Description rdf:about=\"\" xmlns:xmpNote=\"http://ns.adobe.com/xmp/note/\"><xmpNote:HasExtendedXMP>{guid}</xmpNote:HasExtendedXMP>\
         </rdf:Description></rdf:RDF></x:xmpmeta>"
    );
    let standard =
        craft_metadata::merge_xmp(xmp.standard().unwrap(), &note, MergeRules { owned: &["xmpNote:HasExtendedXMP"], ..Default::default() }).unwrap();
    let mut out = replace_jpeg_xmp(base, &standard).unwrap();
    let at = out.windows(2).position(|w| w == [0xff, 0xda]).unwrap();
    let mut ext = b"http://ns.adobe.com/xmp/extension/\0".to_vec();
    ext.extend_from_slice(guid.as_bytes());
    ext.extend_from_slice(&u32::try_from(extended.len()).unwrap().to_be_bytes());
    ext.extend_from_slice(&0u32.to_be_bytes());
    ext.extend_from_slice(extended.as_bytes());
    out.splice(at..at, seg(0xe1, &ext));
    out
}

#[test]
fn writing_back_what_was_read_changes_nothing() {
    let original = jpeg(&[exif(), tail()]);
    let file = JpegXmp::read(&original).unwrap().merge(&fresh("t", &settings(200_000)), RULES, OVERFLOW).unwrap().write_into(&original).unwrap();
    assert_eq!(JpegXmp::read(&file).unwrap().write_into(&file).unwrap(), file);
}

#[test]
fn a_linked_extension_that_cannot_be_read_is_refused_and_orphans_are_dropped() {
    let original = jpeg(&[tail()]);
    let file = JpegXmp::read(&original).unwrap().merge(&fresh("t", &settings(100_000)), RULES, OVERFLOW).unwrap().write_into(&original).unwrap();
    // drop the last extension segment: the link now points at an incomplete extension
    let markers = mpf::markers(&file);
    let last = markers.iter().rev().find(|(m, p)| *m == 0xe1 && p.starts_with(b"http://ns.adobe.com/xmp/extension/\0")).unwrap().1;
    let start = last.as_ptr() as usize - file.as_ptr() as usize - 4;
    let mut cut = file.clone();
    cut.drain(start..start + 4 + last.len());
    assert!(matches!(JpegXmp::read(&cut), Err(JpegXmpError::UnreadableExtension { .. })));

    // extension segments nothing links are not read, and writing removes them
    let mut ext = b"http://ns.adobe.com/xmp/extension/\0".to_vec();
    ext.extend_from_slice(&[b'A'; 32]);
    ext.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, b'x']);
    let orphaned = jpeg(&[xmp_seg(&packet("std")), seg(0xe1, &ext), tail()]);
    let xmp = JpegXmp::read(&orphaned).unwrap();
    assert_eq!(xmp.extended(), None);
    assert_eq!(xmp.write_into(&orphaned).unwrap(), jpeg(&[xmp_seg(&packet("std")), tail()]));
}

#[test]
fn a_standard_packet_that_cannot_fit_is_refused() {
    let huge_title = "t".repeat(MAX_JPEG_XMP_BYTES);
    let merged = JpegXmp::read(&jpeg(&[tail()])).unwrap().merge(&fresh(&huge_title, "{}"), RULES, OVERFLOW);
    assert!(matches!(merged, Err(JpegXmpError::PacketTooLarge { .. })));
}
