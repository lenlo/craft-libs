use craft_metadata::{
    JpegXmpError, MAX_JPEG_SEGMENTS, MAX_JPEG_XMP_BYTES, Metadata, jpeg_segments, jpeg_segments_with_all_xmp, mpf, replace_jpeg_xmp, write_xmp,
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
