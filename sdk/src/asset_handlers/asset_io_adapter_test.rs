// Temporary compatibility tests for the asset-io migration.
// Remove when the corresponding legacy handlers are retired; preserve regression coverage.
//
// The asset-io adapter against the handlers it replaces, through the same traits the SDK
// uses, on every JPEG, PNG, SVG, RIFF, TIFF/DNG, MP3, FLAC, GIF and PDF fixture.
//
// Run with: cargo test --features unstable_asset_io asset_io_adapter

#![cfg(all(test, feature = "unstable_asset_io"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{fs, io::Cursor, mem::discriminant, path::PathBuf};

use crate::{
    asset_handlers::{
        asset_io_adapter::AssetIoAdapter, flac_io::FlacIO, gif_io::GifIO, jpeg_io::JpegIO,
        mp3_io::Mp3IO, png_io::PngIO, riff_io::RiffIO, svg_io::SvgIO, tiff_io::TiffIO,
    },
    asset_io::{AssetIO, ObjectType, C2PA_BOXHASH},
    Error,
};

type Fixture = (String, Vec<u8>, Box<dyn AssetIO>, Box<dyn AssetIO>);

/// The fixtures, and every JPEG and PNG under the folder named by `ASSET_IO_CORPUS`
/// when it is set, to run these comparisons over a wider range of files. Symlinks are
/// not followed.
pub(crate) fn fixture_paths() -> Vec<PathBuf> {
    fn walk(dir: &std::path::Path, depth: usize, max_depth: usize, out: &mut Vec<PathBuf>) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let Ok(t) = e.file_type() else { continue };
            if t.is_file() {
                out.push(e.path());
            } else if t.is_dir() && depth < max_depth {
                walk(&e.path(), depth + 1, max_depth, out);
            }
        }
    }
    let mut paths = Vec::new();
    let fixture_dir = crate::utils::test::fixture_path("");

    // The fixtures folder itself, as before; the corpus, all the way down.
    walk(&fixture_dir, 0, 0, &mut paths);
    if let Some(dir) = std::env::var_os("ASSET_IO_CORPUS") {
        walk(std::path::Path::new(&dir), 0, 32, &mut paths);
    }
    paths.sort();
    paths
}

fn fixtures() -> Vec<Fixture> {
    let mut v = Vec::new();
    for p in fixture_paths() {
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        let (old, new): (Box<dyn AssetIO>, Box<dyn AssetIO>) = match ext.as_deref() {
            Some("jpg" | "jpeg" | "mpo") => (
                Box::new(JpegIO::new("jpg")),
                Box::new(AssetIoAdapter::new("jpg")),
            ),
            Some("png") => (
                Box::new(PngIO::new("png")),
                Box::new(AssetIoAdapter::new("png")),
            ),
            Some(ext @ ("wav" | "webp" | "avi")) => (
                Box::new(RiffIO::new(ext)),
                Box::new(AssetIoAdapter::new(ext)),
            ),
            #[cfg(feature = "pdf")]
            Some("pdf") => (
                Box::new(crate::asset_handlers::pdf_io::PdfIO::new("pdf")),
                Box::new(AssetIoAdapter::new("pdf")),
            ),
            Some("svg") => (
                Box::new(SvgIO::new("svg")),
                Box::new(AssetIoAdapter::new("svg")),
            ),
            Some(ext @ ("tif" | "tiff" | "dng")) => (
                Box::new(TiffIO::new(ext)),
                Box::new(AssetIoAdapter::new(ext)),
            ),
            Some("mp3") => (
                Box::new(Mp3IO::new("mp3")),
                Box::new(AssetIoAdapter::new("mp3")),
            ),
            Some("flac") => (
                Box::new(FlacIO::new("flac")),
                Box::new(AssetIoAdapter::new("flac")),
            ),
            Some("gif") => (
                Box::new(GifIO::new("gif")),
                Box::new(AssetIoAdapter::new("gif")),
            ),
            _ => continue,
        };
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        let Ok(bytes) = fs::read(&p) else { continue };
        v.push((name, bytes, old, new));
    }
    v.sort_by(|a, b| a.0.cmp(&b.0));
    if std::env::var_os("ASSET_IO_CORPUS").is_some() {
        eprintln!("asset-io corpus: {} JPEG/PNG files loaded", v.len());
    }
    v
}

fn boxed(ty: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut v = ((body.len() + 8) as u32).to_be_bytes().to_vec();
    v.extend_from_slice(ty);
    v.extend_from_slice(body);
    v
}

const C2PA_UUID: [u8; 16] = [
    0x63, 0x32, 0x70, 0x61, 0x00, 0x11, 0x00, 0x10, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
];

/// A `jumb` superbox of the given type with one child.
fn superbox(uuid: [u8; 16], payload: &[u8]) -> Vec<u8> {
    let mut d = uuid.to_vec();
    d.push(3);
    d.extend_from_slice(b"c2pa\0");
    let mut body = boxed(b"jumd", &d);
    body.extend_from_slice(&boxed(b"json", payload));
    boxed(b"jumb", &body)
}

/// A minimal C2PA store.
pub(crate) fn store(payload: &[u8]) -> Vec<u8> {
    superbox(C2PA_UUID, payload)
}

/// Both Ok and equal, or both Err of the same kind.
fn same<T: PartialEq + std::fmt::Debug>(
    what: &str,
    old: crate::Result<T>,
    new: crate::Result<T>,
    problems: &mut Vec<String>,
) {
    let agree = match (&old, &new) {
        (Ok(a), Ok(b)) => a == b,
        (Err(a), Err(b)) => discriminant(a) == discriminant(b),
        _ => false,
    };
    if !agree {
        problems.push(format!(
            "{what}: old {:?}, new {:?}",
            old.map(|_| "Ok"),
            new.map(|_| "Ok")
        ));
    }
}

/// A manifest the legacy handler returns that is not JUMBF at all (the SVG fixtures
/// hold base64 text). Both readers return a carrier's content as it is, but the
/// adapter locates the store only through asset-io's typed items.
fn legacy_reads_non_jumbf(old: &dyn AssetIO, bytes: &[u8]) -> bool {
    old.get_reader()
        .read_c2pa(&mut Cursor::new(bytes))
        .is_ok_and(|m| m.get(4..8) != Some(b"jumb".as_slice()))
}

/// asset-io declines the file on purpose (an encrypted PDF, or one with a populated
/// signature field), which the legacy handlers did not.
fn declined<T>(result: &crate::Result<T>) -> bool {
    matches!(result, Err(Error::NotImplemented(_)))
}

/// Files asset-io reads that the legacy handler refuses.
const MORE_TOLERANT: &[&str] = &["riff_bomb_1000.wav"];

fn finish(problems: Vec<String>) {
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn reads_agree() {
    let mut problems = Vec::new();
    for (name, bytes, old, new) in fixtures() {
        if declined(&new.get_reader().read_c2pa(&mut Cursor::new(&bytes))) {
            continue;
        }
        same(
            &format!("{name} read_c2pa"),
            old.get_reader().read_c2pa(&mut Cursor::new(&bytes)),
            new.get_reader().read_c2pa(&mut Cursor::new(&bytes)),
            &mut problems,
        );
        let (ox, nx) = (
            old.get_reader().read_xmp(&mut Cursor::new(&bytes)),
            new.get_reader().read_xmp(&mut Cursor::new(&bytes)),
        );
        if ox != nx {
            problems.push(format!(
                "{name} read_xmp: old {:?}, new {:?}",
                ox.map(|s| s.len()),
                nx.map(|s| s.len())
            ));
        }
    }
    finish(problems);
}

#[test]
fn manifest_locations_agree() {
    let mut problems = Vec::new();
    let mut compared = 0;
    for (name, bytes, old, new) in fixtures() {
        let asset_type = name.rsplit('.').next().unwrap().to_ascii_lowercase();
        let ol = old
            .get_writer(&asset_type)
            .unwrap()
            .get_object_locations(&mut Cursor::new(&bytes));
        let nl = new
            .get_writer(&asset_type)
            .unwrap()
            .get_object_locations(&mut Cursor::new(&bytes));
        if legacy_reads_non_jumbf(&*old, &bytes) || declined(&nl) {
            continue;
        }
        let has_manifest = old.get_reader().read_c2pa(&mut Cursor::new(&bytes)).is_ok();
        match (ol, nl) {
            (Ok(o), Ok(n)) => {
                let find = |v: &[crate::asset_io::ObjectLocations]| {
                    v.iter()
                        .find(|l| l.htype == ObjectType::C2pa)
                        .map(|l| (l.offset, l.length))
                };
                // Without a manifest the two place the placeholder differently; only
                // that one exists is expected.
                if has_manifest {
                    if find(&o) != find(&n) {
                        problems.push(format!("{name}: C2pa {:?} vs {:?}", find(&o), find(&n)));
                    }
                    compared += 1;
                } else if find(&n).is_none() {
                    problems.push(format!("{name}: no placeholder location"));
                }
            }
            (Err(_), Err(_)) => {}
            (Err(_), Ok(_)) if MORE_TOLERANT.contains(&name.as_str()) => {}
            (o, n) => problems.push(format!("{name}: old ok={} new ok={}", o.is_ok(), n.is_ok())),
        }
    }
    assert!(compared > 0, "no fixture with a manifest");
    finish(problems);
}

#[test]
fn riff_manifest_location_leaves_the_pad_byte_hashed() {
    let bytes = fs::read(crate::utils::test::fixture_path("sample1.wav")).unwrap();
    let mut manifest = store(b"x");
    if manifest.len().is_multiple_of(2) {
        manifest = store(b"xx");
    }
    assert!(!manifest.len().is_multiple_of(2));
    let old = RiffIO::new("wav");
    let new = AssetIoAdapter::new("wav");
    let mut output = Cursor::new(Vec::new());
    old.get_writer("wav")
        .unwrap()
        .write_c2pa(&mut Cursor::new(&bytes), &mut output, &manifest)
        .unwrap();
    let c2pa = |io: &dyn AssetIO| {
        io.get_writer("wav")
            .unwrap()
            .get_object_locations(&mut Cursor::new(output.get_ref()))
            .unwrap()
            .into_iter()
            .find(|l| l.htype == ObjectType::C2pa)
            .map(|l| (l.offset, l.length))
            .unwrap()
    };
    let (_, length) = c2pa(&old);
    assert_eq!(length, manifest.len() as u64 + 8);
    assert_eq!(c2pa(&new), c2pa(&old));
}

#[test]
fn xmp_locations_follow_item_extents() {
    let registry = ::asset_io::HandlerRegistry::builtin();
    let mut compared = 0;
    for (name, bytes, _, new) in fixtures() {
        if ![".jpg", ".jpeg", ".png"]
            .iter()
            .any(|ext| name.ends_with(ext))
        {
            continue;
        }
        let Some(handler) =
            registry.detect(&bytes[..bytes.len().min(::asset_io::container_api::DETECT_LEN)])
        else {
            continue;
        };
        let Ok(s) = handler.clone().parse(&mut Cursor::new(&bytes)) else {
            continue;
        };
        if s.items_of(::asset_io::ItemKind::C2pa).next().is_none() {
            continue;
        }
        let mut expected = Vec::new();
        for item in s.items_of(::asset_io::ItemKind::Xmp) {
            for extent in item.extents() {
                let range = s.segment(extent.segment()).unwrap().range();
                expected.push((range.offset(), range.len()));
            }
        }
        expected.sort_unstable();
        expected.dedup();
        if expected.is_empty() {
            continue;
        }
        let locations = new
            .get_writer("x")
            .unwrap()
            .get_object_locations(&mut Cursor::new(&bytes))
            .unwrap();
        let mut actual: Vec<_> = locations
            .iter()
            .filter(|l| l.htype == ObjectType::Xmp)
            .map(|l| (l.offset, l.length))
            .collect();
        actual.sort_unstable();
        assert_eq!(actual, expected, "{name}");
        compared += 1;
    }
    assert!(compared > 0, "no fixture with a manifest and XMP");
}

#[test]
fn written_manifests_read_back_with_either_reader() {
    let s = store(b"hello");
    let mut problems = Vec::new();
    let mut done = 0;
    for (name, bytes, old, new) in fixtures() {
        let asset_type = name.rsplit('.').next().unwrap().to_ascii_lowercase();
        // Only assets the legacy writer accepts.
        let mut legacy = Cursor::new(Vec::new());
        if old
            .get_writer(&asset_type)
            .unwrap()
            .write_c2pa(&mut Cursor::new(&bytes), &mut legacy, &s)
            .is_err()
        {
            continue;
        }
        let mut out = Cursor::new(Vec::new());
        let written =
            new.get_writer(&asset_type)
                .unwrap()
                .write_c2pa(&mut Cursor::new(&bytes), &mut out, &s);
        if declined(&written) {
            continue;
        }
        if let Err(e) = written {
            problems.push(format!("{name}: write failed: {e}"));
            continue;
        }
        let out = out.into_inner();

        for (who, h) in [("old", &old), ("new", &new)] {
            // The legacy ID3 decoder stops at the malformed compressed frame;
            // asset-io preserves it and can read the manifest after it.
            if name == "id3v23_compression_underflow.mp3" && who == "old" {
                assert!(matches!(
                    h.get_reader().read_c2pa(&mut Cursor::new(&out)),
                    Err(Error::JumbfNotFound)
                ));
                continue;
            }
            match h.get_reader().read_c2pa(&mut Cursor::new(&out)) {
                Ok(got) if got == s => {}
                other => problems.push(format!(
                    "{name}: {who} reader of new output: {:?}",
                    other.map(|v| v.len())
                )),
            }
        }
        // And the other way: the new reader on the legacy writer's output.
        match new
            .get_reader()
            .read_c2pa(&mut Cursor::new(legacy.into_inner()))
        {
            Ok(got) if got == s => {}
            other => problems.push(format!(
                "{name}: new reader of old output: {:?}",
                other.map(|v| v.len())
            )),
        }

        // Replacing, then removing.
        let s2 = store(b"a different, longer payload");
        let mut replaced = Cursor::new(Vec::new());
        let replacement = new.get_writer(&asset_type).unwrap().write_c2pa(
            &mut Cursor::new(&out),
            &mut replaced,
            &s2,
        );
        let (replaced, expected) = if asset_type == "pdf" {
            // PDF updates must preserve earlier manifests rather than replace them.
            assert!(
                matches!(
                    &replacement,
                    Err(Error::NotImplemented(message))
                        if message == "a new PDF C2PA store must extend the existing store: earlier manifests cannot be rewritten or repeated"
                ),
                "{name}: expected PDF history protection, got {replacement:?}"
            );
            (out, &s)
        } else {
            replacement.unwrap_or_else(|e| panic!("{name}: replace failed: {e}"));
            (replaced.into_inner(), &s2)
        };
        let reader = if name == "id3v23_compression_underflow.mp3" {
            &new
        } else {
            &old
        };
        match reader.get_reader().read_c2pa(&mut Cursor::new(&replaced)) {
            Ok(got) if &got == expected => {}
            other => problems.push(format!("{name}: replace: {:?}", other.map(|v| v.len()))),
        }
        let mut removed = Cursor::new(Vec::new());
        new.get_writer(&asset_type)
            .unwrap()
            .remove_c2pa(&mut Cursor::new(&replaced), &mut removed)
            .unwrap();
        let removed = removed.into_inner();
        if !matches!(
            old.get_reader().read_c2pa(&mut Cursor::new(&removed)),
            Err(Error::JumbfNotFound)
        ) {
            problems.push(format!("{name}: manifest still present after remove_c2pa"));
        }
        done += 1;
    }
    assert!(done > 0);
    finish(problems);
}

#[test]
#[cfg(feature = "pdf")]
fn pdf_patch_preserves_earlier_revisions() {
    let adapter = AssetIoAdapter::new("pdf");
    let (_, mut source) = crate::utils::test::create_test_stream("basic.pdf");
    let first_store = store(b"first");
    let mut first_pdf = Cursor::new(Vec::new());
    adapter
        .get_writer("pdf")
        .unwrap()
        .write_c2pa(&mut source, &mut first_pdf, &first_store)
        .unwrap();

    let full_store = asset_io::jumbf::extend(&first_store, &store(b"second")).unwrap();
    let mut second_pdf = Cursor::new(Vec::new());
    adapter
        .get_writer("pdf")
        .unwrap()
        .write_c2pa(&mut first_pdf, &mut second_pdf, &full_store)
        .unwrap();

    let finalized = asset_io::jumbf::extend(&first_store, &store(b"final!")).unwrap();
    adapter
        .asset_patch_ref()
        .unwrap()
        .patch_c2pa(&mut second_pdf, &finalized)
        .unwrap();
    assert!(second_pdf.get_ref().starts_with(first_pdf.get_ref()));
    assert_eq!(
        adapter.get_reader().read_c2pa(&mut second_pdf).unwrap(),
        finalized
    );

    let changed_history = asset_io::jumbf::extend(&store(b"other"), &store(b"final!")).unwrap();
    let before = second_pdf.get_ref().clone();
    assert!(matches!(
        adapter
            .asset_patch_ref()
            .unwrap()
            .patch_c2pa(&mut second_pdf, &changed_history),
        Err(Error::NotImplemented(_))
    ));
    assert_eq!(second_pdf.into_inner(), before);
}

/// JUMBF that is not a C2PA store survives writing and removing C2PA stores, and is
/// not mistaken for one.
#[test]
fn other_jumbf_is_left_alone() {
    let other = superbox([9; 16], b"not c2pa");
    let (name, bytes, _, new) = fixtures()
        .into_iter()
        .find(|f| f.0.ends_with(".jpg"))
        .expect("a JPEG fixture");
    let writer = new.get_writer("x").unwrap();
    let items = |data: &[u8]| {
        let reg = ::asset_io::HandlerRegistry::builtin();
        let s = reg
            .handler("jpg")
            .unwrap()
            .clone()
            .parse(&mut Cursor::new(data.to_vec()))
            .unwrap();
        // Every JUMBF item: the C2PA store and any other type.
        s.items()
            .filter(|e| e.encoding() == ::asset_io::Encoding::Jumbf)
            .map(|e| {
                (
                    e.jumbf_type(),
                    s.read_item(&mut Cursor::new(data.to_vec()), e).unwrap(),
                )
            })
            .collect::<Vec<_>>()
    };

    // A clean asset, then the other JUMBF added to it.
    let mut clean = Cursor::new(Vec::new());
    writer
        .remove_c2pa(&mut Cursor::new(&bytes), &mut clean)
        .unwrap();
    let clean = clean.into_inner();
    // `Updates` only changes the C2PA store, so insert the other JUMBF as a JPEG XT
    // APP11 segment by hand: marker, length, "JP", box instance, packet sequence,
    // then the box.
    assert_eq!(&clean[..2], b"\xff\xd8");
    let mut app11 = b"\xff\xeb".to_vec();
    app11.extend_from_slice(&u16::try_from(10 + other.len()).unwrap().to_be_bytes());
    app11.extend_from_slice(b"JP\x00\x07\x00\x00\x00\x01");
    app11.extend_from_slice(&other);
    let with_other = [&clean[..2], &app11, &clean[2..]].concat();
    assert_eq!(
        items(&with_other),
        [(Some([9; 16]), other.clone())],
        "{name}"
    );
    // It is not a manifest.
    assert!(matches!(
        new.get_reader().read_c2pa(&mut Cursor::new(&with_other)),
        Err(Error::JumbfNotFound)
    ));

    // Adding a C2PA store keeps it, and the store reads back on its own.
    let c2pa = store(b"manifest");
    let mut both = Cursor::new(Vec::new());
    writer
        .write_c2pa(&mut Cursor::new(&with_other), &mut both, &c2pa)
        .unwrap();
    let both = both.into_inner();
    assert_eq!(
        new.get_reader().read_c2pa(&mut Cursor::new(&both)).unwrap(),
        c2pa
    );
    let found = items(&both);
    assert_eq!(found.len(), 2, "{name}");
    assert!(found.contains(&(Some([9; 16]), other.clone())));

    // Replacing the store keeps it too.
    let c2pa2 = store(b"a second, longer manifest");
    let mut replaced = Cursor::new(Vec::new());
    writer
        .write_c2pa(&mut Cursor::new(&both), &mut replaced, &c2pa2)
        .unwrap();
    let replaced = replaced.into_inner();
    assert_eq!(
        new.get_reader()
            .read_c2pa(&mut Cursor::new(&replaced))
            .unwrap(),
        c2pa2
    );
    assert!(items(&replaced).contains(&(Some([9; 16]), other.clone())));

    // Removing the store leaves only the other JUMBF.
    let mut removed = Cursor::new(Vec::new());
    writer
        .remove_c2pa(&mut Cursor::new(&replaced), &mut removed)
        .unwrap();
    assert_eq!(items(&removed.into_inner()), [(Some([9; 16]), other)]);
}

#[test]
fn composed_manifests_agree() {
    let s = store(b"compose");
    let big = store(&vec![0x5au8; 200_000]);
    for ext in ["jpg", "png"] {
        let (old, new): (Box<dyn AssetIO>, Box<dyn AssetIO>) = if ext == "jpg" {
            (
                Box::new(JpegIO::new("jpg")),
                Box::new(AssetIoAdapter::new("jpg")),
            )
        } else {
            (
                Box::new(PngIO::new("png")),
                Box::new(AssetIoAdapter::new("png")),
            )
        };
        let compose = |io: &dyn AssetIO, data: &[u8]| {
            io.composed_data_ref()
                .unwrap()
                .compose_manifest(data, ext)
                .unwrap()
        };
        // A store that fits one segment composes identically.
        assert_eq!(compose(&*old, &s), compose(&*new, &s), "{ext}");

        // A store that spans segments is split at a different size (c2pa-rs keeps
        // JPEG segments to 64000 bytes, asset-io fills them), so compare the
        // payload they carry.
        let (o, n) = (compose(&*old, &big), compose(&*new, &big));
        if ext == "jpg" {
            assert_eq!(jpeg_xt_payload(&o), big, "old jpg");
            assert_eq!(jpeg_xt_payload(&n), big, "new jpg");
        } else {
            assert_eq!(o, n, "{ext}");
        }
    }
}

/// The JUMBF carried by a run of JPEG XT APP11 segments: the segment framing and
/// XT header removed, and the repeated LBox/TBox dropped from every later segment.
fn jpeg_xt_payload(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut first = true;
    while !b.is_empty() {
        assert_eq!(&b[..2], &[0xff, 0xeb], "APP11 marker");
        let len = u16::from_be_bytes([b[2], b[3]]) as usize;
        let seg = &b[4..2 + len];
        assert_eq!(&seg[..2], b"JP");
        // En (2) and Z (4) follow, then LBox/TBox repeated after the first segment.
        let skip = if first { 8 } else { 16 };
        out.extend_from_slice(&seg[skip..]);
        first = false;
        b = &b[2 + len..];
    }
    out
}

#[test]
fn box_maps_agree_apart_from_the_placeholder() {
    let mut problems = Vec::new();
    let mut compared = 0;
    for (name, bytes, old, new) in fixtures() {
        let (old_hash, new_hash) = (old.asset_box_hash_ref(), new.asset_box_hash_ref());
        let (Some(o), Some(n)) = (old_hash, new_hash) else {
            // asset-io can provide box maps for formats whose legacy handler did not.
            if old_hash.is_none() {
                continue;
            }
            if new_hash.is_none()
                && matches!(
                    std::path::Path::new(&name)
                        .extension()
                        .and_then(|ext| ext.to_str()),
                    Some("tif" | "tiff" | "dng")
                )
            {
                // C2PA 2.5 does not support general box hashing for TIFF.
                continue;
            }
            problems.push(format!("{name}: box hash support differs"));
            continue;
        };
        let (Ok(ob), Ok(nb)) = (
            o.get_box_map(&mut Cursor::new(&bytes)),
            n.get_box_map(&mut Cursor::new(&bytes)),
        ) else {
            continue;
        };
        let has_manifest = old.get_reader().read_c2pa(&mut Cursor::new(&bytes)).is_ok();
        let key = |v: Vec<crate::asset_io::BoxMap>| -> Vec<(Vec<String>, u64, u64)> {
            v.into_iter()
                .filter(|b| has_manifest || !(b.names == [C2PA_BOXHASH] && b.range_len == 0))
                .map(|b| (b.names, b.range_start, b.range_len))
                .collect()
        };
        let (ko, mut kn) = (key(ob), key(nb));
        if name == "polyglot_signed.jpg" {
            // The adapter exposes the bytes after JPEG EOI as `c2pa.after`; the
            // legacy JPEG map does not represent that trailer as a box.
            let trailer = (vec!["c2pa.after".to_string()], 71462, 801);
            assert!(
                kn.contains(&trailer),
                "{name}: expected adapter trailer box"
            );
            kn.retain(|b| b != &trailer);
        }
        if ko != kn {
            let at = ko
                .iter()
                .zip(&kn)
                .position(|(a, b)| a != b)
                .unwrap_or(ko.len().min(kn.len()));
            problems.push(format!(
                "{name}: {} vs {} boxes; first difference at #{at}: {:?} vs {:?}",
                ko.len(),
                kn.len(),
                ko.get(at),
                kn.get(at)
            ));
        } else {
            compared += 1;
        }
    }
    assert!(compared > 0);
    finish(problems);
}

#[test]
fn the_registry_resolves_formats_to_the_adapter() {
    let ctx = crate::Context::new();
    for f in [
        "jpg",
        "jpeg",
        "image/jpeg",
        "png",
        "image/png",
        "tif",
        "tiff",
        "image/tiff",
        "dng",
        "image/dng",
        "image/x-adobe-dng",
        "mp3",
        "audio/mpeg",
        "audio/mp3",
        "audio/x-mp3",
        "audio/mpeg3",
        "flac",
        "audio/flac",
        "audio/x-flac",
        "gif",
        "image/gif",
    ] {
        assert!(ctx.io().handler(f).is_some(), "{f}");
        assert!(ctx.io().writer(f).is_some(), "{f}");
    }
    assert_eq!(ctx.io().mime_for("jpg"), Some("image/jpeg"));
    assert_eq!(ctx.io().mime_for("png"), Some("image/png"));
    assert_eq!(ctx.io().mime_for("tif"), Some("image/tiff"));
    assert_eq!(ctx.io().mime_for("dng"), Some("image/x-adobe-dng"));
    assert_eq!(ctx.io().mime_for("mp3"), Some("audio/mpeg"));
    assert_eq!(ctx.io().mime_for("flac"), Some("audio/flac"));
    assert_eq!(ctx.io().mime_for("gif"), Some("image/gif"));
    for format in ["mp3", "audio/x-mp3", "audio/mpeg3", "flac"] {
        let handler = ctx.io().handler(format).unwrap();
        assert!(handler.supported_types().contains(&"mp3"), "{format}");
        assert!(handler.supported_types().contains(&"flac"), "{format}");
    }
    assert!(!ctx.io().is_bmff_format("jpg"));

    // asset-io does not declare the raw formats, so TiffIO still reads them, and they
    // remain read-only.
    for f in ["arw", "image/x-sony-arw", "nef", "image/x-nikon-nef"] {
        assert!(ctx.io().handler(f).is_some(), "{f}");
        assert!(ctx.io().writer(f).is_none(), "{f}");
    }
}

#[test]
fn new_formats_sign_and_validate() {
    use crate::{utils::test::test_context, Builder, Reader, ValidationState};

    for (format, bytes) in [
        (
            "mp3",
            include_bytes!("../../tests/fixtures/sample1.mp3").as_slice(),
        ),
        (
            "flac",
            include_bytes!("../../tests/fixtures/sample1.flac").as_slice(),
        ),
        (
            "gif",
            include_bytes!("../../tests/fixtures/sample1.gif").as_slice(),
        ),
    ] {
        let adapter = AssetIoAdapter::new(format);
        assert_eq!(
            adapter.asset_box_hash_ref().is_some(),
            format == "gif",
            "{format}"
        );
        let mut builder = Builder::from_context(test_context())
            .with_definition(
                serde_json::json!({
                    "claim_generator_info": [{"name": "asset_io_test"}],
                    "title": format,
                    "assertions": [{
                        "label": "c2pa.actions",
                        "data": {"actions": [{
                            "action": "c2pa.created",
                            "digitalSourceType": "http://c2pa.org/digitalsourcetype/empty"
                        }]}
                    }]
                })
                .to_string(),
            )
            .unwrap();
        let signer = crate::utils::test_signer::test_signer(crate::SigningAlg::Ps256);
        let mut output = Cursor::new(Vec::new());
        builder
            .sign(
                signer.as_ref(),
                format,
                &mut Cursor::new(bytes),
                &mut output,
            )
            .unwrap_or_else(|e| panic!("{format}: sign failed: {e}"));
        let reader = Reader::from_context(test_context())
            .with_stream(format, output)
            .unwrap();
        assert_ne!(
            reader.validation_state(),
            ValidationState::Invalid,
            "{format}: {:?}",
            reader.validation_status()
        );
    }
}

/// With a real store in the file, the SVG manifest is excluded by its payload alone,
/// as the legacy handler does, and everything else is reported around it.
#[test]
fn svg_manifest_locations_match_legacy() {
    let s = store(b"hello");
    let mut done = 0;
    for p in fixture_paths() {
        if p.extension().and_then(|e| e.to_str()) != Some("svg") {
            continue;
        }
        let bytes = fs::read(&p).unwrap();
        let (old, new) = (SvgIO::new("svg"), AssetIoAdapter::new("svg"));
        if legacy_reads_non_jumbf(&old, &bytes) {
            continue;
        }
        let name = p.file_name().unwrap().to_string_lossy().into_owned();

        let mut out = Cursor::new(Vec::new());
        new.get_writer("svg")
            .unwrap()
            .write_c2pa(&mut Cursor::new(&bytes), &mut out, &s)
            .unwrap();
        let out = out.into_inner();

        let locations = |io: &dyn AssetIO| {
            let mut v: Vec<_> = io
                .get_writer("svg")
                .unwrap()
                .get_object_locations(&mut Cursor::new(&out))
                .unwrap()
                .into_iter()
                .map(|l| (l.offset, l.length, l.htype))
                .collect();
            v.sort_by_key(|l| l.0);
            v
        };
        let (ol, nl) = (locations(&old), locations(&new));
        let c2pa = |v: &[(u64, u64, ObjectType)]| {
            v.iter()
                .find(|l| l.2 == ObjectType::C2pa)
                .map(|l| (l.0, l.1))
        };
        assert_eq!(c2pa(&ol), c2pa(&nl), "{name}");

        // The locations tile the file with no overlap.
        let mut at = 0;
        for (offset, length, _) in &nl {
            assert_eq!(*offset, at, "{name}: gap or overlap in {nl:?}");
            at += length;
        }
        assert_eq!(at, out.len() as u64, "{name}");

        // The legacy reader and remover agree with the new ones.
        assert_eq!(
            old.get_reader().read_c2pa(&mut Cursor::new(&out)).unwrap(),
            s,
            "{name}"
        );
        let remove = |io: &dyn AssetIO| {
            let mut o = Cursor::new(Vec::new());
            io.get_writer("svg")
                .unwrap()
                .remove_c2pa(&mut Cursor::new(&out), &mut o)
                .unwrap();
            o.into_inner()
        };
        let removed = remove(&new);
        assert!(
            new.get_reader()
                .read_c2pa(&mut Cursor::new(&removed))
                .is_err(),
            "{name}"
        );
        assert!(
            old.get_reader()
                .read_c2pa(&mut Cursor::new(&removed))
                .is_err(),
            "{name}"
        );
        done += 1;
    }
    assert!(done > 0);
}

/// Signing through the adapter yields a file the SDK reads and validates, in each
/// format the adapter serves beyond JPEG and PNG.
#[test]
fn signs_and_validates() {
    use crate::{
        utils::{test::test_context, test_signer::test_signer},
        Builder, Reader, SigningAlg,
    };
    let signer = test_signer(SigningAlg::Ed25519);
    let mut cases = vec![
        ("sample1.svg", "image/svg+xml"),
        ("sample1.webp", "image/webp"),
        ("sample1.wav", "audio/wav"),
        ("test.avi", "video/avi"),
        ("TUSCANY.TIF", "image/tiff"),
        ("MultiPage.tif", "image/tiff"),
        ("test.tiff", "image/tiff"),
        ("Foo.dng", "image/x-adobe-dng"),
        ("subfiles.dng", "image/x-adobe-dng"),
    ];
    if cfg!(feature = "pdf") {
        cases.extend([
            ("basic.pdf", "application/pdf"),
            ("express.pdf", "application/pdf"),
            ("basic-no-xmp.pdf", "application/pdf"),
        ]);
    }
    for (file, mime) in cases {
        let src = fs::read(crate::utils::test::fixture_path(file)).unwrap();
        let mut builder = Builder::from_context(test_context())
            .with_definition(
                r#"{"title": "t", "claim_generator_info": [{"name": "t", "version": "1"}]}"#,
            )
            .unwrap();
        let mut out = Cursor::new(Vec::new());
        builder
            .sign(signer.as_ref(), mime, &mut Cursor::new(&src), &mut out)
            .unwrap_or_else(|e| panic!("{file}: sign failed: {e}"));
        out.set_position(0);
        let reader = Reader::from_context(test_context())
            .with_stream(mime, &mut out)
            .unwrap_or_else(|e| panic!("{file}: read failed: {e}"));
        assert_eq!(
            reader.active_manifest().unwrap().title(),
            Some("t"),
            "{file}"
        );
        assert_ne!(
            reader.validation_state(),
            crate::ValidationState::Invalid,
            "{file}: {:?}",
            reader.validation_status()
        );
    }
}

/// `builder.prefer_box_hash` picks a box hash for every container that can name its
/// boxes, and the result validates; other containers keep the data hash.
#[test]
fn prefer_box_hash_applies_to_every_named_box_container() {
    use crate::{
        utils::{test::test_context, test_signer::test_signer},
        Builder, Reader, SigningAlg,
    };
    let signer = test_signer(SigningAlg::Ed25519);
    let mut cases = vec![
        ("CA.jpg", "image/jpeg", true),
        ("sample1.png", "image/png", true),
        ("sample1.gif", "image/gif", true),
        ("sample1.svg", "image/svg+xml", false),
        ("sample1.webp", "image/webp", true),
        ("sample1.wav", "audio/wav", true),
        ("test.avi", "video/avi", true),
        ("sample1.mp3", "audio/mpeg", false),
        ("TUSCANY.TIF", "image/tiff", false),
    ];
    if cfg!(feature = "pdf") {
        cases.push(("basic.pdf", "application/pdf", false));
    }
    for (file, mime, boxes) in cases {
        let src = fs::read(crate::utils::test::fixture_path(file)).unwrap();
        let context = test_context()
            .with_settings_value("builder.prefer_box_hash", true)
            .unwrap();
        let mut builder = Builder::from_context(context)
            .with_definition(
                r#"{"title": "t", "claim_generator_info": [{"name": "t", "version": "1"}]}"#,
            )
            .unwrap();
        let mut out = Cursor::new(Vec::new());
        builder
            .sign(signer.as_ref(), mime, &mut Cursor::new(&src), &mut out)
            .expect("sign");
        out.set_position(0);
        let reader = Reader::from_context(test_context())
            .with_stream(mime, &mut out)
            .expect("read");
        assert_eq!(reader.json().contains("c2pa.hash.boxes"), boxes, "{file}");
        assert_ne!(
            reader.validation_state(),
            crate::ValidationState::Invalid,
            "{file}: {:?}",
            reader.validation_status()
        );
    }
}

/// A manifest in a stream with several Flate filters reads as it does with the
/// legacy PDF parser.
#[cfg(feature = "pdf")]
#[test]
fn pdf_manifest_with_repeated_flate_filters_is_read() {
    use lopdf::Object;

    use crate::asset_handlers::pdf::tests::{flate_manifest_stream, pdf_with_manifest_stream};

    let manifest = b"\0\0\0\x08jumb";
    let inner = flate_manifest_stream(manifest);
    let mut outer = flate_manifest_stream(&inner.content);
    outer.dict.set(
        "Filter",
        vec![
            Object::Name(b"FlateDecode".to_vec()),
            Object::Name(b"FlateDecode".to_vec()),
        ],
    );
    outer
        .dict
        .set("DecodeParms", vec![Object::Null, Object::Null]);
    let bytes = pdf_with_manifest_stream(outer);
    let adapter = AssetIoAdapter::new("pdf");
    assert_eq!(
        adapter
            .get_reader()
            .read_c2pa(&mut Cursor::new(&bytes))
            .unwrap(),
        manifest
    );
}

/// A manifest the container decompresses is held to
/// `core.max_decompressed_manifest_size_in_mb`.
#[cfg(feature = "pdf")]
#[test]
fn pdf_manifest_decompression_honors_the_size_setting() {
    use crate::{
        asset_handlers::pdf::tests::{flate_manifest_stream, pdf_with_manifest_stream},
        store::Store,
        Context,
    };

    let bytes = pdf_with_manifest_stream(flate_manifest_stream(&vec![1u8; 2 * 1024 * 1024]));
    let load = |limit_mb: usize| {
        let context = Context::new()
            .with_settings_value("core.max_decompressed_manifest_size_in_mb", limit_mb)
            .unwrap();
        let mut stream = Cursor::new(&bytes);
        let structure = crate::store::open_structure(
            context.io().container_handler("pdf").unwrap(),
            &mut stream,
        )
        .unwrap();
        Store::load_jumbf_from_structure(&mut stream, &structure, &context)
    };
    assert!(matches!(load(1), Err(Error::InvalidAsset(_))));
    assert!(load(3).is_ok());
}

/// A PDF with a populated approval signature is signed in a new revision, which
/// leaves the signed bytes alone.
#[cfg(feature = "pdf")]
#[test]
fn pdf_with_a_populated_signature_is_signed_and_validates() {
    use crate::{
        asset_handlers::pdf::tests::pdf_with_populated_signature,
        utils::{test::test_context, test_signer::test_signer},
        Builder, Reader, SigningAlg,
    };

    let source = pdf_with_populated_signature();
    let mut builder = Builder::from_context(test_context())
        .with_definition(
            r#"{"title": "t", "claim_generator_info": [{"name": "t", "version": "1"}]}"#,
        )
        .unwrap();
    let signer = test_signer(SigningAlg::Ed25519);
    let mut out = Cursor::new(Vec::new());
    builder
        .sign(
            signer.as_ref(),
            "application/pdf",
            &mut Cursor::new(&source),
            &mut out,
        )
        .expect("sign a PDF with a populated signature");
    assert!(out.get_ref().starts_with(&source));
    out.set_position(0);
    let reader = Reader::from_context(test_context())
        .with_stream("application/pdf", &mut out)
        .unwrap();
    assert_ne!(
        reader.validation_state(),
        crate::ValidationState::Invalid,
        "{:?}",
        reader.validation_status()
    );
}

/// An ID3v2.3 tag with unsynchronisation is rewritten without it, keeping its frames.
#[test]
fn mp3_with_an_unsynchronised_id3_tag_is_signed_and_validates() {
    use crate::{
        asset_handlers::id3_helper::ID3V2Header,
        utils::{test::test_context, test_signer::test_signer},
        Builder, Reader, SigningAlg,
    };

    let sample = fs::read(crate::utils::test::fixture_path("sample1.mp3")).unwrap();
    let audio = match ID3V2Header::parse_from_bytes(&sample[..10]).unwrap() {
        Some(header) => &sample[header.get_size() as usize..],
        None => &sample[..],
    };
    // A frame holding bytes that unsynchronisation changes (FF E0 is stored FF 00 E0).
    let value = b"title\xff\xe0end"; // ISO 8859-1
    let mut frame = b"TXXX".to_vec();
    let body = [b"\x00".as_slice(), b"d\x00".as_slice(), value.as_slice()].concat();
    frame.extend((body.len() as u32).to_be_bytes());
    frame.extend([0, 0]);
    frame.extend(&body);
    let mut unsynchronised = Vec::new();
    for (i, &b) in frame.iter().enumerate() {
        unsynchronised.push(b);
        if b == 0xff && frame.get(i + 1).is_none_or(|&n| n == 0 || n >= 0xe0) {
            unsynchronised.push(0);
        }
    }
    let mut source = b"ID3\x03\x00\x80".to_vec();
    let size = unsynchronised.len() as u32;
    source.extend([
        (size >> 21) as u8 & 0x7f,
        (size >> 14) as u8 & 0x7f,
        (size >> 7) as u8 & 0x7f,
        size as u8 & 0x7f,
    ]);
    source.extend(&unsynchronised);
    source.extend(audio);
    assert!(unsynchronised.windows(3).any(|w| w == [0xff, 0x00, 0xe0]));

    let mut builder = Builder::from_context(test_context())
        .with_definition(
            r#"{"title": "t", "claim_generator_info": [{"name": "t", "version": "1"}]}"#,
        )
        .unwrap();
    let signer = test_signer(SigningAlg::Ed25519);
    let mut out = Cursor::new(Vec::new());
    builder
        .sign(
            signer.as_ref(),
            "audio/mpeg",
            &mut Cursor::new(&source),
            &mut out,
        )
        .expect("sign an MP3 with an unsynchronised ID3 tag");
    out.set_position(0);
    let tag = id3::Tag::read_from2(&mut out).unwrap();
    let extended = tag
        .extended_texts()
        .find(|t| t.description == "d")
        .expect("the frame is kept");
    assert_eq!(extended.value, "title\u{ff}\u{e0}end");
    out.set_position(0);
    let reader = Reader::from_context(test_context())
        .with_stream("audio/mpeg", &mut out)
        .unwrap();
    assert_ne!(
        reader.validation_state(),
        crate::ValidationState::Invalid,
        "{:?}",
        reader.validation_status()
    );
}
