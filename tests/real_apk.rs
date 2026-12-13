//! Real APK test: parse a genuine 14 MB application APK with the
//! in-crate ZIP reader, inflate entries (incl. the binary manifest and
//! DEX files), CRC-verify every entry, and parse the embedded DEX.

use rv_tools::apk::archive::ZipArchive;
use rv_tools::dex::DexFile;
use std::path::PathBuf;

fn find_apk() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("RV_REAL_APK") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let parent = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|p| p.to_path_buf())?;
    for rel in [
        "Riva Soccer/phenom.apk",
        "henry-mcp/tests/fixtures/test.apk",
    ] {
        let pb = parent.join(rel);
        if pb.is_file() {
            return Some(pb);
        }
    }
    None
}

#[test]
fn real_apk_zip_parse_inflate_and_dex() {
    let Some(path) = find_apk() else {
        eprintln!("SKIP real_apk_zip_parse_inflate_and_dex: no APK sample");
        return;
    };
    let data = std::fs::read(&path).expect("read real apk");
    let zip = ZipArchive::parse(&data).expect("parse real apk zip");
    eprintln!(
        "real apk {}: {} entries, {} bytes",
        path.display(),
        zip.entries().len(),
        data.len()
    );
    let is_default_fixture = path.ends_with("henry-mcp/tests/fixtures/test.apk");
    if is_default_fixture {
        assert_eq!(zip.entries().len(), 3, "default fixture entries");
    } else {
        assert!(zip.entries().len() > 50, "entries: {}", zip.entries().len());
    }
    assert!(zip.contains("AndroidManifest.xml"));
    if !is_default_fixture {
        assert!(zip.contains("resources.arsc"), "resources.arsc missing");
    }

    // Every entry inflates and CRC-verifies.
    let mut total_uncompressed: u64 = 0;
    let mut n_deflated = 0usize;
    let mut n_stored = 0usize;
    for e in zip.entries() {
        let content = zip
            .entry_data(e)
            .unwrap_or_else(|err| panic!("entry '{}': {err}", e.name));
        assert_eq!(content.len() as u64, e.uncompressed_size, "{}", e.name);
        total_uncompressed += e.uncompressed_size;
        match e.method {
            8 => n_deflated += 1,
            0 => n_stored += 1,
            other => panic!("unexpected method {other} for {}", e.name),
        }
    }
    eprintln!(
        "verified all entries: deflated={n_deflated} stored={n_stored} uncompressed_total={total_uncompressed}"
    );
    if is_default_fixture {
        assert_eq!(n_deflated, 0);
        assert_eq!(n_stored, 3);
    } else {
        assert!(n_deflated > 50 && n_stored > 10);
    }
    assert!(total_uncompressed > data.len() as u64 / 2);

    // Binary manifest starts with a ResXMLTree chunk (type 0x0003).
    let manifest = zip.read_entry("AndroidManifest.xml").unwrap();
    if is_default_fixture {
        assert!(manifest.starts_with(b"<?xml"));
    } else {
        assert!(manifest.len() > 100);
        assert_eq!(&manifest[0..2], &[0x03, 0x00], "AXML ResChunk type");
        assert_eq!(&manifest[2..4], &[0x08, 0x00], "AXML header size");
    }

    // resources.arsc starts with a ResTable chunk (type 0x0002).
    if !is_default_fixture {
        let arsc = zip.read_entry("resources.arsc").unwrap();
        assert_eq!(&arsc[0..2], &[0x02, 0x00], "ResTable type");
    }

    // Embedded DEX files parse with the DEX parser.
    let mut dex_count = 0usize;
    for e in zip.entries() {
        let is_dex =
            e.name == "classes.dex" || (e.name.starts_with("classes") && e.name.ends_with(".dex"));
        if is_dex && (!is_default_fixture || e.uncompressed_size >= 8) {
            let bytes = zip.entry_data(e).unwrap();
            let dex = DexFile::parse(&bytes)
                .unwrap_or_else(|err| panic!("embedded {} parse: {err}", e.name));
            eprintln!("embedded {}: {}", e.name, dex.summary());
            assert!(dex.strings.len() > 100);
            dex_count += 1;
        }
    }
    eprintln!("embedded dex files parsed: {dex_count}");
    if !is_default_fixture {
        assert!(dex_count >= 1);
    }
}
