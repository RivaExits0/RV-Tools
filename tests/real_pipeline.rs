//! Real pipeline test: unpack -> build -> zipalign round-trip using
//! a genuine DEX (classes42.dex from a production app) packaged with
//! a genuine binary manifest and resources.arsc from another real APK.

use rv_tools::apk::align::align_zip;
use rv_tools::apk::archive::{write_zip, ZipArchive, ZipWriteEntry};
use rv_tools::apk::build::build_apk;
use rv_tools::apk::unpack::unpack_apk;
use rv_tools::axml::decoder::decode;
use rv_tools::dex::DexFile;
use rv_tools::smali::disassembler::format_class_smali;
use std::path::PathBuf;

fn parent() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn tempdir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("rv-real-pipeline-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn real_annotations_debug_roundtrip() {
    // dex -> smali text (with .annotation/.param/.line/.local) ->
    // parse -> build DEX -> parse -> smali text must be identical.
    let mut checked_dexes = 0usize;
    let mut total_classes = 0usize;
    let mut annotation_lines = 0usize;

    let mut check = |dex_bytes: &[u8], label: &str| {
        let dex = DexFile::parse(dex_bytes).unwrap();
        let mut files = Vec::new();
        for idx in 0..dex.class_defs.len() {
            let text = rv_tools::smali::disassembler::format_class_smali(&dex, idx)
                .unwrap_or_else(|e| panic!("[{label}] format class {idx}: {e}"));
            annotation_lines += text.lines().filter(|l| l.contains(".annotation")).count();
            let parsed = rv_tools::smali::parser::parse_smali_file(&text)
                .unwrap_or_else(|e| panic!("[{label}] parse smali class {idx}: {e}\n{text:.800}"));
            files.push(parsed);
        }
        let rebuilt_bytes = rv_tools::apk::build::build_dex(&files)
            .unwrap_or_else(|e| panic!("[{label}] build dex: {e}"));
        let rebuilt = DexFile::parse(&rebuilt_bytes).unwrap();
        assert_eq!(
            rebuilt.class_defs.len(),
            dex.class_defs.len(),
            "[{label}] class count"
        );
        for idx in 0..dex.class_defs.len() {
            let desc = dex
                .type_name(dex.class_defs[idx].class_idx)
                .unwrap()
                .to_string();
            let built_idx = rebuilt
                .class_defs
                .iter()
                .position(|d| rebuilt.type_name(d.class_idx).unwrap() == desc)
                .unwrap_or_else(|| panic!("[{label}] rebuilt missing {desc}"));
            let a = rv_tools::smali::disassembler::format_class_smali(&dex, idx).unwrap();
            let b = rv_tools::smali::disassembler::format_class_smali(&rebuilt, built_idx).unwrap();
            assert_eq!(a, b, "[{label}] smali text drift for {desc}");
        }
        checked_dexes += 1;
        total_classes += dex.class_defs.len();
        eprintln!(
            "[{label}] {} classes annotation/debug round-trip ok",
            dex.class_defs.len()
        );
    };

    let p42 = parent().join("capcut_19.10.0-re/raw/dex41/classes42.dex");
    if p42.is_file() {
        let data = std::fs::read(&p42).unwrap();
        check(&data, "classes42.dex");
    }
    let phenom_path = parent().join("Riva Soccer/phenom.apk");
    if phenom_path.is_file() {
        let apk = std::fs::read(&phenom_path).unwrap();
        let zip = ZipArchive::parse(&apk).unwrap();
        if let Ok(c2) = zip.read_entry("classes2.dex") {
            check(&c2, "phenom classes2.dex");
        }
        if let Ok(c1) = zip.read_entry("classes.dex") {
            // classes.dex is large (9465 classes); format+parse+build
            // it too as the strongest end-to-end check. In debug builds
            // this takes minutes, so it is gated to release profiles
            // (or RV_FULL_ANN_ROUNDTRIP=1).
            let full =
                !cfg!(debug_assertions) || std::env::var_os("RV_FULL_ANN_ROUNDTRIP").is_some();
            if full {
                check(&c1, "phenom classes.dex");
            } else {
                eprintln!("skipping full classes.dex annotation round-trip in debug build (set RV_FULL_ANN_ROUNDTRIP=1 to force)");
            }
        }
    }
    if checked_dexes == 0 {
        eprintln!("SKIP real_annotations_debug_roundtrip: no samples");
        return;
    }
    eprintln!(
        "annotation/debug round-trip: {checked_dexes} dex files, {total_classes} classes, {annotation_lines} annotation lines seen"
    );
    assert!(total_classes > 200);
}

#[test]
fn real_unpack_build_align_pipeline() {
    let dex_path = parent().join("capcut_19.10.0-re/raw/dex41/classes42.dex");
    let apk_path = parent().join("Riva Soccer/phenom.apk");
    if !dex_path.is_file() || !apk_path.is_file() {
        eprintln!("SKIP real_unpack_build_align_pipeline: samples missing");
        return;
    }
    let dex_bytes = std::fs::read(&dex_path).unwrap();
    let original_dex = DexFile::parse(&dex_bytes).unwrap();
    let phenom = std::fs::read(&apk_path).unwrap();
    let phenom_zip = ZipArchive::parse(&phenom).unwrap();
    let manifest_bytes = phenom_zip.read_entry("AndroidManifest.xml").unwrap();
    let arsc_bytes = phenom_zip.read_entry("resources.arsc").unwrap();
    let original_manifest_text = decode(&manifest_bytes).unwrap().to_text();

    // Package the real pieces into a synthetic APK and unpack it.
    let synthetic = write_zip(&[
        ZipWriteEntry::deflated("AndroidManifest.xml", manifest_bytes),
        ZipWriteEntry::deflated("classes.dex", dex_bytes.clone()),
        ZipWriteEntry::stored("resources.arsc", arsc_bytes),
        ZipWriteEntry::stored("assets/note.txt", b"pipeline".to_vec()),
    ])
    .unwrap();
    let work = tempdir("work");
    let unpack_dir = work.join("src");
    let report = unpack_apk(&synthetic, &unpack_dir).unwrap();
    eprintln!("unpack report: {report:?}");
    assert_eq!(report.entries, 4);
    assert_eq!(report.dex_files, 1);
    assert!(report.manifest_decoded);
    assert_eq!(report.smali_files, original_dex.class_defs.len());
    assert_eq!(
        std::fs::read(unpack_dir.join("assets/note.txt")).unwrap(),
        b"pipeline"
    );
    // decoded manifest text on disk matches the real manifest decode
    let on_disk = std::fs::read_to_string(unpack_dir.join("AndroidManifest.xml")).unwrap();
    assert_eq!(on_disk, original_manifest_text);

    // Rebuild the APK from the unpacked sources.
    let rebuilt = build_apk(&unpack_dir).unwrap();
    let zip = ZipArchive::parse(&rebuilt).unwrap();
    assert!(zip.contains("AndroidManifest.xml"));
    assert!(zip.contains("classes.dex"));
    assert!(zip.contains("resources.arsc"));
    assert!(zip.contains("assets/note.txt"));
    let rebuilt_manifest = zip.read_entry("AndroidManifest.xml").unwrap();
    assert_eq!(
        decode(&rebuilt_manifest).unwrap().to_text(),
        original_manifest_text,
        "rebuilt manifest text drift"
    );

    // Rebuilt DEX: same classes, and every class's smali text is
    // identical to the original DEX's smali text.
    let rebuilt_dex_bytes = zip.read_entry("classes.dex").unwrap();
    let rebuilt_dex = DexFile::parse(&rebuilt_dex_bytes).unwrap();
    eprintln!(
        "original: {} | rebuilt: {}",
        original_dex.summary(),
        rebuilt_dex.summary()
    );
    assert_eq!(rebuilt_dex.class_defs.len(), original_dex.class_defs.len());
    for (ci, def) in original_dex.class_defs.iter().enumerate() {
        let desc = original_dex.type_name(def.class_idx).unwrap().to_string();
        let built_idx = rebuilt_dex
            .class_defs
            .iter()
            .position(|d| rebuilt_dex.type_name(d.class_idx).unwrap() == desc)
            .unwrap_or_else(|| panic!("rebuilt dex missing class {desc}"));
        let a = format_class_smali(&original_dex, ci).unwrap();
        let b = format_class_smali(&rebuilt_dex, built_idx).unwrap();
        assert_eq!(a, b, "smali text drift for class {desc}");
    }

    // Zipalign: all data offsets aligned, contents unchanged.
    let aligned = align_zip(&rebuilt, 4).unwrap();
    let azip = ZipArchive::parse(&aligned).unwrap();
    assert_eq!(azip.entries().len(), zip.entries().len());
    for e in azip.entries() {
        let off = azip.entry_data_offset(e).unwrap();
        assert_eq!(off % 4, 0, "entry {} offset {off} misaligned", e.name);
        let orig = zip.entry(&e.name).unwrap();
        assert_eq!(
            azip.entry_data(e).unwrap(),
            zip.entry_data(orig).unwrap(),
            "content drift for {}",
            e.name
        );
    }
    eprintln!(
        "pipeline ok: {} classes semantic-equal, {} entries aligned",
        original_dex.class_defs.len(),
        azip.entries().len()
    );

    let _ = std::fs::remove_dir_all(&work);
}
