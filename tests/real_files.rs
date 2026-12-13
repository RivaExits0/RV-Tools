//! Real-file tests: parse genuine DEX/APK/ELF/PE samples found on
//! disk (candidate paths relative to the repository's parent
//! directory, overridable with the `RV_REAL_DEX` / `RV_REAL_APK`
//! environment variables). When a sample is absent the test prints a
//! skip notice and passes, so the suite stays green on machines
//! without the samples; when present it performs deep structural
//! validation of every parsed item.
//!
//! Run with `cargo test --test real_files -- --nocapture` to see the
//! reported counts for the real samples.

use rv_tools::core::magic::FileKind;
use rv_tools::core::report::analyze_bytes;
use rv_tools::dex::DexFile;
use std::path::PathBuf;

fn manifest_parent() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn find_candidate(env_var: &str, relatives: &[&str]) -> Option<PathBuf> {
    if let Ok(p) = std::env::var(env_var) {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let parent = manifest_parent();
    for rel in relatives {
        let pb = parent.join(rel);
        if pb.is_file() {
            return Some(pb);
        }
    }
    None
}

#[test]
fn real_dex_deep_validation() {
    let Some(path) = find_candidate(
        "RV_REAL_DEX",
        &[
            "capcut_19.10.0-re/raw/dex41/classes.dex",
            "capcut_19.10.0-re/raw/dex41/classes41.dex",
        ],
    ) else {
        eprintln!("SKIP real_dex_deep_validation: no real DEX sample found");
        return;
    };
    let data = std::fs::read(&path).expect("read real dex");
    eprintln!("real dex: {} ({} bytes)", path.display(), data.len());
    assert_eq!(analyze_bytes(None, &data).kind, FileKind::Dex);

    let dex = DexFile::parse(&data).expect("parse real dex");
    eprintln!("real dex summary: {}", dex.summary());
    assert!(dex.strings.len() > 1000, "strings: {}", dex.strings.len());
    assert!(dex.types.len() > 1000, "types: {}", dex.types.len());
    assert!(
        dex.class_defs.len() > 100,
        "classes: {}",
        dex.class_defs.len()
    );

    let mut n_fields = 0usize;
    let mut n_methods = 0usize;
    let mut n_code = 0usize;
    let mut n_tries = 0usize;
    let mut n_debug = 0usize;
    let mut n_static_values = 0usize;
    let mut n_annotations_dirs = 0usize;

    for (ci, def) in dex.class_defs.iter().enumerate() {
        // class descriptor + superclass / interfaces must resolve
        let _cls = dex
            .type_name(def.class_idx)
            .unwrap_or_else(|e| panic!("class {ci} class_idx unresolved: {e}"));
        if let Some(s) = def.superclass_idx {
            dex.type_name(s)
                .unwrap_or_else(|e| panic!("class {ci} superclass unresolved: {e}"));
        }
        for iface in &def.interfaces {
            dex.type_name(*iface as u32)
                .unwrap_or_else(|e| panic!("class {ci} interface unresolved: {e}"));
        }

        let cdata = dex
            .class_data(ci)
            .unwrap_or_else(|e| panic!("class {ci} class_data parse: {e}"));
        n_fields += cdata.static_fields.len() + cdata.instance_fields.len();
        for f in cdata
            .static_fields
            .iter()
            .chain(cdata.instance_fields.iter())
        {
            assert!(
                (f.field_idx as usize) < dex.fields.len(),
                "class {ci} field_idx {} out of range",
                f.field_idx
            );
        }

        let sv = dex
            .static_values_for(ci)
            .unwrap_or_else(|e| panic!("class {ci} static values: {e}"));
        if def.static_values_off != 0 {
            n_static_values += sv.len();
        }

        let ann = dex
            .annotations_for(ci)
            .unwrap_or_else(|e| panic!("class {ci} annotations dir: {e}"));
        if def.annotations_off != 0 {
            n_annotations_dirs += 1;
            if ann.class_annotations_off != 0 {
                rv_tools::dex::annotations::parse_annotation_set(
                    dex.raw(),
                    ann.class_annotations_off,
                )
                .unwrap_or_else(|e| panic!("class {ci} class annotation set: {e}"));
            }
        }

        for m in cdata
            .direct_methods
            .iter()
            .chain(cdata.virtual_methods.iter())
        {
            n_methods += 1;
            assert!(
                (m.method_idx as usize) < dex.methods.len(),
                "class {ci} method_idx {} out of range",
                m.method_idx
            );
            if m.code_off == 0 {
                continue;
            }
            let code = dex
                .code_for(m)
                .unwrap_or_else(|e| panic!("class {ci} method {} code parse: {e}", m.method_idx));
            n_code += 1;
            assert!(
                !code.insns.is_empty(),
                "class {ci} method {} has code_off but no insns",
                m.method_idx
            );
            for t in &code.tries {
                n_tries += 1;
                let end = t.start_addr as usize + t.insn_count as usize;
                assert!(
                    end <= code.insns.len(),
                    "try range [{},{end}) exceeds insns {} (class {ci} method {})",
                    t.start_addr,
                    code.insns.len(),
                    m.method_idx
                );
                for pair in &t.handler.pairs {
                    assert!(
                        (pair.type_idx as usize) < dex.types.len(),
                        "catch type_idx {} out of range ({} types)",
                        pair.type_idx,
                        dex.types.len()
                    );
                    assert!(
                        (pair.address as usize) <= code.insns.len(),
                        "catch handler address {} beyond insns {}",
                        pair.address,
                        code.insns.len()
                    );
                }
                if let Some(a) = t.handler.catch_all_address {
                    assert!(
                        (a as usize) <= code.insns.len(),
                        "catch-all address {a} beyond insns {}",
                        code.insns.len()
                    );
                }
            }
            if code.debug_info_off != 0 {
                let dbg = dex.debug_for(&code).unwrap_or_else(|e| {
                    panic!("class {ci} method {} debug_info: {e}", m.method_idx)
                });
                if !dbg.events.is_empty() {
                    n_debug += 1;
                }
                for ev in &dbg.events {
                    if let rv_tools::dex::debug::DebugEvent::Position { address, .. } = ev {
                        assert!(
                            (*address as usize) <= code.insns.len(),
                            "debug position address {address} beyond insns {}",
                            code.insns.len()
                        );
                    }
                }
            }
        }
    }
    eprintln!(
        "real dex validated: fields={n_fields} methods={n_methods} code_items={n_code} \
         tries={n_tries} debug_infos_with_events={n_debug} static_values={n_static_values} \
         annotation_dirs={n_annotations_dirs}"
    );
    assert!(
        n_code > 1000,
        "expected >1000 real code items, got {n_code}"
    );
    assert!(
        n_methods > 1000,
        "expected >1000 real methods, got {n_methods}"
    );
    assert!(
        n_tries > 100,
        "expected >100 real try blocks, got {n_tries}"
    );
}

#[test]
fn real_dex_variants_parse() {
    let parent = manifest_parent();
    let mut checked = 0usize;
    for name in ["classes41.dex", "classes42.dex", "classes43.dex"] {
        let p = parent.join("capcut_19.10.0-re/raw/dex41").join(name);
        if !p.is_file() {
            continue;
        }
        let data = std::fs::read(&p).expect("read variant dex");
        let dex = DexFile::parse(&data).unwrap_or_else(|e| panic!("parse {name}: {e}"));
        eprintln!("variant {name}: {}", dex.summary());
        assert!(!dex.class_defs.is_empty(), "{name} has no classes");
        checked += 1;
    }
    if checked == 0 {
        eprintln!("SKIP real_dex_variants_parse: no variant dex samples");
    }
}

#[test]
fn real_apk_and_pe_and_elf_detection() {
    // Real APK (14 MB app) if present.
    if let Some(apk) = find_candidate(
        "RV_REAL_APK",
        &[
            "Riva Soccer/phenom.apk",
            "henry-mcp/tests/fixtures/test.apk",
        ],
    ) {
        let data = std::fs::read(&apk).expect("read real apk");
        let a = analyze_bytes(Some(&apk.to_string_lossy()), &data);
        eprintln!(
            "real apk {} -> type={} entries={}",
            apk.display(),
            a.kind.as_str(),
            a.zip_entries.len()
        );
        assert_eq!(
            a.kind,
            FileKind::Apk,
            "expected APK detection for {}",
            apk.display()
        );
        assert!(
            a.zip_entries.iter().any(|n| n == "AndroidManifest.xml"),
            "real apk entries missing AndroidManifest.xml: {:?}",
            &a.zip_entries[..a.zip_entries.len().min(10)]
        );
        assert!(
            a.zip_entries.iter().any(|n| n.ends_with(".dex")),
            "real apk entries missing a .dex file"
        );
    } else {
        eprintln!("SKIP real apk detection: no sample");
    }

    // Real PE (jq .exe) if present.
    if let Some(pe) = find_candidate(
        "RV_REAL_PE",
        &["tmp/pe-test/jq-1.7.1.exe", "tmp/pe-test/jq-1.6.exe"],
    ) {
        let data = std::fs::read(&pe).expect("read real pe");
        let a = analyze_bytes(None, &data);
        eprintln!(
            "real pe {} -> {}",
            pe.display(),
            a.to_text().replace('\n', " | ")
        );
        assert_eq!(a.kind, FileKind::Pe);
        let txt = a.to_text();
        assert!(
            txt.contains("pe.machine"),
            "pe facts missing machine: {txt}"
        );
        assert!(txt.contains("pe.number_of_sections"), "{txt}");
    } else {
        eprintln!("SKIP real pe detection: no sample");
    }

    // Real ELF: the test binary currently running is an ELF executable.
    let exe = std::env::current_exe().expect("current exe");
    let data = std::fs::read(&exe).expect("read own test binary (real ELF)");
    let a = analyze_bytes(None, &data);
    eprintln!("real elf {} -> type={}", exe.display(), a.kind.as_str());
    assert_eq!(a.kind, FileKind::Elf);
    assert!(a.to_text().contains("elf.class"), "elf facts missing class");
}
