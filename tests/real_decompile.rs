//! Real decompilation tests against production DEX files.

use rv_tools::decompiler::java_writer::decompile_class;
use rv_tools::dex::DexFile;
use std::path::PathBuf;

fn parent() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

#[test]
fn real_small_dex_all_classes_decompile() {
    let path = parent().join("capcut_19.10.0-re/raw/dex41/classes42.dex");
    if !path.is_file() {
        eprintln!("SKIP real_small_dex_all_classes_decompile");
        return;
    }
    let data = std::fs::read(&path).unwrap();
    let dex = DexFile::parse(&data).unwrap();
    let mut total_len = 0usize;
    let mut structured_markers = 0usize;
    for idx in 0..dex.class_defs.len() {
        let java = decompile_class(&dex, idx)
            .unwrap_or_else(|e| panic!("decompile class {idx} failed: {e}"));
        assert!(
            java.contains("Decompiled by rv"),
            "class {idx} header missing"
        );
        total_len += java.len();
        for marker in ["while (", "if (", "try {", "switch ("] {
            if java.contains(marker) {
                structured_markers += 1;
                break;
            }
        }
    }
    eprintln!(
        "decompiled {} classes ({} bytes), {} with structured control flow",
        dex.class_defs.len(),
        total_len,
        structured_markers
    );
    assert!(total_len > 1000);
}

#[test]
fn real_large_dex_sampled_classes_decompile() {
    let path = parent().join("capcut_19.10.0-re/raw/dex41/classes.dex");
    if !path.is_file() {
        eprintln!("SKIP real_large_dex_sampled_classes_decompile");
        return;
    }
    let data = std::fs::read(&path).unwrap();
    let dex = DexFile::parse(&data).unwrap();
    let mut done = 0usize;
    // Every 97th class: a deterministic spread over the 10k classes.
    let mut idx = 0usize;
    while idx < dex.class_defs.len() {
        let java = decompile_class(&dex, idx)
            .unwrap_or_else(|e| panic!("decompile sampled class {idx} failed: {e}"));
        assert!(!java.is_empty());
        done += 1;
        idx += 97;
    }
    eprintln!(
        "decompiled {done} sampled classes from {} total",
        dex.class_defs.len()
    );
    assert!(done >= 50, "sampled only {done}");
}
