//! Real resources.arsc test against a genuine application's table.

use rv_tools::apk::archive::ZipArchive;
use rv_tools::resources::arsc_reader::parse;
use rv_tools::resources::arsc_writer::encode;
use std::path::PathBuf;

fn arsc_bytes() -> Option<Vec<u8>> {
    let parent = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|p| p.to_path_buf())?;
    for rel in ["Riva Soccer/phenom.apk", "Riva Soccer/RivaSoccer.apk"] {
        let pb = parent.join(rel);
        if pb.is_file() {
            let data = std::fs::read(&pb).unwrap();
            let zip = ZipArchive::parse(&data).unwrap();
            if let Ok(b) = zip.read_entry("resources.arsc") {
                return Some(b);
            }
        }
    }
    None
}

#[test]
fn real_arsc_parse_write_parse_and_resolve() {
    let Some(bytes) = arsc_bytes() else {
        eprintln!("SKIP real_arsc: no APK sample");
        return;
    };
    let table = parse(&bytes).expect("parse real resources.arsc");
    eprintln!("real arsc: {} ({} bytes)", table.summary(), bytes.len());
    assert!(!table.packages.is_empty());
    assert!(table.global_strings.len() > 100);
    let pkg = &table.packages[0];
    eprintln!(
        "package id=0x{:x} name={} types={} keys={} specs={} typechunks={}",
        pkg.id,
        pkg.name,
        pkg.type_strings.len(),
        pkg.key_strings.len(),
        pkg.type_specs.len(),
        pkg.types.len()
    );
    assert!(pkg.id != 0);
    assert!(!pkg.name.is_empty());
    assert!(pkg.types.len() > 10, "types: {}", pkg.types.len());

    // Validate every entry reference.
    let mut total = 0usize;
    let mut complex = 0usize;
    for t in &pkg.types {
        assert!(
            (t.id as usize) >= 1 && (t.id as usize) <= pkg.type_strings.len(),
            "type id {} out of typeStrings range {}",
            t.id,
            pkg.type_strings.len()
        );
        for e in t.entries.iter().flatten() {
            assert!(
                (e.key_idx as usize) < pkg.key_strings.len(),
                "key_idx {} out of range",
                e.key_idx
            );
            total += 1;
            if matches!(
                e.value,
                rv_tools::resources::arsc_reader::EntryValue::Complex { .. }
            ) {
                complex += 1;
            }
        }
    }
    eprintln!("validated entries: {total} (complex={complex})");
    assert!(total > 100);

    // parse -> write -> parse must be model-identical.
    let rewritten = encode(&table).expect("re-encode real arsc");
    let table2 = parse(&rewritten).expect("re-parse rewritten arsc");
    assert_eq!(table2, table, "arsc round-trip model drift");
    eprintln!(
        "rewritten arsc: {} bytes (original {})",
        rewritten.len(),
        bytes.len()
    );

    // Resolver: find a real string entry and resolve it by id + name.
    let mut found: Option<(u32, String, String)> = None;
    'outer: for t in &pkg.types {
        let tname = table
            .type_names(pkg)
            .get(t.id as usize - 1)
            .cloned()
            .unwrap_or_default();
        if tname != "string" {
            continue;
        }
        for (idx, e) in t.entries.iter().enumerate() {
            if let Some(e) = e {
                let ename = pkg.key_strings[e.key_idx as usize].clone();
                let res_id = ((pkg.id & 0xFF) << 24)
                    | (((t.id as u32) + pkg.type_id_offset) << 16)
                    | (idx as u32 & 0xFFFF);
                found = Some((res_id, tname.clone(), ename));
                break 'outer;
            }
        }
    }
    let (res_id, tname, ename) = found.expect("a real string entry");
    let resolved = table.resolve_id(res_id).expect("resolve by id");
    assert_eq!(resolved.entry_name, ename);
    assert_eq!(resolved.type_name, tname);
    let formatted = table.format_entry_value(&resolved.value);
    eprintln!("resolved 0x{res_id:08x} {tname}/{ename} = {formatted}");
    assert!(!formatted.is_empty());
    let by_name = table.resolve_name(&pkg.name, "string", &ename);
    assert!(!by_name.is_empty());
}
