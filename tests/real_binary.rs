//! Real binary tests: parse the running test binary / the rv binary
//! itself as ELF, and a genuine Windows PE executable (jq) with the
//! ELF/PE parsers.

use rv_tools::binary::elf::ElfFile;
use rv_tools::binary::pe::PeFile;
use std::path::PathBuf;

fn parent() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

#[test]
fn real_elf_self_parse() {
    let exe = std::env::current_exe().expect("current exe (a real ELF)");
    let data = std::fs::read(&exe).unwrap();
    let elf = ElfFile::parse(&data).expect("parse test binary ELF");
    eprintln!("{}: {}", exe.display(), elf.summary());
    assert_eq!(elf.class, rv_tools::binary::elf::ElfClass::Bits64);
    assert!(!elf.program_headers.is_empty());
    assert!(elf.sections.len() > 5, "sections: {}", elf.sections.len());
    let text = elf.section_by_name(".text").expect(".text section");
    assert!(text.size > 0 && text.addr != 0);
    let dynsym_names: Vec<&str> = elf
        .symbols()
        .iter()
        .map(|s| s.name.as_str())
        .filter(|n| !n.is_empty())
        .collect();
    eprintln!(
        "named symbols: {} (sample: {:?})",
        dynsym_names.len(),
        &dynsym_names[..dynsym_names.len().min(5)]
    );
    // A dynamically linked test binary must expose some symbols.
    assert!(
        dynsym_names.len() > 5,
        "expected dynsym symbols, got {dynsym_names:?}"
    );
}

#[test]
fn real_pe_parse() {
    let mut found: Option<PathBuf> = None;
    if let Ok(p) = std::env::var("RV_REAL_PE") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            found = Some(pb);
        }
    }
    if found.is_none() {
        for rel in ["tmp/pe-test/jq-1.7.1.exe", "tmp/pe-test/jq-1.6.exe"] {
            let pb = parent().join(rel);
            if pb.is_file() {
                found = Some(pb);
                break;
            }
        }
    }
    let Some(path) = found else {
        eprintln!("SKIP real_pe_parse: no PE sample");
        return;
    };
    let data = std::fs::read(&path).unwrap();
    let pe = PeFile::parse(&data).expect("parse real PE");
    eprintln!("{}: {}", path.display(), pe.summary());
    assert!(pe.is_64, "jq sample is PE32+");
    assert_eq!(pe.machine, 0x8664);
    assert_eq!(pe.sections.len(), usize::from(pe.number_of_sections));
    assert!(pe.sections.len() >= 5);
    let text = pe.section_by_name(".text").expect(".text section");
    assert!(text.virtual_size > 0);
    assert!(pe.entry_point_rva != 0);
    // RVA translation lands inside the image mappings
    let off = pe
        .rva_to_offset(text.virtual_address)
        .expect("text RVA maps");
    assert!(off < data.len());
    eprintln!(
        "sections: {:?}",
        pe.sections
            .iter()
            .map(|s| s.name.as_str())
            .collect::<Vec<_>>()
    );
    eprintln!("data directories present: {}", pe.data_directories.len());
    assert!(pe.data_directories.len() >= 10);
}
