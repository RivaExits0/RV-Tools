//! Deterministic malformed-input fuzzing: mutated/truncated buffers
//! are fed to every parser entry point. The requirement under test
//! is simply that none of them panic (any Ok/Err result is fine).

use rv_tools::apk::archive::{write_zip, ZipArchive, ZipWriteEntry};
use rv_tools::binary::elf::ElfFile;
use rv_tools::binary::macho::{parse_fat, MachOFile};
use rv_tools::binary::pe::PeFile;
use rv_tools::core::report::analyze_bytes;
use rv_tools::core::writer::Writer;
use rv_tools::dex::DexFile;
use rv_tools::resources::arsc_reader::parse as parse_arsc;

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 11
    }
    fn byte(&mut self) -> u8 {
        (self.next() & 0xFF) as u8
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % (n.max(1) as u64)) as usize
    }
}

fn exercise_all(data: &[u8]) {
    let a = analyze_bytes(None, data);
    let _ = a.to_text();
    let _ = a.to_json();
    let _ = DexFile::parse(data);
    if let Ok(zip) = ZipArchive::parse(data) {
        for e in zip.entries().to_vec() {
            let _ = zip.entry_data(&e);
        }
    }
    let _ = rv_tools::axml::decoder::decode(data);
    let _ = parse_arsc(data);
    let _ = ElfFile::parse(data);
    let _ = PeFile::parse(data);
    let _ = MachOFile::parse(data);
    let _ = parse_fat(data);
    let _ = rv_tools::signer::v2::find_signing_block(data);
    let _ = rv_tools::signer::verify::verify_apk(data);
    let _ = rv_tools::smali::lexer::tokenize(&String::from_utf8_lossy(data));
    let _ = rv_tools::mcp::jsonrpc::parse_json(&String::from_utf8_lossy(data));
}

fn base_buffers() -> Vec<Vec<u8>> {
    let mut bases: Vec<Vec<u8>> = Vec::new();
    // synthetic zip
    bases.push(
        write_zip(&[
            ZipWriteEntry::stored("AndroidManifest.xml", b"<manifest/>".to_vec()),
            ZipWriteEntry::deflated("classes.dex", b"dexbytes".to_vec()),
        ])
        .unwrap(),
    );
    // synthetic AXML
    bases.push(
        rv_tools::axml::encoder::encode_xml_text(
            "<manifest package=\"com.example\"><uses-sdk android:minSdkVersion=\"24\" xmlns:android=\"http://schemas.android.com/apk/res/android\" /></manifest>",
        )
        .unwrap(),
    );
    // minimal dex header
    let mut w = Writer::new();
    w.bytes(b"dex\n039\0");
    w.u32_le(0);
    w.bytes(&[0u8; 20]);
    w.u32_le(0x70);
    w.u32_le(0x70);
    w.u32_le(0x12345678);
    for _ in 0..17 {
        w.u32_le(0);
    }
    bases.push(w.into_vec());
    // minimal ELF64 header (valid magic, mostly zero fields)
    let mut w = Writer::new();
    w.bytes(b"\x7fELF");
    w.u8(2);
    w.u8(1);
    w.u8(1);
    w.u8(0);
    w.bytes(&[0u8; 8]);
    w.u16_le(2);
    w.u16_le(0xB7);
    w.u32_le(1);
    w.u64_le(0x401000);
    w.u64_le(64);
    w.u64_le(0);
    w.u32_le(0);
    w.u16_le(64);
    w.u16_le(56);
    w.u16_le(0);
    w.u16_le(64);
    w.u16_le(0);
    w.u16_le(0);
    bases.push(w.into_vec());
    // real dex prefix if present
    let dex_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|p| p.join("capcut_19.10.0-re/raw/dex41/classes42.dex"));
    if let Some(p) = dex_path {
        if let Ok(data) = std::fs::read(&p) {
            bases.push(data[..8192.min(data.len())].to_vec());
        }
    }
    bases
}

#[test]
fn mutated_buffers_never_panic_any_parser() {
    let bases = base_buffers();
    let mut rng = Lcg(0x8537_41ab_1234_5678);
    for base in &bases {
        for _ in 0..120 {
            let mut buf = base.clone();
            // truncate at a random point
            let cut = rng.below(buf.len() + 1);
            buf.truncate(cut);
            // flip up to 8 random bytes
            let flips = rng.below(8);
            for _ in 0..flips {
                if !buf.is_empty() {
                    let i = rng.below(buf.len());
                    buf[i] ^= 1u8 << rng.below(8);
                }
            }
            exercise_all(&buf);
        }
    }
}

#[test]
fn random_garbage_with_welded_magics_never_panics() {
    let mut rng = Lcg(0xdead_beef_cafe_f00d);
    let magics: [&[u8]; 6] = [
        b"dex\n039\0",
        b"\x7fELF\x02\x01\x01\0",
        b"MZ",
        b"PK\x03\x04",
        &[0xCF, 0xFA, 0xED, 0xFE],
        &[0xCA, 0xFE, 0xBA, 0xBE],
    ];
    for _ in 0..250 {
        let len = rng.below(512);
        let mut buf: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        let magic = magics[rng.below(magics.len())];
        if buf.len() >= magic.len() {
            buf[..magic.len()].copy_from_slice(magic);
        }
        exercise_all(&buf);
    }
}
