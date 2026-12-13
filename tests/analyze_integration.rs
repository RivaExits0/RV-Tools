use rv_tools::cli::{parse, CliCommand};
use rv_tools::core::magic::{detect, FileKind};
use rv_tools::core::report::analyze_bytes;
use rv_tools::core::writer::Writer;

fn dex_fixture() -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(b"dex\n039\0");
    w.bytes(&[0u8; 4]); // checksum
    w.bytes(&[0u8; 20]); // signature
    w.u32_le(112); // file_size
    w.u32_le(0x70); // header_size
    w.u32_le(0x12345678); // endian tag
    w.u32_le(0); // link size
    w.u32_le(0); // link off
    w.u32_le(0); // map off
    w.u32_le(0); // string_ids size
    w.u32_le(0); // string_ids off
    w.into_vec()
}

#[test]
fn analyze_dex_end_to_end() {
    let data = dex_fixture();
    let a = analyze_bytes(Some("classes.dex"), &data);
    assert_eq!(a.kind, FileKind::Dex);
    let j = a.to_json();
    assert!(j.contains("\"type\": \"dex\""), "{j}");
    assert!(a.to_text().contains("dex"));
}

#[test]
fn analyze_empty_and_garbage_do_not_panic() {
    assert_eq!(analyze_bytes(None, &[]).kind, FileKind::Unknown);
    assert_eq!(analyze_bytes(None, &[9u8; 3]).kind, FileKind::Unknown);
    assert_eq!(detect(&[0xFF, 0xFE, 0xFD]).kind, FileKind::Unknown);
}

#[test]
fn cli_analyze_json_roundtrip() {
    let c = parse(&["analyze".into(), "x.apk".into(), "--json".into()]).unwrap();
    assert_eq!(
        c.command,
        CliCommand::Analyze {
            file: "x.apk".to_string(),
            json: true
        }
    );
}

#[test]
fn deterministic_pseudo_random_inputs_never_panic() {
    // Tiny LCG: deterministic fuzzing without any external crate.
    let mut state: u64 = 0x1234_5678_9abc_def0;
    let mut next = move || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as u32
    };
    for _ in 0..500 {
        let len = (next() % 300) as usize;
        let mut buf = vec![0u8; len];
        for b in buf.iter_mut() {
            *b = (next() & 0xFF) as u8;
        }
        // Sometimes weld a real magic onto the front.
        match next() % 5 {
            0 if len >= 8 => buf[0..4].copy_from_slice(b"dex\n"),
            1 if len >= 4 => buf[0..4].copy_from_slice(b"\x7fELF"),
            2 if len >= 2 => buf[0..2].copy_from_slice(b"MZ"),
            3 if len >= 4 => buf[0..4].copy_from_slice(b"PK\x03\x04"),
            _ => {}
        }
        let a = analyze_bytes(None, &buf);
        let _ = a.to_json();
        let _ = a.to_text();
        let _ = detect(&buf);
    }
}
