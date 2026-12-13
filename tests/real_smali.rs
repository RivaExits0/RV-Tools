//! Real-file smali round-trip test: every sampled method of a genuine
//! DEX is disassembled to smali text, parsed back, re-assembled, and
//! the resulting code units must match the original bytes exactly.

use rv_tools::dex::DexFile;
use rv_tools::error::Result;
use rv_tools::smali::assembler::{assemble, AssembleOptions, RefResolver};
use rv_tools::smali::disassembler::{disassemble, format_body};
use rv_tools::smali::parser::{parse_body_text, BodyItem, Payload};
use std::collections::HashMap;
use std::path::PathBuf;

struct DexResolver {
    strings: HashMap<String, u32>,
    types: HashMap<String, u32>,
    fields: HashMap<(String, String, String), u32>,
    methods: HashMap<(String, String, String), u32>,
    protos: HashMap<String, u32>,
}

impl DexResolver {
    fn new(dex: &DexFile) -> Self {
        let mut strings = HashMap::new();
        for (i, s) in dex.strings.iter().enumerate() {
            strings.entry(s.clone()).or_insert(i as u32);
        }
        let mut types = HashMap::new();
        for (i, t) in dex.types.iter().enumerate() {
            types.entry(t.clone()).or_insert(i as u32);
        }
        let mut fields = HashMap::new();
        for (i, f) in dex.fields.iter().enumerate() {
            let key = (
                dex.types[f.class_idx as usize].clone(),
                dex.strings[f.name_idx as usize].clone(),
                dex.types[f.type_idx as usize].clone(),
            );
            fields.entry(key).or_insert(i as u32);
        }
        let mut methods = HashMap::new();
        let mut protos = HashMap::new();
        for (i, p) in dex.protos.iter().enumerate() {
            if let Ok(d) = rv_tools::dex::protos::proto_display(p, &dex.types) {
                protos.entry(d).or_insert(i as u32);
            }
        }
        for (i, m) in dex.methods.iter().enumerate() {
            let proto =
                rv_tools::dex::protos::proto_display(&dex.protos[m.proto_idx as usize], &dex.types)
                    .unwrap_or_default();
            let key = (
                dex.types[m.class_idx as usize].clone(),
                dex.strings[m.name_idx as usize].clone(),
                proto,
            );
            methods.entry(key).or_insert(i as u32);
        }
        DexResolver {
            strings,
            types,
            fields,
            methods,
            protos,
        }
    }
}

impl RefResolver for DexResolver {
    fn string_idx(&self, s: &str) -> Result<u32> {
        self.strings
            .get(s)
            .copied()
            .ok_or_else(|| rv_tools::RvError::invalid_data(format!("string '{s}' not in dex")))
    }
    fn type_idx(&self, desc: &str) -> Result<u32> {
        self.types
            .get(desc)
            .copied()
            .ok_or_else(|| rv_tools::RvError::invalid_data(format!("type '{desc}' not in dex")))
    }
    fn field_idx(&self, owner: &str, name: &str, ty: &str) -> Result<u32> {
        self.fields
            .get(&(owner.to_string(), name.to_string(), ty.to_string()))
            .copied()
            .ok_or_else(|| {
                rv_tools::RvError::invalid_data(format!("field {owner}->{name}:{ty} not in dex"))
            })
    }
    fn method_idx(&self, owner: &str, name: &str, proto: &str) -> Result<u32> {
        self.methods
            .get(&(owner.to_string(), name.to_string(), proto.to_string()))
            .copied()
            .ok_or_else(|| {
                rv_tools::RvError::invalid_data(format!("method {owner}->{name}{proto} not in dex"))
            })
    }
    fn proto_idx(&self, proto: &str) -> Result<u32> {
        self.protos
            .get(proto)
            .copied()
            .ok_or_else(|| rv_tools::RvError::invalid_data(format!("proto '{proto}' not in dex")))
    }
}

fn manifest_parent() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn roundtrip_dex(
    path: &std::path::Path,
    stride: usize,
    include_tries: bool,
    label: &str,
) -> (usize, usize) {
    let data = std::fs::read(path).expect("read real dex");
    let dex = DexFile::parse(&data).expect("parse real dex");
    let resolver = DexResolver::new(&dex);
    eprintln!("[{label}] {}", dex.summary());
    let mut tested = 0usize;
    let mut payload_methods = 0usize;
    let mut counter = 0usize;
    for (ci, _def) in dex.class_defs.iter().enumerate() {
        let cdata = dex.class_data(ci).expect("class data");
        for m in cdata
            .direct_methods
            .iter()
            .chain(cdata.virtual_methods.iter())
        {
            if m.code_off == 0 {
                continue;
            }
            counter += 1;
            let code = dex.code_for(m).expect("code item");
            let selected = counter.is_multiple_of(stride)
                || (include_tries && !code.tries.is_empty())
                || counter <= 20;
            if !selected {
                continue;
            }
            let dis = disassemble(&dex, &code).unwrap_or_else(|e| {
                panic!(
                    "[{label}] class {ci} method {} disassemble failed: {e}",
                    m.method_idx
                )
            });
            if dis
                .items
                .iter()
                .any(|i| matches!(i, BodyItem::Payload(Payload::ArrayData { .. })))
            {
                payload_methods += 1;
            }
            let text = format_body(&dis.items);
            let items = parse_body_text(&text).unwrap_or_else(|e| {
                panic!(
                    "[{label}] class {ci} method {} parse failed: {e}\n--- text ---\n{text}--- end ---",
                    m.method_idx
                )
            });
            let units = assemble(&items, &resolver, AssembleOptions::default())
                .unwrap_or_else(|e| {
                    panic!(
                        "[{label}] class {ci} method {} assemble failed: {e}\n--- text ---\n{text}--- end ---",
                        m.method_idx
                    )
                });
            if units != code.insns {
                let mut first = 0usize;
                while first < units.len().min(code.insns.len()) && units[first] == code.insns[first]
                {
                    first += 1;
                }
                panic!(
                    "[{label}] class {ci} method {} round-trip mismatch at unit {first}: \
                     assembled len {} vs original {}, assembled {:#x} vs original {:#x}\n--- text ---\n{text}--- end ---",
                    m.method_idx,
                    units.len(),
                    code.insns.len(),
                    units.get(first).copied().unwrap_or(0),
                    code.insns.get(first).copied().unwrap_or(0),
                );
            }
            tested += 1;
        }
    }
    eprintln!(
        "[{label}] round-tripped {tested} methods (array-data payloads in {payload_methods})"
    );
    (tested, payload_methods)
}

#[test]
fn real_small_dexes_full_smali_roundtrip() {
    let parent = manifest_parent();
    let mut total = 0usize;
    let mut total_payload = 0usize;
    for name in ["classes41.dex", "classes42.dex", "classes43.dex"] {
        let p = parent.join("capcut_19.10.0-re/raw/dex41").join(name);
        if !p.is_file() {
            continue;
        }
        let (t, pay) = roundtrip_dex(&p, 1, true, name);
        total += t;
        total_payload += pay;
    }
    if total == 0 {
        eprintln!("SKIP real_small_dexes_full_smali_roundtrip: no samples");
        return;
    }
    eprintln!(
        "small dexes total round-tripped: {total} (array-data payload methods: {total_payload})"
    );
    assert!(
        total > 500,
        "expected >500 methods round-tripped, got {total}"
    );
}

#[test]
fn real_large_dex_sampled_smali_roundtrip() {
    let parent = manifest_parent();
    let p = parent.join("capcut_19.10.0-re/raw/dex41/classes.dex");
    if !p.is_file() {
        eprintln!("SKIP real_large_dex_sampled_smali_roundtrip: no sample");
        return;
    }
    let (tested, payloads) = roundtrip_dex(&p, 29, true, "classes.dex(sampled)");
    eprintln!("large dex sampled round-tripped: {tested} methods, array payloads {payloads}");
    assert!(tested > 500, "expected >500 sampled methods, got {tested}");
}
