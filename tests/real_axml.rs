//! Real binary-XML test against a genuine application's manifest.

use rv_tools::apk::archive::ZipArchive;
use rv_tools::axml::decoder::decode;
use rv_tools::axml::encoder::{encode, encode_xml_text};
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
    for rel in ["Riva Soccer/phenom.apk", "Riva Soccer/RivaSoccer.apk"] {
        let pb = parent.join(rel);
        if pb.is_file() {
            return Some(pb);
        }
    }
    None
}

#[test]
fn real_manifest_decode_encode_roundtrip() {
    let Some(path) = find_apk() else {
        eprintln!("SKIP real_manifest_decode_encode_roundtrip: no APK sample");
        return;
    };
    let data = std::fs::read(&path).expect("read apk");
    let zip = ZipArchive::parse(&data).expect("parse zip");
    let manifest = zip
        .read_entry("AndroidManifest.xml")
        .expect("manifest entry");
    let doc = decode(&manifest).expect("decode real AXML manifest");
    eprintln!(
        "real manifest: root={} elements={} attrs_on_root={} resource_ids={}",
        doc.root.name,
        doc.count_elements(),
        doc.root.attributes.len(),
        doc.resource_ids.len()
    );
    assert_eq!(doc.root.name, "manifest");
    assert!(
        doc.count_elements() > 50,
        "elements: {}",
        doc.count_elements()
    );
    let package = doc
        .root
        .attributes
        .iter()
        .find(|a| a.name == "package")
        .expect("package attribute on manifest root");
    eprintln!("package = {}", package.value);
    assert!(!package.value.is_empty());
    assert!(
        package.value.contains('.'),
        "package looks wrong: {}",
        package.value
    );
    assert!(
        doc.find_child("application").is_some(),
        "no <application> child in real manifest"
    );

    let text = doc.to_text();
    assert!(text.contains("<manifest"), "{:.400}", text);
    assert!(text.contains("package=\""), "{:.400}", text);
    eprintln!("decoded manifest text: {} chars", text.len());

    // decode -> encode -> decode must be text-stable.
    let re_encoded = encode(&doc).expect("re-encode decoded manifest");
    let doc2 = decode(&re_encoded).expect("decode re-encoded manifest");
    assert_eq!(doc2.to_text(), text, "AXML encode/decode text drift");

    // text -> encode -> decode must also be text-stable.
    let from_text = encode_xml_text(&text).expect("encode manifest text");
    let doc3 = decode(&from_text).expect("decode text-encoded manifest");
    assert_eq!(doc3.to_text(), text, "XML text encode/decode drift");
    eprintln!(
        "manifest sizes: original={} re-encoded={} from-text={}",
        manifest.len(),
        re_encoded.len(),
        from_text.len()
    );
}
