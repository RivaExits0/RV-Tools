//! Real signing tests:
//! 1. Verify the v2 signature of a genuine production APK (4096-bit
//!    RSA, SHA-512 content digest) with our verifier.
//! 2. When OpenSSL-generated key/cert fixtures are present (see
//!    RV_TEST_KEY_DER / RV_TEST_CERT_DER, defaulting to
//!    /tmp/rv-signer-test/), parse them with our PKCS#8/X.509 parsers,
//!    sign an APK, and verify it back.

use rv_tools::apk::archive::{write_zip, ZipWriteEntry};
use rv_tools::signer::ecdsa::parse_pkcs8_any;
use rv_tools::signer::verify::{sign_apk, verify_apk};
use rv_tools::signer::x509::parse_certificate;
use std::path::PathBuf;

fn parent() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

#[test]
fn real_production_apk_v2_verifies() {
    let path = parent().join("Riva Soccer/phenom.apk");
    if !path.is_file() {
        eprintln!("SKIP real_production_apk_v2_verifies: no sample");
        return;
    }
    let data = std::fs::read(&path).unwrap();
    let report = verify_apk(&data).expect("verify real production APK");
    eprintln!(
        "real apk verify report: v1={:?} v2 signers={:?}",
        report.v1.is_some(),
        report.v2.as_ref().map(|v| v.signers)
    );
    let v2 = report.v2.expect("production APK must carry a v2 signature");
    assert_eq!(v2.signers, 1);
    // The production APK also carries a v3 block (pair 0xf05368c0)
    // produced by apksigner; it must verify too. (Other pairs in
    // the block, e.g. verity padding and stamp blocks, are ignored.)
    let v3 = report
        .v3
        .expect("production APK must carry a verifiable v3 signature");
    assert_eq!(v3.signers, 1);
    assert!(v3.min_sdk <= v3.max_sdk);
    assert!(
        report.v1.is_none(),
        "production APK unexpectedly has v1 signatures"
    );
}

#[test]
fn openssl_key_signs_and_verifies() {
    let key_path = std::env::var_os("RV_TEST_KEY_DER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/rv-signer-test/key.der"));
    let cert_path = std::env::var_os("RV_TEST_CERT_DER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/rv-signer-test/cert.der"));
    if !key_path.is_file() || !cert_path.is_file() {
        eprintln!("SKIP openssl_key_signs_and_verifies: fixtures missing");
        return;
    }
    let key_der = std::fs::read(&key_path).unwrap();
    let cert_der = std::fs::read(&cert_path).unwrap();
    let key = parse_pkcs8_any(&key_der).expect("parse OpenSSL PKCS#8 key");
    let cert = parse_certificate(&cert_der).expect("parse OpenSSL certificate");
    eprintln!(
        "openssl cert: CN={} serial={} pubkey={:?}",
        cert.subject_cn,
        cert.serial,
        match &cert.public_key {
            rv_tools::signer::ecdsa::AnyPublicKey::Rsa(k) => format!("RSA {} bits", k.n.bit_len()),
            rv_tools::signer::ecdsa::AnyPublicKey::Ec(_) => "EC P-256".to_string(),
            rv_tools::signer::ecdsa::AnyPublicKey::Dsa(k) => format!("DSA {} bits", k.p.bit_len()),
        }
    );
    assert_eq!(cert.public_key, key.public_any());
    assert!(cert.verify_self_signed().unwrap());

    let apk = write_zip(&[
        ZipWriteEntry::stored("AndroidManifest.xml", b"<manifest/>".to_vec()),
        ZipWriteEntry::deflated("classes.dex", b"dexbytes".to_vec()),
    ])
    .unwrap();
    let signed = sign_apk(&apk, &key, &cert_der, &cert).unwrap();
    let report = verify_apk(&signed).expect("verify openssl-signed apk");
    assert!(report.v1.is_some() && report.v2.is_some());
    assert_eq!(report.v1.unwrap().subject_cn, cert.subject_cn);
}
