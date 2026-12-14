# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- Contain APK unpack output paths so entries and classes cannot escape the
  output directory.

### Changed
- Clippy-safe cleanup; strict clippy with warnings denied and expanded CI
  checks, kept compatible across toolchains.

## [0.1.0] - 2026-12-13

### Added
- Initial release of the pure-Rust `rv` binary (zero external crates, no
  external process execution):
  - APK/ZIP reading and writing (stored + DEFLATE, ZIP64), unpack, build,
    and zipalign.
  - DEX parsing, smali disassembly and assembly with byte-identical
    round-trips.
  - Binary XML (`AndroidManifest.xml`) and `resources.arsc` codecs.
  - APK signing and verification: v1 (JAR), v2, and v3; RSA-PKCS#1,
    RSA-PSS, ECDSA P-256, and DSA; SHA-256/SHA-512 and fs-verity digests.
  - ELF, PE, and Mach-O structure parsing.
  - Structured DEX-to-Java-like decompiler (CFG, SSA, structured output).
  - MCP server over stdio exposing eight tools.

[Unreleased]: https://github.com/RivaExits0/RV-Tools/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/RivaExits0/RV-Tools/releases/tag/v0.1.0
