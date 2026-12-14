# RV-Tools

[![CI](https://github.com/RivaExits0/RV-Tools/actions/workflows/ci.yml/badge.svg)](https://github.com/RivaExits0/RV-Tools/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/RivaExits0/RV-Tools)](https://github.com/RivaExits0/RV-Tools/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Rust 2021](https://img.shields.io/badge/rust-2021-blue.svg)](https://www.rust-lang.org/)
[![MCP](https://img.shields.io/badge/MCP-Model%20Context%20Protocol-orange)](https://modelcontextprotocol.io/)

**RV-Tools (`rv`) is an independent, pure-Rust reverse-engineering toolkit in a single binary with zero external crates and no external process execution.** It re-implements the workflows normally done with jadx, apktool, baksmali/smali, apksigner and zipalign: APK/ZIP handling, DEX parsing, smali disassembly and assembly, binary XML and `resources.arsc` codecs, APK building, signing and verification (v1/v2/v3), ELF/PE/Mach-O parsing, a structured DEX-to-Java decompiler, and an MCP server over stdio.

RV-Tools only parses and transforms the files you give it; analyzed APKs and binaries are never executed, and the shipped code makes no network requests and invokes no external tools.

> **Turkish / Türkçe:** RV-Tools, saf Rust ile yazılmış bağımsız bir reverse-engineering aracıdır: APK/DEX/AXML/smali çözümleme, disassembly/assembly, APK imzalama (v1/v2/v3) ve doğrulama, ELF/PE/Mach-O ayrıştırma, yapılandırılmış decompiler ve MCP sunucusunu tek bir `rv` binary'si içinde sunar. Analiz edilen dosyalar çalıştırılmaz; dış araç veya ağ kullanımı yoktur.

## Features

- **DEX:** full parser (header, MUTF-8 strings, types, protos, fields, methods, class data, code with try/catch handlers, debug info, annotations, encoded values and static initializers).
- **Smali:** complete Dalvik opcode table; disassembler for all instruction formats and payloads; assembler with label resolution. Annotations, debug info and static field initializers survive the disassemble→parse→build round-trip (byte-identical smali on production DEX files, 9,669 classes verified).
- **APK/ZIP:** ZIP reader (stored + DEFLATE via a from-scratch RFC 1951 inflate, ZIP64 reading, CRC32 verification) and writer (ZIP64 when sizes/counts overflow), unpack (manifest decode + per-class smali), build (smali assembly to DEX, manifest text to binary XML), and zipalign.
- **AXML / resources.arsc:** binary XML decoder/encoder with string pools (UTF-16 and UTF-8), namespace handling, typed values and a resource-map chunk for well-known Android attributes; `resources.arsc` reader/writer/resolver (packages, type specs, typed entries, complex values, configurations).
- **Signer:** ASN.1 DER codec, bignum RSA (key generation, Miller-Rabin, PKCS#1 v1.5 and RSASSA-PSS), ECDSA P-256 and DSA (sign/verify, SPKI/PKCS#8), SHA-1/SHA-256/SHA-512, self-signed X.509 generation/parsing (RSA, EC and DSA), JAR v1 signing (manifest, .SF, PKCS#7), APK v2 and v3 signing blocks (v3 with explicit min/max SDK ranges), and fs-verity (Merkle-tree) content digests. v3, DSA and verity output cross-verifies with the official `apksigner`, and apksigner-produced v2/v3/verity signatures verify here.
- **Binaries:** ELF (program/section headers, symbols), PE (COFF/optional header, sections, data directories, RVA mapping), Mach-O thin and fat headers (segments/sections, dylibs, UUID, all fat slices reported).
- **Decompiler:** DEX/smali → IR → CFG (dominators/post-dominators) → SSA renaming with phi insertion → structured output (if/else, while/do-while, switch with fallthrough, try/catch, `synchronized` blocks from monitor pairs, graceful unstructured fallback) → Java-like source with type inference.
- **MCP:** JSON-RPC 2.0 server (2024-11-05) exposing eight tools over stdio — no HTTP/SSE/network listener.

## Installation

### Download a release

Download the archive for your platform from the [GitHub Releases page](https://github.com/RivaExits0/RV-Tools/releases): `rv-linux-x86_64` or `rv-windows-x86_64.exe`. On Linux, make the downloaded binary executable if necessary:

```sh
chmod +x rv-linux-x86_64
mv rv-linux-x86_64 rv
./rv --version
```

### Build and install from source

Requirements: a stable Rust toolchain and Cargo. There are no crate dependencies, so no network access is needed to build. From the repository root:

```sh
git clone https://github.com/RivaExits0/RV-Tools.git
cd RV-Tools

# Install the `rv` binary on Cargo's binary path.
cargo install --path .
```

For a workspace build without installing:

```sh
cargo build --release
```

The binary is named `rv` (with `.exe` on Windows) and lives at `target/release/rv` in a workspace build.

## Quick start

```sh
rv analyze app.apk                     # identify by magic bytes (or --json)
rv dex-info classes.dex                # DEX section counts
rv disasm classes.dex 'Lcom/example/Foo;'   # one class as smali text
rv decompile classes.dex 'Lcom/example/Foo;'  # one class as Java-like source
rv decompile classes.dex --all         # every class in the DEX

rv unpack app.apk out/                 # manifest text + smali + raw files
rv build out/ rebuilt.apk              # reassemble an APK from an unpacked tree
rv zipalign rebuilt.apk aligned.apk    # 4-byte entry alignment by default

rv axml AndroidManifest.xml            # decode binary Android XML to text
rv resources resources.arsc            # summarize a binary resources table
rv binary native.so                    # parse an ELF / PE / Mach-O binary
```

Signing and verification:

```sh
rv keygen --key-out app.pk8.der --cert-out app.cert.der --cn "My App"
rv keygen --ec  --key-out ec.pk8.der  --cert-out ec.cert.der   # ECDSA P-256
rv keygen --dsa --key-out dsa.pk8.der --cert-out dsa.cert.der  # DSA 1024/160

rv sign app.apk signed.apk --key app.pk8.der --cert app.cert.der
rv sign app.apk signed.apk --key app.pk8.der --cert app.cert.der --with-v3 --min-sdk 28
rv sign app.apk signed.apk --key ec.pk8.der --cert ec.cert.der --v3-only --alg ecdsa-sha256
rv verify signed.apk
```

`keygen` writes PKCS#8 DER private keys and X.509 DER certificates, readable by OpenSSL and apksigner. `sign` defaults to v1+v2; `--v1-only`, `--v2-only` and `--v3-only` select a single scheme, and `--with-v3` adds a v3 block on top of the default (or `--v2-only`) output.

## CLI commands

| Command | Purpose |
| --- | --- |
| `rv analyze <file> [--json]` | Identify a file by magic bytes (APK/ZIP, DEX, ELF, PE, Mach-O) and print a report. |
| `rv dex-info <file> [--json]` | Parse a DEX file and print section counts. |
| `rv disasm <dex> <class>` | Disassemble one class to smali text. |
| `rv unpack <apk> <out-dir>` | Unpack an APK: decoded manifest text, per-class smali, raw files. |
| `rv build <src-dir> <out.apk>` | Build an APK from an unpacked source tree. |
| `rv zipalign <in> <out> [--align N]` | Align ZIP entry data offsets (default 4). |
| `rv axml <binary-xml>` | Decode binary Android XML to text. |
| `rv resources <resources.arsc>` | Summarize a binary resources table. |
| `rv verify <apk>` | Verify v1 (JAR), v2 and v3 (signing block) signatures. |
| `rv decompile <dex> <class> [--all]` | Decompile a class (or every class with `--all`) to Java-like source. |
| `rv binary <file>` | Parse ELF / PE / Mach-O binary structure. |
| `rv keygen --key-out K --cert-out C [--bits N] [--cn NAME] [--ec] [--dsa]` | Generate an RSA (default), EC P-256 or DSA key plus a self-signed certificate. |
| `rv sign <in> <out> --key K --cert C [--v1-only\|--v2-only\|--v3-only] [--with-v3] [--min-sdk N] [--max-sdk N] [--alg ALG]` | Sign an APK. `--alg` accepts `rsa-pkcs1-sha256`, `rsa-pkcs1-sha512`, `rsa-pss-sha256`, `rsa-pss-sha512`, `ecdsa-sha256`, `ecdsa-sha512`, `verity-rsa-sha256`, `verity-ecdsa-sha256`, `dsa-sha256`. |
| `rv mcp` | Run the MCP server on stdio. |
| `rv --help` / `--version` | Print usage / version. |

Exit status is `0` on success and non-zero on any usage, I/O or parse error; malformed input is always reported as an error value, never a panic.

## MCP server

Start the server directly after building or installing it:

```sh
rv mcp
```

The server speaks MCP over **stdio**: it reads JSON-RPC messages from stdin and writes protocol responses to stdout. It does not expose an HTTP, SSE, or network listener. Tool arguments are local filesystem paths visible to the process.

### Claude Desktop

Add the following to `claude_desktop_config.json`. If the binary is not on `PATH`, replace `rv` with its absolute path.

```json
{
  "mcpServers": {
    "rv": {
      "command": "rv",
      "args": ["mcp"],
      "env": {}
    }
  }
}
```

On Windows, an absolute path uses escaped backslashes, for example `C:\\Tools\\rv.exe`.

### OpenCode

Add the local MCP server to `opencode.json`:

```json
{
  "mcp": {
    "rv": {
      "type": "local",
      "command": ["rv", "mcp"],
      "enabled": true
    }
  }
}
```

### Available MCP tools

All tools return structured text results. `path` and `class` are required local paths/descriptors.

| Tool | Inputs and behavior |
| --- | --- |
| `rv_analyze` | `path` — identify a file by magic bytes (APK/ZIP, DEX, ELF, PE, Mach-O) and report facts. |
| `rv_dex_info` | `path` — parse a DEX file and report section counts. |
| `rv_dex_classes` | `path` — list class descriptors defined in a DEX file. |
| `rv_disassemble_class` | `path`, `class` — disassemble one DEX class to smali text. |
| `rv_decompile_class` | `path`, `class` — decompile one DEX class to Java-like source. |
| `rv_verify_apk` | `path` — verify APK v1 (JAR), v2 and v3 (signing block) signatures. |
| `rv_axml_decode` | `path` — decode a binary Android XML (AXML) file to text. |
| `rv_resources` | `path` — summarize a binary `resources.arsc` table. |

## Security and limitations

RV-Tools is intended for analyzing APKs and binaries you own or are authorized to inspect, including reverse engineering and security research.

- **Static only:** target files are parsed, disassembled and decompiled; they are never executed. No analyzed code runs, and no external tools (jadx, apktool, baksmali, apksigner, zipalign, shells) are invoked anywhere in the shipped code.
- **No application network access:** the CLI and MCP server operate on local paths you provide and do not upload files or open a network listener. An MCP host may still have its own permissions and network behavior.
- **Bounded parsing:** every parser path is bounds-checked; malformed or truncated input yields an error value, not a panic (fuzz-tested, see `tests/fuzz_malformed.rs`).
- **Multi-disk ZIP** archives are unsupported; single-file ZIP/ZIP64 (the APK form) is fully supported.
- **Signing scope:** signing produces v1, v2 and/or v3 blocks (RSA-PKCS#1, RSA-PSS, ECDSA P-256, DSA; SHA-256/SHA-512 or fs-verity digests). v3.1 blocks are verified but not produced, and key-rotation proofs (`proofOfRotation`) are not generated or chain-verified. fs-verity signing does not pad the pre-block section to a 4096-byte boundary, which `apksigner` requires for verity algorithms on APKs whose `minSdkVersion` is below 28.
- **Decompiler:** a structured best-effort translator, not a full clarifying decompiler — some complex methods fall back to labelled/goto-style output, unmatched monitor enter/exit pairs render as comments, and a few exotic instructions render as approximations.
- **AXML encoder:** infers typed values from text heuristics (references, booleans, integers) and writes dimensions/floats as strings; the resource map covers the common Android attributes.
- **MCP tools** read files by path per call (stateless).

Only use RV-Tools where permitted by the software license, EULA, and applicable law.

## Testing and development

Run the same checks used by CI from the repository root:

```sh
cargo fmt --all
cargo fmt --all -- --check
cargo build --all-targets
cargo test --all-targets
cargo test --release --all-targets
```

The suite has 195 unit tests plus real-file integration tests (production DEX/APK samples are detected on disk and skipped when absent), covering byte-exact smali round-trips, the annotation/debug/static-values round-trip over 9,669 classes, sign/verify round-trips across RSA-PSS, ECDSA, DSA and fs-verity, and deterministic malformed-input fuzzing of every parser.

## Project layout

```text
src/
  main.rs cli.rs error.rs lib.rs
  core/       reader, writer, magic detection, analyze reports
  dex/        header, strings, types, protos, fields, methods,
              classes, code, debug, annotations, values
  smali/      lexer, parser, disassembler, assembler
  axml/       string pool, binary XML decoder/encoder
  apk/        ZIP archive (inflate/deflate), unpack, build, align
  resources/  arsc reader/writer, resolver
  signer/     ASN.1, RSA, ECDSA, DSA, SHA-1/256/512, X.509, v1, v2, v3, fs-verity, verify
  binary/     ELF, PE, Mach-O parsers
  decompiler/ IR, CFG, SSA, types, structurer, Java writer
  mcp/        JSON-RPC + MCP server
tests/        Integration tests (real-file, signer, pipeline, fuzz)
.github/      CI and release workflows
```

## License

MIT. See [LICENSE](LICENSE).

## Links

- [Repository](https://github.com/RivaExits0/RV-Tools)
- [Issues](https://github.com/RivaExits0/RV-Tools/issues)
- [MCP specification](https://modelcontextprotocol.io/)
