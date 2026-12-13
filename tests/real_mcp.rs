//! Real MCP tests: drive the in-crate MCP server (in-memory, no
//! subprocess) against genuine DEX/APK files on disk.

use rv_tools::apk::archive::ZipArchive;
use rv_tools::mcp::jsonrpc::parse_json;
use rv_tools::mcp::server::McpServer;
use std::path::PathBuf;

fn parent() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."))
}

fn rpc(
    server: &McpServer,
    id: u64,
    method: &str,
    params_json: &str,
) -> rv_tools::mcp::jsonrpc::Json {
    let req = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"{method}\",\"params\":{params_json}}}"
    );
    let resp = server.handle_message(&req).expect("response");
    parse_json(&resp).unwrap()
}

fn tool_text(v: &rv_tools::mcp::jsonrpc::Json) -> String {
    let result = v.get("result").expect("result in response");
    if let Some(rv_tools::mcp::jsonrpc::Json::Array(items)) = result.get("content") {
        if let Some(first) = items.first() {
            return first
                .get("text")
                .and_then(|t| t.as_str())
                .unwrap_or_default()
                .to_string();
        }
    }
    String::new()
}

#[test]
fn real_mcp_tools_over_real_files() {
    let dex_path = parent().join("capcut_19.10.0-re/raw/dex41/classes42.dex");
    let apk_path = parent().join("Riva Soccer/phenom.apk");
    if !dex_path.is_file() {
        eprintln!("SKIP real_mcp_tools_over_real_files: samples missing");
        return;
    }
    let server = McpServer::new();
    // handshake
    let v = rpc(&server, 1, "initialize", "{}");
    assert_eq!(
        v.get("result")
            .and_then(|r| r.get("serverInfo"))
            .and_then(|s| s.get("name"))
            .and_then(|n| n.as_str()),
        Some("rv-tools")
    );
    // dex info on a real DEX
    let v = rpc(
        &server,
        2,
        "tools/call",
        &format!(
            "{{\"name\":\"rv_dex_info\",\"arguments\":{{\"path\":\"{}\"}}}}",
            dex_path.display()
        ),
    );
    let text = tool_text(&v);
    eprintln!("rv_dex_info -> {text}");
    assert!(text.contains("8 classes"), "{text}");

    // classes list
    let v = rpc(
        &server,
        3,
        "tools/call",
        &format!(
            "{{\"name\":\"rv_dex_classes\",\"arguments\":{{\"path\":\"{}\",\"limit\":3}}}}",
            dex_path.display()
        ),
    );
    let text = tool_text(&v);
    assert!(text.contains("Lcom/Level360/b;"), "{text}");
    assert!(text.contains("more"), "{text}");

    // disassemble a real class
    let v = rpc(
        &server,
        4,
        "tools/call",
        &format!(
            "{{\"name\":\"rv_disassemble_class\",\"arguments\":{{\"path\":\"{}\",\"class\":\"Lcom/Level360/b;\"}}}}",
            dex_path.display()
        ),
    );
    let text = tool_text(&v);
    assert!(text.contains("registerNativesForClass"), "{text:.200}");

    // decompile the same real class
    let v = rpc(
        &server,
        5,
        "tools/call",
        &format!(
            "{{\"name\":\"rv_decompile_class\",\"arguments\":{{\"path\":\"{}\",\"class\":\"Lcom/Level360/b;\"}}}}",
            dex_path.display()
        ),
    );
    let text = tool_text(&v);
    eprintln!("decompiled Level360/b ({} chars)", text.len());
    assert!(text.contains("class b"), "{text:.300}");

    if apk_path.is_file() {
        // verify the production APK through MCP
        let v = rpc(
            &server,
            6,
            "tools/call",
            &format!(
                "{{\"name\":\"rv_verify_apk\",\"arguments\":{{\"path\":\"{}\"}}}}",
                apk_path.display()
            ),
        );
        let text = tool_text(&v);
        eprintln!("rv_verify_apk -> {text}");
        assert!(text.contains("v2"), "{text}");
        assert!(text.contains("verified"), "{text}");

        // decode the real binary manifest through MCP (via a temp copy)
        let apk = std::fs::read(&apk_path).unwrap();
        let zip = ZipArchive::parse(&apk).unwrap();
        let manifest = zip.read_entry("AndroidManifest.xml").unwrap();
        let tmp = std::env::temp_dir().join(format!("rv-mcp-manifest-{}.bin", std::process::id()));
        std::fs::write(&tmp, &manifest).unwrap();
        let v = rpc(
            &server,
            7,
            "tools/call",
            &format!(
                "{{\"name\":\"rv_axml_decode\",\"arguments\":{{\"path\":\"{}\"}}}}",
                tmp.display()
            ),
        );
        let text = tool_text(&v);
        assert!(text.contains("it.phenomsoccer.app"), "{:.200}", text);
        let _ = std::fs::remove_file(&tmp);
    }
}
