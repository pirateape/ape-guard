//! Scans a folder with random files, with the layers that read the code themselves
#![no_main]
#![allow(dead_code, unfulfilled_lint_expectations)]

// ApeGuard is a program, not a library, so its modules are included here
#[path = "../../src/find/mod.rs"]
mod find;
#[path = "../../src/scanner/mod.rs"]
mod scanner;

use libfuzzer_sys::fuzz_target;
use scanner::{context_drift::ContextDriftScanner, mcp_security::McpScanner, Scanner};
use std::sync::OnceLock;

fuzz_target!(|data: &[u8]| {
    static DIR: OnceLock<tempfile::TempDir> = OnceLock::new();
    let dir = DIR
        .get_or_init(|| {
            let dir = tempfile::tempdir().expect("a temporary folder");
            for name in [".claude", ".cursor", ".vscode"] {
                std::fs::create_dir(dir.path().join(name)).expect("a folder in it");
            }
            dir
        })
        .path();
    for name in [
        "AGENTS.md",
        ".cursor/rules",
        ".mcp.json",
        "package.json",
        ".claude/settings.json",
        ".vscode/tasks.json",
        "SKILL.md",
    ] {
        std::fs::write(dir.join(name), data).expect("a file in the temporary folder");
    }
    ContextDriftScanner::new(dir).scan_drift();
    let raw = futures::executor::block_on(McpScanner.scan_raw(dir)).expect("no MCP check fails");
    McpScanner.parse_output(&raw).expect("its own output");
});
