---
id: apeguard-mcp
type: module-design
title: mcp.rs — Model Context Protocol server
status: draft
parent: apeguard-architecture
depends-on: [apeguard-find, apeguard-cache, apeguard-report, apeguard-chain, apeguard-normalize, apeguard-arch]
references: []
implements: []
covers: []
tags: []
---

# mcp.rs — Model Context Protocol server

## Responsibility

`src/mcp.rs` implements the Model Context Protocol (MCP) server (`apeguard serve`) for AI
agent integration. Exposes 5 tools: `scan` (full assessment, layers 1–14, optional severity
filter), `findings` (last-scan findings with severity filter + limit), `scorecard` (ZT
scorecard), `chains` (attack-chain analysis), `arch_analysis` (component risks + Mermaid
diagram), plus standard `initialize`, `ping`, `tools/list` and `tools/call`. Exposes resources:
`apeguard://reports/latest` and `apeguard://scorecard/latest`.

## Boundary

- **Allowed deps:** `find::{CanonicalFinding, ZeroTrustScorecard, AttackChain, ...}`,
  `cache::ScanCache`, `report`, `chain`, `normalize`, `arch`, `tokio`, `serde`,
  `serde_json`, `std::path::{Path, PathBuf}`, `anyhow`, `tracing`.
  Also `config` and `cli` (to load the config), `orchestrate::run_scan` and `scanner::TempFolder`.
- **Forbidden reaches:** must not import `main`, or run scanners itself.

## Notes

- `respond` gives one answer to each request and none to notifications. `listTools` and `callTool`, the names
  used up to 2.0.0, still work.
- `initialize` answers with the client's protocol version if it is in `PROTOCOL_VERSIONS`, otherwise the latest.
- A tool that fails gives a result with `isError`. An unknown tool or method is a JSON-RPC error.
- MCP server is a standalone command; `main.rs` dispatches to `mcp::serve()`.
- Resources read the latest scan from `ScanCache`.
- `scan` uses the same pipeline as the command (`run_scan`), with the filters and policies of the config file.
  Its report files go to a temporary folder. `findings_hidden` counts what the filters left out.
- `severity` filters only the answer of `scan`: the score, the attack chains and the saved scan cover all
  findings, and `unfiltered_total` counts them. A wrong value is an error (`minimum_severity`).
- `strict` in `scan` works like `--strict`, and is also on when the config file says so.
- `scan` returns `complete` and `scanners_not_run`; there is no Zero Trust score when a requested check
  didn't run.
- Scan targets and website addresses are checked first (flags, `..`, missing folders, private networks).
  A website is refused when any address that its name resolves to isn't public (`is_public`).
