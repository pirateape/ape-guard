---
id: apeguard-ai-tools
type: module-design
title: ai_tools.rs — the user's own AI tools
status: draft
parent: apeguard-architecture
depends-on: [apeguard-find, apeguard-scanner]
references: []
implements: []
covers: []
tags: []
---

# ai_tools.rs — the user's own AI tools

## Responsibility

`src/ai_tools.rs` is the `ai-tools` command. It lists the MCP servers and skills that AI tools have in the user's home
folder (`TOOLS` says where), and checks them and the settings with the code of layer 9. It isn't part of the scan
pipeline, and doesn't write reports or use the cache.

## Boundary

- **Allowed deps:** `find::CanonicalFinding`, `scanner::{ai_files, mcp_security}` and its file helpers, `serde`,
  `serde_json`, `toml`, `reqwest::Url`, `std`.
- **Forbidden reaches:** must not import `orchestrate`, `report`, `config`, `cli`, `main`.

## Invariants

- Nothing is started, and nothing goes over the network.
- Values are never shown. Of a server: the program without its folder, the package if only known options come before it,
  scheme and host of the address, and the names of variables and headers.
- Settings that can't be read, and links that weren't followed, are `AI-NOT-CHECKED` findings.
- Unlike in a scan, links are followed: the user made them. What a link leads to is checked once.
- Names from files are shown without control and hidden characters.

## Tests

Inline unit tests with a made-up home folder, and an integration test.
