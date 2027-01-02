---
id: apeguard-config
type: module-design
title: config.rs — configuration load/merge
status: draft
parent: apeguard-architecture
depends-on: [apeguard-cli, apeguard-llm, apeguard-reachability, apeguard-stride, apeguard-policy]
references: []
implements: []
covers: []
tags: []
---

# config.rs — configuration load/merge

## Responsibility

`src/config.rs` loads and merges configuration from **defaults → file → environment → CLI
flags**. The file is `--config`, or else the first of `~/.apeguard.yaml`,
`~/.apeguard/config.yaml` and `~/.config/apeguard/config.yaml`. The `Config` struct holds: `layers`, `severity`, `strict`, `binaries` (scanner paths),
`cache`, `report`, `llm`, `context_drift`, `filters` (false-positive suppression),
`reachability`, `stride`, `policy`, and `output_dir`. `load()` merges defaults with
that file, `APEGUARD_*` env vars, and CLI overrides.
`generate_init()` writes a default `.apeguard.yaml`. Sub-structs: `ScannerBinaries`,
`CacheConfig` (with `store_findings` flag), `ReportConfig`, `FilterConfig`,
`ContextDriftConfig`, `LicenseConfig`.

## Boundary

- **Allowed deps:** `cli`, `llm::{LlmConfig}`, `reachability::{ReachabilityConfig}`,
  `stride::{StrideConfig}`, `policy::{PolicyConfig}`, `serde`, `std::path::PathBuf`,
  `tempfile` (tests), `anyhow`, `serde_yaml_ng`.
- **Forbidden reaches:** must not import `orchestrate`, `scanner`, `report`, `main`.
  `filter.rs` reads `config::FilterConfig` (read-only direction).

## Invariants

- Merge precedence: defaults < file < env < CLI.
- `scan` and `report` read layers, severity, report settings and output_dir from `Config` only. The
  accessors `severity_filter()`, `output_formats()` and `report_types()` reject wrong values.
- A `--config` file that can't be read is an error.
- A relative `policy.policy_dir` starts at the config file's folder, or else at the home folder. Without a home
  folder it is empty, so only the built-in rules are used.
- `strict` is on when the file or `--strict` says so; nothing switches it off again.
- `--context-drift` or `context_drift.enabled` adds layer 8.
- A config file in the scanned folder is never loaded, only warned about: `binaries.*` would let a
  repository run its own programs.
- Empty `layers` in an overlay does **not** override existing layers (defensive merge).
- Every entry of `filters.accepted` needs a rule and a reason, and its `file` is below the scanned folder. An unknown
  field is an error, because a typo in `expires` would accept the finding forever.
- A relative path in `own_checks` starts at the config file's folder. `--own-checks` adds to it, so that no check is
  left out without notice.
- `licenses.denied` in the file replaces the built-in list, also with an empty one. A wrong pattern stops the scan
  before it removes the results of an earlier one. An unknown field is an error.
- `store_findings` defaults `true`; set `false` to store only scan metadata (report/compare
  depend on stored findings).
