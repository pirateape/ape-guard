---
id: apeguard-scanner
type: module-design
title: scanner/ — Scanner trait + 17 scanner implementations
status: draft
parent: apeguard-architecture
depends-on: [apeguard-find]
references: []
implements: []
covers: []
tags: []
---

# scanner/ — Scanner trait + 17 scanner implementations

## Responsibility

`src/scanner/mod.rs` defines the `Scanner` async trait (`name`, `scanner_type`,
`check_installed`, `version`, `scan_raw`, `parse_output`, `scan`, `install_hint`) plus
shared helpers: `binary_exists`, `generate_finding_id` (AG-{SCANNER}-{DATE}-{NONCE8}-{SEQ}),
`is_empty_output`, `files_below`, `links_below`, `new_finding`, `run_command_with_timeout`,
`run_in_empty_folder`, `TempFolder`, and `reject_flag_like_arg` (argument-injection
guard for scanner targets).

The directory holds 16 scanner implementations, each wrapping an external CLI or native
Rust logic:

- `betterleaks.rs` — Betterleaks 2 secrets (Layer 1), always with `--validate=false --analyze=false`, so that no secret
  leaves the machine. Not with `--redact`, which also changes file names that contain a secret's text. Exit code 2 or a
  report that isn't `complete` is a failure. Git storage outside the repository (`git clone --shared`, a submodule
  on its own) is refused by Betterleaks, so the scanner fails there
- `gitleaks.rs` — Gitleaks secrets (Layer 1), when Betterleaks isn't used: see `orchestrate::secrets_scanner`
- `trufflehog.rs` — TruffleHog secrets (Layer 1); at most 30 minutes; with `--no-verification`, so that no secret leaves the machine
- `semgrep.rs` — Semgrep SAST (Layer 2)
- `trivy.rs` — Trivy in 3 modes: Vuln (SCA, Layer 3), Secret (Layer 3), Misconfig
  (Layer 3), plus Container mode (Layer 4)
- `container.rs` — ContainerScanner for container images (Layer 4), with the same `binaries.trivy` as layer 3
- `dast.rs` — DastScanner via Nuclei (Layer 5); at most 30 minutes; a line of output that can't be read is a failure
- `checkov.rs` — Checkov IaC misconfiguration (Layer 6)
- `syft.rs` — Syft SBOM inventory (Layer 7). Also writes `sbom.cdx.json` in the output folder, with the name of the
  scanned folder instead of its full path. The file is removed when Syft fails or another scan starts
- `licenses.rs` — part of Syft: compares SPDX expressions with `licenses.denied`. With `OR` every choice has to be
  denied, with `AND` one is enough. Text that isn't an expression is compared as a whole. A license with an exception
  (`WITH`) only matches a pattern that has `WITH` too. Packages without a license are counted in `LICENSE-UNKNOWN`
- `context_drift/` — ContextDriftScanner (Layer 8, native Rust; types/discover/parse/verify)
- `mcp_security.rs` — McpScanner (Layer 9, native Rust; MCP configs in the scanned folder)
- `ai_files.rs` — part of McpScanner: hooks, settings and instructions of AI assistants and VS Code. Reports what
  can run or is approved in advance, without judging it. Settings that are a link are an `AI-NOT-CHECKED` finding,
  because links aren't followed
- `skill_files.rs` — part of `ai_files.rs`: all files in the folder of a `SKILL.md`, also in `node_modules`, and agents
  and commands in `.claude`. Patterns for things such as downloaded code that is run. One finding per rule and file,
  at the first match, without quoting it. What can't be read (archives, large files, links to other places) is an
  `AI-NOT-CHECKED` finding. All findings have the tag `ai-skill`, so the filter doesn't hide them because of their folder
- `own_checks.rs` — OwnChecks: the user's own regular expressions, next to the layers. No layer number: it runs when
  the user names a file with checks, never with a file from the scanned folder by itself. All examples are tried first,
  and a wrong one stops the scan. `digest` keeps `--resume` from using results of other checks
- `terraform.rs` — TerraformScanner (Layer 10, Checkov limited to Terraform)
- `aws_s3.rs` — AwsS3Scanner (Layer 11, public buckets of the AWS account; not the scanned folder)
- `tls.rs` — TlsScanner (Layer 12, expiry of certificate files in the scanned folder)
- `zizmor.rs` — zizmor for GitHub Actions workflows (Layer 13), always with `--offline`. Exit code 3 means that there
  is nothing to check. A file that it can't read is a `ZIZMOR-UNREADABLE` finding
- `osv.rs` — OSV-Scanner 2 for known malicious packages (Layer 14): only `MAL-` entries, because Trivy has the
  vulnerabilities. With `--offline --download-offline-databases`, so the lists come here and no package name goes out.
  Exit code 127 stands for a file that can't be read, which is an `OSV-NOT-CHECKED` finding, and for every failure.
  The messages tell them apart, and an unknown message is a failure

`ScannerResult` is `Complete` / `NotInstalled` (with install hint) / `Error`.
`ScannerError` covers NotFound, InvalidArgument, ExecutionFailed, ParseFailed, Timeout, Io.

## Boundary

- **Allowed deps:** `find::{CanonicalFinding, ScannerType}`, `async-trait`, `tokio`,
  `which`, `chrono`, `uuid`, `serde_yaml_ng`, `sha2`, `glob`, `thiserror`, `anyhow`, `reqwest`.
- **Forbidden reaches:** must not import `orchestrate`, `report`, `cli`, `main`. Scanners
  are leaf modules owned by the pipeline.

## Invariant

- Finding IDs use the shared `generate_finding_id(prefix, index)` format so all scanners
  emit `AG-{SCANNER}-{DATE}-{NONCE8}-{SEQ}`.
- `scan` removes secret text from every finding (`without_secret_text`).
- `fuzz/` includes this module and `find` by path, so neither may use another ApeGuard module.
- A non-zero exit without any output (for Gitleaks: with an empty report) is a failure, not a clean result. `not_run_reason` turns a failed
  result into a short reason that never quotes scanner output.
- `reject_flag_like_arg` blocks scanner targets beginning with `-` to prevent argument
  injection.
- Never start an MCP tool that runs the servers in a scanned config: that would run commands from the
  scanned code. Layer 9 only reads the files, and never quotes them.
- Files that can hold secrets go into a `TempFolder`, which is removed on drop and when the program is stopped.
- Settings files in the scanned code have no effect, because they could hide findings:
  - Trivy, Syft and Checkov start in an empty folder (`run_in_empty_folder`), as they read settings from the
    current one. Checkov also gets `--directory=<path>` as one argument, or it would search that folder.
  - Betterleaks doesn't read settings from the scanned code.
  - Gitleaks gets its default rules with `--config`, unless the user set `GITLEAKS_CONFIG` or
    `GITLEAKS_CONFIG_TOML`. It can't be told to skip a `.gitleaksignore`, so when there is one, it reads the
    history from the `.git` folder, or the files through a link with a random name that no entry matches.
  - Semgrep gets `--x-semgrepignore-filename` when there is a `.semgrepignore`. The option is internal to
    Semgrep (1.120 or later); without it the layer fails.
  - OSV-Scanner gets `--config` with an empty file, and `--no-ignore` against a `.gitignore`.
  - zizmor gets `--no-config`, unless the user set `ZIZMOR_CONFIG`, and `--collect=all`, as it otherwise skips
    what a `.gitignore` lists.
  - Comments in the code (`gitleaks:allow`, `nosemgrep`, `trivy:ignore`, `checkov:skip`) still work. With
    `strict`, Betterleaks, Gitleaks, Semgrep and zizmor ignore theirs. Trivy has no option for that, and Checkov only leaves
    the skipped checks out of its output.
- Something that was found but couldn't be checked (a bucket, a certificate, a file) is a Low finding. If
  nothing could be checked, the scanner fails.
