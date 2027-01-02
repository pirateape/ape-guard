# Changelog

All notable changes to ApeGuard are documented here.

## [Unreleased]

### Added

- `skills/apeguard` has instructions for AI assistants that use ApeGuard

## [2.4.0] — 2027-01-02

### Added

- `--own-checks <file>` and `own_checks` in the config file run your own checks: regular expressions for the files you choose, each with examples. ApeGuard tries the examples before each scan, and stops if a check doesn't do what they say
- Layer 7 reports packages with an AGPL, GPL, SSPL, BUSL or CC-BY-NC license, and says how many packages have no known license. `licenses.denied` in the config file sets your own list. **Expect more findings if you use layer 7**
- Layer 7 also writes `sbom.cdx.json`, a list of all packages in the CycloneDX format, which many other tools can read
- `apeguard ai-tools` lists the MCP servers and skills that are set up in your home folder for Claude, Codex, Cursor, Gemini CLI, GitHub Copilot, Kiro, OpenCode, VS Code, Windsurf and Zed, and checks them and the settings like layer 9. It starts nothing and shows no keys. It also reports Codex settings that turn off the sandbox or the questions
- Layer 9 reads all files in the folder of an AI skill, and reports things such as downloaded code that is run, encoded code, key files that are sent away, locked archives, compiled programs, and text that tells the assistant to keep something from you. **Expect more findings in layer 9 if your project has skills**. MCP configs that are a link are reported as not checked. Findings in a skill are also shown when they are in a test or package folder
- A ready-made Docker image, `ghcr.io/pirateape/ape-guard`, for x86_64 and ARM. It now also has TruffleHog, Checkov, Syft, zizmor and OSV-Scanner, so only layer 11 needs something else

### Fixed

- A container without `HOME` set used `.apeguard.yaml` from the scanned folder as your own settings, because the scanned folder was also the home folder
- When the folder to scan was given with a dot, such as `./tests/app`, the folders above it counted as part of the code. Findings could be left out as test code, and `filters.accepted` and `--baseline` didn't know their files. **Expect more findings if you scan that way**
- With `--severity`, the list of findings that are new since the `--baseline` left out the ones that `--severity` hides

## [2.3.0] — 2027-01-02

### Added

- Layer 9 also checks the files that make an AI coding assistant or VS Code run code in the scanned folder: hooks, settings that hold a command, tasks that run when the folder is opened, actions that are approved in advance, and hidden characters in instructions. It covers Claude Code, Codex, Cursor, Gemini CLI, GitHub Copilot and VS Code. **Expect more findings in layer 9 if you use these**. ApeGuard reports what can run, not whether it is harmful
- Layer 13 checks GitHub Actions workflows with [zizmor](https://docs.zizmor.sh), for example for untrusted text in a command, actions that aren't pinned and rights that are too wide. It works offline and is not on by default. zizmor is a separate install, and `binaries.zizmor` sets its path
- Layer 14 reports packages that are known to hold malicious code, such as the hacked `chalk` 5.6.1, with [OSV-Scanner](https://github.com/google/osv-scanner) 2. It compares on your machine, so no package names are sent, but it needs a network connection to get the public lists (more than 200 MB for npm, the first time). It is not on by default. OSV-Scanner is a separate install, and `binaries.osv_scanner` sets its path
- `--baseline <report>` makes `--fail-on` and `--ci` fail only on findings that an earlier `apeguard-report.json` doesn't have
- `filters.accepted` in the config file leaves out known findings, each with a reason and, if you like, a last day. They are counted as hidden

### Changed

- Layer 1 uses [Betterleaks](https://github.com/betterleaks/betterleaks) 2 or later when it is installed. It is the successor of Gitleaks, which only gets security fixes. **Findings can differ:** Betterleaks also reports passwords and database addresses, and it leaves out some secrets that have no ID near them, such as an Azure client secret on its own. Gitleaks is still used when it is the only one installed, when `binaries.gitleaks` is set, or when you use your own rules with `GITLEAKS_CONFIG`
- Findings of Betterleaks have `Betterleaks` as their scanner. **Policies that look for `Gitleaks` need both names**
- The Docker image has Betterleaks instead of Gitleaks

## [2.2.0] — 2027-01-01

### Added

- The Markdown and HTML reports show attack chains, risk scores and what your policies did. The JSON report has the risk score of every finding
- Releases have a binary for Linux on ARM (`aarch64-unknown-linux-gnu`)

### Changed

- The AI features (`--grade` and `llm`) use the CA certificates of the system. ApeGuard had its own copy before. Without any, they are skipped
- Findings are sorted by severity, then by risk score. The executive report's "Top Findings" were the first ten in any order
- Findings of one scanner no longer count as a "multi-scanner" attack chain
- The HTML report's two charts were empty, because the page blocks the script that drew them. They no longer need a script, and the severity chart is also there without a score
- The HTML report's STRIDE table was shown as raw text

### Fixed

- **Some real findings were dropped as duplicates.** A vulnerability in several packages of one lock file was reported for the first package only, and a second secret at the same line in another commit was missing. **Expect more findings, and a lower score, where this happened**
- TruffleHog (layer 1) stopped after 2 minutes, which is too short for folders with many gigabytes, such as build files. The limit is now 30 minutes
- `--severity` no longer weakens `--fail-on`. With `--severity critical --fail-on high`, High findings let the scan pass. **A CI job with this combination can now fail**
- `--grade` no longer drops secrets. The model never saw the secret itself, so its verdict was a guess. Other findings that it rejects are now counted in `findings_hidden`

### Security

- The MCP `scan` tool refuses a website when any of its DNS addresses is private. It only looked at the first one. Websites with a name that starts with "fc" or "fd" are no longer refused

## [2.1.0] — 2026-12-27

### Removed

- OWASP ZAP in layer 5. It needed `zap-cli`, which has had no release since 2018. Nuclei still checks websites, and saved scans with ZAP findings can still be read

### Changed

- Saved scans are kept for 90 days instead of 24 hours, so you can compare with last week. A `cache.ttl_hours` in your config file still wins, **also the 24 that `apeguard init` used to write**
- The MCP `scan` tool runs the same scan as the command. It now uses your filters, policies and `store_findings`, and returns `risk_score` and `findings_hidden`

- `Cargo.lock` is committed, so builds use the tested dependency versions
- `APEGUARD_LAYERS` with something other than numbers is an error. It was skipped silently before
- Docs corrected for v2.0.0: install steps, command options, report file names, MCP resources, supported versions, badge and audit claims, module specs
- Layer 9 (MCP) is built in and no longer uses `snyk-agent-scan` or `mcp-scan`. These can start the servers listed in a config, which would run commands from the scanned code. Its keyword checks for "ssrf" and "unauth" are gone; it now reports remote servers reached over `http://`
- Layer 10 needs Checkov. With only tfsec or Terrascan installed, it could look clean without a real check
- Layer 11 uses any credentials that the AWS CLI finds, not only `AWS_ACCESS_KEY_ID`
- With a `.semgrepignore` in the scanned code, layer 2 needs Semgrep 1.120 or later. The Docker image has 1.188.0
- New option `--strict` (`strict: true` in the config file, `strict` in the MCP `scan` tool): also reports secrets and code problems that `gitleaks:allow` or `nosemgrep` comments exclude
- MCP tools that fail answer with `isError` and the reason, and an unknown tool is an error
- A folder that doesn't exist, or a missing `--config` file, is an error. The scan used to look clean, and the settings were skipped silently
- The number of findings left out by `filters` is in the summary and the reports (`findings_hidden` in JSON)
- `report <folder>` uses the last scan of that folder. Scans saved by older versions may need `--snapshot <id>`

### Security

- **Settings files in the scanned code could hide findings.** These files no longer have an effect: `.gitleaks.toml`, `.gitleaksignore`, `.semgrepignore`, `trivy.yaml`, `.trivyignore`, `trivy-secret.yaml`, `.syft.yaml` and `.checkov.yaml`. **If you rely on one of them, expect more findings.** For Gitleaks, your own settings still apply through `GITLEAKS_CONFIG`

- **Policies in the scanned code could hide findings.** With `--policy`, they were read from `.apeguard/policies` in the current folder. The default is now `~/.apeguard/policies`, and `policy_dir` in a config file starts at the folder of that file. **If your policies are in the project, add `--policy-dir .apeguard/policies`**
- TruffleHog sent the secrets it found to the services they belong to, to check them. It no longer does
- Stopping a scan with Ctrl+C could leave a file with the secrets found so far in the temporary folder

### Fixed

- Layer 4 ignored `binaries.trivy`, and `apeguard version` ignored every path in `binaries`. `version` now also lists TruffleHog
- **Real findings were hidden.** Secrets in test code were left out, as was everything in folders with names like `latest`, or below a folder like `build` that contains the project. `exclude_test_files: false` had no effect. **Expect more findings**
- `--resume` could use the results of another folder, website or image, and skipped a container scan when only some images had been checked
- Nuclei (layer 5) never worked with current versions, because of a removed option, wrong field names and a limit of 2 minutes. The limit is now 30 minutes, as a full check often takes more than 5
- A `filters` or `policy` section in the config file had to have every setting in it
- `compare` showed every finding as added and removed, even when nothing had changed
- MCP clients couldn't use any tool, because the server didn't know the standard names `tools/list` and `tools/call`. It also answered notifications, and didn't know `ping`
- The MCP `scan` tool ignored `severity`. It now returns only the findings asked for, with the number of all findings in `unfiltered_total`. A wrong value is an error, also for `findings`
- Gitleaks counted as clean when it failed or timed out after writing an empty report
- Layers 9, 10 and 12 checked fixed places instead of the scanned folder
- Layers 6 and 10 failed whenever Checkov found something
- Layer 11 reported every bucket. It now reports only public buckets, and those it couldn't check
- Layer 12 never recognized an expired certificate. It now reports expired ones, and those that expire within 30 days
- `scan` and `report` ignored `layers`, `severity`, `report` and `output_dir` from the config file, and `scan` ignored the `APEGUARD_*` variables. **If your config file has these settings, they now take effect.** Wrong values are an error
- `--context-drift` and `context_drift.enabled` had no effect. They now add layer 8
- Context drift checked the current folder instead of the scanned one
- `config paths` listed files that are no longer loaded
- The Docker image couldn't be built, because the built-in policies were missing

## [2.0.0] — 2026-12-20

**Builds that weren't really scanning may now fail.** If a scanner is missing or broken, ApeGuard says so, instead of reporting a clean result with a perfect score. Run `apeguard version` to see which scanners are installed.

### Breaking changes

- **`.apeguard.yaml` in the scanned folder is no longer loaded**, because a repository could use it to run its own programs. Pass it with `--config .apeguard.yaml`, or keep your settings in `~/.apeguard.yaml`
- LLM enhancement is off unless `llm.enabled` is set
- The scan cache moved from `.apeguard/cache` to the user's cache folder
- **Exit code 2 when nothing was checked** — a scan in which no scanner ran used to end with exit code 0 and a perfect score. With `--fail-on` or `--ci`, a scan in which a requested check didn't run also exits with 2
- The Zero Trust score is left out (`null` in JSON, "Not scored" in the other reports) when a requested check was done by no scanner. Gitleaks and TruffleHog count as alternatives for secrets, Nuclei and ZAP for websites
- `scanners_used` lists only the scanners that completed. The others are in the new `scanners_not_run`, with the reason

### Added

- The built-in Rego hardening policies run when the policy folder has no `.rego` files. They were never loaded before

### Security

- LLM fixes with shell commands or shell characters in them are rejected
- Markdown reports escape text from findings
- The MCP server refuses website addresses that lead to private networks
- **Reports never hold secrets** — the fix for a Gitleaks finding quoted the first 20 characters, and the findings log and the cache held the whole match. Findings about secrets now keep their kind, file and line only, also when read from an older cache

### Fixed

- Semgrep and Trivy counted as completed when they failed without any output
- Secrets found by Trivy were dropped, because its output could not be read
- Trivy counted as failed for projects without anything to check
- GitHub rejected every SARIF report with findings, because empty fields were written as `null`
- Rule ids in SARIF results didn't match the list of rules
- `include_unknown` and `max_findings` for context drift were ignored
- `report` used the details of the latest scan instead of the chosen one
- The Homebrew tap is updated with every release

## [1.0.0] — 2026-11-15

First stable release.

### Added

- **OWASP ZAP** as a second website scanner in layer 5
- Go import resolution for reachability analysis
- HTML output for `compare`
- Architecture, goal and module spec documents

### Changed

- At most 8 scanners run at the same time
- Attack chain and risk scoring are faster on large scans
- The deprecated `serde_yaml` was replaced with `serde_yaml_ng`

### Security

- `rusqlite` 0.41 for the patched bundled SQLite (RUSTSEC-2026-0459)

### Fixed

- Semgrep and Trivy findings were dropped when the scanner exited with code 1
- Reports and the cache now use the same scan ID
- SARIF properties follow the 2.1.0 naming

## [0.5.3] — 2026-10-26

### Added

- **UZTF v2.0 Zero Trust scorecard** — migrated from 8 pillars (0-800) to 12 pillars (0-1200) with severity-weighted scoring (Critical 20, High 15, Medium 10, Low 5, Info 1), gap analysis and posture classification (`MostlyAdaptive` / `MostlyAdvanced` / `MostlyBaseline` / `Initial`)
- **Expanded attack chain analysis** — broader cross-scanner correlation with 4 detection strategies
- **CI hardening** — DCO sign-off check (grandfathered commits authored before 2026-10-26), coverage job (cargo-tarpaulin), supply-chain security gate (`cargo deny` + `cargo machete`), reproducible-build verification, Dependabot docker ecosystem
- **OpenSSF readiness docs** — Best Practices badge criteria map, security self-audit checklist, dependency sweep report, project GOVERNANCE

### Changed

- `reqwest` pinned to 0.12 with `rustls-tls` only (default features dropped)
- Config merge now honors all `.apeguard.yaml` sections; ZT scorecard computed before severity filtering
- Docs refreshed for the 12-layer pipeline and UZTF v2.0 wording; CONTRIBUTING/SECURITY updates

### Security

- **MCP server** — scan/arch target path validation (flag injection, `..` traversal) and DAST web-URL validation (SSRF to loopback/private/link-local/CGNAT hosts); JSON-RPC line length bounded to 1 MiB
- **Policy engine** — canonicalized policy paths block symlink escapes outside `.apeguard/policies/`
- **LLM remediation** — prompt-injection guardrail; pipe-to-shell download rejection without false-positives on benign English ("curl the docs and share")
- **HTML report** — Content-Security-Policy meta header
- **CLI** — non-zero exit when the fail threshold is reached
- **Dependencies** — cleared RUSTSEC-2026-0381/0382/0386 (`webpki-roots` 1.0.11, `rustls-webpki` 0.103.16, `tokio` 1.54.1); deny unknown registries/sources

### Fixed

- Homebrew formula sha256 corrected for the v0.5.2 tarball; Checkov/Syft optional deps added
- `Cargo.toml` repository URL corrected to `pirateape/ape-guard`
- Duplicate `[0.5.0]` changelog heading removed

## [0.5.2] — 2026-07-22

### Fixed

- **MCP protocol version rejection** — `handle_initialize` was hard-rejecting protocol versions != "2025-03-26" with `-32603` error. Now accepts both "2025-11-25" and "2025-03-26", responding with the supported version per spec.
- **MCP scan tool truncated to layers 1-7** — Extended layer matching to cover all 12 layers including Trufflehog, Context Drift, MCP Security, Terraform, AWS S3, and TLS Certificate.
- **CLI scan never recorded to cache** — `run_scan()` returned a `cache` field in `ScanOutput` but `main.rs` discarded it. Added `cache.record_scan()` call after scan completion, fixing `apeguard report` always returning "No cached scans found".
- **Removed unused imports** in 4 scanner test modules; fixed clippy `needless_borrows_for_generic_args` in tls.rs.
- Build: 336 tests (324 unit + 12 int), 0 clippy warnings, 0 format issues.

## [0.5.1] — 2026-07-05

### Fixed

- **5 production issues from ALG audit** — Resolved all items from the Anchored Learning Graph review:
  - Replaced 5 `unwrap()` calls with descriptive `.expect()` in reachability, report, context_drift, and cache modules.
  - Converted 39 `#[allow]` attributes to `#[expect]` (Rust 2024 convention); reverted 15 unfulfilled expectations back to `#[allow]`.
  - Fixed 2 failing TruffleHog unit tests by stripping security-pragma comments before JSON parsing.
  - Added `///` doc-comments to ~27 public items across arch/graph, cache, scoring, and finding modules.
  - Optimized BFS hot loop in reachability analysis using `Rc<PathBuf>` to eliminate redundant path data cloning.
  - Build: 308 unit tests, 0 clippy warnings, 0 format issues across 16 files.

## [0.5.0] — 2026-06-23

### Added

- **Context Drift Detection (Layer 8)** — New internal scanner that verifies agent context files (AGENTS.md, CLAUDE.md, .cursor/rules) against the actual codebase state. Detects when documented dependencies, paths, architecture patterns, security practices, and conventions have drifted from reality.
  - 7 claim categories: Dependency, Path, Architecture, Convention, Security, Semantic, Command
  - 7 verification strategies: Dependency manifest check (Cargo.toml/package.json/pyproject.toml/go.mod), Path existence (glob), Architecture import scanning, Security tool presence, Convention heuristic, Command extraction, Semantic fallback
  - Three-layer dependency matching: (1) known technology keywords, (2) generic "use/depend on <name>" regex, (3) Unknown fallback
  - Enabled with `--context-drift` flag (off by default for projects without context files)
  - Findings flow through the standard pipeline: scan → normalize → dedup → LLM → GRADE → severity → chains → SCORE → ZT → report
  - Finding IDs: `CTX-XXXX`, rule IDs: `context-drift.{category}`
  - 26 tests covering parsers, verifiers, scanner integration, and edge cases

## [0.3.1] — 2026-06-01

### Added

- **Issue templates** — Bug report, feature request, and config.yml for structured community issue management.
- **Code of Conduct** — Contributor Covenant v2.1 with enforcement contact.
- **Contributing guide** — Quick-start for new contributors linking to issue templates and CoC.

### Fixed

- **`--no-color` flag now works** — Was parsed by the CLI but never wired to `tracing_subscriber`. Now disables ANSI colour in stderr output when set.
- **`Report` command respects `--reports` and `--format`** — Was silently generating all report types and only Markdown. Now filters by selected report types and generates JSON/SARIF/HTML output when requested.
- **MCP server honours configured binary paths** — Gitleaks and Semgrep layers in the MCP runtime were always using `::new()` (hardcoded binary name). Now use `::with_binary()` from config, matching Checkov/Syft pattern.
- **Safer test assertion** — Replaced bare `unwrap()` with `expect()` in `arch.rs` test for better failure messages.

### Removed

- **AUDIT.md** — Internal audit document. All 30 findings resolved; removed from repo to avoid confusing new contributors with stale statuses.

## [0.3.0] — 2026-05-31

### Added

- **Checkov (Layer 6) — IaC misconfiguration scanning** — Wraps `checkov --directory <target> --output json` for Terraform, Kubernetes, Helm, CloudFormation, and ARM template analysis. Maps findings to UZTF pillars (Infrastructure, Network, Data). Install: `pip install checkov` or `brew install checkov`.

- **Syft (Layer 7) — SBOM inventory** — Wraps `syft <target> -o json` to catalog dependencies (Rust crates, npm packages, Python wheels, Docker images, etc.). Reports Info-level findings per package with PURL evidence. Install: `brew install syft`.

- **All 7 layers now available** — `1=secrets, 2=SAST, 3=SCA, 4=container, 5=DAST, 6=IaC, 7=SBOM`. Use `--layers 1,2,3,4,5,6,7` to run the full suite.

### Changed

- **CLI help text** — Updated `--layers` description to include layers 6 (Checkov) and 7 (Syft).
- **Config defaults** — Added `checkov` and `syft` to `ScannerBinaries` struct for custom path support.
- **MCP tool schema** — Extended `scan` tool input schema to document new layers.

### Fixed

- **Gitleaks capture reliability** — Uses `--report-path` with UUID temp file to prevent stdout/stderr pollution and race conditions (D49).
- **HTML/MD/JSON/SARIF reports** — All formats now derive from the same `ZeroTrustScorecard` and `CanonicalFinding` data for consistency (D50).
- **Tera template whitespace** — Uses `{%-` (whitespace trimming) to prevent blank lines in Markdown tables (D51).
- **CI mode safety** — `--ci` flag implicitly upgrades `--fail-on` to `high` if not explicitly set (D52).

## [0.2.0] — 2026-05-31

### Added

- **Parallel scanner execution** — All 5 scanners (Gitleaks, Semgrep, Trivy-vuln, Trivy-secret, Trivy-misconfig) launch simultaneously via `futures::join_all`. ~2x faster on multi-finding targets. ([#11](https://github.com/pirateape/ape-guard/pull/11))

- **HTML report with interactive charts** — New `apeguard-report.html` output format featuring:
  - ZT Radar Chart (SVG) — 8-pillar hexagon overlay showing maturity at a glance
  - Severity Bar Chart — C/H/M/L/I distribution with color-coded bars
  - Pillar Progress Cards — score, maturity, gap count, and progress bar per pillar
  - Responsive dark theme, 0 external JS dependencies

- **Severity-weighted ZT Scorecard** — Replaced raw-count scoring with severity-weighted:
  - Critical=10, High=5, Medium=3, Low=1, Info=0
  - `gap_count = min(weight, 10)`, `score = max(0, 100 - gap_count × 10)`
  - Maturity tiers: 0→Adaptive, ≤3→Advanced, >3→Baseline
  - More honest reflection of security posture

- **`--ci` flag for CI/CD pipelines** — Machine-readable exit codes:
  - Exit 0: no findings above threshold
  - Exit 1: findings at or above High (auto-sets `--fail-on high`)
  - Clean `FAILED:` message (no emoji), works with `--quiet`
  - Compatible with GitHub Actions, GitLab CI, CircleCI

### Changed

- **Dockerfile** — Overhauled with multi-arch support (amd64/arm64), updated tool versions (Gitleaks 8.24.2, Trivy 0.70.0, Nuclei 3.8.0), PEP 668 venv fix for Semgrep
- **Report templates** — Fixed blank lines between table rows (Tera whitespace trimming)

### Fixed

- Removed leftover duplicate code in `normalize.rs` from `compute_gap_analysis` refactor
- Updated test assertions for new severity-weighted scoring model

## [0.1.0] — 2026-05-31

### Added

- **5-layer scanning pipeline**: Secrets (Gitleaks) → SAST (Semgrep) → SCA (Trivy vuln) → Container (Trivy image) → DAST (Nuclei)
- **Unified Zero Trust Framework mapping**: Every finding mapped to 8 pillars with maturity scoring (Baseline → Advanced → Adaptive)
- **Multi-audience reports**: Technical (engineers), Executive (leadership), Roadmap (EMs)
- **Multi-format output**: Markdown, JSON, SARIF, HTML
- **Attack chain analysis**: Cross-references findings across scanners
- **Architecture risk diagram**: Auto-generated Mermaid diagram of component risks
- **SQLite-backed scan cache** with TTL-based pruning
- **LLM remediation**: Ollama-powered remediation suggestions (local, no exfiltration)
- **MCP server**: Model Context Protocol server for AI agent integration
- **100% local**: No SaaS, no telemetry
- **Zero-cost toolchain**: Gitleaks (MIT) + Semgrep CE (LGPL-2.1) + Trivy (Apache 2.0) + Nuclei (MIT)
