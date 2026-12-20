# ApeGuard

**One-command security posture assessment** — layered scanning, [Unified Zero Trust Framework](https://github.com/pirateape/unified-zero-trust-framework) mapping, multi-audience reports.

[![CI](https://github.com/pirateape/ape-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/pirateape/ape-guard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/pirateape/ape-guard)](https://github.com/pirateape/ape-guard/releases)
[![License](https://img.shields.io/badge/License-Elastic_2.0-blue.svg)](LICENSE)

```bash
# Single command — full assessment
apeguard scan

# Three reports, one scan:
#   📋 technical.md  →  for engineers
#   📊 executive.md  →  for leadership
#   🗺️  roadmap.md   →  for engineering managers
```

---

## Features

- **12-layer scanning pipeline** — Secrets → SAST → SCA → Container → DAST → IaC → SBOM in a single command
- **Unified Zero Trust Framework mapping** — Every finding maps to the 12-pillar [UZTF](https://github.com/pirateape/unified-zero-trust-framework) with maturity scoring (Baseline → Advanced → Adaptive). Builds on the CISA Zero Trust Maturity Model as a foundational stepping stone.
- **Multi-audience reports** — Technical (engineers), Executive (leadership), Roadmap (EMs)
- **Multi-format output** — Markdown, JSON, SARIF, HTML
- **Attack chain analysis** — Cross-references findings across scanners to detect multi-stage exploitation paths
- **AI adversarial grader** — Ollama-powered verification that challenges each finding as false positive, with confidence scoring (optional `--grade` flag)
- **Risk scoring engine** — 6-dimension unified risk score (severity, confidence, context, attack chains, ZT pillar coverage, AI grade) for every finding + per-scanner health metrics
- **Architecture risk diagram** — Auto-generated Mermaid diagram of component risks
- **Caching** — SQLite-backed scan cache with TTL-based pruning avoids re-scanning unchanged targets
- **LLM remediation** — Ollama-powered remediation suggestions (local, no data exfiltration)
- **MCP server** — Model Context Protocol (MCP) server for AI agent integration
- **100% local** — No SaaS, no telemetry, no data leaves your machine
- **Zero-cost toolchain** — Gitleaks (MIT) + Semgrep CE (LGPL-2.1) + Trivy (Apache 2.0) + Nuclei (MIT)

---

## Installation

### Prerequisites

Install at least one scanner tool. ApeGuard auto-detects them at runtime:

```bash
# Secrets scanning (Layer 1)
brew install gitleaks
# or: https://github.com/gitleaks/gitleaks/releases

# SAST / static analysis (Layer 2)
pip install semgrep
# or: brew install semgrep

# SCA / vulnerability scanning (Layer 3 + 4)
brew install trivy
# or: https://github.com/aquasecurity/trivy/releases

# DAST / dynamic scanning (Layer 5 — optional)
brew install nuclei
# or: https://github.com/projectdiscovery/nuclei/releases

# IaC misconfiguration scanning (Layer 6 — optional)
pip install checkov
# or: brew install checkov

# SBOM inventory (Layer 7 — optional)
brew install syft
# or: https://github.com/anchore/syft/releases
```

### From source (Rust)

```bash
cargo install apeguard
```

### From GitHub Releases

Download the pre-built binary for your platform from the [releases page](https://github.com/pirateape/ape-guard/releases).

```bash
# Example: Linux x86_64
curl -LO https://github.com/pirateape/ape-guard/releases/latest/download/apeguard-x86_64-unknown-linux-gnu
chmod +x apeguard-x86_64-unknown-linux-gnu
sudo mv apeguard-x86_64-unknown-linux-gnu /usr/local/bin/apeguard
```

### Docker

```bash
docker pull ghcr.io/pirateape/ape-guard:latest
docker run --rm -v "$PWD:/target" ghcr.io/pirateape/ape-guard scan /target
```

---

## Quick Start

```bash
# Initialize config
apeguard init

# Run a full security scan (all available layers)
apeguard scan

# Run specific layers only
apeguard scan --layers 1,2,3

# Scan a container image
apeguard scan --container nginx:latest

# Scan a web target (enables DAST with Nuclei)
apeguard scan --web https://example.com

# Generate HTML report instead of markdown
apeguard scan --format md,html

# Fail CI if high-severity findings found
apeguard scan --fail-on high

# View cached results
apeguard cache stats

# Regenerate reports from cache
apeguard report
```

<p align="center">
  <img src="assets/apeguard-demo.gif" alt="ApeGuard demo — version check and help" width="90%">
  <br>
  <sub>Demo GIF generated with <a href="https://github.com/charmbracelet/vhs">VHS</a>. Regenerate via <code>vhs demo.tape</code>.</sub>
</p>

---

## Commands

| Command       | Description                                                                      |
| ------------- | -------------------------------------------------------------------------------- |
| `scan`        | Run a full security assessment on a target directory, container, or web endpoint |
| `report`      | Regenerate reports from a cached scan                                            |
| `compare`     | Diff findings between two scan snapshots                                         |
| `init`        | Create a `.apeguard.yaml` configuration file                                     |
| `config`      | Show or validate the current configuration                                       |
| `version`     | Display version and scanner availability status                                  |
| `completions` | Generate shell completion scripts                                                |
| `serve`       | Start the MCP server for AI agent integration                                    |
| `cache`       | Manage the scan cache (stats, prune)                                             |

### Scan options

| Option         | Description                                                                                                     |
| -------------- | --------------------------------------------------------------------------------------------------------------- |
| `--layers`     | Scanner layers to run: `1` (secrets), `2` (SAST), `3` (SCA), `4` (container), `5` (DAST), `6` (IaC), `7` (SBOM) |
| `--web`        | Web target URL — enables DAST scanning via Nuclei                                                               |
| `--container`  | Container image(s) to scan (repeatable)                                                                         |
| `--severity`   | Minimum finding severity threshold                                                                              |
| `--format`     | Output format(s): `md`, `json`, `sarif`, `html`, `pdf` (placeholder)                                            |
| `--reports`    | Report type(s): `tech`, `exec`, `roadmap`                                                                       |
| `--fail-on`    | Exit code behavior: `never`, `high`, `critical`                                                                 |
| `--output-dir` | Report output directory (default: `.apeguard/reports`)                                                          |
| `--grade`      | Enable AI adversarial grading — verified findings get confidence boost (requires Ollama)                        |
| `--no-cache`   | Force a full re-scan, ignoring cache                                                                            |

### Exit codes

| Code | Meaning                                                                                                       |
| ---- | ------------------------------------------------------------------------------------------------------------- |
| `0`  | The scan ran. Findings don't change this without `--fail-on`                                                  |
| `1`  | Findings at or above `--fail-on`, or an error                                                                 |
| `2`  | No scanner ran, or a requested check didn't run while `--fail-on` or `--ci` is set.                         |

A report without a Zero Trust score says "Not scored" and lists the scanners that didn't run.

---

## Architecture

### Layer Model

```
Layer  1  Secrets        Gitleaks + TruffleHog   regex/entropy secret detection
Layer  2  SAST           Semgrep                 static analysis (40+ languages)
Layer  3  SCA            Trivy                   filesystem dependency vulnerabilities
Layer  4  Container      Trivy image             container image vulnerabilities
Layer  5  DAST           Nuclei                  dynamic web / template scanning
Layer  6  IaC            Checkov                 Terraform / K8s / CloudFormation misconfig
Layer  7  SBOM           Syft                    software bill of materials inventory
Layer  8  Config drift   ContextDrift (native)   agent-context vs repository drift
Layer  9  MCP security   snyk-agent-scan / mcp-scan  MCP server & tool poisoning audit
Layer 10  Terraform IaC  Checkov / tfsec / Terrascan  Terraform-specific analysis
Layer 11  AWS S3         aws / prowler           S3 bucket permission audit
Layer 12  TLS certs      openssl                 TLS certificate inspection
```

### Pipeline

```
Target
  gitleaks ─────┐
  trufflehog ───┤
  semgrep ──────┤
  trivy ────────┤
  container ────┤
  nuclei ───────┤
  checkov ──────┤
  syft ─────────┤
  context_drift ┤
  mcp_security ─┤
  terraform ────┤
  aws_s3 ───────┤
  tls ──────────┘
        │
        ▼
  Deduplication ──── (file, line, rule_id) composite key
        ▼
  Reachability ───── reachability filter from entry points
        ▼
  Cross-reference ── attack chain builder
        ▼
  False-positive ─── FP filter
        ▼
  LLM remediation ── Ollama local model (optional)
        ▼
  Adversarial grade ─ prove-FP verification (--grade)
        ▼
  Severity filter
        ▼
  Policy-as-Code ─── Rego/OPA rules (--policy)
        ▼
  Risk scoring ───── 6-dimension unified score (deterministic, always runs)
        ▼
  Zero Trust ─────── 12-pillar UZTF v2.0 scorecard
        ▼
  STRIDE ─────────── threat-model coverage
        ▼
  Reports ────────── technical.md / executive.md / roadmap.md (+ JSON/SARIF/HTML)
```

### Finding ID format

Every finding receives a unique identifier: `AG-{SCANNER}-{DATE}-{NONCE8}-{SEQ}`

Example: `AG-GL-20260531-a1b2c3d4-001`

---

## Zero Trust Framework Mapping

ApeGuard implements the [Unified Zero Trust Framework (UZTF)](https://github.com/pirateape/unified-zero-trust-framework) — a 12-pillar maturity model that builds on the [CISA Zero Trust Maturity Model](https://www.cisa.gov/zero-trust-maturity-model) as its foundational stepping stone.

> **UZTF** adds quantitative scoring and automated gap analysis on top of CISA's strategic maturity tiers. CISA defines _what_ Zero Trust looks like; UZTF defines _how to measure and achieve it_.

Each finding is mapped to one or more UZTF v2.0 pillars:

| Pillar | Description | Example Finding |
|--------|-------------|-----------------|
| **Identity** | Authentication and authorization | Hardcoded API keys |
| **Endpoints** | Endpoint health and compliance | Outdated dependency |
| **IoT / OT** | Connected device and OT controls | Exposed device service |
| **Networks** | Segmentation and traffic security | Open port / SSRF |
| **Infrastructure** | Cloud and host configuration | IAM misconfiguration |
| **Applications** | Application security and input validation | SQL injection / XSS |
| **Supply chain** | Dependency and build integrity | Vulnerable transitive dep |
| **Data** | Encryption and classification | Secret in source |
| **AI systems** | Model and agent safety | Prompt-injection exposure |
| **Operations** | Monitoring and response | Missing audit log |
| **Resilience** | Recovery and continuity | Missing backup policy |
| **Governance** | Policy, risk and compliance | Missing policy-as-code |

### Maturity scoring (UZTF v2.0)

Each of the 12 pillars scores 0-100 from its severity-weighted findings (Critical 20, High 15, Medium 10, Low 5, Info 1).

- **Baseline** - pillar score below 51
- **Advanced** - pillar score 51 or above
- **Adaptive** - pillar score is 100

The overall scorecard (0-1200) is classified as `MostlyAdaptive` (>= 961), `MostlyAdvanced` (>= 601), `MostlyBaseline` (>= 241), or `Initial`.

The scorecard shows pillar-by-pillar maturity with actionable gap analysis. For the full framework specification, see the [UZTF repository](https://github.com/pirateape/unified-zero-trust-framework).

---

## Reports

ApeGuard generates three report types from every scan, stored in `.apeguard/reports/`:

### Technical Report (`technical.md`)

For **engineers**. Lists every finding with file location, severity, CWE/CVSS references, ZT pillars, MITRE ATT&CK tactics, attack chain cross-references, and remediation steps.

### Executive Report (`executive.md`)

For **leadership**. Risk posture summary, severity breakdown, Zero Trust scorecard, top risks, and trend indicators.

### Roadmap Report (`roadmap.md`)

For **engineering managers**. Prioritized remediation plan organized by time horizon (Immediate / Short-term / Long-term), organized by ZT pillar and severity.

### Additional Formats

- **JSON** — Machine-readable output for CI/CD pipelines and tool integration
- **SARIF 2.1** — Standardized format for GitHub Security tab and SARIF-compatible tooling
- **HTML** — Self-contained dark-themed report with severity badges, ZT scorecard cards, and architecture diagram

---

## Configuration

`apeguard init` creates `.apeguard.yaml`. Use it with `--config .apeguard.yaml`, or save it as `~/.apeguard.yaml` to use it for every scan. For security, ApeGuard doesn't load it from the scanned folder by itself:

```yaml
layers:
  - 1
  - 2
  - 3
severity: all
binaries:
  gitleaks: null # custom path, null = auto-detect in PATH
  semgrep: null
  trivy: null
cache:
  enabled: true
  path: .apeguard/cache
  ttl_hours: 24
report:
  formats:
    - md
  types:
    - tech
    - exec
    - roadmap
output_dir: .apeguard/reports
```

---

## MCP Server (AI Agent Integration)

ApeGuard implements the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) for integration with AI-powered development tools.

```bash
# Start the MCP server
apeguard serve
```

### MCP Tools

| Tool | Description |
|------|-------------|
| `scan` | Run a full security assessment (layers 1-12) with optional severity filter |
| `findings` | Return findings from the last scan with severity filter and limit |
| `scorecard` | Return the Zero Trust scorecard for the last scan |
| `chains` | Return the attack-chain analysis for the last scan |
| `arch_analysis` | Analyze architectural components and risks |
| `initialize` / `tools/list` | Standard MCP handshake and tool enumeration |

### MCP Resources

| URI | Description |
|-----|-------------|
| `apeguard://reports/latest` | Latest scan report (markdown) |
| `apeguard://scorecard/latest` | Latest Zero Trust scorecard |

-------------------------------- | ----------------------------------------------------------- |
| `apeguard://reports/{scan_id}`   | Full scan report                                            |
| `apeguard://scorecard/{scan_id}` | Zero Trust scorecard                                        |
| `apeguard://latest`              | Latest scan summary                                         |
| `apeguard://arch_analysis`       | Architecture component risk assessment with Mermaid diagram |

---

## Development

```bash
# Clone and build
git clone https://github.com/pirateape/ape-guard
cd apeguard
cargo build

# Run tests
cargo test

# Run specific module tests
cargo test report::tests

# Check with clippy
cargo clippy

# Format code
cargo fmt
```

### Project structure

```
src/
├── main.rs            # Entry point, CLI dispatch
├── cli.rs             # CLI argument parsing (clap)
├── config.rs          # YAML configuration loader
├── mcp.rs             # MCP server implementation
├── scanner/
│   ├── mod.rs         # Scanner trait + shared timeout helper
│   ├── gitleaks.rs    # Layer 1: Secrets scanning
│   ├── semgrep.rs     # Layer 2: SAST
│   ├── trivy.rs       # Layer 3: Filesystem SCA
│   ├── container.rs   # Layer 4: Container image scanning
│   ├── dast.rs        # Layer 5: DAST (Nuclei)
│   ├── checkov.rs     # Layer 6: IaC misconfiguration scanning
│   ├── syft.rs        # Layer 7: SBOM inventory
│   └── arch.rs        # Architecture scanner (infrastructure/docs analysis)
├── find/
│   └── mod.rs         # Canonical finding, severity, scorecard, grade, risk types
├── normalize.rs       # ZT pillar mapping + MITRE ATT&CK
├── chain.rs           # Attack chain builder
├── arch.rs            # Architecture discovery + risk assessment
├── grade.rs           # AI adversarial grader (--grade flag, Ollama-powered)
├── score.rs           # 6-dimension risk scoring engine + scan health
├── report/
│   └── mod.rs         # Report generator (markdown, JSON, SARIF, HTML)
├── dedup.rs           # Finding deduplication
├── cache.rs           # SQLite-backed scan cache
└── llm.rs             # Ollama remediation
```

---

## CI/CD Integration

```yaml
# .github/workflows/security-scan.yml
name: Security Scan
on: [push, pull_request]
jobs:
  apeguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0 # required for Gitleaks PR scanning
      - name: Install scanners
        run: |
          brew install gitleaks semgrep trivy
      - name: Install ApeGuard
        run: cargo install apeguard
      - name: Run security scan
        run: apeguard scan --fail-on high --format sarif
      - name: Upload SARIF to GitHub
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: .apeguard/reports/*.sarif
```

---

## Licensing

Licensed under the **Elastic License 2.0** (EL-2.0).

You may use, copy, modify, and redistribute this software in any project — including commercial — as long as you do not provide it as a paid SaaS product. See the [LICENSE](LICENSE) file for details.

### Scanner tool licenses

| Tool       | License    | Layer                   |
| ---------- | ---------- | ----------------------- |
| Gitleaks   | MIT        | 1 — Secrets             |
| Semgrep CE | LGPL-2.1   | 2 — SAST                |
| Trivy      | Apache 2.0 | 3 + 4 — SCA / Container |
| Nuclei     | MIT        | 5 — DAST                |
| Checkov    | Apache 2.0 | 6 — IaC                 |
| Syft       | Apache 2.0 | 7 — SBOM                |

---

## Related

- [Unified Zero Trust Framework (UZTF)](https://github.com/pirateape/unified-zero-trust-framework) — 12-pillar maturity model with quantitative scoring (what this tool implements)
- [ApeGuard GitHub Action](https://github.com/pirateape/apeguard-action) — Run layered scans in CI/CD pipelines
- [Azure Security Audit Framework](https://github.com/pirateape/Azure-Security) — 148+ Azure defense-in-depth resources (KQL, PowerShell, Policies, Workbooks)
- [CISA Zero Trust Maturity Model](https://www.cisa.gov/zero-trust-maturity-model) — Foundational ZT framework from the US Federal government (UZTF builds on this)
- [MITRE ATT&CK](https://attack.mitre.org/) — Adversarial tactics & techniques
- [Model Context Protocol](https://modelcontextprotocol.io/) — AI agent integration standard
