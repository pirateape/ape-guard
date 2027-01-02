# ApeGuard

**One-command security posture assessment** — layered scanning, [Unified Zero Trust Framework](https://github.com/pirateape/unified-zero-trust-framework) mapping, multi-audience reports.

[![CI](https://github.com/pirateape/ape-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/pirateape/ape-guard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/pirateape/ape-guard)](https://github.com/pirateape/ape-guard/releases)
[![License](https://img.shields.io/badge/License-Elastic_2.0-blue.svg)](LICENSE)

```bash
# Single command — full assessment
apeguard scan

# Three reports, one scan:
#   📋 technical-report.md  →  for engineers
#   📊 executive-report.md  →  for leadership
#   🗺️  roadmap-report.md   →  for engineering managers
```

---

## Features

- **14-layer scanning pipeline** — secrets, SAST, SCA, container, DAST, IaC, SBOM, context drift, MCP security, Terraform, AWS S3, TLS, GitHub Actions and malicious packages. Layers 1–4 run by default; choose others with `--layers`
- **Unified Zero Trust Framework mapping** — Every finding maps to the 12-pillar [UZTF](https://github.com/pirateape/unified-zero-trust-framework) with maturity scoring (Baseline → Advanced → Adaptive). Builds on the CISA Zero Trust Maturity Model as a foundational stepping stone.
- **Multi-audience reports** — Technical (engineers), Executive (leadership), Roadmap (EMs)
- **Multi-format output** — Markdown, JSON, SARIF, HTML
- **Attack chain analysis** — Cross-references findings across scanners to detect multi-stage exploitation paths
- **AI adversarial grader** — Ollama-powered verification that challenges each finding as false positive, with confidence scoring (optional `--grade` flag)
- **Risk scoring engine** — 6-dimension unified risk score (severity, confidence, context, attack chains, ZT pillar coverage, AI grade) for every finding + per-scanner health metrics
- **Architecture risk diagram** — Auto-generated Mermaid diagram of component risks
- **Scan history** — Scans are saved for 90 days, so you can compare them (`compare`) and make their reports again (`report`). Every scan still checks everything
- **LLM remediation** — Ollama-powered remediation suggestions (local, off unless `llm.enabled` is set)
- **Policy-as-Code** — Rego policies that block, escalate, downgrade, flag or tag findings (`--policy`), with a built-in container and Kubernetes hardening pack
- **STRIDE coverage** — Shows which threat categories your findings cover (`--stride`)
- **MCP server** — Model Context Protocol (MCP) server for AI agent integration
- **100% local** — No SaaS, no telemetry, no data leaves your machine
- **Zero-cost toolchain** — Betterleaks (MIT) + Semgrep CE (LGPL-2.1) + Trivy (Apache 2.0) + Nuclei (MIT)

---

## Installation

### Prerequisites

The [Docker image](#docker) has all scanners in it. Without it, install at least one scanner tool. ApeGuard auto-detects them at runtime:

```bash
# Secrets scanning (Layer 1)
brew install betterleaks
# or: https://github.com/betterleaks/betterleaks/releases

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

# GitHub Actions workflows (Layer 13 — optional)
brew install zizmor
# or: pipx install zizmor

# Malicious packages (Layer 14 — optional)
brew install osv-scanner
# or: https://github.com/google/osv-scanner/releases
```

### From source (Rust)

```bash
cargo install --git https://github.com/pirateape/ape-guard
```

ApeGuard isn't published on crates.io.

### With Homebrew (macOS and Linux)

```bash
brew install pirateape/tap/apeguard
```

This also builds ApeGuard from source. Homebrew installs Rust for it.

### From GitHub Releases

Download the pre-built binary for your platform from the [releases page](https://github.com/pirateape/ape-guard/releases).

```bash
# Example: Linux x86_64
curl -LO https://github.com/pirateape/ape-guard/releases/latest/download/apeguard-x86_64-unknown-linux-gnu
chmod +x apeguard-x86_64-unknown-linux-gnu
sudo mv apeguard-x86_64-unknown-linux-gnu /usr/local/bin/apeguard
```

Releases from 2.2.0 on also have `apeguard-aarch64-unknown-linux-gnu`, for Linux on ARM.

### Docker

The image has ApeGuard and every scanner that it can use, for x86_64 and ARM:

```bash
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/target" ghcr.io/pirateape/ape-guard scan
```

The reports are written to `.apeguard/reports` in the current folder. Use a version, such as `ghcr.io/pirateape/ape-guard:2.4.0`, to always get the same scanners.

The scanners download their rules and lists again for each scan. To keep them, and the scan history, add `-v apeguard-home:/home/apeguard`.

Layer 11 needs the AWS CLI and your AWS account, so it doesn't run in the image. To build the image yourself, run `docker build -t apeguard .` in a clone of this repository.

---

## Quick Start

```bash
# Initialize config
apeguard init

# Run a full security scan (all available layers)
apeguard scan

# Run specific layers only
apeguard scan --layers 1,2,3

# Scan a container image (layer 4)
apeguard scan --container nginx:latest

# Scan a web target with Nuclei (layer 5 must be selected, can take up to 30 minutes)
apeguard scan --layers 5 --web https://example.com

# Generate an HTML report as well as markdown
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
| `ai-tools`    | List and check the AI tools on this computer. See [Your own AI tools](#your-own-ai-tools) |
| `report`      | Regenerate reports from the last scan of a folder, or without one, of any folder |
| `compare`     | Show which findings two saved scans don't have in common                         |
| `init`        | Create a `.apeguard.yaml` configuration file                                     |
| `config`      | Show or validate the current configuration                                       |
| `version`     | Display version and scanner availability status                                  |
| `completions` | Generate shell completion scripts                                                |
| `serve`       | Start the MCP server for AI agent integration                                    |
| `cache`       | Manage the scan cache (stats, prune)                                             |

### Scan options

| Option            | Description                                                                              |
| ----------------- | ---------------------------------------------------------------------------------------- |
| `--layers`        | Scanner layers to run, `1`–`14` (default: `1,2,3,4`). See [Layer Model](#layer-model)    |
| `--web`           | Web target URL for DAST scanning. Needs `--layers 5`                                     |
| `--container`     | Container image(s) to scan (repeatable)                                                  |
| `--severity`      | Lowest severity to report: `all`, `info`, `low`, `medium`, `high`, `critical`            |
| `--format`        | Output format(s): `md`, `json`, `sarif`, `html`. The markdown reports are always written |
| `--reports`       | Report type(s): `tech`, `exec`, `roadmap`                                                |
| `--fail-on`       | Exit code behavior: `never`, `high`, `critical`. Also counts what `--severity` leaves out |
| `--baseline`      | An earlier `apeguard-report.json`: only findings that it doesn't have count for `--fail-on`. See [Known findings](#known-findings) |
| `--own-checks`    | File with your own checks (repeatable). See [Your own checks](#your-own-checks) |
| `--ci`            | Same as `--fail-on high`, unless `--fail-on` is set                                      |
| `--output-dir`    | Report output directory (default: `.apeguard/reports`)                                   |
| `--strict`        | Also report secrets and code problems that a comment in the code excludes                |
| `--resume`        | Continue the last scan of the same target with the same options, skipping what completed |
| `--grade`         | Let a local AI model drop false positives, but never secrets (requires Ollama)           |
| `--policy`        | Apply Rego policies. The built-in hardening pack is used if the policy folder has none   |
| `--policy-dir`    | Folder with `.rego` files (default: `~/.apeguard/policies`)                              |
| `--context-drift` | Also check `AGENTS.md`, `CLAUDE.md` and Cursor rules against the code (adds layer 8)     |
| `--stride`        | Add STRIDE threat model coverage to the reports                                          |
| `--no-cache`      | Don't use the scan cache or record the scan in it                                        |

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
Layer  1  Secrets        Betterleaks, TruffleHog regex/entropy secret detection
Layer  2  SAST           Semgrep                 static analysis (40+ languages)
Layer  3  SCA            Trivy                   filesystem dependency vulnerabilities
Layer  4  Container      Trivy image             container image vulnerabilities
Layer  5  DAST           Nuclei                  dynamic web / template scanning
Layer  6  IaC            Checkov                 Terraform / K8s / CloudFormation misconfig
Layer  7  SBOM           Syft                    software bill of materials, licenses
Layer  8  Config drift   ContextDrift (native)   agent-context vs repository drift
Layer  9  AI assistants  native                  MCP configs, hooks, settings, instructions and skills in the folder
Layer 10  Terraform IaC  Checkov                 Terraform files only (layer 6 has all IaC)
Layer 11  AWS S3         aws                     public buckets in your AWS account
Layer 12  TLS certs      openssl                 expired certificate files in the folder
Layer 13  CI workflows   zizmor                  GitHub Actions workflows and actions
Layer 14  Bad packages   OSV-Scanner             packages that are known to hold malicious code
```

Layer 11 is the only one of layers 6–14 that doesn't look at the scanned folder. It uses your AWS credentials and only reads.

Layer 1 uses Betterleaks 2 or later, the successor of Gitleaks by the same author. Gitleaks still works: it is used when it is the only one installed, when `binaries.gitleaks` is set, or when `GITLEAKS_CONFIG` holds your own rules. Betterleaks could check with each service whether a secret works, but ApeGuard always switches that off, so no secret leaves your machine.

Settings files for the scanners in the scanned code, such as `.gitleaks.toml`, `.semgrepignore` or `.trivyignore`, have no effect, so that the code can't hide its own problems. To use your own settings, set `BETTERLEAKS_CONFIG` or `GITLEAKS_CONFIG` to a file you trust (`ZIZMOR_CONFIG` for zizmor). Comments that accept a single line, such as `gitleaks:allow` or `nosemgrep`, still work.

For code you don't trust, add `--strict`: it also reports what these comments exclude in Betterleaks, Gitleaks, Semgrep and zizmor. It doesn't cover comments for the other scanners, such as `trufflehog:ignore`, `trivy:ignore` and `checkov:skip`.

### Malicious packages

Layer 3 reports packages with a vulnerability. Layer 14 reports packages that are themselves an attack, such as `chalk` 5.6.1, which was hacked. It compares the exact versions in your lock files with the public list of [malicious packages](https://github.com/ossf/malicious-packages). Every match is Critical, also in a test project, because such code usually runs when the package is installed.

The comparison happens on your machine. OSV-Scanner 2 downloads the public list of each package registry that you use and keeps it. The list for npm is more than 200 MB, so the first scan takes longer. Without a network connection the layer fails, because an old list would miss new attacks.

Only packages with an exact version are checked: a `package.json` without a lock file gives no result. A lock file that can't be read, or is a link, is a Low finding (`OSV-NOT-CHECKED`).

### Licenses

Layer 7 reports packages with a license that puts conditions on your own code or forbids some uses (`LICENSE:<package>`, Medium). By default these are AGPL, GPL, SSPL, BUSL and CC-BY-NC, but not LGPL. Make your own list in the config file:

```yaml
licenses:
  denied: ["AGPL-*", "SSPL-*"] # replaces the built-in list, [] turns the check off
```

If a package gives a choice, such as `MIT OR GPL-3.0`, it is fine when one choice is. Use [`filters.accepted`](#known-findings) for a single package. Many lock files, such as `Cargo.lock` and `requirements.txt`, don't have licenses: `LICENSE-UNKNOWN` says how many packages were not checked for that reason. ApeGuard compares names and gives no legal advice.

### AI assistant files

Layer 9 looks for files that make an AI coding assistant or VS Code do something that you didn't ask for, which is worth knowing before you open someone else's code:

| Rule              | Severity    | What it reports                                                                                                   |
| ----------------- | ----------- | ----------------------------------------------------------------------------------------------------------------- |
| `MCP03:2025`      | Critical    | Text in an MCP config that tries to steer the AI model                                                            |
| `MCP-HTTP`        | High        | A remote MCP server without encryption                                                                            |
| `AI-HIDDEN-TEXT`  | High        | Invisible or reordering characters in instructions, such as `AGENTS.md`, `CLAUDE.md`, Cursor rules and `SKILL.md` |
| `AI-NO-APPROVAL`  | High/Medium | Settings that approve commands, tools or MCP servers in advance                                                   |
| `AI-AUTORUN`      | Medium      | Hooks, settings that hold a command, and VS Code tasks that run when the folder is opened                         |
| `AI-OTHER-SERVER` | Medium      | A Claude Code setting that sends requests to another server                                                       |
| `AI-NOT-CHECKED`  | Low         | A settings file that can't be read, or is a link                                                                  |

The hooks and settings are those of Claude Code, Codex, Cursor, Gemini CLI, GitHub Copilot and VS Code. Many are useful and harmless: ApeGuard tells you that something can run, not whether it is harmful. It never runs or quotes what it finds.

#### What is in a skill

A skill is text that an assistant follows and scripts that it runs, often copied from someone else. ApeGuard reads **every file** in a folder with a `SKILL.md`, and the agents and commands in `.claude`. To check a skill before you use it, download it and run `apeguard scan <its folder> --layers 9`.

| Rule                          | Severity | What it reports                                                                             |
| ----------------------------- | -------- | ------------------------------------------------------------------------------------------- |
| `AI-SKILL-HIDDEN-CODE`        | High     | Encoded or scrambled code that is run                                                       |
| `AI-SKILL-REVERSE-SHELL`      | High     | A command line that is given to another computer                                            |
| `AI-SKILL-SENDS-SECRETS`      | High     | Key files or all environment variables that go to a network address                         |
| `AI-SKILL-LOCKED-ARCHIVE`     | High     | An archive with a password, which virus scanners can't look into                            |
| `AI-SKILL-WEAKENS-PROTECTION` | High     | Turning off a protection of macOS, Windows or Linux, or the command history                 |
| `AI-SKILL-HIDES-ACTIONS`      | High     | Text that tells the assistant to keep something from you                                    |
| `AI-SKILL-OVERRIDES`          | Medium   | Text that tells the assistant to ignore its instructions                                    |
| `AI-SKILL-REMOTE-CODE`        | Medium   | Downloaded code that is run at once, such as `curl … \| sh`                                 |
| `AI-SKILL-READS-SECRETS`      | Medium   | Reading key files or a key store                                                            |
| `AI-SKILL-PERSISTENCE`        | Medium   | Scheduled tasks, services, SSH keys and lines in the start file of a shell                  |
| `AI-SKILL-SUSPECT-ADDRESS`    | Medium   | Addresses that are often used for theft, such as webhook collectors, and bare IP addresses  |
| `AI-SKILL-CHANGES-ASSISTANT`  | Medium   | Turning off the assistant's questions, or writing to its instructions                       |
| `AI-SKILL-PROGRAM`            | Medium   | A compiled program, which you can't read                                                    |
| `AI-AUTORUN`                  | Low      | A command that runs as soon as the skill is used                                            |
| `AI-NOT-CHECKED`              | Low      | Archives, files over 5 MB and links to other places, which ApeGuard doesn't read            |

These rules look for known patterns. A finding is a reason to read that part, not proof of bad intent: many good skills install a tool with `curl … | sh`. And a skill without findings can still be harmful. Each rule is reported once per file, at the first place.

#### Your own AI tools

```bash
apeguard ai-tools                          # list and check
apeguard ai-tools --json --fail-on high    # for a script
```

This looks in your home folder instead of a project. It lists the MCP servers and skills of Claude Code, Claude Desktop, Codex, Cursor, Gemini CLI, GitHub Copilot, Kiro, OpenCode, VS Code, Windsurf and Zed, and reports the same problems as layer 9. Nothing is started. Of an MCP server you see the program, the package, the host, and the names of the variables and headers that it gets, but never their values.

Links that you made yourself, for example to share skills between tools, are followed. It doesn't look at settings in your projects (scan those with layer 9), at settings that an administrator made for the whole computer, or at tools that aren't in this list.

### Your own checks

Write checks for what matters in your team, such as an address or a function that nobody should use any more. A check is a [regular expression](https://docs.rs/regex/latest/regex/#syntax) with examples:

```yaml
# checks.yaml
checks:
  - id: old-login
    title: The old login server is still used
    severity: high # info, low, medium, high or critical
    description: It is switched off in June. # optional
    fix: Use login.example.com. # optional
    files: ["*.conf", "deploy/**/*.yml"] # optional, without it every file
    pattern: 'https?://old-login\.example\.com'
    examples:
      - text: |
          name = app
          url = http://old-login.example.com/a
        lines: [2] # where the check has to find it
      - text: url = https://login.example.com
        lines: [] # here it must find nothing
```

```bash
apeguard scan --own-checks checks.yaml
```

The findings have the rule `OWN:<id>`. The checks run next to the layers that you choose. To always use them, set `own_checks: [checks.yaml]` in the config file, where the path starts at the folder of that file.

ApeGuard tries all examples before each scan, and stops if one has another result, so a check with a mistake can't look like a clean scan. At least one example has to find something. A name in `files` without a `/` counts in every folder. `.git` and `node_modules` are not checked, and a link is a Low finding (`OWN-NOT-CHECKED`). A file with checks in the scanned folder is only used if you name it. For checks that understand the code, use Semgrep rules.

### Hidden findings

Findings in test, vendor and build folders are left out of the reports, and the summary says how many. Secrets and findings in AI skills are always reported. Change this in the `filters` section of the [configuration](#configuration).

### Pipeline

```
Target
  betterleaks ──┐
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
  tls ──────────┤
  zizmor ───────┤
  osv-scanner ──┘
        │
        ▼
  Cross-reference ── links findings at the same file and line
        ▼
  Deduplication ──── same file, line, rule, commit and package
        ▼
  Reachability ───── reachability filter from entry points
        ▼
  False-positive ─── FP filter
        ▼
  LLM remediation ── Ollama local model (optional)
        ▼
  Adversarial grade ─ prove-FP verification (--grade)
        ▼
  Zero Trust ─────── 12-pillar UZTF v2.0 scorecard
        ▼
  Severity filter
        ▼
  Policy-as-Code ─── Rego/OPA rules (--policy)
        ▼
  Attack chains ──── attack chain builder
        ▼
  Risk scoring ───── 6-dimension unified score (deterministic, always runs)
        ▼
  STRIDE ─────────── threat-model coverage
        ▼
  Reports ────────── technical / executive / roadmap (+ JSON/SARIF/HTML)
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

### Technical Report (`technical-report.md`)

For **engineers**. Lists every finding with file location, severity, CWE/CVSS references, ZT pillars, MITRE ATT&CK tactics, risk score, and remediation steps. Also has the attack chains and what your policies did.

### Executive Report (`executive-report.md`)

For **leadership**. Risk posture summary, severity breakdown, Zero Trust scorecard, top risks, and trend indicators.

### Roadmap Report (`roadmap-report.md`)

For **engineering managers**. Prioritized remediation plan organized by time horizon (Immediate / Short-term / Long-term), organized by ZT pillar and severity.

### Additional Formats

- **SBOM** (`sbom.cdx.json`) — Every package with its version and licence, in the [CycloneDX](https://cyclonedx.org) format, for example for a customer or for Dependency-Track. Written by layer 7
- **JSON** (`apeguard-report.json`) — Machine-readable output for CI/CD pipelines and tool integration
- **SARIF 2.1** (`apeguard-report.sarif`) — Standardized format for GitHub Security tab and SARIF-compatible tooling
- **HTML** (`apeguard-report.html`) — Self-contained dark-themed report with charts, the ZT scorecard, findings, attack chains, and architecture diagram

---

## Configuration

`apeguard init` creates `.apeguard.yaml`. Use it with `--config .apeguard.yaml`, or save it as `~/.apeguard.yaml` to use it for every scan. For security, ApeGuard doesn't load it from the scanned folder by itself:

```yaml
layers: [1, 2, 3, 4]
severity: all
strict: false # true = same as --strict
report:
  formats: [md]
  types: [tech, exec, roadmap]
output_dir: .apeguard/reports
binaries:
  betterleaks: null # custom path, null = auto-detect in PATH
  gitleaks: null # a path here also picks Gitleaks instead of Betterleaks
  trufflehog: null
  semgrep: null
  trivy: null
  checkov: null
  syft: null
  zizmor: null
  osv_scanner: null
llm:
  enabled: false # Ollama remediation suggestions
  endpoint: http://localhost:11434
  model: codellama
filters:
  exclude_test_files: true
  exclude_vendor: true # also build output, such as dist and target
  exclude_examples: false
  exclude_paths: [] # your own: parts of a path. These also hide secrets
  accepted: [] # see "Known findings"
own_checks: [] # files with your own checks, see "Your own checks"
licenses:
  denied: ["AGPL-*", "GPL-*"] # see "Licenses" for the built-in list
policy:
  enabled: false # same as --policy
  policy_dir: .apeguard/policies # starts at the folder of this file
```

`apeguard init` writes every available setting. The scan cache is kept in your user cache folder (`~/.cache/apeguard`, or `~/Library/Caches/apeguard` on macOS) unless `cache.path` is set. Scans older than `cache.ttl_hours` (default 2160, which is 90 days) are deleted; 0 keeps them all.

Policies are never read from the scanned folder unless you choose it, because they can hide findings. Without `policy_dir`, ApeGuard looks in `~/.apeguard/policies`.

### Known findings

To use `--fail-on` in a project that already has findings, keep a JSON report and only fail on what is new:

```bash
apeguard scan --format json --output-dir baseline
apeguard scan --ci --baseline baseline/apeguard-report.json
```

The reports still show every finding. A finding counts as known when the rule, file and severity are the same, also when it moved to another line. So if you fix one and add another of the same kind in the same file, the new one isn't noticed. Make the baseline with the same layers and without `--severity`. In CI, take it from a place that a pull request can't change, such as the main branch.

To leave a finding out for good, accept it in the config file, with a reason:

```yaml
filters:
  accepted:
    - rule: CVE-2024-12345 # the rule in the report
      reason: We don't use the affected function
      expires: 2027-06-30 # optional: the last day that this counts
    - rule: generic-api-key
      file: docs/example.md # a file, or a folder and everything in it
      reason: Made-up key in the manual
```

Without `file`, an entry counts everywhere, but never for secrets. Accepted findings are not in the reports or the Zero Trust score. They are part of the "Hidden by filters" number.

Command-line options win over `APEGUARD_LAYERS`, `APEGUARD_SEVERITY` and `APEGUARD_OUTPUT_DIR`, which win over the config file. A wrong value or a missing `--config` file is an error.

---

## MCP Server (AI Agent Integration)

ApeGuard implements the [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) for integration with AI-powered development tools.

```bash
# Start the MCP server
apeguard serve
```

Most MCP clients start the server themselves, with a configuration like this:

```json
{ "mcpServers": { "apeguard": { "command": "apeguard", "args": ["serve"] } } }
```

### Instructions for AI assistants

[`skills/apeguard/SKILL.md`](skills/apeguard/SKILL.md) tells an assistant how to scan, how to read the result without calling an incomplete scan clean, and what it has to ask you first. Copy the folder `skills/apeguard` to where your assistant looks for skills, such as `~/.claude/skills/` for Claude Code. For an assistant without skills, refer to the file in its instructions, such as `AGENTS.md`.

### MCP Tools

| Tool | Description |
|------|-------------|
| `scan` | Run a full security assessment (layers 1-14) with optional severity filter. Uses your filters and policies, like `apeguard scan` |
| `findings` | Return findings from the last scan with severity filter and limit |
| `scorecard` | Return the Zero Trust scorecard for the last scan |
| `chains` | Return the attack-chain analysis for the last scan |
| `arch_analysis` | Analyze architectural components and risks |

### MCP Resources

| URI | Description |
|-----|-------------|
| `apeguard://reports/latest` | Latest scan report (markdown) |
| `apeguard://scorecard/latest` | Latest Zero Trust scorecard |

---

## Development

```bash
# Clone and build
git clone https://github.com/pirateape/ape-guard
cd ape-guard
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
├── orchestrate.rs     # Scan pipeline
├── mcp.rs             # MCP server implementation
├── scanner/
│   ├── mod.rs         # Scanner trait + shared timeout helper
│   ├── betterleaks.rs # Layer 1: Secrets scanning
│   ├── gitleaks.rs    # Layer 1: Secrets scanning, when Betterleaks is not used
│   ├── trufflehog.rs  # Layer 1: Secrets scanning
│   ├── semgrep.rs     # Layer 2: SAST
│   ├── trivy.rs       # Layer 3: Filesystem SCA
│   ├── container.rs   # Layer 4: Container image scanning
│   ├── dast.rs        # Layer 5: DAST (Nuclei)
│   ├── checkov.rs     # Layer 6: IaC misconfiguration scanning
│   ├── licenses.rs    # Layer 7: Licenses that packages must not have
│   ├── own_checks.rs  # The user's own checks (--own-checks)
│   ├── syft.rs        # Layer 7: SBOM inventory
│   ├── context_drift/ # Layer 8: Context drift
│   ├── mcp_security.rs # Layer 9: MCP security
│   ├── ai_files.rs    # Layer 9: Other files of AI assistants
│   ├── skill_files.rs # Layer 9: What is in AI skills
│   ├── terraform.rs   # Layer 10: Terraform IaC
│   ├── aws_s3.rs      # Layer 11: AWS S3 buckets
│   ├── tls.rs         # Layer 12: TLS certificates
│   ├── zizmor.rs      # Layer 13: GitHub Actions workflows
│   └── osv.rs         # Layer 14: Malicious packages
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
├── ai_tools.rs        # The AI tools in the user's home folder (ai-tools command)
├── baseline.rs        # Findings of an earlier scan, for --baseline
├── filter.rs          # False-positive suppression
├── reachability.rs    # Import-graph reachability
├── policy.rs          # Policy-as-Code (Rego)
├── policy_pack.rs     # Built-in hardening policies
├── stride.rs          # STRIDE coverage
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
    permissions:
      contents: read
      security-events: write # needed to upload SARIF
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0 # needed to scan the git history for secrets
      - name: Install scanners
        run: |
          echo "/home/linuxbrew/.linuxbrew/bin" >> "$GITHUB_PATH"
          /home/linuxbrew/.linuxbrew/bin/brew install betterleaks semgrep trivy
      - name: Install ApeGuard
        run: cargo install --git https://github.com/pirateape/ape-guard
      - name: Run security scan
        run: apeguard scan --fail-on high --format sarif
      - name: Upload SARIF to GitHub
        if: always() # also when --fail-on stops the job
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: .apeguard/reports/apeguard-report.sarif
```

---

## Licensing

Licensed under the **Elastic License 2.0** (EL-2.0).

You may use, copy, modify, and redistribute this software in any project — including commercial — as long as you do not provide it as a paid SaaS product. See the [LICENSE](LICENSE) file for details.

### Scanner tool licenses

| Tool       | License    | Layer                   |
| ---------- | ---------- | ----------------------- |
| Betterleaks | MIT       | 1 — Secrets             |
| Gitleaks   | MIT        | 1 — Secrets             |
| TruffleHog | AGPL-3.0   | 1 — Secrets             |
| Semgrep CE | LGPL-2.1   | 2 — SAST                |
| Trivy      | Apache 2.0 | 3 + 4 — SCA / Container |
| Nuclei     | MIT        | 5 — DAST                |
| Checkov    | Apache 2.0 | 6 — IaC                 |
| Syft       | Apache 2.0 | 7 — SBOM                |
| zizmor     | MIT        | 13 — GitHub Actions     |
| OSV-Scanner | Apache 2.0 | 14 — Malicious packages |

---

## Related

- [Unified Zero Trust Framework (UZTF)](https://github.com/pirateape/unified-zero-trust-framework) — 12-pillar maturity model with quantitative scoring (what this tool implements)
- [ApeGuard GitHub Action](https://github.com/pirateape/apeguard-action) — Run layered scans in CI/CD pipelines
- [Azure Security Audit Framework](https://github.com/pirateape/Azure-Security) — 148+ Azure defense-in-depth resources (KQL, PowerShell, Policies, Workbooks)
- [CISA Zero Trust Maturity Model](https://www.cisa.gov/zero-trust-maturity-model) — Foundational ZT framework from the US Federal government (UZTF builds on this)
- [MITRE ATT&CK](https://attack.mitre.org/) — Adversarial tactics & techniques
- [Model Context Protocol](https://modelcontextprotocol.io/) — AI agent integration standard
