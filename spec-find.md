---
id: apeguard-find
type: module-design
title: find/ — canonical finding schema & Zero Trust scorecard
status: draft
parent: apeguard-architecture
depends-on: []
references: []
implements: []
covers: []
tags: []
---

# find/ — canonical finding schema & Zero Trust scorecard

## Responsibility

`src/find/mod.rs` defines the canonical finding schema and all shared security types.
Every scanner's raw output is normalized into `CanonicalFinding` before any analysis,
deduplication, scoring, or reporting. It also defines the Unified Zero Trust Framework
(UZTF v2.0) types: `ZeroTrustScorecard`, `PillarScore`, `MaturityTier`,
`PostureClassification`, `GapAnalysis`, plus `Severity`, `Confidence`, `ScannerType`,
`AttackChain`, `ScanSummary`, `FindingsBySeverity`, `GradeVerdict`, `RejectReason`,
`UnifiedRiskScore`, `RiskDimensions`, `CrossReference`, and `ScannerNotRun`.

This is the crate's dependency root: it imports nothing from the rest of apeguard.

## Boundary

- **Allowed deps:** `serde`, `std::path::{Path, PathBuf}` only.
- **Forbidden reaches:** must not import any other apeguard module (cli, scanner,
  orchestrate, report, etc.). Kept dependency-free so every other module can depend on it.

## Key types

- `CanonicalFinding` — normalized finding with id, scanner, rule_id, severity, confidence,
  title, description, location, cwe, cvss, remediation, evidence, tags, zt_pillars,
  cross_refs, grade, risk_score, reachable.
- `ScannerType` — Betterleaks, Gitleaks, Trufflehog, Semgrep, Trivy{_Vuln,_Secret,_Misconfig,_Container},
  Checkov, Syft, Nuclei, Zap (only in saved scans of versions before 2.1.0), Architecture, ContextDrift, McpSecurity, TerraformIaC,
  AwsS3, TlsCertificate, Zizmor, OsvScanner, Custom.
- `Severity` / `Confidence` — ordered enums (Info < Low < Medium < High < Critical).
- `ZeroTrustScorecard` — 12 UZTF pillars, per-pillar score (0–100), overall (0–1200),
  maturity tier per pillar, posture classification, gap analysis.
- `ScannerNotRun` — a requested scanner that didn't complete, with the reason. `has_unchecked_area` tells
  whether a requested check was done by no scanner; `ScanSummary.zt_scorecard` is then `None`.
- `CanonicalFinding::without_secret_text` — removes text that can hold a secret.
- `path_below` — the path of a file below the scanned folder, whichever way the scanner or the user wrote it.
- `GradeVerdict` / `RejectReason` — adversarial AI grading outcome (Confirmed / Rejected /
  NeedsReview).

## Tests

Inline unit tests cover severity ordering, finding defaults, attack-chain creation,
scorecard defaults, gap analysis, and severity-summary arithmetic (all in
`src/find/mod.rs`).
