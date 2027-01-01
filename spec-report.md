---
id: apeguard-report
type: module-design
title: report/ — report generation (tech / exec / roadmap)
status: draft
parent: apeguard-architecture
depends-on: [apeguard-find]
references: []
implements: []
covers: []
tags: []
---

# report/ — report generation (tech / exec / roadmap)

## Responsibility

`src/report/mod.rs` generates the three audience reports from a `ScanSummary` + findings:
`technical-report.md` (engineers — every finding with location, severity, CWE/CVSS, ZT pillars,
MITRE ATT&CK, attack-chain cross-refs, remediation), `executive-report.md` (leadership — posture
summary, severity breakdown, ZT scorecard, top risks, trends), `roadmap-report.md` (engineering
managers — prioritized remediation by horizon Immediate/Short-term/Long-term, by ZT pillar
and severity). Output formats: Markdown, JSON, SARIF 2.1, HTML (self-contained dark theme
with charts, ZT scorecard cards, Mermaid architecture diagram). `ReportType`:
Technical / Executive / Roadmap.

`src/report/details.rs` prepares what all formats share: the order of the findings (severity,
then risk score), attack chains, policy results and the coordinates of the charts.

## Boundary

- **Allowed deps:** `find::{CanonicalFinding, ScanSummary, ZeroTrustScorecard, ...}`, `normalize`,
  `stride` and `policy` (formatting helpers and result types),
  `tera` (templates), `serde_json`, `std::path::{Path, PathBuf}`.
- **Forbidden reaches:** must not import `orchestrate`, `scanner`, `cli`, `main`.

## Notes

- `generate_all_reports` accepts optional `stride_result` and `policy_result` for report
  enrichment; report regeneration from cache passes `None` for those.
- Without a Zero Trust score, reports say "Not scored" and list the scanners that didn't run.
- The HTML report has a Content-Security-Policy without scripts, as it holds text from the scanned
  code. Charts are SVG drawn by the template.
- Text from findings, chains and policies goes through `markdown_escape` or `markdown_line` in
  Markdown. Tera escapes it in HTML: never use `| safe` there.
- `compare --format html` is written by `main.rs`, not this module.
