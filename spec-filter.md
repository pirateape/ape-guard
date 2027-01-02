---
id: apeguard-filter
type: module-design
title: filter.rs — false-positive suppression pipeline
status: draft
parent: apeguard-architecture
depends-on: [apeguard-config, apeguard-find]
references: []
implements: []
covers: []
tags: []
---

# filter.rs — false-positive suppression pipeline

## Responsibility

`src/filter.rs` applies a 7-stage false-positive suppression pipeline after dedup and
before LLM grading: (1) path-based exclusions (test/vendor/examples + custom patterns),
(2) test-code suppression (info/low in test files), (3) cross-scanner confirmation (require
2+ scanners for low/info), (4) AI-grade rejection (drop grader-rejected findings from
PREVIOUS runs — see post-grade pass below), (5) confidence threshold (drop below
min_confidence), (6) severity floor (drop below min_severity), (7) accepted findings (`filters.accepted`).
Returns filtered findings +
`FilterStats` (counts per stage + total removed).

## Post-grading grade-rejection pass

The pipeline runs the FP filter BEFORE `grade::grade_findings`, so this run's grade
verdicts are not visible to stage 4. After grading, `filter::apply_grade_rejection`
drops findings the grader just rejected (`GradeVerdict::Rejected`) so proven false
positives never reach reports, the ZT scorecard, or CI fail-on checks. They are added to
`findings_hidden`.

## What the built-in exclusions don't apply to

Secrets, websites, images, malicious packages, and findings with the tag `ai-skill`: an assistant can use every file of
a skill, whatever its folder is called. The user's own `exclude_paths` do apply.

## Rejected secrets

A rejected secret (`CanonicalFinding::is_secret`) is always kept, here and in stage 4.

## Boundary

- **Allowed deps:** `config::{FilterConfig, AcceptedFinding}`, `chrono`, `find::{path_below, CanonicalFinding, Confidence,
  GradeVerdict, ScannerType, Severity}`, `std::path::Path`.
- **Forbidden reaches:** must not import `orchestrate`, `scanner`, `report`, `cli`, `main`.

## Invariants

- All filters opt-in; by default `exclude_test_files=true`, `exclude_vendor=true`,
  `exclude_examples=false`, `require_cross_scanner_for_low=false`, `min_confidence=0`,
  `min_severity=None`.
- The built-in exclusions compare whole folder names, and only below the scanned folder (`find::path_below`).
- They never hide secrets (`CanonicalFinding::is_secret`), nor website and image findings, whose location
  isn't a source file, nor malicious packages, which run when they are installed. `exclude_paths` is the user's
  own choice and applies to everything.
- An accepted finding has the same rule and is in the accepted file or folder. An entry without `file` never
  covers a secret, as it would also cover the ones that leak later. After its `expires` day an entry has no effect,
  and a warning says so.
- The number removed goes into `ScanSummary.findings_hidden`, so that nothing is hidden silently.
- `FilterConfig` is owned by `config.rs`; `filter.rs` reads it (read-only direction).

## Tests

Inline unit tests cover each filter stage and `FilterStats::total_removed` (in
`src/filter.rs`).
