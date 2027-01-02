---
id: apeguard-baseline
type: module-design
title: baseline.rs — findings of an earlier scan
status: draft
parent: apeguard-architecture
depends-on: [apeguard-find]
references: []
implements: []
covers: []
tags: []
---

# baseline.rs — findings of an earlier scan

## Responsibility

`src/baseline.rs` reads an `apeguard-report.json` of an earlier scan (`Baseline::read`) and tells which
findings it doesn't have (`new_findings`), so that `--fail-on` can ignore the known ones.

## Boundary

- **Allowed deps:** `find::{path_below, CanonicalFinding, Severity}`, `serde`, `serde_json`, `anyhow`, `std`.
- **Forbidden reaches:** must not import `orchestrate`, `scanner`, `report`, `config`, `cli`, `main`.

## Invariants

- A finding is known when the rule, the file below the scanned folder, and the severity are the same. Not the line,
  which changes with other code.
- Known findings are counted: one in the baseline covers one in the scan.
- When in doubt a finding is new. A baseline that is incomplete, or has other severities, makes more scans fail.
- A file that can't be read as a report is an error, never an empty baseline.
- It is only read when the user names it, never from the scanned folder by itself.

## Tests

Inline unit tests, and integration tests with stand-in scanners.
