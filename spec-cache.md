---
id: apeguard-cache
type: module-design
title: cache.rs — SQLite scan cache
status: draft
parent: apeguard-architecture
depends-on: [apeguard-find]
references: []
implements: []
covers: []
tags: []
---

# cache.rs — SQLite scan cache

## Responsibility

`src/cache.rs` is a SQLite-backed cache (`apeguard.db` in the cache dir) that keeps
the history of scans. It never lets a scan skip work. `ScanCache::open` creates the `scan_history` table
(scan_id, target, started_at, completed_at, total_findings, scanners_used,
findings_snapshot, scanners_not_run). `ScanCache::disabled()` returns an in-memory no-op. Operations:
`record_scan(RecordScanInput)` (INSERT OR REPLACE; `store_findings` flag controls whether
the full findings snapshot or `[]` is persisted), `get_scan_findings`,
`get_latest_scan_findings`, `get_latest_scan_record` (metadata only), `stats`,
`prune(keep N)`, `enforce_ttl(ttl_hours)`, `recent_scans` (dead_code P3/P4).

## Boundary

- **Allowed deps:** `find::{CanonicalFinding, ScannerNotRun, has_unchecked_area}`, `rusqlite` (bundled), `serde`, `chrono`,
  `std::path::{Path, PathBuf}`, `anyhow`, `tracing`.
- **Forbidden reaches:** must not import any other apeguard module.

## Invariants

- `target` is saved as a full path (`full_target`). `get_latest_scan_findings(Some(target))` finds the last
  scan of that target, and `None` the last one of any.
- Scans are kept for 90 days by default (`cache.ttl_hours`, 0 keeps all).
- `enforce_ttl` and `prune` run `VACUUM` when rows are removed.
- The default folder is the user's cache folder, so a scanned repository can't supply a cache.
- `scanners_not_run` is NULL for scans by versions before 2.0.0; those can't be scored (`can_be_scored`).
- Findings read from the cache go through `without_secret_text`, because older versions stored secrets.
- `store_findings = false` keeps metadata (count, scanners, timestamps) but stores an empty
  findings snapshot — `report --snapshot` and `compare` require `store_findings = true`.

## Tests

Inline unit tests cover timestamp persistence, store_findings flag, TTL pruning
(all in `src/cache.rs`).
