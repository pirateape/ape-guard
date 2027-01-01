---
id: apeguard-dedup
type: module-design
title: dedup.rs — deduplication & cross-referencing
status: draft
parent: apeguard-architecture
depends-on: [apeguard-find]
references: []
implements: []
covers: []
tags: []
---

# dedup.rs — deduplication & cross-referencing

## Responsibility

`src/dedup.rs` provides two functions:
- `deduplicate(findings)` — drops findings that were reported more than once, and keeps the
  first. See the invariant for what counts as the same.
- `cross_reference(findings)` — links findings at the same `(file, line)` regardless of
  `rule_id`, so different scanners/rules at one location cross-reference each other;
  avoids duplicate `(scanner, rule_id)` refs and self-references.

## Boundary

- **Allowed deps:** `find::CanonicalFinding`, `std::collections::HashSet`/`HashMap`, `std::path::PathBuf`.
- **Forbidden reaches:** must not import any other apeguard module.

## Invariant

- Two findings are the same only if file, line, rule_id, commit, package and installed version
  are equal. A value that is missing in both counts as equal.
  - Commit: two commits can each add another secret at the same line. An empty commit is no commit.
  - Package (with the image, for containers) and version: these findings have no line, and one
    CVE is often in several packages of a lock file.
- `CanonicalFinding::subject()` gives the commit and package. `compare` uses it too.
- A dropped finding isn't counted anywhere, so when in doubt, keep both.

## Tests

Inline unit tests cover duplicate removal, packages, versions, images, commits, different files/lines, no-line handling, empty
input, cross-reference linking (2 and 3 scanners), no self-ref, and different-location
non-linking (all in `src/dedup.rs`).
