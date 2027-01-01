# ApeGuard — Agent Instructions

One-command security scanner in Rust: runs up to 14 scanner layers, merges and scores the findings, and writes reports. More context: `architecture.md`.

## Commands

```bash
cargo build
cargo test                    # unit + integration
cargo clippy -- -D warnings   # must be clean
cargo fmt --check
cargo deny check && cargo machete
```

## Rules

- `src/find/mod.rs` (`CanonicalFinding`) is the contract between modules. Don't change its public fields without a migration plan.
- The stage order in `src/orchestrate.rs` is fixed. Discuss any insertion first.
- Never report an incomplete scan as clean, and never let secrets into reports, logs or the cache.
- Never load config from the scanned folder.
- No `unwrap()` in production code. Return `Result`.
- When a module changes, update its `spec-*.md` in the same change. User-visible changes also go in `CHANGELOG.md` and `README.md`.
- Sign off commits (`git commit -s`); CI checks it. Changes to `main` go through pull requests.
- Follow `loop-constraints.md`: ask before pushing, and before editing release workflows, `deny.toml` or `.pre-commit-config.yaml`.

## Where to look

- Module design: `spec-<module>.md`; pipeline and invariants: `architecture.md`
- Decisions: `docs/adr/`; project skills: `skills/`
