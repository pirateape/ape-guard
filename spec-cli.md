---
id: apeguard-cli
type: module-design
title: cli.rs — CLI argument parsing
status: draft
parent: apeguard-architecture
depends-on: []
references: []
implements: []
covers: []
tags: []
---

# cli.rs — CLI argument parsing

## Responsibility

`src/cli.rs` defines the clap `Args` structure and all `Command`/`ValueEnum` types:
`Scan` (path, layers, web, container, severity, no_cache, format, reports, fail_on,
baseline, own_checks, resume, grade, context_drift, stride, policy, policy_dir, output_dir), `Report`,
`AiTools` (json, fail_on), `Compare`, `Init`, `Config`, `Version`, `Completions`, `Serve`, `Cache`. It also defines
`parse()` and `generate_completions()`.

## Boundary

- **Allowed deps:** `clap` (derive, env, complete), `std::io`.
- **Forbidden reaches:** must not import any other apeguard module. Pure argument
  definitions; `main.rs` consumes `cli::Args`.

## Notes

- Layers, severity, formats, reports and output_dir have no clap default: an option that wasn't given is
  empty or `None`, so that `config.rs` can use the config file. The defaults are in `Config::default`.
  Default fail_on:
  `never` (CI mode upgrades to `high`).
- `--strict` makes layers 1 and 2 ignore comments that exclude a finding. `--resume` doesn't use the
  results of a scan that wasn't strict.
- `--context-drift` adds layer 8 to the selected layers.
