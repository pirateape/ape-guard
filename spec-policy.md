---
id: apeguard-policy
type: module-design
title: policy.rs — Rego/OPA policy-as-code engine
status: draft
parent: apeguard-architecture
depends-on: [apeguard-find]
references: []
implements: []
covers: []
tags: []
---

# policy.rs — Rego/OPA policy-as-code engine

## Responsibility

`src/policy.rs` evaluates Rego/OPA policies (via the `regorus` crate) against scan
findings. Policies are `.rego` files in a configurable directory (default
`~/.apeguard/policies/`); each defines an `apeguard.policy_actions` rule returning an array of
action objects `{ finding_id, action, severity?, tags?, message?, reason? }`.
`PolicyAction`: Block / Escalate / Downgrade / Flag / Tag. `PolicyResult` tallies policies
loaded, actions applied, and counts blocked/escalated/downgraded/flagged/tagged.
Pipeline placement: after severity filter, before report generation.

## Boundary

- **Allowed deps:** `find::{CanonicalFinding, Severity}`, `policy_pack`, `regorus`, `serde`,
  `std::path::{Path, PathBuf}`, `std::collections::HashMap`.
- **Forbidden reaches:** must not import `orchestrate`, `scanner`, `report`, `cli`, `main`.

## Notes

- Opt-in via `--policy` flag or `config.policy.enabled`; default `policy_dir:
  .apeguard/policies`. `config.rs` makes it start at the config file's folder, or else at the home folder,
  never at the current one: scanned code could `block` its own findings. `--policy-dir` is used as given.
- When the policy folder has no `.rego` files, the built-in pack is used: `src/policy_pack.rs` embeds
  `policies/hardening.rego` (CIS Docker and NSA/CISA Kubernetes rules for Checkov and Trivy findings).
  A user policy always replaces the pack; they are never combined.
