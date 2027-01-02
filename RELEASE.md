# Release Process

This document describes how to publish a new ApeGuard release.

## Checklist

### 1. Update Version

```bash
# Edit Cargo.toml — bump version
cargo build  # verify build
cargo test   # verify tests pass
cargo clippy -- -D warnings
cargo fmt --check
```

Add a `## [x.y.z] — YYYY-MM-DD` section to `CHANGELOG.md`: the release fails without it. Also update the version
matrix below and, for a new major or minor version, `SECURITY.md`.

### 2. Commit and Tag

```bash
git add Cargo.toml CHANGELOG.md RELEASE.md
git commit -m "chore: bump version to x.y.z"
# Merge the version bump into main through a pull request, then tag main
git tag -a vx.y.z -m "vx.y.z — release title"
git push origin vx.y.z
```

### 3. Wait for CI

The release workflow triggers automatically on `v*` tags and:

- Builds binaries for 5 platforms (linux x86_64, linux arm64, macOS x86_64, macOS arm64, windows x86_64)
- Generates SHA256 checksums per binary
- Signs the checksums and the Linux binaries with GPG, if the `GPG_PRIVATE_KEY` secret is set
- Attests build provenance (SLSA Level 1+)
- Builds, tests and publishes the Docker image (`docker.yml`, a workflow of its own)
- Creates a GitHub release with the version's section of `CHANGELOG.md` and the list of pull requests
- Updates the Homebrew tap

### 4. Homebrew Tap

The release workflow does this, with the `HOMEBREW_TAP_DEPLOY_KEY` secret: the private half of a deploy key of
`pirateape/homebrew-tap` that has write access. To replace it, add a new key there and save its private half as the
secret. To test it, run the "Update Homebrew Tap" workflow with the tag of the last release, which changes nothing.

If the update failed, run that workflow with the tag, or do it by hand:

```bash
# Compute new SHA256
SHA=$(curl -sL "https://github.com/pirateape/ape-guard/archive/refs/tags/vx.y.z.tar.gz" | shasum -a 256 | cut -d' ' -f1)

# Clone and update
git clone https://github.com/pirateape/homebrew-tap.git /tmp/homebrew-tap
cd /tmp/homebrew-tap
sed -i '' "s/version \"[^\"]*\"/version \"x.y.z\"/" Formula/apeguard.rb
sed -i '' "s/sha256 \".*\"/sha256 \"$SHA\"/" Formula/apeguard.rb
git add Formula/
git commit -m "Update apeguard to vx.y.z"
git push origin main

# Verify
brew untap pirateape/tap && brew tap pirateape/tap
brew info apeguard
```

### 5. Verify Installation

```bash
brew reinstall apeguard
apeguard version
apeguard scan . --layers 1 --format md --no-cache
```

## Versioning

ApeGuard follows [Semantic Versioning](https://semver.org/):

- **MAJOR** (x.0.0): Breaking changes to CLI interface, output formats, or config
- **MINOR** (0.x.0): New features, new scanners, new report formats
- **PATCH** (0.0.x): Bug fixes, performance improvements, scanner updates

## Version Matrix

| Version | Date       | Highlights                                                                                                          |
| ------- | ---------- | ------------------------------------------------------------------------------------------------------------------- |
| 2.2.0   | 2027-01-01 | No findings dropped as duplicates, `--severity` no longer weakens `--fail-on`, complete reports, Linux on ARM            |
| 2.3.0   | 2027-01-02 | Betterleaks for secrets, checks of workflows, AI assistant files and malicious packages, baseline and accepted findings |
| 2.4.0   | 2027-01-02 | Checks what is in AI skills and your own AI tools, your own checks, licenses, an SBOM file and a Docker image            |
| 2.1.0   | 2026-12-27 | Findings that were hidden are reported, `--strict`, Nuclei and layers 9–12 repaired, MCP works with standard clients     |
| 2.0.0   | 2026-12-20 | Incomplete scans are never reported as clean, no secrets in reports, config of the scanned folder is not loaded     |
| 1.0.0   | 2026-11-15 | First stable release                                                                                                |
| 0.5.3   | 2026-10-26 | UZTF v2.0 (12 pillars), MCP/policy/LLM security hardening, CI gates (DCO/coverage/deny/reproducible), dependency advisories cleared |
| 0.5.2   | 2026-07-22 | MCP protocol version and 12-layer fixes, scans recorded in the cache |
| 0.5.1   | 2026-07-05 | Fixes from the ALG audit |
| 0.5.0   | 2026-06-23 | Context drift detection (layer 8) |
| 0.3.1   | 2026-06-01 | Bug fixes (--no-color, Report --reports/--format, MCP binary paths), CODE_OF_CONDUCT, CONTRIBUTING, issue templates |
| 0.3.0   | 2026-05-31 | Checkov (IaC) + Syft (SBOM) layers, all 7 layers now available, Gitleaks reliability fix, CI mode safety            |
| 0.2.0   | 2026-05-31 | Parallel scanning, HTML charts, severity-weighted ZT scorecard, --ci flag, multi-arch Docker                        |
| 0.1.0   | 2026-05-31 | Initial release: 5-layer scanning, MCP, ZT scorecard, HTML reports                                                  |

## Branch Protection

The `main` branch is protected:

- Direct pushes blocked — changes must go through PRs
- 4 CI checks must pass: 3 platform builds + format. The other CI jobs run but don't block merging
- No approving review is required
- Stale reviews are dismissed on new commits
- Conversation must be resolved before merging
