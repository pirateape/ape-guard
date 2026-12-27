# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 2.1.x   | ✅ Active |
| < 2.1   | ⚪ Legacy |

## Reporting a Vulnerability

ApeGuard is a security scanning tool designed to **find** vulnerabilities in your
infrastructure. If you discover a security issue in ApeGuard itself, please report
it responsibly.

**Do not** open a public GitHub issue for security vulnerabilities.

Instead, email the maintainer at **pirateape@icloud.com** or open a
[confidential advisory](https://github.com/pirateape/ape-guard/security/advisories/new).

You should receive a response within 48 hours. If you don't, please follow up.

## Security Expectations

- ApeGuard runs 100% locally with zero exfiltration.
- No telemetry and no analytics. The scanners it runs can use the network, for example to download rules or
  vulnerability databases, or to test a `--web` target.
- LLM remediation and adversarial grading via local Ollama are opt-in and never send data externally.
- All dependencies are auditable via `cargo deny`, `cargo audit`, and Dependabot.
