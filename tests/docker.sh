#!/bin/bash
# Scans a small project with the Docker image, and checks that every scanner in it ran.
# Usage: tests/docker.sh <image>. Needs a network connection, as the scanners get their rules and lists.
set -euo pipefail

image="$1"
code="$(mktemp -d)"
trap 'rm -rf "$code"' EXIT

mkdir -p "$code/.github/workflows"
cat >"$code/app.py" <<'EOF'
import subprocess
import sys

subprocess.call("ls " + sys.argv[1], shell=True)
EOF
# Made up, and not written as a password here, or this file is a finding itself
printf '%s = "%s"\n' password Zx9kQ2mLw8RtVb4N >>"$code/app.py"
cat >"$code/main.tf" <<'EOF'
resource "aws_s3_bucket" "b" {
  bucket = "b"
  acl    = "public-read"
}
EOF
# A version of chalk that was hacked, and a lodash with known vulnerabilities
cat >"$code/package-lock.json" <<'EOF'
{"name": "a", "version": "1.0.0", "lockfileVersion": 3, "packages": {
  "": {"name": "a", "version": "1.0.0", "dependencies": {"chalk": "5.6.1", "lodash": "4.17.15"}},
  "node_modules/chalk": {"version": "5.6.1"},
  "node_modules/lodash": {"version": "4.17.15"}}}
EOF
# shellcheck disable=SC2016 # not for this shell
echo 'on: pull_request_target
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo ${{ github.event.pull_request.title }}' >"$code/.github/workflows/a.yml"
# Settings in the scanned folder must not count
echo 'severity: nonsense' >"$code/.apeguard.yaml"

docker run --rm --user "$(id -u):$(id -g)" -v "$code:/target" "$image" \
  scan --layers 1,2,3,6,7,9,10,13,14 --format json
docker run --rm "$image" version

jq -e '.summary.scanners_not_run == []' "$code/.apeguard/reports/apeguard-report.json"
# Not Terraform: layer 10 is also Checkov, so its findings are merged with those of layer 6
for scanner in Betterleaks Semgrep TrivyVuln Checkov Syft Zizmor OsvScanner; do
  jq -e --arg s "$scanner" 'any(.findings[]; .scanner == $s)' \
    "$code/.apeguard/reports/apeguard-report.json" >/dev/null ||
    { echo "$scanner found nothing"; exit 1; }
done
# Nuclei needs a website to scan
docker run --rm --entrypoint nuclei "$image" -version
echo "The image works"
