// Gitleaks Scanner Driver
// Wraps the gitleaks binary for secret scanning.
use crate::find::{CanonicalFinding, Confidence, FindingLocation, ScannerType, Severity};
use crate::scanner::{generate_finding_id, is_empty_output, Scanner, ScannerError, TempFolder};
use async_trait::async_trait;
use serde::Deserialize;
use std::path::{Path, PathBuf};

pub struct Gitleaks {
    binary: String,
    /// Also report what a comment in the code excludes
    strict: bool,
}

impl Gitleaks {
    #[allow(dead_code)] // P3/P4: alternative constructor not wired; binary path via config instead
    pub fn new() -> Self {
        Gitleaks {
            binary: "gitleaks".to_string(),
            strict: false,
        }
    }

    /// Use a custom binary path (e.g. from .apeguard.yaml `binaries.gitleaks`)
    pub fn with_binary(path: Option<String>) -> Self {
        Gitleaks {
            binary: path.unwrap_or_else(|| "gitleaks".to_string()),
            strict: false,
        }
    }

    /// Also report what a comment in the code excludes
    pub fn strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }
}

/// What Gitleaks gets as its source.
///
/// Gitleaks always obeys a `.gitleaksignore` in its source, and has no option
/// against that. When the scanned folder has one, Gitleaks gets the same code
/// by another way, so that the list doesn't apply.
struct Source {
    given: PathBuf,
    /// The scanned path, when `given` is another path to it
    original: Option<PathBuf>,
    is_git: bool,
}

impl Source {
    fn new(path: &Path, work: &Path) -> Result<Self, ScannerError> {
        let is_git = path.join(".git").exists();
        let has_list = |folder: &Path| folder.join(".gitleaksignore").symlink_metadata().is_ok();
        if !has_list(path) {
            return Ok(Source {
                given: path.to_path_buf(),
                original: None,
                is_git,
            });
        }
        if is_git {
            // The history can also be read from the .git folder
            let output = std::process::Command::new("git")
                .arg("-C")
                .arg(path)
                .args(["rev-parse", "--absolute-git-dir"])
                .output()?;
            let given = crate::scanner::stdout_on_success(output)?;
            let given = PathBuf::from(String::from_utf8_lossy(&given).trim_end());
            if has_list(&given) {
                return Err(ScannerError::ExecutionFailed(
                    "the .git folder contains a .gitleaksignore".to_string(),
                ));
            }
            return Ok(Source {
                given,
                original: None, // paths in the history start at the top of the repository
                is_git,
            });
        }
        // The list names files by their full path as Gitleaks sees it. Through a
        // link in a folder with a random name, no entry can match.
        let target = path.canonicalize()?;
        let (Some(parent), Some(name)) = (target.parent(), target.file_name()) else {
            return Err(ScannerError::InvalidArgument(
                "can't scan the top folder of the disk while it has a .gitleaksignore".to_string(),
            ));
        };
        let link = work.join("source");
        #[cfg(unix)]
        std::os::unix::fs::symlink(parent, &link)?;
        #[cfg(windows)]
        std::os::windows::fs::symlink_dir(parent, &link)?;
        Ok(Source {
            given: link.join(name),
            original: Some(path.to_path_buf()),
            is_git,
        })
    }

    /// Puts the scanned path back into the file names of a report
    fn with_original_paths(&self, report: Vec<u8>) -> Result<Vec<u8>, ScannerError> {
        let Some(original) = &self.original else {
            return Ok(report);
        };
        let unreadable = |e: serde_json::Error| ScannerError::ParseFailed(e.to_string());
        let mut findings: Vec<serde_json::Value> =
            serde_json::from_slice(&report).map_err(unreadable)?;
        for finding in &mut findings {
            let file = finding["File"].as_str().map(PathBuf::from);
            if let Some(inside) = file
                .as_deref()
                .and_then(|f| f.strip_prefix(&self.given).ok())
            {
                let file = original.join(inside);
                let file = file.strip_prefix(".").unwrap_or(&file);
                finding["File"] = file.to_string_lossy().into();
            }
        }
        serde_json::to_vec(&findings).map_err(unreadable)
    }
}

#[async_trait]
impl Scanner for Gitleaks {
    fn name(&self) -> &'static str {
        "gitleaks"
    }

    fn scanner_type(&self) -> ScannerType {
        ScannerType::Gitleaks
    }

    fn install_hint(&self) -> &'static str {
        "Install: brew install gitleaks  |  https://github.com/gitleaks/gitleaks"
    }

    async fn check_installed(&self) -> Result<bool, ScannerError> {
        if !crate::scanner::binary_exists(&self.binary) {
            return Err(ScannerError::NotFound(self.binary.clone()));
        }
        Ok(true)
    }

    async fn version(&self) -> Result<String, ScannerError> {
        let output = tokio::process::Command::new(&self.binary)
            .arg("version")
            .output()
            .await
            .map_err(ScannerError::Io)?;

        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    async fn scan_raw(&self, path: &Path) -> Result<Vec<u8>, ScannerError> {
        // Prevent argument injection: a target path beginning with '-' could be
        // parsed as a gitleaks flag rather than a filesystem path.
        crate::scanner::reject_flag_like_arg(&path.to_string_lossy())
            .map_err(|e| ScannerError::InvalidArgument(e.to_string()))?;

        // Holds the report, which contains the secrets, and is removed at the end
        let work = TempFolder::new()?;
        let report_file = work.path().join("report.json");
        let config_file = work.path().join("config.toml");
        let source = Source::new(path, work.path())?;

        let mut args = vec![
            "detect".to_string(),
            "--source".to_string(),
            source.given.to_string_lossy().to_string(),
            "-f".to_string(),
            "json".to_string(),
            "--no-color".to_string(),
            "--report-path".to_string(),
            report_file.to_string_lossy().to_string(),
            // Otherwise a .gitleaksignore in the current folder applies
            "--gitleaks-ignore-path".to_string(),
            work.path().to_string_lossy().to_string(),
        ];
        // Without a configuration, Gitleaks obeys a .gitleaks.toml in the scanned
        // folder, which can switch every rule off. The user's own one still applies.
        if ["GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML"]
            .iter()
            .all(|name| std::env::var_os(name).is_none_or(|value| value.is_empty()))
        {
            std::fs::write(&config_file, "[extend]\nuseDefault = true\n")?;
            args.push("--config".to_string());
            args.push(config_file.to_string_lossy().to_string());
        }
        if self.strict {
            args.push("--ignore-gitleaks-allow".to_string());
        }
        if !source.is_git {
            args.push("--no-git".to_string());
        }

        let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
        let result = crate::scanner::run_command_with_timeout(&self.binary, &arg_refs, 30).await;

        // Gitleaks exits with 1 when it finds something, so the report decides
        let report = std::fs::read(&report_file).unwrap_or_default();
        if !is_empty_output(&report) {
            return source.with_original_paths(report);
        }
        // Nothing in the report: only clean when Gitleaks succeeded
        result
    }

    fn parse_output(&self, raw: &[u8]) -> Result<Vec<CanonicalFinding>, ScannerError> {
        // Gitleaks JSON output: array of finding objects
        #[derive(Deserialize)]
        #[expect(non_snake_case, dead_code)]
        struct GitleaksFinding {
            Description: String,
            StartLine: Option<u32>,
            EndLine: Option<u32>,
            File: String,
            RuleID: String,
            Author: Option<String>,
            Commit: Option<String>,
            Date: Option<String>,
            #[serde(default)]
            Tags: Vec<String>,
            Fingerprint: String,
        }

        // Handle empty output (no findings found)
        if is_empty_output(raw) {
            return Ok(vec![]);
        }

        // Try to parse as JSON array; if it fails, wrap in brackets for single-object format
        let findings: Vec<GitleaksFinding> = match serde_json::from_slice(raw) {
            Ok(f) => f,
            Err(_) => {
                // Gitleaks may return a single object without array brackets when using --no-git
                let wrapped = format!("[{}]", String::from_utf8_lossy(raw));
                serde_json::from_str(&wrapped)
                    .map_err(|e| ScannerError::ParseFailed(e.to_string()))?
            }
        };

        let canonical: Vec<CanonicalFinding> = findings
            .iter()
            .enumerate()
            .map(|(i, f)| CanonicalFinding {
                id: generate_finding_id("AG-GL", i),
                scanner: ScannerType::Gitleaks,
                scanner_version: None, // populated by scanner outer flow
                rule_id: f.RuleID.clone(),
                severity: Severity::High, // overridden by GITLEAKS_SEVERITY_MAP in normalize_findings()
                confidence: Confidence::Certain,
                title: format!("Secret: {}", f.RuleID),
                description: f.Description.clone(),
                location: FindingLocation {
                    file: std::path::PathBuf::from(&f.File),
                    line: f.StartLine,
                    column: None,
                    commit: f.Commit.clone(),
                    author: f.Author.clone(),
                    snippet: None, // would hold the secret
                },
                cwe: Some("CWE-798".to_string()), // Hardcoded Credentials
                cvss: Some(7.5),
                remediation: Some(crate::find::SECRET_REMEDIATION.to_string()),
                fix_effort: Some("15 minutes".to_string()),
                evidence: None, // would hold the secret
                tags: f.Tags.clone(),
                zt_pillars: vec!["identity".to_string(), "devices".to_string()],
                cross_refs: vec![],
                grade: None,
                risk_score: None,
                reachable: None,
            })
            .collect();

        Ok(canonical)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_output_real_fixture() {
        let json = r#"[
            {
                "Description": "AWS Access Key ID",
                "StartLine": 42,
                "EndLine": 42,
                "File": "src/config.py",
                "Match": "AKIAIOSFODNN7EXAMPLE",
                "Secret": "AKIAIOSFODNN7EXAMPLE",
                "RuleID": "aws-access-key-id",
                "Fingerprint": "abc123:aws-access-key-id:42",
                "Author": "dev@example.com",
                "Commit": "a1b2c3d4",
                "Tags": ["aws", "credentials"]
            },
            {
                "Description": "Generic API Key",
                "StartLine": 10,
                "EndLine": 10,
                "File": ".env",
                "Match": "API_KEY=sk-1234567890abcdef",
                "Secret": "sk-1234567890abcdef",
                "RuleID": "generic-api-key",
                "Fingerprint": "def456:generic-api-key:10"
            }
        ]"#;

        let scanner = Gitleaks::new();
        let findings = scanner
            .parse_output(json.as_bytes())
            .expect("gitleaks test: parse_output should succeed");

        assert_eq!(findings.len(), 2);

        // First finding: AWS key
        let f1 = &findings[0];
        assert_eq!(f1.rule_id, "aws-access-key-id");
        assert!(f1.id.starts_with("AG-GL-")); // Check new ID format
        assert_eq!(f1.severity, Severity::High);
        assert_eq!(f1.location.line, Some(42));
        assert_eq!(f1.cwe.as_deref(), Some("CWE-798"));
        assert!(f1
            .remediation
            .as_ref()
            .expect("gitleaks test: f1 should have remediation")
            .contains("Rotate"));
        // No part of the secret is kept
        let kept = serde_json::to_string(&findings).expect("gitleaks test: findings to JSON");
        for part in ["AKIA", "Match"] {
            assert!(!kept.contains(part), "finding holds {part}");
        }
        assert_eq!(f1.location.commit.as_deref(), Some("a1b2c3d4"));
        assert!(f1.tags.contains(&"aws".to_string()));

        // Second finding: generic API key
        let f2 = &findings[1];
        assert_eq!(f2.rule_id, "generic-api-key");
        assert_eq!(f2.location.line, Some(10));
        assert!(f2.tags.is_empty()); // no Tags field in fixture
    }

    #[test]
    fn test_parse_output_empty_array() {
        let scanner = Gitleaks::new();
        let findings = scanner
            .parse_output(b"[]")
            .expect("gitleaks test: parse_output empty array should succeed");
        assert!(findings.is_empty());
    }

    #[test]
    fn test_parse_output_empty_bytes() {
        let scanner = Gitleaks::new();
        let findings = scanner
            .parse_output(b"")
            .expect("gitleaks test: parse_output empty should succeed");
        assert!(findings.is_empty());
    }

    #[test]
    fn test_parse_output_single_object_fallback() {
        // Gitleaks may return a single object without array brackets
        let json = r#"{
            "Description": "test",
            "StartLine": 1,
            "EndLine": 1,
            "File": "test.txt",
            "Match": "secret",
            "Secret": "secret",
            "RuleID": "test-rule",
            "Fingerprint": "fp1"
        }"#;

        let scanner = Gitleaks::new();
        let findings = scanner
            .parse_output(json.as_bytes())
            .expect("gitleaks test: parse_output should succeed");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_id, "test-rule");
    }
}
