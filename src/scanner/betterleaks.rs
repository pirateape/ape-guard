// Layer 1: Betterleaks, the successor of Gitleaks by the same author
// Version 2 or later: version 1 has other commands and another report.
use super::{new_finding, reject_flag_like_arg, Scanner, ScannerError, TempFolder};
use crate::find::{CanonicalFinding, Confidence, ScannerType, Severity};
use async_trait::async_trait;
use serde::Deserialize;
use std::path::Path;
use std::time::Duration;

/// It also looks in archives, so a folder with large ones takes a while
const TIMEOUT_SECS: u64 = 600;

pub struct Betterleaks {
    binary: String,
    /// Also report what a comment in the code excludes
    strict: bool,
}

impl Betterleaks {
    /// Use a custom binary path (`binaries.betterleaks` in the config)
    pub fn with_binary(path: Option<String>) -> Self {
        Betterleaks {
            binary: path.unwrap_or_else(|| "betterleaks".to_string()),
            strict: false,
        }
    }

    /// Also report what a comment in the code excludes
    pub fn strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }
}

#[async_trait]
impl Scanner for Betterleaks {
    fn name(&self) -> &'static str {
        "betterleaks"
    }

    fn scanner_type(&self) -> ScannerType {
        ScannerType::Betterleaks
    }

    fn install_hint(&self) -> &'static str {
        "Install: brew install betterleaks  |  https://github.com/betterleaks/betterleaks"
    }

    async fn check_installed(&self) -> Result<bool, ScannerError> {
        if !crate::scanner::binary_exists(&self.binary) {
            return Err(ScannerError::NotFound(self.binary.clone()));
        }
        Ok(true)
    }

    async fn version(&self) -> Result<String, ScannerError> {
        let output =
            crate::scanner::run_command_with_timeout(&self.binary, &["version"], 30).await?;
        Ok(String::from_utf8_lossy(&output).trim().to_string())
    }

    async fn scan_raw(&self, path: &Path) -> Result<Vec<u8>, ScannerError> {
        let target = path.to_string_lossy();
        reject_flag_like_arg(&target).map_err(|e| ScannerError::InvalidArgument(e.to_string()))?;

        // Holds the report, which contains the secrets, and is removed at the end.
        // `--redact` is no alternative: it also changes file names that contain
        // the same text as a secret.
        let work = TempFolder::new()?;
        let report = work.path().join("report.json");

        let mut command = tokio::process::Command::new(&self.binary);
        command
            .arg(if path.join(".git").exists() {
                "git"
            } else {
                "fs"
            })
            // Never send a secret to the service that it is for, also not when an
            // environment variable asks for it
            .args(["--validate=false", "--analyze=false"])
            .args(["--silent", "--no-color", "--output"])
            .arg(&report);
        if self.strict {
            command.arg("--no-allow-signatures");
        }
        command.arg(target.as_ref()).kill_on_drop(true);
        let output = tokio::time::timeout(Duration::from_secs(TIMEOUT_SECS), command.output())
            .await
            .map_err(|_| ScannerError::Timeout(TIMEOUT_SECS))??;

        // 1 means that it found something, and 2 that it failed or didn't finish
        if !matches!(output.status.code(), Some(0 | 1)) {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(ScannerError::ExecutionFailed(stderr.trim().to_string()));
        }
        Ok(std::fs::read(&report)?)
    }

    fn parse_output(&self, raw: &[u8]) -> Result<Vec<CanonicalFinding>, ScannerError> {
        // `match` and most attributes are left out on purpose: they hold the secret
        // or a hash of it
        #[derive(Deserialize)]
        struct Report {
            findings: Vec<Finding>,
            scan: Scan,
        }
        #[derive(Deserialize)]
        struct Scan {
            state: String,
        }
        #[derive(Deserialize)]
        struct Finding {
            rule_id: String,
            #[serde(default)]
            description: String,
            #[serde(default)]
            confidence: String,
            #[serde(default)]
            attributes: Attributes,
            location: Location,
        }
        #[derive(Deserialize, Default)]
        struct Attributes {
            #[serde(rename = "git.sha")]
            commit: Option<String>,
            #[serde(rename = "git.author_name")]
            author: Option<String>,
        }
        #[derive(Deserialize)]
        struct Location {
            path: String,
            start_line: Option<u32>,
        }

        let report: Report =
            serde_json::from_slice(raw).map_err(|e| ScannerError::ParseFailed(e.to_string()))?;
        if report.scan.state != "complete" {
            return Err(ScannerError::ExecutionFailed(
                "the scan didn't finish".to_string(),
            ));
        }
        let findings = report.findings.into_iter().enumerate().map(|(i, f)| {
            let mut finding = new_finding(
                "AG-BL",
                i,
                ScannerType::Betterleaks,
                &f.rule_id,
                Severity::High, // set per rule in normalize_findings()
                Path::new(&f.location.path),
            );
            finding.confidence = match f.confidence.as_str() {
                "high" => Confidence::Certain,
                "low" => Confidence::Tentative,
                _ => Confidence::Firm,
            };
            finding.title = format!("Secret: {}", f.rule_id);
            finding.description = f.description;
            finding.location.line = f.location.start_line;
            finding.location.commit = f.attributes.commit;
            finding.location.author = f.attributes.author;
            finding.cwe = Some("CWE-798".to_string()); // Hardcoded Credentials
            finding.cvss = Some(7.5);
            finding.remediation = Some(crate::find::SECRET_REMEDIATION.to_string());
            finding.fix_effort = Some("15 minutes".to_string());
            finding.zt_pillars = vec!["identity".to_string(), "devices".to_string()];
            finding
        });
        Ok(findings.collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::find::{Confidence, Severity};

    fn parse(json: &str) -> Result<Vec<CanonicalFinding>, ScannerError> {
        Betterleaks::with_binary(None).parse_output(json.as_bytes())
    }

    #[test]
    fn findings_keep_no_part_of_the_secret() {
        // Shortened output of Betterleaks 2.0.3
        let findings = parse(
            r#"{"schema_version": "1", "findings": [{
                "rule_id": "github-pat", "description": "GitHub token", "confidence": "high",
                "match": {"full": "t = made-up-secret", "value": "made-up-secret",
                    "fingerprint": "0a1b2c", "captures": {"made-up-secret": "made-up-secret"}},
                "attributes": {"git.sha": "a1b2c3", "git.author_name": "Dev",
                    "git.message": "made-up-secret"},
                "location": {"path": "src/a.py", "start_line": 42, "start_column": 5}
            }, {
                "rule_id": "generic-password", "description": "d", "confidence": "low",
                "match": {"value": "x"}, "attributes": {"resource": "fs.content"},
                "location": {"path": "b.py", "start_line": 1}
            }], "scan": {"state": "complete"}}"#,
        )
        .unwrap();
        assert_eq!(findings.len(), 2);
        let first = &findings[0];
        assert!(first.id.starts_with("AG-BL-"));
        assert_eq!(first.scanner, ScannerType::Betterleaks);
        assert_eq!(first.rule_id, "github-pat");
        assert_eq!(first.confidence, Confidence::Certain);
        assert_eq!(first.location.file, Path::new("src/a.py"));
        assert_eq!(first.location.line, Some(42));
        assert_eq!(first.location.commit.as_deref(), Some("a1b2c3"));
        assert_eq!(first.location.author.as_deref(), Some("Dev"));
        assert_eq!(first.cwe.as_deref(), Some("CWE-798"));
        assert_eq!(findings[1].confidence, Confidence::Tentative);
        assert_eq!(findings[1].location.commit, None);
        assert_eq!(findings[1].severity, Severity::High);
        let kept = serde_json::to_string(&findings).unwrap();
        assert!(!kept.contains("made-up-secret") && !kept.contains("0a1b2c"));
    }

    #[test]
    fn a_scan_that_did_not_finish_is_an_error() {
        assert!(parse(r#"{"findings": [], "scan": {"state": "complete"}}"#).is_ok());
        assert!(parse(r#"{"findings": [], "scan": {"state": "incomplete"}}"#).is_err());
        assert!(parse(r#"{"findings": []}"#).is_err());
        assert!(parse("").is_err());
    }
}
