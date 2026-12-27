// Checkov Scanner Driver (Layer 6)
// Wraps the checkov binary for IaC misconfiguration scanning.
use crate::find::{CanonicalFinding, Confidence, FindingLocation, ScannerType, Severity};
use crate::scanner::{generate_finding_id, is_empty_output, new_finding, Scanner, ScannerError};
use async_trait::async_trait;
use serde::Deserialize;
use std::path::Path;

const TIMEOUT_SECS: u64 = 180;

pub struct Checkov {
    binary: String,
}

impl Checkov {
    #[allow(dead_code)] // P3/P4: alternative constructor not wired; binary path via config instead
    pub fn new() -> Self {
        Checkov {
            binary: "checkov".to_string(),
        }
    }

    /// Use a custom binary path (e.g. from .apeguard.yaml `binaries.checkov`)
    pub fn with_binary(path: Option<String>) -> Self {
        Checkov {
            binary: path.unwrap_or_else(|| "checkov".to_string()),
        }
    }

    /// Run Checkov on a folder or file and return its JSON output.
    ///
    /// Checkov obeys a `.checkov.yaml` in the current folder and in the one
    /// given as `--directory <path>`, and such a file can switch checks off. The
    /// scanned code must not decide that, so Checkov starts in an empty folder
    /// and gets the path as `--directory=<path>`, which it doesn't search.
    pub(crate) async fn run(&self, path: &Path, extra: &[&str]) -> Result<Vec<u8>, ScannerError> {
        let target = path.canonicalize()?;
        let kind = if target.is_file() {
            "file"
        } else {
            "directory"
        };
        let target = format!("--{kind}={}", target.display());
        let mut args = vec![target.as_str(), "--output", "json", "--quiet"];
        args.extend(extra);
        let output = crate::scanner::run_in_empty_folder(&self.binary, &args, TIMEOUT_SECS).await?;
        // Checkov exits with 1 when it finds something
        if is_empty_output(&output.stdout) || !matches!(output.status.code(), Some(0 | 1)) {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(ScannerError::ExecutionFailed(stderr.trim().to_string()));
        }
        Ok(output.stdout)
    }
}

#[async_trait]
impl Scanner for Checkov {
    fn name(&self) -> &'static str {
        "checkov"
    }

    fn scanner_type(&self) -> ScannerType {
        ScannerType::Checkov
    }

    fn install_hint(&self) -> &'static str {
        "Install: pip install checkov  |  brew install checkov  |  https://www.checkov.io"
    }

    async fn check_installed(&self) -> Result<bool, ScannerError> {
        if !crate::scanner::binary_exists(&self.binary) {
            return Err(ScannerError::NotFound(self.binary.clone()));
        }
        Ok(true)
    }

    async fn version(&self) -> Result<String, ScannerError> {
        let output = tokio::process::Command::new(&self.binary)
            .arg("--version")
            .output()
            .await
            .map_err(ScannerError::Io)?;

        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !stdout.is_empty() {
            return Ok(stdout);
        }
        Ok(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }

    async fn scan_raw(&self, path: &Path) -> Result<Vec<u8>, ScannerError> {
        self.run(path, &[]).await
    }

    fn parse_output(&self, raw: &[u8]) -> Result<Vec<CanonicalFinding>, ScannerError> {
        /// One report per framework: a list, or a single one on its own. When
        /// there was nothing to check, it is a summary without `results`.
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum CheckovOutput {
            Many(Vec<CheckovReport>),
            One(CheckovReport),
        }

        #[derive(Deserialize)]
        struct CheckovReport {
            #[serde(default)]
            results: CheckovResults,
            #[serde(default)]
            summary: CheckovSummary,
            /// Set in a summary on its own
            #[serde(default)]
            parsing_errors: u32,
        }

        #[derive(Deserialize, Default)]
        struct CheckovSummary {
            #[serde(default)]
            parsing_errors: u32,
        }

        #[derive(Deserialize, Default)]
        struct CheckovResults {
            #[serde(default)]
            failed_checks: Vec<CheckovFinding>,
        }

        #[derive(Deserialize)]
        struct CheckovFinding {
            check_id: String,
            #[serde(default)]
            check_name: String,
            #[serde(default)]
            severity: Option<String>,
            #[serde(default)]
            guideline: Option<String>,
            #[serde(default)]
            file_path: Option<String>,
            #[serde(default)]
            file_abs_path: Option<String>,
            #[serde(default)]
            file_line_range: Option<Vec<u32>>,
            #[serde(default)]
            resource: Option<String>,
            #[serde(default)]
            check_type: Option<String>,
        }

        if is_empty_output(raw) {
            return Ok(vec![]);
        }

        let output: CheckovOutput =
            serde_json::from_slice(raw).map_err(|e| ScannerError::ParseFailed(e.to_string()))?;
        let reports = match output {
            CheckovOutput::Many(reports) => reports,
            CheckovOutput::One(report) => vec![report],
        };
        let unreadable: u32 = reports
            .iter()
            .map(|r| r.summary.parsing_errors + r.parsing_errors)
            .sum();

        let mut canonical: Vec<CanonicalFinding> = reports
            .iter()
            .flat_map(|r| &r.results.failed_checks)
            .enumerate()
            .map(|(i, f)| {
                let sev = match f
                    .severity
                    .as_deref()
                    .unwrap_or("MEDIUM")
                    .to_lowercase()
                    .as_str()
                {
                    "critical" => Severity::Critical,
                    "high" => Severity::High,
                    "medium" => Severity::Medium,
                    "low" => Severity::Low,
                    _ => Severity::Info,
                };

                // Relative to the scanned folder: the folders above it would
                // confuse the path filters
                let file = f
                    .file_path
                    .as_deref()
                    .map(|p| p.trim_start_matches('/'))
                    .or(f.file_abs_path.as_deref())
                    .unwrap_or(".");

                let line = f.file_line_range.as_ref().and_then(|r| r.first().copied());

                CanonicalFinding {
                    id: generate_finding_id("AG-CK", i),
                    scanner: ScannerType::Checkov,
                    scanner_version: None,
                    rule_id: f.check_id.clone(),
                    severity: sev,
                    confidence: Confidence::Firm,
                    title: if f.check_name.is_empty() {
                        format!("IaC Misconfiguration: {}", f.check_id)
                    } else {
                        format!("IaC Misconfiguration: {}", f.check_name)
                    },
                    description: f
                        .guideline
                        .clone()
                        .unwrap_or_else(|| "Checkov reported an IaC policy violation".to_string()),
                    location: FindingLocation {
                        file: std::path::PathBuf::from(file),
                        line,
                        column: None,
                        commit: None,
                        author: None,
                        snippet: None,
                    },
                    cwe: None,
                    cvss: None,
                    remediation: f.guideline.clone(),
                    fix_effort: None,
                    evidence: f.resource.clone(),
                    tags: vec![
                        "iac".to_string(),
                        "misconfig".to_string(),
                        f.check_type
                            .clone()
                            .unwrap_or_else(|| "infrastructure".to_string()),
                    ],
                    zt_pillars: vec![],
                    cross_refs: vec![],
                    grade: None,
                    risk_score: None,
                    reachable: None,
                }
            })
            .collect();

        // Reported, because skipping them would make the result look clean
        if unreadable > 0 {
            let mut finding = new_finding(
                "AG-CK",
                canonical.len(),
                ScannerType::Checkov,
                "CHECKOV-UNREADABLE",
                Severity::Low,
                Path::new("."),
            );
            finding.title = format!("Checkov could not read {unreadable} file(s)");
            finding.description = "These files weren't checked".to_string();
            finding.remediation = Some("Run Checkov on the folder to see which files".to_string());
            finding.tags = vec!["iac".to_string()];
            canonical.push(finding);
        }

        Ok(canonical)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_output_real_fixture() {
        let json = r#"{
            "results": {
                "failed_checks": [
                    {
                        "check_id": "CKV_AWS_20",
                        "check_name": "S3 Bucket has an ACL defined which allows public READ access",
                        "severity": "HIGH",
                        "guideline": "Ensure S3 bucket ACL is private",
                        "file_path": "/terraform/main.tf",
                        "file_line_range": [12, 18],
                        "resource": "aws_s3_bucket.public",
                        "check_type": "terraform"
                    },
                    {
                        "check_id": "CKV_K8S_43",
                        "check_name": "Image should use digest",
                        "severity": "MEDIUM",
                        "guideline": "Pin container image by digest",
                        "file_path": "k8s/deploy.yaml",
                        "file_line_range": [5, 20],
                        "resource": "Deployment.default.web",
                        "check_type": "kubernetes"
                    }
                ]
            }
        }"#;

        let scanner = Checkov::new();
        let findings = scanner
            .parse_output(json.as_bytes())
            .expect("checkov test: parse_output should succeed");

        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].scanner, ScannerType::Checkov);
        assert_eq!(findings[0].rule_id, "CKV_AWS_20");
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].location.line, Some(12));
        assert!(findings[0].title.contains("IaC Misconfiguration"));
        assert!(findings[0].tags.contains(&"iac".to_string()));

        assert_eq!(findings[1].rule_id, "CKV_K8S_43");
        assert_eq!(findings[1].severity, Severity::Medium);
    }

    #[test]
    fn test_parse_output_empty() {
        let scanner = Checkov::new();
        let findings = scanner
            .parse_output(br#"{"results":{"failed_checks":[]}}"#)
            .expect("checkov test: parse_output empty should succeed");
        assert!(findings.is_empty());
    }

    #[test]
    fn reads_every_shape_of_output() {
        let rules = |json: &str| -> Vec<String> {
            let findings = Checkov::new().parse_output(json.as_bytes()).unwrap();
            findings.into_iter().map(|f| f.rule_id).collect()
        };
        let one =
            |id: &str| format!(r#"{{"results":{{"failed_checks":[{{"check_id":"{id}"}}]}}}}"#);
        assert_eq!(rules(&format!("[{},{}]", one("A"), one("B"))), ["A", "B"]);
        assert!(rules(r#"{"passed":0,"failed":0,"parsing_errors":0}"#).is_empty());
        assert_eq!(
            rules(r#"{"results":{"failed_checks":[]},"summary":{"parsing_errors":1}}"#),
            ["CHECKOV-UNREADABLE"]
        );
    }
}
