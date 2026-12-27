// DAST Scanner Driver (Layer 5)
// Wraps nuclei binary for dynamic web application security scanning.
use crate::find::{CanonicalFinding, Confidence, FindingLocation, ScannerType, Severity};
use crate::scanner::{generate_finding_id, Scanner, ScannerError};
use async_trait::async_trait;
use serde::Deserialize;
use std::path::Path;

pub struct DastScanner {
    binary: String,
    target: String,
}

impl DastScanner {
    pub fn new(target: &str) -> Self {
        DastScanner {
            binary: "nuclei".to_string(),
            target: target.to_string(),
        }
    }
}

#[async_trait]
impl Scanner for DastScanner {
    fn name(&self) -> &'static str {
        "nuclei-dast"
    }

    fn scanner_type(&self) -> ScannerType {
        ScannerType::Nuclei
    }

    fn install_hint(&self) -> &'static str {
        "Install: brew install nuclei  |  https://github.com/projectdiscovery/nuclei"
    }

    async fn check_installed(&self) -> Result<bool, ScannerError> {
        if !crate::scanner::binary_exists(&self.binary) {
            return Err(ScannerError::NotFound(self.binary.clone()));
        }
        Ok(true)
    }

    async fn version(&self) -> Result<String, ScannerError> {
        let output = tokio::process::Command::new(&self.binary)
            .arg("-version")
            .output()
            .await
            .map_err(ScannerError::Io)?;

        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(stdout.lines().next().unwrap_or("unknown").to_string())
    }

    async fn scan_raw(&self, _path: &Path) -> Result<Vec<u8>, ScannerError> {
        // `path` is unused — we use self.target (the web URL) instead.
        crate::scanner::reject_flag_like_arg(&self.target)
            .map_err(|e| ScannerError::InvalidArgument(e.to_string()))?;

        // Run nuclei with JSON output
        let args = [
            "-target",
            self.target.as_str(),
            "-jsonl",
            "-silent",
            "-no-color",
        ];
        // All templates take more than 5 minutes, even for a single page on this machine
        crate::scanner::run_command_with_timeout(&self.binary, &args, 1800).await
    }

    fn parse_output(&self, raw: &[u8]) -> Result<Vec<CanonicalFinding>, ScannerError> {
        self.parse_nuclei_json(raw)
    }
}

impl DastScanner {
    fn parse_nuclei_json(&self, raw: &[u8]) -> Result<Vec<CanonicalFinding>, ScannerError> {
        // A line without these names is an error: reading on without them would
        // lose what was found.
        #[derive(Deserialize)]
        #[serde(rename_all = "kebab-case")]
        struct NucleiResult {
            template_id: String,
            /// Which of the template's checks matched, such as one missing header
            matcher_name: Option<String>,
            info: NucleiInfo,
            /// The address with the problem. Left out for some protocols.
            matched_at: Option<String>,
            #[serde(default)]
            host: String,
        }

        #[derive(Deserialize)]
        struct NucleiInfo {
            name: String,
            severity: String,
            description: Option<String>,
            remediation: Option<String>,
            classification: Option<NucleiClassification>,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "kebab-case")]
        struct NucleiClassification {
            cwe_id: Option<Vec<String>>,
            cvss_score: Option<f32>,
        }

        // Nuclei outputs one JSON object per line (JSON Lines format)
        let body = String::from_utf8_lossy(raw);
        let mut findings = Vec::new();

        for line in body.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }

            let result: NucleiResult =
                serde_json::from_str(line).map_err(|e| ScannerError::ParseFailed(e.to_string()))?;

            let sev = match result.info.severity.to_lowercase().as_str() {
                "critical" => Severity::Critical,
                "high" => Severity::High,
                "medium" => Severity::Medium,
                "low" => Severity::Low,
                _ => Severity::Info,
            };
            let (cwe, cvss) = match result.info.classification {
                Some(c) => (
                    c.cwe_id.and_then(|ids| ids.into_iter().next()),
                    c.cvss_score,
                ),
                None => (None, None),
            };

            findings.push(CanonicalFinding {
                id: generate_finding_id("AG-DS", findings.len()),
                scanner: ScannerType::Nuclei,
                scanner_version: None,
                // As Nuclei prints it. Without the matcher, these look like duplicates.
                rule_id: match result.matcher_name {
                    Some(matcher) => format!("{}:{matcher}", result.template_id),
                    None => result.template_id.clone(),
                },
                severity: sev,
                confidence: Confidence::Certain,
                title: result.info.name,
                description: result.info.description.unwrap_or_default(),
                location: FindingLocation {
                    file: result.matched_at.unwrap_or(result.host).into(),
                    line: None,
                    column: None,
                    commit: None,
                    author: None,
                    snippet: None,
                },
                cwe: cwe.map(|id| id.to_uppercase()),
                cvss,
                remediation: result.info.remediation,
                fix_effort: None,
                evidence: None,
                tags: vec!["dast".to_string(), result.template_id],
                zt_pillars: vec![],
                cross_refs: vec![],
                grade: None,
                risk_score: None,
                reachable: None,
            });
        }

        Ok(findings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Written by Nuclei 3.11.1, without the request and response
    const REAL_LINE: &str = r#"{"template-id":"sample-check","info":{"name":"Sample","author":["x"],"tags":null,"severity":"high","classification":{"cve-id":null,"cwe-id":["cwe-200"],"cvss-score":7.5}},"type":"http","host":"127.0.0.1","port":"8765","scheme":"http","url":"http://127.0.0.1:8765","matched-at":"http://127.0.0.1:8765/admin","ip":"127.0.0.1","matcher-status":true}"#;

    fn parse(output: &str) -> Result<Vec<CanonicalFinding>, ScannerError> {
        DastScanner::new("https://example.com").parse_output(output.as_bytes())
    }

    #[test]
    fn reads_real_nuclei_output() {
        let named = REAL_LINE.replace(r#""type""#, r#""matcher-name":"csp","type""#);
        let findings = parse(&format!("{REAL_LINE}\n{named}\n")).unwrap();
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[1].rule_id, "sample-check:csp");
        let f = &findings[0];
        assert_eq!(f.rule_id, "sample-check");
        assert_eq!(f.title, "Sample");
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.cwe.as_deref(), Some("CWE-200"));
        assert_eq!(f.cvss, Some(7.5));
        assert_eq!(f.location.file, Path::new("http://127.0.0.1:8765/admin"));
    }

    #[test]
    fn no_output_is_no_finding() {
        assert!(parse("").unwrap().is_empty());
    }

    #[test]
    fn output_that_cannot_be_read_is_an_error() {
        let other_names = REAL_LINE.replace("template-id", "template_id");
        for line in ["not json", other_names.as_str()] {
            assert!(parse(&format!("{REAL_LINE}\n{line}\n")).is_err());
        }
    }
}
