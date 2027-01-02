// Syft Scanner Driver (Layer 7)
// Wraps syft binary for SBOM generation and dependency inventory findings.
use crate::find::{CanonicalFinding, Confidence, FindingLocation, ScannerType, Severity};
use crate::scanner::licenses::Denied;
use crate::scanner::{generate_finding_id, is_empty_output, new_finding, Scanner, ScannerError};
use async_trait::async_trait;
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct Syft {
    binary: String,
    /// Where to write a CycloneDX file with the same packages
    sbom_file: Option<PathBuf>,
    /// Nothing is said about licenses without this
    denied_licenses: Option<Denied>,
}

impl Syft {
    #[allow(dead_code)] // P3/P4: alternative constructor not wired; binary path via config instead
    pub fn new() -> Self {
        Syft {
            binary: "syft".to_string(),
            sbom_file: None,
            denied_licenses: None,
        }
    }

    /// Use a custom binary path (e.g. from .apeguard.yaml `binaries.syft`)
    pub fn with_binary(path: Option<String>) -> Self {
        Syft {
            binary: path.unwrap_or_else(|| "syft".to_string()),
            sbom_file: None,
            denied_licenses: None,
        }
    }

    /// Report packages with one of these licenses. An empty list turns it off.
    pub fn denied_licenses(mut self, licenses: &[String]) -> Result<Self, glob::PatternError> {
        let denied = Denied::new(licenses)?;
        self.denied_licenses = (!licenses.is_empty()).then_some(denied);
        Ok(self)
    }

    pub fn sbom_file(mut self, file: PathBuf) -> Self {
        self.sbom_file = Some(file);
        self
    }
}

#[async_trait]
impl Scanner for Syft {
    fn name(&self) -> &'static str {
        "syft"
    }

    fn scanner_type(&self) -> ScannerType {
        ScannerType::Syft
    }

    fn install_hint(&self) -> &'static str {
        "Install: brew install syft  |  https://github.com/anchore/syft"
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

        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    async fn scan_raw(&self, path: &Path) -> Result<Vec<u8>, ScannerError> {
        crate::scanner::reject_flag_like_arg(&path.to_string_lossy())
            .map_err(|e| ScannerError::InvalidArgument(e.to_string()))?;
        let path_str = std::path::absolute(path)?.to_string_lossy().to_string();
        // Otherwise the SBOM has the full path, often with the user's name
        let full_path = path.canonicalize()?;
        let name = full_path.file_name().unwrap_or_default().to_string_lossy();
        let name = format!("--source-name={name}");
        let sbom = match &self.sbom_file {
            Some(file) => Some(std::path::absolute(file)?),
            None => None,
        };
        let sbom_arg = sbom
            .as_ref()
            .map(|file| format!("cyclonedx-json={}", file.display()));
        let mut args = vec![path_str.as_str(), &name, "-o", "json"];
        if let Some(arg) = &sbom_arg {
            args.extend(["-o", arg]);
        }
        // Syft obeys .syft.yaml in the current folder
        let output = crate::scanner::run_in_empty_folder(&self.binary, &args, 180)
            .await
            .and_then(crate::scanner::stdout_on_success);
        if let (Err(_), Some(file)) = (&output, &sbom) {
            // Half of an SBOM looks like a whole one
            std::fs::remove_file(file).ok();
        }
        output
    }

    fn parse_output(&self, raw: &[u8]) -> Result<Vec<CanonicalFinding>, ScannerError> {
        #[derive(Deserialize)]
        struct SyftReport {
            #[serde(default)]
            artifacts: Vec<SyftArtifact>,
        }

        #[derive(Deserialize)]
        struct SyftArtifact {
            #[serde(default)]
            name: String,
            #[serde(default)]
            version: String,
            #[serde(default)]
            purl: Option<String>,
            #[serde(default)]
            locations: Vec<SyftLocation>,
            #[serde(rename = "type", default)]
            kind: String,
            #[serde(default)]
            licenses: Vec<SyftLicense>,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct SyftLicense {
            #[serde(default)]
            value: String,
            /// Empty when the value isn't in this form
            #[serde(default)]
            spdx_expression: String,
        }

        impl SyftLicense {
            fn text(&self) -> &str {
                if self.spdx_expression.is_empty() {
                    &self.value
                } else {
                    &self.spdx_expression
                }
            }
        }

        #[derive(Deserialize)]
        struct SyftLocation {
            #[serde(default)]
            path: String,
        }

        if is_empty_output(raw) {
            return Ok(vec![]);
        }

        let report: SyftReport =
            serde_json::from_slice(raw).map_err(|e| ScannerError::ParseFailed(e.to_string()))?;

        let mut canonical: Vec<_> = report
            .artifacts
            .iter()
            .enumerate()
            .map(|(i, a)| {
                let file = a
                    .locations
                    .first()
                    .map(|l| l.path.as_str())
                    .filter(|p| !p.is_empty())
                    .unwrap_or(".");

                CanonicalFinding {
                    id: generate_finding_id("AG-SY", i),
                    scanner: ScannerType::Syft,
                    scanner_version: None,
                    rule_id: format!("SBOM:{}", a.name),
                    severity: Severity::Info,
                    confidence: Confidence::Firm,
                    title: format!("Dependency discovered: {} {}", a.name, a.version),
                    description: format!(
                        "Syft cataloged package '{}' (type: {}) as part of SBOM inventory",
                        a.name, a.kind
                    ),
                    location: FindingLocation {
                        file: std::path::PathBuf::from(file),
                        line: None,
                        column: None,
                        commit: None,
                        author: None,
                        snippet: a.purl.clone(),
                    },
                    cwe: None,
                    cvss: None,
                    remediation: None,
                    fix_effort: None,
                    evidence: a.purl.clone(),
                    tags: vec!["sbom".to_string(), "dependency".to_string(), a.kind.clone()],
                    zt_pillars: vec![],
                    cross_refs: vec![],
                    grade: None,
                    risk_score: None,
                    reachable: None,
                }
            })
            .collect();

        if let Some(denied) = &self.denied_licenses {
            for (i, a) in report.artifacts.iter().enumerate() {
                let licenses = a.licenses.iter().map(SyftLicense::text);
                let Some(license) = licenses.filter_map(|text| denied.find(text)).next() else {
                    continue;
                };
                let mut finding = new_finding(
                    "AG-SY",
                    canonical.len(),
                    ScannerType::Syft,
                    &format!("LICENSE:{}", a.name),
                    Severity::Medium,
                    &canonical[i].location.file,
                );
                finding.title =
                    format!("Package {} {} has the license {license}", a.name, a.version);
                finding.description =
                    "This license is on the list of licenses that you don't want \
                                       (`licenses.denied`). It can put conditions on your own code"
                        .to_string();
                finding.remediation = Some(
                    "Use another package, or accept this one in `filters.accepted` with the reason"
                        .to_string(),
                );
                finding.tags = vec!["license".to_string(), a.kind.clone()];
                canonical.push(finding);
            }
            let packages = &report.artifacts;
            let unknown = packages
                .iter()
                .filter(|a| a.licenses.iter().all(|license| license.text().is_empty()))
                .count();
            if unknown > 0 {
                let mut finding = new_finding(
                    "AG-SY",
                    canonical.len(),
                    ScannerType::Syft,
                    "LICENSE-UNKNOWN",
                    Severity::Info,
                    Path::new("."),
                );
                finding.title = format!(
                    "The license of {unknown} of {} packages isn't known",
                    packages.len()
                );
                finding.description = "Many lock files don't say which license a package has, so \
                                       these packages were not checked. The SBOM file shows which \
                                       ones have no license"
                    .to_string();
                finding.tags = vec!["license".to_string()];
                canonical.push(finding);
            }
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
            "artifacts": [
                {
                    "name": "serde",
                    "version": "1.0.215",
                    "type": "rust-crate",
                    "purl": "pkg:cargo/serde@1.0.215",
                    "locations": [{"path": "Cargo.lock"}]
                },
                {
                    "name": "openssl",
                    "version": "3.0.2",
                    "type": "deb",
                    "purl": "pkg:deb/debian/openssl@3.0.2",
                    "locations": [{"path": "rootfs/var/lib/dpkg/status"}]
                }
            ]
        }"#;

        let scanner = Syft::new();
        let findings = scanner
            .parse_output(json.as_bytes())
            .expect("syft test: parse_output should succeed");

        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].scanner, ScannerType::Syft);
        assert_eq!(findings[0].severity, Severity::Info);
        assert_eq!(findings[0].rule_id, "SBOM:serde");
        assert!(findings[0].tags.contains(&"sbom".to_string()));
        assert!(findings[0].title.contains("Dependency discovered"));
        assert!(findings[0].location.file.ends_with("Cargo.lock"));
    }

    #[test]
    fn licenses_are_reported() {
        let json = br#"{"artifacts": [
            {"name": "a", "version": "1", "type": "npm", "locations": [{"path": "/package-lock.json"}],
             "licenses": [{"value": "x", "spdxExpression": "AGPL-3.0-only"}]},
            {"name": "b", "version": "1", "licenses": [{"value": "MIT"}, {"value": "GPLv3", "spdxExpression": ""}]},
            {"name": "c", "version": "1", "licenses": [{"value": "MIT"}]},
            {"name": "d", "version": "1", "licenses": []},
            {"name": "e", "version": "1"}
        ]}"#;
        let denied = crate::config::LicenseConfig::default().denied;
        let syft = Syft::new().denied_licenses(&denied).unwrap();
        let findings = syft.parse_output(json).unwrap();
        let licenses: Vec<_> = findings
            .iter()
            .filter(|f| !f.rule_id.starts_with("SBOM:"))
            .collect();
        let rules: Vec<_> = licenses.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(rules, ["LICENSE:a", "LICENSE:b", "LICENSE-UNKNOWN"]);
        assert_eq!(licenses[0].severity, Severity::Medium);
        assert!(licenses[0].title.contains("AGPL-3.0-only"));
        assert!(licenses[0].location.file.ends_with("package-lock.json"));
        assert_eq!(licenses[2].severity, Severity::Info);
        assert!(licenses[2].title.contains("2 of 5"));
        let ids: std::collections::HashSet<_> = findings.iter().map(|f| &f.id).collect();
        assert_eq!(ids.len(), findings.len());

        // An empty list turns the check off
        let off = Syft::new().denied_licenses(&[]).unwrap();
        assert_eq!(off.parse_output(json).unwrap().len(), 5);
        assert!(Syft::new().denied_licenses(&["[".to_string()]).is_err());
    }

    #[test]
    fn test_parse_output_empty() {
        let scanner = Syft::new();
        let findings = scanner
            .parse_output(br#"{"artifacts":[]}"#)
            .expect("syft test: parse_output empty should succeed");
        assert!(findings.is_empty());
    }
}
