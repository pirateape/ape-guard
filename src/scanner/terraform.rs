// Layer 10: Terraform IaC Scanner
// Runs Checkov on the Terraform files of the scanned folder
use super::{checkov::Checkov, Scanner, ScannerError};
use crate::find::{CanonicalFinding, ScannerType};
use crate::scanner::generate_finding_id;
use async_trait::async_trait;
use std::path::Path;

pub struct TerraformScanner {
    checkov: Checkov,
}

impl TerraformScanner {
    /// Use a custom Checkov path (`binaries.checkov` in the config)
    pub fn with_binary(path: Option<String>) -> Self {
        Self {
            checkov: Checkov::with_binary(path),
        }
    }
}

#[async_trait]
impl Scanner for TerraformScanner {
    fn name(&self) -> &'static str {
        "terraform-audit"
    }

    fn scanner_type(&self) -> ScannerType {
        ScannerType::TerraformIaC
    }

    async fn check_installed(&self) -> Result<bool, ScannerError> {
        self.checkov.check_installed().await
    }

    async fn version(&self) -> Result<String, ScannerError> {
        self.checkov.version().await
    }

    async fn scan_raw(&self, path: &Path) -> Result<Vec<u8>, ScannerError> {
        self.checkov.run(path, &["--framework", "terraform"]).await
    }

    fn parse_output(&self, raw: &[u8]) -> Result<Vec<CanonicalFinding>, ScannerError> {
        let mut findings = self.checkov.parse_output(raw)?;
        for (i, finding) in findings.iter_mut().enumerate() {
            finding.id = generate_finding_id("AG-TF", i);
            finding.scanner = ScannerType::TerraformIaC;
        }
        Ok(findings)
    }

    fn install_hint(&self) -> &'static str {
        self.checkov.install_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn findings_are_marked_as_terraform() {
        let raw = br#"{"results":{"failed_checks":[{"check_id":"CKV_AWS_24"}]}}"#;
        let findings = TerraformScanner::with_binary(None)
            .parse_output(raw)
            .unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].scanner, ScannerType::TerraformIaC);
        assert!(findings[0].id.starts_with("AG-TF-"));
    }
}
