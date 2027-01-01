// Layer 13: zizmor, for GitHub Actions workflows
use super::{new_finding, run_in_empty_folder, Scanner, ScannerError};
use crate::find::{CanonicalFinding, Confidence, ScannerType, Severity};
use async_trait::async_trait;
use serde::Deserialize;
use std::path::Path;

const TIMEOUT_SECS: u64 = 120;

/// Exit code for a folder without workflows or other files that zizmor knows
const NOTHING_TO_CHECK: i32 = 3;

/// The finding for files that were left out because zizmor can't read them
const UNREADABLE: &str = "ZIZMOR-UNREADABLE";

pub struct Zizmor {
    binary: String,
    /// Also report what a comment in a workflow excludes
    strict: bool,
}

impl Zizmor {
    /// Use a custom binary path (`binaries.zizmor` in the config)
    pub fn with_binary(path: Option<String>) -> Self {
        Zizmor {
            binary: path.unwrap_or_else(|| "zizmor".to_string()),
            strict: false,
        }
    }

    /// Also report what a comment in a workflow excludes
    pub fn strict(mut self, strict: bool) -> Self {
        self.strict = strict;
        self
    }

    /// Run zizmor without network access. `all_or_nothing` makes a file that
    /// can't be read an error. Without it, zizmor only warns about the file.
    async fn run(
        &self,
        target: &Path,
        all_or_nothing: bool,
    ) -> Result<std::process::Output, ScannerError> {
        let target = target.to_string_lossy();
        let mut args = vec![
            "--offline",
            "--no-progress",
            "--format=json-v1",
            // Otherwise a .gitignore in the scanned code hides files
            "--collect=all",
        ];
        // The user's own settings apply, but not those of the scanned code
        if std::env::var_os("ZIZMOR_CONFIG").is_none_or(|value| value.is_empty()) {
            args.push("--no-config");
        }
        if self.strict {
            args.push("--no-ignores");
        }
        if all_or_nothing {
            args.push("--strict-collection");
        }
        args.push(&target);
        run_in_empty_folder(&self.binary, &args, TIMEOUT_SECS).await
    }
}

#[async_trait]
impl Scanner for Zizmor {
    fn name(&self) -> &'static str {
        "zizmor"
    }

    fn scanner_type(&self) -> ScannerType {
        ScannerType::Zizmor
    }

    fn install_hint(&self) -> &'static str {
        "Install: brew install zizmor  |  pipx install zizmor  |  https://docs.zizmor.sh"
    }

    async fn check_installed(&self) -> Result<bool, ScannerError> {
        if !crate::scanner::binary_exists(&self.binary) {
            return Err(ScannerError::NotFound(self.binary.clone()));
        }
        Ok(true)
    }

    async fn version(&self) -> Result<String, ScannerError> {
        let output =
            crate::scanner::run_command_with_timeout(&self.binary, &["--version"], 30).await?;
        Ok(String::from_utf8_lossy(&output).trim().to_string())
    }

    async fn scan_raw(&self, path: &Path) -> Result<Vec<u8>, ScannerError> {
        let target = path.canonicalize()?;
        let is_yaml = |file: &Path| {
            file.extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"))
        };
        // zizmor fails on a single file of another kind
        if target.is_file() && !is_yaml(&target) {
            return Ok(b"[]".to_vec());
        }

        let mut output = self.run(&target, true).await?;
        if output.status.code() == Some(NOTHING_TO_CHECK) {
            return Ok(b"[]".to_vec());
        }
        let all_read = has_report(&output);
        if !all_read {
            // Check the files that can be read, and report that some can't
            output = self.run(&target, false).await?;
        }
        if !has_report(&output) {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(ScannerError::ExecutionFailed(stderr.trim().to_string()));
        }

        let unreadable = |e: serde_json::Error| ScannerError::ParseFailed(e.to_string());
        let mut report: Vec<serde_json::Value> =
            serde_json::from_slice(&output.stdout).map_err(unreadable)?;
        // Relative to the scanned folder: the folders above it would confuse the
        // path filters
        let name = target.file_name().map(Path::new);
        let files = report
            .iter_mut()
            .filter_map(|finding| finding["locations"].as_array_mut())
            .flatten()
            .filter_map(|l| l.pointer_mut("/symbolic/key/Local/verbatim_path"));
        for file in files {
            let inside = file
                .as_str()
                .and_then(|f| Path::new(f).strip_prefix(&target).ok())
                .map(|f| match name {
                    Some(name) if f.as_os_str().is_empty() => name,
                    _ => f,
                })
                .map(|f| f.to_string_lossy().into_owned());
            if let Some(inside) = inside {
                *file = inside.into();
            }
        }
        if !all_read {
            report.push(serde_json::json!({
                "ident": UNREADABLE,
                "desc": "some files could not be read, so they weren't checked",
                "url": "Run zizmor on the folder to see which files",
                "determinations": {"confidence": "High", "severity": "Low"},
            }));
        }
        serde_json::to_vec(&report).map_err(unreadable)
    }

    fn parse_output(&self, raw: &[u8]) -> Result<Vec<CanonicalFinding>, ScannerError> {
        // The text of the workflow (`feature`) is left out on purpose
        #[derive(Deserialize)]
        struct Finding {
            ident: String,
            desc: String,
            url: String,
            determinations: Determinations,
            #[serde(default)]
            locations: Vec<Location>,
        }
        #[derive(Deserialize)]
        struct Determinations {
            confidence: String,
            severity: String,
        }
        #[derive(Deserialize)]
        struct Location {
            symbolic: Symbolic,
            concrete: Concrete,
        }
        #[derive(Deserialize)]
        struct Symbolic {
            key: serde_json::Value,
            kind: String,
        }
        #[derive(Deserialize)]
        struct Concrete {
            location: Span,
        }
        #[derive(Deserialize)]
        struct Span {
            start_point: Point,
        }
        /// Counted from 0
        #[derive(Deserialize)]
        struct Point {
            row: u32,
            column: u32,
        }

        let report: Vec<Finding> =
            serde_json::from_slice(raw).map_err(|e| ScannerError::ParseFailed(e.to_string()))?;
        let findings = report.into_iter().enumerate().map(|(i, f)| {
            let severity = match f.determinations.severity.as_str() {
                "High" => Severity::High,
                "Medium" => Severity::Medium,
                "Informational" => Severity::Info,
                _ => Severity::Low,
            };
            let location = f
                .locations
                .iter()
                .find(|l| l.symbolic.kind == "Primary")
                .or(f.locations.first());
            let file = location
                .and_then(|l| l.symbolic.key.pointer("/Local/verbatim_path")?.as_str())
                .unwrap_or(".");
            let start = location.map(|l| &l.concrete.location.start_point);

            let mut finding = new_finding(
                "AG-ZZ",
                i,
                ScannerType::Zizmor,
                &f.ident,
                severity,
                Path::new(file),
            );
            finding.confidence = match f.determinations.confidence.as_str() {
                "High" => Confidence::Certain,
                "Medium" => Confidence::Firm,
                _ => Confidence::Tentative,
            };
            finding.title = format!("GitHub Actions: {}", f.desc);
            finding.description = f.desc;
            finding.remediation = Some(f.url);
            finding.location.line = start.map(|p| p.row.saturating_add(1));
            finding.location.column = start.map(|p| p.column.saturating_add(1));
            finding.tags = vec!["github-actions".to_string(), "ci".to_string()];
            finding
        });
        Ok(findings.collect())
    }
}

/// Whether zizmor finished: 0 means no findings, and 10 to 14 are the levels of
/// the worst one
fn has_report(output: &std::process::Output) -> bool {
    matches!(output.status.code(), Some(0 | 10..=14))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::find::{Confidence, Severity};

    #[test]
    fn findings_have_the_main_location_and_quote_nothing() {
        // Shortened output of zizmor 1.34.0
        let json = r##"[{
            "ident": "template-injection",
            "desc": "code injection via template expansion",
            "url": "https://docs.zizmor.sh/audits/#template-injection",
            "determinations": {"confidence": "Low", "severity": "High", "persona": "Regular"},
            "locations": [
                {"symbolic": {"key": {"Local": {"verbatim_path": ".github/workflows/a.yml"}},
                    "annotation": "this step", "kind": "Hidden"},
                 "concrete": {"location": {"start_point": {"row": 5, "column": 8}},
                    "feature": "run: echo made-up-secret"}},
                {"symbolic": {"key": {"Local": {"verbatim_path": ".github/workflows/a.yml"}},
                    "annotation": "may expand", "kind": "Primary"},
                 "concrete": {"location": {"start_point": {"row": 6, "column": 23}},
                    "feature": "echo made-up-secret"}}
            ],
            "ignored": false
        }, {
            "ident": "other",
            "desc": "d",
            "url": "u",
            "determinations": {"confidence": "High", "severity": "Informational"},
            "locations": []
        }]"##;
        let findings = Zizmor::with_binary(None)
            .parse_output(json.as_bytes())
            .unwrap();
        assert_eq!(findings.len(), 2);
        let first = &findings[0];
        assert_eq!(first.rule_id, "template-injection");
        assert_eq!(first.scanner, ScannerType::Zizmor);
        assert_eq!(first.severity, Severity::High);
        assert_eq!(first.confidence, Confidence::Tentative);
        assert_eq!(first.location.file, Path::new(".github/workflows/a.yml"));
        assert_eq!(first.location.line, Some(7));
        assert_eq!(first.location.column, Some(24));
        assert!(first
            .remediation
            .as_deref()
            .unwrap()
            .contains("#template-injection"));
        assert_eq!(findings[1].severity, Severity::Info);
        assert!(!serde_json::to_string(&findings)
            .unwrap()
            .contains("made-up-secret"));
    }

    #[test]
    fn output_that_is_not_json_is_an_error() {
        assert!(Zizmor::with_binary(None).parse_output(b"not json").is_err());
    }
}
