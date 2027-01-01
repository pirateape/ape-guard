// Layer 14: known malicious packages, with OSV-Scanner
//
// Trivy (layer 3) reports packages with a vulnerability. This is about packages that
// attack whoever installs them. Trivy's database doesn't have all of those.
use super::{links_below, new_finding, Scanner, ScannerError, TempFolder};
use crate::find::{CanonicalFinding, Confidence, ScannerType, Severity};
use async_trait::async_trait;
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// The first run downloads the list of every package registry that is used,
/// which is more than 200 MB for npm
const TIMEOUT_SECS: u64 = 900;

/// The finding for a file that wasn't checked
const NOT_CHECKED: &str = "OSV-NOT-CHECKED";

/// What ApeGuard adds to the report of OSV-Scanner: the files that weren't checked
const NOT_CHECKED_KEY: &str = "apeguard_not_checked";

/// Files with exact versions, for finding links: OSV-Scanner doesn't follow those
const LOCK_FILES: &[&str] = &[
    "Cargo.lock",
    "Gemfile.lock",
    "Pipfile.lock",
    "bun.lock",
    "composer.lock",
    "go.mod",
    "npm-shrinkwrap.json",
    "package-lock.json",
    "packages.lock.json",
    "pdm.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "pubspec.lock",
    "requirements.txt",
    "uv.lock",
    "yarn.lock",
];

pub struct OsvScanner {
    binary: String,
}

impl OsvScanner {
    /// Use a custom binary path (`binaries.osv_scanner` in the config)
    pub fn with_binary(path: Option<String>) -> Self {
        OsvScanner {
            binary: path.unwrap_or_else(|| "osv-scanner".to_string()),
        }
    }
}

#[async_trait]
impl Scanner for OsvScanner {
    fn name(&self) -> &'static str {
        "osv-scanner"
    }

    fn scanner_type(&self) -> ScannerType {
        ScannerType::OsvScanner
    }

    fn install_hint(&self) -> &'static str {
        "Install: brew install osv-scanner  |  https://github.com/google/osv-scanner/releases"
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
        let output = String::from_utf8_lossy(&output);
        Ok(output.lines().next().unwrap_or_default().trim().to_string())
    }

    async fn scan_raw(&self, path: &Path) -> Result<Vec<u8>, ScannerError> {
        let target = path.canonicalize()?;
        // Otherwise an osv-scanner.toml in the scanned code decides what is ignored
        let folder = TempFolder::new()?;
        let config = folder.path().join("osv-scanner.toml");
        std::fs::write(&config, "")?;
        let (config, folder_to_scan) = (config.to_string_lossy(), target.to_string_lossy());
        let args = [
            "scan",
            "source",
            // Compare on this machine, so that no package name is sent anywhere.
            // Only the public lists are downloaded.
            "--offline",
            "--download-offline-databases",
            "--no-resolve",
            // Otherwise a .gitignore in the scanned code hides files
            "--no-ignore",
            "--allow-no-lockfiles",
            "--format=json",
            "--verbosity=error",
            "--config",
            &config,
            "--recursive",
            &folder_to_scan,
        ];
        let output = super::run_in_empty_folder(&self.binary, &args, TIMEOUT_SECS).await?;

        let stderr = String::from_utf8_lossy(&output.stderr);
        let mut not_checked = unreadable_files(&stderr, output.status.code(), &target)
            .ok_or_else(|| ScannerError::ExecutionFailed(stderr.trim().to_string()))?;
        not_checked.extend(links_below(&target, &|file| {
            file.file_name()
                .is_some_and(|name| LOCK_FILES.iter().any(|lock| name == *lock))
        })?);

        let unreadable = |e: serde_json::Error| ScannerError::ParseFailed(e.to_string());
        let mut report: serde_json::Value =
            serde_json::from_slice(&output.stdout).map_err(unreadable)?;
        // Relative to the scanned folder: the folders above it would confuse the
        // path filters
        let sources = report["results"]
            .as_array_mut()
            .into_iter()
            .flatten()
            .filter_map(|result| result.pointer_mut("/source/path"));
        for source in sources {
            if let Some(file) = source.as_str() {
                *source = below(Path::new(file), &target).into();
            }
        }
        let Some(fields) = report.as_object_mut() else {
            return Err(ScannerError::ParseFailed("not an object".to_string()));
        };
        let not_checked: Vec<String> = not_checked.iter().map(|f| below(f, &target)).collect();
        fields.insert(NOT_CHECKED_KEY.to_string(), not_checked.into());
        serde_json::to_vec(&report).map_err(unreadable)
    }

    fn parse_output(&self, raw: &[u8]) -> Result<Vec<CanonicalFinding>, ScannerError> {
        #[derive(Deserialize)]
        struct Report {
            results: Vec<FileResult>,
            #[serde(default, rename = "apeguard_not_checked")]
            not_checked: Vec<PathBuf>,
        }
        #[derive(Deserialize)]
        struct FileResult {
            source: Source,
            packages: Vec<PackageResult>,
        }
        #[derive(Deserialize)]
        struct Source {
            path: PathBuf,
        }
        #[derive(Deserialize)]
        struct PackageResult {
            package: Package,
            #[serde(default)]
            vulnerabilities: Vec<Advisory>,
        }
        #[derive(Deserialize)]
        struct Package {
            name: String,
            version: String,
            ecosystem: String,
        }
        #[derive(Deserialize)]
        struct Advisory {
            id: String,
        }

        let report: Report =
            serde_json::from_slice(raw).map_err(|e| ScannerError::ParseFailed(e.to_string()))?;
        let mut findings = Vec::new();
        for result in &report.results {
            for found in &result.packages {
                let Package {
                    name,
                    version,
                    ecosystem,
                } = &found.package;
                // Everything else in the list is a vulnerability, which is for Trivy
                let malicious = found
                    .vulnerabilities
                    .iter()
                    .filter(|a| a.id.starts_with("MAL-"));
                for advisory in malicious {
                    let mut finding = new_finding(
                        "AG-OSV",
                        findings.len(),
                        ScannerType::OsvScanner,
                        &advisory.id,
                        Severity::Critical,
                        &result.source.path,
                    );
                    finding.confidence = Confidence::Certain;
                    finding.title = format!("Malicious dependency: {name} {version} ({ecosystem})");
                    finding.description = format!(
                        "{name} {version} is on the public list of packages that hold malicious code: \
                         https://osv.dev/vulnerability/{}",
                        advisory.id
                    );
                    finding.remediation = Some(format!(
                        "Remove {name} {version} or go to a version that isn't listed. If it was ever \
                         installed, the code may have run: replace the passwords, keys and tokens that \
                         were on that computer or build server"
                    ));
                    finding.cwe = Some("CWE-506".to_string());
                    finding.location.snippet = Some(format!("{name} {version}"));
                    finding.tags = vec!["dependency".to_string(), name.clone()];
                    findings.push(finding);
                }
            }
        }
        for file in &report.not_checked {
            let mut finding = new_finding(
                "AG-OSV",
                findings.len(),
                ScannerType::OsvScanner,
                NOT_CHECKED,
                Severity::Low,
                file,
            );
            finding.title = "Package list not checked for malicious packages".to_string();
            finding.description =
                "This file can't be read, or it is a link, so its packages weren't checked"
                    .to_string();
            finding.remediation = Some("Repair the file, or scan the file it links to".to_string());
            finding.tags = vec!["dependency".to_string()];
            findings.push(finding);
        }
        Ok(findings)
    }
}

/// The files that OSV-Scanner couldn't read, or `None` if it failed for another
/// reason, such as a list of packages that couldn't be downloaded. It has the same
/// exit code for both, so the messages have to tell them apart.
fn unreadable_files(stderr: &str, code: Option<i32>, target: &Path) -> Option<Vec<PathBuf>> {
    const FOUND_NOTHING: i32 = 0;
    const FOUND_SOMETHING: i32 = 1;
    const SOME_ERROR: i32 = 127;

    let mut files = Vec::new();
    for line in stderr.lines().filter(|line| !line.trim().is_empty()) {
        let (_, message) = line
            .strip_prefix("Error running ")?
            .split_once(" extractor: ")?;
        // The path starts at the root, without the first slash
        let file = message.split(": could not extract").next()?;
        let file = Path::new("/").join(file);
        files.push(if file.starts_with(target) {
            file
        } else {
            target.to_path_buf()
        });
    }
    match code? {
        FOUND_NOTHING | FOUND_SOMETHING => Some(files),
        SOME_ERROR if !files.is_empty() => Some(files),
        _ => None,
    }
}

/// The path of a file below the scanned folder, or the name of the scanned file
fn below(file: &Path, target: &Path) -> String {
    let inside = match file.strip_prefix(target) {
        Ok(inside) if inside.as_os_str().is_empty() => {
            file.file_name().map_or(file, |name| Path::new(name))
        }
        Ok(inside) => inside,
        Err(_) => file,
    };
    inside.to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_malicious_packages_are_reported() {
        // Shortened output of OSV-Scanner 2.8.1
        let json = r#"{"results": [{
            "source": {"path": "web/package-lock.json", "type": "lockfile"},
            "packages": [
                {"package": {"name": "chalk", "version": "5.6.1", "ecosystem": "npm"},
                 "vulnerabilities": [{"id": "MAL-2025-46969", "summary": "Malicious code in chalk (npm)"}]},
                {"package": {"name": "lodash", "version": "4.17.0", "ecosystem": "npm"},
                 "vulnerabilities": [{"id": "GHSA-35jh-r3h4-6jhm"}]}
            ]
        }], "apeguard_not_checked": ["old/yarn.lock"]}"#;
        let findings = OsvScanner::with_binary(None)
            .parse_output(json.as_bytes())
            .unwrap();
        assert_eq!(findings.len(), 2);
        let first = &findings[0];
        assert_eq!(first.rule_id, "MAL-2025-46969");
        assert_eq!(first.scanner, ScannerType::OsvScanner);
        assert_eq!(first.severity, Severity::Critical);
        assert_eq!(first.location.file, Path::new("web/package-lock.json"));
        assert!(first.title.contains("chalk 5.6.1"));
        assert_eq!(findings[1].rule_id, NOT_CHECKED);
        assert_eq!(findings[1].location.file, Path::new("old/yarn.lock"));
    }

    #[test]
    fn output_that_is_not_a_report_is_an_error() {
        let scanner = OsvScanner::with_binary(None);
        assert!(scanner.parse_output(b"not json").is_err());
        assert!(scanner.parse_output(b"{}").is_err());
    }

    #[test]
    fn a_file_that_cannot_be_read_is_told_apart_from_a_failure() {
        let target = Path::new("/work/code");
        let broken = "Error running javascript/packagelockjson extractor: \
                      work/code/a/package-lock.json: could not extract: invalid character\n";
        let no_list = "Error running vulnmatch/osvlocal enricher: could not load db for npm\n";
        let file = vec![target.join("a/package-lock.json")];
        for code in [0, 1, 127] {
            assert_eq!(
                unreadable_files(broken, Some(code), target),
                Some(file.clone())
            );
        }
        assert_eq!(unreadable_files("", Some(0), target), Some(vec![]));
        assert_eq!(unreadable_files("", Some(127), target), None);
        assert_eq!(unreadable_files("", None, target), None);
        assert_eq!(unreadable_files(no_list, Some(127), target), None);
        let both = format!("{broken}{no_list}");
        assert_eq!(unreadable_files(&both, Some(127), target), None);
    }
}
