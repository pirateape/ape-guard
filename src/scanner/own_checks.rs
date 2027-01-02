// The user's own checks: text that must not be in some files
// Read only from files that the user names, never from the scanned folder. Every
// check has examples that are tried before the scan, so that a check that doesn't
// work is an error instead of a clean result. Findings never quote the text.
use crate::find::{CanonicalFinding, ScannerType, Severity};
use crate::scanner::{
    decode_findings, encode_findings, files_below, links_below, new_finding, Scanner, ScannerError,
};
use anyhow::Context;
use async_trait::async_trait;
use glob::{MatchOptions, Pattern};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub const NAME: &str = "own-checks";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChecksFile {
    checks: Vec<CheckEntry>,
}

/// A check as it is in the file. An unknown field is an error, because a typo
/// would change what the check does.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckEntry {
    id: String,
    title: String,
    severity: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    fix: Option<String>,
    /// Without a `/` a name in any folder, else a path below the scanned folder
    #[serde(default)]
    files: Vec<String>,
    pattern: String,
    examples: Vec<Example>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Example {
    text: String,
    /// The lines that the check has to report
    lines: Vec<u32>,
}

#[derive(Debug)]
struct Check {
    id: String,
    title: String,
    severity: Severity,
    description: String,
    fix: Option<String>,
    files: Vec<Pattern>,
    pattern: Regex,
}

/// The checks of all files that the user named
#[derive(Debug)]
pub struct OwnChecks {
    checks: Vec<Check>,
    digest: String,
}

impl OwnChecks {
    /// Reads the files and tries all examples
    pub fn read(files: &[PathBuf]) -> anyhow::Result<Self> {
        let mut checks: Vec<Check> = Vec::new();
        let mut digest = Sha256::new();
        for file in files {
            let mut read = || -> anyhow::Result<Vec<Check>> {
                let content = std::fs::read_to_string(file)?;
                digest.update(content.len().to_le_bytes());
                digest.update(&content);
                let content: ChecksFile = serde_yaml_ng::from_str(&content)?;
                anyhow::ensure!(!content.checks.is_empty(), "there are no checks in it");
                content.checks.into_iter().map(Check::new).collect()
            };
            // In one text, because only that reaches the user in all places
            checks.extend(
                read().map_err(|e| anyhow::anyhow!("can't use the checks in {file:?}: {e:#}"))?,
            );
        }
        let mut ids = BTreeSet::new();
        for check in &checks {
            anyhow::ensure!(
                ids.insert(&check.id),
                "the check '{}' is there twice",
                check.id
            );
        }
        let digest = digest
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Ok(Self { checks, digest })
    }

    /// Changes with every change in the files
    pub fn digest(&self) -> &str {
        &self.digest
    }

    fn find(&self, root: &Path) -> Result<Vec<CanonicalFinding>, ScannerError> {
        let mut findings = Vec::new();
        let scanner = || ScannerType::Custom(NAME.to_string());
        let is_wanted = |file: &Path| self.checks.iter().any(|check| check.is_for(file, root));
        for file in files_below(root, &is_wanted)? {
            let content = std::fs::read(&file)?;
            let content = String::from_utf8_lossy(&content);
            for check in self.checks.iter().filter(|check| check.is_for(&file, root)) {
                for line in check.lines(&content) {
                    let mut finding = new_finding(
                        "AG-OWN",
                        findings.len(),
                        scanner(),
                        &format!("OWN:{}", check.id),
                        check.severity,
                        &file,
                    );
                    finding.title = check.title.clone();
                    finding.description = check.description.clone();
                    finding.remediation = check.fix.clone();
                    finding.location.line = Some(line);
                    finding.tags = vec![NAME.to_string()];
                    findings.push(finding);
                }
            }
        }
        for link in links_below(root, &is_wanted)? {
            let mut finding = new_finding(
                "AG-OWN",
                findings.len(),
                scanner(),
                "OWN-NOT-CHECKED",
                Severity::Low,
                &link,
            );
            finding.title = "A link was not checked with your own checks".to_string();
            finding.description = "ApeGuard doesn't follow links in the scanned folder".to_string();
            finding.tags = vec![NAME.to_string()];
            findings.push(finding);
        }
        Ok(findings)
    }
}

impl Check {
    fn new(entry: CheckEntry) -> anyhow::Result<Self> {
        let id = entry.id.clone();
        Self::build(entry).with_context(|| format!("check '{id}'"))
    }

    fn build(entry: CheckEntry) -> anyhow::Result<Self> {
        let is_plain = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
        anyhow::ensure!(
            !entry.id.is_empty() && entry.id.chars().all(is_plain),
            "an id has only letters, digits, and the characters - _ ."
        );
        let severity = match entry.severity.to_lowercase().as_str() {
            "info" => Severity::Info,
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            other => anyhow::bail!("'{other}' is not a severity"),
        };
        let files: Result<_, _> = entry.files.iter().map(|f| Pattern::new(f)).collect();
        let check = Self {
            id: entry.id,
            title: entry.title,
            severity,
            description: entry.description,
            fix: entry.fix,
            files: files.context("`files` can't be read")?,
            pattern: RegexBuilder::new(&entry.pattern).multi_line(true).build()?,
        };
        anyhow::ensure!(
            !check.pattern.is_match(""),
            "the pattern also matches nothing, so it would match everywhere"
        );
        anyhow::ensure!(
            entry
                .examples
                .iter()
                .any(|example| !example.lines.is_empty()),
            "it needs an example in which it finds something"
        );
        for (i, example) in entry.examples.iter().enumerate() {
            let expected: BTreeSet<_> = example.lines.iter().copied().collect();
            let found = check.lines(&example.text);
            anyhow::ensure!(
                found == expected,
                "example {} should be found in lines {expected:?}, but is found in {found:?}",
                i + 1
            );
        }
        Ok(check)
    }

    fn is_for(&self, file: &Path, root: &Path) -> bool {
        let options = MatchOptions {
            case_sensitive: false,
            require_literal_separator: true,
            require_literal_leading_dot: false,
        };
        let below = file.strip_prefix(root).unwrap_or(file);
        let name = file.file_name().map(Path::new).unwrap_or(file);
        self.files.is_empty()
            || self.files.iter().any(|pattern| {
                let part = if pattern.as_str().contains('/') {
                    below
                } else {
                    name
                };
                pattern.matches_path_with(part, options)
            })
    }

    /// The lines where a match starts
    fn lines(&self, text: &str) -> BTreeSet<u32> {
        let mut line = 1;
        let mut counted = 0;
        let starts = self.pattern.find_iter(text).map(|found| found.start());
        starts
            .filter_map(|start| {
                line += text[counted..start].matches('\n').count();
                counted = start;
                u32::try_from(line).ok()
            })
            .collect()
    }
}

#[async_trait]
impl Scanner for OwnChecks {
    fn name(&self) -> &'static str {
        NAME
    }

    fn scanner_type(&self) -> ScannerType {
        ScannerType::Custom(NAME.to_string())
    }

    async fn check_installed(&self) -> Result<bool, ScannerError> {
        Ok(true)
    }

    async fn version(&self) -> Result<String, ScannerError> {
        Ok(env!("CARGO_PKG_VERSION").to_string())
    }

    async fn scan_raw(&self, path: &Path) -> Result<Vec<u8>, ScannerError> {
        encode_findings(&self.find(path)?)
    }

    fn parse_output(&self, raw: &[u8]) -> Result<Vec<CanonicalFinding>, ScannerError> {
        decode_findings(raw)
    }

    fn install_hint(&self) -> &'static str {
        "Your own checks are built in to ApeGuard"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHECK: &str = r#"
checks:
  - id: no-http
    title: Address without encryption
    severity: high
    files: ["*.conf", "deploy/**/*.yml"]
    pattern: 'http://[a-z]+'
    examples:
      - {text: "a\nx http://b http://c\n", lines: [2]}
      - {text: "https://b", lines: []}
"#;

    fn read(content: &str) -> anyhow::Result<OwnChecks> {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("checks.yaml");
        std::fs::write(&file, content).unwrap();
        OwnChecks::read(&[file])
    }

    #[test]
    fn matches_are_reported_in_the_right_files() {
        let dir = tempfile::tempdir().unwrap();
        for file in [
            "a.conf",
            "deep/er/b.CONF",
            "deploy/a/c.yml",
            "deploy/d.yml",
            "c.yml",
            "a.txt",
        ] {
            let file = dir.path().join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, "\nhttp://made-up-key\nhttp://two\n").unwrap();
        }
        let findings = read(CHECK).unwrap().find(dir.path()).unwrap();
        let mut found: Vec<_> = findings
            .iter()
            .map(|f| {
                let file = f.location.file.strip_prefix(dir.path()).unwrap();
                let file = file.to_str().unwrap().replace('\\', "/");
                (file, f.location.line.unwrap())
            })
            .collect();
        found.sort();
        let files = ["a.conf", "deep/er/b.CONF", "deploy/a/c.yml", "deploy/d.yml"];
        let expected: Vec<_> = files
            .iter()
            .flat_map(|file| [2, 3].map(|line| (file.to_string(), line)))
            .collect();
        assert_eq!(found, expected);
        assert_eq!(findings[0].rule_id, "OWN:no-http");
        assert_eq!(findings[0].severity, Severity::High);
        assert!(!serde_json::to_string(&findings)
            .unwrap()
            .contains("made-up-key"));
    }

    #[test]
    fn a_file_that_is_scanned_itself_is_checked() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.conf");
        std::fs::write(&file, "http://a").unwrap();
        assert_eq!(read(CHECK).unwrap().find(&file).unwrap().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_reported_as_not_checked() {
        let dir = tempfile::tempdir().unwrap();
        for link in ["a.conf", "b.txt"] {
            std::os::unix::fs::symlink("nowhere", dir.path().join(link)).unwrap();
        }
        let findings = read(CHECK).unwrap().find(dir.path()).unwrap();
        let rules: Vec<_> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(rules, ["OWN-NOT-CHECKED"]);
    }

    #[test]
    fn checks_that_do_not_work_are_an_error() {
        let wrong = |from: &str, to: &str| {
            assert!(CHECK.contains(from));
            read(&CHECK.replace(from, to)).unwrap_err().to_string()
        };
        assert!(wrong("lines: [2]", "lines: [1]").contains("no-http"));
        assert!(wrong("lines: []", "lines: [1]").contains("example 2"));
        // It would never show that the check finds something
        assert!(wrong("lines: [2]}", "lines: []}").contains("example"));
        for (from, to) in [
            ("http://[a-z]+", "http://[a-z"),
            ("high", "hihg"),
            ("no-http", "no http"),
            ("files:", "file:"),
            ("*.conf", "***"),
            ("'http://[a-z]+'", "'x*'"),
        ] {
            wrong(from, to);
        }
        let twice = format!("{CHECK}{}", CHECK.replace("\nchecks:\n", ""));
        assert!(read(&twice).unwrap_err().to_string().contains("twice"));
        assert!(read("checks: []").is_err());
        assert!(OwnChecks::read(&[PathBuf::from("nowhere.yaml")]).is_err());
    }
}
