// ApeGuard Baseline
// Tells new findings apart from those in an earlier JSON report, for --fail-on

use crate::find::{CanonicalFinding, Severity};
use anyhow::Context;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// The parts of `apeguard-report.json` that are needed here
#[derive(Deserialize)]
struct Report {
    summary: Summary,
    findings: Vec<Known>,
}

#[derive(Deserialize)]
struct Summary {
    target: PathBuf,
}

#[derive(Deserialize)]
struct Known {
    rule_id: String,
    file: PathBuf,
    severity: Severity,
}

/// What stays the same when other code is added above a finding: not the line.
/// A finding that became more severe isn't the same.
type Key = (String, PathBuf, u8);

/// How often each finding was in an earlier report
#[derive(Debug, Default)]
pub struct Baseline {
    known: HashMap<Key, usize>,
}

impl Baseline {
    pub fn read(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("can't read the baseline '{}'", path.display()))?;
        let report: Report = serde_json::from_str(&text).with_context(|| {
            format!(
                "the baseline '{}' isn't a JSON report of ApeGuard",
                path.display()
            )
        })?;
        let mut known = HashMap::new();
        for f in report.findings {
            let file = below(&f.file, &report.summary.target);
            *known
                .entry((f.rule_id, file, f.severity as u8))
                .or_default() += 1;
        }
        Ok(Self { known })
    }

    /// The findings that the earlier report doesn't have. With two of a kind in a
    /// file and one in the report, one is new.
    pub fn new_findings<'a>(
        &self,
        findings: Vec<&'a CanonicalFinding>,
        target: &Path,
    ) -> Vec<&'a CanonicalFinding> {
        let mut left = self.known.clone();
        findings
            .into_iter()
            .filter(|f| {
                let file = below(&f.location.file, target);
                let key = (f.rule_id.clone(), file, f.severity as u8);
                match left.get_mut(&key) {
                    Some(count) if *count > 0 => {
                        *count -= 1;
                        false
                    }
                    _ => true,
                }
            })
            .collect()
    }
}

/// The path below the scanned folder, which can be somewhere else in each scan
fn below(file: &Path, target: &Path) -> PathBuf {
    let below = file
        .strip_prefix(target)
        .ok()
        .or_else(|| file.strip_prefix(target.canonicalize().ok()?).ok())
        .unwrap_or(file);
    below.strip_prefix(".").unwrap_or(below).to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn finding(file: &str, line: u32, severity: &str) -> CanonicalFinding {
        serde_json::from_value(json!({
            "id": format!("{file}:{line}"), "scanner": "Semgrep", "rule_id": "r",
            "severity": severity, "confidence": "Firm", "title": "t", "description": "d",
            "location": {"file": file, "line": line}, "tags": [], "zt_pillars": [],
            "cross_refs": [],
        }))
        .expect("finding")
    }

    fn baseline(target: &str, files: &[&str]) -> Baseline {
        let findings: Vec<_> = files
            .iter()
            .map(|f| json!({"rule_id": "r", "file": f, "severity": "High"}))
            .collect();
        let dir = tempfile::tempdir().expect("folder");
        let path = dir.path().join("report.json");
        let report = json!({"summary": {"target": target}, "findings": findings});
        std::fs::write(&path, report.to_string()).expect("report");
        Baseline::read(&path).expect("baseline")
    }

    fn new(baseline: &Baseline, target: &str, findings: &[CanonicalFinding]) -> Vec<String> {
        baseline
            .new_findings(findings.iter().collect(), Path::new(target))
            .iter()
            .map(|f| f.id.clone())
            .collect()
    }

    #[test]
    fn a_second_finding_of_a_kind_is_new() {
        let known = baseline(".", &["a.py"]);
        let found = [finding("a.py", 1, "High"), finding("a.py", 9, "High")];
        assert_eq!(new(&known, ".", &found[1..]).len(), 0);
        assert_eq!(new(&known, ".", &found).len(), 1);
    }

    #[test]
    fn a_finding_that_became_more_severe_is_new() {
        let known = baseline(".", &["a.py"]);
        assert_eq!(new(&known, ".", &[finding("a.py", 1, "Critical")]).len(), 1);
    }

    #[test]
    fn the_scanned_folder_can_be_somewhere_else() {
        let known = baseline("/home/me/code", &["/home/me/code/a.py"]);
        assert!(new(&known, "/ci/code", &[finding("/ci/code/a.py", 1, "High")]).is_empty());
        assert!(new(&known, ".", &[finding("./a.py", 1, "High")]).is_empty());
        assert_eq!(new(&known, ".", &[finding("b/a.py", 1, "High")]).len(), 1);
    }
}
