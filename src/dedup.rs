// ApeGuard Deduplication Module
// Removes duplicate findings across scanners.
// A finding is a duplicate if it has the same file, line, rule_id, commit, package
// and installed version. Less is not enough: a lock file has many packages with the
// same CVE, and two commits can each have added another secret at the same line.
use crate::find::CanonicalFinding;
use std::collections::HashSet;
use std::path::PathBuf;

/// Remove findings that were reported more than once. The first one is kept.
pub fn deduplicate(findings: Vec<CanonicalFinding>) -> Vec<CanonicalFinding> {
    let mut seen = HashSet::new();
    findings
        .into_iter()
        .filter(|finding| seen.insert(identity(finding)))
        .collect()
}

/// Everything that has to be equal for two findings to be the same one
#[derive(PartialEq, Eq, Hash)]
struct Identity {
    file: PathBuf,
    line: Option<u32>,
    rule_id: String,
    commit: Option<String>,
    package: Vec<String>,
    /// "name version", as one lock file can hold several versions of a package
    version: Option<String>,
}

fn identity(finding: &CanonicalFinding) -> Identity {
    let (commit, package) = finding.subject();
    let version = match package {
        [] => None,
        // Trivy's snippet is "name version → fixed version"
        _ => finding.location.snippet.as_deref(),
    };
    Identity {
        file: finding.location.file.clone(),
        line: finding.location.line,
        rule_id: finding.rule_id.clone(),
        commit: commit.map(String::from),
        package: package.to_vec(),
        version: version.map(String::from),
    }
}

/// Cross-reference findings across scanners.
/// Links findings from different scanners that reference the same file/line.
/// Each finding gets cross-references to ALL OTHER findings at the same location.
pub fn cross_reference(findings: &mut [CanonicalFinding]) {
    use std::collections::HashMap;

    let mut location_map: HashMap<(String, Option<u32>), Vec<usize>> = HashMap::new();

    // Group findings by (file, line) — intentionally without rule_id so
    // different rules at the same location still cross-reference each other
    for (i, finding) in findings.iter().enumerate() {
        let key = (
            finding.location.file.to_string_lossy().to_string(),
            finding.location.line,
        );
        location_map.entry(key).or_default().push(i);
    }

    // Cross-reference groups: each finding links to all others at same location
    for indices in location_map.values() {
        if indices.len() < 2 {
            continue;
        }

        for &i in indices {
            for &j in indices {
                if i != j {
                    // Avoid duplicate refs (same scanner + rule combination)
                    let already = findings[i].cross_refs.iter().any(|r| {
                        r.scanner == findings[j].scanner && r.rule_id == findings[j].rule_id
                    });
                    if !already {
                        findings[i].cross_refs.push(crate::find::CrossReference {
                            scanner: findings[j].scanner.clone(),
                            rule_id: findings[j].rule_id.clone(),
                        });
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::find::*;

    fn make_finding(
        id: &str,
        file: &str,
        line: Option<u32>,
        scanner: ScannerType,
    ) -> CanonicalFinding {
        CanonicalFinding {
            id: id.into(),
            scanner,
            scanner_version: None,
            rule_id: "test-rule".into(),
            severity: Severity::High,
            confidence: Confidence::Firm,
            title: "Test".into(),
            description: "Test finding".into(),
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
            remediation: None,
            fix_effort: None,
            evidence: None,
            tags: vec![],
            zt_pillars: vec![],
            cross_refs: vec![],
            grade: None,
            risk_score: None,
            reachable: None,
        }
    }

    fn vulnerability(scanner: ScannerType, tags: &[&str], version: &str) -> CanonicalFinding {
        let mut finding = make_finding(version, "package-lock.json", None, scanner);
        finding.rule_id = "CVE-2021-23337".into();
        finding.tags = tags.iter().map(|t| t.to_string()).collect();
        finding.location.snippet = Some(format!("{version} → 4.17.21"));
        finding
    }

    #[test]
    fn one_cve_in_several_packages_is_several_findings() {
        let vuln = |name: &str, version: &str| {
            vulnerability(ScannerType::TrivyVuln, &["dependency", name], version)
        };
        let findings = vec![
            vuln("lodash", "lodash 4.17.15"),
            vuln("lodash-es", "lodash-es 4.17.15"),
            vuln("lodash", "lodash 4.17.4"), // another version in the same lock file
            vuln("lodash", "lodash 4.17.15"), // reported twice
        ];
        let ids: Vec<_> = deduplicate(findings).into_iter().map(|f| f.id).collect();
        assert_eq!(
            ids,
            ["lodash 4.17.15", "lodash-es 4.17.15", "lodash 4.17.4"]
        );
    }

    #[test]
    fn one_cve_in_several_images_is_several_findings() {
        let vuln = |image: &str| {
            let tags = ["container", image, "zlib1g"];
            vulnerability(ScannerType::TrivyContainer, &tags, "zlib1g 1.2")
        };
        let findings = vec![vuln("app:1"), vuln("app:2"), vuln("app:1")];
        assert_eq!(deduplicate(findings).len(), 2);
    }

    #[test]
    fn secrets_from_different_commits_are_different_findings() {
        let secret = |commit: Option<&str>| {
            let mut finding = make_finding("a", "config.py", Some(3), ScannerType::Gitleaks);
            finding.location.commit = commit.map(String::from);
            finding
        };
        let findings = vec![secret(Some("c1")), secret(Some("c2")), secret(Some("c1"))];
        assert_eq!(deduplicate(findings).len(), 2);
        // Without git history, Gitleaks gives an empty commit
        assert_eq!(deduplicate(vec![secret(None), secret(Some(""))]).len(), 1);
    }

    #[test]
    fn test_dedup_removes_duplicates() {
        let findings = vec![
            make_finding("a", "file.py", Some(10), ScannerType::Gitleaks),
            make_finding("b", "file.py", Some(10), ScannerType::Semgrep), // same location
            make_finding("c", "file.py", Some(20), ScannerType::TrivyVuln),
        ];

        let deduped = deduplicate(findings);
        // First finding at (file.py, 10) is kept, second is removed
        assert_eq!(deduped.len(), 2);
        assert_eq!(deduped[0].id, "a");
        assert_eq!(deduped[1].id, "c");
    }

    #[test]
    fn test_dedup_different_files() {
        let findings = vec![
            make_finding("a", "file1.py", Some(10), ScannerType::Gitleaks),
            make_finding("b", "file2.py", Some(10), ScannerType::Semgrep),
        ];

        let deduped = deduplicate(findings);
        assert_eq!(deduped.len(), 2);
    }

    #[test]
    fn test_dedup_same_file_different_lines() {
        let findings = vec![
            make_finding("a", "file.py", Some(10), ScannerType::Gitleaks),
            make_finding("b", "file.py", Some(20), ScannerType::Semgrep),
        ];

        let deduped = deduplicate(findings);
        assert_eq!(deduped.len(), 2);
    }

    #[test]
    fn test_dedup_no_line_number_same_rule_deduped() {
        // Same file + same rule with no line info = same finding (e.g. the same
        // CVE reported twice for the same lockfile target) → deduplicated.
        let findings = vec![
            make_finding("a", "file.py", None, ScannerType::Gitleaks),
            make_finding("b", "file.py", None, ScannerType::Semgrep),
        ];

        let deduped = deduplicate(findings);
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].id, "a");
    }

    #[test]
    fn test_dedup_no_line_number_different_rules_kept() {
        // Same file, no line, but DIFFERENT rules = genuinely different findings
        let mut f1 = make_finding("a", "file.py", None, ScannerType::Gitleaks);
        f1.rule_id = "rule-1".to_string();
        let mut f2 = make_finding("b", "file.py", None, ScannerType::Semgrep);
        f2.rule_id = "rule-2".to_string();

        let deduped = deduplicate(vec![f1, f2]);
        assert_eq!(deduped.len(), 2);
    }

    #[test]
    fn test_empty_findings() {
        let findings: Vec<CanonicalFinding> = vec![];
        let deduped = deduplicate(findings);
        assert!(deduped.is_empty());
    }

    #[test]
    fn test_cross_reference_links_related() {
        let mut findings = vec![
            make_finding("a", "file.py", Some(10), ScannerType::Gitleaks),
            make_finding("b", "file.py", Some(10), ScannerType::Semgrep),
        ];

        cross_reference(&mut findings);

        // Both findings get cross-ref to each other
        assert_eq!(findings[0].cross_refs.len(), 1);
        assert_eq!(findings[0].cross_refs[0].scanner, ScannerType::Semgrep);

        assert_eq!(findings[1].cross_refs.len(), 1);
        assert_eq!(findings[1].cross_refs[0].scanner, ScannerType::Gitleaks);
    }

    #[test]
    fn test_cross_reference_three_scanners() {
        let mut findings = vec![
            make_finding("a", "file.py", Some(10), ScannerType::Gitleaks),
            make_finding("b", "file.py", Some(10), ScannerType::Semgrep),
            make_finding("c", "file.py", Some(10), ScannerType::TrivyVuln),
        ];

        cross_reference(&mut findings);

        // Each finding gets cross-ref to all other 2 scanners
        assert_eq!(findings[0].cross_refs.len(), 2);
        assert_eq!(findings[1].cross_refs.len(), 2);
        assert_eq!(findings[2].cross_refs.len(), 2);
    }

    #[test]
    fn test_cross_reference_no_self_ref() {
        let mut findings = vec![make_finding(
            "a",
            "file.py",
            Some(10),
            ScannerType::Gitleaks,
        )];

        cross_reference(&mut findings);

        // Single finding should have no cross-references
        assert!(findings[0].cross_refs.is_empty());
    }

    #[test]
    fn test_cross_reference_different_location_no_link() {
        let mut findings = vec![
            make_finding("a", "file.py", Some(10), ScannerType::Gitleaks),
            make_finding("b", "file.py", Some(20), ScannerType::Semgrep),
        ];

        cross_reference(&mut findings);

        // Different lines = no cross-refs
        assert!(findings[0].cross_refs.is_empty());
        assert!(findings[1].cross_refs.is_empty());
    }
}
