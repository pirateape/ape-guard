// ApeGuard False Positive Suppression Pipeline
// Multi-stage filter applied after dedup and before LLM to eliminate findings
// that are almost certainly false positives, saving LLM API calls and reducing noise.
//
// Filter stages:
//   1. Path-based exclusions:     exclude test files, vendor dirs, examples (never secrets)
//   2. Test-code suppression:     info/low findings in test files
//   3. Cross-scanner confirmation: require 2+ scanners for low/info findings
//   4. AI-grade rejection:         drop findings the grader rejected
//   5. Confidence threshold:       drop findings below configurable confidence
//   6. Severity floor:            drop findings below configurable severity
//   7. Accepted findings:          drop what the user decided to live with
//
// Configured via `filters:` section in .apeguard.yaml.

use crate::config::{AcceptedFinding, FilterConfig};
use crate::find::{
    path_below, CanonicalFinding, Confidence, GradeVerdict, ScannerType, Severity, AI_SKILL_TAG,
};
use std::path::Path;

/// Statistics from a filter run — used for reporting and logging.
#[derive(Debug, Clone, Default)]
#[allow(dead_code)] // P4: fields populated for reporting; not all consumed yet
pub struct FilterStats {
    pub path_excluded: usize,
    pub test_suppressed: usize,
    pub cross_scanner_filtered: usize,
    pub grade_rejected: usize,
    pub confidence_filtered: usize,
    pub severity_filtered: usize,
    pub accepted: usize,
    pub total_before: usize,
    pub total_after: usize,
}

impl FilterStats {
    pub fn total_removed(&self) -> usize {
        self.path_excluded
            + self.test_suppressed
            + self.cross_scanner_filtered
            + self.grade_rejected
            + self.confidence_filtered
            + self.severity_filtered
            + self.accepted
    }
}

/// Folders with test code. Folder names are compared as a whole: `latest` isn't `test`.
const TEST_FOLDERS: &[&str] = &[
    "test",
    "tests",
    "__tests__",
    "fixtures",
    "mocks",
    "__mocks__",
];

/// Folders with third-party or generated code
const VENDOR_FOLDERS: &[&str] = &[
    "vendor",
    "node_modules",
    "third_party",
    "third-party",
    "external",
    "__pycache__",
    ".venv",
    "venv",
    "dist",
    "build",
    "target",
    ".next",
    ".nuxt",
    "bower_components",
    "jspm_packages",
];

/// Folders with examples
const EXAMPLE_FOLDERS: &[&str] = &[
    "examples",
    "example",
    "samples",
    "sample",
    "demo",
    "demos",
    "sandbox",
    "playground",
];

/// Apply all FP filters in a single pass and return the surviving findings plus stats.
///
/// Stages are evaluated in order; a finding is counted and dropped by the FIRST
/// enabled stage whose predicate matches. This preserves the previous per-stage
/// short-circuit semantics: a finding removed by stage N is never seen by stage
/// N+1, so each removed finding is tallied in exactly one counter.
pub fn apply_fp_filters(
    mut findings: Vec<CanonicalFinding>,
    config: &FilterConfig,
    target: &Path,
) -> (Vec<CanonicalFinding>, FilterStats) {
    let total_before = findings.len();
    let mut stats = FilterStats {
        total_before,
        ..Default::default()
    };

    let today = chrono::Utc::now().date_naive();
    let (accepted, expired): (Vec<_>, Vec<_>) = config
        .accepted
        .iter()
        .partition(|a| a.expires.is_none_or(|last_day| today <= last_day));
    for (a, last_day) in expired.iter().filter_map(|a| Some((a, a.expires?))) {
        tracing::warn!(
            "'{}' was accepted until {last_day}, so it counts again",
            a.rule
        );
    }

    findings.retain(|f| {
        // Folders above the scanned one say nothing about the code in it
        let file = &f.location.file;
        let below = path_below(file, target);
        let is_code = is_about_source_code(f);

        // Stage 1: Path-based exclusions
        if config.exclude_paths_enabled
            && (is_excluded_by_user(file, config) || (is_code && is_excluded_path(below, config)))
        {
            stats.path_excluded += 1;
            return false;
        }

        // Stage 2: Test-code suppression — drop Info/Low findings in test files
        if config.suppress_test_low_severity && is_code && is_test_file(below) && is_low_severity(f)
        {
            stats.test_suppressed += 1;
            return false;
        }

        // Stage 3: Cross-scanner confirmation — require 2+ scanners for Info/Low
        if config.require_cross_scanner_for_low && is_low_severity(f) && f.cross_refs.is_empty() {
            stats.cross_scanner_filtered += 1;
            return false;
        }

        // Stage 4: AI-grade rejection — drop findings the grader rejected
        if is_rejected_by_grader(f) {
            stats.grade_rejected += 1;
            return false;
        }

        // Stage 5: Confidence threshold
        if config.min_confidence > 0 && confidence_level(f) < config.min_confidence {
            stats.confidence_filtered += 1;
            return false;
        }

        // Stage 6: Severity floor
        if let Some(min_sev) = config.min_severity {
            if (f.severity as u8) < min_sev {
                stats.severity_filtered += 1;
                return false;
            }
        }

        // Stage 7: Accepted findings
        if accepted.iter().any(|a| is_accepted(f, below, a)) {
            stats.accepted += 1;
            return false;
        }

        true
    });

    stats.total_after = findings.len();
    (findings, stats)
}

/// Post-grading pass: drop findings the adversarial grader rejected.
///
/// The main FP filter (stage 4) runs *before* grading in the pipeline, so this
/// run's grade verdicts are not visible to it. This pass is applied after
/// `--grade` so proven false positives never reach reports, the ZT scorecard,
/// or CI fail-on checks. Returns the surviving findings and the number dropped.
pub fn apply_grade_rejection(findings: Vec<CanonicalFinding>) -> (Vec<CanonicalFinding>, usize) {
    let before = findings.len();
    let surviving: Vec<CanonicalFinding> = findings
        .into_iter()
        .filter(|f| !is_rejected_by_grader(f))
        .collect();
    let rejected = before - surviving.len();
    (surviving, rejected)
}

/// Whether the grader's verdict may drop a finding. Never for a secret: the grader
/// doesn't get to see it, so it can't know that it isn't real.
fn is_rejected_by_grader(f: &CanonicalFinding) -> bool {
    !f.is_secret() && matches!(&f.grade, Some(GradeVerdict::Rejected { .. }))
}

/// Info or Low severity (used by stages 2 and 3).
fn is_low_severity(f: &CanonicalFinding) -> bool {
    matches!(f.severity, Severity::Info | Severity::Low)
}

/// Numeric confidence level (0=Tentative, 1=Firm, 2=Certain) for the threshold stage.
fn confidence_level(f: &CanonicalFinding) -> u8 {
    match f.confidence {
        Confidence::Tentative => 0,
        Confidence::Firm => 1,
        Confidence::Certain => 2,
    }
}

/// Whether the user accepted a finding, whose path below the scanned folder is `file`.
/// One kind of secret everywhere would also be each secret that leaks later.
fn is_accepted(f: &CanonicalFinding, file: &Path, accepted: &AcceptedFinding) -> bool {
    let plain = |path: &Path| path.strip_prefix(".").unwrap_or(path).to_path_buf();
    f.rule_id == accepted.rule
        && match &accepted.file {
            Some(place) => plain(file).starts_with(plain(place)),
            None => !f.is_secret(),
        }
}

/// Whether the user's own `exclude_paths` cover a file (case-insensitive, part of the path)
fn is_excluded_by_user(path: &Path, config: &FilterConfig) -> bool {
    let path = path.to_string_lossy().to_lowercase();
    config
        .exclude_paths
        .iter()
        .any(|custom| path.contains(&custom.to_lowercase()))
}

/// Whether the built-in exclusions cover a file, given by its path below the scanned folder
fn is_excluded_path(path: &Path, config: &FilterConfig) -> bool {
    (config.exclude_test_files && is_test_file(path))
        || (config.exclude_vendor && is_in_folder(path, VENDOR_FOLDERS))
        || (config.exclude_examples && is_in_folder(path, EXAMPLE_FOLDERS))
}

/// Whether the built-in exclusions may apply to a finding at all. They are meant
/// for source code: a leaked secret is real wherever it is, and the location of a
/// website or image finding only looks like a source file. A malicious package runs
/// when it is installed, also in a test project. An assistant can use every file
/// of a skill, whatever its folder is called.
fn is_about_source_code(f: &CanonicalFinding) -> bool {
    !f.is_secret()
        && !f.tags.iter().any(|tag| tag == AI_SKILL_TAG)
        && !matches!(
            f.scanner,
            ScannerType::Nuclei
                | ScannerType::Zap
                | ScannerType::TrivyContainer
                | ScannerType::OsvScanner
        )
}

fn is_in_folder(path: &Path, folders: &[&str]) -> bool {
    path.parent().is_some_and(|parent| {
        parent.components().any(|part| {
            folders
                .iter()
                .any(|folder| part.as_os_str().eq_ignore_ascii_case(folder))
        })
    })
}

/// Check if a file path looks like a test file.
fn is_test_file(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let lower = name.to_lowercase();
    is_in_folder(path, TEST_FOLDERS)
        || lower.contains(".test.")
        || lower.contains(".spec.")
        || lower.starts_with("test_")
        || lower == "conftest.py"
        || ["_test.go", "_test.py"].iter().any(|e| lower.ends_with(e))
        || ["Test.java", "IT.java"].iter().any(|e| name.ends_with(e))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::find::{CanonicalFinding, Confidence, FindingLocation, ScannerType, Severity};
    use std::path::PathBuf;

    fn make_finding(
        id: &str,
        severity: Severity,
        file: &str,
        cross_refs: Vec<crate::find::CrossReference>,
        grade: Option<GradeVerdict>,
    ) -> CanonicalFinding {
        CanonicalFinding {
            id: id.into(),
            scanner: ScannerType::Semgrep,
            scanner_version: None,
            rule_id: "test-rule".into(),
            severity,
            confidence: Confidence::Firm,
            title: "Test finding".into(),
            description: "A test".into(),
            location: FindingLocation {
                file: PathBuf::from(file),
                line: Some(1),
                column: None,
                commit: None,
                author: None,
                snippet: None,
            },
            cwe: None,
            cvss: None,
            remediation: Some("Fix".into()),
            fix_effort: None,
            evidence: None,
            tags: vec![],
            zt_pillars: vec![],
            cross_refs,
            grade,
            risk_score: None,
            reachable: None,
        }
    }

    fn default_config() -> FilterConfig {
        FilterConfig {
            exclude_test_files: true,
            exclude_vendor: true,
            exclude_examples: true,
            exclude_paths: vec![],
            exclude_paths_enabled: true,
            suppress_test_low_severity: true,
            require_cross_scanner_for_low: true,
            min_confidence: 0,
            min_severity: None,
            accepted: vec![],
        }
    }

    // --- Test stage 1: path exclusion ---

    #[test]
    fn the_folder_above_says_nothing_also_when_it_is_written_with_a_dot() {
        let cfg = FilterConfig::default();
        let finding = make_finding("1", Severity::High, "tests/app/a.py", vec![], None);
        for target in ["tests/app", "./tests/app", "./tests/app/"] {
            let (keep, _) = apply_fp_filters(vec![finding.clone()], &cfg, Path::new(target));
            assert_eq!(keep.len(), 1, "{target}");
        }
        let (keep, _) = apply_fp_filters(vec![finding], &cfg, Path::new("./tests/.."));
        assert_eq!(keep.len(), 0);
    }

    #[test]
    fn test_excludes_vendor_paths() {
        let cfg = default_config();
        let findings = vec![
            make_finding("1", Severity::High, "src/main.rs", vec![], None),
            make_finding(
                "2",
                Severity::High,
                "node_modules/react/index.js",
                vec![],
                None,
            ),
            make_finding(
                "3",
                Severity::High,
                "vendor/github.com/lib/lib.go",
                vec![],
                None,
            ),
        ];
        let (keep, stats) = apply_fp_filters(findings, &cfg, Path::new("."));
        assert_eq!(keep.len(), 1, "Should keep only non-vendor finding");
        assert_eq!(stats.path_excluded, 2);
    }

    #[test]
    fn test_excludes_test_files() {
        let cfg = default_config();
        let findings = vec![
            make_finding("1", Severity::High, "src/app.ts", vec![], None),
            make_finding("2", Severity::High, "src/utils.test.ts", vec![], None),
            make_finding("3", Severity::High, "src/handler_test.go", vec![], None),
        ];
        let (keep, stats) = apply_fp_filters(findings, &cfg, Path::new("."));
        assert_eq!(keep.len(), 1, "Should keep only non-test finding");
        assert_eq!(stats.path_excluded, 2);
    }

    #[test]
    fn test_excludes_examples() {
        let cfg = default_config();
        let findings = vec![
            make_finding("1", Severity::High, "src/main.rs", vec![], None),
            make_finding("2", Severity::High, "examples/demo.py", vec![], None),
            make_finding("3", Severity::High, "sandbox/experiment.go", vec![], None),
        ];
        let (keep, stats) = apply_fp_filters(findings, &cfg, Path::new("."));
        assert_eq!(keep.len(), 1);
        assert_eq!(stats.path_excluded, 2);
    }

    #[test]
    fn test_custom_exclude_paths() {
        let mut cfg = default_config();
        cfg.exclude_paths = vec!["generated/".into(), "legacy/".into()];
        let findings = vec![
            make_finding("1", Severity::High, "src/main.rs", vec![], None),
            make_finding("2", Severity::High, "generated/proto.rs", vec![], None),
            make_finding("3", Severity::High, "legacy/old.py", vec![], None),
        ];
        let (keep, _) = apply_fp_filters(findings, &cfg, Path::new("."));
        assert_eq!(keep.len(), 1);
        assert_eq!(keep[0].id, "1");
    }

    #[test]
    fn only_whole_folder_names_below_the_target_count() {
        let cfg = FilterConfig::default();
        let files = [
            ("/work/build/app/src/a.py", false), // above the scanned folder
            ("/work/build/app/latest/a.py", false),
            ("/work/build/app/rebuild/a.py", false),
            ("/work/build/app/src/latest_config.py", false),
            ("latest/a.py", false),
            ("/work/build/app/Tests/a.py", true),
            ("/work/build/app/vendor/a.py", true),
            ("src/LoginTest.java", true),
        ];
        for (file, hidden) in files {
            let findings = vec![make_finding("1", Severity::High, file, vec![], None)];
            let (keep, _) = apply_fp_filters(findings, &cfg, Path::new("/work/build/app"));
            assert_eq!(keep.is_empty(), hidden, "{file}");
        }
    }

    #[test]
    fn secrets_websites_images_and_skills_are_only_excluded_by_the_user() {
        let mut cfg = FilterConfig::default();
        let findings: Vec<_> = [
            (ScannerType::Gitleaks, "tests/a.py"),
            (ScannerType::Nuclei, "https://example.com/test/login"),
            (
                ScannerType::TrivyContainer,
                "app/node_modules/x/package.json",
            ),
            (ScannerType::McpSecurity, "skill/examples/run.sh"),
        ]
        .into_iter()
        .map(|(scanner, file)| {
            let mut f = make_finding("1", Severity::Low, file, vec![], None);
            f.scanner = scanner;
            if f.scanner == ScannerType::McpSecurity {
                f.tags.push(AI_SKILL_TAG.to_string());
            }
            f
        })
        .collect();
        let (keep, _) = apply_fp_filters(findings.clone(), &cfg, Path::new("."));
        assert_eq!(keep.len(), 4);
        cfg.exclude_paths = vec!["tests/".into()];
        let (keep, _) = apply_fp_filters(findings, &cfg, Path::new("."));
        assert_eq!(keep.len(), 3);
    }

    #[test]
    fn accepted_findings_are_dropped_only_where_they_were_accepted() {
        let kept = |rule: &str, file: Option<&str>, secret: bool| {
            let cfg = FilterConfig {
                accepted: vec![AcceptedFinding {
                    rule: rule.into(),
                    file: file.map(PathBuf::from),
                    reason: "known".into(),
                    expires: None,
                }],
                ..FilterConfig::default()
            };
            let mut finding = make_finding("a", Severity::High, "/code/src/a.py", vec![], None);
            if secret {
                finding.scanner = ScannerType::Gitleaks;
            }
            let (keep, stats) = apply_fp_filters(vec![finding], &cfg, Path::new("/code"));
            assert_eq!(stats.accepted + keep.len(), 1);
            assert_eq!(stats.total_removed(), stats.accepted);
            keep.len() == 1
        };
        assert!(!kept("test-rule", None, false));
        assert!(!kept("test-rule", Some("src/a.py"), true));
        assert!(!kept("test-rule", Some("./src/"), false));
        assert!(kept("test-rule", None, true));
        assert!(kept("test-rule", Some("src/a"), false));
        assert!(kept("test-rule", Some("a.py"), false));
        assert!(kept("test", None, false));
    }

    #[test]
    fn test_files_can_be_kept_while_vendor_code_is_excluded() {
        let cfg = FilterConfig {
            exclude_test_files: false,
            ..FilterConfig::default()
        };
        let findings = vec![
            make_finding("test", Severity::High, "tests/a.py", vec![], None),
            make_finding("vendor", Severity::High, "vendor/a.py", vec![], None),
        ];
        let (keep, _) = apply_fp_filters(findings, &cfg, Path::new("."));
        assert_eq!(keep.len(), 1);
        assert_eq!(keep[0].id, "test");
    }

    // --- Test stage 2: test-code suppression ---

    #[test]
    fn test_suppress_low_severity_in_test_files() {
        let cfg = default_config();
        let findings = vec![
            // High severity in test file = keep (might be real vuln)
            make_finding("1", Severity::High, "src/utils.test.ts", vec![], None),
            // Low severity in test file = suppress
            make_finding("2", Severity::Low, "src/utils.test.ts", vec![], None),
            // Info in test file = suppress
            make_finding("3", Severity::Info, "src/utils.test.ts", vec![], None),
            // Low in non-test = keep (other filters apply)
            make_finding("4", Severity::Low, "src/main.rs", vec![], None),
        ];
        let (_keep, stats) = apply_fp_filters(findings, &cfg, Path::new("."));
        // "1" is excluded by path (test file), "2" and "3" are also excluded by path
        // "4" is in src/ — not test, will be filtered by cross-scanner next
        assert_eq!(
            stats.path_excluded, 3,
            "Test path excludes High/Low/Info in test"
        );
    }

    // --- Test stage 3: cross-scanner confirmation ---

    #[test]
    fn test_cross_scanner_requirement_for_low() {
        let cfg = default_config();
        let cross_ref = crate::find::CrossReference {
            scanner: ScannerType::Gitleaks,
            rule_id: "gitleaks-key".into(),
        };
        let findings = vec![
            // Low without cross-ref = filtered
            make_finding("1", Severity::Low, "src/main.rs", vec![], None),
            // Low WITH cross-ref = kept
            make_finding("2", Severity::Low, "src/main.rs", vec![cross_ref], None),
            // High without cross-ref = kept (high severity passes through)
            make_finding("3", Severity::High, "src/main.rs", vec![], None),
        ];
        let (keep, stats) = apply_fp_filters(findings, &cfg, Path::new("."));
        // "1" should be filtered by cross-scanner, "2" and "3" keep
        assert!(keep.iter().any(|f| f.id == "2"), "Low with cross-ref kept");
        assert!(
            keep.iter().any(|f| f.id == "3"),
            "High without cross-ref kept"
        );
        assert!(
            !keep.iter().any(|f| f.id == "1"),
            "Low without cross-ref filtered"
        );
        assert!(stats.cross_scanner_filtered >= 1);
    }

    // --- Test stage 4: AI grade rejection ---

    #[test]
    fn test_grade_rejected_filtered() {
        let cfg = default_config();
        let rejected = GradeVerdict::Rejected {
            reasoning: "False positive".into(),
            reason_category: crate::find::RejectReason::FalsePositive,
        };
        let findings = vec![
            make_finding("1", Severity::High, "src/main.rs", vec![], None),
            make_finding("2", Severity::High, "src/main.rs", vec![], Some(rejected)),
        ];
        let (keep, stats) = apply_fp_filters(findings, &cfg, Path::new("."));
        assert_eq!(keep.len(), 1);
        assert_eq!(keep[0].id, "1");
        assert_eq!(stats.grade_rejected, 1);
    }

    // --- Post-grading grade rejection pass ---

    #[test]
    fn test_apply_grade_rejection_drops_only_rejected() {
        let rejected = GradeVerdict::Rejected {
            reasoning: "False positive".into(),
            reason_category: crate::find::RejectReason::FalsePositive,
        };
        let confirmed = GradeVerdict::Confirmed {
            confidence: 0.9,
            reasoning: "real".into(),
        };
        let findings = vec![
            make_finding("1", Severity::High, "src/main.rs", vec![], None),
            make_finding(
                "2",
                Severity::Critical,
                "src/main.rs",
                vec![],
                Some(rejected),
            ),
            make_finding(
                "3",
                Severity::Medium,
                "src/main.rs",
                vec![],
                Some(confirmed),
            ),
        ];
        let (keep, rejected_count) = apply_grade_rejection(findings);
        assert_eq!(rejected_count, 1);
        assert_eq!(keep.len(), 2);
        assert_eq!(keep[0].id, "1");
        assert_eq!(keep[1].id, "3");
    }

    #[test]
    fn the_grader_cannot_hide_a_secret() {
        let rejected = GradeVerdict::Rejected {
            reasoning: "looks like a test".into(),
            reason_category: crate::find::RejectReason::TestCode,
        };
        let mut secret = make_finding("a", Severity::Critical, "a.py", vec![], Some(rejected));
        secret.scanner = ScannerType::Gitleaks;
        let (kept, rejected) = apply_grade_rejection(vec![secret.clone()]);
        assert_eq!((kept.len(), rejected), (1, 0));
        let (kept, _) = apply_fp_filters(vec![secret], &FilterConfig::default(), Path::new("."));
        assert_eq!(kept.len(), 1);
    }

    #[test]
    fn test_apply_grade_rejection_empty() {
        let (keep, rejected_count) = apply_grade_rejection(vec![]);
        assert!(keep.is_empty());
        assert_eq!(rejected_count, 0);
    }

    // --- Test stage 5: confidence threshold ---

    #[test]
    fn test_confidence_threshold() {
        let mut cfg = default_config();
        cfg.min_confidence = 1; // Drop Tentative (0), keep Firm (1) and Certain (2)
        cfg.exclude_paths_enabled = false;
        cfg.suppress_test_low_severity = false;
        cfg.require_cross_scanner_for_low = false;

        let mut f1 = make_finding("1", Severity::Medium, "src/a.rs", vec![], None);
        f1.confidence = Confidence::Tentative;
        let mut f2 = make_finding("2", Severity::Medium, "src/b.rs", vec![], None);
        f2.confidence = Confidence::Firm;
        let mut f3 = make_finding("3", Severity::Medium, "src/c.rs", vec![], None);
        f3.confidence = Confidence::Certain;

        let findings = vec![f1, f2, f3];
        let (keep, stats) = apply_fp_filters(findings, &cfg, Path::new("."));
        assert_eq!(keep.len(), 2, "Should drop Tentative, keep Firm + Certain");
        assert_eq!(stats.confidence_filtered, 1);
    }

    // --- Test stage 6: severity floor ---

    #[test]
    fn test_severity_floor() {
        let mut cfg = default_config();
        cfg.min_severity = Some(Severity::Medium as u8); // Drop Info and Low
        cfg.exclude_paths_enabled = false;
        cfg.suppress_test_low_severity = false;
        cfg.require_cross_scanner_for_low = false;

        let findings = vec![
            make_finding("1", Severity::Info, "src/a.rs", vec![], None),
            make_finding("2", Severity::Low, "src/b.rs", vec![], None),
            make_finding("3", Severity::Medium, "src/c.rs", vec![], None),
            make_finding("4", Severity::High, "src/d.rs", vec![], None),
        ];
        let (keep, stats) = apply_fp_filters(findings, &cfg, Path::new("."));
        assert_eq!(keep.len(), 2, "Should keep Medium and High only");
        assert!(keep.iter().all(|f| f.severity >= Severity::Medium));
        assert_eq!(stats.severity_filtered, 2);
    }

    // --- Test combined: no filtering when disabled ---

    #[test]
    fn test_no_filtering_when_disabled() {
        let cfg = FilterConfig {
            exclude_test_files: false,
            exclude_vendor: false,
            exclude_examples: false,
            exclude_paths: vec![],
            exclude_paths_enabled: false,
            suppress_test_low_severity: false,
            require_cross_scanner_for_low: false,
            min_confidence: 0,
            min_severity: None,
            accepted: vec![],
        };
        let findings = vec![
            make_finding("1", Severity::Info, "src/utils.test.ts", vec![], None),
            make_finding("2", Severity::Low, "node_modules/x/y.js", vec![], None),
        ];
        let (keep, stats) = apply_fp_filters(findings, &cfg, Path::new("."));
        assert_eq!(keep.len(), 2, "All findings pass when filters disabled");
        assert_eq!(stats.total_removed(), 0);
    }

    #[test]
    fn test_empty_findings() {
        let cfg = default_config();
        let findings: Vec<CanonicalFinding> = vec![];
        let (keep, stats) = apply_fp_filters(findings, &cfg, Path::new("."));
        assert!(keep.is_empty());
        assert_eq!(stats.total_before, 0);
        assert_eq!(stats.total_after, 0);
    }

    #[test]
    fn test_stats_total_removed() {
        let cfg = default_config();
        let findings = vec![
            make_finding("1", Severity::Low, "src/main.rs", vec![], None),
            make_finding("2", Severity::High, "src/main.rs", vec![], None),
        ];
        let (_, stats) = apply_fp_filters(findings, &cfg, Path::new("."));
        assert_eq!(stats.total_before, 2);
        assert_eq!(
            stats.total_removed() + stats.total_after,
            stats.total_before
        );
    }
}
