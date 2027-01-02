// Canonical Finding Schema
// All scanner output is normalized into this structure for analysis.
//
// Zero Trust types in this module (ZeroTrustScorecard, PillarScore, MaturityTier,
// GapAnalysis) implement the Unified Zero Trust Framework (UZTF) v2.0 — a 12-pillar
// maturity model that builds on the CISA Zero Trust Maturity Model.
// See: https://github.com/pirateape/unified-zero-trust-framework
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Tag of a finding in an AI skill. An assistant can use every file of a skill,
/// so the folder of such a finding never hides it.
pub const AI_SKILL_TAG: &str = "ai-skill";

/// The path of a file below the scanned folder. Some scanners report full paths, and
/// most leave out the `./` of a folder such as `./src`.
pub fn path_below<'a>(file: &'a Path, target: &Path) -> &'a Path {
    fn plain(path: &Path) -> &Path {
        path.strip_prefix(".").unwrap_or(path)
    }
    let below = if file.is_absolute() {
        file.strip_prefix(target)
            .ok()
            .or_else(|| file.strip_prefix(target.canonicalize().ok()?).ok())
    } else {
        plain(file).strip_prefix(plain(target)).ok()
    };
    below.unwrap_or_else(|| plain(file))
}

/// Normalized finding produced by any scanner.
///
/// All scanner output is converted into this canonical structure
/// for unified analysis, deduplication, scoring, and reporting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalFinding {
    pub id: String,
    pub scanner: ScannerType,
    pub scanner_version: Option<String>,
    pub rule_id: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: String,
    pub description: String,
    pub location: FindingLocation,
    pub cwe: Option<String>,
    pub cvss: Option<f32>,
    pub remediation: Option<String>,
    pub fix_effort: Option<String>,
    pub evidence: Option<String>,
    pub tags: Vec<String>,
    pub zt_pillars: Vec<String>,
    pub cross_refs: Vec<CrossReference>,
    pub grade: Option<GradeVerdict>,
    pub risk_score: Option<UnifiedRiskScore>,
    /// Whether the finding's source file is transitively reachable from an entry point.
    /// `None` = not yet analyzed, `Some(true)` = reachable, `Some(false)` = unreachable (dead code).
    #[serde(default)]
    pub reachable: Option<bool>,
}

impl CanonicalFinding {
    /// Whether this is about a secret in the code
    pub fn is_secret(&self) -> bool {
        const CREDENTIAL_CWES: [&str; 3] = ["CWE-259", "CWE-321", "CWE-798"];
        matches!(
            self.scanner,
            ScannerType::Betterleaks
                | ScannerType::Gitleaks
                | ScannerType::Trufflehog
                | ScannerType::TrivySecret
        ) || self.cwe.as_deref().is_some_and(|cwe| {
            CREDENTIAL_CWES
                .iter()
                .any(|id| cwe.split([':', ' ']).next() == Some(id))
        })
    }

    /// What tells this finding apart from another of the same rule, file and line:
    /// the commit for a secret in the git history, and the package for a
    /// vulnerability (the location is then only the lock file or the image).
    pub fn subject(&self) -> (Option<&str>, &[String]) {
        let commit = self.location.commit.as_deref().filter(|c| !c.is_empty());
        let package = match self.scanner {
            ScannerType::TrivyVuln | ScannerType::TrivyContainer | ScannerType::OsvScanner => {
                self.tags.as_slice()
            }
            _ => &[],
        };
        (commit, package)
    }

    /// Remove text that can hold the secret itself. A finding about a secret
    /// keeps its kind, file and line, which is enough to act on it.
    ///
    /// Applied to fresh scanner output and to findings read from disk, which an
    /// older version may have written with the secret in them.
    pub fn without_secret_text(mut self) -> Self {
        if self.is_secret() {
            self.location.snippet = None;
            self.evidence = None;
        }
        if matches!(
            self.scanner,
            ScannerType::Betterleaks | ScannerType::Gitleaks
        ) {
            self.remediation = Some(SECRET_REMEDIATION.to_string());
        }
        self
    }
}

/// How to fix a secret found by Betterleaks or Gitleaks
pub const SECRET_REMEDIATION: &str = "Rotate the credential where it was issued, then remove it \
     from the code. It stays in the git history, so removing it alone is not enough.";

/// A requested scanner that didn't complete, so its checks say nothing
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannerNotRun {
    /// Scanner name (e.g. "gitleaks")
    pub name: String,
    /// Short reason, without scanner output: that can quote the scanned files
    pub reason: String,
}

/// Whether a requested check was done by no scanner at all.
///
/// Betterleaks or Gitleaks and TruffleHog look for secrets, so one is enough. So were Nuclei
/// and ZAP in saved scans of versions before 2.1.0. Every other scanner has its own check.
pub fn has_unchecked_area(completed: &[String], not_run: &[ScannerNotRun]) -> bool {
    fn area(scanner: &str) -> &str {
        match scanner {
            "betterleaks" | "gitleaks" | "trufflehog" => "secrets",
            "nuclei-dast" | "zap" => "web",
            other => other,
        }
    }
    completed.is_empty()
        || not_run
            .iter()
            .any(|n| !completed.iter().any(|c| area(c) == area(&n.name)))
}

/// Location of a finding within the target codebase.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingLocation {
    /// File path where the finding was detected
    pub file: PathBuf,
    /// Line number within the file
    pub line: Option<u32>,
    /// Column within the line
    pub column: Option<u32>,
    /// Git commit hash (for git-sourced findings)
    pub commit: Option<String>,
    /// Author of the commit
    pub author: Option<String>,
    /// Code snippet around the finding
    pub snippet: Option<String>,
}

/// Links a finding to a corresponding finding from another scanner.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrossReference {
    /// The scanner that produced the related finding
    pub scanner: ScannerType,
    /// Rule ID of the related finding
    pub rule_id: String,
}

/** Reason a finding was rejected by the adversarial AI grader. */
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum RejectReason {
    TestCode,
    Unreachable,
    FalsePositive,
    AlreadyMitigated,
    SeverityInflated,
}

/** Verdict from the adversarial AI verification grader. */
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GradeVerdict {
    Confirmed {
        confidence: f32,
        reasoning: String,
    },
    Rejected {
        reasoning: String,
        reason_category: RejectReason,
    },
    NeedsReview {
        reasoning: String,
        open_questions: Vec<String>,
    },
}

/// Per-dimension risk scores for a single finding
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskDimensions {
    pub severity: f32,
    pub confidence: f32,
    pub context: f32,
    pub chain: f32,
    pub zt_pillars: f32,
    pub grade: f32,
}

/// Unified risk score for a single finding
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnifiedRiskScore {
    /// Overall risk score (0.0 = no risk, 1.0 = maximum risk)
    pub overall: f32,
    /// Per-dimension breakdown
    pub dimensions: RiskDimensions,
    /// Confidence in this score (0.0-1.0)
    pub score_confidence: f32,
}

/// Identifies which scanner produced a finding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum ScannerType {
    Betterleaks,
    Gitleaks,
    Trufflehog,
    Semgrep,
    TrivyVuln,
    TrivySecret,
    TrivyMisconfig,
    TrivyContainer,
    Checkov,
    Syft,
    Nuclei,
    Zap, // Only in saved scans of versions before 2.1.0
    ContextDrift,
    McpSecurity,    // Layer 9: MCP security scanning
    TerraformIaC,   // Layer 10: Terraform IaC scanning
    AwsS3,          // Layer 11: AWS S3 bucket permission scanning
    TlsCertificate, // Layer 12: TLS certificate auditing
    Zizmor,         // Layer 13: GitHub Actions workflows
    OsvScanner,     // Layer 14: malicious packages
    Custom(String),
}

impl std::fmt::Display for ScannerType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ScannerType::Betterleaks => write!(f, "Betterleaks"),
            ScannerType::Gitleaks => write!(f, "Gitleaks"),
            ScannerType::Trufflehog => write!(f, "TruffleHog"),
            ScannerType::Semgrep => write!(f, "Semgrep"),
            ScannerType::TrivyVuln => write!(f, "Trivy"),
            ScannerType::TrivySecret => write!(f, "Trivy"),
            ScannerType::TrivyMisconfig => write!(f, "Trivy"),
            ScannerType::TrivyContainer => write!(f, "TrivyContainer"),
            ScannerType::Checkov => write!(f, "Checkov"),
            ScannerType::Syft => write!(f, "Syft"),
            ScannerType::Nuclei => write!(f, "Nuclei"),
            ScannerType::Zap => write!(f, "ZAP"),
            ScannerType::ContextDrift => write!(f, "ContextDrift"),
            ScannerType::McpSecurity => write!(f, "McpSecurity"),
            ScannerType::TerraformIaC => write!(f, "TerraformIaC"),
            ScannerType::AwsS3 => write!(f, "AwsS3"),
            ScannerType::TlsCertificate => write!(f, "TlsCertificate"),
            ScannerType::Zizmor => write!(f, "zizmor"),
            ScannerType::OsvScanner => write!(f, "OSV-Scanner"),
            ScannerType::Custom(name) => write!(f, "{}", name),
        }
    }
}

/// Security severity level for a finding.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, PartialOrd)]
pub enum Severity {
    /// Informational — no direct security impact
    Info,
    /// Low severity — minor issue
    Low,
    /// Medium severity — moderate risk
    Medium,
    /// High severity — significant risk
    High,
    /// Critical severity — immediate action required
    Critical,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Info => write!(f, "Info"),
            Severity::Low => write!(f, "Low"),
            Severity::Medium => write!(f, "Medium"),
            Severity::High => write!(f, "High"),
            Severity::Critical => write!(f, "Critical"),
        }
    }
}

/// Confidence level in the accuracy of a finding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Confidence {
    /// Low confidence — possible false positive
    Tentative,
    /// Moderate confidence — likely correct
    Firm,
    /// High confidence — verified or unambiguous
    Certain,
}

/// Overall posture classification for the entire scorecard (UZTF v2.0 §4.3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum PostureClassification {
    /// 0–240: significant gaps across all pillars
    Initial,
    /// 241–600: foundational controls, manual processes
    MostlyBaseline,
    /// 601–960: proactive posture, partial automation
    MostlyAdvanced,
    /// 961–1200: strong posture, real-time capabilities
    MostlyAdaptive,
}

/// Zero Trust maturity scorecard across all 12 UZTF pillars.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroTrustScorecard {
    /// Total maturity score
    pub overall_score: u32,
    /// Maximum possible score
    pub max_score: u32,
    /// Per-pillar scores
    pub pillars: Vec<PillarScore>,
    /// Pillars at Advanced or Adaptive maturity
    pub pillars_at_advanced_or_higher: u32,
    /// Target maturity level
    pub target_maturity: MaturityTier,
    /// Overall posture classification
    pub classification: PostureClassification,
    /// Gaps between current and target maturity
    pub gap_analysis: Vec<GapAnalysis>,
}

/// Identifies a maturity gap for a single ZT pillar.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GapAnalysis {
    /// ZT pillar name
    pub pillar: String,
    /// Current measured maturity
    pub current_maturity: MaturityTier,
    /// Target maturity level
    pub target_maturity: MaturityTier,
    /// Severity of the gap
    pub gap: GapLevel,
    /// Number of findings blocking progress
    pub blocking_findings: u32,
    /// Total severity-weighted deduction for this pillar (UZTF v2.0 §4.1)
    pub total_deduction: u32,
    /// Breakdown of blocking findings by severity
    pub findings_by_severity: FindingsBySeverity,
    /// Remediation recommendations
    pub recommendations: Vec<String>,
}

/// Severity of a maturity gap.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum GapLevel {
    /// No gap — target met
    None,
    /// Minor gap, easy to close
    Small,
    /// Moderate gap
    Medium,
    /// Significant gap requiring substantial effort
    Large,
}

/// Score and maturity level for a single ZT pillar.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PillarScore {
    /// ZT pillar name
    pub name: String,
    /// Current maturity tier
    pub maturity: MaturityTier,
    /// Number of open gaps for this pillar
    pub gap_count: u32,
    /// Numeric score (0-100)
    pub score: u32,
}

/// Maturity level in the Unified Zero Trust Framework.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum MaturityTier {
    /// Initial stage — minimal controls in place
    Baseline,
    /// Intermediate stage — proactive monitoring and enforcement
    Advanced,
    /// Highest stage — real-time adaptation and automation
    Adaptive,
}

/// A chain of findings that together form an attack path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackChain {
    /// Unique chain identifier
    pub id: String,
    /// Aggregated risk score for this chain
    pub risk_score: f32,
    /// Human-readable description of the attack path
    pub description: String,
    /// Ordered steps in the attack chain
    pub steps: Vec<String>,
    /// Finding IDs that comprise this chain
    pub finding_ids: Vec<String>,
    /// Remediation recommendation
    pub recommendation: String,
}

/// Summary of a complete scan run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    /// Unique scan identifier
    pub scan_id: String,
    /// ISO-8601 timestamp of scan start
    pub timestamp: String,
    /// Target that was scanned
    pub target: String,
    /// Hash of the target path/configuration
    pub target_hash: String,
    /// Total scan duration in seconds
    pub duration_seconds: f64,
    /// Total number of findings
    pub total_findings: u32,
    /// Breakdown of findings by severity
    pub findings_by_severity: FindingsBySeverity,
    /// Names of the scanners that completed
    pub scanners_used: Vec<String>,
    /// Requested scanners that didn't complete
    #[serde(default)]
    pub scanners_not_run: Vec<ScannerNotRun>,
    /// Findings that the `filters` settings left out. `None` when a report is made
    /// from a saved scan, which doesn't hold the number.
    #[serde(default)]
    pub findings_hidden: Option<u32>,
    /// Zero Trust scorecard. `None` when a requested check didn't run: a score
    /// would then pass off "not checked" as "nothing found".
    pub zt_scorecard: Option<ZeroTrustScorecard>,
    /// Attack chains identified
    pub attack_chains: Vec<AttackChain>,
}

/// Count of findings grouped by severity level.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingsBySeverity {
    /// Number of critical-severity findings
    pub critical: u32,
    /// Number of high-severity findings
    pub high: u32,
    /// Number of medium-severity findings
    pub medium: u32,
    /// Number of low-severity findings
    pub low: u32,
    /// Number of informational findings
    pub info: u32,
}

#[cfg(test)]
mod tests {
    #[test]
    fn betterleaks_findings_are_about_secrets() {
        let finding: CanonicalFinding = serde_json::from_value(serde_json::json!({
            "id": "1", "scanner": "Betterleaks", "rule_id": "r", "severity": "High",
            "confidence": "Firm", "title": "", "description": "", "tags": [],
            "location": {"file": "a", "snippet": "the secret"}, "evidence": "the secret",
            "zt_pillars": [], "cross_refs": []
        }))
        .unwrap();
        assert!(finding.is_secret());
        let kept = finding.without_secret_text();
        assert_eq!((kept.location.snippet, kept.evidence), (None, None));
        assert!(kept.remediation.unwrap().contains("Rotate"));
    }

    use super::*;

    #[test]
    fn test_severity_ordering() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Info);
    }

    #[test]
    fn test_canonical_finding_defaults() {
        let f = CanonicalFinding {
            id: "test-1".into(),
            scanner: ScannerType::Gitleaks,
            scanner_version: None,
            rule_id: "test-rule".into(),
            severity: Severity::High,
            confidence: Confidence::Firm,
            title: "Test".into(),
            description: "Desc".into(),
            location: FindingLocation {
                file: PathBuf::from("test.py"),
                line: Some(42),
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
        };
        assert_eq!(f.id, "test-1");
        assert!(f.location.file.ends_with("test.py"));
    }

    #[test]
    fn test_attack_chain_creation() {
        let chain = AttackChain {
            id: "AC-001".into(),
            risk_score: 8.5,
            description: "Chain from secret to RCE".into(),
            steps: vec!["Find API key".into(), "Access internal endpoint".into()],
            finding_ids: vec!["F-001".into(), "F-002".into()],
            recommendation: "Rotate keys and add WAF".into(),
        };
        assert_eq!(chain.risk_score, 8.5);
        assert_eq!(chain.steps.len(), 2);
    }

    #[test]
    fn test_zt_scorecard_defaults() {
        let sc = ZeroTrustScorecard {
            overall_score: 75,
            max_score: 1200, // 12 pillars × 100
            pillars: vec![],
            pillars_at_advanced_or_higher: 0,
            target_maturity: MaturityTier::Advanced,
            classification: PostureClassification::MostlyBaseline,
            gap_analysis: vec![],
        };
        assert_eq!(sc.overall_score, 75);
        assert_eq!(sc.max_score, 1200);
    }

    #[test]
    fn test_gap_analysis_struct() {
        let ga = GapAnalysis {
            pillar: "identity".into(),
            current_maturity: MaturityTier::Baseline,
            target_maturity: MaturityTier::Advanced,
            gap: GapLevel::Medium,
            blocking_findings: 4,
            total_deduction: 75,
            findings_by_severity: FindingsBySeverity {
                critical: 3,
                high: 1,
                medium: 0,
                low: 0,
                info: 0,
            },
            recommendations: vec!["Rotate secrets".into()],
        };
        assert_eq!(ga.pillar, "identity");
        assert_eq!(ga.gap, GapLevel::Medium);
        assert_eq!(ga.blocking_findings, 4);
        assert_eq!(ga.total_deduction, 75);
    }

    #[test]
    fn test_findings_by_severity() {
        let fbs = FindingsBySeverity {
            critical: 3,
            high: 7,
            medium: 12,
            low: 25,
            info: 50,
        };
        assert_eq!(
            fbs.critical + fbs.high + fbs.medium + fbs.low + fbs.info,
            97
        );
    }

    #[test]
    fn test_maturity_tier_debug() {
        let baseline = MaturityTier::Baseline;
        let advanced = MaturityTier::Advanced;
        let adaptive = MaturityTier::Adaptive;

        // Just verify they exist and can be compared
        assert_ne!(baseline, advanced);
        assert_ne!(advanced, adaptive);
    }

    #[test]
    fn test_cross_reference_default() {
        let cr = CrossReference {
            scanner: ScannerType::Semgrep,
            rule_id: "rule-1".into(),
        };
        assert_eq!(cr.scanner, ScannerType::Semgrep);
    }

    fn not_run(name: &str) -> ScannerNotRun {
        ScannerNotRun {
            name: name.to_string(),
            reason: "not installed".to_string(),
        }
    }

    #[test]
    fn unchecked_area_needs_one_scanner_per_check() {
        let ran = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();
        // Nothing ran
        assert!(has_unchecked_area(&[], &[]));
        assert!(has_unchecked_area(&[], &[not_run("gitleaks")]));
        // One secrets scanner is enough
        assert!(!has_unchecked_area(
            &ran(&["gitleaks"]),
            &[not_run("trufflehog")]
        ));
        assert!(!has_unchecked_area(
            &ran(&["trufflehog"]),
            &[not_run("gitleaks")]
        ));
        assert!(!has_unchecked_area(
            &ran(&["trufflehog"]),
            &[not_run("betterleaks")]
        ));
        // Another check doesn't make up for it
        assert!(has_unchecked_area(
            &ran(&["semgrep"]),
            &[not_run("gitleaks"), not_run("trufflehog")]
        ));
        assert!(has_unchecked_area(
            &ran(&["trivy-vuln"]),
            &[not_run("trivy-secret")]
        ));
        assert!(!has_unchecked_area(&ran(&["semgrep"]), &[]));
    }
}
