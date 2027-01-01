// ApeGuard Report Generator
// Produces three types of reports from scanning findings:
//   - Technical: detailed findings for engineers
//   - Executive: risk posture summary for leadership
//   - Roadmap: prioritized remediation plan for engineering managers
// Also supports JSON and SARIF output formats.
mod details;

use crate::find::{CanonicalFinding, ScanSummary, Severity, ZeroTrustScorecard};
use serde_json::json;
use std::path::Path;
use tera::{Context, Tera};

/// Report type enum
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ReportType {
    Technical,
    Executive,
    Roadmap,
}

impl ReportType {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReportType::Technical => "technical",
            ReportType::Executive => "executive",
            ReportType::Roadmap => "roadmap",
        }
    }
}

/// Generate all three reports from scan results.
/// `report_types`: which report types to generate; pass an empty slice to generate all.
/// `stride_result`: optional STRIDE coverage analysis (Phase 2.1)
/// `policy_result`: optional Policy-as-Code results (Phase 2.3)
#[expect(clippy::too_many_arguments)]
pub fn generate_all_reports(
    summary: &ScanSummary,
    findings: &[CanonicalFinding],
    zt_scorecard: &ZeroTrustScorecard,
    output_dir: &Path,
    arch_diagram: Option<&str>,
    report_types: &[ReportType],
    stride_result: Option<&crate::stride::StrideResult>,
    policy_result: Option<&crate::policy::PolicyResult>,
) -> anyhow::Result<Vec<std::path::PathBuf>> {
    let mut generated = Vec::new();

    let all_types = [
        ReportType::Technical,
        ReportType::Executive,
        ReportType::Roadmap,
    ];
    let types_to_run: &[ReportType] = if report_types.is_empty() {
        &all_types
    } else {
        report_types
    };

    for rtype in types_to_run {
        let path = generate_report(
            rtype,
            summary,
            findings,
            zt_scorecard,
            output_dir,
            arch_diagram,
            stride_result,
            policy_result,
        )?;
        generated.push(path);
    }

    Ok(generated)
}

/// The scorecard, unless the scan was too incomplete for one
fn shown_scorecard<'a>(
    summary: &ScanSummary,
    zt_scorecard: &'a ZeroTrustScorecard,
) -> Option<&'a ZeroTrustScorecard> {
    summary.zt_scorecard.is_some().then_some(zt_scorecard)
}

/// Generate a single report
#[expect(clippy::too_many_arguments)]
pub fn generate_report(
    report_type: &ReportType,
    summary: &ScanSummary,
    findings: &[CanonicalFinding],
    zt_scorecard: &ZeroTrustScorecard,
    output_dir: &Path,
    arch_diagram: Option<&str>,
    stride_result: Option<&crate::stride::StrideResult>,
    policy_result: Option<&crate::policy::PolicyResult>,
) -> anyhow::Result<std::path::PathBuf> {
    std::fs::create_dir_all(output_dir)?;

    let mut tera = Tera::default();

    // Register the template for this report type
    let template_name = match report_type {
        ReportType::Technical => "technical.md",
        ReportType::Executive => "executive.md",
        ReportType::Roadmap => "roadmap.md",
    };

    let template_content = get_template(report_type);
    tera.add_raw_template(template_name, template_content)?;

    // Build context
    let mut context = Context::new();
    context.insert("scan_id", &summary.scan_id);
    context.insert("timestamp", &summary.timestamp);
    context.insert("target", &summary.target);
    context.insert("duration_seconds", &summary.duration_seconds);
    context.insert("total_findings", &summary.total_findings);
    context.insert("findings_by_severity", &summary.findings_by_severity);
    context.insert("scanners_used", &summary.scanners_used);
    context.insert("scanners_not_run", &summary.scanners_not_run);
    context.insert("findings_hidden", &summary.findings_hidden);
    context.insert("zt_scorecard", &shown_scorecard(summary, zt_scorecard));
    context.insert("arch_diagram", &arch_diagram.unwrap_or(""));

    // Enrich findings with MITRE mapping
    let enriched_findings: Vec<_> = details::most_urgent_first(findings)
        .into_iter()
        .map(|f| {
            let mitre = crate::normalize::mitre_mapping(f);
            EnrichedFinding {
                id: &f.id,
                scanner: &f.scanner,
                rule_id: markdown_escape(&f.rule_id),
                severity: &f.severity,
                title: markdown_escape(&f.title),
                description: markdown_escape(&f.description),
                file: &f.location.file,
                line: f.location.line,
                cwe: f.cwe.as_deref(),
                cvss: f.cvss,
                risk: details::risk_percent(f),
                remediation: f.remediation.as_deref().map(markdown_escape),
                zt_pillars: &f.zt_pillars,
                mitre_tactics: mitre,
                cross_refs: format_cross_refs(&f.cross_refs),
            }
        })
        .collect();

    context.insert("findings", &enriched_findings);
    let top_findings = &enriched_findings[..enriched_findings.len().min(10)];
    context.insert("top_findings", top_findings);
    let with_severity = |severity| -> Vec<_> {
        let all = enriched_findings.iter();
        all.filter(|f| *f.severity == severity).collect()
    };
    context.insert("critical_findings", &with_severity(Severity::Critical));
    context.insert("high_findings", &with_severity(Severity::High));

    // Filter context-drift findings (CTX- prefix) for the drift summary section
    let drift_findings: Vec<_> = enriched_findings
        .iter()
        .filter(|f| f.id.starts_with("CTX-"))
        .collect();
    let drift_count = drift_findings.len();
    context.insert("drift_findings", &drift_findings);
    context.insert("drift_count", &drift_count);

    // STRIDE coverage data (Phase 2.1)
    if let Some(sr) = stride_result {
        let stride_table = crate::stride::format_stride_table(sr);
        context.insert("stride_table", &stride_table);
        context.insert(
            "stride_coverage_score",
            &((sr.coverage_score * 100.0).round() as u32),
        );
        context.insert("stride_covered", &sr.covered_categories);
        context.insert("stride_total_categories", &6usize);
        context.insert("stride_gap_count", &sr.gaps.len());
        let has_stride = true;
        context.insert("has_stride", &has_stride);

        // Per-category finding counts for the template
        let stride_coverage_json: Vec<serde_json::Value> = sr
            .coverage
            .iter()
            .map(|c| {
                serde_json::json!({
                    "category": c.category.label(),
                    "id": c.category.id(),
                    "count": c.finding_count,
                    "coverage_pct": format!("{:.1}", c.coverage_ratio * 100.0),
                    "covered": c.covered,
                })
            })
            .collect();
        context.insert("stride_coverage", &stride_coverage_json);
    } else {
        let has_stride = false;
        context.insert("has_stride", &has_stride);
        let stride_table = "";
        context.insert("stride_table", &stride_table);
    }

    let attack_chains = details::attack_chains(summary, markdown_line);
    context.insert("top_chains", &attack_chains[..attack_chains.len().min(5)]);
    context.insert("attack_chains", &attack_chains);
    let policy = details::policy_results(policy_result, findings, markdown_line);
    context.insert("policy", &policy);

    let rendered = tera.render(template_name, &context)?;

    let filename = format!("{}-report.md", report_type.as_str());
    let output_path = output_dir.join(&filename);
    std::fs::write(&output_path, rendered)?;

    tracing::info!(
        "Generated {} report: {}",
        report_type.as_str(),
        output_path.display()
    );

    Ok(output_path)
}

#[derive(Debug, serde::Serialize)]
struct EnrichedFinding<'a> {
    id: &'a str,
    scanner: &'a crate::find::ScannerType,
    rule_id: String,
    severity: &'a crate::find::Severity,
    title: String,
    description: String,
    file: &'a std::path::Path,
    line: Option<u32>,
    cwe: Option<&'a str>,
    cvss: Option<f32>,
    risk: Option<u32>,
    remediation: Option<String>,
    zt_pillars: &'a [String],
    mitre_tactics: Vec<String>,
    cross_refs: Vec<String>,
}

/// Escape markdown-significant characters in a string so that untrusted
/// finding fields (title, description, remediation, rule_id) cannot be
/// interpreted as markup (links, images, code, headings) when rendered in
/// GitHub/VSCode markdown viewers. Backticks, brackets, parens and angle
/// brackets are the characters that form markdown structure.
fn markdown_escape(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '`' => "\\`".to_string(),
            '[' => "\\[".to_string(),
            ']' => "\\]".to_string(),
            '(' => "\\(".to_string(),
            ')' => "\\)".to_string(),
            '<' => "\\<".to_string(),
            '>' => "\\>".to_string(),
            '*' => "\\*".to_string(),
            '_' => "\\_".to_string(),
            '#' => "\\#".to_string(),
            '!' => "\\!".to_string(),
            _ => c.to_string(),
        })
        .collect()
}

/// `markdown_escape` for text that has to stay on one line, such as a table cell
fn markdown_line(s: &str) -> String {
    let words: Vec<&str> = s.split_whitespace().collect();
    markdown_escape(&words.join(" ")).replace('|', "\\|")
}

// Helper to format cross references for display
fn format_cross_refs(cross_refs: &[crate::find::CrossReference]) -> Vec<String> {
    cross_refs
        .iter()
        .map(|cr| format!("{}/{}", cr.scanner, cr.rule_id))
        .collect()
}

fn get_template(rtype: &ReportType) -> &'static str {
    match rtype {
        ReportType::Technical => TECHNICAL_TEMPLATE,
        ReportType::Executive => EXECUTIVE_TEMPLATE,
        ReportType::Roadmap => ROADMAP_TEMPLATE,
    }
}

const TECHNICAL_TEMPLATE: &str = r#"---
title: ApeGuard Technical Report
scan_id: {{ scan_id }}
date: {{ timestamp }}
target: {{ target }}
---

# ApeGuard Technical Report

## Summary

| Metric | Value |
|--------|-------|
| **Target** | {{ target }} |
| **Scan ID** | {{ scan_id }} |
| **Duration** | {{ duration_seconds }}s |
| **Scanners** | {{ scanners_used | join(sep=", ") }} |
{%- for s in scanners_not_run %}
| **Not run** | {{ s.name }} ({{ s.reason }}) |
{%- endfor %}
| **Total Findings** | {{ total_findings }} |
{%- if findings_hidden %}
| **Hidden by filters** | {{ findings_hidden }} |
{%- endif %}

### Findings by Severity

| Severity | Count |
|----------|:-----:|
| Critical | {{ findings_by_severity.critical }} |
| High | {{ findings_by_severity.high }} |
| Medium | {{ findings_by_severity.medium }} |
| Low | {{ findings_by_severity.low }} |
| Info | {{ findings_by_severity.info }} |

{% if zt_scorecard %}
## Zero Trust Scorecard

**Overall Score:** {{ zt_scorecard.overall_score }} / {{ zt_scorecard.max_score }}
**Pillars at Advanced+:** {{ zt_scorecard.pillars_at_advanced_or_higher }}
**Target Maturity:** {{ zt_scorecard.target_maturity }}

| Pillar | Maturity | Gaps | Score |
|--------|----------|:----:|:----:|
{%- for pillar in zt_scorecard.pillars %}
| {{ pillar.name }} | {{ pillar.maturity }} | {{ pillar.gap_count }} | {{ pillar.score }} |
{%- endfor %}
{% else %}
**Not scored.** A score needs every requested check to have run.
{% endif %}

## Detailed Findings

{% for finding in findings %}
### {{ finding.severity }}: {{ finding.title }}
- **Scanner:** {{ finding.scanner }}
- **Rule:** `{{ finding.rule_id }}`
- **File:** `{{ finding.file }}`{% if finding.line %}:{{ finding.line }}{% endif %}
{%- if finding.risk %}
- **Risk score:** {{ finding.risk }}/100
{%- endif %}
{% if finding.cvss %}**CVSS:** {{ finding.cvss }}{% endif %}
{% if finding.cwe %}**CWE:** {{ finding.cwe }}{% endif %}
- **Description:** {{ finding.description }}
{% if finding.remediation %}**Remediation:** {{ finding.remediation }}{% endif %}
{% if finding.zt_pillars %}**ZT Pillars:** {{ finding.zt_pillars | join(sep=", ") }}{% endif %}
{% if finding.mitre_tactics %}**MITRE:** {{ finding.mitre_tactics | join(sep=", ") }}{% endif %}

{% endfor %}
{% if attack_chains %}
## Attack Chains

Findings that are more dangerous together. The risk goes from 0 to 10.
{% for chain in attack_chains %}
### {{ chain.id }}: risk {{ chain.risk }}

{{ chain.description }}
{% for step in chain.steps %}
{{ loop.index }}. {{ step }}
{%- endfor %}

**Recommendation:** {{ chain.recommendation }}
{% endfor %}
{% endif %}
{% if policy %}
## Policy Results

{{ policy.summary }}.
{%- for error in policy.errors %}

**A policy failed:** {{ error }}
{%- endfor %}
{%- if policy.actions %}

| Finding | Action | Details |
|---------|--------|---------|
{%- for a in policy.actions %}
| {{ a.finding }} | {{ a.action }} | {{ a.details }} |
{%- endfor %}
{%- endif %}

{% endif %}

{% if drift_count > 0 %}
## Context Drift Summary

Agent context files (AGENTS.md, CLAUDE.md, .cursor/rules) contain **{{ drift_count }}** claims that no longer match the actual codebase state.

| ID | Severity | Category | Claim | File | Evidence |
|----|----------|----------|-------|------|---------|
{%- for finding in drift_findings %}
| {{ finding.id }} | {{ finding.severity }} | {{ finding.rule_id }} | {{ finding.title }} | `{{ finding.file }}`{% if finding.line %}:{{ finding.line }}{% endif %} | {{ finding.description }} |
{%- endfor %}

**Remediation:** Update the context files to reflect the current state of the codebase, or remove outdated claims. Drift between documented and actual architecture causes wasted agent reasoning and incorrect code suggestions.

{% endif %}
{% if has_stride %}
## STRIDE Threat Model Coverage

STRIDE is a threat classification taxonomy that helps identify gaps in security coverage across six categories.

**Coverage Score: {{ stride_coverage_score }}%** ({{ stride_covered }}/{{ stride_total_categories }} categories covered, {{ stride_gap_count }} gap(s))

{{ stride_table }}

{% if stride_gap_count > 0 %}
**Remediation:** The gaps above indicate STRIDE categories not covered by the current scan configuration. Consider adding scanners or rule sets that specifically address these threat categories:
{% for cov in stride_coverage %}{% if not cov.covered %}
- **{{ cov.category }} ({{ cov.id }})**: {{ cov.count }} findings ({{ cov.coverage_pct }}%) — below threshold{% endif %}
{%- endfor %}
{% endif %}
{% endif %}
{% if arch_diagram %}
## Architecture Risk Diagram

{{ arch_diagram }}
{% endif %}
"#;

const EXECUTIVE_TEMPLATE: &str = r#"---
title: ApeGuard Executive Report
scan_id: {{ scan_id }}
date: {{ timestamp }}
target: {{ target }}
---

# ApeGuard Executive Security Report

**Prepared for:** {{ target }}
**Date:** {{ timestamp }}
**Scan ID:** {{ scan_id }}

## Risk Overview

{% if zt_scorecard %}
Your **Zero Trust maturity score** is **{{ zt_scorecard.overall_score }} / {{ zt_scorecard.max_score }}**.
{{ zt_scorecard.pillars_at_advanced_or_higher }} of {{ zt_scorecard.pillars | length }} pillars are at Advanced maturity or higher.

### Maturity by Pillar

| Pillar | Maturity | Score |
|--------|----------|:----:|
{%- for pillar in zt_scorecard.pillars %}
| {{ pillar.name }} | {{ pillar.maturity }} | {{ pillar.score }}/100 |
{%- endfor %}
{% else %}
**Not scored.** A score needs every requested check to have run.
{% endif %}

## Finding Summary

| Severity | Count | Action |
|----------|:-----:|--------|
| Critical | {{ findings_by_severity.critical }} | Immediate remediation required |
| High | {{ findings_by_severity.high }} | Address within current sprint |
| Medium | {{ findings_by_severity.medium }} | Schedule for next iteration |
| Low | {{ findings_by_severity.low }} | Monitor or accept risk |

**Total:** {{ total_findings }} findings across {{ scanners_used | length }} scanners.
{%- if findings_hidden %} **Hidden by filters:** {{ findings_hidden }}.{% endif %}
{%- if scanners_not_run %} **Not run:** {% for s in scanners_not_run %}{{ s.name }} ({{ s.reason }}){% if not loop.last %}, {% endif %}{% endfor %}.{% endif %}

## Top Findings

{% for finding in top_findings %}
- **{{ finding.severity }}** — {{ finding.title }} ({{ finding.file }}{% if finding.line %}:{{ finding.line }}{% endif %}{% if finding.risk %}, risk {{ finding.risk }}/100{% endif %})
{% endfor %}

{% if attack_chains %}
## Top Attack Chains

Findings that are more dangerous together. {{ attack_chains | length }} in total, with a risk from 0 to 10.
{% for chain in top_chains %}
- **Risk {{ chain.risk }}** — {{ chain.description }}
{%- endfor %}
{% endif %}
{% if policy %}
## Policy Results

{{ policy.summary }}.{% if policy.errors %} **{{ policy.errors | length }} failed**, see the technical report.{% endif %}
{% endif %}

{% if has_stride %}
## STRIDE Coverage

**{{ stride_coverage_score }}%** of STRIDE categories covered ({{ stride_covered }}/{{ stride_total_categories }}).

| Category | Coverage |
|----------|:--------:|
{%- for cov in stride_coverage %}
| {{ cov.category }} ({{ cov.id }}) | {% if cov.covered %}✅ {{ cov.coverage_pct }}%{% else %}⚠️ {{ cov.coverage_pct }}%{% endif %} |
{%- endfor %}
{% endif %}
"#;

const ROADMAP_TEMPLATE: &str = r#"---
title: ApeGuard Remediation Roadmap
scan_id: {{ scan_id }}
date: {{ timestamp }}
target: {{ target }}
---

# ApeGuard Remediation Roadmap

## Immediate (Critical — 24-48h)

{% for finding in critical_findings %}
- [ ] **{{ finding.title }}** — {{ finding.file }}{% if finding.line %}:{{ finding.line }}{% endif %}
  - **Scanner:** {{ finding.scanner }}
  - {% if finding.remediation %}{{ finding.remediation }}{% endif %}
{% else %}
*No critical findings.*
{% endfor %}

## Short-term (High — This Sprint)

{% for finding in high_findings %}
- [ ] **{{ finding.title }}** — {{ finding.file }}{% if finding.line %}:{{ finding.line }}{% endif %}
  - {% if finding.remediation %}{{ finding.remediation }}{% endif %}
{% else %}
*No high-severity findings.*
{% endfor %}

{% if arch_diagram %}
## Architecture Risk Diagram

{{ arch_diagram }}
{% endif %}
"#;

/// Generate JSON report output
pub fn generate_json_report(
    summary: &ScanSummary,
    findings: &[CanonicalFinding],
    zt_scorecard: &ZeroTrustScorecard,
    output_dir: &Path,
    arch_diagram: Option<&str>,
    stride_result: Option<&crate::stride::StrideResult>,
    policy_result: Option<&crate::policy::PolicyResult>,
) -> anyhow::Result<std::path::PathBuf> {
    std::fs::create_dir_all(output_dir)?;

    #[derive(serde::Serialize)]
    struct JsonReport<'a> {
        summary: &'a ScanSummary,
        scorecard: Option<&'a ZeroTrustScorecard>,
        arch_diagram: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        stride: Option<&'a crate::stride::StrideResult>,
        #[serde(skip_serializing_if = "Option::is_none")]
        policy: Option<&'a crate::policy::PolicyResult>,
        findings: Vec<JsonFinding<'a>>,
    }

    #[derive(serde::Serialize)]
    struct JsonFinding<'a> {
        id: &'a str,
        scanner: &'a crate::find::ScannerType,
        rule_id: &'a str,
        severity: &'a crate::find::Severity,
        title: &'a str,
        description: &'a str,
        file: &'a std::path::Path,
        line: Option<u32>,
        cwe: Option<&'a str>,
        cvss: Option<f32>,
        remediation: Option<&'a str>,
        zt_pillars: &'a [String],
        #[serde(skip_serializing_if = "Option::is_none")]
        risk_score: Option<&'a crate::find::UnifiedRiskScore>,
    }

    let json_findings: Vec<JsonFinding> = details::most_urgent_first(findings)
        .into_iter()
        .map(|f| JsonFinding {
            id: &f.id,
            scanner: &f.scanner,
            rule_id: &f.rule_id,
            severity: &f.severity,
            title: &f.title,
            description: &f.description,
            file: &f.location.file,
            line: f.location.line,
            cwe: f.cwe.as_deref(),
            cvss: f.cvss,
            remediation: f.remediation.as_deref(),
            zt_pillars: &f.zt_pillars,
            risk_score: f.risk_score.as_ref(),
        })
        .collect();

    let report = JsonReport {
        summary,
        scorecard: shown_scorecard(summary, zt_scorecard),
        arch_diagram,
        stride: stride_result,
        policy: policy_result,
        findings: json_findings,
    };

    let output_path = output_dir.join("apeguard-report.json");
    let json = serde_json::to_string_pretty(&report)?;
    std::fs::write(&output_path, json)?;
    tracing::info!("Generated JSON report: {}", output_path.display());

    Ok(output_path)
}

/// Generate SARIF 2.1.0 report output (Static Analysis Results Interchange Format)
pub fn generate_sarif_report(
    summary: &ScanSummary,
    findings: &[CanonicalFinding],
    zt_scorecard: &ZeroTrustScorecard,
    output_dir: &Path,
    arch_diagram: Option<&str>,
    _stride_result: Option<&crate::stride::StrideResult>,
    _policy_result: Option<&crate::policy::PolicyResult>,
) -> anyhow::Result<std::path::PathBuf> {
    std::fs::create_dir_all(output_dir)?;

    // Build SARIF 2.1.0 compliant structure
    // Empty fields must be left out: the schema doesn't allow null.
    // Reference: https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html
    #[derive(serde::Serialize)]
    struct SarifReport {
        #[serde(rename = "$schema")]
        schema: String,
        version: String,
        runs: Vec<SarifRun>,
    }

    #[derive(serde::Serialize)]
    struct SarifRun {
        tool: SarifTool,
        results: Vec<SarifResult>,
        properties: serde_json::Value,
    }

    #[derive(serde::Serialize)]
    struct SarifTool {
        driver: SarifDriver,
    }

    #[derive(serde::Serialize)]
    struct SarifDriver {
        name: String,
        version: String,
        // SARIF 2.1.0 schema requires camelCase property names.
        #[serde(rename = "informationUri")]
        information_uri: String,
        rules: Vec<SarifRule>,
    }

    #[derive(serde::Serialize)]
    struct SarifRule {
        id: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(rename = "shortDescription")]
        #[serde(skip_serializing_if = "Option::is_none")]
        short_description: Option<SarifMessage>,
        #[serde(rename = "fullDescription")]
        #[serde(skip_serializing_if = "Option::is_none")]
        full_description: Option<SarifMessage>,
        #[serde(rename = "defaultConfiguration")]
        default_configuration: SarifDefaultConfig,
        #[serde(skip_serializing_if = "Option::is_none")]
        properties: Option<serde_json::Value>,
    }

    #[derive(serde::Serialize)]
    struct SarifDefaultConfig {
        level: String,
    }

    #[derive(serde::Serialize)]
    struct SarifMessage {
        text: String,
    }

    #[derive(serde::Serialize)]
    struct SarifResult {
        #[serde(rename = "ruleId")]
        rule_id: String,
        #[serde(rename = "ruleIndex")]
        rule_index: usize,
        level: String,
        message: SarifMessage,
        locations: Vec<SarifLocation>,
        #[serde(skip_serializing_if = "Option::is_none")]
        properties: Option<serde_json::Value>,
    }

    #[derive(serde::Serialize)]
    struct SarifLocation {
        #[serde(rename = "physicalLocation")]
        physical_location: SarifPhysicalLocation,
    }

    #[derive(serde::Serialize)]
    struct SarifPhysicalLocation {
        #[serde(rename = "artifactLocation")]
        artifact_location: SarifArtifactLocation,
        #[serde(skip_serializing_if = "Option::is_none")]
        region: Option<SarifRegion>,
    }

    #[derive(serde::Serialize)]
    struct SarifArtifactLocation {
        uri: String,
    }

    #[derive(serde::Serialize)]
    struct SarifRegion {
        #[serde(rename = "startLine")]
        start_line: usize,
    }

    // Collect unique rules
    let mut rule_ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    rule_ids.sort();
    rule_ids.dedup();

    let rules: Vec<SarifRule> = rule_ids
        .iter()
        .filter_map(|id| {
            let f = findings.iter().find(|f| f.rule_id == *id)?;
            let severity_str = format!("{:?}", f.severity);
            let level = match f.severity {
                crate::find::Severity::Critical | crate::find::Severity::High => "error",
                crate::find::Severity::Medium => "warning",
                crate::find::Severity::Low | crate::find::Severity::Info => "note",
            };
            Some(SarifRule {
                id: format!(
                    "apeguard/{}/{}",
                    format!("{:?}", f.scanner).to_lowercase(),
                    id
                ),
                name: Some(f.title.clone()),
                short_description: Some(SarifMessage {
                    text: f.description.clone(),
                }),
                full_description: None,
                default_configuration: SarifDefaultConfig {
                    level: level.to_string(),
                },
                properties: Some(json!({
                    "severity": severity_str,
                    "scanner": format!("{:?}", f.scanner),
                    "zt_pillars": f.zt_pillars,
                })),
            })
        })
        .collect();

    let results: Vec<SarifResult> = findings
        .iter()
        .map(|f| {
            let rule_index = rule_ids
                .iter()
                .position(|r| *r == f.rule_id.as_str())
                .unwrap_or(0);
            let level = match f.severity {
                crate::find::Severity::Critical | crate::find::Severity::High => "error",
                crate::find::Severity::Medium => "warning",
                crate::find::Severity::Low | crate::find::Severity::Info => "note",
            };
            SarifResult {
                rule_id: rules
                    .get(rule_index)
                    .map_or_else(|| f.rule_id.clone(), |rule| rule.id.clone()),
                rule_index,
                level: level.to_string(),
                message: SarifMessage {
                    text: format!("{:?}: {}", f.severity, f.title),
                },
                locations: vec![SarifLocation {
                    physical_location: SarifPhysicalLocation {
                        artifact_location: SarifArtifactLocation {
                            uri: f.location.file.to_string_lossy().to_string(),
                        },
                        region: f.location.line.filter(|l| *l > 0).map(|l| SarifRegion {
                            start_line: l as usize,
                        }),
                    },
                }],
                properties: Some(json!({
                    "scanner": format!("{:?}", f.scanner),
                    "zt_pillars": f.zt_pillars,
                    "cwe": f.cwe,
                    "cvss": f.cvss,
                })),
            }
        })
        .collect();

    let report = SarifReport {
        schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json".to_string(),
        version: "2.1.0".to_string(),
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "ApeGuard".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    information_uri: "https://github.com/pirateape/ape-guard".to_string(),
                    rules,
                },
            },
            results,
            properties: json!({
                "apeguard": {
                    "zt_scorecard": shown_scorecard(summary, zt_scorecard),
                    "scanners_not_run": summary.scanners_not_run,
                    "findings_hidden": summary.findings_hidden,
                    "scan_target": summary.target,
                    "scan_id": summary.scan_id,
                    "arch_diagram": arch_diagram,
                }
            }),
        }],
    };

    let output_path = output_dir.join("apeguard-report.sarif");
    let json = serde_json::to_string_pretty(&report)?;
    std::fs::write(&output_path, json)?;
    tracing::info!("Generated SARIF report: {}", output_path.display());

    Ok(output_path)
}

/// Generate a self-contained HTML report with inline CSS
pub fn generate_html_report(
    summary: &ScanSummary,
    findings: &[CanonicalFinding],
    zt_scorecard: &ZeroTrustScorecard,
    output_dir: &Path,
    arch_diagram: Option<&str>,
    stride_result: Option<&crate::stride::StrideResult>,
    policy_result: Option<&crate::policy::PolicyResult>,
) -> anyhow::Result<std::path::PathBuf> {
    std::fs::create_dir_all(output_dir)?;

    let mut tera = Tera::default();
    tera.add_raw_template("report.html", HTML_TEMPLATE)?;

    // Enrich findings for template
    let enriched_findings: Vec<_> = details::most_urgent_first(findings)
        .into_iter()
        .map(|f| {
            let mitre = crate::normalize::mitre_mapping(f);
            EnrichedFinding {
                id: &f.id,
                scanner: &f.scanner,
                rule_id: f.rule_id.clone(),
                severity: &f.severity,
                title: f.title.clone(),
                description: f.description.clone(),
                file: &f.location.file,
                line: f.location.line,
                cwe: f.cwe.as_deref(),
                cvss: f.cvss,
                risk: details::risk_percent(f),
                remediation: f.remediation.clone(),
                zt_pillars: &f.zt_pillars,
                mitre_tactics: mitre,
                cross_refs: format_cross_refs(&f.cross_refs),
            }
        })
        .collect();

    let mut context = Context::new();
    context.insert("scan_id", &summary.scan_id);
    context.insert("timestamp", &summary.timestamp);
    context.insert("target", &summary.target);
    context.insert("duration_seconds", &summary.duration_seconds);
    context.insert("total_findings", &summary.total_findings);
    context.insert("findings_by_severity", &summary.findings_by_severity);
    context.insert("scanners_used", &summary.scanners_used);
    context.insert("scanners_not_run", &summary.scanners_not_run);
    context.insert("findings_hidden", &summary.findings_hidden);
    context.insert("zt_scorecard", &shown_scorecard(summary, zt_scorecard));
    context.insert("findings", &enriched_findings);
    context.insert("arch_diagram", &arch_diagram.unwrap_or(""));
    context.insert("apeguard_version", env!("CARGO_PKG_VERSION"));

    // STRIDE coverage for HTML report
    if let Some(sr) = stride_result {
        let has_stride = true;
        context.insert("has_stride", &has_stride);
        context.insert(
            "stride_coverage_score",
            &((sr.coverage_score * 100.0).round() as u32),
        );
        context.insert("stride_covered", &sr.covered_categories);
        context.insert("stride_total_categories", &6usize);
        context.insert("stride_gap_count", &sr.gaps.len());

        let stride_coverage_json: Vec<serde_json::Value> = sr
            .coverage
            .iter()
            .map(|c| {
                serde_json::json!({
                    "category": c.category.label(),
                    "id": c.category.id(),
                    "count": c.finding_count,
                    "coverage_pct": format!("{:.1}", c.coverage_ratio * 100.0),
                    "covered": c.covered,
                })
            })
            .collect();
        context.insert("stride_coverage", &stride_coverage_json);
    } else {
        let has_stride = false;
        context.insert("has_stride", &has_stride);
    }

    // The template escapes HTML itself
    let as_is: fn(&str) -> String = str::to_string;
    context.insert("attack_chains", &details::attack_chains(summary, as_is));
    let policy = details::policy_results(policy_result, findings, as_is);
    context.insert("policy", &policy);
    context.insert("radar", &details::radar_chart(zt_scorecard));
    context.insert(
        "severity_bars",
        &details::severity_chart(&summary.findings_by_severity),
    );

    let rendered = tera.render("report.html", &context)?;

    let output_path = output_dir.join("apeguard-report.html");
    std::fs::write(&output_path, rendered)?;
    tracing::info!("Generated HTML report: {}", output_path.display());

    Ok(output_path)
}

const HTML_TEMPLATE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ApeGuard Report — {{ target }}</title>
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  :root {
    --bg: #0d1117; --surface: #161b22; --border: #30363d;
    --text: #e6edf3; --text-muted: #8b949e; --accent: #58a6ff;
    --critical: #f85149; --high: #d29922; --medium: #a371f7;
    --low: #58a6ff; --info: #8b949e;
    --success: #3fb950; --card-radius: 8px;
  }
  body { font-family: -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; padding: 0; }
  .container { max-width: 1200px; margin: 0 auto; padding: 32px 20px; }
  header { border-bottom: 1px solid var(--border); padding-bottom: 24px; margin-bottom: 32px; }
  header h1 { font-size: 1.8rem; color: var(--accent); margin-bottom: 8px; display: flex; align-items: center; gap: 10px; }
  header .shield { width: 32px; height: 32px; background: var(--accent); border-radius: 6px; display: inline-flex; align-items: center; justify-content: center; font-size: 18px; color: #fff; }
  .meta { color: var(--text-muted); font-size: 0.9rem; display: flex; flex-wrap: wrap; gap: 20px; }
  .meta span { display: inline-flex; align-items: center; gap: 4px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin-bottom: 32px; }
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--card-radius); padding: 20px; text-align: center; }
  .card .value { font-size: 2rem; font-weight: 600; color: var(--accent); }
  .card .label { font-size: 0.8rem; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.5px; margin-top: 4px; }
  .card.critical .value { color: var(--critical); }
  .card.high .value { color: var(--high); }
  .card.medium .value { color: var(--medium); }
  .card.low .value { color: var(--low); }
  .card.info .value { color: var(--info); }
  .chart-row { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 32px; }
  .chart-box { background: var(--surface); border: 1px solid var(--border); border-radius: var(--card-radius); padding: 20px; }
  .chart-box h3 { color: var(--accent); font-size: 1rem; margin-bottom: 12px; }
  .chart-box svg { width: 100%; height: auto; }
  h2 { font-size: 1.3rem; margin: 24px 0 16px; color: var(--accent); border-bottom: 1px solid var(--border); padding-bottom: 8px; }
  table { width: 100%; border-collapse: collapse; margin-bottom: 24px; background: var(--surface); border: 1px solid var(--border); border-radius: var(--card-radius); overflow: hidden; }
  th, td { padding: 10px 14px; text-align: left; border-bottom: 1px solid var(--border); font-size: 0.9rem; }
  th { background: #1c2128; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.4px; font-size: 0.78rem; font-weight: 600; }
  tr:last-child td { border-bottom: none; }
  .severity-badge { display: inline-block; padding: 2px 8px; border-radius: 12px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; letter-spacing: 0.3px; }
  .severity-Critical { background: rgba(248,81,73,0.15); color: var(--critical); }
  .severity-High { background: rgba(210,153,34,0.15); color: var(--high); }
  .severity-Medium { background: rgba(163,113,247,0.15); color: var(--medium); }
  .severity-Low { background: rgba(88,166,255,0.15); color: var(--low); }
  .severity-Info { background: rgba(139,148,158,0.15); color: var(--info); }
  code { font-family: "SFMono-Regular",Consolas,"Liberation Mono",Menlo,monospace; background: #1c2128; padding: 2px 6px; border-radius: 4px; font-size: 0.85rem; }
  .finding-title { font-weight: 600; }
  .scorecard-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); gap: 16px; margin-bottom: 24px; }
  .pillar-card { background: var(--surface); border: 1px solid var(--border); border-radius: var(--card-radius); padding: 16px; }
  .pillar-card .pillar-name { font-weight: 600; margin-bottom: 4px; }
  .pillar-card .pillar-score { font-size: 1.5rem; font-weight: 600; color: var(--accent); }
  .pillar-card .pillar-gaps { font-size: 0.8rem; color: var(--text-muted); }
  .progress-bar { height: 6px; background: #1c2128; border-radius: 3px; margin-top: 8px; overflow: hidden; }
  .progress-bar .fill { height: 100%; border-radius: 3px; transition: width 0.6s ease; }
  .maturity-Baseline { color: var(--critical); }
  .maturity-Advanced { color: var(--high); }
  .maturity-Adaptive { color: var(--success); }
  .fill-Baseline { background: var(--critical); }
  .fill-Advanced { background: var(--high); }
  .fill-Adaptive { background: var(--success); }
  .bar-Critical { fill: var(--critical); }
  .bar-High { fill: var(--high); }
  .bar-Medium { fill: var(--medium); }
  .bar-Low { fill: var(--low); }
  .bar-Info { fill: var(--info); }
  .chain { background: var(--surface); border: 1px solid var(--border); border-radius: var(--card-radius); padding: 16px 20px; margin-bottom: 16px; }
  .chain ol { margin: 8px 0 8px 20px; }
  .arch-diagram { background: var(--surface); border: 1px solid var(--border); border-radius: var(--card-radius); padding: 20px; margin-bottom: 24px; overflow-x: auto; }
  .arch-diagram pre { font-family: "SFMono-Regular",Consolas,monospace; font-size: 0.85rem; color: var(--text-muted); white-space: pre-wrap; }
  .pillar-tag { display: inline-block; padding: 1px 6px; border-radius: 4px; font-size: 0.7rem; background: rgba(88,166,255,0.1); color: var(--accent); margin: 1px; }
  @media (max-width: 800px) { .chart-row { grid-template-columns: 1fr; } }
  @media (max-width: 600px) { .cards { grid-template-columns: repeat(2, 1fr); } .scorecard-grid { grid-template-columns: 1fr; } }
  footer { text-align: center; padding: 24px; color: var(--text-muted); font-size: 0.8rem; border-top: 1px solid var(--border); margin-top: 32px; }
</style>
</head>
<body>
<div class="container">
  <header>
    <h1><span class="shield">&#x1F6E1;</span>ApeGuard Security Report</h1>
    <div class="meta">
      <span>&#x1F4CB; Scan: <code>{{ scan_id }}</code></span>
      <span>&#x1F4C5; {{ timestamp }}</span>
      <span>&#x1F4E6; Target: <code>{{ target }}</code></span>
      <span>&#x23F1; {{ duration_seconds }}s</span>
    </div>
  </header>

  <div class="cards">
    <div class="card"><div class="value">{{ total_findings }}</div><div class="label">Total Findings</div></div>
    <div class="card critical"><div class="value">{{ findings_by_severity.critical }}</div><div class="label">Critical</div></div>
    <div class="card high"><div class="value">{{ findings_by_severity.high }}</div><div class="label">High</div></div>
    <div class="card medium"><div class="value">{{ findings_by_severity.medium }}</div><div class="label">Medium</div></div>
    <div class="card low"><div class="value">{{ findings_by_severity.low }}</div><div class="label">Low</div></div>
  </div>

  <div class="chart-row">
    {% if zt_scorecard %}
    <div class="chart-box">
      <h3>Zero Trust Pillar Radar</h3>
      <svg id="radarChart" viewBox="-60 0 520 400" role="img" aria-label="Score of each Zero Trust pillar" xmlns="http://www.w3.org/2000/svg">
        {% for ring in radar.rings %}<polygon points="{{ ring }}" fill="none" stroke="#30363d" />{% endfor %}
        {% for p in radar.pillars %}<line x1="200" y1="200" x2="{{ p.axis[0] }}" y2="{{ p.axis[1] }}" stroke="#30363d" />{% endfor %}
        <polygon points="{{ radar.scores }}" fill="rgba(88,166,255,0.2)" stroke="#58a6ff" stroke-width="2" />
        {% for p in radar.pillars %}
        <circle cx="{{ p.dot[0] }}" cy="{{ p.dot[1] }}" r="4" fill="#58a6ff" />
        <text x="{{ p.label[0] }}" y="{{ p.label[1] }}" fill="#8b949e" font-size="12" text-anchor="{{ p.anchor }}" dominant-baseline="middle">{{ p.name }}</text>
        {% endfor %}
      </svg>
    </div>
    {% endif %}
    <div class="chart-box">
      <h3>Severity Distribution</h3>
      <svg id="severityChart" viewBox="0 0 400 250" role="img" aria-label="Number of findings of each severity" xmlns="http://www.w3.org/2000/svg">
        {% for bar in severity_bars %}
        <rect x="{{ bar.x }}" y="{{ bar.y }}" width="50" height="{{ bar.height }}" class="bar-{{ bar.name }}" rx="4" />
        <text x="{{ bar.middle }}" y="{{ bar.label_y }}" class="bar-{{ bar.name }}" font-size="14" font-weight="bold" text-anchor="middle">{{ bar.count }}</text>
        <text x="{{ bar.middle }}" y="210" fill="#8b949e" font-size="12" text-anchor="middle">{{ bar.name }}</text>
        {% endfor %}
        <line x1="30" y1="190" x2="380" y2="190" stroke="#30363d" />
      </svg>
    </div>
  </div>

  {% if zt_scorecard %}
  <h2>Zero Trust Scorecard</h2>
  <div class="meta" style="margin-bottom:12px;">
    <span>Score: <strong>{{ zt_scorecard.overall_score }} / {{ zt_scorecard.max_score }}</strong></span>
    <span>Pillars at Advanced+: <strong>{{ zt_scorecard.pillars_at_advanced_or_higher }} / {{ zt_scorecard.pillars | length }}</strong></span>
  </div>
  <div class="scorecard-grid">
    {% for pillar in zt_scorecard.pillars %}
    <div class="pillar-card">
      <div class="pillar-name">{{ pillar.name }}</div>
      <div class="pillar-score maturity-{{ pillar.maturity }}">{{ pillar.score }}/100</div>
      <div class="pillar-gaps">Maturity: <span class="maturity-{{ pillar.maturity }}">{{ pillar.maturity }}</span> &middot; {{ pillar.gap_count }} gaps</div>
      <div class="progress-bar"><div class="fill fill-{{ pillar.maturity }}" style="width:{{ pillar.score }}%"></div></div>
    </div>
    {% endfor %}
  </div>
  {% else %}
  <p><strong>Not scored.</strong> A score needs every requested check to have run.</p>
  {% endif %}
  {% if scanners_not_run %}
  <p><strong>Not run:</strong> {% for s in scanners_not_run %}{{ s.name }} ({{ s.reason }}){% if not loop.last %}, {% endif %}{% endfor %}</p>
  {% endif %}

  {% if findings_hidden %}
  <p><strong>Hidden by filters:</strong> {{ findings_hidden }}</p>
  {% endif %}

  {% if arch_diagram %}
  <h2>Architecture Risk Diagram</h2>
  <div class="arch-diagram"><pre>{{ arch_diagram }}</pre></div>
  {% endif %}

  {% if has_stride %}
  <h2>STRIDE Threat Model Coverage</h2>
  <p>Coverage Score: <strong>{{ stride_coverage_score }}%</strong> ({{ stride_covered }}/{{ stride_total_categories }} categories covered, {{ stride_gap_count }} gap(s))</p>
  <table>
    <thead><tr><th>Category</th><th>Findings</th><th>Coverage</th></tr></thead>
    <tbody>
    {% for cov in stride_coverage %}<tr><td>{{ cov.category }} ({{ cov.id }})</td><td>{{ cov.count }}</td><td>{{ cov.coverage_pct }}%{% if not cov.covered %} (gap){% endif %}</td></tr>{% endfor %}
    </tbody>
  </table>
  {% if stride_gap_count > 0 %}
  <h3>Gaps</h3>
  <ul>
  {% for cov in stride_coverage %}{% if not cov.covered %}
    <li><strong>{{ cov.category }} ({{ cov.id }})</strong>: {{ cov.count }} findings ({{ cov.coverage_pct }}%)</li>
  {% endif %}{% endfor %}
  </ul>
  {% endif %}
  {% endif %}

  <h2>Findings ({{ total_findings }})</h2>
  <table>
    <thead>
      <tr><th>Severity</th><th>Risk</th><th>Finding</th><th>File</th><th>Scanner</th><th>Remediation</th></tr>
    </thead>
    <tbody>
    {% for finding in findings %}
      <tr>
        <td><span class="severity-badge severity-{{ finding.severity }}">{{ finding.severity }}</span></td>
        <td>{% if finding.risk %}{{ finding.risk }}{% else %}—{% endif %}</td>
        <td>
          <div class="finding-title">{{ finding.title }}</div>
          <div style="font-size:0.8rem;color:var(--text-muted);">{{ finding.description }}</div>
          {% if finding.zt_pillars %}<div style="margin-top:4px;">{% for p in finding.zt_pillars %}<span class="pillar-tag">{{ p }}</span>{% endfor %}</div>{% endif %}
          {% if finding.cwe %}<div style="font-size:0.75rem;color:var(--text-muted);margin-top:2px;">{{ finding.cwe }}</div>{% endif %}
        </td>
        <td><code>{{ finding.file }}</code>{% if finding.line %}:{{ finding.line }}{% endif %}</td>
        <td><code>{{ finding.scanner }}</code></td>
        <td style="font-size:0.85rem;">{{ finding.remediation | default(value="—") }}</td>
      </tr>
    {% endfor %}
    </tbody>
  </table>

  {% if attack_chains %}
  <h2>Attack Chains ({{ attack_chains | length }})</h2>
  <p style="margin-bottom:12px;">Findings that are more dangerous together. The risk goes from 0 to 10.</p>
  {% for chain in attack_chains %}
  <div class="chain">
    <strong>{{ chain.id }} &middot; risk {{ chain.risk }}</strong>
    <p>{{ chain.description }}</p>
    <ol>{% for step in chain.steps %}<li>{{ step }}</li>{% endfor %}</ol>
    <p><strong>Recommendation:</strong> {{ chain.recommendation }}</p>
  </div>
  {% endfor %}
  {% endif %}

  {% if policy %}
  <h2>Policy Results</h2>
  <p>{{ policy.summary }}.</p>
  {% for error in policy.errors %}<p><strong>A policy failed:</strong> {{ error }}</p>{% endfor %}
  {% if policy.actions %}
  <table>
    <thead><tr><th>Finding</th><th>Action</th><th>Details</th></tr></thead>
    <tbody>
    {% for a in policy.actions %}<tr><td>{{ a.finding }}</td><td>{{ a.action }}</td><td>{{ a.details }}</td></tr>{% endfor %}
    </tbody>
  </table>
  {% endif %}
  {% endif %}

  <footer>Generated by ApeGuard v{{ apeguard_version }} &mdash; {{ timestamp }}</footer>
</div>
</body>
</html>"##;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::find::{
        CanonicalFinding, Confidence, FindingLocation, FindingsBySeverity, GapAnalysis, GapLevel,
        MaturityTier, PillarScore, PostureClassification, ScanSummary, ScannerType, Severity,
        ZeroTrustScorecard,
    };
    use std::path::PathBuf;

    fn empty_scorecard() -> ZeroTrustScorecard {
        ZeroTrustScorecard {
            overall_score: 0,
            max_score: 100,
            pillars: vec![],
            pillars_at_advanced_or_higher: 0,
            target_maturity: MaturityTier::Baseline,
            classification: PostureClassification::Initial,
            gap_analysis: vec![],
        }
    }

    fn create_test_context() -> (ScanSummary, ZeroTrustScorecard, Vec<CanonicalFinding>) {
        let findings = vec![
            CanonicalFinding {
                id: "F-1".to_string(),
                scanner: ScannerType::Gitleaks,
                scanner_version: None,
                rule_id: "secret-rule".to_string(),
                severity: Severity::Critical,
                confidence: Confidence::Certain,
                title: "Hardcoded Secret".to_string(),
                description: "Found a secret in .env".to_string(),
                location: FindingLocation {
                    file: PathBuf::from(".env"),
                    line: Some(1),
                    column: None,
                    commit: None,
                    author: None,
                    snippet: Some("KEY=123".to_string()),
                },
                cwe: Some("CWE-798".to_string()),
                cvss: Some(9.8),
                remediation: Some("Rotate the secret".to_string()),
                fix_effort: None,
                evidence: None,
                tags: vec!["env".to_string()],
                zt_pillars: vec!["Identity".to_string()],
                cross_refs: vec![],
                grade: None,
                risk_score: None,
                reachable: None,
            },
            CanonicalFinding {
                id: "F-2".to_string(),
                scanner: ScannerType::Semgrep,
                scanner_version: None,
                rule_id: "sql-inj".to_string(),
                severity: Severity::High,
                confidence: Confidence::Firm,
                title: "SQL Injection".to_string(),
                description: "Possible SQL injection".to_string(),
                location: FindingLocation {
                    file: PathBuf::from("app.py"),
                    line: Some(42),
                    column: None,
                    commit: None,
                    author: None,
                    snippet: None,
                },
                cwe: Some("CWE-89".to_string()),
                cvss: Some(8.0),
                remediation: None,
                fix_effort: None,
                evidence: None,
                tags: vec![],
                zt_pillars: vec![],
                cross_refs: vec![],
                grade: None,
                risk_score: None,
                reachable: None,
            },
        ];

        let scorecard = ZeroTrustScorecard {
            overall_score: 45,
            max_score: 100,
            pillars: vec![PillarScore {
                name: "Identity".to_string(),
                maturity: MaturityTier::Baseline,
                gap_count: 2,
                score: 20,
            }],
            pillars_at_advanced_or_higher: 0,
            target_maturity: MaturityTier::Advanced,
            classification: PostureClassification::Initial,
            gap_analysis: vec![GapAnalysis {
                pillar: "Identity".to_string(),
                current_maturity: MaturityTier::Baseline,
                target_maturity: MaturityTier::Advanced,
                gap: GapLevel::Large,
                blocking_findings: 1,
                total_deduction: 80,
                findings_by_severity: FindingsBySeverity {
                    critical: 1,
                    high: 0,
                    medium: 0,
                    low: 0,
                    info: 0,
                },
                recommendations: vec!["Enable MFA".to_string()],
            }],
        };

        let summary = ScanSummary {
            scan_id: "test-scan".to_string(),
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            target: "test-repo".to_string(),
            target_hash: "abc123hash".to_string(),
            duration_seconds: 120.0,
            total_findings: 2,
            findings_by_severity: FindingsBySeverity {
                critical: 1,
                high: 1,
                medium: 0,
                low: 0,
                info: 0,
            },
            scanners_used: vec!["Gitleaks".to_string(), "Semgrep".to_string()],
            scanners_not_run: vec![],
            findings_hidden: None,
            zt_scorecard: Some(scorecard.clone()),
            attack_chains: vec![],
        };

        (summary, scorecard, findings)
    }

    #[test]
    fn test_generate_all_reports_creates_files() {
        let (summary, scorecard, findings) = create_test_context();
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let paths = generate_all_reports(
            &summary,
            &findings,
            &scorecard,
            output_dir,
            None,
            &[],
            None,
            None,
        )
        .expect("Failed to generate all reports");

        assert_eq!(paths.len(), 3);
        assert!(paths[0]
            .to_str()
            .expect("report test: path 0 is not valid UTF-8")
            .contains("technical-report.md"));
        assert!(paths[1]
            .to_str()
            .expect("report test: path 1 is not valid UTF-8")
            .contains("executive-report.md"));
        assert!(paths[2]
            .to_str()
            .expect("report test: path 2 is not valid UTF-8")
            .contains("roadmap-report.md"));

        for path in &paths {
            assert!(path.exists(), "Report file does not exist: {:?}", path);
            let content =
                std::fs::read_to_string(path).expect("report test: failed to read output file");
            assert!(!content.is_empty());
        }
    }

    /// All reports of a scan with an attack chain and a policy, by file name
    fn reports_with_details() -> std::collections::HashMap<String, String> {
        let (mut summary, scorecard, mut findings) = create_test_context();
        findings.reverse();
        findings[1].title = "a | b\n# <b>title".to_string();
        findings[1].risk_score = Some(crate::find::UnifiedRiskScore {
            overall: 0.77,
            dimensions: crate::find::RiskDimensions {
                severity: 1.0,
                confidence: 1.0,
                context: 1.0,
                chain: 1.0,
                zt_pillars: 1.0,
                grade: 1.0,
            },
            score_confidence: 1.0,
        });
        let chain = |id: &str, risk_score| crate::find::AttackChain {
            id: id.to_string(),
            risk_score,
            description: format!("Chain {id}"),
            steps: vec!["First <i>step".to_string()],
            finding_ids: vec!["F-1".to_string()],
            recommendation: "Fix it".to_string(),
        };
        summary.attack_chains = vec![chain("AC-001", 2.0), chain("AC-002", 9.0)];
        let policy: crate::policy::PolicyResult = serde_json::from_value(json!({
            "enabled": true, "policies_loaded": 1, "policy_files": [], "errors": ["bad rule"],
            "actions_applied": [{"finding_id": "F-1", "action": "escalate", "severity": "Critical"}],
            "blocked_count": 0, "escalated_count": 1, "downgraded_count": 0,
            "flagged_count": 0, "tagged_count": 0,
        }))
        .expect("policy result");

        let tmp = tempfile::tempdir().expect("temp dir");
        let (dir, policy) = (tmp.path(), Some(&policy));
        generate_all_reports(
            &summary,
            &findings,
            &scorecard,
            dir,
            None,
            &[],
            None,
            policy,
        )
        .expect("markdown");
        generate_html_report(&summary, &findings, &scorecard, dir, None, None, policy)
            .expect("html");
        generate_json_report(&summary, &findings, &scorecard, dir, None, None, policy)
            .expect("json");
        std::fs::read_dir(dir)
            .expect("reports")
            .map(|entry| {
                let path = entry.expect("entry").path();
                let name = path.file_name().expect("name").to_string_lossy();
                (
                    name.to_string(),
                    std::fs::read_to_string(&path).expect("text"),
                )
            })
            .collect()
    }

    #[test]
    fn every_report_starts_with_the_most_severe_finding() {
        for (name, text) in reports_with_details() {
            if name == "apeguard-report.json" {
                let report: serde_json::Value = serde_json::from_str(&text).expect("json");
                assert_eq!(report["findings"][0]["severity"], "Critical");
                continue;
            }
            let critical = text.find("\\>title").or(text.find("&gt;title"));
            assert!(critical.is_some(), "{name}");
            assert!(critical < text.find("SQL Injection"), "{name}");
        }
    }

    #[test]
    fn reports_show_chains_risk_and_policies() {
        let reports = reports_with_details();
        let technical = &reports["technical-report.md"];
        let executive = &reports["executive-report.md"];
        let html = &reports["apeguard-report.html"];
        for text in [technical, executive, html] {
            let (low, high) = (text.find("Chain AC-001"), text.find("Chain AC-002"));
            assert!(high.is_some() && high < low, "highest risk first");
            assert!(text.contains("1 policy file(s) loaded, 1 escalated"));
        }
        assert!(technical.contains("**Risk score:** 77/100"));
        assert!(executive.contains("risk 77/100"));
        assert!(technical.contains("**A policy failed:** bad rule"));
        assert!(html.contains("bad rule"));
        // Text from the scanned code stays text, in one table cell
        assert!(technical.contains("| a \\| b \\# \\<b\\>title | Escalate | to Critical |"));
        assert!(technical.contains("1. First \\<i\\>step"));
        assert!(!html.contains("<i>step"));
        let json: serde_json::Value =
            serde_json::from_str(&reports["apeguard-report.json"]).expect("json");
        assert!(json["findings"][0]["risk_score"]["overall"].is_number());
    }

    #[test]
    fn html_charts_need_no_script() {
        let html = &reports_with_details()["apeguard-report.html"];
        // The page's own security policy blocks scripts
        assert!(html.contains("default-src 'none'") && !html.contains("<script"));
        assert!(
            html.contains(r#"<circle cx="200.0" cy="170.0""#),
            "Identity scores 20"
        );
        assert!(html.contains(r#"height="160.0" class="bar-Critical""#));
        assert!(html.contains(r#"height="0.0" class="bar-Low""#));
    }

    #[test]
    fn test_generate_selected_report_types() {
        let (summary, scorecard, findings) = create_test_context();
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let paths = generate_all_reports(
            &summary,
            &findings,
            &scorecard,
            output_dir,
            None,
            &[ReportType::Executive],
            None,
            None,
        )
        .expect("Failed to generate reports");

        assert_eq!(paths.len(), 1);
        assert!(paths[0]
            .to_str()
            .expect("report test: path 0 is not valid UTF-8")
            .contains("executive-report.md"));
        assert!(paths[0].exists());
    }

    #[test]
    fn test_generate_json_report_format() {
        let (summary, scorecard, findings) = create_test_context();
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let path = generate_json_report(
            &summary, &findings, &scorecard, output_dir, None, None, None,
        )
        .expect("Failed to generate JSON report");

        assert!(path.exists());
        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        let json: serde_json::Value =
            serde_json::from_str(&content).expect("report test: failed to parse JSON");

        assert_eq!(json["summary"]["scan_id"], "test-scan");
        assert_eq!(
            json["findings"]
                .as_array()
                .expect("report test: findings key missing or not array")
                .len(),
            2
        );
        assert_eq!(json["findings"][0]["severity"], "Critical");
    }

    #[test]
    fn test_generate_json_report_with_arch_diagram() {
        let (summary, scorecard, findings) = create_test_context();
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let path = generate_json_report(
            &summary,
            &findings,
            &scorecard,
            output_dir,
            Some("graph TD; A-->B;"),
            None,
            None,
        )
        .expect("Failed to generate JSON report");

        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        let json: serde_json::Value =
            serde_json::from_str(&content).expect("report test: failed to parse JSON");
        assert_eq!(json["arch_diagram"], "graph TD; A-->B;");
    }

    #[test]
    fn test_generate_sarif_report_format() {
        let (summary, scorecard, findings) = create_test_context();
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let path = generate_sarif_report(
            &summary, &findings, &scorecard, output_dir, None, None, None,
        )
        .expect("Failed to generate SARIF report");

        assert!(path.exists());
        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        let json: serde_json::Value =
            serde_json::from_str(&content).expect("report test: failed to parse JSON");

        assert_eq!(json["version"], "2.1.0");
        assert_eq!(json["runs"][0]["tool"]["driver"]["name"], "ApeGuard");
        assert!(json["$schema"]
            .as_str()
            .unwrap()
            .contains("sarif-schema-2.1.0"));

        // SARIF 2.1.0 requires camelCase property names; GitHub's SARIF
        // validator rejects snake_case as "additional property".
        let driver = &json["runs"][0]["tool"]["driver"];
        assert!(
            driver.get("informationUri").is_some(),
            "driver.informationUri must be camelCase"
        );
        assert!(driver.get("information_uri").is_none());
        if let Some(rule) = driver["rules"].as_array().and_then(|r| r.first()) {
            assert!(rule.get("ruleId").is_none() && rule.get("id").is_some());
            if rule.get("shortDescription").is_some() {
                assert!(rule.get("short_description").is_none());
            }
        }
        if let Some(result) = json["runs"][0]["results"]
            .as_array()
            .and_then(|r| r.first())
        {
            assert!(
                result.get("ruleId").is_some(),
                "result.ruleId must be camelCase"
            );
            assert!(
                result.get("ruleIndex").is_some(),
                "result.ruleIndex must be camelCase"
            );
            assert!(result.get("rule_id").is_none());
            if let Some(loc) = result["locations"].as_array().and_then(|l| l.first()) {
                assert!(loc.get("physicalLocation").is_some());
                if let Some(phys) = loc.get("physicalLocation") {
                    assert!(phys.get("artifactLocation").is_some());
                    if let Some(region) = phys.get("region") {
                        assert!(region.get("startLine").is_some());
                    }
                }
            }
        }
    }

    #[test]
    fn test_generate_sarif_report_with_arch_diagram() {
        let (summary, scorecard, findings) = create_test_context();
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let path = generate_sarif_report(
            &summary,
            &findings,
            &scorecard,
            output_dir,
            Some("graph LR; A-->C;"),
            None,
            None,
        )
        .expect("Failed to generate SARIF report");

        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        let json: serde_json::Value =
            serde_json::from_str(&content).expect("report test: failed to parse JSON");
        assert_eq!(
            json["runs"][0]["properties"]["apeguard"]["arch_diagram"],
            "graph LR; A-->C;"
        );
    }

    #[test]
    fn test_generate_report_technical_contains_findings() {
        let (summary, scorecard, findings) = create_test_context();
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let path = generate_report(
            &ReportType::Technical,
            &summary,
            &findings,
            &scorecard,
            output_dir,
            None,
            None,
            None,
        )
        .expect("Failed to generate technical report");

        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        assert!(content.contains("Hardcoded Secret"));
        assert!(content.contains("SQL Injection"));
        assert!(content.contains("CWE-798"));
        assert!(content.contains("Identity"));
    }

    #[test]
    fn test_generate_report_executive_contains_summary() {
        let (summary, scorecard, findings) = create_test_context();
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let path = generate_report(
            &ReportType::Executive,
            &summary,
            &findings,
            &scorecard,
            output_dir,
            None,
            None,
            None,
        )
        .expect("Failed to generate executive report");

        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        assert!(content.contains("Executive Security Report"));
        assert!(content.contains("45 / 100"));
        assert!(content.contains("2 findings across 2 scanners"));
    }

    #[test]
    fn test_generate_report_roadmap_contains_remediation() {
        let (summary, scorecard, findings) = create_test_context();
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let path = generate_report(
            &ReportType::Roadmap,
            &summary,
            &findings,
            &scorecard,
            output_dir,
            None,
            None,
            None,
        )
        .expect("Failed to generate roadmap report");

        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        assert!(content.contains("Remediation Roadmap"));
        assert!(content.contains("Rotate the secret"));
    }

    #[test]
    fn test_generate_report_with_arch_diagram_appears() {
        let (summary, scorecard, findings) = create_test_context();
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let path = generate_report(
            &ReportType::Technical,
            &summary,
            &findings,
            &scorecard,
            output_dir,
            Some("graph TD; A-->B;"),
            None,
            None,
        )
        .expect("Failed to generate technical report with arch diagram");

        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        assert!(content.contains("graph TD; A-->B;"));
    }

    #[test]
    fn test_report_type_default_technical_as_str() {
        assert_eq!(ReportType::Technical.as_str(), "technical");
        assert_eq!(ReportType::Executive.as_str(), "executive");
        assert_eq!(ReportType::Roadmap.as_str(), "roadmap");
    }

    #[test]
    fn test_technical_template_has_expected_sections() {
        assert!(TECHNICAL_TEMPLATE.contains("Summary"));
        assert!(TECHNICAL_TEMPLATE.contains("Detailed Findings"));
        assert!(TECHNICAL_TEMPLATE.contains("zt_scorecard"));
    }

    #[test]
    fn test_executive_template_has_expected_sections() {
        assert!(EXECUTIVE_TEMPLATE.contains("Risk Overview"));
        assert!(EXECUTIVE_TEMPLATE.contains("Finding Summary"));
        assert!(EXECUTIVE_TEMPLATE.contains("Top Findings"));
    }

    #[test]
    fn test_roadmap_template_has_expected_sections() {
        assert!(ROADMAP_TEMPLATE.contains("Immediate"));
        assert!(ROADMAP_TEMPLATE.contains("Short-term"));
        assert!(ROADMAP_TEMPLATE.contains("Remediation"));
    }

    #[test]
    fn test_generate_html_report_format() {
        let (summary, scorecard, findings) = create_test_context();
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let path = generate_html_report(
            &summary, &findings, &scorecard, output_dir, None, None, None,
        )
        .expect("Failed to generate HTML report");

        assert!(path.exists());
        assert!(path.to_str().unwrap().ends_with("apeguard-report.html"));

        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        assert!(content.contains("ApeGuard Security Report"));
        assert!(content.contains("test-scan"));
        assert!(content.contains("Hardcoded Secret"));
        assert!(content.contains("SQL Injection"));
        assert!(content.contains(&format!(
            "Generated by ApeGuard v{}",
            env!("CARGO_PKG_VERSION")
        )));
    }

    #[test]
    fn test_generate_html_report_with_arch_diagram() {
        let (summary, scorecard, findings) = create_test_context();
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let path = generate_html_report(
            &summary,
            &findings,
            &scorecard,
            output_dir,
            Some("graph TD; A-->B;"),
            None,
            None,
        )
        .expect("Failed to generate HTML report with arch diagram");

        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        // Tera autoescape escapes the `>` in `-->` (correct behavior)
        assert!(content.contains("graph TD; A--&gt;B;"));
        assert!(content.contains("Architecture Risk Diagram"));
    }

    #[test]
    fn test_generate_html_report_empty_findings() {
        let empty_summary = ScanSummary {
            scan_id: "empty-scan".to_string(),
            timestamp: "2026-01-01".to_string(),
            target: "test".to_string(),
            target_hash: "abc123".to_string(),
            duration_seconds: 0.0,
            total_findings: 0,
            findings_by_severity: FindingsBySeverity {
                critical: 0,
                high: 0,
                medium: 0,
                low: 0,
                info: 0,
            },
            scanners_used: vec!["ApeGuard".to_string()],
            scanners_not_run: vec![],
            findings_hidden: None,
            zt_scorecard: Some(empty_scorecard()),
            attack_chains: vec![],
        };
        let empty_scorecard = empty_scorecard();
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();
        let empty_findings = vec![];

        let path = generate_html_report(
            &empty_summary,
            &empty_findings,
            &empty_scorecard,
            output_dir,
            None,
            None,
            None,
        )
        .expect("Failed to generate HTML report with empty findings");

        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        assert!(content.contains("ApeGuard Security Report"));
        assert!(content.contains("Findings (0)"));
    }

    #[test]
    fn test_html_report_escapes_untrusted_finding_fields() {
        // Finding fields and the architecture diagram come from scanned
        // repositories (untrusted). They must be HTML-escaped in the report.
        let (mut summary, scorecard, mut findings) = create_test_context();
        summary.scan_id = "xss-test".to_string();
        findings[0].title = "<script>alert('title')</script>".to_string();
        findings[0].description = "<img src=x onerror=alert('desc')>".to_string();

        let malicious_diagram = "<img src=x onerror=alert('diag')>\ngraph TD; A-->B;";

        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let path = generate_html_report(
            &summary,
            &findings,
            &scorecard,
            output_dir,
            Some(malicious_diagram),
            None,
            None,
        )
        .expect("Failed to generate HTML report");

        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");

        // Raw payloads must NOT appear anywhere in the HTML
        assert!(
            !content.contains("<script>alert"),
            "unescaped <script> found in HTML report — stored XSS"
        );
        assert!(
            !content.contains("<img src=x"),
            "unescaped <img> found in HTML report — stored XSS"
        );

        // Escaped forms must appear instead
        assert!(
            content.contains("&lt;script&gt;"),
            "finding title should be HTML-escaped"
        );
        assert!(
            content.contains("&lt;img"),
            "arch diagram should be HTML-escaped (no `| safe` bypass)"
        );
    }

    #[test]
    fn test_debug_diagram_output() {
        let (summary, scorecard, findings) = create_test_context();
        let tmp = tempfile::tempdir().expect("tmp");
        let path = generate_html_report(
            &summary,
            &findings,
            &scorecard,
            tmp.path(),
            Some("graph TD; A-->B;"),
            None,
            None,
        )
        .expect("gen");
        let content = std::fs::read_to_string(&path).expect("read");
        for line in content.lines() {
            if line.contains("graph") || line.contains("arch-diagram") {
                println!("LINE: {}", line);
            }
        }
    }

    #[test]
    fn test_html_template_has_expected_sections() {
        assert!(HTML_TEMPLATE.contains("ApeGuard Security Report"));
        assert!(HTML_TEMPLATE.contains("Zero Trust Scorecard"));
        assert!(HTML_TEMPLATE.contains("Architecture Risk Diagram"));
        assert!(HTML_TEMPLATE.contains("Findings ({{ total_findings }})"));
        assert!(HTML_TEMPLATE.contains("severity-badge"));
    }

    #[test]
    fn test_generate_report_technical_empty_findings() {
        let (summary, scorecard, _findings) = create_test_context();
        let empty_summary = ScanSummary {
            scan_id: "empty-tech".to_string(),
            total_findings: 0,
            findings_by_severity: FindingsBySeverity {
                critical: 0,
                high: 0,
                medium: 0,
                low: 0,
                info: 0,
            },
            ..summary
        };
        let empty_findings: Vec<CanonicalFinding> = vec![];
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let path = generate_report(
            &ReportType::Technical,
            &empty_summary,
            &empty_findings,
            &scorecard,
            output_dir,
            None,
            None,
            None,
        )
        .expect("Failed to generate technical report with empty findings");

        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        assert!(content.contains("ApeGuard Technical Report"));
        assert!(content.contains("Total Findings"));
        assert!(content.contains("| 0 |"));
    }

    #[test]
    fn test_generate_report_executive_empty_findings() {
        let (summary, scorecard, _findings) = create_test_context();
        let empty_summary = ScanSummary {
            scan_id: "empty-exec".to_string(),
            total_findings: 0,
            findings_by_severity: FindingsBySeverity {
                critical: 0,
                high: 0,
                medium: 0,
                low: 0,
                info: 0,
            },
            ..summary
        };
        let empty_findings: Vec<CanonicalFinding> = vec![];
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let path = generate_report(
            &ReportType::Executive,
            &empty_summary,
            &empty_findings,
            &scorecard,
            output_dir,
            None,
            None,
            None,
        )
        .expect("Failed to generate executive report with empty findings");

        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        assert!(content.contains("ApeGuard Executive Security Report"));
        assert!(content.contains("0 findings across"));
    }

    #[test]
    fn test_generate_report_roadmap_empty_findings() {
        let (summary, scorecard, _findings) = create_test_context();
        let empty_summary = ScanSummary {
            scan_id: "empty-roadmap".to_string(),
            total_findings: 0,
            findings_by_severity: FindingsBySeverity {
                critical: 0,
                high: 0,
                medium: 0,
                low: 0,
                info: 0,
            },
            ..summary
        };
        let empty_findings: Vec<CanonicalFinding> = vec![];
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let path = generate_report(
            &ReportType::Roadmap,
            &empty_summary,
            &empty_findings,
            &scorecard,
            output_dir,
            None,
            None,
            None,
        )
        .expect("Failed to generate roadmap report with empty findings");

        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        assert!(content.contains("ApeGuard Remediation Roadmap"));
        assert!(content.contains("*No critical findings.*"));
        assert!(content.contains("*No high-severity findings.*"));
    }

    #[test]
    fn test_generate_report_no_zt_scorecard() {
        let (summary, _scorecard, findings) = create_test_context();
        let no_scorecard_summary = ScanSummary {
            zt_scorecard: None,
            ..summary
        };
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let path = generate_report(
            &ReportType::Technical,
            &no_scorecard_summary,
            &findings,
            &ZeroTrustScorecard {
                overall_score: 0,
                max_score: 0,
                pillars: vec![],
                pillars_at_advanced_or_higher: 0,
                target_maturity: MaturityTier::Baseline,
                classification: PostureClassification::Initial,
                gap_analysis: vec![],
            },
            output_dir,
            None,
            None,
            None,
        )
        .expect("Failed to generate technical report without zt scorecard");

        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        assert!(content.contains("Hardcoded Secret"));
    }

    #[test]
    fn test_generate_report_with_stride_result() {
        let (summary, scorecard, findings) = create_test_context();
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let stride_result = crate::stride::StrideResult {
            coverage: vec![],
            total_findings: findings.len(),
            covered_categories: 0,
            coverage_score: 0.0,
            gaps: vec![],
            threshold: 0.05,
        };

        let path = generate_report(
            &ReportType::Technical,
            &summary,
            &findings,
            &scorecard,
            output_dir,
            None,
            Some(&stride_result),
            None,
        )
        .expect("Failed to generate technical report with stride result");

        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        assert!(content.contains("Hardcoded Secret"));
    }

    #[test]
    fn test_generate_report_with_policy_result() {
        let (summary, scorecard, findings) = create_test_context();
        let tmp = tempfile::tempdir().expect("failed to create temp dir for report test");
        let output_dir = tmp.path();

        let policy_result = crate::policy::PolicyResult {
            enabled: true,
            policies_loaded: 1,
            policy_files: vec!["test-policy".to_string()],
            actions_applied: vec![],
            blocked_count: 0,
            escalated_count: 0,
            downgraded_count: 0,
            flagged_count: 0,
            tagged_count: 0,
            errors: vec![],
        };

        let path = generate_report(
            &ReportType::Technical,
            &summary,
            &findings,
            &scorecard,
            output_dir,
            None,
            None,
            Some(&policy_result),
        )
        .expect("Failed to generate technical report with policy result");

        let content =
            std::fs::read_to_string(path).expect("report test: failed to read output file");
        assert!(content.contains("Hardcoded Secret"));
    }
}
