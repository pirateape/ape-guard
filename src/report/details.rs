// What the reports show besides the findings: attack chains, policy results and charts
use crate::find::{
    AttackChain, CanonicalFinding, FindingsBySeverity, ScanSummary, ZeroTrustScorecard,
};
use crate::policy::{self, PolicyResult};
use std::cmp::Ordering;
use std::f32::consts::PI;

/// Findings in the order to fix them: by severity, then by risk score. The rest
/// makes the order the same in every report.
pub(super) fn most_urgent_first(findings: &[CanonicalFinding]) -> Vec<&CanonicalFinding> {
    let risk = |f: &CanonicalFinding| f.risk_score.as_ref().map_or(0.0, |r| r.overall);
    let mut sorted: Vec<_> = findings.iter().collect();
    sorted.sort_by(|a, b| {
        let by_severity = b.severity.partial_cmp(&a.severity);
        by_severity
            .unwrap_or(Ordering::Equal)
            .then_with(|| risk(b).total_cmp(&risk(a)))
            .then_with(|| a.location.file.cmp(&b.location.file))
            .then_with(|| a.location.line.cmp(&b.location.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    sorted
}

/// Risk score from 0 to 100
pub(super) fn risk_percent(finding: &CanonicalFinding) -> Option<u32> {
    let score = finding.risk_score.as_ref()?.overall;
    Some((score.clamp(0.0, 1.0) * 100.0).round() as u32)
}

/// The attack chains, highest risk first. Their text has titles and file names from
/// the scanned code, so it goes through `escape`.
pub(super) fn attack_chains(
    summary: &ScanSummary,
    escape: fn(&str) -> String,
) -> Vec<serde_json::Value> {
    let mut chains: Vec<&AttackChain> = summary.attack_chains.iter().collect();
    chains.sort_by(|a, b| b.risk_score.total_cmp(&a.risk_score));
    chains
        .iter()
        .map(|chain| {
            let steps: Vec<String> = chain.steps.iter().map(|s| escape(s)).collect();
            serde_json::json!({
                "id": chain.id,
                "risk": format!("{:.1}", chain.risk_score),
                "description": escape(&chain.description),
                "steps": steps,
                "recommendation": escape(&chain.recommendation),
            })
        })
        .collect()
}

/// What the policies did, or `None` when they weren't used
pub(super) fn policy_results(
    result: Option<&PolicyResult>,
    findings: &[CanonicalFinding],
    escape: fn(&str) -> String,
) -> Option<serde_json::Value> {
    let result = result.filter(|r| r.enabled)?;
    let actions: Vec<_> = result
        .actions_applied
        .iter()
        .map(|action| {
            // A blocked finding is gone, so only its id is known
            let title = findings
                .iter()
                .find(|f| f.id == action.finding_id)
                .map_or(&action.finding_id, |f| &f.title);
            serde_json::json!({
                "finding": escape(title),
                "action": format!("{:?}", action.action),
                "details": escape(&policy::action_details(action)),
            })
        })
        .collect();
    let errors: Vec<String> = result.errors.iter().map(|e| escape(e)).collect();
    Some(serde_json::json!({
        "summary": policy::format_policy_summary(result),
        "actions": actions,
        "errors": errors,
    }))
}

/// Coordinates for the radar chart of the pillars, in a square of 400 by 400.
/// The template draws them, because the page doesn't allow scripts.
pub(super) fn radar_chart(scorecard: &ZeroTrustScorecard) -> serde_json::Value {
    const CENTER: f32 = 200.0;
    const RADIUS: f32 = 150.0;
    let count = scorecard.pillars.len();
    let direction = |i: usize| {
        let angle = 2.0 * PI * i as f32 / count as f32 - PI / 2.0;
        (angle.cos(), angle.sin())
    };
    let point = |i: usize, radius: f32| {
        let (x, y) = direction(i);
        let at = |offset: f32| format!("{:.1}", CENTER + radius * offset);
        (at(x), at(y))
    };
    let polygon = |radius: &dyn Fn(usize) -> f32| {
        let corners = (0..count).map(|i| {
            let (x, y) = point(i, radius(i));
            format!("{x},{y}")
        });
        corners.collect::<Vec<_>>().join(" ")
    };
    let score = |i: usize| RADIUS * scorecard.pillars[i].score as f32 / 100.0;

    let pillars: Vec<_> = (0..count)
        .map(|i| {
            let anchor = match direction(i).0 {
                x if x > 0.1 => "start",
                x if x < -0.1 => "end",
                _ => "middle",
            };
            serde_json::json!({
                "name": scorecard.pillars[i].name,
                "axis": point(i, RADIUS),
                "dot": point(i, score(i)),
                "label": point(i, RADIUS + 16.0),
                "anchor": anchor,
            })
        })
        .collect();
    let rings: Vec<String> = (1..=4)
        .map(|ring| polygon(&|_| RADIUS * ring as f32 / 4.0))
        .collect();
    serde_json::json!({ "pillars": pillars, "rings": rings, "scores": polygon(&score) })
}

/// Bars for the number of findings of each severity, in a field of 400 by 250
pub(super) fn severity_chart(counts: &FindingsBySeverity) -> Vec<serde_json::Value> {
    const HEIGHT: f32 = 160.0;
    const BOTTOM: f32 = 190.0;
    let bars = [
        ("Critical", counts.critical),
        ("High", counts.high),
        ("Medium", counts.medium),
        ("Low", counts.low),
        ("Info", counts.info),
    ];
    let most = bars.iter().map(|(_, count)| *count).max().unwrap_or(0);
    bars.iter()
        .enumerate()
        .map(|(i, (name, count))| {
            let height = HEIGHT * *count as f32 / most.max(1) as f32;
            serde_json::json!({
                "name": name,
                "count": count,
                "x": 40 + 70 * i,
                "middle": 65 + 70 * i,
                "y": format!("{:.1}", BOTTOM - height),
                "label_y": format!("{:.1}", BOTTOM - height - 6.0),
                "height": format!("{height:.1}"),
            })
        })
        .collect()
}
