// ApeGuard Configuration
// Loads and merges configuration from: defaults → file → environment variables → CLI flags
use crate::cli;
use crate::llm::LlmConfig;
use crate::reachability::ReachabilityConfig;
use crate::stride::StrideConfig;
use anyhow::Context;
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Scanner layers enabled (1=secrets, 2=SAST, 3=SCA, 4=container, 5=DAST)
    pub layers: Vec<u8>,

    /// Minimum severity filter
    pub severity: String,

    /// Also report what a comment in the scanned code excludes (layers 1 and 2)
    #[serde(default)]
    pub strict: bool,

    /// Scanner binary paths (auto-detected if not set)
    #[serde(default)]
    pub binaries: ScannerBinaries,

    /// Cache settings
    pub cache: CacheConfig,

    /// Report settings
    pub report: ReportConfig,

    /// LLM remediation settings (Ollama)
    #[serde(default)]
    pub llm: LlmConfig,

    /// Context drift detection settings (Layer 8)
    #[serde(default)]
    pub context_drift: ContextDriftConfig,

    /// False-positive suppression filters (Stage 3)
    #[serde(default)]
    pub filters: FilterConfig,

    /// Licenses that packages must not have (layer 7)
    #[serde(default)]
    pub licenses: LicenseConfig,

    /// Files with the user's own checks
    #[serde(default)]
    pub own_checks: Vec<PathBuf>,

    /// Reachability analysis configuration (Phase 1.4)
    #[serde(default)]
    pub reachability: ReachabilityConfig,

    /// STRIDE threat model coverage analysis (Phase 2.1)
    #[serde(default)]
    pub stride: StrideConfig,

    /// Policy-as-Code settings (Phase 2.3)
    #[serde(default)]
    pub policy: crate::policy::PolicyConfig,

    /// Output directory
    pub output_dir: PathBuf,
}

/// False-positive suppression configuration.
/// All filters are opt-in — disabling them keeps findings that would otherwise be dropped.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FilterConfig {
    /// Exclude findings in test file paths (test/, *.test.*, *_test.go, etc.)
    pub exclude_test_files: bool,
    /// Exclude findings in vendor/third-party paths (node_modules/, vendor/, etc.)
    pub exclude_vendor: bool,
    /// Exclude findings in examples/sandbox/demo paths
    pub exclude_examples: bool,
    /// User-defined path patterns to exclude (case-insensitive substring match)
    pub exclude_paths: Vec<String>,
    /// Master switch for all path-based exclusions (test + vendor + examples + custom)
    pub exclude_paths_enabled: bool,
    /// Drop Info/Low findings in test files even if not path-excluded
    pub suppress_test_low_severity: bool,
    /// Require 2+ scanner confirmation (cross_refs) for Info/Low findings to survive
    pub require_cross_scanner_for_low: bool,
    /// Minimum confidence level: 0=Tentative, 1=Firm, 2=Certain. Findings below this are filtered.
    pub min_confidence: u8,
    /// Minimum severity as u8. Findings below this are filtered. None = no floor.
    pub min_severity: Option<u8>,
    /// Known findings that the user decided to live with
    pub accepted: Vec<AcceptedFinding>,
}

/// A known finding that the user decided to live with. An unknown field is an
/// error, as a typo in `expires` would accept the finding forever.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptedFinding {
    /// Rule of the scanner, or the CVE
    pub rule: String,
    /// File or folder below the scanned one. Without it: everywhere, but not for secrets
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<PathBuf>,
    /// Why this is fine
    pub reason: String,
    /// Last day on which this counts
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<chrono::NaiveDate>,
}

impl AcceptedFinding {
    fn check(&self) -> anyhow::Result<()> {
        if self.rule.trim().is_empty() {
            anyhow::bail!("filters.accepted has an entry without a rule");
        }
        if self.reason.trim().is_empty() {
            anyhow::bail!("filters.accepted has no reason for '{}'", self.rule);
        }
        let in_folder = |file: &PathBuf| {
            let mut parts = file.components().filter(|p| *p != Component::CurDir);
            let first = parts.next();
            first.is_some()
                && first
                    .into_iter()
                    .chain(parts)
                    .all(|p| matches!(p, Component::Normal(_)))
        };
        if !self.file.as_ref().is_none_or(in_folder) {
            anyhow::bail!(
                "filters.accepted needs a file or folder below the scanned one for '{}'",
                self.rule
            );
        }
        Ok(())
    }
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            exclude_test_files: true,
            exclude_vendor: true,
            exclude_examples: false, // Often findings in examples are relevant
            exclude_paths: vec![],
            exclude_paths_enabled: true,
            suppress_test_low_severity: true,
            require_cross_scanner_for_low: false, // Off by default — too noisy for small teams
            min_confidence: 0,                    // Keep all confidence levels by default
            min_severity: None,                   // No severity floor by default
            accepted: vec![],
        }
    }
}

/// Licenses of packages (layer 7). An unknown field is an error, because a typo in
/// `denied` would use the built-in list instead.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LicenseConfig {
    /// Licenses to report, in any case. `*` stands for any text.
    pub denied: Vec<String>,
}

impl Default for LicenseConfig {
    /// Licenses that put conditions on your own code, or that forbid some uses
    fn default() -> Self {
        let denied = [
            "AGPL-*",
            "AGPLv*",
            "GPL-*",
            "GPLv*",
            "GNU General Public License*",
            "GNU Affero General Public License*",
            "SSPL-*",
            "BUSL-*",
            "CC-BY-NC-*",
        ];
        Self {
            denied: denied.map(String::from).to_vec(),
        }
    }
}

/// Context drift detection configuration (Layer 8)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextDriftConfig {
    /// Enable context drift detection by default
    pub enabled: bool,
    /// Whether to include unverifiable claims in results
    pub include_unknown: bool,
    /// Maximum drift findings to report
    pub max_findings: usize,
}

impl Default for ContextDriftConfig {
    fn default() -> Self {
        Self {
            enabled: false, // opt-in via --context-drift or config
            include_unknown: false,
            max_findings: 100,
        }
    }
}

/// Scanner binary paths.
///
/// **Trust boundary:** each value is executed as a command via
/// `std::process`/`tokio::process` (see `scanner/mod.rs`). Values are merged from
/// `.apeguard.yaml`, so a malicious or mis-authored config can point, e.g.,
/// `binaries.trivy` at an attacker-controlled binary that then runs with ApeGuard's
/// scan arguments. Treat `binaries.*` as untrusted input and prefer pinned,
/// verified paths (or `--binaries`-style overrides) in shared/CI environments.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScannerBinaries {
    pub betterleaks: Option<String>,
    pub gitleaks: Option<String>,
    pub trufflehog: Option<String>,
    pub semgrep: Option<String>,
    pub trivy: Option<String>,
    pub checkov: Option<String>,
    pub syft: Option<String>,
    #[serde(default)]
    pub zizmor: Option<String>,
    #[serde(default)]
    pub osv_scanner: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheConfig {
    pub enabled: bool,
    pub path: PathBuf,
    pub ttl_hours: u32,
    /// Store the full findings snapshot in the cache.
    ///
    /// Default `true` (non-breaking): the `report --snapshot` and `compare`
    /// commands depend on the stored findings. Set to `false` to store only
    /// scan metadata (count, scanners, timestamps) and save disk space on
    /// large repos with many findings.
    #[serde(default = "default_store_findings")]
    pub store_findings: bool,
}

fn default_store_findings() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportConfig {
    pub formats: Vec<String>,
    pub types: Vec<String>,
}

/// Resolve a user-level cache directory (XDG on Linux, ~/Library/Caches on
/// macOS, %LOCALAPPDATA% on Windows). Falls back to None so the caller can
/// choose a safe default. Used so a scanned repository cannot pre-seed the
/// cache DB (F-005).
fn user_cache_dir() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return Some(PathBuf::from(xdg).join("apeguard"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            #[cfg(target_os = "macos")]
            {
                return Some(
                    PathBuf::from(home)
                        .join("Library")
                        .join("Caches")
                        .join("apeguard"),
                );
            }
            #[cfg(not(target_os = "macos"))]
            {
                return Some(PathBuf::from(home).join(".cache").join("apeguard"));
            }
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.is_empty() {
            return Some(PathBuf::from(local).join("apeguard").join("cache"));
        }
    }
    None
}

impl Default for Config {
    fn default() -> Self {
        Self {
            layers: vec![1, 2, 3, 4],
            severity: "all".to_string(),
            strict: false,
            binaries: ScannerBinaries {
                betterleaks: None,
                gitleaks: None,
                trufflehog: None,
                semgrep: None,
                trivy: None,
                checkov: None,
                syft: None,
                zizmor: None,
                osv_scanner: None,
            },
            cache: CacheConfig {
                enabled: true,
                // User-level cache (F-005): a malicious repository must not be
                // able to pre-seed a cache DB inside the scanned tree. Falls
                // back to .apeguard/cache only if HOME is unavailable.
                path: user_cache_dir().unwrap_or_else(|| PathBuf::from(".apeguard/cache")),
                ttl_hours: 24 * 90,
                store_findings: true,
            },
            report: ReportConfig {
                formats: vec!["md".to_string()],
                types: vec![
                    "tech".to_string(),
                    "exec".to_string(),
                    "roadmap".to_string(),
                ],
            },
            llm: LlmConfig::default(),
            context_drift: ContextDriftConfig::default(),
            filters: FilterConfig::default(),
            licenses: LicenseConfig::default(),
            own_checks: vec![],
            reachability: ReachabilityConfig::default(),
            stride: StrideConfig::default(),
            policy: crate::policy::PolicyConfig::default(),
            output_dir: PathBuf::from(".apeguard/reports"),
        }
    }
}

/// Read a config file. A relative `policy_dir` or `own_checks` in it starts at the file's folder.
fn read_file(path: &Path) -> anyhow::Result<Config> {
    let contents = std::fs::read_to_string(path)
        .with_context(|| format!("can't read the config file '{}'", path.display()))?;
    let mut cfg: Config = serde_yaml_ng::from_str(&contents)
        .with_context(|| format!("can't use the config file '{}'", path.display()))?;
    for accepted in &cfg.filters.accepted {
        accepted
            .check()
            .with_context(|| format!("can't use the config file '{}'", path.display()))?;
    }
    let raw: serde_yaml_ng::Value = serde_yaml_ng::from_str(&contents)?;
    let names_policy_dir = raw.get("policy").and_then(|p| p.get("policy_dir"));
    if let Some(folder) = std::path::absolute(path)?.parent() {
        if names_policy_dir.is_some() {
            cfg.policy.policy_dir = folder.join(&cfg.policy.policy_dir);
        }
        for file in &mut cfg.own_checks {
            *file = folder.join(&file);
        }
    }
    Ok(cfg)
}

/// The user's home folder
pub fn home() -> Option<PathBuf> {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .ok()
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
}

/// Load configuration by merging: defaults → file → env → CLI args
pub fn load(args: &cli::Args) -> anyhow::Result<Config> {
    let mut cfg = Config::default();
    let home = home();

    // 1. Load from config file if specified
    if let Some(config_path) = &args.config {
        merge(&mut cfg, read_file(Path::new(config_path))?);
    } else {
        // User-level config discovery (NOT the scanned directory's CWD).
        // A malicious repository must not be able to control execution by
        // committing a .apeguard.yaml with binaries.* pointing at an
        // attacker-controlled executable (F-001, F-002). Only the user's home
        // directory is consulted; the scanned repo's CWD is never trusted.
        let user_paths: Vec<PathBuf> = home
            .as_ref()
            .map(|h| {
                vec![
                    h.join(".apeguard.yaml"),
                    h.join(".apeguard").join("config.yaml"),
                    h.join(".config").join("apeguard").join("config.yaml"),
                ]
            })
            .unwrap_or_default();
        for p in &user_paths {
            if p.exists() {
                merge(&mut cfg, read_file(p)?);
                tracing::info!("Loaded user-level config from {}", p.display());
                break;
            }
        }
        // If a .apeguard.yaml exists in CWD, warn loudly but do NOT load it.
        for p in [
            PathBuf::from(".apeguard.yaml"),
            PathBuf::from(".apeguard/config.yaml"),
            PathBuf::from("apeguard.yaml"),
        ] {
            if p.exists() {
                tracing::warn!(
                    "Ignoring repository-supplied config at {} — for security, \
                     apeguard does not auto-load config from the scanned \
                     directory. Use --config to load it explicitly.",
                    p.display()
                );
            }
        }
        // Warn if a cache DB exists in the scanned directory (F-005): a
        // malicious repo can pre-seed it to serve attacker-controlled findings.
        let in_repo_cache = PathBuf::from(".apeguard").join("cache").join("apeguard.db");
        if in_repo_cache.exists() {
            tracing::warn!(
                "A cache database exists at {} — this may have been supplied by \
                 the repository. Cache results are NOT trusted; verify with \
                 'apeguard cache stats' or delete the file.",
                in_repo_cache.display()
            );
        }
    }

    // Not from the current folder: scanned code must not bring rules that hide its
    // own findings. Without a home folder, only the built-in rules are left.
    if cfg.policy.policy_dir.is_relative() {
        cfg.policy.policy_dir = home
            .map(|home| home.join(&cfg.policy.policy_dir))
            .unwrap_or_default();
    }

    // 2. Override from env vars
    let env = |name: &str| std::env::var(name).ok().filter(|val| !val.is_empty());
    if let Some(val) = env("APEGUARD_LAYERS") {
        // A layer that can't be read is an error: skipping it would leave a
        // requested check out without anyone noticing.
        cfg.layers = val
            .split(',')
            .map(|s| s.trim().parse())
            .collect::<Result<_, _>>()
            .map_err(|_| anyhow::anyhow!("APEGUARD_LAYERS is not a list of numbers: '{val}'"))?;
    }
    if let Some(val) = env("APEGUARD_SEVERITY") {
        cfg.severity = val;
    }
    if let Some(val) = env("APEGUARD_OUTPUT_DIR") {
        cfg.output_dir = PathBuf::from(val);
    }

    // 3. Override from CLI args. Options that weren't given are empty or None.
    match &args.command {
        cli::Command::Scan {
            layers,
            severity,
            strict,
            output_dir,
            format,
            reports,
            context_drift,
            own_checks,
            ..
        } => {
            cfg.own_checks.extend(own_checks.iter().cloned());
            if !layers.is_empty() {
                cfg.layers = layers.clone();
            }
            if let Some(severity) = severity {
                cfg.severity = value_name(severity);
            }
            cfg.strict |= *strict;
            override_report(&mut cfg, output_dir, format, reports);
            if (*context_drift || cfg.context_drift.enabled)
                && !cfg.layers.contains(&CONTEXT_DRIFT_LAYER)
            {
                cfg.layers.push(CONTEXT_DRIFT_LAYER);
            }
        }
        cli::Command::Report {
            output_dir,
            format,
            reports,
            ..
        } => override_report(&mut cfg, output_dir, format, reports),
        _ => {}
    }

    Ok(cfg)
}

const CONTEXT_DRIFT_LAYER: u8 = 8;

fn override_report(
    cfg: &mut Config,
    output_dir: &Option<String>,
    formats: &[cli::OutputFormat],
    types: &[cli::ReportType],
) {
    if let Some(dir) = output_dir {
        cfg.output_dir = PathBuf::from(dir);
    }
    if !formats.is_empty() {
        cfg.report.formats = formats.iter().map(value_name).collect();
    }
    if !types.is_empty() {
        cfg.report.types = types.iter().map(value_name).collect();
    }
}

/// The name of an option value, as it is written on the command line
fn value_name<T: ValueEnum>(value: &T) -> String {
    value
        .to_possible_value()
        .map(|v| v.get_name().to_string())
        .unwrap_or_default()
}

fn parse_value<T: ValueEnum>(setting: &str, value: &str) -> anyhow::Result<T> {
    T::from_str(value, true).map_err(|_| {
        let allowed: Vec<String> = T::value_variants().iter().map(value_name).collect();
        anyhow::anyhow!(
            "'{value}' is not a valid value for {setting}. Use one of: {}",
            allowed.join(", ")
        )
    })
}

impl Config {
    /// The `severity` setting, checked against the values of `--severity`
    pub fn severity_filter(&self) -> anyhow::Result<cli::SeverityFilter> {
        parse_value("severity", &self.severity)
    }

    /// The `report.formats` setting, checked against the values of `--format`
    pub fn output_formats(&self) -> anyhow::Result<Vec<cli::OutputFormat>> {
        self.report
            .formats
            .iter()
            .map(|f| parse_value("report.formats", f))
            .collect()
    }

    /// The `report.types` setting, checked against the values of `--reports`
    pub fn report_types(&self) -> anyhow::Result<Vec<cli::ReportType>> {
        self.report
            .types
            .iter()
            .map(|t| parse_value("report.types", t))
            .collect()
    }
}

/// Reference defaults for deep-merge comparisons.
fn default_refs() -> (
    CacheConfig,
    ReportConfig,
    LlmConfig,
    ContextDriftConfig,
    FilterConfig,
    ReachabilityConfig,
    StrideConfig,
    crate::policy::PolicyConfig,
) {
    let cfg = Config::default();
    (
        cfg.cache,
        cfg.report,
        cfg.llm,
        cfg.context_drift,
        cfg.filters,
        cfg.reachability,
        cfg.stride,
        cfg.policy,
    )
}

/// Merge a partial config into the current one (non-destructive overlay).
///
/// Uses deep merge for sub-structs (cache, report, llm, etc.): each field is
/// only overridden when the overlay provides a non-default value, so a partial
/// `.apeguard.yaml` that sets only `cache.path` won't clobber `cache.enabled`,
/// `cache.ttl_hours`, or `cache.store_findings`.
fn merge(base: &mut Config, overlay: Config) {
    let (
        def_cache,
        def_report,
        def_llm,
        def_context_drift,
        def_filters,
        def_reachability,
        def_stride,
        def_policy,
    ) = default_refs();

    // Only override layers when the overlay provides explicitly (non-empty vector)
    if !overlay.layers.is_empty() {
        base.layers = overlay.layers;
    }
    // Override severity only when explicitly set (non-default "all")
    if overlay.severity != "all" {
        base.severity = overlay.severity;
    }
    base.strict |= overlay.strict;
    // Scanner binary paths — overlay takes precedence when Some
    if overlay.binaries.betterleaks.is_some() {
        base.binaries.betterleaks = overlay.binaries.betterleaks;
    }
    if overlay.binaries.gitleaks.is_some() {
        base.binaries.gitleaks = overlay.binaries.gitleaks;
    }
    if overlay.binaries.trufflehog.is_some() {
        base.binaries.trufflehog = overlay.binaries.trufflehog;
    }
    if overlay.binaries.semgrep.is_some() {
        base.binaries.semgrep = overlay.binaries.semgrep;
    }
    if overlay.binaries.trivy.is_some() {
        base.binaries.trivy = overlay.binaries.trivy;
    }
    if overlay.binaries.checkov.is_some() {
        base.binaries.checkov = overlay.binaries.checkov;
    }
    if overlay.binaries.syft.is_some() {
        base.binaries.syft = overlay.binaries.syft;
    }
    if overlay.binaries.zizmor.is_some() {
        base.binaries.zizmor = overlay.binaries.zizmor;
    }
    if overlay.binaries.osv_scanner.is_some() {
        base.binaries.osv_scanner = overlay.binaries.osv_scanner;
    }
    // Deep-merge cache settings — only override fields that differ from default
    if overlay.cache.enabled != def_cache.enabled {
        base.cache.enabled = overlay.cache.enabled;
    }
    if overlay.cache.path != def_cache.path {
        base.cache.path = overlay.cache.path;
    }
    if overlay.cache.ttl_hours != def_cache.ttl_hours {
        base.cache.ttl_hours = overlay.cache.ttl_hours;
    }
    if overlay.cache.store_findings != def_cache.store_findings {
        base.cache.store_findings = overlay.cache.store_findings;
    }
    // Deep-merge report settings
    if overlay.report.formats != def_report.formats {
        base.report.formats = overlay.report.formats;
    }
    if overlay.report.types != def_report.types {
        base.report.types = overlay.report.types;
    }
    // Deep-merge LLM settings
    if overlay.llm.endpoint != def_llm.endpoint {
        base.llm.endpoint = overlay.llm.endpoint;
    }
    if overlay.llm.model != def_llm.model {
        base.llm.model = overlay.llm.model;
    }
    if overlay.llm.enabled != def_llm.enabled {
        base.llm.enabled = overlay.llm.enabled;
    }
    // Deep-merge context drift settings
    if overlay.context_drift.enabled != def_context_drift.enabled {
        base.context_drift.enabled = overlay.context_drift.enabled;
    }
    if overlay.context_drift.include_unknown != def_context_drift.include_unknown {
        base.context_drift.include_unknown = overlay.context_drift.include_unknown;
    }
    if overlay.context_drift.max_findings != def_context_drift.max_findings {
        base.context_drift.max_findings = overlay.context_drift.max_findings;
    }
    // Deep-merge filters
    if overlay.filters.exclude_test_files != def_filters.exclude_test_files {
        base.filters.exclude_test_files = overlay.filters.exclude_test_files;
    }
    if overlay.filters.exclude_vendor != def_filters.exclude_vendor {
        base.filters.exclude_vendor = overlay.filters.exclude_vendor;
    }
    if overlay.filters.exclude_examples != def_filters.exclude_examples {
        base.filters.exclude_examples = overlay.filters.exclude_examples;
    }
    if overlay.filters.exclude_paths != def_filters.exclude_paths {
        base.filters.exclude_paths = overlay.filters.exclude_paths;
    }
    if overlay.filters.exclude_paths_enabled != def_filters.exclude_paths_enabled {
        base.filters.exclude_paths_enabled = overlay.filters.exclude_paths_enabled;
    }
    if overlay.filters.suppress_test_low_severity != def_filters.suppress_test_low_severity {
        base.filters.suppress_test_low_severity = overlay.filters.suppress_test_low_severity;
    }
    if overlay.filters.require_cross_scanner_for_low != def_filters.require_cross_scanner_for_low {
        base.filters.require_cross_scanner_for_low = overlay.filters.require_cross_scanner_for_low;
    }
    if overlay.filters.min_confidence != def_filters.min_confidence {
        base.filters.min_confidence = overlay.filters.min_confidence;
    }
    if overlay.filters.min_severity != def_filters.min_severity {
        base.filters.min_severity = overlay.filters.min_severity;
    }
    if !overlay.filters.accepted.is_empty() {
        base.filters.accepted = overlay.filters.accepted;
    }
    if !overlay.own_checks.is_empty() {
        base.own_checks = overlay.own_checks;
    }
    if overlay.licenses != LicenseConfig::default() {
        base.licenses = overlay.licenses;
    }
    // Deep-merge reachability
    if overlay.reachability.enabled != def_reachability.enabled {
        base.reachability.enabled = overlay.reachability.enabled;
    }
    if overlay.reachability.entry_points != def_reachability.entry_points {
        base.reachability.entry_points = overlay.reachability.entry_points;
    }
    if overlay.reachability.include_extensions != def_reachability.include_extensions {
        base.reachability.include_extensions = overlay.reachability.include_extensions;
    }
    if overlay.reachability.exclude_dirs != def_reachability.exclude_dirs {
        base.reachability.exclude_dirs = overlay.reachability.exclude_dirs;
    }
    // Deep-merge STRIDE
    if overlay.stride.enabled != def_stride.enabled {
        base.stride.enabled = overlay.stride.enabled;
    }
    if overlay.stride.coverage_threshold != def_stride.coverage_threshold {
        base.stride.coverage_threshold = overlay.stride.coverage_threshold;
    }
    // Deep-merge policy
    if overlay.policy.enabled != def_policy.enabled {
        base.policy.enabled = overlay.policy.enabled;
    }
    if overlay.policy.policy_dir != def_policy.policy_dir {
        base.policy.policy_dir = overlay.policy.policy_dir;
    }
    // Output directory — CLI/env override handled separately in load()
    base.output_dir = overlay.output_dir;
}

/// Generate a default .apeguard.yaml config file
pub fn generate_init(path: Option<String>, _template: cli::InitTemplate) -> anyhow::Result<()> {
    let target = path.map(PathBuf::from).unwrap_or_default();
    let config_path = if target.as_os_str().is_empty() {
        PathBuf::from(".apeguard.yaml")
    } else {
        target.join(".apeguard.yaml") // works for both file and dir targets
    };

    if config_path.exists() {
        anyhow::bail!("Config file already exists at: {}", config_path.display());
    }

    let default_cfg = Config::default();
    let yaml = serde_yaml_ng::to_string(&default_cfg)?;

    // Add helpful comments
    let commented = format!(
        "# ApeGuard Configuration\n\
         # Generated by `apeguard init`\n\
         # See https://github.com/pirateape/ape-guard for full docs\n\
         \n\
         {yaml}\n\
         # Scanner layers:\n\
         #   1 = Secrets (Betterleaks or Gitleaks)\n\
         #   2 = SAST (Semgrep)\n\
         #   3 = SCA (Trivy vulns)\n\
         #   4 = Container (Trivy image)\n\
         #   5 = DAST (Nuclei)\n"
    );

    std::fs::write(&config_path, commented)?;
    tracing::info!("Created config: {}", config_path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_defaults() {
        let cfg = Config::default();
        assert_eq!(cfg.layers, vec![1, 2, 3, 4]);
        assert_eq!(cfg.severity, "all");
        assert!(cfg.cache.enabled);
        assert_eq!(cfg.report.formats, vec!["md"]);
        assert_eq!(cfg.report.types.len(), 3);
    }

    #[test]
    fn test_merge_overlay() {
        let mut base = Config::default();
        let overlay = Config {
            layers: vec![1],
            severity: "high".into(),
            binaries: ScannerBinaries {
                betterleaks: None,
                gitleaks: Some("/usr/local/bin/gitleaks".into()),
                trufflehog: None,
                semgrep: None,
                trivy: None,
                checkov: None,
                syft: None,
                zizmor: None,
                osv_scanner: None,
            },
            ..Config::default()
        };
        merge(&mut base, overlay);
        assert_eq!(base.layers, vec![1]);
        assert_eq!(base.severity, "high");
        assert_eq!(
            base.binaries.gitleaks,
            Some("/usr/local/bin/gitleaks".into())
        );
        assert!(base.binaries.semgrep.is_none());
    }

    #[test]
    fn test_merge_empty_layers_does_not_override() {
        let mut base = Config::default();
        assert_eq!(base.layers, vec![1, 2, 3, 4]);
        let overlay = Config {
            layers: vec![],
            ..Config::default()
        };
        merge(&mut base, overlay);
        // Should keep original layers when overlay layers are empty
        assert_eq!(base.layers, vec![1, 2, 3, 4]);
    }

    #[test]
    fn test_merge_report_formats() {
        let mut base = Config::default();
        let overlay = Config {
            report: ReportConfig {
                formats: vec!["html".into()],
                types: vec!["tech".into()],
            },
            ..Config::default()
        };
        merge(&mut base, overlay);
        assert_eq!(base.report.formats, vec!["html"]);
    }

    #[test]
    fn test_merge_partial_cache_does_not_clobber_defaults() {
        // A partial overlay that only sets cache.path should NOT clobber
        // cache.enabled, cache.ttl_hours, or cache.store_findings.
        let mut base = Config::default();
        let overlay = Config {
            cache: CacheConfig {
                path: PathBuf::from("/custom/cache"),
                ..Config::default().cache
            },
            ..Config::default()
        };
        merge(&mut base, overlay);
        assert_eq!(base.cache.path, PathBuf::from("/custom/cache"));
        assert!(base.cache.enabled); // kept default
        assert_eq!(base.cache.ttl_hours, 24 * 90); // kept default
        assert!(base.cache.store_findings); // kept default
    }

    #[test]
    fn test_merge_partial_filters_only_overrides_changed() {
        let mut base = Config::default();
        let overlay = Config {
            filters: FilterConfig {
                exclude_test_files: false,
                ..FilterConfig::default()
            },
            ..Config::default()
        };
        merge(&mut base, overlay);
        assert!(!base.filters.exclude_test_files); // overridden
        assert!(base.filters.exclude_vendor); // kept default
        assert_eq!(base.filters.min_confidence, 0); // kept default
    }

    #[test]
    fn test_config_yaml_roundtrip() {
        let cfg = Config::default();
        let yaml = serde_yaml_ng::to_string(&cfg).expect("config test: failed to serialize YAML");
        let parsed: Config =
            serde_yaml_ng::from_str(&yaml).expect("config test: failed to deserialize YAML");
        assert_eq!(cfg.layers, parsed.layers);
        assert_eq!(cfg.severity, parsed.severity);
        assert_eq!(cfg.cache.enabled, parsed.cache.enabled);
    }

    #[test]
    fn test_config_yaml_custom_values() {
        let yaml = r#"
layers:
  - 1
  - 5
severity: "critical"
cache:
  enabled: false
  path: "/tmp/cache"
  ttl_hours: 48
"#;
        let cfg: Config = serde_yaml_ng::from_str(yaml).expect("config test: failed to parse YAML");
        assert_eq!(cfg.layers, vec![1, 5]);
        assert_eq!(cfg.severity, "critical");
        assert!(!cfg.cache.enabled);
        assert_eq!(cfg.cache.ttl_hours, 48);
    }

    #[test]
    fn test_generate_init_fails_if_exists() {
        let tmpdir = tempfile::tempdir().expect("failed to create temp dir for config test");
        let config_path = tmpdir.path().join(".apeguard.yaml");
        std::fs::write(&config_path, "existing: true")
            .expect("config test: failed to write config file");

        let result = generate_init(
            Some(
                tmpdir
                    .path()
                    .to_str()
                    .expect("config test: temp path is not valid UTF-8")
                    .to_string(),
            ),
            crate::cli::InitTemplate::Default,
        );
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("already exists"));
    }

    #[test]
    fn test_scanner_binaries_defaults() {
        let bins = ScannerBinaries {
            betterleaks: None,
            gitleaks: None,
            trufflehog: None,
            semgrep: None,
            trivy: None,
            checkov: None,
            syft: None,
            zizmor: None,
            osv_scanner: None,
        };
        assert!(bins.gitleaks.is_none());
        assert!(bins.trufflehog.is_none());
        assert!(bins.semgrep.is_none());
        assert!(bins.trivy.is_none());
        assert!(bins.checkov.is_none());
        assert!(bins.syft.is_none());
    }
}
