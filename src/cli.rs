// ApeGuard CLI Argument Parsing
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "apeguard",
    version,
    about = "Security posture assessment — one command, three reports, Zero Trust mapped"
)]
pub struct Args {
    #[command(subcommand)]
    pub command: Command,

    /// Path to config file
    #[arg(short, long, global = true)]
    pub config: Option<String>,

    /// Log level (trace, debug, info, warn, error)
    #[arg(long, global = true, default_value = "info")]
    pub log_level: String,

    /// Disable colored output
    #[arg(long, global = true)]
    pub no_color: bool,

    /// Suppress all output except results
    #[arg(short, long, global = true)]
    pub quiet: bool,

    /// CI mode: exit code reflects scan results. Equivalent to `--fail-on high`.
    /// Upgrades `--fail-on never` (the default) to `high`; explicit
    /// `--fail-on high` or `--fail-on critical` values are preserved.
    #[arg(long, global = true)]
    pub ci: bool,
}

#[derive(Subcommand, Clone)]
pub enum Command {
    /// Run a full security assessment
    Scan {
        /// Target directory or repository
        path: Option<String>,

        /// Scanner layers to run (1=secrets, 2=SAST, 3=SCA, 4=container, 5=DAST,
        /// 6=IaC Checkov, 7=SBOM Syft, 8=context drift,
        /// 9=MCP and AI assistant files, 10=Terraform, 11=AWS S3, 12=TLS,
        /// 13=GitHub Actions, 14=malicious packages) [default: from config, or 1,2,3,4]
        #[arg(long, value_delimiter = ',')]
        layers: Vec<u8>,

        /// Web target URL (enables DAST)
        #[arg(long)]
        web: Option<String>,

        /// Container image(s) to scan (can repeat: --container image1 --container image2)
        #[arg(long)]
        container: Vec<String>,

        /// Minimum severity [default: from config, or all]
        #[arg(long)]
        severity: Option<SeverityFilter>,

        /// Also report secrets and code problems that a comment in the code excludes
        /// (`gitleaks:allow`, `nosemgrep`), for code you don't trust
        #[arg(long)]
        strict: bool,

        /// Force full re-scan
        #[arg(long)]
        no_cache: bool,

        /// Output formats [default: from config, or md]
        #[arg(long, value_delimiter = ',')]
        format: Vec<OutputFormat>,

        /// Report types [default: from config, or tech,exec,roadmap]
        #[arg(long, value_delimiter = ',')]
        reports: Vec<ReportType>,

        /// Exit code behavior
        #[arg(long, default_value = "never")]
        fail_on: FailOnThreshold,

        /// Only fail on findings that an earlier JSON report (`apeguard-report.json`)
        /// doesn't have. Needs --fail-on or --ci
        #[arg(long, value_name = "FILE")]
        baseline: Option<PathBuf>,

        /// File with your own checks (can repeat). Runs them next to the layers, and next
        /// to the files of `own_checks` in the config
        #[arg(long, value_name = "FILE")]
        own_checks: Vec<PathBuf>,

        /// Resume a previous scan, skipping completed layers
        #[arg(long)]
        resume: bool,

        /// Enable AI grading of findings via adversarial verification (requires Ollama)
        #[arg(long)]
        grade: bool,

        /// Enable context drift detection — verifies AGENTS.md/CLAUDE.md/.cursor/rules
        /// claims against the actual codebase (adds layer 8)
        #[arg(long)]
        context_drift: bool,

        /// Enable STRIDE threat model coverage analysis (Phase 2.1)
        /// Maps findings to Spoofing/Tampering/Repudiation/InfoDisclosure/DoS/EoP categories
        #[arg(long)]
        stride: bool,

        /// Enable Policy-as-Code evaluation — loads and evaluates .rego policy files
        #[arg(long)]
        policy: bool,

        /// Directory containing .rego policy files (default: ~/.apeguard/policies)
        #[arg(long)]
        policy_dir: Option<String>,

        /// Output directory [default: from config, or .apeguard/reports]
        #[arg(long)]
        output_dir: Option<String>,
    },

    /// List and check the AI tools on this computer: the MCP servers, skills and
    /// settings in your home folder
    AiTools {
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,

        /// Exit code behavior
        #[arg(long, default_value = "never")]
        fail_on: FailOnThreshold,
    },

    /// Regenerate reports from cached scan
    Report {
        /// Target directory
        path: Option<String>,

        /// Snapshot ID (default: latest)
        #[arg(long)]
        snapshot: Option<String>,

        /// Output formats [default: from config, or md]
        #[arg(long, value_delimiter = ',')]
        format: Vec<OutputFormat>,

        /// Report types [default: from config, or tech,exec,roadmap]
        #[arg(long, value_delimiter = ',')]
        reports: Vec<ReportType>,

        /// Output directory [default: from config, or .apeguard/reports]
        #[arg(long)]
        output_dir: Option<String>,
    },

    /// Compare two scan snapshots
    Compare {
        /// First snapshot ID or path
        a: String,

        /// Second snapshot ID or path
        b: String,

        /// Output format
        #[arg(long, default_value = "text")]
        format: CompareFormat,
    },

    /// Create .apeguard.yaml configuration
    Init {
        /// Target directory
        path: Option<String>,

        /// Template preset
        #[arg(long, default_value = "default")]
        template: InitTemplate,
    },

    /// Show or validate configuration
    Config {
        #[command(subcommand)]
        subcommand: Option<ConfigSubcommand>,
    },

    /// Show version and dependency status
    Version,

    /// Generate shell completions
    Completions {
        /// Shell type
        shell: clap_complete::Shell,
    },

    /// Start the MCP server (Model Context Protocol) for AI agent integration
    #[command(name = "serve")]
    Serve,

    /// Manage scan cache
    #[command(name = "cache")]
    Cache {
        #[command(subcommand)]
        subcommand: CacheSubcommand,
    },
}

#[derive(Debug, Clone, Subcommand)]
pub enum CacheSubcommand {
    /// Show cache statistics
    Stats,
    /// Prune old cache entries
    Prune,
}

#[derive(Debug, Clone, ValueEnum)]
pub enum SeverityFilter {
    All,
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, ValueEnum)]
pub enum OutputFormat {
    Md,
    Json,
    Sarif,
    Html,
}

#[derive(Debug, Clone, ValueEnum)]
pub enum ReportType {
    Tech,
    Exec,
    Roadmap,
}

#[derive(Debug, Clone, ValueEnum)]
pub enum FailOnThreshold {
    Never,
    High,
    Critical,
}

#[derive(Debug, Clone, ValueEnum)]
pub enum CompareFormat {
    Text,
    Json,
    Html,
}

#[derive(Clone, ValueEnum)]
pub enum InitTemplate {
    Default,
    Ci,
    Minimal,
}

#[derive(Debug, Clone, Subcommand)]
pub enum ConfigSubcommand {
    /// Validate configuration
    Validate,
    /// Show config file search paths
    Paths,
}

pub fn parse() -> Args {
    Args::parse()
}

pub fn generate_completions(shell: clap_complete::Shell) {
    use clap::CommandFactory;
    let mut cmd = Args::command();
    let name = cmd.get_name().to_string();
    clap_complete::generate(shell, &mut cmd, name, &mut std::io::stdout());
}
