// Scanner Driver Trait
// Each scanner implements this trait. New scanners can be added via the plugin system.
//
// ## Scanner Deduplication Pattern
//
// To reduce code duplication across scanner implementations, use these helper functions:
//
// - `binary_exists()` - Check if a binary exists on PATH
// - `generate_finding_id()` - Generate consistent finding IDs with timestamp/nonce
// - `is_empty_output()` - Check for empty/minimal scanner output
// - `run_command_with_timeout()` - Execute scanner binaries with timeout
//
// Example usage in parse_output():
// ```rust
// use crate::scanner::{generate_finding_id, is_empty_output};
//
// fn parse_output(&self, raw: &[u8]) -> Result<Vec<CanonicalFinding>, ScannerError> {
//     if is_empty_output(raw) {
//         return Ok(vec![]);
//     }
//     // ... parsing logic ...
//     let canonical = findings.iter().enumerate().map(|(i, f)| {
//         CanonicalFinding {
//             id: generate_finding_id("AG-CK", i), // AG-CK-20260828-abc123-0001
//             // ... other fields ...
//         }
//     }).collect();
//     Ok(canonical)
// }
// ```
use crate::find::{CanonicalFinding, Confidence, FindingLocation, ScannerType, Severity};
use async_trait::async_trait;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Check if a binary exists on the system PATH
pub fn binary_exists(binary: &str) -> bool {
    which::which(binary).is_ok()
}

/// Helper function to generate finding IDs with timestamp and nonce
/// Reduces duplication in parse_output implementations
///
/// # Arguments
/// * `prefix` - Scanner-specific prefix (e.g., "AG-CK" for Checkov)
/// * `index` - Finding index for uniqueness
///
/// # Returns
/// Formatted ID like "AG-CK-20260828-abc123-0001"
pub fn generate_finding_id(prefix: &str, index: usize) -> String {
    let now = chrono::Utc::now().format("%Y%m%d").to_string();
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    format!("{}-{}-{}-{:04}", prefix, now, &nonce[..8], index + 1)
}

/// Helper function to check for empty/minimal output
/// Common pattern across scanner parsers
///
/// # Arguments
/// * `raw` - Raw scanner output bytes
///
/// # Returns
/// true if output is empty or too small to be valid JSON
pub fn is_empty_output(raw: &[u8]) -> bool {
    raw.is_empty() || raw.len() < 5
}

/// Reject an argument that begins with `-` to prevent command **argument
/// injection**: a scanner target path such as `-noout` or `--help` would
/// otherwise be parsed by the wrapped CLI as a flag rather than a path.
/// Returns the argument unchanged when it is safe to use.
pub fn reject_flag_like_arg(arg: &str) -> anyhow::Result<&str> {
    if arg.starts_with('-') {
        anyhow::bail!("refusing to use argument that looks like a flag: {arg}");
    }
    Ok(arg)
}

/// All files below a folder that `wanted` accepts, in a fixed order. Doesn't
/// follow links and leaves out `.git` and `node_modules`. A folder that can't be
/// read is an error, because leaving it out would look like a clean result.
pub fn files_below(
    root: &Path,
    wanted: &(dyn Fn(&Path) -> bool + Sync),
) -> std::io::Result<Vec<PathBuf>> {
    entries_below(root, wanted, std::fs::FileType::is_file)
}

/// All links below a folder that `wanted` accepts, for a check that has to say
/// what it didn't look at
pub fn links_below(
    root: &Path,
    wanted: &(dyn Fn(&Path) -> bool + Sync),
) -> std::io::Result<Vec<PathBuf>> {
    entries_below(root, wanted, std::fs::FileType::is_symlink)
}

fn entries_below(
    root: &Path,
    wanted: &(dyn Fn(&Path) -> bool + Sync),
    is_kind: fn(&std::fs::FileType) -> bool,
) -> std::io::Result<Vec<PathBuf>> {
    if root.is_file() {
        return Ok(if is_kind(&root.metadata()?.file_type()) && wanted(root) {
            vec![root.to_path_buf()]
        } else {
            vec![]
        });
    }
    let mut files = Vec::new();
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(&folder)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let path = entry.path();
            if kind.is_dir() {
                if entry.file_name() != ".git" && entry.file_name() != "node_modules" {
                    folders.push(path);
                }
            } else if is_kind(&kind) && wanted(&path) {
                files.push(path);
            }
        }
    }
    files.sort();
    Ok(files)
}

/// A finding with only the required fields, for checks that are built in
pub fn new_finding(
    prefix: &str,
    index: usize,
    scanner: ScannerType,
    rule_id: &str,
    severity: Severity,
    file: &Path,
) -> CanonicalFinding {
    CanonicalFinding {
        id: generate_finding_id(prefix, index),
        scanner,
        scanner_version: None,
        rule_id: rule_id.to_string(),
        severity,
        confidence: Confidence::Firm,
        title: String::new(),
        description: String::new(),
        location: FindingLocation {
            file: file.to_path_buf(),
            line: None,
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

/// Raw output of a built-in check: its findings as JSON
pub fn encode_findings(findings: &[CanonicalFinding]) -> Result<Vec<u8>, ScannerError> {
    serde_json::to_vec(findings).map_err(|e| ScannerError::ParseFailed(e.to_string()))
}

/// Reads what `encode_findings` wrote
pub fn decode_findings(raw: &[u8]) -> Result<Vec<CanonicalFinding>, ScannerError> {
    serde_json::from_slice(raw).map_err(|e| ScannerError::ParseFailed(e.to_string()))
}

/// A new empty folder that only this user can read. It is removed, with what
/// was put in it, when this value is dropped.
pub struct TempFolder(PathBuf);

/// The folders that exist now, for when the program is stopped
static TEMP_FOLDERS: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

impl TempFolder {
    pub fn new() -> std::io::Result<Self> {
        let path = std::env::temp_dir().join(format!("apeguard-{}", uuid::Uuid::new_v4()));
        #[cfg_attr(not(unix), allow(unused_mut))] // only Unix sets a mode
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&path)?;
        if let Ok(mut folders) = TEMP_FOLDERS.lock() {
            folders.push(path.clone());
        }
        Ok(Self(path))
    }

    /// Remove every folder that is still in use, right before the program exits
    pub fn remove_all() {
        if let Ok(folders) = TEMP_FOLDERS.lock() {
            for folder in folders.iter() {
                let _ = std::fs::remove_dir_all(folder);
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFolder {
    fn drop(&mut self) {
        // Doesn't follow links, so only what is in the folder itself is removed
        let _ = std::fs::remove_dir_all(&self.0);
        if let Ok(mut folders) = TEMP_FOLDERS.lock() {
            folders.retain(|folder| *folder != self.0);
        }
    }
}

/// Run a scanner in an empty folder.
///
/// Trivy, Syft and Checkov obey settings files in the current folder, which is
/// often the scanned one. The scanned code must not decide what is reported.
/// Paths in `args` have to be absolute.
pub async fn run_in_empty_folder(
    binary: &str,
    args: &[&str],
    timeout_secs: u64,
) -> Result<std::process::Output, ScannerError> {
    let program = which::which(binary).map_err(|_| ScannerError::NotFound(binary.to_string()))?;
    let empty = TempFolder::new()?;
    let command = tokio::process::Command::new(program)
        .args(args)
        .current_dir(empty.path())
        .kill_on_drop(true)
        .output();
    tokio::time::timeout(Duration::from_secs(timeout_secs), command)
        .await
        .map_err(|_| ScannerError::Timeout(timeout_secs))?
        .map_err(ScannerError::Io)
}

/// The stdout of a command that succeeded
pub fn stdout_on_success(output: std::process::Output) -> Result<Vec<u8>, ScannerError> {
    if output.status.success() {
        Ok(output.stdout)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(ScannerError::ExecutionFailed(stderr.trim().to_string()))
    }
}

/// The stdout of a command that may exit with an error when it finds something.
/// Without any output, such an exit is a failure.
pub fn stdout_if_any(output: std::process::Output) -> Result<Vec<u8>, ScannerError> {
    if is_empty_output(&output.stdout) {
        stdout_on_success(output)
    } else {
        Ok(output.stdout)
    }
}

/// Run a command with a timeout, returning its stdout on success
pub async fn run_command_with_timeout(
    binary: &str,
    args: &[&str],
    timeout_secs: u64,
) -> Result<Vec<u8>, ScannerError> {
    // kill_on_drop: on timeout the `output()` future is dropped by
    // tokio::time::timeout — without this the child scanner process would be
    // orphaned and keep running (Trivy DB downloads, long DAST runs, …).
    let cmd = tokio::process::Command::new(binary)
        .args(args)
        .kill_on_drop(true)
        .output();

    let timeout_dur = Duration::from_secs(timeout_secs);
    match tokio::time::timeout(timeout_dur, cmd).await {
        Ok(Ok(output)) => stdout_on_success(output),
        Ok(Err(e)) => Err(ScannerError::Io(e)),
        Err(_) => Err(ScannerError::Timeout(timeout_secs)),
    }
}

/// Run a command with a timeout, returning stdout even on non-zero exit.
///
/// Some scanners (Semgrep) emit findings to stdout and exit with code 1
/// when issues are found. We still want to capture that output rather than
/// treating it as a failed execution. A non-zero exit without any output is a
/// failure: the scanner reported nothing because it didn't work.
pub async fn run_command_with_timeout_lenient(
    binary: &str,
    args: &[&str],
    timeout_secs: u64,
) -> Result<Vec<u8>, ScannerError> {
    // kill_on_drop: see run_command_with_timeout — prevents orphaned children
    // when the timeout fires.
    let cmd = tokio::process::Command::new(binary)
        .args(args)
        .kill_on_drop(true)
        .output();

    let timeout_dur = Duration::from_secs(timeout_secs);
    match tokio::time::timeout(timeout_dur, cmd).await {
        Ok(Ok(output)) => stdout_if_any(output),
        Ok(Err(e)) => Err(ScannerError::Io(e)),
        Err(_) => Err(ScannerError::Timeout(timeout_secs)),
    }
}

#[async_trait]
pub trait Scanner: Send + Sync {
    /// Name of the scanner (e.g., "gitleaks", "semgrep")
    fn name(&self) -> &'static str;

    /// The scanner type enum variant
    #[allow(dead_code)] // P3/P4: scanner_type() defined on trait but not yet called by any consumer
    fn scanner_type(&self) -> ScannerType;

    /// Check if this scanner is installed and at a compatible version
    async fn check_installed(&self) -> Result<bool, ScannerError>;

    /// Get the installed version string
    async fn version(&self) -> Result<String, ScannerError>;

    /// Run the scanner on the given path and return raw JSON output
    async fn scan_raw(&self, path: &Path) -> Result<Vec<u8>, ScannerError>;

    /// Parse raw scanner output into canonical findings
    fn parse_output(&self, raw: &[u8]) -> Result<Vec<CanonicalFinding>, ScannerError>;

    /// Full scan: check installed + run + parse
    async fn scan(&self, path: &Path) -> Result<ScannerResult, ScannerError> {
        let installed = self.check_installed().await?;
        if !installed {
            return Ok(ScannerResult::NotInstalled {
                name: self.name(),
                hint: self.install_hint(),
            });
        }

        let version = self.version().await.ok();
        let raw = self.scan_raw(path).await?;
        let findings: Vec<CanonicalFinding> = self
            .parse_output(&raw)?
            .into_iter()
            .map(CanonicalFinding::without_secret_text)
            .collect();

        Ok(ScannerResult::Complete {
            name: self.name().to_string(),
            version,
            finding_count: findings.len(),
            findings,
        })
    }

    /// Install hint shown when scanner is missing
    fn install_hint(&self) -> &'static str;
}

#[derive(Debug)]
#[expect(dead_code)] // Error variant is P3 (DAST), rest used
pub enum ScannerResult {
    Complete {
        name: String,
        version: Option<String>,
        finding_count: usize,
        findings: Vec<CanonicalFinding>,
    },
    NotInstalled {
        name: &'static str,
        hint: &'static str,
    },
    Error {
        name: &'static str,
        error: String,
    },
}

/// Why a scanner didn't complete, or `None` when it did. Leaves out the
/// scanner's own messages, because they can quote the scanned files.
pub fn not_run_reason(result: &Result<ScannerResult, ScannerError>) -> Option<&'static str> {
    match result {
        Ok(ScannerResult::Complete { .. }) => None,
        Ok(ScannerResult::NotInstalled { .. }) | Err(ScannerError::NotFound(_)) => {
            Some("not installed")
        }
        Err(ScannerError::Timeout(_)) => Some("timed out"),
        Err(ScannerError::ParseFailed(_)) => Some("output could not be read"),
        Ok(ScannerResult::Error { .. }) | Err(_) => Some("failed"),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ScannerError {
    #[error("Scanner not found: {0}")]
    NotFound(String),

    #[error("Invalid scanner argument: {0}")]
    InvalidArgument(String),

    #[error("Scanner execution failed: {0}")]
    ExecutionFailed(String),

    #[error("Output parsing failed: {0}")]
    ParseFailed(String),

    #[error("Timeout after {0}s")]
    Timeout(u64),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub(crate) mod ai_files;
pub mod aws_s3;
pub mod betterleaks;
pub mod checkov;
pub mod container;
pub mod context_drift;
pub mod dast;
pub mod gitleaks;
pub mod licenses;
pub mod mcp_security;
pub mod osv;
pub mod own_checks;
pub mod semgrep;
mod skill_files;
pub mod syft;
pub mod terraform;
pub mod tls;
pub mod trivy;
pub mod trufflehog;
pub mod zizmor;
