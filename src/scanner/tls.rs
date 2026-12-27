// Layer 12: TLS Certificate Scanner
// Finds certificate files in the scanned folder and checks when they expire
use super::{Scanner, ScannerError};
use crate::find::{CanonicalFinding, ScannerType, Severity};
use crate::scanner::{encode_findings, files_below, new_finding};
use async_trait::async_trait;
use chrono::{DateTime, NaiveDateTime, Utc};
use std::path::Path;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;

const EXTENSIONS: &[&str] = &["pem", "crt", "cer", "der"];
const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END: &str = "-----END CERTIFICATE-----";
const EXPIRES_SOON_DAYS: i64 = 30;

#[derive(Debug, Default)]
pub struct TlsScanner;

#[async_trait]
impl Scanner for TlsScanner {
    fn name(&self) -> &'static str {
        "tls-audit"
    }

    fn scanner_type(&self) -> ScannerType {
        ScannerType::TlsCertificate
    }

    async fn check_installed(&self) -> Result<bool, ScannerError> {
        Ok(crate::scanner::binary_exists("openssl"))
    }

    async fn version(&self) -> Result<String, ScannerError> {
        let raw = super::run_command_with_timeout("openssl", &["version"], 10).await?;
        Ok(String::from_utf8_lossy(&raw).trim().to_string())
    }

    async fn scan_raw(&self, path: &Path) -> Result<Vec<u8>, ScannerError> {
        let files = files_below(path, &|file| {
            file.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| EXTENSIONS.contains(&e.to_lowercase().as_str()))
        })?;
        let now = Utc::now();
        let mut findings = Vec::new();
        for file in files {
            let content = std::fs::read(&file)?;
            for (line, certificate, format) in certificates(&content) {
                let expires = expiry(&certificate, format).await?;
                if let Some(mut finding) = check(expires, now, findings.len(), &file) {
                    finding.location.line = line;
                    findings.push(finding);
                }
            }
        }
        encode_findings(&findings)
    }

    fn parse_output(&self, raw: &[u8]) -> Result<Vec<CanonicalFinding>, ScannerError> {
        super::decode_findings(raw)
    }

    fn install_hint(&self) -> &'static str {
        "Install openssl: `brew install openssl` or `apt install openssl`"
    }
}

/// The certificates in a file with their line and format. A PEM file can hold
/// several, or none at all when it is a key.
fn certificates(content: &[u8]) -> Vec<(Option<u32>, Vec<u8>, &'static str)> {
    let text = String::from_utf8_lossy(content);
    if !text.contains("-----BEGIN ") {
        return vec![(None, content.to_vec(), "DER")];
    }
    text.match_indices(PEM_BEGIN)
        .map(|(start, _)| {
            let rest = &text[start..];
            let end = rest.find(PEM_END).map_or(rest.len(), |e| e + PEM_END.len());
            let line = text[..start].matches('\n').count() + 1;
            let pem = format!("{}\n", &rest[..end]);
            (u32::try_from(line).ok(), pem.into_bytes(), "PEM")
        })
        .collect()
}

/// When a certificate expires, or `None` if openssl can't read it
async fn expiry(certificate: &[u8], format: &str) -> Result<Option<DateTime<Utc>>, ScannerError> {
    let run = async {
        let mut child = tokio::process::Command::new("openssl")
            .args(["x509", "-inform", format, "-noout", "-enddate"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()?;
        if let Some(mut stdin) = child.stdin.take() {
            // openssl may stop reading early; its exit status tells the result
            let _ = stdin.write_all(certificate).await;
        }
        child.wait_with_output().await
    };
    let output = tokio::time::timeout(std::time::Duration::from_secs(10), run)
        .await
        .map_err(|_| ScannerError::Timeout(10))??;
    if !output.status.success() {
        return Ok(None);
    }
    Ok(parse_enddate(&String::from_utf8_lossy(&output.stdout)))
}

/// Reads openssl's `notAfter=Jan  1 10:57:32 2027 GMT`
fn parse_enddate(output: &str) -> Option<DateTime<Utc>> {
    let date = output
        .lines()
        .find_map(|l| l.trim().strip_prefix("notAfter="))?;
    NaiveDateTime::parse_from_str(date.trim(), "%b %e %H:%M:%S %Y GMT")
        .ok()
        .map(|d| d.and_utc())
}

fn check(
    expires: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
    index: usize,
    file: &Path,
) -> Option<CanonicalFinding> {
    let (rule, severity, title, description, fix) = match expires {
        // Reported, because skipping it would make the result look clean
        None => (
            "TLS-UNREADABLE",
            Severity::Low,
            "could not be read",
            "openssl can't read this certificate, so it wasn't checked".to_string(),
            "Replace the file if it is damaged",
        ),
        Some(date) if date <= now => (
            "TLS-EXPIRED",
            Severity::High,
            "expired",
            format!("The certificate expired on {}", date.format("%Y-%m-%d")),
            "Renew the certificate, or delete it if it isn't used",
        ),
        Some(date) if date <= now + chrono::Duration::days(EXPIRES_SOON_DAYS) => (
            "TLS-EXPIRING",
            Severity::Medium,
            "expires soon",
            format!("The certificate expires on {}", date.format("%Y-%m-%d")),
            "Renew the certificate",
        ),
        Some(_) => return None,
    };
    let mut finding = new_finding(
        "AG-TLS",
        index,
        ScannerType::TlsCertificate,
        rule,
        severity,
        file,
    );
    finding.title = format!("TLS certificate {title}");
    finding.description = description;
    finding.remediation = Some(fix.to_string());
    finding.tags = vec!["tls".to_string(), "certificate".to_string()];
    Some(finding)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_decides_the_finding() {
        let now = parse_enddate("notAfter=Jan  1 10:57:32 2027 GMT\n").unwrap();
        let rule = |days: i64| {
            let date = Some(now + chrono::Duration::days(days));
            check(date, now, 0, Path::new("a.pem")).map(|f| f.rule_id)
        };
        assert_eq!(rule(-1).as_deref(), Some("TLS-EXPIRED"));
        assert_eq!(rule(0).as_deref(), Some("TLS-EXPIRED"));
        assert_eq!(rule(30).as_deref(), Some("TLS-EXPIRING"));
        assert_eq!(rule(31), None);
        assert!(check(None, now, 0, Path::new("a.pem")).is_some());
    }

    #[test]
    fn finds_every_certificate_in_a_file() {
        let pem = format!("{PEM_BEGIN}\nA\n{PEM_END}\n");
        let found = certificates(format!("{pem}{pem}").as_bytes());
        let lines: Vec<_> = found.iter().map(|c| c.0).collect();
        assert_eq!(lines, [Some(1), Some(4)]);
        assert!(certificates(b"-----BEGIN PRIVATE KEY-----").is_empty());
        assert_eq!(certificates(&[0x30, 0x82])[0].2, "DER");
    }
}
