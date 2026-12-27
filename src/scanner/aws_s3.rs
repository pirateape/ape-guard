// Layer 11: AWS S3 Bucket Permission Scanner
// Checks which buckets of the AWS account are public. It uses the AWS CLI with
// the user's own credentials and only reads. The scanned folder plays no part:
// buckets defined in Terraform files are covered by layers 6 and 10.
use super::{Scanner, ScannerError};
use crate::find::{CanonicalFinding, ScannerType, Severity};
use crate::scanner::{encode_findings, new_finding, run_command_with_timeout};
use async_trait::async_trait;
use futures::StreamExt;
use serde_json::Value;
use std::path::Path;

const TIMEOUT_SECS: u64 = 60;
const MAX_CONCURRENT_BUCKETS: usize = 8;

#[derive(Debug, Default)]
pub struct AwsS3Scanner;

#[async_trait]
impl Scanner for AwsS3Scanner {
    fn name(&self) -> &'static str {
        "aws-s3-audit"
    }

    fn scanner_type(&self) -> ScannerType {
        ScannerType::AwsS3
    }

    async fn check_installed(&self) -> Result<bool, ScannerError> {
        Ok(crate::scanner::binary_exists("aws"))
    }

    async fn version(&self) -> Result<String, ScannerError> {
        let raw = run_command_with_timeout("aws", &["--version"], 10).await?;
        Ok(String::from_utf8_lossy(&raw).trim().to_string())
    }

    async fn scan_raw(&self, _path: &Path) -> Result<Vec<u8>, ScannerError> {
        let list = s3api(&["list-buckets"]).await?;
        let buckets: Vec<String> = list["Buckets"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|b| b["Name"].as_str().map(String::from))
            .collect();

        let results: Vec<(String, Result<bool, ScannerError>)> = futures::stream::iter(buckets)
            .map(|bucket| async move {
                let public = is_public(&bucket).await;
                (bucket, public)
            })
            .buffered(MAX_CONCURRENT_BUCKETS)
            .collect()
            .await;

        let total = results.len();
        let mut unchecked = 0;
        let mut findings = Vec::new();
        for (bucket, result) in results {
            match result {
                Ok(false) => {}
                Ok(true) => findings.push(bucket_finding(
                    findings.len(),
                    &bucket,
                    "AWS-S3-PUBLIC",
                    Severity::Critical,
                    "is public",
                    "The bucket's policy or access list gives everyone access. A block on the \
                     whole AWS account can still prevent it, which isn't checked",
                    "Turn on Block Public Access for the bucket",
                )),
                Err(e) => {
                    tracing::warn!("aws-s3-audit: could not check bucket {}: {}", bucket, e);
                    unchecked += 1;
                    findings.push(bucket_finding(
                        findings.len(),
                        &bucket,
                        "AWS-S3-UNCHECKED",
                        Severity::Low,
                        "could not be checked",
                        "The AWS credentials can't read this bucket's access settings",
                        "Allow s3:GetBucketPublicAccessBlock, s3:GetBucketPolicyStatus and \
                         s3:GetBucketAcl",
                    ));
                }
            }
        }
        if total > 0 && unchecked == total {
            return Err(ScannerError::ExecutionFailed(
                "none of the buckets could be checked".to_string(),
            ));
        }
        encode_findings(&findings)
    }

    fn parse_output(&self, raw: &[u8]) -> Result<Vec<CanonicalFinding>, ScannerError> {
        super::decode_findings(raw)
    }

    fn install_hint(&self) -> &'static str {
        "Install AWS CLI: `brew install awscli` (requires AWS credentials)"
    }
}

async fn s3api(args: &[&str]) -> Result<Value, ScannerError> {
    let mut all = vec!["s3api"];
    all.extend(args);
    all.extend(["--output", "json"]);
    let raw = run_command_with_timeout("aws", &all, TIMEOUT_SECS).await?;
    serde_json::from_slice(&raw).map_err(|e| ScannerError::ParseFailed(e.to_string()))
}

/// Like `s3api`, but `None` when AWS says that the bucket has no such setting
async fn bucket_setting(
    command: &str,
    bucket: &str,
    missing: &str,
) -> Result<Option<Value>, ScannerError> {
    match s3api(&[command, "--bucket", bucket]).await {
        Ok(value) => Ok(Some(value)),
        Err(ScannerError::ExecutionFailed(e)) if e.contains(missing) => Ok(None),
        Err(e) => Err(e),
    }
}

async fn is_public(bucket: &str) -> Result<bool, ScannerError> {
    let block = bucket_setting(
        "get-public-access-block",
        bucket,
        "NoSuchPublicAccessBlockConfiguration",
    )
    .await?
    .unwrap_or_default();
    let block = &block["PublicAccessBlockConfiguration"];

    if block["RestrictPublicBuckets"] != true {
        let status =
            bucket_setting("get-bucket-policy-status", bucket, "NoSuchBucketPolicy").await?;
        if status.is_some_and(|s| s["PolicyStatus"]["IsPublic"] == true) {
            return Ok(true);
        }
    }
    if block["IgnorePublicAcls"] != true {
        return Ok(acl_is_public(
            &s3api(&["get-bucket-acl", "--bucket", bucket]).await?,
        ));
    }
    Ok(false)
}

/// Whether an access list includes everyone, or everyone with an AWS account
fn acl_is_public(acl: &Value) -> bool {
    acl["Grants"].as_array().into_iter().flatten().any(|g| {
        g["Grantee"]["URI"].as_str().is_some_and(|uri| {
            uri.ends_with("/global/AllUsers") || uri.ends_with("/global/AuthenticatedUsers")
        })
    })
}

fn bucket_finding(
    index: usize,
    bucket: &str,
    rule: &str,
    severity: Severity,
    title: &str,
    description: &str,
    fix: &str,
) -> CanonicalFinding {
    // Without slashes and dots, so that the path filters for test and vendor
    // files don't drop a bucket called `my.test.bucket`. The title has the name.
    let location = format!("s3:{}", bucket.replace('.', ":"));
    let mut finding = new_finding(
        "AG-S3",
        index,
        ScannerType::AwsS3,
        rule,
        severity,
        Path::new(&location),
    );
    finding.title = format!("S3 bucket {bucket} {title}");
    finding.description = description.to_string();
    finding.remediation = Some(fix.to_string());
    finding.tags = vec!["aws".to_string(), "s3".to_string(), "misconfig".to_string()];
    finding
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_grants_to_everyone_are_public() {
        let acl = |uri: &str| json!({"Grants": [{"Grantee": {"Type": "Group", "URI": uri}}]});
        let groups = "http://acs.amazonaws.com/groups";
        assert!(acl_is_public(&acl(&format!("{groups}/global/AllUsers"))));
        assert!(acl_is_public(&acl(&format!(
            "{groups}/global/AuthenticatedUsers"
        ))));
        assert!(!acl_is_public(&acl(&format!("{groups}/s3/LogDelivery"))));
        assert!(!acl_is_public(
            &json!({"Grants": [{"Grantee": {"Type": "CanonicalUser", "ID": "1"}}]})
        ));
    }
}
