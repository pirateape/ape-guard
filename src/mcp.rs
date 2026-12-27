// ApeGuard MCP Server (Model Context Protocol)
// Exposes ApeGuard as MCP tools for AI pentest agents.
// Implements JSON-RPC 2.0 over stdio transport per the MCP specification.

use crate::cache::ScanCache;
use crate::find::*;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

fn load_effective_config() -> anyhow::Result<crate::config::Config> {
    let args = crate::cli::Args {
        command: crate::cli::Command::Serve,
        config: None,
        log_level: "info".to_string(),
        no_color: false,
        quiet: false,
        ci: false,
    };

    crate::config::load(&args)
}

fn summarize_findings_by_severity(findings: &[CanonicalFinding]) -> FindingsBySeverity {
    let mut by = FindingsBySeverity {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
    };

    for f in findings {
        match f.severity {
            Severity::Critical => by.critical += 1,
            Severity::High => by.high += 1,
            Severity::Medium => by.medium += 1,
            Severity::Low => by.low += 1,
            Severity::Info => by.info += 1,
        }
    }

    by
}

/// Load findings from the cache (latest scan)
fn load_cached_findings() -> anyhow::Result<Option<(String, Vec<CanonicalFinding>)>> {
    let cfg = load_effective_config()?;
    if !cfg.cache.enabled {
        return Ok(None);
    }
    let cache = ScanCache::open(&cfg.cache.path)?;
    let _ = cache.enforce_ttl(cfg.cache.ttl_hours);
    cache.get_latest_scan_findings(None)
}

/// Whether every check of a cached scan ran, so that it can have a score
fn cached_scan_can_be_scored(scan_id: &str) -> anyhow::Result<bool> {
    let cfg = load_effective_config()?;
    let cache = ScanCache::open(&cfg.cache.path)?;
    Ok(cache
        .get_scan_record(Some(scan_id))?
        .is_some_and(|record| record.can_be_scored()))
}

/// Maximum allowed size of a single JSON-RPC request line on stdio (1 MiB)
const MAX_MCP_LINE_BYTES: usize = 1024 * 1024;

/// Validate an MCP filesystem target path against flag injection and parent-directory traversal.
fn validate_mcp_target_path(target: &str) -> anyhow::Result<PathBuf> {
    crate::scanner::reject_flag_like_arg(target)?;
    let path = PathBuf::from(target);
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        anyhow::bail!("refusing target path containing parent traversal ('..'): {target}");
    }
    if !path.exists() {
        anyhow::bail!("there is no file or folder '{target}'");
    }
    Ok(path)
}

/// Validate an MCP DAST web target URL against flag injection and SSRF to internal/loopback hosts.
fn validate_mcp_web_target(url: &str) -> anyhow::Result<()> {
    crate::scanner::reject_flag_like_arg(url)?;
    let lower = url.trim().to_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        r
    } else {
        anyhow::bail!("web target must use http:// or https:// scheme: {url}");
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .split(']')
            .next()
            .unwrap_or(host_port)
            .trim_start_matches('[')
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };

    // Strip IPv6 zone ID (`fe80::1%25eth0` / `::1%eth0`) so address parsing works,
    // and a trailing DNS dot (`localhost.` resolves to loopback too).
    let host = host.split('%').next().unwrap_or(host);
    let host = host.strip_suffix('.').unwrap_or(host);

    if host.is_empty() {
        anyhow::bail!("web target URL is missing host: {url}");
    }

    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host == "::1"
        || host == "0:0:0:0:0:0:0:1"
        || host.starts_with("fe80:")
        || host.starts_with("fc")
        || host.starts_with("fd")
    {
        anyhow::bail!("refusing SSRF web target pointing to internal/loopback host: {host}");
    }

    // inet_aton-style hostnames (`2130706433`, `0x7f000001`) resolve to IPv4
    // addresses via getaddrinfo but are NOT valid IpAddr strings — reject them
    // outright. Numeric-shaped hosts that DO parse as a valid IP (dotted quads)
    // fall through to the normal IP blocklist checks below.
    let looks_numeric = host.chars().all(|c| c.is_ascii_digit() || c == '.');
    let parses_as_ip = host.parse::<std::net::IpAddr>().is_ok();
    if (looks_numeric && !parses_as_ip) || host.to_ascii_lowercase().contains("0x") {
        anyhow::bail!(
            "refusing web target with numeric IP encoding (possible SSRF bypass): {host}"
        );
    }

    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        let is_blocked_v4 = |v4: std::net::Ipv4Addr| {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64
        };
        let is_blocked = match ip {
            std::net::IpAddr::V4(v4) => is_blocked_v4(v4),
            std::net::IpAddr::V6(v6) => {
                // IPv4-mapped IPv6 (::ffff:127.0.0.1) connects via the IPv4
                // stack — apply the IPv4 checks to the embedded address.
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    is_blocked_v4(mapped)
                } else {
                    v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xfe00) == 0xfc00
                }
            }
        };
        if is_blocked {
            anyhow::bail!("refusing SSRF web target pointing to non-public IP: {ip}");
        }
    }

    // DNS-resolution check (F-006): a hostname that passes the string checks
    // but resolves to a loopback/private IP must be refused. TOCTOU-prone
    // (DNS can change between validation and request) — the robust fix is to
    // pin the resolved IP in the HTTP client, but this raises the bar.
    if host.parse::<std::net::IpAddr>().is_err() {
        use std::net::ToSocketAddrs;
        let addr_str = format!("{}:80", host);
        if let Ok(mut addrs) = addr_str.to_socket_addrs() {
            if let Some(sa) = addrs.next() {
                let ip = sa.ip();
                let blocked = match ip {
                    std::net::IpAddr::V4(v4) => {
                        v4.is_loopback()
                            || v4.is_private()
                            || v4.is_link_local()
                            || v4.is_broadcast()
                            || v4.is_unspecified()
                    }
                    std::net::IpAddr::V6(v6) => {
                        v6.is_loopback()
                            || v6.is_unspecified()
                            || (v6.segments()[0] & 0xfe00) == 0xfc00
                            || v6.to_ipv4_mapped().is_some_and(|v4| {
                                v4.is_loopback() || v4.is_private() || v4.is_link_local()
                            })
                    }
                };
                if blocked {
                    anyhow::bail!(
                        "refusing SSRF web target: hostname '{}' resolves to non-public IP {}",
                        host,
                        ip
                    );
                }
            }
        }
    }

    Ok(())
}

/// Run the MCP server — reads JSON-RPC requests from stdin and writes responses to stdout.
pub async fn serve() -> anyhow::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut stdout = stdout.lock();

    // Send server info on startup (log line, not JSON-RPC)
    tracing::info!("ApeGuard MCP server starting on stdio");

    for line in stdin.lock().lines() {
        let line = line?;
        if line.len() > MAX_MCP_LINE_BYTES {
            let err_resp = json!({
                "jsonrpc": "2.0",
                "error": {
                    "code": -32600,
                    "message": format!("Request exceeds maximum allowed size ({} bytes)", MAX_MCP_LINE_BYTES)
                },
                "id": null
            });
            writeln!(stdout, "{}", serde_json::to_string(&err_resp)?)?;
            stdout.flush()?;
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }

        let Some(response) = respond(&line).await else {
            continue;
        };

        let output = serde_json::to_string(&response)?;
        writeln!(stdout, "{}", output)?;
        stdout.flush()?;
    }

    Ok(())
}

/// A JSON-RPC error answer
fn error_response(id: &Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "error": { "code": code, "message": message },
        "id": id
    })
}

/// The answer to one line from the client, or `None` when it mustn't get one: a
/// notification (a message without an id), or an answer from the client.
async fn respond(line: &str) -> Option<Value> {
    let Ok(msg) = serde_json::from_str::<Value>(line) else {
        return Some(error_response(&Value::Null, -32700, "Parse error"));
    };
    if !msg.is_object() {
        return Some(error_response(&Value::Null, -32600, "Invalid request"));
    }
    let id = msg.get("id")?;
    if msg.get("method").is_none() && (msg.get("result").is_some() || msg.get("error").is_some()) {
        return None;
    }
    if !msg["method"].is_string() {
        return Some(error_response(id, -32600, "Invalid request: no method"));
    }
    Some(
        handle_request(line)
            .await
            .unwrap_or_else(|e| error_response(id, -32603, &format!("Internal error: {e}"))),
    )
}

/// Handle a single JSON-RPC request line.
async fn handle_request(line: &str) -> anyhow::Result<Value> {
    let msg: Value = serde_json::from_str(line)?;

    let method = msg["method"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("Missing method"))?
        .to_string();

    let id = &msg["id"];
    let params = msg.get("params").cloned().unwrap_or(json!({}));

    match method.as_str() {
        "initialize" => Ok(handle_initialize(id, &params)),
        "ping" => Ok(json!({ "jsonrpc": "2.0", "result": {}, "id": id })),
        // `listTools` and `callTool` are the names ApeGuard used up to 2.0.0
        "tools/list" | "listTools" => Ok(handle_list_tools(id)),
        "tools/call" | "callTool" => handle_call_tool(id, &params).await,
        "resources/list" => Ok(handle_resource_list(id)),
        "resources/read" => Ok(handle_resource_read(id, &params)),
        _ => Ok(error_response(
            id,
            -32601,
            &format!("Method not found: {method}"),
        )),
    }
}

/// Supported versions of the MCP specification, the latest first
const PROTOCOL_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// Handle initialize request.
fn handle_initialize(id: &Value, params: &Value) -> Value {
    let requested = params["protocolVersion"].as_str().unwrap_or("unknown");
    tracing::debug!(protocol_version = %requested, "MCP initialize request");

    // Per MCP spec: the requested version when supported, otherwise the latest one.
    // What this server uses is the same in all of these versions.
    let version = PROTOCOL_VERSIONS
        .iter()
        .find(|version| **version == requested)
        .unwrap_or(&PROTOCOL_VERSIONS[0]);

    json!({
        "jsonrpc": "2.0",
        "result": {
            "protocolVersion": version,
            "capabilities": {
                "tools": {},
                "resources": {}
            },
            "serverInfo": {
                "name": "apeguard",
                "version": env!("CARGO_PKG_VERSION")
            }
        },
        "id": id
    })
}

/// Handle tools/list request.
fn handle_list_tools(id: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "result": {
            "tools": [
                {
                    "name": "scan",
                    "description": "Run a full security scan on a target directory",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "target": {
                                "type": "string",
                                "description": "Path to scan"
                            },
                            "layers": {
                                "type": "array",
                                "items": { "type": "number" },
                                "description": "Scanner layers (1=secrets, 2=SAST, 3=SCA fs, 4=container image, 5=DAST, 6=IaC Checkov, 7=SBOM Syft, 8=context drift, 9=MCP configs, 10=Terraform, 11=AWS S3 account, 12=TLS certificates)"
                            },
                            "container": {
                                "type": "array",
                                "items": { "type": "string" },
                                "description": "Container images for layer 4 (e.g. [\"nginx:latest\"])"
                            },
                            "web": {
                                "type": "string",
                                "description": "Web URL target for layer 5 DAST (e.g. https://example.com)"
                            },
                            "severity": {
                                "type": "string",
                                "enum": ["all", "info", "low", "medium", "high", "critical"],
                                "description": "Minimum severity of the findings returned (default all). The score covers all findings"
                            },
                            "strict": {
                                "type": "boolean",
                                "description": "Also report secrets and code problems that a comment in the code excludes, such as gitleaks:allow or nosemgrep. Use it for code you don't trust (default false)"
                            }
                        },
                        "required": ["target"]
                    }
                },
                {
                    "name": "findings",
                    "description": "Get all findings from the last scan",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "severity": {
                                "type": "string",
                                "enum": ["all", "critical", "high", "medium", "low", "info"],
                                "description": "Minimum severity of the findings returned (default all)"
                            },
                            "limit": {
                                "type": "number",
                                "description": "Max findings to return (default 50)"
                            }
                        }
                    }
                },
                {
                    "name": "scorecard",
                    "description": "Get the Zero Trust scorecard",
                    "inputSchema": {
                        "type": "object",
                        "properties": {}
                    }
                },
                {
                    "name": "chains",
                    "description": "Get attack chain analysis",
                    "inputSchema": {
                        "type": "object",
                        "properties": {}
                    }
                },
                {
                    "name": "arch_analysis",
                    "description": "Analyze architectural components and their risks",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "target": {
                                "type": "string",
                                "description": "Project root directory (default: current dir)"
                            }
                        }
                    }
                }
            ]
        },
        "id": id
    })
}

/// Handle tools/call request.
async fn handle_call_tool(id: &Value, params: &Value) -> anyhow::Result<Value> {
    let Some(tool_name) = params["name"].as_str() else {
        return Ok(error_response(id, -32602, "Missing tool name"));
    };

    let args = params.get("arguments").cloned().unwrap_or(json!({}));

    let result = match tool_name {
        "scan" => handle_scan_tool(&args).await,
        "findings" => handle_findings_tool(&args).await,
        "scorecard" => handle_scorecard_tool().await,
        "chains" => handle_chains_tool().await,
        "arch_analysis" => handle_arch_tool(&args).await,
        _ => {
            let message = format!("Unknown tool: {tool_name}");
            return Ok(error_response(id, -32602, &message));
        }
    };
    // Per MCP spec, a tool that fails says so in its result
    let result = match result {
        Ok(result) => result,
        Err(e) => {
            return Ok(json!({
                "jsonrpc": "2.0",
                "result": {
                    "content": [{ "type": "text", "text": format!("Error: {e}") }],
                    "isError": true
                },
                "id": id
            }));
        }
    };

    // Serialize the result to JSON text
    let text = match serde_json::to_string_pretty(&result) {
        Ok(t) => t,
        Err(e) => {
            return Ok(json!({
                "jsonrpc": "2.0",
                "error": { "code": -32603, "message": format!("Serialization error: {}", e) },
                "id": id
            }));
        }
    };

    Ok(json!({
        "jsonrpc": "2.0",
        "result": { "content": [{ "type": "text", "text": text }] },
        "id": id
    }))
}

/// The `severity` argument of a tool, or `None` for all findings. A wrong value is
/// an error, so that nobody takes the result for a filtered one.
fn minimum_severity(args: &Value) -> anyhow::Result<Option<Severity>> {
    let severity = match args.get("severity") {
        None | Some(Value::Null) => return Ok(None),
        Some(value) => value.as_str().unwrap_or_default(),
    };
    Ok(Some(match severity {
        "all" => return Ok(None),
        "info" => Severity::Info,
        "low" => Severity::Low,
        "medium" => Severity::Medium,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => anyhow::bail!("severity must be all, info, low, medium, high or critical"),
    }))
}

/// Handle the scan tool.
async fn handle_scan_tool(args: &Value) -> anyhow::Result<Value> {
    let min_severity = minimum_severity(args)?;
    let strict = match args.get("strict") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(strict)) => *strict,
        Some(_) => anyhow::bail!("strict must be true or false"),
    };
    let target = args["target"].as_str().unwrap_or(".");

    let layers: Vec<u8> = args["layers"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_u64().map(|n| n as u8))
                .collect()
        })
        .unwrap_or_else(|| vec![1, 2, 3, 6, 7]);

    let web_target = args
        .get("web")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| {
            args.get("web_target")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
        });

    let mut container_images: Vec<String> = args
        .get("container")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    if container_images.is_empty() {
        if let Some(single) = args.get("container").and_then(|v| v.as_str()) {
            container_images.push(single.to_string());
        }
    }

    if container_images.is_empty() {
        container_images = args
            .get("containers")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
    }

    if container_images.is_empty() {
        container_images = args
            .get("container_images")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
    }

    // Build config and open cache for persistence
    let cfg = load_effective_config()?;
    let strict = strict || cfg.strict;
    let cache = if cfg.cache.enabled {
        if let Ok(cache) = crate::cache::ScanCache::open(&cfg.cache.path) {
            let _ = cache.enforce_ttl(cfg.cache.ttl_hours);
            Some(cache)
        } else {
            None
        }
    } else {
        None
    };

    // Run scanners
    use crate::scanner::{
        aws_s3::AwsS3Scanner, checkov::Checkov, container::ContainerScanner, context_drift,
        dast::DastScanner, gitleaks::Gitleaks, mcp_security::McpScanner, semgrep::Semgrep,
        syft::Syft, terraform::TerraformScanner, tls::TlsScanner, trivy::Trivy,
        trufflehog::Trufflehog, Scanner, ScannerResult,
    };
    let target_path = validate_mcp_target_path(target)?;
    let mut scanners: Vec<Box<dyn Scanner>> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    for layer in &layers {
        match layer {
            1 => {
                scanners.push(Box::new(
                    Gitleaks::with_binary(cfg.binaries.gitleaks.clone()).strict(strict),
                ));
                scanners.push(Box::new(Trufflehog::with_binary(
                    cfg.binaries.trufflehog.clone(),
                )));
            }
            2 => scanners.push(Box::new(
                Semgrep::with_binary(cfg.binaries.semgrep.clone()).strict(strict),
            )),
            3 => {
                scanners.push(Box::new(Trivy::with_mode_and_binary(
                    crate::scanner::trivy::TrivyMode::Vuln,
                    cfg.binaries.trivy.clone(),
                )));
                scanners.push(Box::new(Trivy::with_mode_and_binary(
                    crate::scanner::trivy::TrivyMode::Secret,
                    cfg.binaries.trivy.clone(),
                )));
                scanners.push(Box::new(Trivy::with_mode_and_binary(
                    crate::scanner::trivy::TrivyMode::Misconfig,
                    cfg.binaries.trivy.clone(),
                )));
            }
            4 => {
                if container_images.is_empty() {
                    warnings.push("Layer 4 requested but no container images provided. Use arguments.container=[\"image:tag\"].".to_string());
                } else {
                    for image in &container_images {
                        scanners.push(Box::new(ContainerScanner::new(image)));
                    }
                }
            }
            5 => {
                if let Some(url) = web_target.as_deref() {
                    validate_mcp_web_target(url)?;
                    scanners.push(Box::new(DastScanner::new(url)));
                    scanners.push(Box::new(crate::scanner::zap::ZapScanner::new(url)));
                } else {
                    warnings.push("Layer 5 requested but no web target provided. Use arguments.web=\"https://example.com\".".to_string());
                }
            }
            6 => {
                scanners.push(Box::new(Checkov::with_binary(cfg.binaries.checkov.clone())));
            }
            7 => {
                scanners.push(Box::new(Syft::with_binary(cfg.binaries.syft.clone())));
            }
            8 => {
                scanners.push(Box::new(
                    context_drift::ContextDriftScanner::new(&target_path)
                        .with_unknown(cfg.context_drift.include_unknown)
                        .with_max_findings(cfg.context_drift.max_findings),
                ));
            }
            9 => {
                scanners.push(Box::new(McpScanner));
            }
            10 => {
                scanners.push(Box::new(TerraformScanner::with_binary(
                    cfg.binaries.checkov.clone(),
                )));
            }
            11 => {
                scanners.push(Box::new(AwsS3Scanner));
            }
            12 => {
                scanners.push(Box::new(TlsScanner));
            }
            _ => {
                warnings.push(format!("Unknown layer: {}. Supported layers: 1-12.", layer));
            }
        }
    }

    let mut all_findings: Vec<CanonicalFinding> = Vec::new();
    let mut scanners_used: Vec<String> = Vec::new();
    let mut scanners_not_run: Vec<crate::find::ScannerNotRun> = Vec::new();

    for s in &scanners {
        let name = s.name();
        let result = s.scan(&target_path).await;
        match crate::scanner::not_run_reason(&result) {
            None => scanners_used.push(name.to_string()),
            Some(reason) => scanners_not_run.push(crate::find::ScannerNotRun {
                name: name.to_string(),
                reason: reason.to_string(),
            }),
        }
        match result {
            Ok(ScannerResult::Complete { findings, .. }) => {
                all_findings.extend(findings);
            }
            Ok(ScannerResult::NotInstalled { name, hint }) => {
                tracing::warn!("{} not installed: {}", name, hint);
            }
            Ok(ScannerResult::Error { name, error }) => {
                tracing::warn!("{} error: {}", name, error);
            }
            Err(e) => {
                tracing::warn!("{} failed: {}", name, e);
            }
        }
    }

    let complete = !crate::find::has_unchecked_area(&scanners_used, &scanners_not_run);
    if !complete {
        warnings.push(
            "Some requested checks didn't run, so there is no score: see scanners_not_run."
                .to_string(),
        );
    }

    // Process findings
    crate::normalize::normalize_findings(&mut all_findings);
    crate::dedup::cross_reference(&mut all_findings);
    let deduped = crate::dedup::deduplicate(all_findings);

    // Build attack chains
    let chains = crate::chain::build_attack_chains(&deduped);

    // Build scorecard
    let scorecard = crate::normalize::compute_zt_scorecard(&deduped);

    // Persist to cache if available (makes MCP scan results available for report/compare)
    if let Some(ref cache) = cache {
        let scan_id = uuid::Uuid::new_v4().to_string();
        let started_at = chrono::Utc::now().to_rfc3339();
        let completed_at = chrono::Utc::now().to_rfc3339();
        let _ = cache.record_scan(crate::cache::RecordScanInput {
            scan_id: &scan_id,
            target,
            started_at: &started_at,
            completed_at: &completed_at,
            total_findings: deduped.len() as u32,
            scanners_used: &scanners_used,
            scanners_not_run: &scanners_not_run,
            findings: &deduped,
            store_findings: true,
        });
    }

    // Only the answer is filtered: the score and the saved scan cover everything
    let reported: Vec<&CanonicalFinding> = deduped
        .iter()
        .filter(|f| min_severity.as_ref().is_none_or(|min| f.severity >= *min))
        .collect();

    Ok(json!({
        "target": target,
        "requested_layers": layers,
        "strict": strict,
        "container_images": container_images,
        "web_target": web_target,
        "warnings": warnings,
        "total_findings": reported.len(),
        "unfiltered_total": deduped.len(),
        "scanners_used": scanners_used,
        "scanners_not_run": scanners_not_run,
        "complete": complete,
        "attack_chains": chains.len(),
        "zt_score": complete.then_some(scorecard.overall_score),
        "zt_max_score": scorecard.max_score,
        "findings": reported.iter().map(|f| json!({
            "id": f.id,
            "scanner": format!("{:?}", f.scanner),
            "rule": f.rule_id,
            "severity": format!("{:?}", f.severity),
            "title": f.title,
            "file": f.location.file.to_string_lossy(),
            "line": f.location.line,
        })).collect::<Vec<_>>(),
    }))
}

/// Handle the findings tool — returns cached findings.
async fn handle_findings_tool(args: &Value) -> anyhow::Result<Value> {
    let min_severity = minimum_severity(args)?;
    let cached = load_cached_findings()?;
    let (_, findings) = match cached {
        Some(s) => s,
        None => {
            return Ok(json!({
                "message": "No cached scan found. Run a scan first using the 'scan' tool.",
                "hint": "Use: {\"name\": \"scan\", \"arguments\": {\"target\": \"/path/to/project\"}}"
            }));
        }
    };

    let unfiltered_total = findings.len();
    let filtered = findings
        .into_iter()
        .filter(|f| min_severity.as_ref().is_none_or(|min| f.severity >= *min));

    let limit = args["limit"].as_u64().unwrap_or(50) as usize;
    let truncated: Vec<_> = filtered.take(limit).collect();

    Ok(json!({
        "total": truncated.len(),
        "unfiltered_total": unfiltered_total,
        "findings": truncated.iter().map(|f| json!({
            "id": f.id,
            "scanner": format!("{:?}", f.scanner),
            "rule": f.rule_id,
            "severity": format!("{:?}", f.severity),
            "title": f.title,
            "file": f.location.file.to_string_lossy(),
            "line": f.location.line,
            "cwe": f.cwe,
            "cvss": f.cvss,
            "zt_pillars": f.zt_pillars,
        })).collect::<Vec<_>>(),
    }))
}

/// Handle the scorecard tool.
async fn handle_scorecard_tool() -> anyhow::Result<Value> {
    let cached = load_cached_findings()?;
    let (scan_id, findings) = match cached {
        Some(s) => s,
        None => {
            return Ok(json!({
                "message": "No cached scorecard. Run a scan first.",
                "hint": "Use the 'scan' tool first, then call 'scorecard' again."
            }));
        }
    };

    if !cached_scan_can_be_scored(&scan_id)? {
        return Ok(json!({
            "message": "The last scan has no score, because some requested checks didn't run.",
            "hint": "Install the missing scanners (see `apeguard version`) and scan again."
        }));
    }

    let scorecard = crate::normalize::compute_zt_scorecard(&findings);

    Ok(json!({
        "overall_score": scorecard.overall_score,
        "max_score": scorecard.max_score,
        "pillars_at_advanced_or_higher": scorecard.pillars_at_advanced_or_higher,
        "target_maturity": format!("{:?}", scorecard.target_maturity),
        "pillars": scorecard.pillars.iter().map(|p| json!({
            "name": p.name,
            "maturity": format!("{:?}", p.maturity),
            "gap_count": p.gap_count,
            "score": p.score,
        })).collect::<Vec<_>>(),
        "gap_analysis": scorecard.gap_analysis.iter().map(|g| json!({
            "pillar": g.pillar,
            "current_maturity": format!("{:?}", g.current_maturity),
            "target_maturity": format!("{:?}", g.target_maturity),
            "gap": format!("{:?}", g.gap),
            "blocking_findings": g.blocking_findings,
            "recommendations": g.recommendations,
        })).collect::<Vec<_>>(),
    }))
}

/// Handle the chains tool.
async fn handle_chains_tool() -> anyhow::Result<Value> {
    let cached = load_cached_findings()?;
    let (_, findings) = match cached {
        Some(s) => s,
        None => {
            return Ok(json!({
                "message": "No cached attack chains. Run a scan first.",
                "hint": "Use the 'scan' tool first, then call 'chains' again."
            }));
        }
    };

    let chains = crate::chain::build_attack_chains(&findings);

    Ok(json!({
        "total": chains.len(),
        "chains": chains.iter().map(|c| json!({
            "id": c.id,
            "risk_score": c.risk_score,
            "description": c.description,
            "steps": c.steps,
            "finding_ids": c.finding_ids,
            "recommendation": c.recommendation,
        })).collect::<Vec<_>>(),
    }))
}

/// Handle the architecture analysis tool.
async fn handle_arch_tool(args: &Value) -> anyhow::Result<Value> {
    let target = args["target"].as_str().unwrap_or(".");
    let target_path = validate_mcp_target_path(target)?;

    let artifacts = crate::arch::discover_artifacts(&target_path);

    let cached_findings = load_cached_findings()?
        .map(|(_, findings)| findings)
        .unwrap_or_default();

    let component_risks = if cached_findings.is_empty() {
        Vec::new()
    } else {
        crate::arch::assess_component_risks(&cached_findings, &artifacts)
    };

    let arch_diagram = if !artifacts.is_empty() && !component_risks.is_empty() {
        Some(crate::arch::generate_mermaid_diagram(
            &artifacts,
            &component_risks,
        ))
    } else {
        None
    };

    Ok(json!({
        "target": target,
        "artifacts_found": artifacts.len(),
        "component_risks_found": component_risks.len(),
        "arch_diagram": arch_diagram,
        "artifacts": artifacts.iter().map(|a| json!({
            "path": a.path.to_string_lossy(),
            "type": format!("{:?}", a.artifact_type),
            "summary": a.content_summary,
            "components": a.components,
            "dependencies": a.dependencies,
            "decisions": a.decisions.len(),
        })).collect::<Vec<_>>(),
        "component_risks": component_risks.iter().map(|r| json!({
            "component_name": r.component_name,
            "finding_count": r.finding_count,
            "critical_count": r.critical_count,
            "high_count": r.high_count,
            "risk_level": format!("{:?}", r.risk_level),
            "recommendations": r.recommendations,
        })).collect::<Vec<_>>(),
    }))
}

/// Handle resources/list request.
fn handle_resource_list(id: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "result": {
            "resources": [
                {
                    "uri": "apeguard://reports/latest",
                    "name": "Latest scan report",
                    "description": "The most recent security scan report in markdown",
                    "mimeType": "text/markdown"
                },
                {
                    "uri": "apeguard://scorecard/latest",
                    "name": "Latest Zero Trust scorecard",
                    "description": "Zero Trust maturity scorecard from the latest scan",
                    "mimeType": "application/json"
                }
            ]
        },
        "id": id
    })
}

/// Handle resources/read request.
fn handle_resource_read(id: &Value, params: &Value) -> Value {
    let uri = params.get("uri").and_then(|v| v.as_str()).or_else(|| {
        params
            .get("arguments")
            .and_then(|a| a.get("uri"))
            .and_then(|v| v.as_str())
    });

    let Some(uri) = uri else {
        return json!({
            "jsonrpc": "2.0",
            "error": {
                "code": -32602,
                "message": "Missing required parameter: uri"
            },
            "id": id
        });
    };

    let cached = match load_cached_findings() {
        Ok(c) => c,
        Err(e) => {
            return json!({
                "jsonrpc": "2.0",
                "error": {
                    "code": -32603,
                    "message": format!("Failed to load cached findings: {}", e)
                },
                "id": id
            });
        }
    };

    match uri {
        "apeguard://reports/latest" => {
            let text = if let Some((scan_id, findings)) = cached {
                let by_sev = summarize_findings_by_severity(&findings);
                let top: Vec<String> = findings
                    .iter()
                    .take(20)
                    .map(|f| {
                        format!(
                            "- **{:?}** {} (`{}`) at `{}`{}",
                            f.severity,
                            f.title,
                            f.rule_id,
                            f.location.file.to_string_lossy(),
                            f.location
                                .line
                                .map(|l| format!(":{}", l))
                                .unwrap_or_default()
                        )
                    })
                    .collect();

                format!(
                    "# ApeGuard Latest Scan Report\n\n- Scan ID: {}\n- Total findings: {}\n\n## Findings by severity\n\n- Critical: {}\n- High: {}\n- Medium: {}\n- Low: {}\n- Info: {}\n\n## Top findings\n\n{}\n",
                    scan_id,
                    findings.len(),
                    by_sev.critical,
                    by_sev.high,
                    by_sev.medium,
                    by_sev.low,
                    by_sev.info,
                    if top.is_empty() {
                        "- No findings".to_string()
                    } else {
                        top.join("\n")
                    }
                )
            } else {
                "No cached scan found. Run scan tool first.".to_string()
            };

            json!({
                "jsonrpc": "2.0",
                "result": {
                    "contents": [{
                        "uri": uri,
                        "mimeType": "text/markdown",
                        "text": text
                    }]
                },
                "id": id
            })
        }
        "apeguard://scorecard/latest" => {
            let text = if let Some((scan_id, findings)) = cached {
                // No score when some requested checks didn't run
                let scorecard = cached_scan_can_be_scored(&scan_id)
                    .unwrap_or(false)
                    .then(|| crate::normalize::compute_zt_scorecard(&findings));
                serde_json::to_string_pretty(&json!({
                    "scan_id": scan_id,
                    "scorecard": scorecard,
                }))
                .unwrap_or_else(|_| "{\"error\":\"failed to serialize scorecard\"}".to_string())
            } else {
                serde_json::to_string_pretty(&json!({
                    "message": "No cached scan found. Run scan tool first."
                }))
                .unwrap_or_else(|_| {
                    "{\"message\":\"No cached scan found. Run scan tool first.\"}".to_string()
                })
            };

            json!({
                "jsonrpc": "2.0",
                "result": {
                    "contents": [{
                        "uri": uri,
                        "mimeType": "application/json",
                        "text": text
                    }]
                },
                "id": id
            })
        }
        _ => json!({
            "jsonrpc": "2.0",
            "error": {
                "code": -32602,
                "message": format!("Unknown resource URI: {}", uri)
            },
            "id": id
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_initialize_response() {
        let resp = handle_initialize(&json!(1), &json!({"protocolVersion": "2025-11-25"}));
        assert_eq!(resp["result"]["serverInfo"]["name"], "apeguard");
        assert!(resp["result"]["capabilities"]["tools"].is_object());
    }

    #[test]
    fn test_list_tools_response() {
        let resp = handle_list_tools(&json!(1));
        let tools = resp["result"]["tools"]
            .as_array()
            .expect("mcp test: tools should be an array");
        let tool_names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(tool_names.contains(&"scan"));
        assert!(tool_names.contains(&"findings"));
        assert!(tool_names.contains(&"scorecard"));
        assert!(tool_names.contains(&"chains"));
        assert!(tool_names.contains(&"arch_analysis"));
    }

    #[test]
    fn test_resource_list() {
        let resp = handle_resource_list(&json!(1));
        let resources = resp["result"]["resources"]
            .as_array()
            .expect("mcp test: resources should be an array");
        assert!(resources
            .iter()
            .any(|r| r["uri"].as_str().unwrap_or("").contains("reports")));
    }

    #[test]
    fn test_resource_read_missing_uri() {
        let resp = handle_resource_read(&json!(1), &json!({}));
        assert!(resp.get("error").is_some());
        assert_eq!(resp["error"]["code"], -32602);
    }

    #[test]
    fn test_resource_read_unknown_uri() {
        let resp = handle_resource_read(&json!(1), &json!({"uri":"apeguard://unknown"}));
        assert!(resp.get("error").is_some());
        assert_eq!(resp["error"]["code"], -32602);
    }

    #[test]
    fn test_handle_resources_read_valid() {
        let line = r#"{"jsonrpc":"2.0","method":"resources/read","params":{"uri":"apeguard://scorecard/latest"},"id":1}"#;
        let result = tokio::runtime::Runtime::new()
            .expect("mcp test: failed to create tokio runtime")
            .block_on(handle_request(line));
        assert!(result.is_ok());
        let resp = result.expect("mcp test: request should succeed");
        assert!(resp["result"]["contents"].is_array());
    }

    #[test]
    fn test_handle_initialize_valid() {
        let line = r#"{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2025-11-25"},"id":1}"#;
        let result = tokio::runtime::Runtime::new()
            .expect("mcp test: failed to create tokio runtime")
            .block_on(handle_request(line));
        assert!(result.is_ok());
        let resp = result.expect("mcp test: request should succeed");
        assert_eq!(resp["result"]["serverInfo"]["name"], "apeguard");
    }

    #[test]
    fn test_handle_list_tools_valid() {
        let line = r#"{"jsonrpc":"2.0","method":"tools/list","id":1}"#;
        let result = tokio::runtime::Runtime::new()
            .expect("mcp test: failed to create tokio runtime")
            .block_on(handle_request(line));
        assert!(result.is_ok());
        let resp = result.expect("mcp test: request should succeed");
        assert!(resp["result"]["tools"].is_array());
    }

    #[test]
    fn test_handle_unknown_method() {
        let line = r#"{"jsonrpc":"2.0","method":"unknownMethod","id":1}"#;
        let result = tokio::runtime::Runtime::new()
            .expect("mcp test: failed to create tokio runtime")
            .block_on(handle_request(line));
        assert!(result.is_ok());
        let resp = result.expect("mcp test: request should succeed");
        assert!(resp.get("error").is_some());
        assert_eq!(resp["error"]["code"], -32601);
    }

    #[test]
    fn test_handle_invalid_json() {
        let line = "not json";
        let result = tokio::runtime::Runtime::new()
            .expect("mcp test: failed to create tokio runtime")
            .block_on(handle_request(line));
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_mcp_target_path_rejects_flags_and_traversal() {
        assert!(validate_mcp_target_path(".").is_ok());
        assert!(validate_mcp_target_path("src/scanner").is_ok());
        assert!(validate_mcp_target_path("--config=/etc/passwd").is_err());
        assert!(validate_mcp_target_path("-v").is_err());
        assert!(validate_mcp_target_path("../secret").is_err());
        assert!(validate_mcp_target_path("foo/../../bar").is_err());
    }

    #[test]
    fn test_validate_mcp_web_target_blocks_ssrf_and_flags() {
        assert!(validate_mcp_web_target("https://example.com").is_ok());
        assert!(validate_mcp_web_target("http://93.184.216.34:8080/api").is_ok());
        assert!(validate_mcp_web_target("-target").is_err());
        assert!(validate_mcp_web_target("file:///etc/passwd").is_err());
        assert!(validate_mcp_web_target("http://localhost:8080").is_err());
        assert!(validate_mcp_web_target("http://127.0.0.1:11434").is_err());
        assert!(validate_mcp_web_target("http://169.254.169.254/latest/meta-data/").is_err());
        assert!(validate_mcp_web_target("http://10.0.0.1/admin").is_err());
        assert!(validate_mcp_web_target("http://192.168.1.1/").is_err());
        assert!(validate_mcp_web_target("http://[::1]:8000").is_err());
    }

    #[test]
    fn test_validate_mcp_web_target_blocks_ssrf_bypasses() {
        // Decimal-integer IP form (inet_aton semantics resolve via getaddrinfo)
        assert!(
            validate_mcp_web_target("http://2130706433/").is_err(),
            "decimal IP encoding must be rejected"
        );
        // Hex IP encoding
        assert!(
            validate_mcp_web_target("http://0x7f000001/").is_err(),
            "hex IP encoding must be rejected"
        );
        // IPv4-mapped IPv6 reaching IPv4 loopback
        assert!(
            validate_mcp_web_target("http://[::ffff:127.0.0.1]/").is_err(),
            "IPv4-mapped IPv6 to loopback must be rejected"
        );
        assert!(
            validate_mcp_web_target("http://[::ffff:10.0.0.1]/").is_err(),
            "IPv4-mapped IPv6 to private range must be rejected"
        );
        // Trailing DNS dot
        assert!(
            validate_mcp_web_target("http://localhost./").is_err(),
            "trailing dot must not bypass the localhost check"
        );
        // IPv6 zone ID
        assert!(
            validate_mcp_web_target("http://[::1%25eth0]/").is_err(),
            "zone ID must not bypass the ::1 check"
        );
        // userinfo must not hide the real host
        assert!(validate_mcp_web_target("http://user@127.0.0.1/").is_err());
        // Legitimate public targets still allowed
        assert!(validate_mcp_web_target("https://example.com.").is_ok());
    }
}
