// ApeGuard Cache Module
// SQLite-based cache for incremental scanning.
// Stores file content hashes and their last scan result.
use crate::find::{has_unchecked_area, CanonicalFinding, ScannerNotRun};
use rusqlite::{params, Connection};
use serde::Serialize;
use std::path::{Path, PathBuf};

/// SQLite-backed cache for incremental scanning results.
///
/// Stores file content hashes and scan results to enable
/// incremental scans that skip unchanged files.
pub struct ScanCache {
    conn: Connection,
    enabled: bool,
    db_path: PathBuf,
}

/// Input parameters for recording a completed scan in the cache.
pub struct RecordScanInput<'a> {
    /// Unique scan identifier
    pub scan_id: &'a str,
    /// Target path or repository scanned
    pub target: &'a str,
    /// ISO-8601 timestamp when the scan started
    pub started_at: &'a str,
    /// ISO-8601 timestamp when the scan completed
    pub completed_at: &'a str,
    /// Total number of findings discovered
    pub total_findings: u32,
    /// Names of the scanners that completed
    pub scanners_used: &'a [String],
    /// Requested scanners that didn't complete
    pub scanners_not_run: &'a [ScannerNotRun],
    /// All findings from the scan
    pub findings: &'a [CanonicalFinding],
    /// Store the full findings snapshot in the cache.
    ///
    /// When `false`, only scan metadata (count, scanners, timestamps) is
    /// persisted and the findings snapshot is stored empty. The `report
    /// --snapshot` and `compare` commands require this to be `true`.
    pub store_findings: bool,
}

impl ScanCache {
    /// Open or create the SQLite cache database
    pub fn open(cache_dir: &Path) -> anyhow::Result<Self> {
        std::fs::create_dir_all(cache_dir)?;
        let db_path = cache_dir.join("apeguard.db");
        let conn = Connection::open(&db_path)?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS scan_history (
                scan_id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                started_at TEXT NOT NULL,
                completed_at TEXT,
                total_findings INTEGER DEFAULT 0,
                scanners_used TEXT,
                findings_snapshot TEXT,
                scanners_not_run TEXT
            );",
        )?;

        // Migration: add findings_snapshot column (harmless to ignore — only relevant for upgrades)
        if let Err(e) = conn.execute(
            "ALTER TABLE scan_history ADD COLUMN findings_snapshot TEXT",
            [],
        ) {
            tracing::debug!("Migration skipped: {}", e);
        }
        // Migration: add scanners_not_run column. NULL marks scans by older
        // versions, which didn't record whether every scanner ran.
        if let Err(e) = conn.execute(
            "ALTER TABLE scan_history ADD COLUMN scanners_not_run TEXT",
            [],
        ) {
            tracing::debug!("Migration skipped: {}", e);
        }

        Ok(ScanCache {
            conn,
            enabled: true,
            db_path,
        })
    }

    /// Create a disabled cache (no-op)
    pub fn disabled() -> anyhow::Result<Self> {
        Ok(ScanCache {
            conn: Connection::open_in_memory()?,
            enabled: false,
            db_path: PathBuf::from(":memory:"),
        })
    }

    /// Get findings snapshot for a specific scan
    pub fn get_scan_findings(
        &self,
        scan_id: &str,
    ) -> anyhow::Result<Option<Vec<CanonicalFinding>>> {
        if !self.enabled {
            return Ok(None);
        }

        let mut stmt = self
            .conn
            .prepare("SELECT findings_snapshot FROM scan_history WHERE scan_id = ?1")?;

        let result: Option<String> = stmt.query_row(params![scan_id], |row| row.get(0)).ok();

        match result {
            Some(json) => {
                let findings = parse_findings(&json)?;
                Ok(Some(findings))
            }
            None => Ok(None),
        }
    }

    /// Get findings for the most recent scan, of the given target or else of any
    pub fn get_latest_scan_findings(
        &self,
        target: Option<&str>,
    ) -> anyhow::Result<Option<(String, Vec<CanonicalFinding>)>> {
        if !self.enabled {
            return Ok(None);
        }

        let mut stmt = self.conn.prepare(
            "SELECT scan_id, findings_snapshot, started_at FROM scan_history
             WHERE ?1 IS NULL OR target = ?1 ORDER BY started_at DESC LIMIT 1",
        )?;

        let result: Option<(String, String, String)> = stmt
            .query_row(params![target.map(full_target)], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .ok();

        match result {
            Some((scan_id, json, started_at)) => {
                // Defense against cache poisoning (F-005): a malicious repo can
                // pre-seed a cache DB with a far-future started_at so its row
                // always wins get_latest. Refuse rows whose started_at is in the
                // future by more than a small clock-skew tolerance.
                if let Ok(parsed) = chrono::DateTime::parse_from_rfc3339(&started_at) {
                    let now = chrono::Utc::now();
                    if parsed > now + chrono::Duration::minutes(5) {
                        tracing::warn!(
                            "Cache: ignoring scan '{}' with future started_at {} (possible cache poisoning)",
                            scan_id,
                            started_at
                        );
                        return Ok(None);
                    }
                }
                let findings = parse_findings(&json)?;
                Ok(Some((scan_id, findings)))
            }
            None => Ok(None),
        }
    }

    /// Get the latest scan record metadata (without findings)
    #[expect(dead_code)] // kept for backward compat; prefer get_scan_record(None)
    pub fn get_latest_scan_record(&self) -> anyhow::Result<Option<ScanRecord>> {
        self.get_scan_record(None)
    }

    /// Get a scan record by ID, or the latest if `scan_id` is None.
    pub fn get_scan_record(&self, scan_id: Option<&str>) -> anyhow::Result<Option<ScanRecord>> {
        if !self.enabled {
            return Ok(None);
        }

        let sql = if scan_id.is_some() {
            "SELECT scan_id, target, started_at, completed_at, total_findings, scanners_used, scanners_not_run
             FROM scan_history WHERE scan_id = ?1"
        } else {
            "SELECT scan_id, target, started_at, completed_at, total_findings, scanners_used, scanners_not_run
             FROM scan_history ORDER BY started_at DESC LIMIT 1"
        };

        let mut stmt = self.conn.prepare(sql)?;

        let result = if let Some(id) = scan_id {
            stmt.query_row(params![id], |row| {
                Ok(ScanRecord {
                    scan_id: row.get(0)?,
                    target: row.get(1)?,
                    started_at: row.get(2)?,
                    completed_at: row.get(3)?,
                    total_findings: row.get(4)?,
                    scanners_used: row.get(5)?,
                    scanners_not_run: parse_not_run(row.get(6)?),
                })
            })
            .ok()
        } else {
            stmt.query_row([], |row| {
                Ok(ScanRecord {
                    scan_id: row.get(0)?,
                    target: row.get(1)?,
                    started_at: row.get(2)?,
                    completed_at: row.get(3)?,
                    total_findings: row.get(4)?,
                    scanners_used: row.get(5)?,
                    scanners_not_run: parse_not_run(row.get(6)?),
                })
            })
            .ok()
        };

        Ok(result)
    }

    /// Get cache statistics: file count, scan count, database size
    pub fn stats(&self) -> anyhow::Result<CacheStats> {
        let scan_count: u64 = if self.enabled {
            self.conn
                .query_row("SELECT COUNT(*) FROM scan_history", [], |row| {
                    let n: i64 = row.get(0)?;
                    Ok(n.max(0) as u64)
                })
                .unwrap_or(0)
        } else {
            0
        };

        let total_findings: u64 = if self.enabled {
            self.conn
                .query_row(
                    "SELECT COALESCE(SUM(total_findings), 0) FROM scan_history",
                    [],
                    |row| {
                        let n: i64 = row.get(0)?;
                        Ok(n.max(0) as u64)
                    },
                )
                .unwrap_or(0)
        } else {
            0
        };

        let db_size = std::fs::metadata(&self.db_path)
            .map(|m| m.len())
            .unwrap_or(0);

        Ok(CacheStats {
            scan_count,
            total_findings,
            database_size_bytes: db_size,
            enabled: self.enabled,
        })
    }

    /// Prune old cache entries, keeping only the N most recent scans
    pub fn prune(&self, keep: u32) -> anyhow::Result<u64> {
        if !self.enabled {
            return Ok(0);
        }

        // Find the cutoff scan_id — keep the N most recent
        let cutoff: Option<String> = self
            .conn
            .query_row(
                "SELECT scan_id FROM scan_history ORDER BY started_at DESC LIMIT 1 OFFSET ?1",
                params![keep],
                |row| row.get(0),
            )
            .ok();

        let removed = if let Some(cutoff_id) = cutoff {
            // Remove old scan records
            self.conn.execute(
                "DELETE FROM scan_history WHERE started_at < (SELECT started_at FROM scan_history WHERE scan_id = ?1)",
                params![cutoff_id],
            )?;

            // Remove cache entries not referenced by recent scans (keep all for now — hard to
            // determine which files were scanned in which sessions without a join table)
            // For simplicity, just count what we removed from scan_history
            self.conn.query_row("SELECT changes()", [], |row| {
                let n: i64 = row.get(0)?;
                Ok(n.max(0) as u64)
            })?
        } else {
            // Fewer scans than keep threshold, nothing to prune
            0
        };

        // VACUUM to reclaim disk space
        if removed > 0 {
            let _ = self.conn.execute_batch("VACUUM;");
        }

        Ok(removed)
    }

    /// Enforce TTL by removing entries older than `ttl_hours`.
    pub fn enforce_ttl(&self, ttl_hours: u32) -> anyhow::Result<u64> {
        if !self.enabled || ttl_hours == 0 {
            return Ok(0);
        }

        let cutoff = chrono::Utc::now() - chrono::Duration::hours(ttl_hours as i64);

        self.conn.execute(
            "DELETE FROM scan_history WHERE started_at < ?1",
            params![cutoff.to_rfc3339()],
        )?;
        let removed_history: u64 = {
            let n: i64 = self
                .conn
                .query_row("SELECT changes()", [], |row| row.get(0))?;
            n.max(0) as u64
        };

        let removed = removed_history;

        if removed > 0 {
            let _ = self.conn.execute_batch("VACUUM;");
        }

        Ok(removed)
    }

    /// Record a scan session in history with findings snapshot
    pub fn record_scan(&self, input: RecordScanInput<'_>) -> anyhow::Result<()> {
        if !self.enabled {
            return Ok(());
        }

        let scanners = input.scanners_used.join(",");
        // When store_findings is false, persist only an empty snapshot so the
        // cache stays lean (metadata such as count/scanners/timestamps is kept).
        let findings_json = if input.store_findings {
            serde_json::to_string(input.findings)?
        } else {
            "[]".to_string()
        };

        self.conn.execute(
            "INSERT OR REPLACE INTO scan_history (scan_id, target, started_at, completed_at, total_findings, scanners_used, findings_snapshot, scanners_not_run)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                input.scan_id,
                full_target(input.target),
                input.started_at,
                input.completed_at,
                input.total_findings,
                scanners,
                findings_json,
                serde_json::to_string(input.scanners_not_run)?
            ],
        )?;

        Ok(())
    }

    /// Get the last N scan summaries
    #[expect(dead_code)] // exercised by tests; not yet exposed via CLI
    pub fn recent_scans(&self, limit: u32) -> anyhow::Result<Vec<ScanRecord>> {
        if !self.enabled {
            return Ok(vec![]);
        }

        let mut stmt = self.conn.prepare(
            "SELECT scan_id, target, started_at, completed_at, total_findings, scanners_used, scanners_not_run
             FROM scan_history ORDER BY started_at DESC LIMIT ?1",
        )?;

        let records = stmt
            .query_map(params![limit], |row| {
                Ok(ScanRecord {
                    scan_id: row.get(0)?,
                    target: row.get(1)?,
                    started_at: row.get(2)?,
                    completed_at: row.get(3)?,
                    total_findings: row.get(4)?,
                    scanners_used: row.get(5)?,
                    scanners_not_run: parse_not_run(row.get(6)?),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        Ok(records)
    }
}

/// Summary of a previously recorded scan from the cache.
#[derive(Debug, Clone)]
#[expect(dead_code)] // fields exercised by tests; not yet exposed via CLI
pub struct ScanRecord {
    /// Unique scan identifier
    pub scan_id: String,
    /// Target that was scanned
    pub target: String,
    /// ISO-8601 timestamp when the scan started
    pub started_at: String,
    /// ISO-8601 timestamp when the scan completed
    pub completed_at: Option<String>,
    /// Total findings discovered
    pub total_findings: u32,
    /// Comma-separated list of the scanners that completed
    pub scanners_used: String,
    /// Requested scanners that didn't complete. `None` when the scan was
    /// recorded by a version that didn't keep track of it.
    pub scanners_not_run: Option<Vec<ScannerNotRun>>,
}

impl ScanRecord {
    /// Names of the scanners that completed
    pub fn completed_scanners(&self) -> Vec<String> {
        self.scanners_used
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Whether every requested check is known to have run, so that the findings
    /// can be turned into a score
    pub fn can_be_scored(&self) -> bool {
        self.scanners_not_run
            .as_ref()
            .is_some_and(|not_run| !has_unchecked_area(&self.completed_scanners(), not_run))
    }
}

/// The full path of a target, because `.` is another folder in every folder
pub fn full_target(target: &str) -> String {
    std::fs::canonicalize(target)
        .or_else(|_| std::path::absolute(target))
        .map_or_else(|_| target.to_string(), |p| p.to_string_lossy().into_owned())
}

fn parse_not_run(json: Option<String>) -> Option<Vec<ScannerNotRun>> {
    json.and_then(|json| serde_json::from_str(&json).ok())
}

/// Findings stored by older versions can still hold secrets
fn parse_findings(json: &str) -> anyhow::Result<Vec<CanonicalFinding>> {
    let findings: Vec<CanonicalFinding> = serde_json::from_str(json)?;
    Ok(findings
        .into_iter()
        .map(CanonicalFinding::without_secret_text)
        .collect())
}

/// Statistics about the scan cache
#[derive(Debug, Clone, Serialize)]
pub struct CacheStats {
    pub scan_count: u64,
    pub total_findings: u64,
    pub database_size_bytes: u64,
    pub enabled: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::find::{CanonicalFinding, Confidence, FindingLocation, ScannerType, Severity};

    fn sample_finding() -> CanonicalFinding {
        CanonicalFinding {
            id: "F-1".to_string(),
            scanner: ScannerType::Gitleaks,
            scanner_version: None,
            rule_id: "generic-api-key".to_string(),
            severity: Severity::High,
            confidence: Confidence::Certain,
            title: "Secret found".to_string(),
            description: "Hardcoded key".to_string(),
            location: FindingLocation {
                file: PathBuf::from(".env"),
                line: Some(1),
                column: None,
                commit: None,
                author: None,
                snippet: Some("API_KEY=...".to_string()),
            },
            cwe: Some("CWE-798".to_string()),
            cvss: Some(7.5),
            remediation: Some("Rotate key".to_string()),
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

    #[test]
    fn test_record_scan_persists_timestamps() {
        let tmp = tempfile::tempdir().expect("failed to create temp dir for cache test");
        let cache = ScanCache::open(tmp.path()).expect("cache test: failed to open cache");

        let findings = vec![sample_finding()];
        let started = "2026-01-01T00:00:00Z";
        let completed = "2026-01-01T00:05:00Z";
        cache
            .record_scan(RecordScanInput {
                scan_id: "scan-1",
                target: ".",
                started_at: started,
                completed_at: completed,
                total_findings: findings.len() as u32,
                scanners_used: &["gitleaks".to_string()],
                scanners_not_run: &[],
                findings: &findings,
                store_findings: true,
            })
            .expect("cache test: record_scan should succeed");

        let row: (String, String) = cache
            .conn
            .query_row(
                "SELECT started_at, completed_at FROM scan_history WHERE scan_id = ?1",
                params!["scan-1"],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("cache test: query_row should succeed");

        assert_eq!(row.0, started);
        assert_eq!(row.1, completed);
    }

    #[test]
    fn test_record_scan_respects_store_findings_flag() {
        let tmp = tempfile::tempdir().expect("failed to create temp dir for cache test");
        let cache = ScanCache::open(tmp.path()).expect("cache test: failed to open cache");

        let findings = vec![sample_finding()];

        // store_findings: true → full snapshot persisted
        cache
            .record_scan(RecordScanInput {
                scan_id: "scan-store",
                target: ".",
                started_at: "2026-01-01T00:00:00Z",
                completed_at: "2026-01-01T00:05:00Z",
                total_findings: findings.len() as u32,
                scanners_used: &["gitleaks".to_string()],
                scanners_not_run: &[],
                findings: &findings,
                store_findings: true,
            })
            .expect("cache test: record_scan should succeed");

        let stored = cache.get_scan_findings("scan-store").unwrap();
        assert_eq!(stored.unwrap().len(), 1);

        // store_findings: false → snapshot stored empty (metadata retained)
        cache
            .record_scan(RecordScanInput {
                scan_id: "scan-nostore",
                target: ".",
                started_at: "2026-01-02T00:00:00Z",
                completed_at: "2026-01-02T00:05:00Z",
                total_findings: findings.len() as u32,
                scanners_used: &["gitleaks".to_string()],
                scanners_not_run: &[],
                findings: &findings,
                store_findings: false,
            })
            .expect("cache test: record_scan should succeed");

        let empty = cache.get_scan_findings("scan-nostore").unwrap();
        assert_eq!(empty.unwrap().len(), 0);

        // Metadata (count) is still recorded even when findings are omitted.
        let count: u32 = cache
            .conn
            .query_row(
                "SELECT total_findings FROM scan_history WHERE scan_id = ?1",
                params!["scan-nostore"],
                |r| r.get(0),
            )
            .expect("cache test: query_row should succeed");
        assert_eq!(count, 1);
    }

    #[test]
    fn test_enforce_ttl_prunes_old_scan_history() {
        let tmp = tempfile::tempdir().expect("failed to create temp dir for cache test");
        let cache = ScanCache::open(tmp.path()).expect("cache test: failed to open cache");

        // Insert very old record directly
        cache
            .conn
            .execute(
                "INSERT INTO scan_history (scan_id, target, started_at, completed_at, total_findings, scanners_used, findings_snapshot)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    "old-scan",
                    ".",
                    "2000-01-01T00:00:00Z",
                    "2000-01-01T00:01:00Z",
                    0u32,
                    "gitleaks",
                    "[]"
                ],
            )
            .expect("cache test: execute should succeed");

        let removed = cache
            .enforce_ttl(24)
            .expect("cache test: enforce_ttl should succeed");
        assert!(removed >= 1);

        let old_exists: Option<String> = cache
            .conn
            .query_row(
                "SELECT scan_id FROM scan_history WHERE scan_id = ?1",
                params!["old-scan"],
                |r| r.get(0),
            )
            .ok();
        assert!(old_exists.is_none());
    }

    #[test]
    fn test_disabled_cache_returns_none() {
        let cache = ScanCache::disabled().expect("disabled cache should open");

        // All query methods should return None when disabled
        assert!(cache.get_scan_findings("any-scan").unwrap().is_none());
        assert!(cache.get_latest_scan_findings(None).unwrap().is_none());
        assert!(cache.get_latest_scan_record().unwrap().is_none());

        // record_scan on disabled cache should be a no-op
        let findings = vec![sample_finding()];
        cache
            .record_scan(RecordScanInput {
                scan_id: "scan-1",
                target: ".",
                started_at: "2026-01-01T00:00:00Z",
                completed_at: "2026-01-01T00:05:00Z",
                total_findings: findings.len() as u32,
                scanners_used: &["gitleaks".to_string()],
                scanners_not_run: &[],
                findings: &findings,
                store_findings: true,
            })
            .expect("disabled record_scan should succeed");

        assert!(cache.get_scan_findings("scan-1").unwrap().is_none());
    }

    #[test]
    fn test_stats_returns_counts() {
        let tmp = tempfile::tempdir().expect("failed to create temp dir for cache test");
        let cache = ScanCache::open(tmp.path()).expect("cache test: failed to open cache");

        let findings = vec![sample_finding()];
        cache
            .record_scan(RecordScanInput {
                scan_id: "scan-1",
                target: ".",
                started_at: "2026-01-01T00:00:00Z",
                completed_at: "2026-01-01T00:05:00Z",
                total_findings: findings.len() as u32,
                scanners_used: &["gitleaks".to_string()],
                scanners_not_run: &[],
                findings: &findings,
                store_findings: true,
            })
            .expect("record_scan should succeed");

        let stats = cache.stats().expect("stats should succeed");
        assert_eq!(stats.scan_count, 1);
        assert_eq!(stats.total_findings, 1);
        assert!(stats.enabled);
        assert!(stats.database_size_bytes > 0);
    }

    #[test]
    fn test_get_latest_scan_record_metadata_only() {
        let tmp = tempfile::tempdir().expect("failed to create temp dir for cache test");
        let cache = ScanCache::open(tmp.path()).expect("cache test: failed to open cache");

        let findings = vec![sample_finding()];
        cache
            .record_scan(RecordScanInput {
                scan_id: "scan-1",
                target: "/my/target",
                started_at: "2026-01-01T00:00:00Z",
                completed_at: "2026-01-01T00:05:00Z",
                total_findings: findings.len() as u32,
                scanners_used: &["gitleaks".to_string(), "semgrep".to_string()],
                scanners_not_run: &[],
                findings: &findings,
                store_findings: true,
            })
            .expect("record_scan should succeed");

        let record = cache
            .get_latest_scan_record()
            .expect("get_latest_scan_record should succeed")
            .expect("should have a record");
        assert_eq!(record.scan_id, "scan-1");
        assert_eq!(record.target, full_target("/my/target"));
        assert_eq!(record.started_at, "2026-01-01T00:00:00Z");
        assert_eq!(record.completed_at.as_deref(), Some("2026-01-01T00:05:00Z"));
        assert_eq!(record.total_findings, 1);
        assert_eq!(record.scanners_used, "gitleaks,semgrep");
    }

    #[test]
    fn test_prune_keeps_n_most_recent() {
        let tmp = tempfile::tempdir().expect("failed to create temp dir for cache test");
        let cache = ScanCache::open(tmp.path()).expect("cache test: failed to open cache");

        let findings = vec![sample_finding()];

        // Record 3 scans with distinct timestamps
        for (i, scan_id) in ["scan-1", "scan-2", "scan-3"].iter().enumerate() {
            cache
                .record_scan(RecordScanInput {
                    scan_id,
                    target: ".",
                    started_at: &format!("2026-01-0{}T00:00:00Z", i + 1),
                    completed_at: &format!("2026-01-0{}T00:05:00Z", i + 1),
                    total_findings: findings.len() as u32,
                    scanners_used: &["gitleaks".to_string()],
                    scanners_not_run: &[],
                    findings: &findings,
                    store_findings: true,
                })
                .expect("record_scan should succeed");
        }

        // prune(1) keeps the 1 most recent + boundary, removes 1 older record
        let removed = cache.prune(1).expect("prune should succeed");
        assert_eq!(removed, 1);

        // scan-1 (oldest) should be gone, scan-2 and scan-3 should remain
        assert!(cache.get_scan_findings("scan-1").unwrap().is_none());
        assert!(cache.get_scan_findings("scan-2").unwrap().is_some());
        assert!(cache.get_scan_findings("scan-3").unwrap().is_some());
    }

    #[test]
    fn test_recent_scans_returns_n_most_recent() {
        let tmp = tempfile::tempdir().expect("failed to create temp dir for cache test");
        let cache = ScanCache::open(tmp.path()).expect("cache test: failed to open cache");

        let findings = vec![sample_finding()];

        // Record 3 scans
        for (i, scan_id) in ["scan-1", "scan-2", "scan-3"].iter().enumerate() {
            cache
                .record_scan(RecordScanInput {
                    scan_id,
                    target: ".",
                    started_at: &format!("2026-01-0{}T00:00:00Z", i + 1),
                    completed_at: &format!("2026-01-0{}T00:05:00Z", i + 1),
                    total_findings: findings.len() as u32,
                    scanners_used: &["gitleaks".to_string()],
                    scanners_not_run: &[],
                    findings: &findings,
                    store_findings: true,
                })
                .expect("record_scan should succeed");
        }

        // Request 2 most recent
        let recent = cache.recent_scans(2).expect("recent_scans should succeed");
        assert_eq!(recent.len(), 2);
        // Most recent first
        assert_eq!(recent[0].scan_id, "scan-3");
        assert_eq!(recent[1].scan_id, "scan-2");
    }

    #[test]
    fn test_get_scan_findings_returns_none_for_missing_scan() {
        let tmp = tempfile::tempdir().expect("failed to create temp dir for cache test");
        let cache = ScanCache::open(tmp.path()).expect("cache test: failed to open cache");

        assert!(cache.get_scan_findings("nonexistent").unwrap().is_none());
    }

    #[test]
    fn test_get_latest_scan_findings_returns_none_when_empty() {
        let tmp = tempfile::tempdir().expect("failed to create temp dir for cache test");
        let cache = ScanCache::open(tmp.path()).expect("cache test: failed to open cache");

        assert!(cache.get_latest_scan_findings(None).unwrap().is_none());
    }

    #[test]
    fn old_snapshots_lose_their_secrets_and_their_score() {
        let dir = tempfile::tempdir().expect("cache test: temp dir");
        let cache = ScanCache::open(dir.path()).expect("cache test: open");
        let mut finding = sample_finding();
        finding.scanner = crate::find::ScannerType::Gitleaks;
        finding.location.snippet = Some("key = made-up-value".to_string());
        finding.evidence = Some("Match: made-up-value".to_string());
        finding.remediation = Some("git log --all -p -S \"made-up-value\"".to_string());
        let json = serde_json::to_string(&vec![finding]).expect("cache test: JSON");
        // As an older version wrote it: without scanners_not_run
        cache
            .conn
            .execute(
                "INSERT INTO scan_history (scan_id, target, started_at, total_findings, scanners_used, findings_snapshot)
                 VALUES ('old', '.', ?1, 1, 'gitleaks', ?2)",
                params![chrono::Utc::now().to_rfc3339(), json],
            )
            .expect("cache test: insert");

        let by_id = cache.get_scan_findings("old").unwrap().unwrap();
        let (_, latest) = cache.get_latest_scan_findings(None).unwrap().unwrap();
        for findings in [by_id, latest] {
            let text = serde_json::to_string(&findings).unwrap();
            assert!(!text.contains("made-up-value"), "{text}");
        }
        let record = cache.get_scan_record(Some("old")).unwrap().unwrap();
        assert!(!record.can_be_scored());
    }
}
