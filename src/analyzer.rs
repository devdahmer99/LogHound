use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use flate2::read::GzDecoder;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::Serialize;
use walkdir::WalkDir;

use crate::parser::{parse_line, ParsedEntry};
use crate::rules::{evaluate_entry, CompiledRule, Finding, Severity};

#[derive(Debug, Clone, Serialize)]
pub struct IpSummary {
    pub ip: String,
    pub requests: usize,
    pub errors_4xx_5xx: usize,
    pub findings: usize,
    pub risk_score: usize,
    pub distinct_rules: usize,
    pub distinct_files: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleSummary {
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mitre: Option<String>,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct CorrelationAlert {
    pub alert_id: String,
    pub severity: Severity,
    pub ip: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct IocBundle {
    pub ips: BTreeSet<String>,
    pub urls: BTreeSet<String>,
    pub emails: BTreeSet<String>,
    pub hashes_sha256: BTreeSet<String>,
    pub hashes_sha1: BTreeSet<String>,
    pub hashes_md5: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnalysisReport {
    pub version: String,
    pub files_scanned: usize,
    pub total_lines: usize,
    pub formats: BTreeMap<String, usize>,
    pub severities: BTreeMap<String, usize>,
    pub status_codes: BTreeMap<u16, usize>,
    pub top_ips: Vec<IpSummary>,
    pub top_paths: Vec<(String, usize)>,
    pub rule_hits: Vec<RuleSummary>,
    pub correlations: Vec<CorrelationAlert>,
    pub timeline: BTreeMap<String, usize>,
    pub findings: Vec<Finding>,
    pub custom_matches: Vec<ParsedEntry>,
}

#[derive(Default)]
pub struct ScanOptions<'a> {
    pub min_severity: Severity,
    pub custom_regex: Option<&'a Regex>,
    pub exclude_regex: Option<&'a Regex>,
    pub ip_filter: Option<&'a str>,
    pub category_filter: Option<&'a str>,
    pub max_findings: usize,
    pub top_n: usize,
}

impl Default for Severity {
    fn default() -> Self {
        Severity::Low
    }
}

static RE_URL: Lazy<Regex> = Lazy::new(|| Regex::new(r#"https?://[^\s"'<>)]+"#).unwrap());
static RE_EMAIL: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap());
static RE_SHA256: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[a-fA-F0-9]{64}\b").unwrap());
static RE_SHA1: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[a-fA-F0-9]{40}\b").unwrap());
static RE_MD5: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[a-fA-F0-9]{32}\b").unwrap());
static RE_IP_STRICT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b").unwrap()
});

pub fn collect_files(target: &Path) -> Result<Vec<PathBuf>> {
    if target.is_file() {
        return Ok(vec![target.to_path_buf()]);
    }
    if target.is_dir() {
        let mut files = Vec::new();
        for entry in WalkDir::new(target).into_iter().filter_map(|e| e.ok()) {
            let p = entry.path();
            if p.is_file() {
                files.push(p.to_path_buf());
            }
        }
        files.sort();
        return Ok(files);
    }
    anyhow::bail!("Target path does not exist: {}", target.display());
}

fn open_reader(path: &Path) -> Result<Box<dyn BufRead>> {
    let file = File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
    let is_gz = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("gz"))
        .unwrap_or(false);
    if is_gz {
        Ok(Box::new(BufReader::new(GzDecoder::new(file))))
    } else {
        Ok(Box::new(BufReader::new(file)))
    }
}

fn bucket_timestamp(ts: &str) -> String {
    if ts.len() >= 13 && (ts.as_bytes()[4] == b'/' || ts.as_bytes()[4] == b'-') {
        return format!("{}:00", &ts[..13].replace('T', " "));
    }
    if ts.len() >= 15 && ts.contains(':') {
        return format!("{}:00", &ts[..14]);
    }
    ts.to_string()
}

struct IpAccum {
    requests: usize,
    errors_4xx_5xx: usize,
    auth_fails: usize,
    auth_ok_after_fail: bool,
    findings: usize,
    risk_score: usize,
    rules: HashSet<String>,
    files: HashSet<String>,
}

impl Default for IpAccum {
    fn default() -> Self {
        Self {
            requests: 0,
            errors_4xx_5xx: 0,
            auth_fails: 0,
            auth_ok_after_fail: false,
            findings: 0,
            risk_score: 0,
            rules: HashSet::new(),
            files: HashSet::new(),
        }
    }
}

pub fn analyze_paths(
    target: &Path,
    rules: &[CompiledRule],
    opts: &ScanOptions<'_>,
) -> Result<AnalysisReport> {
    let files = collect_files(target)?;
    let mut total_lines = 0usize;
    let mut formats: BTreeMap<String, usize> = BTreeMap::new();
    let mut severities: BTreeMap<String, usize> = BTreeMap::new();
    let mut status_codes: BTreeMap<u16, usize> = BTreeMap::new();
    let mut path_counts: HashMap<String, usize> = HashMap::new();
    let mut ip_stats: HashMap<String, IpAccum> = HashMap::new();
    let mut rule_counts: HashMap<String, (String, Severity, Option<String>, usize)> = HashMap::new();
    let mut timeline: BTreeMap<String, usize> = BTreeMap::new();
    let mut findings = Vec::new();
    let mut custom_matches = Vec::new();

    for file_path in &files {
        let display_name = file_path.display().to_string();
        let reader = open_reader(file_path)?;

        for (idx, line_res) in reader.lines().enumerate() {
            let raw = match line_res {
                Ok(l) => l,
                Err(_) => continue,
            };
            if raw.trim().is_empty() {
                continue;
            }
            if let Some(ex) = opts.exclude_regex {
                if ex.is_match(&raw) {
                    continue;
                }
            }

            let entry = parse_line(&display_name, idx + 1, &raw);
            if let Some(ip_f) = opts.ip_filter {
                if entry.ip.as_deref() != Some(ip_f) {
                    continue;
                }
            }

            total_lines += 1;
            *formats.entry(entry.format.to_string()).or_insert(0) += 1;

            if let Some(status) = entry.status {
                *status_codes.entry(status).or_insert(0) += 1;
            }
            if let Some(ref p) = entry.path {
                *path_counts.entry(p.clone()).or_insert(0) += 1;
            }
            if let Some(ref ts) = entry.timestamp {
                *timeline.entry(bucket_timestamp(ts)).or_insert(0) += 1;
            }

            if let Some(ref ip) = entry.ip {
                let st = ip_stats.entry(ip.clone()).or_default();
                st.requests += 1;
                st.files.insert(display_name.clone());
                if matches!(entry.status, Some(s) if s >= 400) {
                    st.errors_4xx_5xx += 1;
                    st.risk_score += 1;
                }
                let low_msg = entry.message.to_lowercase();
                if matches!(entry.status, Some(401))
                    || low_msg.contains("failed password")
                    || low_msg.contains("invalid user")
                    || low_msg.contains("authentication failure")
                {
                    st.auth_fails += 1;
                } else if st.auth_fails >= 3
                    && (matches!(entry.status, Some(200))
                        || low_msg.contains("accepted password")
                        || low_msg.contains("accepted publickey"))
                {
                    st.auth_ok_after_fail = true;
                }
            }

            if let Some(re) = opts.custom_regex {
                if re.is_match(&entry.raw) && custom_matches.len() < opts.max_findings {
                    custom_matches.push(entry.clone());
                }
            }

            let hits = evaluate_entry(&entry, rules, opts.min_severity, opts.category_filter);
            for hit in hits {
                *severities.entry(hit.severity.to_string()).or_insert(0) += 1;
                let rc = rule_counts
                    .entry(hit.rule_id.clone())
                    .or_insert((hit.rule_name.clone(), hit.severity, hit.mitre.clone(), 0));
                rc.3 += 1;

                if let Some(ref ip) = hit.ip {
                    let weight = match hit.severity {
                        Severity::Critical => 10,
                        Severity::High => 5,
                        Severity::Medium => 3,
                        Severity::Low => 1,
                        Severity::Info => 0,
                    };
                    let st = ip_stats.entry(ip.clone()).or_default();
                    st.findings += 1;
                    st.risk_score += weight;
                    st.rules.insert(hit.rule_id.clone());
                }

                if findings.len() < opts.max_findings {
                    findings.push(hit);
                }
            }
        }
    }

    // Correlation engine (Blue Team)
    let mut correlations = Vec::new();
    for (ip, st) in &ip_stats {
        if st.auth_ok_after_fail && st.auth_fails >= 3 {
            correlations.push(CorrelationAlert {
                alert_id: "CORR_BRUTE_SUCCESS".into(),
                severity: Severity::Critical,
                ip: ip.clone(),
                title: "Possible Brute Force Followed by Success".into(),
                detail: format!(
                    "{} failed auth/401 events followed by HTTP 200 / Accepted login from {}",
                    st.auth_fails, ip
                ),
            });
        }
        if st.rules.len() >= 3 {
            let mut list: Vec<_> = st.rules.iter().cloned().collect();
            list.sort();
            correlations.push(CorrelationAlert {
                alert_id: "CORR_MULTI_VECTOR".into(),
                severity: Severity::High,
                ip: ip.clone(),
                title: "Multi-Rule / Multi-Vector Activity".into(),
                detail: format!("Triggered {} distinct rules: {}", list.len(), list.join(", ")),
            });
        }
        if st.files.len() >= 2 && st.findings > 0 {
            correlations.push(CorrelationAlert {
                alert_id: "CORR_CROSS_FILE".into(),
                severity: Severity::Medium,
                ip: ip.clone(),
                title: "Cross-Log Correlation".into(),
                detail: format!(
                    "IP observed across {} separate log files ({} findings, {} total events)",
                    st.files.len(),
                    st.findings,
                    st.requests
                ),
            });
        }
    }
    correlations.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.ip.cmp(&b.ip)));

    let mut top_ips: Vec<IpSummary> = ip_stats
        .into_iter()
        .map(|(ip, st)| IpSummary {
            ip,
            requests: st.requests,
            errors_4xx_5xx: st.errors_4xx_5xx,
            findings: st.findings,
            risk_score: st.risk_score,
            distinct_rules: st.rules.len(),
            distinct_files: st.files.len(),
        })
        .collect();
    top_ips.sort_by(|a, b| b.risk_score.cmp(&a.risk_score).then_with(|| b.requests.cmp(&a.requests)));
    top_ips.truncate(opts.top_n);

    let mut top_paths: Vec<(String, usize)> = path_counts.into_iter().collect();
    top_paths.sort_by(|a, b| b.1.cmp(&a.1));
    top_paths.truncate(opts.top_n);

    let mut rule_hits: Vec<RuleSummary> = rule_counts
        .into_iter()
        .map(|(rule_id, (rule_name, severity, mitre, count))| RuleSummary {
            rule_id,
            rule_name,
            severity,
            mitre,
            count,
        })
        .collect();
    rule_hits.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| b.count.cmp(&a.count)));

    Ok(AnalysisReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        files_scanned: files.len(),
        total_lines,
        formats,
        severities,
        status_codes,
        top_ips,
        top_paths,
        rule_hits,
        correlations,
        timeline,
        findings,
        custom_matches,
    })
}

pub fn extract_iocs(target: &Path) -> Result<IocBundle> {
    let files = collect_files(target)?;
    let mut bundle = IocBundle::default();
    for file_path in &files {
        let reader = open_reader(file_path)?;
        for line_res in reader.lines() {
            let line = match line_res {
                Ok(l) => l,
                Err(_) => continue,
            };
            for m in RE_IP_STRICT.find_iter(&line) {
                bundle.ips.insert(m.as_str().to_string());
            }
            for m in RE_URL.find_iter(&line) {
                bundle.urls.insert(m.as_str().to_string());
            }
            for m in RE_EMAIL.find_iter(&line) {
                bundle.emails.insert(m.as_str().to_string());
            }
            for m in RE_SHA256.find_iter(&line) {
                bundle.hashes_sha256.insert(m.as_str().to_lowercase());
            }
            for m in RE_SHA1.find_iter(&line) {
                let s = m.as_str().to_lowercase();
                if !bundle.hashes_sha256.iter().any(|h| h.contains(&s)) {
                    bundle.hashes_sha1.insert(s);
                }
            }
            for m in RE_MD5.find_iter(&line) {
                let s = m.as_str().to_lowercase();
                if !bundle.hashes_sha256.iter().any(|h| h.contains(&s))
                    && !bundle.hashes_sha1.iter().any(|h| h.contains(&s))
                {
                    bundle.hashes_md5.insert(s);
                }
            }
        }
    }
    Ok(bundle)
}
