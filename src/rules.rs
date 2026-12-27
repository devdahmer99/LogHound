use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::parser::ParsedEntry;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Severity::Info => write!(f, "INFO"),
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub id: String,
    pub name: String,
    pub category: String,
    pub severity: Severity,
    pub mitre: Option<String>,
    pub description: String,
    pub pattern: Regex,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CustomRuleDef {
    pub id: String,
    pub name: String,
    pub category: String,
    pub severity: Severity,
    #[serde(default)]
    pub mitre: Option<String>,
    pub description: String,
    pub pattern: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub rule_name: String,
    pub category: String,
    pub severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mitre: Option<String>,
    pub file: String,
    pub line_no: usize,
    pub timestamp: Option<String>,
    pub ip: Option<String>,
    pub path: Option<String>,
    pub snippet: String,
}

pub static BUILTIN_RULES: Lazy<Vec<CompiledRule>> = Lazy::new(|| {
    vec![
        CompiledRule {
            id: "WEB_SQLI_PROBE".into(),
            name: "SQL Injection Probe".into(),
            category: "web".into(),
            severity: Severity::Critical,
            mitre: Some("T1190".into()),
            description: "Possible SQL injection pattern detected in request or log message.".into(),
            pattern: Regex::new(
                r"(?i)(union\s+(all\s+)?select|select\s+.+\s+from\s+|'\s*or\s+'?1'?\s*=\s*'?1|sleep\(\d+\)|benchmark\(|information_schema|waitfor\s+delay|sqlmap)",
            ).unwrap(),
        },
        CompiledRule {
            id: "WEB_PATH_TRAVERSAL".into(),
            name: "Path Traversal / LFI Probe".into(),
            category: "web".into(),
            severity: Severity::High,
            mitre: Some("T1083".into()),
            description: "Directory traversal or local file inclusion sequence detected.".into(),
            pattern: Regex::new(r"(?i)(\.\./|\.\.\\|%2e%2e|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|php://filter)").unwrap(),
        },
        CompiledRule {
            id: "WEB_XSS_PROBE".into(),
            name: "Cross-Site Scripting Probe".into(),
            category: "web".into(),
            severity: Severity::High,
            mitre: Some("T1189".into()),
            description: "HTML/JavaScript injection payload pattern detected.".into(),
            pattern: Regex::new(r"(?i)(<script|javascript:|onerror\s*=|onload\s*=|%3cscript)").unwrap(),
        },
        CompiledRule {
            id: "WEB_CMD_INJECTION".into(),
            name: "Command Injection Probe".into(),
            category: "web".into(),
            severity: Severity::Critical,
            mitre: Some("T1059".into()),
            description: "Shell command chaining or reverse-shell indicator detected.".into(),
            pattern: Regex::new(r"(?i)(;\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh)\b|\|\s*(sh|bash)\b|\$\(.*\)|/bin/sh|/bin/bash)").unwrap(),
        },
        CompiledRule {
            id: "WEB_SENSITIVE_PROBE".into(),
            name: "Sensitive File / CMS Probe".into(),
            category: "web".into(),
            severity: Severity::Medium,
            mitre: Some("T1595".into()),
            description: "Request targeting sensitive files, configs, backups, or CMS endpoints.".into(),
            pattern: Regex::new(
                r"(?i)(\.env\b|\.git/|wp-config|wp-login\.php|xmlrpc\.php|wlwmanifest\.xml|phpmyadmin|backup\.sql|\.htpasswd|\.aws/credentials|config\.php)",
            ).unwrap(),
        },
        CompiledRule {
            id: "WEB_SCANNER_UA".into(),
            name: "Automated Scanner User-Agent".into(),
            category: "recon".into(),
            severity: Severity::Medium,
            mitre: Some("T1595.002".into()),
            description: "Known automated scanner or fuzzing tool signature detected.".into(),
            pattern: Regex::new(r"(?i)\b(sqlmap|nikto|gobuster|dirbuster|ffuf|wfuzz|nuclei|nmap|masscan|acunetix|hydra|zgrab)\b").unwrap(),
        },
        CompiledRule {
            id: "AUTH_BRUTE_FORCE".into(),
            name: "Authentication Failure".into(),
            category: "auth".into(),
            severity: Severity::Medium,
            mitre: Some("T1110".into()),
            description: "Failed authentication or invalid user login attempt.".into(),
            pattern: Regex::new(
                r"(?i)(failed password|invalid user|authentication failure|login failed|unauthorized|access denied)",
            ).unwrap(),
        },
        CompiledRule {
            id: "AUTH_PRIV_ESCALATION".into(),
            name: "Privilege Escalation / Root Activity".into(),
            category: "auth".into(),
            severity: Severity::High,
            mitre: Some("T1548".into()),
            description: "Sudo, su, pkexec, or direct root login event.".into(),
            pattern: Regex::new(r"(?i)(accepted\s+(password|publickey)\s+for\s+root|COMMAND=|pam_unix\(sudo|session opened for user root)").unwrap(),
        },
        CompiledRule {
            id: "NGINX_UPSTREAM_DOWN".into(),
            name: "Upstream Connection Refused".into(),
            category: "infra".into(),
            severity: Severity::High,
            mitre: Some("T1498".into()),
            description: "Reverse proxy failed to connect to upstream backend service.".into(),
            pattern: Regex::new(r"(?i)(connect\(\) failed \(111: connection refused\) while connecting to upstream|502 bad gateway|504 gateway)").unwrap(),
        },
        CompiledRule {
            id: "NGINX_FORBIDDEN".into(),
            name: "Access Forbidden by Rule".into(),
            category: "web".into(),
            severity: Severity::Medium,
            mitre: None,
            description: "Request explicitly blocked by server access control rule.".into(),
            pattern: Regex::new(r"(?i)access forbidden by rule").unwrap(),
        },
        CompiledRule {
            id: "SECRET_LEAK_CANDIDATE".into(),
            name: "Possible Secret / Credential Leak".into(),
            category: "secrets".into(),
            severity: Severity::Critical,
            mitre: Some("T1552".into()),
            description: "Potential token, API key, JWT, or plaintext password found in logs.".into(),
            pattern: Regex::new(
                r"(?i)(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{16}|(?:password|passwd|api_key|apikey|secret_key)\s*[:=]\s*[^\s&;]{8,}|bearer\s+[A-Za-z0-9_\-./+]{16,})",
            ).unwrap(),
        },
        CompiledRule {
            id: "FS_NOT_FOUND".into(),
            name: "Missing File / 404 Error".into(),
            category: "infra".into(),
            severity: Severity::Low,
            mitre: None,
            description: "Server attempted to open a file that does not exist.".into(),
            pattern: Regex::new(r"(?i)failed \(2: no such file or directory\)").unwrap(),
        },
    ]
});

pub fn load_custom_rules(path: &Path) -> Result<Vec<CompiledRule>> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("Failed to read custom rules file {}", path.display()))?;
    let defs: Vec<CustomRuleDef> = serde_yaml::from_str(&text)
        .with_context(|| format!("Invalid YAML in {}", path.display()))?;
    let mut out = Vec::with_capacity(defs.len());
    for d in defs {
        let pattern = Regex::new(&d.pattern)
            .with_context(|| format!("Invalid regex in rule {}: {}", d.id, d.pattern))?;
        out.push(CompiledRule {
            id: d.id,
            name: d.name,
            category: d.category,
            severity: d.severity,
            mitre: d.mitre,
            description: d.description,
            pattern,
        });
    }
    Ok(out)
}

pub fn sample_rules_yaml() -> &'static str {
    r#"# LogHound v0.2 - Custom Blue Team Rules Template
- id: CUSTOM_BACKUP_ACCESS
  name: Backup Archive Download
  category: web
  severity: HIGH
  mitre: T1530
  description: Possible download of backup or archive file.
  pattern: "(?i)\\.(zip|tar\\.gz|sql|bak|dump)(\\?|$|\\s)"

- id: CUSTOM_ADMIN_ENDPOINT
  name: Admin Panel Access
  category: auth
  severity: MEDIUM
  mitre: T1078
  description: Access attempt to administrative endpoint.
  pattern: "(?i)/(admin|painel|console|manager)(/|$|\\?)"
"#
}

pub fn evaluate_entry(
    entry: &ParsedEntry,
    rules: &[CompiledRule],
    min_severity: Severity,
    category_filter: Option<&str>,
) -> Vec<Finding> {
    let mut hits = Vec::new();
    for rule in rules {
        if rule.severity < min_severity {
            continue;
        }
        if let Some(cat) = category_filter {
            if !rule.category.eq_ignore_ascii_case(cat) {
                continue;
            }
        }
        if rule.pattern.is_match(&entry.raw) {
            let snippet = if entry.raw.len() > 180 {
                let mut end = 180;
                while !entry.raw.is_char_boundary(end) && end > 0 {
                    end -= 1;
                }
                format!("{}...", &entry.raw[..end])
            } else {
                entry.raw.clone()
            };
            hits.push(Finding {
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                category: rule.category.clone(),
                severity: rule.severity,
                mitre: rule.mitre.clone(),
                file: entry.file.clone(),
                line_no: entry.line_no,
                timestamp: entry.timestamp.clone(),
                ip: entry.ip.clone(),
                path: entry.path.clone(),
                snippet,
            });
        }
    }
    hits
}
