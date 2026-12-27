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
            Severity::Low => write!(f, "BAIXA"),
            Severity::Medium => write!(f, "MÉDIA"),
            Severity::High => write!(f, "ALTA"),
            Severity::Critical => write!(f, "CRÍTICA"),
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
            name: "Tentativa de SQL Injection".into(),
            category: "web".into(),
            severity: Severity::Critical,
            mitre: Some("T1190".into()),
            description: "Possível padrão de SQL Injection detectado na requisição ou mensagem de log.".into(),
            pattern: Regex::new(
                r"(?i)(union\s+(all\s+)?select|select\s+.+\s+from\s+|'\s*or\s+'?1'?\s*=\s*'?1|sleep\(\d+\)|benchmark\(|information_schema|waitfor\s+delay|sqlmap)",
            ).unwrap(),
        },
        CompiledRule {
            id: "WEB_PATH_TRAVERSAL".into(),
            name: "Tentativa de Path Traversal / LFI".into(),
            category: "web".into(),
            severity: Severity::High,
            mitre: Some("T1083".into()),
            description: "Sequência de navegação de diretório ou inclusão local de arquivos detectada.".into(),
            pattern: Regex::new(r"(?i)(\.\./|\.\.\\|%2e%2e|/etc/passwd|/etc/shadow|win\.ini|boot\.ini|php://filter)").unwrap(),
        },
        CompiledRule {
            id: "WEB_XSS_PROBE".into(),
            name: "Tentativa de XSS".into(),
            category: "web".into(),
            severity: Severity::High,
            mitre: Some("T1189".into()),
            description: "Padrão de injeção de HTML ou JavaScript detectado.".into(),
            pattern: Regex::new(r"(?i)(<script|javascript:|onerror\s*=|onload\s*=|%3cscript)").unwrap(),
        },
        CompiledRule {
            id: "WEB_CMD_INJECTION".into(),
            name: "Tentativa de Command Injection".into(),
            category: "web".into(),
            severity: Severity::Critical,
            mitre: Some("T1059".into()),
            description: "Indicador de encadeamento de comandos de shell ou execução remota.".into(),
            pattern: Regex::new(r"(?i)(;\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh)\b|\|\s*(sh|bash)\b|\$\(.*\)|/bin/sh|/bin/bash)").unwrap(),
        },
        CompiledRule {
            id: "WEB_SENSITIVE_PROBE".into(),
            name: "Varredura de Arquivo Sensível / CMS".into(),
            category: "web".into(),
            severity: Severity::Medium,
            mitre: Some("T1595".into()),
            description: "Requisição buscando arquivos sensíveis, backups, configs ou endpoints de CMS.".into(),
            pattern: Regex::new(
                r"(?i)(\.env\b|\.git/|wp-config|wp-login\.php|xmlrpc\.php|wlwmanifest\.xml|phpmyadmin|backup\.sql|\.htpasswd|\.aws/credentials|config\.php)",
            ).unwrap(),
        },
        CompiledRule {
            id: "WEB_SCANNER_UA".into(),
            name: "User-Agent de Scanner Automatizado".into(),
            category: "recon".into(),
            severity: Severity::Medium,
            mitre: Some("T1595.002".into()),
            description: "Assinatura conhecida de ferramenta de varredura ou fuzzing automatizado.".into(),
            pattern: Regex::new(r"(?i)\b(sqlmap|nikto|gobuster|dirbuster|ffuf|wfuzz|nuclei|nmap|masscan|acunetix|hydra|zgrab)\b").unwrap(),
        },
        CompiledRule {
            id: "AUTH_BRUTE_FORCE".into(),
            name: "Falha de Autenticação".into(),
            category: "auth".into(),
            severity: Severity::Medium,
            mitre: Some("T1110".into()),
            description: "Tentativa de login inválido, senha incorreta ou acesso não autorizado.".into(),
            pattern: Regex::new(
                r"(?i)(failed password|invalid user|authentication failure|login failed|unauthorized|access denied)",
            ).unwrap(),
        },
        CompiledRule {
            id: "AUTH_PRIV_ESCALATION".into(),
            name: "Escalação de Privilégio / Atividade Root".into(),
            category: "auth".into(),
            severity: Severity::High,
            mitre: Some("T1548".into()),
            description: "Evento de sudo, su, pkexec ou autenticação direta como root.".into(),
            pattern: Regex::new(r"(?i)(accepted\s+(password|publickey)\s+for\s+root|COMMAND=|pam_unix\(sudo|session opened for user root)").unwrap(),
        },
        CompiledRule {
            id: "NGINX_UPSTREAM_DOWN".into(),
            name: "Falha de Conexão com Upstream".into(),
            category: "infra".into(),
            severity: Severity::High,
            mitre: Some("T1498".into()),
            description: "O proxy reverso não conseguiu conectar ao serviço de backend (upstream).".into(),
            pattern: Regex::new(r"(?i)(connect\(\) failed \(111: connection refused\) while connecting to upstream|502 bad gateway|504 gateway)").unwrap(),
        },
        CompiledRule {
            id: "NGINX_FORBIDDEN".into(),
            name: "Acesso Bloqueado por Regra".into(),
            category: "web".into(),
            severity: Severity::Medium,
            mitre: None,
            description: "Requisição explicitamente bloqueada por regra de controle de acesso do servidor.".into(),
            pattern: Regex::new(r"(?i)access forbidden by rule").unwrap(),
        },
        CompiledRule {
            id: "SECRET_LEAK_CANDIDATE".into(),
            name: "Possível Vazamento de Credencial / Segredo".into(),
            category: "secrets".into(),
            severity: Severity::Critical,
            mitre: Some("T1552".into()),
            description: "Possível token JWT, chave AWS ou senha exposta em texto nos logs.".into(),
            pattern: Regex::new(
                r"(?i)(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{16}|(?:password|passwd|api_key|apikey|secret_key)\s*[:=]\s*[^\s&;]{8,}|bearer\s+[A-Za-z0-9_\-./+]{16,})",
            ).unwrap(),
        },
        CompiledRule {
            id: "FS_NOT_FOUND".into(),
            name: "Arquivo Não Encontrado / Erro 404".into(),
            category: "infra".into(),
            severity: Severity::Low,
            mitre: None,
            description: "O servidor tentou abrir um arquivo inexistente.".into(),
            pattern: Regex::new(r"(?i)failed \(2: no such file or directory\)").unwrap(),
        },
        CompiledRule {
            id: "FW_BLOCKED_SCAN".into(),
            name: "Bloqueio de Firewall (UFW / iptables / pfSense / FortiGate)".into(),
            category: "firewall".into(),
            severity: Severity::Medium,
            mitre: Some("T1046".into()),
            description: "Conexão bloqueada por regra de firewall (possível varredura de portas ou tráfego não autorizado).".into(),
            pattern: Regex::new(r"(?i)(\[UFW BLOCK\]|\[UFW LIMIT BLOCK\]|,block,|action=(?:deny|drop|block|close)|,THREAT,)").unwrap(),
        },
        CompiledRule {
            id: "FW_SENSITIVE_PORT".into(),
            name: "Acesso / Sondagem em Porta Sensível".into(),
            category: "firewall".into(),
            severity: Severity::High,
            mitre: Some("T1046".into()),
            description: "Tráfego direcionado a porta crítica (SSH, Telnet, SMB, RDP, SQL, Redis, MongoDB).".into(),
            pattern: Regex::new(r"(?i)(?:DPT|dstport)=(22|23|445|1433|3306|3389|5432|6379|27017)\b").unwrap(),
        },
    ]
});

pub fn load_custom_rules(path: &Path) -> Result<Vec<CompiledRule>> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("Falha ao ler arquivo de regras {}", path.display()))?;
    let defs: Vec<CustomRuleDef> = serde_yaml::from_str(&text)
        .with_context(|| format!("YAML inválido em {}", path.display()))?;
    let mut out = Vec::with_capacity(defs.len());
    for d in defs {
        let pattern = Regex::new(&d.pattern)
            .with_context(|| format!("Regex inválida na regra {}: {}", d.id, d.pattern))?;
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
    r#"# LogHound v0.4.0 - Modelo de Regras Customizadas (Blue Team)
- id: CUSTOM_BACKUP_ACCESS
  name: Download de Arquivo de Backup
  category: web
  severity: HIGH
  mitre: T1530
  description: Possível download de arquivo de backup ou dump de banco.
  pattern: "(?i)\\.(zip|tar\\.gz|sql|bak|dump)(\\?|$|\\s)"

- id: CUSTOM_ADMIN_ENDPOINT
  name: Acesso a Painel Administrativo
  category: auth
  severity: MEDIUM
  mitre: T1078
  description: Tentativa de acesso a rota ou console administrativo.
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
