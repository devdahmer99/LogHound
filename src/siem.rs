use std::collections::BTreeMap;
use std::fs;
use std::net::UdpSocket;
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{json, Value};

use crate::analyzer::AnalysisReport;
use crate::rules::Severity;

fn wazuh_level(sev: Severity) -> u8 {
    match sev {
        Severity::Critical => 14,
        Severity::High => 10,
        Severity::Medium => 7,
        Severity::Low => 4,
        Severity::Info => 2,
    }
}

pub fn mitre_tactic(technique_id: &str) -> &'static str {
    let base = technique_id.split('.').next().unwrap_or(technique_id);
    match base {
        "T1595" | "T1592" | "T1590" => "Reconhecimento",
        "T1190" | "T1189" | "T1078" => "Acesso Inicial",
        "T1059" => "Execução",
        "T1548" => "Escalação de Privilégio",
        "T1110" | "T1552" => "Acesso a Credenciais",
        "T1083" | "T1046" => "Descoberta",
        "T1530" => "Coleta",
        "T1498" => "Impacto",
        _ => "Outras Táticas",
    }
}

/// Exporta alertas em formato NDJSON compatível com Wazuh (<localfile><log_format>json</log_format>)
pub fn export_wazuh_ndjson(report: &AnalysisReport, path: &Path) -> Result<usize> {
    let mut lines = Vec::new();
    for f in &report.findings {
        let ev = json!({
            "integration": "loghound",
            "loghound_version": report.version,
            "rule": {
                "id": f.rule_id,
                "level": wazuh_level(f.severity),
                "description": f.rule_name,
                "groups": ["loghound", f.category],
                "mitre": {
                    "id": f.mitre.iter().collect::<Vec<_>>(),
                    "tactic": f.mitre.as_deref().map(mitre_tactic).into_iter().collect::<Vec<_>>(),
                }
            },
            "data": {
                "srcip": f.ip,
                "url": f.path,
                "file": f.file,
                "line_no": f.line_no,
                "timestamp": f.timestamp,
                "severity": f.severity.to_string(),
            },
            "full_log": f.snippet,
        });
        lines.push(serde_json::to_string(&ev)?);
    }
    for c in &report.correlations {
        let ev = json!({
            "integration": "loghound",
            "rule": {
                "id": c.alert_id,
                "level": wazuh_level(c.severity),
                "description": c.title,
                "groups": ["loghound", "correlation"],
            },
            "data": {
                "srcip": c.ip,
                "detail": c.detail,
            }
        });
        lines.push(serde_json::to_string(&ev)?);
    }
    fs::write(path, lines.join("\n") + if lines.is_empty() { "" } else { "\n" })
        .with_context(|| format!("Falha ao exportar Wazuh NDJSON em {}", path.display()))?;
    Ok(lines.len())
}

/// Exporta alertas em Elastic Common Schema (ECS) NDJSON
pub fn export_ecs_ndjson(report: &AnalysisReport, path: &Path) -> Result<usize> {
    let mut lines = Vec::new();
    for f in &report.findings {
        let ev = json!({
            "@timestamp": f.timestamp,
            "event": {
                "module": "loghound",
                "category": [f.category],
                "severity": wazuh_level(f.severity),
                "original": f.snippet,
            },
            "rule": {
                "id": f.rule_id,
                "name": f.rule_name,
            },
            "source": { "ip": f.ip },
            "url": { "path": f.path },
            "log": { "file": { "path": f.file } },
            "threat": {
                "framework": "MITRE ATT&CK",
                "technique": {
                    "id": f.mitre.iter().collect::<Vec<_>>(),
                    "name": f.mitre.as_deref().map(mitre_tactic).into_iter().collect::<Vec<_>>(),
                }
            }
        });
        lines.push(serde_json::to_string(&ev)?);
    }
    fs::write(path, lines.join("\n") + if lines.is_empty() { "" } else { "\n" })
        .with_context(|| format!("Falha ao exportar ECS NDJSON em {}", path.display()))?;
    Ok(lines.len())
}

/// Envia alertas via Syslog UDP (RFC 3164) para Wazuh, Graylog, QRadar, Splunk ou ELK
pub fn send_syslog_udp(report: &AnalysisReport, addr: &str) -> Result<usize> {
    let sock = UdpSocket::bind("0.0.0.0:0").context("Falha ao criar socket UDP para SIEM")?;
    let mut sent = 0usize;
    for f in report.findings.iter().take(500) {
        let pri = match f.severity {
            Severity::Critical => 130, // local0.crit
            Severity::High => 131,     // local0.err
            Severity::Medium => 132,   // local0.warning
            _ => 134,                  // local0.info
        };
        let payload = json!({
            "source": "loghound",
            "rule_id": f.rule_id,
            "severity": f.severity.to_string(),
            "mitre": f.mitre,
            "ip": f.ip,
            "path": f.path,
            "file": f.file,
            "line_no": f.line_no,
            "snippet": f.snippet,
        });
        let msg = format!("<{pri}>loghound: {payload}");
        let bytes = msg.as_bytes();
        let max_udp = bytes.len().min(1400);
        sock.send_to(&bytes[..max_udp], addr)
            .with_context(|| format!("Falha ao enviar syslog UDP para {addr}"))?;
        sent += 1;
    }
    Ok(sent)
}

/// Gera camada JSON compatível com o MITRE ATT&CK Navigator
pub fn export_mitre_navigator(report: &AnalysisReport, path: &Path) -> Result<usize> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for r in &report.rule_hits {
        if let Some(ref tech) = r.mitre {
            *counts.entry(tech.clone()).or_insert(0) += r.count;
        }
    }
    let techniques: Vec<Value> = counts
        .iter()
        .map(|(tid, count)| {
            json!({
                "techniqueID": tid,
                "score": (*count).min(100),
                "comment": format!("Detectado {} vez(es) pelo LogHound ({})", count, mitre_tactic(tid)),
                "enabled": true
            })
        })
        .collect();

    let layer = json!({
        "name": "LogHound — Mapa MITRE ATT&CK",
        "versions": { "attack": "15", "navigator": "5.0", "layer": "4.5" },
        "domain": "enterprise-attack",
        "description": format!("Camada gerada pelo LogHound v{} ({} arquivo(s), {} linha(s)).", report.version, report.files_scanned, report.total_lines),
        "gradient": {
            "colors": ["#38bdf8", "#facc15", "#ef4444"],
            "minValue": 1,
            "maxValue": 100
        },
        "techniques": techniques
    });

    fs::write(path, serde_json::to_string_pretty(&layer)?)
        .with_context(|| format!("Falha ao salvar MITRE Navigator layer em {}", path.display()))?;
    Ok(counts.len())
}

/// Envia resumo de alertas via Webhook HTTP/HTTPS (compatível com Discord, Slack e JSON genérico)
pub fn send_webhook_alert(report: &AnalysisReport, url: &str) -> Result<()> {
    let text = format!(
        "LogHound v{} — Risco Geral: {} | {} arquivo(s) | {} linha(s) | {} achado(s) | {} correlação(ões)",
        report.version,
        report.overall_risk,
        report.files_scanned,
        report.total_lines,
        report.findings.len(),
        report.correlations.len()
    );
    let body = json!({
        "content": text,
        "text": text,
        "risk": report.overall_risk,
        "files_scanned": report.files_scanned,
        "total_lines": report.total_lines,
        "findings": report.findings.len(),
        "correlations": report.correlations.len(),
    })
    .to_string();

    let status = std::process::Command::new("curl")
        .args(["-fsS", "-m", "10", "-X", "POST", "-H", "Content-Type: application/json", "-d", &body, url])
        .status()
        .context("Falha ao executar curl para envio de webhook")?;
    if !status.success() {
        anyhow::bail!("Webhook retornou status de erro ao enviar para {url}");
    }
    Ok(())
}
