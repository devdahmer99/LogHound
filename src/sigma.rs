use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use regex::Regex;
use serde_yaml::Value;
use walkdir::WalkDir;

use crate::rules::{CompiledRule, Severity};

fn map_sigma_level(level: Option<&str>) -> Severity {
    match level.unwrap_or("medium").to_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

fn extract_mitre_tag(val: &Value) -> Option<String> {
    let tags = val.get("tags")?.as_sequence()?;
    for t in tags {
        if let Some(s) = t.as_str() {
            let low = s.to_lowercase();
            if let Some(rest) = low.strip_prefix("attack.t") {
                return Some(format!("T{}", rest.to_uppercase()));
            }
        }
    }
    None
}

fn pattern_to_regex(pat: &str, modifier: &str) -> String {
    let escaped = regex::escape(pat);
    match modifier {
        "re" => pat.to_string(),
        "startswith" => format!("(?i)(?:^|\\s|[\"']){escaped}"),
        "endswith" => format!("(?i){escaped}(?:$|\\s|[\"'])"),
        _ => format!("(?i){escaped}"), // contains (default)
    }
}

fn collect_patterns_from_selection(sel: &Value) -> Vec<String> {
    let mut alts = Vec::new();
    match sel {
        Value::Mapping(map) => {
            for (k, v) in map {
                let key_str = k.as_str().unwrap_or("");
                let modifier = key_str
                    .split('|')
                    .nth(1)
                    .unwrap_or("contains")
                    .to_lowercase();
                match v {
                    Value::String(s) => alts.push(pattern_to_regex(s, &modifier)),
                    Value::Sequence(seq) => {
                        for item in seq {
                            if let Some(s) = item.as_str() {
                                alts.push(pattern_to_regex(s, &modifier));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        Value::Sequence(seq) => {
            for item in seq {
                if let Some(s) = item.as_str() {
                    alts.push(pattern_to_regex(s, "contains"));
                } else {
                    alts.extend(collect_patterns_from_selection(item));
                }
            }
        }
        Value::String(s) => alts.push(pattern_to_regex(s, "contains")),
        _ => {}
    }
    alts
}

fn parse_sigma_file(path: &Path) -> Result<Vec<CompiledRule>> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Falha ao ler Sigma rule {}", path.display()))?;
    let mut out = Vec::new();

    for doc in serde_yaml::Deserializer::from_str(&raw) {
        let val: Value = match serde::Deserialize::deserialize(doc) {
            Ok(v) if Value::is_mapping(&v) => v,
            _ => continue,
        };
        let title = match val.get("title").and_then(|v| v.as_str()) {
            Some(t) => t.to_string(),
            None => continue,
        };
        let id = val
            .get("id")
            .and_then(|v| v.as_str())
            .map(|s| format!("SIGMA_{}", &s[..s.len().min(8)].to_uppercase()))
            .unwrap_or_else(|| {
                let slug: String = title
                    .chars()
                    .map(|c| if c.is_alphanumeric() { c.to_ascii_uppercase() } else { '_' })
                    .collect();
                format!("SIGMA_{}", &slug[..slug.len().min(18)])
            });
        let severity = map_sigma_level(val.get("level").and_then(|v| v.as_str()));
        let mitre = extract_mitre_tag(&val);
        let description = val
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("Regra importada do formato Sigma.")
            .to_string();
        let category = val
            .get("logsource")
            .and_then(|ls| ls.get("category").or_else(|| ls.get("product")))
            .and_then(|v| v.as_str())
            .unwrap_or("sigma")
            .to_string();

        let detection = match val.get("detection").and_then(|v| v.as_mapping()) {
            Some(d) => d,
            None => continue,
        };

        let mut all_alts = Vec::new();
        for (k, v) in detection {
            let key = k.as_str().unwrap_or("");
            if key == "condition" || key == "timeframe" {
                continue;
            }
            all_alts.extend(collect_patterns_from_selection(v));
        }

        if all_alts.is_empty() {
            continue;
        }
        let combined = format!("(?:{})", all_alts.join("|"));
        if let Ok(re) = Regex::new(&combined) {
            out.push(CompiledRule {
                id,
                name: title,
                category,
                severity,
                mitre,
                description,
                pattern: re,
            });
        }
    }
    Ok(out)
}

pub fn load_sigma_path(path: &Path) -> Result<Vec<CompiledRule>> {
    let mut rules = Vec::new();
    if path.is_file() {
        return parse_sigma_file(path);
    }
    if path.is_dir() {
        for entry in WalkDir::new(path).into_iter().filter_map(|e| e.ok()) {
            let p = entry.path();
            if p.is_file() {
                let ext = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_lowercase();
                if ext == "yml" || ext == "yaml" {
                    if let Ok(mut r) = parse_sigma_file(p) {
                        rules.append(&mut r);
                    }
                }
            }
        }
        return Ok(rules);
    }
    anyhow::bail!("Caminho Sigma não encontrado: {}", path.display());
}
