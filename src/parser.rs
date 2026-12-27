use once_cell::sync::Lazy;
use regex::Regex;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LogFormat {
    NginxAccess,
    NginxError,
    DockerJson,
    UfwIptables,
    FortiGate,
    PfSense,
    PaloAlto,
    Syslog,
    Jsonl,
    Generic,
}

impl std::fmt::Display for LogFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LogFormat::NginxAccess => write!(f, "nginx-access"),
            LogFormat::NginxError => write!(f, "nginx-error"),
            LogFormat::DockerJson => write!(f, "docker-json"),
            LogFormat::UfwIptables => write!(f, "ufw/iptables"),
            LogFormat::FortiGate => write!(f, "fortigate"),
            LogFormat::PfSense => write!(f, "pfsense/opnsense"),
            LogFormat::PaloAlto => write!(f, "palo-alto"),
            LogFormat::Syslog => write!(f, "syslog/auth"),
            LogFormat::Jsonl => write!(f, "jsonl"),
            LogFormat::Generic => write!(f, "generic"),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ParsedEntry {
    pub file: String,
    pub line_no: usize,
    pub format: LogFormat,
    pub timestamp: Option<String>,
    pub level: Option<String>,
    pub ip: Option<String>,
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<u16>,
    pub user: Option<String>,
    pub user_agent: Option<String>,
    pub message: String,
    pub raw: String,
}

static RE_NGINX_ACCESS: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/\S+)?"\s+(?P<status>\d{3})\s+\S+(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?"#,
    )
    .unwrap()
});

static RE_NGINX_ERROR: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"^(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(?P<level>\w+)\]\s+\d+#\d+:\s+\*\d+\s+(?P<msg>.*)$"#,
    )
    .unwrap()
});
static RE_NGINX_ERR_CLIENT: Lazy<Regex> = Lazy::new(|| Regex::new(r",\s*client:\s*([^,]+)").unwrap());
static RE_NGINX_ERR_REQ: Lazy<Regex> = Lazy::new(|| Regex::new(r#",\s*request:\s*"([A-Z]+)\s+(\S+)(?:\s+HTTP/\S+)?""#).unwrap());

static RE_SYSLOG: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[^\[:\s]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"#,
    )
    .unwrap()
});

static RE_UFW_SRC: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bSRC=(\S+)").unwrap());
static RE_UFW_DPT: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bDPT=(\d+)").unwrap());
static RE_UFW_PROTO: Lazy<Regex> = Lazy::new(|| Regex::new(r"\bPROTO=(\w+)").unwrap());
static RE_FORTI_KV: Lazy<Regex> = Lazy::new(|| Regex::new(r#"(\w+)=(?:"([^"]*)"|(\S+))"#).unwrap());
static RE_IPV4: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b").unwrap());
static RE_SSH_USER: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:invalid user|for)\s+(?P<user>[A-Za-z0-9_.-]+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})").unwrap()
});
static RE_GENERIC_TS: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(\d{4}[-/]\d{2}[-/]\d{2}[T\s]\d{2}:\d{2}:\d{2})").unwrap()
});
static RE_GENERIC_LEVEL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(CRITICAL|FATAL|ERROR|ERR|WARN|WARNING|INFO|DEBUG|NOTICE|ALERT)\b").unwrap()
});

pub fn parse_line(file: &str, line_no: usize, raw: &str) -> ParsedEntry {
    let trimmed = raw.trim();

    // 1. Docker JSON log {"log":"...","stream":"stdout","time":"..."} ou JSONL genérico
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(obj) = val.as_object() {
                if obj.contains_key("log") && obj.contains_key("stream") {
                    let inner = obj.get("log").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let ts = obj.get("time").and_then(|v| v.as_str()).map(|s| s.to_string());
                    let mut nested = parse_line(file, line_no, inner);
                    nested.format = LogFormat::DockerJson;
                    if nested.timestamp.is_none() {
                        nested.timestamp = ts;
                    }
                    nested.raw = inner.to_string();
                    return nested;
                }
                let get_str = |keys: &[&str]| -> Option<String> {
                    for k in keys {
                        if let Some(v) = obj.get(*k) {
                            if let Some(s) = v.as_str() {
                                return Some(s.to_string());
                            }
                            if !v.is_null() {
                                return Some(v.to_string());
                            }
                        }
                    }
                    None
                };
                let status = obj
                    .get("status")
                    .or_else(|| obj.get("status_code"))
                    .and_then(|v| v.as_u64())
                    .and_then(|n| u16::try_from(n).ok());
                let msg = get_str(&["message", "msg", "error", "event"])
                    .unwrap_or_else(|| trimmed.to_string());
                return ParsedEntry {
                    file: file.to_string(),
                    line_no,
                    format: LogFormat::Jsonl,
                    timestamp: get_str(&["timestamp", "time", "ts", "@timestamp", "date"]),
                    level: get_str(&["level", "severity", "lvl"]).map(|s| s.to_uppercase()),
                    ip: get_str(&["ip", "client_ip", "remote_addr", "src_ip", "client", "srcip"]),
                    method: get_str(&["method", "http_method"]),
                    path: get_str(&["path", "uri", "url", "endpoint"]),
                    status,
                    user: get_str(&["user", "username", "actor"]),
                    user_agent: get_str(&["user_agent", "ua"]),
                    message: msg,
                    raw: raw.to_string(),
                };
            }
        }
    }

    // 2. Fortinet FortiGate (key=value com srcip= e action=/devname=)
    if trimmed.contains("srcip=") && (trimmed.contains("devname=") || trimmed.contains("dstport=")) {
        let mut date = None;
        let mut time = None;
        let mut srcip = None;
        let mut dstport = None;
        let mut action = None;
        let mut level = None;
        for cap in RE_FORTI_KV.captures_iter(trimmed) {
            let k = &cap[1];
            let v = cap.get(2).or_else(|| cap.get(3)).map(|m| m.as_str()).unwrap_or("");
            match k {
                "date" => date = Some(v.to_string()),
                "time" => time = Some(v.to_string()),
                "srcip" => srcip = Some(v.to_string()),
                "dstport" => dstport = Some(v.to_string()),
                "action" => action = Some(v.to_string()),
                "level" => level = Some(v.to_uppercase()),
                _ => {}
            }
        }
        let ts = match (date, time) {
            (Some(d), Some(t)) => Some(format!("{d} {t}")),
            _ => None,
        };
        return ParsedEntry {
            file: file.to_string(),
            line_no,
            format: LogFormat::FortiGate,
            timestamp: ts,
            level: level.or_else(|| Some("INFO".into())),
            ip: srcip,
            method: action,
            path: dstport.map(|p| format!("port/{p}")),
            status: None,
            user: None,
            user_agent: None,
            message: trimmed.to_string(),
            raw: raw.to_string(),
        };
    }

    // 3. Palo Alto Networks (CSV contendo ,TRAFFIC, ou ,THREAT,)
    if trimmed.contains(",TRAFFIC,") || trimmed.contains(",THREAT,") {
        let cols: Vec<&str> = trimmed.split(',').collect();
        if cols.len() > 12 {
            let ts = cols.get(1).map(|s| s.to_string());
            let ip = cols.get(7).filter(|s| !s.is_empty()).map(|s| s.to_string());
            let dport = cols.get(25).filter(|s| !s.is_empty()).map(|s| format!("port/{s}"));
            let is_threat = trimmed.contains(",THREAT,");
            return ParsedEntry {
                file: file.to_string(),
                line_no,
                format: LogFormat::PaloAlto,
                timestamp: ts,
                level: Some(if is_threat { "WARN".into() } else { "INFO".into() }),
                ip,
                method: Some(if is_threat { "THREAT".into() } else { "TRAFFIC".into() }),
                path: dport,
                status: None,
                user: None,
                user_agent: None,
                message: trimmed.to_string(),
                raw: raw.to_string(),
            };
        }
    }

    // 4. UFW / iptables / netfilter
    if trimmed.contains("SRC=") && trimmed.contains("DST=") && (trimmed.contains("PROTO=") || trimmed.contains("[UFW")) {
        let ts = RE_SYSLOG.captures(trimmed).and_then(|c| c.name("ts").map(|m| m.as_str().to_string()))
            .or_else(|| RE_GENERIC_TS.captures(trimmed).map(|m| m[1].to_string()));
        let ip = RE_UFW_SRC.captures(trimmed).map(|c| c[1].to_string());
        let proto = RE_UFW_PROTO.captures(trimmed).map(|c| c[1].to_string());
        let dpt = RE_UFW_DPT.captures(trimmed).map(|c| c[1].to_string());
        let action = if trimmed.contains("BLOCK") || trimmed.contains("DROP") || trimmed.contains("REJECT") {
            "BLOCK"
        } else {
            "ALLOW"
        };
        return ParsedEntry {
            file: file.to_string(),
            line_no,
            format: LogFormat::UfwIptables,
            timestamp: ts,
            level: Some(if action == "BLOCK" { "WARN".into() } else { "INFO".into() }),
            ip,
            method: Some(format!("{}{}", action, proto.map(|p| format!("/{p}")).unwrap_or_default())),
            path: dpt.map(|p| format!("port/{p}")),
            status: None,
            user: None,
            user_agent: None,
            message: trimmed.to_string(),
            raw: raw.to_string(),
        };
    }

    // 5. pfSense / OPNsense filterlog
    if trimmed.contains("filterlog") && (trimmed.contains(",block,") || trimmed.contains(",pass,")) {
        let ts = RE_SYSLOG.captures(trimmed).and_then(|c| c.name("ts").map(|m| m.as_str().to_string()));
        let action = if trimmed.contains(",block,") { "BLOCK" } else { "PASS" };
        let ip = trimmed
            .split("filterlog")
            .nth(1)
            .and_then(|rest| RE_IPV4.captures(rest).map(|m| m[1].to_string()));
        return ParsedEntry {
            file: file.to_string(),
            line_no,
            format: LogFormat::PfSense,
            timestamp: ts,
            level: Some(if action == "BLOCK" { "WARN".into() } else { "INFO".into() }),
            ip,
            method: Some(action.to_string()),
            path: None,
            status: None,
            user: None,
            user_agent: None,
            message: trimmed.to_string(),
            raw: raw.to_string(),
        };
    }

    // 6. Nginx / Apache Access Log
    if let Some(caps) = RE_NGINX_ACCESS.captures(trimmed) {
        let user = caps
            .name("user")
            .map(|m| m.as_str())
            .filter(|s| *s != "-")
            .map(|s| s.to_string());
        let status = caps.name("status").and_then(|m| m.as_str().parse::<u16>().ok());
        return ParsedEntry {
            file: file.to_string(),
            line_no,
            format: LogFormat::NginxAccess,
            timestamp: caps.name("ts").map(|m| m.as_str().to_string()),
            level: status.map(|s| {
                if s >= 500 {
                    "ERROR".to_string()
                } else if s >= 400 {
                    "WARN".to_string()
                } else {
                    "INFO".to_string()
                }
            }),
            ip: caps.name("ip").map(|m| m.as_str().to_string()),
            method: caps.name("method").map(|m| m.as_str().to_string()),
            path: caps.name("path").map(|m| m.as_str().to_string()),
            status,
            user,
            user_agent: caps.name("ua").map(|m| m.as_str().to_string()),
            message: trimmed.to_string(),
            raw: raw.to_string(),
        };
    }

    // 7. Nginx Error Log
    if let Some(caps) = RE_NGINX_ERROR.captures(trimmed) {
        let msg = caps.name("msg").map(|m| m.as_str().to_string()).unwrap_or_default();
        let ip = RE_NGINX_ERR_CLIENT
            .captures(&msg)
            .map(|c| c[1].trim().to_string())
            .filter(|s| !s.is_empty());
        let (method, path) = if let Some(rc) = RE_NGINX_ERR_REQ.captures(&msg) {
            (Some(rc[1].to_string()), Some(rc[2].to_string()))
        } else {
            (None, None)
        };
        return ParsedEntry {
            file: file.to_string(),
            line_no,
            format: LogFormat::NginxError,
            timestamp: caps.name("ts").map(|m| m.as_str().to_string()),
            level: caps.name("level").map(|m| m.as_str().to_uppercase()),
            ip,
            method,
            path,
            status: None,
            user: None,
            user_agent: None,
            message: msg,
            raw: raw.to_string(),
        };
    }

    // 8. Syslog / auth.log
    if let Some(caps) = RE_SYSLOG.captures(trimmed) {
        let msg = caps.name("msg").map(|m| m.as_str().to_string()).unwrap_or_default();
        let (user, ip) = if let Some(sc) = RE_SSH_USER.captures(&msg) {
            (
                sc.name("user").map(|m| m.as_str().to_string()),
                sc.name("ip").map(|m| m.as_str().to_string()),
            )
        } else {
            (None, RE_IPV4.captures(&msg).map(|m| m[1].to_string()))
        };
        let level = RE_GENERIC_LEVEL
            .captures(&msg)
            .map(|m| m[1].to_uppercase())
            .or_else(|| {
                if msg.contains("Failed password") || msg.contains("authentication failure") {
                    Some("WARN".to_string())
                } else {
                    Some("INFO".to_string())
                }
            });
        return ParsedEntry {
            file: file.to_string(),
            line_no,
            format: LogFormat::Syslog,
            timestamp: caps.name("ts").map(|m| m.as_str().to_string()),
            level,
            ip,
            method: None,
            path: None,
            status: None,
            user,
            user_agent: None,
            message: msg,
            raw: raw.to_string(),
        };
    }

    // 9. Fallback genérico
    ParsedEntry {
        file: file.to_string(),
        line_no,
        format: LogFormat::Generic,
        timestamp: RE_GENERIC_TS.captures(trimmed).map(|m| m[1].to_string()),
        level: RE_GENERIC_LEVEL.captures(trimmed).map(|m| m[1].to_uppercase()),
        ip: RE_IPV4.captures(trimmed).map(|m| m[1].to_string()),
        method: None,
        path: None,
        status: None,
        user: None,
        user_agent: None,
        message: trimmed.to_string(),
        raw: raw.to_string(),
    }
}
