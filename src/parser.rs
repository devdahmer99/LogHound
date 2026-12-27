use once_cell::sync::Lazy;
use regex::Regex;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LogFormat {
    NginxAccess,
    NginxError,
    Syslog,
    Jsonl,
    Generic,
}

impl std::fmt::Display for LogFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LogFormat::NginxAccess => write!(f, "nginx-access"),
            LogFormat::NginxError => write!(f, "nginx-error"),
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
        r#"^(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(?P<level>\w+)\]\s+\d+#\d+:\s+\*\d+\s+(?P<msg>.*?)(?:,\s+client:\s+(?P<ip>[^,]+))?(?:,\s+server:\s*[^,]*)?(?:,\s+request:\s+"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/\S+)?")?"#,
    )
    .unwrap()
});

static RE_SYSLOG: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[^\[:\s]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"#,
    )
    .unwrap()
});

static RE_IPV4: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b").unwrap()
});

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

    // 1. JSON / JSONL
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(obj) = val.as_object() {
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
                    ip: get_str(&["ip", "client_ip", "remote_addr", "src_ip", "client"]),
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

    // 2. Nginx / Apache Access Log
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

    // 3. Nginx Error Log
    if let Some(caps) = RE_NGINX_ERROR.captures(trimmed) {
        let msg = caps.name("msg").map(|m| m.as_str().to_string()).unwrap_or_default();
        let ip = caps
            .name("ip")
            .map(|m| m.as_str().trim().to_string())
            .filter(|s| !s.is_empty());
        return ParsedEntry {
            file: file.to_string(),
            line_no,
            format: LogFormat::NginxError,
            timestamp: caps.name("ts").map(|m| m.as_str().to_string()),
            level: caps.name("level").map(|m| m.as_str().to_uppercase()),
            ip,
            method: caps.name("method").map(|m| m.as_str().to_string()),
            path: caps.name("path").map(|m| m.as_str().to_string()),
            status: None,
            user: None,
            user_agent: None,
            message: msg,
            raw: raw.to_string(),
        };
    }

    // 4. Syslog / auth.log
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

    // 5. Generic plaintext log fallback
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
