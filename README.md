# LogHound

```text
  _                 _   _                       _ 
 | |   ___  __ _   | | | | ___  _   _ _ __   __| |
 | |  / _ \/ _` |  | |_| |/ _ \| | | | '_ \ / _` |
 | |_| (_) | (_| | |  _  | (_) | |_| | | | | (_| |
 |____\___/ \__, | |_| |_|\___/ \__,_|_| |_|\__,_|
            |___/                                 
  v0.3.0 • Blue Team Forensic Log Analyzer • Powered by Rust
```

![Rust](https://img.shields.io/badge/Built%20with-Rust-orange?style=flat-square&logo=rust)
![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)
![Focus](https://img.shields.io/badge/Focus-Blue%20Team%20%2F%20DFIR-0ea5e9?style=flat-square)

**LogHound** is a fast, zero-friction forensic log analyzer, correlation engine, and IoC hunter built in **Rust** for **Blue Team**, **SOC analysts**, and **DFIR** workflows.

Analyze plaintext or `.gz`-compressed logs across multiple formats in seconds — with automatic MITRE ATT&CK tagging, cross-file IP correlation, live monitoring, and executive HTML/Markdown/JSON reporting.

---

## Features

- **Multi-format auto-detection:** Nginx/Apache Access, Nginx Error, Syslog / Linux `auth.log`, JSON/JSONL, and generic plaintext logs.
- **Native `.gz` streaming:** scan rotated archives (`access.log.1.gz`, `auth.log.2.gz`) without extracting them first.
- **Blue Team Correlation Engine:**
  - `CORR_BRUTE_SUCCESS` (**CRITICAL**) — failed auth/401 burst followed by HTTP 200 / accepted login from the same IP.
  - `CORR_MULTI_VECTOR` (**HIGH**) — IP triggering 3+ distinct detection rules.
  - `CORR_CROSS_FILE` (**MEDIUM**) — same suspicious IP observed across multiple log files.
- **MITRE ATT&CK tags:** built-in rules mapped to techniques (`T1190`, `T1083`, `T1059`, `T1110`, `T1548`, `T1552`, `T1595`, `T1498`, etc.).
- **Custom YAML rules:** extend detections without recompiling (`--rules custom.yaml` or `loghound init-rules`).
- **Live monitoring (`watch`):** real-time `tail -f`-style alerting with rotation/truncation detection.
- **IoC extraction (`ioc`):** collect unique IPv4s, URLs, emails, MD5, SHA-1, and SHA-256 hashes.
- **Forensic filtering:** slice incidents by `--ip`, `--category`, `--severity`, or `--exclude`.
- **Multiple report formats:** colored terminal UI, **dark-mode HTML dashboard** (`--html`), **Markdown** (`--md`), and **JSON** (`-o` / `--json`).
- **Zero-flag simplicity:** run `loghound <path>` directly without typing `scan`.

---

## Installation

```bash
git clone https://github.com/devdahmer99/LogHound.git
cd LogHound
cargo build --release
mkdir -p ~/.local/bin
ln -sf "$(pwd)/target/release/loghound" ~/.local/bin/loghound
```

Make sure `~/.local/bin` is in your `$PATH`.

---

## Quick Start

```bash
# Show banner and quick examples
loghound

# Instant zero-flag scan on any file or folder (supports .gz)
loghound /var/log/nginx/access.log

# Full directory scan with dark-mode HTML SOC dashboard
loghound scan /var/log/nginx --html report.html

# Filter only HIGH & CRITICAL findings and export Markdown + JSON
loghound scan /var/log --severity high --md incident.md -o incident.json

# Focus on a single IP
loghound scan /var/log --ip 198.51.100.77

# Monitor a log file in real time
loghound watch /var/log/auth.log

# Hunt with a custom regex (case-insensitive)
loghound hunt /var/log/nginx -p "wp-includes|xmlrpc|\.env" -i

# Extract unique Indicators of Compromise (IoCs)
loghound ioc /var/log/nginx --json

# Hourly activity timeline histogram
loghound timeline /var/log/nginx/access.log

# Generate and load custom YAML rules
loghound init-rules custom-rules.yaml
loghound scan /var/log --rules custom-rules.yaml
```

---

## Built-in Detection Rules

| Rule ID | Severity | MITRE | Category | Description |
|---|---|---|---|---|
| `WEB_SQLI_PROBE` | CRITICAL | T1190 | web | SQL injection probe indicators |
| `WEB_CMD_INJECTION` | CRITICAL | T1059 | web | Shell command chaining / injection indicators |
| `SECRET_LEAK_CANDIDATE` | CRITICAL | T1552 | secrets | Possible JWT, AWS key, or hardcoded secret in logs |
| `WEB_PATH_TRAVERSAL` | HIGH | T1083 | web | Path traversal / LFI sequences |
| `WEB_XSS_PROBE` | HIGH | T1189 | web | HTML/JavaScript injection patterns |
| `AUTH_PRIV_ESCALATION` | HIGH | T1548 | auth | `sudo`, `su`, or root login activity |
| `NGINX_UPSTREAM_DOWN` | HIGH | T1498 | infra | Reverse proxy upstream connection refused / 502 / 504 |
| `WEB_SENSITIVE_PROBE` | MEDIUM | T1595 | web | Probes for `.env`, `.git`, CMS, backups |
| `WEB_SCANNER_UA` | MEDIUM | T1595.002 | recon | Automated scanner/fuzzer User-Agent signatures |
| `AUTH_BRUTE_FORCE` | MEDIUM | T1110 | auth | Failed password / invalid user / unauthorized events |
| `NGINX_FORBIDDEN` | MEDIUM | — | web | Access blocked by server rule |
| `FS_NOT_FOUND` | LOW | — | infra | Missing file / `No such file or directory` |

---

## Custom YAML Rules

See [examples/custom-rules.yaml](examples/custom-rules.yaml) or run `loghound init-rules`:

```yaml
- id: CUSTOM_BACKUP_ACCESS
  name: Backup Archive Download
  category: web
  severity: HIGH
  mitre: T1530
  description: Possible download of backup or database dump file.
  pattern: "(?i)\\.(zip|tar\\.gz|sql|bak|dump)(\\?|$|\\s)"
```

---

## Disclaimer

LogHound is intended strictly for **defensive security**, **log analysis**, **incident response**, and **authorized environments**.

## License

MIT — see [LICENSE](LICENSE).
