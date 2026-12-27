use colored::*;

use crate::analyzer::{AnalysisReport, IocBundle};
use crate::rules::Severity;

fn color_severity(sev: &str) -> ColoredString {
    match sev {
        "CRITICAL" => sev.red().bold(),
        "HIGH" => sev.bright_red().bold(),
        "MEDIUM" => sev.yellow().bold(),
        "LOW" => sev.cyan(),
        _ => sev.normal(),
    }
}

fn color_sev_enum(sev: Severity) -> ColoredString {
    color_severity(&sev.to_string())
}

pub fn print_banner() {
    let art = [
        r"  _                 _   _                       _ ",
        r" | |   ___  __ _   | | | | ___  _   _ _ __   __| |",
        r" | |  / _ \/ _` |  | |_| |/ _ \| | | | '_ \ / _` |",
        r" | |_| (_) | (_| | |  _  | (_) | |_| | | | | (_| |",
        r" |____\___/ \__, | |_| |_|\___/ \__,_|_| |_|\__,_|",
        r"            |___/                                 ",
    ];
    println!();
    for (i, line) in art.iter().enumerate() {
        if i < 2 {
            println!("{}", line.bright_cyan().bold());
        } else if i < 4 {
            println!("{}", line.cyan().bold());
        } else {
            println!("{}", line.bright_blue().bold());
        }
    }
    println!(
        "  {} {} {} {} {}",
        "v0.3.0".bright_green().bold(),
        "•".dimmed(),
        "Blue Team Forensic Log Analyzer".white().bold(),
        "•".dimmed(),
        "Powered by Rust".bright_cyan()
    );
    println!(
        "  {}",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".dimmed()
    );
}

pub fn print_summary(report: &AnalysisReport) {
    println!(
        "\n{} {} file(s) scanned | {} lines parsed",
        "[*]".bright_cyan().bold(),
        report.files_scanned,
        report.total_lines
    );

    if !report.formats.is_empty() {
        let fmts: Vec<String> = report
            .formats
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect();
        println!("{} Formats: {}", "[*]".bright_cyan().bold(), fmts.join(" | "));
    }

    if !report.correlations.is_empty() {
        println!("\n{}", "── Blue Team Correlation Alerts ───────────────────────────────".bold());
        for c in &report.correlations {
            println!(
                "  [{:8}] {} ({}) — {}",
                color_sev_enum(c.severity),
                c.title.bright_white().bold(),
                c.ip.bright_yellow(),
                c.detail
            );
        }
    }

    if !report.severities.is_empty() {
        println!("\n{}", "── Evidence Summary by Severity ───────────────────────────────".bold());
        for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] {
            if let Some(count) = report.severities.get(sev) {
                println!("  {:10} {}", color_severity(sev), count.to_string().bold());
            }
        }
    }

    if !report.rule_hits.is_empty() {
        println!("\n{}", "── Triggered Rules ────────────────────────────────────────────".bold());
        for r in &report.rule_hits {
            let mitre = r.mitre.as_deref().unwrap_or("-");
            println!(
                "  [{:8}] {:24} {:>6}  {:9} {}",
                color_sev_enum(r.severity),
                r.rule_id.bright_white(),
                r.count.to_string().bold(),
                mitre.bright_blue(),
                r.rule_name.dimmed()
            );
        }
    }

    if !report.top_ips.is_empty() {
        println!("\n{}", "── Top Suspect / Active IPs (by Risk Score) ───────────────────".bold());
        println!(
            "  {:18} {:>7} {:>8} {:>7} {:>6} {:>6} {:>8}",
            "IP".dimmed(),
            "REQS".dimmed(),
            "4xx/5xx".dimmed(),
            "HITS".dimmed(),
            "RULES".dimmed(),
            "FILES".dimmed(),
            "RISK".dimmed()
        );
        for ip in &report.top_ips {
            let risk = if ip.risk_score >= 50 {
                ip.risk_score.to_string().red().bold()
            } else if ip.risk_score >= 15 {
                ip.risk_score.to_string().yellow().bold()
            } else {
                ip.risk_score.to_string().normal()
            };
            println!(
                "  {:18} {:>7} {:>8} {:>7} {:>6} {:>6} {:>8}",
                ip.ip,
                ip.requests,
                ip.errors_4xx_5xx,
                ip.findings,
                ip.distinct_rules,
                ip.distinct_files,
                risk
            );
        }
    }

    if !report.status_codes.is_empty() {
        let sc: Vec<String> = report
            .status_codes
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect();
        println!("\n{} HTTP Status Codes: {}", "[*]".bright_cyan().bold(), sc.join(" | "));
    }

    if !report.top_paths.is_empty() {
        println!("\n{}", "── Top Requested Paths ────────────────────────────────────────".bold());
        for (p, count) in &report.top_paths {
            println!("  {:>6}  {}", count.to_string().bold(), p);
        }
    }
}

pub fn print_findings(report: &AnalysisReport, limit: usize) {
    if report.findings.is_empty() {
        println!("\n{} No evidence matched the selected threshold.", "[+]".green().bold());
        return;
    }
    println!(
        "\n{} ({} shown of {} captured)",
        "── Evidence Samples ───────────────────────────────────────────".bold(),
        report.findings.len().min(limit),
        report.findings.len()
    );
    for f in report.findings.iter().take(limit) {
        let mitre = f
            .mitre
            .as_deref()
            .map(|m| format!(" [{m}]"))
            .unwrap_or_default();
        println!(
            "  [{:8}] {}{} @ {}:{}",
            color_sev_enum(f.severity),
            f.rule_id.bright_white().bold(),
            mitre.bright_blue(),
            f.file.dimmed(),
            f.line_no
        );
        println!("             {}", f.snippet);
    }
}

pub fn print_timeline(report: &AnalysisReport) {
    if report.timeline.is_empty() {
        println!("\n{} No timestamps detected for timeline.", "[!]".yellow().bold());
        return;
    }
    println!("\n{}", "── Activity Timeline ──────────────────────────────────────────".bold());
    let max_val = report.timeline.values().copied().max().unwrap_or(1);
    let bar_width = 36usize;
    for (bucket, count) in &report.timeline {
        let len = ((*count as f64 / max_val as f64) * bar_width as f64).ceil() as usize;
        let bar = "█".repeat(len.max(1)).bright_cyan();
        println!("  {:16} {:>6} {}", bucket, count, bar);
    }
}

pub fn print_custom_matches(report: &AnalysisReport, limit: usize) {
    println!(
        "\n{} ({} shown of {} matches)",
        "── Custom Pattern Hunt Results ────────────────────────────────".bold(),
        report.custom_matches.len().min(limit),
        report.custom_matches.len()
    );
    for m in report.custom_matches.iter().take(limit) {
        println!("  {}:{}  {}", m.file.dimmed(), m.line_no, m.raw);
    }
}

pub fn print_iocs(bundle: &IocBundle) {
    println!("\n{}", "── Extracted Indicators of Compromise (IoCs) ──────────────────".bold());
    let section = |label: &str, items: &std::collections::BTreeSet<String>| {
        if !items.is_empty() {
            println!("\n  {} ({}):", label.bright_white().bold(), items.len());
            for it in items.iter().take(50) {
                println!("    - {it}");
            }
            if items.len() > 50 {
                println!("    ... (+{} more, use --json to export all)", items.len() - 50);
            }
        }
    };
    section("IPv4 Addresses", &bundle.ips);
    section("URLs", &bundle.urls);
    section("Emails", &bundle.emails);
    section("SHA-256 Hashes", &bundle.hashes_sha256);
    section("SHA-1 Hashes", &bundle.hashes_sha1);
    section("MD5 Hashes", &bundle.hashes_md5);
}

pub fn render_markdown(report: &AnalysisReport) -> String {
    let mut md = String::new();
    md.push_str(&format!("# LogHound v{} — Incident Analysis Report\n\n", report.version));
    md.push_str(&format!(
        "- **Files scanned:** {}\n- **Lines parsed:** {}\n",
        report.files_scanned, report.total_lines
    ));
    if !report.formats.is_empty() {
        let fmts: Vec<String> = report.formats.iter().map(|(k, v)| format!("{k}: {v}")).collect();
        md.push_str(&format!("- **Formats:** {}\n", fmts.join(", ")));
    }
    if !report.correlations.is_empty() {
        md.push_str("\n## Correlation Alerts\n\n| Severity | IP | Alert | Detail |\n|---|---|---|---|\n");
        for c in &report.correlations {
            md.push_str(&format!("| {} | `{}` | {} | {} |\n", c.severity, c.ip, c.title, c.detail));
        }
    }
    if !report.rule_hits.is_empty() {
        md.push_str("\n## Triggered Rules\n\n| Severity | Rule ID | MITRE | Count | Description |\n|---|---|---|---:|---|\n");
        for r in &report.rule_hits {
            md.push_str(&format!(
                "| {} | `{}` | {} | {} | {} |\n",
                r.severity,
                r.rule_id,
                r.mitre.as_deref().unwrap_or("-"),
                r.count,
                r.rule_name
            ));
        }
    }
    if !report.top_ips.is_empty() {
        md.push_str("\n## Top Suspect / Active IPs\n\n| IP | Requests | 4xx/5xx | Hits | Rules | Files | Risk Score |\n|---|---:|---:|---:|---:|---:|---:|\n");
        for ip in &report.top_ips {
            md.push_str(&format!(
                "| `{}` | {} | {} | {} | {} | {} | **{}** |\n",
                ip.ip, ip.requests, ip.errors_4xx_5xx, ip.findings, ip.distinct_rules, ip.distinct_files, ip.risk_score
            ));
        }
    }
    if !report.findings.is_empty() {
        md.push_str("\n## Sample Evidence (first 30)\n\n");
        for f in report.findings.iter().take(30) {
            md.push_str(&format!(
                "- **[{}]** `{}` (`{}:{}`) — `{}`\n",
                f.severity,
                f.rule_id,
                f.file,
                f.line_no,
                f.snippet.replace('`', "'")
            ));
        }
    }
    md
}

fn esc_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub fn render_html(report: &AnalysisReport) -> String {
    let crit = *report.severities.get("CRITICAL").unwrap_or(&0);
    let high = *report.severities.get("HIGH").unwrap_or(&0);
    let med = *report.severities.get("MEDIUM").unwrap_or(&0);
    let low = *report.severities.get("LOW").unwrap_or(&0);

    let mut corr_rows = String::new();
    for c in &report.correlations {
        corr_rows.push_str(&format!(
            "<tr><td><span class='badge {}'>{}</span></td><td><code>{}</code></td><td><strong>{}</strong></td><td>{}</td></tr>",
            c.severity.to_string().to_lowercase(),
            c.severity,
            esc_html(&c.ip),
            esc_html(&c.title),
            esc_html(&c.detail)
        ));
    }

    let mut rule_rows = String::new();
    for r in &report.rule_hits {
        rule_rows.push_str(&format!(
            "<tr><td><span class='badge {}'>{}</span></td><td><code>{}</code></td><td>{}</td><td class='num'>{}</td><td>{}</td></tr>",
            r.severity.to_string().to_lowercase(),
            r.severity,
            esc_html(&r.rule_id),
            esc_html(r.mitre.as_deref().unwrap_or("-")),
            r.count,
            esc_html(&r.rule_name)
        ));
    }

    let mut ip_rows = String::new();
    for ip in &report.top_ips {
        ip_rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td class='num'>{}</td><td class='num'>{}</td><td class='num'>{}</td><td class='num'>{}</td><td class='num'>{}</td><td class='num'><strong>{}</strong></td></tr>",
            esc_html(&ip.ip), ip.requests, ip.errors_4xx_5xx, ip.findings, ip.distinct_rules, ip.distinct_files, ip.risk_score
        ));
    }

    let mut find_rows = String::new();
    for f in report.findings.iter().take(100) {
        find_rows.push_str(&format!(
            "<tr><td><span class='badge {}'>{}</span></td><td><code>{}</code></td><td><code>{}:{}</code></td><td class='snip'><code>{}</code></td></tr>",
            f.severity.to_string().to_lowercase(),
            f.severity,
            esc_html(&f.rule_id),
            esc_html(&f.file),
            f.line_no,
            esc_html(&f.snippet)
        ));
    }

    let corr_section = if corr_rows.is_empty() {
        String::new()
    } else {
        format!("<section><h2>Blue Team Correlation Alerts</h2><table><thead><tr><th>Severity</th><th>IP</th><th>Alert</th><th>Detail</th></tr></thead><tbody>{corr_rows}</tbody></table></section>")
    };

    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>LogHound v{ver} — Forensic Report</title>
<style>
:root{{--bg:#0b1120;--card:#111827;--bd:#1f2937;--tx:#e5e7eb;--mu:#9ca3af;--ac:#38bdf8}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--tx);font-family:system-ui,-apple-system,Segoe UI,sans-serif;padding:24px}}
.wrap{{max-width:1280px;margin:0 auto}}
header{{border:1px solid var(--bd);background:linear-gradient(135deg,#0f172a,#111827);border-radius:14px;padding:24px;margin-bottom:20px}}
h1{{margin:0;color:var(--ac);font-size:1.7rem}}header p{{margin:6px 0 0;color:var(--mu)}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:14px;margin-bottom:20px}}
.kpi{{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:16px}}
.kpi .lbl{{color:var(--mu);font-size:.82rem;text-transform:uppercase;letter-spacing:.04em}}
.kpi .val{{font-size:1.8rem;font-weight:700;margin-top:6px}}
section{{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:18px;margin-bottom:20px;overflow-x:auto}}
h2{{margin:0 0 12px;font-size:1.1rem;color:#f3f4f6}}
table{{width:100%;border-collapse:collapse;font-size:.9rem}}
th,td{{text-align:left;padding:9px 10px;border-bottom:1px solid var(--bd);vertical-align:top}}
th{{color:var(--mu);font-weight:600;font-size:.78rem;text-transform:uppercase}}
td.num,th.num{{text-align:right}}td.snip code{{word-break:break-all;color:#cbd5e1}}
code{{background:#0b1120;padding:2px 6px;border-radius:5px;color:#7dd3fc;font-size:.83rem}}
.badge{{display:inline-block;padding:2px 8px;border-radius:999px;font-size:.72rem;font-weight:700}}
.critical{{background:#7f1d1d;color:#fecaca}}.high{{background:#7c2d12;color:#fed7aa}}
.medium{{background:#713f12;color:#fef08a}}.low{{background:#0c4a6e;color:#bae6fd}}.info{{background:#1f2937;color:#d1d5db}}
</style></head><body><div class="wrap">
<header><h1>LogHound v{ver} — Forensic Incident Report</h1>
<p>{files} file(s) scanned &bull; {lines} lines parsed &bull; Generated by LogHound Blue Team Edition</p></header>
<div class="grid">
  <div class="kpi"><div class="lbl">Lines Parsed</div><div class="val">{lines}</div></div>
  <div class="kpi"><div class="lbl">Critical</div><div class="val" style="color:#f87171">{crit}</div></div>
  <div class="kpi"><div class="lbl">High</div><div class="val" style="color:#fb923c">{high}</div></div>
  <div class="kpi"><div class="lbl">Medium</div><div class="val" style="color:#facc15">{med}</div></div>
  <div class="kpi"><div class="lbl">Low</div><div class="val" style="color:#38bdf8">{low}</div></div>
</div>
{corr_section}
<section><h2>Triggered Rules</h2><table><thead><tr><th>Severity</th><th>Rule ID</th><th>MITRE</th><th class="num">Count</th><th>Description</th></tr></thead><tbody>{rule_rows}</tbody></table></section>
<section><h2>Top Suspect / Active IPs</h2><table><thead><tr><th>IP</th><th class="num">Reqs</th><th class="num">4xx/5xx</th><th class="num">Hits</th><th class="num">Rules</th><th class="num">Files</th><th class="num">Risk</th></tr></thead><tbody>{ip_rows}</tbody></table></section>
<section><h2>Evidence Samples (up to 100)</h2><table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Log Line</th></tr></thead><tbody>{find_rows}</tbody></table></section>
</div></body></html>"#,
        ver = esc_html(&report.version),
        files = report.files_scanned,
        lines = report.total_lines,
        crit = crit,
        high = high,
        med = med,
        low = low,
        corr_section = corr_section,
        rule_rows = rule_rows,
        ip_rows = ip_rows,
        find_rows = find_rows
    )
}
