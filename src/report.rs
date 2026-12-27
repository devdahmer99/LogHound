use colored::*;

use crate::analyzer::{AnalysisReport, IocBundle};
use crate::rules::Severity;

fn color_severity(sev: &str) -> ColoredString {
    match sev {
        "CRÍTICA" | "CRÍTICO" | "CRITICAL" => sev.red().bold(),
        "ALTA" | "ALTO" | "HIGH" => sev.bright_red().bold(),
        "MÉDIA" | "MÉDIO" | "MEDIUM" => sev.yellow().bold(),
        "BAIXA" | "BAIXO" | "LOW" => sev.cyan(),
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
        "v0.6.0".bright_green().bold(),
        "•".dimmed(),
        "Analisador Forense de Logs para Blue Team".white().bold(),
        "•".dimmed(),
        "Feito em Rust".bright_cyan()
    );
    println!(
        "  {}",
        "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━".dimmed()
    );
}

pub fn print_summary(report: &AnalysisReport) {
    println!(
        "\n{} {} arquivo(s) analisado(s) | {} linha(s) processada(s) | Risco geral: {}",
        "[*]".bright_cyan().bold(),
        report.files_scanned,
        report.total_lines,
        color_severity(&report.overall_risk)
    );

    if !report.formats.is_empty() {
        let fmts: Vec<String> = report
            .formats
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect();
        println!("{} Formatos detectados: {}", "[*]".bright_cyan().bold(), fmts.join(" | "));
    }

    if !report.correlations.is_empty() {
        println!("\n{}", "── Alertas de Correlação (Blue Team) ──────────────────────────".bold());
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
        println!("\n{}", "── Resumo de Evidências por Severidade ────────────────────────".bold());
        for sev in ["CRÍTICA", "ALTA", "MÉDIA", "BAIXA", "INFO"] {
            if let Some(count) = report.severities.get(sev) {
                println!("  {:10} {}", color_severity(sev), count.to_string().bold());
            }
        }
    }

    if !report.rule_hits.is_empty() {
        println!("\n{}", "── Regras Acionadas ───────────────────────────────────────────".bold());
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
        println!("\n{}", "── Top IPs Suspeitos / Ativos (por Score de Risco) ────────────".bold());
        println!(
            "  {:18} {:>7} {:>8} {:>7} {:>7} {:>6} {:>8}",
            "IP".dimmed(),
            "REQS".dimmed(),
            "4xx/5xx".dimmed(),
            "ACHADOS".dimmed(),
            "REGRAS".dimmed(),
            "ARQS".dimmed(),
            "RISCO".dimmed()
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
                "  {:18} {:>7} {:>8} {:>7} {:>7} {:>6} {:>8}",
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
        println!("\n{} Códigos de Status HTTP: {}", "[*]".bright_cyan().bold(), sc.join(" | "));
    }

    if !report.top_paths.is_empty() {
        println!("\n{}", "── Rotas Mais Requisitadas ────────────────────────────────────".bold());
        for (p, count) in &report.top_paths {
            println!("  {:>6}  {}", count.to_string().bold(), p);
        }
    }
}

pub fn print_findings(report: &AnalysisReport, limit: usize) {
    if report.findings.is_empty() {
        println!("\n{} Nenhuma evidência encontrada com os filtros selecionados.", "[+]".green().bold());
        return;
    }
    println!(
        "\n{} ({} exibida(s) de {} capturada(s))",
        "── Amostras de Evidências ─────────────────────────────────────".bold(),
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
        println!("\n{} Nenhum timestamp encontrado para gerar a timeline.", "[!]".yellow().bold());
        return;
    }
    println!("\n{}", "── Timeline de Atividade (por hora) ───────────────────────────".bold());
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
        "\n{} ({} exibida(s) de {} ocorrência(s))",
        "── Resultados da Caça por Padrão ──────────────────────────────".bold(),
        report.custom_matches.len().min(limit),
        report.custom_matches.len()
    );
    for m in report.custom_matches.iter().take(limit) {
        println!("  {}:{}  {}", m.file.dimmed(), m.line_no, m.raw);
    }
}

pub fn print_iocs(bundle: &IocBundle) {
    println!("\n{}", "── Indicadores de Comprometimento (IoCs) Extraídos ────────────".bold());
    let section = |label: &str, items: &std::collections::BTreeSet<String>| {
        if !items.is_empty() {
            println!("\n  {} ({}):", label.bright_white().bold(), items.len());
            for it in items.iter().take(50) {
                println!("    - {it}");
            }
            if items.len() > 50 {
                println!("    ... (+{} itens, use --json para exportar todos)", items.len() - 50);
            }
        }
    };
    section("Endereços IPv4", &bundle.ips);
    section("URLs", &bundle.urls);
    section("E-mails", &bundle.emails);
    section("Hashes SHA-256", &bundle.hashes_sha256);
    section("Hashes SHA-1", &bundle.hashes_sha1);
    section("Hashes MD5", &bundle.hashes_md5);
}

pub fn render_markdown(report: &AnalysisReport) -> String {
    let mut md = String::new();
    md.push_str(&format!("# LogHound v{} — Relatório Forense de Incidentes\n\n", report.version));
    md.push_str(&format!(
        "- **Arquivos analisados:** {}\n- **Linhas processadas:** {}\n- **Risco geral:** **{}**\n",
        report.files_scanned, report.total_lines, report.overall_risk
    ));
    if !report.formats.is_empty() {
        let fmts: Vec<String> = report.formats.iter().map(|(k, v)| format!("{k}: {v}")).collect();
        md.push_str(&format!("- **Formatos detectados:** {}\n", fmts.join(", ")));
    }
    if !report.correlations.is_empty() {
        md.push_str("\n## Alertas de Correlação\n\n| Severidade | IP | Alerta | Detalhe |\n|---|---|---|---|\n");
        for c in &report.correlations {
            md.push_str(&format!("| {} | `{}` | {} | {} |\n", c.severity, c.ip, c.title, c.detail));
        }
    }
    if !report.rule_hits.is_empty() {
        md.push_str("\n## Regras Acionadas\n\n| Severidade | Regra | MITRE | Ocorrências | Descrição |\n|---|---|---|---:|---|\n");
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
        md.push_str("\n## Top IPs Suspeitos / Ativos\n\n| IP | Reqs | 4xx/5xx | Achados | Regras | Arquivos | Risco |\n|---|---:|---:|---:|---:|---:|---:|\n");
        for ip in &report.top_ips {
            md.push_str(&format!(
                "| `{}` | {} | {} | {} | {} | {} | **{}** |\n",
                ip.ip, ip.requests, ip.errors_4xx_5xx, ip.findings, ip.distinct_rules, ip.distinct_files, ip.risk_score
            ));
        }
    }
    if !report.findings.is_empty() {
        md.push_str("\n## Amostras de Evidências (até 30)\n\n");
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

fn sev_css(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

pub fn render_html(report: &AnalysisReport) -> String {
    let crit = *report.severities.get("CRÍTICA").unwrap_or(&0);
    let high = *report.severities.get("ALTA").unwrap_or(&0);
    let med = *report.severities.get("MÉDIA").unwrap_or(&0);
    let low = *report.severities.get("BAIXA").unwrap_or(&0);

    let mut corr_rows = String::new();
    for c in &report.correlations {
        corr_rows.push_str(&format!(
            "<tr><td><span class='badge {}'>{}</span></td><td><code>{}</code></td><td><strong>{}</strong></td><td>{}</td></tr>",
            sev_css(c.severity),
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
            sev_css(r.severity),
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
            sev_css(f.severity),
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
        format!("<section><h2>Alertas de Correlação (Blue Team)</h2><table><thead><tr><th>Severidade</th><th>IP</th><th>Alerta</th><th>Detalhe</th></tr></thead><tbody>{corr_rows}</tbody></table></section>")
    };

    let timeline_section = if report.timeline.is_empty() {
        String::new()
    } else {
        let max_v = report.timeline.values().copied().max().unwrap_or(1).max(1) as f64;
        let avg_v = report.timeline.values().sum::<usize>() as f64 / report.timeline.len() as f64;
        let mut bars = String::new();
        for (bucket, count) in &report.timeline {
            let pct = ((*count as f64 / max_v) * 100.0).max(2.0);
            let is_spike = report.timeline.len() >= 3 && (*count as f64) > (avg_v * 2.5);
            let color = if is_spike { "#ef4444" } else { "#38bdf8" };
            let tag = if is_spike { " [PICO]" } else { "" };
            bars.push_str(&format!(
                "<div class='trow'><span class='tlbl'>{}</span><div class='ttrack'><div class='tbar' style='width:{:.1}%;background:{}'></div></div><span class='tval'>{}{}</span></div>",
                esc_html(bucket), pct, color, count, tag
            ));
        }
        format!("<section><h2>Timeline de Atividade (picos em vermelho)</h2><div class='tl'>{bars}</div></section>")
    };

    format!(
        r#"<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>LogHound v{ver} — Relatório Forense</title>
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
.tl{{display:flex;flex-direction:column;gap:6px}}.trow{{display:flex;align-items:center;gap:10px;font-size:.82rem}}
.tlbl{{width:130px;color:var(--mu);font-family:monospace}}.ttrack{{flex:1;background:#0b1120;border-radius:6px;height:14px;overflow:hidden}}
.tbar{{height:100%;border-radius:6px}}.tval{{width:90px;text-align:right;color:var(--tx);font-weight:600}}
.critical{{background:#7f1d1d;color:#fecaca}}.high{{background:#7c2d12;color:#fed7aa}}
.medium{{background:#713f12;color:#fef08a}}.low{{background:#0c4a6e;color:#bae6fd}}.info{{background:#1f2937;color:#d1d5db}}
</style></head><body><div class="wrap">
<header><h1>LogHound v{ver} — Relatório Forense de Incidentes</h1>
<p>{files} arquivo(s) analisado(s) &bull; {lines} linha(s) processada(s) &bull; Risco geral: <strong>{overall}</strong></p></header>
<div class="grid">
  <div class="kpi"><div class="lbl">Linhas</div><div class="val">{lines}</div></div>
  <div class="kpi"><div class="lbl">Crítica</div><div class="val" style="color:#f87171">{crit}</div></div>
  <div class="kpi"><div class="lbl">Alta</div><div class="val" style="color:#fb923c">{high}</div></div>
  <div class="kpi"><div class="lbl">Média</div><div class="val" style="color:#facc15">{med}</div></div>
  <div class="kpi"><div class="lbl">Baixa</div><div class="val" style="color:#38bdf8">{low}</div></div>
</div>
{corr_section}
{timeline_section}
<section><h2>Regras Acionadas</h2><table><thead><tr><th>Severidade</th><th>Regra</th><th>MITRE</th><th class="num">Ocorrências</th><th>Descrição</th></tr></thead><tbody>{rule_rows}</tbody></table></section>
<section><h2>Top IPs Suspeitos / Ativos</h2><table><thead><tr><th>IP</th><th class="num">Reqs</th><th class="num">4xx/5xx</th><th class="num">Achados</th><th class="num">Regras</th><th class="num">Arqs</th><th class="num">Risco</th></tr></thead><tbody>{ip_rows}</tbody></table></section>
<section><h2>Amostras de Evidências (até 100)</h2><table><thead><tr><th>Severidade</th><th>Regra</th><th>Local</th><th>Linha de Log</th></tr></thead><tbody>{find_rows}</tbody></table></section>
</div></body></html>"#,
        ver = esc_html(&report.version),
        files = report.files_scanned,
        lines = report.total_lines,
        overall = esc_html(&report.overall_risk),
        crit = crit,
        high = high,
        med = med,
        low = low,
        corr_section = corr_section,
        timeline_section = timeline_section,
        rule_rows = rule_rows,
        ip_rows = ip_rows,
        find_rows = find_rows
    )
}
