mod analyzer;
mod parser;
mod report;
mod rules;
mod siem;
mod sigma;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::{generate, Shell};
use colored::Colorize;
use regex::Regex;

use crate::analyzer::{analyze_paths, extract_iocs, load_allowlist, ScanOptions};
use crate::parser::parse_line;
use crate::report::{
    print_banner, print_custom_matches, print_findings, print_iocs, print_summary, print_timeline,
    render_html, render_markdown,
};
use crate::rules::{
    evaluate_entry, load_custom_rules, sample_rules_yaml, CompiledRule, Severity, BUILTIN_RULES,
};
use crate::siem::{
    export_ecs_ndjson, export_mitre_navigator, export_wazuh_ndjson, mitre_tactic, send_syslog_udp,
    send_webhook_alert,
};
use crate::sigma::load_sigma_path;

#[derive(Parser)]
#[command(
    name = "loghound",
    version,
    about = "Analisador forense de logs, motor Sigma/MITRE e integração SIEM para Blue Team em Rust"
)]
struct Cli {
    /// Desativa cores ANSI na saída
    #[arg(long, global = true)]
    no_color: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Clone, Copy, ValueEnum)]
enum SeverityArg {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityArg> for Severity {
    fn from(s: SeverityArg) -> Self {
        match s {
            SeverityArg::Info => Severity::Info,
            SeverityArg::Low => Severity::Low,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::High => Severity::High,
            SeverityArg::Critical => Severity::Critical,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Analisa arquivos/pastas em paralelo (.log, .gz, Docker, UFW/iptables, FortiGate, pfSense, Palo Alto e '-')
    Scan {
        /// Caminho do arquivo, pasta ou '-' para ler da entrada padrão (pipe)
        path: PathBuf,
        /// Severidade mínima a exibir
        #[arg(short, long, value_enum, default_value_t = SeverityArg::Low)]
        severity: SeverityArg,
        /// Filtra por categoria (web, auth, recon, infra, secrets, firewall, sigma)
        #[arg(short, long)]
        category: Option<String>,
        /// Filtra toda a análise para um único IP de origem
        #[arg(long)]
        ip: Option<String>,
        /// Arquivo com IPs confiáveis (allowlist) para ignorar ruído
        #[arg(long)]
        allowlist: Option<PathBuf>,
        /// Ignora linhas que correspondam a esta regex
        #[arg(short, long)]
        exclude: Option<String>,
        /// Data/hora inicial (ex.: "2026-12-26 10:00:00")
        #[arg(long)]
        since: Option<String>,
        /// Data/hora final (ex.: "2026-12-26 18:00:00")
        #[arg(long)]
        until: Option<String>,
        /// Carrega regras customizadas em YAML
        #[arg(short, long)]
        rules: Option<PathBuf>,
        /// Carrega Sigma Rules (.yml/.yaml ou pasta recursiva)
        #[arg(long)]
        sigma: Option<PathBuf>,
        /// Quantidade máxima de amostras exibidas no terminal
        #[arg(short, long, default_value_t = 25)]
        limit: usize,
        /// Máximo de achados mantidos em memória / exportação
        #[arg(long, default_value_t = 5000)]
        max_findings: usize,
        /// Top N IPs e rotas exibidos
        #[arg(long, default_value_t = 10)]
        top: usize,
        /// Exporta relatório estruturado em JSON
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Exporta relatório de incidente em Markdown
        #[arg(long)]
        md: Option<PathBuf>,
        /// Exporta dashboard executivo dark-mode em HTML
        #[arg(long)]
        html: Option<PathBuf>,
        /// Exporta alertas em NDJSON compatível com Wazuh SIEM
        #[arg(long)]
        wazuh: Option<PathBuf>,
        /// Exporta alertas em Elastic Common Schema (ECS) NDJSON
        #[arg(long)]
        ecs: Option<PathBuf>,
        /// Envia alertas via Syslog UDP (ex.: 127.0.0.1:514) para Wazuh/Graylog/Splunk
        #[arg(long)]
        siem_syslog: Option<String>,
        /// Envia resumo de alerta via Webhook HTTPS (Discord, Slack ou JSON genérico)
        #[arg(long)]
        webhook: Option<String>,
        /// Imprime o JSON bruto na saída padrão
        #[arg(long)]
        json: bool,
    },
    /// Exibe o mapeamento MITRE ATT&CK (táticas/técnicas) e exporta Layer do ATT&CK Navigator
    Mitre {
        /// Caminho do arquivo, pasta ou '-' para ler via stdin
        path: PathBuf,
        /// Carrega Sigma Rules (.yml/.yaml ou pasta)
        #[arg(long)]
        sigma: Option<PathBuf>,
        /// Exporta arquivo JSON compatível com o MITRE ATT&CK Navigator
        #[arg(long)]
        navigator: Option<PathBuf>,
    },
    /// Monitora um log em tempo real (tipo tail -f) com alertas instantâneos
    Watch {
        /// Arquivo de log a monitorar
        path: PathBuf,
        /// Severidade mínima para alertar
        #[arg(short, long, value_enum, default_value_t = SeverityArg::Low)]
        severity: SeverityArg,
        /// Carrega regras adicionais em YAML
        #[arg(short, long)]
        rules: Option<PathBuf>,
        /// Carrega Sigma Rules (.yml/.yaml ou pasta)
        #[arg(long)]
        sigma: Option<PathBuf>,
    },
    /// Caça qualquer padrão regex em arquivos ou pastas (suporta .gz e '-')
    Hunt {
        /// Caminho do arquivo, pasta ou '-' para ler via stdin
        path: PathBuf,
        /// Expressão regular (regex) a procurar
        #[arg(short, long)]
        pattern: String,
        /// Ignora maiúsculas/minúsculas
        #[arg(short, long)]
        ignore_case: bool,
        /// Filtra para um único IP
        #[arg(long)]
        ip: Option<String>,
        /// Quantidade máxima de ocorrências exibidas
        #[arg(short, long, default_value_t = 50)]
        limit: usize,
    },
    /// Extrai IoCs únicos (IPv4, URLs, e-mails, MD5, SHA-1 e SHA-256)
    Ioc {
        /// Caminho do arquivo, pasta ou '-' para ler via stdin
        path: PathBuf,
        /// Imprime o JSON bruto na saída padrão
        #[arg(long)]
        json: bool,
        /// Salva o bundle de IoCs em JSON
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Exibe histograma de atividade agrupado por hora
    Timeline {
        /// Caminho do arquivo, pasta ou '-' para ler via stdin
        path: PathBuf,
        /// Filtra timeline para um único IP
        #[arg(long)]
        ip: Option<String>,
    },
    /// Lista todas as regras embutidas (e opcionais em YAML / Sigma)
    Rules {
        #[arg(short, long)]
        rules: Option<PathBuf>,
        #[arg(long)]
        sigma: Option<PathBuf>,
    },
    /// Gera um modelo de regras customizadas em YAML
    InitRules {
        #[arg(default_value = "loghound-rules.yaml")]
        output: PathBuf,
    },
    /// Gera autocompletar para o terminal (bash, zsh, fish)
    Completions {
        /// Shell alvo (bash, zsh, fish, powershell, elvish)
        shell: Shell,
    },
}

fn collect_rules(custom: Option<&PathBuf>, sigma: Option<&PathBuf>) -> Result<Vec<CompiledRule>> {
    let mut all = BUILTIN_RULES.clone();
    if let Some(p) = custom {
        all.extend(load_custom_rules(p)?);
    }
    if let Some(sp) = sigma {
        let srules = load_sigma_path(sp)?;
        all.extend(srules);
    }
    Ok(all)
}

fn watch_file(path: &PathBuf, rules: &[CompiledRule], min_sev: Severity) -> Result<()> {
    print_banner();
    println!(
        "\n{} Monitorando {} (Ctrl+C para sair)...",
        "[*]".bright_cyan().bold(),
        path.display().to_string().bright_white().bold()
    );
    let file = File::open(path).with_context(|| format!("Falha ao abrir {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut pos = reader.seek(SeekFrom::End(0))?;
    let mut line_no = 0usize;
    let display = path.display().to_string();

    loop {
        let meta = fs::metadata(path)?;
        if meta.len() < pos {
            let f = File::open(path)?;
            reader = BufReader::new(f);
            pos = 0;
            println!("{} Arquivo rotacionado/truncado, reiniciando leitura.", "[!]".yellow().bold());
        }
        let mut line = String::new();
        let bytes = reader.read_line(&mut line)?;
        if bytes > 0 {
            pos += bytes as u64;
            line_no += 1;
            let trimmed = line.trim_end();
            if trimmed.is_empty() {
                continue;
            }
            let entry = parse_line(&display, line_no, trimmed);
            let hits = evaluate_entry(&entry, rules, min_sev, None);
            for h in hits {
                let sev = match h.severity {
                    Severity::Critical => "CRÍTICA".red().bold(),
                    Severity::High => "ALTA".bright_red().bold(),
                    Severity::Medium => "MÉDIA".yellow().bold(),
                    Severity::Low => "BAIXA".cyan(),
                    Severity::Info => "INFO".normal(),
                };
                let mitre = h.mitre.as_deref().map(|m| format!(" [{m}]")).unwrap_or_default();
                println!("[{:8}] {}{} {}", sev, h.rule_id.bright_white().bold(), mitre.bright_blue(), h.snippet);
            }
        } else {
            thread::sleep(Duration::from_millis(250));
        }
    }
}

fn print_quick_examples() {
    println!("\n{}", "Exemplos Rápidos:".bright_cyan().bold());
    println!("  {}  {}", "loghound ~/Downloads/nginx.error.log".bright_white(), "# scan instantâneo sem subcomando".dimmed());
    println!("  {}  {}", "loghound scan /var/log --sigma ./sigma-rules".bright_white(), "# carrega Sigma Rules".dimmed());
    println!("  {}  {}", "loghound scan /var/log --wazuh alerts.ndjson".bright_white(), "# exporta p/ Wazuh SIEM".dimmed());
    println!("  {}  {}", "loghound mitre /var/log --navigator layer.json".bright_white(), "# mapa MITRE ATT&CK".dimmed());
    println!("  {}  {}", "journalctl -u ufw | loghound -".bright_white(), "# analisa UFW/Docker via pipe".dimmed());
    println!("  {}  {}", "loghound watch /var/log/auth.log".bright_white(), "# monitoramento em tempo real".dimmed());
    println!();
}

fn main() -> Result<()> {
    let mut raw_args: Vec<String> = std::env::args().collect();
    if let Some(pos) = raw_args.iter().skip(1).position(|a| a != "--no-color") {
        let idx = pos + 1;
        let first = raw_args[idx].as_str();
        let known = [
            "scan", "mitre", "watch", "hunt", "ioc", "timeline", "rules", "init-rules",
            "completions", "help", "-h", "--help", "-V", "--version",
        ];
        if first == "-" || (!known.contains(&first) && !first.starts_with('-') && PathBuf::from(first).exists()) {
            raw_args.insert(idx, "scan".to_string());
        }
    }

    let cli = Cli::parse_from(raw_args);
    if cli.no_color {
        colored::control::set_override(false);
    }

    let command = match cli.command {
        Some(cmd) => cmd,
        None => {
            print_banner();
            Cli::command().print_help()?;
            print_quick_examples();
            return Ok(());
        }
    };

    match command {
        Commands::Scan {
            path,
            severity,
            category,
            ip,
            allowlist,
            exclude,
            since,
            until,
            rules,
            sigma,
            limit,
            max_findings,
            top,
            output,
            md,
            html,
            wazuh,
            ecs,
            siem_syslog,
            webhook,
            json,
        } => {
            let compiled_rules = collect_rules(rules.as_ref(), sigma.as_ref())?;
            let allow_set = match allowlist {
                Some(ref ap) => load_allowlist(ap)?,
                None => HashSet::new(),
            };
            let exclude_re = match exclude {
                Some(ref p) => Some(Regex::new(p).context("Regex de exclusão inválida")?),
                None => None,
            };
            let opts = ScanOptions {
                min_severity: severity.into(),
                custom_regex: None,
                exclude_regex: exclude_re.as_ref(),
                ip_filter: ip.as_deref(),
                category_filter: category.as_deref(),
                allowlist: &allow_set,
                since: since.as_deref(),
                until: until.as_deref(),
                max_findings,
                top_n: top,
            };
            let report = analyze_paths(&path, &compiled_rules, &opts)?;
            if let Some(out_path) = output {
                fs::write(&out_path, serde_json::to_string_pretty(&report)?)
                    .with_context(|| format!("Falha ao salvar JSON em {}", out_path.display()))?;
                println!("[+] Relatório JSON salvo em {}", out_path.display());
            }
            if let Some(md_path) = md {
                fs::write(&md_path, render_markdown(&report))
                    .with_context(|| format!("Falha ao salvar Markdown em {}", md_path.display()))?;
                println!("[+] Relatório Markdown salvo em {}", md_path.display());
            }
            if let Some(html_path) = html {
                fs::write(&html_path, render_html(&report))
                    .with_context(|| format!("Falha ao salvar HTML em {}", html_path.display()))?;
                println!("[+] Dashboard HTML salvo em {}", html_path.display());
            }
            if let Some(wp) = wazuh {
                let n = export_wazuh_ndjson(&report, &wp)?;
                println!("[+] Wazuh NDJSON salvo em {} ({} evento(s))", wp.display(), n);
            }
            if let Some(ep) = ecs {
                let n = export_ecs_ndjson(&report, &ep)?;
                println!("[+] Elastic ECS NDJSON salvo em {} ({} evento(s))", ep.display(), n);
            }
            if let Some(ref addr) = siem_syslog {
                let n = send_syslog_udp(&report, addr)?;
                println!("[+] {} alerta(s) enviado(s) via Syslog UDP para {}", n, addr);
            }
            if let Some(ref wh_url) = webhook {
                send_webhook_alert(&report, wh_url)?;
                println!("[+] Alerta enviado via Webhook para {}", wh_url);
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }
            print_banner();
            print_summary(&report);
            print_findings(&report, limit);
        }
        Commands::Mitre { path, sigma, navigator } => {
            let compiled_rules = collect_rules(None, sigma.as_ref())?;
            let empty_allow = HashSet::new();
            let opts = ScanOptions {
                min_severity: Severity::Low,
                custom_regex: None,
                exclude_regex: None,
                ip_filter: None,
                category_filter: None,
                allowlist: &empty_allow,
                since: None,
                until: None,
                max_findings: 5000,
                top_n: 10,
            };
            let report = analyze_paths(&path, &compiled_rules, &opts)?;
            if let Some(ref np) = navigator {
                let n = export_mitre_navigator(&report, np)?;
                println!("[+] Layer MITRE ATT&CK Navigator salva em {} ({} técnica(s))", np.display(), n);
            }
            print_banner();
            let mut by_tactic: BTreeMap<&str, BTreeMap<&str, usize>> = BTreeMap::new();
            for r in &report.rule_hits {
                if let Some(ref tid) = r.mitre {
                    *by_tactic
                        .entry(mitre_tactic(tid))
                        .or_default()
                        .entry(tid.as_str())
                        .or_insert(0) += r.count;
                }
            }
            println!("\n{}", "── Mapeamento MITRE ATT&CK ────────────────────────────────────".bold());
            if by_tactic.is_empty() {
                println!("  Nenhuma técnica MITRE mapeada nos achados.");
            } else {
                for (tactic, items) in by_tactic {
                    let sum: usize = items.values().sum();
                    println!("\n  {} ({} evento(s))", tactic.bright_cyan().bold(), sum);
                    for (tid, cnt) in items {
                        println!("    - {:10} {} ocorrência(s)", tid.bright_blue().bold(), cnt);
                    }
                }
            }
        }
        Commands::Watch { path, severity, rules, sigma } => {
            let compiled_rules = collect_rules(rules.as_ref(), sigma.as_ref())?;
            watch_file(&path, &compiled_rules, severity.into())?;
        }
        Commands::Hunt { path, pattern, ignore_case, ip, limit } => {
            let pat = if ignore_case { format!("(?i){pattern}") } else { pattern };
            let re = Regex::new(&pat).context("Expressão regular inválida")?;
            let empty_allow = HashSet::new();
            let opts = ScanOptions {
                min_severity: Severity::Critical,
                custom_regex: Some(&re),
                exclude_regex: None,
                ip_filter: ip.as_deref(),
                category_filter: None,
                allowlist: &empty_allow,
                since: None,
                until: None,
                max_findings: 5000,
                top_n: 10,
            };
            let report = analyze_paths(&path, &BUILTIN_RULES, &opts)?;
            print_banner();
            print_custom_matches(&report, limit);
        }
        Commands::Ioc { path, json, output } => {
            let bundle = extract_iocs(&path)?;
            if let Some(out_path) = output {
                fs::write(&out_path, serde_json::to_string_pretty(&bundle)?)?;
                println!("[+] IoCs salvos em {}", out_path.display());
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&bundle)?);
                return Ok(());
            }
            print_banner();
            print_iocs(&bundle);
        }
        Commands::Timeline { path, ip } => {
            let empty_allow = HashSet::new();
            let opts = ScanOptions {
                min_severity: Severity::Info,
                custom_regex: None,
                exclude_regex: None,
                ip_filter: ip.as_deref(),
                category_filter: None,
                allowlist: &empty_allow,
                since: None,
                until: None,
                max_findings: 100,
                top_n: 10,
            };
            let report = analyze_paths(&path, &BUILTIN_RULES, &opts)?;
            print_banner();
            print_timeline(&report);
        }
        Commands::Rules { rules, sigma } => {
            let all = collect_rules(rules.as_ref(), sigma.as_ref())?;
            print_banner();
            println!("\nRegras de Detecção ({}):\n", all.len());
            for r in &all {
                println!(
                    "  [{:8}] {:24} {:9} ({:8}) - {}",
                    r.severity,
                    r.id,
                    r.mitre.as_deref().unwrap_or("-"),
                    r.category,
                    r.description
                );
            }
        }
        Commands::InitRules { output } => {
            fs::write(&output, sample_rules_yaml())
                .with_context(|| format!("Falha ao gravar {}", output.display()))?;
            println!("[+] Modelo de regras YAML salvo em {}", output.display());
        }
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            generate(shell, &mut cmd, "loghound", &mut io::stdout());
        }
    }

    Ok(())
}
