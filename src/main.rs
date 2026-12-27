mod analyzer;
mod parser;
mod report;
mod rules;

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use colored::Colorize;
use regex::Regex;

use crate::analyzer::{analyze_paths, extract_iocs, ScanOptions};
use crate::parser::parse_line;
use crate::report::{
    print_banner, print_custom_matches, print_findings, print_iocs, print_summary, print_timeline,
    render_html, render_markdown,
};
use crate::rules::{
    evaluate_entry, load_custom_rules, sample_rules_yaml, CompiledRule, Severity, BUILTIN_RULES,
};

#[derive(Parser)]
#[command(
    name = "loghound",
    version,
    about = "Blue Team forensic log analyzer, correlation engine, and IoC hunter in Rust"
)]
struct Cli {
    /// Disable ANSI color output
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
    /// Scan log files or directories (supports .gz) with correlation and risk scoring
    Scan {
        /// Path to a log file or directory
        path: PathBuf,
        /// Minimum severity to report
        #[arg(short, long, value_enum, default_value_t = SeverityArg::Low)]
        severity: SeverityArg,
        /// Filter findings by category (web, auth, recon, infra, secrets)
        #[arg(short, long)]
        category: Option<String>,
        /// Filter all analysis to a single source IP
        #[arg(long)]
        ip: Option<String>,
        /// Exclude lines matching this regex
        #[arg(short, long)]
        exclude: Option<String>,
        /// Load additional YAML detection rules file
        #[arg(short, long)]
        rules: Option<PathBuf>,
        /// Maximum evidence samples to display in terminal
        #[arg(short, long, default_value_t = 25)]
        limit: usize,
        /// Maximum findings to keep in memory / JSON export
        #[arg(long, default_value_t = 5000)]
        max_findings: usize,
        /// Top N IPs and paths to display
        #[arg(long, default_value_t = 10)]
        top: usize,
        /// Export full structured report as JSON to file
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Export incident report as Markdown to file
        #[arg(long)]
        md: Option<PathBuf>,
        /// Export executive dark-mode HTML dashboard report to file
        #[arg(long)]
        html: Option<PathBuf>,
        /// Print raw JSON report to stdout
        #[arg(long)]
        json: bool,
    },
    /// Watch a log file in real time (like tail -f) and alert on detections
    Watch {
        /// Path to a log file to monitor
        path: PathBuf,
        /// Minimum severity to alert on
        #[arg(short, long, value_enum, default_value_t = SeverityArg::Low)]
        severity: SeverityArg,
        /// Load additional YAML detection rules file
        #[arg(short, long)]
        rules: Option<PathBuf>,
    },
    /// Hunt for a custom regex pattern across any log file or directory (supports .gz)
    Hunt {
        /// Path to a log file or directory
        path: PathBuf,
        /// Regex pattern to hunt for
        #[arg(short, long)]
        pattern: String,
        /// Case-insensitive matching
        #[arg(short, long)]
        ignore_case: bool,
        /// Filter to a single source IP
        #[arg(long)]
        ip: Option<String>,
        /// Maximum matches to display
        #[arg(short, long, default_value_t = 50)]
        limit: usize,
    },
    /// Extract unique Indicators of Compromise (IPs, URLs, emails, MD5/SHA1/SHA256)
    Ioc {
        /// Path to a log file or directory
        path: PathBuf,
        /// Print raw JSON IoC bundle to stdout
        #[arg(long)]
        json: bool,
        /// Export JSON IoC bundle to file
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Show an activity timeline histogram grouped by hour
    Timeline {
        /// Path to a log file or directory
        path: PathBuf,
        /// Filter timeline to a single IP
        #[arg(long)]
        ip: Option<String>,
    },
    /// List all built-in (and optional custom YAML) detection rules
    Rules {
        #[arg(short, long)]
        rules: Option<PathBuf>,
    },
    /// Generate a sample custom YAML rules template
    InitRules {
        #[arg(default_value = "loghound-rules.yaml")]
        output: PathBuf,
    },
}

fn collect_rules(custom: Option<&PathBuf>) -> Result<Vec<CompiledRule>> {
    let mut all = BUILTIN_RULES.clone();
    if let Some(p) = custom {
        let extra = load_custom_rules(p)?;
        all.extend(extra);
    }
    Ok(all)
}

fn watch_file(path: &PathBuf, rules: &[CompiledRule], min_sev: Severity) -> Result<()> {
    print_banner();
    println!(
        "\n{} Watching {} (Ctrl+C to stop)...",
        "[*]".bright_cyan().bold(),
        path.display().to_string().bright_white().bold()
    );
    let file = File::open(path).with_context(|| format!("Failed to open {}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut pos = reader.seek(SeekFrom::End(0))?;
    let mut line_no = 0usize;
    let display = path.display().to_string();

    loop {
        let meta = fs::metadata(path)?;
        if meta.len() < pos {
            // File truncated/rotated
            let f = File::open(path)?;
            reader = BufReader::new(f);
            pos = 0;
            println!("{} Log file rotated/truncated, resetting cursor.", "[!]".yellow().bold());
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
                    Severity::Critical => "CRITICAL".red().bold(),
                    Severity::High => "HIGH".bright_red().bold(),
                    Severity::Medium => "MEDIUM".yellow().bold(),
                    Severity::Low => "LOW".cyan(),
                    Severity::Info => "INFO".normal(),
                };
                let mitre = h
                    .mitre
                    .as_deref()
                    .map(|m| format!(" [{m}]"))
                    .unwrap_or_default();
                println!("[{:8}] {}{} {}", sev, h.rule_id.bright_white().bold(), mitre.bright_blue(), h.snippet);
            }
        } else {
            thread::sleep(Duration::from_millis(250));
        }
    }
}

fn print_quick_examples() {
    println!("\n{}", "Quick Examples:".bright_cyan().bold());
    println!("  {}  {}", "loghound ~/Downloads/nginx.error.log".bright_white(), "# zero-flag instant scan".dimmed());
    println!("  {}  {}", "loghound scan /var/log/nginx --html report.html".bright_white(), "# SOC HTML dashboard".dimmed());
    println!("  {}  {}", "loghound watch /var/log/auth.log".bright_white(), "# real-time monitoring".dimmed());
    println!("  {}  {}", "loghound ioc /var/log/nginx --json".bright_white(), "# extract IPs, URLs & hashes".dimmed());
    println!();
}

fn main() -> Result<()> {
    // Allow zero-flag usage: `loghound <path>` -> treated as `loghound scan <path>`
    let mut raw_args: Vec<String> = std::env::args().collect();
    if raw_args.len() >= 2 {
        let first = raw_args[1].as_str();
        let known = ["scan", "watch", "hunt", "ioc", "timeline", "rules", "init-rules", "help", "-h", "--help", "-V", "--version", "--no-color"];
        if !known.contains(&first) && !first.starts_with('-') && PathBuf::from(first).exists() {
            raw_args.insert(1, "scan".to_string());
        }
    }

    let cli = Cli::parse_from(raw_args);
    if cli.no_color {
        colored::control::set_override(false);
    }

    let command = match cli.command {
        Some(cmd) => cmd,
        None => {
            use clap::CommandFactory;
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
            exclude,
            rules,
            limit,
            max_findings,
            top,
            output,
            md,
            html,
            json,
        } => {
            let compiled_rules = collect_rules(rules.as_ref())?;
            let exclude_re = match exclude {
                Some(ref p) => Some(Regex::new(p).context("Invalid exclude regex")?),
                None => None,
            };
            let opts = ScanOptions {
                min_severity: severity.into(),
                custom_regex: None,
                exclude_regex: exclude_re.as_ref(),
                ip_filter: ip.as_deref(),
                category_filter: category.as_deref(),
                max_findings,
                top_n: top,
            };
            let report = analyze_paths(&path, &compiled_rules, &opts)?;
            if let Some(out_path) = output {
                fs::write(&out_path, serde_json::to_string_pretty(&report)?)
                    .with_context(|| format!("Failed to write report to {}", out_path.display()))?;
                println!("[+] JSON report saved to {}", out_path.display());
            }
            if let Some(md_path) = md {
                fs::write(&md_path, render_markdown(&report))
                    .with_context(|| format!("Failed to write markdown to {}", md_path.display()))?;
                println!("[+] Markdown report saved to {}", md_path.display());
            }
            if let Some(html_path) = html {
                fs::write(&html_path, render_html(&report))
                    .with_context(|| format!("Failed to write HTML report to {}", html_path.display()))?;
                println!("[+] HTML dashboard saved to {}", html_path.display());
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }
            print_banner();
            print_summary(&report);
            print_findings(&report, limit);
        }
        Commands::Watch {
            path,
            severity,
            rules,
        } => {
            let compiled_rules = collect_rules(rules.as_ref())?;
            watch_file(&path, &compiled_rules, severity.into())?;
        }
        Commands::Hunt {
            path,
            pattern,
            ignore_case,
            ip,
            limit,
        } => {
            let pat = if ignore_case {
                format!("(?i){pattern}")
            } else {
                pattern
            };
            let re = Regex::new(&pat).context("Invalid regex pattern")?;
            let opts = ScanOptions {
                min_severity: Severity::Critical,
                custom_regex: Some(&re),
                ip_filter: ip.as_deref(),
                max_findings: 5000,
                top_n: 10,
                ..Default::default()
            };
            let report = analyze_paths(&path, &BUILTIN_RULES, &opts)?;
            print_banner();
            print_custom_matches(&report, limit);
        }
        Commands::Ioc { path, json, output } => {
            let bundle = extract_iocs(&path)?;
            if let Some(out_path) = output {
                fs::write(&out_path, serde_json::to_string_pretty(&bundle)?)?;
                println!("[+] IoCs saved to {}", out_path.display());
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&bundle)?);
                return Ok(());
            }
            print_banner();
            print_iocs(&bundle);
        }
        Commands::Timeline { path, ip } => {
            let opts = ScanOptions {
                min_severity: Severity::Info,
                ip_filter: ip.as_deref(),
                max_findings: 100,
                top_n: 10,
                ..Default::default()
            };
            let report = analyze_paths(&path, &BUILTIN_RULES, &opts)?;
            print_banner();
            print_timeline(&report);
        }
        Commands::Rules { rules } => {
            let all = collect_rules(rules.as_ref())?;
            print_banner();
            println!("\nDetection Rules ({}):\n", all.len());
            for r in &all {
                println!(
                    "  [{:8}] {:24} {:9} ({:7}) - {}",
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
                .with_context(|| format!("Failed to write {}", output.display()))?;
            println!("[+] Sample YAML rules written to {}", output.display());
        }
    }

    Ok(())
}
