use std::path::Path;

use crate::parser::{parse_line, LogFormat};
use crate::rules::{evaluate_entry, Severity, BUILTIN_RULES};
use crate::siem::mitre_tactic;
use crate::sigma::load_sigma_path;

#[test]
fn parses_nginx_access_log() {
    let line = r#"198.51.100.10 - - [26/Dec/2026:10:00:01 +0000] "GET /admin HTTP/1.1" 404 162 "-" "nikto/2.5""#;
    let e = parse_line("access.log", 1, line);
    assert_eq!(e.format, LogFormat::NginxAccess);
    assert_eq!(e.ip.as_deref(), Some("198.51.100.10"));
    assert_eq!(e.status, Some(404));
    assert_eq!(e.path.as_deref(), Some("/admin"));
    assert_eq!(e.user_agent.as_deref(), Some("nikto/2.5"));
}

#[test]
fn parses_nginx_error_log() {
    let line = r#"2025/02/15 13:09:53 [error] 15694#15694: *275 connect() failed (111: Connection refused) while connecting to upstream, client: 10.0.0.9, server: , request: "GET /api HTTP/1.1""#;
    let e = parse_line("error.log", 2, line);
    assert_eq!(e.format, LogFormat::NginxError);
    assert_eq!(e.ip.as_deref(), Some("10.0.0.9"));
    assert_eq!(e.path.as_deref(), Some("/api"));
}

#[test]
fn parses_docker_json_and_unwraps_inner_log() {
    let line = r#"{"log":"198.51.100.42 - - [26/Dec/2026:21:00:05 +0000] \"GET /../../etc/passwd HTTP/1.1\" 403 120\n","stream":"stdout","time":"2026-12-26T21:00:05Z"}"#;
    let e = parse_line("container.log", 3, line);
    assert_eq!(e.format, LogFormat::DockerJson);
    assert_eq!(e.ip.as_deref(), Some("198.51.100.42"));
    assert_eq!(e.status, Some(403));
    let hits = evaluate_entry(&e, &BUILTIN_RULES, Severity::High, None);
    assert!(hits.iter().any(|h| h.rule_id == "WEB_PATH_TRAVERSAL"));
}

#[test]
fn parses_ufw_fortigate_pfsense_paloalto() {
    let ufw = "Dec 26 21:00:01 fw kernel: [UFW BLOCK] IN=eth0 SRC=198.51.100.42 DST=10.0.0.5 PROTO=TCP SPT=51234 DPT=22";
    let e_ufw = parse_line("ufw.log", 1, ufw);
    assert_eq!(e_ufw.format, LogFormat::UfwIptables);
    assert_eq!(e_ufw.ip.as_deref(), Some("198.51.100.42"));
    assert_eq!(e_ufw.path.as_deref(), Some("port/22"));

    let fg = r#"date=2026-12-26 time=21:00:02 devname="FG-EDGE" level="warning" srcip=198.51.100.42 dstport=3389 action="deny""#;
    let e_fg = parse_line("fg.log", 1, fg);
    assert_eq!(e_fg.format, LogFormat::FortiGate);
    assert_eq!(e_fg.ip.as_deref(), Some("198.51.100.42"));
    assert_eq!(e_fg.path.as_deref(), Some("port/3389"));

    let pf = "Dec 26 21:00:03 pf filterlog: 10,,,1000,igb0,match,block,in,4,0x0,,64,1,0,none,6,tcp,60,198.51.100.42,10.0.0.5,44444,445,0,S";
    let e_pf = parse_line("pf.log", 1, pf);
    assert_eq!(e_pf.format, LogFormat::PfSense);
    assert_eq!(e_pf.ip.as_deref(), Some("198.51.100.42"));

    let pa = "1,2026/12/26 21:00:06,000001,THREAT,vulnerability,2049,2026/12/26 21:00:06,203.0.113.99,10.0.0.5,0,0,0,0,rule1,vsys1,untrust,trust,eth1,eth2,log,2026/12/26 21:00:06,1,1,51234,443";
    let e_pa = parse_line("pa.log", 1, pa);
    assert_eq!(e_pa.format, LogFormat::PaloAlto);
    assert_eq!(e_pa.ip.as_deref(), Some("203.0.113.99"));
}

#[test]
fn loads_example_sigma_rule() {
    let rules = load_sigma_path(Path::new("examples/sigma-example.yml")).unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].mitre.as_deref(), Some("T1530"));
    assert_eq!(rules[0].severity, Severity::High);
}

#[test]
fn maps_mitre_tactics_in_ptbr() {
    assert_eq!(mitre_tactic("T1190"), "Acesso Inicial");
    assert_eq!(mitre_tactic("T1046"), "Descoberta");
    assert_eq!(mitre_tactic("T1530"), "Coleta");
    assert_eq!(mitre_tactic("T1595.002"), "Reconhecimento");
}

#[test]
fn secret_rule_avoids_ssh_failed_password_fp() {
    let line = "Dec 26 10:00:04 web-01 sshd[1234]: Failed password for invalid user admin from 198.51.100.77 port 54321 ssh2";
    let e = parse_line("auth.log", 1, line);
    let hits = evaluate_entry(&e, &BUILTIN_RULES, Severity::Low, None);
    assert!(hits.iter().any(|h| h.rule_id == "AUTH_BRUTE_FORCE"));
    assert!(!hits.iter().any(|h| h.rule_id == "SECRET_LEAK_CANDIDATE"));
}
