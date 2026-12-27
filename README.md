# LogHound

```text
  _                 _   _                       _ 
 | |   ___  __ _   | | | | ___  _   _ _ __   __| |
 | |  / _ \/ _` |  | |_| |/ _ \| | | | '_ \ / _` |
 | |_| (_) | (_| | |  _  | (_) | |_| | | | | (_| |
 |____\___/ \__, | |_| |_|\___/ \__,_|_| |_|\__,_|
            |___/                                 
  v0.5.0 • Analisador Forense de Logs para Blue Team • Feito em Rust
```

![Rust](https://img.shields.io/badge/Feito%20em-Rust-orange?style=flat-square&logo=rust)
![Licença](https://img.shields.io/badge/Licen%C3%A7a-MIT-blue?style=flat-square)
![Foco](https://img.shields.io/badge/Foco-Blue%20Team%20%2F%20SOC%20%2F%20DFIR-0ea5e9?style=flat-square)

**LogHound** é um analisador forense de logs, motor **Sigma / MITRE ATT&CK**, correlator e integrador **SIEM** feito em **Rust**, 100% em **português (pt-BR)**, projetado para analistas de **Blue Team**, **SOC** e **Resposta a Incidentes (DFIR)**.

---

## Recursos

- **Paralelismo nativo (`rayon`):** varredura multi-core de pastas grandes com `.log` e `.gz`.
- **Parsers Nativos:**
  - **Web:** Nginx/Apache Access, Nginx Error
  - **Containers:** **Docker JSON logs** (desempacota `log` interno automaticamente)
  - **Firewalls:** **UFW / iptables / netfilter**, **Fortinet FortiGate**, **pfSense / OPNsense (`filterlog`)** e **Palo Alto Networks (`TRAFFIC`/`THREAT`)**
  - **Sistema / Genérico:** Syslog / Linux `auth.log`, JSON/JSONL e texto puro
- **Suporte a Sigma Rules (`--sigma`):** carrega arquivos `.yml`/`.yaml` ou pastas recursivas, extraindo automaticamente severidade e tags `attack.tXXXX` (MITRE ATT&CK).
- **Integração MITRE ATT&CK (`mitre`):** agrupa achados por tática e técnica e exporta **Layer JSON do ATT&CK Navigator** (`--navigator layer.json`).
- **Integração com SIEM:**
  - **Wazuh (`--wazuh alerts.ndjson`):** NDJSON compatível com `<localfile><log_format>json</log_format>` no `ossec.conf`.
  - **Elastic / Kibana (`--ecs alerts-ecs.ndjson`):** Elastic Common Schema (ECS) NDJSON.
  - **Syslog UDP (`--siem-syslog host:514`):** compatível com **Wazuh**, **Graylog**, **QRadar**, **Splunk** e **ELK**.
- **Motor de Correlação Blue Team:** `CORR_BRUTE_SUCCESS` (**CRÍTICA**), `CORR_MULTI_VECTOR` (**ALTA**) e `CORR_CROSS_FILE` (**MÉDIA**).
- **Pipe via `stdin` (`-`)**, **Allowlist de IPs (`--allowlist`)**, **Janela de tempo (`--since`/`--until`)**, **Monitoramento ao vivo (`watch`)**, **Extrator de IoCs (`ioc`)** e **Autocompletar (`completions`)**.
- **Relatórios prontos:** terminal colorido, **dashboard HTML dark-mode** (`--html`), **Markdown** (`--md`) e **JSON** (`-o` / `--json`).

---

## Instalação

```bash
git clone https://github.com/devdahmer99/LogHound.git
cd LogHound
cargo build --release
mkdir -p ~/.local/bin
ln -sf "$(pwd)/target/release/loghound" ~/.local/bin/loghound
```

---

## Exemplos Rápidos

```bash
# Abrir o banner e exemplos rápidos
loghound

# Scan instantâneo sem subcomando (arquivo, pasta ou '-')
loghound /var/log/nginx/access.log
journalctl -u ufw | loghound -

# Usar Sigma Rules (arquivo ou pasta recursiva)
loghound scan /var/log --sigma examples/sigma-example.yml

# Gerar mapa MITRE ATT&CK + Layer do ATT&CK Navigator
loghound mitre /var/log --navigator mitre-layer.json

# Integrar com Wazuh SIEM (NDJSON) ou Elastic (ECS)
loghound scan /var/log --wazuh wazuh-alerts.ndjson --ecs ecs-alerts.ndjson

# Enviar alertas via Syslog UDP (Wazuh, Graylog, Splunk, QRadar)
loghound scan /var/log --siem-syslog 127.0.0.1:514

# Dashboard HTML dark-mode + janela de tempo + allowlist
loghound scan /var/log --since "2026-12-26 10:00:00" --until "2026-12-26 18:00:00" --allowlist ips.txt --html relatorio.html

# Monitorar em tempo real com Sigma Rules
loghound watch /var/log/auth.log --sigma ./regras-sigma

# Extrair IoCs únicos (IPv4, URLs, e-mails, MD5/SHA-1/SHA-256)
loghound ioc /var/log/nginx --json
```

---

## Integração rápida com Wazuh (`ossec.conf`)

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/loghound/wazuh-alerts.ndjson</location>
</localfile>
```

---

## Aviso Legal

O **LogHound** destina-se exclusivamente a **segurança defensiva**, **análise de logs**, **resposta a incidentes** e **ambientes autorizados**.

## Licença

MIT — consulte o arquivo [LICENSE](LICENSE).
