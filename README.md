# LogHound

```text
  _                 _   _                       _ 
 | |   ___  __ _   | | | | ___  _   _ _ __   __| |
 | |  / _ \/ _` |  | |_| |/ _ \| | | | '_ \ / _` |
 | |_| (_) | (_| | |  _  | (_) | |_| | | | | (_| |
 |____\___/ \__, | |_| |_|\___/ \__,_|_| |_|\__,_|
            |___/                                 
  v0.4.0 • Analisador Forense de Logs para Blue Team • Feito em Rust
```

![Rust](https://img.shields.io/badge/Feito%20em-Rust-orange?style=flat-square&logo=rust)
![Licença](https://img.shields.io/badge/Licen%C3%A7a-MIT-blue?style=flat-square)
![Foco](https://img.shields.io/badge/Foco-Blue%20Team%20%2F%20DFIR-0ea5e9?style=flat-square)

**LogHound** é um analisador forense de logs, motor de correlação e caçador de IoCs feito em **Rust**, 100% em **português (pt-BR)**, projetado para analistas de **Blue Team**, **SOC** e **Resposta a Incidentes (DFIR)**.

Analise logs em texto puro ou comprimidos (`.gz`) em paralelo com todos os núcleos da CPU — com tags **MITRE ATT&CK**, correlação entre múltiplos arquivos, monitoramento em tempo real, leitura via pipe (`stdin`) e relatórios executivos em **HTML / Markdown / JSON**.

---

## Recursos

- **Paralelismo nativo (`rayon`):** varredura multi-core de pastas grandes com `.log` e `.gz`.
- **Múltiplos formatos automáticos:** Nginx/Apache Access, Nginx Error, Syslog / Linux `auth.log`, JSON/JSONL e logs genéricos.
- **Leitura direta via pipe (`stdin`):** encadeie com `journalctl`, `docker logs`, `cat` ou `zcat` usando `-`.
- **Allowlist de IPs (`--allowlist`):** ignore IPs confiáveis (monitoramento, escritório, CDN) para eliminar ruído.
- **Janela de tempo (`--since` / `--until`):** recorte exatamente o período do incidente.
- **Motor de Correlação Blue Team:**
  - `CORR_BRUTE_SUCCESS` (**CRÍTICA**) — falhas de autenticação/401 seguidas de HTTP 200 ou login aceito do mesmo IP.
  - `CORR_MULTI_VECTOR` (**ALTA**) — IP que acionou 3+ regras distintas.
  - `CORR_CROSS_FILE` (**MÉDIA**) — mesmo IP suspeito presente em múltiplos arquivos de log.
- **Tags MITRE ATT&CK** em todas as regras embutidas.
- **Regras customizadas em YAML** (`--rules minhas-regras.yaml` ou `loghound init-rules`).
- **Monitoramento ao vivo (`watch`):** estilo `tail -f` com suporte a rotação/truncamento.
- **Extrator de IoCs (`ioc`):** IPv4, URLs, e-mails, MD5, SHA-1 e SHA-256 únicos.
- **Autocompletar (`completions`):** suporte para `bash`, `zsh`, `fish`, `powershell` e `elvish`.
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

Certifique-se de que `~/.local/bin` esteja no seu `$PATH`.

---

## Exemplos Rápidos

```bash
# Abrir o banner e exemplos rápidos
loghound

# Scan instantâneo sem subcomando
loghound /var/log/nginx/access.log

# Ler direto de um pipe (stdin)
docker logs meu_app 2>&1 | loghound -

# Dashboard executivo HTML dark-mode
loghound scan /var/log/nginx --html relatorio.html

# Filtrar por severidade, janela de tempo e allowlist
loghound scan /var/log --severity high --since "2026-12-26 10:00:00" --until "2026-12-26 18:00:00" --allowlist ips-confiaveis.txt

# Focar em um único IP e exportar Markdown + JSON
loghound scan /var/log --ip 198.51.100.77 --md incidente.md -o incidente.json

# Monitorar um arquivo em tempo real
loghound watch /var/log/auth.log

# Caçar padrão regex customizado (case-insensitive)
loghound hunt /var/log/nginx -p "wp-includes|xmlrpc|\.env" -i

# Extrair IoCs únicos (IPs, URLs, e-mails e hashes)
loghound ioc /var/log/nginx --json

# Histograma de atividade por hora
loghound timeline /var/log/nginx/access.log

# Gerar autocompletar para Zsh / Bash
loghound completions zsh > ~/.zfunc/_loghound
loghound completions bash > /etc/bash_completion.d/loghound
```

---

## Aviso Legal

O **LogHound** destina-se exclusivamente a **segurança defensiva**, **análise de logs**, **resposta a incidentes** e **ambientes autorizados**.

## Licença

MIT — consulte o arquivo [LICENSE](LICENSE).
