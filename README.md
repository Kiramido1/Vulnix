<div align="center">

```text
  ▄▄██████████▄▄
 ███▀▀▀▀▀▀▀▀▀▀███   ██╗   ██╗██╗   ██╗██╗     ███╗   ██╗██╗██╗  ██╗
 ██  ╲      ╱  ██   ██║   ██║██║   ██║██║     ████╗  ██║██║╚██╗██╔╝
 ██━━━╲━━━━╱━━━██   ██║   ██║██║   ██║██║     ██╔██╗ ██║██║ ╚███╔╝
 ██    ╲  ╱    ██   ╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║██║ ██╔██╗
  ██    ╲╱    ██     ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║██║██╔╝ ██╗
   ▀██▄    ▄██▀       ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝╚═╝╚═╝  ╚═╝
     ▀▀████▀▀
```

**Local-first security scanner for web applications**

Code · dependencies · secrets · infrastructure · server configuration · live sites

Linux · macOS · Windows (PowerShell) — Python 3.11+ — MIT

</div>

---

Vulnix scans a project folder or a running site and tells you what is wrong, where, how sure it is, and
how to fix it. Every detection engine is written in this repository: it does not wrap or run Trivy, ZAP,
Nuclei, Semgrep, Gitleaks or any other scanner. Online services are used only as vulnerability
*intelligence* (which package versions are affected by which CVE), and the scan itself runs on your machine.

> Use Vulnix only on systems you own or are explicitly authorized to test.

## See it run

```console
$ cd ~/projects/shop
$ vulnix scan all
vulnix all → /home/you/projects/shop  (profile: standard)
  ok      discovery      0 finding(s) in 0.0s
  ok      dependencies   1 finding(s) in 0.0s
  ok      code           10 finding(s) in 0.0s
  ok      infra          32 finding(s) in 0.0s
  ok      server-config  8 finding(s) in 0.0s
  ok      secrets        3 finding(s) in 0.0s
                                     Findings (scan #1)
┏━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ ID        ┃ Sev    ┃ Risk  ┃ Status    ┃ Title                      ┃ Target                     ┃
┡━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ SEC-00001 │ HIGH   │ 49 P3 │ Confirmed │ Service 'web': mounts the  │ infra/docker-compose.yml:7 │
│           │        │       │           │ container runtime socket   │                            │
│ SEC-00004 │ HIGH   │ 49 P3 │ Confirmed │ aws_db_instance.main:      │ infra/terraform/main.tf:14 │
│           │        │       │           │ database is publicly       │                            │
│           │        │       │           │ accessible                 │                            │
│ SEC-00006 │ HIGH   │ 49 P3 │ Confirmed │ Off-by-slash alias allows  │ infra/nginx/nginx.conf:13  │
│           │        │       │           │ path traversal out of the  │                            │
│           │        │       │           │ aliased directory          │                            │
│ SEC-00010 │ HIGH   │ 40 P3 │ Potential │ SQL statement built from   │ backend/app.py:18          │
│           │        │       │           │ dynamic data               │                            │
│ SEC-00011 │ HIGH   │ 40 P3 │ Potential │ Database or broker URL     │ backend/.env:1             │
│           │        │       │           │ with embedded password     │                            │
│ ...       │        │       │           │ (48 more rows)             │                            │
└───────────┴────────┴───────┴───────────┴────────────────────────────┴────────────────────────────┘

53 finding(s)  CRITICAL: 0  HIGH: 17  MEDIUM: 15  LOW: 15  INFO: 6
modules: 6 ok, 0 failed, 0 skipped  ·  technologies: 14  ·  dependencies: 15

$ vulnix report
report written to vulnix-reports/scan-1.html
```

That is the real output for the sample project in `tests/fixtures/vulnerable_app` (run offline, table
shortened here). Full sample reports in all four formats are in [`reports/examples/`](reports/examples).

## What it checks

| Module | Command | What it looks for |
|---|---|---|
| Dependencies | `vulnix scan dependencies` | Known-vulnerable packages in npm, PyPI, Maven, Go, Composer, RubyGems, NuGet and Cargo manifests and lockfiles, matched against advisory version ranges |
| Source code | `vulnix scan code` | Injection, unsafe deserialization, path traversal, weak crypto, missing authorization and more in Python (data-flow analysis), JavaScript, TypeScript, PHP, Java and Go |
| Secrets | `vulnix scan secrets` | Hard-coded credentials and keys in files and Git history, including default secrets still in use. Values are never printed |
| Infrastructure | `vulnix scan infra` | Dockerfile, Docker Compose, Kubernetes, Terraform and `.env` misconfigurations |
| Server config | `vulnix scan server --config <dir>` | NGINX and Apache configuration weaknesses |
| Live site | `vulnix scan live <url>` | Security headers, cookies, CORS, TLS, web-server behaviour, exposed files, technology fingerprint |
| Host | `vulnix scan server --ssh user@host` | Read-only audit of a Linux server: SSH, Docker daemon, file permissions, updates |

Each finding comes with its evidence (file and line, or the HTTP exchange), severity and confidence,
CWE / OWASP / CAPEC / ATT&CK mapping, CVSS, EPSS, known-exploited status, a transparent risk score with
its reasons, and a concrete fix.

Vulnerability intelligence comes from seven sources: NVD, OSV, GitHub Advisories, CISA KEV, EPSS,
Exploit-DB and CVE.org. It is cached locally, so scans also work offline.

## Install

Vulnix needs Python 3.11 or newer. The simplest way is [uv](https://docs.astral.sh/uv/), which also
fetches a suitable Python if you do not have one.

**Linux and macOS**

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
git clone https://github.com/Kiramido1/Vulnix.git
uv tool install ./Vulnix
```

**Windows (PowerShell)**

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
git clone https://github.com/Kiramido1/Vulnix.git
uv tool install .\Vulnix
```

Open a new terminal afterwards so `vulnix` is on your `PATH`. If you prefer pip:
`pip install ./Vulnix` (or `pipx install ./Vulnix`).

Then, on any system:

```console
$ vulnix doctor          # check the installation
$ vulnix intel update    # download vulnerability intelligence (recommended before the first scan)
```

### Updating

```console
$ vulnix update --check  # is there a newer version?
$ vulnix update          # get it
```

`vulnix update` works out how Vulnix was installed and updates it the same way. Installed from a clone
(`uv tool install ./Vulnix`): the clone is fast-forwarded with `git pull --ff-only` and the tool is
reinstalled from it. Installed straight from Git: it is reinstalled from the repository. It needs `git`
and the installer you used (`uv`, `pipx` or `pip`); your scans, reports and settings are not touched.

## Quick start

```console
$ cd path/to/your/project
$ vulnix init            # once per project: writes vulnix.yaml and ignores vulnix-reports/ in Git
$ vulnix scan all        # everything Vulnix finds in this folder
$ vulnix report          # HTML report of the latest scan
```

Scanning a running site (only one you are allowed to test):

```console
$ vulnix scan live https://your-site.example
$ vulnix scan live http://localhost:3000 --allow-private
```

## Commands

| Command | What it does |
|---|---|
| `vulnix` | Welcome screen, then an interactive shell |
| `vulnix scan all [path]` | Full scan of a project folder (default: the current folder) |
| `vulnix scan dependencies` · `code` · `secrets` · `infra` · `frontend` · `backend` | One module only |
| `vulnix scan live <url>` | Headers, cookies, CORS, TLS, web server, exposed files |
| `vulnix scan server --config <dir>` | NGINX / Apache configuration files |
| `vulnix scan server --ssh user@host --i-am-authorized` | Read-only audit of a Linux server |
| `vulnix report [--format html\|json\|markdown\|sarif] [-o file]` | Render the latest scan (or `--run N`, `--list`) |
| `vulnix intel update` · `status` · `cve <id>` · `search <text>` | Manage and query the intelligence cache |
| `vulnix analyze` | Describe the project and show the scan plan without scanning |
| `vulnix scan all --ai` | AI-directed scan (see below) |
| `vulnix ask "<question>"` | Ask about the stored results of this project |
| `vulnix mode [ai\|classic]` · `vulnix key set\|status\|remove` | Switch mode, manage the Groq key |
| `vulnix init` · `vulnix doctor` · `vulnix status` | Project setup, installation check, workflow state |
| `vulnix update [--check]` | Update Vulnix to the latest version of the repository |

Useful scan options: `--fail-on never|LOW|MEDIUM|HIGH|CRITICAL`, `--severity`, `--exclude "docs/*"`,
`--no-network`, `--format`, `-o`, `--include-ignored`, `--include-tests`, `-q`, `-v`. Every command has `--help`.

Findings in tests, fixtures, examples and documentation are not listed by default, because that code does
not run in production; the scan says how many were left out, and `--include-tests` lists them. Secrets in a
provider's own format (cloud keys, platform tokens) are always listed, wherever they are.

**Exit codes** — `0` nothing at or above `--fail-on` (default `HIGH`) · `1` findings at or above it ·
`2` usage or configuration error · `3` the scan failed · `4` target out of scope or authorization missing.

### Interactive shell

Type `vulnix` with no arguments. Commands work without the `vulnix` prefix, the arrow keys recall
earlier commands, and anything that is not a command is treated as a question about your results.

```console
$ vulnix
vulnix ❯ scan
vulnix ❯ which finding should I fix first?
vulnix ❯ save                 # keep the last output as a Markdown file
vulnix ❯ exit
```

## AI mode (optional)

Vulnix works fully without AI. With a [Groq](https://console.groq.com/keys) API key it can also plan the
scan per component, review the results for gaps and attack chains, and answer questions in your language.

```console
$ vulnix key set              # stored for your user only; asked once
$ vulnix mode ai              # or add --ai to a single scan
$ vulnix scan all
$ vulnix ask "what is the most dangerous issue and how do I fix it?"
```

The model only proposes. Trusted code checks every proposal against a fixed list of capabilities and the
authorized scope, and the deterministic scanners stay the only source of findings: the model cannot create
a finding, change a severity or run a command. It receives file names, package names and finding
summaries, never file contents or secret values. `--no-network` keeps the AI off.

On Groq's free plan a full AI scan takes under a minute to a few minutes because Vulnix waits for the
per-minute token limit instead of failing, and the daily allowance covers roughly 20 AI scans. Details:
[`docs/GROQ_CONFIGURATION.md`](docs/GROQ_CONFIGURATION.md).

## In CI

```yaml
- run: uv tool install ./Vulnix
- run: vulnix --profile ci scan all --fail-on HIGH --format sarif -o vulnix.sarif -q
```

The SARIF file can be uploaded to GitHub code scanning. The job fails (exit code `1`) when a finding at
or above `--fail-on` exists.

## Configuration and data

`vulnix init` writes a commented `vulnix.yaml`; a complete example is in
[`config/vulnix.example.yaml`](config/vulnix.example.yaml). `--config` and `--profile` go before the
command.

| | Linux / macOS | Windows |
|---|---|---|
| Data directory (database, intelligence cache, key) | `~/.local/share/vulnix` | `%LOCALAPPDATA%\vulnix` |
| Reports | `vulnix-reports/` inside the scanned project | same |
| Environment variable | `export GROQ_API_KEY=...` | `$env:GROQ_API_KEY = "..."` |

`VULNIX_HOME` moves the data directory. `NVD_API_KEY` and `GITHUB_TOKEN` are optional and only raise
rate limits for intelligence updates.

### Windows notes

- Use Windows Terminal or PowerShell 7 for the best rendering of tables and the welcome screen.
- `vulnix scan server --local` audits a Linux host and is not available on Windows; `--ssh` works from Windows.
- File-permission checks on project files apply to POSIX file systems only.
- In the interactive shell, the arrow keys recall commands from the current session; Tab completion
  and history across sessions need GNU readline, which Windows does not ship.

## How it stays safe

- **Scope.** Live checks go only to the host you named (plus `--allow-host`), use safe HTTP methods, and
  refuse private addresses unless you pass `--allow-private`.
- **No exploitation.** Vulnix reports evidence; it never attempts to exploit a finding.
- **Secrets.** A detected secret is reported by location and type. Its value, length, prefix or hash
  never appears in reports, logs or AI requests.
- **Your project is not modified.** The only files written are reports in `vulnix-reports/` and, with
  `vulnix init`, a `vulnix.yaml`.

More in [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) and [`SECURITY.md`](SECURITY.md).

## Documentation

| Topic | Document |
|---|---|
| Day-to-day usage | [`docs/USAGE.md`](docs/USAGE.md) |
| Architecture | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| What is and is not detected | [`docs/DETECTION_COVERAGE.md`](docs/DETECTION_COVERAGE.md) · [`docs/KNOWN_LIMITATIONS.md`](docs/KNOWN_LIMITATIONS.md) |
| Intelligence sources | [`docs/INTELLIGENCE_INTEGRATIONS.md`](docs/INTELLIGENCE_INTEGRATIONS.md) |
| Attack mapping and risk score | [`docs/ATTACK_MAPPING.md`](docs/ATTACK_MAPPING.md) · [`docs/RISK_SCORING.md`](docs/RISK_SCORING.md) |
| AI brain | [`docs/CENTRAL_AI_ARCHITECTURE.md`](docs/CENTRAL_AI_ARCHITECTURE.md) · [`docs/AI_SECURITY_BOUNDARIES.md`](docs/AI_SECURITY_BOUNDARIES.md) · [`docs/GROQ_CONFIGURATION.md`](docs/GROQ_CONFIGURATION.md) |
| Testing and audit | [`docs/TESTING_STRATEGY.md`](docs/TESTING_STRATEGY.md) · [`reports/audit/FINAL_AUDIT_REPORT.md`](reports/audit/FINAL_AUDIT_REPORT.md) |

## Development

```bash
uv sync                       # virtual environment with development dependencies
uv run pytest                 # offline test suite
uv run ruff check .           # lint
uv run python scripts/measure_detection.py     # precision and recall on the detection corpus
```

See [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Limitations

Vulnix is beta software. Static analysis is deliberately shallow outside Python, a declared version
range is not proof of what is deployed, and a clean report is not proof of security. Read
[`docs/KNOWN_LIMITATIONS.md`](docs/KNOWN_LIMITATIONS.md) before relying on a result.

## License

[MIT](LICENSE)
