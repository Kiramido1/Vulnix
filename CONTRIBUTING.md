# Contributing

## Set up

```bash
git clone https://github.com/Kiramido1/Vulnix.git && cd Vulnix
uv sync                      # creates .venv with the runtime and development dependencies
uv run vulnix doctor
```

## Before you open a pull request

```bash
uv run ruff check .          # lint (must be clean)
uv run pytest                # offline test suite (must pass)
```

Live tests are opt-in because they call real services:

```bash
VULNIX_LIVE=1 uv run pytest -m live                                  # the seven intelligence sources
VULNIX_LIVE=1 GROQ_API_KEY=... uv run pytest -m live tests/integration/test_ai_groq_live.py
```

## Ground rules

1. **No external scanners.** Every detection engine lives in this repository. Do not wrap or
   execute Trivy, ZAP, Nuclei, Semgrep, Grype, Gitleaks, Nikto, Lynis or similar tools;
   `tests/regression/test_no_external_scanners.py` enforces it. Intelligence APIs are fine.
2. **Secrets never leave the scanner.** No value, prefix, suffix, length or hash of a detected
   secret may reach a report, a log or the AI provider.
3. **A finding needs evidence.** File and line, or the HTTP exchange. No evidence, no finding.
4. **Every detector ships with tests**: a vulnerable case, a safe look-alike, and a fixture under
   `tests/fixtures/`. A bug fix starts with a test that fails without the fix.
5. **Portable code.** Open text files with `encoding="utf-8"`, build relative paths with
   `ScanContext.rel()` (always forward slashes), and guard anything that exists on one operating
   system only.

## Layout

| Path | Contents |
|---|---|
| `src/vulnix/core` | settings, scanner contract, orchestrator, scope-enforcing HTTP client |
| `src/vulnix/scanners` | one package per scan module |
| `src/vulnix/intelligence` | the seven sources, local store, version matching, correlation |
| `src/vulnix/attack`, `src/vulnix/risk` | attack mapping and risk scoring |
| `src/vulnix/ai` | optional Groq brain: planning, review, workflow state |
| `src/vulnix/reporting` | HTML, JSON, Markdown and SARIF reports |
| `src/vulnix/cli` | commands, welcome screen, interactive shell |
| `tests` | unit, integration and regression tests, fixtures, detection corpus |
| `docs` | architecture and reference documentation |
