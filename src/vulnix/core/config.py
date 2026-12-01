"""Configuration: defaults < YAML file < scan profile < CLI overrides."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from vulnix.core.errors import ConfigError

DEFAULT_EXCLUDES = [
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", ".nuxt",
    "vendor", "target", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "coverage", ".idea", ".vscode",
    "site-packages", "test-results", "playwright-report", "dist-*", ".hmind",
    # third-party code copied into the tree: not this project's code to fix
    "bower_components", "jspm_packages", "third_party", "wwwroot/lib", "*/wwwroot/lib",
]


class HttpSettings(BaseModel):
    timeout: float = 10.0
    max_redirects: int = 5
    max_response_bytes: int = 2_000_000
    rate_limit_per_sec: float = 10.0  # per-host request budget for live scans
    user_agent: str = "vulnix/0.1 (authorized security assessment)"
    verify_tls: bool = True


class ScopeSettings(BaseModel):
    allowed_hosts: list[str] = Field(default_factory=list)  # exact hosts or "*.example.com"
    allow_private: bool = False  # loopback / RFC1918 / link-local targets
    allow_active: bool = False  # potentially disruptive checks (opt-in)


class IntelSettings(BaseModel):
    nvd_api_key_env: str = "NVD_API_KEY"  # the key itself is never stored in config
    github_token_env: str = "GITHUB_TOKEN"
    cache_ttl_hours: int = 24
    online_lookup: bool = True  # query OSV for unknown packages during a scan


class AISettings(BaseModel):
    """Central AI brain (Groq). Off unless enabled here or requested with --ai / an AI command."""

    enabled: bool = False
    provider: str = "groq"
    model: str = "openai/gpt-oss-120b"
    fallback_model: str = "openai/gpt-oss-20b"
    api_key_env: str = "GROQ_API_KEY"  # the key itself is never stored in configuration
    reasoning_effort: str = "auto"  # auto (low for planning, medium for review/answers) | low | medium | high
    timeout: float = 60.0
    max_retries: int = 3
    max_findings_in_context: int = 60  # findings summarised for the model per request
    max_review_rounds: int = 2  # corrective rounds the AI may request
    remember_project: bool = True  # keep workflow history locally for follow-up questions


class Settings(BaseModel):
    data_dir: Path = Field(default_factory=lambda: default_data_dir())
    concurrency: int = 8
    timeout: float = 10.0
    excludes: list[str] = Field(default_factory=lambda: list(DEFAULT_EXCLUDES))
    max_file_bytes: int = 1_500_000
    min_severity: str = "INFO"
    no_network: bool = False
    include_ignored: bool = False  # also scan directories ignored by .gitignore and virtual environments
    include_tests: bool = False  # also report findings in tests, fixtures, examples and documentation
    profile: str = "standard"
    business_criticality: str = "normal"  # low | normal | high - feeds the risk score
    http: HttpSettings = Field(default_factory=HttpSettings)
    scope: ScopeSettings = Field(default_factory=ScopeSettings)
    intel: IntelSettings = Field(default_factory=IntelSettings)
    ai: AISettings = Field(default_factory=AISettings)
    disabled_rules: list[str] = Field(default_factory=list)
    secrets_allowlist: list[str] = Field(default_factory=list)  # regexes; matches are ignored

    @property
    def db_path(self) -> Path:
        return self.data_dir / "vulnix.db"


PROFILES: dict[str, dict[str, Any]] = {
    "quick": {"concurrency": 16, "http": {"timeout": 5.0}, "min_severity": "MEDIUM"},
    "standard": {},
    "deep": {"concurrency": 8, "http": {"timeout": 20.0}, "max_file_bytes": 5_000_000},
    "ci": {"concurrency": 8, "min_severity": "LOW"},
}


def default_data_dir(*, windows: bool | None = None) -> Path:
    """Where Vulnix keeps its database, cache and key: VULNIX_HOME, else the platform's per-user data folder."""
    if env := os.environ.get("VULNIX_HOME"):
        return Path(env)
    if os.name == "nt" if windows is None else windows:
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    else:
        base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "vulnix"


def _deep_merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        elif v is not None:
            out[k] = v
    return out


def load_settings(
    config_file: Path | None = None, profile: str | None = None, overrides: dict[str, Any] | None = None
) -> Settings:
    data: dict[str, Any] = {}
    candidates = [config_file] if config_file else [Path("vulnix.yaml"), Path(".vulnix.yaml")]
    for cand in candidates:
        if cand is None or not cand.is_file():
            if config_file:
                raise ConfigError(f"config file not found: {config_file}")
            continue
        try:
            loaded = yaml.safe_load(cand.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as exc:
            raise ConfigError(f"invalid YAML in {cand}: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ConfigError(f"{cand}: top level must be a mapping")
        data = loaded
        break
    prof = profile or data.get("profile") or "standard"
    profiles = _deep_merge(PROFILES, data.pop("profiles", None) or {})
    if prof not in profiles:
        raise ConfigError(f"unknown profile '{prof}' (available: {', '.join(sorted(profiles))})")
    data = _deep_merge(data, profiles[prof])
    data["profile"] = prof
    data = _deep_merge(data, overrides or {})
    if isinstance(data.get("excludes"), list):  # the user's list adds to the built-in one: node_modules stays excluded
        data["excludes"] = list(dict.fromkeys([*DEFAULT_EXCLUDES, *(str(e) for e in data["excludes"])]))
    try:
        return Settings.model_validate(data)
    except Exception as exc:  # pydantic.ValidationError
        raise ConfigError(f"invalid configuration: {exc}") from exc
