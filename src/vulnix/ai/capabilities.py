"""Capability registry: the complete set of operations the AI may request.

A capability is a name mapped to trusted internal code. The model can only *name* a capability and
a target; it never supplies code, commands, module names or free-form paths. Anything not listed
here does not exist as far as the orchestrator is concerned.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Capability:
    name: str
    description: str
    modules: tuple[str, ...]  # internal scanner module names run by the orchestrator
    target: str  # "path" (a discovered project component) | "url" (an operator-authorized URL) | "none"
    approval: str | None = None  # None = may run automatically; "live" = needs the operator's approval
    network: bool = False  # contacts the scan target over the network


_LIVE = "Sends read-only HTTP/TLS requests to the target URL."

CAPABILITIES: dict[str, Capability] = {
    c.name: c
    for c in (
        Capability("project_discovery", "Identify technologies, frameworks and project layout.", ("discovery",), "path"),
        Capability("dependency_scan", "Parse manifests and lockfiles and correlate packages with vulnerability intelligence.",
                   ("discovery", "dependencies"), "path"),
        Capability("source_scan", "Static analysis of source code (Python, JS/TS, PHP, Java, Go).", ("code",), "path"),
        Capability("secret_scan", "Detect hard-coded credentials and secrets, including Git history.", ("secrets",), "path"),
        Capability("infrastructure_scan", "Audit Dockerfiles, Compose, Kubernetes, Terraform and env files.", ("infra",), "path"),
        Capability("server_config_scan", "Audit NGINX and Apache configuration files.", ("server-config",), "path"),
        Capability("live_web_scan", "Headers, cookies, CORS, TLS and web-server checks. " + _LIVE,
                   ("fingerprint", "headers", "cookies", "cors", "tls", "webserver", "exposure"), "url", "live", True),
        Capability("header_scan", "HTTP security headers. " + _LIVE, ("headers",), "url", "live", True),
        Capability("tls_scan", "TLS certificate and protocol analysis. " + _LIVE, ("tls",), "url", "live", True),
        Capability("cookie_scan", "Cookie attributes. " + _LIVE, ("cookies",), "url", "live", True),
        Capability("cors_scan", "CORS behaviour for probe origins. " + _LIVE, ("cors",), "url", "live", True),
    )
}

# Corrective actions the AI may request after reviewing results. Each maps to deterministic code.
CORRECTIONS: dict[str, str] = {
    "retry_step": "Run a failed plan step again (same capability, same target).",
    "scan_component": "Run a capability on a discovered component that the plan did not cover.",
    "revalidate_findings": "Re-check dependency findings against the stored advisory ranges with the version matcher.",
    "flag_for_review": "Mark specific findings as needing human review. Never changes severity, status or evidence.",
}

# Capabilities appropriate for each kind of evidence found in a component (used by the fallback planner
# and to judge whether a plan covers a component).
RELEVANT: dict[str, tuple[str, ...]] = {
    "manifests": ("dependency_scan",),
    "source": ("source_scan", "secret_scan"),
    "infrastructure": ("infrastructure_scan",),
    "server_config": ("server_config_scan",),
}


def describe_for_model() -> list[dict[str, object]]:
    """The registry as data for the model: names and meaning only, no implementation detail."""
    return [
        {"capability": c.name, "description": c.description, "target": c.target, "needs_operator_approval": c.approval is not None}
        for c in CAPABILITIES.values()
    ]
