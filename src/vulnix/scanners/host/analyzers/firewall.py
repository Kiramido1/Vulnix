"""Host firewall state from ``ufw status verbose``, ``nft list ruleset`` and ``iptables -S`` output.

Detects: HOST-FIREWALL-INACTIVE (ufw says inactive and no netfilter input filtering is visible) and
HOST-FIREWALL-DEFAULT-ACCEPT (input policy accept with no filtering rule, or ufw default allow incoming).
Limits: rules are not evaluated one by one; any drop/reject rule or jump to a user chain in the input path
counts as "filtering present". A perimeter firewall or cloud security group cannot be seen from the host,
so the inactive finding is POTENTIAL. When no tool gives output (usually: not root) nothing is reported.
"""

from __future__ import annotations

import re

from vulnix.models import Confidence, FindingStatus, Severity
from vulnix.scanners.host.analyzers.base import Analysis, host_finding

ACTIVE, OPEN, UNKNOWN = "active", "open", "unknown"
_NFT_CHAIN_START = re.compile(r"\bchain\s+\S+\s*\{")
_NFT_HOOK = re.compile(r"\bhook\s+input\b[^;\n]*;(?:\s*policy\s+(\w+)\s*;)?")
_REF = "https://netfilter.org/documentation/"
_CAVEAT = (" A perimeter firewall or cloud security group may still restrict access; that cannot be seen "
           "from the host.")


def ufw_state(text: str | None) -> tuple[str, list[str]]:
    """-> (state, evidence lines). state: active | inactive | allow-incoming | unknown."""
    if not text:
        return UNKNOWN, []
    status = re.search(r"^Status:\s*(\w+)", text, re.MULTILINE)
    if not status:
        return UNKNOWN, []
    if status.group(1).lower() != "active":
        return "inactive", [status.group(0)]
    default = re.search(r"^Default:\s*(\w+)\s*\(incoming\).*$", text, re.MULTILINE)
    if default and default.group(1).lower() == "allow":
        return "allow-incoming", [status.group(0), default.group(0)]
    return ACTIVE, [status.group(0)]


def nft_input_chains(text: str) -> list[tuple[str, str]]:
    """(policy, rules text) of every base chain hooked to input. A chain without a policy accepts (nft default).

    Chain bodies are cut out by brace depth because rules contain braces themselves (``dport { 22, 443 }``).
    """
    chains = []
    for start in _NFT_CHAIN_START.finditer(text):
        depth, end = 1, start.end()
        while end < len(text) and depth:
            depth += {"{": 1, "}": -1}.get(text[end], 0)
            end += 1
        body = text[start.end(): end - 1 if depth == 0 else end]
        hook = _NFT_HOOK.search(body)
        if hook:
            chains.append(((hook.group(1) or "accept").lower(), body[hook.end():]))
    return chains


def nft_state(text: str | None) -> tuple[str, list[str]]:
    if text is None:
        return UNKNOWN, []
    chains = nft_input_chains(text)
    if any(policy == "drop" or re.search(r"\b(drop|reject|jump|goto)\b", body) for policy, body in chains):
        return ACTIVE, []
    lines = [ln.strip() for ln in text.splitlines() if "hook input" in ln]
    return OPEN, lines or ["(nft ruleset has no chain hooked to input)"]


def iptables_state(text: str | None) -> tuple[str, list[str]]:
    if not text or not (policy := re.search(r"^-P INPUT (\w+)", text, re.MULTILINE)):
        return UNKNOWN, []
    rules = [ln for ln in text.splitlines() if ln.startswith("-A INPUT")]
    if policy.group(1) != "ACCEPT" or rules:
        # any INPUT rule is treated as filtering: individual rules are not evaluated
        return ACTIVE, []
    return OPEN, [policy.group(0), "(no -A INPUT rules)"]


def analyze_firewall(target: str, *, ufw: str | None, nft: str | None, iptables: str | None) -> Analysis:
    """Each argument is the command output, or None when the command could not be run."""
    result = Analysis()
    (ufw_s, ufw_ev), (nft_s, nft_ev), (ipt_s, ipt_ev) = ufw_state(ufw), nft_state(nft), iptables_state(iptables)
    if ufw_s == "allow-incoming":
        result.findings.append(host_finding(
            "HOST-FIREWALL-DEFAULT-ACCEPT", "Firewall default policy allows all incoming traffic", Severity.MEDIUM,
            target, command="ufw_status", lines=ufw_ev, cwe="CWE-284", refs=[_REF],
            description="ufw is active but its default policy for incoming traffic is 'allow', so every "
                        "listening port is reachable unless a specific rule denies it." + _CAVEAT,
            impact="Services that were never meant to be public are reachable by default.",
            remediation="Run `ufw default deny incoming` and allow only the required ports.",
        ))
        return result
    if ACTIVE in (ufw_s, nft_s, ipt_s):
        return result
    netfilter_ev = (ipt_ev if ipt_s == OPEN else []) + (nft_ev if nft_s == OPEN else [])
    explicit_accept = ipt_s == OPEN or (nft_s == OPEN and any("policy accept" in ln for ln in nft_ev))
    if ufw_s == "inactive" and OPEN in (nft_s, ipt_s):
        result.findings.append(host_finding(
            "HOST-FIREWALL-INACTIVE", "No active host firewall", Severity.MEDIUM, target, command="ufw_status",
            lines=ufw_ev + netfilter_ev, status=FindingStatus.POTENTIAL, confidence=Confidence.MEDIUM,
            cwe="CWE-284", refs=[_REF],
            description="ufw reports 'inactive' and no nftables/iptables input chain with a drop or reject "
                        "policy or rule was found." + _CAVEAT,
            impact="Every service listening on a non-loopback address is reachable from the networks this "
                   "host is attached to.",
            remediation="Enable a default-deny inbound policy (for example `ufw default deny incoming` and "
                        "`ufw enable` after allowing SSH).",
        ))
    elif ufw_s == UNKNOWN and explicit_accept:
        result.findings.append(host_finding(
            "HOST-FIREWALL-DEFAULT-ACCEPT", "Firewall input policy is ACCEPT with no filtering rules",
            Severity.MEDIUM, target, command="iptables_rules" if ipt_s == OPEN else "nft_ruleset",
            lines=netfilter_ev, cwe="CWE-284", refs=[_REF],
            description="The netfilter input policy is ACCEPT and there is no input rule, so the host does "
                        "not filter inbound traffic." + _CAVEAT,
            impact="Every service listening on a non-loopback address is reachable from the networks this "
                   "host is attached to.",
            remediation="Set a default drop policy for inbound traffic and allow only the required ports.",
        ))
    elif UNKNOWN in (ufw_s, nft_s, ipt_s) and OPEN not in (nft_s, ipt_s):
        result.notes.append("Firewall state could not be determined (ufw/nft/iptables need root to list rules).")
    return result
