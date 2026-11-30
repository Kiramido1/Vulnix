"""GCP and Azure Terraform checks (public buckets, open firewalls / NSG rules). See ``terraform``."""

from __future__ import annotations

from vulnix.models import Severity
from vulnix.scanners.infrastructure.common import port_range
from vulnix.scanners.infrastructure.hcl import Block
from vulnix.scanners.infrastructure.terraform import (
    TF,
    address,
    attr_line,
    children,
    exposure_severity,
    strings,
)

_PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}
_AZURE_ANY = {"*", "internet", "0.0.0.0/0", "any", "::/0"}
_REF_GCS = "https://cloud.google.com/storage/docs/public-access-prevention"
_REF_GCP_FW = "https://cloud.google.com/firewall/docs/firewalls"
_REF_NSG = "https://learn.microsoft.com/en-us/azure/virtual-network/network-security-groups-overview"


def _worst(ranges: list[tuple[int, int]]) -> tuple[Severity, str] | None:
    verdicts = [v for v in (exposure_severity(lo, hi) for lo, hi in ranges) if v]
    return max(verdicts, key=lambda v: v[0].rank) if verdicts else None


def check_cloud(tf: TF, block: Block) -> None:
    if block.type != "resource":
        return
    rtype, attrs, owner = block.labels[0], block.attrs, address(block)
    if rtype in ("google_storage_bucket_iam_member", "google_storage_bucket_iam_binding",
                 "google_storage_bucket_access_control", "google_storage_default_object_access_control"):
        for name in ("member", "members", "entity"):
            public = _PUBLIC_MEMBERS & set(strings(attrs.get(name)))
            if public:
                tf.add("GCP-PUBLIC-BUCKET", f"{owner}: bucket access granted to {min(public)}", Severity.HIGH,
                       attr_line(block, name), f"The binding grants a role on the bucket to {min(public)}.",
                       "Grant access to specific principals and enable public access prevention.",
                       impact="Bucket objects are accessible to anyone on the internet"
                       + (" with a Google account." if "allUsers" not in public else "."),
                       cwe=("CWE-732",), refs=(_REF_GCS,))
    elif rtype == "google_compute_firewall":
        if str(attrs.get("direction", "INGRESS")).upper() != "INGRESS" or attrs.get("disabled") is True:
            return
        if not {"0.0.0.0/0", "::/0"} & set(strings(attrs.get("source_ranges"))):
            return
        ranges: list[tuple[int, int]] = []
        for allow in children(block, "allow"):
            proto = str(allow.attrs.get("protocol", "")).lower()
            ports = [r for r in map(port_range, strings(allow.attrs.get("ports"))) if r]
            if proto == "all" or (proto in ("tcp", "udp") and "ports" not in allow.attrs):
                ranges.append((0, 65535))
            elif proto in ("tcp", "udp"):
                ranges.extend(ports)
        verdict = _worst(ranges)
        if verdict:
            tf.add("GCP-FIREWALL-OPEN", f"{owner}: firewall allows {verdict[1]} from the internet", verdict[0],
                   attr_line(block, "source_ranges"), f"source_ranges contains 0.0.0.0/0 and allows {verdict[1]}.",
                   "Restrict source_ranges to known networks or use Identity-Aware Proxy for administration.",
                   impact="The service is exposed to internet-wide scanning and brute-force attempts.",
                   cwe=("CWE-284",), refs=(_REF_GCP_FW,))
    elif rtype == "azurerm_network_security_rule":
        _azure_rule(tf, block, owner)
    elif rtype == "azurerm_network_security_group":
        for rule in children(block, "security_rule"):
            _azure_rule(tf, rule, owner)


def _azure_rule(tf: TF, rule: Block, owner: str) -> None:
    attrs = rule.attrs
    if str(attrs.get("direction", "")).lower() != "inbound" or str(attrs.get("access", "")).lower() != "allow":
        return
    source_attr = next((n for n in ("source_address_prefix", "source_address_prefixes")
                        if {s.lower() for s in strings(attrs.get(n))} & _AZURE_ANY), None)
    if source_attr is None:
        return
    ranges: list[tuple[int, int]] = []
    for spec in strings(attrs.get("destination_port_range")) + strings(attrs.get("destination_port_ranges")):
        parsed = (0, 65535) if spec.strip() == "*" else port_range(spec)
        if parsed:
            ranges.append(parsed)
    verdict = _worst(ranges)
    if verdict:
        tf.add("AZURE-NSG-OPEN", f"{owner}: NSG rule allows {verdict[1]} from any source", verdict[0],
               attr_line(rule, source_attr), f"An inbound Allow rule with source '*'/Internet covers {verdict[1]}.",
               "Restrict the source prefix, or use Azure Bastion / just-in-time access for administration.",
               impact="The service is exposed to internet-wide scanning and brute-force attempts.",
               cwe=("CWE-284",), refs=(_REF_NSG,))
