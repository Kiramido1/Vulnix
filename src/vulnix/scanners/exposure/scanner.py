"""Runtime exposure correlation: versions observed on a live service or audited host -> NVD CVEs.

Runs after fingerprinting/host audit (stage 2) and only for technologies whose version was
actually reported by the target (HTTP header, command output). Nothing is inferred from a
product name alone.
"""

from __future__ import annotations

import re

from vulnix.core.scanner import ScanContext, ScanKind, Scanner, register
from vulnix.intelligence.correlation.engine import Correlator
from vulnix.models import Evidence, EvidenceType, Finding, Technology

# canonical technology name -> (CPE vendor, CPE product)
CPE_PRODUCTS: dict[str, tuple[str, str]] = {
    "nginx": ("f5", "nginx"),
    "apache http server": ("apache", "http_server"),
    "apache tomcat": ("apache", "tomcat"),
    "php": ("php", "php"),
    "openssl": ("openssl", "openssl"),
    "openssh": ("openbsd", "openssh"),
    "iis": ("microsoft", "internet_information_services"),
    "node.js": ("nodejs", "node.js"),
    "wordpress": ("wordpress", "wordpress"),
    "drupal": ("drupal", "drupal"),
    "jetty": ("eclipse", "jetty"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "varnish": ("varnish-software", "varnish_cache"),
}
_DISTRO = re.compile(r"ubuntu|debian|centos|red ?hat|rhel|fedora|suse|alpine|amazon|rocky|alma|\bdeb\d|\bel\d|~|\+", re.IGNORECASE)
_UPSTREAM_VERSION = re.compile(r"^\d+(?:\.\d+)+[a-z]?\d*$")
MAX_PRODUCTS = 5


def runtime_sources(tech: Technology) -> list[str]:
    return [e.detail for e in tech.evidence if e.source in ("http", "command")]


@register
class ExposureScanner(Scanner):
    name = "exposure"
    title = "Runtime version exposure (CVE correlation)"
    kind = ScanKind.LIVE
    stage = 2

    def applicable(self, ctx: ScanContext) -> bool:
        return ctx.store is not None and (ctx.url is not None or ctx.host is not None)

    async def run(self, ctx: ScanContext) -> list[Finding]:
        correlator = Correlator(ctx.store, ctx.settings)  # type: ignore[arg-type]
        findings: list[Finding] = []
        checked = 0
        for tech in ctx.inventory.technologies:
            cpe = CPE_PRODUCTS.get(tech.name.lower())
            details = runtime_sources(tech)
            if not cpe or not tech.version or not details:
                continue
            if checked >= MAX_PRODUCTS:
                ctx.inventory.notes.append(f"Runtime CVE correlation limited to {MAX_PRODUCTS} products per scan.")
                break
            checked += 1
            detail_text = " ".join(details) + " " + (tech.version_source or "")
            vendor_revision = bool(_DISTRO.search(detail_text)) or not _UPSTREAM_VERSION.match(tech.version)
            version = tech.version if _UPSTREAM_VERSION.match(tech.version) else re.split(r"[-+~]", tech.version.split(":")[-1])[0]
            target = ctx.url or getattr(ctx.host, "label", "host")
            evidence = Evidence(
                type=EvidenceType.HTTP_RESPONSE if ctx.url else EvidenceType.COMMAND_OUTPUT,
                description=f"{tech.name} version {tech.version} reported by the target ({tech.version_source or 'banner'})",
                data={"technology": tech.name, "version": tech.version, "observed": details[:3]},
            )
            found = await correlator.correlate_product(
                cpe[0], cpe[1], version, display_name=tech.name, target=target, runtime=True,
                evidence=evidence, vendor_revision=vendor_revision,
            )
            findings += found
        ctx.inventory.notes.extend(correlator.stats.notes)
        if checked == 0 and ctx.url:
            ctx.inventory.notes.append(
                "No software version was disclosed by the target, so no runtime CVE correlation was possible "
                "(this is the desired state for banner hygiene, not evidence of being patched)."
            )
        return findings
