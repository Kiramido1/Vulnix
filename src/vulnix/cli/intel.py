"""`vulnix intel ...` commands."""

from __future__ import annotations

import asyncio
import json
from typing import Annotated

import typer
from rich.table import Table

from vulnix.cli import main as cli
from vulnix.core.errors import VulnixError
from vulnix.intelligence.store import IntelStore, is_cve_id


def _store(no_network: bool = False) -> tuple[IntelStore, object]:
    settings = cli._settings(no_network=no_network)
    return IntelStore(cli._open_db(settings)), settings


@cli.intel_app.command("update")
def update(
    source: Annotated[list[str] | None, typer.Option("--source", "-s", help="nvd, osv, github (ghsa), kev, epss, cveorg, exploitdb (repeatable).")] = None,
    full: Annotated[bool, typer.Option("--full", help="Ignore incremental cursors and HTTP validators.")] = False,
) -> None:
    """Synchronize intelligence sources into the local cache (incremental by default)."""
    from vulnix.intelligence.sync import SyncManager

    store, settings = _store()
    try:
        results = asyncio.run(SyncManager(store, settings).update(source, full=full))
    except VulnixError as exc:
        cli._die(str(exc), cli.EXIT_USAGE)
        return
    table = Table("Source", "Status", "Retrieved", "New", "Updated", "Skipped", "Invalid", "Requests", "Detail")
    for r in results:
        colour = {"ok": "green", "not_modified": "green", "partial": "yellow", "skipped": "dim"}.get(r.status, "red")
        table.add_row(r.source, f"[{colour}]{r.status}[/]", str(r.retrieved), str(r.added), str(r.updated),
                      str(r.skipped), str(r.invalid), str(r.requests), r.error or str(r.details.get("note", "")))
    cli.out.print(table)
    if any(r.status == "failed" for r in results):
        raise typer.Exit(cli.EXIT_SCAN_FAILED)


@cli.intel_app.command("status")
def status(as_json: Annotated[bool, typer.Option("--json", help="Machine-readable output.")] = False) -> None:
    """Show source health, record counts and last synchronization."""
    store, _ = _store()
    rows = store.source_status()
    if as_json:
        typer.echo(json.dumps(rows, default=str, indent=2))
        return
    table = Table("Source", "Connection", "Records", "Last success", "Last attempt", "Last run R/N/U/S/I",
                  "Rate limit", "Last error", title="Intelligence sources")
    for r in rows:
        colour = {"ok": "green", "degraded": "yellow", "failed": "red"}.get(r["status"], "dim")
        label = {"ok": "ok", "degraded": "degraded", "failed": "FAILED", "never": "never synced"}[r["status"]]
        run = r["last_run"]
        counts = f"{run['retrieved']}/{run['added']}/{run['updated']}/{run['skipped']}/{run['invalid']} {run['status']}" if run else "-"
        table.add_row(
            r["name"], f"[{colour}]{label}[/]", str(r["record_count"]),
            f"{r['last_success']:%m-%d %H:%M}" if r["last_success"] else "never",
            f"{r['last_attempt']:%m-%d %H:%M}" if r["last_attempt"] else "never",
            counts, _rate(r["rate_limit"]), (r["last_error"] or "")[:70],
        )
    cli.out.print(table)
    cli.out.print("[dim]Last run R/N/U/S/I = records retrieved / new / updated / skipped (already current) / invalid.[/]")
    history = store.sync_history(8)
    if history:
        h = Table("When (UTC)", "Source", "Status", "Retrieved", "New", "Updated", "Skipped", "Invalid", "Requests",
                  title="Recent synchronizations")
        for x in history:
            h.add_row(f"{x['started_at']:%Y-%m-%d %H:%M:%S}", x["source"], x["status"], str(x["retrieved"]), str(x["added"]),
                      str(x["updated"]), str(x["skipped"]), str(x["invalid"]), str(x["requests"]))
        cli.out.print(h)


def _rate(limits: dict | None) -> str:
    if not limits:
        return "-"
    remaining = limits.get("x-ratelimit-remaining") or limits.get("ratelimit-remaining")
    limit = limits.get("x-ratelimit-limit") or limits.get("ratelimit-limit")
    return f"{remaining}/{limit} left" if remaining and limit else ", ".join(f"{k}={v}" for k, v in limits.items())[:30]


@cli.intel_app.command("search")
def search(
    term: Annotated[str, typer.Argument(help="Product, package or keyword.")],
    limit: Annotated[int, typer.Option("--limit")] = 25,
    online: Annotated[bool, typer.Option("--online", help="Also query NVD by keyword and cache the results.")] = False,
) -> None:
    """Search cached CVEs and advisories (offline unless --online)."""
    store, settings = _store()
    if online:
        from vulnix.intelligence.sync import SyncManager

        try:
            asyncio.run(SyncManager(store, settings).fetch_keyword(term, limit=limit))
        except VulnixError as exc:
            cli.err.print(f"[yellow]online lookup failed, showing cached data:[/] {exc}")
    res = store.search(term, limit)
    if not res["cves"] and not res["advisories"]:
        cli.out.print(f"no cached intelligence matches '{term}'. Try `vulnix intel search {term} --online`.")
        return
    if res["cves"]:
        t = Table("CVE", "CVSS", "EPSS", "KEV", "Published", "Description", title="CVEs")
        for c in res["cves"]:
            t.add_row(c.cve_id, f"{c.cvss_score:.1f}" if c.cvss_score is not None else "-",
                      f"{c.epss_score:.3f}" if c.epss_score is not None else "-", "yes" if c.kev else "",
                      (c.published or "")[:10], (c.description or c.kev_name or "")[:90])
        cli.out.print(t)
    if res["advisories"]:
        t = Table("Advisory", "Severity", "Packages", "CVEs", "Summary", title="Advisories")
        for a in res["advisories"]:
            pkgs = ", ".join(sorted({f"{x.ecosystem}:{x.package}" for x in a.affected}))[:40]
            t.add_row(a.advisory_id, a.severity or "-", pkgs, ", ".join(a.cve_ids)[:30], (a.summary or "")[:70])
        cli.out.print(t)


@cli.intel_app.command("cve")
def cve(
    cve_id: Annotated[str, typer.Argument(help="CVE identifier, e.g. CVE-2021-44228.")],
    offline: Annotated[bool, typer.Option("--offline", help="Do not fetch missing data.")] = False,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Everything known about one CVE: NVD, EPSS, KEV, advisories and exploit metadata."""
    cve_id = cve_id.upper()
    if not is_cve_id(cve_id):
        cli._die(f"not a CVE identifier: {cve_id}", cli.EXIT_USAGE)
    store, settings = _store(no_network=offline)
    if not offline:
        from vulnix.intelligence.sync import SyncManager

        try:
            asyncio.run(SyncManager(store, settings).enrich_cves([cve_id]))
        except VulnixError as exc:
            cli.err.print(f"[yellow]online lookup failed, showing cached data:[/] {exc}")
    rec = store.get_cve(cve_id)
    org = store.get_cveorg([cve_id]).get(cve_id)
    synced = {x["name"]: x["last_success"] is not None for x in store.source_status()}
    exploits = store.exploits_for_cves([cve_id]).get(cve_id, [])
    advisories = store.advisories_for_cve(cve_id)
    if rec is None and not exploits and not advisories:
        cli._die(f"{cve_id} is not in the local cache" + (" (run without --offline to fetch it)" if offline else ""), cli.EXIT_FINDINGS)
    if as_json:
        typer.echo(json.dumps({
            "cve": rec.model_dump() if rec else None,
            "cve_org": org.model_dump() if org else None,
            "sources_synchronized": synced,
            "advisories": [a.model_dump() for a in advisories],
            "exploits": [e.model_dump() | {"url": e.url} for e in exploits],
        }, indent=2))
        return
    o = cli.out
    o.print(f"[bold]{cve_id}[/]")
    if rec and rec.rejected:
        o.print("  [bold yellow]REJECTED[/] - this CVE id was withdrawn" + (f": {org.rejected_reason[:200]}" if org and org.rejected_reason else ""))
    if org:
        o.print(f"  CVE.org     state {org.state}   CNA {org.cna or '-'}   record v{org.data_version}   updated {(org.date_updated or '-')[:10]}")
        for a in org.affected[:4]:
            vers = "; ".join(_cna_version(v) for v in a["versions"][:4])
            o.print(f"              affected (CNA): {a.get('vendor') or '-'} / {a.get('product') or '-'}  {vers}"[:150])
    else:
        o.print("  [dim]CVE.org record not cached[/]")
    if rec:
        if rec.has_nvd_data:
            o.print(f"  status      {rec.vuln_status or '-'}   published {(rec.published or '-')[:10]}   modified {(rec.last_modified or '-')[:10]}")
        else:
            o.print("  [dim]NVD record not cached[/]")
        if rec.cvss_score is not None:
            o.print(f"  CVSS        {rec.cvss_score} {rec.severity or ''}  v{rec.cvss_version or '?'}  {rec.cvss_vector or ''}  [dim](source: {rec.cvss_source or 'n/a'})[/]")
        else:
            o.print("  CVSS        not available from NVD or the CNA")
        o.print(f"  CWE         {', '.join(rec.cwes) or '-'}  [dim]({rec.provenance.get('cwes', 'n/a')})[/]")
        o.print(f"  EPSS        {f'{rec.epss_score:.5f} probability of exploitation in 30 days (percentile {rec.epss_percentile:.3f}, {rec.epss_date})' if rec.epss_score is not None else 'no score available'}")
        if rec.kev:
            o.print(f"  CISA KEV    [bold red]YES[/] - added {rec.kev_date_added}, due {rec.kev_due_date}, ransomware use: {rec.kev_ransomware or 'Unknown'}")
        elif synced.get("kev"):
            o.print("  CISA KEV    not listed")
        else:
            o.print("  CISA KEV    [yellow]unknown[/] - catalog never synchronized (`vulnix intel update --source kev`)")
        if rec.kev and rec.kev_required_action:
            o.print(f"              {rec.kev_required_action[:200]}")
        if rec.description:
            o.print(f"\n  {rec.description[:900]}\n")
        ranges = [c for c in rec.cpe_matches if c.vulnerable][:12]
        if ranges:
            t = Table("Vendor", "Product", "Version", "From", "Before / up to", title="Affected configurations (NVD)")
            for c in ranges:
                start = c.version_start_including and f">= {c.version_start_including}" or c.version_start_excluding and f"> {c.version_start_excluding}" or ""
                end = c.version_end_excluding and f"< {c.version_end_excluding}" or c.version_end_including and f"<= {c.version_end_including}" or ""
                t.add_row(c.vendor, c.product, c.version, start, end)
            o.print(t)
    for a in advisories[:10]:
        fixed = sorted({v for x in a.affected for v in x.fixed})
        o.print(f"  advisory    {a.advisory_id} [{a.source}] {a.summary or ''}"[:140] + (f"  fixed in: {', '.join(fixed)[:60]}" if fixed else ""))
    if exploits:
        t = Table("EDB-ID", "Type", "Platform", "Verified", "Date", "Title", title="Public exploit metadata (Exploit-DB)")
        for e in exploits:
            t.add_row(str(e.edb_id), e.type or "", e.platform or "", "yes" if e.verified else "no", e.date_published or "", e.title[:80])
        o.print(t)
        o.print("[dim]  Exploit availability does not prove a given target is exploitable. vulnix never downloads or runs exploit code.[/]")
    elif synced.get("exploitdb"):
        o.print("  exploits    none recorded in the local Exploit-DB metadata")
    else:
        o.print("  exploits    [yellow]unknown[/] - Exploit-DB never synchronized (`vulnix intel update --source exploitdb`)")


def _cna_version(v: dict) -> str:
    text = f"{v.get('status', '?')} {v.get('version', '?')}"
    if v.get("lessThan"):
        text += f" up to (excl.) {v['lessThan']}"
    if v.get("lessThanOrEqual"):
        text += f" up to {v['lessThanOrEqual']}"
    return text


@cli.intel_app.command("exploits")
def exploits(
    term: Annotated[str, typer.Argument(help="Title keywords, a CVE id or an EDB id.")],
    limit: Annotated[int, typer.Option("--limit")] = 30,
    as_json: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Search Exploit-DB metadata offline."""
    store, _ = _store(no_network=True)
    found = store.search_exploits(term, limit)
    if as_json:
        typer.echo(json.dumps([e.model_dump() | {"url": e.url} for e in found], indent=2))
        return
    if not found:
        status_row = next(s for s in store.source_status() if s["name"] == "exploitdb")
        hint = "" if status_row["record_count"] else " The Exploit-DB cache is empty: run `vulnix intel update --source exploitdb`."
        cli.out.print(f"no exploit metadata matches '{term}'.{hint}")
        return
    t = Table("EDB-ID", "Date", "Type", "Platform", "Verified", "CVEs", "Title")
    for e in found:
        t.add_row(str(e.edb_id), e.date_published or "", e.type or "", e.platform or "", "yes" if e.verified else "no",
                  ", ".join(e.cve_ids)[:32], e.title[:80])
    cli.out.print(t)
    cli.out.print("[dim]Metadata only. vulnix never downloads or executes exploit code.[/]")
