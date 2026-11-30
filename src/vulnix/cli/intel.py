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
    source: Annotated[list[str] | None, typer.Option("--source", "-s", help="nvd, osv, ghsa, kev, epss, exploitdb (repeatable).")] = None,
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
    table = Table("Source", "Status", "Added", "Updated", "Requests", "Detail")
    for r in results:
        colour = {"ok": "green", "not_modified": "green", "partial": "yellow", "skipped": "dim"}.get(r.status, "red")
        table.add_row(r.source, f"[{colour}]{r.status}[/]", str(r.added), str(r.updated), str(r.requests),
                      r.error or str(r.details.get("note", "")))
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
    table = Table("Source", "Health", "Records", "Last success", "Last attempt", "Failures", "Last error")
    for r in rows:
        colour = {"ok": "green", "degraded": "yellow", "failed": "red"}.get(r["status"], "dim")
        table.add_row(
            r["name"], f"[{colour}]{r['status']}[/]", str(r["record_count"]),
            f"{r['last_success']:%Y-%m-%d %H:%M}" if r["last_success"] else "never",
            f"{r['last_attempt']:%Y-%m-%d %H:%M}" if r["last_attempt"] else "never",
            str(r["consecutive_failures"]), (r["last_error"] or "")[:60],
        )
    cli.out.print(table)
    history = store.sync_history(8)
    if history:
        h = Table("When (UTC)", "Source", "Status", "Added", "Updated", "Requests", title="Recent synchronizations")
        for x in history:
            h.add_row(f"{x['started_at']:%Y-%m-%d %H:%M:%S}", x["source"], x["status"], str(x["added"]), str(x["updated"]), str(x["requests"]))
        cli.out.print(h)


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
    exploits = store.exploits_for_cves([cve_id]).get(cve_id, [])
    advisories = store.advisories_for_cve(cve_id)
    if rec is None and not exploits and not advisories:
        cli._die(f"{cve_id} is not in the local cache" + (" (run without --offline to fetch it)" if offline else ""), cli.EXIT_FINDINGS)
    if as_json:
        typer.echo(json.dumps({
            "cve": rec.model_dump() if rec else None,
            "advisories": [a.model_dump() for a in advisories],
            "exploits": [e.model_dump() | {"url": e.url} for e in exploits],
        }, indent=2))
        return
    o = cli.out
    o.print(f"[bold]{cve_id}[/]")
    if rec:
        if rec.has_nvd_data:
            o.print(f"  status      {rec.vuln_status or '-'}   published {(rec.published or '-')[:10]}   modified {(rec.last_modified or '-')[:10]}")
            o.print(f"  CVSS        {rec.cvss_score if rec.cvss_score is not None else '-'} {rec.severity or ''}  v{rec.cvss_version or '?'}  {rec.cvss_vector or ''}  [dim]({rec.cvss_source or 'n/a'})[/]")
            o.print(f"  CWE         {', '.join(rec.cwes) or '-'}")
        else:
            o.print("  [dim]NVD record not cached[/]")
        o.print(f"  EPSS        {f'{rec.epss_score:.5f} (percentile {rec.epss_percentile:.3f}, {rec.epss_date})' if rec.epss_score is not None else '-'}")
        o.print(f"  CISA KEV    {'[bold red]YES[/] - added ' + str(rec.kev_date_added) + ', due ' + str(rec.kev_due_date) if rec.kev else 'no'}")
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
    else:
        o.print("  exploits    none recorded in the local Exploit-DB metadata")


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
