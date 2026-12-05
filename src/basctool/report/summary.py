"""Final, results-only console summary (no out-of-scope noise)."""

from __future__ import annotations

from pathlib import Path

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..models import RunResult
from . import common

SEV_STYLE = {"high": "bold white on red", "medium": "bold black on yellow", "low": "cyan", "info": "dim"}


def _kv_table(rows: list[tuple[str, str]]) -> Table:
    t = Table.grid(padding=(0, 2))
    t.add_column(style="bold cyan", no_wrap=True)
    t.add_column(overflow="fold")
    for k, v in rows:
        t.add_row(k, v)
    return t


def _section(title: str, count: str = "") -> Text:
    return Text.assemble(("\n▌ ", "magenta"), (title, "bold"), (f"  {count}" if count else "", "dim"))


def render(r: RunResult, run_dir: Path | None, console: Console, verbose: bool = False) -> None:
    parts = []

    parts.append(Panel(_kv_table(common.overview(r)), title=f"[bold]Recon summary: {r.target.host}",
                       border_style="magenta", box=box.ROUNDED, expand=False))
    console.print(*parts)

    # ---------------------------------------------------------------- DNS
    dns = common.dns_rows(r)
    if dns:
        console.print(_section("DNS records", str(len(dns))))
        t = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
        t.add_column("Type", style="cyan", no_wrap=True)
        t.add_column("Value", overflow="fold")
        for k, v in dns:
            t.add_row(k, v if len(v) <= 120 else v[:117] + "…")
        console.print(t)

    # ---------------------------------------------------------------- Ports
    ports = common.port_rows(r)
    if r.hosts:
        n_hosts = len({p.ip for p in ports})
        console.print(_section("Open ports", f"{len(ports)} on {n_hosts} host(s), {len(r.hosts)} scanned"))
        if ports:
            t = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
            for col, style in (("Host", "bold"), ("IP", "dim"), ("Port", "green"), ("Service", "cyan"),
                               ("Version", "")):
                t.add_column(col, style=style, overflow="fold")
            last_ip = None
            for p in ports:
                same = p.ip == last_ip
                t.add_row("" if same else p.host, "" if same else p.ip, f"{p.port}/{p.proto}",
                          p.service, p.version)
                last_ip = p.ip
            console.print(t)
        else:
            console.print("  no open ports found")
        for e in common.scan_errors(r):
            console.print(f"  [yellow]![/yellow] {e}")

    # ---------------------------------------------------------------- Subdomains
    subs = common.in_scope_subs(r)
    if r.subs:
        live = sum(bool(s.live_urls) for s in subs)
        console.print(_section("Subdomains", f"{len(subs)} in scope, {live} with a website"))
        if subs:
            t = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
            t.add_column("Subdomain", style="bold", overflow="fold")
            t.add_column("IP", style="dim", overflow="fold")
            t.add_column("Web", overflow="fold")
            if any(s.hosting for s in subs):
                t.add_column("Hosting", style="yellow", overflow="fold")
            for s in subs:
                web = " ".join(u.split("://")[0] for u in s.live_urls) or "-"
                row = [s.name, ", ".join(s.ips[:3]) + (" …" if len(s.ips) > 3 else ""), web]
                if len(t.columns) == 4:
                    row.append(s.hosting.replace("CNAME -> ", ""))
                t.add_row(*row)
            console.print(t)

    # ---------------------------------------------------------------- Findings
    if r.files:
        counts = common.severity_counts(r)
        console.print(_section("Exposed files & paths",
                               f"{counts['high']} high · {counts['medium']} medium · {counts['low']} low · "
                               f"{counts['info']} info"))
        fs = common.findings(r, include_info=verbose)
        if fs:
            t = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
            t.add_column("Sev", no_wrap=True)
            t.add_column("Code", justify="right")
            t.add_column("Size", justify="right", style="dim")
            t.add_column("URL", overflow="fold")
            t.add_column("Note", style="dim", overflow="fold")
            for f in fs:
                t.add_row(Text(f" {f.severity.upper()} ", style=SEV_STYLE.get(f.severity, "")),
                          str(f.status or "-"), _size(f.size), common.short_url(f.url), f.note or "")
            console.print(t)
        else:
            console.print("  nothing notable found")
        archived = sum(len(hf.archived) for hf in r.files)
        if archived:
            console.print(f"  [dim]{archived} interesting archived URL(s) listed in the report[/dim]")

    # ---------------------------------------------------------------- Subdomain takeover
    tko = common.takeovers(r)
    if tko:
        t = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
        t.add_column("Subdomain", style="bold")
        t.add_column("Finding", overflow="fold")
        for name, note in tko:
            t.add_row(name, note)
        console.print()
        console.print(Panel(t, title="[bold red]⚠ Possible subdomain takeover", border_style="red",
                            box=box.ROUNDED))

    # ---------------------------------------------------------------- CVEs
    if r.vulns:
        c = common.cve_counts(r)
        total = sum(c[s] for s in common.CVE_SEV)
        console.print(_section("Possible vulnerabilities (version-based)",
                               f"{c['critical']} critical · {c['high']} high · {c['medium']} medium"
                               + (f" · {c['kev']} KEV ⚠" if c['kev'] else "")))
        rows = [row for row in common.vuln_rows(r)
                if verbose or row[1].kev or row[1].severity in ("critical", "high")]
        if rows:
            t = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
            for col in ("Sev", "CVSS", "CVE", "Service", "Where", "KEV", "EPSS"):
                t.add_column(col, overflow="fold")
            cstyle = {"critical": "bold white on red", "high": "red", "medium": "yellow", "low": "cyan"}
            for sv, cve in rows[:40]:
                t.add_row(Text(cve.severity.upper(), style=cstyle.get(cve.severity, "dim")),
                          f"{cve.cvss:.1f}" if cve.cvss else "-", cve.id,
                          f"{sv.product} {sv.version}", sv.where,
                          Text("YES", style="bold red") if cve.kev else "",
                          f"{cve.epss:.0%}" if cve.epss is not None else "")
            console.print(t)
            if not verbose and total > len(rows):
                console.print(f"  [dim]+ {total - len(rows)} lower-severity CVE(s) in the report[/dim]")
        elif total:
            console.print(f"  [dim]{total} lower-severity CVE(s) in the report[/dim]")
        else:
            console.print("  no version-based CVE matches")
        console.print("  [dim]version-based: verify before relying on these[/dim]")

    # ---------------------------------------------------------------- JS secrets
    secrets = common.js_findings(r, "secret")
    endpoints = common.js_findings(r, "endpoint")
    if secrets or endpoints:
        console.print(_section("JavaScript analysis",
                               f"{len(secrets)} secret(s), {len(endpoints)} endpoint(s)"))
        for f in secrets:
            console.print(f"  [bold red]{f.detail}[/bold red]: {f.value}  [dim]{common.short_url(f.url)}[/dim]")
        if endpoints:
            console.print(f"  [dim]{len(endpoints)} endpoint(s) extracted - listed in the report[/dim]")

    # ---------------------------------------------------------------- Email & hardening
    em = common.email_security(r)
    zt = common.zone_transfers(r)
    hdr = common.sec_header_rows(r)
    tls = common.tls_issue_rows(r)
    if em or zt or hdr or tls:
        console.print(_section("Hardening"))
        if zt:
            for z in zt:
                console.print(f"  [bold red]DNS zone transfer allowed[/bold red] by {z.nameserver}: "
                              f"{z.records} records exposed")
        if em and em.issues:
            console.print(f"  [yellow]Email spoofing:[/yellow] SPF={em.spf_policy or 'none'} "
                          f"DMARC={em.dmarc_policy or 'none'}")
            for i in em.issues:
                console.print(f"    [dim]- {i}[/dim]")
        if hdr:
            med = sum(1 for _, _, sev, _ in hdr if sev == "medium")
            console.print(f"  Security headers: {len(hdr)} issue(s) ({med} medium) - see report")
        for url, issues in tls:
            console.print(f"  [yellow]TLS[/yellow] {common.short_url(url)}: {'; '.join(issues)}")

    # ---------------------------------------------------------------- Blocking
    blocks = common.block_rows(r)
    if blocks:
        t = Table(box=box.SIMPLE_HEAD, show_edge=False, pad_edge=False)
        for col in ("Host", "Stage", "State", "Why", "What the tool did"):
            t.add_column(col, overflow="fold")
        colors = {"blocked": "bold red", "suspected": "yellow", "throttled": "cyan"}
        for host, stage, state, why, action in blocks:
            t.add_row(host, stage, Text(state.upper(), style=colors.get(state, "")), why, action)
        console.print()
        console.print(Panel(Group(t, Text(common.BLOCK_ADVICE, style="dim")),
                            title="[bold red]⚠ Firewall / WAF blocking detected", border_style="red",
                            box=box.ROUNDED))

    # ---------------------------------------------------------------- Footer
    skipped = common.not_scanned(r)
    footer = []
    if skipped:
        footer.append(f"{len(skipped)} host(s) not scanned (out of scope / unresolved)")
    if r.warnings:
        footer.append(f"{len(r.warnings)} note(s)")
    tools = [w for w in r.warnings if "not found in PATH" in w]
    lines = [Text("  " + " · ".join(footer) + " → see report appendix", style="dim")] if footer else []
    lines += [Text(f"  ! {w}", style="yellow") for w in tools]
    if run_dir:
        lines.append(Text.assemble(("  Report: ", "bold"), (str(run_dir / "report.md"), "green"),
                                   ("  (+ report.json)", "dim")))
    if lines:
        console.print()
        console.print(Group(*lines))


def _size(n: int | None) -> str:
    if n is None:
        return "-"
    for unit in ("B", "K", "M", "G"):
        if n < 1024:
            return f"{n}{unit}" if unit == "B" else f"{n:.0f}{unit}"
        n /= 1024
    return f"{n:.0f}T"
