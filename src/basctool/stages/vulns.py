"""Stage 5 - version-based CVE lookup for the services found in earlier stages."""

from __future__ import annotations

import re

from ..console import alert, detail, good, info, progress, warn
from ..context import Context
from ..cve import CVEClient, build_cpe, clean_version, cpe_for_port
from ..models import ServiceVuln
from ..net import bounded_gather

# Parse "nginx/1.24.0" or "Apache/2.4.49 (Ubuntu)" from Server / X-Powered-By headers.
_HDR = re.compile(r"^([A-Za-z][A-Za-z0-9 ._/+-]*?)[/ ]v?(\d+(?:\.\d+){1,3}[a-z]?)")


def parse_server_header(value: str | None) -> tuple[str, str] | None:
    if not value:
        return None
    m = _HDR.match(value.strip())
    if not m:
        return None
    return m.group(1).strip(), m.group(2)


def collect_services(ctx: Context) -> list[ServiceVuln]:
    """Build one ServiceVuln per distinct CPE from port scans and HTTP fingerprints."""
    by_cpe: dict[str, ServiceVuln] = {}

    def add(cpe: str | None, product: str, version: str, where: str) -> None:
        if not cpe:
            return
        sv = by_cpe.get(cpe)
        if sv is None:
            by_cpe[cpe] = ServiceVuln(where=where, product=product, version=version, cpe=cpe)
        elif where not in sv.where:
            sv.where += f", {where}"

    for ip, hs in ctx.result.hosts.items():
        label = hs.hostnames[0] if hs.hostnames else ip
        for p in hs.ports:
            cpe = cpe_for_port(p.cpe, p.product, p.version)
            ver = clean_version(p.version)
            if cpe and ver:
                add(cpe, p.product or cpe.split(":")[4], ver, f"{label}:{p.port}")

    if ctx.result.info:
        for fp in ctx.result.info.http:
            for header in (fp.server, fp.powered_by):
                parsed = parse_server_header(header)
                if parsed:
                    product, version = parsed
                    add(build_cpe(product, version), product, version, fp.final_url or fp.url)
    return list(by_cpe.values())


async def run(ctx: Context) -> list[ServiceVuln]:
    services = collect_services(ctx)
    ctx.result.vulns = services
    if not services:
        warn("no software versions were identified (run the 'ports' stage, ideally with nmap) - "
             "nothing to match against CVEs")
        return services
    info(f"Checking {len(services)} service version(s) against NVD")
    if not ctx.cfg.api_keys.get("nvd") and len(services) > 5:
        info(f"no NVD API key: lookups are paced to NVD's public limit (~{len(services) * 7}s)")
    client = CVEClient(ctx.net, ctx.cfg.api_keys.get("nvd"))
    with progress() as prog:
        task = prog.add_task("cve lookup", total=len(services))

        async def one(sv: ServiceVuln) -> None:
            found = await client.lookup(sv.cpe)
            if found is None:
                failed.append(sv)
                sv.note = "NVD lookup failed (unreachable or rate limited) - not checked"
            elif not found:
                sv.note = "no CVEs matched this exact version"
            sv.cves = found or []
            prog.advance(task)

        failed: list[ServiceVuln] = []
        await bounded_gather(services, one, limit=2)  # CVEClient paces requests to NVD's limit
    if failed:
        warn(f"NVD lookup failed for {len(failed)} of {len(services)} service(s) - "
             "check network access to services.nvd.nist.gov, or set an NVD API key")

    for sv in services:
        sv.note = sv.note or "version-based match - verify (a patched build may keep this version string)"
    _print(ctx, services)
    ctx.checkpoint()
    return services


def _print(ctx: Context, services: list[ServiceVuln]) -> None:
    from rich.table import Table

    total = sum(len(s.cves) for s in services)
    kev = sum(1 for s in services for c in s.cves if c.kev)
    if not total:
        good("no version-based CVE matches")
        return
    good(f"{total} possible CVE(s) across {sum(1 for s in services if s.cves)} service(s)"
         + (f", {kev} actively exploited (KEV)" if kev else ""))
    if kev:
        alert(f"{kev} CVE(s) are in CISA's Known Exploited Vulnerabilities list - prioritise these")
    tbl = Table(show_edge=False)
    for col in ("Sev", "CVSS", "CVE", "Service", "Where", "KEV", "EPSS"):
        tbl.add_column(col, overflow="fold")
    for sv in services:
        for c in sv.cves:
            tbl.add_row(c.severity, f"{c.cvss:.1f}" if c.cvss else "-", c.id,
                        f"{sv.product} {sv.version}", sv.where, "yes" if c.kev else "",
                        f"{c.epss:.0%}" if c.epss is not None else "")
    detail(tbl)
