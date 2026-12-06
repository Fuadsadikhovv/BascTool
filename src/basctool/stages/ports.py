"""Stage 2 - port & service scan (nmap XML, with a polite Python connect-scan fallback)."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import socket
import xml.etree.ElementTree as ET

from rich.table import Table

from ..console import alert, detail, good, info, progress, warn
from ..config import compress_ports
from ..context import Context
from ..models import HostScan, Port
from ..net import RateLimiter, bounded_gather
from ..tools import run_cmd, which


# =========================================================================== nmap
def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _duration_seconds(value: str) -> float:
    m = re.fullmatch(r"(\d+(?:\.\d+)?)(ms|s|m|h)?", value.strip())
    if not m:
        return 1800.0
    n, unit = float(m.group(1)), m.group(2) or "s"
    return n * {"ms": 0.001, "s": 1, "m": 60, "h": 3600}[unit]


def build_nmap_args(ctx: Context, ip: str, root: bool, force_pn: bool = False,
                    ports: list[int] | None = None, version: bool = True,
                    host_timeout: str | None = None) -> list[str]:
    n = ctx.cfg.nmap
    args = ["nmap", "-sS" if root else "-sT"]
    if version:
        args.append("-sV")
        if n.version_light and not any(a.startswith("--version-") for a in n.extra_args):
            args.append("--version-light")
    args += [f"-{n.timing.lstrip('-')}",
             "-p", compress_ports(ports) if ports else ctx.cfg.port_spec(), "-oX", "-", "--open", "--reason",
             "--host-timeout", host_timeout or n.host_timeout, "--max-retries", str(n.max_retries)]
    if n.max_rate:
        args += ["--max-rate", str(n.max_rate)]
    if n.pn or force_pn:
        args.append("-Pn")
    if ipaddress.ip_address(ip).version == 6:
        args.append("-6")
    args += list(n.extra_args)
    args.append(ip)
    return args


def parse_nmap_xml(xml_text: str) -> list[HostScan]:
    """Parse `nmap -oX` output into HostScan objects."""
    root = ET.fromstring(xml_text)
    hosts: list[HostScan] = []
    for h in root.findall("host"):
        addr = next((a.get("addr") for a in h.findall("address")
                     if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if not addr:
            continue
        status = h.find("status")
        hs = HostScan(ip=addr, status=status.get("state", "unknown") if status is not None else "unknown")
        if h.get("timedout") == "true":
            hs.error = "nmap host timeout reached - results incomplete (raise nmap.host_timeout)"
        hs.hostnames = [n.get("name") for n in h.findall("hostnames/hostname") if n.get("name")]
        for ep in h.findall("ports/extraports"):
            if ep.get("state") in ("filtered", "open|filtered"):
                hs.filtered += int(ep.get("count", 0) or 0)
        for p in h.findall("ports/port"):
            state = p.find("state")
            svc = p.find("service")
            hs.ports.append(Port(
                port=int(p.get("portid", 0)),
                protocol=p.get("protocol", "tcp"),
                state=state.get("state", "unknown") if state is not None else "unknown",
                service=_svc_name(svc),
                product=svc.get("product") if svc is not None else None,
                version=svc.get("version") if svc is not None else None,
                extrainfo=svc.get("extrainfo") if svc is not None else None,
            ))
        hs.filtered += sum(1 for p in hs.ports if p.state in ("filtered", "open|filtered"))
        hs.ports = [p for p in hs.ports if p.state not in ("filtered", "closed")]
        hs.ports.sort(key=lambda x: (x.protocol, x.port))
        hosts.append(hs)
    return hosts


def _svc_name(svc) -> str | None:
    if svc is None:
        return None
    name = svc.get("name")
    if name and svc.get("tunnel") == "ssl":
        name = f"ssl/{name}"
    return name


async def nmap_scan(ctx: Context, ip: str, nmap_path: str) -> HostScan:
    if not ctx.cfg.nmap.staged:
        hs, _ = await _nmap_single(ctx, ip, nmap_path, ports=None, version=True)
        return hs
    return await nmap_staged(ctx, ip, nmap_path)


async def _nmap_single(ctx: Context, ip: str, nmap_path: str, ports: list[int] | None, version: bool,
                       label: str = "") -> tuple[HostScan, bool]:
    """One nmap run, retried with -Pn when the host looks down (many hosts drop ping).

    Returns the result and whether -Pn was needed."""
    hs = await _nmap_once(ctx, ip, nmap_path, force_pn=False, ports=ports, version=version, label=label)
    if not ctx.cfg.nmap.pn and hs.status == "down" and not hs.ports:
        return await _nmap_once(ctx, ip, nmap_path, force_pn=True, ports=ports, version=version,
                                label=label), True
    return hs, False


async def nmap_staged(ctx: Context, ip: str, nmap_path: str) -> HostScan:
    """Fast, hang-resistant scan.

    1. Most popular ports first (default top 100), open-port discovery only (no -sV).
    2. If the firewall filtered all of them and nothing is open, stop there. Otherwise scan
       the remaining ports (still no -sV). A timeout there keeps the first pass's results.
    3. Run -sV (light) only on the open ports, with its own short timeout. If it times out,
       the open ports are still reported, just without versions.
    """
    n = ctx.cfg.nmap
    ordered = ctx.cfg.ports_by_popularity()
    k = max(1, n.first_chunk)
    first, rest = ordered[:k], ordered[k:]

    hs, pn_needed = await _nmap_single(ctx, ip, nmap_path, first, version=False,
                                       label=f"top {len(first)} ports")
    if hs.status == "unknown" and hs.error:  # nmap failed or timed out on the small pass: give up
        return hs
    notes: list[str] = []
    errors: list[str] = []
    if hs.error:  # e.g. host timeout inside nmap
        errors.append(f"top {len(first)} ports: {hs.error}")
        hs.error = None

    if rest:
        all_filtered = not hs.ports and (hs.status == "down" or hs.filtered >= len(first) * 0.9)
        if all_filtered and n.skip_rest_if_filtered:
            notes.append(f"firewall filtered all of the {len(first)} most popular ports, so the other "
                         f"{len(rest)} were skipped (set nmap.skip_rest_if_filtered: false to scan them anyway)")
            info(f"{ip}: firewall filters the top {len(first)} ports - skipping the other {len(rest)}")
        else:
            more = await _nmap_once(ctx, ip, nmap_path, force_pn=pn_needed, ports=rest, version=False,
                                    label=f"remaining {len(rest)} ports")
            if more.error:
                errors.append(f"remaining {len(rest)} ports: {more.error} - only the top "
                              f"{len(first)} ports are complete")
            _merge(hs, more)

    if hs.ports:
        open_ports = [p.port for p in hs.ports]
        ver = await _nmap_once(ctx, ip, nmap_path, force_pn=True, ports=open_ports, version=True,
                               host_timeout=n.version_timeout,
                               label=f"versions of {len(open_ports)} open port(s)")
        if ver.error or not ver.ports:
            notes.append(f"version detection: {ver.error or 'no answer'} - ports listed without versions")
        else:
            by_port = {p.port: p for p in ver.ports}
            hs.ports = [by_port.get(p.port, p) for p in hs.ports]
            hs.hostnames = sorted(set(hs.hostnames) | set(ver.hostnames))
    hs.error = "; ".join(errors) or None
    hs.note = "; ".join(notes) or None
    return hs


def _merge(into: HostScan, other: HostScan) -> None:
    seen = {(p.protocol, p.port) for p in into.ports}
    into.ports += [p for p in other.ports if (p.protocol, p.port) not in seen]
    into.ports.sort(key=lambda x: (x.protocol, x.port))
    into.filtered += other.filtered
    into.hostnames = sorted(set(into.hostnames) | set(other.hostnames))
    if other.status == "up" or into.ports:
        into.status = "up"


async def _nmap_once(ctx: Context, ip: str, nmap_path: str, force_pn: bool, ports: list[int] | None = None,
                     version: bool = True, host_timeout: str | None = None, label: str = "") -> HostScan:
    root = is_root()
    args = build_nmap_args(ctx, ip, root, force_pn, ports=ports, version=version, host_timeout=host_timeout)
    args[0] = nmap_path
    timeout = _duration_seconds(host_timeout or ctx.cfg.nmap.host_timeout) * 1.2 + 60
    what = f"{ip}" + (f" ({label})" if label else "")

    limit_min = _duration_seconds(host_timeout or ctx.cfg.nmap.host_timeout) / 60

    def beat(elapsed: float) -> None:
        info(f"nmap still running on {what}: {elapsed / 60:.0f} of max {limit_min:.0f} min")

    res = await run_cmd(args, timeout=timeout, heartbeat=beat, every=120)
    scanner = "nmap-syn" if root else "nmap-connect"
    if res.timed_out:
        return HostScan(ip=ip, scanner=scanner, status="unknown", error="nmap timed out")
    if res.returncode != 0 or not res.stdout.strip():
        return HostScan(ip=ip, scanner=scanner, status="unknown",
                        error=f"nmap exit {res.returncode}: {res.stderr.strip()[:300]}")
    try:
        parsed = parse_nmap_xml(res.stdout)
    except ET.ParseError as exc:
        return HostScan(ip=ip, scanner=scanner, status="unknown", error=f"bad nmap XML: {exc}")
    if not parsed:
        return HostScan(ip=ip, scanner=scanner, status="down",
                        error=None if not (ctx.cfg.nmap.pn or force_pn) else "host did not respond")
    hs = parsed[0]
    hs.scanner = scanner
    return hs


# =========================================================================== fallback
async def _probe(ip: str, port: int, timeout: float, limiter: RateLimiter) -> Port | None:
    await limiter.acquire()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    banner = b""
    try:
        banner = await asyncio.wait_for(reader.read(256), timeout=min(timeout, 2.0))
    except (OSError, asyncio.TimeoutError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
    try:
        service = socket.getservbyport(port, "tcp")
    except OSError:
        service = None
    text = banner.decode(errors="replace").strip().splitlines()[0][:120] if banner.strip() else None
    return Port(port=port, protocol="tcp", state="open", service=service, extrainfo=text)


async def connect_scan(ctx: Context, ip: str, ports: list[int] | None = None) -> HostScan:
    ports = ports or ctx.cfg.port_list()
    limiter = RateLimiter(float(ctx.cfg.nmap.max_rate or 50))
    timeout = min(ctx.cfg.timeout, 3.0)
    results = await bounded_gather(ports, lambda p: _probe(ip, p, timeout, limiter),
                                   limit=max(10, ctx.cfg.concurrency * 4))
    open_ports = [r for r in results if isinstance(r, Port)]
    return HostScan(ip=ip, scanner="python-connect", status="up" if open_ports else "unknown",
                    ports=sorted(open_ports, key=lambda p: p.port))


# =========================================================================== stage
async def scan_ip(ctx: Context, ip: str, hostnames: list[str]) -> HostScan:
    nmap_path = which("nmap", "falling back to slower Python TCP connect scan (no versions)")
    hs = await nmap_scan(ctx, ip, nmap_path) if nmap_path else await connect_scan(ctx, ip)
    hs.hostnames = sorted(set(hs.hostnames) | set(hostnames))
    total = len(ctx.cfg.port_list())
    if hs.filtered >= max(10, total // 2) and not hs.note:
        hs.note = (f"firewall is filtering {hs.filtered} of {total} ports - some open ports may be hidden "
                   "(try from another network/IP or ask the client)")
    return hs


async def scan_many(ctx: Context, targets: dict[str, list[str]]) -> None:
    """Scan IP -> hostnames map, skipping IPs already scanned (dedupe + resume)."""
    todo = {ip: names for ip, names in targets.items() if ip not in ctx.result.hosts}
    for ip, names in targets.items():
        if ip in ctx.result.hosts:
            hs = ctx.result.hosts[ip]
            hs.hostnames = sorted(set(hs.hostnames) | set(names))
    if not todo:
        return
    info(f"Port scanning {len(todo)} IP(s), concurrency {ctx.cfg.scan_concurrency}")
    with progress() as prog:
        task = prog.add_task("port scan", total=len(todo))

        async def one(item: tuple[str, list[str]]) -> None:
            ip, names = item
            try:
                hs = await scan_ip(ctx, ip, names)
            except Exception as exc:  # keep going on per-host failures
                hs = HostScan(ip=ip, hostnames=names, status="unknown", error=f"{type(exc).__name__}: {exc}")
            ctx.result.hosts[ip] = hs
            ctx.checkpoint()
            prog.advance(task)
            print_host(hs)

        await bounded_gather(list(todo.items()), one, limit=ctx.cfg.scan_concurrency)


async def run(ctx: Context) -> None:
    t = ctx.result.target
    ok, rejected = await ctx.scannable_ips(t.host)
    for ip, why in rejected.items():
        warn(f"not scanning {ip} ({t.host}): {why}")
        ctx.mark_out_of_scope(f"{ip} ({t.host}): {why}")
    if not ok:
        behind_cdn = any("third-party" in w for w in rejected.values())
        alert(f"{t.host}: port scan skipped - no in-scope IPs"
              + (" (it sits behind a CDN/WAF, so nmap would only see the CDN's edge servers). "
                 "If the origin server's IP is in your scope, scan it directly: basctool <origin-ip> -s <scope>; "
                 "or use --all-assets if your authorization covers the CDN" if behind_cdn else ""))
        return
    names = [] if t.kind == "ip" else [t.host]
    await scan_many(ctx, {ip: names for ip in ok})


def print_host(hs: HostScan) -> None:
    label = f"{hs.ip}" + (f" ({', '.join(hs.hostnames[:3])})" if hs.hostnames else "")
    if hs.error:
        warn(f"{label}: {hs.error}")
    if not hs.ports:
        detail(f"  {label}: no open ports found [{hs.scanner}]")
        return
    good(f"{label}: {len(hs.ports)} open port(s) [{hs.scanner}]")
    tbl = Table(show_edge=False, pad_edge=False)
    for col in ("port", "proto", "state", "service", "product", "version", "extra"):
        tbl.add_column(col)
    for p in hs.ports:
        tbl.add_row(str(p.port), p.protocol, p.state, p.service or "", p.product or "",
                    p.version or "", p.extrainfo or "")
    detail(tbl)
