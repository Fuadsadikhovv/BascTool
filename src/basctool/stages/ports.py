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


def build_nmap_args(ctx: Context, ip: str, root: bool, force_pn: bool = False) -> list[str]:
    n = ctx.cfg.nmap
    args = ["nmap", "-sS" if root else "-sT", "-sV", f"-{n.timing.lstrip('-')}",
            "-p", ctx.cfg.port_spec(), "-oX", "-", "--open", "--reason",
            "--host-timeout", n.host_timeout, "--max-retries", str(n.max_retries)]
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
                cpe=[c.text for c in p.findall("service/cpe") if c.text],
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
    hs = await _nmap_once(ctx, ip, nmap_path, force_pn=False)
    # Many hosts drop ping probes; nmap then reports them down and scans nothing.
    if not ctx.cfg.nmap.pn and hs.status == "down" and not hs.ports:
        hs = await _nmap_once(ctx, ip, nmap_path, force_pn=True)
    return hs


async def _nmap_once(ctx: Context, ip: str, nmap_path: str, force_pn: bool) -> HostScan:
    root = is_root()
    args = build_nmap_args(ctx, ip, root, force_pn)
    args[0] = nmap_path
    timeout = _duration_seconds(ctx.cfg.nmap.host_timeout) * 1.2 + 60
    res = await run_cmd(args, timeout=timeout)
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
    if hs.filtered >= max(10, total // 2):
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
        alert(f"{t.host}: port scan skipped - no in-scope IPs"
              + (" (CDN/third-party; use --all-assets)" if any("third-party" in w for w in rejected.values()) else ""))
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
