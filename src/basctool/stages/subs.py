"""Stage 3 - subdomain discovery (passive + optional DNS brute force), scope triage,
live HTTP check and per-IP-deduplicated port scans of in-scope subdomains."""

from __future__ import annotations

import asyncio
import json
import secrets
from importlib import resources
from pathlib import Path

import httpx
from rich.table import Table

from ..console import alert, detail, good, info, progress, warn
from ..context import Context
from ..models import Subdomain, SubsResult
from ..net import bounded_gather
from ..takeover import detect_takeover, is_candidate
from ..target import TargetError, normalize_hostname
from ..tools import run_cmd, which


# =========================================================================== parsers
def clean_name(name: str, base: str) -> str | None:
    """Normalize a discovered name; return None unless it is `base` or below it."""
    name = name.strip().lower().lstrip("*.").rstrip(".")
    if not name or " " in name or "@" in name:
        return None
    try:
        name = normalize_hostname(name)
    except TargetError:
        return None
    return name if name == base or name.endswith("." + base) else None


def parse_crtsh(data: list[dict], base: str) -> set[str]:
    out: set[str] = set()
    for entry in data or []:
        for field in ("name_value", "common_name"):
            for n in str(entry.get(field) or "").splitlines():
                c = clean_name(n, base)
                if c:
                    out.add(c)
    return out


def parse_subfinder(text: str, base: str) -> set[str]:
    """subfinder -oJ (JSON lines) or plain one-host-per-line output."""
    out: set[str] = set()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        host = line
        if line.startswith("{"):
            try:
                host = json.loads(line).get("host", "")
            except json.JSONDecodeError:
                continue
        c = clean_name(host, base)
        if c:
            out.add(c)
    return out


def parse_securitytrails(data: dict, base: str) -> set[str]:
    return {c for s in data.get("subdomains", []) if (c := clean_name(f"{s}.{base}", base))}


def parse_virustotal(data: dict, base: str) -> set[str]:
    return {c for item in data.get("data", []) if (c := clean_name(str(item.get("id", "")), base))}


def is_wildcard_hit(ips: list[str], wildcard_ips: set[str]) -> bool:
    """A brute-force answer is a wildcard artefact if all its IPs are wildcard IPs."""
    return bool(ips) and bool(wildcard_ips) and set(ips) <= wildcard_ips


def load_wordlist(path: str | None) -> list[str]:
    if path:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    else:
        text = resources.files("basctool.data").joinpath("subdomains-small.txt").read_text()
    words = []
    seen = set()
    for w in text.splitlines():
        w = w.strip().lower()
        if w and not w.startswith("#") and w not in seen:
            seen.add(w)
            words.append(w)
    return words


def group_by_ip(subs: list[Subdomain]) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {}
    for s in subs:
        for ip in s.scan_ips:
            groups.setdefault(ip, []).append(s.name)
    return groups


# =========================================================================== sources
async def src_crtsh(ctx: Context, base: str) -> set[str]:
    await ctx.net.limiter.acquire()
    try:
        r = await ctx.net.api.get("https://crt.sh/", params={"q": f"%.{base}", "output": "json"},
                                  timeout=60)
        if r.status_code != 200:
            warn(f"crt.sh returned HTTP {r.status_code}")
            return set()
        return parse_crtsh(r.json(), base)
    except (httpx.HTTPError, ValueError) as exc:
        warn(f"crt.sh failed: {type(exc).__name__}")
        return set()


async def src_subfinder(ctx: Context, base: str) -> set[str]:
    path = which("subfinder", "skipping subfinder passive sources")
    if not path:
        return set()
    res = await run_cmd([path, "-d", base, "-silent", "-oJ", "-timeout", str(int(ctx.cfg.timeout))],
                        timeout=600)
    if res.returncode != 0 and not res.stdout:
        warn(f"subfinder failed: {res.stderr.strip()[:200]}")
    return parse_subfinder(res.stdout, base)


async def src_securitytrails(ctx: Context, base: str) -> set[str]:
    key = ctx.cfg.api_keys.get("securitytrails")
    if not key:
        return set()
    await ctx.net.limiter.acquire()
    try:
        r = await ctx.net.api.get(f"https://api.securitytrails.com/v1/domain/{base}/subdomains",
                                  headers={"APIKEY": key})
        r.raise_for_status()
        return parse_securitytrails(r.json(), base)
    except (httpx.HTTPError, ValueError) as exc:
        warn(f"SecurityTrails failed: {type(exc).__name__}")
        return set()


async def src_virustotal(ctx: Context, base: str, max_pages: int = 5) -> set[str]:
    key = ctx.cfg.api_keys.get("virustotal")
    if not key:
        return set()
    out: set[str] = set()
    url: str | None = f"https://www.virustotal.com/api/v3/domains/{base}/subdomains?limit=40"
    try:
        for _ in range(max_pages):
            if not url:
                break
            await ctx.net.limiter.acquire()
            r = await ctx.net.api.get(url, headers={"x-apikey": key})
            r.raise_for_status()
            data = r.json()
            out |= parse_virustotal(data, base)
            url = (data.get("links") or {}).get("next")
    except (httpx.HTTPError, ValueError) as exc:
        warn(f"VirusTotal failed: {type(exc).__name__}")
    return out


def src_cert_sans(ctx: Context, base: str) -> set[str]:
    out: set[str] = set()
    if ctx.result.info:
        for fp in ctx.result.info.http:
            if fp.tls:
                out |= {c for n in fp.tls.sans if (c := clean_name(n, base))}
    return out


async def detect_wildcard(ctx: Context, base: str) -> set[str]:
    ips: set[str] = set()
    for _ in range(3):
        probe = f"{secrets.token_hex(8)}.{base}"
        ips |= set(await ctx.dns.resolve_ips(probe))
    return ips


async def brute_force(ctx: Context, base: str, wildcard_ips: set[str]) -> set[str]:
    words = load_wordlist(ctx.wordlist or ctx.cfg.wordlist_subs)
    found: set[str] = set()
    info(f"DNS brute force: {len(words)} words against {base} (rate {ctx.cfg.dns_rate}/s)")
    with progress() as prog:
        task = prog.add_task("dns brute", total=len(words))

        async def one(word: str) -> None:
            name = clean_name(f"{word}.{base}", base)
            if not name:
                return
            ips = await ctx.dns.resolve_ips(name)
            if ips and not is_wildcard_hit(ips, wildcard_ips):
                found.add(name)

        await bounded_gather(words, one, limit=ctx.cfg.concurrency * 4, on_done=lambda: prog.advance(task))
    return found


# =========================================================================== live check
async def probe_live(ctx: Context, name: str) -> list[str]:
    live = []
    for scheme in ("https", "http"):
        url = f"{scheme}://{name}/"
        try:
            await ctx.net.get_capped(url, 0)
            live.append(url)
        except httpx.HTTPError:
            continue
    return live


async def _grab_body(ctx: Context, name: str) -> str:
    for scheme in ("https", "http"):
        try:
            resp, body = await ctx.net.get_capped(f"{scheme}://{name}/", 8192, text_only=False)
            if body:
                return body.decode("latin-1", errors="replace")
        except httpx.HTTPError:
            continue
    return ""


# =========================================================================== stage
def base_domains(ctx: Context) -> list[str]:
    t = ctx.result.target
    roots = ctx.scope.domains | ctx.scope.wildcards | ctx.scope.exact
    if t.kind == "domain":
        covering = [d for d in roots if t.host == d or t.host.endswith("." + d)]
        return [min(covering, key=len)] if covering else [t.host]
    return sorted(ctx.scope.domains | ctx.scope.wildcards)


async def enumerate_base(ctx: Context, base: str, out: SubsResult) -> dict[str, set[str]]:
    sources: dict[str, set[str]] = {}
    info(f"Passive enumeration for {base}")
    crt, sf, st, vt = await asyncio.gather(
        src_crtsh(ctx, base), src_subfinder(ctx, base), src_securitytrails(ctx, base), src_virustotal(ctx, base))
    sources.update({"crt.sh": crt, "subfinder": sf, "securitytrails": st, "virustotal": vt,
                    "cert-san": src_cert_sans(ctx, base)})
    if ctx.brute:
        wildcard = await detect_wildcard(ctx, base)
        if wildcard:
            warn(f"wildcard DNS on *.{base} -> {', '.join(sorted(wildcard))}; filtering brute results")
            out.wildcard_ips = sorted(set(out.wildcard_ips) | wildcard)
        sources["bruteforce"] = await brute_force(ctx, base, wildcard)
    for name, found in sources.items():
        if found:
            detail(f"    {name}: {len(found)}")
    return sources


async def run(ctx: Context) -> SubsResult:
    out = SubsResult()
    names: dict[str, set[str]] = {}
    t = ctx.result.target
    for base in base_domains(ctx):
        for src, found in (await enumerate_base(ctx, base, out)).items():
            for n in found:
                names.setdefault(n, set()).add(src)
    if t.kind == "domain":
        names.pop(t.host, None)  # the target itself is covered by stages 1/2/4

    info(f"Resolving and triaging {len(names)} unique name(s)")
    subs: list[Subdomain] = []

    async def triage(name: str) -> Subdomain:
        res = await ctx.resolve(name)
        sub = Subdomain(name=name, sources=sorted(names[name]), ips=res.ips, cnames=res.cnames,
                        hosting=res.third_party_reason if res.third_party else "")
        d = await ctx.decide(name)
        sub.in_scope, sub.scope_reason = d.allowed, d.reason
        if not d.allowed and d.reason != "does not resolve":
            ctx.mark_out_of_scope(f"{name}: {d.reason}")
        return sub

    with progress() as prog:
        task = prog.add_task("resolve", total=len(names))
        results = await bounded_gather(sorted(names), triage, limit=ctx.cfg.concurrency * 4,
                                       on_done=lambda: prog.advance(task))
    subs = [r for r in results if isinstance(r, Subdomain)]

    # Live HTTP(S) check - only for hosts we are allowed to touch.
    httpable = [s for s in subs if s.ips]
    with progress() as prog:
        task = prog.add_task("live http check", total=len(httpable))

        async def live(sub: Subdomain) -> None:
            ok, _ = await ctx.may_http(sub.name)
            if ok:
                sub.live_urls = await probe_live(ctx, sub.name)

        await bounded_gather(httpable, live, limit=ctx.cfg.concurrency, on_done=lambda: prog.advance(task))

    # Subdomain takeover: names whose CNAME points at a third-party service.
    # Scope: the HTTP fingerprint request goes through the same gate as the live check. A name that
    # was classified third-party (its CNAME points at the provider) gets the DNS-only check:
    # a dangling CNAME is detected from resolution alone, without contacting the provider.
    candidates = [s for s in subs if ctx.scope.host_in_scope(s.name) and is_candidate(s.cnames)]
    if candidates:
        info(f"Checking {len(candidates)} name(s) for subdomain takeover")

        async def tko(sub: Subdomain) -> None:
            body = ""
            if sub.ips and (await ctx.may_http(sub.name))[0]:
                body = await _grab_body(ctx, sub.name)
            note = detect_takeover(sub.cnames, body, resolves=bool(sub.ips))
            if note:
                sub.takeover = note
                alert(f"possible subdomain takeover: {sub.name} - {note}")

        await bounded_gather(candidates, tko, limit=ctx.cfg.concurrency)

    # Port scan every in-scope subdomain, deduplicated by IP.
    for sub in subs:
        if sub.in_scope:
            sub.scan_ips, _ = await ctx.scannable_ips(sub.name)
    out.subdomains = sorted(subs, key=lambda s: (not s.in_scope, s.name))
    ctx.result.subs = out
    ctx.checkpoint()
    print_subs(out)

    if "ports" in ctx.stages:
        from . import ports

        await ports.scan_many(ctx, group_by_ip(out.subdomains))
    return out


def print_subs(out: SubsResult) -> None:
    if not out.subdomains:
        detail("  no subdomains found")
        return
    tbl = Table(title=f"Subdomains ({len(out.subdomains)})", show_edge=False)
    for col in ("name", "IPs", "scope", "live", "sources"):
        tbl.add_column(col, overflow="fold")
    for s in out.subdomains:
        scope = "[green]in[/green]" if s.in_scope else f"[red]out[/red] ({s.scope_reason})"
        tbl.add_row(s.name, ", ".join(s.ips[:4]) or "-", scope, " ".join(s.live_urls) or "-", ",".join(s.sources))
    detail(tbl)
    good(f"{sum(s.in_scope for s in out.subdomains)} in scope, "
         f"{sum(bool(s.live_urls) for s in out.subdomains)} live")
