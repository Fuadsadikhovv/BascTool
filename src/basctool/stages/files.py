"""Stage 4 - exposed files & archives per live in-scope host.

Only HEAD requests and capped GET "peeks" (first bytes, for signature / soft-404 checks)
are sent; file bodies are never downloaded. robots.txt, sitemap.xml and security.txt are
small text files and are read (capped) because parsing them is their purpose.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import httpx
from rich.table import Table

from ..blocking import detect_waf
from ..console import detail, good, info, progress, warn
from ..jsanalyze import extract_script_srcs, scan_js
from ..context import Context
from ..models import FileFinding, HostFiles, JSFinding
from ..net import bounded_gather
from ..tools import run_cmd, which

INTERESTING_EXT = (
    ".zip", ".tar.gz", ".tgz", ".tar", ".gz", ".rar", ".7z", ".bak", ".old", ".orig", ".swp",
    ".sql", ".db", ".sqlite", ".sqlite3", ".mdb", ".env", ".log", ".conf", ".config", ".cfg",
    ".ini", ".xml", ".json", ".yml", ".yaml", ".git", ".svn", ".ds_store", ".pem", ".key",
    ".p12", ".pfx", ".csv", ".xls", ".xlsx", ".backup",
)
INTERESTING_SEGMENTS = ("/.git/", "/.svn/", "/.ds_store", "/.env", "/.hg/")
TEXT_CAP = 262144  # robots/sitemap/security.txt read cap
PEEK = 512
FOUND_STATUSES = {200, 201, 204, 206, 301, 302, 303, 307, 308, 401, 403}
# Statuses a WAF also uses for block pages: such hits are re-checked with a small GET.
BLOCKABLE_STATUSES = {401, 403}
INDEX_OF = re.compile(r"<title>\s*Index of /|<h1>\s*Index of /|Directory listing for /", re.I)


# =========================================================================== parsers
def is_interesting(url: str) -> bool:
    path = urlsplit(url).path.lower()
    if any(seg in path + "/" for seg in INTERESTING_SEGMENTS):
        return True
    return path.endswith(INTERESTING_EXT)


def parse_wayback_cdx(data: list[list[str]]) -> list[dict[str, str]]:
    """CDX JSON: first row is the header."""
    if not data or len(data) < 2:
        return []
    header = data[0]
    return [dict(zip(header, row)) for row in data[1:] if len(row) == len(header)]


def parse_gau(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                line = json.loads(line).get("url", "")
            except json.JSONDecodeError:
                continue
        if line.startswith(("http://", "https://")):
            out.append(line)
    return out


def parse_robots(text: str) -> tuple[list[str], list[str]]:
    """Return (disallow/allow paths, sitemap URLs)."""
    paths: list[str] = []
    sitemaps: list[str] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, value = (p.strip() for p in line.split(":", 1))
        key = key.lower()
        if key in ("disallow", "allow") and value and value not in paths:
            paths.append(value)
        elif key == "sitemap" and value:
            sitemaps.append(value)
    return paths, sitemaps


def parse_sitemap(text: str) -> tuple[list[str], list[str]]:
    """Return (page URLs, nested sitemap URLs) from a sitemap or sitemap index."""
    try:
        root = ET.fromstring(text.encode() if isinstance(text, str) else text)
    except ET.ParseError:
        return [], []
    urls, nested = [], []
    for el in root.iter():
        if el.tag.endswith("}loc") or el.tag == "loc":
            loc = (el.text or "").strip()
            if not loc:
                continue
            parent_is_index = root.tag.endswith("sitemapindex")
            (nested if parent_is_index else urls).append(loc)
    return urls, nested


def parse_security_txt(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-----") or ":" not in line:
            continue
        key, value = (p.strip() for p in line.split(":", 1))
        if re.fullmatch(r"[A-Za-z-]+", key):
            out.setdefault(key.lower(), []).append(value)
    return out


def parse_ffuf(data: dict) -> list[FileFinding]:
    out = []
    for r in data.get("results", []):
        out.append(FileFinding(url=r.get("url", ""), source="brute", status=r.get("status"),
                               size=r.get("length"), content_type=r.get("content-type") or None))
    return out


def _load_path_list(filename: str) -> list[tuple[str, str | None]]:
    text = resources.files("basctool.data").joinpath(filename).read_text()
    out = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t", 1)
        out.append((parts[0].strip(), parts[1].strip() if len(parts) > 1 else None))
    return out


def load_common_paths() -> list[tuple[str, str | None]]:
    return _load_path_list("common_paths.txt")


def load_admin_paths() -> list[tuple[str, str | None]]:
    return _load_path_list("admin_paths.txt")


def load_dir_wordlist(path: str | None) -> list[str]:
    if path:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    else:
        text = resources.files("basctool.data").joinpath("dirs-small.txt").read_text()
    seen, out = set(), []
    for w in text.splitlines():
        w = w.strip().lstrip("/")
        if w and not w.startswith("#") and w not in seen:
            seen.add(w)
            out.append(w)
    return out


# =========================================================================== severity
HIGH_RX = re.compile(
    r"/\.git/|/\.svn/|/\.hg/|/\.bzr/|/\.env|\.sql$|\.db$|\.sqlite3?$|\.mdb$|\.bak$|\.old$|\.orig$|"
    r"\.swp$|backup|dump|\.zip$|\.tar$|\.tar\.gz$|\.tgz$|\.gz$|\.rar$|\.7z$|\.htpasswd|/\.ssh/|"
    r"/\.aws/|id_rsa|heapdump|actuator/env|\.pem$|\.key$|\.p12$|\.pfx$|wp-config|\.ds_store|"
    r"web\.config|appsettings|phpinfo|info\.php|\.npmrc|sftp\.json|/web-inf/",
    re.I,
)
MEDIUM_RX = re.compile(
    r"\.log$|error_log|config|\.conf$|\.cfg$|\.ini$|\.ya?ml$|swagger|openapi|api-docs|graphql|"
    r"server-status|server-info|actuator|phpmyadmin|adminer|/admin|administrator|docker-compose|"
    r"dockerfile|elmah|trace\.axd|\.htaccess|\.gitignore|composer\.|package\.json|\.idea/|"
    r"crossdomain|clientaccesspolicy|\.csv$|\.xlsx?$",
    re.I,
)
INFO_FILES = ("/robots.txt", "/sitemap.xml", "/security.txt", "/.well-known/security.txt")
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def classify(f: FileFinding) -> str:
    """Rough triage so the important findings surface first."""
    path = urlsplit(f.url).path
    note = f.note or ""
    if "DIRECTORY LISTING" in note:
        return "high"
    if f.source in ("robots", "sitemap", "security.txt") and path.lower().endswith(INFO_FILES):
        return "info"
    status = f.status or 0
    sensitive_high = bool(HIGH_RX.search(path))
    sensitive_med = bool(MEDIUM_RX.search(path))
    if status in (200, 201, 204, 206):
        if "signature not matched" in note:
            return "low"
        if sensitive_high:
            return "high"
        if sensitive_med:
            return "medium"
        return "high" if "signature matched" in note else "low"
    if status in (401, 403):
        return "low" if (sensitive_high or sensitive_med) else "info"
    return "info"


def sort_findings(findings: list[FileFinding]) -> list[FileFinding]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.url))


# =========================================================================== soft-404
@dataclass
class Signature:
    status: int
    length: int | None
    digest: str
    location: str | None


def make_signature(status: int, headers: httpx.Headers, peek: bytes, path: str) -> Signature:
    length = headers.get("content-length")
    loc = headers.get("location")
    if loc:
        loc = loc.replace(path, "{PATH}")
    # Normalize the echoed request path out of the body before hashing
    body = peek.replace(path.encode(), b"{PATH}").replace(path.lstrip("/").encode(), b"{PATH}")
    return Signature(status, int(length) if length and length.isdigit() else len(peek),
                     hashlib.sha1(body).hexdigest(), loc)


def is_soft_404(sig: Signature, baselines: list[Signature]) -> bool:
    for b in baselines:
        if sig.status != b.status:
            continue
        if b.status == 404:
            return True
        if sig.location and b.location and sig.location == b.location:
            return True
        if sig.digest == b.digest:
            return True
        if sig.length is not None and b.length:
            if abs(sig.length - b.length) <= max(16, 0.05 * b.length):
                return True
    return False


async def peek_signature(ctx: Context, url: str) -> tuple[Signature, httpx.Headers, bytes]:
    resp, body = await ctx.net.head_or_peek(url, peek=PEEK)
    return make_signature(resp.status_code, resp.headers, body, urlsplit(url).path), resp.headers, body


async def baseline(ctx: Context, base: str) -> list[Signature]:
    sigs = []
    for suffix in ("", ".html", ".zip", "/"):
        url = urljoin(base, f"{secrets.token_hex(6)}{suffix}")
        try:
            sig, _, _ = await peek_signature(ctx, url)
            sigs.append(sig)
        except httpx.HTTPError:
            pass
    return sigs


# =========================================================================== checks
async def fetch_text(ctx: Context, url: str) -> tuple[int, str, str | None] | None:
    try:
        resp, body = await ctx.net.head_or_peek(url, peek=TEXT_CAP)
    except httpx.HTTPError:
        return None
    return resp.status_code, body.decode(resp.encoding or "utf-8", errors="replace"), \
        resp.headers.get("content-type")


def _same_host(ctx: Context, url: str, base: str) -> bool:
    return urlsplit(url).hostname == urlsplit(base).hostname


async def check_url(ctx: Context, url: str, source: str, baselines: list[Signature],
                    signature: str | None = None) -> FileFinding | None:
    """HEAD (or peek when a content signature must be verified) and decide if it's a hit."""
    path = urlsplit(url).path
    try:
        if signature or path.endswith("/"):
            resp, body = await ctx.net.head_or_peek(url, peek=PEEK)
        else:
            resp, body = await ctx.net.head_or_peek(url)
            if resp.status_code == 200 and baselines and baselines[0].status == 200:
                resp, body = await ctx.net.head_or_peek(url, peek=PEEK)  # need body for soft-404
        if (resp.status_code in BLOCKABLE_STATUSES and not body
                and not detect_waf(resp.status_code, resp.headers, b"")):
            # A HEAD answer has no body, and WAF block pages are recognised by their body. Without
            # this, block pages served part-way through a scan were reported as 403 findings.
            resp, body = await ctx.net.head_or_peek(url, peek=PEEK)
    except httpx.HTTPError:
        return None
    if resp.status_code not in FOUND_STATUSES:
        return None
    if detect_waf(resp.status_code, resp.headers, body):
        return None  # a WAF block/challenge page, not a real response from the application
    sig = make_signature(resp.status_code, resp.headers, body, path)
    if is_soft_404(sig, baselines):
        return None
    length = resp.headers.get("content-length")
    f = FileFinding(url=url, source=source, status=resp.status_code,
                    size=int(length) if length and length.isdigit() else None,
                    content_type=resp.headers.get("content-type"))
    notes = []
    if resp.is_redirect:
        notes.append(f"-> {resp.headers.get('location', '')}")
    if body:
        text = body.decode("latin-1")
        if INDEX_OF.search(text):
            notes.append("DIRECTORY LISTING")
        if signature and resp.status_code == 200:
            if re.search(signature, text, re.M):
                notes.append("content signature matched")
            else:
                notes.append("signature not matched (possible catch-all)")
    f.note = "; ".join(notes) or None
    return f


async def archived_urls(ctx: Context, host: str) -> list[FileFinding]:
    found: dict[str, FileFinding] = {}
    try:
        await ctx.net.limiter.acquire()
        r = await ctx.net.api.get("https://web.archive.org/cdx/search/cdx", params={
            "url": f"{host}/*", "output": "json", "fl": "original,statuscode,mimetype,length,timestamp",
            "collapse": "urlkey", "limit": str(ctx.cfg.max_archived_urls)}, timeout=90)
        if r.status_code == 200 and r.text.strip():
            for row in parse_wayback_cdx(r.json()):
                u = row.get("original", "")
                if is_interesting(u) and u not in found:
                    found[u] = FileFinding(
                        url=u, source="wayback", content_type=row.get("mimetype"),
                        size=int(row["length"]) if row.get("length", "").isdigit() else None,
                        note=f"archived {row.get('timestamp', '')} status {row.get('statuscode', '')}")
        elif r.status_code != 200:
            warn(f"Wayback CDX HTTP {r.status_code} for {host}")
    except (httpx.HTTPError, ValueError) as exc:
        warn(f"Wayback CDX failed for {host}: {type(exc).__name__}")
    gau = which("gau", "using Wayback CDX only for historical URLs")
    if gau:
        res = await run_cmd([gau, "--threads", "1", host], timeout=600)
        for u in parse_gau(res.stdout):
            if urlsplit(u).hostname == host and is_interesting(u) and u not in found:
                found[u] = FileFinding(url=u, source="gau", note="archived (gau)")
    return list(found.values())


async def dir_brute(ctx: Context, base: str, baselines: list[Signature]) -> list[FileFinding]:
    # --files-wordlist / wordlist_files wins; --wordlist is used here only when the subs
    # stage (which owns --wordlist) is not part of this run.
    words = load_dir_wordlist(ctx.cfg.wordlist_files
                              or (ctx.wordlist if "subs" not in ctx.stages else None))
    ffuf = which("ffuf", "using built-in async brute force")
    host = urlsplit(base).hostname or ""
    if ffuf and ctx.net.monitor.state(host) != "blocked":
        with tempfile.TemporaryDirectory() as tmp:
            wl = Path(tmp) / "words.txt"
            wl.write_text("\n".join(words))
            outf = Path(tmp) / "out.json"
            args = [ffuf, "-u", base.rstrip("/") + "/FUZZ", "-w", str(wl), "-of", "json", "-o", str(outf),
                    "-rate", str(max(1, int(ctx.cfg.rate))), "-t", str(ctx.cfg.concurrency),
                    "-timeout", str(int(ctx.cfg.timeout)), "-ac", "-sf", "-s", "-noninteractive",
                    "-mc", ",".join(map(str, sorted(FOUND_STATUSES))), "-H", f"User-Agent: {ctx.cfg.user_agent}"]
            res = await run_cmd(args, timeout=3600)
            if outf.is_file():
                try:
                    hits = parse_ffuf(json.loads(outf.read_text()))
                except json.JSONDecodeError:
                    hits = None
                if hits is not None:
                    # ffuf knows nothing about WAF block pages or our block monitor: re-check each
                    # hit through check_url (WAF detection, soft-404, host pause) before reporting.
                    checked = await bounded_gather(
                        [h.url for h in hits], lambda u: check_url(ctx, u, "brute", baselines),
                        ctx.cfg.concurrency)
                    return [r for r in checked if isinstance(r, FileFinding)]
            warn(f"ffuf produced no usable output ({res.stderr.strip()[:120]}); falling back")
    urls = [urljoin(base, w) for w in words]
    results = await bounded_gather(urls, lambda u: check_url(ctx, u, "brute", baselines), ctx.cfg.concurrency)
    return [r for r in results if isinstance(r, FileFinding)]


JS_CAP = 1024 * 1024  # bytes read from each JS file
MAX_JS_FILES = 40


async def analyze_scripts(ctx: Context, base: str) -> list[JSFinding]:
    """Download the same-host JavaScript referenced by the home page and scan it."""
    try:
        resp, body = await ctx.net.get_capped(base, 512 * 1024, text_only=True)
    except httpx.HTTPError:
        return []
    html = body.decode(resp.encoding or "utf-8", errors="replace")
    srcs = extract_script_srcs(html, base, same_host_only=True)[:MAX_JS_FILES]
    out: list[JSFinding] = []

    async def one(js_url: str) -> None:
        try:
            r, b = await ctx.net.get_capped(js_url, JS_CAP, text_only=False)
        except httpx.HTTPError:
            return
        if r.status_code != 200 or not b:
            return
        head = b[:512].lstrip().lower()
        if "html" in r.headers.get("content-type", "").lower() or head.startswith((b"<!doctype", b"<html")):
            return  # SPA catch-all / soft-404 page, not JavaScript
        out.extend(scan_js(js_url, b.decode("utf-8", errors="replace")))

    await bounded_gather(srcs, one, ctx.cfg.concurrency)
    # De-duplicate secrets found in multiple files; keep endpoints per file.
    seen: set[tuple[str, str]] = set()
    deduped = []
    for f in out:
        key = (f.kind, f.value if f.kind == "secret" else f.detail)
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return deduped


async def scan_host(ctx: Context, base: str, prog=None, task=None) -> HostFiles:
    hf = HostFiles(base_url=base)
    host = urlsplit(base).hostname or ""
    baselines = await baseline(ctx, base)
    statuses = {b.status for b in baselines}
    if baselines and statuses <= {401, 403, 406, 429, 503}:
        why = (f"every random path answers HTTP {'/'.join(map(str, sorted(statuses)))} - "
               "a WAF/firewall is likely filtering; file checks on this host are unreliable")
        hf.errors.append(why)
        ctx.net.monitor.suspect(host, why)

    # robots.txt / sitemap.xml / security.txt
    r = await fetch_text(ctx, urljoin(base, "/robots.txt"))
    sitemaps = [urljoin(base, "/sitemap.xml")]
    if r and r[0] == 200 and "<html" not in r[1][:500].lower():
        hf.robots_disallow, sm = parse_robots(r[1])
        hf.findings.append(FileFinding(url=urljoin(base, "/robots.txt"), source="robots", status=200,
                                       size=len(r[1]), content_type=r[2], note=f"{len(hf.robots_disallow)} paths"))
        sitemaps += [s for s in sm if _same_host(ctx, s, base) and s not in sitemaps]
    for sm_url in sitemaps[:5]:
        r = await fetch_text(ctx, sm_url)
        if r and r[0] == 200:
            urls, nested = parse_sitemap(r[1])
            if urls or nested:
                hf.sitemap_urls.extend(u for u in urls[:500] if u not in hf.sitemap_urls)
                hf.findings.append(FileFinding(url=sm_url, source="sitemap", status=200,
                                               content_type=r[2], note=f"{len(urls)} urls, {len(nested)} nested sitemaps"))
                sitemaps += [n for n in nested if _same_host(ctx, n, base) and n not in sitemaps]
    for path in ("/.well-known/security.txt", "/security.txt"):
        r = await fetch_text(ctx, urljoin(base, path))
        if r and r[0] == 200 and "<html" not in r[1][:500].lower():
            parsed = parse_security_txt(r[1])
            if parsed:
                hf.security_txt = parsed
                hf.findings.append(FileFinding(url=urljoin(base, path), source="security.txt", status=200,
                                               content_type=r[2]))
                break

    # Historical URLs (passive), then current status on this in-scope host.
    hf.archived = await archived_urls(ctx, host)
    if ctx.cfg.check_archived and hf.archived:
        to_check = []
        for a in hf.archived:
            parts = urlsplit(a.url)
            if parts.hostname == host:
                live = urljoin(base, parts.path + (f"?{parts.query}" if parts.query else ""))
                if live not in to_check:
                    to_check.append(live)
        checks = await bounded_gather(to_check[:ctx.cfg.archived_check_limit],
                                      lambda u: check_url(ctx, u, "wayback-live", baselines), ctx.cfg.concurrency)
        hf.findings += [c for c in checks if isinstance(c, FileFinding)]

    # Common sensitive paths + admin panels + robots paths (no wildcards) + directory listing checks.
    candidates: list[tuple[str, str, str | None]] = [(p, "common-path", s) for p, s in load_common_paths()]
    candidates += [(p, "admin-panel", s) for p, s in load_admin_paths()]
    candidates += [(p, "robots", None) for p in hf.robots_disallow[:100] if "*" not in p and "$" not in p]
    candidates += [(d, "dir-listing", None) for d in ("/", "/backup/", "/backups/", "/uploads/", "/files/")]
    seen: set[str] = {f.url for f in hf.findings}

    async def one(item: tuple[str, str, str | None]) -> FileFinding | None:
        path, src, sig = item
        url = urljoin(base, path)
        if url in seen:
            return None
        seen.add(url)
        f = await check_url(ctx, url, src, baselines, sig)
        if f and src == "dir-listing" and not (f.note and "DIRECTORY LISTING" in f.note):
            return None
        return f

    hits = await bounded_gather(candidates, one, ctx.cfg.concurrency)
    hf.findings += [h for h in hits if isinstance(h, FileFinding)]

    if ctx.brute:
        hf.findings += [f for f in await dir_brute(ctx, base, baselines) if f.url not in seen]

    hf.js_findings = await analyze_scripts(ctx, base)

    state = ctx.net.monitor.state(host)
    if state == "blocked":
        hf.errors.append("host blocked the scan part-way - file checks incomplete")
    elif state == "throttled":
        hf.errors.append("host rate-limited/challenged the scan - it was slowed down")
    for f in hf.findings:
        f.severity = classify(f)
    hf.findings = sort_findings(hf.findings)
    if prog is not None:
        prog.advance(task)
    return hf


async def live_bases(ctx: Context) -> list[str]:
    bases: list[str] = []
    t = ctx.result.target
    if ctx.result.info and ctx.result.info.http:
        for fp in ctx.result.info.http:
            if fp.status is not None and not fp.error:
                p = urlsplit(fp.final_url or fp.url)
                bases.append(f"{p.scheme}://{p.netloc}/")
    else:
        from .info import candidate_urls
        for url in candidate_urls(t.host, t.scheme, t.port):
            try:
                await ctx.net.head_or_peek(url)
                bases.append(url)
            except httpx.HTTPError:
                pass
    if ctx.result.subs:
        for s in ctx.result.subs.subdomains:
            bases += s.live_urls
    out = []
    for b in dict.fromkeys(bases):
        host = urlsplit(b).hostname or ""
        ok, why = await ctx.may_http(host)
        if ok:
            out.append(b)
        else:
            warn(f"skipping {b}: {why}")
    return out


async def run(ctx: Context) -> list[HostFiles]:
    done = {hf.base_url for hf in ctx.result.files}
    bases = [b for b in await live_bases(ctx) if b not in done]
    if not bases:
        warn("no live in-scope HTTP(S) hosts for file checks")
        return ctx.result.files
    info(f"Checking exposed files on {len(bases)} host(s)")
    with progress() as prog:
        task = prog.add_task("files", total=len(bases))

        async def one(base: str) -> None:
            try:
                hf = await scan_host(ctx, base, prog, task)
            except Exception as exc:
                hf = HostFiles(base_url=base, errors=[f"{type(exc).__name__}: {exc}"])
            if ctx.net.monitor.stop_requested:
                return  # incomplete because the run is stopping; --resume will redo this host
            ctx.result.files.append(hf)
            ctx.checkpoint()
            print_host(hf)

        await bounded_gather(bases, one, limit=2)
    return ctx.result.files


def print_host(hf: HostFiles) -> None:
    good(f"{hf.base_url}: {len(hf.findings)} finding(s), {len(hf.archived)} interesting archived URL(s)")
    for e in hf.errors:
        warn(e)
    if hf.findings:
        tbl = Table(show_edge=False)
        for col in ("status", "size", "type", "source", "url", "note"):
            tbl.add_column(col, overflow="fold")
        for f in sorted(hf.findings, key=lambda x: (x.status or 0, x.url)):
            tbl.add_row(str(f.status or "-"), str(f.size or "-"), (f.content_type or "-")[:30], f.source,
                        f.url, f.note or "")
        detail(tbl)
