"""Stage 1 - basic info: DNS, reverse DNS, WHOIS/RDAP, HTTP(S) + TLS fingerprint."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import ssl
import warnings
import tempfile
from datetime import datetime, timezone
from html import unescape
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from ..console import alert, detail, good, info, warn
from ..context import Context
from .. import email_sec
from ..fingerprints import detect_cdn_waf, detect_tech
from ..models import DNSRecords, HTTPFingerprint, InfoResult, TLSInfo, WhoisInfo, ZoneTransfer
from ..target import is_ip
from ..webchecks import analyze_cors, analyze_headers, grade_tls

TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
MAX_BODY = 65536
MAX_REDIRECTS = 5


# =========================================================================== parsers
def parse_title(body: str) -> str | None:
    m = TITLE_RE.search(body or "")
    if not m:
        return None
    title = " ".join(unescape(m.group(1)).split())
    return title[:200] or None


def parse_set_cookies(values: list[str]) -> list[str]:
    """Summarize Set-Cookie headers as 'name [flags]' without storing values."""
    out = []
    for v in values:
        parts = [p.strip() for p in v.split(";")]
        name = parts[0].split("=", 1)[0].strip()
        flags = [p.split("=", 1)[0].lower() for p in parts[1:]]
        attrs = [f for f in ("secure", "httponly") if f in flags]
        samesite = next((p for p in parts[1:] if p.lower().startswith("samesite")), None)
        if samesite:
            attrs.append(samesite.lower())
        out.append(f"{name} [{', '.join(attrs)}]" if attrs else name)
    return out


def cookie_names(summaries: list[str]) -> list[str]:
    return [c.split(" [", 1)[0] for c in summaries]


def _rdap_vcard_name(entity: dict) -> str | None:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) == 2:
        for item in vcard[1]:
            if item and item[0] == "fn":
                return item[3]
    return None


def _rdap_vcard_country(entity: dict) -> str | None:
    vcard = entity.get("vcardArray")
    if isinstance(vcard, list) and len(vcard) == 2:
        for item in vcard[1]:
            if item and item[0] == "adr":
                label = (item[1] or {}).get("label") if isinstance(item[1], dict) else None
                if isinstance(item[3], list) and item[3] and item[3][-1]:
                    return item[3][-1]
                if label:
                    return label.splitlines()[-1]
    return None


def parse_rdap_domain(data: dict[str, Any], query: str) -> WhoisInfo:
    w = WhoisInfo(source="rdap", query=query)
    for ev in data.get("events", []):
        action, date = ev.get("eventAction"), ev.get("eventDate")
        if action == "registration":
            w.created = date
        elif action == "expiration":
            w.expires = date
        elif action == "last changed":
            w.updated = date
    for ent in _walk_entities(data.get("entities", [])):
        roles = ent.get("roles", [])
        if "registrar" in roles and not w.registrar:
            w.registrar = _rdap_vcard_name(ent)
        if "registrant" in roles:
            w.org = w.org or _rdap_vcard_name(ent)
            w.country = w.country or _rdap_vcard_country(ent)
    w.name_servers = sorted(
        ns.get("ldhName", "").lower().rstrip(".") for ns in data.get("nameservers", []) if ns.get("ldhName")
    )
    return w


def _walk_entities(entities: list[dict]):
    for ent in entities or []:
        yield ent
        yield from _walk_entities(ent.get("entities", []))


def parse_ipwhois(data: dict[str, Any], ip: str) -> WhoisInfo:
    """Parse the dict returned by ipwhois.IPWhois.lookup_rdap()."""
    net = data.get("network") or {}
    w = WhoisInfo(source="rdap", query=ip)
    w.asn = data.get("asn")
    w.asn_description = data.get("asn_description")
    w.country = net.get("country") or data.get("asn_country_code")
    w.network = net.get("cidr") or net.get("name")
    w.org = net.get("name")
    for obj in (data.get("objects") or {}).values():
        roles = obj.get("roles") or []
        if "registrant" in roles or ("abuse" not in roles and "technical" not in roles and not w.org):
            name = (obj.get("contact") or {}).get("name")
            if name:
                w.org = name
                break
    for ev in net.get("events") or []:
        if ev.get("action") == "registration":
            w.created = ev.get("timestamp")
        elif ev.get("action") == "last changed":
            w.updated = ev.get("timestamp")
    return w


def _first(v: Any) -> Any:
    if isinstance(v, (list, tuple)):
        return v[0] if v else None
    return v


def _datestr(v: Any) -> str | None:
    v = _first(v)
    if v is None:
        return None
    return v.isoformat() if isinstance(v, datetime) else str(v)


def parse_pywhois(data: dict[str, Any], query: str) -> WhoisInfo:
    """Parse python-whois output (dict-like)."""
    ns = data.get("name_servers") or []
    if isinstance(ns, str):
        ns = [ns]
    return WhoisInfo(
        source="whois", query=query,
        registrar=_first(data.get("registrar")),
        org=_first(data.get("org")),
        country=_first(data.get("country")),
        created=_datestr(data.get("creation_date")),
        updated=_datestr(data.get("updated_date")),
        expires=_datestr(data.get("expiration_date")),
        name_servers=sorted({n.lower().rstrip(".") for n in ns if n}),
    )


def _name(rdn_seq: Any) -> str | None:
    if not rdn_seq:
        return None
    parts = []
    for rdn in rdn_seq:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts)


def parse_cert_dict(cert: dict[str, Any]) -> TLSInfo:
    """Parse the dict format of ssl.getpeercert() / ssl._ssl._test_decode_cert()."""
    tls = TLSInfo(
        subject=_name(cert.get("subject")),
        issuer=_name(cert.get("issuer")),
        not_before=cert.get("notBefore"),
        not_after=cert.get("notAfter"),
        sans=[v for k, v in cert.get("subjectAltName", ()) if k in ("DNS", "IP Address")],
    )
    tls.self_signed = bool(tls.subject) and tls.subject == tls.issuer
    if tls.not_after:
        try:
            exp = datetime.strptime(tls.not_after, "%b %d %H:%M:%S %Y %Z")
            tls.days_left = (exp - datetime.now(timezone.utc).replace(tzinfo=None)).days
            tls.expired = tls.days_left < 0
        except ValueError:
            pass
    return tls


async def probe_weak_protocols(host: str, port: int, sni: str | None, timeout: float) -> list[str]:
    """Return which legacy TLS protocols the server still accepts (TLSv1.0 / TLSv1.1)."""
    enabled: list[str] = []
    for name, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = ver
                ctx.maximum_version = ver
            # OpenSSL 3 refuses TLS 1.0/1.1 above security level 0, so without this the
            # handshake fails locally and weak protocols are never detected.
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except (ValueError, OSError, ssl.SSLError):
            continue  # this Python/OpenSSL build refuses to enable the legacy protocol at all
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=ctx, server_hostname=sni), timeout=timeout)
            writer.close()
            try:
                await writer.wait_closed()
            except (OSError, ssl.SSLError):
                pass
            enabled.append(name)
        except (OSError, asyncio.TimeoutError, ssl.SSLError):
            pass
    return enabled


def decode_der_cert(der: bytes) -> dict[str, Any]:
    """Decode a DER certificate to the getpeercert() dict using CPython's built-in decoder."""
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(pem)
        return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    finally:
        os.unlink(path)


# =========================================================================== network
async def fetch_tls(ctx: Context, host: str, port: int, sni: str | None) -> TLSInfo:
    sslctx = ssl.create_default_context()
    sslctx.check_hostname = False
    sslctx.verify_mode = ssl.CERT_NONE
    await ctx.net.limiter.acquire()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=sslctx, server_hostname=sni),
            timeout=ctx.cfg.timeout,
        )
    except (OSError, asyncio.TimeoutError, ssl.SSLError) as exc:
        return TLSInfo(error=f"{type(exc).__name__}: {exc}")
    try:
        sslobj = writer.get_extra_info("ssl_object")
        der = sslobj.getpeercert(binary_form=True) if sslobj else None
        tls = parse_cert_dict(decode_der_cert(der)) if der else TLSInfo(error="no certificate")
        tls.version = sslobj.version() if sslobj else None
        if tls.version:
            tls.protocols = [tls.version]
    except Exception as exc:  # decoding problems should never kill the stage
        return TLSInfo(error=f"{type(exc).__name__}: {exc}")
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except (OSError, ssl.SSLError):
            pass
    try:
        tls.protocols = sorted(set(tls.protocols) | set(
            await probe_weak_protocols(host, port, sni, min(ctx.cfg.timeout, 5.0))))
    except Exception:  # protocol probing is best-effort
        pass
    return grade_tls(tls, sni or "")


async def _get_limited(ctx: Context, url: str) -> tuple[httpx.Response, bytes]:
    return await ctx.net.get_capped(url, MAX_BODY, text_only=True)


async def fingerprint_url(ctx: Context, url: str) -> tuple[HTTPFingerprint, str]:
    """GET a URL, following redirects only while they stay in scope."""
    fp = HTTPFingerprint(url=url)
    current = url
    body = b""
    try:
        for _ in range(MAX_REDIRECTS + 1):
            resp, body = await _get_limited(ctx, current)
            fp.status = resp.status_code
            fp.final_url = current
            if resp.is_redirect and resp.headers.get("location"):
                nxt = urljoin(current, resp.headers["location"])
                fp.redirects.append(f"{resp.status_code} {nxt}")
                nhost = urlsplit(nxt).hostname or ""
                if not ctx.host_or_ip_in_scope(nhost):
                    fp.redirects.append(f"(not followed: {nhost} out of scope)")
                    ctx.mark_out_of_scope(nhost)
                    break
                ok, why = await ctx.may_http(nhost)
                if not ok:
                    fp.redirects.append(f"(not followed: {nhost} {why})")
                    break
                current = nxt
                continue
            break
    except httpx.HTTPError as exc:
        fp.error = f"{type(exc).__name__}: {exc}"
        return fp, ""
    headers = {k.lower(): v for k, v in resp.headers.items()}
    fp.headers = headers
    fp.server = headers.get("server")
    fp.powered_by = headers.get("x-powered-by")
    fp.cookies = parse_set_cookies(resp.headers.get_list("set-cookie"))
    text = body.decode(resp.encoding or "utf-8", errors="replace") if body else ""
    fp.title = parse_title(text)
    names = cookie_names(fp.cookies)
    fp.tech = detect_tech(headers, names, text)
    fp.cdn_waf = detect_cdn_waf(headers, names)
    if fp.status is not None and fp.status < 400:
        fp.sec_headers = analyze_headers(headers, (fp.final_url or url).startswith("https://"))
        fp.cors = analyze_cors(headers)
    return fp, text


def candidate_urls(host: str, scheme: str | None, port: int | None, path: str = "/") -> list[str]:
    h = f"[{host}]" if ":" in host else host
    if scheme:
        default = 443 if scheme == "https" else 80
        netloc = h if port in (None, default) else f"{h}:{port}"
        return [f"{scheme}://{netloc}{path or '/'}"]
    return [f"https://{h}/", f"http://{h}/"]


async def http_fingerprints(ctx: Context, host: str, scheme=None, port=None, path="/") -> list[HTTPFingerprint]:
    results = []
    for url in candidate_urls(host, scheme, port, path):
        fp, _ = await fingerprint_url(ctx, url)
        if url.startswith("https://") and fp.status is not None:
            p = urlsplit(url).port or 443
            fp.tls = await fetch_tls(ctx, host, p, None if is_ip(host) else host)
        results.append(fp)
    return results


async def whois_domain(ctx: Context, domain: str) -> WhoisInfo:
    labels = domain.split(".")
    last_err = ""
    # Walk up from the full name until RDAP answers (avoids needing a PSL library).
    for i in range(0, max(1, len(labels) - 1)):
        q = ".".join(labels[i:])
        try:
            await ctx.net.limiter.acquire()
            resp = await ctx.net.api.get(f"https://rdap.org/domain/{q}")
            if resp.status_code == 200:
                return parse_rdap_domain(resp.json(), q)
            last_err = f"RDAP HTTP {resp.status_code}"
        except (httpx.HTTPError, ValueError) as exc:
            last_err = f"RDAP {type(exc).__name__}"
            break
    try:
        import whois  # python-whois

        q = ".".join(labels[-2:])
        data = await asyncio.wait_for(asyncio.to_thread(whois.whois, q), timeout=ctx.cfg.timeout * 3)
        return parse_pywhois(dict(data), q)
    except Exception as exc:
        return WhoisInfo(source="whois", query=domain, error=f"{last_err}; whois: {type(exc).__name__}: {exc}")


async def whois_ip(ctx: Context, ip: str) -> WhoisInfo:
    addr = ipaddress.ip_address(ip)
    if not addr.is_global:
        return WhoisInfo(source="rdap", query=ip, error="non-global address")
    try:
        from ipwhois import IPWhois

        await ctx.net.limiter.acquire()
        data = await asyncio.wait_for(
            asyncio.to_thread(lambda: IPWhois(ip, timeout=int(ctx.cfg.timeout)).lookup_rdap(depth=1)),
            timeout=ctx.cfg.timeout * 3,
        )
        return parse_ipwhois(data, ip)
    except Exception as exc:
        w = WhoisInfo(source="rdap", query=ip, error=f"{type(exc).__name__}: {exc}")
        asn = await ctx.dns.asn(ip)  # cheap fallback
        w.asn, w.asn_description, w.country, w.network = asn.asn, asn.name, asn.country, asn.prefix
        return w


async def collect_dns(ctx: Context, host: str) -> DNSRecords:
    rec = DNSRecords()
    if is_ip(host):
        rec.ptr[host] = await ctx.dns.ptr(host)
        return rec
    q = ctx.dns.query
    rec.a, rec.aaaa, rec.mx, rec.ns, rec.txt = await asyncio.gather(
        q(host, "A"), q(host, "AAAA"), q(host, "MX"), q(host, "NS"), q(host, "TXT"))
    rec.cname = await ctx.dns.cname_chain(host)
    ptrs = await asyncio.gather(*(ctx.dns.ptr(ip) for ip in rec.a + rec.aaaa))
    rec.ptr = dict(zip(rec.a + rec.aaaa, ptrs))
    return rec


async def collect_email_security(ctx: Context, domain: str) -> "email_sec.EmailSecurity":
    dmarc, *selector_txts = await asyncio.gather(
        ctx.dns.query(f"_dmarc.{domain}", "TXT"),
        *(ctx.dns.query(f"{sel}._domainkey.{domain}", "TXT") for sel in email_sec.COMMON_DKIM_SELECTORS))
    txt = ctx.result.info.dns.txt if ctx.result.info else await ctx.dns.query(domain, "TXT")
    found = [sel for sel, recs in zip(email_sec.COMMON_DKIM_SELECTORS, selector_txts)
             if any("dkim" in r.lower() or "v=dkim" in r.lower() or "p=" in r for r in recs)]
    return email_sec.analyze(txt, dmarc, found)


async def collect_zone_transfer(ctx: Context, domain: str, nameservers: list[str]) -> list[ZoneTransfer]:
    out: list[ZoneTransfer] = []
    for ns in nameservers[:6]:
        ns_host = ns.rstrip(".")
        try:
            status, count = await ctx.dns.zone_transfer(domain, ns_host, min(ctx.cfg.timeout, 10.0))
        except Exception as exc:
            out.append(ZoneTransfer(nameserver=ns_host, status="error", note=f"{type(exc).__name__}"))
            continue
        note = None
        if status == "vulnerable":
            note = f"AXFR allowed: leaked {count} records - full DNS zone exposed"
            alert(f"DNS zone transfer (AXFR) allowed by {ns_host}: {count} records exposed")
        out.append(ZoneTransfer(nameserver=ns_host, status=status, records=count, note=note))
    return out


# =========================================================================== stage
async def run(ctx: Context) -> InfoResult:
    t = ctx.result.target
    out = InfoResult()
    ctx.result.info = out  # expose partial results to sub-collectors as we go

    info(f"DNS records for {t.host}")
    out.dns = await collect_dns(ctx, t.host)
    res = await ctx.resolve(t.host)
    if res.third_party:
        warn(f"{t.host}: third-party/CDN IPs detected ({res.third_party_reason}); "
             "they will not be port-scanned")

    if t.kind == "domain":
        # Only where mail is configured or at a zone apex; "www.example.com has no DMARC" is noise.
        if out.dns.mx or await ctx.dns.query(t.host, "SOA"):
            info("Email security (SPF / DMARC / DKIM)")
            out.email = await collect_email_security(ctx, t.host)
        info("DNS zone transfer (AXFR) check")
        out.zone_transfer = await collect_zone_transfer(ctx, t.host, out.dns.ns)

    info("WHOIS / RDAP")
    if t.kind == "domain":
        out.whois_domain = await whois_domain(ctx, t.host)
    ips = res.ips if t.kind == "domain" else [t.host]
    out.whois_ips = list(await asyncio.gather(*(whois_ip(ctx, ip) for ip in ips[:5])))

    ok, why = await ctx.may_http(t.host)
    if ok:
        info("HTTP(S) fingerprint")
        out.http = await http_fingerprints(ctx, t.host, t.scheme, t.port, t.path)
    else:
        alert(f"{t.host}: web checks skipped - {why}"
              + (" (use --all-assets or --allow-cdn-http)" if "third-party" in why else ""))
    _print(out)
    return out


def _print(out: InfoResult) -> None:
    from rich.table import Table

    d = out.dns
    tbl = Table(title="DNS", show_header=False, expand=False)
    for label, vals in (("A", d.a), ("AAAA", d.aaaa), ("CNAME", d.cname), ("MX", d.mx),
                        ("NS", d.ns), ("TXT", d.txt)):
        if vals:
            tbl.add_row(label, "\n".join(vals))
    for ip, names in d.ptr.items():
        if names:
            tbl.add_row(f"PTR {ip}", ", ".join(names))
    if tbl.row_count:
        detail(tbl)
    for w in [out.whois_domain, *out.whois_ips]:
        if w:
            bits = [f"{k}={v}" for k, v in (("registrar", w.registrar), ("org", w.org),
                    ("country", w.country), ("created", w.created), ("expires", w.expires),
                    ("asn", w.asn), ("asn_desc", w.asn_description), ("net", w.network)) if v]
            detail(f"  [bold]{w.query}[/bold] ({w.source}): " + ("; ".join(bits) or w.error or "-"))
    for fp in out.http:
        if fp.error:
            detail(f"  {fp.url}: [red]{fp.error}[/red]")
            continue
        good(f"{fp.url} -> {fp.status} {fp.title or ''}")
        for label, v in (("server", fp.server), ("x-powered-by", fp.powered_by),
                         ("redirects", " | ".join(fp.redirects)), ("tech", ", ".join(fp.tech)),
                         ("cdn/waf", ", ".join(fp.cdn_waf)), ("cookies", ", ".join(fp.cookies))):
            if v:
                detail(f"      {label}: {v}")
        if fp.tls:
            if fp.tls.error:
                detail(f"      tls: [red]{fp.tls.error}[/red]")
            else:
                detail(f"      tls: {fp.tls.version} issuer={fp.tls.issuer} "
                              f"valid {fp.tls.not_before} -> {fp.tls.not_after}")
                if fp.tls.sans:
                    detail(f"      SANs: {', '.join(fp.tls.sans[:20])}"
                                  + (" ..." if len(fp.tls.sans) > 20 else ""))
