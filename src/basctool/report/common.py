"""Facts shared by the console summary and the Markdown report, so both show the same thing."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from ..models import CVE, FileFinding, RunResult, Subdomain

SEVERITIES = ("high", "medium", "low", "info")
CVE_SEV = ("critical", "high", "medium", "low", "none", "unknown")


@dataclass
class PortRow:
    host: str
    ip: str
    port: int
    proto: str
    service: str
    version: str


def service_version(product: str | None, version: str | None, extra: str | None) -> str:
    text = " ".join(x for x in (product, version) if x)
    if extra:
        text = f"{text} ({extra})" if text else extra
    return text


def target_ips(r: RunResult) -> list[str]:
    if r.target.kind == "ip":
        return [r.target.host]
    if r.info:
        return r.info.dns.a + r.info.dns.aaaa
    return sorted(ip for ip, h in r.hosts.items() if r.target.host in h.hostnames)


def overview(r: RunResult) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = [("Target", r.target.host)]
    ips = target_ips(r)
    if ips:
        rows.append(("IP", ", ".join(ips)))
    if r.info:
        main = next((fp for fp in r.info.http if fp.status is not None and not fp.error), None)
        if main:
            rows.append(("Web", f"{main.status} {main.final_url or main.url}" + (f"  “{main.title}”" if main.title else "")))
            if main.server or main.powered_by:
                rows.append(("Server", " / ".join(x for x in (main.server, main.powered_by) if x)))
            techs = sorted({t for fp in r.info.http for t in fp.tech})
            if techs:
                rows.append(("Tech", ", ".join(techs)))
            cdn = sorted({c for fp in r.info.http for c in fp.cdn_waf})
            if cdn:
                rows.append(("CDN / WAF", ", ".join(cdn)))
            tls = next((fp.tls for fp in r.info.http if fp.tls and not fp.tls.error), None)
            if tls:
                rows.append(("TLS", f"{_cn(tls.issuer)} · expires {tls.not_after}"))
        else:
            rows.append(("Web", "no response / not probed (see notes)"))
        w = r.info.whois_domain
        if w and not w.error:
            parts = [x for x in (w.registrar, w.org, w.country) if x]
            if w.created or w.expires:
                parts.append(f"{(w.created or '?')[:10]} → {(w.expires or '?')[:10]}")
            if parts:
                rows.append(("Domain", " · ".join(parts)))
        nets = {f"AS{w.asn} {w.asn_description or ''}".strip() for w in r.info.whois_ips if w.asn}
        if nets:
            rows.append(("Network", "; ".join(sorted(nets))))
    return rows


def _cn(name: str | None) -> str:
    if not name:
        return "-"
    for part in name.split(", "):
        if part.startswith(("commonName=", "organizationName=")):
            return part.split("=", 1)[1]
    return name


def dns_rows(r: RunResult) -> list[tuple[str, str]]:
    if not r.info:
        return []
    d = r.info.dns
    rows = [(k, v) for k, vals in (("A", d.a), ("AAAA", d.aaaa), ("CNAME", d.cname), ("MX", d.mx),
                                   ("NS", d.ns), ("TXT", d.txt)) for v in vals]
    rows += [("PTR", f"{ip} → {', '.join(n)}") for ip, n in d.ptr.items() if n]
    return rows


def port_rows(r: RunResult) -> list[PortRow]:
    rows = []
    for ip, hs in sorted(r.hosts.items()):
        label = ", ".join(hs.hostnames[:2]) + (" …" if len(hs.hostnames) > 2 else "") if hs.hostnames else ip
        for p in hs.ports:
            if p.state.startswith("open"):
                rows.append(PortRow(label, ip, p.port, p.protocol, p.service or "",
                                    service_version(p.product, p.version, p.extrainfo)))
    return rows


def scan_errors(r: RunResult) -> list[str]:
    out = []
    for ip, hs in sorted(r.hosts.items()):
        out += [f"{ip}: {msg}" for msg in (hs.error, hs.note) if msg]
    return out


def block_rows(r: RunResult) -> list[tuple[str, str, str, str, str]]:
    """(host, stage, state, reason, action): the latest event per host+stage, worst first."""
    order = {"blocked": 0, "suspected": 1, "throttled": 2}
    latest: dict[tuple[str, str], object] = {}
    for b in r.blocks:
        key = (b.host, b.stage)
        prev = latest.get(key)
        if prev is None or order.get(b.state, 9) <= order.get(prev.state, 9):
            latest[key] = b
    rows = sorted(latest.values(), key=lambda b: (order.get(b.state, 9), b.host))
    return [(b.host, b.stage, b.state, b.reason, b.action) for b in rows]


BLOCK_ADVICE = ("Re-run later with --resume and --profile quiet, scan from another IP, or ask the "
                "client to allow-list your scanner IP. Hosts marked 'blocked' were paused, so their "
                "results are incomplete.")


def in_scope_subs(r: RunResult) -> list[Subdomain]:
    if not r.subs:
        return []
    return sorted((s for s in r.subs.subdomains if s.in_scope), key=lambda s: (not s.live_urls, s.name))


def not_scanned(r: RunResult) -> list[tuple[str, str]]:
    """Everything that was found but deliberately not touched (or did not resolve)."""
    rows: dict[str, str] = {}
    if r.subs:
        for s in r.subs.subdomains:
            if not s.in_scope:
                rows[s.name] = s.scope_reason
    for item in r.out_of_scope:
        name, _, reason = item.partition(": ")
        rows.setdefault(name, reason or "out of scope")
    return sorted(rows.items())


def findings(r: RunResult, include_info: bool = False) -> list[FileFinding]:
    from ..stages.files import classify, sort_findings

    out = []
    for hf in r.files:
        for f in hf.findings:
            if not f.severity or f.severity == "info":
                f.severity = classify(f)  # results from older runs had no severity
            if include_info or f.severity != "info":
                out.append(f)
    return sort_findings(out)


def severity_counts(r: RunResult) -> dict[str, int]:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings(r, include_info=True):
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def short_url(url: str) -> str:
    p = urlsplit(url)
    return f"{p.netloc}{p.path}" + (f"?{p.query}" if p.query else "")


# ------------------------------------------------------------------ new checks
def email_security(r: RunResult):
    return r.info.email if r.info else None


def zone_transfers(r: RunResult, vulnerable_only: bool = True):
    zs = r.info.zone_transfer if r.info else []
    return [z for z in zs if z.status == "vulnerable"] if vulnerable_only else zs


def sec_header_rows(r: RunResult) -> list[tuple[str, str, str, str]]:
    """(url, header, severity, note) for every missing/weak security header."""
    rows = []
    for fp in (r.info.http if r.info else []):
        for issue in fp.sec_headers:
            rows.append((fp.final_url or fp.url, issue.header, issue.severity, issue.note))
        if fp.cors:
            rows.append((fp.final_url or fp.url, "CORS", "medium", fp.cors))
    return rows


def tls_issue_rows(r: RunResult) -> list[tuple[str, list[str]]]:
    rows = []
    for fp in (r.info.http if r.info else []):
        if fp.tls and fp.tls.issues:
            rows.append((fp.final_url or fp.url, fp.tls.issues))
    return rows


def takeovers(r: RunResult) -> list[tuple[str, str]]:
    if not r.subs:
        return []
    return [(s.name, s.takeover) for s in r.subs.subdomains if s.takeover]


def js_findings(r: RunResult, kind: str):
    out = []
    for hf in r.files:
        for f in hf.js_findings:
            if f.kind == kind:
                out.append(f)
    return out


def vuln_rows(r: RunResult) -> list[tuple[object, object]]:
    """(ServiceVuln, CVE) flattened and ranked, KEV and severity first."""
    rows = [(sv, c) for sv in r.vulns for c in sv.cves]
    return sorted(rows, key=lambda t: (not t[1].kev, CVE_SEV.index(t[1].severity)
                                       if t[1].severity in CVE_SEV else 9, -(t[1].cvss or 0)))


def cve_counts(r: RunResult) -> dict[str, int]:
    counts = {s: 0 for s in CVE_SEV}
    counts["kev"] = 0
    for sv in r.vulns:
        for c in sv.cves:
            counts[c.severity] = counts.get(c.severity, 0) + 1
            if c.kev:
                counts["kev"] += 1
    return counts
