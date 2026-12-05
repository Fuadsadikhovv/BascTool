"""Markdown report renderer."""

from __future__ import annotations

from pathlib import Path

from ..models import HostScan, RunResult


def _esc(v: object) -> str:
    s = "" if v is None else str(v)
    return s.replace("|", "\\|").replace("\n", " ")


def _table(headers: list[str], rows: list[list[object]]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(_esc(c) for c in r) + " |" for r in rows]
    return out


def _ports(hs: HostScan) -> list[str]:
    lines = [f"#### {hs.ip}" + (f" ({', '.join(hs.hostnames)})" if hs.hostnames else ""),
             f"Scanner: `{hs.scanner}` · status: {hs.status or '-'}"]
    if hs.error:
        lines.append(f"> ⚠ {hs.error}")
    if hs.ports:
        lines += [""] + _table(["Port", "Proto", "State", "Service", "Product", "Version", "Extra"],
                               [[p.port, p.protocol, p.state, p.service, p.product, p.version, p.extrainfo]
                                for p in hs.ports])
    else:
        lines.append("No open ports found.")
    return lines + [""]


def render(r: RunResult) -> str:
    t = r.target
    L: list[str] = [f"# Recon report: {t.host}", "",
                    f"- Input: `{t.raw}` ({t.kind})",
                    f"- Started: {r.started} · Finished: {r.finished or 'incomplete'}",
                    f"- Stages: {', '.join(r.stages_done)} (requested: {', '.join(r.stages_requested)})",
                    f"- Tool: basctool {r.tool_version}", ""]

    if r.info:
        d = r.info.dns
        L += ["## 1. Basic info", "", "### DNS", ""]
        rows = [[k, v] for k, vals in (("A", d.a), ("AAAA", d.aaaa), ("CNAME", d.cname), ("MX", d.mx),
                                       ("NS", d.ns), ("TXT", d.txt)) for v in vals]
        rows += [[f"PTR {ip}", ", ".join(n)] for ip, n in d.ptr.items() if n]
        L += (_table(["Type", "Value"], rows) if rows else ["No records."]) + [""]
        whois = [w for w in [r.info.whois_domain, *r.info.whois_ips] if w]
        if whois:
            L += ["### WHOIS / RDAP", ""]
            L += _table(["Query", "Source", "Registrar", "Org", "Country", "Created", "Expires", "ASN", "Network",
                         "Error"],
                        [[w.query, w.source, w.registrar, w.org, w.country, w.created, w.expires,
                          f"{w.asn or ''} {w.asn_description or ''}".strip(), w.network, w.error] for w in whois])
            L.append("")
        for fp in r.info.http:
            L += [f"### HTTP: {fp.url}", ""]
            if fp.error:
                L += [f"> ⚠ {fp.error}", ""]
                continue
            L += [f"- Status: **{fp.status}** · final: {fp.final_url}",
                  f"- Title: {fp.title or '-'}",
                  f"- Server: {fp.server or '-'} · X-Powered-By: {fp.powered_by or '-'}",
                  f"- Tech: {', '.join(fp.tech) or '-'}",
                  f"- CDN/WAF: {', '.join(fp.cdn_waf) or '-'}",
                  f"- Cookies: {', '.join(fp.cookies) or '-'}"]
            if fp.redirects:
                L.append(f"- Redirects: {' → '.join(fp.redirects)}")
            if fp.tls:
                if fp.tls.error:
                    L.append(f"- TLS: error {fp.tls.error}")
                else:
                    L += [f"- TLS: {fp.tls.version} · subject `{fp.tls.subject}` · issuer `{fp.tls.issuer}`",
                          f"- Validity: {fp.tls.not_before} → {fp.tls.not_after}",
                          f"- SANs: {', '.join(fp.tls.sans) or '-'}"]
            L.append("")

    target_ips = set()
    if r.hosts:
        L += ["## 2. Port & service scan", ""]
        primary = [h for h in r.hosts.values() if t.host in h.hostnames or h.ip == t.host]
        target_ips = {h.ip for h in primary}
        for hs in primary:
            L += _ports(hs)

    if r.subs:
        s = r.subs
        L += ["## 3. Subdomains", ""]
        if s.wildcard_ips:
            L += [f"Wildcard DNS detected: {', '.join(s.wildcard_ips)}", ""]
        inscope = [x for x in s.subdomains if x.in_scope]
        out = [x for x in s.subdomains if not x.in_scope]
        L += [f"{len(s.subdomains)} found · {len(inscope)} in scope · "
              f"{sum(bool(x.live_urls) for x in s.subdomains)} live", ""]
        if inscope:
            L += ["### In scope", ""]
            L += _table(["Name", "IPs", "CNAME", "Live", "Sources"],
                        [[x.name, ", ".join(x.ips), ", ".join(x.cnames), " ".join(x.live_urls),
                          ", ".join(x.sources)] for x in inscope]) + [""]
        if out:
            L += ["### Not scanned (out of scope / unresolved)", ""]
            L += _table(["Name", "IPs", "Reason", "Sources"],
                        [[x.name, ", ".join(x.ips), x.scope_reason, ", ".join(x.sources)] for x in out]) + [""]
        per_sub = [x for x in inscope if x.scan_ips]
        if per_sub and r.hosts:
            L += ["### Per-subdomain port scans", ""]
            shown: set[str] = set()
            for x in per_sub:
                L += [f"**{x.name}** → {', '.join(x.scan_ips)}", ""]
                for ip in x.scan_ips:
                    hs = r.hosts.get(ip)
                    if hs and ip not in shown and ip not in target_ips:
                        L += _ports(hs)
                        shown.add(ip)
                    elif hs:
                        L += [f"_{ip}: see above_", ""]

    if r.files:
        L += ["## 4. Exposed files & archives", ""]
        for hf in r.files:
            L += [f"### {hf.base_url}", ""]
            for e in hf.errors:
                L.append(f"> ⚠ {e}")
            if hf.robots_disallow:
                L.append(f"- robots.txt paths: {', '.join(f'`{p}`' for p in hf.robots_disallow[:50])}")
            if hf.sitemap_urls:
                L.append(f"- sitemap URLs: {len(hf.sitemap_urls)}")
            if hf.security_txt:
                L.append("- security.txt: " + "; ".join(f"{k}: {', '.join(v)}" for k, v in hf.security_txt.items()))
            L.append("")
            if hf.findings:
                L += _table(["Status", "Size", "Content-Type", "Source", "URL", "Note"],
                            [[f.status, f.size, f.content_type, f.source, f.url, f.note]
                             for f in sorted(hf.findings, key=lambda f: (f.status or 0, f.url))]) + [""]
            else:
                L += ["No findings.", ""]
            if hf.archived:
                L += [f"<details><summary>{len(hf.archived)} interesting archived URL(s)</summary>", ""]
                L += _table(["URL", "Source", "Type", "Size", "Note"],
                            [[a.url, a.source, a.content_type, a.size, a.note] for a in hf.archived[:500]])
                L += ["", "</details>", ""]

    if r.out_of_scope:
        L += ["## Out of scope (not scanned)", ""] + [f"- {o}" for o in sorted(r.out_of_scope)] + [""]
    if r.warnings:
        L += ["## Warnings", ""] + [f"- {w}" for w in r.warnings] + [""]
    return "\n".join(L)


def write(path: Path, result: RunResult) -> None:
    path.write_text(render(result), encoding="utf-8")
