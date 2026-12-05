"""Markdown report: results first, everything that was skipped goes to a collapsed appendix."""

from __future__ import annotations

from pathlib import Path

from ..models import RunResult
from . import common

SEV_ICON = {"high": "🔴 High", "medium": "🟠 Medium", "low": "🔵 Low", "info": "⚪ Info"}


def _esc(v: object) -> str:
    s = "" if v is None else str(v)
    return s.replace("|", "\\|").replace("\n", " ")


def _table(headers: list[str], rows: list[list[object]]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)]
    out += ["| " + " | ".join(_esc(c) for c in r) + " |" for r in rows]
    return out


def _details(summary: str, body: list[str]) -> list[str]:
    return [f"<details><summary>{summary}</summary>", ""] + body + ["", "</details>", ""]


def render(r: RunResult) -> str:
    t = r.target
    ports = common.port_rows(r)
    subs = common.in_scope_subs(r)
    counts = common.severity_counts(r) if r.files else None
    L: list[str] = [
        f"# Recon report: {t.host}", "",
        f"`{t.raw}` · {r.started} → {r.finished or 'incomplete'} · stages: {', '.join(r.stages_done) or '-'}"
        f" · basctool {r.tool_version}", "",
    ]

    # ------------------------------------------------------------------ summary
    L += ["## Summary", ""]
    L += _table(["", ""], [[f"**{k}**", v] for k, v in common.overview(r)]) + [""]
    bullets = []
    if r.info:
        bullets.append(f"**DNS records:** {len(common.dns_rows(r))}")
    if r.hosts:
        bullets.append(f"**Open ports:** {len(ports)} on {len({p.ip for p in ports})} host(s) "
                       f"({len(r.hosts)} scanned)")
    if r.subs:
        bullets.append(f"**Subdomains in scope:** {len(subs)} ({sum(bool(s.live_urls) for s in subs)} with a website)")
    if counts:
        bullets.append(f"**File findings:** {counts['high']} high · {counts['medium']} medium · "
                       f"{counts['low']} low · {counts['info']} info")
    cc = common.cve_counts(r) if r.vulns else None
    if cc:
        bullets.append(f"**Possible CVEs:** {cc['critical']} critical · {cc['high']} high · "
                       f"{cc['medium']} medium" + (f" · {cc['kev']} KEV" if cc['kev'] else ""))
    tko = common.takeovers(r)
    if tko:
        bullets.append(f"**Subdomain takeover candidates:** {len(tko)}")
    L += [f"- {b}" for b in bullets] + [""]
    blocks = common.block_rows(r)
    if blocks:
        L += ["> [!WARNING]", "> **Firewall / WAF blocking detected** - some results are incomplete.", ""]
        L += _table(["Host", "Stage", "State", "Why", "What the tool did"], [list(b) for b in blocks])
        L += ["", f"_{common.BLOCK_ADVICE}_", ""]
    if tko or (cc and cc["kev"]):
        L += ["> [!CAUTION]"]
        if tko:
            L.append(f"> {len(tko)} possible subdomain takeover(s) - see the Subdomain takeover section.")
        if cc and cc["kev"]:
            L.append(f"> {cc['kev']} CVE(s) are in CISA's Known Exploited Vulnerabilities list.")
        L.append("")

    # ------------------------------------------------------------------ vulnerabilities
    if r.vulns:
        L += ["## Possible vulnerabilities (version-based)", ""]
        rows = common.vuln_rows(r)
        if rows:
            L += _table(["Severity", "CVSS", "CVE", "Service", "Where", "KEV", "EPSS", "Summary"],
                        [[cve.severity, cve.cvss, f"[{cve.id}]({cve.url})", f"{sv.product} {sv.version}",
                          sv.where, "yes" if cve.kev else "", f"{cve.epss:.0%}" if cve.epss is not None else "",
                          cve.summary] for sv, cve in rows]) + [""]
        else:
            L += ["No version-based CVE matches.", ""]
        L += ["_Version-based matches are leads, not proof: a back-ported fix can keep the same "
              "version string. Confirm before reporting._", ""]
        no_ver = [sv for sv in r.vulns if not sv.cves]
        if no_ver:
            L += _details(f"{len(no_ver)} service(s) with no match",
                          _table(["Service", "Where", "CPE", "Note"],
                                 [[f"{s.product} {s.version}", s.where, s.cpe, s.note] for s in no_ver]))

    # ------------------------------------------------------------------ takeover
    if tko:
        L += ["## Subdomain takeover", ""]
        L += _table(["Subdomain", "Finding"], [list(t) for t in tko]) + [""]

    # ------------------------------------------------------------------ findings
    if r.files:
        fs = common.findings(r, include_info=False)
        L += ["## Exposed files & paths", ""]
        if fs:
            L += _table(["Severity", "Status", "Size", "Content-Type", "URL", "Note", "Source"],
                        [[SEV_ICON.get(f.severity, f.severity), f.status, f.size, f.content_type, f.url, f.note,
                          f.source] for f in fs]) + [""]
        else:
            L += ["Nothing notable found.", ""]
        info_rows = [f for f in common.findings(r, include_info=True) if f.severity == "info"]
        extras = []
        for hf in r.files:
            if hf.robots_disallow:
                extras.append(f"- **{hf.base_url} robots.txt:** " + ", ".join(f"`{p}`" for p in hf.robots_disallow[:50]))
            if hf.sitemap_urls:
                extras.append(f"- **{hf.base_url} sitemap:** {len(hf.sitemap_urls)} URL(s)")
            if hf.security_txt:
                extras.append(f"- **{hf.base_url} security.txt:** "
                              + "; ".join(f"{k}: {', '.join(v)}" for k, v in hf.security_txt.items()))
        if extras:
            L += extras + [""]
        if info_rows:
            L += _details(f"{len(info_rows)} informational response(s)",
                          _table(["Status", "URL", "Note", "Source"],
                                 [[f.status, f.url, f.note, f.source] for f in info_rows]))

    # ------------------------------------------------------------------ ports
    if r.hosts:
        L += ["## Open ports", ""]
        if ports:
            rows, last = [], None
            for p in ports:
                rows.append(["" if p.ip == last else p.host, "" if p.ip == last else p.ip,
                             f"{p.port}/{p.proto}", p.service, p.version])
                last = p.ip
            L += _table(["Host", "IP", "Port", "Service", "Version"], rows) + [""]
        else:
            L += ["No open ports found.", ""]
        scanners = sorted({h.scanner for h in r.hosts.values() if h.scanner})
        L += [f"_Scanner: {', '.join(scanners) or '-'}_", ""]
        errs = common.scan_errors(r)
        if errs:
            L += [f"> ⚠ {e}" for e in errs] + [""]

    # ------------------------------------------------------------------ subdomains
    if r.subs:
        L += ["## Subdomains (in scope)", ""]
        if r.subs.wildcard_ips:
            L += [f"Wildcard DNS detected → {', '.join(r.subs.wildcard_ips)} (filtered)", ""]
        if subs:
            has_hosting = any(s.hosting for s in subs)
            headers = ["Subdomain", "IPs", "Website", "Open ports"] + (["Hosting"] if has_hosting else []) + ["Sources"]
            rows = []
            for s in subs:
                open_ports = sorted({p.port for ip in s.scan_ips if ip in r.hosts for p in r.hosts[ip].ports})
                row = [s.name, ", ".join(s.ips), " ".join(s.live_urls) or "-",
                       ", ".join(map(str, open_ports)) or "-"]
                if has_hosting:
                    row.append(s.hosting)
                rows.append(row + [", ".join(s.sources)])
            L += _table(headers, rows) + [""]
        else:
            L += ["None found.", ""]

    # ------------------------------------------------------------------ JS analysis
    secrets = common.js_findings(r, "secret")
    endpoints = common.js_findings(r, "endpoint")
    if secrets or endpoints:
        L += ["## JavaScript analysis", ""]
        if secrets:
            L += ["### Possible secrets in JavaScript", ""]
            L += _table(["Type", "Value", "In file"],
                        [[f.detail, f.value, f.url] for f in secrets]) + [""]
        if endpoints:
            L += _details(f"{len(endpoints)} endpoint(s) extracted from JavaScript",
                          _table(["Endpoint", "In file"], [[f.value, f.url] for f in endpoints[:1000]]))

    # ------------------------------------------------------------------ email & hardening
    em = common.email_security(r)
    if em:
        L += ["## Email security (SPF / DMARC / DKIM)", ""]
        L += _table(["", ""], [[k, v] for k, v in (
            ("SPF", em.spf or "(none)"), ("SPF policy", em.spf_policy),
            ("DMARC", em.dmarc or "(none)"), ("DMARC policy", em.dmarc_policy),
            ("DKIM selectors found", ", ".join(em.dkim_selectors) or "(none of the common ones)")) if v]) + [""]
        if em.issues:
            L += ["Issues:"] + [f"- {i}" for i in em.issues] + [""]

    zt = common.zone_transfers(r, vulnerable_only=False)
    if zt:
        L += ["## DNS zone transfer (AXFR)", ""]
        L += _table(["Nameserver", "Status", "Records", "Note"],
                    [[z.nameserver, z.status, z.records, z.note] for z in zt]) + [""]

    hdr = common.sec_header_rows(r)
    tls = common.tls_issue_rows(r)
    if hdr or tls:
        L += ["## HTTP & TLS hardening", ""]
        if hdr:
            L += _table(["URL", "Header", "Severity", "Note"], [list(row) for row in hdr]) + [""]
        for url, issues in tls:
            L += [f"- **TLS {url}:** " + "; ".join(issues)]
        if tls:
            L += [""]

    # ------------------------------------------------------------------ DNS
    dns = common.dns_rows(r)
    if dns:
        L += ["## DNS records", ""] + _table(["Type", "Value"], [[k, v] for k, v in dns]) + [""]

    # ------------------------------------------------------------------ technical details
    if r.info and (r.info.http or r.info.whois_domain or r.info.whois_ips):
        L += ["## Technical details", ""]
        whois = [w for w in [r.info.whois_domain, *r.info.whois_ips] if w]
        if whois:
            L += ["### WHOIS / RDAP", ""]
            L += _table(["Query", "Registrar", "Org", "Country", "Created", "Expires", "ASN", "Network", "Error"],
                        [[w.query, w.registrar, w.org, w.country, w.created, w.expires,
                          f"{w.asn or ''} {w.asn_description or ''}".strip(), w.network, w.error]
                         for w in whois]) + [""]
        for fp in r.info.http:
            L += [f"### {fp.url}", ""]
            if fp.error:
                L += [f"> {fp.error}", ""]
                continue
            rows = [["Status", f"{fp.status} → {fp.final_url}"], ["Title", fp.title],
                    ["Server", fp.server], ["X-Powered-By", fp.powered_by], ["Tech", ", ".join(fp.tech)],
                    ["CDN / WAF", ", ".join(fp.cdn_waf)], ["Cookies", ", ".join(fp.cookies)],
                    ["Redirects", " → ".join(fp.redirects)]]
            if fp.tls:
                if fp.tls.error:
                    rows.append(["TLS", fp.tls.error])
                else:
                    rows += [["TLS", f"{fp.tls.version} · {fp.tls.not_before} → {fp.tls.not_after}"],
                             ["Subject", fp.tls.subject], ["Issuer", fp.tls.issuer],
                             ["SANs", ", ".join(fp.tls.sans)]]
            L += _table(["", ""], [[k, v] for k, v in rows if v]) + [""]

    # ------------------------------------------------------------------ appendix
    skipped = common.not_scanned(r)
    archived = [(hf.base_url, a) for hf in r.files for a in hf.archived]
    if skipped or archived or r.warnings:
        L += ["---", "", "## Appendix", ""]
    if skipped:
        L += _details(f"A. Not scanned: {len(skipped)} host(s) out of scope or unresolved",
                      _table(["Host", "Reason"], [[n, why] for n, why in skipped]))
    if archived:
        L += _details(f"B. {len(archived)} interesting archived URL(s) (Wayback / gau)",
                      _table(["URL", "Type", "Size", "Note"],
                             [[a.url, a.content_type, a.size, a.note] for _, a in archived[:1000]]))
    if r.warnings:
        L += _details(f"C. {len(r.warnings)} run note(s)", [f"- {w}" for w in r.warnings])
    return "\n".join(L)


def write(path: Path, result: RunResult) -> None:
    path.write_text(render(result), encoding="utf-8")
