from io import StringIO

from rich.console import Console

from basctool.models import (CVE, EmailSecurity, FileFinding, HostFiles, HostScan, HTTPFingerprint,
                             InfoResult, JSFinding, Port, RunResult, SecHeaderIssue, ServiceVuln,
                             Subdomain, SubsResult, TLSInfo, ZoneTransfer)
from basctool.report import common, markdown, summary
from basctool.target import parse_target


def rich_sample() -> RunResult:
    r = RunResult(target=parse_target("https://example.com"), started="t0", finished="t1",
                  stages_done=["info", "ports", "subs", "files", "vulns"])
    r.info = InfoResult(
        http=[HTTPFingerprint(url="https://example.com/", status=200, title="Home", server="Apache/2.4.49",
              sec_headers=[SecHeaderIssue("Content-Security-Policy", "medium", "no CSP")],
              cors="Access-Control-Allow-Origin: * (risky)",
              tls=TLSInfo(issuer="CN=CA", issues=["Weak TLS protocol(s) enabled: TLSv1.0"]))],
        email=EmailSecurity(spf_policy="~all", dmarc_policy="none", issues=["SPF softfail", "DMARC p=none"]),
        zone_transfer=[ZoneTransfer(nameserver="ns1.example.com", status="vulnerable", records=120,
                                    note="AXFR allowed")])
    r.hosts = {"192.0.2.1": HostScan(ip="192.0.2.1", hostnames=["example.com"], scanner="nmap-syn",
               ports=[Port(443, service="https", product="Apache httpd", version="2.4.49")])}
    r.subs = SubsResult(subdomains=[Subdomain(name="old.example.com", in_scope=True,
             cnames=["x.herokuapp.com"], takeover="Heroku: dangling (check for takeover)")])
    r.files = [HostFiles(base_url="https://example.com/",
               findings=[FileFinding(url="https://example.com/.git/HEAD", source="common-path", status=200,
                                     severity="high", note="matched")],
               js_findings=[JSFinding(url="https://example.com/a.js", kind="secret", value="AKIA...",
                                      detail="AWS key", severity="high"),
                            JSFinding(url="https://example.com/a.js", kind="endpoint", value="/api/x",
                                      detail="/api/x")])]
    r.vulns = [ServiceVuln(where="example.com:443", product="Apache httpd", version="2.4.49",
               cpe="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
               cves=[CVE(id="CVE-2021-41773", cvss=7.5, severity="high", kev=True, epss=0.97,
                         summary="Path traversal"),
                     CVE(id="CVE-2000-1", cvss=3.1, severity="low")])]
    return r


def test_summary_renders_all_sections():
    buf = StringIO()
    summary.render(rich_sample(), None, Console(file=buf, width=130, color_system=None))
    out = buf.getvalue()
    for must in ["CVE-2021-41773", "KEV", "Possible subdomain takeover", "old.example.com", "AWS key",
                 "DNS zone transfer allowed", "Email spoofing", "TLSv1.0", "Apache httpd 2.4.49"]:
        assert must in out, must


def test_markdown_renders_all_sections():
    md = markdown.render(rich_sample())
    for must in ["## Possible vulnerabilities", "CVE-2021-41773", "## Subdomain takeover",
                 "## JavaScript analysis", "AWS key", "## Email security", "## DNS zone transfer",
                 "## HTTP & TLS hardening", "[!CAUTION]", "p=none"]:
        assert must in md, must
    main, _, appendix = md.partition("## Appendix")
    assert "CVE-2021-41773" in main


def test_common_helpers():
    r = rich_sample()
    assert common.cve_counts(r)["kev"] == 1
    assert common.vuln_rows(r)[0][1].kev  # KEV first
    assert common.takeovers(r) == [("old.example.com", "Heroku: dangling (check for takeover)")]
    assert len(common.js_findings(r, "secret")) == 1
    assert common.zone_transfers(r)[0].records == 120
    assert any(h[1] == "CORS" for h in common.sec_header_rows(r))
