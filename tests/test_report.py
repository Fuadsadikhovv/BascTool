import json

from basctool.config import load_config
from basctool.models import (FileFinding, HostFiles, HostScan, HTTPFingerprint, InfoResult, Port, RunResult,
                             Subdomain, SubsResult, TLSInfo)
from basctool.report import markdown
from basctool.runner import ScopeViolation, check_target_scope, write_state
from basctool.scope import Scope
from basctool.target import parse_target


def sample() -> RunResult:
    r = RunResult(target=parse_target("https://example.com"), started="t0", finished="t1",
                  stages_requested=["info", "ports", "subs", "files"], stages_done=["info", "ports", "subs", "files"])
    r.info = InfoResult(http=[HTTPFingerprint(url="https://example.com/", status=200, title="Home | Ex",
                                              tls=TLSInfo(issuer="CN=CA", sans=["example.com"]))])
    r.hosts = {
        "192.0.2.1": HostScan(ip="192.0.2.1", hostnames=["example.com"], scanner="nmap-syn",
                              ports=[Port(443, service="https", product="nginx")]),
        "192.0.2.2": HostScan(ip="192.0.2.2", hostnames=["api.example.com"], scanner="nmap-syn",
                              ports=[Port(22, service="ssh")]),
    }
    r.subs = SubsResult(subdomains=[
        Subdomain(name="api.example.com", ips=["192.0.2.2"], in_scope=True, scan_ips=["192.0.2.2"],
                  live_urls=["https://api.example.com/"], sources=["crt.sh"]),
        Subdomain(name="cdn.example.com", ips=["104.16.0.1"], in_scope=False,
                  scope_reason="resolves to third-party/CDN IP(s): 104.16.0.1", sources=["crt.sh"]),
    ])
    r.files = [HostFiles(base_url="https://example.com/",
                         findings=[FileFinding(url="https://example.com/.git/HEAD", source="common-path",
                                               status=200, size=23, note="content signature matched")])]
    r.out_of_scope = ["cdn.example.com: resolves to third-party/CDN IP(s): 104.16.0.1"]
    return r


def test_roundtrip_for_resume(tmp_path):
    r = sample()
    write_state(tmp_path, r)
    back = RunResult.from_dict(json.loads((tmp_path / "state.json").read_text()))
    assert back == r
    assert isinstance(back.hosts["192.0.2.1"].ports[0], Port)
    assert isinstance(back.info.http[0].tls, TLSInfo)


def test_markdown_render():
    md = markdown.render(sample())
    assert "# Recon report: example.com" in md
    assert "Home \\| Ex" in md  # pipes escaped inside tables
    assert "| example.com | 192.0.2.1 | 443/tcp | https | nginx |" in md
    assert "| api.example.com | 192.0.2.2 | 22/tcp | ssh |  |" in md
    assert "| api.example.com | 192.0.2.2 | https://api.example.com/ | 22 |" in md
    # results come before the appendix; out-of-scope hosts only in the appendix
    main, _, appendix = md.partition("## Appendix")
    assert "cdn.example.com" not in main and "cdn.example.com" in appendix
    assert "🔴 High" in main and "/.git/HEAD" in main


def test_console_summary_hides_out_of_scope():
    from io import StringIO

    from rich.console import Console

    from basctool.report import summary
    buf = StringIO()
    summary.render(sample(), None, Console(file=buf, width=140, color_system=None))
    out = buf.getvalue()
    assert "Recon summary: example.com" in out
    assert "443/tcp" in out and "22/tcp" in out and "api.example.com" in out
    assert "HIGH" in out and "/.git/HEAD" in out
    assert "cdn.example.com" not in out
    assert "1 host(s) not scanned" in out


def test_target_scope_gate():
    scope = Scope.parse("example.com\n10.0.0.0/8\n")
    check_target_scope(scope, parse_target("https://a.example.com"))
    check_target_scope(scope, parse_target("10.1.2.3"))
    for bad in ("evil.com", "192.0.2.1"):
        try:
            check_target_scope(scope, parse_target(bad))
            raise AssertionError("should have raised")
        except ScopeViolation:
            pass


def test_load_config(tmp_path, monkeypatch):
    p = tmp_path / "c.yaml"
    p.write_text("rate: 2\nconcurrency: 3\nnmap:\n  pn: true\n  max_rate: 10\napi_keys:\n  virustotal: abc\n"
                 "  securitytrails: ''\n")
    monkeypatch.setenv("BASCTOOL_SECURITYTRAILS_KEY", "envkey")
    monkeypatch.setenv("BASCTOOL_TIMEOUT", "4.5")
    cfg = load_config(p)
    assert (cfg.rate, cfg.concurrency, cfg.timeout) == (2, 3, 4.5)
    assert cfg.nmap.pn and cfg.nmap.max_rate == 10
    assert cfg.api_keys == {"virustotal": "abc", "securitytrails": "envkey"}
