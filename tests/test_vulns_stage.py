from basctool.models import HostScan, HTTPFingerprint, InfoResult, Port
from basctool.stages import vulns


def test_parse_server_header():
    assert vulns.parse_server_header("nginx/1.24.0") == ("nginx", "1.24.0")
    assert vulns.parse_server_header("Apache/2.4.49 (Ubuntu)") == ("Apache", "2.4.49")
    assert vulns.parse_server_header("cloudflare") is None
    assert vulns.parse_server_header(None) is None


def test_collect_services_dedupes(make_ctx):
    ctx = make_ctx()
    ctx.result.hosts = {
        "192.0.2.1": HostScan(ip="192.0.2.1", hostnames=["a.example.com"], ports=[
            Port(443, service="https", product="nginx", version="1.24.0",
                 cpe=["cpe:/a:igor_sysoev:nginx:1.24.0"]),
            Port(22, service="ssh", product="OpenSSH", version="8.9p1")]),
        "192.0.2.2": HostScan(ip="192.0.2.2", hostnames=["b.example.com"], ports=[
            Port(443, service="https", product="nginx", version="1.24.0",
                 cpe=["cpe:/a:igor_sysoev:nginx:1.24.0"])]),
    }
    ctx.result.info = InfoResult(http=[HTTPFingerprint(url="https://a/", status=200,
                                                       powered_by="PHP/8.1.2")])
    services = vulns.collect_services(ctx)
    cpes = {s.cpe for s in services}
    assert any("openssh" in c for c in cpes)
    assert any(":php:php:8.1.2:" in c for c in cpes)
    nginx = [s for s in services if "nginx" in s.cpe][0]
    assert "a.example.com:443" in nginx.where and "b.example.com:443" in nginx.where  # deduped by CPE
