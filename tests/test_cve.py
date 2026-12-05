from basctool import cve
from basctool.models import CVE


def test_cpe_conversion_and_build():
    assert cve.cpe22_to_23("cpe:/a:igor_sysoev:nginx:1.24.0") == \
        "cpe:2.3:a:igor_sysoev:nginx:1.24.0:*:*:*:*:*:*:*"
    assert cve.build_cpe("nginx", "1.24.0") == "cpe:2.3:a:nginx:nginx:1.24.0:*:*:*:*:*:*:*"
    assert cve.build_cpe("Apache httpd", "2.4.49 (Ubuntu)") == \
        "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
    assert cve.build_cpe("OpenSSH", "8.9p1 Ubuntu-3ubuntu0.6") == \
        "cpe:2.3:a:openbsd:openssh:8.9:*:*:*:*:*:*:*"
    assert cve.build_cpe("Totally Unknown Server", "1.0") is None
    assert cve.build_cpe("nginx", None) is None


def test_cpe_for_port_prefers_nmap_cpe():
    out = cve.cpe_for_port(["cpe:/a:openbsd:openssh:8.9p1"], "OpenSSH", "8.9p1")
    assert out.startswith("cpe:2.3:a:openbsd:openssh:")


def test_parse_nvd():
    data = {"vulnerabilities": [
        {"cve": {"id": "CVE-2021-41773",
                 "descriptions": [{"lang": "en", "value": "Path traversal in Apache 2.4.49"},
                                  {"lang": "es", "value": "ignored"}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}, "baseSeverity": "HIGH"}]}}},
        {"cve": {"id": "CVE-2000-0000", "descriptions": [], "metrics": {}}}]}
    cves = cve.parse_nvd(data)
    assert cves[0].id == "CVE-2021-41773" and cves[0].cvss == 7.5 and cves[0].severity == "high"
    assert "Path traversal" in cves[0].summary
    assert cves[1].severity == "unknown"


def test_parse_epss_and_kev_and_rank():
    assert cve.parse_epss({"data": [{"cve": "CVE-1", "epss": "0.97"}]}) == {"CVE-1": 0.97}
    assert cve.parse_kev({"vulnerabilities": [{"cveID": "CVE-2021-41773"}]}) == {"CVE-2021-41773"}
    cves = [CVE(id="a", severity="medium", cvss=5.0), CVE(id="b", severity="low", cvss=3.0, kev=True),
            CVE(id="c", severity="critical", cvss=9.8)]
    ranked = cve.rank(cves)
    assert ranked[0].id == "b"  # KEV first regardless of score
    assert ranked[1].id == "c" and ranked[2].id == "a"


def test_clean_version():
    assert cve.clean_version("8.9p1 Ubuntu-3ubuntu0.6") == "8.9"
    assert cve.clean_version("1.24.0") == "1.24.0"
    assert cve.clean_version("nginx") is None
