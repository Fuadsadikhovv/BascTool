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


# ---------------------------------------------------------------- regression tests (review fixes)
import asyncio

import httpx
import respx

from basctool import cve as cvemod


def test_product_matching_is_word_based_and_avoids_ambiguous_names():
    assert cvemod.build_cpe("Apache Solr", "8.11.1") is None          # not Apache httpd
    assert cvemod.build_cpe("phpMyAdmin", "5.2.0") is None            # not PHP
    assert cvemod.build_cpe("Microsoft-IIS", "10.0").startswith("cpe:2.3:a:microsoft:internet_information_services:10.0")
    assert cvemod.build_cpe("Microsoft IIS httpd", "10.0").startswith("cpe:2.3:a:microsoft:internet_information_services")
    assert ":apache:tomcat:9.0.1:" in cvemod.build_cpe("Apache Tomcat/Coyote JSP engine", "9.0.1")


def test_versionless_nmap_cpe_is_never_used_without_a_version():
    assert cvemod.cpe_for_port(["cpe:/a:igor_sysoev:nginx"], "nginx", None) is None
    assert cvemod.cpe_for_port(["cpe:/a:igor_sysoev:nginx"], "nginx", "1.18.0") == \
        "cpe:2.3:a:igor_sysoev:nginx:1.18.0:*:*:*:*:*:*:*"


def _nvd_item(cid, score, status="Analyzed"):
    return {"cve": {"id": cid, "vulnStatus": status, "descriptions": [{"lang": "en", "value": cid}],
                    "metrics": {"cvssMetricV31": [
                        {"type": "Secondary", "cvssData": {"baseScore": 1.0, "baseSeverity": "LOW"}},
                        {"type": "Primary", "cvssData": {"baseScore": score,
                                                         "baseSeverity": "CRITICAL" if score >= 9 else "LOW"}}]}}}


class _Net:
    def __init__(self, client):
        self.api = client

        class _L:
            async def acquire(self):
                return None
        self.limiter = _L()


@respx.mock
def test_lookup_ranks_full_result_set_and_retries_rate_limit():
    old = [_nvd_item(f"CVE-2000-{i:04d}", 2.0) for i in range(30)]   # oldest first, low severity
    data = {"vulnerabilities": old + [_nvd_item("CVE-2021-41773", 9.8), _nvd_item("CVE-2001-9999", 9.9, "Rejected")]}
    nvd = respx.get(cvemod.NVD_URL).mock(side_effect=[httpx.Response(403), httpx.Response(200, json=data)])
    respx.get(cvemod.KEV_URL).mock(return_value=httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2021-41773"}]}))
    respx.get(cvemod.EPSS_URL).mock(return_value=httpx.Response(200, json={"data": [{"cve": "CVE-2021-41773", "epss": "0.97"}]}))

    async def go():
        async with httpx.AsyncClient() as c:
            client = cvemod.CVEClient(_Net(c), api_key="k", max_per_service=5)
            client.interval = 0.0
            return await client.lookup("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")

    res = asyncio.run(go())
    assert nvd.call_count == 2                       # retried after the 403
    assert res[0].id == "CVE-2021-41773" and res[0].kev and res[0].epss == 0.97
    assert res[0].cvss == 9.8                        # primary score, not the secondary one
    assert len(res) == 5 and "CVE-2001-9999" not in {c.id for c in res}


@respx.mock
def test_lookup_failure_is_none_not_empty():
    respx.get(cvemod.NVD_URL).mock(return_value=httpx.Response(404))

    async def go():
        async with httpx.AsyncClient() as c:
            client = cvemod.CVEClient(_Net(c))
            client.interval = 0.0
            return await client.lookup("cpe:2.3:a:x:y:1.0:*:*:*:*:*:*:*")

    assert asyncio.run(go()) is None


def test_unkeyed_client_paces_requests():
    async def go():
        client = cvemod.CVEClient(_Net(None))
        client.interval = 0.2
        loop = asyncio.get_running_loop()
        t0 = loop.time()
        for _ in range(3):
            await client._pace()
        return loop.time() - t0

    assert asyncio.run(go()) >= 0.39
    assert cvemod.CVEClient(_Net(None)).interval > 6     # NVD public limit: 5 req / 30 s
