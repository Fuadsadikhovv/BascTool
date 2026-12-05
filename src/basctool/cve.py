"""CVE lookup: build CPEs from detected products, query NVD, enrich with CISA KEV and EPSS.

Version-based matching is a lead, not proof: a distro may have back-ported a fix while keeping
the upstream version string. Findings are marked unconfirmed for that reason.
"""

from __future__ import annotations

import asyncio
import re

import httpx

from .models import CVE, ServiceVuln

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"

# Map lower-cased nmap/HTTP product names to CPE vendor:product (best-effort, common cases).
PRODUCT_CPE: dict[str, tuple[str, str]] = {
    "nginx": ("nginx", "nginx"),
    "apache httpd": ("apache", "http_server"),
    "apache": ("apache", "http_server"),
    "openssh": ("openbsd", "openssh"),
    "microsoft iis": ("microsoft", "internet_information_services"),
    "iis httpd": ("microsoft", "internet_information_services"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "litespeed": ("litespeed_technologies", "openlitespeed"),
    "tomcat": ("apache", "tomcat"),
    "apache tomcat": ("apache", "tomcat"),
    "coyote": ("apache", "tomcat"),
    "jetty": ("eclipse", "jetty"),
    "node.js": ("nodejs", "node.js"),
    "express": ("openjsf", "express"),
    "php": ("php", "php"),
    "openssl": ("openssl", "openssl"),
    "proftpd": ("proftpd", "proftpd"),
    "vsftpd": ("vsftpd_project", "vsftpd"),
    "pure-ftpd": ("pureftpd", "pure-ftpd"),
    "mysql": ("oracle", "mysql"),
    "mariadb": ("mariadb", "mariadb"),
    "postgresql": ("postgresql", "postgresql"),
    "redis": ("redis", "redis"),
    "mongodb": ("mongodb", "mongodb"),
    "memcached": ("memcached", "memcached"),
    "exim smtpd": ("exim", "exim"),
    "postfix smtpd": ("postfix", "postfix"),
    "dovecot": ("dovecot", "dovecot"),
    "samba smbd": ("samba", "samba"),
    "wordpress": ("wordpress", "wordpress"),
    "drupal": ("drupal", "drupal"),
    "joomla": ("joomla", "joomla"),
    "grafana": ("grafana", "grafana"),
    "jenkins": ("jenkins", "jenkins"),
    "elasticsearch": ("elastic", "elasticsearch"),
    "haproxy": ("haproxy", "haproxy"),
    "varnish": ("varnish-cache", "varnish"),
}

_VER = re.compile(r"\d+(?:\.\d+){1,3}")


def clean_version(version: str | None) -> str | None:
    if not version:
        return None
    m = _VER.search(version)
    return m.group(0) if m else None


def cpe22_to_23(cpe: str) -> str | None:
    """cpe:/a:igor_sysoev:nginx:1.24.0 -> cpe:2.3:a:igor_sysoev:nginx:1.24.0:*:*:*:*:*:*:*"""
    if cpe.startswith("cpe:2.3:"):
        return cpe
    if not cpe.startswith("cpe:/"):
        return None
    parts = cpe[len("cpe:/"):].split(":")
    parts += ["*"] * (5 - len(parts))  # part, vendor, product, version, update
    body = ":".join(parts[:5])
    tail = ":".join(["*"] * (11 - 5))
    return f"cpe:2.3:{body}:{tail}"


def build_cpe(product: str | None, version: str | None) -> str | None:
    """Build a cpe:2.3 string for an application from a product name and version."""
    ver = clean_version(version)
    if not product or not ver:
        return None
    key = product.strip().lower()
    vp = PRODUCT_CPE.get(key)
    if not vp:
        for name, cand in PRODUCT_CPE.items():
            if name in key:
                vp = cand
                break
    if not vp:
        return None
    vendor, prod = vp
    return f"cpe:2.3:a:{vendor}:{prod}:{ver}:*:*:*:*:*:*:*"


def cpe_for_port(cpes: list[str], product: str | None, version: str | None) -> str | None:
    """Prefer nmap's own application CPE; fall back to our product map."""
    ver = clean_version(version)
    for c in cpes:
        c23 = cpe22_to_23(c)
        if c23 and c23.startswith("cpe:2.3:a:"):
            if ver and ":*:*:*:*:*:*:*:*" in c23 and c23.split(":")[5] in ("", "*", "-"):
                parts = c23.split(":")
                parts[5] = ver
                c23 = ":".join(parts)
            return c23
    return build_cpe(product, version)


# ------------------------------------------------------------------ NVD parsing
def _cvss(metrics: dict) -> tuple[float | None, str]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key)
        if entries:
            data = entries[0].get("cvssData", {})
            score = data.get("baseScore")
            sev = (entries[0].get("baseSeverity") or data.get("baseSeverity")
                   or _sev_from_score(score)).lower()
            return score, sev
    return None, "unknown"


def _sev_from_score(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def parse_nvd(data: dict) -> list[CVE]:
    out: list[CVE] = []
    for item in data.get("vulnerabilities", []):
        c = item.get("cve", {})
        cid = c.get("id", "")
        if not cid:
            continue
        descs = [d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"]
        score, sev = _cvss(c.get("metrics", {}))
        out.append(CVE(id=cid, cvss=score, severity=sev,
                       summary=(descs[0] if descs else "")[:300],
                       url=f"https://nvd.nist.gov/vuln/detail/{cid}"))
    return out


def parse_epss(data: dict) -> dict[str, float]:
    out: dict[str, float] = {}
    for row in data.get("data", []):
        cid, score = row.get("cve"), row.get("epss")
        if cid and score is not None:
            try:
                out[cid] = float(score)
            except (TypeError, ValueError):
                pass
    return out


def parse_kev(data: dict) -> set[str]:
    return {v.get("cveID") for v in data.get("vulnerabilities", []) if v.get("cveID")}


def rank(cves: list[CVE]) -> list[CVE]:
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4, "unknown": 5}
    return sorted(cves, key=lambda c: (not c.kev, sev_order.get(c.severity, 5), -(c.cvss or 0)))


# ------------------------------------------------------------------ live client
class CVEClient:
    def __init__(self, net, api_key: str | None = None, max_per_service: int = 15):
        self.net = net
        self.api_key = api_key
        self.max_per_service = max_per_service
        self._kev: set[str] | None = None

    async def _kev_set(self) -> set[str]:
        if self._kev is None:
            self._kev = set()
            try:
                await self.net.limiter.acquire()
                r = await self.net.api.get(KEV_URL, timeout=60)
                if r.status_code == 200:
                    self._kev = parse_kev(r.json())
            except (httpx.HTTPError, ValueError):
                pass
        return self._kev

    async def lookup(self, cpe23: str) -> list[CVE]:
        headers = {"apiKey": self.api_key} if self.api_key else {}
        params = {"virtualMatchString": cpe23, "resultsPerPage": self.max_per_service}
        try:
            await self.net.limiter.acquire()
            r = await self.net.api.get(NVD_URL, params=params, headers=headers, timeout=60)
            if r.status_code != 200:
                return []
            cves = parse_nvd(r.json())
        except (httpx.HTTPError, ValueError):
            return []
        if not cves:
            return []
        kev = await self._kev_set()
        for c in cves:
            c.kev = c.id in kev
        await self._add_epss(cves)
        return rank(cves)[: self.max_per_service]

    async def _add_epss(self, cves: list[CVE]) -> None:
        ids = ",".join(c.id for c in cves)
        try:
            await self.net.limiter.acquire()
            r = await self.net.api.get(EPSS_URL, params={"cve": ids}, timeout=30)
            if r.status_code == 200:
                scores = parse_epss(r.json())
                for c in cves:
                    c.epss = scores.get(c.id)
        except (httpx.HTTPError, ValueError):
            pass
