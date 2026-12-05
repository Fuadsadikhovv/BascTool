"""Static signatures: technology, CDN/WAF and third-party hosting hints."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping

# --------------------------------------------------------------------------- tech
# (name, location, regex) - location: header:<name> | cookie | body
TECH_SIGNATURES: list[tuple[str, str, str]] = [
    ("nginx", "header:server", r"nginx"),
    ("Apache httpd", "header:server", r"apache"),
    ("Microsoft IIS", "header:server", r"microsoft-iis"),
    ("LiteSpeed", "header:server", r"litespeed"),
    ("Caddy", "header:server", r"caddy"),
    ("Envoy", "header:server", r"envoy"),
    ("Tomcat/Coyote", "header:server", r"coyote|tomcat"),
    ("Jetty", "header:server", r"jetty"),
    ("gunicorn", "header:server", r"gunicorn"),
    ("Kestrel", "header:server", r"kestrel"),
    ("PHP", "header:x-powered-by", r"php"),
    ("ASP.NET", "header:x-powered-by", r"asp\.net"),
    ("ASP.NET", "header:x-aspnet-version", r"."),
    ("Express", "header:x-powered-by", r"express"),
    ("Next.js", "header:x-powered-by", r"next\.js"),
    ("Servlet", "header:x-powered-by", r"servlet"),
    ("Drupal", "header:x-generator", r"drupal"),
    ("Drupal", "header:x-drupal-cache", r"."),
    ("Varnish", "header:via", r"varnish"),
    ("Varnish", "header:x-varnish", r"."),
    ("PHP", "cookie", r"^PHPSESSID$"),
    ("Java", "cookie", r"^JSESSIONID$"),
    ("ASP.NET", "cookie", r"^ASP\.NET_SessionId$"),
    ("Laravel", "cookie", r"^laravel_session$"),
    ("Django", "cookie", r"^csrftoken$"),
    ("Ruby on Rails", "cookie", r"^_.*_session$"),
    ("WordPress", "body", r"/wp-content/|/wp-includes/"),
    ("Joomla", "body", r"/media/jui/|content=\"Joomla"),
    ("Drupal", "body", r"Drupal\.settings|/sites/default/files/"),
    ("React", "body", r"data-reactroot|__NEXT_DATA__|react-dom"),
    ("Next.js", "body", r"__NEXT_DATA__|/_next/static/"),
    ("Nuxt.js", "body", r"__NUXT__|/_nuxt/"),
    ("Angular", "body", r"ng-version=|ng-app"),
    ("Vue.js", "body", r"data-v-[0-9a-f]{8}|vue(\.min)?\.js"),
    ("jQuery", "body", r"jquery[.-]"),
    ("Bootstrap", "body", r"bootstrap(\.min)?\.(css|js)"),
    ("Shopify", "body", r"cdn\.shopify\.com"),
    ("Magento", "body", r"Mage\.Cookies|/static/frontend/"),
    ("Grafana", "body", r"grafana-app|<title>Grafana"),
    ("Jenkins", "header:x-jenkins", r"."),
    ("GitLab", "body", r"gitlab-logo|content=\"GitLab"),
]

META_GENERATOR = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", re.I)

# --------------------------------------------------------------------------- CDN / WAF
# (name, header, regex on value) ; header "cookie" matches cookie names
CDN_WAF_HEADERS: list[tuple[str, str, str]] = [
    ("Cloudflare", "server", r"cloudflare"),
    ("Cloudflare", "cf-ray", r"."),
    ("CloudFront", "x-amz-cf-id", r"."),
    ("CloudFront", "via", r"cloudfront"),
    ("Akamai", "server", r"akamai"),
    ("Akamai", "x-akamai-transformed", r"."),
    ("Fastly", "x-served-by", r"cache-"),
    ("Fastly", "x-fastly-request-id", r"."),
    ("Sucuri", "x-sucuri-id", r"."),
    ("Sucuri", "server", r"sucuri"),
    ("Imperva/Incapsula", "x-iinfo", r"."),
    ("Imperva/Incapsula", "x-cdn", r"incapsula|imperva"),
    ("Azure Front Door", "x-azure-ref", r"."),
    ("Google Cloud CDN/LB", "via", r"1\.1 google"),
    ("Varnish cache", "x-varnish", r"."),
    ("F5 BIG-IP", "server", r"big-?ip"),
    ("StackPath", "x-sp-url", r"."),
    ("BunnyCDN", "server", r"bunnycdn"),
    ("Vercel", "x-vercel-id", r"."),
    ("Netlify", "x-nf-request-id", r"."),
    ("AWS WAF/ALB", "server", r"awselb"),
    ("Imperva/Incapsula", "cookie", r"^(incap_ses|visid_incap)"),
    ("F5 BIG-IP", "cookie", r"^BIGipServer"),
    ("Barracuda WAF", "cookie", r"^barra_counter_session"),
    ("Citrix NetScaler", "cookie", r"^(ns_af|citrix_ns_id|NSC_)"),
    ("Cloudflare", "cookie", r"^(__cf_bm|__cfduid|cf_clearance)$"),
    ("AWS ALB", "cookie", r"^AWSALB"),
]

# CNAME suffixes that indicate the host is served by a CDN or third-party SaaS.
THIRD_PARTY_CNAMES: dict[str, str] = {
    "cloudfront.net": "CloudFront",
    "akamaiedge.net": "Akamai",
    "akamai.net": "Akamai",
    "akamaized.net": "Akamai",
    "edgekey.net": "Akamai",
    "edgesuite.net": "Akamai",
    "fastly.net": "Fastly",
    "fastlylb.net": "Fastly",
    "cdn.cloudflare.net": "Cloudflare",
    "azureedge.net": "Azure CDN",
    "azurefd.net": "Azure Front Door",
    "incapdns.net": "Imperva",
    "sucuri.net": "Sucuri",
    "stackpathdns.com": "StackPath",
    "b-cdn.net": "BunnyCDN",
    "cdn77.org": "CDN77",
    "edgecastcdn.net": "Edgecast",
    "llnwd.net": "Limelight",
    "github.io": "GitHub Pages",
    "herokuapp.com": "Heroku",
    "herokudns.com": "Heroku",
    "netlify.app": "Netlify",
    "netlify.com": "Netlify",
    "vercel-dns.com": "Vercel",
    "vercel.app": "Vercel",
    "myshopify.com": "Shopify",
    "shops.myshopify.com": "Shopify",
    "zendesk.com": "Zendesk",
    "wpengine.com": "WP Engine",
    "pantheonsite.io": "Pantheon",
    "squarespace.com": "Squarespace",
    "wixdns.net": "Wix",
    "ghs.googlehosted.com": "Google Sites",
    "hubspot.net": "HubSpot",
    "s3.amazonaws.com": "AWS S3",
    "s3-website": "AWS S3",  # matched as substring below
    "readthedocs.io": "Read the Docs",
    "statuspage.io": "Atlassian Statuspage",
    "helpscoutdocs.com": "Help Scout",
    "freshdesk.com": "Freshdesk",
}

# ASN names (Team Cymru format) that indicate CDN / security proxy networks.
THIRD_PARTY_ASN = re.compile(
    r"CLOUDFLARE|AKAMAI|FASTLY|INCAPSULA|IMPERVA|SUCURI|STACKPATH|HIGHWINDS|EDGECAST|"
    r"LIMELIGHT|CDN77|DATACAMP|BUNNY|ZSCALER|NETLIFY|VERCEL|GITHUB",
    re.I,
)

# Cloudflare publishes these ranges (https://www.cloudflare.com/ips/); offline fallback.
CLOUDFLARE_RANGES = [ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
    "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
)]


def _header(headers: Mapping[str, str], name: str) -> str | None:
    for k, v in headers.items():
        if k.lower() == name:
            return v
    return None


def detect_tech(headers: Mapping[str, str], cookies: Iterable[str], body: str) -> list[str]:
    found: list[str] = []
    cookie_names = list(cookies)
    for name, loc, pattern in TECH_SIGNATURES:
        rx = re.compile(pattern, re.I)
        if loc.startswith("header:"):
            value = _header(headers, loc.split(":", 1)[1])
            hit = value is not None and rx.search(value)
        elif loc == "cookie":
            hit = any(rx.search(c) for c in cookie_names)
        else:
            hit = bool(body) and rx.search(body)
        if hit and name not in found:
            found.append(name)
    if body:
        m = META_GENERATOR.search(body)
        if m:
            gen = f"generator: {m.group(1).strip()}"
            if gen not in found:
                found.append(gen)
    return found


def detect_cdn_waf(headers: Mapping[str, str], cookies: Iterable[str]) -> list[str]:
    found: list[str] = []
    cookie_names = list(cookies)
    for name, hdr, pattern in CDN_WAF_HEADERS:
        rx = re.compile(pattern, re.I)
        if hdr == "cookie":
            hit = any(rx.search(c) for c in cookie_names)
        else:
            value = _header(headers, hdr)
            hit = value is not None and rx.search(value)
        if hit and name not in found:
            found.append(name)
    return found


def third_party_cname(cnames: Iterable[str]) -> str | None:
    """Return provider name if any CNAME in the chain points to a CDN / SaaS."""
    for cname in cnames:
        c = cname.lower().rstrip(".")
        for suffix, provider in THIRD_PARTY_CNAMES.items():
            if c == suffix or c.endswith("." + suffix) or (suffix == "s3-website" and suffix in c):
                return provider
    return None


def is_cloudflare_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in CLOUDFLARE_RANGES)


def third_party_asn(asn_name: str | None) -> bool:
    return bool(asn_name) and bool(THIRD_PARTY_ASN.search(asn_name))
