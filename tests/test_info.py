import ssl
from pathlib import Path

import httpx
import respx

from basctool.intel import Resolution, parse_cymru_asname, parse_cymru_origin
from basctool.stages import info

FIX = Path(__file__).parent / "fixtures"


def test_title_and_cookies():
    assert info.parse_title("<html><TITLE> Hello &amp;\n World </title>") == "Hello & World"
    assert info.parse_title("no title") is None
    cookies = info.parse_set_cookies([
        "PHPSESSID=abc; path=/; HttpOnly; Secure; SameSite=Lax",
        "__cf_bm=xyz; Max-Age=1800",
    ])
    assert cookies == ["PHPSESSID [secure, httponly, samesite=lax]", "__cf_bm"]
    assert info.cookie_names(cookies) == ["PHPSESSID", "__cf_bm"]


def test_rdap_domain_parse():
    data = {
        "events": [
            {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2030-08-13T04:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2024-08-14T07:01:34Z"},
        ],
        "entities": [
            {"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"],
                                                              ["fn", {}, "text", "RESERVED-IANA"]]],
             "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse"]]]}]},
            {"roles": ["registrant"], "vcardArray": ["vcard", [
                ["fn", {}, "text", "Example Org"],
                ["adr", {}, "text", ["", "", "", "", "", "", "US"]]]]},
        ],
        "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}, {"ldhName": "b.iana-servers.net."}],
    }
    w = info.parse_rdap_domain(data, "example.com")
    assert w.registrar == "RESERVED-IANA"
    assert w.org == "Example Org" and w.country == "US"
    assert w.created.startswith("1995") and w.expires.startswith("2030") and w.updated.startswith("2024")
    assert w.name_servers == ["a.iana-servers.net", "b.iana-servers.net"]


def test_ipwhois_parse():
    data = {
        "asn": "15133", "asn_description": "EDGECAST, US", "asn_country_code": "US",
        "network": {"cidr": "93.184.216.0/24", "name": "EDGECAST-NETBLK-03", "country": None,
                    "events": [{"action": "registration", "timestamp": "2008-06-02T00:00:00Z"}]},
        "objects": {"EC-1": {"roles": ["registrant"], "contact": {"name": "Edgecast Inc."}}},
    }
    w = info.parse_ipwhois(data, "93.184.216.34")
    assert (w.asn, w.country, w.network, w.org) == ("15133", "US", "93.184.216.0/24", "Edgecast Inc.")
    assert w.created.startswith("2008")


def test_pywhois_parse():
    from datetime import datetime
    w = info.parse_pywhois({
        "registrar": "MarkMonitor Inc.", "creation_date": [datetime(1997, 9, 15), datetime(1997, 9, 15)],
        "expiration_date": datetime(2028, 9, 14), "name_servers": ["NS1.GOOGLE.COM", "ns1.google.com"],
        "country": "US", "org": "Google LLC",
    }, "google.com")
    assert w.registrar == "MarkMonitor Inc." and w.created.startswith("1997-09-15")
    assert w.name_servers == ["ns1.google.com"]


def test_cert_decode():
    der = ssl.PEM_cert_to_DER_cert((FIX / "test.pem").read_text())
    tls = info.parse_cert_dict(info.decode_der_cert(der))
    assert "commonName=test.example.com" in tls.subject
    assert tls.issuer == tls.subject  # self-signed
    assert tls.sans == ["test.example.com", "api.example.com", "127.0.0.1"]
    assert tls.not_after


def test_cymru_parsers():
    o = parse_cymru_origin('"13335 | 104.16.0.0/13 | US | arin | 2014-03-28"')
    assert (o.asn, o.prefix, o.country) == ("13335", "104.16.0.0/13", "US")
    assert parse_cymru_asname("13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US") \
        .startswith("CLOUDFLARENET")
    assert parse_cymru_origin("garbage").asn is None


def test_candidate_urls():
    assert info.candidate_urls("example.com", None, None) == ["https://example.com/", "http://example.com/"]
    assert info.candidate_urls("example.com", "http", 8080, "/app") == ["http://example.com:8080/app"]
    assert info.candidate_urls("2001:db8::1", "https", 443) == ["https://[2001:db8::1]/"]


@respx.mock
async def test_fingerprint_follows_only_in_scope_redirects(make_ctx):
    ctx = make_ctx()
    for h in ("example.com", "www.example.com"):
        ctx.resolutions[h] = Resolution(name=h, ips=["192.0.2.1"])
    respx.get("http://example.com/").mock(return_value=httpx.Response(301, headers={"Location": "https://www.example.com/"}))
    respx.get("https://www.example.com/").mock(return_value=httpx.Response(
        302, headers={"Location": "https://login.evil-sso.net/x"}))
    fp, _ = await info.fingerprint_url(ctx, "http://example.com/")
    assert fp.status == 302
    assert any("not followed: login.evil-sso.net" in r for r in fp.redirects)
    assert "login.evil-sso.net" in ctx.result.out_of_scope
    await ctx.net.close()


@respx.mock
async def test_fingerprint_detects_tech(make_ctx):
    ctx = make_ctx()
    body = '<html><head><title>Shop</title><meta name="generator" content="WordPress 6.4">' \
           '</head><link href="/wp-content/x.css"></html>'
    respx.get("https://example.com/").mock(return_value=httpx.Response(200, headers=[
        ("content-type", "text/html"), ("server", "cloudflare"), ("cf-ray", "abc"),
        ("x-powered-by", "PHP/8.2"), ("set-cookie", "PHPSESSID=1; HttpOnly")], text=body))
    fp, _ = await info.fingerprint_url(ctx, "https://example.com/")
    assert fp.title == "Shop" and fp.server == "cloudflare"
    assert {"PHP", "WordPress", "generator: WordPress 6.4"} <= set(fp.tech)
    assert fp.cdn_waf == ["Cloudflare"]
    await ctx.net.close()


# ---------------------------------------------------------------- regression: AXFR needs an IP
def test_zone_transfer_resolves_nameserver_name(monkeypatch):
    import asyncio

    import dns.query
    import dns.zone

    from basctool.config import Config
    from basctool.intel import DNSClient

    seen = []

    def fake_xfr(where, zone, **kw):
        seen.append(where)
        return iter(())

    zone = dns.zone.from_text("@ 3600 IN SOA ns1 h 1 2 3 4 5\n@ 3600 IN NS ns1\nns1 IN A 192.0.2.53\nwww IN A 192.0.2.1\n",
                              origin="example.com")
    monkeypatch.setattr(dns.query, "xfr", fake_xfr)
    monkeypatch.setattr(dns.zone, "from_xfr", lambda gen: (list(gen), zone)[1])

    client = DNSClient(Config())

    async def fake_query(name, rtype):
        return ["192.0.2.53"] if (name, rtype) == ("ns1.example.com", "A") else []
    monkeypatch.setattr(client, "query", fake_query)

    status, count = asyncio.run(client.zone_transfer("example.com", "ns1.example.com", 2))
    assert seen == ["192.0.2.53"]          # the IP, never the hostname
    assert status == "vulnerable" and count == 4
