import httpx
import respx

from basctool.intel import Resolution
from basctool.models import Subdomain
from basctool.stages import subs


def test_clean_name():
    assert subs.clean_name("*.API.example.com.", "example.com") == "api.example.com"
    assert subs.clean_name("example.com", "example.com") == "example.com"
    assert subs.clean_name("evil-example.com", "example.com") is None
    assert subs.clean_name("user@example.com", "example.com") is None
    assert subs.clean_name("bad host.example.com", "example.com") is None


def test_parse_crtsh():
    data = [
        {"common_name": "example.com", "name_value": "example.com\n*.example.com\nwww.example.com"},
        {"common_name": "mail.example.com", "name_value": "mail.example.com\nother.org"},
    ]
    assert subs.parse_crtsh(data, "example.com") == {"example.com", "www.example.com", "mail.example.com"}


def test_parse_subfinder():
    text = '{"host":"a.example.com","input":"example.com","source":"crtsh"}\n' \
           'b.example.com\n{"host":"x.other.com"}\n{broken json\n'
    assert subs.parse_subfinder(text, "example.com") == {"a.example.com", "b.example.com"}


def test_parse_api_sources():
    assert subs.parse_securitytrails({"subdomains": ["www", "dev.api"]}, "example.com") == \
        {"www.example.com", "dev.api.example.com"}
    assert subs.parse_virustotal({"data": [{"id": "vpn.example.com"}, {"id": "x.org"}]}, "example.com") == \
        {"vpn.example.com"}


def test_wildcard_logic():
    wc = {"192.0.2.99"}
    assert subs.is_wildcard_hit(["192.0.2.99"], wc)
    assert not subs.is_wildcard_hit(["192.0.2.99", "192.0.2.1"], wc)
    assert not subs.is_wildcard_hit(["192.0.2.1"], set())
    assert not subs.is_wildcard_hit([], wc)


def test_group_by_ip_dedupes():
    s = [Subdomain(name="a.example.com", scan_ips=["192.0.2.1"]),
         Subdomain(name="b.example.com", scan_ips=["192.0.2.1", "192.0.2.2"]),
         Subdomain(name="c.example.com", scan_ips=[])]
    assert subs.group_by_ip(s) == {"192.0.2.1": ["a.example.com", "b.example.com"],
                                   "192.0.2.2": ["b.example.com"]}


def test_wordlist_builtin_and_custom(tmp_path):
    assert "www" in subs.load_wordlist(None)
    p = tmp_path / "w.txt"
    p.write_text("# c\nAdmin\nadmin\n\nvpn\n")
    assert subs.load_wordlist(str(p)) == ["admin", "vpn"]


def test_base_domains(make_ctx):
    ctx = make_ctx("example.com\n*.dev.example.org\n", "https://www.example.com")
    assert subs.base_domains(ctx) == ["example.com"]


@respx.mock
async def test_run_flags_out_of_scope_and_scans_by_ip(make_ctx, monkeypatch):
    ctx = make_ctx("example.com\n!legacy.example.com\n", "example.com", api_keys={})
    ctx.stages = ["subs", "ports"]
    respx.get(url__startswith="https://crt.sh/").mock(return_value=httpx.Response(200, json=[
        {"name_value": "www.example.com\napi.example.com\ncdn.example.com\nlegacy.example.com\ngone.example.com"}]))
    respx.get(url__regex=r"https?://(www|api)\.example\.com/").mock(return_value=httpx.Response(200))
    fake = {
        "www.example.com": Resolution("www.example.com", ["192.0.2.1"]),
        "api.example.com": Resolution("api.example.com", ["192.0.2.1"]),
        "cdn.example.com": Resolution("cdn.example.com", ["104.16.1.1"], ["x.cdn.cloudflare.net"],
                                      {"104.16.1.1"}, "CNAME -> Cloudflare"),
        "legacy.example.com": Resolution("legacy.example.com", ["192.0.2.5"]),
        "gone.example.com": Resolution("gone.example.com", []),
    }
    ctx.resolutions.update(fake)

    async def no_subfinder(ctx_, base):
        return set()
    monkeypatch.setattr(subs, "src_subfinder", no_subfinder)
    scanned = {}

    from basctool.stages import ports

    async def fake_scan_many(ctx_, targets):
        scanned.update(targets)
    monkeypatch.setattr(ports, "scan_many", fake_scan_many)

    out = await subs.run(ctx)
    by = {s.name: s for s in out.subdomains}
    assert by["www.example.com"].in_scope and by["api.example.com"].in_scope
    assert by["www.example.com"].live_urls == ["https://www.example.com/", "http://www.example.com/"]
    assert not by["cdn.example.com"].in_scope and "third-party" in by["cdn.example.com"].scope_reason
    assert by["cdn.example.com"].live_urls == []  # never touched
    assert not by["legacy.example.com"].in_scope
    assert not by["gone.example.com"].in_scope
    assert scanned == {"192.0.2.1": ["api.example.com", "www.example.com"]}
    assert any(o.startswith("cdn.example.com") for o in ctx.result.out_of_scope)
    await ctx.net.close()
