import asyncio
import json
from pathlib import Path
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
import respx

from basctool.stages import files


def test_is_interesting():
    assert files.is_interesting("http://x/backup.tar.gz")
    assert files.is_interesting("http://x/a/.git/config")
    assert files.is_interesting("http://x/db.SQL")
    assert files.is_interesting("http://x/.DS_Store")
    assert not files.is_interesting("http://x/index.php?f=a.zip")
    assert not files.is_interesting("http://x/about.html")


def test_parse_wayback_cdx():
    data = [["original", "statuscode", "mimetype", "length", "timestamp"],
            ["http://example.com/backup.zip", "200", "application/zip", "1234", "20190101000000"],
            ["short"]]
    rows = files.parse_wayback_cdx(data)
    assert rows == [{"original": "http://example.com/backup.zip", "statuscode": "200",
                     "mimetype": "application/zip", "length": "1234", "timestamp": "20190101000000"}]
    assert files.parse_wayback_cdx([]) == []


def test_parse_gau():
    assert files.parse_gau('https://a/x.zip\n{"url":"http://a/y.sql"}\njunk\n') == \
        ["https://a/x.zip", "http://a/y.sql"]


def test_parse_robots():
    paths, sm = files.parse_robots(
        "User-agent: *\nDisallow: /admin/ # secret\nDisallow:\nAllow: /public\nSitemap: https://e.com/s.xml\n")
    assert paths == ["/admin/", "/public"] and sm == ["https://e.com/s.xml"]


def test_parse_sitemap():
    urlset = ('<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
              '<url><loc>https://e.com/a</loc></url><url><loc> https://e.com/b </loc></url></urlset>')
    assert files.parse_sitemap(urlset) == (["https://e.com/a", "https://e.com/b"], [])
    index = ('<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
             '<sitemap><loc>https://e.com/s1.xml</loc></sitemap></sitemapindex>')
    assert files.parse_sitemap(index) == ([], ["https://e.com/s1.xml"])
    assert files.parse_sitemap("<html>not xml") == ([], [])


def test_parse_security_txt():
    t = "-----BEGIN PGP SIGNED MESSAGE-----\nContact: mailto:sec@e.com\nContact: https://e.com/sec\n" \
        "Expires: 2027-01-01T00:00:00Z\n# comment\n"
    assert files.parse_security_txt(t) == {"contact": ["mailto:sec@e.com", "https://e.com/sec"],
                                           "expires": ["2027-01-01T00:00:00Z"]}


def test_parse_ffuf():
    data = {"results": [{"url": "http://e.com/admin", "status": 301, "length": 0, "content-type": ""}]}
    f = files.parse_ffuf(data)[0]
    assert (f.url, f.status, f.size, f.content_type, f.source) == ("http://e.com/admin", 301, 0, None, "brute")


def test_soft_404_comparator():
    h = httpx.Headers({"content-length": "1000"})
    base = [files.make_signature(200, h, b"<html>Not here: /abc123</html>", "/abc123")]
    same_page_other_path = files.make_signature(200, httpx.Headers(), b"<html>Not here: /backup.zip</html>",
                                                "/backup.zip")
    assert files.is_soft_404(same_page_other_path, base)
    similar_len = files.make_signature(200, httpx.Headers({"content-length": "1010"}), b"x", "/y")
    assert files.is_soft_404(similar_len, base)
    real = files.make_signature(200, httpx.Headers({"content-length": "52311"}), b"PK\x03\x04", "/b.zip")
    assert not files.is_soft_404(real, base)
    redir = [files.make_signature(302, httpx.Headers({"location": "/login?next=/q1"}), b"", "/q1")]
    assert files.is_soft_404(files.make_signature(302, httpx.Headers({"location": "/login?next=/.env"}),
                                                  b"", "/.env"), redir)
    assert not files.is_soft_404(real, [])


def test_common_paths_load():
    paths = dict(files.load_common_paths())
    assert paths["/.git/HEAD"].startswith("^ref")
    assert "/.env" in paths and paths["/robots.txt" if "/robots.txt" in paths else "/.htaccess"] is None


# --------------------------------------------------------------------------- local e2e
class Handler(BaseHTTPRequestHandler):
    requests: list = []
    PAGES = {
        "/robots.txt": (200, "text/plain", b"User-agent: *\nDisallow: /secret-admin/\n"),
        "/.git/HEAD": (200, "text/plain", b"ref: refs/heads/main\n"),
        "/backup.zip": (200, "application/zip", b"PK\x03\x04" + b"\0" * 4000),
        "/uploads/": (200, "text/html", b"<html><title>Index of /uploads</title></html>"),
        "/secret-admin/": (403, "text/html", b"forbidden"),
    }

    def _send(self, head):
        Handler.requests.append((self.command, self.path, self.headers.get("Range")))
        status, ctype, body = self.PAGES.get(self.path, (404, "text/html", b"not found"))
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not head:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def do_GET(self):
        self._send(False)

    def do_HEAD(self):
        self._send(True)

    def log_message(self, *a):
        pass


@pytest.fixture
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}/"
    srv.shutdown()


async def test_scan_host_local(make_ctx, server, monkeypatch):
    ctx = make_ctx("127.0.0.1\n", "127.0.0.1")

    async def no_archive(ctx_, host):
        return []
    monkeypatch.setattr(files, "archived_urls", no_archive)
    Handler.requests.clear()
    hf = await files.scan_host(ctx, server)
    await ctx.net.close()
    by = {f.url.replace(server, "/"): f for f in hf.findings}
    assert hf.robots_disallow == ["/secret-admin/"]
    assert "content signature matched" in by["/.git/HEAD"].note
    assert by["/backup.zip"].status == 200 and by["/backup.zip"].content_type == "application/zip"
    assert by["/backup.zip"].size == 4004
    assert "DIRECTORY LISTING" in by["/uploads/"].note
    assert by["/secret-admin/"].status == 403 and by["/secret-admin/"].source == "robots"
    assert "/.env" not in by
    # never a full GET: every GET of a candidate file is a ranged peek
    zip_gets = [r for r in Handler.requests if r[0] == "GET" and r[1] == "/backup.zip"]
    assert zip_gets and all(r[2] == "bytes=0-511" for r in zip_gets)


@respx.mock
async def test_ranged_peek_reports_full_size(make_ctx):
    ctx = make_ctx()
    route = respx.get("https://example.com/.env").mock(return_value=httpx.Response(
        206, headers={"content-range": "bytes 0-511/9000", "content-type": "text/plain"},
        content=b"DB_PASSWORD=x\n"))
    f = await files.check_url(ctx, "https://example.com/.env", "common-path", [], r"^[A-Z0-9_]+\s*=")
    await ctx.net.close()
    assert route.calls[0].request.headers["range"] == "bytes=0-511"
    assert (f.status, f.size, f.note) == (200, 9000, "content signature matched")


# --------------------------------------------------------------------------- WAF mid-scan
CF_HEADERS = {"server": "cloudflare", "cf-ray": "8a1b-FRA", "content-type": "text/html"}
CF_BLOCK = b"<html><title>Attention Required! | Cloudflare</title>Sorry, you have been blocked.</html>"


@respx.mock
async def test_head_403_block_page_is_not_a_finding(make_ctx):
    """A WAF that starts blocking mid-scan answers HEAD with a bodiless 403. That must be
    re-checked with a small GET and dropped, not reported as an existing file."""
    ctx = make_ctx()
    respx.head("https://example.com/dump.sql").mock(return_value=httpx.Response(403, headers=CF_HEADERS))
    get = respx.get("https://example.com/dump.sql").mock(
        return_value=httpx.Response(403, headers=CF_HEADERS, content=CF_BLOCK))
    f = await files.check_url(ctx, "https://example.com/dump.sql", "common-path", [])
    await ctx.net.close()
    assert f is None
    assert get.calls[0].request.headers["range"] == "bytes=0-511"   # still never a full download


@respx.mock
async def test_head_403_from_the_application_is_still_reported(make_ctx):
    ctx = make_ctx()
    respx.head("https://example.com/admin/").mock(return_value=httpx.Response(403))
    respx.get("https://example.com/admin/").mock(
        return_value=httpx.Response(403, headers={"content-type": "text/html"}, content=b"Forbidden"))
    respx.head("https://example.com/private.log").mock(return_value=httpx.Response(403))
    respx.get("https://example.com/private.log").mock(
        return_value=httpx.Response(403, headers={"content-type": "text/html"}, content=b"Forbidden"))
    f = await files.check_url(ctx, "https://example.com/private.log", "common-path", [])
    await ctx.net.close()
    assert f is not None and f.status == 403


@respx.mock
async def test_ffuf_hits_are_rechecked_for_waf_pages(make_ctx, monkeypatch, tmp_path):
    ctx = make_ctx()
    monkeypatch.setattr(files, "which", lambda name, why="": "/usr/bin/ffuf")
    seen_args = []

    async def fake_run_cmd(args, timeout=None):
        seen_args.extend(args)
        out = args[args.index("-o") + 1]
        Path(out).write_text(json.dumps({"results": [
            {"url": "https://example.com/real.bak", "status": 200, "length": 10},
            {"url": "https://example.com/blocked.bak", "status": 403, "length": 90}]}))

        class R:
            stderr = ""
        return R()
    monkeypatch.setattr(files, "run_cmd", fake_run_cmd)
    respx.head("https://example.com/real.bak").mock(return_value=httpx.Response(200, headers={"content-length": "10"}))
    respx.head("https://example.com/blocked.bak").mock(return_value=httpx.Response(403, headers=CF_HEADERS))
    respx.get("https://example.com/blocked.bak").mock(
        return_value=httpx.Response(403, headers=CF_HEADERS, content=CF_BLOCK))
    out = await files.dir_brute(ctx, "https://example.com/", [])
    await ctx.net.close()
    assert [f.url for f in out] == ["https://example.com/real.bak"]
    assert "-sf" in seen_args   # ffuf stops itself when nearly everything is 403


async def test_ffuf_not_started_for_a_blocked_host(make_ctx, monkeypatch):
    ctx = make_ctx()
    monkeypatch.setattr(files, "which", lambda name, why="": "/usr/bin/ffuf")
    called = []

    async def fake_run_cmd(args, timeout=None):
        called.append(args)
    monkeypatch.setattr(files, "run_cmd", fake_run_cmd)
    monkeypatch.setattr(ctx.net.monitor, "state", lambda host: "blocked")
    async def no_brute(urls, fn, limit):
        return []
    monkeypatch.setattr(files, "bounded_gather", no_brute)
    await files.dir_brute(ctx, "https://example.com/", [])
    await ctx.net.close()
    assert called == []
