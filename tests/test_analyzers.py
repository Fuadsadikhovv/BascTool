from basctool import email_sec, jsanalyze, takeover, webchecks
from basctool.models import TLSInfo


def test_spf_dmarc():
    es = email_sec.analyze(
        ['v=spf1 include:_spf.google.com ~all', 'other'],
        ['v=DMARC1; p=none; rua=mailto:x@e.com'], [])
    assert es.spf_policy == "~all" and es.dmarc_policy == "none"
    assert any("softfail" in i for i in es.issues)
    assert any("p=none" in i for i in es.issues)
    assert any("DKIM" in i for i in es.issues)

    strict = email_sec.analyze(['v=spf1 -all'], ['v=DMARC1; p=reject'], ["google"])
    assert strict.spf_policy == "-all" and strict.dmarc_policy == "reject"
    assert strict.issues == []  # clean

    missing = email_sec.analyze([], [], [])
    assert missing.spf is None and missing.dmarc_policy == "(missing)"
    assert any("No SPF" in i for i in missing.issues) and any("No DMARC" in i for i in missing.issues)


def test_security_headers():
    issues = webchecks.analyze_headers({"X-Content-Type-Options": "nosniff"}, is_https=True)
    names = {i.header for i in issues}
    assert "Strict-Transport-Security" in names and "Content-Security-Policy" in names
    assert "X-Content-Type-Options" not in names  # present & correct
    # CSP frame-ancestors substitutes for X-Frame-Options
    good = webchecks.analyze_headers({"content-security-policy": "frame-ancestors 'none'",
                                      "x-content-type-options": "nosniff"}, is_https=False)
    assert "X-Frame-Options" not in {i.header for i in good}


def test_cors():
    assert "dangerous" in webchecks.analyze_cors({"Access-Control-Allow-Origin": "*",
                                                  "Access-Control-Allow-Credentials": "true"})
    assert webchecks.analyze_cors({"Access-Control-Allow-Origin": "*"}).startswith("Access-Control")
    assert webchecks.analyze_cors({}) is None


def test_grade_tls():
    tls = TLSInfo(subject="CN=e.com", issuer="CN=e.com", sans=["e.com"], days_left=5,
                  protocols=["TLSv1.0", "TLSv1.3"])
    webchecks.grade_tls(tls, "e.com")
    assert tls.self_signed
    assert any("self-signed" in i for i in tls.issues)
    assert any("expires in 5" in i for i in tls.issues)
    assert any("TLSv1.0" in i for i in tls.issues)
    mismatch = webchecks.grade_tls(TLSInfo(sans=["other.com"]), "e.com")
    assert any("does not cover" in i for i in mismatch.issues)


def test_takeover():
    gh_unclaimed = takeover.detect_takeover(
        ["user.github.io"], "<h1>There isn't a GitHub Pages site here.</h1>", resolves=True)
    assert "GitHub Pages" in gh_unclaimed
    dangling = takeover.detect_takeover(["app.herokuapp.com"], "", resolves=False)
    assert "dangling" in dangling
    assert takeover.detect_takeover(["www.example.com"], "normal site", resolves=True) == ""
    assert takeover.detect_takeover(["user.github.io"], "<html>Real site</html>", resolves=True) == ""


def test_js_secrets_and_endpoints():
    js = '''
    const AWS = "AKIAIOSFODNN7EXAMPLE";
    var key = "AIzaSyA1234567890abcdefghijklmnopqrstuv";
    fetch("/api/v2/users/me");
    const u = "https://api.example.com/internal/secret";
    const safe = "api_key=your_api_key_here";
    '''
    found = jsanalyze.scan_js("https://example.com/app.js", js)
    secrets = {f.detail for f in found if f.kind == "secret"}
    endpoints = {f.value for f in found if f.kind == "endpoint"}
    assert "AWS access key id" in secrets and "Google API key" in secrets
    assert "/api/v2/users/me" in endpoints
    assert "https://api.example.com/internal/secret" in endpoints
    # placeholder values are ignored
    assert not any("your_api_key" in f.value for f in found)


def test_js_cross_host_filtered():
    js = 'x="https://evil.com/api/x"; y="/api/local"'
    found = jsanalyze.scan_js("https://example.com/a.js", js, same_host_only=True)
    vals = {f.value for f in found}
    assert "/api/local" in vals and "https://evil.com/api/x" not in vals


def test_extract_script_srcs():
    html = '<script src="/static/app.js"></script><script src="https://cdn.other.com/x.js"></script>' \
           '<script src="https://example.com/b.js?v=2"></script><script>inline()</script>'
    srcs = jsanalyze.extract_script_srcs(html, "https://example.com/", same_host_only=True)
    assert "https://example.com/static/app.js" in srcs
    assert "https://example.com/b.js?v=2" in srcs
    assert all("other.com" not in s for s in srcs)
