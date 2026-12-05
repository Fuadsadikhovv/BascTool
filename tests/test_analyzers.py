from basctool import email_sec, jsanalyze, takeover, webchecks
from basctool.models import TLSInfo


def test_spf_dmarc():
    es = email_sec.analyze(
        ['v=spf1 include:_spf.google.com ~all', 'other'],
        ['v=DMARC1; p=none; rua=mailto:x@e.com'], [])
    assert es.spf_policy == "~all" and es.dmarc_policy == "none"
    assert any("softfail" in i for i in es.issues)
    assert any("p=none" in i for i in es.issues)
    assert not any("DKIM" in i for i in es.issues)  # guessed selectors: absence is not a finding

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
    const AWS = "AKIA4Q7ZJ2X9LMNB3K5T";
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


# ---------------------------------------------------------------- regression tests (review fixes)
def test_js_placeholders_in_double_quotes_and_doc_keys_ignored():
    js = 'a={password: "changeme123456", api_key: "your_api_key_here_x"}; k="AKIAIOSFODNN7EXAMPLE"; s="x"; secret: "Xk29fjQ02mzP8sLw"'
    found = jsanalyze.scan_js("https://example.com/a.js", js)
    vals = " ".join(f.value for f in found if f.kind == "secret")
    assert "changeme" not in vals and "your_api_key" not in vals and "EXAMPLE" not in vals
    assert "Xk29fjQ02mzP8sLw" in vals


def test_extract_script_srcs_filters_schemes_and_hosts():
    html = ('<script src="/a.js?v=2"></script><script src="data:text/x.js"></script>'
            '<script src="/m.mjs"></script><script src="https://cdn.evil.com/c.js"></script>'
            '<script src="/page.html"></script>')
    assert jsanalyze.extract_script_srcs(html, "https://a.example.com/") == [
        "https://a.example.com/a.js?v=2", "https://a.example.com/m.mjs"]


def test_spf_edge_cases():
    def spf(txt):
        return email_sec.analyze(txt, ["v=DMARC1; p=reject"], [])
    bare = spf(["v=spf1 include:x all"])
    assert bare.spf_policy == "+all" and any("+all" in i for i in bare.issues)
    assert spf(["v=spf1 redirect=_spf.example.net"]).issues == []
    assert any("permerror" in i for i in spf(["v=spf1 -all", "v=spf1 ~all"]).issues)
    assert spf(["v=spf1 include:allmail.example ~all"]).spf_policy == "~all"
    # DKIM selectors are guessed, so not finding one is not reported as a weakness
    assert spf(["v=spf1 -all"]).issues == []


def test_takeover_cname_patterns_are_anchored():
    assert not takeover.is_candidate(["ns3.provider.net"])
    assert not takeover.is_candidate(["github.io.attacker.example"])
    assert takeover.is_candidate(["bucket.s3.amazonaws.com"])
    assert takeover.is_candidate(["bucket.s3-website-us-east-1.amazonaws.com"])
    assert takeover.is_candidate(["bucket.s3.eu-west-1.amazonaws.com."])
    assert takeover.detect_takeover(["ns3.provider.net"], "", resolves=False) == ""
    # a generic 404 on Read the Docs is not a takeover fingerprint
    assert takeover.detect_takeover(["proj.readthedocs.io"], "404 Not Found", resolves=True) == ""
