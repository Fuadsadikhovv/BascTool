"""Pure analysis of HTTP security headers, CORS and TLS configuration."""

from __future__ import annotations

from collections.abc import Mapping

from .models import SecHeaderIssue, TLSInfo

# header -> (severity, note shown when it is MISSING)
SECURITY_HEADERS: dict[str, tuple[str, str]] = {
    "content-security-policy": ("medium", "No Content-Security-Policy: weaker XSS/clickjacking defence"),
    "x-frame-options": ("medium", "No X-Frame-Options and no CSP frame-ancestors: clickjacking possible"),
    "x-content-type-options": ("low", "No X-Content-Type-Options: nosniff: MIME-sniffing allowed"),
    "referrer-policy": ("low", "No Referrer-Policy: full URLs may leak to third parties"),
    "permissions-policy": ("info", "No Permissions-Policy: browser features not restricted"),
}


def analyze_headers(headers: Mapping[str, str], is_https: bool) -> list[SecHeaderIssue]:
    h = {k.lower(): v for k, v in headers.items()}
    issues: list[SecHeaderIssue] = []
    if is_https and "strict-transport-security" not in h:
        issues.append(SecHeaderIssue("Strict-Transport-Security", "medium",
                                     "No HSTS: connections can be downgraded to HTTP"))
    csp = h.get("content-security-policy", "")
    for name, (sev, note) in SECURITY_HEADERS.items():
        if name == "x-frame-options" and "frame-ancestors" in csp.lower():
            continue
        if name not in h:
            issues.append(SecHeaderIssue(name.title(), sev, note))
    xcto = h.get("x-content-type-options", "")
    if xcto and xcto.strip().lower() != "nosniff":
        issues.append(SecHeaderIssue("X-Content-Type-Options", "low", f"value is {xcto!r}, expected nosniff"))
    return issues


def analyze_cors(headers: Mapping[str, str]) -> str | None:
    h = {k.lower(): v for k, v in headers.items()}
    acao = h.get("access-control-allow-origin")
    if not acao:
        return None
    creds = h.get("access-control-allow-credentials", "").strip().lower() == "true"
    if acao.strip() == "*" and creds:
        return "Access-Control-Allow-Origin: * with Allow-Credentials: true (invalid but dangerous if honoured)"
    if acao.strip() == "*":
        return "Access-Control-Allow-Origin: * (any site can read responses; risky for authenticated APIs)"
    if acao.strip().lower() in ("null",):
        return "Access-Control-Allow-Origin: null (bypassable; treat as permissive)"
    if creds and acao.strip() not in ("*",):
        return f"Allow-Credentials: true with reflected/opaque origin {acao!r} (verify it is an allow-list)"
    return None


WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}


def grade_tls(tls: TLSInfo, hostname: str) -> TLSInfo:
    """Fill in tls.issues / self_signed / expired from the parsed certificate and protocols."""
    issues: list[str] = []
    if tls.self_signed or (tls.subject and tls.subject == tls.issuer):
        tls.self_signed = True
        issues.append("Certificate is self-signed")
    if tls.expired:
        issues.append("Certificate has expired")
    elif tls.days_left is not None and tls.days_left <= 21:
        issues.append(f"Certificate expires in {tls.days_left} day(s)")
    weak = sorted(set(tls.protocols) & WEAK_PROTOCOLS)
    if weak:
        issues.append(f"Weak TLS protocol(s) enabled: {', '.join(weak)}")
    if hostname and tls.sans and not _host_matches(hostname, tls.sans):
        issues.append(f"Certificate does not cover {hostname} (name mismatch)")
    for i in issues:
        if i not in tls.issues:
            tls.issues.append(i)
    return tls


def _host_matches(host: str, sans: list[str]) -> bool:
    host = host.lower()
    for san in sans:
        s = san.lower()
        if s == host:
            return True
        if s.startswith("*.") and host.endswith(s[1:]) and host.count(".") == s.count("."):
            return True
    return False
