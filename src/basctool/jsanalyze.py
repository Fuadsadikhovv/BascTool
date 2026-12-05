"""Extract endpoints and leaked secrets from JavaScript source."""

from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from .models import JSFinding

# (label, severity, regex). High-confidence secret shapes first.
SECRET_PATTERNS: list[tuple[str, str, re.Pattern]] = [(l, s, re.compile(p)) for l, s, p in [
    ("AWS access key id", "high", r"\bAKIA[0-9A-Z]{16}\b"),
    ("AWS secret access key", "high", r"(?i)aws_?secret_?access_?key['\"]?\s*[:=]\s*['\"][A-Za-z0-9/+=]{40}['\"]"),
    ("Google API key", "high", r"\bAIza[0-9A-Za-z\-_]{35}\b"),
    ("Google OAuth id", "low", r"\b[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com\b"),
    ("Slack token", "high", r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b"),
    ("Slack webhook", "high", r"https://hooks\.slack\.com/services/T[0-9A-Za-z_/]+"),
    ("Stripe live secret key", "high", r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
    ("Stripe live publishable key", "low", r"\bpk_live_[0-9a-zA-Z]{24,}\b"),
    ("GitHub token", "high", r"\b(ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36}\b"),
    ("GitHub fine-grained PAT", "high", r"\bgithub_pat_[0-9A-Za-z_]{82}\b"),
    ("GitLab PAT", "high", r"\bglpat-[0-9A-Za-z\-_]{20}\b"),
    ("Twilio SID", "medium", r"\bAC[0-9a-fA-F]{32}\b"),
    ("SendGrid API key", "high", r"\bSG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}\b"),
    ("Mailgun key", "high", r"\bkey-[0-9a-f]{32}\b"),
    ("Private key block", "high", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ("JSON Web Token", "low", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ("Firebase database", "low", r"https://[A-Za-z0-9.\-]+\.firebaseio\.com"),
    ("Generic secret assignment", "medium",
     r"(?i)(?:api[_-]?key|secret|passwd|password|access[_-]?token|auth[_-]?token|client[_-]?secret)"
     r"['\"]?\s*[:=]\s*['\"][A-Za-z0-9_\-./+=]{12,64}['\"]"),
]]

# Quoted absolute paths and relative API-looking paths.
ENDPOINT_RE = re.compile(r"""['"`](/(?:api|v\d|rest|graphql|internal|admin|auth|oauth|user|users|account|"""
                         r"""wp-json|actuator|_next|services?)/[A-Za-z0-9_\-./{}:]*)['"`]""")
URL_RE = re.compile(r"""['"`](https?://[A-Za-z0-9.\-]+(?::\d+)?/[A-Za-z0-9_\-./{}?=&%:]*)['"`]""")

# Values that look like secrets but are safe to ignore.
_IGNORE = re.compile(r"(?i)^(null|undefined|true|false|example|xxx+|your[_-]?|placeholder|changeme|test)")


def _same_site(host: str, base_host: str) -> bool:
    """Same registered-domain heuristic: compare the last two labels."""
    if not host or not base_host:
        return True
    return host.split(".")[-2:] == base_host.split(".")[-2:]


_QUOTED = re.compile(r"""['"]([^'"]*)['"]\s*$""")


def _looks_bogus(value: str) -> bool:
    """True for placeholder values such as password = "changeme123" or api_key: 'your_key'."""
    m = _QUOTED.search(value)
    inner = m.group(1) if m else value
    if inner.upper().endswith("EXAMPLE"):  # vendor documentation keys, e.g. AKIAIOSFODNN7EXAMPLE
        return True
    return bool(_IGNORE.match(inner.strip()))


def scan_js(js_url: str, text: str, same_host_only: bool = True) -> list[JSFinding]:
    out: list[JSFinding] = []
    seen: set[tuple[str, str]] = set()
    base_host = urlsplit(js_url).hostname or ""

    for label, severity, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            value = m.group(0)
            if _looks_bogus(value):
                continue
            short = value if len(value) <= 80 else value[:77] + "..."
            key = ("secret", short)
            if key in seen:
                continue
            seen.add(key)
            out.append(JSFinding(url=js_url, kind="secret", value=short, detail=label, severity=severity))

    for m in ENDPOINT_RE.finditer(text):
        path = m.group(1)
        key = ("endpoint", path)
        if key in seen:
            continue
        seen.add(key)
        out.append(JSFinding(url=js_url, kind="endpoint", value=path,
                             detail=urljoin(js_url, path), severity="info"))
    for m in URL_RE.finditer(text):
        full = m.group(1)
        host = urlsplit(full).hostname or ""
        if same_host_only and not _same_site(host, base_host):
            continue
        key = ("endpoint", full)
        if key in seen:
            continue
        seen.add(key)
        out.append(JSFinding(url=js_url, kind="endpoint", value=full, detail=full, severity="info"))
    return out


def extract_script_srcs(html: str, base_url: str, same_host_only: bool = True) -> list[str]:
    srcs = re.findall(r"""<script[^>]+src=['"]?([^'">\s]+)['"> ]""", html, re.I)
    base_host = urlsplit(base_url).hostname or ""
    out: list[str] = []
    for s in srcs:
        full = urljoin(base_url, s)
        parts = urlsplit(full)
        if parts.scheme not in ("http", "https") or not parts.path.lower().endswith((".js", ".mjs")):
            continue
        if same_host_only and (urlsplit(full).hostname or "") != base_host:
            continue
        if full not in out:
            out.append(full)
    return out
