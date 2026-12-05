"""Subdomain takeover detection.

A subdomain is a takeover candidate when its CNAME points to a third-party service and that
service responds that the resource is unclaimed (a known fingerprint), or the CNAME target no
longer resolves (dangling). Signatures follow the public can-i-take-over-xyz research.
"""

from __future__ import annotations

import re

# (provider, CNAME regex, body fingerprint regex). Body is the first bytes of the HTTP(S) response.
# CNAME patterns are anchored to the end of the name so "ns3.example.net" is not "S3".
TAKEOVER_SIGNATURES: list[tuple[str, str, str]] = [
    ("GitHub Pages", r"\.github\.io$", r"There isn't a GitHub Pages site here|For root URLs.*must be configured"),
    ("Amazon S3", r"(^|\.)s3[.-]([a-z0-9-]+\.)*amazonaws\.com$|\.s3-website[.-]", r"NoSuchBucket|The specified bucket does not exist"),
    ("Heroku", r"\.herokuapp\.com$", r"No such app|herokucdn\.com/error-pages/no-such-app\.html"),
    ("Heroku", r"\.herokudns\.com$", r"No such app"),
    ("Shopify", r"\.myshopify\.com$", r"Sorry, this shop is currently unavailable|Only one step left"),
    ("Fastly", r"\.fastly\.net$", r"Fastly error: unknown domain"),
    ("Pantheon", r"\.pantheonsite\.io$", r"The gods are wise.*404 error unknown site"),
    ("Tumblr", r"(^|\.)domains\.tumblr\.com$", r"Whatever you were looking for doesn't currently exist"),
    ("Wordpress", r"\.wordpress\.com$", r"Do you want to register"),
    ("Ghost", r"\.ghost\.io$", r"The thing you were looking for is no longer here"),
    ("Help Scout", r"\.helpscoutdocs\.com$", r"No settings were found for this company"),
    ("Zendesk", r"\.zendesk\.com$", r"Help Center Closed|this help center no longer exists"),
    ("Readthedocs", r"\.readthedocs\.io$", r"unknown to Read the Docs"),
    ("Surge.sh", r"(^|\.)surge\.sh$", r"project not found"),
    ("Bitbucket", r"\.bitbucket\.io$", r"Repository not found"),
    ("Netlify", r"\.netlify\.app$", r"Not Found - Request ID"),
    ("Azure", r"\.azurewebsites\.net$", r"404 Web Site not found"),
    ("Azure CDN", r"\.azureedge\.net$", r"404 Web Site not found|The resource you are looking for has been removed"),
    ("Cargo", r"(^|\.)cargocollective\.com$", r"If you're moving your domain away from Cargo"),
    ("Unbounce", r"(^|\.)unbouncepages\.com$", r"The requested URL was not found on this server"),
    ("Webflow", r"(^|\.)proxy-ssl\.webflow\.com$", r"The page you are looking for doesn't exist or has been moved"),
    ("Intercom", r"(^|\.)custom\.intercom\.help$", r"This page is reserved for Intercom customers"),
    ("Tilda", r"(^|\.)tilda\.ws$", r"Please renew your subscription|Domain has been assigned"),
]


def _cname_match(cnames: list[str], pattern: str) -> bool:
    return any(re.search(pattern, c) for c in cnames)


def _norm(cnames: list[str]) -> list[str]:
    return [c.lower().rstrip(".") for c in cnames]


def is_candidate(cnames: list[str]) -> bool:
    """True when any CNAME points at a provider we have a takeover signature for."""
    cn = _norm(cnames)
    return any(_cname_match(cn, pattern) for _, pattern, _ in TAKEOVER_SIGNATURES)


def detect_takeover(cnames: list[str], body: str, resolves: bool) -> str:
    """Return a human-readable takeover note, or '' when there is no evidence.

    `resolves`: whether the CNAME target still resolves to an address. A dangling CNAME
    (points to a third-party service but no longer resolves) is itself a strong signal.
    """
    cnames = _norm(cnames)
    for provider, pattern, fingerprint in TAKEOVER_SIGNATURES:
        if not _cname_match(cnames, pattern):
            continue
        if body and re.search(fingerprint, body, re.I):
            return f"{provider}: unclaimed-resource fingerprint matched (likely takeover-able)"
        if not resolves:
            return f"{provider}: CNAME points to {provider} but no longer resolves (dangling - check for takeover)"
    return ""
