"""Subdomain takeover detection.

A subdomain is a takeover candidate when its CNAME points to a third-party service and that
service responds that the resource is unclaimed (a known fingerprint), or the CNAME target no
longer resolves (dangling). Signatures follow the public can-i-take-over-xyz research.
"""

from __future__ import annotations

import re

# (provider, CNAME substring, body fingerprint regex). Body is the first bytes of the HTTP(S) response.
TAKEOVER_SIGNATURES: list[tuple[str, str, str]] = [
    ("GitHub Pages", "github.io", r"There isn't a GitHub Pages site here|For root URLs.*must be configured"),
    ("Amazon S3", "s3", r"NoSuchBucket|The specified bucket does not exist"),
    ("Heroku", "herokuapp.com", r"No such app|herokucdn\.com/error-pages/no-such-app\.html"),
    ("Heroku", "herokudns.com", r"No such app"),
    ("Shopify", "myshopify.com", r"Sorry, this shop is currently unavailable|Only one step left"),
    ("Fastly", "fastly.net", r"Fastly error: unknown domain"),
    ("Pantheon", "pantheonsite.io", r"The gods are wise.*404 error unknown site"),
    ("Tumblr", "domains.tumblr.com", r"Whatever you were looking for doesn't currently exist"),
    ("Wordpress", "wordpress.com", r"Do you want to register"),
    ("Ghost", "ghost.io", r"The thing you were looking for is no longer here"),
    ("Help Scout", "helpscoutdocs.com", r"No settings were found for this company"),
    ("Zendesk", "zendesk.com", r"Help Center Closed|this help center no longer exists"),
    ("Readthedocs", "readthedocs.io", r"unknown to Read the Docs|404 Not Found"),
    ("Surge.sh", "surge.sh", r"project not found"),
    ("Bitbucket", "bitbucket.io", r"Repository not found"),
    ("Netlify", "netlify.app", r"Not Found - Request ID"),
    ("Azure", "azurewebsites.net", r"404 Web Site not found"),
    ("Azure CDN", "azureedge.net", r"404 Web Site not found|The resource you are looking for has been removed"),
    ("Cargo", "cargocollective.com", r"If you're moving your domain away from Cargo"),
    ("Unbounce", "unbouncepages.com", r"The requested URL was not found on this server"),
    ("Webflow", "proxy-ssl.webflow.com", r"The page you are looking for doesn't exist or has been moved"),
    ("Intercom", "custom.intercom.help", r"This page is reserved for Intercom customers"),
    ("Tilda", "tilda.ws", r"Please renew your subscription|Domain has been assigned"),
]


def _cname_match(cnames: list[str], needle: str) -> bool:
    return any(needle in c.lower() for c in cnames)


def detect_takeover(cnames: list[str], body: str, resolves: bool) -> str:
    """Return a human-readable takeover note, or '' when there is no evidence.

    `resolves`: whether the CNAME target still resolves to an address. A dangling CNAME
    (points to a third-party service but no longer resolves) is itself a strong signal.
    """
    cnames = [c.lower().rstrip(".") for c in cnames]
    for provider, needle, fingerprint in TAKEOVER_SIGNATURES:
        if not _cname_match(cnames, needle):
            continue
        if body and re.search(fingerprint, body, re.I):
            return f"{provider}: unclaimed-resource fingerprint matched (likely takeover-able)"
        if not resolves:
            return f"{provider}: CNAME points to {provider} but no longer resolves (dangling - check for takeover)"
    return ""
