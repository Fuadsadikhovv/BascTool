"""Normalize user input (domain, URL or IP) into a Target."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from .models import Target

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class TargetError(ValueError):
    pass


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_hostname(host: str) -> str:
    """Lowercase, strip trailing dot, IDNA-encode. Raises TargetError when invalid."""
    host = host.strip().rstrip(".").lower()
    if not host:
        raise TargetError("empty host")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise TargetError(f"invalid hostname: {host!r}") from exc
    if len(host) > 253 or not all(_LABEL.match(label) for label in host.split(".")):
        raise TargetError(f"invalid hostname: {host!r}")
    return host


def parse_target(raw: str) -> Target:
    value = raw.strip()
    if not value:
        raise TargetError("empty target")

    # Bare IPv6 (possibly bracketed) without scheme
    candidate = value.strip("[]")
    if is_ip(candidate):
        return Target(raw=raw, host=str(ipaddress.ip_address(candidate)), kind="ip")

    if "://" not in value:
        value = "//" + value  # let urlsplit treat it as netloc
    parts = urlsplit(value)
    scheme = parts.scheme.lower() or None
    if scheme and scheme not in ("http", "https"):
        raise TargetError(f"unsupported scheme: {scheme}")
    try:
        port = parts.port
    except ValueError as exc:
        raise TargetError(f"invalid port in {raw!r}") from exc
    host = parts.hostname or ""
    path = parts.path or "/"

    if is_ip(host):
        return Target(raw=raw, host=str(ipaddress.ip_address(host)), kind="ip",
                      scheme=scheme, port=port, path=path)
    return Target(raw=raw, host=normalize_hostname(host), kind="domain",
                  scheme=scheme, port=port, path=path)


def safe_name(target: Target) -> str:
    """Filesystem-safe name for the results directory."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", target.host)
