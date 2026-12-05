"""DNS resolution, ASN lookup (Team Cymru over DNS) and third-party/CDN classification.

Shared by every stage that needs to know where a name points before touching it.
"""

from __future__ import annotations

import asyncio
import ipaddress
from dataclasses import dataclass, field

import dns.asyncresolver
import dns.exception
import dns.query
import dns.resolver
import dns.reversename
import dns.xfr
import dns.zone

from .config import Config
from .fingerprints import is_cloudflare_ip, third_party_asn, third_party_cname
from .net import RateLimiter


@dataclass
class ASNInfo:
    asn: str | None = None
    prefix: str | None = None
    country: str | None = None
    name: str | None = None


@dataclass
class Resolution:
    name: str
    ips: list[str] = field(default_factory=list)
    cnames: list[str] = field(default_factory=list)
    third_party: set[str] = field(default_factory=set)  # IPs considered CDN / third-party
    third_party_reason: str = ""


class DNSClient:
    def __init__(self, cfg: Config):
        self.resolver = dns.asyncresolver.Resolver()
        if cfg.resolvers:
            self.resolver.nameservers = list(cfg.resolvers)
        self.resolver.lifetime = cfg.timeout
        self.resolver.timeout = min(cfg.timeout, 5.0)
        self.limiter = RateLimiter(cfg.dns_rate)
        self.sem = asyncio.Semaphore(max(1, cfg.concurrency * 4))
        self._asn_cache: dict[str, ASNInfo] = {}
        self._asname_cache: dict[str, str | None] = {}

    async def query(self, name: str, rtype: str) -> list[str]:
        async with self.sem:
            await self.limiter.acquire()
            try:
                answer = await self.resolver.resolve(name, rtype, raise_on_no_answer=False)
            except (dns.exception.DNSException, ValueError):
                return []
            if answer.rrset is None:
                return []
            out = []
            for rr in answer.rrset:
                if rtype == "TXT":
                    out.append(b"".join(rr.strings).decode(errors="replace"))
                elif rtype == "MX":
                    out.append(f"{rr.preference} {rr.exchange.to_text().rstrip('.')}")
                else:
                    out.append(rr.to_text().rstrip("."))
            return out

    async def cname_chain(self, name: str, max_depth: int = 8) -> list[str]:
        chain: list[str] = []
        current = name
        for _ in range(max_depth):
            nxt = await self.query(current, "CNAME")
            if not nxt or nxt[0] in chain:
                break
            chain.append(nxt[0])
            current = nxt[0]
        return chain

    async def resolve_ips(self, name: str) -> list[str]:
        a, aaaa = await asyncio.gather(self.query(name, "A"), self.query(name, "AAAA"))
        return sorted(set(a) | set(aaaa), key=_ip_sort_key)

    async def ptr(self, ip: str) -> list[str]:
        try:
            rev = dns.reversename.from_address(ip).to_text()
        except (dns.exception.SyntaxError, ValueError):
            return []
        return await self.query(rev, "PTR")

    async def zone_transfer(self, domain: str, nameserver: str, timeout: float = 10.0) -> tuple[str, int]:
        """Attempt an AXFR. Returns (status, record_count): status is vulnerable|refused|error.

        dnspython's xfr() needs an IP address, so the nameserver name is resolved first and
        each of its addresses is tried until one gives a definite answer.
        """
        try:
            ipaddress.ip_address(nameserver)
            addrs = [nameserver]
        except ValueError:
            addrs = await self.query(nameserver, "A") + await self.query(nameserver, "AAAA")
        if not addrs:
            return "error", 0

        def _xfr(addr: str) -> int:
            z = dns.zone.from_xfr(dns.query.xfr(addr, domain, timeout=timeout, lifetime=timeout))
            return sum(len(rds) for node in z.nodes.values() for rds in node)

        status = "error"
        for addr in addrs[:4]:
            await self.limiter.acquire()
            try:
                count = await asyncio.wait_for(asyncio.to_thread(_xfr, addr), timeout=timeout + 5)
                return "vulnerable", count
            except (dns.xfr.TransferError, dns.exception.FormError, dns.query.BadResponse,
                    dns.zone.NoSOA, dns.zone.NoNS):
                status = "refused"
            except (OSError, ValueError, EOFError, asyncio.TimeoutError, dns.exception.DNSException):
                pass  # unreachable / reset: try the next address
        return status, 0

    async def asn(self, ip: str) -> ASNInfo:
        """Origin ASN via Team Cymru's DNS interface (cheap, no HTTP)."""
        if ip in self._asn_cache:
            return self._asn_cache[ip]
        info = ASNInfo()
        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local:
                self._asn_cache[ip] = info
                return info
            rev = dns.reversename.from_address(ip).to_text()
            zone = "origin.asn.cymru.com" if addr.version == 4 else "origin6.asn.cymru.com"
            suffix = ".in-addr.arpa." if addr.version == 4 else ".ip6.arpa."
            qname = rev[: -len(suffix)] + "." + zone
            txt = await self.query(qname, "TXT")
            if txt:
                info = parse_cymru_origin(txt[0])
                if info.asn:
                    info.name = await self._asname(info.asn)
        except ValueError:
            pass
        self._asn_cache[ip] = info
        return info

    async def _asname(self, asn: str) -> str | None:
        if asn not in self._asname_cache:
            txt = await self.query(f"AS{asn}.asn.cymru.com", "TXT")
            self._asname_cache[asn] = parse_cymru_asname(txt[0]) if txt else None
        return self._asname_cache[asn]

    async def resolve_full(self, name: str, check_asn: bool = True) -> Resolution:
        """Resolve a name and classify its IPs as third-party/CDN where possible."""
        cnames, ips = await asyncio.gather(self.cname_chain(name), self.resolve_ips(name))
        res = Resolution(name=name, ips=ips, cnames=cnames)
        provider = third_party_cname(cnames)
        if provider:
            res.third_party = set(ips)
            res.third_party_reason = f"CNAME -> {provider}"
            return res
        reasons = []
        for ip in ips:
            if is_cloudflare_ip(ip):
                res.third_party.add(ip)
                reasons.append(f"{ip} Cloudflare range")
            elif check_asn:
                asn = await self.asn(ip)
                if third_party_asn(asn.name):
                    res.third_party.add(ip)
                    reasons.append(f"{ip} AS{asn.asn} {asn.name}")
        res.third_party_reason = "; ".join(reasons)
        return res


def _ip_sort_key(ip: str):
    try:
        a = ipaddress.ip_address(ip)
        return (a.version, int(a))
    except ValueError:
        return (9, 0)


def parse_cymru_origin(txt: str) -> ASNInfo:
    """'13335 | 104.16.0.0/13 | US | arin | 2014-03-28' -> ASNInfo."""
    parts = [p.strip() for p in txt.strip('"').split("|")]
    if len(parts) < 3:
        return ASNInfo()
    asn = parts[0].split()[0] if parts[0] else None  # multi-origin: take the first
    return ASNInfo(asn=asn, prefix=parts[1] or None, country=parts[2] or None)


def parse_cymru_asname(txt: str) -> str | None:
    """'13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US' -> name."""
    parts = [p.strip() for p in txt.strip('"').split("|")]
    return parts[4] if len(parts) >= 5 and parts[4] else None
