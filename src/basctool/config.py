"""Configuration: defaults <- YAML file <- environment (BASCTOOL_*) <- CLI flags."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, fields
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0 Safari/537.36"
)

COMMON_HIGH_PORTS = [
    1080, 1194, 1433, 1521, 1723, 1883, 2049, 2181, 2375, 2376, 3000, 3128, 3306,
    3389, 4443, 4848, 5000, 5432, 5601, 5672, 5900, 5985, 5986, 6379, 6443, 7001,
    7002, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9092, 9200, 9300,
    9443, 10000, 11211, 15672, 27017, 27018, 50000,
]


@dataclass
class NmapConfig:
    timing: str = "T3"
    pn: bool = False  # always -Pn; otherwise -Pn is only retried when a host looks down
    max_rate: int | None = 100  # packets/s passed as --max-rate
    max_retries: int = 3
    host_timeout: str = "20m"  # per nmap call (each port chunk); results found before it are kept
    # Staged scan: find open ports first (no -sV), most popular ports first, then run
    # version detection only on the open ports. Stops a scan from hanging on filtered hosts.
    staged: bool = True
    first_chunk: int = 100  # most popular ports scanned in the first, fast pass
    # When the first pass finds nothing open and the firewall filters (almost) everything,
    # skip the remaining ports instead of waiting for them to time out one by one.
    skip_rest_if_filtered: bool = True
    version_timeout: str = "5m"  # -sV pass on open ports only; on timeout ports are kept without versions
    version_light: bool = True  # --version-light for the -sV pass
    extra_args: list[str] = field(default_factory=list)


# Speed / noise profiles. "normal" equals the dataclass defaults.
PROFILES: dict[str, dict] = {
    "quiet": {"rate": 2.0, "dns_rate": 10.0, "concurrency": 2, "scan_concurrency": 1,
              "nmap": {"timing": "T2", "max_rate": 20, "max_retries": 2}},
    "normal": {"rate": 5.0, "dns_rate": 20.0, "concurrency": 5, "scan_concurrency": 2,
               "nmap": {"timing": "T3", "max_rate": 100, "max_retries": 3}},
    "aggressive": {"rate": 20.0, "dns_rate": 50.0, "concurrency": 20, "scan_concurrency": 4,
                   "nmap": {"timing": "T4", "max_rate": 1000, "max_retries": 2}},
}


@lru_cache(maxsize=1)
def top_ports() -> tuple[int, ...]:
    text = resources.files("basctool.data").joinpath("top-ports-tcp.txt").read_text()
    return tuple(int(x) for x in text.split() if x.isdigit())


def compress_ports(ports: list[int]) -> str:
    """[1,2,3,5] -> '1-3,5' (keeps nmap command lines short)."""
    ports = sorted(set(ports))
    out: list[str] = []
    i = 0
    while i < len(ports):
        j = i
        while j + 1 < len(ports) and ports[j + 1] == ports[j] + 1:
            j += 1
        out.append(str(ports[i]) if i == j else f"{ports[i]}-{ports[j]}")
        i = j + 1
    return ",".join(out)


@dataclass
class Config:
    rate: float = 5.0  # HTTP requests per second (global)
    dns_rate: float = 20.0  # DNS queries per second (resolution, brute force)
    concurrency: int = 5  # concurrent requests / tasks
    scan_concurrency: int = 2  # concurrent host port scans
    timeout: float = 10.0  # per-request timeout (s)
    user_agent: str = DEFAULT_UA
    output_dir: str = "results"
    # "top1000" = nmap's 1000 most common ports + 1-1024 + extra_ports (default),
    # "topN" (e.g. top100) = the N most common ports only, "full" = 1-65535,
    # or an explicit spec such as "1-1024,8080".
    ports: str = "top1000"
    extra_ports: list[int] = field(default_factory=lambda: list(COMMON_HIGH_PORTS))
    allow_cdn_http: bool = False  # allow HTTP probing of in-scope names fronted by CDNs
    # all_assets: treat every host whose NAME is in scope as a target, even when it is served
    # by a CDN / cloud / third party or sits outside listed IP ranges. Exclusions (!) still apply.
    all_assets: bool = False
    verbose: bool = False
    on_block: str = "pause-host"  # pause-host | continue | stop  (when a firewall/WAF blocks us)
    notify: bool = False  # desktop notifications (notify-send) on blocks and when the run ends
    wordlist_subs: str | None = None
    wordlist_files: str | None = None
    max_archived_urls: int = 5000
    check_archived: bool = True  # HEAD archived interesting URLs on the live host
    archived_check_limit: int = 100  # max archived URLs re-checked per host
    # A host that keeps throttling us (WAF challenges / 429) for longer than this many seconds
    # is treated as blocked, so the run moves on instead of crawling for hours. 0 = no limit.
    throttle_budget: float = 180.0
    nmap: NmapConfig = field(default_factory=NmapConfig)
    api_keys: dict[str, str] = field(default_factory=dict)
    resolvers: list[str] = field(default_factory=list)

    def port_list(self) -> list[int]:
        spec = self.ports.strip().lower()
        if spec == "full":
            return list(range(1, 65536))
        if spec == "top1000":
            base = set(top_ports()) | set(range(1, 1025))
            return sorted(base | {p for p in self.extra_ports if 0 < p < 65536})
        m = re.fullmatch(r"top(\d+)", spec)
        if m:
            n = int(m.group(1))
            if not 1 <= n <= len(top_ports()):
                raise ValueError(f"invalid port spec: {self.ports} (top1..top{len(top_ports())})")
            return sorted(top_ports()[:n])
        return sorted(set(expand_ports(self.ports)))  # explicit spec: exactly these ports

    def port_spec(self) -> str:
        return compress_ports(self.port_list())

    def ports_by_popularity(self) -> list[int]:
        """port_list() reordered: most common ports first, the rest ascending."""
        wanted = set(self.port_list())
        rank = {p: i for i, p in enumerate(top_ports())}
        return sorted(wanted, key=lambda p: (rank.get(p, len(rank)), p))

    def apply_profile(self, name: str) -> None:
        if name not in PROFILES:
            raise ValueError(f"unknown profile {name!r}; choose from {', '.join(PROFILES)}")
        for key, value in PROFILES[name].items():
            if key == "nmap":
                for k, v in value.items():
                    setattr(self.nmap, k, v)
            else:
                setattr(self, key, value)


def expand_ports(spec: str) -> list[int]:
    out: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            out.extend(range(int(lo), int(hi) + 1))
        else:
            out.append(int(part))
    if any(p < 1 or p > 65535 for p in out):
        raise ValueError(f"invalid port spec: {spec}")
    return out


ENV_KEYS = {
    "securitytrails": "BASCTOOL_SECURITYTRAILS_KEY",
    "virustotal": "BASCTOOL_VIRUSTOTAL_KEY",
}


def load_config(path: str | Path | None = None) -> Config:
    cfg = Config()
    data: dict[str, Any] = {}
    if path:
        p = Path(path)
        if not p.is_file():
            raise FileNotFoundError(f"config file not found: {p}")
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    elif Path("config.yaml").is_file():
        data = yaml.safe_load(Path("config.yaml").read_text(encoding="utf-8")) or {}

    if data.get("profile"):
        cfg.apply_profile(str(data["profile"]))
    simple = {f.name for f in fields(Config)} - {"nmap", "api_keys"}
    for key, value in data.items():
        if key in simple:
            setattr(cfg, key, value)
    if isinstance(data.get("nmap"), dict):
        for key, value in data["nmap"].items():
            if hasattr(cfg.nmap, key):
                setattr(cfg.nmap, key, value)
    if isinstance(data.get("api_keys"), dict):
        cfg.api_keys.update({k: v for k, v in data["api_keys"].items() if v})

    for name, env in ENV_KEYS.items():
        if os.environ.get(env):
            cfg.api_keys[name] = os.environ[env]
    for name, cast in (("rate", float), ("dns_rate", float), ("concurrency", int), ("timeout", float)):
        env = f"BASCTOOL_{name.upper()}"
        if os.environ.get(env):
            setattr(cfg, name, cast(os.environ[env]))
    return cfg
