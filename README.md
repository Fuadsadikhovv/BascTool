# BascTool (`basctool`)

Scope-safe, modular recon CLI for **authorized** red-team engagements. One command runs four
stages against a domain, URL or IP and writes JSON and Markdown reports:

| Stage | What it does |
|---|---|
| `info` | DNS (A, AAAA, CNAME, MX, NS, TXT), reverse DNS, WHOIS/RDAP for the domain and its IPs, HTTP(S) fingerprint (status, redirects, title, headers, cookies, tech), TLS certificate, CDN/WAF hints |
| `ports` | nmap's 1000 most common TCP ports plus 1–1024 and extra high ports (~1900), or all 65535 with `--all-ports`. Uses nmap `-sS -sV` (`-sT` without root) and parses its XML output. Retries with `-Pn` when a host ignores ping. Falls back to a rate-limited Python connect scan |
| `subs` | Passive sources (crt.sh, certificate SANs, subfinder, SecurityTrails/VirusTotal keys) plus optional DNS brute force with wildcard detection. Resolves each name, triages it against the scope, checks for live HTTP(S) and port-scans every in-scope subdomain, scanning each IP once |
| `files` | Wayback CDX/gau historical URLs filtered to interesting extensions, robots.txt, sitemap.xml, security.txt, common sensitive paths, directory listings, and optional dir brute force (ffuf or built-in) with soft-404 detection |

> ⚠ Use only against systems you are explicitly authorized to test. The scope file is
> mandatory, and the tool refuses to touch anything outside it.

## Install

Requires Python 3.11 or newer.

```bash
git clone <this repo> && cd BascTool
python -m venv .venv && . .venv/bin/activate
pip install -e .            # or: pip install -e '.[dev]' for tests
```

Core dependencies: `typer`, `rich`, `httpx`, `dnspython`, `ipwhois`, `python-whois`, `pyyaml`.

### Optional external tools

The tool finds these with `shutil.which`. If one is missing, it prints a warning and uses the
fallback.

| Tool | Used for | Fallback when missing |
|---|---|---|
| [nmap](https://nmap.org) | Port/service/version scan | Python TCP connect scan with banner grab (no version detection) |
| [subfinder](https://github.com/projectdiscovery/subfinder) | More passive subdomain sources | crt.sh, SANs and API keys only |
| [ffuf](https://github.com/ffuf/ffuf) | Fast dir brute force (`-ac` auto-calibration) | Built-in async brute force with soft-404 detection |
| [gau](https://github.com/lc/gau) | More historical URL sources | Wayback CDX only |

A SYN scan (`-sS`) needs root or `CAP_NET_RAW`. Without it, `-sT` is used automatically.

## Usage

```bash
basctool <target> --scope scope.txt [options]
```

```bash
# Everything, passive subdomains only
basctool example.com --scope scope.txt

# Selected stages, URL input
basctool https://app.example.com:8443/login --scope scope.txt --stages info,files

# Active subdomain + directory brute force with custom wordlists
basctool example.com -s scope.txt --brute --wordlist subs.txt --files-wordlist dirs.txt

# Quieter: 2 req/s, 2 concurrent, skip host discovery
basctool 203.0.113.10 -s scope.txt --rate 2 --concurrency 2 --pn

# Resume the last unfinished run for this target (completed stages and scanned IPs are skipped)
basctool example.com -s scope.txt --resume
```

| Option | Meaning |
|---|---|
| `--scope/-s FILE` | **Required.** Scope file (see below) |
| `--stages` | `info,ports,subs,files` or `all` (default) |
| `--brute` | Enable DNS brute force (subs) and dir brute force (files) |
| `--wordlist` | Subdomain brute-force wordlist. Also used for dir brute force when `subs` is not run |
| `--files-wordlist` | Dir/file brute-force wordlist |
| `--resume` / `--run-dir DIR` | Resume the latest unfinished run or a specific run directory |
| `--config/-c` | YAML config (`./config.yaml` is loaded automatically if present) |
| `--profile/-p` | `quiet`, `normal` (default) or `aggressive` |
| `--rate`, `--dns-rate`, `--concurrency`, `--scan-concurrency`, `--timeout` | Throttling (override the profile) |
| `--ports` | `top1000` (default), `topN` such as `top100`, `full`, or an exact spec like `22,80,443,8000-9000` |
| `--quick/-q` | Fast scan: only the 100 most popular ports, short nmap timeouts, 90 s WAF budget |
| `--waf-budget SECONDS` | How long a host may keep throttling us (WAF challenge / 429) before it counts as blocked and is skipped. Default 180, `0` = wait forever |
| `--all-ports` | All 65535 TCP ports |
| `--all-assets` | Also scan CDN/cloud/third-party hosted hosts under your scope domains (see Modes) |
| `--verbose/-v` | Show per-host details and notes live |
| `--on-block` | When a firewall/WAF blocks a host: `pause-host` (default), `continue`, `stop` |
| `--notify` | Desktop notification (`notify-send`) on blocks and when the run ends |
| `--pn` | Pass `-Pn` to nmap |
| `--allow-cdn-http` | Allow HTTP probing of in-scope names that sit behind a CDN (CDN IPs are still never port-scanned) |
| `--output-dir` | Base results directory (default `results/`) |

Exit codes: `0` ok, `2` bad input/config, `3` target not in scope, `130` interrupted.

## Scope file

```text
example.com            # example.com and all subdomains
*.dev.example.org      # subdomains of dev.example.org only
=www.example.net       # exactly this host
203.0.113.0/24         # CIDR
198.51.100.7           # single IP
!legacy.example.com    # exclusion (domain, IP or CIDR) - always wins
```

Scope rules:

* The tool checks the target before sending any traffic. If the target is out of scope, it exits with code 3.
* A discovered name is in scope only if it matches a domain entry and no exclusion.
* If the scope file contains any IP or CIDR entries (**strict IP mode**), every IP a name
  resolves to must also be inside those ranges.
* **Third-party/CDN detection** uses three signals: CNAME chains to CDN or SaaS providers
  (CloudFront, Akamai, Fastly, Cloudflare, Azure, GitHub Pages, Heroku, Shopify, …),
  Cloudflare's published IP ranges, and origin ASN names looked up over DNS from Team Cymru.
  Names that resolve to such IPs are listed as **out of scope** and get no port scan, no live
  check and no file checks. The main target behind a CDN keeps its passive DNS/WHOIS lookups.
  HTTP probing of it needs `--allow-cdn-http`. `--all-assets` lifts this rule entirely (see Modes).
* Redirects are followed only while they stay in scope.

## Output

```
results/<target>_<YYYYmmdd-HHMMSS>/
  state.json    # checkpoint after every stage / host (used by --resume)
  report.json   # full structured result (dataclasses -> JSON)
  report.md     # summary → findings by severity → open ports → subdomains → DNS → details;
                # not-scanned hosts, archived URLs and notes in a collapsed appendix
```

## Politeness and safety defaults

* With the `normal` profile: 5 HTTP requests/s and 20 DNS queries/s, applied globally. 5
  concurrent requests, 2 concurrent host scans, 10 s timeouts.
* nmap runs with `-T3 --max-rate 100 --max-retries 3` in three passes, so it cannot hang on a
  firewalled host:
  1. the 100 most popular ports, open-port discovery only (no `-sV`);
  2. if the firewall filtered all of them and nothing is open, the remaining ports are
     **skipped** (the summary says so); otherwise the remaining ports, still without `-sV`;
  3. `-sV --version-light` on the open ports only.

  Each pass has its own limit (`host_timeout` 20 min, `version_timeout` 5 min). A pass that
  times out never throws away what earlier passes found: open ports are kept, without versions
  if needed, and the summary says which part is incomplete. While nmap runs, a "still running"
  line prints every 2 minutes. `nmap.staged: false` restores the old single `-sV` run.
* Stage 4 sends only `HEAD` requests. A `GET` is sent only to verify a content signature,
  check for soft-404s, or detect a directory listing. These GETs use `Range: bytes=0-511`
  and stop reading after 512 bytes, so file bodies are never downloaded. The only files read
  in full (capped at 256 KB) are robots.txt, sitemap.xml and security.txt.
* Cookie values are never stored, only names and flags.

## When a firewall / WAF blocks you

Every web request is watched per host. The tool recognises:
- WAF block and challenge pages from Cloudflare, Akamai, Imperva, Sucuri, AWS WAF, F5,
  ModSecurity, Wordfence, Barracuda, FortiWeb and DDoS-Guard,
- HTTP 429 / `Retry-After`,
- runs of dropped connections and timeouts.

| State | When | What happens |
|---|---|---|
| 🐢 **throttled** | A 429, or 3+ block pages among the last 20 responses | That host is slowed down (backing off up to 10 s between requests). `Retry-After` is honoured. If it is still throttled after `--waf-budget` seconds (default 180), it becomes **blocked** so the run moves on |
| ⛔ **blocked** | 8 block pages in a row after slowing down, or 10 dropped/timed-out connections in a row | `pause-host` (default): no more requests to that host, other hosts continue. `stop`: the whole run ends cleanly, continue later with `--resume`. `continue`: only warn |
| ❓ **possible block** | Every random path on a host answers 403/406/429/503 | File results for that host are marked unreliable |

You are told:
- **live:** an alert line always prints, even without `-v`,
- **at the end:** a red **Firewall / WAF blocking detected** panel in the summary and a warning at the top of `report.md`,
- **optionally on the desktop:** with `--notify` (needs `notify-send`, package `libnotify-bin`).

A WAF never stops the port scan: nmap does not go through the HTTP block monitor. If the target
itself sits behind a CDN/WAF (Cloudflare, Akamai, …), its IPs belong to the CDN and are not port
scanned. Scan the origin server's IP instead, if it is in your scope
(`basctool <origin-ip> -s scope.txt`), or use `--all-assets` if your authorization covers the CDN.

WAF block pages are never reported as findings. For nmap, when most ports come back
*filtered*, the port table notes that a firewall may be hiding open ports.

## Configuration

See [`config.example.yaml`](config.example.yaml). API keys can also come from the environment:
`BASCTOOL_SECURITYTRAILS_KEY`, `BASCTOOL_VIRUSTOTAL_KEY`. Throttling can be set with
`BASCTOOL_RATE`, `BASCTOOL_DNS_RATE`, `BASCTOOL_CONCURRENCY` and `BASCTOOL_TIMEOUT`.

## Development

```bash
pip install -e '.[dev]'
pytest -q
```

The tests run offline. They cover the scope/target parsers, the nmap XML parser, and the
crt.sh/subfinder/RDAP/ipwhois/python-whois/Cymru/CDX/gau/ffuf/robots/sitemap/security.txt
parsers. They also cover TLS certificate decoding, soft-404 logic, and end-to-end runs of the
connect scan and file checks against local servers.

Layout:

```
src/basctool/
  cli.py          typer entry point
  runner.py       chains stages, checkpoints, resume
  models.py       shared dataclass result model
  scope.py        scope parsing + enforcement
  context.py      per-run context (scope decisions, resolution cache)
  intel.py        DNS, ASN (Team Cymru), third-party classification
  fingerprints.py tech / CDN / WAF signatures
  net.py          rate limiter, httpx clients, bounded gather
  tools.py        external tool detection + subprocess helper
  stages/         info.py, ports.py, subs.py, files.py
  report/         common.py (shared facts), summary.py (console), markdown.py, json_report.py
  data/           built-in wordlists + sensitive path list
```
