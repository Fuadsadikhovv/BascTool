"""Parse SPF and DMARC from TXT records and flag spoofing-relevant weaknesses."""

from __future__ import annotations

import re

from .models import EmailSecurity

SPF_ALL = {"-all": ("strict", None), "~all": ("softfail", "SPF uses ~all (softfail): forged mail is "
                                                          "accepted but marked, not rejected"),
           "?all": ("neutral", "SPF uses ?all (neutral): provides no protection"),
           "+all": ("pass-all", "SPF uses +all: anyone may send as this domain (no protection)")}


def find_spf(txt_records: list[str]) -> str | None:
    for rec in txt_records:
        r = rec.strip().strip('"')
        if r.lower().startswith("v=spf1"):
            return r
    return None


def parse_dmarc(txt_records: list[str]) -> str | None:
    for rec in txt_records:
        r = rec.strip().strip('"')
        if r.lower().startswith("v=dmarc1"):
            return r
    return None


def _tag(record: str, tag: str) -> str | None:
    m = re.search(rf"\b{tag}\s*=\s*([^;]+)", record, re.I)
    return m.group(1).strip().lower() if m else None


def analyze(domain_txt: list[str], dmarc_txt: list[str], dkim_selectors: list[str]) -> EmailSecurity:
    """domain_txt: TXT of the domain; dmarc_txt: TXT of _dmarc.<domain>."""
    es = EmailSecurity(dkim_selectors=sorted(dkim_selectors))
    es.spf = find_spf(domain_txt)
    if es.spf:
        m = re.search(r"([-~?+]all)\b", es.spf)
        if m:
            policy, issue = SPF_ALL.get(m.group(1), ("?", None))
            es.spf_policy = m.group(1)
            if issue:
                es.issues.append(issue)
        else:
            es.issues.append("SPF record has no 'all' mechanism: incomplete policy")
    else:
        es.issues.append("No SPF record: the domain can be spoofed in email")

    es.dmarc = parse_dmarc(dmarc_txt)
    if es.dmarc:
        policy = _tag(es.dmarc, "p")
        es.dmarc_policy = policy or "none"
        if policy in (None, "none"):
            es.issues.append("DMARC policy is p=none: spoofed mail is only monitored, not blocked")
        pct = _tag(es.dmarc, "pct")
        if pct and pct.isdigit() and int(pct) < 100:
            es.issues.append(f"DMARC pct={pct}: policy applied to only {pct}% of mail")
    else:
        es.dmarc_policy = "(missing)"
        es.issues.append("No DMARC record: receivers can't tell how to handle spoofed mail")

    if not dkim_selectors:
        es.issues.append("No DKIM selector found among the common ones checked (may use another name)")
    return es


COMMON_DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2", "k1", "k2", "dkim", "mail", "smtp", "s1", "s2",
    "mandrill", "mailjet", "sendgrid", "zoho", "amazonses", "pm", "fm1", "fm2", "mesmtp", "key1",
)
