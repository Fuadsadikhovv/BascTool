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
    spf_records = [r.strip().strip('"') for r in domain_txt if r.strip().strip('"').lower().startswith("v=spf1")]
    es.spf = spf_records[0] if spf_records else None
    if len(spf_records) > 1:
        es.issues.append(f"{len(spf_records)} SPF records published: SPF permerror, receivers ignore SPF")
    if es.spf:
        # "all" without a qualifier means "+all".
        m = re.search(r"(?:^|\s)([-~?+]?)all(?=\s|$)", es.spf, re.I)
        if m:
            mech = (m.group(1) or "+") + "all"
            _, issue = SPF_ALL[mech]
            es.spf_policy = mech
            if issue:
                es.issues.append(issue)
        elif re.search(r"(?:^|\s)redirect=", es.spf, re.I):
            es.spf_policy = "redirect"  # policy is inherited from the redirect target
        else:
            es.issues.append("SPF record has no 'all' mechanism: unlisted senders get a neutral result")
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
    # DKIM: only common selector names can be guessed, so "none found" is not evidence of a
    # weakness; the report lists the selectors that were found.
    return es


COMMON_DKIM_SELECTORS = (
    "default", "google", "selector1", "selector2", "k1", "k2", "dkim", "mail", "smtp", "s1", "s2",
    "mandrill", "mailjet", "sendgrid", "zoho", "amazonses", "pm", "fm1", "fm2", "mesmtp", "key1",
)
