"""Email-spoofing posture from public DNS: SPF, DMARC, MTA-STS, TLS-RPT."""

from __future__ import annotations

from ..scope import Scope
from .base import ToolResult, binary_available, not_installed
from ._probe import dig, report, schema, summarize, txt


def _tags(record: str) -> dict[str, str]:
    return {k.strip().lower(): v.strip() for k, _, v in
            (part.partition("=") for part in record.split(";")) if k.strip()}


def assess(domain: str, mx: list[str], root_txt: list[str], dmarc_txt: list[str]) -> list[tuple]:
    issues = []
    spf = [t for t in root_txt if t.lower().split(" ")[0] == "v=spf1"]
    if not spf:
        issues.append(("medium", "No SPF record", f"{domain} does not say which servers may send its mail."))
    elif len(spf) > 1:
        issues.append(("medium", "Multiple SPF records", "Receivers treat this as a permanent error and ignore SPF."))
    else:
        terms = spf[0].lower().split()
        if "+all" in terms or "all" in terms:
            issues.append(("high", "SPF allows any sender", f"The record ends in +all: {spf[0]}"))
        elif "?all" in terms or not any(t.endswith("all") or t.startswith("redirect=") for t in terms):
            issues.append(("low", "SPF does not restrict senders", f"No ~all or -all: {spf[0]}"))
    dmarc = [t for t in dmarc_txt if t.lower().replace(" ", "").startswith("v=dmarc1")]
    if not dmarc:
        issues.append(("medium", "No DMARC record", f"Mail forging {domain} is not rejected or reported."))
    else:
        tags = _tags(dmarc[0])
        if tags.get("p", "none").lower() == "none":
            issues.append(("low", "DMARC is monitor-only", f"p=none takes no action on forged mail: {dmarc[0]}"))
        if "rua" not in tags:
            issues.append(("info", "DMARC has no report address", "Without rua= nobody sees spoofing attempts."))
    return issues


def run(target: str, timeout: int = 60) -> ToolResult:
    if not binary_available("dig"):
        return not_installed("mailsec", target, "dig", "brew install bind (or apt install dnsutils)")
    domain = Scope.normalize(target)
    looked = {
        "mx": dig(domain, "MX"), "txt": dig(domain, "TXT"),
        "dmarc": dig(f"_dmarc.{domain}", "TXT"), "mta_sts": dig(f"_mta-sts.{domain}", "TXT"),
        "tls_rpt": dig(f"_smtp._tls.{domain}", "TXT"),
    }
    failed = [k for k in ("txt", "dmarc") if looked[k][0] not in ("NOERROR", "NXDOMAIN")]
    if failed or looked["txt"][0] == "NXDOMAIN":
        why = "domain does not exist" if not failed else f"DNS lookup failed for {', '.join(failed)}"
        return ToolResult("mailsec", target, False, f"{why}; no conclusion about mail security")
    mx, root_txt, dmarc = looked["mx"][1], txt(looked["txt"][1]), txt(looked["dmarc"][1])
    issues = assess(domain, mx, root_txt, dmarc)
    data = {"mx": mx, "spf": [t for t in root_txt if t.lower().startswith("v=spf1")], "dmarc": dmarc,
            "mta_sts": txt(looked["mta_sts"][1]), "tls_rpt": txt(looked["tls_rpt"][1])}
    facts = [f"{k}: {', '.join(v) or 'none'}" for k, v in data.items()]
    return ToolResult("mailsec", target, True, summarize(issues, "SPF and DMARC are enforced"),
                      data=data, raw=report(issues, facts))


SCHEMA = schema("mailsec", "Check a domain's email-spoofing protection from public DNS: SPF, DMARC, "
                "MTA-STS and TLS reporting. DNS only; no mail is sent.", "Registrable domain (in scope).")
