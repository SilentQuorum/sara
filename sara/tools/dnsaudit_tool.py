"""DNS hygiene: DNSSEC, CAA, nameserver redundancy and wildcard answers."""

from __future__ import annotations

import secrets

from ..scope import Scope
from .base import ToolResult, binary_available, not_installed
from ._probe import dig, report, schema, summarize


def run(target: str, timeout: int = 60) -> ToolResult:
    if not binary_available("dig"):
        return not_installed("dnsaudit", target, "dig", "brew install bind (or apt install dnsutils)")
    domain = Scope.normalize(target)
    ns_status, ns = dig(domain, "NS")
    if ns_status != "NOERROR":
        return ToolResult("dnsaudit", target, False, f"DNS lookup for {domain} returned {ns_status}")
    ds, caa = dig(domain, "DS"), dig(domain, "CAA")
    wild = dig(f"{secrets.token_hex(8)}.{domain}", "A")
    issues = []
    # DS and NS live at the zone apex, so their absence on a subdomain says nothing
    if ns:
        if ds[0] == "NOERROR" and not ds[1]:
            issues.append(("low", "DNSSEC is not enabled", f"{domain} has no DS record, so answers can be forged."))
        if len(ns) == 1:
            issues.append(("low", "Single nameserver", f"Only {ns[0]} serves {domain}."))
        if caa[0] == "NOERROR" and not caa[1]:
            issues.append(("info", "No CAA record", "Any certificate authority may issue for this domain."))
    data = {"zone_apex": bool(ns), "ns": ns, "ds": ds[1], "caa": caa[1],
            "wildcard": wild[1] if wild[0] == "NOERROR" else []}
    facts = [f"{k}: {v if isinstance(v, bool) else ', '.join(v) or 'none'}" for k, v in data.items()]
    if data["wildcard"]:
        facts.append("wildcard DNS: any name resolves, so subdomain lists need HTTP confirmation")
    clean = "no DNS hygiene issues" if ns else "not a zone apex; run this on the registrable domain"
    return ToolResult("dnsaudit", target, True, summarize(issues, clean), data=data,
                      raw=report(issues, facts))


SCHEMA = schema("dnsaudit", "Audit a domain's DNS hygiene: DNSSEC, CAA, nameserver count and wildcard "
                "DNS (which makes subdomain enumeration unreliable). DNS only.",
                "Registrable domain (in scope).")
