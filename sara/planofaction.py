"""Advisory Plan of Action — turn recon findings into prioritized defense.

This is the REPORTING layer, not an attack layer. It takes the observations the
agent actually collected plus the CVE candidates already matched against NVD/KEV,
maps each finding to the *class* of access/impact it could enable (for triage),
ranks them, and pairs every one with a concrete remediation. It is the
attack-path / exposure analysis a penetration-test report hands the defender so
they know what to fix first.

Hard line: nothing here executes, escalates, or weaponizes anything. Impact text
describes what an exposure *could* allow at the level a defender needs to
prioritize — it is deliberately not a runbook, and it invents no results: every
item is anchored to a real observation or an NVD-sourced CVE.
"""

from __future__ import annotations

import re

# severity -> sort rank (lower = more urgent) and display
_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEV_ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟦", "info": "⬜"}

# keyword in an NVD summary -> short, generic impact phrase (no instructions)
_CVE_IMPACT = [
    (r"path traversal|directory traversal", "read files outside the web root (and, per the advisory, potentially execute code)"),
    (r"remote code execution|execute arbitrary code|\brce\b", "run attacker-chosen code on the host"),
    (r"sql injection", "read or alter the backing database"),
    (r"authentication bypass|auth bypass|improper authentication", "reach functions without valid credentials"),
    (r"deserial", "run attacker-chosen code via unsafe deserialization"),
    (r"server-side request forgery|\bssrf\b", "pivot to internal services the host can reach"),
    (r"cross-site scripting|\bxss\b", "run script in a victim's authenticated session"),
    (r"information disclosure|expos(e|ure)|leak", "obtain information that aids a follow-on attack"),
    (r"denial of service|\bdos\b", "degrade or crash the service"),
    (r"privilege escalation|elevat", "gain higher privileges on the host"),
    (r"overflow", "corrupt memory, potentially leading to code execution"),
]

# signature over a finding's summary+detail -> (title, severity, impact, action)
# each is an advisory mapping; the regex only decides which generic note applies.
_SIGNATURES = [
    (r"/\.git|\.git/head|git repository",
     "Exposed .git repository", "high",
     "recover full source and commit history, and any secrets committed to it — often enough to find credentials or keys that unlock further access",
     "Block /.git at the web server; purge it from the deploy artifact; rotate any secret ever committed."),
    (r"/\.env|\benv file|dotenv",
     "Exposed environment/config file", "high",
     "read database passwords, API keys and tokens in plaintext, which typically grant direct access to connected systems",
     "Remove the file from the web root; rotate every credential it contained; serve config from outside the docroot."),
    (r"\.bak|\.old|backup|\.swp|~$|\.save",
     "Backup / editor-leftover file reachable", "medium",
     "download source or configuration an attacker can mine for logic flaws and secrets",
     "Remove backup artifacts from served directories; add a deny rule for these extensions."),
    (r"directory listing|index of /|autoindex",
     "Directory listing enabled", "medium",
     "enumerate files that were not meant to be discoverable, widening the search for sensitive content",
     "Disable autoindex / directory listing on the web server."),
    (r"\.git|\.env|/admin|/login|/wp-admin|/phpmyadmin",
     "Administrative / auth surface reachable", "medium",
     "focus credential attacks (reuse, spraying) on a sensitive entry point",
     "Restrict admin paths by network/VPN, require MFA, add lockout and rate-limiting."),
    (r"missing.*(hsts|strict-transport)",
     "HSTS not set", "low",
     "downgrade or intercept traffic via an on-path (MITM) position",
     "Send Strict-Transport-Security with a long max-age; redirect HTTP→HTTPS."),
    (r"missing.*(content-security|csp)",
     "No Content-Security-Policy", "low",
     "increase the blast radius of any cross-site scripting that exists",
     "Add a restrictive Content-Security-Policy."),
    (r"missing.*(x-frame|frame-options)",
     "Clickjacking protection missing", "low",
     "frame the site to trick authenticated users into unintended actions",
     "Set X-Frame-Options: DENY or a frame-ancestors CSP directive."),
    (r"expired|self-signed|weak cipher|tls 1\.0|tls 1\.1|sslv",
     "Weak or invalid TLS", "medium",
     "intercept or tamper with traffic from an on-path position",
     "Install a valid cert from a trusted CA; disable legacy protocols and weak ciphers."),
    (r"open port|\bopen\b.*service|listening",
     "Exposed network service", "info",
     "reach a service directly — each open port is attack surface to inventory and harden",
     "Confirm the service must be exposed; firewall or bind to localhost if not; keep it patched."),
    (r"form|login|endpoint",
     "Input / authentication endpoint", "info",
     "target injection and credential attacks at a reachable input",
     "Validate and rate-limit inputs; require MFA on authentication."),
]


def _cve_impact(summary: str) -> str:
    s = (summary or "").lower()
    for pat, impact in _CVE_IMPACT:
        if re.search(pat, s):
            return impact
    return "the impact described in the NVD entry"


def _sev_from_cvss(score, kev: bool) -> str:
    if kev:
        return "critical"
    try:
        v = float(score)
    except (TypeError, ValueError):
        return "medium"
    if v >= 9.0:
        return "critical"
    if v >= 7.0:
        return "high"
    if v >= 4.0:
        return "medium"
    return "low"


def _items_from_cves(candidates: list[dict]) -> list[dict]:
    items = []
    for cand in candidates or []:
        product = cand.get("query", "component")
        for c in cand.get("cves", []):
            kev = bool(c.get("kev"))
            sev = _sev_from_cvss(c.get("cvss"), kev)
            tag = " (CISA KEV — exploited in the wild)" if kev else ""
            items.append({
                "title": f"{c['id']} in {product}{tag}",
                "severity": sev,
                "impact": _cve_impact(c.get("summary", "")),
                "action": ("Patch to a fixed release immediately — this is on CISA KEV, so "
                           "active exploitation is known." if kev else
                           "Upgrade the affected component to a fixed release and re-verify the banner."),
                "evidence": f"NVD{'/KEV' if kev else ''} match for banner “{product}”"
                            + (f" · CVSS {c.get('cvss')}" if c.get("cvss") is not None else ""),
            })
    return items


def _items_from_observations(observations: list[dict]) -> list[dict]:
    items, fired = [], set()
    for o in observations or []:
        text = f"{o.get('summary','')} {o.get('detail','')}".lower()
        src = f"{o.get('tool','?')} [{o.get('target','')}]: {(o.get('summary') or '')[:90]}"
        for pat, title, sev, impact, action in _SIGNATURES:
            if title in fired:
                continue
            if re.search(pat, text):
                fired.add(title)
                items.append({"title": title, "severity": sev, "impact": impact,
                              "action": action, "evidence": src})
    return items


def build(observations: list[dict], cve_candidates: list[dict]) -> tuple[str, list[dict]]:
    """Return (markdown, ranked_items). Advisory, grounded, remediation-first."""
    items = _items_from_cves(cve_candidates) + _items_from_observations(observations)
    # de-dupe by title, keep the most severe instance
    best: dict[str, dict] = {}
    for it in items:
        cur = best.get(it["title"])
        if cur is None or _RANK[it["severity"]] < _RANK[cur["severity"]]:
            best[it["title"]] = it
    ranked = sorted(best.values(), key=lambda x: _RANK[x["severity"]])
    return _render(ranked), ranked


def _render(items: list[dict]) -> str:
    L = ["## Plan of Action — exposure, access impact & remediation",
         "",
         "_Advisory. Detection/enumeration findings mapped to the class of access each "
         "could enable, ranked, each with a fix. No exploit was run and nothing below is "
         "an exploitation step — it exists to prioritize defense._",
         ""]
    if not items:
        L.append("_No actionable exposure was derived from the current observations._")
        return "\n".join(L)

    crit_high = [i for i in items if i["severity"] in ("critical", "high")]
    if crit_high:
        L.append("### Attack-path analysis (advisory)")
        L.append("Chained, the most serious findings could let an attacker:")
        for i in crit_high[:6]:
            L.append(f"- via **{i['title']}** → {i['impact']}.")
        L.append("\nBreak the chain at its highest-severity link first — the ranked actions below.\n")

    L.append("### Prioritized actions")
    for n, it in enumerate(items, 1):
        icon = _SEV_ICON.get(it["severity"], "⬜")
        L.append(f"\n**{n}. {icon} [{it['severity'].upper()}] {it['title']}**")
        L.append(f"- Potential access impact: an attacker could {it['impact']}.")
        L.append(f"- Action: {it['action']}")
        L.append(f"- Evidence: {it['evidence']}")

    counts = {}
    for it in items:
        counts[it["severity"]] = counts.get(it["severity"], 0) + 1
    tally = ", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if counts.get(s))
    L.append(f"\n_{len(items)} prioritized item(s): {tally}._")
    return "\n".join(L)
