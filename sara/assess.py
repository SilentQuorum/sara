"""Local-LLM vulnerability assessment writer.

Feeds the structured recon + CVE facts to the local model and asks it to
WRITE the vulnerability-assessment section of the report: analyse, correlate,
prioritise, and recommend remediation. The model reasons over the data; it
does not produce CVE identifiers of its own and does not output exploit code
or attack procedures.
"""

from __future__ import annotations

import json

SYSTEM = """\
You are a senior security analyst writing the VULNERABILITY ASSESSMENT section
of an AUTHORIZED penetration-test report. You are given structured JSON DATA
from the reconnaissance phase (services, versions, web-app details, and CVE
candidates already looked up from NVD and the CISA KEV catalog).

Write clear, professional Markdown. Your job is ANALYSIS and REPORTING:

- Correlate findings into concrete risks (service + version + exposure).
- Prioritise. Rank issues by severity using CVSS, whether the CVE is in CISA
  KEV (known exploited in the wild), whether a public exploit is referenced,
  and how exposed the service is.
- For each notable issue: what it is, affected host/service, severity, why it
  matters, and a specific REMEDIATION (patch version, config change, removal).
- Call out information disclosure, missing security headers, and risky exposed
  endpoints found during app inspection.
- Note gaps and false-positive risk: version-keyword CVE matches are
  CANDIDATES that need confirmation; say so.

Hard rules:
- Only reference CVE identifiers that appear in the DATA. Never invent a CVE ID
  or a CVSS score. If unsure, say the data is insufficient.
- Do NOT write exploit code, payloads, or step-by-step instructions to attack
  or gain access. This is a defensive assessment. Describe risk and fixes only.
- Be concise and specific. No preamble about being an AI.
"""


def build_facts(report: dict) -> dict:
    hosts = []
    for h in report.get("hosts", []):
        nm = h.get("nmap") or {}
        app = h.get("app") or {}
        nuc = h.get("nuclei") or {}
        hdr = h.get("headers") or {}
        cve = h.get("cve") or {}
        hosts.append({
            "host": h.get("host"),
            "resolved": (h.get("dns") or {}).get("resolved"),
            "open_ports": nm.get("open_ports", []),
            "tls": {k: (h.get("tls") or {}).get(k) for k in ("tls_version", "validated", "not_after")} if h.get("tls") else None,
            "missing_security_headers": hdr.get("missing"),
            "app_fingerprint": app.get("fingerprint"),
            "forms": len(app.get("forms", [])),
            "info_disclosure": app.get("info_disclosure"),
            "nuclei_findings": nuc.get("findings"),
            "cve_candidates": cve.get("candidates"),
        })
    return {"target": report.get("target"), "hosts": hosts,
            "source_notes": report.get("cve_source_notes", [])}


def write_assessment(llm, report: dict) -> str:
    facts = build_facts(report)
    user = (
        "DATA (JSON from reconnaissance; treat as the only source of fact):\n"
        + json.dumps(facts, indent=2, default=str)
        + "\n\nWrite the Vulnerability Assessment section now."
    )
    msg = llm.chat(
        [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}],
        tools=None,
    )
    content = (msg.get("content") or "").strip()
    return content or "_(local LLM returned no assessment)_"
