---
name: vuln-chain-analysis
description: Identify how individual findings chain together into attack paths — escalation sequences where one weakness enables the next.
---

# Vulnerability Chain Analysis

Use after the scan phases are complete and you have a set of individual
findings. The goal is to identify **attack chains**: escalation sequences where
multiple weaknesses combine to create a higher-impact path than any
single finding alone.

## Chain patterns to look for

### Authentication & session chains
- **Open redirect + cookie without SameSite** → phishing-to-session-theft
- **CORS misconfiguration + session cookie** → cross-origin credential theft
- **Exposed .env / config + leaked credentials** → direct access
- **VRFY/EXPN + weak password policy** → credential enumeration path
- **Missing HSTS + session cookie without Secure** → downgrade-to-intercept

### Information disclosure chains
- **Exposed .git + source code + hardcoded secrets** → full source + credentials
- **Directory listing + backup files + database config** → database exposure path
- **phpinfo + server version + known CVE** → version-to-exploit path
- **robots.txt sensitive paths + exposed admin panel** → admin access path

### Injection & header chains
- **Host header injection + password reset** → account takeover via reset link poisoning
- **Missing CSP + reflected content** → XSS enablement
- **TRACE enabled + cookie without HttpOnly** → cross-site tracing to session theft
- **Open redirect + OAuth callback** → OAuth token theft

### Network service chains
- **SMB null session + share listing** → lateral data access
- **SNMP default community + sysDescr** → infrastructure reconnaissance
- **SSH weak algorithms + old version** → downgrade attack surface
- **Exposed database port + default credentials** → direct data access

## Procedure

1. Call `analyze` with code that:
   - Groups findings by category (auth, disclosure, injection, network)
   - For each pair/triple of findings, checks whether they match a known
     chain pattern
   - Scores each chain by combined severity (a medium + medium chain
     may equal a high)
   - Reports each chain with the steps, individual finding references,
     and overall impact

2. For each chain found, call `research` to verify whether the chain
   is a known attack technique (reference OWASP, CWE, or CAPEC IDs
   where applicable).

3. Report chains as SEPARATE findings with:
   - Title: "Chain: [end goal]" (e.g., "Chain: session hijacking via
     CORS + insecure cookies")
   - Severity: the combined impact (usually one step above the highest
     individual finding)
   - Evidence: list each step with the individual finding it relies on
   - Remediation: fix the weakest link (the cheapest fix that breaks
     the chain)

## Don'ts

- Don't invent chains that the actual findings don't support — every
  step must reference a real observation from this assessment.
- Don't duplicate: if the same finding appears in multiple chains, that's
  fine, but don't report the same chain twice with different wording.
- Don't speculate about exploitation — describe the detection-level
  chain (what an attacker *could* reach), not how to execute it.
- Don't escalate severity beyond "critical" or beyond what the evidence
  supports. A chain of two "info" findings is at most "low".
