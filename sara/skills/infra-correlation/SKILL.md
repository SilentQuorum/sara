---
name: infra-correlation
description: Correlate hosts across a large scope using passive fingerprints (TLS cert fingerprint, favicon hash, server headers) instead of treating every subdomain as an unrelated island.
---

# Infrastructure Correlation

Use when scope has many hosts/subdomains (10+) and you want to find which
ones are actually the *same* underlying service or shared infrastructure,
not just a flat list. This changes how you report: "these 14 subdomains
are one shared load balancer in front of the same app" is far more useful
than 14 separate, repetitive findings.

## Procedure

1. Enumerate the asset set first (`subdomains`, `amass`, `subfinder`,
   `dnsx`) so you have the host list to correlate.
2. Run `tls` on each distinct host:port combination — compare
   `data.fingerprint` values. Two hosts sharing one are very likely the
   same cert/server config (a wildcard cert behind the same LB, or a
   forgotten duplicate deployment). Group them.
3. Run `app` on each host — compare `data.favicon.mmh3`. A shared favicon
   hash across hosts that otherwise look unrelated (different domains,
   different registrars) is a strong signal of common
   ownership/infrastructure, the same technique Shodan/Censys use for
   this — use `shodan` to cross-check if a hash match looks interesting.
4. Group hosts by the `fingerprint` field `app` already reports (server/
   x-powered-by/generator/cookie markers) as a cheap first pass before
   the heavier TLS/favicon correlation.
5. In the report, present correlated groups as ONE finding/asset entry
   with the member list, rather than repeating the same misconfig N
   times for N hosts that are actually one thing. Tag the asset group
   (`set_asset_tags` via the dashboard, or just note it in the report) so
   the operator can see the grouping on repeat assessments too.

## Don'ts

- Don't treat a shared favicon/TLS fingerprint as proof of common
  ownership on its own — note it as a correlation signal, not a finding
  of its own. A shared CDN edge can produce false-positive overlaps too.
- Don't skip confirming each host is actually in scope individually —
  correlation groups hosts for reporting, it never substitutes for the
  scope check on each one.
