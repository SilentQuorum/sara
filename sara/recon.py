"""Reconnaissance + assessment pipeline orchestrator.

Chains the modules into phases and produces a consolidated JSON + Markdown
report. Runs the deterministic recon without an LLM; the LLM is used only at
the end to WRITE the vulnerability-assessment narrative over the collected
facts (it never generates CVE IDs or exploit content).

Phases:
  1. Discovery   - subdomain enumeration (passive + optional active)
  2. Resolution  - resolve candidates, drop anything out of scope
  3. Enrichment  - per host: dns, tls, headers, httpx*, nmap*, app-inspect
  4. Vuln lookup - version -> candidate CVEs (NVD) + CISA KEV exploited flag
  5. Assessment  - local LLM writes the prioritised findings + remediation
  (* requires the external binary; skipped cleanly if absent)

Scope is enforced on every host before any active probe touches it.
"""

from __future__ import annotations

import ipaddress
import json
import re
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

from .evidence import EvidenceLog
from .scope import Scope
from .tools import (
    content_tool, dns_tool, headers_tool, httpx_tool, nmap_tool,
    nuclei_tool, subdomains_tool, subfinder_tool, tls_tool, webrecon_tool,
)
from .tools.base import binary_available


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


class ReconPipeline:
    def __init__(self, scope: Scope, evidence: EvidenceLog, workspace_root,
                 active: bool = True, do_ports: bool = True,
                 do_content: bool = False, do_nuclei: bool = False,
                 do_app: bool = True, do_cve: bool = True, do_assess: bool = True,
                 model: str = "qwen2.5:3b", max_hosts: int = 25, workers: int = 8,
                 max_cve_queries: int = 10):
        self.scope = scope
        self.evidence = evidence
        self.root = Path(workspace_root)
        self.active = active
        self.do_ports = do_ports
        self.do_content = do_content
        self.do_nuclei = do_nuclei
        self.do_app = do_app
        self.do_cve = do_cve
        self.do_assess = do_assess
        self.model = model
        self.max_hosts = max_hosts
        self.workers = workers
        self.max_cve_queries = max_cve_queries

    # -- phases ------------------------------------------------------------

    def _discover(self, target: str) -> list[str]:
        if _is_ip(target):
            return [target]
        print("[1/5] discovery: enumerating subdomains ...")
        if binary_available("subfinder"):
            res = subfinder_tool.run(target)
        else:
            res = subdomains_tool.run(target, active=self.active)
        subs = res.data.get("subdomains", []) if res.data else []
        self.evidence.tool_result("discovery", target, res.ok, res.summary)
        hosts = set(subs) | {target}
        print(f"      {len(hosts)} candidate host(s)")
        return sorted(hosts)

    def _in_scope_hosts(self, hosts: list[str]) -> list[str]:
        print("[2/5] resolution: filtering to in-scope, resolvable hosts ...")
        keep = []
        for h in hosts:
            allowed, reason = self.scope.check(h)
            self.evidence.scope_decision(h, allowed, reason)
            if not allowed:
                continue
            try:
                socket.getaddrinfo(h, None)
            except socket.gaierror:
                continue
            keep.append(h)
        keep = keep[: self.max_hosts]
        print(f"      {len(keep)} in-scope host(s) (capped at {self.max_hosts})")
        return keep

    def _enrich_one(self, host: str) -> dict:
        record: dict = {"host": host}
        record["dns"] = dns_tool.run(host).data
        tls = tls_tool.run(host)
        if tls.ok:
            record["tls"] = tls.data
        record["headers"] = headers_tool.run(host).data
        if binary_available("httpx"):
            record["httpx"] = httpx_tool.run(host).data
        if self.do_ports and binary_available("nmap"):
            record["nmap"] = nmap_tool.run(host, profile="service").data
        if self.do_app:
            record["app"] = webrecon_tool.run(host).data
        if self.do_content and any(binary_available(c) for c in ("feroxbuster", "ffuf", "gobuster")):
            record["content"] = content_tool.run(host).data
        if self.do_nuclei and binary_available("nuclei"):
            record["nuclei"] = nuclei_tool.run(host).data
        self.evidence.record("host_enriched", {"host": host, "keys": list(record.keys())})
        return record

    def _enrich(self, hosts: list[str]) -> list[dict]:
        print(f"[3/5] enrichment: probing {len(hosts)} host(s) ...")
        results = []
        with ThreadPoolExecutor(max_workers=self.workers) as ex:
            futs = {ex.submit(self._enrich_one, h): h for h in hosts}
            for fut in as_completed(futs):
                try:
                    results.append(fut.result())
                except Exception as e:
                    results.append({"host": futs[fut], "error": str(e)})
                print(f"      done: {futs[fut]}")
        results.sort(key=lambda r: r["host"])
        return results

    # phase 4: version -> CVE candidates + KEV flag
    @staticmethod
    def _product_queries(h: dict) -> set[str]:
        qs: set[str] = set()
        for line in (h.get("nmap") or {}).get("open_ports", []):
            parts = line.split()
            if len(parts) >= 4:
                rest = re.sub(r"\(\(.*?\)\)", "", " ".join(parts[3:])).strip()
                if any(c.isdigit() for c in rest):
                    qs.add(rest)
        for fp in (h.get("app") or {}).get("fingerprint", []):
            m = re.search(r":\s*([A-Za-z][\w .\-]*?[/ ]\d[\w.\-]*)", fp)
            if m:
                qs.add(m.group(1).replace("/", " ").strip())
        rows = (h.get("httpx") or {}).get("rows", [])
        if rows and rows[0].get("webserver"):
            ws = rows[0]["webserver"]
            if any(c.isdigit() for c in ws):
                qs.add(ws.replace("/", " "))
        return {q for q in qs if len(q) > 3}

    def _enrich_vulns(self, report: dict) -> None:
        if not self.do_cve:
            return
        print("[4/5] vuln lookup: querying NVD + CISA KEV ...")
        from .cve import CVEEnricher
        enricher = CVEEnricher(self.root / "config" / ".cache")
        # collect unique queries across hosts, capped
        host_queries = {h["host"]: self._product_queries(h) for h in report["hosts"]}
        unique: list[str] = []
        for qs in host_queries.values():
            for q in qs:
                if q not in unique:
                    unique.append(q)
        unique = unique[: self.max_cve_queries]
        results: dict[str, list] = {}
        for q in unique:
            results[q] = enricher.lookup(q)
            n = len(results[q])
            kev = sum(1 for c in results[q] if c.get("kev"))
            print(f"      {q!r}: {n} candidate CVE(s){f', {kev} KEV' if kev else ''}")
        for h in report["hosts"]:
            cand = [{"query": q, "cves": results.get(q, [])} for q in host_queries.get(h["host"], []) if q in results]
            if cand:
                h["cve"] = {"candidates": cand}
        report["cve_source_notes"] = enricher.source_notes
        if not unique:
            print("      (no versioned services identified to look up)")

    # phase 5: local-LLM assessment
    def _assess(self, report: dict) -> None:
        if not self.do_assess:
            return
        print("[5/5] assessment: local LLM writing the vulnerability report ...")
        from .assess import write_assessment
        from .llm import Ollama, OllamaError
        llm = Ollama(model=self.model)
        try:
            llm.ping()
        except OllamaError as e:
            report["assessment"] = f"_(LLM assessment skipped: {e})_"
            print(f"      skipped: {e}")
            return
        try:
            report["assessment"] = write_assessment(llm, report)
            self.evidence.record("assessment_written", {"chars": len(report["assessment"])})
            print("      assessment written.")
        except Exception as e:
            report["assessment"] = f"_(LLM assessment failed: {e})_"
            print(f"      failed: {e}")

    # -- run ---------------------------------------------------------------

    def run(self, target: str) -> dict:
        self.scope.require(target)
        started = datetime.now(timezone.utc).isoformat()
        self.evidence.record("recon_start", {"target": target})

        hosts = self._discover(target)
        in_scope = self._in_scope_hosts(hosts)
        enriched = self._enrich(in_scope)

        report = {
            "target": target,
            "started": started,
            "candidate_hosts": len(hosts),
            "in_scope_hosts": len(in_scope),
            "hosts": enriched,
            "tooling": {t: binary_available(t) for t in ("subfinder", "httpx", "nmap", "nuclei")},
        }
        self._enrich_vulns(report)
        self._assess(report)
        report["finished"] = datetime.now(timezone.utc).isoformat()

        self._write_reports(report)
        return report

    def _write_reports(self, report: dict) -> None:
        stem = f"recon-{self.evidence.run_id}"
        jpath = self.evidence.dir / f"{stem}.json"
        mpath = self.evidence.dir / f"{stem}.md"
        jpath.write_text(json.dumps(report, indent=2, default=str))
        mpath.write_text(render_markdown(report))
        print(f"      JSON:     {jpath}")
        print(f"      Markdown: {mpath}")
        report["_json"] = str(jpath)
        report["_markdown"] = str(mpath)


# -- markdown ---------------------------------------------------------------

def render_markdown(report: dict) -> str:
    L = [
        f"# Recon & assessment report — {report['target']}",
        "",
        f"- Started: {report['started']}",
        f"- Finished: {report.get('finished')}",
        f"- Candidate hosts: {report['candidate_hosts']}  |  In-scope probed: {report['in_scope_hosts']}",
        "- External tools present: "
        + (", ".join(k for k, v in report["tooling"].items() if v) or "(none — stdlib only)"),
        "",
        "> Authorized reconnaissance & assessment only. Detection/enumeration — no exploitation performed.",
        "",
        "## Hosts",
        "",
    ]
    for h in report["hosts"]:
        L.append(f"### {h['host']}")
        if "error" in h:
            L += [f"- error: {h['error']}", ""]
            continue
        dns = h.get("dns") or {}
        if dns.get("resolved"):
            L.append(f"- Resolves to: {', '.join(dns['resolved'])}")
        tls = h.get("tls") or {}
        if tls:
            flag = "" if tls.get("validated") else " ⚠ cert invalid"
            L.append(f"- TLS: {tls.get('tls_version')} / {tls.get('cipher')} / issuer {tls.get('issuer')} / expires {tls.get('not_after')}{flag}")
        hx = h.get("httpx") or {}
        if hx.get("rows"):
            r0 = hx["rows"][0]
            L.append(f"- HTTP: {r0.get('status_code')} {r0.get('title')!r} / server {r0.get('webserver')} / tech {r0.get('tech') or r0.get('technologies')}")
        hdr = h.get("headers") or {}
        if hdr.get("missing"):
            L.append(f"- Missing security headers: {', '.join(hdr['missing'])}")
        nm = h.get("nmap") or {}
        if nm.get("open_ports"):
            L.append(f"- Open ports: {', '.join(p.split()[0] for p in nm['open_ports'])}")
            for p in nm["open_ports"]:
                L.append(f"    - {p}")
        app = h.get("app") or {}
        if app:
            if app.get("fingerprint"):
                L.append(f"- App fingerprint: {', '.join(app['fingerprint'])}")
            if app.get("forms"):
                L.append(f"- Forms discovered: {len(app['forms'])}")
            if app.get("endpoints"):
                L.append(f"- Endpoints discovered: {len(app['endpoints'])}")
            for d in app.get("info_disclosure", []):
                L.append(f"- ⚠ Info-disclosure path: {d['path']} (HTTP {d['status']}, {d['len']} bytes)")
        nuc = h.get("nuclei") or {}
        if nuc.get("findings"):
            L.append(f"- Nuclei findings: {len(nuc['findings'])}")
            for f in nuc["findings"][:10]:
                L.append(f"    - [{f.get('severity')}] {f.get('name')} @ {f.get('matched')}")
        cve = h.get("cve") or {}
        for cand in cve.get("candidates", []):
            cves = cand["cves"]
            if not cves:
                continue
            L.append(f"- CVE candidates for `{cand['query']}` ({len(cves)}):")
            for c in cves[:8]:
                tags = []
                if c.get("kev"):
                    tags.append("**KEV/exploited-in-wild**")
                if c.get("exploit_referenced"):
                    tags.append("public exploit referenced")
                tagstr = (" — " + ", ".join(tags)) if tags else ""
                L.append(f"    - {c['id']} (CVSS {c.get('cvss')}, {c.get('severity')}){tagstr}")
        L.append("")

    notes = report.get("cve_source_notes") or []
    if notes:
        L += ["## Data-source notes", ""] + [f"- {n}" for n in notes] + [""]

    if report.get("assessment"):
        L += ["---", "", "## Vulnerability Assessment (local LLM)", "", report["assessment"], ""]

    return "\n".join(L)
