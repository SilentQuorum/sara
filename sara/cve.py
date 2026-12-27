"""CVE / exploit enrichment from AUTHORITATIVE sources (no LLM guessing).

- NVD 2.0 API: keyword lookup of a product+version -> candidate CVEs with
  CVSS and reference tags. An NVD reference tagged "Exploit" means a public
  exploit/PoC is referenced (we record THAT a weaponization exists; we do not
  fetch or run it).
- CISA KEV catalog: authoritative list of vulnerabilities KNOWN to be
  exploited in the wild. KEV membership is the strongest "exploit available
  and actively used" signal and raises remediation priority.

All over HTTPS (port 443). Degrades cleanly if a source is unreachable.
"""

from __future__ import annotations

import json
import re
import time
import urllib.parse
import urllib.request
from pathlib import Path

# NVD keyword search ANDs every term against the CVE description, so banner
# noise (daemon names, distro build strings, OS tokens) causes false misses.
_STOP = {
    "httpd", "daemon", "server", "service", "mod_ssl",
    "ubuntu", "debian", "unix", "linux", "windows", "win32", "win64",
    "fedora", "centos", "redhat", "freebsd", "openbsd", "el7", "el8",
}

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
UA = "sara/0.1 (authorized assessment)"


def _get_json(url: str, timeout: int = 30):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # nosec B310 -- URL comes from the operator's target or config, not from the model
        return json.loads(r.read())


class CVEEnricher:
    def __init__(self, cache_dir, nvd_delay: float = 6.0, per_query: int = 6):
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.nvd_delay = nvd_delay          # NVD allows ~5 req / 30s without a key
        self.per_query = per_query
        self._last_nvd = 0.0
        self.kev: set[str] = self._load_kev()
        self.source_notes: list[str] = []

    # -- KEV ---------------------------------------------------------------

    def _load_kev(self, ttl_hours: int = 24) -> set[str]:
        cache = self.cache_dir / "cisa_kev.json"
        try:
            if cache.exists():
                age_h = (time.time() - cache.stat().st_mtime) / 3600
                if age_h < ttl_hours:
                    data = json.loads(cache.read_text())
                    return {v["cveID"] for v in data.get("vulnerabilities", [])}
        except Exception:  # nosec B110 -- best-effort: a failure here means no data, not a fault
            pass
        try:
            data = _get_json(KEV_URL)
            cache.write_text(json.dumps(data))
            return {v["cveID"] for v in data.get("vulnerabilities", [])}
        except Exception as e:
            self.source_notes.append(f"CISA KEV unavailable ({e}); exploited-in-wild flags skipped.")
            return set()

    # -- NVD ---------------------------------------------------------------

    def _nvd_keyword(self, query: str) -> list[dict]:
        # polite rate limiting
        wait = self.nvd_delay - (time.time() - self._last_nvd)
        if wait > 0:
            time.sleep(wait)
        url = f"{NVD_URL}?keywordSearch={urllib.parse.quote(query)}&resultsPerPage={self.per_query}"
        try:
            data = _get_json(url)
        except Exception as e:
            self.source_notes.append(f"NVD lookup failed for {query!r} ({e}).")
            return []
        finally:
            self._last_nvd = time.time()
        return data.get("vulnerabilities", [])

    @staticmethod
    def _cpe_tokens(c: dict) -> set:
        """Vendor+product tokens from the CVE's CPE configurations.

        NVD criteria look like ``cpe:2.3:a:<vendor>:<product>:<version>:...``.
        These are the authoritative affected-component names; we use them to
        confirm a keyword hit is really about the product we searched for
        (e.g. drop an OpenEMR CVE that merely mentions ``8.6.0`` when the
        banner we looked up was PHP 8.6.0).
        """
        toks = set()
        for conf in c.get("configurations", []):
            for node in conf.get("nodes", []):
                for m in node.get("cpeMatch", []):
                    parts = (m.get("criteria") or "").split(":")
                    if len(parts) > 4:
                        for p in (parts[3], parts[4]):   # vendor, product
                            p = re.sub(r"[^a-z0-9]", "", p.lower())
                            if p:
                                toks.add(p)
        return toks

    @staticmethod
    def _parse_cve(item: dict) -> dict:
        c = item.get("cve", {})
        cid = c.get("id")
        desc = ""
        for d in c.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        score = severity = None
        metrics = c.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                m = metrics[key][0].get("cvssData", {})
                score = m.get("baseScore")
                severity = m.get("baseSeverity") or metrics[key][0].get("baseSeverity")
                break
        exploit_refs = [
            r.get("url") for r in c.get("references", [])
            if "Exploit" in (r.get("tags") or [])
        ]
        return {
            "id": cid,
            "cvss": score,
            "severity": severity,
            "summary": desc[:300],
            "exploit_referenced": bool(exploit_refs),
            "exploit_refs": exploit_refs[:5],
            "cpe": CVEEnricher._cpe_tokens(c),
        }

    # -- public ------------------------------------------------------------

    @staticmethod
    def _normalize(q: str) -> str:
        q = re.sub(r"\(+.*?\)+", "", q)  # drop parentheticals like ((Unix))
        out = []
        for t in q.split():
            tl = t.lower().strip("()")
            if not tl or tl in _STOP:
                continue
            if re.match(r"^[A-Za-z]+-\w*\d", t):  # distro build, e.g. Ubuntu-4ubuntu0.1
                continue
            out.append(t)
        return " ".join(out[:4])

    def lookup(self, product_version: str) -> list[dict]:
        """Return candidate CVEs for a 'product version' string."""
        pv = product_version.strip()
        if not pv:
            return []
        norm = self._normalize(pv)
        query = norm or pv
        # the product token we must confirm the CVE is actually about
        prod = re.sub(r"[^a-z0-9]", "", query.split()[0].lower()) if query.split() else ""
        items = self._nvd_keyword(query)
        if not items and norm and norm != pv:   # fall back to the raw banner
            items = self._nvd_keyword(pv)
        out = []
        dropped = 0
        for item in items:
            cve = self._parse_cve(item)
            if not cve["id"]:
                continue
            cpes = cve.pop("cpe", set())
            # Product gate: a keyword hit is only kept when NVD's own CPE list
            # names the product we searched for. No CPE data (not yet analysed)
            # -> we can't confirm it, so drop it rather than report a guess.
            if prod and len(prod) >= 3 and prod not in cpes:
                dropped += 1
                continue
            cve["kev"] = cve["id"] in self.kev
            out.append(cve)
        if dropped:
            self.source_notes.append(
                f"{query!r}: dropped {dropped} keyword hit(s) whose CPE product "
                f"did not match {prod!r} (loose-match false positives).")
        # sort: KEV first, then CVSS desc
        out.sort(key=lambda c: (not c["kev"], -(c["cvss"] or 0)))
        return out
