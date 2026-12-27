"""Dangling-CNAME detection. Reports that a name points at an unclaimed
third-party resource; it never contacts the provider or claims anything."""

from __future__ import annotations

from ..scope import Scope
from .base import ToolResult, binary_available, not_installed
from ._probe import dig, get, report, schema, summarize

# provider CNAME suffix -> (name, text its edge serves for an unclaimed resource)
SERVICES = {
    "github.io": ("GitHub Pages", "There isn't a GitHub Pages site here"),
    "herokuapp.com": ("Heroku", "No such app"),
    "herokudns.com": ("Heroku", "No such app"),
    "s3.amazonaws.com": ("Amazon S3", "NoSuchBucket"),
    "pantheonsite.io": ("Pantheon", "404 error unknown site"),
    "surge.sh": ("Surge", "project not found"),
    "bitbucket.io": ("Bitbucket", "Repository not found"),
    "ghost.io": ("Ghost", "Site unavailable"),
    "readthedocs.io": ("Read the Docs", "unknown to Read the Docs"),
    "azurewebsites.net": ("Azure App Service", None),
    "cloudapp.azure.com": ("Azure VM", None),
    "trafficmanager.net": ("Azure Traffic Manager", None),
    "elasticbeanstalk.com": ("AWS Elastic Beanstalk", None),
}


def service_for(cname: str):
    host = cname.lower().rstrip(".")
    for suffix, info in SERVICES.items():
        if host.endswith("." + suffix):
            return info
    return None


def run(target: str, timeout: int = 15) -> ToolResult:
    if not binary_available("dig"):
        return not_installed("takeover", target, "dig", "brew install bind (or apt install dnsutils)")
    host = Scope.normalize(target)
    status, cnames = dig(host, "CNAME")
    if status not in ("NOERROR", "NXDOMAIN"):
        return ToolResult("takeover", target, False, f"DNS lookup for {host} returned {status}")
    if not cnames:
        return ToolResult("takeover", target, True, "no CNAME, so no dangling alias", data={"cname": None})
    cname = cnames[0].rstrip(".")
    service = service_for(cname)
    # asks only the resolver: the provider's host may be out of scope
    gone = dig(cname, "A")[0] == "NXDOMAIN"
    issues = []
    if gone:
        issues.append(("high" if service else "medium", f"Dangling CNAME on {host}",
                       f"Points to {cname}, which does not exist"
                       + (f" on {service[0]}; someone else could register it." if service else ".")
                       + " Remove the record."))
    elif service and service[1]:
        for scheme in ("https", "http"):
            page = get(f"{scheme}://{host}/", timeout)
            if page and service[1].lower() in page.body.lower():
                issues.append(("high", f"Unclaimed {service[0]} resource on {host}",
                               f"{cname} answers with the provider's 'not found' page. Remove the record."))
                break
    return ToolResult("takeover", target, True,
                      summarize(issues, f"CNAME to {cname} is claimed or not a known service"),
                      data={"cname": cname, "service": service[0] if service else None, "nxdomain": gone},
                      raw=report(issues, [f"{host} CNAME {cname}"]))


SCHEMA = schema("takeover", "Detect a dangling CNAME (subdomain-takeover risk): a name that points at a deleted "
                "cloud/SaaS resource. DNS plus one GET to the in-scope host. Run it on discovered subdomains.",
                "Subdomain (in scope).")
