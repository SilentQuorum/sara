"""Find a published OpenAPI/Swagger document and map the API it describes.
Only the document is fetched; none of the operations in it are called."""

from __future__ import annotations

import json

from .base import ToolResult
from ._probe import get, origin, report, schema

PATHS = ("/openapi.json", "/swagger.json", "/v3/api-docs", "/v2/api-docs", "/api/openapi.json",
         "/api/swagger.json", "/swagger/v1/swagger.json", "/api-docs", "/api/v1/openapi.json")
_METHODS = ("get", "post", "put", "patch", "delete", "options", "head", "trace")


def parse(doc) -> dict | None:
    if not isinstance(doc, dict) or not (doc.get("openapi") or doc.get("swagger")):
        return None
    paths = doc.get("paths")
    top = doc.get("security")
    operations, undeclared = [], []
    for path, item in (paths.items() if isinstance(paths, dict) else ()):
        if not isinstance(item, dict):
            continue
        for method in _METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            name = f"{method.upper()} {path}"
            operations.append(name)
            security = op.get("security", top)
            if not security or {} in security:
                undeclared.append(name)
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    return {"title": str(info.get("title") or ""), "version": str(info.get("version") or ""),
            "operations": operations, "no_auth_declared": undeclared}


def run(target: str, timeout: int = 10) -> ToolResult:
    base, front = origin(target, timeout)
    if front is None:
        return ToolResult("apispec", target, False, f"no HTTP response from {target}")
    for path in PATHS:
        page = get(base + path, timeout)
        if not page or page.status != 200:
            continue
        try:
            spec = parse(json.loads(page.body))
        except ValueError:
            continue
        if not spec:
            continue
        ops, open_ops = spec["operations"], spec["no_auth_declared"]
        issues = [("low", f"API specification is public at {path}",
                   f"Describes {len(ops)} operation(s). Confirm it is meant to be public.")]
        writes = [o for o in open_ops if o.split()[0] in ("POST", "PUT", "PATCH", "DELETE")]
        if writes:
            issues.append(("info", "Write operations declare no authentication",
                           f"{len(writes)} in the document, e.g. {', '.join(writes[:5])}. The server may still "
                           f"enforce it; not tested."))
        return ToolResult("apispec", target, True,
                          f"{path}: {spec['title'] or 'untitled'} {spec['version']}, {len(ops)} operation(s), "
                          f"{len(open_ops)} with no declared auth",
                          data={"spec_url": base + path, **spec, "operations": ops[:300],
                                "no_auth_declared": open_ops[:300]},
                          raw=report(issues, ops[:120]))
    return ToolResult("apispec", target, True, "no OpenAPI/Swagger document at the usual paths",
                      data={"spec_url": None})


SCHEMA = schema("apispec", "Look for a public OpenAPI/Swagger document and list the API operations it describes, "
                "including those that declare no authentication. Reads the document only; calls no operation.",
                "URL or host (in scope).")
