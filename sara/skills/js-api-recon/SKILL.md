---
name: js-api-recon
description: Deep JS-bundle API-surface mapping — turn a single-page app's linked .js files into a list of real backend endpoints, HTTP methods and GraphQL operations, then confirm each one with read-only probes.
---

# JS API Recon

Goal: build the most complete possible map of a web app's **backend API
surface** — endpoint paths, HTTP methods, and GraphQL operation names —
from what its own front-end code reveals, then confirm each candidate
exists with a plain read-only request. Detection/enumeration only: never
submit a form, never send a body on a path you haven't already seen the
app itself use for reads, never try an endpoint with a modified/guessed
auth token.

## Why this matters

Most APIs behind an SPA are never linked from an HTML page you can crawl —
`app` (webrecon) only sees `<a href>`/`<form>` targets. The real endpoint
list lives inside the bundled JavaScript: `fetch("/api/v2/users/:id")`,
`axios.post("/internal/export")`, GraphQL `query GetUser { ... }` blocks,
route tables (`react-router`, `vue-router`), and `.env`-leaked base URLs.

## Procedure

1. Run `app` (webrecon) on the target first if you haven't. It now also
   mines every linked `.js` file it fetches for:
   - `data.api_paths` — quoted strings that look like API routes
     (`/api/...`, `/v1/...`, `/graphql`, `.php` endpoints, etc.)
   - `data.js_api_calls` — `(method, url)` pairs pulled from `fetch(...)`,
     `axios.get/post/put/delete/patch(...)`, and `$.ajax({...})` call sites
   - `data.graphql_operations` — named `query`/`mutation` operations found
     in template-literal GraphQL documents
   Read all three before doing anything else — don't re-derive them by
   hand with `content` or `analyze`; the extraction is already done.
2. Group the candidates by path prefix (`/api/v1/...`, `/admin/...`,
   `/internal/...`). Prefixes like `internal`, `admin`, `debug`, `export`,
   `backup` deserve a closer look first — they're the ones organizations
   forget to gate separately from the public API.
3. For each distinct candidate path, confirm it's real with ONE read-only
   request: `headers` or a direct `research`/`app` call on
   `origin + path` is enough — you're checking "does this respond, and
   with what status/content-type", not fuzzing it. A 401/403 still
   confirms the route exists (and is a finding on its own: an
   authenticated-looking endpoint, visible, disclosed by name).
4. If `data.graphql_operations` is non-empty, note the GraphQL endpoint
   (usually `/graphql` or `/api/graphql`) as a single high-value asset —
   record the operation names found, but do not attempt introspection
   queries or send any constructed query/mutation yourself.
5. Record every confirmed path as a finding (`vulnclass="info-disclosure"`
   or `"attack-surface"`, whichever fits) with the exact path, status, and
   which bundle it came from — that provenance is what makes the report
   actionable (the dev team needs to know *which* file to go fix/gate).

## Don'ts

- Don't send a body, don't flip `GET` to `POST`/`PUT`/`DELETE` yourself —
  only report that the bundle itself calls those methods.
- Don't brute-force path segments that look like IDs (`/users/:id`) — report
  the templated shape, not a guessed concrete ID.
- Don't chase an endpoint behind a `401`/`403` with crafted headers, cookies
  or tokens — that confirmation is already the finding.
