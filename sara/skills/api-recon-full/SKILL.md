---
name: api-recon-full
description: Comprehensive 6-phase API reconnaissance — classify app type, static JS/bundle harvest, parameter reverse-engineering, authentication gate mapping, runtime analysis, and consolidation. Covers SPAs, MPAs, and hybrid apps.
---

# Full API Reconnaissance

Six phases for mapping a web application's API surface.
Detection and enumeration only: no
exploitation, no credential testing, no payload injection.

## Phase 1: Classify

Determine the application architecture before choosing tools:

1. Load the target with `httpx` and `headers` to get the initial response
2. Check response indicators:
   - **SPA** (Single Page App): small HTML body, large JS bundles, framework
     markers (React root, Vue app, Angular ng-app), hash-based routing
   - **MPA** (Multi Page App): server-rendered HTML, traditional `<a>` links,
     form submissions, session cookies
   - **Hybrid**: server-rendered pages with client-side interactivity
   - **API-only**: JSON/XML responses, no HTML UI
3. Record the classification as a fact for downstream phases

## Phase 2: Static Harvest

Extract API endpoints from front-end code without executing it:

### For SPAs / JS-heavy apps:
1. Run `app` (webrecon) which mines linked `.js` files for:
   - `data.api_paths` — quoted strings matching API route patterns
   - `data.js_api_calls` — `(method, url)` pairs from fetch/axios/$.ajax
   - `data.graphql_operations` — named query/mutation operations
2. Additionally look for in bundled JS:
   - **Route tables**: react-router paths, vue-router definitions, Angular routes
   - **Config objects**: base URLs, API versions, feature flag endpoints
   - **Environment leaks**: `.env` values compiled into bundles
   - **Webpack chunk manifests**: lazy-loaded route → chunk mappings
   - **Source maps** (if served): full original source with comments

### For MPAs:
1. Run `app` and `katana` to spider HTML pages
2. Extract from HTML:
   - `<form action="...">` targets with methods
   - AJAX endpoints in inline `<script>` blocks
   - `data-*` attributes containing API URLs
   - Meta tags with API base URLs
   - Hidden form fields indicating backend endpoints

### For all types:
1. Run `archiveurls` to find historical endpoints from Wayback Machine
2. Run `apispec` to check for OpenAPI/Swagger, WSDL, or GraphQL schema files
3. Check standard documentation paths: `/docs`, `/api-docs`, `/swagger.json`,
   `/openapi.json`, `/graphql` (introspection query)

## Phase 3: Parameter Reverse-Engineering

For each discovered endpoint, understand its parameter surface:

1. **Anchor point expansion**: for each confirmed endpoint, identify:
   - Required vs optional parameters (from JS call sites)
   - Parameter types (string, integer, UUID, enum) from usage patterns
   - Parameter names from variable names near API calls
2. **UI binding chain**: trace form fields → state variables → API params
3. **Multi-sample diff**: if the same endpoint appears in multiple JS files
   or call sites, compare parameter sets to find the full surface
4. **Error push-back**: a 400/422 response to a minimal request often reveals
   required parameters and their expected types in the error body

Record each parameter surface as an observation, not an exploit — this is
the input map, not a fuzzing attempt.

## Phase 4: Authentication Gate Mapping

Map where authentication boundaries are without testing credentials:

1. **Rendering gate**: which pages/endpoints return content vs redirect to
   login? Run `headers` on each discovered endpoint and note:
   - 200: publicly accessible
   - 301/302 to `/login` or `/auth`: auth-gated
   - 401: requires auth header
   - 403: requires specific role/permission
2. **Interceptor gate**: check for API middleware patterns:
   - Are some paths under `/api/v1/public/*` and others under `/api/v1/*`?
   - Do admin paths use a different auth scheme?
3. **Content gate**: some endpoints return different content based on auth:
   - Public: limited fields, paginated
   - Authenticated: full fields, higher limits
   - Note these differences without probing them

## Phase 5: Runtime Analysis (if playwright available)

Dynamic analysis to catch endpoints that only appear at runtime:

1. Load the app in headless browser (playwright tool)
2. Capture network requests during page load and navigation
3. Identify:
   - XHR/fetch requests not visible in static analysis
   - WebSocket connections and their message patterns
   - Polling endpoints and their intervals
   - Lazy-loaded module requests
4. Click through major UI paths (navigation, tabs, dropdowns) to trigger
   additional API calls
5. Compare runtime-discovered endpoints against the static harvest

This phase is OPTIONAL — skip if playwright is not available. The static
harvest alone provides the majority of the API surface.

## Phase 6: Consolidation

Produce a structured map of the entire API surface:

1. Merge all discovered endpoints, deduplicating by (method, path)
2. For each endpoint, record:
   - Path (with parameter templates: `/api/users/:id`)
   - HTTP method(s)
   - Authentication requirement (public/auth/admin)
   - Source (which phase/file discovered it)
   - Parameters (if known)
   - Response type (JSON/HTML/XML/binary)
3. Group by:
   - Path prefix (API version, service boundary)
   - Auth level (public → auth → admin → internal)
   - Risk tier (internal/admin/debug paths rank highest)
4. Flag high-value findings:
   - Internal/admin/debug endpoints accessible or discoverable
   - GraphQL endpoints (introspection potential)
   - File upload/download paths
   - Endpoints with method mismatches (GET only in UI, but POST works)
   - Undocumented endpoints not in OpenAPI/Swagger spec
5. Record as structured findings with provenance (which bundle/page, line)

## Don'ts

- Don't attempt authentication bypass or credential stuffing
- Don't send crafted payloads to test for injection
- Don't modify request methods beyond what the app itself uses
- Don't brute-force path segments or parameter values
- Don't attempt introspection on GraphQL endpoints
- Don't follow redirects to external domains
- Don't submit forms with modified data
