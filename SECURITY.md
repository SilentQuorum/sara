# Security

## Reporting a problem
Please tell us privately, for example through the repository's security advisory
page. Don't open a public issue. We count a scope bypass, a sandbox escape, or
another website being able to drive your dashboard as vulnerabilities.

## Trust model
- **Trusted:** whoever launches the process, and their environment variables.
- **Not trusted:** the model's output, everything a target returns, web pages
  read by `research`, and any other website open in the operator's browser.

## Known limits
- The dashboard speaks plain HTTP. Off loopback, put it behind a TLS proxy.
- There is one operator role: no user accounts or per-user audit trail.
- The `analyze` sandbox relies on macOS `sandbox-exec`. It is refused elsewhere.
- External scanners (nmap, katana, nuclei, …) apply their own redirect and
  crawl rules; scope is checked on the target they are given.
- Name resolution is checked before connecting, so a hostile DNS server that
  changes its answer in between is not covered.
- The UI loads React, Babel, marked and DOMPurify from public CDNs, pinned by
  version and integrity hash. It needs network access to load.
