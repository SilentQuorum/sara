# Security

## Supported versions

Only the latest release on `main` receives security fixes.

## Reporting a problem

Please tell us privately:

1. Open a [GitHub security advisory](https://github.com/SilentQuorum/sara/security/advisories/new) (preferred).
2. Or email **security@sqrtech.co.in** with a description and steps to reproduce.

We aim to acknowledge reports within 48 hours and to publish a fix within
14 days of confirmation. We will credit reporters unless they prefer otherwise.

Don't open a public issue. We count a scope bypass, a sandbox escape, or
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
