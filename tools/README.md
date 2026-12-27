# External tools

The installer for the command-line programs the toolkit calls. The code that
runs them is in `sara/tools/`.

Only detection and enumeration programs are installed. Nothing here exploits.

## Quick start

```bash
tools/install.sh          # install everything that's missing
tools/install.sh --list   # show what is / isn't installed, install nothing
tools/install.sh nikto    # install just one (or a few) by name
```

It is safe to run again. Anything already installed is skipped.

## What it installs, and how

| Tool | Method | Purpose |
|---|---|---|
| nmap | brew | port & service/version discovery |
| nuclei | brew | template-based vuln/misconfig **detection** |
| subfinder | brew | passive subdomain enumeration |
| httpx | brew | HTTP fingerprint (status/title/server/tech) |
| feroxbuster | brew | content/path discovery |
| ffuf | brew | content discovery (alternative) |
| gobuster | brew | content/DNS discovery (alternative) |
| nikto | brew | web-server misconfig / known-file detection |
| katana | brew | web crawler / endpoint enumeration |
| gau | brew | passive archive URL discovery |
| whatweb | git (self-contained) | passive tech fingerprint |
| wafw00f | pip (isolated venv) | WAF/CDN detection |
| naabu | brew | fast TCP port discovery |
| masscan | brew | high-speed TCP port sweep (needs root to run) |
| amass | brew | subdomain / attack-surface enumeration (passive) |
| arjun | pip (venv) | HTTP parameter discovery |
| dnsx | brew | DNS resolution + records at scale |
| tlsx | brew | TLS cert/version grabber |
| dnstwist | pip (venv) | typosquat / look-alike domain detection |
| theHarvester | pipgit (own venv) | passive OSINT: emails/hosts/subdomains |
| wpscan | gem (local gem dir + wrapper) | WordPress enumeration (no brute-force) |
| waybackurls | go (optional) | archive URLs — skipped without Go; `gau` covers it |

Homebrew packages land on the normal PATH. The two Homebrew doesn't carry are
installed **self-contained inside this folder** and symlinked into `tools/bin/`:

```
tools/
  install.sh            the installer
  bin/                  symlinks/wrappers to self-contained tools
  vendor/whatweb/       git checkout of whatweb      (+ whatweb-gems/)
  vendor/theHarvester/  git checkout of theHarvester
  vendor/wpscan-gems/   local gem home for wpscan
  venv/                 isolated Python env (wafw00f, dnstwist)
  venv-theHarvester/    isolated Python env for theHarvester
  wordlists/
    common.txt          SecLists common web-content list (for the content tool)
```

The toolkit adds `tools/bin/` to `PATH` when it starts
(`sara/tools/base.py`), so these are found with no system-wide change.

## Burp Suite

Burp Suite Pro is a separate GUI install and is not installed by this
script. The `burp` tool talks to a running Burp over its REST API and performs
a crawl-only scan (no active audit). Enable the REST API in Burp, then:

```bash
export SARA_BURP_URL=http://127.0.0.1:1337
export SARA_BURP_KEY=<key>        # omit if your instance has no key
```

See the project README for details.
