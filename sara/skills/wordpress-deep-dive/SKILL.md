---
name: wordpress-deep-dive
description: Structured, read-only WordPress assessment checklist — version, plugins, themes, users and config leaks, in the right order so each tool's output seeds the next.
---

# WordPress Deep Dive

Use when `app`, `whatweb`, or `headers` fingerprints WordPress (generator
tag, `wp-content` path, `wp-json` route, `wordpress_` cookie). Enumeration
only — never log in, never brute-force credentials, never submit
`wp-login.php`.

## Procedure (each step seeds the next — don't skip the order)

1. `wpscan` first with the default enumeration mode — it already covers
   version, plugins, themes and users without brute force. Read its
   `data` before running anything else by hand.
2. If `wpscan` is unavailable (not installed), fall back by hand:
   - `app` on `/wp-json/` — the REST API root dumps the full route list
     and often the active plugin/theme names in its namespaces.
   - `app` on `/wp-json/wp/v2/users` — many installs leave this public;
     it discloses valid usernames (not a login attempt — it's a GET).
   - `content` with a WordPress-specific wordlist focus
     (`wp-content/plugins/`, `wp-content/themes/`, `wp-content/uploads/`)
     if a general wordlist didn't already surface them.
3. Check `data.info_disclosure` from the `app` run for
   `wp-config.php.bak`, `.git/HEAD` inside `wp-content`, and
   `debug.log` — WordPress sites leak these constantly.
4. Cross-reference plugin/theme names and versions found above against
   `research` (CVE/advisory lookup) — don't just list "Plugin X v1.2",
   check whether that version has a known disclosed vulnerability.
5. Note the admin login path (`wp-login.php`, or a renamed one if `app`'s
   crawl reveals a custom login plugin) as an asset in the report — this
   is where the client needs account-lockout/2FA/rate-limit attention,
   not something to test here.

## Don'ts

- Never submit `wp-login.php` — not even with a deliberately wrong
  password "to see the error message". Enumeration ends at identifying
  the endpoint.
- Never use `wpscan`'s own password/vulnerability-API brute-force or
  password-attack modes if it's ever installed with API-token features
  enabled — only the passive enumeration mode this platform wires up.
- Don't guess plugin slugs to probe `wp-content/plugins/<slug>/` beyond
  what `wp-json`/`content`/the page's own script tags already named.
