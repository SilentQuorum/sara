#!/usr/bin/env python3
"""A deliberately-weak LOCAL practice target for the recon framework.

Safe by construction: binds 127.0.0.1 ONLY, holds no real data, performs no
dangerous action, and every "secret" it exposes is an obvious placeholder. Its
job is to give each recon tool something real to find so the framework can be
exercised end-to-end:

  HTTP  :8000  weak web app + fake-WordPress surface, info-disclosure files,
               crawlable links, a reflective parameter endpoint, and many
               content-discoverable paths.
  HTTPS :8443  the same app over TLS with a throwaway self-signed cert
               (CN=acme-demo.local) so TLS tools have a cert to inspect.
  TCP   :2121  a static fake banner so service/port scanners see a 2nd service.

    python3 demo/vuln_target.py            # 8000 / 8443 / 2121
    python3 demo/vuln_target.py 8000 8443  # custom http/https ports

What each tool is meant to find is noted inline.
"""

import json
import os
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HTTP_PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
HTTPS_PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 8443
BANNER_PORT = int(sys.argv[3]) if len(sys.argv) > 3 else 2121

# ── The home page — fingerprint signals + crawlable links (whatweb/httpx/katana)
INDEX = b"""<!doctype html>
<html><head>
<meta charset="utf-8">
<meta name="generator" content="WordPress 5.8">
<link rel="https://api.w.org/" href="/wp-json/">
<link rel="stylesheet" href="/wp-content/themes/acme/style.css?ver=5.8">
<link rel="stylesheet" href="/wp-includes/css/dashicons.min.css?ver=5.8">
<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.6.0"></script>
<script src="/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.4"></script>
<title>Acme Intranet (DEMO)</title>
</head><body>
<h1>Acme Intranet</h1>
<!-- TODO: remove /admin and /phpinfo.php before go-live -->
<nav>
  <a href="/about">About</a>
  <a href="/contact">Contact</a>
  <a href="/admin">Admin</a>
  <a href="/login">Login</a>
  <a href="/wp-login.php">wp-login</a>
  <a href="/api/users">API users</a>
  <a href="/blog/2021/hello-world">Blog</a>
</nav>
<form action="/api/search" method="get">
  <input name="q" type="text" placeholder="search">
  <button type="submit">Search</button>
</form>
<script src="/static/app.js"></script>
<script>fetch('/api/data?format=json');</script>
</body></html>"""

APPJS = b"""// demo app
fetch('/api/users');
fetch('/api/data?id=1');
// endpoint map: /api/search /api/users /api/data /admin /uploads
"""

PHPINFO = b"""<!doctype html><title>phpinfo()</title>
<h1>PHP Version 5.6.40</h1>
<table><tr><td>System</td><td>Linux demo 5.4.0</td></tr>
<tr><td>Server API</td><td>Apache 2.0 Handler</td></tr>
<tr><td>Loaded Configuration File</td><td>/etc/php/5.6/apache2/php.ini</td></tr></table>"""

# Obvious placeholders only — NOT real credentials.
DOTENV = b"""APP_ENV=production
APP_DEBUG=true
DB_HOST=127.0.0.1
DB_DATABASE=acme
DB_USERNAME=demo
DB_PASSWORD=change-me-placeholder
APP_KEY=base64:PLACEHOLDERPLACEHOLDERPLACEHOLDER=
"""

GIT_CONFIG = b"""[core]
\trepositoryformatversion = 0
\tbare = false
[remote "origin"]
\turl = https://example.invalid/acme/intranet.git
"""

WP_LOGIN = b"""<!doctype html><html><head><meta name="generator" content="WordPress 5.8">
<title>Log In &lsaquo; Acme Intranet &#8212; WordPress</title></head>
<body class="login"><form name="loginform" action="/wp-login.php" method="post">
<input name="log"><input name="pwd" type="password"></form></body></html>"""

WP_JSON = b'{"name":"Acme Intranet","description":"Just another WordPress site",' \
          b'"url":"http://127.0.0.1","namespaces":["wp/v2","oembed/1.0"]}'

SERVER_STATUS = b"""<!doctype html><title>Apache Status</title>
<h1>Apache Server Status for 127.0.0.1</h1>
<dl><dt>Server Version: Apache/2.4.49 (Unix) PHP/5.6.40</dt>
<dt>Server uptime: 3 days</dt></dl>"""

# Paths that return 200 so content-discovery tools (feroxbuster/ffuf/gobuster)
# find something. These names are common wordlist entries.
DISCOVERABLE = {
    "admin", "login", "about", "contact", "backup", "backup.zip", "config",
    "config.php.bak", "uploads", "images", "css", "js", "api", "test", "dev",
    "old", "tmp", "db.sql", "wp-admin", "wp-content", "wp-includes",
    "phpmyadmin", "status", "health",
}

# Parameters the reflective endpoint "recognizes" — arjun should surface these.
KNOWN_PARAMS = {"q", "id", "debug", "admin", "token", "page", "format"}

# ── Lab sandbox: an in-memory SQLite DB with a classic naive-concatenation
# query, for practicing real SQL-injection detection and extraction end to
# end. Every row is an obvious placeholder. This endpoint exists ONLY on this
# local demo process — it is not part of the recon surface above, and the
# sara/lab.py module that probes it refuses to run against anything but
# 127.0.0.1/localhost, confirmed first by the /lab/canary handshake below.
LAB_CANARY = "sara-lab-v1-\u2713"   # sara/lab.py checks this exact string

_lab_db = sqlite3.connect(":memory:", check_same_thread=False)
_lab_db.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, note TEXT)")
_lab_db.executemany("INSERT INTO users VALUES (?,?,?)", [
    (1, "demo_admin", "placeholder account — not a real user"),
    (2, "demo_guest", "placeholder account — not a real user"),
    (3, "demo_service", "placeholder account — not a real user"),
])
# An unrelated table a UNION injection can reach but the /lab/users endpoint
# never queries directly — the thing a SQLi extraction demo actually extracts.
_lab_db.execute("CREATE TABLE secrets(id INTEGER PRIMARY KEY, label TEXT, value TEXT)")
_lab_db.execute("INSERT INTO secrets VALUES (99, 'lab_api_key', 'DEMO-PLACEHOLDER-NOT-REAL-1234')")
_lab_db.commit()
_lab_lock = threading.Lock()


def _lab_lookup(raw_id: str) -> tuple[bool, list[tuple]]:
    """A deliberately naive, string-concatenated SQL query — the textbook SQL
    injection bug, kept here as a *contained* practice target. ok=False means
    the query was malformed (not a crash, just no rows)."""
    query = f"SELECT id, username, note FROM users WHERE id = {raw_id}"
    with _lab_lock:
        try:
            return True, _lab_db.execute(query).fetchall()  # nosec B608 — intentionally vulnerable practice target
        except sqlite3.Error:
            return False, []


def _body_page(title):
    return (f"<!doctype html><meta name='generator' content='WordPress 5.8'>"
            f"<title>{title}</title><h1>{title}</h1>"
            f"<a href='/'>home</a>").encode()


class H(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.49 (Unix) PHP/5.6.40"  # banner + known-vuln version
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def _send(self, code, body=b"", ctype="text/html", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Powered-By", "PHP/5.6.40")           # whatweb/httpx signal
        self.send_header("Set-Cookie", "PHPSESSID=demo; path=/")  # whatweb signal
        # DELIBERATELY ABSENT: HSTS, CSP, X-Frame-Options, X-Content-Type-Options,
        # Referrer-Policy, Permissions-Policy  (headers/nuclei/nikto flag these)
        if extra:
            for k, v in extra.items():
                self.send_header(k, v)
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        q = self.path[len(path) + 1:] if "?" in self.path else ""

        if path == "/lab/canary":
            return self._send(200, LAB_CANARY.encode(), "text/plain")
        if path == "/lab/users":
            raw = parse_qs(q).get("id", [""])[0]
            ok, rows = _lab_lookup(raw)
            body = json.dumps({"ok": ok, "rows": rows}).encode()
            return self._send(200, body, "application/json")

        # reflective parameter endpoint — arjun discovers KNOWN_PARAMS
        if path == "/api/search" or path == "/api/data":
            seen = []
            for pair in q.split("&"):
                name = pair.split("=")[0]
                if name in KNOWN_PARAMS:
                    seen.append(name)
            # presence of a recognized param lengthens the response (diffable)
            body = b"{\"ok\":true,\"recognized\":[" + \
                b",".join(b'"%s"' % s.encode() for s in sorted(set(seen))) + b"]}"
            if seen:
                body += b"<!-- matched: " + b" ".join(s.encode() for s in seen) + b" -->"
            return self._send(200, body, "application/json")

        exact = {
            "/": (200, INDEX, "text/html"),
            "/robots.txt": (200, b"User-agent: *\nDisallow: /admin\nDisallow: /wp-admin\n", "text/plain"),
            "/sitemap.xml": (200, b'<?xml version="1.0"?><urlset><url><loc>http://127.0.0.1/</loc></url></urlset>', "application/xml"),
            "/static/app.js": (200, APPJS, "application/javascript"),
            "/phpinfo.php": (200, PHPINFO, "text/html"),
            "/.env": (200, DOTENV, "text/plain"),
            "/.git/HEAD": (200, b"ref: refs/heads/main\n", "text/plain"),
            "/.git/config": (200, GIT_CONFIG, "text/plain"),
            "/server-status": (200, SERVER_STATUS, "text/html"),
            "/wp-login.php": (200, WP_LOGIN, "text/html"),
            "/wp-json/": (200, WP_JSON, "application/json"),
            "/wp-json": (200, WP_JSON, "application/json"),
            "/api/users": (200, b'[{"id":1,"user":"admin"},{"id":2,"user":"jdoe"}]', "application/json"),
            "/readme.html": (200, b"<h1>WordPress</h1><br>Version 5.8", "text/html"),
        }
        if path in exact:
            code, body, ctype = exact[path]
            return self._send(code, body, ctype)

        seg = path.strip("/").split("/")[0]
        if seg in DISCOVERABLE or path.startswith("/wp-content") or path.startswith("/wp-includes"):
            return self._send(200, _body_page(seg or "page"))

        self._send(404, b"not found", "text/plain")

    do_HEAD = do_GET

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
        self._send(200, b'{"login":"demo - not implemented"}', "application/json")

    def log_message(self, *a):
        pass


def _make_cert():
    """Throwaway self-signed cert via openssl; returns (certfile, keyfile) or None."""
    d = tempfile.mkdtemp(prefix="demo-cert-")
    cert, key = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    try:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", key, "-out", cert, "-days", "2",
             "-subj", "/CN=acme-demo.local/O=Acme Demo"],
            check=True, capture_output=True, timeout=30)
        return cert, key
    except Exception as e:
        print(f"  (no HTTPS: openssl cert gen failed: {e})")
        return None


def _serve_http(port):
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    print(f"  HTTP  http://127.0.0.1:{port}")
    srv.serve_forever()


def _serve_https(port):
    pair = _make_cert()
    if not pair:
        return
    cert, key = pair
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f"  HTTPS https://127.0.0.1:{port}  (self-signed CN=acme-demo.local)")
    srv.serve_forever()


def _serve_banner(port):
    """A static TCP banner so service scanners detect a second 'service'."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        s.listen(5)
    except OSError as e:
        print(f"  (no banner port {port}: {e})")
        return
    print(f"  TCP   127.0.0.1:{port}  (fake banner)")
    while True:
        try:
            conn, _ = s.accept()
            conn.sendall(b"220 DemoFTP 1.0 ready\r\n")
            conn.close()
        except OSError:
            break


if __name__ == "__main__":
    print("demo target (127.0.0.1 only; safe, no real data):")
    threading.Thread(target=_serve_https, args=(HTTPS_PORT,), daemon=True).start()
    threading.Thread(target=_serve_banner, args=(BANNER_PORT,), daemon=True).start()
    _serve_http(HTTP_PORT)  # blocks
