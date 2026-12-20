#!/usr/bin/env python3
"""Mock targets for template testing.

  vuln  - every weakness the templates look for is present (true-positive check)
  clean - the same routes are hardened, and full of false-positive traps:
          a catch-all SPA that returns 200 HTML for any path, error pages that echo
          the input, the AWS documentation example key, an introspection error that
          echoes the query, an installed WordPress, a patched IIS, and so on.

Usage: python3 mock_server.py vuln 8001
"""
import html
import json
import sys
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODE = sys.argv[1]
PORT = int(sys.argv[2])
VULN = MODE == "vuln"

SPA = (b"<!doctype html><html><head><title>App</title></head>"
       b"<body><div id=root></div><script src=/static/app.js></script></body></html>")


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_hdr = "MockServer/1.0"

    def version_string(self):
        return self.server_hdr

    def log_message(self, *a):
        pass

    # ---------- helpers ----------
    def out(self, code, body=b"", ctype="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        if not VULN:
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def not_found(self):
        if VULN:
            self.out(404, "not found", "text/plain")
        else:
            self.out(200, SPA)  # FP trap: catch-all SPA

    # ---------- routing ----------
    def do_OPTIONS(self):
        self.route()

    def do_GET(self):
        self.route()

    def do_HEAD(self):
        self.route()

    def do_POST(self):
        self.route()

    def route(self):
        raw = self.path
        u = urllib.parse.urlsplit(raw)
        path = u.path
        q = urllib.parse.parse_qs(u.query)
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""

        # IIS short name (raw path contains *~1*)
        if "~1" in raw:
            self.server_hdr = "Microsoft-IIS/10.0"
            if VULN:
                code = 404 if raw.startswith("/*~1*") else 400
            else:
                code = 404
            return self.out(code, "iis")

        # CRLF injection
        dec = urllib.parse.unquote(urllib.parse.unquote(raw))
        dec = dec.replace("\u560a\u560d", "\r\n").replace("\u560d\u560a", "\r\n")
        if "\n" in dec:
            if VULN:
                # unsafe on purpose: header value is not sanitised
                loc = dec.encode("latin-1", "ignore").decode("latin-1")
                return self.out(302, b"", headers={"Location": loc})
            return self.out(302, b"", headers={"Location": "/" + urllib.parse.quote(dec.strip("/"))})

        if self.command == "POST":
            return self.post(path, body)

        if path == "/":
            return self.home(q)
        if path == "/admin":
            return self.out(403, "forbidden")
        if path == "/login":
            if VULN:
                return self.out(200, '<form method=post><input name=u><input type="password" name=p></form>')
            return self.out(301, b"", headers={"Location": "https://example.com/login"})
        if path == "/dashboard":
            if VULN and "middleware" in (self.headers.get("X-Middleware-Subrequest") or ""):
                return self.out(200, '<h1>Dashboard</h1><script src="/_next/static/chunks/main.js"></script>')
            return self.out(307, b"", headers={"Location": "/login", "x-middleware-rewrite": "/login"})
        if path == "/item":
            v = q.get("id", [""])[0]
            if VULN and ("'" in v or '"' in v):
                return self.out(500, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''' at line 1")
            return self.out(200, "<p>Item %s</p>" % html.escape(v))
        if path == "/search":
            v = q.get("q", [""])[0]
            return self.out(200, "<p>Results for %s</p>" % (v if VULN else html.escape(v)))
        if path == "/redirect":
            v = q.get("url", ["/"])[0]
            if VULN:
                return self.out(302, b"", headers={"Location": v})
            # FP trap: the URL is printed in the body, but no redirect happens
            return self.out(400, "<p>Invalid redirect target: %s</p>" % html.escape(v))
        if path == "/fetch":
            v = q.get("url", [""])[0]
            if VULN and v.startswith("http"):
                threading.Thread(target=self.fetch, args=(v,), daemon=True).start()
                return self.out(200, "fetched")
            return self.out(200, "URL not allowed: %s" % html.escape(v))
        if path in ("/s3bucket", "/s3bucket/"):
            if VULN:
                return self.out(200, '<?xml version="1.0"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>b</Name><Contents><Key>backup/db.sql</Key><Size>1</Size></Contents></ListBucketResult>', "application/xml")
            return self.out(403, '<?xml version="1.0"?><Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>', "application/xml")
        if path == "/wp-admin/setup-config.php":
            if VULN:
                return self.out(200, '<form method="post" action="setup-config.php?step=2"><input name="dbname"><input name="uname"><input name="pwd"><input name="dbhost"><input name="prefix" value="wp_"></form>')
            return self.out(200, "<p>The file wp-config.php already exists. If you need to reset any of the configuration items in this file, please delete it first.</p>")

        if VULN:
            files = {
                "/.git/config": ("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = https://github.com/acme/app.git\n", "text/plain"),
                "/.env": ("APP_NAME=acme\nAPP_KEY=base64:abc\nDB_PASSWORD=hunter2\n", "text/plain"),
                "/package.json": ('{"name":"acme","dependencies":{"lodash":"4.17.15"}}', "application/json"),
                "/storage/logs/laravel.log": ("[2026-12-01 10:22:13] production.ERROR: SQLSTATE connection refused\n", "text/plain"),
                "/v3/api-docs": ('{"openapi":"3.0.1","info":{"title":"Acme API","version":"v1"},"paths":{"/api/users":{}}}', "application/json"),
                "/backup.zip": (b"PK\x03\x04\x14\x00\x00\x00\x08\x00fakezipdata", "application/zip"),
                "/db.sql": ("-- MySQL dump 10.13  Distrib 8.0.32\nCREATE TABLE users (id int);\n", "application/octet-stream"),
            }
            if path in files:
                b, ct = files[path]
                return self.out(200, b, ct)
        else:
            if path == "/v3/api-docs":
                return self.out(401, '{"error":"unauthorized","hint":"see /docs for the openapi spec"}', "application/json")
        return self.not_found()

    def home(self, q):
        xfh = self.headers.get("X-Forwarded-Host")
        host = xfh if (VULN and xfh) else "www.acme.test"
        origin = self.headers.get("Origin")
        hdrs = {}
        if VULN:
            hdrs["Set-Cookie"] = "sessionid=abc123; Path=/"
            if origin:
                hdrs["Access-Control-Allow-Origin"] = origin
                hdrs["Access-Control-Allow-Credentials"] = "true"
            if self.headers.get("X-Original-URL") == "/admin":
                return self.out(200, "<h1>Admin panel</h1><p>users: 42</p>", headers=hdrs)
            page = ('<html><head><link rel="canonical" href="https://%s/">'
                    '<script src="https://cdn.jsdelivr.net/npm/lib@1.0.0/lib.min.js"></script></head>'
                    '<body><h1>Acme</h1><script>var cfg={aws:"AKIAQ3EGRZ7KX2LMWPTB"};</script></body></html>') % host
        else:
            hdrs["Set-Cookie"] = "sessionid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"
            hdrs["Access-Control-Allow-Origin"] = "https://app.acme.test"
            hdrs["Access-Control-Allow-Credentials"] = "true"
            page = ('<html><head><link rel="canonical" href="https://%s/">'
                    '<script src="https://cdn.jsdelivr.net/npm/lib@1.0.0/lib.min.js" integrity="sha384-abc" crossorigin="anonymous"></script></head>'
                    '<body><h1>Acme docs</h1><p>Example key from the AWS docs: AKIAIOSFODNN7EXAMPLE</p>'
                    '<p>Set STRIPE_KEY=sk_live_... in your config.</p></body></html>') % host
        return self.out(200, page, headers=hdrs)

    def post(self, path, body):
        if path in ("/graphql", "/api/graphql"):
            if VULN:
                return self.out(200, '{"data":{"__schema":{"queryType":{"name":"Query"}}}}', "application/json")
            # FP trap: error echoes the query
            return self.out(200, json.dumps({"errors": [{"message": "GraphQL introspection is not allowed", "query": body.decode("utf-8", "ignore")}]}), "application/json")
        if path == "/":
            try:
                json.loads(body or b"{}")
            except ValueError:
                if VULN:
                    return self.out(500, 'Traceback (most recent call last):\n  File "/srv/app/main.py", line 12, in handler\njson.decoder.JSONDecodeError: Expecting value', "text/plain")
                return self.out(400, '{"error":"invalid JSON"}', "application/json")
            return self.out(200, "{}", "application/json")
        return self.not_found()

    @staticmethod
    def fetch(url):
        try:
            urllib.request.urlopen(url, timeout=8).read(100)
        except Exception:
            pass


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
