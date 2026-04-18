#!/usr/bin/env python3
"""
Dhurandhar Local CORS Proxy
============================
Runs on http://localhost:8182
Forwards browser fetch requests to any API, bypassing browser CORS.

Usage:
    python3 proxy.py

Then in the browser tool, enable "Use Local Proxy" toggle.
"""

import json
import urllib.request
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer

PROXY_PORT = 8182
TOOL_ORIGIN = "http://localhost:8181"


class ProxyHandler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        # Cleaner log format
        print(f"[Proxy] {self.address_string()} → {args[0] if args else ''}")

    def send_cors_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "*")

    def do_OPTIONS(self):
        """Handle preflight requests"""
        self.send_response(200)
        self.send_cors_headers()
        self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(b"Dhurandhar CORS Proxy is running OK")
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        if self.path != "/proxy":
            self.send_response(404)
            self.end_headers()
            return

        # Read request body
        content_length = int(self.headers.get("Content-Length", 0))
        raw_body = self.rfile.read(content_length)

        try:
            payload = json.loads(raw_body)
        except Exception:
            self.send_response(400)
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(b'{"error":"Invalid JSON in proxy request"}')
            return

        target_url = payload.get("url", "")
        method     = payload.get("method", "GET").upper()
        headers    = payload.get("headers", {})
        body       = payload.get("body", None)

        if not target_url.startswith("http"):
            self.send_response(400)
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(b'{"error":"Invalid target URL"}')
            return

        print(f"[Proxy] → {method} {target_url}")

        # Build the upstream request
        body_bytes = body.encode("utf-8") if isinstance(body, str) else (
                     json.dumps(body).encode("utf-8") if isinstance(body, dict) else None)

        req = urllib.request.Request(target_url, data=body_bytes, method=method)
        for k, v in headers.items():
            req.add_header(k, v)

        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                status   = resp.status
                resp_body = resp.read()
                content_type = resp.headers.get("Content-Type", "application/json")

            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(resp_body)))
            self.send_cors_headers()
            self.end_headers()
            self.wfile.write(resp_body)

        except urllib.error.HTTPError as e:
            err_body = e.read()
            self.send_response(e.code)
            self.send_cors_headers()
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(err_body)

        except Exception as ex:
            self.send_response(502)
            self.send_cors_headers()
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            msg = json.dumps({"error": str(ex)}).encode()
            self.wfile.write(msg)


if __name__ == "__main__":
    server = HTTPServer(("", PROXY_PORT), ProxyHandler)
    print(f"✅ Dhurandhar CORS Proxy running on http://localhost:{PROXY_PORT}")
    print(f"   POST http://localhost:{PROXY_PORT}/proxy  ← send requests here")
    print(f"   Press Ctrl+C to stop.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[Proxy] Stopped.")
