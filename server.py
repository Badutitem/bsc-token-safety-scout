#!/usr/bin/env python3
"""HTTP endpoint for the BSC Token-Safety Scout.

  GET  /health          -> {"status": "ok"}
  POST /scan            -> JSON report for {"address": "0x..."}
  GET  /scan?address=0x...  (convenience, same report)
  (optional "chain": 1 | 8453 | 42161 | 56 | eth | base | arbitrum | bsc;
   when absent the chain is auto-detected server-side. A Concordium
   contract <index,subindex> takes the CCD leg instead.)
  GET  /verify.html      -> the one-page verifier (static file, repo root)
  GET  /watchdog.html    -> the Registry Watchdog board (static file)
  GET  /seere-audit-check[.html] -> same board as /watchdog.html
  GET  /watchdog/api/status -> counts + scanned_at for both networks
  GET  /watchdog/api/agent?network=<testnet|mainnet>&token_id=<n>
  POST /mcp                    -> MCP JSON-RPC 2.0 (initialize,
                                tools/list, tools/call, ping);
                                one tool: check_agent_verdict
  GET  /seere-logo.jpg   -> product logo (static file, repo root)
  GET  /seere-banner.jpg -> product banner (static file, repo root)

Standard library only (http.server). Port from env PORT (default 8787),
binds 0.0.0.0.
"""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import scout
import watchdog_api
import mcp_api


class Handler(BaseHTTPRequestHandler):
    server_version = "TokenSafetyScout/1.0"

    def _send_json(self, code, obj):
        body = json.dumps(obj, indent=2).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, filename, content_type):
        # Static files live next to this file (the repo root). No logic,
        # no secrets; a missing file is the existing bare JSON 404.
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), filename)
        try:
            with open(path, "rb") as f:
                body = f.read()
        except OSError:
            self._send_json(404, {"error": "not found"})
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Length", "0")
        self.end_headers()

    @staticmethod
    def _clean_path(raw):
        # Serverless hosts (e.g. Vercel) may deliver the request with the
        # function path still attached ("/api/index.py/health"); strip any
        # such prefix so routing matches the public URL.
        path = urlparse(raw).path
        for prefix in ("/api/index.py", "/api"):
            if path == prefix:
                return "/"
            if path.startswith(prefix + "/"):
                return path[len(prefix):]
        return path

    def do_GET(self):
        parsed = urlparse(self.path)
        route = self._clean_path(self.path)
        if route in ("/", "/health"):
            self._send_json(200, {"status": "ok",
                                  "service": "bsc-token-safety-scout"})
            return
        if route == "/verify.html":
            self._send_file("verify.html", "text/html; charset=utf-8")
            return
        if route == "/watchdog.html":
            self._send_file("watchdog.html", "text/html; charset=utf-8")
            return
        if route in ("/seere-audit-check", "/seere-audit-check.html"):
            self._send_file("watchdog.html", "text/html; charset=utf-8")
            return
        if route == "/seere-slides.html":
            self._send_file("seere-slides.html", "text/html; charset=utf-8")
            return
        if route == "/cis8-sign.html":
            self._send_file("cis8-sign.html", "text/html; charset=utf-8")
            return
        if route == "/watchdog/api/status":
            try:
                self._send_json(200, watchdog_api.status())
            except OSError as exc:
                self._send_json(502, {
                    "error": f"watchdog snapshots unavailable: {exc}"})
            return
        if route == "/watchdog/api/agent":
            network = (parse_qs(parsed.query).get("network") or [None])[0]
            token_id = (parse_qs(parsed.query).get("token_id") or [None])[0]
            if network not in ("testnet", "mainnet"):
                self._send_json(400, {
                    "error": "network must be testnet or mainnet"})
                return
            if token_id is None:
                self._send_json(400, {"error": "missing 'token_id'"})
                return
            try:
                rec = watchdog_api.lookup_agent(network, token_id)
            except OSError as exc:
                self._send_json(502, {
                    "error": f"watchdog snapshots unavailable: {exc}"})
                return
            if rec is None:
                self._send_json(404, {
                    "error": f"no agent with token_id {token_id} on "
                             f"{network} in the latest scan",
                    "network": network, "token_id": token_id})
                return
            self._send_json(200, rec)
            return
        if route == "/watchdog/api/verdict":
            network = (parse_qs(parsed.query).get("network") or [None])[0]
            token_id = (parse_qs(parsed.query).get("token_id") or [None])[0]
            badge = (parse_qs(parsed.query).get("badge") or [None])[0]
            if network not in ("testnet", "mainnet"):
                self._send_json(400, {
                    "error": "network must be testnet or mainnet"})
                return
            try:
                code, obj = watchdog_api.verdict_response(
                    network, token_id, badge)
            except OSError as exc:
                self._send_json(502, {
                    "error": f"watchdog snapshots unavailable: {exc}"})
                return
            self._send_json(code, obj)
            return
        if route.startswith("/watchdog/") and route.endswith(".json"):
            path = watchdog_api.watchdog_file(route[len("/watchdog/"):])
            if path is None:
                self._send_json(404, {"error": "not found"})
                return
            try:
                with open(path, "rb") as f:
                    body = f.read()
            except OSError:
                self._send_json(404, {"error": "not found"})
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)
            return
        if route == "/seere-logo.jpg":
            self._send_file("seere-logo.jpg", "image/jpeg")
            return
        if route == "/seere-banner.jpg":
            self._send_file("seere-banner.jpg", "image/jpeg")
            return
        if route == "/mcp":
            self._send_json(405, {"error": "POST only"})
            return
        if route == "/scan":
            address = (parse_qs(parsed.query).get("address") or [None])[0]
            chain = (parse_qs(parsed.query).get("chain") or [None])[0]
            self._scan(address, chain)
            return
        self._send_json(404, {"error": "not found",
                              "routes": ["GET /health",
                                         "POST /scan {address}",
                                         "GET /scan?address=0x...",
                                         "GET /verify.html",
                                         "GET /watchdog.html",
                                         "GET /seere-audit-check",
                                         "GET /seere-slides.html",
                                         "GET /cis8-sign.html",
                                         "GET /watchdog/api/status",
                                         "GET /watchdog/api/agent?network=<testnet|mainnet>&token_id=<n>",
                                         "GET /watchdog/api/verdict?network=<testnet|mainnet>&token_id=<n>|badge=<base58>",
                                         "POST /mcp (JSON-RPC 2.0: initialize, tools/list, tools/call, ping)",
                                         "GET /seere-logo.jpg",
                                         "GET /seere-banner.jpg"]})

    def do_POST(self):
        route = self._clean_path(self.path)
        if route == "/mcp":
            # MCP JSON-RPC 2.0 over Streamable HTTP. The handler in
            # mcp_api.py owns the protocol; this only moves bytes.
            try:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length)
            except Exception:
                self._send_json(400, {
                    "error": "body must be a JSON-RPC 2.0 request object"})
                return
            code, body = mcp_api.handle_request(raw)
            if body is None:  # notification: accepted, no reply
                self.send_response(code)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)
            return
        if route != "/scan":
            self._send_json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            payload = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            self._send_json(400, {"error": "body must be JSON "
                                           "{\"address\": \"0x...\"}"})
            return
        self._scan(payload.get("address"), payload.get("chain"))

    def _scan(self, address, chain=None):
        if not address:
            self._send_json(400, {"error": "missing 'address'"})
            return
        try:
            report = scout.scan(address, chain=chain)
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        except Exception as exc:  # never leak a stack trace to clients
            self._send_json(502, {"error": f"scan failed: {exc}"})
            return
        self._send_json(200, report)

    def log_message(self, fmt, *args):  # keep stdout clean
        pass


def main():
    port = int(os.environ.get("PORT", "8787"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"bsc-token-safety-scout listening on 0.0.0.0:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
