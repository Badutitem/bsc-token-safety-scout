#!/usr/bin/env python3
"""Vercel serverless entrypoint for the BSC Token-Safety Scout.

Same behaviour as server.py, exposed as a WSGI app:

  GET  /health               -> {"status": "ok", ...}
  GET  /scan?address=0x...   -> JSON verdict report
  POST /scan {"address": "0x..."} -> JSON verdict report
  (optional "chain": 1 | 8453 | 42161 | 56 | eth | base | arbitrum | bsc;
   when absent the chain is auto-detected server-side. A Concordium
   contract <index,subindex> takes the CCD leg instead.)
  GET  /verify.html          -> the one-page verifier (static file served
                                from the repo root; Vercel does not serve
                                static files for this project, so the
                                function serves it)
  GET  /seere-audit-check[.html] -> same board as /watchdog.html
  GET  /                     -> service info + routes

Standard library only. The scan logic lives in ../scout.py.
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import scout  # noqa: E402
import watchdog_api  # noqa: E402
import mcp_api  # noqa: E402

_STATUS = {
    200: "200 OK",
    400: "400 Bad Request",
    404: "404 Not Found",
    405: "405 Method Not Allowed",
    502: "502 Bad Gateway",
}


def _respond(start_response, code, obj):
    body = json.dumps(obj, indent=2).encode()
    start_response(_STATUS[code], [
        ("Content-Type", "application/json"),
        ("Content-Length", str(len(body))),
        ("Access-Control-Allow-Origin", "*"),
    ])
    return [body]


def _respond_html(start_response, code, body_bytes):
    start_response(_STATUS[code], [
        ("Content-Type", "text/html; charset=utf-8"),
        ("Content-Length", str(len(body_bytes))),
        ("Cache-Control", "public, max-age=60"),
    ])
    return [body_bytes]


def _serve_verify(start_response):
    # The verify page is a static file at the repo root. This project
    # serves no static files on Vercel (every path reaches this function),
    # so the function hands the file out itself. No logic, no secrets.
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "verify.html")
    try:
        with open(path, "rb") as f:
            return _respond_html(start_response, 200, f.read())
    except OSError:
        return _respond(start_response, 404, {"error": "not found"})


def _serve_watchdog_page(start_response):
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "watchdog.html")
    try:
        with open(path, "rb") as f:
            return _respond_html(start_response, 200, f.read())
    except OSError:
        return _respond(start_response, 404, {"error": "not found"})


def _serve_slides(start_response):
    # The slides are a static file at the repo root (Encode wants a URL).
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "seere-slides.html")
    try:
        with open(path, "rb") as f:
            return _respond_html(start_response, 200, f.read())
    except OSError:
        return _respond(start_response, 404, {"error": "not found"})


def _serve_cis8_sign(start_response):
    # CIS-8 signing page: static file next to the slides. The page is
    # fully client-side (connect wallet + personal_sign); it sends
    # nothing anywhere. Only used during the CIS-8 binding session.
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "cis8-sign.html")
    try:
        with open(path, "rb") as f:
            return _respond_html(start_response, 200, f.read())
    except OSError:
        return _respond(start_response, 404, {"error": "not found"})


def _serve_watchdog_file(start_response, name):
    # Board data files (latest/flagged/lookup JSON per network). The
    # allowlist lives in watchdog_api: no traversal, no other files.
    path = watchdog_api.watchdog_file(name)
    if path is None:
        return _respond(start_response, 404, {"error": "not found"})
    try:
        with open(path, "rb") as f:
            body = f.read()
    except OSError:
        return _respond(start_response, 404, {"error": "not found"})
    start_response(_STATUS[200], [
        ("Content-Type", "application/json"),
        ("Content-Length", str(len(body))),
        ("Access-Control-Allow-Origin", "*"),
        ("Cache-Control", "public, max-age=60"),
    ])
    return [body]


def _watchdog_status(start_response):
    try:
        return _respond(start_response, 200, watchdog_api.status())
    except OSError as exc:
        return _respond(start_response, 502, {
            "error": f"watchdog snapshots unavailable: {exc}"})


def _watchdog_agent(start_response, qs):
    network = (qs.get("network") or [None])[0]
    token_id = (qs.get("token_id") or [None])[0]
    if network not in ("testnet", "mainnet"):
        return _respond(start_response, 400, {
            "error": "network must be testnet or mainnet"})
    if token_id is None:
        return _respond(start_response, 400, {"error": "missing 'token_id'"})
    try:
        rec = watchdog_api.lookup_agent(network, token_id)
    except OSError as exc:
        return _respond(start_response, 502, {
            "error": f"watchdog snapshots unavailable: {exc}"})
    if rec is None:
        return _respond(start_response, 404, {
            "error": f"no agent with token_id {token_id} on {network} "
                     f"in the latest scan",
            "network": network,
            "token_id": token_id})
    return _respond(start_response, 200, rec)


def _watchdog_verdict(start_response, qs):
    network = (qs.get("network") or [None])[0]
    token_id = (qs.get("token_id") or [None])[0]
    badge = (qs.get("badge") or [None])[0]
    if network not in ("testnet", "mainnet"):
        return _respond(start_response, 400, {
            "error": "network must be testnet or mainnet"})
    try:
        code, obj = watchdog_api.verdict_response(network, token_id, badge)
    except OSError as exc:
        return _respond(start_response, 502, {
            "error": f"watchdog snapshots unavailable: {exc}"})
    return _respond(start_response, code, obj)


def _mcp(start_response, environ):
    # MCP JSON-RPC 2.0 over Streamable HTTP (POST /mcp). The handler in
    # mcp_api.py owns the protocol; this only moves bytes.
    try:
        length = int(environ.get("CONTENT_LENGTH") or 0)
        raw = environ["wsgi.input"].read(length)
    except Exception:
        return _respond(start_response, 400, {
            "error": "body must be a JSON-RPC 2.0 request object"})
    code, body = mcp_api.handle_request(raw)
    if body is None:  # notification: accepted, no reply
        start_response(_STATUS[code], [
            ("Content-Length", "0"),
            ("Access-Control-Allow-Origin", "*"),
        ])
        return [b""]
    start_response(_STATUS[code], [
        ("Content-Type", "application/json"),
        ("Content-Length", str(len(body))),
        ("Access-Control-Allow-Origin", "*"),
    ])
    return [body]


def _scan(start_response, address, chain=None):
    if not address:
        return _respond(start_response, 400, {"error": "missing 'address'"})
    try:
        report = scout.scan(address, chain=chain)
    except ValueError as exc:
        return _respond(start_response, 400, {"error": str(exc)})
    except Exception as exc:  # never leak a stack trace to clients
        return _respond(start_response, 502, {"error": f"scan failed: {exc}"})
    return _respond(start_response, 200, report)


def _clean_path(path):
    # Serverless rewrites may deliver the function path itself
    # ("/api/index.py/health"); strip it so routing matches the public URL.
    for prefix in ("/api/index.py", "/api"):
        if path == prefix:
            return "/"
        if path.startswith(prefix + "/"):
            return path[len(prefix):]
    return path


def app(environ, start_response):
    method = environ.get("REQUEST_METHOD", "GET").upper()
    path = _clean_path(environ.get("PATH_INFO", "/") or "/")

    if path == "/verify.html":
        if method != "GET":
            return _respond(start_response, 405, {"error": "GET only"})
        return _serve_verify(start_response)

    if path == "/watchdog.html":
        if method != "GET":
            return _respond(start_response, 405, {"error": "GET only"})
        return _serve_watchdog_page(start_response)

    if path in ("/seere-audit-check", "/seere-audit-check.html"):
        if method != "GET":
            return _respond(start_response, 405, {"error": "GET only"})
        return _serve_watchdog_page(start_response)

    if path == "/seere-slides.html":
        if method != "GET":
            return _respond(start_response, 405, {"error": "GET only"})
        return _serve_slides(start_response)

    if path == "/cis8-sign.html":
        if method != "GET":
            return _respond(start_response, 405, {"error": "GET only"})
        return _serve_cis8_sign(start_response)

    if path == "/watchdog/api/status":
        if method != "GET":
            return _respond(start_response, 405, {"error": "GET only"})
        return _watchdog_status(start_response)

    if path == "/watchdog/api/agent":
        if method != "GET":
            return _respond(start_response, 405, {"error": "GET only"})
        from urllib.parse import parse_qs
        return _watchdog_agent(
            start_response, parse_qs(environ.get("QUERY_STRING", "")))

    if path == "/watchdog/api/verdict":
        if method != "GET":
            return _respond(start_response, 405, {"error": "GET only"})
        from urllib.parse import parse_qs
        return _watchdog_verdict(
            start_response, parse_qs(environ.get("QUERY_STRING", "")))

    if path.startswith("/watchdog/") and path.endswith(".json"):
        if method != "GET":
            return _respond(start_response, 405, {"error": "GET only"})
        return _serve_watchdog_file(start_response, path[len("/watchdog/"):])

    if path == "/mcp":
        if method == "POST":
            return _mcp(start_response, environ)
        if method == "OPTIONS":
            start_response("204 No Content", [
                ("Access-Control-Allow-Origin", "*"),
                ("Access-Control-Allow-Methods", "POST, OPTIONS"),
                ("Access-Control-Allow-Headers", "Content-Type"),
                ("Content-Length", "0"),
            ])
            return [b""]
        return _respond(start_response, 405, {"error": "POST only"})

    if path in ("/", "/health"):
        if method != "GET":
            return _respond(start_response, 405, {"error": "GET only"})
        return _respond(start_response, 200, {
            "status": "ok",
            "service": "bsc-token-safety-scout",
            "routes": ["GET /health",
                       "POST /scan {\"address\": \"0x...\"}",
                       "GET /scan?address=0x...",
                       "POST /mcp (JSON-RPC 2.0: initialize, tools/list, tools/call, ping)",
                       "GET /verify.html",
                       "GET /watchdog.html",
                       "GET /seere-audit-check",
                       "GET /seere-slides.html",
                       "GET /cis8-sign.html",
                       "GET /watchdog/api/status",
                       "GET /watchdog/api/agent?network=<testnet|mainnet>&token_id=<n>",
                       "GET /watchdog/api/verdict?network=<testnet|mainnet>&token_id=<n>|badge=<base58>"],
        })

    if path == "/scan":
        if method == "GET":
            from urllib.parse import parse_qs
            qs = parse_qs(environ.get("QUERY_STRING", ""))
            address = (qs.get("address") or [None])[0]
            chain = (qs.get("chain") or [None])[0]
            return _scan(start_response, address, chain)
        if method == "POST":
            try:
                length = int(environ.get("CONTENT_LENGTH") or 0)
                payload = json.loads(
                    environ["wsgi.input"].read(length) or b"{}")
            except Exception:
                return _respond(start_response, 400, {
                    "error": "body must be JSON {\"address\": \"0x...\"}"})
            return _scan(start_response, payload.get("address"),
                         payload.get("chain"))
        return _respond(start_response, 405, {"error": "GET or POST only"})

    return _respond(start_response, 404, {"error": "not found"})
