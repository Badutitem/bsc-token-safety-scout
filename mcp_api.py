#!/usr/bin/env python3
"""mcp_api.py — MCP (JSON-RPC 2.0) front end for seere's verdict.

Shared by api/index.py (Vercel) and server.py (local dev) so the two
stay in parity, the same way watchdog_api.py is shared.

Transport: Streamable HTTP — one POST /mcp carrying one JSON-RPC 2.0
request, one JSON-RPC 2.0 response back (notifications get HTTP 202
with an empty body). No SSE, no sessions, no auth: the verdict is
public data, exactly the same answer as GET /watchdog/api/verdict.

One tool only:

  check_agent_verdict {network, token_id?, badge?}
      -> the verdict mapping from watchdog_api.verdict_response
         (verdict, reason, network, token_id, badge, owner_account,
         agent_wallet, status, watchdog_verdict, hash_match,
         checked_at, scanned_at, group, board_url, agent_url),
         returned both as structuredContent and as a text content
         block. A 400/404 from the verdict layer (bad network, no
         token_id/badge, unknown token) is a TOOL error
         (isError: true), not a JSON-RPC error — the call itself
         succeeded, the lookup did not.

The verdict comes ONLY from the latest scan snapshot on disk, via
watchdog_api.verdict_response — this module never fetches a live
agent card and never re-implements the verdict logic.
"""

import json

import watchdog_api

_SERVER_NAME = "seere"
_SERVER_VERSION = "1.0.0"
# Protocol version we speak; echo the client's when it asks for a
# version we know, else fall back to this one.
_PROTOCOL_VERSIONS = ("2025-03-26", "2024-11-05")

_TOOL_NAME = "check_agent_verdict"

_TOOL = {
    "name": _TOOL_NAME,
    "description": (
        "Check whether a Concordium agent (CIS-8004 Agent Registry "
        "token) can be trusted before dealing with it. Returns "
        "TRUSTED, CAUTION, or REFUSED with the reason and the "
        "evidence, from seere's latest registry scan. Give token_id, "
        "badge, or both (they must agree). No live fetch: the answer "
        "comes from the latest scan snapshot."
    ),
    "inputSchema": {
        "type": "object",
        "properties": {
            "network": {
                "type": "string",
                "enum": ["testnet", "mainnet"],
                "description": "Concordium network the token is registered on.",
            },
            "token_id": {
                "type": "integer",
                "description": "CIS-8004 token id of the agent.",
            },
            "badge": {
                "type": "string",
                "description": "Base58Check badge (token address) of the agent.",
            },
        },
        "required": ["network"],
        "anyOf": [
            {"required": ["token_id"]},
            {"required": ["badge"]},
        ],
    },
}


def _result(req_id, result):
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id,
            "error": {"code": code, "message": message}}


def _handle_initialize(req):
    params = req.get("params") or {}
    asked = params.get("protocolVersion")
    version = asked if asked in _PROTOCOL_VERSIONS else _PROTOCOL_VERSIONS[0]
    return _result(req.get("id"), {
        "protocolVersion": version,
        "capabilities": {"tools": {}},
        "serverInfo": {"name": _SERVER_NAME, "version": _SERVER_VERSION},
    })


def _handle_tools_list(req):
    return _result(req.get("id"), {"tools": [_TOOL]})


def _handle_tools_call(req):
    params = req.get("params") or {}
    if not isinstance(params, dict):
        return _error(req.get("id"), -32602, "params must be an object")
    if params.get("name") != _TOOL_NAME:
        return _result(req.get("id"), {
            "content": [{"type": "text",
                         "text": json.dumps(
                             {"error": f"unknown tool: {params.get('name')!r}"})}],
            "isError": True,
        })
    args = params.get("arguments") or {}
    if not isinstance(args, dict):
        return _error(req.get("id"), -32602, "arguments must be an object")
    network = args.get("network")
    token_id = args.get("token_id")
    badge = args.get("badge")
    try:
        code, obj = watchdog_api.verdict_response(network, token_id, badge)
    except OSError as exc:
        return _result(req.get("id"), {
            "content": [{"type": "text",
                         "text": json.dumps(
                             {"error": f"watchdog snapshots unavailable: {exc}"})}],
            "isError": True,
        })
    if code != 200:
        return _result(req.get("id"), {
            "content": [{"type": "text", "text": json.dumps(obj)}],
            "isError": True,
        })
    return _result(req.get("id"), {
        "content": [{"type": "text", "text": json.dumps(obj)}],
        "structuredContent": obj,
    })


_METHODS = {
    "initialize": _handle_initialize,
    "tools/list": _handle_tools_list,
    "tools/call": _handle_tools_call,
    "ping": lambda req: _result(req.get("id"), {}),
}


def handle_request(raw_body):
    """Handle one POST /mcp body. Returns (http_code, body_bytes|None).

    http_code 202 with body None = a notification (no id): accepted,
    nothing to send back. http_code 400 = unparseable JSON or a batch
    (batches are not supported); the body is still a JSON-RPC error
    object. Everything else is 200 with a JSON-RPC response object.
    """
    try:
        req = json.loads(raw_body or b"{}")
    except (ValueError, UnicodeDecodeError):
        return 400, json.dumps(
            _error(None, -32700, "Parse error")).encode()
    if isinstance(req, list):
        return 400, json.dumps(
            _error(None, -32600, "batch requests are not supported")).encode()
    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" \
            or not isinstance(req.get("method"), str):
        return 400, json.dumps(
            _error(req.get("id") if isinstance(req, dict) else None,
                   -32600, "Invalid Request")).encode()
    if "id" not in req:
        # Notification (e.g. notifications/initialized): accept, no reply.
        return 202, None
    handler = _METHODS.get(req["method"])
    if handler is None:
        return 200, json.dumps(
            _error(req.get("id"), -32601,
                   f"Method not found: {req['method']}")).encode()
    return 200, json.dumps(handler(req)).encode()
