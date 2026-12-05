#!/usr/bin/env python3
"""watchdog_api.py — shared Registry Watchdog data layer for seere.

Used by both api/index.py (Vercel) and server.py (local dev) so the two
stay in parity. Read-only: it only reads the snapshot JSON files under
watchdog/ next to this file, written by early-prep/watchdog/build_watchdog.py.

  status()                  -> counts + scanned_at for both networks
  lookup_agent(network, token_id) -> one agent's record, or None

Verdict language is conservative on purpose (same as scan_registry.py):
copycat only when the same card hash appears under >= 2 different owners;
hash_mismatch = "card changed / hash not updated", NOT fraud; unreachable =
"unreachable at <checked_at>". Nothing here is invented: a lookup answers
from the snapshot record, or 404s honestly.
"""

import json
import os

_HERE = os.path.dirname(os.path.abspath(__file__))
_WATCHDOG_DIR = os.path.join(_HERE, "watchdog")

_NETWORKS = ("testnet", "mainnet")

_cache = {}  # filename -> parsed JSON (snapshots only change on redeploy)


def _load(name):
    if name not in _cache:
        with open(os.path.join(_WATCHDOG_DIR, name), encoding="utf-8") as f:
            _cache[name] = json.load(f)
    return _cache[name]


def _summary(network):
    data = _load(f"latest-{network}.json")
    counts = data.get("counts", {})
    return {
        "network": network,
        "scanned_at": data.get("scanned_at"),
        "finished_at": data.get("finished_at"),
        "total_agents": data.get("total_agents"),
        "counts": {
            "ok": counts.get("ok", 0),
            "unreachable": counts.get("unreachable", 0),
            "hash_mismatch": counts.get("hash_mismatch", 0),
            "copycat": counts.get("copycat", 0),
            "near_duplicate": counts.get("near_duplicate", 0),
            "linked": counts.get("linked", 0),
            "unchecked": counts.get("unchecked", 0),
        },
        "counts_by_status": data.get("counts_by_status", {}),
        "flagged_count": data.get("flagged_count"),
        "copycat_groups": data.get("copycat_groups", 0),
        "near_duplicate_groups": data.get("near_duplicate_groups", 0),
        "near_duplicate_group_detail": data.get("near_duplicate_group_detail", []),
        "linked_groups": data.get("linked_groups", 0),
        "linked_group_detail": data.get("linked_group_detail", []),
    }


def status():
    """Counts + scanned_at for both networks, from the latest snapshots."""
    return {net: _summary(net) for net in _NETWORKS}


def lookup_agent(network, token_id):
    """One agent's check record from the latest full snapshot, or None.

    network must be 'testnet' or 'mainnet'; token_id an int. Returns the
    record dict plus the snapshot's scanned_at, or None when the token is
    not in the snapshot (or the network is unknown).
    """
    if network not in _NETWORKS:
        return None
    try:
        token_id = int(token_id)
    except (TypeError, ValueError):
        return None
    data = _load(f"lookup-{network}.json")
    for rec in data.get("results", []):
        if rec.get("token_id") == token_id:
            out = dict(rec)
            out["scanned_at"] = data.get("scanned_at")
            return out
    return None


def watchdog_file(name):
    """Absolute path of a servable file under watchdog/, or None.

    Only the board's own data files are servable: latest/flagged/lookup
    JSON per network. No subdirectories, no traversal.
    """
    allowed = {
        f"{kind}-{net}.json"
        for kind in ("latest", "flagged", "lookup")
        for net in _NETWORKS
    }
    if name not in allowed:
        return None
    path = os.path.join(_WATCHDOG_DIR, name)
    return path if os.path.isfile(path) else None


# ---------------------------------------------------------------------------
# Usable verdict (GET /watchdog/api/verdict).
#
# One machine-readable verdict for an agent another agent is about to pay
# or interact with. The verdict comes ONLY from the latest scan snapshot
# on disk: this endpoint never fetches a live agent card (slow, and it
# triggers approval prompts on the owner's phone). Unknown token = honest
# 404, never a guessed verdict. Unparseable badge = REFUSED, not a 500.
# A revoked agent is REFUSED even when its last scan was clean: the badge
# checker's first step is "status Active", and this endpoint keeps it.
# ---------------------------------------------------------------------------

_BOARD_URL = "https://seere-audit-check.vercel.app/seere-audit-check"
_API_BASE = "https://seere-audit-check.vercel.app/watchdog/api"

# CIS-8004 registry contract per network (resolved live via MCP, WORKSHOP-NOTES).
_REGISTRY_CONTRACTS = {"testnet": (12802, 0), "mainnet": (10082, 0)}

_BADGE_VERSION = 0x02
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

# watchdog verdict -> (API verdict, reason). Conservative on purpose:
# only a clean scan of an Active agent is TRUSTED.
_VERDICT_MAP = {
    "ok": ("TRUSTED", "all checks pass"),
    "copycat": ("REFUSED",
                "copycat: identical card hash registered under a "
                "different owner"),
    "near_duplicate": ("CAUTION",
                       "near-duplicate: same agent name and "
                       "near-identical description under a different "
                       "owner"),
    "linked": ("CAUTION",
               "linked: shared agent wallet, or shared card host and "
               "name, under a different owner"),
    "hash_mismatch": ("CAUTION",
                      "hash mismatch: served card differs from the "
                      "on-chain hash"),
    "unreachable": ("CAUTION",
                    "unreachable: agent card could not be fetched"),
    "unchecked": ("CAUTION",
                  "unchecked: no check result in the latest scan"),
}


def _b58decode(s):
    if not isinstance(s, str) or not s:
        raise ValueError("badge must be a non-empty Base58 string")
    n = 0
    for ch in s:
        try:
            n = n * 58 + _B58_ALPHABET.index(ch)
        except ValueError:
            raise ValueError("badge is not valid Base58")
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def _b58encode(raw):
    n = int.from_bytes(raw, "big")
    out = ""
    while n > 0:
        n, r = divmod(n, 58)
        out = _B58_ALPHABET[r] + out
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * pad + (out or "")


def _read_leb128(buf, pos):
    """Strict unsigned LEB128: at most 10 bytes, value fits in u64."""
    value = 0
    shift = 0
    while True:
        if pos >= len(buf) or shift >= 70:
            raise ValueError("truncated or oversized varint in badge")
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            break
        shift += 7
    if value >= 1 << 64:
        raise ValueError("varint in badge overflows u64")
    return value, pos


def _write_leb128(value):
    if value < 0 or value >= 1 << 64:
        raise ValueError("varint value out of range")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def parse_badge(badge):
    """Parse a Base58Check CIS-2 token address (the badge).

    Layout (verified against token 1700's badge JyP9Wyvf6eH86fGqyhfK4,
    which decodes to contract 12802, subindex 0, token 1700 with a valid
    checksum): [0x02 version][LEB128 contract_index][LEB128 subindex]
    [u64 LE token_id][4-byte checksum = first 4 of double SHA-256].
    Returns (contract_index, contract_subindex, token_id).
    Raises ValueError on anything malformed or non-canonical.
    """
    raw = _b58decode(badge)
    if len(raw) < 5:
        raise ValueError("badge too short")
    payload, checksum = raw[:-4], raw[-4:]
    import hashlib
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != checksum:
        raise ValueError("badge checksum mismatch")
    if payload[0] != _BADGE_VERSION:
        raise ValueError("unsupported badge version")
    index, pos = _read_leb128(payload, 1)
    subindex, pos = _read_leb128(payload, pos)
    if len(payload) - pos != 8:
        raise ValueError("badge token id must be 8 bytes")
    token_id = int.from_bytes(payload[pos:pos + 8], "little")
    if encode_badge(index, subindex, token_id) != badge:
        raise ValueError("non-canonical badge encoding")
    return index, subindex, token_id


def encode_badge(contract_index, contract_subindex, token_id):
    """Inverse of parse_badge: build the badge string for a token."""
    import hashlib
    payload = (bytes([_BADGE_VERSION])
               + _write_leb128(int(contract_index))
               + _write_leb128(int(contract_subindex))
               + int(token_id).to_bytes(8, "little"))
    return _b58encode(payload
                      + hashlib.sha256(hashlib.sha256(payload).digest())
                      .digest()[:4])


def _copycat_group(network, token_id):
    """Copycat group for a token, from the latest snapshot's top-level
    copycat_group_detail (the record itself carries no group)."""
    try:
        data = _load(f"latest-{network}.json")
    except (OSError, ValueError):
        return None
    for g in data.get("copycat_group_detail", []) or []:
        if token_id in (g.get("token_ids") or []):
            return {"kind": "copycat",
                    "metadata_hash_hex": g.get("metadata_hash_hex"),
                    "owners": g.get("owners"),
                    "token_ids": g.get("token_ids"),
                    "member_count": g.get("member_count")}
    return None


def _verdict_record(network, rec, badge):
    wv = rec.get("verdict")
    status = rec.get("status")
    if status != "Active":
        verdict = "REFUSED"
        reason = f"agent status is {status or 'unknown'}, not Active"
    else:
        verdict, reason = _VERDICT_MAP.get(
            wv, ("CAUTION", f"unknown watchdog verdict {wv!r}"))
        if wv == "unreachable":
            err = rec.get("fetch_error")
            reason = (f"unreachable at {rec.get('checked_at')}: agent card "
                      f"could not be fetched" + (f" ({err})" if err else ""))
    group = None
    token_id = rec.get("token_id")
    gkey = {"copycat": "copycat",
            "near_duplicate": "near_duplicate",
            "linked": "linked"}.get(wv)
    if gkey and isinstance(rec.get(gkey), dict):
        g = rec[gkey]
        group = {"kind": gkey,
                 "group_id": g.get("group_id"),
                 "members": g.get("members")}
        if gkey == "near_duplicate" and g.get("max_desc_jaccard") is not None:
            group["max_desc_jaccard"] = g.get("max_desc_jaccard")
    if group is None and wv == "copycat":
        # Copycat groups live at the snapshot top level, not on the
        # record (copycat_group_detail), so look the group up there.
        group = _copycat_group(network, token_id)
    return {
        "verdict": verdict,
        "reason": reason,
        "network": network,
        "token_id": token_id,
        "badge": badge,
        "owner_account": rec.get("owner_account"),
        "agent_wallet": rec.get("agent_wallet"),
        "status": status,
        "watchdog_verdict": wv,
        "hash_match": rec.get("hash_match"),
        "checked_at": rec.get("checked_at"),
        "scanned_at": rec.get("scanned_at"),
        "group": group,
        "board_url": _BOARD_URL,
        "agent_url": (f"{_API_BASE}/agent?network={network}"
                      f"&token_id={token_id}"),
    }


def _refused_blank(network, badge, reason, token_id=None):
    return {
        "verdict": "REFUSED",
        "reason": reason,
        "network": network,
        "token_id": token_id,
        "badge": badge,
        "owner_account": None,
        "agent_wallet": None,
        "status": None,
        "watchdog_verdict": None,
        "hash_match": None,
        "checked_at": None,
        "scanned_at": None,
        "group": None,
        "board_url": _BOARD_URL,
        "agent_url": None,
    }


def verdict_response(network, token_id=None, badge=None):
    """Build the /watchdog/api/verdict answer. Returns (http_code, dict).

    network must be 'testnet' or 'mainnet'; give token_id, badge, or
    both (if both, they must agree). No live fetches: everything comes
    from the latest snapshot via lookup_agent().
    """
    if network not in _NETWORKS:
        return 400, {"error": "network must be testnet or mainnet"}
    if token_id is None and badge is None:
        return 400, {"error": "give 'token_id' or 'badge'"}
    parsed = None
    if badge is not None:
        try:
            parsed = parse_badge(badge)
        except ValueError:
            return 200, _refused_blank(network, badge, "unparseable badge")
        if parsed[:2] != _REGISTRY_CONTRACTS[network]:
            return 200, _refused_blank(
                network, badge,
                "badge is not a Concordium Agent Registry token on "
                f"{network}",
                token_id=parsed[2])
        if token_id is not None:
            try:
                token_id = int(token_id)
            except (TypeError, ValueError):
                return 400, {"error": "token_id must be an integer"}
            if token_id != parsed[2]:
                return 400, {"error": "badge and token_id disagree"}
        else:
            token_id = parsed[2]
    else:
        try:
            token_id = int(token_id)
        except (TypeError, ValueError):
            return 400, {"error": "token_id must be an integer"}
    rec = lookup_agent(network, token_id)
    if rec is None:
        err = {"error": f"no agent with token_id {token_id} on {network} "
                        f"in the latest scan",
               "network": network,
               "token_id": token_id}
        if badge is not None:
            err["badge"] = badge
        return 404, err
    if badge is None:
        idx, sub = _REGISTRY_CONTRACTS[network]
        badge = encode_badge(idx, sub, token_id)
    return 200, _verdict_record(network, rec, badge)
