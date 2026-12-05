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
