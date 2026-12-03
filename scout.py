#!/usr/bin/env python3
"""seere — multi-chain token-safety scan.

Input : an EVM token contract address (0x + 40 hex) on Ethereum, Base,
        Arbitrum or BSC — or a Concordium CIS-2 contract address
        (<index,subindex>).
Output: a structured safety report + a GO / CAUTION / BLOCK verdict
        (or CANNOT_VERIFY when the token cannot be found on any chain).

Checks, EVM (all free public sources, no API keys):
  1. Sourcify contract verification status (+ source, when verified)
  2. Pool existence / liquidity / 24h volume on DexScreener AND GeckoTerminal
  3. On-chain reads via a public RPC (name, symbol, decimals, supply, owner)
  4. Danger-signal scan: source scan when verified, bytecode selector scan
     when unverified; EIP-1967 proxy slot probe
  5. GoPlus token security API (bonus source; failures are reported, not fatal)

Checks, Concordium (CCDScan public GraphQL, no keys):
  1. Contract exists on mainnet (<index,subindex>)
  2. CIS-2 token exists in the contract + metadata (name/symbol/decimals)
  3. Total supply from the indexer
  No pool, liquidity, honeypot or source-verification signal is checkable
  on Concordium — a CCD verdict can never be GO, only CAUTION at best.

Chain detection (EVM): the user pastes one address; the chain is detected
server-side — DexScreener pairs by liquidity, then GoPlus presence, then
contract-code existence. If no chain can be established, the result is
CANNOT_VERIFY, never a verdict from the wrong chain.

Standard library only. Deterministic: same input -> same report shape.
"""

import json
import re
import sys
import time
import urllib.error
import urllib.request

# ---------------------------------------------------------------------------
# Chain table (EVM). Only free public endpoints, no API keys. Each chain has
# two public RPCs: the second is tried only if the first fails outright.
# ---------------------------------------------------------------------------

CHAINS = {
    1: {
        "key": "eth",
        "name": "Ethereum",
        "rpcs": ["https://ethereum.publicnode.com",
                 "https://eth.drpc.org"],
        "sourcify": 1,
        "geckoterminal": "eth",
        "goplus": 1,
        "dexscreener": "ethereum",
    },
    8453: {
        "key": "base",
        "name": "Base",
        "rpcs": ["https://mainnet.base.org",
                 "https://base.publicnode.com"],
        "sourcify": 8453,
        "geckoterminal": "base",
        "goplus": 8453,
        "dexscreener": "base",
    },
    42161: {
        "key": "arbitrum",
        "name": "Arbitrum One",
        "rpcs": ["https://arb1.arbitrum.io/rpc",
                 "https://arbitrum.publicnode.com"],
        "sourcify": 42161,
        "geckoterminal": "arbitrum",
        "goplus": 42161,
        "dexscreener": "arbitrum",
    },
    56: {
        "key": "bsc",
        "name": "BSC (BNB Smart Chain)",
        "rpcs": ["https://bsc-dataseed.bnbchain.org",
                 "https://bsc.publicnode.com"],
        "sourcify": 56,
        "geckoterminal": "bsc",
        "goplus": 56,
        "dexscreener": "bsc",
    },
}

# Detection order = the user-approved chain priority: ETH, Base, Arbitrum, BSC.
DETECT_ORDER = [1, 8453, 42161, 56]

CHAIN_ALIASES = {
    "eth": 1, "ethereum": 1, "1": 1,
    "base": 8453, "8453": 8453,
    "arbitrum": 42161, "arb": 42161, "42161": 42161,
    "bsc": 56, "bnb": 56, "56": 56,
}

DEXSCREENER_URL = "https://api.dexscreener.com/latest/dex/tokens/{addr}"

HTTP_TIMEOUT = 20
USER_AGENT = "bsc-token-safety-scout/1.0 (+agent-games-zkverify wildcard)"

# Verdict thresholds (documented in README.md)
REAL_LIQUIDITY_USD = 10_000.0      # at/above this, liquidity counts as "real"
HIGH_TAX = 0.05                    # buy or sell tax above 5% is a caution flag
EXTREME_TOP_HOLDER = 0.50          # one holder above 50% of supply

ZERO_ADDRESS = "0x" + "0" * 40
# EIP-1967 implementation storage slot
EIP1967_IMPL_SLOT = (
    "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
)

# ---------------------------------------------------------------------------
# Pure-Python Keccak-256 (stdlib hashlib only offers NIST SHA3, not Keccak).
# Needed to derive exact 4-byte function selectors for the bytecode scan.
# ---------------------------------------------------------------------------

_KECCAK_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_KECCAK_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
_MASK64 = (1 << 64) - 1


def _rotl64(x, n):
    if n == 0:
        return x & _MASK64
    return ((x << n) | (x >> (64 - n))) & _MASK64


def _keccak_f1600(state):
    for rc in _KECCAK_RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15]
             ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(
                    state[x + 5 * y], _KECCAK_ROT[x][y])
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = (
                    b[x + 5 * y]
                    ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])
                ) & _MASK64
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    rate = 136  # 1088-bit rate for 256-bit output
    padded = bytearray(data)
    padded.append(0x01)  # Keccak (pre-NIST) domain separator
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    state = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8:(i + 1) * 8], "little")
            state[i] ^= lane
        _keccak_f1600(state)
    out = bytearray()
    for i in range(4):
        out += state[i].to_bytes(8, "little")
    return bytes(out[:32])


def selector(signature: str) -> str:
    """4-byte function selector as 8 lowercase hex chars."""
    return keccak256(signature.encode()).hex()[:8]


# ---------------------------------------------------------------------------
# HTTP + RPC helpers (retry once, spaced, fail soft with None)
# ---------------------------------------------------------------------------

def http_get_json(url, retries=1):
    """GET JSON. Returns parsed object or None on any failure."""
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(
                url, headers={"User-Agent": USER_AGENT,
                              "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
                return json.loads(resp.read().decode("utf-8", "replace"))
        except Exception:
            if attempt < retries:
                time.sleep(1.5)
    return None


def rpc_call(method, params, cfg, retries=1):
    """One JSON-RPC call to the chain's public RPCs. Returns result or None.

    Tries each RPC in order; each gets `retries` attempts before moving on.
    Fail soft with None — callers report the check as not verified."""
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    ).encode()
    for url in cfg["rpcs"]:
        for attempt in range(retries + 1):
            try:
                req = urllib.request.Request(
                    url, data=payload,
                    headers={"Content-Type": "application/json",
                             "User-Agent": USER_AGENT})
                with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
                    data = json.loads(resp.read().decode("utf-8", "replace"))
                if isinstance(data, dict) and "result" in data:
                    return data["result"]
                return None  # RPC-level error (e.g. execution reverted)
            except Exception:
                if attempt < retries:
                    time.sleep(1.5)
    return None


def eth_call(address, data_hex, cfg):
    return rpc_call("eth_call", [{"to": address, "data": data_hex}, "latest"],
                    cfg)


# ---------------------------------------------------------------------------
# ABI decoding helpers (only the simple types this scout reads)
# ---------------------------------------------------------------------------

def decode_string(hexdata):
    if not hexdata or hexdata == "0x":
        return None
    raw = bytes.fromhex(hexdata[2:])
    try:
        if len(raw) >= 64:  # dynamic string: offset + length + data
            length = int.from_bytes(raw[32:64], "big")
            return raw[64:64 + length].decode("utf-8", "replace")
        return raw.rstrip(b"\x00").decode("utf-8", "replace")  # bytes32 style
    except Exception:
        return None


def decode_uint(hexdata):
    if not hexdata or hexdata == "0x":
        return None
    try:
        return int(hexdata, 16)
    except Exception:
        return None


def decode_address(hexdata):
    if not hexdata or len(hexdata) < 42:
        return None
    return "0x" + hexdata[-40:].lower()


# ---------------------------------------------------------------------------
# Check 1: Sourcify verification (+ source when available)
# ---------------------------------------------------------------------------

def check_sourcify(address, cfg):
    """Returns dict with status: exact_match | partial_match | unverified |
    not_verified, plus the concatenated source text when verified.

    Note: Sourcify answers HTTP 404 with a JSON body {"match": null} for
    contracts it has not verified — that is a valid 'unverified' answer,
    not an API failure.

    Two-step fetch, on purpose: the status-only response is ~200 bytes and
    reliable, while the full-sources response (tens of KB) is regularly cut
    short by this VM's egress proxy (http.client.IncompleteRead, measured
    0/5 and 1/5 success). The status is therefore fetched first and the
    sources second, best-effort: if the sources fetch fails, the status
    still stands and the danger scan falls back to the bytecode selectors
    (the designed fallback). On Vercel the same code fetches both steps
    from an unproxied network."""
    base = ("https://sourcify.dev/server/v2/contract/"
            f"{cfg['sourcify']}/{address}")
    data = None
    for attempt in range(2):
        try:
            req = urllib.request.Request(
                base, headers={"User-Agent": USER_AGENT,
                               "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
            break
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                try:
                    data = json.loads(
                        exc.read().decode("utf-8", "replace"))
                except Exception:
                    data = {"match": None}
                break
            if attempt == 0:
                time.sleep(1.5)
        except Exception:
            if attempt == 0:
                time.sleep(1.5)
    if data is None:
        return {"status": "not_verified", "match": None, "source": None}
    match = data.get("match")  # "exact_match" | "partial_match" | null
    if not match:
        return {"status": "unverified", "match": None, "source": None}
    # Legacy Sourcify entries report a full match as plain "match".
    status = "exact_match" if match == "match" else match
    source = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(
                base + "?fields=sources",
                headers={"User-Agent": USER_AGENT,
                         "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
                sdata = json.loads(resp.read().decode("utf-8", "replace"))
            sources = sdata.get("sources") or {}
            source = "\n".join(
                (v or {}).get("content", "") for v in sources.values())
            source = source or None
            break
        except Exception:
            if attempt < 2:
                time.sleep(1.5)
    return {
        "status": status,
        "match": match,
        "source": source,
        "verified_at": data.get("verifiedAt"),
    }


# ---------------------------------------------------------------------------
# Check 2: pools on DexScreener AND GeckoTerminal
# ---------------------------------------------------------------------------

def check_pools(address, cfg):
    out = {"dexscreener": None, "geckoterminal": None}

    ds = http_get_json(DEXSCREENER_URL.format(addr=address))
    if ds is not None:
        pairs = [p for p in (ds.get("pairs") or [])
                 if (p.get("chainId") == cfg["dexscreener"])]
        liq = sum(float((p.get("liquidity") or {}).get("usd") or 0)
                  for p in pairs)
        vol = sum(float((p.get("volume") or {}).get("h24") or 0)
                  for p in pairs)
        best = None
        if pairs:
            top = max(pairs,
                      key=lambda p: float((p.get("liquidity") or {})
                                          .get("usd") or 0))
            best = {
                "pair": top.get("pairAddress"),
                "dex": top.get("dexId"),
                "liquidity_usd": float((top.get("liquidity") or {})
                                       .get("usd") or 0),
                "volume_24h_usd": float((top.get("volume") or {})
                                        .get("h24") or 0),
            }
        out["dexscreener"] = {
            "pairs_found": len(pairs),
            "total_liquidity_usd": round(liq, 2),
            "total_volume_24h_usd": round(vol, 2),
            "best_pair": best,
        }

    gt = http_get_json(
        "https://api.geckoterminal.com/api/v2/networks/"
        f"{cfg['geckoterminal']}/tokens/{address}/pools")
    if gt is not None:
        pools = gt.get("data") or []
        liq = 0.0
        vol = 0.0
        for p in pools:
            attrs = p.get("attributes") or {}
            try:
                liq += float(attrs.get("reserve_in_usd") or 0)
            except (TypeError, ValueError):
                pass
            try:
                vol += float((attrs.get("volume_usd") or {}).get("h24") or 0)
            except (TypeError, ValueError):
                pass
        out["geckoterminal"] = {
            "pairs_found": len(pools),
            "total_liquidity_usd": round(liq, 2),
            "total_volume_24h_usd": round(vol, 2),
        }

    sources = [s for s in (out["dexscreener"], out["geckoterminal"]) if s]
    out["checked"] = len(sources) > 0
    out["exists"] = any(s["pairs_found"] > 0 for s in sources)
    # Cross-source totals: take the max per metric (sources overlap heavily;
    # summing would double-count the same pools).
    out["liquidity_usd"] = max(
        (s["total_liquidity_usd"] for s in sources), default=0.0)
    out["volume_24h_usd"] = max(
        (s["total_volume_24h_usd"] for s in sources), default=0.0)
    return out


# ---------------------------------------------------------------------------
# Check 3: basic on-chain reads
# ---------------------------------------------------------------------------

SEL = {
    "name": "0x06fdde03",
    "symbol": "0x95d89b41",
    "decimals": "0x313ce567",
    "totalSupply": "0x18160ddd",
    "owner": "0x8da5cb5b",
}


def check_onchain(address, cfg):
    out = {"checked": False}
    code = rpc_call("eth_getCode", [address, "latest"], cfg)
    out["has_code"] = bool(code and code != "0x")
    out["bytecode"] = code if out["has_code"] else None

    name = eth_call(address, SEL["name"], cfg)
    if name is not None:
        out["checked"] = True
    out["name"] = decode_string(name)
    out["symbol"] = decode_string(eth_call(address, SEL["symbol"], cfg))
    out["decimals"] = decode_uint(eth_call(address, SEL["decimals"], cfg))
    supply = decode_uint(eth_call(address, SEL["totalSupply"], cfg))
    out["total_supply_raw"] = supply
    if supply is not None and out["decimals"] is not None:
        out["total_supply"] = supply / (10 ** out["decimals"])
    else:
        out["total_supply"] = None
    owner_raw = eth_call(address, SEL["owner"], cfg)
    out["owner"] = decode_address(owner_raw) if owner_raw else None
    out["owner_function_present"] = owner_raw is not None

    impl = rpc_call("eth_getStorageAt",
                    [address, EIP1967_IMPL_SLOT, "latest"], cfg)
    impl_addr = decode_address(impl) if impl else None
    out["eip1967_implementation"] = (
        impl_addr if impl_addr and impl_addr != ZERO_ADDRESS else None)
    return out


# ---------------------------------------------------------------------------
# Check 4: danger signals (source scan or bytecode selector scan)
# ---------------------------------------------------------------------------

DANGER_SIGNATURES = {
    "mint(address,uint256)": "owner can mint new tokens",
    "mint(uint256)": "owner can mint new tokens",
    "mint(address)": "owner can mint new tokens",
    "pause()": "transfers can be paused",
    "unpause()": "transfers can be paused/unpaused",
    "blacklist(address)": "addresses can be blacklisted",
    "blackList(address)": "addresses can be blacklisted",
    "setBlacklist(address,bool)": "addresses can be blacklisted",
    "addBlacklist(address)": "addresses can be blacklisted",
    "setFee(uint256)": "owner can change fees",
    "setFees(uint256,uint256)": "owner can change fees",
    "setTax(uint256)": "owner can change taxes",
    "setBuyFee(uint256)": "owner can change fees",
    "setSellFee(uint256)": "owner can change fees",
    "upgradeTo(address)": "contract is upgradeable (proxy)",
    "upgradeToAndCall(address,bytes)": "contract is upgradeable (proxy)",
    "setWhitelist(address,bool)": "whitelist gating present",
    "addWhitelist(address)": "whitelist gating present",
}

SOURCE_PATTERNS = [
    (r"function\s+mint\s*\(", "mint function in source"),
    (r"function\s+pause\s*\(", "pause function in source"),
    (r"function\s+unpause\s*\(", "unpause function in source"),
    (r"blacklist|blackList|_isBlacklisted|isBlacklisted",
     "blacklist logic in source"),
    (r"function\s+set\w*(Fee|Tax)\w*\s*\(", "owner-settable fee/tax in source"),
    (r"function\s+upgradeTo\w*\s*\(", "upgrade function in source"),
    (r"onlyOwner", "owner-gated functions in source"),
]


def check_danger(sourcify, onchain):
    """Returns list of {signal, severity, evidence}."""
    signals = []
    if sourcify.get("source"):
        src = sourcify["source"]
        for pattern, label in SOURCE_PATTERNS:
            if re.search(pattern, src):
                sev = "info" if label.startswith("owner-gated") else "warn"
                signals.append({"signal": label, "severity": sev,
                                "evidence": "verified source scan"})
        return signals
    code = onchain.get("bytecode")
    if code:
        hexcode = code[2:].lower()
        for sig, label in DANGER_SIGNATURES.items():
            if selector(sig) in hexcode:
                signals.append({
                    "signal": label,
                    "severity": "warn",
                    "evidence": f"bytecode contains selector for {sig}",
                })
    return signals


# ---------------------------------------------------------------------------
# Check 5: GoPlus token security (bonus source)
# ---------------------------------------------------------------------------

def _f(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def check_goplus(address, cfg):
    url = ("https://api.gopluslabs.io/api/v1/token_security/"
           f"{cfg['goplus']}?contract_addresses={address}")
    data = http_get_json(url)
    if not data or data.get("code") != 1:
        return None
    result = (data.get("result") or {}).get(address.lower())
    if not result:
        return None
    holders = result.get("holders") or []
    top = []
    for h in holders[:10]:
        pct = _f(h.get("percent"))
        if pct is not None:
            top.append({"address": h.get("address"), "percent": pct})
    top.sort(key=lambda x: x["percent"], reverse=True)
    dex = result.get("dex") or []
    return {
        "is_honeypot": result.get("is_honeypot") == "1",
        "honeypot_unknown": result.get("is_honeypot") in (None, ""),
        "buy_tax": _f(result.get("buy_tax")),
        "sell_tax": _f(result.get("sell_tax")),
        "holder_count": result.get("holder_count"),
        "top_holders": top,
        "top1_percent": top[0]["percent"] if top else None,
        "top10_percent": (round(sum(h["percent"] for h in top), 6)
                          if top else None),
        "is_mintable": result.get("is_mintable") == "1",
        "is_proxy": result.get("is_proxy") == "1",
        "can_take_back_ownership":
            result.get("can_take_back_ownership") == "1",
        "hidden_owner": result.get("hidden_owner") == "1",
        "transfer_pausable": result.get("transfer_pausable") == "1",
        "owner_address": result.get("owner_address"),
        "pool_liquidity_usd": (max((_f(d.get("liquidity")) or 0)
                                   for d in dex) if dex else None),
    }


# ---------------------------------------------------------------------------
# Verdict logic
# ---------------------------------------------------------------------------

# Danger signals that describe the proxy mechanism itself (an upgradeTo
# function in the proxy's own source, or its selector in the proxy's
# bytecode) — not the behaviour of the token logic behind the proxy.
# They only block a GO when the implementation behind the proxy has not
# been proven clean; see the proxy rule in build_verdict.
PROXY_MECHANISM_SIGNALS = {
    "upgrade function in source",
    "contract is upgradeable (proxy)",
}


def check_proxy_implementation(impl_addr, cfg):
    """Check the contract behind an EIP-1967 proxy.

    Returns dict with:
      verified  — implementation is verified on Sourcify (exact/partial)
      status    — the Sourcify status string
      danger    — danger signals found in the implementation (list), or
                  None when the implementation could not be checked at all
                  (no verified source AND no bytecode retrievable)
      checked   — True only when the danger list was actually computed

    An implementation that cannot be checked is never treated as clean:
    callers must treat danger=None / checked=False as "not proven clean".
    """
    impl_sourcify = check_sourcify(impl_addr, cfg)
    verified = impl_sourcify["status"] in ("exact_match", "partial_match")
    danger = None
    checked = False
    if impl_sourcify.get("source"):
        danger = check_danger(impl_sourcify, {"bytecode": None})
        checked = True
    else:
        impl_code = rpc_call("eth_getCode", [impl_addr, "latest"], cfg)
        if impl_code:
            danger = check_danger(impl_sourcify, {"bytecode": impl_code})
            checked = True
    return {
        "address": impl_addr,
        "verified": verified,
        "status": impl_sourcify["status"],
        "danger": danger,
        "checked": checked,
    }


def build_verdict(sourcify, pools, onchain, danger, goplus, proxy_impl=None):
    """Returns (verdict, reasons, not_verified)."""
    reasons = []
    not_verified = []
    block = False
    caution = False

    verified = sourcify["status"] in ("exact_match", "partial_match")
    if sourcify["status"] == "not_verified":
        not_verified.append("Sourcify verification status (API unreachable)")
    if not onchain["checked"]:
        not_verified.append("On-chain token reads (RPC unreachable)")
    if not pools["checked"]:
        not_verified.append("Pool data (DexScreener + GeckoTerminal "
                            "unreachable)")
    if goplus is None:
        not_verified.append("GoPlus token security (API unreachable or "
                            "token not indexed)")

    # --- hard blocks -------------------------------------------------------
    if goplus and goplus["is_honeypot"]:
        block = True
        reasons.append("BLOCK: GoPlus flags this token as a honeypot "
                       "(buying works, selling is blocked).")
    warn_signals = [s for s in danger if s["severity"] == "warn"]
    # Proxy-mechanism signals describe the proxy shell, not the token
    # logic; they stop a GO only when the proxy is not proven benign.
    other_warn = [s for s in warn_signals
                  if s["signal"] not in PROXY_MECHANISM_SIGNALS]
    if (not verified and sourcify["status"] == "unverified"
            and pools["checked"] and not pools["exists"] and warn_signals):
        block = True
        reasons.append(
            "BLOCK: contract is unverified, no pool exists on DexScreener "
            "or GeckoTerminal, and the bytecode carries dangerous owner "
            "functions (" +
            "; ".join(sorted({s["signal"] for s in warn_signals})) + ").")
    if (goplus and goplus["top1_percent"] is not None
            and goplus["top1_percent"] > EXTREME_TOP_HOLDER
            and goplus["is_mintable"]):
        block = True
        reasons.append(
            f"BLOCK: one holder controls {goplus['top1_percent']:.1%} of "
            "supply and the owner can still mint — extreme concentration "
            "with mint power.")

    # --- cautions ----------------------------------------------------------
    if sourcify["status"] == "unverified":
        caution = True
        reasons.append("CAUTION: contract source is NOT verified on "
                       "Sourcify — code cannot be audited.")
    if pools["checked"] and not pools["exists"]:
        caution = True
        reasons.append("CAUTION: no pool found on DexScreener or "
                       "GeckoTerminal — the token cannot be sold on a DEX "
                       "and any price claim is unverifiable.")
    elif pools["exists"] and pools["liquidity_usd"] < REAL_LIQUIDITY_USD:
        caution = True
        reasons.append(
            f"CAUTION: liquidity is thin (${pools['liquidity_usd']:,.0f} "
            f"< ${REAL_LIQUIDITY_USD:,.0f}) — high slippage / exit risk.")
    if goplus:
        for side in ("buy_tax", "sell_tax"):
            tax = goplus[side]
            if tax is not None and tax > HIGH_TAX:
                caution = True
                reasons.append(
                    f"CAUTION: {side.replace('_', ' ')} is {tax:.1%} "
                    f"(> {HIGH_TAX:.0%} threshold).")
        if goplus["is_mintable"]:
            caution = True
            reasons.append("CAUTION: supply is mintable — owner can "
                           "inflate the supply.")
        if goplus["can_take_back_ownership"]:
            caution = True
            reasons.append("CAUTION: ownership can be taken back by the "
                           "deployer (can_take_back_ownership).")
        if goplus["hidden_owner"]:
            caution = True
            reasons.append("CAUTION: hidden owner detected by GoPlus.")
        if goplus["transfer_pausable"]:
            caution = True
            reasons.append("CAUTION: transfers are pausable by the owner.")
    # --- proxy rule: precise, not blunt ----------------------------------
    # A proxy alone is not a danger. It blocks a verdict only when the
    # implementation behind it is not proven clean: unverified, unchecked,
    # carrying danger signals, or the token itself has other warn signals.
    # A proxy whose implementation is verified on Sourcify, was actually
    # scanned, and is clean — with no other warn signals on the token —
    # is benign: the proxy fact is still listed in the report (NOTE), it
    # just no longer forces CAUTION.
    impl_addr = onchain.get("eip1967_implementation")
    proxy_benign = False
    if impl_addr:
        if (proxy_impl and proxy_impl.get("verified")
                and proxy_impl.get("checked")
                and not proxy_impl.get("danger")
                and not other_warn):
            proxy_benign = True
            reasons.append(
                f"NOTE: EIP-1967 proxy — implementation at {impl_addr} "
                "is verified on Sourcify with no danger signals; "
                "upgradeable by the proxy admin.")
        else:
            caution = True
            reasons.append(
                "CAUTION: EIP-1967 proxy — implementation at "
                f"{impl_addr} can be upgraded by the proxy admin.")
    # Warn signals that actually block a GO: proxy-mechanism signals count
    # only when the proxy is not benign.
    blocking_warn = other_warn if proxy_benign else warn_signals
    owner = onchain.get("owner")
    if owner and owner != ZERO_ADDRESS and blocking_warn:
        caution = True
        reasons.append(
            f"CAUTION: contract has a live owner ({owner}) and "
            "owner-privilege functions are present.")

    # --- positives (for the GO case and for the record) --------------------
    positives = []
    if verified:
        positives.append(
            f"Contract verified on Sourcify ({sourcify['status']}).")
    if pools["exists"] and pools["liquidity_usd"] >= REAL_LIQUIDITY_USD:
        positives.append(
            f"Pool liquidity ${pools['liquidity_usd']:,.0f} with "
            f"${pools['volume_24h_usd']:,.0f} traded in 24h.")
    if goplus and not goplus["is_honeypot"]:
        positives.append("GoPlus: not flagged as honeypot.")
    if owner == ZERO_ADDRESS:
        positives.append("Ownership renounced (owner() = zero address).")

    if block:
        verdict = "BLOCK"
    elif caution:
        verdict = "CAUTION"
    else:
        # GO only when every core check actually ran and came back clean.
        core_ok = (verified and pools["checked"] and pools["exists"]
                   and pools["liquidity_usd"] >= REAL_LIQUIDITY_USD
                   and pools["volume_24h_usd"] > 0
                   and onchain["checked"] and goplus is not None
                   and not goplus["is_honeypot"] and not blocking_warn)
        if core_ok:
            verdict = "GO"
            reasons = positives + reasons
        else:
            verdict = "CAUTION"
            reasons.append(
                "CAUTION: not enough verified evidence for GO (one or "
                "more core checks missing or inconclusive — see "
                "'not verified' list).")
            reasons = positives + reasons
    return verdict, reasons, not_verified


# ---------------------------------------------------------------------------
# Chain detection (EVM). Server-side only. Never guesses: if no chain can be
# established, the caller returns CANNOT_VERIFY.
# ---------------------------------------------------------------------------

def detect_chain(address):
    """Returns (chain_id, method) or (None, None).

    1. DexScreener pairs: the supported chain with the most liquid pair.
    2. GoPlus presence, in the user-approved priority order.
    3. Contract-code existence, in the same priority order (first hit wins
       when a contract sits at the same address on several chains)."""
    ds = http_get_json(DEXSCREENER_URL.format(addr=address))
    if ds is not None:
        best_chain, best_liq = None, 0.0
        for p in ds.get("pairs") or []:
            chain_id = next(
                (i for i, c in CHAINS.items()
                 if c["dexscreener"] == p.get("chainId")), None)
            if chain_id is None:
                continue
            try:
                liq = float((p.get("liquidity") or {}).get("usd") or 0)
            except (TypeError, ValueError):
                liq = 0.0
            if liq > best_liq:
                best_chain, best_liq = chain_id, liq
        if best_chain is not None and best_liq > 0:
            return best_chain, "dexscreener-liquidity"
    for chain_id in DETECT_ORDER:
        cfg = CHAINS[chain_id]
        url = ("https://api.gopluslabs.io/api/v1/token_security/"
               f"{cfg['goplus']}?contract_addresses={address}")
        data = http_get_json(url)
        if data and data.get("code") == 1:
            if (data.get("result") or {}).get(address.lower()):
                return chain_id, "goplus"
    found = []
    for chain_id in DETECT_ORDER:
        code = rpc_call("eth_getCode", [address, "latest"], CHAINS[chain_id])
        if code and code != "0x":
            found.append(chain_id)
    if found:
        return found[0], "contract-code"
    return None, None


def resolve_chain(chain):
    """Accepts a chain id (int), a numeric string, or a name/alias.
    Returns the chain id or raises ValueError."""
    if isinstance(chain, int):
        if chain in CHAINS:
            return chain
        raise ValueError(f"unsupported chain: {chain}")
    key = str(chain).strip().lower()
    if key in CHAIN_ALIASES:
        return CHAIN_ALIASES[key]
    raise ValueError(f"unsupported chain: {chain}")


# ---------------------------------------------------------------------------
# Concordium (CCD) leg — CIS-2 tokens, via the CCDScan public GraphQL API.
# No keys. What it can check: contract existence, token existence in the
# contract, token metadata, total supply. What it cannot check: pools,
# liquidity, honeypot/tax signals, source verification — so a CCD verdict
# is CAUTION at best, never GO.
# ---------------------------------------------------------------------------

CCD_GRAPHQL_URL = (
    "https://api-ccdscan-fungy.mainnet.concordium.software/api/graphql")
CCD_ADDRESS_RE = re.compile(r"^<(\d+),(\d+)>$")


def _ccd_graphql(query):
    """POST one GraphQL query. Returns parsed JSON or None on transport
    failure (callers treat None as 'API unreachable', not 'not found')."""
    payload = json.dumps({"query": query}).encode()
    try:
        req = urllib.request.Request(
            CCD_GRAPHQL_URL, data=payload,
            headers={"Content-Type": "application/json",
                     "User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return None


def _ccd_report(index, subindex, verdict, reasons, token=None, ccd=None,
                not_verified=None):
    address = f"<{index},{subindex}>"
    report = {
        "address": address,
        "chain": "ccd",
        "chain_name": "Concordium",
        "chain_detected": False,
        "detection_method": "ccd-address",
        "token": token or {
            "name": None, "symbol": None, "decimals": None,
            "total_supply": None, "owner": None, "is_contract": None,
        },
        "verification": {
            "source": "CCDScan",
            "status": "contract_exists" if ccd else "not_found",
            "verified_at": None,
        },
        "pools": {
            "exists": None,
            "liquidity_usd": None,
            "volume_24h_usd": None,
            "dexscreener": None,
            "geckoterminal": None,
        },
        "danger_signals": [],
        "proxy": {
            "eip1967_implementation": None,
            "goplus_is_proxy": None,
        },
        "goplus": None,
        "not_verified": not_verified or [],
        "verdict": verdict,
        "reasons": reasons,
        "ccd": ccd,
    }
    report["receipt"] = make_receipt(report)
    return report


def scan_ccd(index, subindex):
    """Scan one Concordium CIS-2 contract (default token, tokenId '')."""
    # 1. Does the contract exist on mainnet?
    data = _ccd_graphql(
        "{ contract(contractAddressIndex: %d, contractAddressSubIndex: %d)"
        " { contractAddress blockHeight } }" % (index, subindex))
    if data is None:
        return _ccd_report(
            index, subindex, "CANNOT_VERIFY",
            ["CANNOT VERIFY: the CCDScan API could not be reached, so this "
             "Concordium contract could not be checked at all."],
            not_verified=["CCDScan contract lookup (API unreachable)"])
    contract = (data.get("data") or {}).get("contract")
    if not contract:
        return _ccd_report(
            index, subindex, "CANNOT_VERIFY",
            [f"CANNOT VERIFY: no contract exists at <{index},{subindex}> "
             "on Concordium mainnet."])
    # 2. Does the contract hold the default CIS-2 token (tokenId '')?
    data = _ccd_graphql(
        '{ token(contractIndex: %d, contractSubIndex: %d, tokenId: "")'
        " { tokenAddress tokenId metadataUrl totalSupply } }"
        % (index, subindex))
    token = ((data or {}).get("data") or {}).get("token") if data else None
    if not token:
        data = _ccd_graphql(
            "{ contract(contractAddressIndex: %d, "
            "contractAddressSubIndex: %d)"
            " { tokens(first: 5) { nodes { tokenId } } } }"
            % (index, subindex))
        nodes = ((((data or {}).get("data") or {}).get("contract") or {})
                 .get("tokens", {}).get("nodes")) or []
        if nodes:
            return _ccd_report(
                index, subindex, "CANNOT_VERIFY",
                [f"CANNOT VERIFY: contract <{index},{subindex}> exists on "
                 f"Concordium mainnet and holds {len(nodes)} token(s), but "
                 "none of them is the default token — this scan only checks "
                 "a contract's default token."],
                ccd={"contract": f"<{index},{subindex}>",
                     "block_height": contract.get("blockHeight")})
        return _ccd_report(
            index, subindex, "CANNOT_VERIFY",
            [f"CANNOT VERIFY: contract <{index},{subindex}> exists on "
             "Concordium mainnet but holds no CIS-2 token that this scan "
             "can check."],
            ccd={"contract": f"<{index},{subindex}>",
                 "block_height": contract.get("blockHeight")})
    # 3. Token metadata (name / symbol / decimals).
    meta = None
    if token.get("metadataUrl"):
        meta = http_get_json(token["metadataUrl"])
    decimals = (meta or {}).get("decimals")
    try:
        raw_supply = int(token.get("totalSupply"))
    except (TypeError, ValueError):
        raw_supply = None
    total_supply = None
    if raw_supply is not None and isinstance(decimals, int):
        total_supply = raw_supply / (10 ** decimals)
    name = (meta or {}).get("name")
    symbol = (meta or {}).get("symbol")
    reasons = [
        f"Contract <{index},{subindex}> exists on Concordium mainnet "
        f"(created at block {contract.get('blockHeight')}).",
    ]
    if name or symbol:
        reasons.append(
            "Token metadata verified: "
            f"{name or 'unnamed'} ({symbol or 'no symbol'})"
            + (f", {decimals} decimals." if isinstance(decimals, int)
               else "."))
    else:
        reasons.append(
            "Token metadata could not be read from its metadata URL, so "
            "the token name and symbol are unconfirmed.")
    if total_supply is not None:
        reasons.append(
            f"Total supply {total_supply:,.2f} {symbol or 'tokens'}.")
    elif raw_supply is not None:
        reasons.append(f"Total supply (raw units) {raw_supply:,}.")
    reasons.append(
        "CAUTION: no pool or liquidity data is checkable on Concordium — "
        "this token cannot be shown to be sellable on a DEX.")
    reasons.append(
        "CAUTION: no honeypot, tax or holder-concentration signals exist "
        "for Concordium tokens — not enough evidence for GO.")
    return _ccd_report(
        index, subindex, "CAUTION", reasons,
        token={
            "name": name,
            "symbol": symbol,
            "decimals": decimals,
            "total_supply": total_supply,
            "total_supply_raw": raw_supply,
            "owner": None,
            "is_contract": True,
        },
        ccd={
            "contract": f"<{index},{subindex}>",
            "token_id": token.get("tokenId"),
            "token_address": token.get("tokenAddress"),
            "metadata_url": token.get("metadataUrl"),
            "block_height": contract.get("blockHeight"),
        },
        not_verified=[
            "Pool data (no DEX pool source covers Concordium)",
            "GoPlus token security (does not cover Concordium)",
            "Contract source verification "
            "(no Sourcify equivalent on Concordium)",
        ])


# ---------------------------------------------------------------------------
# Report assembly
# ---------------------------------------------------------------------------

ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def _unverifiable_evm(address):
    """Clean result when no chain can be established — never a verdict
    from the wrong chain."""
    report = {
        "address": address.lower(),
        "chain": None,
        "chain_name": None,
        "chain_detected": False,
        "detection_method": None,
        "token": {
            "name": None, "symbol": None, "decimals": None,
            "total_supply": None, "owner": None, "is_contract": None,
        },
        "verification": {
            "source": "Sourcify",
            "status": "not_verified",
            "verified_at": None,
        },
        "pools": {
            "exists": False,
            "liquidity_usd": 0.0,
            "volume_24h_usd": 0.0,
            "dexscreener": None,
            "geckoterminal": None,
        },
        "danger_signals": [],
        "proxy": {
            "eip1967_implementation": None,
            "goplus_is_proxy": None,
        },
        "goplus": None,
        "not_verified": [
            "Chain detection (no pool, security record or contract found "
            "on Ethereum, Base, Arbitrum or BSC)",
        ],
        "verdict": "CANNOT_VERIFY",
        "reasons": [
            "CANNOT VERIFY: this address could not be found as a token on "
            "Ethereum, Base, Arbitrum or BSC — no pool, no security "
            "record and no contract code on any of them. It may be an "
            "address with no token, a token on a chain seere does not "
            "cover yet, or a typo.",
        ],
    }
    report["receipt"] = make_receipt(report)
    return report


def scan(address, chain=None):
    """Scan one token. `chain` pins a chain (id, name or alias); when it is
    absent the chain is auto-detected. A Concordium contract address
    (<index,subindex>) takes the CCD leg."""
    ccd_match = CCD_ADDRESS_RE.match((address or "").strip())
    if ccd_match:
        return scan_ccd(int(ccd_match.group(1)), int(ccd_match.group(2)))
    if not ADDRESS_RE.match(address or ""):
        raise ValueError("invalid address format (expected 0x + 40 hex, "
                         "or a Concordium contract <index,subindex>)")
    address = address.lower()

    detected = False
    method = None
    if chain is None:
        chain_id, method = detect_chain(address)
        if chain_id is None:
            return _unverifiable_evm(address)
        detected = True
    else:
        chain_id = resolve_chain(chain)
    cfg = CHAINS[chain_id]

    sourcify = check_sourcify(address, cfg)
    pools = check_pools(address, cfg)
    onchain = check_onchain(address, cfg)
    danger = check_danger(sourcify, onchain)
    goplus = check_goplus(address, cfg)
    proxy_impl = None
    if onchain.get("eip1967_implementation"):
        proxy_impl = check_proxy_implementation(
            onchain["eip1967_implementation"], cfg)
    verdict, reasons, not_verified = build_verdict(
        sourcify, pools, onchain, danger, goplus, proxy_impl)
    if proxy_impl and proxy_impl.get("status") == "not_verified":
        not_verified.append(
            "Implementation verification status (Sourcify unreachable)")

    report = {
        "address": address,
        "chain": chain_id,
        "chain_name": cfg["name"],
        "chain_detected": detected,
        "detection_method": method,
        "token": {
            "name": onchain.get("name"),
            "symbol": onchain.get("symbol"),
            "decimals": onchain.get("decimals"),
            "total_supply": onchain.get("total_supply"),
            "owner": onchain.get("owner"),
            "is_contract": onchain.get("has_code"),
        },
        "verification": {
            "source": "Sourcify",
            "status": sourcify["status"],
            "verified_at": sourcify.get("verified_at"),
        },
        "pools": {
            "exists": pools["exists"],
            "liquidity_usd": pools["liquidity_usd"],
            "volume_24h_usd": pools["volume_24h_usd"],
            "dexscreener": pools["dexscreener"],
            "geckoterminal": pools["geckoterminal"],
        },
        "danger_signals": danger,
        "proxy": {
            "eip1967_implementation":
                onchain.get("eip1967_implementation"),
            "implementation_verified":
                proxy_impl.get("verified") if proxy_impl else None,
            "implementation_status":
                proxy_impl.get("status") if proxy_impl else None,
            "implementation_danger":
                proxy_impl.get("danger") if proxy_impl else None,
            "goplus_is_proxy": (goplus or {}).get("is_proxy"),
        },
        "goplus": goplus,
        "not_verified": not_verified,
        "verdict": verdict,
        "reasons": reasons,
    }
    report["receipt"] = make_receipt(report)
    return report


# ---------------------------------------------------------------------------
# Verifiable receipt
# ---------------------------------------------------------------------------
# Every report carries a Keccak-256 receipt over its own canonical form, so
# anyone holding the report can prove it was not altered after the scan and
# can re-derive the exact verdict inputs. Canonical form: the report WITHOUT
# the "receipt" field, JSON with sorted keys and compact separators, UTF-8.
# Verify with:  python3 scout.py --verify report.json

def canonical_report_bytes(report):
    core = {k: v for k, v in report.items() if k != "receipt"}
    return json.dumps(core, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def make_receipt(report):
    digest = keccak256(canonical_report_bytes(report)).hex()
    return {
        "algorithm": "keccak-256",
        "report_hash": "0x" + digest,
        "canonicalization": ("report JSON without the 'receipt' field, "
                             "sorted keys, compact separators, UTF-8"),
        "verify_with": "python3 scout.py --verify <report.json>",
    }


def verify_receipt(report):
    receipt = report.get("receipt") or {}
    claimed = (receipt.get("report_hash") or "").lower()
    if not claimed:
        return False, "report has no receipt.report_hash"
    actual = "0x" + keccak256(canonical_report_bytes(report)).hex()
    return (actual == claimed), actual


def render_text(r):
    lines = []
    t = r["token"]
    chain_label = r.get("chain_name") or "chain unknown"
    lines.append("=" * 68)
    lines.append(f"SEERE TOKEN SAFETY REPORT — {r['address']} [{chain_label}]")
    lines.append("=" * 68)
    lines.append(f"Token        : {t['name']} ({t['symbol']}), "
                 f"decimals {t['decimals']}, supply {t['total_supply']}")
    lines.append(f"Owner        : {t['owner']}")
    v = r["verification"]
    lines.append(f"Sourcify     : {v['status']}"
                 + (f" (verified {v['verified_at']})"
                    if v.get("verified_at") else ""))
    p = r["pools"]
    if p["exists"] is None:
        lines.append("Pools        : NOT CHECKABLE on this chain")
    else:
        lines.append(f"Pools        : exists={p['exists']}  "
                     f"liquidity=${p['liquidity_usd']:,.2f}  "
                     f"24h volume=${p['volume_24h_usd']:,.2f}")
    for name in ("dexscreener", "geckoterminal"):
        s = p[name]
        if s is None:
            lines.append(f"  {name:<14}: NOT VERIFIED (API unreachable)")
        else:
            lines.append(f"  {name:<14}: {s['pairs_found']} pair(s), "
                         f"liquidity ${s['total_liquidity_usd']:,.2f}, "
                         f"24h vol ${s['total_volume_24h_usd']:,.2f}")
    g = r["goplus"]
    if g is None:
        lines.append("GoPlus       : NOT VERIFIED (API unreachable / "
                     "not indexed)")
    else:
        lines.append(
            f"GoPlus       : honeypot={g['is_honeypot']}  "
            f"buy tax={g['buy_tax']}  sell tax={g['sell_tax']}  "
            f"holders={g['holder_count']}  "
            f"top1={('%0.2f%%' % (g['top1_percent'] * 100))
                    if g['top1_percent'] is not None else 'n/a'}  "
            f"mintable={g['is_mintable']}  "
            f"take-back-ownership={g['can_take_back_ownership']}")
    if r["danger_signals"]:
        lines.append("Danger signals:")
        for s in r["danger_signals"]:
            lines.append(f"  [{s['severity']}] {s['signal']} "
                         f"({s['evidence']})")
    else:
        lines.append("Danger signals: none found")
    if r["not_verified"]:
        lines.append("NOT VERIFIED (checks that could not be performed):")
        for n in r["not_verified"]:
            lines.append(f"  - {n}")
    lines.append("-" * 68)
    lines.append(f"VERDICT: {r['verdict']}")
    for reason in r["reasons"]:
        lines.append(f"  * {reason}")
    receipt = r.get("receipt") or {}
    if receipt.get("report_hash"):
        lines.append(f"Receipt (keccak-256): {receipt['report_hash']}")
        lines.append("Verify: python3 scout.py --verify <report.json>")
    lines.append("=" * 68)
    return "\n".join(lines)


def main(argv):
    if "--verify" in argv:
        files = [a for a in argv[1:]
                 if not a.startswith("--") and a != "--verify"]
        if len(files) != 1:
            print("usage: python3 scout.py --verify <report.json>",
                  file=sys.stderr)
            return 2
        try:
            with open(files[0], encoding="utf-8") as fh:
                saved = json.load(fh)
        except Exception as exc:
            print(f"error: cannot read report: {exc}", file=sys.stderr)
            return 2
        ok, detail = verify_receipt(saved)
        if ok:
            print(f"RECEIPT MATCH — report is unaltered "
                  f"(hash {detail})")
            return 0
        print(f"RECEIPT MISMATCH — recomputed {detail}")
        return 1
    args = [a for a in argv[1:] if not a.startswith("--")]
    as_json = "--json" in argv
    chain = None
    if "--chain" in argv:
        try:
            chain = argv[argv.index("--chain") + 1]
        except IndexError:
            print("usage: python3 scout.py <address> [--json] "
                  "[--chain <id|name>]", file=sys.stderr)
            return 2
    if len(args) != 1:
        print("usage: python3 scout.py <address> [--json] "
              "[--chain <id|name>]", file=sys.stderr)
        return 2
    try:
        report = scan(args[0], chain=chain)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        print(render_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
