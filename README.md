# seere — one-page badge+token checker + registry watchdog

**Live app:** https://bsc-token-safety-scout.vercel.app/verify.html
**Watchdog board:** https://bsc-token-safety-scout.vercel.app/watchdog.html
**Public API:** https://bsc-token-safety-scout.vercel.app/watchdog/api/status

seere checks an agent before you trust it: is its badge real, is its token
safe to touch, and is the registry it came from still healthy? Two tools in
one page:

1. **Badge + token checker** — paste an agent badge or a token address and
   get a verdict with the evidence behind it.
2. **Registry watchdog** — a public board that re-scans the whole agent
   registry on a schedule and publishes what it finds: healthy, unreachable,
   hash mismatch, copycat. No account, no install, just the board and the API.

Built for the **Concordium × Encode Trusted Agents Hackathon**. Pure Python 3
standard library: no dependencies, no API keys, runs anywhere Python 3 runs.

## Try it now

- Check a badge: [verify.html](https://bsc-token-safety-scout.vercel.app/verify.html)
- Watch the registry: [watchdog.html](https://bsc-token-safety-scout.vercel.app/watchdog.html)
- Raw status: [`GET /watchdog/api/status`](https://bsc-token-safety-scout.vercel.app/watchdog/api/status)
- Scan a token in your browser (WBNB):
  [`GET /scan?address=0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c`](https://bsc-token-safety-scout.vercel.app/scan?address=0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c)
  → verdict **GO** (verified source, ~$132M pool liquidity)
- Or POST from a terminal:

```bash
curl -X POST https://bsc-token-safety-scout.vercel.app/scan \
  -H 'Content-Type: application/json' \
  -d '{"address": "0x7468aaa418869760b8488b45d59afb624781435b"}'
```

  → verdict **CAUTION** (real contract, but pool liquidity only ~$2.7K)

## Our own badge

seere is itself a registered agent on the Concordium testnet registry:

- **Token 1700**, badge `JyP9Wyvf6eH86fGqyhfK4`, status **Active**
- Contract: CIS-8004 token, `<12802,0>`
- Verify it: [CCDScan token page](https://testnet.ccdscan.io/?dcount=1&dentity=token&did=1700&dcontractAddressIndex=12802&dcontractAddressSubIndex=0)
- Registration transaction: [CCDScan tx c12a9a91…96daa](https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dhash=c12a9a918faae99597858336c9e366fc0d8408ef5861cef9c2f8673c01996daa)
- Agent card: [agent-card.json](https://raw.githubusercontent.com/Badutitem/bsc-token-safety-scout/main/agent-card.json)

## What the watchdog found

Latest full registry scans (each record on the board carries its own
check time):

| Registry | Scanned | Healthy | Unreachable | Hash mismatch | Copycat |
| --- | --- | --- | --- | --- | --- |
| Concordium testnet (4 Dec 2026, 03:14–04:02 UTC) | 1,722 | 1,005 | 690 | 25 | 0 |
| Concordium mainnet (3 Dec 2026, 23:32 UTC) | 5,697 | 4,793 | 845 | 59 | 0 |

Notes on reading these numbers:

- **Unreachable is an upper bound.** A record can be unreachable because
  its host is down, its URL is stale, or the check hit a transient network
  failure. The watchdog re-checks on the next run; a single unreachable
  result is not proof the agent is gone.
- **Hash mismatch** means the agent card fetched from the agent's URL does
  not hash to the hash recorded in the registry — the card changed after
  registration, or the URL now serves something else.
- **Copycat 0** on both scans: no two registered agents shared the same
  card hash in these runs.

## The token scan (multi-chain)

Give the scout a token contract address and it returns a structured safety
report with a **GO / CAUTION / BLOCK** verdict and the concrete evidence
behind it. The chain is auto-detected from the address — no chain picker:
**Ethereum, Base, Arbitrum, BSC, and Concordium (CCD)**.

For each token it runs five checks (all free public APIs):

1. **Sourcify verification** — is the contract source verified
   (exact / partial match) or unverified? When verified, the source is
   scanned for owner-privilege functions. (Handles Sourcify's 404 =
   "unverified" answer and its legacy `match` value.)
2. **Pool reality check, twice** — DexScreener **and** GeckoTerminal:
   pool existence, total liquidity (USD), 24h volume. A token's price
   claim only counts if a pool actually exists on at least one source.
3. **On-chain reads** via a public RPC (`eth_call`): name, symbol,
   decimals, total supply, `owner()`, plus an EIP-1967 proxy-slot probe.
4. **Danger-signal scan** — verified source: regex scan for mint / pause /
   blacklist / settable fee-tax / upgrade functions and owner gating.
   Unverified: the deployed bytecode is scanned for the exact 4-byte
   selectors of dangerous functions (selectors derived with a built-in
   pure-Python Keccak-256 — the stdlib has no Keccak).
5. **GoPlus token security** (bonus source): honeypot flag, buy/sell tax,
   holder count, top-holder concentration, mintable / pausable /
   take-back-ownership flags. If GoPlus is unreachable, the scan continues
   and the check is reported as *not verified* — never silently passed.

### Verdict rules

- **BLOCK** — GoPlus flags a honeypot; or the contract is unverified AND
  has no pool AND its bytecode carries dangerous owner functions; or one
  holder controls > 50% of supply while the owner can still mint.
- **CAUTION** — unverified source; no pool; thin liquidity (< $10,000);
  buy/sell tax > 5%; mintable supply; pausable transfers; hidden owner;
  take-back ownership; live owner with privilege functions; EIP-1967
  proxy; or any core check could not be performed.
- **GO** — only when *every* core check ran and passed: verified source,
  pool with ≥ $10,000 liquidity and real 24h volume, no honeypot, no
  dangerous owner powers found.

Every report lists the evidence per check, and any check that could not
be performed appears in a `not_verified` list. A check that failed is
never treated as a pass.

### Concordium (CCD) cap — honest limit

A CCD token can **never score GO** from this scout. Concordium has no
DexScreener / GeckoTerminal pool data and no GoPlus honeypot signal, so
the two checks that a GO verdict depends on (real pool liquidity, no
honeypot) cannot run there. CCD scans still report what *can* be verified
— contract code, owner powers, supply — and cap at **CAUTION**. That is a
limitation of the available signals, stated up front rather than papered
over with a GO the evidence does not support.

## Verifiable receipt

Every report carries a `receipt` field: a **Keccak-256 hash of the
report itself** (canonical form: the report JSON without the `receipt`
field, sorted keys, compact separators, UTF-8 — computed with the same
built-in pure-Python Keccak the selector scan uses).

```json
"receipt": {
  "algorithm": "keccak-256",
  "report_hash": "0x…",
  "canonicalization": "report JSON without the 'receipt' field, sorted keys, compact separators, UTF-8",
  "verify_with": "python3 scout.py --verify <report.json>"
}
```

Anyone holding a report can prove it was not altered after the scan:

```bash
python3 scout.py --verify report.json
# RECEIPT MATCH — report is unaltered (hash 0x…)
# RECEIPT MISMATCH — recomputed 0x…        (exit code 1)
```

Honest scope: this is a content-integrity receipt, not an on-chain
attestation. It proves a report was not altered after it was issued; it
does not by itself prove the scan ran on-chain or when it ran.

## Run it

CLI:

```bash
python3 scout.py 0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c          # text
python3 scout.py 0x7468aAA418869760b8488b45d59AfB624781435b --json   # JSON
```

HTTP endpoint:

```bash
PORT=8787 python3 server.py
curl http://localhost:8787/health
curl -X POST http://localhost:8787/scan \
  -H 'Content-Type: application/json' \
  -d '{"address": "0x7468aAA418869760b8488b45d59AfB624781435b"}'
# or: curl "http://localhost:8787/scan?address=0x7468..."
```

Deploy: the live demo above runs on Vercel (`api/index.py` +
`vercel.json`, auto-deployed from this repo). Self-hosting works on any
free Python host or a small VPS — it is two files (`scout.py`,
`server.py`), stdlib only, nothing to install. A `Dockerfile` is
included for container hosting.

## Real demo runs (16 Nov 2026, saved in `demo/`)

**WBNB** `0xbb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c` → **GO**
Verified (exact match), $157M liquidity / $272M 24h volume across
DexScreener + GeckoTerminal, no honeypot, no danger signals.

**AEQ** `0x7468aAA418869760b8488b45d59AfB624781435b` → **CAUTION**
Verified (exact match) and not a honeypot, but the pool has thinned to
~$2,909 liquidity with ~$0.90 of 24h volume — exit risk. Honest CAUTION,
not a rubber-stamped GO.

**Unaffiliated 'Agent ID' meme token**
`0xae545bfea9a1b3b8f749c6480bc83d8fe1017777` → **CAUTION**
Source is **not verified** on Sourcify, so the code cannot be audited —
flagged even though a ~$29k pool exists and ownership is renounced.

Full text + JSON outputs of all three runs, plus a live server test
(`GET /health`, `POST /scan`), are in the `demo/` folder.

## Files

- `scout.py` — the agent (all checks, verdict logic, receipt, CLI).
- `server.py` — HTTP endpoint (`/health`, `/scan`), CORS-enabled.
- `api/index.py` + `vercel.json` — serverless deployment of the same
  endpoint (the live demo above).
- `Dockerfile` — container image for hosting the endpoint on any host.
- `demo/` — real saved outputs of the demo runs and the server test.
- `SUBMISSION_DRAFT.md` — the competition submission text.
- `SHARE.md` — launch post / thread draft.

## How this maps to the Concordium judging criteria

- **Technical 30%** — the five-check scanner is live and multi-chain
  (ETH / Base / Arbitrum / BSC / CCD, auto-detected); the watchdog has
  run two full registry scans (1,722 testnet + 5,697 mainnet agents) with
  per-record timestamps published on a public board and API.
- **Usefulness 25%** — a real, repeated loss point: trusting a badged
  agent or a token you cannot sell. The checker answers it in one page;
  the watchdog turns one-off checks into continuous registry health data.
- **Creativity 20%** — the watchdog angle: instead of checking one agent
  at a time, it watches the whole registry and publishes the failure
  modes (unreachable, hash mismatch, copycat) nobody else is counting.
- **UX 15%** — one page, paste an address, get a verdict with evidence;
  the board needs no account and no install. The CCD cap is shown, not
  hidden, so a CAUTION there reads as a limit of the data, not a bug.
- **Presentation 10%** — this README, per-check evidence in every
  report, saved demo runs in `demo/`, and a live board with real numbers.

## What seere does NOT do

- **No x402 payments.** Nothing here charges, pays, or gates on payment.
- **CIS-8 binding: done for our own agent.** Token 1700 carries an
  external_reference (CIS-8 testnet `<12801,0>`) bound to an EVM key
  (`eip155:56`, secp256k1, ethereum-personal-sign), registered 9 Dec
  2026 — verifiable via `agent_of` / `agent_by_external_reference`.
  The watchdog still does not bind capabilities or permissions to other
  agents; it only observes and publishes.
- **No on-chain enforcement.** The watchdog only observes and publishes:
  it re-scans the registry, compares card hashes, and puts the results on
  a public board and API. It cannot revoke, flag, or block an agent
  on-chain — that authority stays with the registry.
- **No on-chain audit trail.** Scan receipts are content hashes you can
  verify offline (`--verify`); they are not anchored on-chain.

## Limits

- Public RPCs and free APIs are rate-limited; the scout retries once and
  degrades to "not verified" instead of guessing.
- Selector/source scans find *known* danger patterns; a clean scan is
  evidence, not a proof of safety. The verdict is a screening aid, not
  financial advice.
- The receipt proves a report was not altered after it was issued; it
  does not by itself prove the scan ran on-chain or when it ran.
