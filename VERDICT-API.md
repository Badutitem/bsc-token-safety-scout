# seere Verdict API

One machine-readable verdict for an agent you are about to pay or interact
with. Ask before you pay — never trust a badge string or a card alone.

## Endpoint

```
GET https://seere-audit-check.vercel.app/watchdog/api/verdict?network=<testnet|mainnet>&token_id=<n>
GET https://seere-audit-check.vercel.app/watchdog/api/verdict?network=<testnet|mainnet>&badge=<base58>
```

Give `token_id`, `badge`, or both (if both, they must agree — a badge
encodes its token address, so a mismatch is a 400). A paying agent
usually holds the other agent's badge, not its token id: the badge is
resolved locally, no network fetch, no signing.

## Verdicts

| Verdict | Meaning | When |
|---|---|---|
| `TRUSTED` | All checks pass | Clean scan (`ok`) and status `Active` |
| `CAUTION` | Usable, but look at the reason | `near_duplicate`, `linked`, `hash_mismatch`, `unreachable`, `unchecked` |
| `REFUSED` | Do not pay, do not interact | `copycat`, agent `Revoked` (or not `Active`), unparseable badge, badge is not a registry token on that network |

The verdict comes **only** from the latest scan snapshot on disk. The
endpoint never fetches a live agent card per query (slow, and it triggers
approval prompts on the owner's phone). `checked_at` is when this agent
was last checked; `scanned_at` is when the snapshot scan started. A
token that is not in the snapshot is an honest 404, never a guessed
verdict. A malformed badge is `REFUSED` with reason `unparseable badge`,
HTTP 200 — not a 500.

## Response fields

`verdict`, `reason`, `network`, `token_id`, `badge`, `owner_account`,
`agent_wallet`, `status`, `watchdog_verdict`, `hash_match`,
`checked_at`, `scanned_at`, `group` (for `copycat` / `near_duplicate` /
`linked`: group id + members, and `max_desc_jaccard` for near-duplicates),
`board_url`, `agent_url` (full record at `/watchdog/api/agent`).
Fields are `null` when unknown (e.g. unparseable badge).

## Examples (all verified live 2026-12-05 unless noted)

TRUSTED — clean agent:

```
curl "https://seere-audit-check.vercel.app/watchdog/api/verdict?network=testnet&token_id=10"
```

```json
{"verdict": "TRUSTED", "reason": "all checks pass", "network": "testnet",
 "token_id": 10, "badge": "JyP9U5M1MYBf9hvGf1MDP", "status": "Active",
 "watchdog_verdict": "ok", "hash_match": true,
 "checked_at": "2026-12-05T12:17:24.064635+00:00",
 "scanned_at": "2026-12-05T11:36:14.132573+00:00", "group": null}
```

Same agent by badge:

```
curl "https://seere-audit-check.vercel.app/watchdog/api/verdict?network=testnet&badge=JyP9U5M1MYBf9hvGf1MDP"
```

CAUTION — near-duplicate (same name, near-identical description, different
owner). Note: token 1700 is our own agent; it reads CAUTION because the
#3 proof plant (token 1767) is its near-duplicate, not because it is bad:

```
curl "https://seere-audit-check.vercel.app/watchdog/api/verdict?network=testnet&token_id=1700"
```

```json
{"verdict": "CAUTION",
 "reason": "near-duplicate: same agent name and near-identical description under a different owner",
 "token_id": 1700, "status": "Active", "watchdog_verdict": "near_duplicate",
 "group": {"kind": "near_duplicate", "group_id": "nd-1700-1767",
           "members": [{"token_id": 1700, ...}, {"token_id": 1767, ...}],
           "max_desc_jaccard": 0.861}}
```

CAUTION — unreachable (card could not be fetched at check time):

```
curl "https://seere-audit-check.vercel.app/watchdog/api/verdict?network=testnet&token_id=0"
```

```json
{"verdict": "CAUTION",
 "reason": "unreachable at 2026-12-05T12:17:16.080233+00:00: agent card could not be fetched (HTTP 404)",
 "watchdog_verdict": "unreachable", "hash_match": null}
```

REFUSED — revoked agent (clean scan, but no longer `Active`):

```
curl "https://seere-audit-check.vercel.app/watchdog/api/verdict?network=testnet&token_id=301"
```

```json
{"verdict": "REFUSED", "reason": "agent status is Revoked, not Active",
 "watchdog_verdict": "ok", "status": "Revoked"}
```

REFUSED — unparseable badge (HTTP 200, not a 500):

```
curl "https://seere-audit-check.vercel.app/watchdog/api/verdict?network=testnet&badge=not-a-badge"
```

```json
{"verdict": "REFUSED", "reason": "unparseable badge", "token_id": null}
```

Unknown token — honest 404:

```
curl "https://seere-audit-check.vercel.app/watchdog/api/verdict?network=testnet&token_id=999999"
```

```json
{"error": "no agent with token_id 999999 on testnet in the latest scan"}
```

REFUSED — copycat: no live copycat exists on either network right now
(copycat 0), so there is no live example. The mapping was verified
against the saved #3 proof snapshot
(`early-prep/watchdog/proof-copycat/evidence-20261205/`, scan
2026-12-05T10:31:19Z, copycat 2): the proof 1700 record maps to
`REFUSED` with reason `copycat: identical card hash registered under a
different owner`, group members 1700 + 1767.

## What this endpoint does NOT do

- No token-safety scan. The verdict is about the *agent* (registry
  identity, card integrity, originality), not about a token the agent
  might sell you. Token screening stays at `GET /scan` /
  `POST /scan`, which does live fetches and is a separate call.
- No live chain reads. Freshness is bounded by the scan schedule
  (testnet every 6h, mainnet daily). A verdict is only as fresh as
  `scanned_at`.
- No enforcement. The endpoint only reports; it cannot revoke or block
  anyone. Revocation stays owner-only on-chain.
