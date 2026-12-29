# Mailbox Blood vs our mailbox — head-to-head (2026-12-27)

Spike comparison only. The live mailbox (`mailbox.rizeva.my.id`) was not
touched: both sides ran in separate Oracle arm64 containers with fresh
dummy data/tokens, and the containers were removed afterwards.

## What was measured

All Blood results on this page are from the historical JSONL baseline
(`b5d57ff`), not bsqlite. See [BENCH.md](BENCH.md) for the separate
bsqlite measurements on GitHub Actions; the runs are not like-for-like.

| | Blood (JSONL baseline) | Ours |
|---|---|---|
| Repo / commit | `zulcoding/mailbox-blood` `feat/json-sse-live` `b5d57ff` | `zulcoding/mailbox` main `26cb30db` (merge PR #32) |
| Stack | Blood 0.0.24 (`#65b46083`), `pkg/http` Exchange + SseHub, hand-rolled JSON-RPC 2.0, JSONL append/scan storage | Python 3.12 + FastMCP streamable HTTP + SQLite WAL (official `server/Dockerfile`) |
| Auth in fixture | one dummy Bearer token | scoped dummy principals alice/bob, Bearer, `send_to` allowlist |
| Session | stateless JSON-RPC per request | stateful MCP session, initialized once per connection and reused |
| Fixture | 1000 seeded messages to bob, body 64 B | same seed via `post_message` API |
| Loadgen | Python stdlib keep-alive, same container, n=1000/cell | same style, same container, n=1000/cell |

Corrections to the original brief: ours is **Python/FastMCP, not Bun**;
landing/icon PR #35 and logo PR #36 are still **open, not in main**, so
main has no landing page/icon/PWA. File attachments are in main (PR #7).

## Numbers (terukur, relative only — shared 2-core Oracle host)

| op | Blood JSONL c1 p50/p99 | Ours c1 p50/p99 | Blood JSONL c10 p50/p99 | Ours c10 p50/p99 |
|---|---|---|---|---|
| healthz | 0.104 / 0.224 ms | 0.467 / 1.059 ms | — | 3.132 / 11.726 ms |
| post_message 64 B | **0.643 / 0.863 ms** (1522 rps) | 2.862 / 6.355 ms (306 rps) | **6.715 / 14.993 ms** (1305 rps) | 28.0–35.2 / 191–291 ms (233–294 rps) |
| read/list limit=5 @1000 msgs | **1.098 / 1.506 ms** (896 rps) | 2.993 / 5.734 ms (313 rps) | **8.034 / 16.401 ms** (list, 1104 rps) | 33.689 / 73.327 ms (@3000 msgs, 276 rps) |
| SSE post→event | **0.542 ms median**, max 1.100 (10 posts, incl. post RTT) | 4.495 ms p50, 9.711 p99 (20, incl. post RTT) | — | — |
| binary / image | **1.06 MiB** binary | 188.2 MiB image | | |
| RSS idle / after bench | **2.2 / 4.0 MiB** | 50.6 / 60.6 MB | | |
| startup → ready | **~29 ms** (process spawn → healthz) | 1.37 s (container start → ready; restart 1.83 s) | | |
| restart persistence | PASS (acked msg readable) | PASS (4020 msgs before/after) | | |
| storage | JSONL append/scan, no SQLite index | SQLite WAL indexed; 6.19 MB @4020 msgs incl. uncheckpointed WAL | | |

Caveats: same-box loadgen on a shared host (loadavg ~0.1–2.1 during runs),
so treat ratios as directional, not absolute. Both SSE timers start
before the synchronous post call, so both include the post round-trip.
Startup is not like-for-like: Blood is process spawn → healthz, ours is
container start → ready. Bench cells that fail or complete short are
now rejected as failures instead of printing numbers (these runs
completed full n=1000). Both
sides serialize at c10 (Blood: reactor-thread handler; ours: single
uvicorn + process-wide DB lock) — throughput stays flat, latency ~10× c1.
Ours' own DB write is only ~0.1 ms (`write_avg_ms`); most of its post
latency is framework/auth/session framing/serialization.

## Feature matrix

| feature | Blood (4 tools) | Ours (15 tools) |
|---|---|---|
| post / read / list / ack | yes (ack idempotent) | yes (+ batch ack, acted/done status) |
| JSON-RPC errors / batch / notifications | yes, full `-32700`…`-32603` | via FastMCP |
| SSE live + heartbeat + recipient filter | yes (Exchange/SseHub) | yes (per-recipient cap, slow-consumer drop) |
| Auth | dummy per-principal verifiers, `send_to`, scoped inbox/SSE, `act_as`, principal-bound sessions | per-principal secret, `send_to` allowlist, own-inbox-only, `act_as` delegation |
| Dedupe | no | `command_id` (409 on payload conflict) |
| Threading / get_message | no | parent/thread_id pair-scoped, `get_message` |
| Attachments | no | upload/download per-file tokens, sha256, expiry |
| Webhook events | no | signed delivery + retry/backoff, SSRF checks |
| Slack tools / auth-usage inventory | no | yes |
| Search / tags | no | no |
| Landing / icon / PWA | no | not in main yet (PR #35/#36 open) |
| MCP transport | hand-rolled JSON-RPC over HTTP (`pkg/mcp` is stdio-only) | FastMCP streamable HTTP, stateful sessions, SSE-framed |

## Verdict

The JSONL-era Blood baseline wins the measured performance/footprint comparisons: ~4.5× post and
~2.7× read at c1, ~4–5× at c10 with far better p99, ~177× smaller
artifact, ~20× less RSS, ~47× faster startup, faster SSE delivery. But
this is a 4-tool kernel against a 15-tool product: ours spends its
latency on principal auth, session framing, dedupe, threading and an
indexed SQLite write — the parts that make it safe to run for real
agents. Neither side scales throughput at c10 today.

## What Blood still needs to replace the live mailbox (priority order)

Per-principal auth and indexed storage are implemented for dummy data;
these are not evidence of production readiness. Remaining work:

1. Profile SQLite admission and measure a persistent connection (see [BENCH.md](BENCH.md)).
2. `command_id` dedupe, `get_message`, threading, ack batch/status.
3. Real-client MCP transport/session compatibility (Dot/Gemini connectors).
4. File attachments + signed webhook events.
5. TLS/proxy story, data migration, observability.
6. Parallel handlers (WorkerPool + storage locking).

Spike-only. No deploy, no live replacement without Rizky's explicit GO.
