# mailbox-blood

Experimental mailbox MCP server in the Blood language. Spike only — Blood is
pre-alpha (0.0.24 tested, #65b46083), TLS/crypto unaudited, adoption WATCH.
The live mailbox stays on Bun (mailbox.rizeva.my.id); this never touches it.

## What it does

MCP over HTTP (JSON-RPC 2.0, hand-rolled on `pkg/http` `http.App`):

- `GET /healthz` — no auth
- `POST /mcp` — Bearer auth (`MAILBOX_BLOOD_TOKEN`, default `dummy-token`);
  methods `initialize`, `notifications/initialized`, `ping`, `tools/list`,
  `tools/call` with tools:
  - `post_message(sender, recipient, subject, body)` → stored message with id
  - `read_inbox(recipient, limit=20)` → latest messages + total count
  - `list(recipient?, limit=20)` → summaries (id/sender/recipient/subject)
- `GET /events` — Bearer auth; one SSE-formatted event with the latest
  message (`text/event-stream`). Buffered single event, **not** a live stream
  (see gaps).

Storage: append-only JSONL file (`MAILBOX_BLOOD_DATA`, default
`mailbox.jsonl`), re-read on every request, so restart persistence is free.
Port is fixed at 18110 in this spike.

## Build (verified Oracle arm64, Ubuntu 24.04 container, clang 18)

```sh
blood pkg lock        # needs git on PATH
blood check           # ok
blood build --release --opt 3 -o mailbox-blood
MAILBOX_BLOOD_TOKEN=dummy-token ./mailbox-blood
python3 smoke_bench.py http://127.0.0.1:18110 dummy-token 1000
```

Binary 919,744 B (0.88 MiB, already stripped), RSS 2,816 KiB after bench.

## Smoke (2026-12-27, Oracle arm64 container loopback)

All pass: healthz 200, unauthenticated `/mcp` 401, `initialize`,
`tools/list` = `[post_message, read_inbox, list]`, post alice→bob then
`read_inbox bob` returns it (roundtrip), `list` summary, `/events` SSE frame,
and after kill+restart the message is still readable (JSONL persistence).

## Bench 2026-12-27 (c1 keep-alive, n=1000, Python loadgen same container)

| op | p50 | p99 | mean | rps |
|---|---|---|---|---|
| healthz (fixture baseline) | 0.140ms | 0.216ms | 0.147ms | — |
| post_message (append JSONL) | 0.341ms | 1.036ms | 0.368ms | 2713 |
| read_inbox limit=5 (parses 1001-line file) | 0.765ms | 1.016ms | 0.779ms | 1281 |

Caveats: single client, same-box loadgen, 1-core Oracle host shared with
other containers — relative numbers only. First version rewrote the whole
JSONL file per post: p50 4.422ms; switching to `Fs.open(.Append)` gave
0.341ms (13x). `read_inbox` is O(file) per call by design in this spike.

## Gaps found

- **`pkg/mcp` exists but is stdio-only**: `mcp.Session` state machine +
  `mcp.stdio.Runner`; no HTTP transport in the 0.0.24 signatures, so the
  JSON-RPC layer here is hand-rolled (~200 lines total program).
- **`pkg/bsqlite` exists** (`bsqlite.Database.open/open_rw`, prepare/bind/
  step) but was not tried; JSONL was enough for the spike. Next slice if
  storage matters.
- **True SSE streaming needs the Exchange API**: `http.App` handlers return
  a buffered `Response`. Live push requires `http.serve_exchange` with
  `Exchange`/`SseHub`/`WorkerLane`/`PipeLane` layers and `Outcome.Sse`
  (same family as the upstream llm-gateway example), not tried here.
- No TLS (unaudited in Blood anyway), no per-principal auth (one dummy
  token), no dedupe/ack/threading, ids are line counts, port not
  env-configurable yet.
- Rootless Podman port publish (`127.0.0.1:18110`) was not reachable from
  the Oracle host during the spike; smoke/bench ran on container loopback.

## Next slices

Exchange/SseHub live `/events`, `pkg/bsqlite` storage, per-principal tokens,
env port, `pkg/mcp` Session reuse if an HTTP transport lands upstream.
