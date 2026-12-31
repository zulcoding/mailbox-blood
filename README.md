# mailbox-blood

Experimental mailbox MCP server in the Blood language. Spike only — Blood is
pre-alpha (0.0.24 tested, #65b46083), TLS/crypto unaudited, adoption WATCH.
The live mailbox stays on Python/FastMCP + SQLite (mailbox.rizeva.my.id);
this never touches it. Head-to-head numbers: [COMPARE.md](COMPARE.md).
CI note: GitHub CI downloads the pinned, checksummed Blood v0.0.24
Linux x86-64 release archive (sha256 verified in the workflow; the
upstream installer tracks HEAD and is not used), then runs
`blood check`, release build, seeded smoke/bench, restart persist-check,
`regression.py` and `compat_probe.py`, including disposable principal fixtures.
Historical performance numbers below are Oracle arm64.

## What it does

MCP over HTTP (JSON-RPC 2.0, hand-rolled on `pkg/http` `http.Exchange` +
`http.SseHub.Memory`):

- `GET /healthz` — no auth
- `POST /mcp` — Bearer auth; methods `initialize`, `ping`, `tools/list`,
  `tools/call`, `notifications/*`. In principal mode the tools are:
  - `post_message(recipient, subject, body, sender?, act_as?)` → stored
    `{id,sender,recipient,subject,body,acked:false}` and SSE `message` event
  - `read_inbox(recipient?, limit=20, act_as?)` → latest messages (with
    `acked`) + total count for one inbox
  - `list(recipient?, limit=20, act_as?)` → summaries for one inbox
    (id/sender/recipient/subject/acked)
  - `ack_message(id, act_as?)` → `{id,acked:true}` (idempotent, `already:true`
    on repeat); publishes SSE `ack` on the first successful ack
- `GET /mcp` — **405** (`Allow: POST, DELETE, OPTIONS`): no server-initiated
  MCP SSE stream; `DELETE /mcp` terminates a session (**204**);
  `OPTIONS /mcp` is CORS preflight for browser clients
- `GET /events` — Bearer auth; **live** SSE stream (`Outcome.Sse` +
  `SseHub` subscribe/publish). In principal mode an absent filter means your
  inbox only; `?recipient=<name>` can select your own or an explicitly
  delegated inbox (one inbox per stream). The filter is percent-decoded;
  bare, empty, undecodable or duplicate `recipient` is `400`. Heartbeat comment
  (`: keepalive`) every `MAILBOX_BLOOD_HEARTBEAT_MS` (default 15000).
  Disconnect cleanup via `Exchange.on_close` → `SseHub.unsubscribe_all`
  (the runtime also unsubscribes closed streams).

### Dummy principal configuration

Set exactly one of `MAILBOX_BLOOD_PRINCIPALS` (inline JSON) or
`MAILBOX_BLOOD_PRINCIPALS_FILE` (path to a regular, non-symlink JSON file).
The config is read once at startup, max 64 KiB and 1–64 entries. Each entry
has `id`, required `token_sha256` (64 lowercase hex characters, SHA-256 of
exact bearer bytes, no prefix or newline), required `send_to` array and
optional `act_as` array (default `[]`). IDs are case-sensitive and match
`[a-z][a-z0-9_-]{0,63}`. Arrays can be empty, but their entries must be unique
configured IDs; `act_as` cannot name the caller itself. IDs and verifiers
must be unique; unknown or duplicate keys are rejected. The server retains
only binary digests and compares them with Blood's `std.crypto.ct_eq_fixed`.
These deliberately weak dummy fixture tokens are not for real credentials.

[`principal_fixture.py`](principal_fixture.py) emits the three example policies:

| Principal | Dummy bearer | `send_to` | `act_as` |
|---|---|---|---|
| alice | `dummy-principal-alice` | bob | — |
| bob | `dummy-principal-bob` | alice, carol | — |
| carol | `dummy-principal-carol` | alice | bob |

```sh
export MAILBOX_BLOOD_PRINCIPALS="$(python3 -c 'import json; from principal_fixture import principal_config; print(json.dumps(principal_config()))')"
# Or write the same JSON to a private fixture file and set MAILBOX_BLOOD_PRINCIPALS_FILE instead.
```

A configured principal source always wins: `MAILBOX_BLOOD_TOKEN` is never a
fallback, and a principal verifier may not match it or the old default
`dummy-token`. Empty, malformed, unreadable, or simultaneous principal
sources exit **2** before listening. With **neither** principal source set,
only an explicit nonempty `MAILBOX_BLOOD_TOKEN` enables legacy fixture mode;
no built-in default. Legacy keeps its original tool schemas, unrestricted
send/read/list/ack, and global `/events` when no `recipient` is supplied.
Never choose legacy mode for a principal-scoped data directory.

### Authorization and refusal behavior

- The effective identity defaults to the authenticated principal. A tool
  caller must pass `act_as` explicitly and have the exact grant (no chaining).
  `sender` defaults to that identity or must equal it if supplied. The
  **authenticated** principal's `send_to` still governs delegated posts.
  Read/list `recipient` defaults to the effective identity or must equal it.
  For ack, the stored message recipient must equal the effective identity;
  an argument cannot override stored ownership. A scoped ack never triggers
  first import; use a permitted read/list/post to import the fixture first.
- Missing, invalid, or duplicate bearer → HTTP **401** with
  `WWW-Authenticate: Bearer`. An authenticated caller using another principal's
  live session or an unauthorized `/events` filter → **403** with
  `{"error":"forbidden"}`. `/events` enforces Origin and checks any supplied
  MCP session, but does not require a session; delegation cannot use someone
  else's session on either route. Unowned legacy sessions must be re-initialized
  in principal mode; a principal session is likewise unusable in legacy mode.
- Tool policy denials → HTTP **200**, MCP tool result `isError:true`, text JSON
  `{"error":"forbidden"}`. Unknown and out-of-scope ack IDs return the same
  `isError:true` payload shape: `{"error":"message not found","id":N,"acked":false}`.
  Invalid arguments get JSON-RPC `-32602` when validation reaches them;
  an ungranted `act_as` is refused before checking other tool arguments.
  Denials don't allocate IDs, change durable message/ack state, append session
  records, or emit SSE events. The read-only ownership check for ack can still
  cause `pkg/bsqlite` to create or rebuild SQLite's transient `-shm` WAL index.
  Batch elements are authorized independently, not atomically as a batch;
  denied notifications have no response body and no side effects.

JSON-RPC 2.0 semantics:

- `-32700` parse error (non-JSON body, empty body, trailing data), id `null`
- `-32600` invalid request (`jsonrpc != "2.0"`, missing/non-string method,
  id not string/number/null, empty batch, non-object batch element)
- `-32601` method not found (only when the request has an id)
- `-32602` invalid params (params/arguments not an object, missing/unknown
  tool, missing/wrong-typed required fields, negative/non-integer limit)
- `-32603` internal error (storage read, write, or JSONL-import
  failure; a corrupt database or torn/invalid import file fails
  closed — never reads back as an empty mailbox)
- Batch arrays: response array in request order; notifications inside a
  batch get no response entry; an all-notification batch is `202` no body.
  On session-store failure a batch still gets a response array with one
  `-32603` per identifiable element (exact per-request ids, notifications
  get no entry, nothing executes); an all-notification POST (single or
  batch) is `202` no body and is not executed against the unvalidated
  session
- Notifications are defined by id absence only: executed, `202`, no
  body — including unknown-method notifications. An id-bearing
  `notifications/*` request is a regular request and gets `-32601`
  with its id. Structurally invalid requests
  still get `-32600` even without id (JSON-RPC 2.0 batch example)
- `id` string/number/null preserved exactly (raw JSON echoed)

MCP Streamable HTTP compat (2025-03-26 / 2025-06-18; full matrix and
per-client status in [COMPAT.md](COMPAT.md) — **simulator-proven
only, no real ChatGPT/Dot/Gemini/Muse client has connected yet**):

- `initialize` echoes a supported `protocolVersion` (2025-06-18,
  2025-03-26, legacy 2024-11-05); unsupported negotiates to
  2025-06-18; missing/non-string is `-32602` with no session issued
- Successful `initialize` issues `Mcp-Session-Id: mb-<128-bit hex>`
  + `MCP-Protocol-Version`; unknown, terminated or expired session → `404`,
  including an `initialize` carrying such an id (re-initialize
  without it; a live id re-issues fresh); session-store I/O
  failure/corruption (including truncated/malformed persisted
  session ids in creation records or tombstones, and
  lifecycle-inconsistent histories: duplicate creation, creation
  after termination, termination without creation, duplicate
  termination, malformed timestamps — validated over the whole history
  before any lookup/append/prune) → `500`/`-32603`
  preserving each identifiable JSON-RPC request id (batch
  elements included), never `404`/resurrection,
  and still-live ids recover with the store; protocol header unsupported
  or mismatching the negotiated session version → `400`
  (live-id `initialize` included, no session issued), absent
  header assumed
  2025-03-26. Missing session id is served by default (legacy
  stateless CLI/daemon); `MAILBOX_BLOOD_REQUIRE_SESSION=1` → `400`
- `notifications/initialized` → `202` (session validated first)
- `Accept` on POST must allow `application/json` (GET:
  `text/event-stream`) else `406` (POST replies are JSON, never
  SSE); most specific media range wins (`application/json;q=0,
  */*;q=1` → 406 either order), repeated Accept fields combine;
  parsing is structural/quote-aware RFC 9110 (`q=1.` valid, duplicate
  or malformed `q` anywhere fails closed, quoted parameters never
  invent ranges, parameters are media parameters regardless of
  position relative to `q` — no accept extensions — empty parameter
  slots grammatical, whitespace around `=` malformed);
  empty/non-UTF-8 Accept fails closed; DELETE has no
  Accept requirement; non-JSON `Content-Type` → `415`; absent
  Accept allowed for legacy clients
- `Origin`: absent allowed; present must be loopback or an exact
  non-blank `MAILBOX_BLOOD_ALLOWED_ORIGINS` entry else `403`
  (empty/duplicate/non-UTF-8 Origin included; same fail-closed
  rule for duplicate/non-UTF-8 `Authorization`,
  `MCP-Protocol-Version`, `Mcp-Session-Id`, `Content-Type`), with
  CORS echo/expose + preflight for allowed browser origins
- Sessions are file-backed (`<data>.sessions`) and survive restart with
  the same principal ID. Each new session stores an absolute deadline:
  creation time plus `MAILBOX_BLOOD_SESSION_TTL_SECS` at issuance, not time
  since last use. TTL defaults to `604800` (7 days); it must be canonical
  decimal `1..31536000` (no leading zeros) or startup fails. Pre-fix
  four-field records derive expiry from creation plus the current TTL;
  untimed legacy sessions never expire.
- Lookup records expiry durably before returning `404`, before checking
  ownership, including on DELETE and when opening `/events`. Expiry does
  not close existing streams. Issuance also records any expired ids it
  doesn't prune, in the same write as the new session. If that write fails,
  the session store fails closed (`500`/`-32603` for requests with replies).
  A rename can succeed before its parent-directory flush fails. For a
  non-empty sidecar, inactive or unknown ids and subsequent issuance
  still require a successful parent flush, even after restart. If the
  directory cannot be opened for sync, fix its permissions before those
  operations can succeed. Raising TTL cannot extend a stored deadline or revive a
  tombstoned or pruned id. Lowering TTL can permanently expire four-field
  sessions on the next lookup or issuance. Do not roll the clock back
  across a deadline: before any lookup or issuance sweep records the
  decision, rollback can delay expiry; afterwards, it cannot undo it.
  Re-initialize without the expired id; there is no un-expire operation.
- Issuance can prune a validated history above 512 records, keeping live
  sessions and any terminated pair that has not aged a full current TTL
  since termination or whose timed creation hasn't expired. Untimed
  tombstones are kept. This is a prune trigger, not a hard size cap. Ids
  still in history cannot be reissued; after pruning, non-reuse relies on
  128-bit random ids. See [COMPAT.md](COMPAT.md) for clock skew, durability,
  and how restoring an older sidecar can revive terminated ids.

Storage: `pkg/bsqlite` (pure-Blood SQLite) in WAL mode with
`synchronous=FULL`. `MAILBOX_BLOOD_DATA` is the database path
(default `mailbox.db`; an absent main file with no `-wal` or `-shm`
reads as an empty mailbox and is created on first write; missing
parent directories are created). Schema: `messages(id, sender, recipient, subject, body,
acked)`, `acks(id)` (ack records, including ack-before-message),
`meta(key, value)` (transactional `next_id` counter + import
marker); indexes on `(recipient, id)` and `(recipient, acked, id)`.
All statements are prepared with bound parameters; post/ack run in
`BEGIN IMMEDIATE` transactions and id allocation happens inside the
post transaction, so concurrent posters never share an id and an
acked id is never reused. Each tool call opens its own connection
(read-only for read/list except when import is pending); count and
page share one read snapshot. An existing zero-byte, schema-less, or
corrupt database, or a missing main file with a WAL sidecar, fails
closed with `-32603` instead of reading empty or being rebuilt. A
post also fails if `next_id` doesn't exceed every message and ack ID.
Restoring valid storage recovers without restarting. Sessions stay in
the separate `<data>.sessions` sidecar.

Legacy JSONL is import-only: set `MAILBOX_BLOOD_IMPORT_JSONL` to the
old file and it is imported once into a fresh database on first
storage access — ids and `acked` preserved, `{"ack" : 1}` spacing
and outer-whitespace records accepted, ack-only records push the id
counter past them. Parsing happens before the write lock; the import
checks the marker and target emptiness inside its transaction. Any torn/invalid
line, duplicate message id, or a non-empty target without an import
marker fails the whole import with `-32603` ("storage import
failed") and leaves no partial rows; fixing the file and retrying
recovers. After a successful import the marker makes re-runs with
the same path a no-op across restarts; pointing the env at a
different file afterwards fails instead of merging silently.
Port via `MAILBOX_BLOOD_PORT` (default 18110).

## Build (verified Oracle arm64, Ubuntu 24.04 container, clang 18)

```sh
blood pkg lock        # needs git on PATH
blood check           # ok
blood build --release --opt 3 -o mailbox-blood
python3 smoke_bench.py --principals ./mailbox-blood 100  # disposable principal smoke + bench
# Legacy compatibility smoke: unset both principal env vars before running.
python3 smoke_bench.py --seed /tmp/mb-fixture.jsonl   # 1000 msgs to bob
MAILBOX_BLOOD_TOKEN=dummy-token MAILBOX_BLOOD_DATA=/tmp/mb-fixture.db \
  MAILBOX_BLOOD_IMPORT_JSONL=/tmp/mb-fixture.jsonl \
  MAILBOX_BLOOD_HEARTBEAT_MS=1000 ./mailbox-blood &
python3 smoke_bench.py http://127.0.0.1:18110 dummy-token 1000
python3 regression.py ./mailbox-blood
python3 compat_probe.py ./mailbox-blood   # MCP compat simulator, dummy loopback
# restart with same env, then:
python3 smoke_bench.py --persist-check http://127.0.0.1:18110 dummy-token
```

Fresh-start notes: the bench asserts `count >= 1000`, so seed first;
the heartbeat assert waits 3 s for the `: keepalive` comment, so run
with `MAILBOX_BLOOD_HEARTBEAT_MS=1000` (server default is 15000).

Binary 1,116,352 B (1.06 MiB, already stripped; was 0.88 MiB before
Exchange/SseHub), RSS 2,220 KiB idle, 4,116 KiB after bench,
startup-to-healthz ~29 ms including process spawn + poll.

## Smoke (2026-12-27, Oracle arm64 container loopback)

`smoke_bench.py` asserts ~58 cases, all pass: healthz, 401s, initialize,
ping, tools/list (4 tools), post→read→list with `acked:false`, ack →
`acked:true` in read+list, ack idempotent + not-found `isError`, JSON-RPC error codes above except `-32603` (covered in
`regression.py`) (14 invalid-params shapes), id preservation
(string/number/null), notifications (202, side effect stored), mixed and
all-notification batches, id-bearing `notifications/*` → `-32601`
(single + mixed batch), live SSE (subscribe → post from another
connection → event; ack event; `: keepalive` heartbeat at 1 s test
interval; `?recipient=` filter both ways; disconnect then post OK), and
after kill+restart the smoke message is still readable with `acked:true`
(`--persist-check`).

SSE post→event latency (10 posts, same container): median 0.54 ms,
max 1.10 ms. The timer starts before the synchronous post call, so
this includes the post round-trip, not just event delivery.
`regression.py` (168 checks) covers torn-import rejection (ASCII and
mid-UTF-8) with fix-and-retry recovery, missing-newline import, ack-spacing id allocation,
outer-whitespace records, SSE recipient decoding (value and
key)/absent-vs-empty/bare/duplicate, storage read failure plus write
failure (append path) `-32603`, and the PR #2 header matrix (DELETE
Accept, Accept specificity/repeated fields, duplicate/non-UTF-8
Origin + protocol, blank allowlist, session/tombstone restart
persistence, RFC 9110 Accept structure, exact `Allow` tokens,
listener-ownership-before-write, temp-fixture cleanup, terminated-
on-initialize 404, session-store failure 500/-32603 + recovery,
repeated-field header assertions, exception-path server cleanup,
corrupt/truncated persisted session ids, live-id initialize
protocol mismatch, KeyboardInterrupt startup cleanup, batch
store-failure per-request ids + all-notification 202 without
execution, lifecycle-inconsistent history fail-closed, exact
initialize replies, canonical raw Host authority, SIGINT before
Popen returns, near-linear whole-history session validation
(keyed lifecycle index; 8,000-terminated + live scaling
regression), opaque `Origin: null` rejected before the allowlist,
exact initialize status/id-JSON-type/media-type on the current
response body (fixture initializations included), exactly-empty
notification 202 body, tool `isError` exactly false, SIGINT
self-tests under background (SIG_IGN-inheriting) execution,
complete singleton Content-Type parsing (unquoted list/malformed
parameters 415 with no session append, quoted commas valid,
NBSP is not HTTP OWS on server or validators — SP/HTAB only,
tokens validated before ASCII case folding),
mutually exclusive initialize envelopes with required
capabilities/serverInfo, central rejected-initialize validation,
freshness vs the complete terminated/seeded history with the
returned id proven usable on every successful initialize path
(startup identity exact recorded version + ping, restart
initial/sibling/final, store and regression fixtures incl.
fallback/re-initialize) via exact empty-object ping results,
duplicate JSON members rejected at decode (envelope, nested,
tool-result, ghost) with every successful JSON body asserted
exactly (exact tools/list body incl. surviving-session and
first-restart, exact ping/healthz, complete tool content shape
— appended null item or image-typed block fails), DELETE
proven by pre-DELETE sidecar bytes preserved plus exactly the
`-<sid> <unix-seconds>` tombstone appended (creation-removal-only fails),
live sibling + sidecar-prefix across the second restart
(tombstone != history loss), harness mutation self-tests for
all three validators, URL-mode observed ids proven
equal to ids created during the run by the binary-mode parent
(standalone URL freshness is unseen-in-run only),
recovery confirming-read HTTP 200 +
byte-identical message file,
independent assertion floor; CI runs both suites
under `pipefail` so a failed test process cannot pass via `tee`).
`regression.py` has 346 checks, including 91 for TTL, expiry, prune and
session durability. CI runs the directory-permission fixtures as non-root.
`compat_probe.py` binary mode is 372 checks (132 default + 132
strict + 20 harness + 8 occupied-port identity incl. delayed child,
first-response protocol-failure no-retry,
token-bound replacement, KeyboardInterrupt startup and SIGINT
before Popen returns + 10 restart
(shared issued-id history incl. startup ids) + 22 session-store
failure/corruption/inconsistent-history/batch + 3 opaque-Origin
allowlist-override + 24 URL-mode
validation/token/replacement (structured observed-401 proof,
original fixtures cleaned on every handoff path)
+ 20 principal/session + 1 independent assertion floor); both scripts print their exact
count and fail below their literal floor constants.

## Bench 2026-12-27 (JSONL era; bsqlite numbers in BENCH.md), measured at commit `b5d57ff` (fixture: 1000 seeded messages to bob, body 64 B;
read/list limit=5 run before post bench; Python loadgen same container)

| op | c1 p50 | c1 p99 | c1 rps | c10 p50 | c10 p99 | c10 rps |
|---|---|---|---|---|---|---|
| healthz | 0.104ms | 0.224ms | 8579 | — | — | — |
| read_inbox limit=5 | 1.098ms | 1.506ms | 896 | 8.078ms | 18.361ms | 1073 |
| list limit=5 | 1.096ms | 1.418ms | 893 | 8.034ms | 16.401ms | 1104 |
| post_message body64 | 0.643ms | 0.863ms | 1522 | 6.715ms | 14.993ms | 1305 |

n=1000 per cell; a repeat run reproduced every p50 within ~2%.
Caveats: same-box loadgen, shared Oracle host (other
bench containers running, load ~0.1–1.6) — relative numbers only.
`Exchange.handle` runs on the reactor thread (`WorkerLane.None`), so c10
latency ≈ 10× c1 with flat rps: the handler is serialized. Read/list are
O(file) per call (classify validates id + four string fields per
message line, extract fields only for the returned tail); post scans
for the maximum validated message/ack id, rereads before append, and
rejects a torn/invalid tail instead of appending onto it.

Previous slice (buffered SSE, 3 tools, no fixture): post c1 p50 0.341ms,
read p50 0.765ms on a ~1001-line file the bench itself had written.

## Gaps found

- **`pkg/mcp` exists but is stdio-only**: `mcp.Session` state machine +
  `mcp.stdio.Runner`; no HTTP transport in the 0.0.24 signatures, so the
  JSON-RPC layer here is hand-rolled.
- **`pkg/bsqlite` storage landed** (this slice): WAL, bound
  statements, transactional ids, JSONL import. Numbers and method:
  [BENCH.md](BENCH.md). Open-per-call admission cost is the thing to
  watch; a persistent connection in layer state is the next lever if
  it dominates.
- **Handler serialization**: `BodyPlan.Worker` + `WorkerPool` could
  parallelize `handle`, but storage appends/id allocation would need a
  mutex (and reads a shared cache or RwLock) to stay correct; not tried.
- No TLS (unaudited in Blood anyway), no OAuth, no server-initiated MCP
  stream (`GET /mcp` 405), no dedupe/threading, `limit` clamped
  at 10000. Real-client compat is unproven — see COMPAT.md.
- Rootless Podman port publish was not reachable from the Oracle host in
  the first spike; smoke/bench run on container loopback.

## Next slices

Persistent bsqlite connection (layer state) if open-per-call
admission dominates, WorkerPool parallel handlers with storage
locking, `pkg/mcp` Session reuse if an HTTP
transport lands upstream, backup/restore + checkpoint policy.
