# MCP client compatibility — mailbox-blood

Spike only, dummy token, loopback. Never point this at the live
mailbox (`mailbox.rizeva.my.id`) or its data/secrets.

## Honest status

**No real client has connected to this server yet.** What exists is
`compat_probe.py`, a simulator that impersonates the *wire behaviour*
MCP clients are specified to have, run against disposable loopback
instances with a dummy token. It is not Dot, Gemini, ChatGPT or Muse
live, and passing it does not prove any of them can connect. Real
proof needs a dummy staging endpoint reachable by the real client,
which is an external-staging decision for Rizky (see last section).

Spec basis: MCP Streamable HTTP transport + lifecycle, revisions
2025-03-26 and 2025-06-18
(<https://modelcontextprotocol.io/specification/2025-06-18/basic/transports>).

## What the server implements now

- **Version negotiation**: `initialize` echoes a supported
  `protocolVersion` (2025-06-18, 2025-03-26, legacy 2024-11-05);
  an unsupported version negotiates to the latest supported
  (2025-06-18) per lifecycle rules — the client disconnects if it
  cannot speak that. Missing/non-string `protocolVersion` is
  `-32602`, no session issued. `capabilities`/`clientInfo` are
  accepted leniently.
- **Sessions**: a successful single-message `initialize` returns
  `Mcp-Session-Id: mb-<128-bit random hex>` (visible ASCII) plus
  `MCP-Protocol-Version: <negotiated>`. An unknown, terminated or
  expired session id gets **404**, including on `initialize`, POST,
  GET, DELETE and new `/events` subscriptions that carry it. Check
  expiry before ownership: another principal's expired id also gets
  **404**. The client re-initializes **without** the id attached. An
  `initialize` carrying the caller's own *live* id re-issues fresh
  and leaves the old session alone. A live session owned by another
  principal or auth mode returns **403** with no issuance or
  termination; a delegated tool identity never transfers session
  ownership. A known session whose
  `MCP-Protocol-Version` header differs from the negotiated
  version gets **400** — live-id `initialize` included, with no
  session issued. A session-store I/O failure or corrupt
  record (including a truncated/malformed persisted id in a
  creation record or tombstone, which must never resurrect a
  terminated session or fake an unknown one, and
  lifecycle-inconsistent histories — duplicate creation,
  creation after termination, termination without creation,
  duplicate termination — and malformed timestamps, validated
  over the whole history before lookup, append or compaction)
  is **500** with JSON-RPC `-32603` preserving each identifiable
  request id, never 404 — the client
  must not discard a possibly-live session for a storage outage,
  and a still-live id works again once the store is restored
  (probe `[store]` + regression section 13).
  Sessions survive restart in `<data>.sessions`. New records are
  `+<id> <version> <owner-or-dash> <created_unix_secs> <expires_unix_secs>`
  and `-<id> <terminated_unix_secs>`; `-` in the owner field means no
  principal. Timestamps are canonical ASCII unsigned decimal (no leading
  zeros except `0`); the deadline must be 1..31536000 seconds after
  creation. Only creation timestamps for ids without tombstones have
  a wall-skew limit: more than 300 seconds ahead is corruption.
  Terminated pairs stay terminated after clock rollback, but termination
  more than 300 seconds before creation is still corruption.

  `MAILBOX_BLOOD_SESSION_TTL_SECS` defaults to `604800` (7 days),
  accepts canonical ASCII decimal `1..31536000`, and invalid values
  (including empty or non-UTF-8) prevent startup. New sessions store
  creation plus the TTL at issuance and expire at `now >= expires`,
  independent of later TTL changes. Pre-fix four-field records derive
  their deadline from creation plus the current TTL until expiry is
  recorded or they are pruned. Legacy two- and three-field creation
  records never expire; one-field tombstones are still accepted.

  Lookup durably records expiry with a tombstone before returning 404.
  Issuance also sweeps all expired ids without tombstones, except ids
  pruned in that write. A failed expiry write is a store failure
  (**500**/`-32603` for requests with replies), never a 404 or a live
  session. Repeated 404s for a tombstoned id do not write. Raising TTL
  cannot revive tombstoned or pruned ids, or extend a persisted deadline.
  Lowering TTL can permanently expire four-field sessions on lookup or
  issuance; it is not a reversible knob. Existing `/events` streams are
  not closed by expiry; the check may record expiry at subscription time.

  Do not roll the clock back across a deadline. Rollback before any
  post-deadline lookup of that id or issuance sweep can delay expiry
  (and excessive future skew in an unterminated record can make the
  store unavailable). Rollback cannot undo a recorded expiry or prune.
  For a mistaken expiry decision, re-initialize without the old id;
  there is no un-expire operation. Offline sidecar repair is manual.
- **Compaction**: on issuance, if the validated sidecar has **more
  than 512 records** and something can be dropped, keep the exact bytes
  of retained records in order. An expired creation can be dropped
  directly. A terminated pair can be dropped only after a full current
  TTL from its timed tombstone and, if creation is timed, once its
  persisted deadline has passed (five fields) or it has aged a full
  current TTL (four fields). Keep untimed tombstones and untimed live
  records. No background task; the threshold is not a hard cap. Id
  allocation checks the complete pre-prune history; after pruning,
  non-reuse relies on 128-bit random ids, not a permanent list.
  The sidecar must be a regular file, owned by one server instance.
  Durable writes for expiry or compaction stage a `0600` file, flush
  it, atomically rename it and flush the parent directory. An issuance
  rewrite includes the sweep tombstones before the creation record. On
  failure no id is returned; before rename the old file stays intact.
  A post-rename directory flush failure can leave the replacement in
  place, including a new record whose id was not disclosed. A tombstone
  or missing id in a non-empty history is not acknowledged with 404
  until the parent flush succeeds, even after restart. Append-only
  issuance against non-empty history also requires this barrier; a new
  rewrite performs its own parent flush. If the directory cannot be
  opened for sync (e.g. Linux mode `0300` for a non-root owner), these
  operations fail closed with `500`/`-32603` until permissions recover.
  Existing live lookups do not change or acknowledge a disposition and
  need no barrier. Missing/empty history has no rewrite to recover and
  still returns 404 for an unknown id. Ordinary appends, including
  DELETE, do not fsync their file data. Corrupt history is never rewritten.
  The previous four-field reader rejects five-field records. Back up
  the sidecar for a rollback; restoring an older snapshot may discard
  later terminations and revive those sessions, so do not silently reuse
  it as authoritative session history.
- **Missing session id**: by default a request without
  `Mcp-Session-Id` is still served (legacy stateless CLI/daemon
  behaviour, and what `smoke_bench.py`/`regression.py` use).
  `MAILBOX_BLOOD_REQUIRE_SESSION=1` makes it **400** as the spec
  recommends for session-requiring servers. Which mode a real
  deployment should use is unproven until a real client is tested.
- **`notifications/initialized`** (and any notification): **202**,
  no body, session validated first (unknown session → 404, not 202).
- **GET /mcp**: **405** with `Allow: POST, DELETE, OPTIONS` — no
  server-initiated MCP SSE stream. Live mailbox events exist only
  on the non-MCP `GET /events` stream; MCP clients will not see
  server notifications/requests. A GET whose `Accept` refuses
  `text/event-stream` gets 406 first.
- **DELETE /mcp**: terminates the session (**204**); reuse or
  re-DELETE gets 404; no session id gets 400. DELETE carries no
  Accept requirement (JSON-only, combined, absent, and even
  refuse-everything Accept all terminate); only GET carries the
  SSE Accept check.
- **`MCP-Protocol-Version` header**: unsupported value → **400**;
  absent → assumed 2025-03-26 per spec and allowed.
- **Accept**: POST must allow `application/json`, GET must allow
  `text/event-stream`, else **406** — POST responses are JSON
  only, never an SSE stream, so `Accept: text/event-stream` alone
  is refused rather than answered with JSON the client said it
  cannot take. The most specific matching media range decides
  (exact > `type/*` > `*/*`): `application/json;q=0, */*;q=1`
  refuses JSON and `application/json;q=0.5, */*;q=0` allows it, in
  either order; repeated Accept fields combine into one list.
  Parsing is structural and quote-aware (RFC 9110 §12.5.1 +
  §5.6.6): `q=1.`/`q=0.` are valid qvalues, OWS is allowed around
  `;` and an empty parameter slot (`application/json;`) is
  grammatical, but whitespace around `=` is malformed
  (`q = 0.5`, `q= 0.5`, `q=0. 5` all 406), as is a valueless
  parameter; a duplicate `q` or other duplicate parameter, and a
  malformed range anywhere in the list fail closed;
  commas/semicolons inside a quoted parameter never invent a
  media range. RFC 9110 removed accept extensions: `q` is the
  weight wherever it appears and every other parameter is a
  media-type parameter regardless of position, so both
  `application/json;profile="example";q=0, */*;q=1` and
  `application/json;q=0;profile=example, */*;q=1` allow plain JSON
  via the wildcard (our representation carries no such parameter),
  while `application/json;q=1;profile=example` alone does not
  match plain JSON; empty list elements are ignored. Contradictory
  same-specificity ranges, empty, and non-UTF-8 Accept also fail
  closed (406). Absent Accept is allowed for
  legacy clients. Non-JSON `Content-Type` on POST → **415**
  (`application/json; charset=...` is fine). The singleton
  `Content-Type` is parsed as ONE complete media type, server
  and validators alike: an unquoted list separator
  (`application/json; charset=utf-8, text/plain`), a bare or
  duplicate parameter, whitespace around `=`, or an
  unterminated quoted value is **415** with no session issued
  or appended, while a quoted comma/semicolon parameter
  (`note="a,b;c"`) is data and stays valid. Only SP/HTAB count
  as HTTP OWS around the separator (server and response
  validators alike): an NBSP there is malformed, never trimmed
  away, and parameter/media tokens are validated before ASCII
  case folding.
- **Origin** (DNS-rebinding defence): absent Origin (non-browser
  client) allowed; present Origin must be loopback
  (`127.0.0.1`/`localhost`/`[::1]`, any port, http/https) or an
  exact non-blank `MAILBOX_BLOOD_ALLOWED_ORIGINS` entry, else
  **403** (including `Origin: null` — the opaque serialized
  origin is rejected BEFORE the allowlist lookup, so an operator
  allowlist entry literally `null` cannot override it; asserted
  on preflight and authenticated initialize with `null` plus a
  real entry configured — empty Origin — blank
  allowlist entries never match it — duplicate Origin in any
  combination, and non-UTF-8 Origin; the raw header block is
  parsed because the library lookup returns only the first field
  and reads non-UTF-8 as absent). The same duplicate/non-UTF-8
  fail-closed rule applies to the singleton `Authorization`
  (401), `MCP-Protocol-Version` (400), `Mcp-Session-Id` (400),
  and `Content-Type` (415) headers. Allowed origins get CORS echo
  + `Access-Control-Expose-Headers: Mcp-Session-Id,
  MCP-Protocol-Version` + `Vary: Origin` — asserted on the
  initialize response that issues the session, not just later
  calls — and `OPTIONS /mcp` preflight answers 204 with the full
  required method/header sets. Behind a TLS-terminating proxy the
  real browser origin must be allowlisted explicitly.
- **Auth**: dummy per-principal Bearer verifiers with scoped sender,
  recipient, ack, and live SSE access ([policy and setup](README.md#dummy-principal-configuration)).
  Unauthenticated calls get **401** with `WWW-Authenticate: Bearer`;
  authorized transport with a denied tool action returns HTTP **200**
  and MCP `isError:true`. Explicit shared-token fixture mode retains
  the prior `tools/list` schemas and is disabled when principals are
  configured. No OAuth 2.1 / protected-resource metadata.
- **Batches**: still accepted (2025-03-26/legacy affordance;
  2025-06-18 bodies are a single message). A batch never issues a
  session, even if it contains `initialize`. On session-store
  failure a batch keeps its shape: a response array with one
  `-32603` per identifiable element (exact per-request ids),
  notification elements get no entry, and nothing executes; an
  all-notification POST (single or batch) is **202** with no
  body and is not executed against the unvalidated session.

## Per client type

### ChatGPT / Dot connector (remote MCP connector)

- Spec requires: HTTPS endpoint, Streamable HTTP POST initialize →
  notifications/initialized → tools/list → tools/call, session and
  protocol-version headers echoed, GET stream or 405, DELETE
  tolerated. Hosted connectors typically also expect OAuth 2.1
  discovery (protected-resource metadata + authorization server)
  unless a static bearer/header auth option is offered.
- Proven by simulator: negotiation, session issue/validate/404,
  202 notification, tools/list/call under a session, GET 405,
  DELETE 204, header validation, 401 shape.
- Still needs real staging: whether the connector accepts a static
  bearer token at all vs demanding OAuth; TLS/proxy behaviour;
  timeouts on GET 405; tool-schema acceptance; whether it sends
  `Origin` and from where (allowlist entry would be needed).

### Gemini (remote MCP / function-calling bridge)

- Spec requires: same Streamable HTTP lifecycle as above; Gemini
  surfaces vary (API MCP support vs app connectors), and auth
  expectations differ per surface.
- Proven by simulator: same wire behaviours as above.
- Still needs real staging: which Gemini surface, its auth model,
  whether it requires the GET SSE stream (we 405), and its
  protocol-version offer (negotiation covers 2025-03-26/06-18).

### Muse connector (custom connector / remote MCP)

- Spec requires: Streamable HTTP endpoint, OAuth or header auth
  depending on connector configuration, session/header echo.
- Proven by simulator: same wire behaviours; CORS preflight +
  exposed session header for browser-based flows.
- Still needs real staging: connector auth configuration, Origin
  value to allowlist, GET 405 tolerance, tool result rendering.

### CLI / daemon (local scripts, mailbox watcher, curl)

- Spec requires: nothing beyond POST JSON-RPC; local clients often
  skip initialize/session entirely.
- Proven by simulator + existing suites: stateless default mode
  keeps `smoke_bench.py`/`regression.py` working unchanged; strict
  mode available via `MAILBOX_BLOOD_REQUIRE_SESSION=1`.
- Still needs: nothing external — this is the only client type
  fully exercised today, and only by our own scripts.

## Running the probe

```sh
blood check && blood build --release --opt 3 -o mailbox-blood
python3 compat_probe.py ./mailbox-blood     # spawns dummy loopback
                                            # instances, default+strict
                                            # + identity + restart
python3 compat_probe.py http://127.0.0.1:18110 dummy-token
                                            # already-running DUMMY only
```

Binary mode is **372 checks** at this head (132 default + 132
strict + 20 harness self-tests + 8 occupied-port identity + 10
restart persistence + 22 session-store
failure/corruption/inconsistent-history/batch + 3 opaque-Origin
allowlist-override + 24 URL-mode validation/token/replacement +
20 principal/session checks + 1 assertion floor; the probe prints
its exact count, `RESULT ALL PASS (372 checks)`, and literal floor constants
(`EXPECTED_PROBE_CHECKS`/`EXPECTED_TOTAL_CHECKS`, independent of
the run) fail it if a shared assertion is removed). Spawned instances use free
loopback ports and prove listener ownership before sending any
request: the sole LISTEN socket on the port (`/proc/net/tcp`) must
belong to the spawned child (`/proc/<pid>/fd`); while it is absent
or foreign — including a child delayed 0.8s before binding, the
deterministic identity fixture — nothing is sent, the bind-failed
child exits, and the attempt retries on a new port with the
occupier's data/session files byte-identical. Only then does
initialize run, and it must record in the instance's own
`.sessions` file. Writes are additionally bound to the verified
instance by a unique random token per spawned instance (only that
child knows it — the URL-mode fixture included, no shared
constant): a replacement that acquires the port after the
ownership proof answers 401 and records nothing, exercised
end-to-end in URL mode against a replacement on the same port
with neither store changing — proven by a structured
`--expect-unauthorized` verdict (observed 401, no session
issued), so an unrelated CLI failure before any connection
cannot pass, and the original fixtures are removed in a finally
covering replacement construction/startup interruption.
Spawned instances register for
cleanup before starting, so KeyboardInterrupt during startup
kills the child and removes its fixtures; SIGINT is blocked
across spawn until the child handle is stored, so an interrupt
delivered before `Popen` returns cannot orphan it either. The
SIGINT self-tests install/restore a known handler and mask, so
they also pass under normal background shell execution (which
inherits SIGINT as ignored). Whole-history session validation
uses a keyed lifecycle index (near-linear): a regression seeds
8,000 terminated sessions plus one live session and asserts
ping, terminated reuse, healthz, and fresh initialize all
complete well under the quadratic predecessor's ~8.7 s. The
346-check regression suite also verifies TTL startup refusal, expiry
on all session routes, legacy/ownership behavior, non-revival after a TTL
raise or clock rollback, corruption without mutation, byte preservation
through compaction, staging and post-rename parent-sync failures
(with retries and restart), and the deletion-time tombstone receipt.
Permission fixtures explicitly skip only when run locally as root;
CI requires non-root and the unskipped result count.
Initialize assertions are exact (HTTP status, mutually
exclusive success/error envelopes — never `result` alongside
`error` — correlation id with exact JSON type — boolean
`true` never satisfies integer `1`, nor `42.0` integer `42` —
negotiated version in body and singleton header, required
`capabilities`/`serverInfo` on every success path, singleton
fresh session id against the fixture's complete issued history
(terminated and seeded ids included) with the returned id
proven usable on EVERY successful initialize path — shared
probe, startup identity (exact recorded version + ping under
the advertised version), restart initial/sibling/final
re-initialize, store fixtures, and every regression fixture
including unsupported-version fallback and
re-initialize-without-id — by a ping whose result is exactly
the empty object with singleton JSON media, singleton
complete `application/json` response media type (also on
session-bound tool post/read responses), central
rejected-initialize validation (status, media, exact id,
error code, no `result`, no issuance; transport refusals
separate), always on the current response body. All response
JSON is decoded rejecting duplicate members at any nesting
(envelopes, nested error/result, tool-result text, ghost
inbox), and every successful JSON body is asserted exactly —
the exact tools/list body (negotiated, surviving-session, and
first-restart paths included), exact ping/healthz bodies, and
the complete tool content shape (exactly one text item;
an appended null item, an image-typed block, or extra
result/item members fail store-recovery evidence) — so a
conflicting first duplicate member cannot pass a status-only
check anywhere; harness mutation self-tests pin all three
validators. Media-type parsing on server and validators
treats only SP/HTAB as HTTP OWS — an NBSP before a parameter
is malformed (415 request / rejected response), tokens are
validated before ASCII case folding. Restart persistence
proves DELETE itself wrote the tombstone (pre-DELETE sidecar
bytes preserved verbatim plus exactly `-<sid> <unix-seconds>` appended;
removing only the creation record fails). Regression also deletes an
aged live id and requires the timestamp to fall inside the observed
DELETE interval, not at issuance. The restart probe carries a live
sibling across the second restart, and compares the session
sidecar prefix, so tombstone persistence cannot be confused
with complete history loss.
Startup distinguishes retryable listener-acquisition failure
(before ownership, nothing sent) from protocol failure after
ownership (healthz/identity initialize/session recording),
which is never retried against the already-mutated store —
a first-response-only invalid initialize fails startup, as
does a startup record whose recorded version was rewritten
away from the negotiated version. The
notification 202 body is asserted exactly empty, tool results
require `isError` exactly false, the session-bound post uses
a unique per-run marker (stale inbox evidence cannot confirm
it) with strict field types on both the posted and confirming
inbox records (restart included), and store recovery requires
the confirming read's own HTTP 200 plus a byte-identical
message file across the broken-store notification,
and raw fixtures send the canonical `Host: 127.0.0.1:<port>`
authority like ordinary requests. Inherited
`MAILBOX_BLOOD_REQUIRE_SESSION`, `MAILBOX_BLOOD_ALLOWED_ORIGINS`
and `MAILBOX_BLOOD_SESSION_TTL_SECS` are cleared for spawned fixtures. URL mode
accepts only the canonical `http://127.0.0.1:PORT[/mcp]` form,
matched against the whole original string — any other
scheme/host/path, path parameters (`/mcp;tenant=staging`), empty
or non-empty query/fragment, userinfo, or missing/non-canonical
port is rejected before any request is sent (negative fixtures
aim at a counting listener proving zero connections, plus
byte-identical files) — runs the 132
default-mode checks only, uses its CLI token for raw fixtures
too, and the parent credits the sub-run only when it reports
exactly the independent expected assertion count (a
zero/shortened sub-run fails). Standalone URL mode cannot see
pre-existing store history, so its freshness claim is only
"unseen earlier in this run" (labeled as such); in binary
mode the parent additionally proves the sub-run's observed
session ids are exactly the ids created in the sidecar during
that run, so substituting a pre-existing live or recycled id
fails even though it would ping successfully.

## What a real-client proof would take (Rizky gate)

1. A disposable staging host with HTTPS, dummy token, dummy data —
   explicitly not the live mailbox, its data, or its secrets.
2. Rizky approval to expose that endpoint externally and to
   configure it in the real client (ChatGPT/Dot, Gemini, Muse).
3. Per client: initialize → tools/list → post/read/ack round-trip,
   session reuse across calls, reconnect after DELETE/404, and a
   note of the exact protocol version + auth mode that worked.
4. Only then update this file from "simulator" to "proven", per
   client, with dates.

Until then: **simulator-proven wire compat, zero real clients.**
