# bsqlite storage bench

Slice: replace JSONL storage with `pkg/bsqlite` (WAL,
`synchronous=FULL`, bound statements, transactional id counter,
open-per-tool-call connections). Blood 0.0.24 pinned.

Method (`bench_storage.py`, stdlib only, also run in CI, using explicit
legacy fixture auth): for each
fixture size, seed that many messages to `bob` (body 64 B) as JSONL,
start the server on loopback with a fresh database +
`MAILBOX_BLOOD_IMPORT_JSONL`, warm up (import included), then
measure `read_inbox(limit=5)`, `list(limit=5)`, `post_message`
(body 64 B) at concurrency 1 (n=200) and 10 (n=500), fresh HTTP
connection per request, Python loadgen on the same box. Read/list
run before post, so the fixture size is exact for reads; post adds
n rows. Handler is serialized (`WorkerLane.None`), so c10 latency
≈ 10× c1 with flat rps is expected, as in the JSONL bench.

Measured 2026-12-28 on a GitHub Actions `ubuntu-24.04` runner
(shared, noisy — relative numbers only) at commit `fcebc37`,
CI run 52151603073. Local VM could not compile bsqlite (OOM under
parallel agent load), so no local numbers are claimed.

| fixture | op | c1 p50 | c1 p99 | c1 rps | c10 p50 | c10 p99 | c10 rps |
|---|---|---|---|---|---|---|---|
| 1k (db 245,760 B) | read_inbox limit=5 | 1.631ms | 3.942ms | 582 | 15.467ms | 33.076ms | 611 |
| 1k | list limit=5 | 1.605ms | 15.662ms | 503 | 15.753ms | 22.198ms | 618 |
| 1k | post_message body64 | 1.921ms | 7.130ms | 491 | 18.774ms | 25.137ms | 520 |
| 10k (db 1,363,968 B) | read_inbox limit=5 | 3.525ms | 7.186ms | 274 | 34.039ms | 49.402ms | 285 |
| 10k | list limit=5 | 3.499ms | 8.654ms | 273 | 33.095ms | 64.136ms | 290 |
| 10k | post_message body64 | 3.065ms | 45.803ms | 270 | 30.528ms | 63.707ms | 307 |

Reading: correctness/viability passes (WAL, bound statements,
transactional ids, import, fail-closed — regression 141 checks),
but latency still grows ~2× from 1k→10k rows despite indexed
queries. Per-open bsqlite admission is a candidate cost: each call
opens a fresh connection to keep re-read-per-request and recovery
semantics. The run with the schema fast path measured 10k read p50
3.525ms and post p50 3.065ms, versus 5.394ms and 5.041ms in an
earlier CI run. These cross-run numbers do not isolate admission,
the fast path, or runner noise. A next experiment is to profile opens
and compare with one persistent connection in layer state,
accepting that external file replacement/corruption then needs a
reopen policy; `open_rw_trusted` would also skip admission but
weakens corrupt-database fail-closed, so it was not used.
JSONL-era comparison (different platform, Oracle arm64, 1k
fixture): read/list c1 p50 ~1.10ms, post 0.64ms — see README.md.

## Slice #6: principal auth active

Run `python3 smoke_bench.py --principals ./mailbox-blood 100`. This uses a
fresh loopback fixture with three policies, a one-row Bob inbox for read,
and one reused HTTP connection per cell. No MCP session header. Example
x86-64 local run, Blood 0.0.24 release build (`--opt 3`):

| c1, 100 requests per cell | p50 | p99 | req/s |
|---|---:|---:|---:|
| Authenticated ping | 0.112 ms | 0.492 ms | 7,552 |
| Bob reads own inbox (`limit=5`) | 0.590 ms | 1.133 ms | 1,582 |
| Alice posts 64 B to Bob | 1.283 ms | 1.991 ms | 759 |

This is a short end-to-end smoke benchmark, not a measurement of isolated
auth overhead or a comparison to the seeded storage cells above.
