# bsqlite storage bench

Slice: replace JSONL storage with `pkg/bsqlite` (WAL,
`synchronous=FULL`, bound statements, transactional id counter,
open-per-tool-call connections). Blood 0.0.24 pinned.

Method (`bench_storage.py`, stdlib only): for each fixture size,
seed that many messages to `bob` (body 64 B) as JSONL, start the
server on loopback with a fresh database +
`MAILBOX_BLOOD_IMPORT_JSONL`, warm up (import included), then
measure `read_inbox(limit=5)`, `list(limit=5)`, `post_message`
(body 64 B) at concurrency 1 (n=200) and 10 (n=500), fresh HTTP
connection per request, Python loadgen on the same box. Read/list
run before post, so the fixture size is exact for reads; post adds
n rows. Handler is serialized (`WorkerLane.None`), so c10 latency
≈ 10× c1 with flat rps is expected, as in the JSONL bench.

Numbers: filled in from the measured run at the PR head; platform
and load caveats recorded with them. JSONL-era comparison table is
in README.md (commit `b5d57ff`, 1000-message fixture, Oracle arm64).
