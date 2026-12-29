#!/usr/bin/env python3
"""Storage bench for mailbox-blood bsqlite slice. Stdlib only.

Usage: bench_storage.py [binary] [sizes...]   (default ./mailbox-blood 1000 10000)

For each fixture size: seed that many messages to bob (body 64B) as
JSONL, start the server with a fresh database + JSONL import, warm
up, then measure read_inbox(limit=5), list(limit=5) and
post_message at concurrency 1 and 10 (fresh HTTP connection per
request, Python loadgen on loopback, same box). Prints one JSON
object per cell: p50/p99 ms and rps. Read/list run before post so
the fixture size is exact for reads; post adds n rows.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import http.client
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import time

from principal_fixture import without_auth_env

TOKEN = "dummy-bench-token"
N_C1 = 200
N_C10 = 500


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def call(port, name, args):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": name, "arguments": args}})
    with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=30)) as c:
        t0 = time.perf_counter()
        c.request("POST", "/mcp", body,
                  {"Content-Type": "application/json",
                   "Accept": "application/json",
                   "Authorization": f"Bearer {TOKEN}"})
        r = c.getresponse()
        data = r.read()
        dt = (time.perf_counter() - t0) * 1000
    if r.status != 200:
        raise RuntimeError(f"{name}: HTTP {r.status}: {data[:200]!r}")
    resp = json.loads(data)
    result = resp.get("result") if isinstance(resp, dict) else None
    if (not isinstance(result, dict) or result.get("isError") is not False
            or resp.get("jsonrpc") != "2.0" or resp.get("id") != 1
            or "error" in resp):
        raise RuntimeError(f"{name}: unsuccessful tool reply: {data[:200]!r}")
    return dt


OPS = {
    "read_inbox": ("read_inbox", {"recipient": "bob", "limit": 5}),
    "list": ("list", {"recipient": "bob", "limit": 5}),
    "post_message": ("post_message",
                     {"sender": "alice", "recipient": "bob",
                      "subject": "bench", "body": "x" * 64}),
}


def bench(port, op, concurrency, n):
    name, args = OPS[op]
    if concurrency < 1 or n < 1:
        raise ValueError("concurrency and sample count must be positive")

    def worker(count):
        return [call(port, name, args) for _ in range(count)]

    per, extra = divmod(n, concurrency)
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        batches = pool.map(worker, (per + (i < extra) for i in range(concurrency)))
        lat = [sample for batch in batches for sample in batch]
    wall = time.perf_counter() - t0
    if len(lat) != n:
        raise RuntimeError(f"{op}: expected {n} samples, got {len(lat)}")
    lat.sort()
    return {"op": op, "c": concurrency, "n": len(lat),
            "p50_ms": round(statistics.median(lat), 3),
            "p99_ms": round(lat[min(len(lat) - 1,
                                    int(len(lat) * 0.99))], 3),
            "rps": round(len(lat) / wall)}


def run_size(binary, size):
    tmp = tempfile.mkdtemp(prefix="mb-bench-")
    seed = os.path.join(tmp, "seed.jsonl")
    with open(seed, "w") as f:
        for i in range(1, size + 1):
            f.write(json.dumps(
                {"id": i, "sender": "seed", "recipient": "bob",
                 "subject": f"seed-{i}", "body": "x" * 64,
                 "acked": False}) + "\n")
    port = free_port()
    env = dict(without_auth_env(), MAILBOX_BLOOD_TOKEN=TOKEN,
               MAILBOX_BLOOD_REQUIRE_SESSION="0",
               MAILBOX_BLOOD_DATA=os.path.join(tmp, "mailbox.db"),
               MAILBOX_BLOOD_IMPORT_JSONL=seed,
               MAILBOX_BLOOD_PORT=str(port),
               MAILBOX_BLOOD_HEARTBEAT_MS="15000")
    proc = subprocess.Popen([binary], env=env,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    try:
        deadline = time.time() + 30
        while True:
            try:
                c = http.client.HTTPConnection("127.0.0.1", port,
                                               timeout=2)
                c.request("GET", "/healthz")
                r = c.getresponse()
                r.read()
                c.close()
                if r.status == 200:
                    break
            except OSError:
                if time.time() > deadline:
                    raise RuntimeError("server never came up")
                time.sleep(0.05)
        # Warm up + trigger the one-time import before timing.
        for _ in range(5):
            call(port, "read_inbox", {"recipient": "bob", "limit": 5})
        results = []
        for op in ("read_inbox", "list", "post_message"):
            results.append(bench(port, op, 1, N_C1))
            results.append(bench(port, op, 10, N_C10))
        db_size = os.path.getsize(os.path.join(tmp, "mailbox.db"))
        print(json.dumps({"fixture": size, "db_bytes": db_size,
                          "results": results}))
    finally:
        proc.kill()
        proc.wait()


if __name__ == "__main__":
    binary = sys.argv[1] if len(sys.argv) > 1 else "./mailbox-blood"
    for size in [int(a) for a in sys.argv[2:]] or [1000, 10000]:
        run_size(binary, size)
