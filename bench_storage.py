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
import http.client
import json
import os
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time

BIN = sys.argv[1] if len(sys.argv) > 1 else "./mailbox-blood"
SIZES = [int(a) for a in sys.argv[2:]] or [1000, 10000]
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
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                       "params": {"name": name, "arguments": args}})
    t0 = time.perf_counter()
    c.request("POST", "/mcp", body,
              {"Content-Type": "application/json",
               "Accept": "application/json",
               "Authorization": f"Bearer {TOKEN}"})
    r = c.getresponse()
    data = r.read()
    dt = (time.perf_counter() - t0) * 1000
    c.close()
    assert r.status == 200, (r.status, data[:200])
    resp = json.loads(data)
    assert "result" in resp, resp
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
    lat = []
    lock = threading.Lock()

    def worker(count):
        local = [call(port, name, args) for _ in range(count)]
        with lock:
            lat.extend(local)

    per = n // concurrency
    t0 = time.perf_counter()
    threads = [threading.Thread(target=worker, args=(per,))
               for _ in range(concurrency)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    wall = time.perf_counter() - t0
    lat.sort()
    return {"op": op, "c": concurrency, "n": len(lat),
            "p50_ms": round(statistics.median(lat), 3),
            "p99_ms": round(lat[min(len(lat) - 1,
                                    int(len(lat) * 0.99))], 3),
            "rps": round(len(lat) / wall)}


def run_size(size):
    tmp = tempfile.mkdtemp(prefix="mb-bench-")
    seed = os.path.join(tmp, "seed.jsonl")
    with open(seed, "w") as f:
        for i in range(1, size + 1):
            f.write(json.dumps(
                {"id": i, "sender": "seed", "recipient": "bob",
                 "subject": f"seed-{i}", "body": "x" * 64,
                 "acked": False}) + "\n")
    port = free_port()
    env = dict(os.environ, MAILBOX_BLOOD_TOKEN=TOKEN,
               MAILBOX_BLOOD_DATA=os.path.join(tmp, "mailbox.db"),
               MAILBOX_BLOOD_IMPORT_JSONL=seed,
               MAILBOX_BLOOD_PORT=str(port),
               MAILBOX_BLOOD_HEARTBEAT_MS="15000")
    proc = subprocess.Popen([BIN], env=env,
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


for size in SIZES:
    run_size(size)
