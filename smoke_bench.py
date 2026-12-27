#!/usr/bin/env python3
"""Smoke + c1 bench for mailbox-blood spike. Stdlib only.

Usage: smoke_bench.py [base_url] [token] [n]
Defaults: http://127.0.0.1:18110 dummy-token 1000
"""
import http.client
import json
import statistics
import sys
import time
import urllib.parse

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:18110"
TOKEN = sys.argv[2] if len(sys.argv) > 2 else "dummy-token"
N = int(sys.argv[3]) if len(sys.argv) > 3 else 1000
u = urllib.parse.urlparse(BASE)


def conn():
    return http.client.HTTPConnection(u.hostname, u.port, timeout=10)


def call(c, method, path, body=None, token=TOKEN):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    payload = json.dumps(body) if body is not None else None
    c.request(method, path, payload, headers)
    r = c.getresponse()
    data = r.read().decode()
    return r.status, data


def rpc(c, method, params=None, rid=1):
    body = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        body["params"] = params
    status, data = call(c, "POST", "/mcp", body)
    return status, json.loads(data) if data else {}


def tool(c, name, args, rid=1):
    status, resp = rpc(c, "tools/call", {"name": name, "arguments": args}, rid)
    text = resp["result"]["content"][0]["text"]
    return status, json.loads(text)


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * p))]


def main():
    c = conn()
    print("healthz", call(c, "GET", "/healthz", token=None))
    print("unauth mcp", call(c, "POST", "/mcp", {}, token=None))
    print("initialize", rpc(c, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "0"}}))
    status, resp = rpc(c, "tools/list")
    print("tools/list", status, [t["name"] for t in resp["result"]["tools"]])
    print("post", tool(c, "post_message", {"sender": "alice", "recipient": "bob", "subject": "hello", "body": "roundtrip body"}))
    print("read_inbox bob", tool(c, "read_inbox", {"recipient": "bob", "limit": 5}))
    print("list", tool(c, "list", {"limit": 5}))
    print("events", call(c, "GET", "/events"))
    c.close()

    # Bench c1 keep-alive: post_message then read_inbox, N each.
    for label, name, args in [
        ("post_message", "post_message", {"sender": "bench", "recipient": "bench-inbox", "subject": "b", "body": "x" * 64}),
        ("read_inbox", "read_inbox", {"recipient": "bench-inbox", "limit": 5}),
    ]:
        c = conn()
        times = []
        t0 = time.perf_counter()
        for i in range(N):
            s = time.perf_counter()
            status, _ = tool(c, name, args, rid=i)
            assert status == 200, (label, status)
            times.append((time.perf_counter() - s) * 1000)
        wall = time.perf_counter() - t0
        c.close()
        print(f"bench {label} c1 n={N} p50={statistics.median(times):.3f}ms "
              f"p99={pct(times, 0.99):.3f}ms mean={statistics.mean(times):.3f}ms rps={N / wall:.0f}")


if __name__ == "__main__":
    main()
