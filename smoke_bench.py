#!/usr/bin/env python3
"""Smoke + bench for mailbox-blood (JSON-RPC 2.0 + live SSE). Stdlib only.

Usage:
  smoke_bench.py --seed <jsonl_file>        write 1000-message bob fixture
  smoke_bench.py [base_url] [token] [n]     full smoke, SSE live, bench c1+c10
  smoke_bench.py --persist-check [base_url] [token]
      after a restart: the smoke message must still be readable + acked
  smoke_bench.py --principals [binary] [n]
      start a disposable loopback server; principal smoke + short c1 bench

Server must run with MAILBOX_BLOOD_HEARTBEAT_MS=1000 (heartbeat assert
waits 3s), MAILBOX_BLOOD_DATA pointing at a fresh database path and
MAILBOX_BLOOD_IMPORT_JSONL pointing at the seeded JSONL fixture.

Defaults: http://127.0.0.1:18110 dummy-token 1000
Bench fixture: 1000 messages to bob, body 64B, imported from JSONL
into bsqlite before the run (see README/BENCH.md). Read/list bench
runs before post bench so the fixture stays ~1000 rows for reads.
"""
import http.client
import json
from pathlib import Path
import secrets
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

ARGS = [a for a in sys.argv[1:] if not a.startswith("--")]
PERSIST = "--persist-check" in sys.argv
PRINCIPALS = "--principals" in sys.argv
BASE = ARGS[0] if ARGS and not PRINCIPALS else "http://127.0.0.1:18110"
TOKEN = ARGS[1] if len(ARGS) > 1 and not PRINCIPALS else "dummy-token"
N = int(ARGS[2]) if len(ARGS) > 2 and not PRINCIPALS else 1000
u = urllib.parse.urlparse(BASE)
FAILURES = []


def _no_duplicate_members(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON member {key!r}")
        obj[key] = value
    return obj


def _reject_constant(name):
    raise ValueError(f"non-JSON constant {name}")


def strict_loads(text):
    """Reject duplicate JSON members (last-value-wins decode
    would hide a conflicting first id/error/count)."""
    return json.loads(
        text, object_pairs_hook=_no_duplicate_members,
        parse_constant=_reject_constant)


def check(label, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + label + (f"  {detail}" if detail else ""))
    if not cond:
        FAILURES.append(label)


def conn(timeout=10):
    return http.client.HTTPConnection(u.hostname, u.port, timeout=timeout)


def raw(c, method, path, payload=None, token=TOKEN):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    c.request(method, path, payload, headers)
    r = c.getresponse()
    return r.status, r.read().decode()


def call(c, method, path, body=None, token=TOKEN):
    return raw(c, method, path, json.dumps(body) if body is not None else None, token)


def rpc(c, method, params=None, rid=1, omit_id=False, token=TOKEN):
    body = {"jsonrpc": "2.0", "method": method}
    if not omit_id:
        body["id"] = rid
    if params is not None:
        body["params"] = params
    status, data = call(c, "POST", "/mcp", body, token=token)
    return status, strict_loads(data) if data else None


def tool_shape_ok(resp, rid=1, expect_is_error=False):
    """Complete tool content shape this server emits: exact
    envelope, result exactly {content, isError} with isError
    EXACTLY expect_is_error (positive calls must be False -- an
    ACK reporting isError:true is a client-visible failure, not
    success), content exactly one {type: "text", text: str}."""
    if not isinstance(resp, dict) \
            or set(resp) != {"jsonrpc", "id", "result"} \
            or resp.get("jsonrpc") != "2.0" or resp.get("id") != rid \
            or type(resp.get("id")) is not type(rid):
        return False
    result = resp.get("result")
    if not isinstance(result, dict) \
            or set(result) != {"content", "isError"} \
            or result.get("isError") is not expect_is_error:
        return False
    content = result.get("content")
    return (isinstance(content, list) and len(content) == 1
            and isinstance(content[0], dict)
            and set(content[0]) == {"type", "text"}
            and content[0].get("type") == "text"
            and isinstance(content[0].get("text"), str))


def tool(c, name, args, rid=1, expect_is_error=False, token=TOKEN):
    status, resp = rpc(c, "tools/call", {"name": name, "arguments": args}, rid, token=token)
    assert status == 200 and tool_shape_ok(resp, rid, expect_is_error), (status, resp)
    text = resp["result"]["content"][0]["text"]
    return status, resp, strict_loads(text)


def err_code(resp):
    return resp.get("error", {}).get("code") if isinstance(resp, dict) else None


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * p))]


# ---------- SSE ----------

class Sse:
    def __init__(self, path="/events", token=TOKEN):
        self.sock = socket.create_connection((u.hostname, u.port), timeout=10)
        req = (f"GET {path} HTTP/1.1\r\nHost: {u.hostname}\r\n"
               f"Authorization: Bearer {token}\r\nAccept: text/event-stream\r\n\r\n")
        self.sock.sendall(req.encode())
        self.buf = b""
        self.head = self._read_until(b"\r\n\r\n", 10)
        self.status = int(self.head.split(b" ")[1])

    def _read_until(self, marker, timeout):
        self.sock.settimeout(timeout)
        while marker not in self.buf:
            chunk = self.sock.recv(65536)
            if not chunk:
                break
            self.buf += chunk
        head, _, rest = self.buf.partition(marker)
        self.buf = rest
        return head

    def read_event(self, timeout=5):
        """Next SSE frame (text) or None on timeout. Heartbeat comments returned too."""
        try:
            frame = self._read_until(b"\n\n", timeout)
        except (socket.timeout, TimeoutError):
            return None
        return frame.decode(errors="replace")

    def read_message_event(self, timeout=5):
        """Next frame carrying data:, skipping heartbeat comments."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            frame = self.read_event(max(0.1, deadline - time.time()))
            if frame is None:
                return None
            if "data:" in frame:
                return frame
        return None

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def smoke():
    c = conn()
    status, data = call(c, "GET", "/healthz", token=None)
    check("healthz exact body", status == 200 and strict_loads(data) == {"status": "ok", "service": "mailbox-blood"}, data)
    status, _ = call(c, "POST", "/mcp", {}, token=None)
    check("unauth /mcp 401", status == 401, str(status))
    status, _ = call(c, "GET", "/events", token=None)
    check("unauth /events 401", status == 401, str(status))

    status, resp = rpc(c, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                        "clientInfo": {"name": "smoke", "version": "0"}})
    check("initialize exact envelope", status == 200
          and set(resp) == {"jsonrpc", "id", "result"}
          and resp["jsonrpc"] == "2.0"
          and type(resp["id"]) is int and resp["id"] == 1
          and set(resp["result"]) == {"protocolVersion",
                                      "capabilities", "serverInfo"}
          and resp["result"]["protocolVersion"] == "2024-11-05"
          and set(resp["result"]["capabilities"]) == {"tools"}
          and set(resp["result"]["capabilities"]["tools"]) == {"listChanged"}
          and resp["result"]["capabilities"]["tools"]["listChanged"] is False
          and set(resp["result"]["serverInfo"]) == {"name", "version"}
          and resp["result"]["serverInfo"]["name"] == "mailbox-blood"
          and isinstance(resp["result"]["serverInfo"]["version"], str)
          and resp["result"]["serverInfo"]["version"] != "")
    status, resp = rpc(c, "ping", rid="ping-1")
    check("ping id string preserved exact", status == 200
          and resp == {"jsonrpc": "2.0", "id": "ping-1", "result": {}})
    status, resp = rpc(c, "tools/list")
    names = [t["name"] for t in resp["result"]["tools"]]
    check("tools/list exact envelope/tool keys", status == 200
          and set(resp) == {"jsonrpc", "id", "result"}
          and resp["jsonrpc"] == "2.0"
          and type(resp["id"]) is int and resp["id"] == 1
          and set(resp["result"]) == {"tools"}
          and all(set(t) == {"name", "description", "inputSchema"}
                  for t in resp["result"]["tools"])
          and names == ["post_message", "read_inbox", "list", "ack_message"],
          str(names))

    # post -> read -> list, acked=false, then ack -> true everywhere
    _, _, posted = tool(c, "post_message", {"sender": "alice", "recipient": "bob",
                                            "subject": "hello-smoke", "body": "roundtrip body"})
    check("post_message", posted["subject"] == "hello-smoke" and posted["acked"] is False, json.dumps(posted))
    mid = posted["id"]
    _, _, inbox = tool(c, "read_inbox", {"recipient": "bob", "limit": 5})
    mine = [m for m in inbox["messages"] if m["id"] == mid]
    check("read_inbox roundtrip acked=false", len(mine) == 1 and mine[0]["acked"] is False)
    _, _, listing = tool(c, "list", {"recipient": "bob", "limit": 5})
    mine = [m for m in listing["messages"] if m["id"] == mid]
    check("list summary acked=false", len(mine) == 1 and mine[0]["acked"] is False and "body" not in mine[0])
    _, _, acked = tool(c, "ack_message", {"id": mid})
    check("ack_message", set(acked) == {"id", "acked"} and type(acked["id"]) is int and acked["id"] == mid and acked["acked"] is True, json.dumps(acked))
    _, _, inbox = tool(c, "read_inbox", {"recipient": "bob", "limit": 5})
    mine = [m for m in inbox["messages"] if m["id"] == mid]
    check("read_inbox acked=true after ack", len(mine) == 1 and mine[0]["acked"] is True)
    _, _, listing = tool(c, "list", {"recipient": "bob", "limit": 5})
    mine = [m for m in listing["messages"] if m["id"] == mid]
    check("list acked=true after ack", len(mine) == 1 and mine[0]["acked"] is True)
    _, _, again = tool(c, "ack_message", {"id": mid})
    check("ack idempotent", again.get("already") is True and again["acked"] is True, json.dumps(again))
    _, resp, missing = tool(c, "ack_message", {"id": 999999999}, expect_is_error=True)
    check("ack not found isError", resp["result"]["isError"] is True and missing["acked"] is False)

    # ---- JSON-RPC errors ----
    def raw_rpc(payload):
        status, data = raw(c, "POST", "/mcp", payload)
        return status, strict_loads(data) if data else None

    _, resp = raw_rpc("nope")
    check("parse error -32700", err_code(resp) == -32700 and resp["id"] is None, json.dumps(resp))
    _, resp = raw_rpc("{} {}")
    check("trailing data -32700", err_code(resp) == -32700)
    _, resp = raw_rpc("")
    check("empty body -32700", err_code(resp) == -32700)
    _, resp = raw_rpc('{"jsonrpc":"1.0","id":7,"method":"ping"}')
    check("jsonrpc!=2.0 -32600 id kept", err_code(resp) == -32600 and resp["id"] == 7)
    _, resp = raw_rpc('{"jsonrpc":"2.0","id":8}')
    check("missing method -32600", err_code(resp) == -32600 and resp["id"] == 8)
    _, resp = raw_rpc('{"jsonrpc":"2.0","id":9,"method":1}')
    check("method not string -32600", err_code(resp) == -32600 and resp["id"] == 9)
    _, resp = raw_rpc('{"jsonrpc":"2.0","id":true,"method":"ping"}')
    check("id bool -32600", err_code(resp) == -32600 and resp["id"] is None)
    _, resp = raw_rpc("[]")
    check("empty batch -32600 single", err_code(resp) == -32600 and isinstance(resp, dict))
    _, resp = raw_rpc('[1,{"jsonrpc":"2.0","id":2,"method":"ping"}]')
    check("batch invalid element -32600 + ping", isinstance(resp, list) and len(resp) == 2
          and err_code(resp[0]) == -32600 and resp[1]["id"] == 2, json.dumps(resp))
    _, resp = rpc(c, "no/such", rid=11)
    check("method not found -32601", err_code(resp) == -32601 and resp["id"] == 11)

    bad_params = [
        ("tools/call no params", {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}),
        ("params array", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": []}),
        ("no tool name", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"arguments": {}}}),
        ("unknown tool", {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                          "params": {"name": "nope", "arguments": {}}}),
        ("no arguments", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "list"}}),
        ("arguments array", {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                             "params": {"name": "list", "arguments": []}}),
        ("post missing body", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "post_message", "arguments": {"sender": "a", "recipient": "b", "subject": "s"}}}),
        ("post sender number", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "post_message", "arguments": {"sender": 1, "recipient": "b", "subject": "s", "body": "x"}}}),
        ("post empty recipient", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "post_message", "arguments": {"sender": "a", "recipient": "", "subject": "s", "body": "x"}}}),
        ("read missing recipient", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "read_inbox", "arguments": {}}}),
        ("limit negative", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "list", "arguments": {"limit": -1}}}),
        ("limit string", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "list", "arguments": {"limit": "5"}}}),
        ("ack missing id", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "ack_message", "arguments": {}}}),
        ("ack id string", {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": "ack_message", "arguments": {"id": "3"}}}),
    ]
    for label, payload in bad_params:
        _, resp = raw_rpc(json.dumps(payload))
        check(f"invalid params -32602: {label}", err_code(resp) == -32602,
              json.dumps(resp)[:120])

    # id preservation: number, null (present, not a notification)
    _, resp = rpc(c, "ping", rid=42)
    check("id number preserved", resp["id"] == 42)
    status, data = raw(c, "POST", "/mcp", '{"jsonrpc":"2.0","id":null,"method":"ping"}')
    check("id null present -> response", status == 200 and strict_loads(data)["id"] is None)

    # notifications: no response, 202; side effects still happen
    status, resp = rpc(c, "ping", omit_id=True)
    check("notification ping 202 no body", status == 202 and resp is None, str(status))
    status, resp = rpc(c, "notifications/initialized", omit_id=True)
    check("notifications/initialized 202", status == 202 and resp is None)
    status, resp = rpc(c, "unknown/method", omit_id=True)
    check("unknown notification 202 (no -32601)", status == 202 and resp is None)
    status, resp = rpc(c, "tools/call", {"name": "post_message", "arguments": {
        "sender": "alice", "recipient": "carol", "subject": "via-notification", "body": "b"}}, omit_id=True)
    check("notification tools/call 202", status == 202 and resp is None)
    _, _, inbox = tool(c, "read_inbox", {"recipient": "carol", "limit": 5})
    check("notification post stored", any(m["subject"] == "via-notification" for m in inbox["messages"]))

    # batch: mixed request + notification; all-notification batch
    batch = [
        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
        {"jsonrpc": "2.0", "method": "ping"},
        {"jsonrpc": "2.0", "id": "two", "method": "tools/call", "params": {
            "name": "post_message", "arguments": {
                "sender": "alice", "recipient": "bob", "subject": "batch-post", "body": "b"}}},
    ]
    status, data = call(c, "POST", "/mcp", batch)
    resp = strict_loads(data)
    check("batch mixed -> 2 responses", status == 200 and isinstance(resp, list) and len(resp) == 2
          and resp[0]["id"] == 1 and resp[1]["id"] == "two", data[:160])
    _, resp = rpc(c, "notifications/unknown", rid=77)
    check("notifications/* with id -32601 id kept", err_code(resp) == -32601 and resp["id"] == 77,
          json.dumps(resp))
    status, data = call(c, "POST", "/mcp", [
        {"jsonrpc": "2.0", "method": "ping"},
        {"jsonrpc": "2.0", "id": 78, "method": "notifications/unknown"},
        {"jsonrpc": "2.0", "id": 79, "method": "ping"}])
    resp = strict_loads(data)
    check("batch notification + id-bearing notifications/* + ping",
          isinstance(resp, list) and len(resp) == 2
          and err_code(resp[0]) == -32601 and resp[0]["id"] == 78 and resp[1]["id"] == 79,
          data[:160])
    status, data = call(c, "POST", "/mcp", [{"jsonrpc": "2.0", "method": "ping"},
                                            {"jsonrpc": "2.0", "method": "notifications/initialized"}])
    check("batch all notifications 202 no body", status == 202 and data == "", f"{status} {data!r}")
    c.close()
    return mid


def sse_smoke():
    c = conn()
    sse = Sse()
    check("sse subscribe 200", sse.status == 200, sse.head.decode(errors="replace").split("\r\n")[0])
    check("sse content-type", b"text/event-stream" in sse.head.lower())
    time.sleep(0.2)  # let subscription register before posting

    lat = []
    for i in range(10):
        t0 = time.perf_counter()
        tool(c, "post_message", {"sender": "alice", "recipient": "bob",
                                 "subject": f"sse-live-{i}", "body": "live"})
        frame = sse.read_message_event(timeout=5)
        lat.append((time.perf_counter() - t0) * 1000)
        if frame is None or f"sse-live-{i}" not in frame:
            check(f"sse event {i} received", False, repr(frame))
            break
    else:
        check("sse live events x10 from other conn", True,
              f"latency median={statistics.median(lat):.3f}ms max={max(lat):.3f}ms all={[round(x,2) for x in lat]}")

    # ack event too
    _, _, posted = tool(c, "post_message", {"sender": "alice", "recipient": "bob",
                                            "subject": "sse-ack-target", "body": "b"})
    frame = sse.read_message_event(timeout=5)
    tool(c, "ack_message", {"id": posted["id"]})
    frame = sse.read_message_event(timeout=5)
    check("sse ack event", frame is not None and "event: ack" in frame and '"acked":true' in frame, repr(frame))

    # heartbeat: server run with MAILBOX_BLOOD_HEARTBEAT_MS=1000.
    # Strict: must see the actual ": keepalive" comment line; an empty
    # frame (EOF) or any other frame does not count.
    deadline = time.time() + 3
    frame = None
    while time.time() < deadline:
        got = sse.read_event(timeout=max(0.1, deadline - time.time()))
        if got is None or got == "":
            break
        if any(line.strip() == ": keepalive" for line in got.splitlines()):
            frame = got
            break
    check("sse heartbeat : keepalive comment", frame is not None, repr(frame))
    sse.close()

    # recipient filter + disconnect cleanup
    sse_bob = Sse("/events?recipient=bob")
    check("sse subscribe ?recipient=bob", sse_bob.status == 200)
    time.sleep(0.2)
    tool(c, "post_message", {"sender": "alice", "recipient": "alice",
                             "subject": "not-for-bob", "body": "b"})
    frame = sse_bob.read_message_event(timeout=0.6)
    check("sse recipient filter excludes alice post", frame is None, repr(frame))
    tool(c, "post_message", {"sender": "alice", "recipient": "bob",
                             "subject": "for-bob", "body": "b"})
    frame = sse_bob.read_message_event(timeout=5)
    check("sse recipient filter includes bob post", frame is not None and "for-bob" in frame, repr(frame))
    sse_bob.close()
    time.sleep(0.3)
    tool(c, "post_message", {"sender": "alice", "recipient": "bob",
                             "subject": "after-disconnect", "body": "b"})
    status, data = call(c, "GET", "/healthz", token=None)
    check("server ok after sse disconnect + post exact healthz",
          status == 200 and strict_loads(data) == {"status": "ok", "service": "mailbox-blood"})
    c.close()


def bench_one(label, fn, clients, n):
    per = n // clients
    times = []
    errors = []
    lock = threading.Lock()

    def worker():
        c = conn()
        local = []
        try:
            for i in range(per):
                s = time.perf_counter()
                fn(c, i)
                local.append((time.perf_counter() - s) * 1000)
        except Exception as e:  # timeout/assert/conn: cell is invalid
            with lock:
                errors.append(f"{type(e).__name__}: {e}")
        finally:
            c.close()
            with lock:
                times.extend(local)

    threads = [threading.Thread(target=worker) for _ in range(clients)]
    t0 = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    wall = time.perf_counter() - t0
    total = per * clients
    if errors or len(times) != total:
        check(f"bench {label} c{clients} complete", False,
              f"completed {len(times)}/{total} errors={errors[:3]}")
        return
    print(f"bench {label} c{clients} n={total} p50={statistics.median(times):.3f}ms "
          f"p99={pct(times, 0.99):.3f}ms mean={statistics.mean(times):.3f}ms rps={total / wall:.0f}")


def bench():
    def healthz(c, i):
        status, data = call(c, "GET", "/healthz", token=None)
        assert status == 200 and strict_loads(data) == {
            "status": "ok", "service": "mailbox-blood"}

    def read(c, i):
        status, _, out = tool(c, "read_inbox", {"recipient": "bob", "limit": 5}, rid=i)
        assert status == 200 and out["count"] >= 1000

    def listing(c, i):
        status, _, out = tool(c, "list", {"recipient": "bob", "limit": 5}, rid=i)
        assert status == 200 and out["count"] >= 1000

    def post(c, i):
        status, _, out = tool(c, "post_message", {"sender": "bench", "recipient": "bob",
                                                  "subject": "b", "body": "x" * 64}, rid=i)
        assert status == 200 and out["id"] > 0

    bench_one("healthz", healthz, 1, N)
    bench_one("read_inbox limit=5", read, 1, N)
    bench_one("list limit=5", listing, 1, N)
    bench_one("read_inbox limit=5", read, 10, N)
    bench_one("list limit=5", listing, 10, N)
    bench_one("post_message body64", post, 1, N)
    bench_one("post_message body64", post, 10, N)


def principal_smoke_bench(binary, n):
    from principal_fixture import PRINCIPAL_TOKENS, principal_env

    global u
    # A stale/replacement process on this port won't know these dummy tokens.
    tokens = {name: f"{dummy}-{secrets.token_hex(16)}"
              for name, dummy in PRINCIPAL_TOKENS.items()}
    alice, bob = tokens["alice"], tokens["bob"]
    with tempfile.TemporaryDirectory(prefix="mb-principal-smoke-") as tmp:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        u = urllib.parse.urlparse(f"http://127.0.0.1:{port}")
        env = principal_env(tokens=tokens)
        env.pop("MAILBOX_BLOOD_IMPORT_JSONL", None)
        env.update(MAILBOX_BLOOD_PORT=str(port), MAILBOX_BLOOD_DATA=str(Path(tmp) / "mailbox.db"),
                   MAILBOX_BLOOD_REQUIRE_SESSION="0")
        with subprocess.Popen([str(Path(binary).resolve())], env=env) as proc:
            try:
                deadline = time.monotonic() + 5
                while True:
                    if proc.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("principal fixture did not start")
                    c = conn(timeout=1)
                    try:
                        status, data = call(c, "GET", "/healthz", token=None)
                        break
                    except (OSError, http.client.HTTPException):
                        time.sleep(0.025)
                    finally:
                        c.close()
                check("principals: healthz", status == 200 and strict_loads(data) == {
                    "status": "ok", "service": "mailbox-blood"})
                ping = {"jsonrpc": "2.0", "method": "ping", "id": 1}
                c = conn()
                try:
                    for label, value in [("missing bearer", None), ("legacy dummy bearer", "dummy-token")]:
                        status, data = call(c, "POST", "/mcp", ping, token=value)
                        check(f"principals: {label} -> 401", status == 401 and
                              strict_loads(data) == {"error": "unauthorized"})
                    # Verify the target speaks principal policy before writing.
                    _, _, denied = tool(c, "list", {"recipient": "bob"}, token=alice,
                                        expect_is_error=True)
                    check("principals: cross-inbox list forbidden", denied == {"error": "forbidden"})
                    if FAILURES:
                        return
                    post = {"recipient": "bob", "subject": "principal smoke", "body": "x" * 64}
                    _, _, msg = tool(c, "post_message", post, token=alice)
                    _, _, inbox = tool(c, "read_inbox", {}, token=bob)
                    check("principals: Alice posts -> Bob reads own inbox",
                          msg == {**post, "id": 1, "sender": "alice", "acked": False}
                          and inbox == {"count": 1, "messages": [msg]})
                    _, _, ack = tool(c, "ack_message", {"id": msg["id"]}, token=bob)
                    check("principals: Bob acks own message", ack == {"id": msg["id"], "acked": True})
                finally:
                    c.close()

                def auth_ping(c, i):
                    assert rpc(c, "ping", rid=i, token=alice) == (200, {"jsonrpc": "2.0", "id": i, "result": {}})

                def own_read(c, i):
                    _, _, result = tool(c, "read_inbox", {"limit": 5}, rid=i, token=bob)
                    assert result["count"] == 1 and result["messages"][0]["acked"] is True

                def allowed_post(c, i):
                    _, _, result = tool(c, "post_message", post, rid=i, token=alice)
                    assert result["sender"] == "alice" and result["recipient"] == "bob" and result["id"] > 1

                if not FAILURES:
                    bench_one("principal ping", auth_ping, 1, n)
                    bench_one("principal own read limit=5", own_read, 1, n)
                    bench_one("principal allowed post body64", allowed_post, 1, n)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()


def persist_check():
    c = conn()
    _, _, inbox = tool(c, "read_inbox", {"recipient": "bob", "limit": 10000})
    mine = [m for m in inbox["messages"] if m["subject"] == "hello-smoke"]
    check("persist: hello-smoke readable after restart, acked=true",
          len(mine) == 1 and mine[0]["acked"] is True, f"count={inbox['count']}")
    c.close()


def seed(path):
    with open(path, "w") as f:
        for i in range(1, 1001):
            f.write(json.dumps({"id": i, "sender": "seed", "recipient": "bob",
                                "subject": f"seed-{i}", "body": "x" * 64,
                                "acked": False}) + "\n")
    print(f"seeded 1000 messages to bob in {path}")


if __name__ == "__main__":
    if "--seed" in sys.argv:
        seed(sys.argv[sys.argv.index("--seed") + 1])
        sys.exit(0)
    if PRINCIPALS:
        n = int(ARGS[1]) if len(ARGS) > 1 else 100
        if n < 1 or len(ARGS) > 2:
            sys.exit("usage: smoke_bench.py --principals [binary] [positive n]")
        principal_smoke_bench(ARGS[0] if ARGS else "./mailbox-blood", n)
    elif PERSIST:
        persist_check()
    else:
        smoke()
        sse_smoke()
        bench()
    print("RESULT", "FAIL " + ",".join(FAILURES) if FAILURES else "ALL PASS")
    sys.exit(1 if FAILURES else 0)
