#!/usr/bin/env python3
"""Regression tests for Sol review PR #1 findings. Stdlib only.

Usage: regression.py <mailbox-blood-binary>
Spawns disposable instances on loopback ports with crafted data files
(dummy token only; never the live mailbox):
  1. torn JSONL tail: post must fail -32603, not report success and lose it
  2. valid final record without newline: repaired, post readable
  3. restored {"ack" : 1} spacing: next post id != 1, acked=false
  4. SSE ?recipient=Bob%20Smith matches "Bob Smith", not "Bob%20Smith";
     ?recipient= (empty) -> 400; absent -> global stream
  5. storage write failure (data file under nonexistent parent, reaches
     append) -> -32603 "storage write failed"; read failure -> -32603
  6. torn tail mid-UTF-8: post/read fail -32603, no id reuse, file intact
  7. valid record with outer whitespace: readable, id reserved
  8. SSE bare ?recipient (no =) -> 400, never global
  9. SSE encoded key ?recip%69ent= routes as filter; duplicate
     recipient filters -> 400, never global/first-wins
 10. MAILBOX_BLOOD_TOKEN="" -> startup refuses (exit != 0, nothing served);
     empty token must never equal a missing bearer on /mcp or /events
 11. MCP compat: initialize negotiation (echo supported, unsupported ->
     latest), Mcp-Session-Id issuance, unknown session 404, DELETE
     termination then reuse 404, GET /mcp 405 (full matrix in
     compat_probe.py, a simulator -- not a real client)
 12. Astra/Sol PR#2: DELETE has no SSE Accept requirement; Accept
     most-specific range wins (exact q=0 beats wildcard q=1, either
     order) and repeated Accept fields combine; duplicate/non-UTF-8
     Origin + MCP-Protocol-Version fail closed; blank allowlist
     entries never match an empty Origin; session + tombstone
     survive restart. Free ports, inherited strict/allowlist env
     cleared (full matrix also in compat_probe.py).
 13. Astra/Sol PR#2 R2: RFC 9110 Accept structure (q=1. valid;
     duplicate/malformed q anywhere and quoted-parameter commas
     fail closed; media-parameter ranges do not match the plain
     representation), GET 405 Allow includes OPTIONS (exact token
     set), listener ownership proven via /proc before any request
     is sent to a spawned child, and every temporary fixture file
     is cleaned up.
"""
import atexit
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

BIN = sys.argv[1]
TOKEN = "dummy-token"
FAILURES = []
CHECKS = [0]


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def check(label, cond, detail=""):
    CHECKS[0] += 1
    print(("PASS " if cond else "FAIL ") + label + (f"  {detail}" if detail else ""))
    if not cond:
        FAILURES.append(label)


_TEMP_FILES = []
_TEMP_DIRS = []


def _register_file(path):
    _TEMP_FILES.append(path)
    return path


def temp_dir():
    path = tempfile.mkdtemp()
    _TEMP_DIRS.append(path)
    return path


def cleanup_temps():
    """Remove every fixture-owned temp file/dir (idempotent).
    Server.stop() removes its own data/.sessions; this sweeps the
    rest (parent dirs, empty-token fixture) and runs at exit too,
    so repeated runs leave nothing behind. Restart keeps files:
    it never calls stop()."""
    for path in _TEMP_FILES:
        for candidate in (path, path + ".sessions"):
            try:
                os.unlink(candidate)
            except OSError:
                pass
    for path in _TEMP_DIRS:
        shutil.rmtree(path, ignore_errors=True)


atexit.register(cleanup_temps)


def header_tokens(headers, name):
    """Exact comma-separated header tokens, case-normalized."""
    return {t.strip().lower() for t in headers.get(name, "").split(",")
            if t.strip()}


def _listener_inodes(port):
    inodes = set()
    seen_table = False
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(table) as f:
                rows = f.read().splitlines()[1:]
        except OSError:
            continue
        seen_table = True
        for row in rows:
            fields = row.split()
            if len(fields) < 10 or fields[3] != "0A":  # LISTEN
                continue
            if int(fields[1].rsplit(":", 1)[1], 16) == port:
                inodes.add(fields[9])
    if not seen_table:
        raise RuntimeError(
            "/proc/net/tcp unavailable: spawned fixtures need Linux "
            "/proc to prove listener ownership before writing")
    return inodes


def _child_socket_inodes(pid):
    inodes = set()
    try:
        fds = os.listdir(f"/proc/{pid}/fd")
    except OSError:
        return inodes
    for fd in fds:
        try:
            target = os.readlink(f"/proc/{pid}/fd/{fd}")
        except OSError:
            continue
        if target.startswith("socket:[") and target.endswith("]"):
            inodes.add(target[8:-1])
    return inodes


class Server:
    def __init__(self, data_path, extra_env=None):
        self.data_path = data_path
        self.extra_env = extra_env or {}
        self._start()

    def _start(self):
        # Free port per instance; inherited strict/allowlist env
        # cleared so a strict shell cannot change fixture semantics.
        # Ownership of the listener is proven via /proc BEFORE any
        # request is sent: while the port is unowned or owned by
        # someone else (slow child, occupier) nothing is sent; a
        # child that loses the bind race exits and we retry on a
        # new port, never writing to an unrelated instance.
        last_err = None
        for _attempt in range(5):
            self.port = free_port()
            env = dict(os.environ)
            env.pop("MAILBOX_BLOOD_REQUIRE_SESSION", None)
            env.pop("MAILBOX_BLOOD_ALLOWED_ORIGINS", None)
            env.update(MAILBOX_BLOOD_TOKEN=TOKEN,
                       MAILBOX_BLOOD_DATA=self.data_path,
                       MAILBOX_BLOOD_PORT=str(self.port),
                       MAILBOX_BLOOD_HEARTBEAT_MS="1000",
                       MAILBOX_BLOOD_REQUIRE_SESSION="0",
                       MAILBOX_BLOOD_ALLOWED_ORIGINS="")
            env.update(self.extra_env)
            self.proc = subprocess.Popen([BIN], env=env,
                                         stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL)
            try:
                self._wait_owned()
                return
            except Exception as err:
                last_err = err
                if self.proc.poll() is None:
                    self.proc.kill()
                self.proc.wait()
        raise RuntimeError(f"could not spawn own instance: {last_err}")

    def _wait_owned(self):
        deadline = time.time() + 10
        while True:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"server exited rc={self.proc.returncode} "
                    f"(port {self.port} occupied?)")
            listeners = _listener_inodes(self.port)
            owned = listeners & _child_socket_inodes(self.proc.pid)
            if len(listeners) == 1 and owned:
                break
            if owned:
                raise RuntimeError(
                    f"multiple listeners on port {self.port}")
            if time.time() >= deadline:
                raise RuntimeError(
                    f"child never owned listener on {self.port} "
                    "(no request was sent)")
            time.sleep(0.02)
        deadline = time.time() + 10
        while True:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"server exited rc={self.proc.returncode} after bind")
            try:
                status, body = self.call("GET", "/healthz", token=None)
            except OSError:
                if time.time() >= deadline:
                    raise RuntimeError(
                        f"server on {self.port} did not answer healthz")
                time.sleep(0.05)
                continue
            try:
                health = json.loads(body)
            except ValueError:
                health = {}
            if status != 200 or health.get("service") != "mailbox-blood" \
                    or health.get("status") != "ok":
                raise RuntimeError(
                    f"unexpected /healthz {status} {body[:80]}")
            return

    def restart(self):
        self.proc.kill()
        self.proc.wait()
        self._start()

    def raw(self, method, header_lines, body=None, path="/mcp"):
        payload = body or b""
        lines = [f"{method} {path} HTTP/1.1".encode(),
                 b"Host: 127.0.0.1", b"Connection: close"]
        lines += header_lines
        lines.append(f"Content-Length: {len(payload)}".encode())
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        sock.sendall(b"\r\n".join(lines) + b"\r\n\r\n" + payload)
        chunks = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
        sock.close()
        head, _, resp_body = b"".join(chunks).partition(b"\r\n\r\n")
        return int(head.split(b" ")[1]), resp_body.decode(errors="replace")

    def call(self, method, path, body=None, token=TOKEN, headers=None):
        status, _, data = self.call_h(method, path, body, token, headers)
        return status, data

    def call_h(self, method, path, body=None, token=TOKEN, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Content-Type": "application/json",
             "Accept": "application/json, text/event-stream"}
        if token:
            h["Authorization"] = f"Bearer {token}"
        if headers:
            for k, v in headers.items():
                if v is None:
                    h.pop(k, None)
                else:
                    h[k] = v
        c.request(method, path,
                  json.dumps(body) if body is not None else None, h)
        r = c.getresponse()
        data = r.read().decode()
        resp_headers = {k.lower(): v for k, v in r.getheaders()}
        c.close()
        return r.status, resp_headers, data

    def tool(self, name, args):
        _, data = self.call("POST", "/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args}})
        resp = json.loads(data)
        if "error" in resp:
            return resp, None
        return resp, json.loads(resp["result"]["content"][0]["text"])

    def post(self, recipient="bob", subject="s"):
        return self.tool("post_message", {"sender": "alice",
                                          "recipient": recipient,
                                          "subject": subject, "body": "b"})

    def sse_status_and_events(self, path, posts, wait=0.8):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        sock.sendall((f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                      f"Authorization: Bearer {TOKEN}\r\n"
                      "Accept: text/event-stream\r\n\r\n").encode())
        sock.settimeout(5)
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
        head, _, rest = buf.partition(b"\r\n\r\n")
        status = int(head.split(b" ")[1])
        if status != 200:
            sock.close()
            return status, ""
        time.sleep(0.2)
        for recipient, subject in posts:
            self.post(recipient, subject)
        sock.settimeout(wait)
        data = rest
        try:
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        except (socket.timeout, TimeoutError):
            pass
        sock.close()
        return status, data.decode(errors="replace")

    def stop(self):
        """Final stop: kill and remove fixture-owned data files.
        Restart uses _start() directly, so files survive restarts
        and are removed only here / by cleanup_temps()."""
        self.proc.kill()
        self.proc.wait()
        if os.path.isdir(self.data_path):
            shutil.rmtree(self.data_path, ignore_errors=True)
        for candidate in (self.data_path, self.data_path + ".sessions"):
            try:
                os.unlink(candidate)
            except OSError:
                pass


def with_data(content):
    fd, path = tempfile.mkstemp(suffix=".jsonl")
    with os.fdopen(fd, "w") as f:
        f.write(content)
    return _register_file(path)


MSG1 = json.dumps({"id": 1, "sender": "alice", "recipient": "bob",
                   "subject": "first", "body": "b", "acked": False})

# 1. torn tail
path = with_data(MSG1 + "\n" + '{"id":2,"sender":"alice","recip')
srv = Server(path)
resp, posted = srv.post(subject="after-torn")
check("torn tail post rejected -32603",
      resp.get("error", {}).get("code") == -32603 and posted is None,
      json.dumps(resp)[:160])
_, inbox = srv.tool("read_inbox", {"recipient": "bob", "limit": 10})
check("torn tail inbox keeps only valid msg",
      [m["subject"] for m in inbox["messages"]] == ["first"], json.dumps(inbox))
srv.stop()

# 2. valid record, missing final newline -> repaired
path = with_data(MSG1)  # no trailing newline
srv = Server(path)
resp, posted = srv.post(subject="second")
check("no-newline valid tail post ok id=2",
      posted is not None and posted["id"] == 2, json.dumps(resp)[:160])
_, inbox = srv.tool("read_inbox", {"recipient": "bob", "limit": 10})
check("both readable after repair",
      [m["subject"] for m in inbox["messages"]] == ["first", "second"],
      json.dumps(inbox))
srv.stop()

# 3. ack spacing variant, no message: id must not be reused/inherit ack
path = with_data('{"ack" : 1}\n')
srv = Server(path)
resp, posted = srv.post(subject="fresh")
check("ack-spacing allocator skips acked id",
      posted is not None and posted["id"] == 2 and posted["acked"] is False,
      json.dumps(resp)[:160])
_, inbox = srv.tool("read_inbox", {"recipient": "bob", "limit": 10})
check("fresh post not acked in inbox",
      len(inbox["messages"]) == 1 and inbox["messages"][0]["acked"] is False,
      json.dumps(inbox))
srv.stop()

# 4. SSE recipient decoding / absent vs empty
path = with_data("")
srv = Server(path)
status, events = srv.sse_status_and_events(
    "/events?recipient=Bob%20Smith",
    [("Bob%20Smith", "literal-percent"), ("Bob Smith", "real-bob-smith")])
check("sse Bob%20Smith gets Bob Smith only",
      status == 200 and "real-bob-smith" in events
      and "literal-percent" not in events, repr(events[:300]))
status, _ = srv.sse_status_and_events("/events?recipient=", [])
check("sse empty recipient 400", status == 400, str(status))
status, _ = srv.sse_status_and_events("/events?recipient=%zz", [])
check("sse invalid encoding 400", status == 400, str(status))
status, events = srv.sse_status_and_events(
    "/events", [("anyone", "global-event")])
check("sse absent filter is global",
      status == 200 and "global-event" in events, repr(events[:200]))
srv.stop()

# 5. storage failures -> -32603, read and write paths separately.
# Write: data file under a nonexistent parent reads as empty, so the
# post reaches the append and fails there ("storage write failed").
srv = Server(os.path.join(temp_dir(), "nope", "data.jsonl"))
resp, posted = srv.post(subject="nowhere")
check("storage write failure -32603",
      resp.get("error", {}).get("code") == -32603 and posted is None
      and "write" in resp.get("error", {}).get("message", ""),
      json.dumps(resp)[:160])
srv.stop()
# Read: data path is a directory, read_all fails before any append.
srv = Server(temp_dir())
resp, posted = srv.post(subject="nowhere")
check("storage read failure -32603",
      resp.get("error", {}).get("code") == -32603 and posted is None
      and "read" in resp.get("error", {}).get("message", ""),
      json.dumps(resp)[:160])
srv.stop()

# 6. torn tail mid-UTF-8 -> fail closed
fd, path = tempfile.mkstemp(suffix=".jsonl")
_register_file(path)
raw = (MSG1 + "\n").encode() + b'{"id":2,"subject":"caf\xc3'
with os.fdopen(fd, "wb") as f:
    f.write(raw)
srv = Server(path)
resp, posted = srv.post(subject="after-utf8-torn")
check("utf8 torn tail post rejected -32603",
      resp.get("error", {}).get("code") == -32603 and posted is None,
      json.dumps(resp)[:160])
resp, inbox = srv.tool("read_inbox", {"recipient": "bob", "limit": 10})
check("utf8 torn tail read rejected -32603",
      resp.get("error", {}).get("code") == -32603, json.dumps(resp)[:160])
check("utf8 torn file unchanged", open(path, "rb").read() == raw)
srv.stop()

# 7. outer whitespace record readable + id reserved
path = with_data("  \t" + MSG1 + " \r\n")
srv = Server(path)
_, inbox = srv.tool("read_inbox", {"recipient": "bob", "limit": 10})
check("whitespace record readable",
      [m["subject"] for m in inbox["messages"]] == ["first"], json.dumps(inbox))
resp, posted = srv.post(recipient="carol", subject="second")
check("whitespace id reserved, next id=2",
      posted is not None and posted["id"] == 2, json.dumps(resp)[:160])
srv.stop()

# 8. bare ?recipient -> 400
path = with_data("")
srv = Server(path)
status, _ = srv.sse_status_and_events("/events?recipient", [])
check("sse bare recipient 400", status == 400, str(status))
status, _ = srv.sse_status_and_events("/events?x=1&recipient", [])
check("sse bare recipient among params 400", status == 400, str(status))
srv.stop()

# 9. encoded recipient key routes as filter; duplicates -> 400
path = with_data("")
srv = Server(path)
status, events = srv.sse_status_and_events(
    "/events?recip%69ent=Bob%20Smith",
    [("carol", "carol-event"), ("Bob Smith", "bob-event")])
check("sse encoded key recip%69ent filters",
      status == 200 and "bob-event" in events
      and "carol-event" not in events, repr(events[:300]))
status, _ = srv.sse_status_and_events(
    "/events?recipient=bob&recipient=carol", [])
check("sse duplicate recipient 400", status == 400, str(status))
status, _ = srv.sse_status_and_events(
    "/events?recipient=bob&recip%69ent=carol", [])
check("sse duplicate encoded recipient 400", status == 400, str(status))
srv.stop()

# 10. empty token -> refuse to start, serve nothing
empty_port = free_port()
env = dict(os.environ, MAILBOX_BLOOD_TOKEN="",
           MAILBOX_BLOOD_DATA=with_data(""),
           MAILBOX_BLOOD_PORT=str(empty_port),
           MAILBOX_BLOOD_HEARTBEAT_MS="1000")
proc = subprocess.Popen([BIN], env=env, stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT, text=True)
try:
    out, _ = proc.communicate(timeout=10)
    exited = proc.returncode not in (0, None)
except subprocess.TimeoutExpired:
    proc.kill()
    out, _ = proc.communicate()
    exited = False
check("empty token startup refused", exited,
      f"rc={proc.returncode} out={out.strip()[:160]}")
check("empty token error names the env var",
      "MAILBOX_BLOOD_TOKEN" in out, out.strip()[:160])
served = False
try:
    c = http.client.HTTPConnection("127.0.0.1", empty_port, timeout=2)
    c.request("POST", "/mcp", json.dumps(
        {"jsonrpc": "2.0", "id": 1, "method": "ping"}),
        {"Content-Type": "application/json"})
    served = c.getresponse().status == 200
    c.close()
except OSError:
    served = False
check("empty token serves no unauthenticated /mcp", not served)


# 11. MCP compat: negotiation + session lifecycle (see compat_probe.py)
path = with_data("")
srv = Server(path)
def init(version):
    return srv.call_h("POST", "/mcp", {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": version, "capabilities": {},
                   "clientInfo": {"name": "regression", "version": "0"}}})
status, h, data = init("2025-06-18")
sid = h.get("mcp-session-id", "")
check("compat initialize echoes 2025-06-18 + session id",
      status == 200
      and json.loads(data)["result"]["protocolVersion"] == "2025-06-18"
      and sid.startswith("mb-"), f"{status} {sid} {data[:120]}")
status, _, data = init("2099-01-01")
check("compat unsupported version negotiates to 2025-06-18",
      json.loads(data)["result"]["protocolVersion"] == "2025-06-18",
      data[:120])
sh = {"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-06-18"}
status, _ = srv.call("POST", "/mcp",
                     {"jsonrpc": "2.0", "method": "notifications/initialized"},
                     headers=sh)
check("compat notifications/initialized 202", status == 202, str(status))
status, _ = srv.call("POST", "/mcp",
                     {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                     headers={"Mcp-Session-Id": "mb-" + "0" * 32,
                              "MCP-Protocol-Version": "2025-06-18"})
check("compat unknown session 404", status == 404, str(status))
status, h, _ = srv.call_h("GET", "/mcp", headers={
    **sh, "Accept": "text/event-stream"})
check("compat GET /mcp 405 Allow POST, DELETE, OPTIONS exact",
      status == 405
      and header_tokens(h, "allow") == {"post", "delete", "options"},
      f"{status} {h.get('allow')}")
status, _ = srv.call("DELETE", "/mcp", headers=sh)
check("compat DELETE session 204", status == 204, str(status))
status, _ = srv.call("POST", "/mcp",
                     {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                     headers=sh)
check("compat terminated session reuse 404", status == 404, str(status))
srv.stop()

# 12. Astra/Sol PR#2 header/Accept/DELETE/persistence regressions.
# Blank allowlist entries (", ,") must not match an empty Origin,
# while the real entry still works.
path = with_data("")
srv = Server(path, extra_env={
    "MAILBOX_BLOOD_ALLOWED_ORIGINS": ", ,https://allowed.example.com, "})
def init12():
    status, h, data = srv.call_h("POST", "/mcp", {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "regression", "version": "0"}}})
    return h.get("mcp-session-id", "")
sid = init12()
sh = {"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-06-18"}
ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
ping_raw = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
def raw_ping(extra):
    return srv.raw("POST", [
        f"Authorization: Bearer {TOKEN}".encode(),
        b"Content-Type: application/json",
        f"Mcp-Session-Id: {sid}".encode(),
        b"MCP-Protocol-Version: 2025-06-18",
    ] + extra, ping_raw)[0]
check("pr2 empty Origin 403 despite blank allowlist entries",
      raw_ping([b"Accept: application/json", b"Origin:"]) == 403)
status, _ = srv.call("POST", "/mcp", ping, headers={
    **sh, "Origin": "https://allowed.example.com"})
check("pr2 allowlisted Origin still allowed", status == 200, str(status))
status, _ = srv.call("POST", "/mcp", ping, headers={
    **sh, "Origin": "https://evil.example.com"})
check("pr2 foreign Origin 403 with allowlist set", status == 403, str(status))
for accept in ("application/json;q=0, */*;q=1",
               "*/*;q=1, application/json;q=0"):
    status, _ = srv.call("POST", "/mcp", ping,
                         headers={**sh, "Accept": accept})
    check(f"pr2 Accept exact q=0 beats wildcard ({accept}) 406",
          status == 406, str(status))
check("pr2 repeated Accept fields combine 200",
      raw_ping([b"Accept: text/event-stream",
                b"Accept: application/json"]) == 200)
check("pr2 repeated Accept exact q=0 + wildcard q=1 406",
      raw_ping([b"Accept: application/json;q=0",
                b"Accept: */*;q=1"]) == 406)
for accept, want, label in (
        ("application/json;q=1.", 200, "q=1. valid"),
        ("application/json;q=0;q=1", 406, "duplicate q"),
        ("application/json;q=0. 5", 406, "space inside q value"),
        ("application/json, */*;q=2", 406,
         "malformed lower-specificity q"),
        ('text/plain;note="x,application/json,y"', 406,
         "quoted comma invents no JSON range"),
        ('application/json;profile="example";q=0, */*;q=1', 200,
         "media-param refusal does not match plain JSON"),
        ('application/json;profile="example"', 406,
         "media-param range alone does not match plain JSON"),
):
    status, _ = srv.call("POST", "/mcp", ping,
                         headers={**sh, "Accept": accept})
    check(f"pr2-r2 Accept {label} {want}", status == want,
          f"{status} {accept}")
check("pr2 duplicate Origin allowed+foreign 403",
      raw_ping([b"Accept: application/json",
                b"Origin: http://127.0.0.1:9999",
                b"Origin: https://evil.example.com"]) == 403)
check("pr2 non-UTF-8 Origin 403",
      raw_ping([b"Accept: application/json",
                b"Origin: http://127.0.0.1/\xff"]) == 403)
check("pr2 duplicate MCP-Protocol-Version 400",
      srv.raw("POST", [
          f"Authorization: Bearer {TOKEN}".encode(),
          b"Content-Type: application/json",
          b"Accept: application/json",
          f"Mcp-Session-Id: {sid}".encode(),
          b"MCP-Protocol-Version: 2025-06-18",
          b"MCP-Protocol-Version: 2025-06-18",
      ], ping_raw)[0] == 400)
check("pr2 non-UTF-8 MCP-Protocol-Version 400",
      srv.raw("POST", [
          f"Authorization: Bearer {TOKEN}".encode(),
          b"Content-Type: application/json",
          b"Accept: application/json",
          f"Mcp-Session-Id: {sid}".encode(),
          b"MCP-Protocol-Version: \xff",
      ], ping_raw)[0] == 400)
# DELETE: JSON-only / combined / absent Accept all terminate.
for label, headers in (("JSON-only", {**sh, "Accept": "application/json"}),
                       ("combined", {**sh, "Accept":
                                     "application/json, text/event-stream"}),
                       ("absent", {**sh, "Accept": None})):
    dsid = init12()
    status, _ = srv.call("DELETE", "/mcp", headers={
        **headers, "Mcp-Session-Id": dsid})
    check(f"pr2 DELETE Accept {label} 204", status == 204, str(status))
    status, _ = srv.call("POST", "/mcp", ping, headers={
        "Mcp-Session-Id": dsid, "MCP-Protocol-Version": "2025-06-18"})
    check(f"pr2 DELETE Accept {label} reuse 404", status == 404, str(status))
# Session persistence across restart, then tombstone persistence.
psid = init12()
srv.restart()
status, _ = srv.call("POST", "/mcp",
                     {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                     headers={"Mcp-Session-Id": psid,
                              "MCP-Protocol-Version": "2025-06-18"})
check("pr2 session survives restart", status == 200, str(status))
status, _ = srv.call("DELETE", "/mcp", headers={
    "Mcp-Session-Id": psid, "MCP-Protocol-Version": "2025-06-18",
    "Accept": "application/json"})
check("pr2 DELETE after restart 204", status == 204, str(status))
srv.restart()
status, _ = srv.call("POST", "/mcp",
                     {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                     headers={"Mcp-Session-Id": psid,
                              "MCP-Protocol-Version": "2025-06-18"})
check("pr2 terminated session stays 404 after restart",
      status == 404, str(status))
srv.stop()

_temp_snapshot = list(_TEMP_FILES) + [p + ".sessions"
                                      for p in _TEMP_FILES] \
    + list(_TEMP_DIRS)
cleanup_temps()
check("temp fixtures cleaned up (data, .sessions, dirs)",
      not any(os.path.exists(p) for p in _temp_snapshot),
      str([p for p in _temp_snapshot if os.path.exists(p)]))

print("RESULT", ("FAIL " + ",".join(FAILURES)) if FAILURES
      else f"ALL PASS ({CHECKS[0]} checks)")
sys.exit(1 if FAILURES else 0)
