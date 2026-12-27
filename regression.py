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
"""
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

BIN = sys.argv[1]
TOKEN = "dummy-token"
FAILURES = []
PORT = [18210]


def check(label, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + label + (f"  {detail}" if detail else ""))
    if not cond:
        FAILURES.append(label)


class Server:
    def __init__(self, data_path):
        PORT[0] += 1
        self.port = PORT[0]
        env = dict(os.environ, MAILBOX_BLOOD_TOKEN=TOKEN,
                   MAILBOX_BLOOD_DATA=data_path,
                   MAILBOX_BLOOD_PORT=str(self.port),
                   MAILBOX_BLOOD_HEARTBEAT_MS="1000")
        self.proc = subprocess.Popen([BIN], env=env,
                                     stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                status, _ = self.call("GET", "/healthz", token=None)
                if status == 200:
                    return
            except OSError:
                pass
            time.sleep(0.05)
        raise RuntimeError(f"server on {self.port} did not start")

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
            h.update(headers)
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
        self.proc.kill()
        self.proc.wait()


def with_data(content):
    fd, path = tempfile.mkstemp(suffix=".jsonl")
    with os.fdopen(fd, "w") as f:
        f.write(content)
    return path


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
srv = Server(os.path.join(tempfile.mkdtemp(), "nope", "data.jsonl"))
resp, posted = srv.post(subject="nowhere")
check("storage write failure -32603",
      resp.get("error", {}).get("code") == -32603 and posted is None
      and "write" in resp.get("error", {}).get("message", ""),
      json.dumps(resp)[:160])
srv.stop()
# Read: data path is a directory, read_all fails before any append.
srv = Server(tempfile.mkdtemp())
resp, posted = srv.post(subject="nowhere")
check("storage read failure -32603",
      resp.get("error", {}).get("code") == -32603 and posted is None
      and "read" in resp.get("error", {}).get("message", ""),
      json.dumps(resp)[:160])
srv.stop()

# 6. torn tail mid-UTF-8 -> fail closed
fd, path = tempfile.mkstemp(suffix=".jsonl")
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
srv.stop()
check("utf8 torn file unchanged", open(path, "rb").read() == raw)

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
PORT[0] += 1
empty_port = PORT[0]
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
check("compat GET /mcp 405 Allow POST, DELETE",
      status == 405 and "POST" in h.get("allow", ""), f"{status} {h.get('allow')}")
status, _ = srv.call("DELETE", "/mcp", headers=sh)
check("compat DELETE session 204", status == 204, str(status))
status, _ = srv.call("POST", "/mcp",
                     {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                     headers=sh)
check("compat terminated session reuse 404", status == 404, str(status))
srv.stop()

print("RESULT", "FAIL " + ",".join(FAILURES) if FAILURES else "ALL PASS")
sys.exit(1 if FAILURES else 0)
