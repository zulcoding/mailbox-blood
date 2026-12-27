#!/usr/bin/env python3
"""MCP Streamable HTTP compat probe for mailbox-blood. Stdlib only.

SIMULATOR, honestly labeled: this script impersonates the *wire
behaviour* of MCP clients (initialize negotiation, session header,
protocol-version header, Accept/Origin, GET/DELETE) against a dummy
loopback instance. It is NOT Dot, Gemini, ChatGPT or Muse live, and
passing it does not prove any real client connects -- see COMPAT.md
for what still needs a real-client dummy staging (Rizky gate).

Usage:
  compat_probe.py <mailbox-blood-binary>   spawn disposable loopback
                                           instances (dummy token,
                                           temp data; default mode +
                                           MAILBOX_BLOOD_REQUIRE_SESSION=1
                                           strict mode)
  compat_probe.py http://127.0.0.1:PORT [token]
                                           probe an already-running
                                           DUMMY instance (strict-mode
                                           section skipped; never point
                                           this at the live mailbox)

Spec basis: MCP 2025-03-26 and 2025-06-18 Streamable HTTP transport +
lifecycle version negotiation.
"""
import http.client
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.parse

TOKEN = "dummy-token"
FAILURES = []
PORT = [18310]

ACCEPT_BOTH = "application/json, text/event-stream"


def check(label, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + label + (f"  {detail}" if detail else ""))
    if not cond:
        FAILURES.append(label)


class Client:
    """One simulated MCP client endpoint (headers set per call)."""

    def __init__(self, port, token=TOKEN):
        self.port = port
        self.token = token

    def call(self, method, path="/mcp", body=None, headers=None,
             token="default", raw_body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {}
        if token == "default":
            token = self.token
        if token:
            h["Authorization"] = f"Bearer {token}"
        if body is not None or raw_body is not None:
            h.setdefault("Content-Type", "application/json")
            h.setdefault("Accept", ACCEPT_BOTH)
        if headers:
            for k, v in headers.items():
                if v is None:
                    h.pop(k, None)
                else:
                    h[k] = v
        payload = raw_body if raw_body is not None else (
            json.dumps(body) if body is not None else None)
        c.request(method, path, payload, h)
        r = c.getresponse()
        data = r.read().decode(errors="replace")
        resp_headers = {k.lower(): v for k, v in r.getheaders()}
        c.close()
        return r.status, resp_headers, data

    def rpc(self, method, params=None, rid=1, headers=None, omit_id=False):
        body = {"jsonrpc": "2.0", "method": method}
        if not omit_id:
            body["id"] = rid
        if params is not None:
            body["params"] = params
        status, h, data = self.call("POST", body=body, headers=headers)
        return status, h, json.loads(data) if data else None

    def initialize(self, version="2025-06-18", headers=None, rid=1):
        return self.rpc("initialize", {
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": {"name": "compat-probe-simulator", "version": "0"},
        }, rid=rid, headers=headers)


def session_headers(sid, version="2025-06-18"):
    return {"Mcp-Session-Id": sid, "MCP-Protocol-Version": version}


def probe(cli, strict=False):
    tag = "strict" if strict else "default"

    # --- initialize negotiation ---
    status, h, resp = cli.initialize("2025-06-18")
    sid = h.get("mcp-session-id", "")
    check(f"[{tag}] initialize 2025-06-18 echoed",
          status == 200
          and resp["result"]["protocolVersion"] == "2025-06-18",
          f"{status} {json.dumps(resp)[:140]}")
    check(f"[{tag}] initialize issues Mcp-Session-Id",
          sid.startswith("mb-") and len(sid) == 35
          and all(0x21 <= ord(ch) <= 0x7E for ch in sid), sid)
    check(f"[{tag}] initialize MCP-Protocol-Version header",
          h.get("mcp-protocol-version") == "2025-06-18", str(h.get("mcp-protocol-version")))
    check(f"[{tag}] initialize capabilities/serverInfo",
          "tools" in resp["result"]["capabilities"]
          and resp["result"]["serverInfo"]["name"] == "mailbox-blood")

    _, h2, resp = cli.initialize("2025-03-26")
    sid26 = h2.get("mcp-session-id", "")
    check(f"[{tag}] initialize 2025-03-26 echoed + own session",
          resp["result"]["protocolVersion"] == "2025-03-26"
          and sid26 and sid26 != sid, f"{resp['result']['protocolVersion']} {sid26}")

    _, _, resp = cli.initialize("2024-11-05")
    check(f"[{tag}] initialize 2024-11-05 legacy echoed",
          resp["result"]["protocolVersion"] == "2024-11-05")

    status, h3, resp = cli.initialize("2099-01-01")
    check(f"[{tag}] unsupported version negotiates to latest supported",
          status == 200
          and resp["result"]["protocolVersion"] == "2025-06-18"
          and bool(h3.get("mcp-session-id")),
          f"{status} {json.dumps(resp)[:140]}")

    status, h4, resp = cli.rpc("initialize", {"capabilities": {}})
    check(f"[{tag}] initialize without protocolVersion -32602, no session",
          resp.get("error", {}).get("code") == -32602
          and "mcp-session-id" not in h4, json.dumps(resp)[:140])
    status, _, resp = cli.rpc("initialize", {"protocolVersion": 20250618})
    check(f"[{tag}] initialize protocolVersion non-string -32602",
          resp.get("error", {}).get("code") == -32602, json.dumps(resp)[:140])

    # --- session lifecycle ---
    status, _, resp = cli.rpc("notifications/initialized", omit_id=True,
                              headers=session_headers(sid))
    check(f"[{tag}] notifications/initialized with session 202",
          status == 202 and resp is None, str(status))
    status, _, resp = cli.rpc("tools/list", headers=session_headers(sid))
    names = [t["name"] for t in resp["result"]["tools"]]
    check(f"[{tag}] tools/list with session + protocol header",
          status == 200 and names == ["post_message", "read_inbox",
                                      "list", "ack_message"], str(names))
    status, _, resp = cli.rpc("tools/call", {
        "name": "post_message",
        "arguments": {"sender": "probe", "recipient": "bob",
                      "subject": f"compat-{tag}", "body": "b"}},
        headers=session_headers(sid))
    posted = json.loads(resp["result"]["content"][0]["text"])
    check(f"[{tag}] tools/call post with session",
          status == 200 and posted["subject"] == f"compat-{tag}",
          json.dumps(posted))

    status, _, _ = cli.rpc("tools/list",
                           headers=session_headers("mb-" + "0" * 32))
    check(f"[{tag}] unknown session 404", status == 404, str(status))
    status, _, _ = cli.rpc("notifications/initialized", omit_id=True,
                           headers=session_headers("mb-" + "1" * 32))
    check(f"[{tag}] unknown session notification 404 (not 202)",
          status == 404, str(status))

    # stale session id on initialize -> fresh session issued
    status, h5, resp = cli.initialize("2025-06-18",
                                      headers={"Mcp-Session-Id": "mb-" + "2" * 32})
    check(f"[{tag}] initialize with stale session id issues fresh",
          status == 200 and h5.get("mcp-session-id") not in (None, "", "mb-" + "2" * 32),
          f"{status} {h5.get('mcp-session-id')}")

    # missing session: strict 400, default legacy-allow
    status, _, resp = cli.rpc("tools/list")
    if strict:
        check(f"[{tag}] missing session 400 (strict)",
              status == 400, str(status))
    else:
        check(f"[{tag}] missing session allowed (legacy stateless)",
              status == 200 and "result" in resp, str(status))

    # --- MCP-Protocol-Version header ---
    status, _, _ = cli.rpc("tools/list", headers={
        "Mcp-Session-Id": sid, "MCP-Protocol-Version": "2099-01-01"})
    check(f"[{tag}] unsupported protocol header 400", status == 400, str(status))
    status, _, _ = cli.rpc("tools/list", headers={
        "Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-03-26"})
    check(f"[{tag}] protocol header != negotiated session version 400",
          status == 400, str(status))
    status, _, resp = cli.rpc("tools/list",
                              headers={"Mcp-Session-Id": sid})
    check(f"[{tag}] absent protocol header allowed (assume 2025-03-26)",
          status == 200, str(status))
    status, _, resp = cli.rpc("tools/list",
                              headers=session_headers(sid26, "2025-03-26"))
    check(f"[{tag}] 2025-03-26 session + matching header ok",
          status == 200, str(status))

    # --- Accept / Content-Type ---
    status, _, _ = cli.call("POST", body={"jsonrpc": "2.0", "id": 1,
                                          "method": "ping"},
                            headers={**session_headers(sid),
                                     "Accept": "text/event-stream"})
    check(f"[{tag}] Accept only text/event-stream on POST 406",
          status == 406, str(status))
    status, _, _ = cli.call("POST", body={"jsonrpc": "2.0", "id": 1,
                                          "method": "ping"},
                            headers={**session_headers(sid),
                                     "Accept": "application/json;q=0, */*;q=0"})
    check(f"[{tag}] Accept refusing JSON (q=0) 406", status == 406, str(status))
    status, _, _ = cli.call("POST", body={"jsonrpc": "2.0", "id": 1,
                                          "method": "ping"},
                            headers={**session_headers(sid),
                                     "Accept": None})
    check(f"[{tag}] absent Accept allowed (legacy)", status == 200, str(status))
    status, _, _ = cli.call("POST", raw_body='{"jsonrpc":"2.0","id":1,"method":"ping"}',
                            headers={**session_headers(sid),
                                     "Content-Type": "text/plain"})
    check(f"[{tag}] Content-Type text/plain 415", status == 415, str(status))
    status, _, _ = cli.call("POST", raw_body='{"jsonrpc":"2.0","id":1,"method":"ping"}',
                            headers={**session_headers(sid),
                                     "Content-Type": "application/json; charset=utf-8"})
    check(f"[{tag}] Content-Type with charset ok", status == 200, str(status))

    # --- Origin ---
    status, h6, _ = cli.rpc("tools/list", headers={
        **session_headers(sid), "Origin": "http://127.0.0.1:9999"})
    check(f"[{tag}] loopback Origin allowed + CORS echo/expose",
          status == 200
          and h6.get("access-control-allow-origin") == "http://127.0.0.1:9999"
          and "Mcp-Session-Id" in h6.get("access-control-expose-headers", ""),
          f"{status} {h6.get('access-control-allow-origin')}")
    status, _, _ = cli.rpc("tools/list", headers={
        **session_headers(sid), "Origin": "https://evil.example.com"})
    check(f"[{tag}] foreign Origin 403", status == 403, str(status))
    status, _, _ = cli.rpc("tools/list", headers={
        **session_headers(sid), "Origin": "null"})
    check(f"[{tag}] Origin null 403", status == 403, str(status))
    status, h7, _ = cli.call("OPTIONS", headers={
        "Origin": "http://localhost:3000",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "authorization, mcp-session-id"},
        token=None)
    check(f"[{tag}] CORS preflight loopback 204 + allow headers",
          status == 204
          and "Mcp-Session-Id" in h7.get("access-control-allow-headers", "")
          and h7.get("access-control-allow-origin") == "http://localhost:3000",
          f"{status} {h7.get('access-control-allow-headers')}")
    status, _, _ = cli.call("OPTIONS", headers={
        "Origin": "https://evil.example.com"}, token=None)
    check(f"[{tag}] CORS preflight foreign Origin 403", status == 403, str(status))

    # --- GET /mcp (405, no server-initiated stream) ---
    status, h8, _ = cli.call("GET", headers={
        **session_headers(sid), "Accept": "text/event-stream"})
    check(f"[{tag}] GET /mcp 405 + Allow POST, DELETE",
          status == 405 and "POST" in h8.get("allow", "")
          and "DELETE" in h8.get("allow", ""),
          f"{status} allow={h8.get('allow')}")
    status, _, _ = cli.call("GET", headers={
        "Mcp-Session-Id": "mb-" + "3" * 32, "Accept": "text/event-stream"})
    check(f"[{tag}] GET /mcp unknown session 404", status == 404, str(status))
    status, _, _ = cli.call("GET", headers={
        **session_headers(sid), "Accept": "application/json"})
    check(f"[{tag}] GET /mcp Accept without SSE 406", status == 406, str(status))

    # --- auth ---
    status, h9, _ = cli.call("POST", body={"jsonrpc": "2.0", "id": 1,
                                           "method": "ping"}, token=None)
    check(f"[{tag}] unauthenticated 401 + WWW-Authenticate Bearer",
          status == 401 and "Bearer" in h9.get("www-authenticate", ""),
          f"{status} {h9.get('www-authenticate')}")

    # --- DELETE termination ---
    status, _, _ = cli.call("DELETE", headers=session_headers(sid))
    check(f"[{tag}] DELETE session 204", status == 204, str(status))
    status, _, _ = cli.rpc("tools/list", headers=session_headers(sid))
    check(f"[{tag}] terminated session reuse 404", status == 404, str(status))
    status, _, _ = cli.call("DELETE", headers=session_headers(sid))
    check(f"[{tag}] DELETE terminated session 404", status == 404, str(status))
    status, _, _ = cli.call("DELETE", headers={
        "Accept": "text/event-stream"})
    check(f"[{tag}] DELETE without session id 400", status == 400, str(status))
    # other session unaffected; re-initialize after 404 works
    status, _, resp = cli.rpc("tools/list",
                              headers=session_headers(sid26, "2025-03-26"))
    check(f"[{tag}] other session survives DELETE", status == 200, str(status))
    status, h10, resp = cli.initialize("2025-06-18")
    check(f"[{tag}] re-initialize after termination issues new session",
          status == 200 and h10.get("mcp-session-id") not in (None, "", sid),
          f"{status} {h10.get('mcp-session-id')}")


class Spawned:
    def __init__(self, binary, strict=False):
        PORT[0] += 1
        self.port = PORT[0]
        fd, self.data = tempfile.mkstemp(suffix=".jsonl")
        os.close(fd)
        env = dict(os.environ, MAILBOX_BLOOD_TOKEN=TOKEN,
                   MAILBOX_BLOOD_DATA=self.data,
                   MAILBOX_BLOOD_PORT=str(self.port),
                   MAILBOX_BLOOD_HEARTBEAT_MS="1000")
        if strict:
            env["MAILBOX_BLOOD_REQUIRE_SESSION"] = "1"
        self.proc = subprocess.Popen([binary], env=env,
                                     stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        cli = Client(self.port)
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                status, _, _ = cli.call("GET", "/healthz", token=None)
                if status == 200:
                    return
            except OSError:
                pass
            time.sleep(0.05)
        raise RuntimeError(f"server on {self.port} did not start")

    def stop(self):
        self.proc.kill()
        self.proc.wait()
        for path in (self.data, self.data + ".sessions"):
            try:
                os.unlink(path)
            except OSError:
                pass


def main():
    print("compat_probe: SIMULATOR of MCP client wire behaviour "
          "(not Dot/Gemini/ChatGPT/Muse live; dummy token, loopback)")
    target = sys.argv[1] if len(sys.argv) > 1 else "./mailbox-blood"
    if target.startswith("http://") or target.startswith("https://"):
        u = urllib.parse.urlparse(target)
        token = sys.argv[2] if len(sys.argv) > 2 else TOKEN
        print(f"probing already-running DUMMY instance at {target} "
              "(strict-mode section skipped)")
        probe(Client(u.port, token), strict=False)
    else:
        srv = Spawned(target, strict=False)
        try:
            probe(Client(srv.port), strict=False)
        finally:
            srv.stop()
        srv = Spawned(target, strict=True)
        try:
            probe(Client(srv.port), strict=True)
        finally:
            srv.stop()
    print("RESULT", "FAIL " + ",".join(FAILURES) if FAILURES else "ALL PASS")
    sys.exit(1 if FAILURES else 0)


if __name__ == "__main__":
    main()
