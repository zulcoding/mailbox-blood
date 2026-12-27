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
                                           temp data, free ports with
                                           own-instance identity check,
                                           inherited strict/allowlist
                                           env cleared; default mode +
                                           MAILBOX_BLOOD_REQUIRE_SESSION=1
                                           strict mode + restart
                                           session-persistence)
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
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse

TOKEN = "dummy-token"
FAILURES = []
CHECKS = [0]

ACCEPT_BOTH = "application/json, text/event-stream"


def check(label, cond, detail=""):
    CHECKS[0] += 1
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


    def raw(self, method, header_lines, body=None, path="/mcp"):
        """Raw request: header_lines are bytes, so duplicate and
        non-UTF-8 fields (inexpressible via a dict) can be sent."""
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
        status = int(head.split(b" ")[1])
        headers = {}
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                k, v = line.split(b":", 1)
                headers[k.strip().lower().decode(errors="replace")] = \
                    v.strip().decode(errors="replace")
        return status, headers, resp_body.decode(errors="replace")


def session_headers(sid, version="2025-06-18"):
    return {"Mcp-Session-Id": sid, "MCP-Protocol-Version": version}


def probe(cli, strict=False):
    tag = "strict" if strict else "default"
    ping_body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'

    def raw_ping(sid, extra):
        return cli.raw("POST", [
            f"Authorization: Bearer {TOKEN}".encode(),
            b"Content-Type: application/json",
            f"Mcp-Session-Id: {sid}".encode(),
            b"MCP-Protocol-Version: 2025-06-18",
        ] + extra, ping_body)[0]

    def fresh_sid():
        _, hh, _ = cli.initialize("2025-06-18")
        return hh.get("mcp-session-id", "")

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

    # Browser flow: the initialize response itself (the one issuing
    # the session) must expose both negotiated headers via CORS.
    status, hc, resp = cli.initialize(
        "2025-06-18", headers={"Origin": "http://127.0.0.1:9999"})
    exposed = {t.strip().lower() for t in
               hc.get("access-control-expose-headers", "").split(",")}
    check(f"[{tag}] CORS initialize issues session + protocol header",
          status == 200
          and hc.get("mcp-session-id", "").startswith("mb-")
          and hc.get("mcp-protocol-version") == "2025-06-18"
          and resp["result"]["protocolVersion"] == "2025-06-18",
          f"{status} {hc.get('mcp-session-id')}")
    check(f"[{tag}] CORS initialize expose/allow-origin/Vary",
          hc.get("access-control-allow-origin") == "http://127.0.0.1:9999"
          and "origin" in hc.get("vary", "").lower()
          and exposed == {"mcp-session-id", "mcp-protocol-version"},
          f"{hc.get('access-control-allow-origin')} "
          f"expose={hc.get('access-control-expose-headers')} "
          f"vary={hc.get('vary')}")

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
    for accept in ("application/json;q=0, */*;q=1",
                   "*/*;q=1, application/json;q=0"):
        status, _, _ = cli.call(
            "POST", body={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={**session_headers(sid), "Accept": accept})
        check(f"[{tag}] Accept exact q=0 beats wildcard q=1 ({accept}) 406",
              status == 406, str(status))
    status, _, _ = cli.call("POST", body={"jsonrpc": "2.0", "id": 1,
                                          "method": "ping"},
                            headers={**session_headers(sid),
                                     "Accept": "application/*;q=0, */*;q=1"})
    check(f"[{tag}] Accept type/* q=0 beats */* q=1 406",
          status == 406, str(status))
    status, _, _ = cli.call("POST", body={"jsonrpc": "2.0", "id": 1,
                                          "method": "ping"},
                            headers={**session_headers(sid),
                                     "Accept": "application/json;q=0.5, */*;q=0"})
    check(f"[{tag}] Accept exact q=0.5 beats */* q=0 200",
          status == 200, str(status))
    status, _, _ = cli.call("POST", body={"jsonrpc": "2.0", "id": 1,
                                          "method": "ping"},
                            headers={**session_headers(sid),
                                     "Accept": "application/json;q=2, */*;q=1"})
    check(f"[{tag}] Accept malformed q on exact range 406",
          status == 406, str(status))
    # Repeated Accept fields combine into one list.
    check(f"[{tag}] repeated Accept fields combine (SSE + JSON) 200",
          raw_ping(sid, [b"Accept: text/event-stream",
                         b"Accept: application/json"]) == 200)
    check(f"[{tag}] repeated Accept exact q=0 + wildcard q=1 406",
          raw_ping(sid, [b"Accept: application/json;q=0",
                         b"Accept: */*;q=1"]) == 406)
    check(f"[{tag}] repeated Accept wildcard q=1 + exact q=0 406",
          raw_ping(sid, [b"Accept: */*;q=1",
                         b"Accept: application/json;q=0"]) == 406)
    check(f"[{tag}] repeated Accept contradictory exact q=0/q=1 406",
          raw_ping(sid, [b"Accept: application/json;q=0",
                         b"Accept: application/json;q=1"]) == 406)
    check(f"[{tag}] non-UTF-8 Accept 406",
          raw_ping(sid, [b"Accept: application/json\xff"]) == 406)
    check(f"[{tag}] empty Accept present 406",
          raw_ping(sid, [b"Accept:"]) == 406)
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
          and {t.strip().lower() for t in
               h6.get("access-control-expose-headers", "").split(",")}
          == {"mcp-session-id", "mcp-protocol-version"}
          and "origin" in h6.get("vary", "").lower(),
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
          and {t.strip().upper() for t in
               h7.get("access-control-allow-methods", "").split(",")}
          == {"POST", "GET", "DELETE", "OPTIONS"}
          and {t.strip().lower() for t in
               h7.get("access-control-allow-headers", "").split(",")}
          == {"authorization", "content-type", "accept",
              "mcp-session-id", "mcp-protocol-version"}
          and h7.get("access-control-allow-origin") == "http://localhost:3000"
          and "origin" in h7.get("vary", "").lower(),
          f"{status} {h7.get('access-control-allow-headers')}")
    status, _, _ = cli.call("OPTIONS", headers={
        "Origin": "https://evil.example.com"}, token=None)
    check(f"[{tag}] CORS preflight foreign Origin 403", status == 403, str(status))

    # Duplicate / non-UTF-8 / empty singleton headers fail closed:
    # a first allowed Origin must not hide a second disallowed one,
    # and a malformed Origin/protocol must not read as absent.
    check(f"[{tag}] duplicate Origin allowed+foreign 403",
          raw_ping(sid, [b"Accept: application/json",
                         b"Origin: http://127.0.0.1:9999",
                         b"Origin: https://evil.example.com"]) == 403)
    check(f"[{tag}] duplicate Origin foreign+allowed 403",
          raw_ping(sid, [b"Accept: application/json",
                         b"Origin: https://evil.example.com",
                         b"Origin: http://127.0.0.1:9999"]) == 403)
    check(f"[{tag}] duplicate Origin identical allowed 403",
          raw_ping(sid, [b"Accept: application/json",
                         b"Origin: http://127.0.0.1:9999",
                         b"Origin: http://127.0.0.1:9999"]) == 403)
    check(f"[{tag}] non-UTF-8 Origin 403",
          raw_ping(sid, [b"Accept: application/json",
                         b"Origin: http://127.0.0.1/\xff"]) == 403)
    check(f"[{tag}] empty Origin 403 (blank allowlist entry no match)",
          raw_ping(sid, [b"Accept: application/json",
                         b"Origin:"]) == 403)
    check(f"[{tag}] duplicate MCP-Protocol-Version identical 400",
          cli.raw("POST", [
              f"Authorization: Bearer {TOKEN}".encode(),
              b"Content-Type: application/json",
              b"Accept: application/json",
              f"Mcp-Session-Id: {sid}".encode(),
              b"MCP-Protocol-Version: 2025-06-18",
              b"MCP-Protocol-Version: 2025-06-18",
          ], ping_body)[0] == 400)
    check(f"[{tag}] duplicate MCP-Protocol-Version valid+unsupported 400",
          cli.raw("POST", [
              f"Authorization: Bearer {TOKEN}".encode(),
              b"Content-Type: application/json",
              b"Accept: application/json",
              f"Mcp-Session-Id: {sid}".encode(),
              b"MCP-Protocol-Version: 2025-06-18",
              b"MCP-Protocol-Version: 2099-01-01",
          ], ping_body)[0] == 400)
    check(f"[{tag}] non-UTF-8 MCP-Protocol-Version 400",
          cli.raw("POST", [
              f"Authorization: Bearer {TOKEN}".encode(),
              b"Content-Type: application/json",
              b"Accept: application/json",
              f"Mcp-Session-Id: {sid}".encode(),
              b"MCP-Protocol-Version: \xff",
          ], ping_body)[0] == 400)
    check(f"[{tag}] duplicate Mcp-Session-Id 400",
          cli.raw("POST", [
              f"Authorization: Bearer {TOKEN}".encode(),
              b"Content-Type: application/json",
              b"Accept: application/json",
              f"Mcp-Session-Id: {sid}".encode(),
              f"Mcp-Session-Id: {sid}".encode(),
              b"MCP-Protocol-Version: 2025-06-18",
          ], ping_body)[0] == 400)
    check(f"[{tag}] non-UTF-8 Mcp-Session-Id 400",
          cli.raw("POST", [
              f"Authorization: Bearer {TOKEN}".encode(),
              b"Content-Type: application/json",
              b"Accept: application/json",
              b"Mcp-Session-Id: mb-\xff",
              b"MCP-Protocol-Version: 2025-06-18",
          ], ping_body)[0] == 400)
    check(f"[{tag}] duplicate Authorization 401",
          cli.raw("POST", [
              f"Authorization: Bearer {TOKEN}".encode(),
              f"Authorization: Bearer {TOKEN}".encode(),
              b"Content-Type: application/json",
              b"Accept: application/json",
              f"Mcp-Session-Id: {sid}".encode(),
              b"MCP-Protocol-Version: 2025-06-18",
          ], ping_body)[0] == 401)
    check(f"[{tag}] duplicate Content-Type 415",
          cli.raw("POST", [
              f"Authorization: Bearer {TOKEN}".encode(),
              b"Content-Type: application/json",
              b"Content-Type: application/json",
              b"Accept: application/json",
              f"Mcp-Session-Id: {sid}".encode(),
              b"MCP-Protocol-Version: 2025-06-18",
          ], ping_body)[0] == 415)
    check(f"[{tag}] CORS preflight duplicate Origin 403",
          cli.raw("OPTIONS", [
              b"Origin: http://localhost:3000",
              b"Origin: https://evil.example.com",
              b"Access-Control-Request-Method: POST",
          ])[0] == 403)
    check(f"[{tag}] CORS preflight non-UTF-8 Origin 403",
          cli.raw("OPTIONS", [
              b"Origin: http://localhost/\xff",
              b"Access-Control-Request-Method: POST",
          ])[0] == 403)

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

    status, _, _ = cli.call("GET", headers={
        **session_headers(sid),
        "Accept": "text/event-stream;q=0, */*;q=1"})
    check(f"[{tag}] GET Accept SSE exact q=0 beats wildcard q=1 406",
          status == 406, str(status))
    status, _, _ = cli.call("GET", headers={
        **session_headers(sid), "Accept": "text/*;q=0, */*;q=1"})
    check(f"[{tag}] GET Accept text/* q=0 beats */* q=1 406",
          status == 406, str(status))
    status, _, _ = cli.call("GET", headers={
        **session_headers(sid),
        "Accept": "text/event-stream;q=0.5, */*;q=0"})
    check(f"[{tag}] GET Accept SSE exact q=0.5 beats */* q=0 405",
          status == 405, str(status))

    # --- auth ---
    status, h9, _ = cli.call("POST", body={"jsonrpc": "2.0", "id": 1,
                                           "method": "ping"}, token=None)
    check(f"[{tag}] unauthenticated 401 + WWW-Authenticate Bearer",
          status == 401 and "Bearer" in h9.get("www-authenticate", ""),
          f"{status} {h9.get('www-authenticate')}")

    # --- DELETE termination ---
    # DELETE has no Accept requirement: JSON-only, combined, and
    # even refuse-everything Accept still terminate (204).
    for label, accept in (("JSON-only", "application/json"),
                          ("combined", ACCEPT_BOTH),
                          ("refuse-all", "*/*;q=0")):
        dsid = fresh_sid()
        status, _, _ = cli.call("DELETE", headers={
            **session_headers(dsid), "Accept": accept})
        check(f"[{tag}] DELETE Accept {label} 204",
              status == 204, str(status))
        status, _, _ = cli.rpc("tools/list", headers=session_headers(dsid))
        check(f"[{tag}] DELETE Accept {label} reuse 404",
              status == 404, str(status))
    status, _, _ = cli.call("DELETE", headers=session_headers(sid))
    check(f"[{tag}] DELETE absent Accept 204", status == 204, str(status))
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


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class Spawned:
    """Disposable dummy instance on a free loopback port.

    Readiness is identity-checked, not just /healthz 200: the
    spawned child must still be alive and an initialize against
    the port must record its session in THIS instance's temp
    .sessions file. If an unrelated instance already occupies the
    port (child fails to bind, or the session lands elsewhere),
    the attempt is discarded and retried on a new free port --
    the probe never runs against someone else's instance.
    Inherited MAILBOX_BLOOD_REQUIRE_SESSION / _ALLOWED_ORIGINS are
    cleared and the mode is set explicitly for both children, so
    a strict shell env cannot turn the "default" instance strict.
    """

    def __init__(self, binary, strict=False, data=None, extra_env=None):
        self.binary = binary
        self.strict = strict
        self.extra_env = extra_env or {}
        self.owns_data = data is None
        if data is None:
            fd, data = tempfile.mkstemp(suffix=".jsonl")
            os.close(fd)
        self.data = data
        self.proc = None
        self.port = None
        try:
            self._start()
        except Exception:
            if self.owns_data:
                self._unlink()
            raise

    def _unlink(self):
        for path in (self.data, self.data + ".sessions"):
            try:
                os.unlink(path)
            except OSError:
                pass

    def _start(self):
        last_err = None
        for _attempt in range(5):
            self.port = free_port()
            env = dict(os.environ)
            env.pop("MAILBOX_BLOOD_REQUIRE_SESSION", None)
            env.pop("MAILBOX_BLOOD_ALLOWED_ORIGINS", None)
            env.update(MAILBOX_BLOOD_TOKEN=TOKEN,
                       MAILBOX_BLOOD_DATA=self.data,
                       MAILBOX_BLOOD_PORT=str(self.port),
                       MAILBOX_BLOOD_HEARTBEAT_MS="1000",
                       MAILBOX_BLOOD_REQUIRE_SESSION="1" if self.strict else "0",
                       MAILBOX_BLOOD_ALLOWED_ORIGINS="")
            for key, value in self.extra_env.items():
                if value is None:
                    env.pop(key, None)
                else:
                    env[key] = value
            self.proc = subprocess.Popen([self.binary], env=env,
                                         stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL)
            try:
                self._wait_identity()
                return
            except Exception as err:  # bind race / wrong instance / dead child
                last_err = err
                self._kill()
        raise RuntimeError(f"could not spawn own instance: {last_err}")

    def _wait_identity(self):
        cli = Client(self.port)
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"child exited rc={self.proc.returncode} "
                    f"(port {self.port} occupied?)")
            try:
                status, _, body = cli.call("GET", "/healthz", token=None)
            except OSError:
                time.sleep(0.05)
                continue
            if status != 200 or "mailbox-blood" not in body:
                raise RuntimeError(f"unexpected /healthz {status} {body[:80]}")
            # Settle before any state-changing request: if an
            # unrelated instance owned the port, our child fails
            # to bind and exits (rc=1) within this window, so we
            # discard the attempt without mutating that instance.
            settle_end = time.time() + 0.3
            while time.time() < settle_end:
                if self.proc.poll() is not None:
                    raise RuntimeError(
                        f"child exited rc={self.proc.returncode} "
                        f"(port {self.port} owned by unrelated instance)")
                time.sleep(0.02)
            # Identity: initialize must write into our .sessions file.
            status, h, _ = cli.initialize("2025-06-18")
            sid = h.get("mcp-session-id", "")
            if status != 200 or not sid:
                raise RuntimeError(f"identity initialize {status}")
            try:
                with open(self.data + ".sessions") as f:
                    recorded = f.read()
            except OSError:
                recorded = ""
            if f"+{sid} " not in recorded:
                raise RuntimeError(
                    "port answered by an unrelated instance "
                    "(session not in own .sessions file)")
            if self.proc.poll() is not None:
                raise RuntimeError("child exited after identity check")
            return
        raise RuntimeError(f"server on {self.port} did not start")

    def _kill(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
        if self.proc is not None:
            self.proc.wait()

    def stop(self, cleanup=True):
        self._kill()
        if cleanup:
            self._unlink()

    def restart(self):
        """Same data/sessions files, new free port (persistence)."""
        self._kill()
        self._start()


def identity_probe(binary):
    """Occupied-port attempt must not exercise the occupier.

    Rig free_port to hand Spawned the occupier's port first; it
    must detect the bind failure, retry on a real free port, and
    leave the occupier's session file byte-identical.
    """
    occupier = Spawned(binary, strict=False)
    try:
        with open(occupier.data + ".sessions") as f:
            before = f.read()
        real_free_port = free_port
        calls = [0]

        def rigged_free_port():
            calls[0] += 1
            return occupier.port if calls[0] == 1 else real_free_port()

        globals()["free_port"] = rigged_free_port
        try:
            victim = Spawned(binary, strict=False)
        finally:
            globals()["free_port"] = real_free_port
        try:
            with open(occupier.data + ".sessions") as f:
                after = f.read()
            check("[identity] occupied port retries, occupier untouched",
                  victim.port != occupier.port and after == before
                  and victim.proc.poll() is None,
                  f"occupier={occupier.port} own={victim.port}")
        finally:
            victim.stop()
    finally:
        occupier.stop()


def persistence_probe(binary):
    """Session + tombstone survive restart (file-backed sessions)."""
    srv = Spawned(binary, strict=False)
    try:
        cli = Client(srv.port)
        _, h, _ = cli.initialize("2025-06-18")
        sid = h.get("mcp-session-id", "")
        cli.rpc("tools/call", {
            "name": "post_message",
            "arguments": {"sender": "probe", "recipient": "bob",
                          "subject": "persist-restart", "body": "b"}},
            headers=session_headers(sid))
        srv.restart()
        cli = Client(srv.port)
        status, _, resp = cli.rpc("tools/list",
                                  headers=session_headers(sid))
        check("[restart] session survives restart",
              status == 200 and "result" in resp, str(status))
        status, _, resp = cli.rpc("tools/call", {
            "name": "read_inbox",
            "arguments": {"recipient": "bob", "limit": 10}},
            headers=session_headers(sid))
        inbox = json.loads(resp["result"]["content"][0]["text"])
        check("[restart] message survives restart",
              any(m["subject"] == "persist-restart"
                  for m in inbox["messages"]), json.dumps(inbox)[:160])
        status, _, _ = cli.call("DELETE", headers={
            **session_headers(sid), "Accept": "application/json"})
        check("[restart] DELETE after restart 204", status == 204, str(status))
        srv.restart()
        cli = Client(srv.port)
        status, _, _ = cli.rpc("tools/list",
                               headers=session_headers(sid))
        check("[restart] terminated session stays 404 after restart",
              status == 404, str(status))
    finally:
        srv.stop()


def main():
    print("compat_probe: SIMULATOR of MCP client wire behaviour "
          "(not Dot/Gemini/ChatGPT/Muse live; dummy token, loopback)")
    target = sys.argv[1] if len(sys.argv) > 1 else "./mailbox-blood"
    if target.startswith("http://") or target.startswith("https://"):
        u = urllib.parse.urlparse(target)
        token = sys.argv[2] if len(sys.argv) > 2 else TOKEN
        print(f"probing already-running DUMMY instance at {target} "
              "(strict-mode + restart sections skipped)")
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
        identity_probe(target)
        persistence_probe(target)
    print("RESULT", ("FAIL " + ",".join(FAILURES)) if FAILURES
          else f"ALL PASS ({CHECKS[0]} checks)")
    sys.exit(1 if FAILURES else 0)


if __name__ == "__main__":
    main()
