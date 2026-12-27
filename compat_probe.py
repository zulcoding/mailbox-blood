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
                                           instances (unique random
                                           dummy token per instance,
                                           temp data, free ports with
                                           listener-ownership proof
                                           before any request,
                                           inherited strict/allowlist
                                           env cleared; default mode +
                                           MAILBOX_BLOOD_REQUIRE_SESSION=1
                                           strict mode + identity
                                           (incl. delayed child) +
                                           restart persistence +
                                           session-store failure +
                                           URL-mode validation/token)
  compat_probe.py http://127.0.0.1:PORT [token]
                                           probe an already-running
                                           DUMMY instance (strict-mode
                                           section skipped; never point
                                           this at the live mailbox).
                                           URL mode accepts ONLY that
                                           canonical form (optionally
                                           with a /mcp path): any other
                                           scheme/host/path/query is
                                           rejected before any request,
                                           so it can never silently
                                           probe a different endpoint.

Spec basis: MCP 2025-03-26 and 2025-06-18 Streamable HTTP transport +
lifecycle version negotiation.
"""
import atexit
import http.client
import json
import os
import re
import secrets
import shlex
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


class Headers:
    """Response headers preserving EVERY field instance.

    A plain dict keeps only the last repeated field, which let a
    duplicated Allow/Access-Control-Allow-Origin hide behind the
    expected value. Here .get() returns the value only when the
    field appears exactly once (a duplicate yields a sentinel no
    assertion accepts), .all() exposes every instance, and token
    helpers poison their set on duplicates."""

    DUPLICATE = "\x00duplicate-field\x00"

    def __init__(self, pairs):
        self._values = {}
        for name, value in pairs:
            self._values.setdefault(name.lower(), []).append(value.strip())

    def all(self, name):
        return list(self._values.get(name.lower(), []))

    def count(self, name):
        return len(self._values.get(name.lower(), []))

    def get(self, name, default=None):
        values = self._values.get(name.lower(), [])
        if len(values) == 1:
            return values[0]
        if len(values) > 1:
            return self.DUPLICATE + ",".join(values)
        return default

    def __contains__(self, name):
        return name.lower() in self._values


def header_tokens(headers, name):
    """Exact comma-separated header tokens, case-normalized.
    Substring checks would accept Vary: X-Origin or Allow: XPOST;
    a repeated field poisons the set instead of being folded."""
    tokens = {t.strip().lower() for v in headers.all(name)
              for t in v.split(",") if t.strip()}
    if headers.count(name) > 1:
        tokens.add(Headers.DUPLICATE)
    return tokens


def header_tokens_exact(headers, name):
    """Like header_tokens but case-SENSITIVE: HTTP method names in
    Allow / Access-Control-Allow-Methods are case-sensitive, so a
    lowercased advertisement must not satisfy the assertion."""
    tokens = {t.strip() for v in headers.all(name)
              for t in v.split(",") if t.strip()}
    if headers.count(name) > 1:
        tokens.add(Headers.DUPLICATE)
    return tokens


_SID_RE = re.compile(r"mb-[0-9a-f]{32}\Z")


def valid_sid(sid):
    """Central session-id format: mb- + 128-bit lowercase hex.
    A prefix check would accept the incomplete string 'mb-'."""
    return isinstance(sid, str) and _SID_RE.fullmatch(sid) is not None


class Client:
    """One simulated MCP client endpoint (headers set per call)."""

    def __init__(self, port, token=TOKEN):
        self.port = port
        self.token = token
        # Every session id this client has ever been issued, so
        # freshness assertions compare against the complete set,
        # not just the one value being replaced.
        self.issued = []

    def _note_issued(self, headers):
        for sid in headers.all("mcp-session-id"):
            self.issued.append(sid)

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
        resp_headers = Headers(r.getheaders())
        c.close()
        self._note_issued(resp_headers)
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
        pairs = []
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                k, v = line.split(b":", 1)
                pairs.append((k.strip().decode(errors="replace"),
                              v.strip().decode(errors="replace")))
        headers = Headers(pairs)
        self._note_issued(headers)
        return status, headers, resp_body.decode(errors="replace")


def session_headers(sid, version="2025-06-18"):
    return {"Mcp-Session-Id": sid, "MCP-Protocol-Version": version}


def probe(cli, strict=False):
    tag = "strict" if strict else "default"
    ping_body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
    # Raw fixtures must use the configured (possibly CLI-supplied)
    # token, exactly like ordinary requests -- not the module default.
    auth_line = f"Authorization: Bearer {cli.token}".encode()

    def raw_ping(sid, extra):
        return cli.raw("POST", [
            auth_line,
            b"Content-Type: application/json",
            f"Mcp-Session-Id: {sid}".encode(),
            b"MCP-Protocol-Version: 2025-06-18",
        ] + extra, ping_body)[0]

    def initialize_fresh(label, version="2025-06-18", headers=None):
        """Initialize and assert the issued id is well-formed AND
        fresh against every id issued earlier in this run."""
        before = set(cli.issued)
        status, hh, resp = cli.initialize(version, headers=headers)
        new_sid = hh.get("mcp-session-id", "")
        check(f"[{tag}] {label} issues fresh well-formed session id",
              status == 200 and valid_sid(new_sid)
              and new_sid not in before
              and hh.count("mcp-session-id") == 1,
              f"{status} {new_sid}")
        return status, hh, resp, new_sid

    def fresh_sid(label="DELETE fixture initialize"):
        return initialize_fresh(label)[3]

    # --- initialize negotiation ---
    status, h, resp, sid = initialize_fresh(
        "initialize 2025-06-18", "2025-06-18")
    check(f"[{tag}] initialize 2025-06-18 echoed",
          status == 200
          and resp["result"]["protocolVersion"] == "2025-06-18",
          f"{status} {json.dumps(resp)[:140]}")
    check(f"[{tag}] initialize MCP-Protocol-Version header",
          h.get("mcp-protocol-version") == "2025-06-18", str(h.get("mcp-protocol-version")))
    check(f"[{tag}] initialize capabilities/serverInfo",
          "tools" in resp["result"]["capabilities"]
          and resp["result"]["serverInfo"]["name"] == "mailbox-blood")

    # Browser flow: the initialize response itself (the one issuing
    # the session) must expose both negotiated headers via CORS.
    status, hc, resp, _cors_sid = initialize_fresh(
        "CORS initialize", "2025-06-18",
        headers={"Origin": "http://127.0.0.1:9999"})
    exposed = header_tokens(hc, "access-control-expose-headers")
    check(f"[{tag}] CORS initialize issues session + protocol header",
          status == 200
          and valid_sid(hc.get("mcp-session-id", ""))
          and hc.get("mcp-protocol-version") == "2025-06-18"
          and resp["result"]["protocolVersion"] == "2025-06-18",
          f"{status} {hc.get('mcp-session-id')}")
    check(f"[{tag}] CORS initialize expose/allow-origin/Vary",
          hc.get("access-control-allow-origin") == "http://127.0.0.1:9999"
          and header_tokens(hc, "vary") == {"origin"}
          and exposed == {"mcp-session-id", "mcp-protocol-version"},
          f"{hc.get('access-control-allow-origin')} "
          f"expose={hc.get('access-control-expose-headers')} "
          f"vary={hc.get('vary')}")

    _, h2, resp, sid26 = initialize_fresh(
        "initialize 2025-03-26", "2025-03-26")
    check(f"[{tag}] initialize 2025-03-26 echoed + own session",
          resp["result"]["protocolVersion"] == "2025-03-26"
          and valid_sid(sid26) and sid26 != sid,
          f"{resp['result']['protocolVersion']} {sid26}")

    _, _, resp, _legacy_sid = initialize_fresh(
        "initialize 2024-11-05", "2024-11-05")
    check(f"[{tag}] initialize 2024-11-05 legacy echoed",
          resp["result"]["protocolVersion"] == "2024-11-05")

    status, h3, resp, _negotiated_sid = initialize_fresh(
        "unsupported version initialize", "2099-01-01")
    check(f"[{tag}] unsupported version negotiates to latest supported",
          status == 200
          and resp["result"]["protocolVersion"] == "2025-06-18"
          and valid_sid(h3.get("mcp-session-id", "")),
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

    # MCP lifecycle: initialize carrying an unknown/terminated
    # session id -> 404, no session issued; the client must
    # re-initialize WITHOUT the id. A live id re-issues fresh.
    status, h5, resp = cli.initialize(
        "2025-06-18", headers={"Mcp-Session-Id": "mb-" + "2" * 32})
    check(f"[{tag}] initialize with unknown session id 404, none issued",
          status == 404 and "mcp-session-id" not in h5,
          f"{status} {h5.get('mcp-session-id')}")
    status, h5, resp, live_reinit_sid = initialize_fresh(
        "initialize with live session id", "2025-06-18",
        headers={"Mcp-Session-Id": sid})
    check(f"[{tag}] initialize with live session id re-issues fresh",
          status == 200 and live_reinit_sid != sid,
          f"{status} {live_reinit_sid}")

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
    # RFC 9110 Accept structure (12.5.1 + 5.6.6): qvalue grammar,
    # duplicate/malformed q anywhere fails closed, quoted parameters
    # never invent ranges, q is the weight wherever it appears and
    # every other parameter is a media-type parameter regardless of
    # position (no legacy accept extensions), empty parameter slots
    # are grammatical, whitespace around "=" is not.
    for accept, want, label in (
            ("application/json;q=1.", 200, "q=1. valid"),
            ("application/json;q=0.", 406, "q=0. refuses"),
            ("application/json;q=0;q=1", 406, "duplicate q 0 then 1"),
            ("application/json;q=1;q=0", 406, "duplicate q 1 then 0"),
            ("application/json;q=0. 5", 406, "space inside q value"),
            ("application/json, */*;q=2", 406,
             "malformed lower-specificity q"),
            ("text/plain;q=2, application/json", 406,
             "malformed non-matching q"),
            ('text/plain;note="x,application/json,y"', 406,
             "quoted comma invents no JSON range"),
            ('text/plain;note="x\\",application/json,y"', 406,
             "escaped quote in quoted comma"),
            ('application/json;profile="example";q=0, */*;q=1', 200,
             "media-param refusal does not match plain JSON"),
            ('application/json;profile="example"', 406,
             "media-param range alone does not match plain JSON"),
            ("application/json;q=1;profile=example", 406,
             "param after q is still a media parameter"),
            ("application/json;profile=example;q=1", 406,
             "param before q is a media parameter (order-free)"),
            ("application/json;q=0;profile=example, */*;q=1", 200,
             "param-after-q refusal does not match plain JSON"),
            ('application/json;q=1;note="a;b,c"', 406,
             "quoted comma/semicolon param after q"),
            ("application/json; q = 0.5", 406,
             "whitespace around = is malformed"),
            ("application/json;q= 0.5", 406,
             "whitespace after = is malformed"),
            ("application/json ; q=0.5", 200,
             "OWS around ; is grammatical"),
            ("application/json;", 200, "empty parameter slot"),
            ("application/json;;q=1", 200,
             "empty slot before q"),
            ("application/json;;q=0, */*;q=1", 406,
             "empty slot, exact q=0 still refuses"),
            ("APPLICATION/JSON;Q=1", 200, "case-insensitive media/q"),
            ('application/json;q="1"', 406, "quoted q"),
            ("application/json;q=1.001", 406, "q above 1"),
            ("application/json;q=0.0000", 406, "q too many digits"),
            ('text/plain;note="unterminated, application/json', 406,
             "unterminated quoted parameter"),
            ("application/json;profile=a;profile=b;q=0, */*;q=1", 406,
             "duplicate media parameter"),
            ("application/json;q=1;foo", 406,
             "bare parameter after q malformed"),
            ("application/json;foo;q=1", 406, "bare media parameter"),
            ("application/json,, */*;q=0", 200,
             "empty list element ignored"),
            ("*/json, */*;q=1", 406, "malformed media range"),
    ):
        status, _, _ = cli.call(
            "POST", body={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={**session_headers(sid), "Accept": accept})
        check(f"[{tag}] Accept {label} {want}", status == want,
              f"{status} {accept}")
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
          and header_tokens(h6, "access-control-expose-headers")
          == {"mcp-session-id", "mcp-protocol-version"}
          and header_tokens(h6, "vary") == {"origin"},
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
          and header_tokens_exact(h7, "access-control-allow-methods")
          == {"POST", "GET", "DELETE", "OPTIONS"}
          and header_tokens(h7, "access-control-allow-headers")
          == {"authorization", "content-type", "accept",
              "mcp-session-id", "mcp-protocol-version"}
          and h7.get("access-control-allow-origin") == "http://localhost:3000"
          and header_tokens(h7, "vary") == {"origin"},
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
              auth_line,
              b"Content-Type: application/json",
              b"Accept: application/json",
              f"Mcp-Session-Id: {sid}".encode(),
              b"MCP-Protocol-Version: 2025-06-18",
              b"MCP-Protocol-Version: 2025-06-18",
          ], ping_body)[0] == 400)
    check(f"[{tag}] duplicate MCP-Protocol-Version valid+unsupported 400",
          cli.raw("POST", [
              auth_line,
              b"Content-Type: application/json",
              b"Accept: application/json",
              f"Mcp-Session-Id: {sid}".encode(),
              b"MCP-Protocol-Version: 2025-06-18",
              b"MCP-Protocol-Version: 2099-01-01",
          ], ping_body)[0] == 400)
    check(f"[{tag}] non-UTF-8 MCP-Protocol-Version 400",
          cli.raw("POST", [
              auth_line,
              b"Content-Type: application/json",
              b"Accept: application/json",
              f"Mcp-Session-Id: {sid}".encode(),
              b"MCP-Protocol-Version: \xff",
          ], ping_body)[0] == 400)
    check(f"[{tag}] duplicate Mcp-Session-Id 400",
          cli.raw("POST", [
              auth_line,
              b"Content-Type: application/json",
              b"Accept: application/json",
              f"Mcp-Session-Id: {sid}".encode(),
              f"Mcp-Session-Id: {sid}".encode(),
              b"MCP-Protocol-Version: 2025-06-18",
          ], ping_body)[0] == 400)
    check(f"[{tag}] non-UTF-8 Mcp-Session-Id 400",
          cli.raw("POST", [
              auth_line,
              b"Content-Type: application/json",
              b"Accept: application/json",
              b"Mcp-Session-Id: mb-\xff",
              b"MCP-Protocol-Version: 2025-06-18",
          ], ping_body)[0] == 400)
    check(f"[{tag}] duplicate Authorization 401",
          cli.raw("POST", [
              auth_line,
              auth_line,
              b"Content-Type: application/json",
              b"Accept: application/json",
              f"Mcp-Session-Id: {sid}".encode(),
              b"MCP-Protocol-Version: 2025-06-18",
          ], ping_body)[0] == 401)
    check(f"[{tag}] duplicate Content-Type 415",
          cli.raw("POST", [
              auth_line,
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
    check(f"[{tag}] GET /mcp 405 + Allow POST, DELETE, OPTIONS",
          status == 405
          and header_tokens_exact(h8, "allow")
          == {"POST", "DELETE", "OPTIONS"},
          f"{status} allow={h8.all('allow')}")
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
          status == 401
          and h9.get("www-authenticate", "").strip().lower() == "bearer",
          f"{status} {h9.get('www-authenticate')}")

    # --- DELETE termination ---
    # DELETE has no Accept requirement: JSON-only, combined, and
    # even refuse-everything Accept still terminate (204).
    for label, accept in (("JSON-only", "application/json"),
                          ("combined", ACCEPT_BOTH),
                          ("refuse-all", "*/*;q=0")):
        dsid = fresh_sid(f"DELETE Accept {label} fixture initialize")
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
    # other session unaffected; terminated id on initialize is 404
    # (lifecycle), then re-initialize WITHOUT the id issues fresh.
    status, _, resp = cli.rpc("tools/list",
                              headers=session_headers(sid26, "2025-03-26"))
    check(f"[{tag}] other session survives DELETE", status == 200, str(status))
    status, h10, resp = cli.initialize(
        "2025-06-18", headers={"Mcp-Session-Id": sid})
    check(f"[{tag}] initialize with terminated session id 404, none issued",
          status == 404 and "mcp-session-id" not in h10,
          f"{status} {h10.get('mcp-session-id')}")
    status, h10, resp, reinit_sid = initialize_fresh(
        "re-initialize after termination (no session id)", "2025-06-18")
    check(f"[{tag}] re-initialize after termination issues new session",
          status == 200 and reinit_sid != sid,
          f"{status} {reinit_sid}")


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _listener_inodes(port):
    """Inodes of LISTEN sockets on `port` from /proc/net/tcp{,6}."""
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
            "/proc/net/tcp unavailable: spawned mode needs Linux "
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


def _owns_listener(proc, port):
    """True only when the sole listener on `port` is the child's."""
    listeners = _listener_inodes(port)
    return len(listeners) == 1 and bool(
        listeners & _child_socket_inodes(proc.pid))


_LIVE_SPAWNED = set()


def _stop_live_spawned():
    for srv in list(_LIVE_SPAWNED):
        try:
            srv.stop()
        except Exception:
            pass


atexit.register(_stop_live_spawned)


class Spawned:
    """Disposable dummy instance on a free loopback port.

    Ownership is proven BEFORE any request is sent, state-changing
    or not: the sole LISTEN socket on the port (via /proc/net/tcp)
    must be owned by the spawned child (via /proc/<pid>/fd). While
    the listener is absent or belongs to someone else -- including
    a slow child that has not attempted its bind yet -- nothing is
    sent; the attempt waits for the child to own the port or exit
    (bind failure), then retries on a new free port. Only after
    that proof does an initialize run, and it must still record
    its session in THIS instance's temp .sessions file.

    The connection itself is additionally bound to the verified
    instance by a unique random token generated per Spawned (only
    this child knows it): if the verified child dies and another
    instance acquires the port between the ownership proof and a
    later connect, that replacement rejects our authenticated
    writes with 401 before any session/message state is touched.
    An occupier is therefore never written to, however slow the
    child starts or however the listener changes hands.
    Inherited MAILBOX_BLOOD_REQUIRE_SESSION / _ALLOWED_ORIGINS are
    cleared and the mode is set explicitly for both children, so
    a strict shell env cannot turn the "default" instance strict.
    Live instances are registered for atexit cleanup, so an
    exception mid-section cannot orphan a spawned server.
    """

    def __init__(self, binary, strict=False, data=None, extra_env=None,
                 token=None):
        self.binary = binary
        self.strict = strict
        self.extra_env = extra_env or {}
        self.token = token if token is not None \
            else "dummy-" + secrets.token_hex(16)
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
        _LIVE_SPAWNED.add(self)

    def _unlink(self):
        for path in (self.data, self.data + ".sessions"):
            try:
                if os.path.isdir(path):
                    os.rmdir(path)
                else:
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
            env.update(MAILBOX_BLOOD_TOKEN=self.token,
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
        # Phase 1: prove listener ownership before sending anything.
        deadline = time.time() + 10
        while True:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"child exited rc={self.proc.returncode} "
                    f"(port {self.port} occupied?)")
            listeners = _listener_inodes(self.port)
            owned = listeners & _child_socket_inodes(self.proc.pid)
            if len(listeners) == 1 and owned:
                break
            if owned:
                raise RuntimeError(
                    f"multiple listeners on port {self.port}; "
                    "cannot prove sole ownership")
            if time.time() >= deadline:
                raise RuntimeError(
                    f"child never owned listener on {self.port} "
                    "(no request was sent)")
            time.sleep(0.02)
        # Phase 2: our own instance answers /healthz (non-mutating).
        cli = Client(self.port, self.token)
        deadline = time.time() + 10
        while True:
            if self.proc.poll() is not None:
                raise RuntimeError(
                    f"child exited rc={self.proc.returncode} after bind")
            try:
                status, _, body = cli.call("GET", "/healthz", token=None)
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
                raise RuntimeError(f"unexpected /healthz {status} {body[:80]}")
            break
        # Phase 3: re-verify ownership immediately before the first
        # state-changing request, then identity via own .sessions.
        if not _owns_listener(self.proc, self.port):
            raise RuntimeError("listener ownership lost before initialize")
        status, h, _ = cli.initialize("2025-06-18")
        sid = h.get("mcp-session-id", "")
        if status != 200 or not sid:
            raise RuntimeError(f"identity initialize {status}")
        try:
            with open(self.data + ".sessions") as f:
                recorded = f.read().splitlines()
        except OSError:
            recorded = []
        if not any(line.split(" ")[0] == f"+{sid}" for line in recorded):
            raise RuntimeError(
                "port answered by an unrelated instance "
                "(session not in own .sessions file)")
        if self.proc.poll() is not None or not _owns_listener(
                self.proc, self.port):
            raise RuntimeError("child/ownership lost after identity check")

    def _kill(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()
        if self.proc is not None:
            self.proc.wait()

    def stop(self, cleanup=True):
        _LIVE_SPAWNED.discard(self)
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
        with open(occupier.data + ".sessions", "rb") as f:
            before = f.read()
        with open(occupier.data, "rb") as f:
            data_before = f.read()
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
            with open(occupier.data + ".sessions", "rb") as f:
                after = f.read()
            with open(occupier.data, "rb") as f:
                data_after = f.read()
            check("[identity] occupied port retries, occupier untouched",
                  victim.port != occupier.port and after == before
                  and data_after == data_before
                  and victim.proc.poll() is None,
                  f"occupier={occupier.port} own={victim.port}")
            # Listener-connection binding: if the verified child
            # died and this occupier acquired the port before our
            # initialize connected, the write must still not land.
            # Each Spawned has a unique token only its child knows,
            # so the replacement answers 401 and records nothing.
            check("[identity] spawn tokens are unique per instance",
                  victim.token != occupier.token)
            status, hh, _ = Client(
                occupier.port, victim.token).initialize("2025-06-18")
            with open(occupier.data + ".sessions", "rb") as f:
                after = f.read()
            with open(occupier.data, "rb") as f:
                data_after = f.read()
            check("[identity] replacement without spawn token "
                  "cannot be written (401, files unchanged)",
                  status == 401 and "mcp-session-id" not in hh
                  and after == before and data_after == data_before,
                  str(status))
        finally:
            victim.stop()
        # Deterministic delayed-start fixture: the child sleeps
        # 0.8s before exec (well past any settle window), so a
        # probe that writes before proving ownership would mutate
        # the occupier. Ours sends nothing until the child owns
        # the listener; the delayed bind fails, it retries, and
        # the occupier's files stay byte-identical.
        fd, wrapper = tempfile.mkstemp(suffix=".sh")
        with os.fdopen(fd, "w") as f:
            f.write("#!/bin/sh\nsleep 0.8\nexec "
                    + shlex.quote(os.path.abspath(binary)) + ' "$@"\n')
        os.chmod(wrapper, 0o755)
        calls[0] = 0
        globals()["free_port"] = rigged_free_port
        try:
            delayed = Spawned(wrapper, strict=False)
        finally:
            globals()["free_port"] = real_free_port
            os.unlink(wrapper)
        try:
            with open(occupier.data + ".sessions", "rb") as f:
                after = f.read()
            with open(occupier.data, "rb") as f:
                data_after = f.read()
            check("[identity] delayed child (0.8s) vs occupier: "
                  "untouched, retries on own port",
                  delayed.port != occupier.port and after == before
                  and data_after == data_before
                  and delayed.proc.poll() is None,
                  f"occupier={occupier.port} own={delayed.port}")
        finally:
            delayed.stop()
    finally:
        occupier.stop()


def persistence_probe(binary):
    """Session + tombstone survive restart (file-backed sessions),
    and the terminated lifecycle holds across restarts."""
    srv = Spawned(binary, strict=False)
    try:
        cli = Client(srv.port, srv.token)
        issued = set()
        _, h, _ = cli.initialize("2025-06-18")
        sid = h.get("mcp-session-id", "")
        issued.add(sid)
        check("[restart] initial session id well-formed",
              valid_sid(sid), sid)
        cli.rpc("tools/call", {
            "name": "post_message",
            "arguments": {"sender": "probe", "recipient": "bob",
                          "subject": "persist-restart", "body": "b"}},
            headers=session_headers(sid))
        srv.restart()
        cli = Client(srv.port, srv.token)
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
        cli = Client(srv.port, srv.token)
        status, _, _ = cli.rpc("tools/list",
                               headers=session_headers(sid))
        check("[restart] terminated session stays 404 after restart",
              status == 404, str(status))
        status, h, _ = cli.initialize(
            "2025-06-18", headers={"Mcp-Session-Id": sid})
        check("[restart] initialize with terminated id 404 after restart",
              status == 404 and "mcp-session-id" not in h, str(status))
        status, h, _ = cli.initialize("2025-06-18")
        new_sid = h.get("mcp-session-id", "")
        check("[restart] re-initialize without id fresh after restart",
              status == 200 and valid_sid(new_sid)
              and new_sid not in issued, f"{status} {new_sid}")
    finally:
        srv.stop()


def store_failure_probe(binary):
    """Session-store I/O failure is 500/-32603, never 404: clients
    must not discard a live session for a storage outage, and the
    same session works again once the store is restored."""
    srv = Spawned(binary, strict=False)
    try:
        cli = Client(srv.port, srv.token)
        _, h, _ = cli.initialize("2025-06-18")
        sid = h.get("mcp-session-id", "")
        sessions = srv.data + ".sessions"
        with open(sessions, "rb") as f:
            saved = f.read()
        os.unlink(sessions)
        os.mkdir(sessions)  # read_text on a directory fails
        try:
            status, _, resp = cli.rpc(
                "ping", headers=session_headers(sid))
            check("[store] ping with unreadable session store "
                  "500/-32603 (not 404)",
                  status == 500
                  and resp.get("error", {}).get("code") == -32603,
                  f"{status} {json.dumps(resp)[:120]}")
            status, _, _ = cli.rpc(
                "tools/list",
                headers=session_headers("mb-" + "4" * 32))
            check("[store] unknown id + broken store 500 (not 404)",
                  status == 500, str(status))
            status, _, _ = cli.call(
                "DELETE", headers=session_headers(sid))
            check("[store] DELETE with broken store 500 (not 404)",
                  status == 500, str(status))
            status, h, _ = cli.initialize(
                "2025-06-18", headers={"Mcp-Session-Id": sid})
            check("[store] initialize with live id + broken store 500",
                  status == 500 and "mcp-session-id" not in h,
                  str(status))
            status, h, resp = cli.initialize("2025-06-18")
            check("[store] initialize without id + broken store "
                  "500/-32603, none issued",
                  status == 500 and "mcp-session-id" not in h
                  and resp.get("error", {}).get("code") == -32603,
                  f"{status} {json.dumps(resp)[:120]}")
        finally:
            os.rmdir(sessions)
            with open(sessions, "wb") as f:
                f.write(saved)
        status, _, resp = cli.rpc("ping", headers=session_headers(sid))
        check("[store] same session works after store recovery",
              status == 200 and "result" in resp, str(status))
    finally:
        srv.stop()


def parse_url_target(target):
    """Canonical URL-mode target -> port, or None to reject.

    Only http://127.0.0.1:PORT (optionally /mcp) is accepted --
    exactly the endpoint the client will contact. Any other
    scheme (https), host (localhost, 127.0.0.2, [::1]), path,
    query, fragment, userinfo, or missing/invalid port is
    rejected BEFORE a client is constructed, so URL mode can
    never silently probe a different instance than supplied."""
    try:
        u = urllib.parse.urlparse(target)
        port = u.port
    except ValueError:
        return None
    if u.scheme != "http" or port is None or not (1 <= port <= 65535):
        return None
    if u.netloc != f"127.0.0.1:{port}":
        return None
    if u.path not in ("", "/mcp") or u.query or u.fragment:
        return None
    return port


def parse_result_count(stdout):
    """Assertion count from a sub-run RESULT line, or None."""
    match = re.search(r"^RESULT ALL PASS \((\d+) checks\)$",
                      stdout, re.MULTILINE)
    return int(match.group(1)) if match else None


def url_mode_probe(binary, expected_checks):
    """Documented URL mode with a non-default CLI token: ordinary
    AND raw fixtures must both use it (raw used to hardcode the
    module default, so valid raw checks got 401). The parent
    credits the sub-run only when it reports exactly the expected
    assertion count -- a zero/shortened sub-run fails. Rejected
    targets must exit nonzero having sent zero requests."""
    other = "other-dummy-token"
    srv = Spawned(binary, strict=False, token=other)
    try:
        run = subprocess.run(
            [sys.executable, os.path.abspath(__file__),
             f"http://127.0.0.1:{srv.port}", other],
            capture_output=True, text=True, timeout=180)
        count = parse_result_count(run.stdout)
        check("[url-mode] CLI token used for ordinary + raw requests",
              run.returncode == 0 and count == expected_checks
              and expected_checks > 0,
              f"rc={run.returncode} sub-run checks={count} "
              f"expected={expected_checks}")
        check("[harness] zero-assertion sub-run is rejected",
              parse_result_count("RESULT ALL PASS (0 checks)") == 0
              and parse_result_count("RESULT ALL PASS") is None
              and expected_checks > 0)
        # Negative targets aimed at this live dummy port: every
        # one must be rejected before any request, leaving the
        # instance's files byte-identical.
        with open(srv.data + ".sessions", "rb") as f:
            sessions_before = f.read()
        with open(srv.data, "rb") as f:
            data_before = f.read()
        rejected = (
            f"https://127.0.0.1:{srv.port}",
            f"http://127.0.0.2:{srv.port}",
            f"http://localhost:{srv.port}",
            f"http://127.0.0.1:{srv.port}/staging",
            f"http://127.0.0.1:{srv.port}/mcp?x=1",
            f"http://127.0.0.1:{srv.port}#frag",
            f"http://user@127.0.0.1:{srv.port}",
            "http://127.0.0.1",
            f"http://127.0.0.1:{srv.port}/",
        )
        for target in rejected:
            run = subprocess.run(
                [sys.executable, os.path.abspath(__file__), target, other],
                capture_output=True, text=True, timeout=60)
            check(f"[url-mode] rejected target {target}",
                  run.returncode != 0
                  and "rejected" in (run.stdout + run.stderr),
                  f"rc={run.returncode}")
        with open(srv.data + ".sessions", "rb") as f:
            sessions_after = f.read()
        with open(srv.data, "rb") as f:
            data_after = f.read()
        check("[url-mode] rejected targets sent zero requests "
              "(files byte-identical)",
              sessions_after == sessions_before
              and data_after == data_before)
    finally:
        srv.stop()


def harness_probe():
    """Assertion-harness self-tests: repeated response fields and
    case-folded method names must NOT satisfy the assertions."""
    dup_allow = Headers([("Allow", "PUT"),
                         ("Allow", "POST, DELETE, OPTIONS")])
    check("[harness] duplicate Allow field fails token assertion",
          header_tokens_exact(dup_allow, "allow")
          != {"POST", "DELETE", "OPTIONS"})
    lower = Headers([("Allow", "post, delete, options")])
    check("[harness] lowercased Allow methods fail exact assertion",
          header_tokens_exact(lower, "allow")
          != {"POST", "DELETE", "OPTIONS"})
    dup_acao = Headers([
        ("Access-Control-Allow-Origin", "https://evil.example.com"),
        ("Access-Control-Allow-Origin", "http://127.0.0.1:9999")])
    check("[harness] duplicate ACAO fails equality assertion",
          dup_acao.get("access-control-allow-origin")
          != "http://127.0.0.1:9999")
    check("[harness] incomplete session id 'mb-' is invalid",
          not valid_sid("mb-") and valid_sid("mb-" + "a" * 32))


def main():
    print("compat_probe: SIMULATOR of MCP client wire behaviour "
          "(not Dot/Gemini/ChatGPT/Muse live; dummy token, loopback)")
    target = sys.argv[1] if len(sys.argv) > 1 else "./mailbox-blood"
    if "://" in target:
        port = parse_url_target(target)
        if port is None or len(sys.argv) > 3:
            print(f"rejected URL target {target!r}: URL mode accepts "
                  "only http://127.0.0.1:PORT[/mcp] (dummy loopback); "
                  "no request was sent", file=sys.stderr)
            sys.exit(2)
        token = sys.argv[2] if len(sys.argv) > 2 else TOKEN
        print(f"probing already-running DUMMY instance at {target} "
              "(strict-mode + restart sections skipped)")
        probe(Client(port, token), strict=False)
    else:
        if len(sys.argv) > 2:
            print(f"rejected extra arguments {sys.argv[2:]!r}: binary "
                  "mode takes only the binary path", file=sys.stderr)
            sys.exit(2)
        harness_probe()
        srv = Spawned(target, strict=False)
        try:
            before = CHECKS[0]
            probe(Client(srv.port, srv.token), strict=False)
            default_checks = CHECKS[0] - before
        finally:
            srv.stop()
        srv = Spawned(target, strict=True)
        try:
            probe(Client(srv.port, srv.token), strict=True)
        finally:
            srv.stop()
        identity_probe(target)
        persistence_probe(target)
        store_failure_probe(target)
        url_mode_probe(target, default_checks)
    print("RESULT", ("FAIL " + ",".join(FAILURES)) if FAILURES
          else f"ALL PASS ({CHECKS[0]} checks)")
    sys.exit(1 if FAILURES else 0)


if __name__ == "__main__":
    main()
