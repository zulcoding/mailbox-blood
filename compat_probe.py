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
                                           principal session ownership +
                                           URL-mode validation/token/
                                           replacement + assertion floor)
  compat_probe.py --expect-unauthorized http://127.0.0.1:PORT token
                                           one initialize; prints a
                                           structured JSON verdict and
                                           exits 0 only on an observed
                                           401 with no session issued
                                           (replacement-contact proof)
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
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

from principal_fixture import PRINCIPAL_TOKENS, principal_env, without_auth_env

TOKEN = "dummy-token"
FAILURES = []
CHECKS = [0]

# Independent assertion floor: literal expected counts, NOT derived
# from the run being checked. Removing a shared probe() assertion
# drops the URL sub-run below EXPECTED_PROBE_CHECKS and the binary
# run below EXPECTED_TOTAL_CHECKS, failing both (and CI greps the
# exact RESULT line). Update deliberately when adding checks.
EXPECTED_PROBE_CHECKS = 132
EXPECTED_TOTAL_CHECKS = 372

ACCEPT_BOTH = "application/json, text/event-stream"


def check(label, cond, detail=""):
    CHECKS[0] += 1
    print(("PASS " if cond else "FAIL ") + label + (f"  {detail}" if detail else ""))
    if not cond:
        FAILURES.append(label)


def _ows_strip(value):
    """HTTP optional whitespace is SP / HTAB only (RFC 9110).
    Python str.strip() also removes NBSP and other Unicode
    spaces, which would launder a malformed field such as
    ``application/json;<NBSP>charset=utf-8`` into a valid one."""
    return value.strip(" \t")


def _ascii_lower(value):
    """ASCII-only case folding: str.lower() maps e.g. the Kelvin
    sign to 'k', inventing an ASCII token that was never sent."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c
                   for c in value)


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
            self._values.setdefault(_ascii_lower(name), []).append(_ows_strip(value))

    def all(self, name):
        return list(self._values.get(_ascii_lower(name), []))

    def count(self, name):
        return len(self._values.get(_ascii_lower(name), []))

    def get(self, name, default=None):
        values = self._values.get(_ascii_lower(name), [])
        if len(values) == 1:
            return values[0]
        if len(values) > 1:
            return self.DUPLICATE + ",".join(values)
        return default

    def __contains__(self, name):
        return _ascii_lower(name) in self._values


def header_tokens(headers, name):
    """Exact comma-separated header tokens, case-normalized.
    Substring checks would accept Vary: X-Origin or Allow: XPOST;
    a repeated field poisons the set instead of being folded."""
    tokens = {_ascii_lower(_ows_strip(t)) for v in headers.all(name)
              for t in v.split(",") if _ows_strip(t)}
    if headers.count(name) > 1:
        tokens.add(Headers.DUPLICATE)
    return tokens


def header_tokens_exact(headers, name):
    """Like header_tokens but case-SENSITIVE: HTTP method names in
    Allow / Access-Control-Allow-Methods are case-sensitive, so a
    lowercased advertisement must not satisfy the assertion."""
    tokens = {_ows_strip(t) for v in headers.all(name)
              for t in v.split(",") if _ows_strip(t)}
    if headers.count(name) > 1:
        tokens.add(Headers.DUPLICATE)
    return tokens


_SID_RE = re.compile(r"mb-[0-9a-f]{32}\Z")


def valid_sid(sid):
    """Central session-id format: mb- + 128-bit lowercase hex.
    A prefix check would accept the incomplete string 'mb-'."""
    return isinstance(sid, str) and _SID_RE.fullmatch(sid) is not None


def negotiated_version(requested):
    return requested if requested in (
        "2025-06-18", "2025-03-26", "2024-11-05") else "2025-06-18"


def json_id_equal(actual, expected):
    """JSON-RPC id equality with exact JSON type: Python True == 1,
    so a boolean response id must not satisfy an integer request
    id (and 1.0 must not satisfy 1)."""
    if isinstance(actual, bool) or isinstance(expected, bool):
        return actual is expected
    return type(actual) is type(expected) and actual == expected


def _no_duplicate_members(pairs):
    """object_pairs_hook rejecting duplicate members at ANY
    nesting level. Plain json.loads is last-value-wins, so a
    response carrying a conflicting first ``id``/``error``/
    ``count`` member validated as its final value while a
    duplicate-rejecting or first-value client saw another
    response entirely."""
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON member {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(name):
    raise ValueError(f"non-JSON constant {name}")


def strict_loads(text):
    """JSON decode rejecting duplicate members and the non-JSON
    constants NaN/Infinity that json.loads otherwise accepts."""
    return json.loads(text, object_pairs_hook=_no_duplicate_members,
                      parse_constant=_reject_json_constant)


def decode_json(text):
    """strict_loads, or None on any decode failure (duplicate
    members included): validators reject None, so a duplicated
    envelope fails its check instead of crashing the suite."""
    try:
        return strict_loads(text)
    except (ValueError, TypeError):
        return None


def tool_text_json(resp):
    """Strictly decoded JSON inside a tool result's text item,
    or None when the shape is wrong or the inner JSON has
    duplicate members (e.g. a ghost inbox ``count`` twice)."""
    try:
        text = resp["result"]["content"][0]["text"]
    except (TypeError, KeyError, IndexError):
        return None
    return decode_json(text) if isinstance(text, str) else None


_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")


def _split_quoted(value, delim):
    """Split on delim outside a quoted-string (quoted-pair aware);
    None on an unterminated quote, so a quoted comma/semicolon in
    a parameter value never invents a list element or parameter."""
    parts, start, in_quote, escaped = [], 0, False, False
    for i, ch in enumerate(value):
        if escaped:
            escaped = False
        elif in_quote and ch == "\\":
            escaped = True
        elif ch == '"':
            in_quote = not in_quote
        elif not in_quote and ch == delim:
            parts.append(value[start:i])
            start = i + 1
    if in_quote:
        return None
    parts.append(value[start:])
    return parts


def _valid_param_value(value):
    """Token or well-formed quoted-string (qdtext/quoted-pair)."""
    if _TOKEN_RE.fullmatch(value):
        return True
    if len(value) < 2 or value[0] != '"' or value[-1] != '"':
        return False
    i = 1
    while i + 1 < len(value):
        ch = value[i]
        if ch == "\\":
            i += 1
            if i + 1 >= len(value):
                return False
            e = ord(value[i])
            if not (e in (9, 32) or 33 <= e <= 126 or e >= 128):
                return False
        else:
            b = ord(ch)
            if not (b in (9, 32, 33) or 35 <= b <= 91
                    or 93 <= b <= 126 or b >= 128):
                return False
        i += 1
    return True


def parse_media_type(value):
    """One complete media type -> lowercased type/subtype, or None.

    The whole field is parsed, never just the part before the
    first ";": an unquoted list separator (``application/json;
    charset=utf-8, text/plain``), a bare/duplicate parameter,
    whitespace around "=", or an unterminated quoted value is
    malformed, while a quoted comma/semicolon stays data. Empty
    parameter slots are grammatical, matching the Accept parser
    and the server."""
    if not isinstance(value, str):
        return None
    parts = _split_quoted(value, ";")
    if parts is None:
        return None
    # OWS is SP/HTAB only: an NBSP before a parameter (or around
    # the media type) is malformed, never trimmed away. Tokens
    # are validated as sent, BEFORE case folding, so a non-ASCII
    # character that lowercases into ASCII cannot invent one.
    media_raw = _ows_strip(parts[0])
    halves = media_raw.split("/")
    if len(halves) != 2 or not all(
            _TOKEN_RE.fullmatch(h) for h in halves):
        return None
    media = _ascii_lower(media_raw)
    seen = set()
    for raw in parts[1:]:
        seg = _ows_strip(raw)
        if not seg:
            continue
        name_raw, eq, pvalue = seg.partition("=")
        if not eq or not _TOKEN_RE.fullmatch(name_raw) \
                or not _valid_param_value(pvalue):
            return None
        name = _ascii_lower(name_raw)
        if name in seen:
            return None
        seen.add(name)
    return media


def json_media_ok(headers):
    """Singleton application/json media type, complete-field
    parsed (see parse_media_type); bodyless 202/204 responses
    are asserted separately and never pass through here."""
    return (headers.count("content-type") == 1
            and parse_media_type(headers.get("content-type", ""))
            == "application/json")


def jsonrpc_error_ok(resp, rid, code):
    """Exact JSON-RPC error envelope: only jsonrpc/id/error,
    exact id JSON type, error object with exactly an integer
    code and a string message. A simultaneous result member, a
    success envelope, or a float/bool id all fail."""
    if not isinstance(resp, dict) \
            or set(resp) != {"jsonrpc", "id", "error"}:
        return False
    error = resp.get("error")
    return (resp.get("jsonrpc") == "2.0"
            and json_id_equal(resp.get("id"), rid)
            and isinstance(error, dict)
            and set(error) == {"code", "message"}
            and type(error.get("code")) is int
            and error.get("code") == code
            and isinstance(error.get("message"), str)
            and error.get("message") != "")


def jsonrpc_result_ok(resp, rid):
    """Exact JSON-RPC success envelope (no simultaneous error)."""
    return (isinstance(resp, dict)
            and set(resp) == {"jsonrpc", "id", "result"}
            and resp.get("jsonrpc") == "2.0"
            and json_id_equal(resp.get("id"), rid))


def ping_result_ok(resp, rid):
    """Exact MCP ping success: success envelope whose result is
    exactly the empty object. result:null/false/[]/0 or extra
    members are not a ping proof, however envelope-shaped."""
    return (jsonrpc_result_ok(resp, rid)
            and isinstance(resp.get("result"), dict)
            and resp["result"] == {})


def tool_result_ok(resp, rid=1):
    """Successful MCP tool call with the COMPLETE content shape
    this server emits: exact success envelope, result with
    exactly {content, isError}, isError exactly False, content
    exactly one item with exactly {type: "text", text: str}.
    An appended null item, an image-typed block carrying the
    text, or extra result/item members all fail -- validating
    only item zero accepted malformed store-recovery evidence
    a real MCP client would reject."""
    if not jsonrpc_result_ok(resp, rid):
        return False
    result = resp.get("result")
    if not isinstance(result, dict) \
            or set(result) != {"content", "isError"} \
            or result.get("isError") is not False:
        return False
    content = result.get("content")
    return (isinstance(content, list) and len(content) == 1
            and isinstance(content[0], dict)
            and set(content[0]) == {"type", "text"}
            and content[0].get("type") == "text"
            and isinstance(content[0].get("text"), str))

EXPECTED_TOOLS = [
    {"name": "post_message",
     "description": "Post a message to a recipient inbox",
     "inputSchema": {"type": "object",
                     "properties": {
                         "sender": {"type": "string"},
                         "recipient": {"type": "string"},
                         "subject": {"type": "string"},
                         "body": {"type": "string"}},
                     "required": ["sender", "recipient",
                                  "subject", "body"]}},
    {"name": "read_inbox",
     "description": "Read latest messages for a recipient",
     "inputSchema": {"type": "object",
                     "properties": {
                         "recipient": {"type": "string"},
                         "limit": {"type": "integer"}},
                     "required": ["recipient"]}},
    {"name": "list",
     "description": "List message summaries, optionally by recipient",
     "inputSchema": {"type": "object",
                     "properties": {
                         "recipient": {"type": "string"},
                         "limit": {"type": "integer"}}}},
    {"name": "ack_message",
     "description": "Acknowledge a message by id",
     "inputSchema": {"type": "object",
                     "properties": {"id": {"type": "integer"}},
                     "required": ["id"]}},
]


def tools_list_ok(resp, rid=1):
    """Exact tools/list success body: success envelope whose
    result is exactly this server's four tools with their exact
    descriptions/schemas. A duplicate member decodes to None
    and fails here, as do extra/missing tools or fields -- a
    status-only check let a conflicting first ``id`` pass."""
    return (jsonrpc_result_ok(resp, rid)
            and resp.get("result") == {"tools": EXPECTED_TOOLS})


def tombstone_append_ok(before, after, sid):
    """DELETE proof: the pre-DELETE sidecar bytes are preserved
    verbatim and exactly one timestamped tombstone is appended.
    Removing only the creation record (target then 404s as unknown,
    sibling unaffected) fails this."""
    if not before.endswith(b"\n") or not after.startswith(before):
        return False
    match = re.fullmatch(rb"-" + re.escape(sid.encode())
                         + rb" (0|[1-9][0-9]{0,19})\n", after[len(before):])
    return match is not None and int(match[1]) < 2**64


def creation_record_ok(line, sid, version, owner):
    prefix = re.escape(f"+{sid} {version} {owner}")
    decimal = r"(0|[1-9][0-9]{0,19})"
    match = re.fullmatch(prefix + " " + decimal + " " + decimal, line)
    return (match is not None and int(match[2]) < 2**64
            and 1 <= int(match[2]) - int(match[1]) <= 31536000)


def message_record_ok(record, sender, recipient, subject, body):
    """Exact posted/inbox record with strict field TYPES: Python
    True == 1 and 0 == False, so ordinary equality lets a
    type-confused inbox entry confirm a post. Every field must
    have its exact JSON type and value."""
    return (isinstance(record, dict)
            and set(record) == {"id", "sender", "recipient",
                                "subject", "body", "acked"}
            and type(record.get("id")) is int and record["id"] >= 1
            and type(record.get("sender")) is str
            and record["sender"] == sender
            and type(record.get("recipient")) is str
            and record["recipient"] == recipient
            and type(record.get("subject")) is str
            and record["subject"] == subject
            and type(record.get("body")) is str
            and record["body"] == body
            and record.get("acked") is False)


def inbox_payload_ok(inbox, limit=None):
    """Exact read_inbox/list payload: exactly {messages, count},
    count = TOTAL matching (int, not bool), messages = latest
    page: len == min(limit, count) when limit given, else
    len == count. Wrong/typed/truncated counts cannot confirm,
    and a correct limited page (count > len) still passes."""
    if not (isinstance(inbox, dict)
            and set(inbox) == {"messages", "count"}
            and isinstance(inbox.get("messages"), list)
            and type(inbox.get("count")) is int
            and inbox["count"] >= len(inbox["messages"])):
        return False
    if limit is None:
        return inbox["count"] == len(inbox["messages"])
    return len(inbox["messages"]) == min(limit, inbox["count"])


def initialize_reply_ok(status, headers, resp, rid, negotiated,
                        before=None):
    """Exact successful-initialize assertion: status, mutually
    exclusive success envelope (only jsonrpc/id/result),
    correlation id (exact JSON type), negotiated version in
    BOTH body and singleton protocol header, required
    capabilities (with tools) and serverInfo (name + version)
    on EVERY success path, singleton well-formed session id,
    singleton complete application/json media type, fresh
    against `before` when given."""
    if status != 200 or not jsonrpc_result_ok(resp, rid):
        return False
    result = resp.get("result")
    if not isinstance(result, dict):
        return False
    capabilities = result.get("capabilities")
    server_info = result.get("serverInfo")
    sid = headers.get("mcp-session-id", "")
    return (json_media_ok(headers)
            and set(result) == {"protocolVersion", "capabilities",
                                "serverInfo"}
            and result.get("protocolVersion") == negotiated
            and isinstance(capabilities, dict)
            and set(capabilities) == {"tools"}
            and isinstance(capabilities.get("tools"), dict)
            and set(capabilities["tools"]) == {"listChanged"}
            and capabilities["tools"].get("listChanged") is False
            and isinstance(server_info, dict)
            and set(server_info) == {"name", "version"}
            and server_info.get("name") == "mailbox-blood"
            and type(server_info.get("version")) is str
            and server_info["version"] != ""
            and headers.count("mcp-protocol-version") == 1
            and headers.get("mcp-protocol-version") == negotiated
            and headers.count("mcp-session-id") == 1
            and valid_sid(sid)
            and (before is None or sid not in before))


def rejected_initialize_ok(status, headers, resp, rid,
                           expected_status, code):
    """Central rejected-initialize assertion for JSON-RPC error
    replies: exact HTTP status, singleton complete JSON media
    type, exact error envelope (jsonrpc, exact id type, error
    code, NO result member), and no session/protocol issuance.
    Transport-only refusals (401/403/404/400/406/415) are
    asserted separately and never pass through here."""
    return (status == expected_status
            and json_media_ok(headers)
            and no_issuance_ok(headers)
            and jsonrpc_error_ok(resp, rid, code))

def no_issuance_ok(headers):
    """Rejected initialize: no session id, no protocol header."""
    return (headers.count("mcp-session-id") == 0
            and headers.count("mcp-protocol-version") == 0)


def replacement_rejection_ok(returncode, stdout):
    """Structured replacement-contact proof: only exit 0 plus the
    exact JSON verdict of an observed 401/no-issuance counts. An
    unrelated nonzero exit, interpreter error, missing output, or
    a contacted-but-accepted (non-401) reply all fail."""
    if returncode != 0:
        return False
    try:
        verdict = strict_loads(stdout.strip())
    except (ValueError, AttributeError):
        return False
    return verdict == {"expect_unauthorized": True, "status": 401,
                       "session_issued": False}


def _popen_sigint_safe(args, env, on_spawn):
    """Popen with SIGINT blocked until on_spawn(proc) has stored
    the handle, so an interrupt delivered after the child launches
    but before Popen returns cannot orphan it: the pending SIGINT
    is delivered only after assignment, and the caller's
    BaseException path then kills/waits the known child. The child
    itself execs through a tiny wrapper that unblocks SIGINT
    before exec, so it does not inherit the blocked mask."""
    old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    try:
        proc = subprocess.Popen(
            [sys.executable, "-c",
             "import os,signal,sys;"
             "signal.pthread_sigmask(signal.SIG_UNBLOCK,{signal.SIGINT});"
             "os.execvp(sys.argv[1],sys.argv[1:])", *args],
            env=env, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        on_spawn(proc)
    except BaseException:
        signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
        raise
    signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
    return proc


class Client:
    """One simulated MCP client endpoint (headers set per call)."""

    def __init__(self, port, token=TOKEN, issued=None):
        self.port = port
        self.token = token
        # Every session id issued against this store, so freshness
        # assertions compare against the complete set, not just the
        # one value being replaced. Callers sharing a store (spawn,
        # restart, later clients) pass ONE set in, so startup
        # identity ids are part of the same history.
        self.issued = issued if issued is not None else set()

    def _note_issued(self, headers):
        for sid in headers.all("mcp-session-id"):
            self.issued.add(sid)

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
        return status, h, decode_json(data) if data else None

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
                 f"Host: 127.0.0.1:{self.port}".encode(),
                 b"Connection: close"]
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
                pairs.append((k.strip(b" \t").decode(errors="replace"),
                              v.strip(b" \t").decode(errors="replace")))
        headers = Headers(pairs)
        self._note_issued(headers)
        return status, headers, resp_body.decode(errors="replace")


def session_headers(sid, version="2025-06-18"):
    return {"Mcp-Session-Id": sid, "MCP-Protocol-Version": version}


def session_usable(cli, sid, version="2025-06-18"):
    """The returned id actually works: ping under it with the
    negotiated protocol version, exact empty-object result,
    singleton JSON media. A well-formed but unissued/recycled
    id (404) or a version-mismatched record (400) fails."""
    if not valid_sid(sid):
        return False
    try:
        status, headers, resp = cli.rpc(
            "ping", headers=session_headers(sid, version))
    except OSError:
        return False
    return (status == 200 and json_media_ok(headers)
            and ping_result_ok(resp, 1))


def probe(cli, strict=False, history_complete=True):
    # history_complete: binary mode shares ONE issued-id set with
    # the spawned instance (startup identity ids included), so
    # freshness is judged against the complete store history.
    # Standalone URL mode cannot see pre-existing store history:
    # freshness there means only "unseen earlier in this run"
    # (the binary-mode parent additionally proves the URL
    # sub-run's observed ids are exactly the ids created during
    # that run, by comparing against the session sidecar).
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

    def raw_ping_ok(sid, extra):
        """Raw ping success is the exact body too (200 + singleton
        JSON media + exact {} result), never status alone: a
        duplicate member in the reply decodes to None and fails."""
        status, headers, data = cli.raw("POST", [
            auth_line,
            b"Content-Type: application/json",
            f"Mcp-Session-Id: {sid}".encode(),
            b"MCP-Protocol-Version: 2025-06-18",
        ] + extra, ping_body)
        return (status == 200 and json_media_ok(headers)
                and ping_result_ok(decode_json(data), 1))

    def initialize_fresh(label, version="2025-06-18", headers=None):
        """Initialize and assert the issued id is well-formed AND
        fresh against every id issued earlier in this run."""
        before = set(cli.issued)
        status, hh, resp = cli.initialize(version, headers=headers)
        new_sid = hh.get("mcp-session-id", "")
        # The returned id must actually be usable, not merely
        # well-formed/fresh-looking: ping under it (a recycled
        # terminated id would 404 here even if a freshness set
        # somewhere omitted it).
        usable = session_usable(cli, new_sid,
                                negotiated_version(version))
        fresh = ("fresh vs complete history" if history_complete
                 else "unseen earlier in this run (URL mode: "
                      "pre-existing history not visible)")
        check(f"[{tag}] {label} issues {fresh} well-formed "
              "session id + exact initialize reply (id, negotiated "
              "body/header) + returned id usable",
              initialize_reply_ok(status, hh, resp, 1,
                                  negotiated_version(version), before)
              and usable,
              f"{status} {new_sid} {json.dumps(resp)[:140]}")
        return status, hh, resp, new_sid

    def fresh_sid(label="DELETE fixture initialize"):
        return initialize_fresh(label)[3]

    def init_result(resp):
        # Safe against a duplicate-member reply (resp is None):
        # the exact initialize_fresh check already failed, these
        # echo checks must fail too, not crash the suite.
        result = resp.get("result") if isinstance(resp, dict) else None
        return result if isinstance(result, dict) else {}

    # --- initialize negotiation ---
    status, h, resp, sid = initialize_fresh(
        "initialize 2025-06-18", "2025-06-18")
    check(f"[{tag}] initialize 2025-06-18 echoed",
          status == 200
          and init_result(resp).get("protocolVersion") == "2025-06-18",
          f"{status} {json.dumps(resp)[:140]}")
    check(f"[{tag}] initialize MCP-Protocol-Version header",
          h.get("mcp-protocol-version") == "2025-06-18", str(h.get("mcp-protocol-version")))
    check(f"[{tag}] initialize capabilities/serverInfo",
          isinstance(init_result(resp).get("capabilities"), dict)
          and "tools" in init_result(resp)["capabilities"]
          and isinstance(init_result(resp).get("serverInfo"), dict)
          and init_result(resp)["serverInfo"].get("name")
          == "mailbox-blood")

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
          and init_result(resp).get("protocolVersion") == "2025-06-18",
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
          init_result(resp).get("protocolVersion") == "2025-03-26"
          and valid_sid(sid26) and sid26 != sid,
          f"{init_result(resp).get('protocolVersion')} {sid26}")

    _, _, resp, _legacy_sid = initialize_fresh(
        "initialize 2024-11-05", "2024-11-05")
    check(f"[{tag}] initialize 2024-11-05 legacy echoed",
          init_result(resp).get("protocolVersion") == "2024-11-05")

    status, h3, resp, _negotiated_sid = initialize_fresh(
        "unsupported version initialize", "2099-01-01")
    check(f"[{tag}] unsupported version negotiates to latest supported",
          status == 200
          and init_result(resp).get("protocolVersion") == "2025-06-18"
          and valid_sid(h3.get("mcp-session-id", "")),
          f"{status} {json.dumps(resp)[:140]}")

    status, h4, resp = cli.rpc("initialize", {"capabilities": {}},
                               rid="init-no-version")
    check(f"[{tag}] initialize without protocolVersion -32602, no session",
          rejected_initialize_ok(status, h4, resp, "init-no-version",
                                 200, -32602),
          json.dumps(resp)[:140])
    status, h4, resp = cli.rpc("initialize", {"protocolVersion": 20250618},
                               rid=77)
    check(f"[{tag}] initialize protocolVersion non-string -32602, "
          "no session issued",
          rejected_initialize_ok(status, h4, resp, 77, 200, -32602),
          json.dumps(resp)[:140])

    # --- session lifecycle ---
    status, _, data = cli.call(
        "POST", body={"jsonrpc": "2.0",
                      "method": "notifications/initialized"},
        headers=session_headers(sid))
    check(f"[{tag}] notifications/initialized with session 202, "
          "exactly empty body",
          status == 202 and data == "", f"{status} {data[:40]!r}")
    status, h_list, resp = cli.rpc("tools/list",
                                   headers=session_headers(sid))
    check(f"[{tag}] tools/list with session + protocol header: "
          "exact tools body",
          status == 200 and json_media_ok(h_list)
          and tools_list_ok(resp, 1), json.dumps(resp)[:160])
    # Unique per-run marker: a stale message from an earlier run
    # against the same dummy (URL mode especially) can never
    # satisfy this run's confirmation.
    marker = secrets.token_hex(8)
    subject = f"compat-{tag}-{marker}"
    body_text = f"b-{marker}"
    status, h_post, resp = cli.rpc("tools/call", {
        "name": "post_message",
        "arguments": {"sender": "probe", "recipient": "bob",
                      "subject": subject, "body": body_text}},
        headers=session_headers(sid))
    posted = tool_text_json(resp)
    if not isinstance(posted, dict):
        posted = {}
    status_r, h_read, resp_r = cli.rpc("tools/call", {
        "name": "read_inbox",
        "arguments": {"recipient": "bob", "limit": 50}},
        headers=session_headers(sid))
    inbox = tool_text_json(resp_r)
    messages = inbox.get("messages") if isinstance(inbox, dict) else []
    if not isinstance(messages, list):
        messages = []
    in_bob = [m for m in messages
              if isinstance(m, dict)
              and type(m.get("id")) is int
              and m.get("id") == posted.get("id")
              and m.get("subject") == subject]
    check(f"[{tag}] tools/call post with session: exact sender/"
          "recipient/subject/body/id, confirmed in bob inbox",
          status == 200 and json_media_ok(h_post)
          and tool_result_ok(resp)
          and status_r == 200 and json_media_ok(h_read)
          and tool_result_ok(resp_r)
          and inbox_payload_ok(inbox, 50)
          and message_record_ok(posted, "probe", "bob",
                                subject, body_text)
          and len(in_bob) == 1
          and message_record_ok(in_bob[0], "probe", "bob",
                                subject, body_text)
          and in_bob[0]["id"] == posted["id"],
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
          status == 404 and no_issuance_ok(h5),
          f"{status} {h5.get('mcp-session-id')}")
    status, h5, resp, live_reinit_sid = initialize_fresh(
        "initialize with live session id", "2025-06-18",
        headers={"Mcp-Session-Id": sid})
    check(f"[{tag}] initialize with live session id re-issues fresh",
          status == 200 and live_reinit_sid != sid,
          f"{status} {live_reinit_sid}")

    # missing session: strict 400, default legacy-allow
    status, h_missing, resp = cli.rpc("tools/list")
    if strict:
        check(f"[{tag}] missing session 400 (strict)",
              status == 400, str(status))
    else:
        check(f"[{tag}] missing session allowed (legacy stateless): "
              "exact tools body",
              status == 200 and json_media_ok(h_missing)
              and tools_list_ok(resp, 1), str(status))

    # --- MCP-Protocol-Version header ---
    status, _, _ = cli.rpc("tools/list", headers={
        "Mcp-Session-Id": sid, "MCP-Protocol-Version": "2099-01-01"})
    check(f"[{tag}] unsupported protocol header 400", status == 400, str(status))
    status, _, _ = cli.rpc("tools/list", headers={
        "Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-03-26"})
    check(f"[{tag}] protocol header != negotiated session version 400",
          status == 400, str(status))
    status, h_absent, resp = cli.rpc("tools/list",
                                     headers={"Mcp-Session-Id": sid})
    check(f"[{tag}] absent protocol header allowed (assume "
          "2025-03-26): exact tools body",
          status == 200 and json_media_ok(h_absent)
          and tools_list_ok(resp, 1), str(status))
    # Live-id initialize is NOT exempt from the mismatch check:
    # same headers that 400 on tools/list must 400 here, issuing
    # nothing; a matching header still re-issues fresh.
    status, hm, _ = cli.initialize("2025-06-18", headers={
        "Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-03-26"})
    check(f"[{tag}] initialize live id + protocol mismatch 400, "
          "none issued",
          status == 400 and no_issuance_ok(hm), str(status))
    initialize_fresh("initialize live id + matching protocol header",
                     "2025-06-18", headers=session_headers(sid))
    status, h26, resp = cli.rpc(
        "tools/list", headers=session_headers(sid26, "2025-03-26"))
    check(f"[{tag}] 2025-03-26 session + matching header ok: "
          "exact tools body",
          status == 200 and json_media_ok(h26)
          and tools_list_ok(resp, 1), str(status))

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
    status, h_acc, data = cli.call(
        "POST", body={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        headers={**session_headers(sid),
                 "Accept": "application/json;q=0.5, */*;q=0"})
    check(f"[{tag}] Accept exact q=0.5 beats */* q=0 200 exact ping",
          status == 200 and json_media_ok(h_acc)
          and ping_result_ok(decode_json(data), 1), str(status))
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
        status, h_acc, data = cli.call(
            "POST", body={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={**session_headers(sid), "Accept": accept})
        # Every successful JSON body is asserted exactly, so a
        # duplicate member in a 200 reply fails, not just the
        # negotiated tools/list paths.
        ok = (status == want and (want != 200 or (
            json_media_ok(h_acc)
            and ping_result_ok(decode_json(data), 1))))
        check(f"[{tag}] Accept {label} {want}", ok,
              f"{status} {accept}")
    # Repeated Accept fields combine into one list.
    check(f"[{tag}] repeated Accept fields combine (SSE + JSON) "
          "200 exact ping",
          raw_ping_ok(sid, [b"Accept: text/event-stream",
                            b"Accept: application/json"]))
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
    status, h_acc, data = cli.call(
        "POST", body={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        headers={**session_headers(sid), "Accept": None})
    check(f"[{tag}] absent Accept allowed (legacy) exact ping",
          status == 200 and json_media_ok(h_acc)
          and ping_result_ok(decode_json(data), 1), str(status))
    status, _, _ = cli.call("POST", raw_body='{"jsonrpc":"2.0","id":1,"method":"ping"}',
                            headers={**session_headers(sid),
                                     "Content-Type": "text/plain"})
    check(f"[{tag}] Content-Type text/plain 415", status == 415, str(status))
    status, h_ct2, data = cli.call(
        "POST", raw_body='{"jsonrpc":"2.0","id":1,"method":"ping"}',
        headers={**session_headers(sid),
                 "Content-Type": "application/json; charset=utf-8"})
    check(f"[{tag}] Content-Type with charset ok exact ping",
          status == 200 and json_media_ok(h_ct2)
          and ping_result_ok(decode_json(data), 1), str(status))
    # Singleton Content-Type is ONE complete media type: an
    # unquoted list separator or malformed parameter is 415
    # (never "first segment wins"), a quoted comma is data.
    for ct_value, want, label in (
            ("application/json; charset=utf-8, text/plain", 415,
             "unquoted list after parameter"),
            ("application/json, text/plain", 415, "bare list"),
            ("application/json; charset", 415, "bare parameter"),
            ("application/json; charset =utf-8", 415,
             "whitespace before ="),
            ("application/json; charset= utf-8", 415,
             "whitespace after ="),
            ('application/json; charset="utf-8', 415,
             "unterminated quoted parameter"),
            ("application/json; charset=utf-8; charset=utf-8", 415,
             "duplicate parameter"),
            ('application/json; note="a,b;c"', 200,
             "quoted comma/semicolon parameter"),
            ("Application/JSON; Charset=UTF-8", 200,
             "case-insensitive media/parameter"),
            ("application/json;\tcharset=utf-8", 200,
             "tab OWS before parameter")):
        status, h_ct2, data = cli.call(
            "POST",
            raw_body='{"jsonrpc":"2.0","id":1,"method":"ping"}',
            headers={**session_headers(sid),
                     "Content-Type": ct_value})
        ok = (status == want and (want != 200 or (
            json_media_ok(h_ct2)
            and ping_result_ok(decode_json(data), 1))))
        check(f"[{tag}] Content-Type {label} {want}", ok,
              f"{status} {ct_value}")
    # Malformed singleton on initialize: 415, nothing issued
    # (session-file non-append is asserted in regression/store
    # sections where the file is known).
    status, h_ct, _ = cli.initialize(
        "2025-06-18",
        headers={"Content-Type":
                 "application/json; charset=utf-8, text/plain"})
    check(f"[{tag}] initialize malformed singleton Content-Type "
          "415, none issued",
          status == 415 and no_issuance_ok(h_ct), str(status))
    # NBSP (UTF-8 C2 A0) is not HTTP OWS: only SP/HTAB may
    # surround the ";" parameter separator. Raw bytes, because
    # a str header would be latin-1 encoded by http.client.
    check(f"[{tag}] Content-Type NBSP before parameter is not "
          "OWS 415 (raw UTF-8)",
          cli.raw("POST", [
              auth_line,
              b"Content-Type: application/json;\xc2\xa0charset=utf-8",
              b"Accept: application/json",
              f"Mcp-Session-Id: {sid}".encode(),
              b"MCP-Protocol-Version: 2025-06-18",
          ], ping_body)[0] == 415)

    # --- Origin ---
    status, h6, resp = cli.rpc("tools/list", headers={
        **session_headers(sid), "Origin": "http://127.0.0.1:9999"})
    check(f"[{tag}] loopback Origin allowed + CORS echo/expose "
          "+ exact tools body",
          status == 200 and json_media_ok(h6)
          and tools_list_ok(resp, 1)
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
          and _ascii_lower(_ows_strip(h9.get("www-authenticate", ""))) == "bearer",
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
    status, h_surv, resp = cli.rpc(
        "tools/list", headers=session_headers(sid26, "2025-03-26"))
    check(f"[{tag}] other session survives DELETE: exact tools body",
          status == 200 and json_media_ok(h_surv)
          and tools_list_ok(resp, 1), str(status))
    status, h10, resp = cli.initialize(
        "2025-06-18", headers={"Mcp-Session-Id": sid})
    check(f"[{tag}] initialize with terminated session id 404, none issued",
          status == 404 and no_issuance_ok(h10),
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


class _RetryableSpawn(RuntimeError):
    """Listener-acquisition failure BEFORE ownership was proven
    (bind race, occupier, child never owned the port): nothing
    was sent, so retrying on a new port cannot conceal a
    protocol defect."""


class _ProtocolSpawn(RuntimeError):
    """Failure AFTER listener ownership was proven (healthz,
    identity initialize, session recording): the verified
    instance answered wrongly. Never retried -- a retry against
    the same already-mutated store could make a deterministic
    first-response defect disappear."""


def db_bytes(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        return None  # A newly created empty file is a detectable change.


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
    Live instances are registered for atexit cleanup BEFORE the
    child starts, so an exception -- KeyboardInterrupt included --
    mid-startup or mid-section cannot orphan a spawned server.
    Every session id issued against this store (startup identity
    checks included, across restarts) lands in self.issued_ids;
    pass that set to Clients so freshness checks see all of them.
    """

    def __init__(self, binary, strict=False, data=None, extra_env=None,
                 token=None, port=None, principal=None):
        self.binary = binary
        self.strict = strict
        self.extra_env = extra_env or {}
        self.principal = principal
        self.token = token if token is not None \
            else "dummy-" + secrets.token_hex(16)
        self.owns_data = data is None
        if data is None:
            # Reserve a unique name; first storage access needs the
            # database path to be absent, not an existing empty file.
            fd, data = tempfile.mkstemp(suffix=".db")
            os.close(fd)
            os.unlink(data)
        self.data = data
        self.proc = None
        self.port = None
        self.forced_port = port
        self.issued_ids = set()
        self.issued_duplicates = []
        # Register before starting: a KeyboardInterrupt during
        # _start must still find this instance in the atexit set,
        # and the except path below kills/waits the child itself.
        _LIVE_SPAWNED.add(self)
        try:
            self._start()
        except BaseException:
            self._kill()
            _LIVE_SPAWNED.discard(self)
            if self.owns_data:
                self._unlink()
            raise

    def _unlink(self):
        for path in (self.data, self.data + ".sessions",
                     self.data + "-wal", self.data + "-shm"):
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
            self.port = self.forced_port or free_port()
            env = without_auth_env()
            env.pop("MAILBOX_BLOOD_REQUIRE_SESSION", None)
            env.pop("MAILBOX_BLOOD_ALLOWED_ORIGINS", None)
            env.pop("MAILBOX_BLOOD_IMPORT_JSONL", None)
            env.pop("MAILBOX_BLOOD_SESSION_TTL_SECS", None)
            if self.principal is None:
                env["MAILBOX_BLOOD_TOKEN"] = self.token
            env.update(MAILBOX_BLOOD_DATA=self.data,
                       MAILBOX_BLOOD_PORT=str(self.port),
                       MAILBOX_BLOOD_HEARTBEAT_MS="1000",
                       MAILBOX_BLOOD_REQUIRE_SESSION="1" if self.strict else "0",
                       MAILBOX_BLOOD_ALLOWED_ORIGINS="")
            for key, value in self.extra_env.items():
                if value is None:
                    env.pop(key, None)
                else:
                    env[key] = value
            _popen_sigint_safe(
                [self.binary], env,
                lambda proc: setattr(self, "proc", proc))
            try:
                self._wait_identity()
                return
            except BaseException as err:
                self._kill()
                if not isinstance(err, _RetryableSpawn):
                    # Protocol failure after ownership, or
                    # KeyboardInterrupt/SystemExit: propagate,
                    # never retry against the mutated store.
                    raise
                last_err = err
        raise RuntimeError(f"could not spawn own instance: {last_err}")

    def _wait_identity(self):
        # Phase 1: prove listener ownership before sending anything.
        deadline = time.time() + 10
        while True:
            if self.proc.poll() is not None:
                raise _RetryableSpawn(
                    f"child exited rc={self.proc.returncode} "
                    f"(port {self.port} occupied?)")
            listeners = _listener_inodes(self.port)
            owned = listeners & _child_socket_inodes(self.proc.pid)
            if len(listeners) == 1 and owned:
                break
            if owned:
                raise _RetryableSpawn(
                    f"multiple listeners on port {self.port}; "
                    "cannot prove sole ownership")
            if time.time() >= deadline:
                raise _RetryableSpawn(
                    f"child never owned listener on {self.port} "
                    "(no request was sent)")
            time.sleep(0.02)
        # Phase 2: our own instance answers /healthz (non-mutating).
        cli = Client(self.port, self.token, issued=self.issued_ids)
        deadline = time.time() + 10
        while True:
            if self.proc.poll() is not None:
                raise _ProtocolSpawn(
                    f"child exited rc={self.proc.returncode} after bind")
            try:
                status, _, body = cli.call("GET", "/healthz", token=None)
            except OSError as err:
                if time.time() >= deadline:
                    raise _ProtocolSpawn(
                        f"server on {self.port} did not answer "
                        f"healthz: {err}")
                time.sleep(0.05)
                continue
            try:
                health = decode_json(body) or {}
            except ValueError:
                health = {}
            if status != 200 or health != {"status": "ok",
                                           "service": "mailbox-blood"}:
                raise _ProtocolSpawn(
                    f"unexpected /healthz {status} {body[:80]}")
            break
        # Phase 3: re-verify ownership immediately before the first
        # state-changing request, then identity via own .sessions.
        if not _owns_listener(self.proc, self.port):
            raise _ProtocolSpawn(
                "listener ownership lost before initialize")
        before = set(self.issued_ids)
        try:
            status, h, resp = cli.initialize("2025-06-18")
        except OSError as err:
            raise _ProtocolSpawn(f"identity initialize failed: {err}")
        sid = h.get("mcp-session-id", "")
        if not initialize_reply_ok(status, h, resp, 1, "2025-06-18",
                                   before):
            # Includes re-issuing an id from the complete prior
            # history: a protocol failure, never retried/recorded
            # away against the mutated store.
            raise _ProtocolSpawn(
                f"identity initialize {status} sid={sid!r} "
                f"resp={json.dumps(resp)[:140]}")
        try:
            with open(self.data + ".sessions") as f:
                recorded = f.read().splitlines()
        except OSError:
            recorded = []
        # The recorded creation must match the advertised
        # negotiated version exactly: a first-token-only match
        # passed a record rewritten to another version, whose
        # session then 400s under the advertised version.
        owner = "-" if self.principal is None else self.principal
        if sum(creation_record_ok(line, sid, "2025-06-18", owner)
               for line in recorded) != 1:
            raise _ProtocolSpawn(
                "port answered by an unrelated instance "
                "(session/version/owner not in own .sessions file)")
        # And the returned id must be usable under the
        # advertised version, like every other initialize path.
        if not session_usable(cli, sid, "2025-06-18"):
            raise _ProtocolSpawn(
                "identity session id not usable under advertised "
                "protocol version")
        if self.proc.poll() is not None or not _owns_listener(
                self.proc, self.port):
            raise _ProtocolSpawn(
                "child/ownership lost after identity check")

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
        """Same data/sessions files + issued-id history, new port."""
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
        data_before = db_bytes(occupier.data)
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
            data_after = db_bytes(occupier.data)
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
            data_after = db_bytes(occupier.data)
            check("[identity] replacement without spawn token "
                  "cannot be written (401, files unchanged)",
                  status == 401 and no_issuance_ok(hh)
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
            data_after = db_bytes(occupier.data)
            check("[identity] delayed child (0.8s) vs occupier: "
                  "untouched, retries on own port",
                  delayed.port != occupier.port and after == before
                  and data_after == data_before
                  and delayed.proc.poll() is None,
                  f"occupier={occupier.port} own={delayed.port}")
        finally:
            delayed.stop()
        # KeyboardInterrupt during startup: registration happens
        # before _start and BaseException paths kill/wait, so the
        # child must not outlive the constructor or its fixtures.
        captured = {}
        real_wait = Spawned._wait_identity

        def seed_cleanup_files(data):
            # Failure is injected before initialize creates any files.
            paths = (data, data + ".sessions")
            for path in paths:
                with open(path, "wb") as f:
                    f.write(b"dummy cleanup fixture")
            return paths

        def interrupting_wait(self):
            captured["proc"] = self.proc
            captured["files"] = seed_cleanup_files(self.data)
            captured["registered"] = self in _LIVE_SPAWNED
            raise KeyboardInterrupt

        Spawned._wait_identity = interrupting_wait
        try:
            Spawned(binary, strict=False)
            interrupted = False
        except KeyboardInterrupt:
            interrupted = True
        finally:
            Spawned._wait_identity = real_wait
        check("[identity] KeyboardInterrupt at startup kills child, "
              "removes fixtures, unregisters",
              interrupted and captured.get("registered")
              and captured["proc"].poll() is not None
              and all(srv.proc is not captured["proc"] for srv in _LIVE_SPAWNED)
              and not any(os.path.exists(p) for p in captured["files"]))
        # SIGINT delivered after the real child launches but
        # before Popen returns: SIGINT is blocked across spawn
        # until the handle is stored, so the pending interrupt
        # still finds (and kills) the child instead of orphaning.
        captured2 = {}
        real_popen = subprocess.Popen

        def interrupting_popen(*args, **kwargs):
            captured2["files"] = seed_cleanup_files(kwargs["env"]["MAILBOX_BLOOD_DATA"])
            proc = real_popen(*args, **kwargs)
            captured2["proc"] = proc
            os.kill(os.getpid(), signal.SIGINT)
            return proc

        subprocess.Popen = interrupting_popen
        # A background shell launch inherits SIGINT as SIG_IGN and
        # Python preserves it, so install the default interrupt
        # handler (and unblock) for the injection, restoring the
        # inherited disposition/mask afterwards either way.
        prev_handler = signal.signal(signal.SIGINT,
                                     signal.default_int_handler)
        prev_mask = signal.pthread_sigmask(signal.SIG_UNBLOCK,
                                           {signal.SIGINT})
        try:
            Spawned(binary, strict=False)
            interrupted2 = False
        except KeyboardInterrupt:
            interrupted2 = True
        finally:
            subprocess.Popen = real_popen
            signal.pthread_sigmask(signal.SIG_SETMASK, prev_mask)
            signal.signal(signal.SIGINT, prev_handler)
        check("[identity] SIGINT before Popen returns kills child, "
              "removes fixtures, unregisters (no orphan)",
              interrupted2 and "proc" in captured2
              and captured2["proc"].poll() is not None
              and not any(os.path.exists(p) for p in captured2["files"])
              and all(srv.proc is not captured2["proc"]
                      for srv in _LIVE_SPAWNED))
        # First-response-only protocol mutation: corrupt ONLY the
        # first identity initialize reply (integer id 1 -> boolean
        # true) after the session was recorded. Startup must fail
        # immediately, NOT retry against the mutated store where
        # the defect would no longer trigger.
        real_initialize = Client.initialize
        init_calls = [0]

        def first_response_mutant(self, *args, **kwargs):
            status, hh, resp = real_initialize(self, *args, **kwargs)
            init_calls[0] += 1
            if init_calls[0] == 1 and isinstance(resp, dict):
                resp = dict(resp, id=True)
            return status, hh, resp

        Client.initialize = first_response_mutant
        try:
            Spawned(binary, strict=False)
            mutant_raised = False
        except _ProtocolSpawn:
            mutant_raised = True
        finally:
            Client.initialize = real_initialize
        check("[identity] first-response invalid initialize fails "
              "startup, no retry conceals it",
              mutant_raised and init_calls[0] == 1,
              f"raised={mutant_raised} init_calls={init_calls[0]}")
        # Recorded-version mismatch mutation: rewrite the startup
        # session's recorded version to 2025-03-26 after the
        # initialize reply negotiated 2025-06-18. Startup must
        # fail (exact record + usable ping), never pass on a
        # first-token presence match or retry.
        fd, mismatch_data = tempfile.mkstemp(suffix=".jsonl")
        os.close(fd)
        mismatch_calls = [0]

        def version_mutant(self, *args, **kwargs):
            status, hh, resp = real_initialize(self, *args, **kwargs)
            mismatch_calls[0] += 1
            msid = hh.get("mcp-session-id", "")
            try:
                with open(mismatch_data + ".sessions") as f:
                    rec = f.read()
                with open(mismatch_data + ".sessions", "w") as f:
                    f.write(rec.replace(
                        f"+{msid} 2025-06-18",
                        f"+{msid} 2025-03-26"))
            except OSError:
                pass
            return status, hh, resp

        Client.initialize = version_mutant
        try:
            Spawned(binary, strict=False, data=mismatch_data)
            mismatch_raised = False
        except _ProtocolSpawn:
            mismatch_raised = True
        finally:
            Client.initialize = real_initialize
            for _path in (mismatch_data, mismatch_data + ".sessions"):
                try:
                    os.unlink(_path)
                except OSError:
                    pass
        check("[identity] recorded-version mismatch fails startup, "
              "no retry conceals it",
              mismatch_raised and mismatch_calls[0] == 1,
              f"raised={mismatch_raised} "
              f"init_calls={mismatch_calls[0]}")
    finally:
        occupier.stop()


def persistence_probe(binary):
    """Session + tombstone survive restart (file-backed sessions),
    and the terminated lifecycle holds across restarts. Freshness
    is judged against ONE shared issued-id history for the store:
    startup identity ids (initial + every restart) and explicit
    client ids all land in srv.issued_ids."""
    srv = Spawned(binary, strict=False)
    try:
        issued = srv.issued_ids
        cli = Client(srv.port, srv.token, issued=issued)
        before = set(issued)
        status, h, resp = cli.initialize("2025-06-18")
        sid = h.get("mcp-session-id", "")
        check("[restart] initial session id fresh vs startup id "
              "+ exact initialize reply + returned id usable",
              initialize_reply_ok(status, h, resp, 1, "2025-06-18",
                                  before)
              and session_usable(cli, sid), sid)
        # Live sibling carried across BOTH restarts: after the
        # second restart its survival distinguishes tombstone
        # persistence from complete history loss (both give the
        # terminated id a 404).
        before = set(issued)
        status, h, resp = cli.initialize("2025-06-18")
        sibling = h.get("mcp-session-id", "")
        check("[restart] live sibling initialize fresh vs all ids "
              "+ exact reply + returned id usable",
              initialize_reply_ok(status, h, resp, 1, "2025-06-18",
                                  before)
              and session_usable(cli, sibling), sibling)
        marker = secrets.token_hex(8)
        subject = f"persist-restart-{marker}"
        body_text = f"b-{marker}"
        post_status, h_post, resp = cli.rpc("tools/call", {
            "name": "post_message",
            "arguments": {"sender": "probe", "recipient": "bob",
                          "subject": subject, "body": body_text}},
            headers=session_headers(sid))
        assert post_status == 200 and json_media_ok(h_post) \
            and tool_result_ok(resp), resp
        posted = tool_text_json(resp) or {}
        history_before = set(issued)
        srv.restart()
        cli = Client(srv.port, srv.token, issued=issued)
        check("[restart] restart startup id tracked, no re-issue",
              len(issued) == len(history_before) + 1
              and not srv.issued_duplicates,
              f"history={len(history_before)}->{len(issued)} "
              f"dup={srv.issued_duplicates}")
        status, h, resp = cli.rpc("tools/list",
                                  headers=session_headers(sid))
        check("[restart] session survives restart: exact tools body",
              status == 200 and json_media_ok(h)
              and tools_list_ok(resp, 1), str(status))
        status, h_read, resp = cli.rpc("tools/call", {
            "name": "read_inbox",
            "arguments": {"recipient": "bob", "limit": 10}},
            headers=session_headers(sid))
        inbox = tool_text_json(resp)
        messages = inbox.get("messages") if isinstance(inbox, dict) else []
        if not isinstance(messages, list):
            messages = []
        in_bob = [m for m in messages
                  if isinstance(m, dict)
                  and type(m.get("id")) is int
                  and m.get("id") == posted.get("id")
                  and m.get("subject") == subject]
        check("[restart] message survives restart: exact record "
              "in bob inbox",
              status == 200 and json_media_ok(h_read)
              and tool_result_ok(resp)
              and inbox_payload_ok(inbox, 10)
          and message_record_ok(posted, "probe", "bob",
                                    subject, body_text)
              and len(in_bob) == 1
              and message_record_ok(in_bob[0], "probe", "bob",
                                    subject, body_text)
              and in_bob[0]["id"] == posted["id"],
              json.dumps(inbox)[:160])
        with open(srv.data + ".sessions", "rb") as f:
            history_pre_delete = f.read()
        status, _, _ = cli.call("DELETE", headers={
            **session_headers(sid), "Accept": "application/json"})
        with open(srv.data + ".sessions", "rb") as f:
            history_before_second = f.read()
        # Tombstone proof, not just 204: pre-DELETE bytes preserved
        # verbatim + exactly "-<sid>" appended. A DELETE that only
        # removed the creation record would still 404 the target
        # and pass the sibling/prefix checks below.
        check("[restart] DELETE after restart 204 + tombstone "
              "appended to preserved pre-DELETE bytes",
              status == 204
              and tombstone_append_ok(history_pre_delete,
                                      history_before_second, sid),
              f"{status} {len(history_pre_delete)}->"
              f"{len(history_before_second)}")
        srv.restart()
        cli = Client(srv.port, srv.token, issued=issued)
        with open(srv.data + ".sessions", "rb") as f:
            history_after_second = f.read()
        # Tombstone persistence != history loss: the whole prior
        # sidecar must still be the prefix (startup only appends)
        # AND the live sibling must still work. Deleting the
        # sidecar between shutdown and startup fails both.
        check("[restart] live sibling + full history survive "
              "second restart (tombstone != history loss)",
              history_after_second.startswith(history_before_second)
              and len(history_after_second)
              > len(history_before_second)
              and session_usable(cli, sibling),
              f"history {len(history_before_second)}->"
              f"{len(history_after_second)} sibling={sibling}")
        status, _, _ = cli.rpc("tools/list",
                               headers=session_headers(sid))
        check("[restart] terminated session stays 404 after restart",
              status == 404, str(status))
        status, h, _ = cli.initialize(
            "2025-06-18", headers={"Mcp-Session-Id": sid})
        check("[restart] initialize with terminated id 404 after restart",
              status == 404 and no_issuance_ok(h), str(status))
        before = set(issued)
        status, h, resp = cli.initialize("2025-06-18")
        new_sid = h.get("mcp-session-id", "")
        check("[restart] re-initialize without id fresh vs ALL ids "
              "(startup + explicit + restarts) + exact reply "
              "+ returned id usable",
              initialize_reply_ok(status, h, resp, 1, "2025-06-18",
                                  before)
              and session_usable(cli, new_sid)
              and not srv.issued_duplicates,
              f"{status} {new_sid} history={len(before)}")
    finally:
        srv.stop()

def store_failure_probe(binary):
    """Session-store failure is 500/-32603, never 404, and the
    JSON-RPC error preserves the request id: clients must not
    discard a live session for a storage outage, must be able to
    correlate the error, and the same session works again once
    the store is restored. Corrupt/truncated persisted ids
    (creation record or tombstone) fail closed the same way."""
    srv = Spawned(binary, strict=False)
    try:
        cli = Client(srv.port, srv.token, issued=srv.issued_ids)
        before = set(srv.issued_ids)
        status, h, resp = cli.initialize("2025-06-18")
        sid = h.get("mcp-session-id", "")
        check("[store] fixture initialize exact reply + fresh id "
              "+ returned id usable",
              initialize_reply_ok(status, h, resp, 1, "2025-06-18",
                                  before)
              and session_usable(cli, sid), sid)
        sessions = srv.data + ".sessions"
        with open(sessions, "rb") as f:
            saved = f.read()
        os.unlink(sessions)
        os.mkdir(sessions)  # read_text on a directory fails
        try:
            status, h, resp = cli.rpc(
                "ping", headers=session_headers(sid), rid="ping-23")
            check("[store] ping unreadable store 500/-32603, "
                  "id preserved (not 404/null)",
                  status == 500 and json_media_ok(h)
                  and jsonrpc_error_ok(resp, "ping-23", -32603),
                  f"{status} {json.dumps(resp)[:120]}")
            status, h, resp = cli.rpc(
                "tools/list",
                headers=session_headers("mb-" + "4" * 32), rid=42)
            check("[store] unknown id + broken store 500, id preserved",
                  status == 500 and json_media_ok(h)
                  and jsonrpc_error_ok(resp, 42, -32603), str(status))
            status, _, _ = cli.call(
                "DELETE", headers=session_headers(sid))
            check("[store] DELETE with broken store 500 (not 404)",
                  status == 500, str(status))
            status, h, resp = cli.initialize(
                "2025-06-18", headers={"Mcp-Session-Id": sid},
                rid="init-live")
            check("[store] initialize live id + broken store 500, "
                  "id preserved, none issued",
                  rejected_initialize_ok(status, h, resp, "init-live",
                                         500, -32603), str(status))
            status, h, resp = cli.initialize("2025-06-18", rid=42)
            check("[store] initialize without id + broken store "
                  "500/-32603, id preserved, none issued",
                  rejected_initialize_ok(status, h, resp, 42,
                                         500, -32603),
                  f"{status} {json.dumps(resp)[:120]}")
            # Supported legacy batch: per-element -32603 with each
            # identifiable id preserved, notification element gets
            # no entry; nothing executes.
            status, h, data = cli.call("POST", body=[
                {"jsonrpc": "2.0", "id": "r5-1", "method": "ping"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 42, "method": "tools/list"},
            ], headers=session_headers(sid))
            batch = decode_json(data) if data else None
            check("[store] batch broken store 500 array, per-request "
                  "ids preserved, notification no entry",
                  status == 500 and json_media_ok(h)
                  and isinstance(batch, list) and len(batch) == 2
                  and jsonrpc_error_ok(batch[0], "r5-1", -32603)
                  and jsonrpc_error_ok(batch[1], 42, -32603)
                  and no_issuance_ok(h),
                  f"{status} {data[:160]}")
            # All-notification batch: 202, empty body, and the
            # post notification must NOT execute against the
            # unvalidated session (ghost inbox + message file
            # byte-identical below).
            messages_before = db_bytes(srv.data)
            status, h, data = cli.call("POST", body=[
                {"jsonrpc": "2.0", "method": "tools/call",
                 "params": {"name": "post_message",
                            "arguments": {"sender": "probe",
                                          "recipient": "store-ghost",
                                          "subject": "ghost",
                                          "body": "b"}}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
            ], headers=session_headers(sid))
            check("[store] all-notification batch broken store 202, "
                  "empty body, no issuance",
                  status == 202 and data == "" and no_issuance_ok(h),
                  f"{status} {data[:80]!r}")
        finally:
            os.rmdir(sessions)
            with open(sessions, "wb") as f:
                f.write(saved)
        status, h, resp = cli.rpc("ping", headers=session_headers(sid))
        check("[store] same session works after store recovery",
              status == 200 and json_media_ok(h)
              and ping_result_ok(resp, 1), str(status))
        status, h_batch, data = cli.call("POST", body=[
            {"jsonrpc": "2.0", "id": "r5-1", "method": "ping"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 42, "method": "ping"},
        ], headers=session_headers(sid))
        batch = decode_json(data) if data else None
        # The confirming read's OWN HTTP status: a 500 carrying a
        # successful-looking payload must not prove recovery.
        read_status, h_read, resp = cli.rpc("tools/call", {
            "name": "read_inbox",
            "arguments": {"recipient": "store-ghost", "limit": 10}},
            headers=session_headers(sid))
        ghost = tool_text_json(resp)
        messages_after = db_bytes(srv.data)
        check("[store] batch healthy after recovery (ids correlated); "
              "broken-store notification post never executed",
              status == 200 and json_media_ok(h_batch)
              and read_status == 200 and json_media_ok(h_read)
              and tool_result_ok(resp)
              and isinstance(batch, list) and len(batch) == 2
              and ping_result_ok(batch[0], "r5-1")
              and ping_result_ok(batch[1], 42)
              and ghost == {"messages": [], "count": 0}
              and isinstance(ghost, dict)
              and type(ghost.get("count")) is int
              and messages_after == messages_before,
              f"batch={status} read={read_status} {data[:120]} "
              f"ghost={ghost}")
        # Truncated tombstone: terminating then shortening the
        # tombstone id by one char must NOT resurrect the session.
        status, _, _ = cli.call("DELETE", headers=session_headers(sid))
        check("[store] DELETE before tombstone truncation 204",
              status == 204, str(status))
        with open(sessions, "rb") as f:
            terminated = f.read()
        assert terminated.endswith(b"\n")
        with open(sessions, "wb") as f:
            short = terminated.replace(f"\n-{sid} ".encode(),
                                       f"\n-{sid[:-1]} ".encode(), 1)
            assert short != terminated
            f.write(short)  # drop last id char, keep timestamps
        status, h, resp = cli.rpc(
            "ping", headers=session_headers(sid), rid="ping-23")
        check("[store] truncated tombstone ping 500/-32603, "
              "id preserved (not resurrected 200)",
                  status == 500 and json_media_ok(h)
                  and jsonrpc_error_ok(resp, "ping-23", -32603),
              f"{status} {json.dumps(resp)[:120]}")
        status, h, resp = cli.initialize(
            "2025-06-18", headers={"Mcp-Session-Id": sid}, rid=42)
        check("[store] truncated tombstone initialize 500, "
              "id preserved, none issued",
              rejected_initialize_ok(status, h, resp, 42,
                                     500, -32603), str(status))
        with open(sessions, "wb") as f:
            f.write(terminated)
        status, _, _ = cli.rpc("ping", headers=session_headers(sid))
        check("[store] restored tombstone ping 404 again",
              status == 404, str(status))
        # Shortened creation record: unknown-looking, but corrupt.
        before = set(srv.issued_ids)
        status, h, resp = cli.initialize("2025-06-18")
        sid2 = h.get("mcp-session-id", "")
        check("[store] fresh session for creation-corruption fixture "
              "+ exact initialize reply + returned id usable",
              initialize_reply_ok(status, h, resp, 1, "2025-06-18",
                                  before)
              and session_usable(cli, sid2), sid2)
        with open(sessions, "rb") as f:
            created = f.read()
        short = created.replace(
            ("+" + sid2 + " ").encode(),
            ("+" + sid2[:-1] + " ").encode(), 1)
        assert short != created
        with open(sessions, "wb") as f:
            f.write(short)
        status, h, resp = cli.rpc(
            "ping", headers=session_headers(sid2), rid="ping-23")
        check("[store] shortened creation record ping 500/-32603, "
              "id preserved (not 404)",
                  status == 500 and json_media_ok(h)
                  and jsonrpc_error_ok(resp, "ping-23", -32603),
              f"{status} {json.dumps(resp)[:120]}")
        status, h, resp = cli.initialize(
            "2025-06-18", headers={"Mcp-Session-Id": sid2}, rid=42)
        check("[store] shortened creation initialize 500, "
              "id preserved, none issued",
              rejected_initialize_ok(status, h, resp, 42,
                                     500, -32603), str(status))
        with open(sessions, "wb") as f:
            f.write(created)
        status, h, resp = cli.rpc("ping", headers=session_headers(sid2))
        check("[store] restored creation record ping 200 again",
              status == 200 and json_media_ok(h)
              and ping_result_ok(resp, 1), str(status))
        # Lifecycle-inconsistent restored histories fail closed:
        # ping AND fresh initialize are 500/-32603 with ids
        # preserved, nothing is appended, and restoring the
        # consistent history recovers the live session.
        unknown = "mb-" + "0" * 32
        assert unknown.encode() not in created
        for label, extra in (
                ("creation after termination",
                 f"-{sid2}\n+{sid2} 2025-06-18\n"),
                ("termination without creation", f"-{unknown}\n"),
                ("duplicate termination", f"-{sid2}\n-{sid2}\n"),
                ("duplicate creation, conflicting version",
                 f"+{sid2} 2025-03-26\n")):
            inconsistent = created + extra.encode()
            with open(sessions, "wb") as f:
                f.write(inconsistent)
            status, h_ping, resp = cli.rpc(
                "ping", headers=session_headers(sid2), rid="ping-23")
            ping_ok = (status == 500 and json_media_ok(h_ping)
                       and jsonrpc_error_ok(resp, "ping-23", -32603))
            status_i, h, resp_i = cli.initialize("2025-06-18", rid=42)
            with open(sessions, "rb") as f:
                after = f.read()
            with open(sessions, "wb") as f:
                f.write(created)
            status_r, h_r, resp_r = cli.rpc(
                "ping", headers=session_headers(sid2))
            check(f"[store] inconsistent history ({label}) 500, "
                  "no append, recovery after restore",
                  ping_ok
                  and rejected_initialize_ok(status_i, h, resp_i, 42,
                                             500, -32603)
                  and after == inconsistent
                  and status_r == 200 and json_media_ok(h_r)
                  and ping_result_ok(resp_r, 1),
                  f"ping={status} init={status_i} recovery={status_r}")
    finally:
        srv.stop()

_URL_TARGET_RE = re.compile(r"http://127\.0\.0\.1:([0-9]+)(/mcp)?")


def principal_session_probe(binary):
    """Sessions belong to authenticated identities, not delegated inboxes."""
    with tempfile.TemporaryDirectory(prefix="mailbox-principal-compat-") as tmp:
        data = os.path.join(tmp, "mailbox.db")
        sidecar = data + ".sessions"
        # Seed a real legacy-mode initialize (unowned 5-field record).
        # Regression separately seeds the old timestamp-less formats.
        old = Spawned(binary, data=data)
        old.stop(cleanup=False)
        old_sid, = old.issued_ids
        legacy_record = db_bytes(sidecar)
        old_line = legacy_record.decode("utf-8")
        check("[principals] legacy-mode session creation has no owner",
              old_line.endswith("\n")
              and creation_record_ok(old_line[:-1], old_sid, "2025-06-18", "-"))

        tokens = {name: "dummy-" + secrets.token_hex(16) for name in PRINCIPAL_TOKENS}
        policy_file = os.path.join(tmp, "policy.json")
        auth = principal_env({}, tokens=tokens, config_file=policy_file)
        srv = Spawned(binary, strict=True, data=data, extra_env=auth,
                      token=tokens["bob"], principal="bob")
        try:
            srv.issued_ids.add(old_sid)
            bob_sid, = srv.issued_ids - {old_sid}
            bob = Client(srv.port, tokens["bob"], issued=srv.issued_ids)
            carol = Client(srv.port, tokens["carol"], issued=srv.issued_ids)
            bob_h = session_headers(bob_sid)
            ping = {"jsonrpc": "2.0", "id": "ping", "method": "ping"}

            def stream_head(cli, path, headers):
                # Read just the head even on an erroneous 200/SSE;
                # a failure must not wait for the stream to finish.
                conn = http.client.HTTPConnection("127.0.0.1", cli.port, timeout=5)
                try:
                    conn.request("GET", path, headers={
                        "Authorization": f"Bearer {cli.token}",
                        "Accept": "text/event-stream", **headers})
                    with conn.getresponse() as resp:
                        return resp.status, Headers(resp.getheaders())
                finally:
                    conn.close()

            status, _, _ = bob.rpc("ping")
            check("[principals] strict MCP POST still requires a session",
                  status == 400, str(status))
            status, h, reply = bob.rpc("tools/list", headers=bob_h)
            scoped_properties = {
                "post_message": ({"sender": "string", "recipient": "string", "subject": "string", "body": "string"}, {"recipient", "subject", "body"}),
                "read_inbox": ({"recipient": "string", "limit": "integer"}, set()),
                "list": ({"recipient": "string", "limit": "integer"}, set()),
                "ack_message": ({"id": "integer"}, {"id"}),
            }

            def scoped_schema_ok(resp):
                if not jsonrpc_result_ok(resp, 1) or not isinstance(resp["result"], dict):
                    return False
                tools = resp["result"].get("tools")
                if not isinstance(tools, list) or len(tools) != len(scoped_properties):
                    return False
                seen = set()
                for tool in tools:
                    if not isinstance(tool, dict) or type(tool.get("name")) is not str:
                        return False
                    name = tool["name"]
                    schema = tool.get("inputSchema")
                    if name not in scoped_properties or name in seen or not isinstance(schema, dict):
                        return False
                    seen.add(name)
                    props, required = scoped_properties[name]
                    expected = {p: {"type": kind} for p, kind in dict(props, act_as="string").items()}
                    actual_required = schema.get("required", [])
                    if (schema.get("type") != "object" or schema.get("properties") != expected
                            or not isinstance(actual_required, list)
                            or len(actual_required) != len(required)
                            or not all(type(p) is str and p in required for p in actual_required)
                            or len(set(actual_required)) != len(required)):
                        return False
                return True

            check("[principals] tools/list advertises scoped optional arguments",
                  status == 200 and json_media_ok(h) and scoped_schema_ok(reply),
                  json.dumps(reply)[:160])

            before = set(srv.issued_ids)
            status, h, reply = carol.initialize(rid="carol-init")
            carol_sid = h.get("mcp-session-id", "")
            check("[principals] carol initializes a fresh usable own session",
                  initialize_reply_ok(status, h, reply, "carol-init", "2025-06-18", before)
                  and session_usable(carol, carol_sid), str(status))
            carol_h = session_headers(carol_sid)
            sessions = db_bytes(sidecar)
            lines = sessions.decode("utf-8").split("\n")
            check("[principals] creation stores version and authenticated owner exactly",
                  len(lines) == 4 and lines[0] + "\n" == old_line
                  and creation_record_ok(lines[1], bob_sid, "2025-06-18", "bob")
                  and creation_record_ok(lines[2], carol_sid, "2025-06-18", "carol")
                  and lines[3] == "", repr(sessions))

            for label, borrowed in (("bob's delegated inbox owner", bob_h),
                                    ("unowned legacy session", session_headers(old_sid))):
                # Always offer acceptable media so the 403 demonstrates
                # session ownership, not a masking Accept error.
                for method, body in (("POST", ping), ("GET", None), ("DELETE", None)):
                    status, h, _ = carol.call(method, body=body, headers={
                        "Accept": ACCEPT_BOTH, **borrowed})
                    check(f"[principals] carol /mcp {method} rejects {label}",
                          status == 403 and no_issuance_ok(h), str(status))
                status, h = stream_head(carol, "/events?recipient=bob", borrowed)
                check(f"[principals] carol /events rejects {label}",
                      status == 403 and no_issuance_ok(h), str(status))
            status, h, _ = carol.initialize(headers=bob_h)
            check("[principals] borrowed session cannot reinitialize or mutate history",
                  status == 403 and no_issuance_ok(h) and db_bytes(sidecar) == sessions,
                  str(status))

            status, h = stream_head(carol, "/events?recipient=bob", carol_h)
            check("[principals] own session may subscribe to a delegated inbox",
                  status == 200 and parse_media_type(h.get("content-type")) == "text/event-stream",
                  str(status))
            status, h = stream_head(bob, "/events?recipient=bob", bob_h)
            check("[principals] inbox owner may subscribe with own session",
                  status == 200 and parse_media_type(h.get("content-type")) == "text/event-stream",
                  str(status))

            srv.restart()
            bob.port = carol.port = srv.port
            check("[principals] both owners retain their sessions after restart",
                  session_usable(bob, bob_sid) and session_usable(carol, carol_sid))
            status, _, _ = carol.rpc("ping", headers=bob_h)
            check("[principals] restart does not remove the owner check", status == 403, str(status))
            before_delete = db_bytes(sidecar)
            status, _, body = bob.call("DELETE", headers=bob_h)
            check("[principals] owner DELETE appends only the tombstone",
                  status == 204 and body == ""
                  and tombstone_append_ok(before_delete, db_bytes(sidecar), bob_sid), str(status))
            status, _, _ = bob.rpc("ping", headers=bob_h)
            check("[principals] owner sees terminated id as unknown; sibling is usable",
                  status == 404 and session_usable(carol, carol_sid), str(status))
        finally:
            srv.stop()


def parse_url_target(target):
    """Canonical URL-mode target -> port, or None to reject.

    The ORIGINAL string must be exactly http://127.0.0.1:PORT or
    http://127.0.0.1:PORT/mcp (decimal port, no leading zeros,
    1..65535) -- exactly the endpoint the client will contact.
    Comparing the whole string, not urlparse() components, is
    the point: urlparse silently splits path parameters
    (/mcp;tenant=staging -> path /mcp + params) and empty
    query/fragment markers (/mcp?, /mcp#) vanish, so a component
    check probes a DIFFERENT endpoint than supplied. Any other
    scheme/host/path/params/query/fragment/userinfo/port form
    is rejected BEFORE a client is constructed."""
    match = _URL_TARGET_RE.fullmatch(target)
    if match is None:
        return None
    port = int(match.group(1))
    if str(port) != match.group(1) or not (1 <= port <= 65535):
        return None
    return port


def parse_result_count(stdout):
    """Assertion count from a sub-run RESULT line, or None."""
    match = re.search(r"^RESULT ALL PASS \((\d+) checks\)$",
                      stdout, re.MULTILINE)
    return int(match.group(1)) if match else None


class CountingListener:
    """Loopback listener counting every connection it receives.

    Negative URL fixtures aim at this port: unchanged files only
    prove no writes, not zero requests (a health GET leaves no
    trace). Any connection here is proof a rejected target was
    contacted. Replies 500 so a buggy sub-run fails fast."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.connections = 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, TimeoutError):
                continue
            except OSError:
                return
            self.connections += 1
            try:
                conn.sendall(b"HTTP/1.1 500 Internal Server Error\r\n"
                             b"Content-Type: application/json\r\n"
                             b"Content-Length: 2\r\n"
                             b"Connection: close\r\n\r\n{}")
            except OSError:
                pass
            conn.close()

    def close(self):
        self._stop.set()
        self._thread.join(timeout=2)
        self.sock.close()
        return self.connections


def _replacement_handoff(binary, srv, token):
    """Same-port replacement handoff, owning srv's fixtures.

    Stops srv (keeping its files), spawns a replacement on the
    same port, and runs the --expect-unauthorized CLI with the
    ORIGINAL token. The original fixture files are removed in an
    unconditional finally -- replacement construction failure,
    bind-retry exhaustion, KeyboardInterrupt, and CLI failure
    included -- and a constructed replacement is stopped on any
    exception before ownership passes to the caller. Returns
    snapshots + the CLI run for the caller's assertions."""
    orig_port, orig_data = srv.port, srv.data
    with open(orig_data + ".sessions", "rb") as f:
        orig_sessions = f.read()
    orig_messages = db_bytes(orig_data)
    replacement = None
    try:
        srv.stop(cleanup=False)
        replacement = Spawned(binary, strict=False, port=orig_port)
        with open(replacement.data + ".sessions", "rb") as f:
            repl_sessions = f.read()
        repl_messages = db_bytes(replacement.data)
        run = subprocess.run(
            [sys.executable, os.path.abspath(__file__),
             "--expect-unauthorized",
             f"http://127.0.0.1:{orig_port}", token],
            capture_output=True, text=True, timeout=180)
        with open(replacement.data + ".sessions", "rb") as f:
            repl_sessions_after = f.read()
        repl_messages_after = db_bytes(replacement.data)
        with open(orig_data + ".sessions", "rb") as f:
            orig_sessions_after = f.read()
        orig_messages_after = db_bytes(orig_data)
        return {"replacement": replacement, "run": run,
                "orig_sessions": orig_sessions,
                "orig_messages": orig_messages,
                "orig_sessions_after": orig_sessions_after,
                "orig_messages_after": orig_messages_after,
                "repl_sessions": repl_sessions,
                "repl_messages": repl_messages,
                "repl_sessions_after": repl_sessions_after,
                "repl_messages_after": repl_messages_after}
    except BaseException:
        if replacement is not None:
            replacement.stop()
        raise
    finally:
        for path in (orig_data, orig_data + ".sessions"):
            try:
                if os.path.isdir(path):
                    os.rmdir(path)
                else:
                    os.unlink(path)
            except OSError:
                pass


def url_mode_probe(binary, expected_checks):
    """Documented URL mode bound to THIS spawned instance: the
    fixture token is the per-instance unique random token (never
    a shared constant a replacement could also know), ordinary
    AND raw fixtures must both use it via the CLI, and the
    parent credits the sub-run only at the independent expected
    assertion count. Rejected targets must exit nonzero having
    sent zero requests (counting listener), and a replacement
    instance on the same port must reject the original token
    without either store changing."""
    srv = Spawned(binary, strict=False)
    other = srv.token
    replacement = None

    def creation_ids():
        ids = set()
        try:
            with open(srv.data + ".sessions") as f:
                for line in f:
                    if line.startswith("+"):
                        ids.add(line[1:].split(" ")[0].strip())
        except OSError:
            pass
        return ids

    try:
        creations_before = creation_ids()
        run = subprocess.run(
            [sys.executable, os.path.abspath(__file__),
             f"http://127.0.0.1:{srv.port}", other],
            capture_output=True, text=True, timeout=180)
        count = parse_result_count(run.stdout)
        check("[url-mode] per-instance CLI token used for ordinary "
              "+ raw requests",
              run.returncode == 0 and count == expected_checks
              and expected_checks == EXPECTED_PROBE_CHECKS,
              f"rc={run.returncode} sub-run checks={count} "
              f"expected={expected_checks}")
        # Freshness proof the standalone URL run cannot make
        # itself: the ids it observed must be EXACTLY the ids
        # created in the sidecar during that run. Substituting a
        # pre-existing live id (ping-usable, unseen in-run) or a
        # recycled one fails here even though the sub-run's own
        # observed-only freshness check cannot see it.
        observed_match = re.search(
            r"^OBSERVED-SESSIONS ([0-9a-z,-]*)$", run.stdout,
            re.MULTILINE)
        observed = ({x for x in observed_match.group(1).split(",")
                     if x} if observed_match else None)
        creations_after = creation_ids()
        check("[url-mode] observed session ids == ids created "
              "during URL run (no pre-existing/recycled "
              "substitution)",
              observed is not None
              and observed == creations_after - creations_before
              and not (observed & creations_before),
              f"observed={None if observed is None else len(observed)} "
              f"created={len(creations_after - creations_before)} "
              f"pre-existing={len(creations_before)}")
        check("[harness] zero-assertion sub-run is rejected",
              parse_result_count("RESULT ALL PASS (0 checks)") == 0
              and parse_result_count("RESULT ALL PASS") is None
              and expected_checks > 0)
        # Negative targets aimed at a counting listener: every
        # one must be rejected before any connection, and the
        # live dummy instance's files stay byte-identical too.
        with open(srv.data + ".sessions", "rb") as f:
            sessions_before = f.read()
        data_before = db_bytes(srv.data)
        listener = CountingListener()
        try:
            cport = listener.port
            rejected = (
                f"https://127.0.0.1:{cport}",
                f"http://127.0.0.2:{cport}",
                f"http://localhost:{cport}",
                f"http://127.0.0.1:{cport}/staging",
                f"http://127.0.0.1:{cport}/mcp?x=1",
                f"http://127.0.0.1:{cport}#frag",
                f"http://user@127.0.0.1:{cport}",
                "http://127.0.0.1",
                f"http://127.0.0.1:{cport}/",
                f"http://127.0.0.1:{cport}/mcp;tenant=staging",
                f"http://127.0.0.1:{cport}/mcp;v=1",
                f"http://127.0.0.1:{cport}/mcp?",
                f"http://127.0.0.1:{cport}/mcp#",
                f"http://127.0.0.1:{cport}?",
                f"http://127.0.0.1:{cport}#",
                f"http://127.0.0.1:{cport}/mcp/",
                f"HTTP://127.0.0.1:{cport}/mcp",
                f"http://127.0.0.1:0{cport}/mcp",
            )
            for target in rejected:
                run = subprocess.run(
                    [sys.executable, os.path.abspath(__file__),
                     target, other],
                    capture_output=True, text=True, timeout=60)
                check(f"[url-mode] rejected target {target}",
                      run.returncode != 0
                      and "rejected" in (run.stdout + run.stderr),
                      f"rc={run.returncode}")
        finally:
            connections = listener.close()
        with open(srv.data + ".sessions", "rb") as f:
            sessions_after = f.read()
        data_after = db_bytes(srv.data)
        check("[url-mode] rejected targets sent zero requests "
              "(counting listener + files byte-identical)",
              connections == 0
              and sessions_after == sessions_before
              and data_after == data_before,
              f"connections={connections}")
        # Replacement handoff: original dies, a different instance
        # (own store, own unique token) takes the same port, and
        # the CLI still presenting the ORIGINAL token must prove
        # contact via an observed structured 401 verdict -- an
        # unrelated failure before any connection cannot pass --
        # without writing to either store. Original fixtures are
        # cleaned by the handoff's finally on every path.
        handoff = _replacement_handoff(binary, srv, other)
        replacement = handoff["replacement"]
        srv = None
        run = handoff["run"]
        check("[url-mode] fixture token unique per instance "
              "(replacement token differs)",
              replacement.token != other and other != TOKEN)
        check("[url-mode] replacement on same port rejects original "
              "token (observed 401), neither store changes",
              replacement_rejection_ok(run.returncode, run.stdout)
              and "Traceback" not in run.stderr
              and handoff["repl_sessions_after"]
              == handoff["repl_sessions"]
              and handoff["repl_messages_after"]
              == handoff["repl_messages"]
              and handoff["orig_sessions_after"]
              == handoff["orig_sessions"]
              and handoff["orig_messages_after"]
              == handoff["orig_messages"],
              f"rc={run.returncode} out={run.stdout.strip()[:120]} "
              f"err={run.stderr.strip()[:120]}")
    finally:
        if replacement is not None:
            replacement.stop()
        if srv is not None:
            srv.stop()

def origin_null_probe(binary):
    """Opaque Origin "null" must be rejected even when the
    operator allowlist literally contains "null": it identifies
    no single trusted origin (sandboxed frames/file:/redirects),
    so the rejection precedes the allowlist lookup. The real
    allowlist entry beside it still works, proving the config
    was active."""
    srv = Spawned(binary, strict=False, extra_env={
        "MAILBOX_BLOOD_ALLOWED_ORIGINS": "null, https://dummy.example"})
    try:
        cli = Client(srv.port, srv.token, issued=srv.issued_ids)
        with open(srv.data + ".sessions", "rb") as f:
            before = f.read()
        status, h, _ = cli.call("OPTIONS", headers={
            "Origin": "null",
            "Access-Control-Request-Method": "POST"}, token=None)
        check("[origin] preflight Origin null 403 despite allowlist "
              "entry 'null', no CORS echo",
              status == 403
              and h.count("access-control-allow-origin") == 0,
              f"{status} {h.get('access-control-allow-origin')}")
        status, h, _ = cli.initialize(
            "2025-06-18", headers={"Origin": "null"})
        with open(srv.data + ".sessions", "rb") as f:
            after = f.read()
        check("[origin] authenticated initialize Origin null 403, "
              "none issued, sessions unchanged",
              status == 403 and no_issuance_ok(h)
              and h.count("access-control-allow-origin") == 0
              and after == before, str(status))
        status, h, _ = cli.call("OPTIONS", headers={
            "Origin": "https://dummy.example",
            "Access-Control-Request-Method": "POST"}, token=None)
        check("[origin] real allowlist entry beside 'null' still "
              "preflights 204 + echo",
              status == 204
              and h.get("access-control-allow-origin")
              == "https://dummy.example", str(status))
    finally:
        srv.stop()


def _usable_mutations_rejected():
    """session_usable against scripted ping replies: an unissued
    id (404), a null ping result, and a text/plain ping must
    all fail; only 200 + JSON media + exact {} passes."""
    sid = "mb-" + "a" * 32
    replies = [
        (404, Headers([("Content-Type", "application/json")]),
         {"jsonrpc": "2.0", "id": 1,
          "error": {"code": -32001, "message": "unknown"}}),
        (200, Headers([("Content-Type", "application/json")]),
         {"jsonrpc": "2.0", "id": 1, "result": None}),
        (200, Headers([("Content-Type", "text/plain")]),
         {"jsonrpc": "2.0", "id": 1, "result": {}}),
        (200, Headers([("Content-Type",
                        "application/json;\u00a0charset=utf-8")]),
         {"jsonrpc": "2.0", "id": 1, "result": {}}),
    ]

    class _FakeCli:
        def __init__(self, reply):
            self.reply = reply

        def rpc(self, method, params=None, rid=1, headers=None,
                omit_id=False):
            return self.reply

    good = (200, Headers([("Content-Type", "application/json")]),
            {"jsonrpc": "2.0", "id": 1, "result": {}})
    return (session_usable(_FakeCli(good), sid)
            and all(not session_usable(_FakeCli(r), sid)
                    for r in replies)
            and not session_usable(_FakeCli(good), "mb-"))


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
    check("[harness] boolean response id fails exact id assertion",
          json_id_equal(1, 1) and json_id_equal("a", "a")
          and not json_id_equal(True, 1)
          and not json_id_equal(1.0, 1)
          and not json_id_equal(1, "1"))
    check("[harness] text/plain + duplicate JSON media type fail "
          "media assertion",
          json_media_ok(Headers([("Content-Type",
                                  "application/json")]))
          and json_media_ok(Headers([("Content-Type",
                                      "application/json; charset=utf-8")]))
          and not json_media_ok(Headers([("Content-Type",
                                          "text/plain")]))
          and not json_media_ok(Headers(
              [("Content-Type", "application/json"),
               ("Content-Type", "application/json")])))
    check("[harness] malformed singleton media type fails, "
          "quoted comma passes media assertion",
          json_media_ok(Headers([("Content-Type",
                                  'application/json; note="a,b;c"')]))
          and not json_media_ok(Headers([("Content-Type",
              "application/json; charset=utf-8, text/plain")]))
          and not json_media_ok(Headers([("Content-Type",
              "application/json; charset")]))
          and not json_media_ok(Headers([("Content-Type",
              "application/json; charset =utf-8")]))
          and not json_media_ok(Headers([("Content-Type",
              'application/json; charset="utf-8')]))
          and not json_media_ok(Headers([("Content-Type",
              "application/json; a=1; A=2")])))
    check("[harness] NBSP is not HTTP OWS in media type "
          "(SP/HTAB are, Kelvin sign invents no token)",
          json_media_ok(Headers([("Content-Type",
                                  "application/json;\tcharset=utf-8")]))
          and json_media_ok(Headers([("Content-Type",
                                      "application/json ; charset=utf-8")]))
          and not json_media_ok(Headers([("Content-Type",
              "application/json;\u00a0charset=utf-8")]))
          and not json_media_ok(Headers([("Content-Type",
              "application/json\u00a0; charset=utf-8")]))
          and not json_media_ok(Headers([("Content-Type",
              "application/json; charset=utf-8\u00a0")]))
          and not json_media_ok(Headers([("Content-Type",
              "application/json; \u212aey=1")])))
    check("[harness] ping result exact empty object + usable "
          "helper rejects 404/null-result/text-plain ping",
          ping_result_ok({"jsonrpc": "2.0", "id": 1, "result": {}}, 1)
          and not ping_result_ok(
              {"jsonrpc": "2.0", "id": 1, "result": None}, 1)
          and not ping_result_ok(
              {"jsonrpc": "2.0", "id": 1, "result": False}, 1)
          and not ping_result_ok(
              {"jsonrpc": "2.0", "id": 1, "result": []}, 1)
          and not ping_result_ok(
              {"jsonrpc": "2.0", "id": 1, "result": 0}, 1)
          and not ping_result_ok(
              {"jsonrpc": "2.0", "id": 1, "result": {"x": 1}}, 1)
          and _usable_mutations_rejected())
    check("[harness] duplicate JSON members rejected at decode "
          "(envelope/error/nested/tool-result/ghost)",
          decode_json('{"jsonrpc":"2.0","id":9,"id":1,'
                      '"result":{}}') is None
          and decode_json('{"jsonrpc":"2.0","id":1,"error":'
                          '{"code":-1,"code":-32603,'
                          '"message":"x"}}') is None
          and decode_json('{"jsonrpc":"2.0","id":1,"result":'
                          '{"protocolVersion":"a",'
                          '"protocolVersion":"b"}}') is None
          and decode_json('{"messages":[],"count":9,'
                          '"count":0}') is None
          and tool_text_json({"result": {"content": [
              {"type": "text",
               "text": '{"count":9,"count":0}'}]}}) is None
          and decode_json('{"id":1,"result":{}}')
          == {"id": 1, "result": {}})
    _tool_ok = {"jsonrpc": "2.0", "id": 1, "result": {
        "isError": False,
        "content": [{"type": "text", "text": "{}"}]}}
    check("[harness] tool isError true/absent fails tool assertion",
          tool_result_ok(_tool_ok)
          and not tool_result_ok({"jsonrpc": "2.0", "id": 1,
                                  "result": {"isError": True}})
          and not tool_result_ok({"jsonrpc": "2.0", "id": 1,
                                  "result": {}})
          and not tool_result_ok(dict(
              _tool_ok, error={"code": -32603, "message": "x"})))
    _tools_ok = {"jsonrpc": "2.0", "id": 1,
                 "result": {"tools": EXPECTED_TOOLS}}
    check("[harness] tools/list exact body rejects duplicate id, "
          "extra tool, altered schema",
          tools_list_ok(_tools_ok, 1)
          and not tools_list_ok(decode_json(
              '{"jsonrpc":"2.0","id":9,"id":1,"result":{"tools":' + json.dumps(EXPECTED_TOOLS) + '}}'), 1)
          and not tools_list_ok({"jsonrpc": "2.0", "id": 1, "result": {
              "tools": EXPECTED_TOOLS + [EXPECTED_TOOLS[0]]}}, 1)
          and not tools_list_ok({"jsonrpc": "2.0", "id": 1, "result": {
              "tools": [dict(EXPECTED_TOOLS[0], inputSchema=dict(EXPECTED_TOOLS[0]["inputSchema"], type="array"))]
              + EXPECTED_TOOLS[1:]}}, 1)
          and not tools_list_ok({"jsonrpc": "2.0", "id": 1,
                                 "result": {}}, 1))
    check("[harness] tool content exact shape rejects null item, "
          "image type, extra members",
          tool_result_ok(_tool_ok)
          and not tool_result_ok({"jsonrpc": "2.0", "id": 1, "result": {
              "isError": False,
              "content": [{"type": "text", "text": "{}"}, None]}})
          and not tool_result_ok({"jsonrpc": "2.0", "id": 1, "result": {
              "isError": False,
              "content": [{"type": "image", "text": "{}"}]}})
          and not tool_result_ok({"jsonrpc": "2.0", "id": 1, "result": {
              "isError": False, "extra": 1,
              "content": [{"type": "text", "text": "{}"}]}})
          and not tool_result_ok({"jsonrpc": "2.0", "id": 1, "result": {
              "isError": False,
              "content": [{"type": "text", "text": "{}",
                           "extra": 1}]}}))
    _pre = b"+mb-" + b"a" * 32 + b" 2025-06-18\n"
    _sid_h = "mb-" + "a" * 32
    check("[harness] tombstone append rejects creation-removal, "
          "missing/extra bytes",
          tombstone_append_ok(_pre, _pre + f"-{_sid_h} 123\n".encode(), _sid_h)
          and not tombstone_append_ok(_pre, b"", _sid_h)
          and not tombstone_append_ok(_pre, _pre, _sid_h)
          and not tombstone_append_ok(_pre, _pre + f"-{_sid_h}\n".encode(), _sid_h)
          and not tombstone_append_ok(
              _pre, _pre + f"-{_sid_h} 123\n".encode() + b"x", _sid_h)
          and not tombstone_append_ok(
              _pre, _pre + b"-mb-" + b"b" * 32 + b" 123\n", _sid_h))
    # Envelope mutations: result+error together, success envelope
    # where an error is required, float id, wrong media, and a
    # success initialize missing capabilities/serverInfo must
    # all fail the central validators.
    _err = {"jsonrpc": "2.0", "id": 42,
            "error": {"code": -32603, "message": "store"}}
    _json_h = Headers([("Content-Type", "application/json")])
    _init_resp = {"jsonrpc": "2.0", "id": 1, "result": {
        "protocolVersion": "2025-06-18",
        "capabilities": {"tools": {"listChanged": False}},
        "serverInfo": {"name": "mailbox-blood", "version": "0"}}}
    _init_h = Headers([("Content-Type", "application/json"),
                       ("Mcp-Session-Id", "mb-" + "a" * 32),
                       ("MCP-Protocol-Version", "2025-06-18")])
    check("[harness] exact initialize envelopes reject result+error, "
          "success-as-error, float id, missing capabilities/"
          "serverInfo",
          rejected_initialize_ok(500, _json_h, _err, 42, 500, -32603)
          and not rejected_initialize_ok(
              500, _json_h, dict(_err, result={}), 42, 500, -32603)
          and not rejected_initialize_ok(
              500, _json_h,
              {"jsonrpc": "2.0", "id": 42, "result": {}},
              42, 500, -32603)
          and not rejected_initialize_ok(
              500, _json_h, dict(_err, id=42.0), 42, 500, -32603)
          and not rejected_initialize_ok(
              500, Headers([("Content-Type", "text/plain")]),
              _err, 42, 500, -32603)
          and initialize_reply_ok(200, _init_h, _init_resp, 1,
                                  "2025-06-18", set())
          and not initialize_reply_ok(
              200, _init_h,
              {"jsonrpc": "2.0", "id": 1, "result": {
                  "protocolVersion": "2025-06-18"}},
              1, "2025-06-18", set())
          and not initialize_reply_ok(
              200, _init_h, dict(_init_resp, error={
                  "code": -32603, "message": "x"}),
              1, "2025-06-18", set())
          and not initialize_reply_ok(
              200, _init_h, _init_resp, 1, "2025-06-18",
              {"mb-" + "a" * 32})
          and not initialize_reply_ok(
              200, _init_h,
              {"jsonrpc": "2.0", "id": 1, "result": {
                  "protocolVersion": "2025-06-18",
                  "capabilities": {"tools": {"listChanged": "false"}},
                  "serverInfo": {"name": "mailbox-blood",
                                 "version": "0"}}},
              1, "2025-06-18", set()))
    check("[harness] inbox payload exact count rejects wrong/"
          "typed count, extra members",
          inbox_payload_ok({"messages": [], "count": 0})
          and not inbox_payload_ok({"messages": [], "count": 1})
          and not inbox_payload_ok({"messages": [], "count": False})
          and not inbox_payload_ok({"messages": [], "count": 0,
                                    "extra": 1})
          and inbox_payload_ok({"messages": [{}] * 50, "count": 51}, 50)
          and not inbox_payload_ok({"messages": [{}] * 49, "count": 51}, 50)
          and not inbox_payload_ok({"messages": [{}] * 50, "count": 49}, 50))
    check("[harness] type-confused inbox record fails exact "
          "record assertion",
          message_record_ok(
              {"id": 1, "sender": "probe", "recipient": "bob",
               "subject": "s", "body": "b", "acked": False},
              "probe", "bob", "s", "b")
          and not message_record_ok(
              {"id": True, "sender": "probe", "recipient": "bob",
               "subject": "s", "body": "b", "acked": 0},
              "probe", "bob", "s", "b"))
    check("[harness] incomplete session id 'mb-' is invalid",
          not valid_sid("mb-") and valid_sid("mb-" + "a" * 32))
    exact_401 = json.dumps({"expect_unauthorized": True,
                            "status": 401, "session_issued": False})
    check("[harness] replacement proof accepts only observed 401",
          replacement_rejection_ok(0, exact_401)
          and not replacement_rejection_ok(0, json.dumps(
              {"expect_unauthorized": True, "status": 200,
               "session_issued": True})))
    check("[harness] replacement proof rejects unrelated failure "
          "(exit 7 / no verdict / pre-connection error)",
          not replacement_rejection_ok(7, exact_401)
          and not replacement_rejection_ok(1, "")
          and not replacement_rejection_ok(3, json.dumps(
              {"expect_unauthorized": True, "status": None,
               "session_issued": False})))
    # Replacement startup interruption must not leak the original
    # fixtures: fake srv + Spawned raising KeyboardInterrupt.
    fd, fake_data = tempfile.mkstemp(suffix=".jsonl")
    with os.fdopen(fd, "wb") as f:
        f.write(b"orig-messages")
    with open(fake_data + ".sessions", "wb") as f:
        f.write(b"orig-sessions")

    class _FakeSrv:
        port = 9
        data = fake_data

        def stop(self, cleanup=True):
            pass

    real_spawned = globals()["Spawned"]

    def _interrupting_spawned(*args, **kwargs):
        raise KeyboardInterrupt

    globals()["Spawned"] = _interrupting_spawned
    try:
        _replacement_handoff("dummy-binary", _FakeSrv(), "dummy")
        handoff_interrupted = False
    except KeyboardInterrupt:
        handoff_interrupted = True
    finally:
        globals()["Spawned"] = real_spawned
    check("[harness] replacement startup interrupt removes "
          "original fixtures",
          handoff_interrupted
          and not os.path.exists(fake_data)
          and not os.path.exists(fake_data + ".sessions"))


def main():
    target = sys.argv[1] if len(sys.argv) > 1 else "./mailbox-blood"
    if target == "--expect-unauthorized":
        url = sys.argv[2] if len(sys.argv) > 2 else ""
        port = parse_url_target(url)
        if port is None or len(sys.argv) != 4:
            print(json.dumps({"expect_unauthorized": True,
                              "status": None,
                              "session_issued": False}))
            sys.exit(3)
        try:
            status, headers, _ = Client(
                port, sys.argv[3]).initialize("2025-06-18")
        except OSError:
            print(json.dumps({"expect_unauthorized": True,
                              "status": None,
                              "session_issued": False}))
            sys.exit(3)
        issued = headers.count("mcp-session-id") > 0
        print(json.dumps({"expect_unauthorized": True,
                          "status": status,
                          "session_issued": issued}))
        sys.exit(0 if status == 401 and not issued else 3)
    print("compat_probe: SIMULATOR of MCP client wire behaviour "
          "(not Dot/Gemini/ChatGPT/Muse live; dummy token, loopback)")
    if "://" in target:
        port = parse_url_target(target)
        if port is None or len(sys.argv) > 3:
            print(f"rejected URL target {target!r}: URL mode accepts "
                  "only http://127.0.0.1:PORT[/mcp] (dummy loopback); "
                  "no request was sent", file=sys.stderr)
            sys.exit(2)
        token = sys.argv[2] if len(sys.argv) > 2 else TOKEN
        print(f"probing already-running DUMMY instance at {target} "
              "(strict-mode + restart sections skipped; session "
              "freshness is unseen-in-this-run only, pre-existing "
              "store history is not visible in URL mode)")
        url_cli = Client(port, token)
        probe(url_cli, strict=False, history_complete=False)
        print("OBSERVED-SESSIONS "
              + ",".join(sorted(url_cli.issued)))
        if CHECKS[0] != EXPECTED_PROBE_CHECKS:
            FAILURES.append(
                f"assertion floor: {CHECKS[0]} != "
                f"{EXPECTED_PROBE_CHECKS} probe checks")
    else:
        if len(sys.argv) > 2:
            print(f"rejected extra arguments {sys.argv[2:]!r}: binary "
                  "mode takes only the binary path", file=sys.stderr)
            sys.exit(2)
        harness_probe()
        srv = Spawned(target, strict=False)
        try:
            probe(Client(srv.port, srv.token, issued=srv.issued_ids),
                  strict=False)
        finally:
            srv.stop()
        srv = Spawned(target, strict=True)
        try:
            probe(Client(srv.port, srv.token, issued=srv.issued_ids),
                  strict=True)
        finally:
            srv.stop()
        identity_probe(target)
        persistence_probe(target)
        store_failure_probe(target)
        origin_null_probe(target)
        principal_session_probe(target)
        # Independent floor, not the count this run happened to
        # produce: a removed shared assertion fails here.
        url_mode_probe(target, EXPECTED_PROBE_CHECKS)
        check("[harness] assertion floor (independent total)",
              CHECKS[0] + 1 == EXPECTED_TOTAL_CHECKS,
              f"{CHECKS[0] + 1} vs {EXPECTED_TOTAL_CHECKS}")
    print("RESULT", ("FAIL " + ",".join(FAILURES)) if FAILURES
          else f"ALL PASS ({CHECKS[0]} checks)")
    sys.exit(1 if FAILURES else 0)


if __name__ == "__main__":
    main()
