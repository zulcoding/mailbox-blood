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
 14. Astra/Sol PR#2 R3: Accept parameters are media parameters
     regardless of position relative to q (no accept extensions;
     empty parameter slots grammatical, whitespace around "="
     malformed); initialize carrying an unknown/terminated session
     id is 404 (re-initialize without it, fresh id vs every prior
     id); session-store I/O failure is 500/-32603, never 404, and
     the session recovers; each spawned instance has a unique
     random token binding writes to the verified child; repeated
     response fields / lowercased methods fail header assertions;
     empty-token startup sends nothing to an occupier; spawned
     servers are killed on exception paths (registry + context
     manager), never orphaned.
 15. Astra/Sol PR#2 R4: corrupt/truncated persisted session ids
     (tombstone + creation, uppercase/non-hex/overlong) are
     500/-32603 preserving the request id, never resurrection or
     false 404; live-id initialize with protocol mismatch is 400;
     KeyboardInterrupt during startup kills the child and removes
     fixtures; independent assertion floor.
 16. Astra/Sol PR#2 R5: batch session-store failure preserves
     per-request ids (notification elements get no entry, an
     all-notification batch is 202 and does not execute);
     lifecycle-inconsistent persisted histories (duplicate
     creation, creation after termination, termination without
     creation, duplicate termination) fail closed 500 with no
     append and recover on restore; exact initialize replies
     (correlation id, negotiated body/header, singleton fresh
     session, no issuance on rejection); raw fixtures send the
     canonical Host authority; SIGINT delivered before Popen
     returns cannot orphan the child.
 17. Astra/Sol PR#2 R6: whole-history session validation is
     near-linear (keyed lifecycle index; 8,000 terminated + live
     history ping/healthz/initialize scaling regression); opaque
     Origin "null" is rejected before the allowlist (an allowlist
     entry "null" cannot override it, preflight + authenticated
     initialize); initialize assertions are exact on status, id
     JSON type (bool != int), response media type, and current
     (never stale) response body, fixture initializations
     included; notification 202 body is exactly empty; tool
     results require isError exactly False; SIGINT self-tests
     install/restore a known handler+mask so background
     (SIG_IGN-inheriting) runs pass too.
 18. Astra/Sol PR#2 R7: singleton Content-Type parsed as one
     complete media type server-side and in validators
     (unquoted list/malformed parameters 415 with no session
     append, quoted commas preserved); exact mutually exclusive
     initialize envelopes with required capabilities/serverInfo
     on every success path, central rejected-initialize
     validation (status, singleton JSON media, exact id type,
     error code, no result, no issuance); freshness against the
     complete issued history (terminated/seeded included) with
     the returned id proven usable; recovery confirming read
     requires its own HTTP 200 and the message file is
     byte-identical across the broken-store notification.
 19. Principal auth: startup rejects malformed/ambiguous configuration;
     message tools, batches and /events enforce inbox and delegation
     policy without falling back to the legacy token or global stream.
"""
import atexit
from contextlib import ExitStack
import http.client
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

from principal_fixture import (
    PRINCIPAL_TOKENS, principal_config, principal_env, without_auth_env,
)

BIN = sys.argv[1]
FAILURES = []
CHECKS = [0]
ROOT_PERMISSION_SKIPS = []

# Independent assertion floor: literal expected total, not derived
# from this run. Removing a check fails the run (CI also greps the
# exact RESULT line). Update deliberately when adding checks.
EXPECTED_CHECKS = 346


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


def skip_permission_checks_as_root(label, count):
    if os.geteuid() != 0:
        return False
    ROOT_PERMISSION_SKIPS.append(count)
    print(f"SKIP {label}: euid=0 bypasses directory permissions ({count} checks)")
    return True


def _ows_strip(value):
    """HTTP optional whitespace is SP / HTAB only (RFC 9110);
    str.strip() also removes NBSP, laundering malformed media
    types such as ``application/json;<NBSP>charset=utf-8``."""
    return value.strip(" \t")


def _ascii_lower(value):
    """ASCII-only folding: str.lower() maps the Kelvin sign to
    'k', inventing an ASCII token that was never sent."""
    return "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c
                   for c in value)


_TEMP_FILES = []
_TEMP_DIRS = []
_LIVE_SERVERS = set()


def _register_file(path):
    _TEMP_FILES.append(path)
    return path


def temp_dir():
    path = tempfile.mkdtemp()
    _TEMP_DIRS.append(path)
    return path


def stop_live_servers():
    """Terminate every still-running spawned server (idempotent).
    Registered with atexit BEFORE temp cleanup, so an exception
    mid-section (malformed JSON, failed decode, ...) cannot
    orphan a server process while its fixture files vanish."""
    for srv in list(_LIVE_SERVERS):
        try:
            srv.stop()
        except Exception:
            pass


def cleanup_temps():
    """Remove every fixture-owned temp file/dir (idempotent).
    Server.stop() removes its own data/.sessions; this sweeps the
    rest (parent dirs, empty-token fixture) and runs at exit too,
    so repeated runs leave nothing behind. Restart keeps files:
    it never calls stop()."""
    stop_live_servers()
    for path in _TEMP_FILES:
        for candidate in (path, path + ".sessions", path + ".db",
                          path + ".db-wal", path + ".db-shm",
                          path + ".db.sessions", path + "-wal",
                          path + "-shm"):
            try:
                os.unlink(candidate)
            except OSError:
                pass
    for path in _TEMP_DIRS:
        shutil.rmtree(path, ignore_errors=True)


atexit.register(cleanup_temps)


class Headers:
    """Response headers preserving EVERY field instance: a plain
    dict keeps only the last repeated field, letting a duplicated
    Allow hide behind the expected value. .get() returns a value
    only for a singleton field; duplicates yield a sentinel."""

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
    """Exact comma-separated header tokens, case-normalized;
    a repeated field poisons the set instead of being folded."""
    tokens = {_ascii_lower(_ows_strip(t)) for v in headers.all(name)
              for t in v.split(",") if _ows_strip(t)}
    if headers.count(name) > 1:
        tokens.add(Headers.DUPLICATE)
    return tokens


def header_tokens_exact(headers, name):
    """Case-SENSITIVE tokens: Allow method names are case-sensitive,
    so a lowercased advertisement must fail the assertion."""
    tokens = {_ows_strip(t) for v in headers.all(name)
              for t in v.split(",") if _ows_strip(t)}
    if headers.count(name) > 1:
        tokens.add(Headers.DUPLICATE)
    return tokens


_SID_RE = re.compile(r"mb-[0-9a-f]{32}\Z")


def valid_sid(sid):
    return isinstance(sid, str) and _SID_RE.fullmatch(sid) is not None


def json_id_equal(actual, expected):
    """JSON-RPC id equality with exact JSON type: Python True == 1,
    so a boolean response id must not satisfy an integer request
    id (and 1.0 must not satisfy 1)."""
    if isinstance(actual, bool) or isinstance(expected, bool):
        return actual is expected
    return type(actual) is type(expected) and actual == expected


def _no_duplicate_members(pairs):
    """object_pairs_hook rejecting duplicate members at ANY
    nesting level; plain json.loads is last-value-wins, hiding
    a conflicting first id/error/count member."""
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON member {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(name):
    raise ValueError(f"non-JSON constant {name}")


def strict_loads(text):
    return json.loads(text, object_pairs_hook=_no_duplicate_members,
                      parse_constant=_reject_json_constant)


def decode_json(text):
    """strict_loads or None (duplicates included): validators
    reject None, so a duplicated envelope fails its check."""
    try:
        return strict_loads(text)
    except (ValueError, TypeError):
        return None


def tool_text_json(resp):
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
    # OWS is SP/HTAB only (NBSP is malformed, never trimmed);
    # tokens validated as sent, before ASCII case folding.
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
    """Exact MCP ping success: result is exactly {} (never
    null/false/[]/0 or extra members)."""
    return (jsonrpc_result_ok(resp, rid)
            and isinstance(resp.get("result"), dict)
            and resp["result"] == {})


def tool_result_ok(resp, rid=1, *, is_error=False):
    """MCP tool result with the COMPLETE content shape
    this server emits: exact success envelope, result with
    exactly {content, isError}, isError exactly `is_error`,
    content exactly one item with exactly {type: "text", text: str}.
    An appended null item, an image-typed block carrying the
    text, or extra result/item members all fail -- validating
    only item zero accepted malformed store-recovery evidence
    a real MCP client would reject."""
    if not jsonrpc_result_ok(resp, rid):
        return False
    result = resp.get("result")
    if not isinstance(result, dict) \
            or set(result) != {"content", "isError"} \
            or result.get("isError") is not is_error:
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


def tombstone_append_ok(before, after, sid, *, interval=None):
    """DELETE proof: the pre-DELETE sidecar bytes are preserved
    verbatim and exactly one timestamped tombstone is appended.
    Removing only the creation record (target then 404s as unknown,
    sibling unaffected) fails this."""
    if not before.endswith(b"\n") or not after.startswith(before):
        return False
    match = re.fullmatch(rb"-" + re.escape(sid.encode())
                         + rb" (0|[1-9][0-9]{0,19})\n", after[len(before):])
    if match is None:
        return False
    timestamp = int(match[1])
    return timestamp < 2**64 and (interval is None or interval[0] <= timestamp <= interval[1])


def ping_usable(srv, sid, version="2025-06-18", rid=9, token="default"):
    """Returned id actually works: ping under it with the
    negotiated version, exact {} result, JSON media. Unissued/
    recycled ids (404) and version mismatches (400) fail."""
    if not valid_sid(sid):
        return False
    try:
        status, headers, data = srv.call_h(
            "POST", "/mcp",
            {"jsonrpc": "2.0", "id": rid, "method": "ping"}, token=token,
            headers={"Mcp-Session-Id": sid,
                     "MCP-Protocol-Version": version})
    except OSError:
        return False
    return (status == 200 and json_media_ok(headers)
            and ping_result_ok(decode_json(data), rid))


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


def initialize_reply_ok(status, headers, data, rid, negotiated,
                        before=None):
    """Exact successful-initialize assertion: mutually exclusive
    success envelope, correlation id (exact JSON type),
    negotiated version in body AND singleton protocol header,
    required capabilities (with tools) and serverInfo on every
    success path, singleton well-formed session id, singleton
    complete application/json media type, fresh vs `before`."""
    resp = decode_json(data)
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


def rejected_initialize_ok(status, headers, data, rid,
                           expected_status, code):
    """Central rejected-initialize assertion: exact HTTP status,
    singleton complete JSON media type, exact error envelope
    (jsonrpc, exact id type, error code, NO result member), no
    issuance. Transport refusals stay separate."""
    resp = decode_json(data)
    return (status == expected_status
            and json_media_ok(headers)
            and no_issuance_ok(headers)
            and jsonrpc_error_ok(resp, rid, code))

def no_issuance_ok(headers):
    return (headers.count("mcp-session-id") == 0
            and headers.count("mcp-protocol-version") == 0)


def _popen_sigint_safe(args, env, on_spawn, **kwargs):
    """Popen with SIGINT blocked until on_spawn(proc) stores the
    handle: an interrupt after launch but before Popen returns
    is delivered only after assignment, so cleanup kills the
    known child instead of orphaning it. The child unblocks
    SIGINT in a tiny exec wrapper before exec."""
    old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    try:
        proc = subprocess.Popen(
            [sys.executable, "-c",
             "import os,signal,sys;"
             "signal.pthread_sigmask(signal.SIG_UNBLOCK,{signal.SIGINT});"
             "os.execvp(sys.argv[1],sys.argv[1:])", *args],
            env=env, **kwargs)
        on_spawn(proc)
    except BaseException:
        signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
        raise
    signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
    return proc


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
    """Disposable instance; use as a context manager where possible.

    Every live Server is registered in _LIVE_SERVERS BEFORE it
    starts and killed by the atexit cleanup before temp files are
    removed, so an exception -- KeyboardInterrupt included --
    mid-startup or mid-section cannot orphan the child. Each instance
    gets a unique random token only its child knows: if the
    verified child dies and a replacement acquires the port, our
    authenticated writes get 401 there instead of landing."""

    def __init__(self, data_path, extra_env=None, *, legacy=False):
        self.data_path = data_path
        # Explicit fixture mode: arbitrary corrupt bytes at a DB path
        # must not be routed to the legacy importer instead.
        self.db_path = data_path + ".db" if legacy else data_path
        self.import_path = data_path if legacy else None
        self.extra_env = extra_env or {}
        self.token = self.extra_env.get(
            "MAILBOX_BLOOD_TOKEN", "dummy-" + secrets.token_hex(16))
        self.proc = None
        self.port = None
        _LIVE_SERVERS.add(self)
        try:
            self._start()
        except BaseException:
            self.stop()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.stop()
        return False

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
            env = without_auth_env()
            env.pop("MAILBOX_BLOOD_REQUIRE_SESSION", None)
            env.pop("MAILBOX_BLOOD_ALLOWED_ORIGINS", None)
            env.pop("MAILBOX_BLOOD_IMPORT_JSONL", None)
            env.pop("MAILBOX_BLOOD_SESSION_TTL_SECS", None)
            if self.import_path:
                env["MAILBOX_BLOOD_IMPORT_JSONL"] = self.import_path
            env.update(MAILBOX_BLOOD_TOKEN=self.token,
                       MAILBOX_BLOOD_DATA=self.db_path,
                       MAILBOX_BLOOD_PORT=str(self.port),
                       MAILBOX_BLOOD_HEARTBEAT_MS="1000",
                       MAILBOX_BLOOD_REQUIRE_SESSION="0",
                       MAILBOX_BLOOD_ALLOWED_ORIGINS="")
            for key, value in self.extra_env.items():
                if value is None:
                    env.pop(key, None)
                else:
                    env[key] = value
            _popen_sigint_safe(
                [BIN], env,
                lambda proc: setattr(self, "proc", proc),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                self._wait_owned()
                return
            except BaseException as err:
                if self.proc.poll() is None:
                    self.proc.kill()
                self.proc.wait()
                if not isinstance(err, Exception):
                    raise  # KeyboardInterrupt/SystemExit: no retry
                last_err = err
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
            health = decode_json(body) or {}
            if status != 200 or health != {"status": "ok",
                                           "service": "mailbox-blood"}:
                raise RuntimeError(
                    f"unexpected /healthz {status} {body[:80]}")
            listeners = _listener_inodes(self.port)
            if len(listeners) != 1 or not (
                    listeners & _child_socket_inodes(self.proc.pid)):
                raise RuntimeError(
                    "listener ownership lost after healthz")
            return

    def restart(self):
        self.proc.kill()
        self.proc.wait()
        self._start()

    def raw(self, method, header_lines, body=None, path="/mcp"):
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
        return int(head.split(b" ")[1]), resp_body.decode(errors="replace")

    def call(self, method, path, body=None, token="default", headers=None):
        status, _, data = self.call_h(method, path, body, token, headers)
        return status, data

    def call_h(self, method, path, body=None, token="default", headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = {"Content-Type": "application/json",
             "Accept": "application/json, text/event-stream"}
        if token == "default":
            token = self.token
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
        resp_headers = Headers(r.getheaders())
        c.close()
        return r.status, resp_headers, data

    def tool(self, name, args):
        # The call's OWN HTTP status is part of the proof: an
        # HTTP 500 carrying a successful-looking payload must
        # never read as a successful tool result (recovery
        # confirming reads included).
        status, headers, data = self.call_h("POST", "/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": args}})
        assert status == 200 and json_media_ok(headers), (
            status, data[:160])
        resp = decode_json(data)
        assert isinstance(resp, dict), data[:160]
        if "error" in resp:
            assert jsonrpc_error_ok(
                resp, 1, resp["error"].get("code")), resp
            return resp, None
        # A tool failure (isError true/absent) must never read as
        # a successful payload here.
        # Complete content shape, not item zero alone: an appended
        # null item or image-typed block must not confirm recovery.
        assert tool_result_ok(resp, 1), resp
        payload = tool_text_json(resp)
        assert isinstance(payload, dict), resp
        return resp, payload

    def post(self, recipient="bob", subject="s"):
        return self.tool("post_message", {"sender": "alice",
                                          "recipient": recipient,
                                          "subject": subject, "body": "b"})

    def sse_status_and_events(self, path, posts, wait=0.8):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        sock.sendall((f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\n"
                      f"Authorization: Bearer {self.token}\r\n"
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
        """Final stop (idempotent): kill/wait, then remove
        fixture-owned data files. Restart uses _start() directly,
        so files survive restarts and are removed only here / by
        cleanup_temps() -- which kills live servers first."""
        _LIVE_SERVERS.discard(self)
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.kill()
            self.proc.wait()
        for candidate in (self.data_path, self.data_path + ".sessions",
                          self.db_path, self.db_path + ".sessions",
                          self.db_path + "-wal", self.db_path + "-shm"):
            if os.path.isdir(candidate):
                shutil.rmtree(candidate, ignore_errors=True)
            try:
                os.unlink(candidate)
            except OSError:
                pass


def db_bytes(path, *, missing_ok=False):
    try:
        with open(path, "rb") as f:
            return f.read()
    except FileNotFoundError:
        if missing_ok:
            return None  # Distinct from a newly created empty file.
        raise


def with_data(content):
    if not content:
        # A fresh database starts at an absent path in a private dir.
        return _register_file(os.path.join(temp_dir(), "mailbox.db"))
    fd, path = tempfile.mkstemp(suffix=".jsonl")
    with os.fdopen(fd, "w") as f:
        f.write(content)
    return _register_file(path)


def cleanup_fixture():
    # These tests interrupt before any RPC could create either file.
    path = with_data("")
    for candidate in (path, path + ".sessions"):
        with open(candidate, "wb") as f:
            f.write(b"dummy cleanup fixture")
    return path


MSG1 = json.dumps({"id": 1, "sender": "alice", "recipient": "bob",
                   "subject": "first", "body": "b", "acked": False})

# 1. torn tail
path = with_data(MSG1 + "\n" + '{"id":2,"sender":"alice","recip')
srv = Server(path, legacy=True)
resp, posted = srv.post(subject="after-torn")
check("torn import post rejected -32603 import error",
      resp.get("error", {}).get("code") == -32603 and posted is None
      and "import" in resp.get("error", {}).get("message", ""),
      json.dumps(resp)[:160])
resp, inbox = srv.tool("read_inbox", {"recipient": "bob", "limit": 10})
check("torn import read rejected -32603, no partial import",
      resp.get("error", {}).get("code") == -32603 and inbox is None
      and "import" in resp.get("error", {}).get("message", ""),
      json.dumps(resp)[:160])
# Fixing the import file recovers: the failed import left no
# marker and no rows, so the retry imports cleanly.
with open(path, "w") as _f:
    _f.write(MSG1 + "\n")
_, inbox = srv.tool("read_inbox", {"recipient": "bob", "limit": 10})
check("fixed import file recovers with preserved msg",
      [m["subject"] for m in inbox["messages"]] == ["first"],
      json.dumps(inbox))
srv.stop()

# 1b. controlled over-limit inbox: known total 51, limit 50 ->
# exactly 50 latest records and count exactly 51 (reported total
# independently verified, not just page-length consistency)
_seed51 = "".join(json.dumps(
    {"id": i, "sender": "alice", "recipient": "bob",
     "subject": f"s{i}", "body": "b", "acked": False}) + "\n"
    for i in range(1, 52))
srv = Server(with_data(_seed51), legacy=True)
_, inbox = srv.tool("read_inbox", {"recipient": "bob", "limit": 50})
check("over-limit inbox exact total count=51 page=50 ids 2..51",
      inbox_payload_ok(inbox, 50) and inbox["count"] == 51
      and len(inbox["messages"]) == 50
      and inbox["messages"][0]["id"] == 2
      and inbox["messages"][-1]["id"] == 51,
      json.dumps(inbox)[:160])
srv.stop()

# 2. valid record, missing final newline -> repaired
path = with_data(MSG1)  # no trailing newline
srv = Server(path, legacy=True)
resp, posted = srv.post(subject="second")
check("no-newline valid import post ok id=2",
      posted is not None and posted["id"] == 2, json.dumps(resp)[:160])
_, inbox = srv.tool("read_inbox", {"recipient": "bob", "limit": 10})
check("both readable after no-newline import",
      [m["subject"] for m in inbox["messages"]] == ["first", "second"],
      json.dumps(inbox))
srv.stop()

# 3. ack spacing variant, no message: id must not be reused/inherit ack
path = with_data('{"ack" : 1}\n')
srv = Server(path, legacy=True)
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
# Write: the database parent is a regular file, so creating the
# database fails ("storage write failed"). A merely nonexistent
# parent is created by bsqlite and is not a failure anymore.
srv = Server("/proc/mailbox-blood-nope/data.db")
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
srv = Server(path, legacy=True)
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
srv = Server(path, legacy=True)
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

# 10. empty token -> refuse to start, serve nothing. The port is
# deliberately occupied by an unrelated listener: the harness must
# NOT send it a request to "prove" nothing is served (that write
# would land on the occupier); the nonzero exit before bind is
# the proof, and the occupier must see zero connections.
occupier = socket.socket()
occupier.bind(("127.0.0.1", 0))
occupier.listen(1)
empty_port = occupier.getsockname()[1]
env = dict(without_auth_env(), MAILBOX_BLOOD_TOKEN="",
           MAILBOX_BLOOD_DATA=with_data(""),
           MAILBOX_BLOOD_PORT=str(empty_port),
           MAILBOX_BLOOD_HEARTBEAT_MS="1000")
_empty_proc = []
_popen_sigint_safe([BIN], env, _empty_proc.append,
                   stdout=subprocess.PIPE,
                   stderr=subprocess.STDOUT, text=True)
proc = _empty_proc[0]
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
occupier.settimeout(0.3)
try:
    conn, _ = occupier.accept()
    conn.close()
    occupier_contacted = True
except (socket.timeout, TimeoutError):
    occupier_contacted = False
occupier.close()
check("empty token: occupier received zero connections",
      not occupier_contacted)


# 11. MCP compat: negotiation + session lifecycle (see compat_probe.py)
path = with_data("")
srv = Server(path)
issued11 = set()
def init(version, headers=None):
    return srv.call_h("POST", "/mcp", {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": version, "capabilities": {},
                   "clientInfo": {"name": "regression", "version": "0"}}},
        headers=headers)
status, h, data = init("2025-06-18")
sid = h.get("mcp-session-id", "")
check("compat initialize echoes 2025-06-18 + session id "
      "+ exact reply (id, negotiated body/header) + usable",
      initialize_reply_ok(status, h, data, 1, "2025-06-18", issued11)
      and ping_usable(srv, sid),
      f"{status} {sid} {data[:120]}")
issued11.add(sid)
status, h, data = init("2099-01-01")
negotiated_sid = h.get("mcp-session-id", "")
check("compat unsupported version negotiates to 2025-06-18 + fresh id "
      "+ exact reply + returned id usable",
      initialize_reply_ok(status, h, data, 1, "2025-06-18", issued11)
      and ping_usable(srv, negotiated_sid),
      data[:120])
issued11.add(negotiated_sid)
sh = {"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-06-18"}
status, data = srv.call(
    "POST", "/mcp",
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    headers=sh)
check("compat notifications/initialized 202, exactly empty body",
      status == 202 and data == "", f"{status} {data[:40]!r}")
status, _ = srv.call("POST", "/mcp",
                     {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                     headers={"Mcp-Session-Id": "mb-" + "0" * 32,
                              "MCP-Protocol-Version": "2025-06-18"})
check("compat unknown session 404", status == 404, str(status))
status, h, _ = srv.call_h("GET", "/mcp", headers={
    **sh, "Accept": "text/event-stream"})
check("compat GET /mcp 405 Allow POST, DELETE, OPTIONS exact",
      status == 405
      and header_tokens_exact(h, "allow") == {"POST", "DELETE", "OPTIONS"},
      f"{status} {h.all('allow')}")
status, _ = srv.call("DELETE", "/mcp", headers=sh)
check("compat DELETE session 204", status == 204, str(status))
status, _ = srv.call("POST", "/mcp",
                     {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                     headers=sh)
check("compat terminated session reuse 404", status == 404, str(status))
status, h, _ = init("2025-06-18", headers={"Mcp-Session-Id": sid})
check("compat initialize with terminated id 404, none issued",
      status == 404 and no_issuance_ok(h), str(status))
status, h, _ = init("2025-06-18",
                    headers={"Mcp-Session-Id": "mb-" + "9" * 32})
check("compat initialize with unknown id 404, none issued",
      status == 404 and no_issuance_ok(h), str(status))
status, h, data = init("2025-06-18")
reinit_sid = h.get("mcp-session-id", "")
check("compat re-initialize without id fresh vs all prior ids "
      "+ exact reply + returned id usable",
      initialize_reply_ok(status, h, data, 1, "2025-06-18", issued11)
      and ping_usable(srv, reinit_sid),
      f"{status} {reinit_sid}")
srv.stop()

# 12. Astra/Sol PR#2 header/Accept/DELETE/persistence regressions.
# Blank allowlist entries (", ,") must not match an empty Origin,
# while the real entry still works.
path = with_data("")
srv = Server(path, extra_env={
    "MAILBOX_BLOOD_ALLOWED_ORIGINS": ", ,https://allowed.example.com, "})
issued12 = set()
def init12():
    status, h, data = srv.call_h("POST", "/mcp", {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "regression", "version": "0"}}})
    new_sid = h.get("mcp-session-id", "")
    check("pr2 initialize fresh well-formed session id + exact "
          "reply + returned id usable",
          initialize_reply_ok(status, h, data, 1, "2025-06-18",
                              issued12)
          and ping_usable(srv, new_sid),
          f"{status} {new_sid}")
    issued12.add(new_sid)
    return new_sid
sid = init12()
sh = {"Mcp-Session-Id": sid, "MCP-Protocol-Version": "2025-06-18"}
ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
ping_raw = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
def raw_ping(extra):
    return srv.raw("POST", [
        f"Authorization: Bearer {srv.token}".encode(),
        b"Content-Type: application/json",
        f"Mcp-Session-Id: {sid}".encode(),
        b"MCP-Protocol-Version: 2025-06-18",
    ] + extra, ping_raw)[0]

def raw_ping_ok(extra):
    """Raw ping success exact body (duplicate member -> None ->
    fail), never status alone."""
    status, data = srv.raw("POST", [
        f"Authorization: Bearer {srv.token}".encode(),
        b"Content-Type: application/json",
        f"Mcp-Session-Id: {sid}".encode(),
        b"MCP-Protocol-Version: 2025-06-18",
    ] + extra, ping_raw)
    return status == 200 and ping_result_ok(decode_json(data), 1)
check("pr2 empty Origin 403 despite blank allowlist entries",
      raw_ping([b"Accept: application/json", b"Origin:"]) == 403)
status, h, data = srv.call_h("POST", "/mcp", ping, headers={
    **sh, "Origin": "https://allowed.example.com"})
check("pr2 allowlisted Origin still allowed exact ping",
      status == 200 and json_media_ok(h)
      and ping_result_ok(decode_json(data), 1), str(status))
status, _ = srv.call("POST", "/mcp", ping, headers={
    **sh, "Origin": "https://evil.example.com"})
check("pr2 foreign Origin 403 with allowlist set", status == 403, str(status))
for accept in ("application/json;q=0, */*;q=1",
               "*/*;q=1, application/json;q=0"):
    status, _ = srv.call("POST", "/mcp", ping,
                         headers={**sh, "Accept": accept})
    check(f"pr2 Accept exact q=0 beats wildcard ({accept}) 406",
          status == 406, str(status))
check("pr2 repeated Accept fields combine 200 exact ping",
      raw_ping_ok([b"Accept: text/event-stream",
                   b"Accept: application/json"]))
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
        ("application/json;q=1;profile=example", 406,
         "param after q is a media parameter (no extensions)"),
        ("application/json;q=0;profile=example, */*;q=1", 200,
         "param-after-q refusal does not match plain JSON"),
        ("application/json;q=1;foo", 406,
         "bare parameter after q malformed"),
        ("application/json;", 200, "empty parameter slot"),
        ("application/json; q = 0.5", 406,
         "whitespace around = malformed"),
):
    status, h, data = srv.call_h("POST", "/mcp", ping,
                                 headers={**sh, "Accept": accept})
    ok = (status == want and (want != 200 or (
        json_media_ok(h)
        and ping_result_ok(decode_json(data), 1))))
    check(f"pr2-r2 Accept {label} {want}", ok,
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
          f"Authorization: Bearer {srv.token}".encode(),
          b"Content-Type: application/json",
          b"Accept: application/json",
          f"Mcp-Session-Id: {sid}".encode(),
          b"MCP-Protocol-Version: 2025-06-18",
          b"MCP-Protocol-Version: 2025-06-18",
      ], ping_raw)[0] == 400)
check("pr2 non-UTF-8 MCP-Protocol-Version 400",
      srv.raw("POST", [
          f"Authorization: Bearer {srv.token}".encode(),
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
# A live sibling crosses both restarts so the second restart can
# distinguish tombstone persistence from complete history loss.
psid = init12()
sibling12 = init12()
srv.restart()
status, h, data = srv.call_h(
    "POST", "/mcp",
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    headers={"Mcp-Session-Id": psid,
             "MCP-Protocol-Version": "2025-06-18"})
check("pr2 session survives restart: exact tools body",
      status == 200 and json_media_ok(h)
      and tools_list_ok(decode_json(data), 2), str(status))
with open(path + ".sessions", "rb") as f:
    history12_pre_delete = f.read()
status, _ = srv.call("DELETE", "/mcp", headers={
    "Mcp-Session-Id": psid, "MCP-Protocol-Version": "2025-06-18",
    "Accept": "application/json"})
with open(path + ".sessions", "rb") as f:
    history12_before = f.read()
# Tombstone proof: pre-DELETE bytes preserved + exactly
# "-<psid> <timestamp>" appended; creation-removal-only DELETE fails here
# even though the target would still 404 as unknown.
check("pr2 DELETE after restart 204 + tombstone appended to "
      "preserved pre-DELETE bytes",
      status == 204
      and tombstone_append_ok(history12_pre_delete,
                              history12_before, psid),
      f"{status} {len(history12_pre_delete)}->"
      f"{len(history12_before)}")
srv.restart()
with open(path + ".sessions", "rb") as f:
    history12_after = f.read()
check("pr2 live sibling + full history survive second restart "
      "(tombstone != history loss)",
      history12_after == history12_before
      and ping_usable(srv, sibling12),
      f"history {len(history12_before)}->{len(history12_after)}")
status, _ = srv.call("POST", "/mcp",
                     {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                     headers={"Mcp-Session-Id": psid,
                              "MCP-Protocol-Version": "2025-06-18"})
check("pr2 terminated session stays 404 after restart",
      status == 404, str(status))
srv.stop()

# 13. R3: session-store I/O failure 500/-32603 (never 404) +
# recovery; header-assertion harness; exception-path cleanup.
path = with_data("")
with Server(path) as srv:
    status, h, data = srv.call_h("POST", "/mcp", {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                   "clientInfo": {"name": "regression", "version": "0"}}})
    ssid = h.get("mcp-session-id", "")
    check("pr2-r3 fixture initialize exact reply + usable",
          initialize_reply_ok(status, h, data, 1, "2025-06-18",
                              set())
          and ping_usable(srv, ssid), ssid)
    sh = {"Mcp-Session-Id": ssid, "MCP-Protocol-Version": "2025-06-18"}
    sessions = path + ".sessions"
    with open(sessions, "rb") as f:
        saved = f.read()
    os.unlink(sessions)
    os.mkdir(sessions)
    try:
        status, h, data = srv.call_h(
            "POST", "/mcp",
            {"jsonrpc": "2.0", "id": "ping-23", "method": "ping"},
            headers=sh)
        check("pr2-r3 ping broken session store 500/-32603, "
              "id preserved (not 404/null)",
              status == 500 and json_media_ok(h)
              and jsonrpc_error_ok(decode_json(data), "ping-23",
                                   -32603),
              f"{status} {data[:120]}")
        status, _ = srv.call("DELETE", "/mcp", headers=sh)
        check("pr2-r3 DELETE broken session store 500 (not 404)",
              status == 500, str(status))
        status, h, data = srv.call_h("POST", "/mcp", {
            "jsonrpc": "2.0", "id": 42, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18",
                       "capabilities": {},
                       "clientInfo": {"name": "regression",
                                      "version": "0"}}})
        check("pr2-r3 initialize broken store 500/-32603, "
              "id preserved, none issued",
              rejected_initialize_ok(status, h, data, 42,
                                     500, -32603),
              f"{status} {data[:120]}")
    finally:
        os.rmdir(sessions)
        with open(sessions, "wb") as f:
            f.write(saved)
    check("pr2-r3 same session works after store recovery "
          "(exact ping + media)",
          ping_usable(srv, ssid), ssid)
    # Corrupt record line is also a store failure, not unknown.
    with open(sessions, "ab") as f:
        f.write(b"garbage-record\n")
    status, _ = srv.call("POST", "/mcp", ping, headers=sh)
    check("pr2-r3 corrupt session record 500 (not 404)",
          status == 500, str(status))
    with open(sessions, "wb") as f:
        f.write(saved)
    check("pr2-r3 session works after corrupt record removed "
          "(exact ping + media)",
          ping_usable(srv, ssid), ssid)

dup_allow = Headers([("Allow", "PUT"),
                     ("Allow", "POST, DELETE, OPTIONS")])
check("harness duplicate Allow field fails token assertion",
      header_tokens_exact(dup_allow, "allow")
      != {"POST", "DELETE", "OPTIONS"})
check("harness lowercased Allow methods fail exact assertion",
      header_tokens_exact(Headers([("Allow", "post, delete, options")]),
                          "allow") != {"POST", "DELETE", "OPTIONS"})
check("harness incomplete session id 'mb-' invalid",
      not valid_sid("mb-") and valid_sid("mb-" + "a" * 32))
check("harness malformed singleton media type fails, quoted "
      "comma passes media assertion",
      json_media_ok(Headers([("Content-Type",
                              'application/json; note="a,b;c"')]))
      and not json_media_ok(Headers([("Content-Type",
          "application/json; charset=utf-8, text/plain")]))
      and not json_media_ok(Headers([("Content-Type",
          "application/json; charset")]))
      and not json_media_ok(Headers([("Content-Type",
          'application/json; charset="utf-8')]))
      and not json_media_ok(Headers([("Content-Type",
          "text/plain")])))
_err_h = {"jsonrpc": "2.0", "id": 42,
          "error": {"code": -32603, "message": "store"}}
_json_h = Headers([("Content-Type", "application/json")])
_init_h = Headers([("Content-Type", "application/json"),
                   ("Mcp-Session-Id", "mb-" + "a" * 32),
                   ("MCP-Protocol-Version", "2025-06-18")])
check("harness exact initialize envelopes reject result+error, "
      "success-as-error, float id, missing capabilities/serverInfo",
      rejected_initialize_ok(500, _json_h, json.dumps(_err_h), 42,
                             500, -32603)
      and not rejected_initialize_ok(
          500, _json_h, json.dumps(dict(_err_h, result={})), 42,
          500, -32603)
      and not rejected_initialize_ok(
          500, _json_h,
          json.dumps({"jsonrpc": "2.0", "id": 42, "result": {}}),
          42, 500, -32603)
      and not rejected_initialize_ok(
          500, _json_h, json.dumps(dict(_err_h, id=42.0)), 42,
          500, -32603)
      and not initialize_reply_ok(
          200, _init_h,
          json.dumps({"jsonrpc": "2.0", "id": 1, "result": {
              "protocolVersion": "2025-06-18"}}),
          1, "2025-06-18", set())
      and initialize_reply_ok(
          200, _init_h,
          json.dumps({"jsonrpc": "2.0", "id": 1, "result": {
              "protocolVersion": "2025-06-18",
              "capabilities": {"tools": {"listChanged": False}},
              "serverInfo": {"name": "mailbox-blood",
                             "version": "0"}}}),
          1, "2025-06-18", set())
      and not initialize_reply_ok(
          200, _init_h,
          json.dumps({"jsonrpc": "2.0", "id": 1, "result": {
              "protocolVersion": "2025-06-18",
              "capabilities": {"tools": {"listChanged": "false"}},
              "serverInfo": {"name": "mailbox-blood",
                             "version": "0"}}}),
          1, "2025-06-18", set()))

check("harness NBSP is not HTTP OWS in media type (SP/HTAB "
      "are, Kelvin sign invents no token)",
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
check("harness ping result exact empty object only",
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
          {"jsonrpc": "2.0", "id": 1, "result": {"x": 1}}, 1))
check("harness duplicate JSON members rejected at decode "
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
_tools_ok = {"jsonrpc": "2.0", "id": 1,
             "result": {"tools": EXPECTED_TOOLS}}
check("harness tools/list exact body rejects duplicate id, "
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
_tool_ok = {"jsonrpc": "2.0", "id": 1, "result": {
    "isError": False,
    "content": [{"type": "text", "text": "{}"}]}}
check("harness inbox payload exact count rejects wrong/typed count",
      inbox_payload_ok({"messages": [], "count": 0})
      and not inbox_payload_ok({"messages": [], "count": 1})
      and not inbox_payload_ok({"messages": [], "count": False})
      and inbox_payload_ok({"messages": [{}] * 50, "count": 51}, 50)
      and not inbox_payload_ok({"messages": [{}] * 49, "count": 51}, 50))
check("harness tool content exact shape rejects null item, "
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
check("harness tombstone append rejects creation-removal, "
      "missing/extra bytes",
      tombstone_append_ok(_pre, _pre + f"-{_sid_h} 123\n".encode(), _sid_h)
      and not tombstone_append_ok(_pre, b"", _sid_h)
      and not tombstone_append_ok(_pre, _pre, _sid_h)
      and not tombstone_append_ok(_pre, _pre + f"-{_sid_h}\n".encode(), _sid_h)
      and not tombstone_append_ok(_pre, _pre + f"-{_sid_h} 01\n".encode(), _sid_h)
      and tombstone_append_ok(_pre, _pre + f"-{_sid_h} 123\n".encode(), _sid_h,
                              interval=(123, 124))
      and not tombstone_append_ok(_pre, _pre + f"-{_sid_h} 122\n".encode(), _sid_h,
                                  interval=(123, 124))
      and not tombstone_append_ok(_pre, _pre + f"-{_sid_h} 125\n".encode(), _sid_h,
                                  interval=(123, 124))
      and not tombstone_append_ok(
          _pre, _pre + f"-{_sid_h} 123\n".encode() + b"x", _sid_h)
      and not tombstone_append_ok(
          _pre, _pre + b"-mb-" + b"b" * 32 + b" 123\n", _sid_h))

# Exception inside a Server lifetime: child killed, files removed.
orphan_path = cleanup_fixture()
orphan_proc = None
try:
    with Server(orphan_path) as orphan_srv:
        orphan_proc = orphan_srv.proc
        raise RuntimeError("simulated malformed response")
except RuntimeError:
    pass
check("exception path kills spawned server (no orphan)",
      orphan_proc is not None and orphan_proc.poll() is not None)
check("exception path removes fixture files",
      not os.path.exists(orphan_path)
      and not os.path.exists(orphan_path + ".sessions"))
# Atexit registry path: a server nobody stopped is killed by
# stop_live_servers() (what cleanup_temps/atexit runs first).
registry_path = with_data("")
registry_srv = Server(registry_path)
registry_proc = registry_srv.proc
stop_live_servers()
check("atexit registry kills unstopped server",
      registry_proc.poll() is not None
      and registry_srv not in _LIVE_SERVERS)
registry_srv.stop()  # idempotent second stop must not raise
check("server stop is idempotent", True)

# 14. R4: corrupt/truncated persisted ids fail closed 500/-32603
# preserving the request id; live-id initialize mismatch 400.
path = with_data("")
with Server(path) as srv:
    sessions = path + ".sessions"

    def init14(rid=1, headers=None):
        return srv.call_h("POST", "/mcp", {
            "jsonrpc": "2.0", "id": rid, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18",
                       "capabilities": {},
                       "clientInfo": {"name": "regression",
                                      "version": "0"}}},
            headers=headers)

    def ping14(sid, rid="ping-23"):
        return srv.call("POST", "/mcp",
                        {"jsonrpc": "2.0", "id": rid, "method": "ping"},
                        headers={"Mcp-Session-Id": sid,
                                 "MCP-Protocol-Version": "2025-06-18"})

    status, h, data = init14()
    tsid = h.get("mcp-session-id", "")
    check("pr2-r4 fixture initialize (tombstone) exact reply "
          "+ returned id usable",
          initialize_reply_ok(status, h, data, 1, "2025-06-18",
                              set())
          and ping_usable(srv, tsid), tsid)
    srv.call("DELETE", "/mcp", headers={
        "Mcp-Session-Id": tsid, "MCP-Protocol-Version": "2025-06-18"})
    with open(sessions, "rb") as f:
        terminated = f.read()
    with open(sessions, "wb") as f:
        full = f"-{tsid} ".encode()
        short = terminated.replace(b"\n" + full, f"\n-{tsid[:-5]} ".encode(), 1)
        assert short != terminated
        f.write(short)  # truncate the id, not the timestamps
    status, data = ping14(tsid)
    check("pr2-r4 truncated tombstone ping 500/-32603, id preserved "
          "(not resurrected)",
          status == 500
          and jsonrpc_error_ok(decode_json(data), "ping-23", -32603),
          f"{status} {data[:120]}")
    status, h, data = init14(rid=42, headers={"Mcp-Session-Id": tsid})
    check("pr2-r4 truncated tombstone initialize 500, id preserved, "
          "none issued",
          rejected_initialize_ok(status, h, data, 42, 500, -32603),
          f"{status} {data[:120]}")
    with open(sessions, "wb") as f:
        f.write(terminated)
    status, _ = ping14(tsid)
    check("pr2-r4 restored tombstone ping 404", status == 404, str(status))

    status, h, data = init14()
    csid = h.get("mcp-session-id", "")
    check("pr2-r4 fixture initialize (creation) exact reply "
          "+ returned id usable",
          initialize_reply_ok(status, h, data, 1, "2025-06-18",
                              {tsid})
          and ping_usable(srv, csid), csid)
    with open(sessions, "rb") as f:
        created = f.read()
    short = created.replace(("+" + csid + " ").encode(),
                            ("+" + csid[:-1] + " ").encode(), 1)
    assert short != created
    with open(sessions, "wb") as f:
        f.write(short)
    status, data = ping14(csid)
    check("pr2-r4 shortened creation ping 500/-32603, id preserved "
          "(not false 404)",
          status == 500
          and jsonrpc_error_ok(decode_json(data), "ping-23", -32603),
          f"{status} {data[:120]}")
    status, h, data = init14(rid=42, headers={"Mcp-Session-Id": csid})
    check("pr2-r4 shortened creation initialize 500, id preserved, "
          "none issued",
          rejected_initialize_ok(status, h, data, 42, 500, -32603),
          f"{status} {data[:120]}")
    with open(sessions, "wb") as f:
        f.write(created)
    check("pr2-r4 restored creation ping 200 exact + media",
          ping_usable(srv, csid), csid)

    # Other malformed persisted-id shapes are corruption too.
    for label, variant in (
            ("uppercase hex", "mb-" + "A" * 32),
            ("non-hex", "mb-" + "g" * 32),
            ("overlong", "mb-" + "a" * 33)):
        corrupt = created.replace(("+" + csid + " ").encode(),
                                  ("+" + variant + " ").encode(), 1)
        assert corrupt != created
        with open(sessions, "wb") as f:
            f.write(corrupt)
        status, data = ping14(csid)
        check(f"pr2-r4 corrupt creation id ({label}) ping 500, "
              "id preserved",
              status == 500
              and jsonrpc_error_ok(decode_json(data), "ping-23",
                                   -32603),
              f"{status} {data[:120]}")
        with open(sessions, "wb") as f:
            f.write(created)

    # Live-id initialize: protocol mismatch 400/no issuance (same
    # as ordinary requests); matching header re-issues fresh.
    status, h, _ = init14(headers={
        "Mcp-Session-Id": csid, "MCP-Protocol-Version": "2025-03-26"})
    check("pr2-r4 initialize live id + protocol mismatch 400, "
          "none issued",
          status == 400 and no_issuance_ok(h), str(status))
    status, h, data = init14(headers={
        "Mcp-Session-Id": csid, "MCP-Protocol-Version": "2025-06-18"})
    new14 = h.get("mcp-session-id", "")
    usable14 = ping_usable(srv, new14)
    check("pr2-r4 initialize live id + matching protocol 200 fresh "
          "vs complete history (terminated included) + exact "
          "reply + returned id usable",
          initialize_reply_ok(status, h, data, 1, "2025-06-18",
                              {tsid, csid}) and usable14,
          f"{status} {new14}")

# KeyboardInterrupt during startup: registered before _start,
# BaseException path kills/waits and removes fixtures.
ki_path = cleanup_fixture()
ki_captured = {}
_real_wait_owned = Server._wait_owned

def _interrupting_wait_owned(self):
    ki_captured["proc"] = self.proc
    ki_captured["registered"] = self in _LIVE_SERVERS
    raise KeyboardInterrupt

Server._wait_owned = _interrupting_wait_owned
try:
    Server(ki_path)
    ki_interrupted = False
except KeyboardInterrupt:
    ki_interrupted = True
finally:
    Server._wait_owned = _real_wait_owned
check("pr2-r4 KeyboardInterrupt at startup kills child, unregisters",
      ki_interrupted and ki_captured.get("registered")
      and ki_captured["proc"].poll() is not None
      and all(srv.proc is not ki_captured["proc"]
              for srv in _LIVE_SERVERS))
check("pr2-r4 KeyboardInterrupt at startup removes fixture files",
      not os.path.exists(ki_path)
      and not os.path.exists(ki_path + ".sessions"))

# 15. R5: batch store failure per-request ids, all-notification
# 202 without execution, inconsistent-history fail-closed.
path = with_data("")
with Server(path) as srv:
    sessions = path + ".sessions"
    status, h, data = srv.call_h("POST", "/mcp", {
        "jsonrpc": "2.0", "id": "init-15", "method": "initialize",
        "params": {"protocolVersion": "2025-03-26",
                   "capabilities": {},
                   "clientInfo": {"name": "regression",
                                  "version": "0"}}})
    sid15 = h.get("mcp-session-id", "")
    assert initialize_reply_ok(status, h, data, "init-15",
                               "2025-03-26", set())
    assert ping_usable(srv, sid15, "2025-03-26")
    sh15 = {"Mcp-Session-Id": sid15,
            "MCP-Protocol-Version": "2025-03-26"}
    with open(sessions, "rb") as f:
        consistent = f.read()
    os.unlink(sessions)
    os.mkdir(sessions)
    try:
        status, h, data = srv.call_h("POST", "/mcp", [
            {"jsonrpc": "2.0", "id": "req-a", "method": "ping"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 27, "method": "tools/list"},
        ], headers=sh15)
        batch = decode_json(data) if data else None
        check("pr2-r5 batch broken store 500 array, per-request "
              "ids preserved, notification no entry",
              status == 500 and json_media_ok(h)
              and isinstance(batch, list) and len(batch) == 2
              and jsonrpc_error_ok(batch[0], "req-a", -32603)
              and jsonrpc_error_ok(batch[1], 27, -32603)
              and no_issuance_ok(h),
              f"{status} {data[:160]}")
        messages_before15 = db_bytes(path, missing_ok=True)
        status, h, data = srv.call_h("POST", "/mcp", [
            {"jsonrpc": "2.0", "method": "tools/call",
             "params": {"name": "post_message",
                        "arguments": {"sender": "probe",
                                      "recipient": "store-ghost",
                                      "subject": "ghost",
                                      "body": "b"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
        ], headers=sh15)
        check("pr2-r5 all-notification batch broken store 202, "
              "empty body, no issuance",
              status == 202 and data == "" and no_issuance_ok(h),
              f"{status} {data[:80]!r}")
    finally:
        os.rmdir(sessions)
        with open(sessions, "wb") as f:
            f.write(consistent)
    status, h_batch, data = srv.call_h("POST", "/mcp", [
        {"jsonrpc": "2.0", "id": "req-a", "method": "ping"},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 27, "method": "ping"},
    ], headers=sh15)
    batch = decode_json(data) if data else None
    # tool() asserts the confirming read's own HTTP 200 + exact
    # envelope; the message file must also be byte-identical.
    _, ghost = srv.tool("read_inbox",
                        {"recipient": "store-ghost", "limit": 10})
    messages_after15 = db_bytes(path, missing_ok=True)
    check("pr2-r5 batch healthy after recovery; broken-store "
          "notification post never executed",
          status == 200 and json_media_ok(h_batch)
          and isinstance(batch, list) and len(batch) == 2
          and ping_result_ok(batch[0], "req-a")
          and ping_result_ok(batch[1], 27)
          and ghost == {"messages": [], "count": 0}
          and type(ghost.get("count")) is int
          and messages_after15 == messages_before15,
          f"{status} {data[:120]} ghost={ghost}")
    unknown15 = "mb-" + "0" * 32
    assert unknown15.encode() not in consistent
    for label, extra in (
            ("creation after termination",
             f"-{sid15}\n+{sid15} 2025-03-26\n"),
            ("termination without creation", f"-{unknown15}\n"),
            ("duplicate termination", f"-{sid15}\n-{sid15}\n"),
            ("duplicate creation, conflicting version",
             f"+{sid15} 2025-06-18\n")):
        inconsistent = consistent + extra.encode()
        with open(sessions, "wb") as f:
            f.write(inconsistent)
        status, data = srv.call(
            "POST", "/mcp",
            {"jsonrpc": "2.0", "id": "ping-15", "method": "ping"},
            headers=sh15)
        ping_ok = (status == 500
                   and jsonrpc_error_ok(decode_json(data), "ping-15",
                                        -32603))
        status_i, h, data_i = srv.call_h("POST", "/mcp", {
            "jsonrpc": "2.0", "id": 42, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18",
                       "capabilities": {},
                       "clientInfo": {"name": "regression",
                                      "version": "0"}}})
        with open(sessions, "rb") as f:
            after = f.read()
        with open(sessions, "wb") as f:
            f.write(consistent)
        recovered15 = ping_usable(srv, sid15, "2025-03-26", rid=3)
        check(f"pr2-r5 inconsistent history ({label}) 500, "
              "no append, recovery after restore",
              ping_ok
              and rejected_initialize_ok(status_i, h, data_i, 42,
                                         500, -32603)
              and after == inconsistent and recovered15,
              f"ping={status} init={status_i} "
              f"recovery={recovered15}")

# SIGINT after child launch but before Popen returns: blocked
# across spawn until the handle is stored, so no orphan.
sig_path = cleanup_fixture()
sig_captured = {}
_real_popen = subprocess.Popen

def _interrupting_popen(*args, **kwargs):
    proc = _real_popen(*args, **kwargs)
    sig_captured["proc"] = proc
    os.kill(os.getpid(), signal.SIGINT)
    return proc

subprocess.Popen = _interrupting_popen
# A background shell launch inherits SIGINT as SIG_IGN and Python
# preserves it, so install the default interrupt handler (and
# unblock) for the injection, restoring both afterwards.
_prev_handler = signal.signal(signal.SIGINT,
                              signal.default_int_handler)
_prev_mask = signal.pthread_sigmask(signal.SIG_UNBLOCK,
                                    {signal.SIGINT})
try:
    Server(sig_path)
    sig_interrupted = False
except KeyboardInterrupt:
    sig_interrupted = True
finally:
    subprocess.Popen = _real_popen
    signal.pthread_sigmask(signal.SIG_SETMASK, _prev_mask)
    signal.signal(signal.SIGINT, _prev_handler)
check("pr2-r5 SIGINT before Popen returns kills child, "
      "removes fixtures, unregisters (no orphan)",
      sig_interrupted and "proc" in sig_captured
      and sig_captured["proc"].poll() is not None
      and not os.path.exists(sig_path)
      and not os.path.exists(sig_path + ".sessions")
      and all(srv.proc is not sig_captured["proc"]
              for srv in _LIVE_SERVERS))

# 16. R6: near-linear whole-history validation (scaling), opaque
# Origin "null" rejected before the allowlist, exact rejected-
# initialize status/id-type/media-type.
path = with_data("")
_live16 = "mb-" + "f" * 32
_dead16 = "mb-" + "0" * 31 + "1"
_hist = []
for _i in range(8000):
    _sid = f"mb-{_i:032x}"
    _hist.append(f"+{_sid} 2025-06-18")
    _hist.append(f"-{_sid}")
_hist.append(f"+{_live16} 2025-06-18")
with open(path + ".sessions", "w") as _f:
    _f.write("\n".join(_hist) + "\n")
with Server(path) as srv:
    _sh16 = {"Mcp-Session-Id": _live16,
             "MCP-Protocol-Version": "2025-06-18"}
    _t0 = time.time()
    status, h, data = srv.call_h(
        "POST", "/mcp",
        {"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers=_sh16)
    _ping_s = time.time() - _t0
    check("pr2-r6 ping on 8000-terminated + live history 200, "
          "exact id/media, near-linear (<2s; quadratic was ~8.7s)",
          status == 200 and _ping_s < 2.0
          and ping_result_ok(decode_json(data), 1)
          and json_media_ok(h),
          f"{status} {_ping_s:.3f}s")
    _t0 = time.time()
    status_d, _ = srv.call(
        "POST", "/mcp",
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        headers={"Mcp-Session-Id": _dead16,
                 "MCP-Protocol-Version": "2025-06-18"})
    status_h, _health_h, _health_body = srv.call_h(
        "GET", "/healthz", token=None)
    _health_ok = (decode_json(_health_body)
                  == {"status": "ok", "service": "mailbox-blood"})
    status_i, h_i, data_i = srv.call_h("POST", "/mcp", {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18",
                   "capabilities": {},
                   "clientInfo": {"name": "regression",
                                  "version": "0"}}})
    _rest_s = time.time() - _t0
    # Freshness against the ENTIRE seeded history (all 8,000
    # terminated ids + the live one), and the returned id must
    # be usable -- recycling _dead16 must fail here.
    _seeded16 = {f"mb-{_i:032x}" for _i in range(8000)} | {_live16}
    _new16 = h_i.get("mcp-session-id", "")
    _usable16 = ping_usable(srv, _new16)
    check("pr2-r6 terminated reuse 404 + healthz 200 + fresh "
          "initialize exact vs entire seeded history + usable, "
          "all near-linear (<2s)",
          status_d == 404 and status_h == 200 and _health_ok
          and _rest_s < 2.0
          and initialize_reply_ok(status_i, h_i, data_i, 1,
                                  "2025-06-18", _seeded16)
          and _usable16,
          f"dead={status_d} healthz={status_h} init={status_i} "
          f"{_rest_s:.3f}s")
    # Malformed singleton Content-Type on initialize: 415, no
    # issuance, and the session file is byte-identical (no
    # append). A quoted-comma parameter is valid and issues a
    # fresh usable id vs the whole history plus _new16.
    with open(path + ".sessions", "rb") as _f:
        _sess_before = _f.read()
    status, h, data = srv.call_h("POST", "/mcp", {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18",
                   "capabilities": {},
                   "clientInfo": {"name": "regression",
                                  "version": "0"}}},
        headers={"Content-Type":
                 "application/json; charset=utf-8, text/plain"})
    with open(path + ".sessions", "rb") as _f:
        _sess_after = _f.read()
    check("pr2-r7 initialize malformed singleton Content-Type "
          "415, none issued, sessions unchanged",
          status == 415 and no_issuance_ok(h)
          and _sess_after == _sess_before, str(status))
    status, h, data = srv.call_h("POST", "/mcp", {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18",
                   "capabilities": {},
                   "clientInfo": {"name": "regression",
                                  "version": "0"}}},
        headers={"Content-Type":
                 'application/json; note="a,b;c"; charset=utf-8'})
    _quoted_sid = h.get("mcp-session-id", "")
    _quoted_usable = ping_usable(srv, _quoted_sid)
    check("pr2-r7 initialize quoted-comma Content-Type parameter "
          "200 fresh vs entire history + exact + usable",
          initialize_reply_ok(status, h, data, 1, "2025-06-18",
                              _seeded16 | {_new16})
          and _quoted_usable,
          f"{status} {_quoted_sid}")
    # NBSP (UTF-8 C2 A0) is not HTTP OWS on the server either:
    # Content-Type with NBSP before the parameter is 415 with
    # no session append, and an Accept range carrying NBSP is
    # malformed 406. Raw bytes (str headers are latin-1).
    with open(path + ".sessions", "rb") as _f:
        _sess_before_nbsp = _f.read()
    _init_body = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18",
                   "capabilities": {},
                   "clientInfo": {"name": "regression",
                                  "version": "0"}}}).encode()
    status, _ = srv.raw("POST", [
        f"Authorization: Bearer {srv.token}".encode(),
        b"Content-Type: application/json;\xc2\xa0charset=utf-8",
        b"Accept: application/json",
    ], _init_body)
    with open(path + ".sessions", "rb") as _f:
        _sess_after_nbsp = _f.read()
    check("pr2-r8 initialize Content-Type NBSP is not OWS 415, "
          "sessions unchanged",
          status == 415 and _sess_after_nbsp == _sess_before_nbsp,
          str(status))
    status, _ = srv.raw("POST", [
        f"Authorization: Bearer {srv.token}".encode(),
        b"Content-Type: application/json",
        b"Accept: application/json\xc2\xa0",
        f"Mcp-Session-Id: {_live16}".encode(),
        b"MCP-Protocol-Version: 2025-06-18",
    ], b'{"jsonrpc":"2.0","id":1,"method":"ping"}')
    check("pr2-r8 Accept NBSP is not OWS 406", status == 406,
          str(status))
    # Rejected initialize: exact HTTP 200 (not 500), exact id
    # type, singleton JSON media type, no issuance.
    status, h, data = srv.call_h("POST", "/mcp", {
        "jsonrpc": "2.0", "id": 77, "method": "initialize",
        "params": {"protocolVersion": 20250618, "capabilities": {},
                   "clientInfo": {"name": "regression",
                                  "version": "0"}}})
    check("pr2-r6 non-string protocolVersion -32602 at HTTP 200, "
          "exact id/media, none issued",
          rejected_initialize_ok(status, h, data, 77, 200, -32602),
          f"{status} {data[:120]}")

path = with_data("")
with Server(path, extra_env={
        "MAILBOX_BLOOD_ALLOWED_ORIGINS":
        "null, https://dummy.example"}) as srv:
    _sessions16 = path + ".sessions"
    _before16 = b""
    if os.path.exists(_sessions16):
        with open(_sessions16, "rb") as _f:
            _before16 = _f.read()
    status, h, _ = srv.call_h("OPTIONS", "/mcp", token=None, headers={
        "Origin": "null",
        "Access-Control-Request-Method": "POST"})
    check("pr2-r6 preflight Origin null 403 despite allowlist "
          "entry 'null', no CORS echo",
          status == 403
          and h.count("access-control-allow-origin") == 0,
          str(status))
    status, h, _ = srv.call_h("POST", "/mcp", {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18",
                   "capabilities": {},
                   "clientInfo": {"name": "regression",
                                  "version": "0"}}},
        headers={"Origin": "null"})
    _after16 = b""
    if os.path.exists(_sessions16):
        with open(_sessions16, "rb") as _f:
            _after16 = _f.read()
    check("pr2-r6 authenticated initialize Origin null 403, none "
          "issued, sessions unchanged",
          status == 403 and no_issuance_ok(h)
          and h.count("access-control-allow-origin") == 0
          and _after16 == _before16, str(status))
    status, h, _ = srv.call_h("OPTIONS", "/mcp", token=None, headers={
        "Origin": "https://dummy.example",
        "Access-Control-Request-Method": "POST"})
    check("pr2-r6 real allowlist entry beside 'null' still "
          "preflights 204 + echo",
          status == 204
          and h.get("access-control-allow-origin")
          == "https://dummy.example", str(status))


# 17. bsqlite storage: restart persistence, WAL, concurrency, ack,
# corrupt-database fail-closed, and JSONL import semantics.
import sqlite3
import threading
from contextlib import closing

path = with_data("")
srv = Server(path)
_, fresh = srv.tool("read_inbox", {"recipient": "bob"})
_, fresh_list = srv.tool("list", {})
check("bsqlite absent path reads and lists empty without creating files",
      fresh == fresh_list == {"messages": [], "count": 0}
      and not any(os.path.exists(path + suffix) for suffix in ("", "-wal", "-shm")))
_, p1 = srv.post(subject="persist-1")
_, ack1 = srv.tool("ack_message", {"id": p1["id"]})
srv.restart()
_, inbox = srv.tool("read_inbox", {"recipient": "bob", "limit": 10})
_, p2 = srv.post(subject="persist-2")
check("bsqlite restart persistence: acked survives, ids continue",
      [m["subject"] for m in inbox["messages"]] == ["persist-1"]
      and inbox["messages"][0]["acked"] is True
      and p1["id"] == 1 and p2["id"] == 2,
      json.dumps(inbox)[:160])
_con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
_mode = _con.execute("PRAGMA journal_mode").fetchone()[0]
_tables = {r[0] for r in _con.execute(
    "SELECT name FROM sqlite_schema WHERE type='table'")}
_plan = " ".join(str(r) for r in _con.execute(
    "EXPLAIN QUERY PLAN SELECT id FROM messages "
    "WHERE recipient='bob' ORDER BY id DESC LIMIT 5"))
_con.close()
check("bsqlite WAL mode + messages/acks/meta + recipient index plan",
      _mode == "wal" and {"messages", "acks", "meta"} <= _tables
      and "idx_messages_recipient_id" in _plan,
      f"mode={_mode} tables={_tables} plan={_plan[:160]}")
_ids = []
_errors = []
def _poster(n):
    try:
        for i in range(5):
            _, posted = srv.post(subject=f"conc-{n}-{i}")
            _ids.append(posted["id"])
    except Exception as err:  # noqa: BLE001 - reported via check
        _errors.append(repr(err))
_threads = [threading.Thread(target=_poster, args=(n,))
            for n in range(10)]
for _t in _threads:
    _t.start()
for _t in _threads:
    _t.join()
_, inbox = srv.tool("read_inbox", {"recipient": "bob", "limit": 100})
check("bsqlite concurrent posts: 50 unique ids, count exact",
      not _errors and len(_ids) == 50 and len(set(_ids)) == 50
      and inbox["count"] == 52,
      f"errors={_errors[:2]} ids={len(_ids)}/{len(set(_ids))} "
      f"count={inbox['count']}")
_, ack_again = srv.tool("ack_message", {"id": p1["id"]})
# tool() asserts isError is exactly false, so the unknown-id
# isError payload is read via a raw call instead.
_status, _raw = srv.call("POST", "/mcp", {
    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
    "params": {"name": "ack_message", "arguments": {"id": 999999}}})
_unknown_resp = decode_json(_raw)
ack_unknown = decode_json(
    _unknown_resp["result"]["content"][0]["text"]) \
    if _status == 200 and _unknown_resp["result"]["isError"] is True \
    else None
check("bsqlite ack idempotent already:true, unknown isError",
      ack_again == {"id": p1["id"], "acked": True, "already": True}
      and ack_unknown == {"error": "message not found",
                          "id": 999999, "acked": False},
      f"{ack_again} {ack_unknown}")
srv.stop()

def storage_error(reply, detail):
    resp, payload = reply
    err = resp.get("error", {})
    return (payload is None and err.get("code") == -32603
            and err.get("message") == f"internal error: storage {detail} failed")


path = with_data("")
with Server(path) as srv:
    _, original = srv.post(subject="before-corruption")
    srv.tool("ack_message", {"id": original["id"]})
    saved = db_bytes(path)
    # VACUUM materializes a valid SQLite header with no app schema.
    other = os.path.join(temp_dir(), "foreign.db")
    with sqlite3.connect(other) as con:
        con.execute("VACUUM")
    con.close()
    for label, replacement in (
            ("garbage", b"not a sqlite database" * 16),
            ("zero-truncated", b""), ("schema-less", db_bytes(other))):
        with open(path, "wb") as f:
            f.write(replacement)
        read = srv.tool("read_inbox", {"recipient": "bob"})
        listing = srv.tool("list", {})
        post = srv.post(subject="must-not-appear")
        ack = srv.tool("ack_message", {"id": original["id"]})
        check(f"bsqlite {label} actual DB fails closed and stays unchanged",
              all(storage_error(r, "read") for r in (read, listing, post, ack))
              and db_bytes(path) == replacement,
              repr((read, listing, post, ack))[:300])
    with open(path, "wb") as f:
        f.write(saved)
    _, restored = srv.tool("read_inbox", {"recipient": "bob"})
    _, posted = srv.post(subject="after-restore")
    check("bsqlite restored DB recovers ack and continues the id counter",
          restored["count"] == 1 and restored["messages"] == [
              dict(original, acked=True)] and posted["id"] == original["id"] + 1,
          repr((restored, posted))[:300])

def leave_committed_wal(path, mid):
    # Commit from another process, then exit without a last-close checkpoint.
    subprocess.run([sys.executable, "-c", """
import os, sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute('PRAGMA wal_autocheckpoint=0')
con.execute("UPDATE messages SET subject = 'wal-only' WHERE id = ?", (sys.argv[2],))
con.commit()
os._exit(0)
""", path, str(mid)], check=True)


def check_broken_store(label, srv, mid, paths, expected):
    def files_unchanged():
        return tuple(db_bytes(p, missing_ok=True) for p in paths) == expected

    # Check before the first RPC too: startup must not alter the fixture.
    failed = [] if files_unchanged() else ["files changed before RPCs"]
    for name, args in (
            ("read_inbox", {"recipient": "bob"}), ("list", {}),
            ("post_message", dict(sender="alice", recipient="bob",
                                  subject="must-not-appear", body="b")),
            ("ack_message", {"id": mid})):
        reply = srv.tool(name, args)
        if not storage_error(reply, "read") or not files_unchanged():
            failed.append((name, reply))
    check(label, not failed, repr(failed)[:300])


path = with_data("")
# Keep the optional import configured even across restart: these broken
# stores are not eligible for initialization/import.
import_env = {"MAILBOX_BLOOD_IMPORT_JSONL": with_data(" \n")}
# Keep backups on the same filesystem and clean them up even if an RPC raises.
with tempfile.TemporaryDirectory(dir=os.path.dirname(path)) as backups, Server(
        path, extra_env=import_env) as srv:
    _, original = srv.post(subject="before-wal")
    leave_committed_wal(path, original["id"])
    wal, shm = path + "-wal", path + "-shm"
    paths = (path, wal, shm)
    main_before, wal_before, shm_before = map(db_bytes, paths)
    assert len(wal_before) > 32
    main_saved, wal_saved, shm_saved = (
        os.path.join(backups, os.path.basename(p)) for p in paths)
    os.replace(path, main_saved)
    for label, omit, backup in (("WAL+SHM", None, None),
                                ("WAL only", shm, shm_saved),
                                ("SHM only", wal, wal_saved)):
        if omit:
            os.replace(omit, backup)
        check_broken_store(
            f"bsqlite missing main with {label} fails closed without changing files",
            srv, original["id"], paths,
            (None, None if omit == wal else wal_before,
             None if omit == shm else shm_before))
        if omit:
            os.replace(backup, omit)

    srv.restart()  # Kill/start without deleting the orphaned database files.
    check_broken_store(
        "bsqlite restart with orphaned WAL+SHM fails closed without changing files",
        srv, original["id"], paths, (None, wal_before, shm_before))

    # Move both real sidecars out of the way before creating the empty ones.
    os.replace(wal, wal_saved)
    os.replace(shm, shm_saved)
    for label, sidecar, expected in (("WAL", wal, (None, b"", None)),
                                     ("SHM", shm, (None, None, b""))):
        with open(sidecar, "xb"):
            pass
        check_broken_store(
            f"bsqlite missing main with empty {label} only fails closed without changing files",
            srv, original["id"], paths, expected)
        # Isolate the next case even if a broken server created a file.
        for p in paths:
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass
    os.replace(wal_saved, wal)
    os.replace(shm_saved, shm)

    # With no SHM, bsqlite can mistake a committed WAL for a stale
    # sidecar next to a zero-byte main and unlink it during open.
    os.unlink(shm)
    with open(path, "xb"):
        pass
    check_broken_store(
        "bsqlite zero-byte main fails closed without changing committed WAL",
        srv, original["id"], paths, (b"", wal_before, None))
    os.replace(main_saved, path)
    _, restored = srv.tool("read_inbox", {"recipient": "bob"})
    check("bsqlite restoring only main recovers the committed WAL update",
          restored == {"messages": [dict(original, subject="wal-only")], "count": 1}
          and db_bytes(path) == main_before, repr(restored)[:300])


for table, fixture, stale_counters in (
        ("acks", '{"ack":10}\n', (10,)),
        ("messages", json.dumps(dict(json.loads(MSG1), id=10)) + "\n", (10, 9))):
    with Server(with_data(fixture), legacy=True) as srv:
        srv.tool("list", {})  # Import before tampering with the counter.
        select_counter = "SELECT value FROM meta WHERE key = 'next_id'"
        update_counter = "UPDATE meta SET value = ? WHERE key = 'next_id'"
        with closing(sqlite3.connect(srv.db_path)) as con:
            saved_counter = con.execute(select_counter).fetchone()[0]
        assert saved_counter == "11"
        expected_ids = {t: [(10,)] if t == table else [] for t in ("messages", "acks")}
        for stale in stale_counters:
            with closing(sqlite3.connect(srv.db_path)) as con, con:
                con.execute(update_counter, (str(stale),))
            rejected = srv.post(subject="must-not-appear")
            with closing(sqlite3.connect(srv.db_path)) as con:
                counter = con.execute(select_counter).fetchone()[0]
                ids = {t: con.execute(f"SELECT id FROM {t} ORDER BY id").fetchall()
                       for t in ("messages", "acks")}
            check(f"bsqlite next_id={stale} at/below {table} max fails without mutation",
                  storage_error(rejected, "write") and counter == str(stale)
                  and ids == expected_ids, repr((rejected, counter, ids))[:300])
        with closing(sqlite3.connect(srv.db_path)) as con, con:
            con.execute(update_counter, (saved_counter,))
        _, posted = srv.post(subject="after-counter-restore")
        check(f"bsqlite restored counter above {table} max allocates id 11",
              posted is not None and posted["id"] == 11, repr(posted))


_import_fixture = (
    MSG1 + "\n"
    + '{"ack" : 1}\n'
    + "  \t" + json.dumps({"id": 5, "sender": "alice",
                            "recipient": "bob", "subject": "five",
                            "body": "b", "acked": True}) + " \r\n"
    + '{"ack":9}\n')
srv = Server(with_data(_import_fixture), legacy=True)
_, inbox = srv.tool("read_inbox", {"recipient": "bob", "limit": 10})
_, posted = srv.post(subject="after-import")
check("bsqlite import preserves ids/acked, ack-only pushes counter",
      [(m["id"], m["acked"]) for m in inbox["messages"]]
      == [(1, True), (5, True)]
      and posted["id"] == 10 and posted["acked"] is False,
      f"{json.dumps(inbox)[:160]} posted={posted}")
# Leave committed frames from a second process in the WAL without a
# last-connection checkpoint. A completed-import read must see them
# without checkpointing them itself, even with the source unavailable.
leave_committed_wal(srv.db_path, 10)
os.unlink(srv.import_path)
wal = srv.db_path + "-wal"
main_before, wal_before = db_bytes(srv.db_path), db_bytes(wal)
_, visible = srv.tool("read_inbox", {"recipient": "bob"})
_, listed = srv.tool("list", {})
check("bsqlite completed import reads committed WAL without a checkpoint",
      len(wal_before) > 32 and visible["messages"][-1]["subject"] == "wal-only"
      and listed["messages"][-1]["subject"] == "wal-only"
      and db_bytes(srv.db_path) == main_before
      and os.path.exists(wal) and db_bytes(wal) == wal_before,
      repr((visible, listed))[:300])
srv.extra_env["MAILBOX_BLOOD_IMPORT_JSONL"] = srv.import_path + ".other"
srv.restart()
check("bsqlite completed import rejects a different source path",
      storage_error(srv.tool("list", {}), "import"))
srv.stop()

srv = Server(with_data(MSG1 + "\n" + MSG1 + "\n"), legacy=True)
resp, inbox = srv.tool("read_inbox", {"recipient": "bob", "limit": 10})
check("bsqlite import duplicate message id fails closed",
      resp.get("error", {}).get("code") == -32603 and inbox is None
      and "import" in resp.get("error", {}).get("message", ""),
      json.dumps(resp)[:160])
srv.stop()

batch = "".join(json.dumps(dict(json.loads(MSG1), id=i)) + "\n"
                for i in range(1, 101))
with Server(with_data(batch + MSG1 + "\n"), legacy=True) as srv:
    check("bsqlite duplicate after first insert batch fails import",
          storage_error(srv.tool("list", {}), "import"))
    with sqlite3.connect(f"file:{srv.db_path}?mode=ro", uri=True) as con:
        counts = tuple(con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                       for table in ("messages", "acks"))
        metadata = dict(con.execute("SELECT key, value FROM meta"))
    con.close()
    check("bsqlite late duplicate rolls back rows, counter, and marker",
          counts == (0, 0) and metadata == {"next_id": "1"},
          repr((counts, metadata)))
    with open(srv.import_path, "w") as f:
        f.write(batch)
    _, restored = srv.tool("read_inbox", {"recipient": "bob", "limit": 100})
    _, posted = srv.post(subject="after-retry")
    check("bsqlite corrected late duplicate import retries successfully",
          [m["id"] for m in restored["messages"]] == list(range(1, 101))
          and restored["count"] == 100 and posted["id"] == 101)

for label, mixed in (
        ("string id", '{"id":"2","ack":1}'), ("null id", '{"id":null,"ack":1}'),
        ("zero id", '{"id":0,"ack":1}'), ("negative id", '{"id":-2,"ack":1}'),
        ("message with ack", json.dumps(dict(json.loads(MSG1), id=2, ack=1)))):
    with Server(with_data(f"{MSG1}\n{mixed}\n"), legacy=True) as srv:
        check(f"bsqlite mixed import record rejected ({label})",
              storage_error(srv.tool("list", {}), "import"), mixed)

path = with_data("")
srv = Server(path)
srv.post(subject="already-here")
_import_src = with_data(MSG1 + "\n")
srv.extra_env["MAILBOX_BLOOD_IMPORT_JSONL"] = _import_src
srv.restart()
resp, inbox = srv.tool("read_inbox", {"recipient": "bob", "limit": 10})
check("bsqlite import into non-empty DB fails, no silent merge",
      resp.get("error", {}).get("code") == -32603 and inbox is None
      and "import" in resp.get("error", {}).get("message", ""),
      json.dumps(resp)[:160])
srv.stop()

def principal_startup_probe():
    """Invalid config must exit 2 without touching fixture data."""
    inline = "MAILBOX_BLOOD_PRINCIPALS"
    file_var = "MAILBOX_BLOOD_PRINCIPALS_FILE"
    legacy = "MAILBOX_BLOOD_TOKEN"
    shared = "dummy-explicit-legacy"
    alice, bob, carol = principal_config()
    policy = json.dumps([alice, bob, carol])

    def with_alice(**overrides):
        return json.dumps([dict(alice, **overrides), bob, carol])

    with tempfile.TemporaryDirectory(prefix="mailbox-principal-startup-") as tmp:
        data = os.path.join(tmp, "mailbox.db")
        good_file = os.path.join(tmp, "good.json")
        bad_file = os.path.join(tmp, "bad.json")
        large_file = os.path.join(tmp, "large.json")
        link = os.path.join(tmp, "link.json")
        fifo = os.path.join(tmp, "fifo")
        with open(good_file, "w", encoding="utf-8") as f:
            f.write(policy)
        with open(bad_file, "w", encoding="utf-8") as f:
            f.write("[")
        with open(large_file, "w", encoding="utf-8") as f:
            f.write(policy.ljust(64 * 1024 + 1))
        os.symlink(good_file, link)
        os.mkfifo(fifo)
        cases = (
            ("missing auth", {}),
            ("empty legacy token", {legacy: ""}),
            ("empty inline with legacy set", {inline: "", legacy: shared}),
            ("empty file path with legacy set", {file_var: "", legacy: shared}),
            ("simultaneous sources", {inline: policy, file_var: good_file}),
            ("simultaneous sources with empty file path", {inline: policy, file_var: ""}),
            ("invalid JSON with legacy set", {inline: "[", legacy: shared}),
            ("invalid UTF-8 inline with legacy set", {inline: os.fsdecode(b"\xff"), legacy: shared}),
            ("invalid UTF-8 file path with valid inline", {inline: policy, file_var: os.fsdecode(b"\xff")}),
            ("trailing JSON document", {inline: policy + " {}"}),
            ("non-array policy", {inline: "{}"}),
            ("empty policy", {inline: "[]"}),
            ("missing send_to", {inline: json.dumps([{
                k: v for k, v in alice.items() if k != "send_to"
            }, bob, carol])}),
            ("duplicate object member", {inline: policy.replace(
                '"id": "alice"', '"id": "alice", "id": "alice"', 1)}),
            ("invalid id syntax", {inline: json.dumps([dict(alice, id="Alice", send_to=[])])}),
            ("duplicate principal id", {inline: json.dumps([alice, bob, carol, dict(
                alice, token_sha256="0" * 64)])}),
            ("uppercase verifier", {inline: with_alice(token_sha256="A" * 64)}),
            ("non-hex verifier", {inline: with_alice(token_sha256="g" * 64)}),
            ("wrong-length verifier", {inline: with_alice(token_sha256="0" * 63)}),
            ("duplicate verifier", {inline: with_alice(token_sha256=bob["token_sha256"])}),
            ("send_to is not an array", {inline: with_alice(send_to="bob")}),
            ("duplicate send_to", {inline: with_alice(send_to=["bob", "bob"])}),
            ("unknown send_to", {inline: with_alice(send_to=["unknown"])}),
            ("duplicate act_as", {inline: with_alice(act_as=["bob", "bob"])}),
            ("unknown act_as", {inline: with_alice(act_as=["unknown"])}),
            ("self act_as", {inline: with_alice(act_as=["alice"])}),
            ("implicit legacy verifier", {inline: json.dumps(principal_config(
                dict(PRINCIPAL_TOKENS, alice="dummy-token")))}),
            ("configured legacy verifier", {legacy: shared, inline: json.dumps(
                principal_config(dict(PRINCIPAL_TOKENS, alice=shared)))}),
            ("more than 64 principals", {inline: json.dumps([
                {"id": f"p{i}", "token_sha256": f"{i:064x}", "send_to": []}
                for i in range(65)])}),
            ("missing policy file", {file_var: os.path.join(tmp, "missing.json")}),
            ("invalid policy file JSON", {file_var: bad_file, legacy: shared}),
            ("oversized policy file", {file_var: large_file}),
            ("symlink policy file", {file_var: link}),
            ("directory policy file", {file_var: tmp}),
            ("FIFO policy file", {file_var: fifo}),
        )
        for label, auth in cases:
            # Never send a request on this port: a failure to exit is
            # itself a test failure, not permission to probe an occupier.
            env = dict(without_auth_env(), MAILBOX_BLOOD_DATA=data,
                       MAILBOX_BLOOD_PORT=str(free_port()),
                       MAILBOX_BLOOD_IMPORT_JSONL="")
            env.pop("MAILBOX_BLOOD_SESSION_TTL_SECS", None)
            env.update(auth)
            started = []
            try:
                proc = _popen_sigint_safe(
                    [BIN], env, started.append, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL)
                rc = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                rc = None
            finally:
                if started and started[0].poll() is None:
                    started[0].kill()
                    started[0].wait()
            check(f"principals startup rejects {label} with exit 2",
                  rc == 2 and not os.path.exists(data)
                  and not os.path.exists(data + ".sessions"), f"rc={rc}")


def principal_tool_request(name, arguments, rid):
    return {"jsonrpc": "2.0", "id": rid, "method": "tools/call",
            "params": {"name": name, "arguments": arguments}}


def principal_policy_probe():
    """Exercise scoped storage and events on a private, verified listener."""
    tokens = {name: "dummy-" + secrets.token_hex(16) for name in PRINCIPAL_TOKENS}
    legacy_token = "dummy-" + secrets.token_hex(16)
    auth = principal_env({}, tokens=tokens)
    path = with_data("")
    with Server(path, {**auth, "MAILBOX_BLOOD_TOKEN": legacy_token}) as srv:
        forbidden = {"error": "forbidden"}

        def tool(actor, name, args):
            status, headers, body = srv.call_h(
                "POST", "/mcp", principal_tool_request(name, args, name),
                token=tokens[actor])
            resp = decode_json(body)
            if status == 200 and json_media_ok(headers) and isinstance(resp, dict):
                for is_error in (False, True):
                    if tool_result_ok(resp, name, is_error=is_error):
                        return is_error, tool_text_json(resp)
            return None, resp

        def post_args(recipient, subject, **extra):
            return {"recipient": recipient, "subject": subject, "body": "b", **extra}

        def record(mid, sender, recipient, subject, *, acked=False):
            return {"id": mid, "sender": sender, "recipient": recipient,
                    "subject": subject, "body": "b", "acked": acked}

        def expected_inbox(reply, *expected, summaries=False):
            failed, inbox = reply
            if failed is not False or not inbox_payload_ok(inbox):
                return False
            rows = inbox["messages"]
            return len(rows) == len(expected) and all(
                isinstance(row, dict) and type(row.get("id")) is int
                and row.get("acked") is msg["acked"]
                and row == {k: v for k, v in msg.items() if not (summaries and k == "body")}
                for row, msg in zip(rows, expected))

        def missing_ack(reply, mid):
            failed, payload = reply
            return (failed is True and isinstance(payload, dict)
                    and type(payload.get("id")) is int and payload.get("acked") is False
                    and payload == {"error": "message not found", "id": mid, "acked": False})

        def open_events(stack, route, token):
            conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
            stack.callback(conn.close)
            headers = {"Accept": "text/event-stream"}
            if token is not None:
                headers["Authorization"] = f"Bearer {token}"
            conn.request("GET", route, headers=headers)
            sock = conn.sock
            return sock, stack.enter_context(conn.getresponse())

        ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        for label, token in (("no bearer", None), ("old default", "dummy-token"),
                             ("configured legacy bearer", legacy_token),
                             ("verifier used as bearer", principal_config(tokens)[0]["token_sha256"])):
            status, h, _ = srv.call_h("POST", "/mcp", ping, token=token)
            check(f"principals /mcp rejects {label} with a Bearer challenge",
                  status == 401 and h.all("www-authenticate") == ["Bearer"], str(status))
            # A regression that accepts the token would make r.read()
            # wait for the SSE stream forever, so test only its head.
            with ExitStack() as streams:
                _, response = open_events(streams, "/events", token)
                h = Headers(response.getheaders())
                check(f"principals /events rejects {label} with a Bearer challenge",
                      response.status == 401 and h.all("www-authenticate") == ["Bearer"],
                      str(response.status))

        for label, actor, args in (
                ("spoofed sender", "alice", post_args("bob", "denied", sender="bob")),
                ("outside send_to", "alice", post_args("carol", "denied")),
                ("unknown recipient", "alice", post_args("unknown", "denied")),
                ("undelegated act_as", "alice", post_args("bob", "denied", act_as="bob")),
                ("self act_as", "alice", post_args("bob", "denied", act_as="alice")),
                ("delegated sender mismatch", "carol", post_args("alice", "denied", act_as="bob", sender="carol")),
                ("delegation cannot borrow send_to", "carol", post_args("carol", "denied", act_as="bob"))):
            reply = tool(actor, "post_message", args)
            check(f"principals post denies {label}", reply == (True, forbidden), repr(reply))

        # No denial may start the database or consume the first message id.
        check("principals rejected writes leave the database absent",
              not os.path.exists(srv.db_path))
        to_bob = record(1, "alice", "bob", "to-bob")
        to_alice = record(2, "bob", "alice", "to-alice")
        to_carol = record(3, "bob", "carol", "to-carol")
        for actor, msg, extra in (("alice", to_bob, {}),
                                  ("carol", to_alice, {"act_as": "bob"}),
                                  ("bob", to_carol, {"sender": "bob"})):
            failed, posted = tool(actor, "post_message", post_args(
                msg["recipient"], msg["subject"], **extra))
            check(f"principals {actor} posts as {msg['sender']} to {msg['recipient']}",
                  failed is False and isinstance(posted, dict) and posted == msg
                  and type(posted.get("id")) is int and posted.get("acked") is False,
                  repr(posted))

        for name, summaries in (("read_inbox", False), ("list", True)):
            for label, actor, args, msg in (
                    ("only own by default", "bob", {}, to_bob),
                    ("matching explicit recipient", "alice", {"recipient": "alice"}, to_alice),
                    ("delegate still defaults to own", "carol", {}, to_carol),
                    ("delegate explicitly selects bob", "carol", {"act_as": "bob", "recipient": "bob"}, to_bob)):
                reply = tool(actor, name, args)
                check(f"principals {name} {label}",
                      expected_inbox(reply, msg, summaries=summaries), repr(reply))
            for label, actor, args in (
                    ("foreign recipient", "alice", {"recipient": "bob"}),
                    ("no implicit delegation", "carol", {"recipient": "bob"}),
                    ("recipient outside effective inbox", "carol", {"act_as": "bob", "recipient": "carol"})):
                reply = tool(actor, name, args)
                check(f"principals {name} denies {label}", reply == (True, forbidden), repr(reply))

        for label, actor, args in (
                ("foreign id", "alice", {"id": 1}),
                ("recipient is not an ownership override", "alice", {"id": 1, "recipient": "bob"}),
                ("no implicit delegation", "carol", {"id": 1}),
                ("unknown id", "bob", {"id": 999999})):
            reply = tool(actor, "ack_message", args)
            check(f"principals ack {label} is indistinguishable from not found",
                  missing_ack(reply, args["id"]), repr(reply))
        # An idle committed WAL can require rebuilding the transient SHM
        # index. Neither the main DB nor WAL may be rewritten by a denial.
        leave_committed_wal(srv.db_path, 1)
        durable = (srv.db_path, srv.db_path + "-wal")
        before = tuple(map(db_bytes, durable))
        reply = tool("alice", "ack_message", {"id": 1})
        check("principals denied ack leaves idle main DB and committed WAL unchanged",
              missing_ack(reply, 1) and tuple(map(db_bytes, durable)) == before, repr(reply))
        to_bob = dict(to_bob, subject="wal-only")
        reply = tool("bob", "read_inbox", {})
        check("principals denied acks did not mark bob's message",
              expected_inbox(reply, to_bob), repr(reply))
        for actor, mid, extra in (("carol", 1, {"act_as": "bob"}), ("alice", 2, {})):
            failed, payload = tool(actor, "ack_message", {"id": mid, **extra})
            check(f"principals {actor} may ack effective inbox message {mid}",
                  failed is False and isinstance(payload, dict)
                  and type(payload.get("id")) is int and payload.get("acked") is True
                  and payload == {"id": mid, "acked": True}, repr(payload))
        reply = tool("alice", "ack_message", {"id": 1})
        check("principals already-acked foreign id still not found",
              missing_ack(reply, 1), repr(reply))
        reply = tool("bob", "read_inbox", {})
        check("principals delegated ack is visible to the owner",
              expected_inbox(reply, dict(to_bob, acked=True)), repr(reply))

        # A delegate's effective identity is per element, not mutable
        # batch state; notification denials must not mutate storage either.
        batch = [principal_tool_request("post_message", post_args(
                    "alice", "batch-allowed", act_as="bob"), "allowed"),
                 principal_tool_request("post_message", post_args(
                    "alice", "batch-wrong-sender", sender="bob"), "denied"),
                 principal_tool_request("read_inbox", {}, "own"),
                 principal_tool_request("post_message", post_args(
                     "carol", "batch-denied-notification", act_as="bob"), 4)]
        del batch[-1]["id"]
        status, h, body = srv.call_h("POST", "/mcp", batch, token=tokens["carol"])
        replies = decode_json(body)
        batch_msg = record(4, "bob", "alice", "batch-allowed")
        check("principals batch enforces per-element authorization and correlation",
              status == 200 and json_media_ok(h) and isinstance(replies, list)
              and len(replies) == 3
              and tool_result_ok(replies[0], "allowed")
              and tool_text_json(replies[0]) == batch_msg
              and tool_result_ok(replies[1], "denied", is_error=True)
              and tool_text_json(replies[1]) == forbidden
              and tool_result_ok(replies[2], "own")
              and expected_inbox((False, tool_text_json(replies[2])), to_carol), body[:300])
        reply_alice = tool("alice", "read_inbox", {})
        reply_carol = tool("carol", "read_inbox", {})
        check("principals batch commits only the allowed write",
              expected_inbox(reply_alice, dict(to_alice, acked=True), batch_msg)
              and expected_inbox(reply_carol, to_carol), repr((reply_alice, reply_carol)))

        for actor, recipient in (("alice", "bob"), ("carol", "alice"), ("alice", "unknown")):
            with ExitStack() as streams:
                _, response = open_events(streams, f"/events?recipient={recipient}",
                                          tokens[actor])
                check(f"principals /events denies {actor} selecting {recipient}",
                      response.status == 403, str(response.status))

        def read_events(sock, response):
            deadline = time.monotonic() + 0.6
            frames, event = [], {}
            if response.status != 200:
                return frames
            while (remaining := deadline - time.monotonic()) > 0:
                sock.settimeout(remaining)
                try:
                    line = response.readline()
                except (TimeoutError, socket.timeout):
                    break
                if not line:
                    break
                line = line.rstrip(b"\r\n").decode("utf-8")
                if not line:
                    if event:
                        frames.append(event)
                        event = {}
                elif not line.startswith(":"):
                    key, _, value = line.partition(":")
                    if key in event:
                        event["duplicate"] = key
                    event[key] = value.removeprefix(" ")
            return frames

        # Publish to alice before bob, then ack bob: default /events
        # must not be global, nor may delegation silently broaden it.
        with ExitStack() as streams:
            subscriptions = [(label, *open_events(streams, route, tokens[actor]))
                             for label, actor, route in (
                                 ("alice owns alice", "alice", "/events"),
                                 ("bob owns bob", "bob", "/events"),
                                 ("carol owns carol by default", "carol", "/events"),
                                 ("carol explicitly selects bob", "carol", "/events?recipient=bob"))]
            event_alice = record(5, "bob", "alice", "event-alice")
            event_bob = record(6, "alice", "bob", "event-bob")
            tool("bob", "post_message", post_args("alice", "event-alice"))
            tool("alice", "post_message", post_args("bob", "event-bob"))
            tool("bob", "ack_message", {"id": 6})
            # A positive event for carol also proves the default
            # delegate stream is correctly scoped, not a dead stream.
            event_carol = record(7, "bob", "carol", "event-carol")
            tool("bob", "post_message", post_args("carol", "event-carol"))
            ack_event = {"id": 6, "acked": True}
            alice_frames = [("message", event_alice)]
            bob_frames = [("message", event_bob), ("ack", ack_event)]
            carol_frames = [("message", event_carol)]
            expected = (alice_frames, bob_frames, carol_frames, bob_frames)
            for (label, sock, response), want in zip(subscriptions, expected):
                media = Headers(response.getheaders())
                frames = read_events(sock, response)
                check(f"principals /events {label}: only scoped messages and acks",
                      response.status == 200 and media.count("content-type") == 1
                      and parse_media_type(media.get("content-type")) == "text/event-stream"
                      and len(frames) == len(want)
                      and all(set(frame) == {"event", "id", "data"}
                              and frame["event"] == kind and frame["id"] == str(data["id"])
                              and decode_json(frame["data"]) == data
                              for frame, (kind, data) in zip(frames, want)), repr(frames))


def session_expiry_probe():
    """Use old/live on-disk timestamps; no sleep to cross an expiry boundary."""
    now = int(time.time())
    ttl = 86400
    default_ttl = 604800
    max_ttl = 31536000
    old = now - 2 * default_ttl
    decimal = rb"(0|[1-9][0-9]{0,19})"
    version = "2025-06-18"
    expiry_var = "MAILBOX_BLOOD_SESSION_TTL_SECS"
    ping = {"jsonrpc": "2.0", "id": "expiry", "method": "ping"}
    init = {"jsonrpc": "2.0", "id": "expiry", "method": "initialize",
            "params": {"protocolVersion": version}}
    tools = {**ping, "method": "tools/list"}
    tokens = PRINCIPAL_TOKENS  # dummy fixtures only
    auth = {**principal_env({}, tokens=tokens), "MAILBOX_BLOOD_TOKEN": None}

    def sid(n):
        return f"mb-{n:032x}"

    def create(n, fields, ending="\n"):
        return f"+{sid(n)} {fields}{ending}".encode()

    def end(n, ts=None):
        return (f"-{sid(n)}" + (f" {ts}" if ts is not None else "") + "\n").encode()

    def headers(n, protocol=version):
        return {"Mcp-Session-Id": sid(n), "MCP-Protocol-Version": protocol}

    def events_refused(srv, n, token):
        # Inspect the head only: a regression must not wait on an open SSE body.
        conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
        try:
            conn.request("GET", "/events", headers={**headers(n),
                         "Accept": "text/event-stream", "Authorization": f"Bearer {token}"})
            with conn.getresponse() as resp:
                return resp.status == 404 and no_issuance_ok(Headers(resp.getheaders()))
        finally:
            conn.close()

    path = with_data("")
    sidecar = path + ".sessions"
    # ID 1 is younger than the configured TTL but past its deadline;
    # ID 2 is expired by the lower TTL, but not by the default TTL;
    # ID 3 is older than the configured TTL but still before its deadline.
    fixtures = (create(1, f"{version} alice {now - 60} {now - 1}")
                + create(2, f"{version} alice {now - 2 * ttl}")
                + create(3, f"{version} alice {old} {now + default_ttl}")
                + create(4, version) + create(5, f"{version} alice")
                + create(6, f"{version} alice {now + 120} {now + 120 + max_ttl}", ""))
    with open(sidecar, "wb") as f:
        f.write(fixtures)
    with Server(path, {**auth, expiry_var: str(ttl)}) as srv:
        for label, method, body, route in (
                ("ping", "POST", ping, "/mcp"), ("tools", "POST", tools, "/mcp"),
                ("initialize", "POST", init, "/mcp"), ("DELETE", "DELETE", None, "/mcp"),
                ("GET", "GET", None, "/mcp")):
            for actor in ("alice", "bob"):
                st, h, _ = srv.call_h(method, route, body, token=tokens[actor],
                                      headers={**headers(1), "Accept": "application/json, text/event-stream"})
                check(f"session expiry: {label} returns 404 for {actor}, no issuance",
                      st == 404 and no_issuance_ok(h), str(st))
                if label == "ping" and actor == "alice":
                    observed_5 = db_bytes(sidecar)
                    match = re.fullmatch(re.escape(fixtures + b"\n-" + sid(1).encode())
                                         + rb" " + decimal + rb"\n", observed_5)
                    check("session expiry: first 5-field 404 preserves bytes and appends one tombstone",
                          match is not None and now <= int(match[1]) <= int(time.time()))
        for actor in ("alice", "bob"):
            check(f"session expiry: /events refuses {actor} with 404",
                  events_refused(srv, 1, tokens[actor]))
        check("session expiry: repeated 5-field 404s leave materialized bytes unchanged",
              db_bytes(sidecar) == observed_5)
        for actor in ("bob", "alice"):
            st, h, _ = srv.call_h("POST", "/mcp", ping, token=tokens[actor], headers=headers(2))
            check(f"session expiry: expired 4-field ping returns 404 for {actor}, no issuance",
                  st == 404 and no_issuance_ok(h), str(st))
            if actor == "bob":
                observed_both = db_bytes(sidecar)
                match = re.fullmatch(re.escape(observed_5 + b"-" + sid(2).encode())
                                     + rb" " + decimal + rb"\n", observed_both)
                check("session expiry: first 4-field 404 preserves bytes and appends one tombstone",
                      match is not None and now <= int(match[1]) <= int(time.time()))
        check("session expiry: repeated 4-field 404 leaves materialized bytes unchanged",
              db_bytes(sidecar) == observed_both)
        check("session expiry: live 5-field and legacy 3-field sessions are usable by owner",
              ping_usable(srv, sid(3), token=tokens["alice"])
              and ping_usable(srv, sid(5), token=tokens["alice"]))
        for n in (3, 5):
            st, _, _ = srv.call_h("POST", "/mcp", ping, token=tokens["bob"], headers=headers(n))
            check(f"session expiry: other principal still gets 403 for live id {n}", st == 403, str(st))
        check("session expiry: timestamp within future clock skew remains usable",
              ping_usable(srv, sid(6), token=tokens["alice"]))
        st, h, body = srv.call_h("POST", "/mcp", init, token=tokens["alice"])
        fresh = h.get("mcp-session-id", "")
        check("session expiry: fresh initialization and ping work beside expired records",
              initialize_reply_ok(st, h, body, "expiry", version, {sid(n) for n in range(1, 7)})
              and ping_usable(srv, fresh, token=tokens["alice"]))
        issued = db_bytes(sidecar)
        match = re.fullmatch(re.escape(observed_both + b"+" + fresh.encode()
                                      + f" {version} alice ".encode())
                             + decimal + rb" " + decimal + rb"\n", issued)
        check("session expiry: issuance persists a 5-field deadline at configured TTL",
              match is not None and now <= int(match[1]) <= int(time.time())
              and int(match[2]) - int(match[1]) == ttl)
        srv.restart()
        check("session expiry: expired remains 404 and fresh usable after restart",
              srv.call("POST", "/mcp", ping, token=tokens["alice"], headers=headers(1))[0] == 404
              and ping_usable(srv, fresh, token=tokens["alice"]))
        srv.extra_env[expiry_var] = str(max_ttl)
        srv.restart()
        for n in (1, 2):
            st, h, _ = srv.call_h("POST", "/mcp", ping, token=tokens["alice"], headers=headers(n))
            check(f"session expiry: materialized id {n} stays 404 with raised TTL, bytes unchanged",
                  st == 404 and no_issuance_ok(h) and db_bytes(sidecar) == issued, str(st))
        check("session expiry: live 5-field and legacy untimed ids work with raised TTL",
              ping_usable(srv, sid(3), token=tokens["alice"])
              and ping_usable(srv, sid(5), token=tokens["alice"]))

    path = with_data("")
    with open(path + ".sessions", "wb") as f:
        # 60 seconds old is not expired by the default, but is by TTL=1.
        f.write(create(2, f"{version} - {now - 60}") + create(4, version))
    with Server(path, {expiry_var: "1"}) as srv:
        for label, method, body in (("ping", "POST", ping), ("initialize", "POST", init),
                                    ("DELETE", "DELETE", None)):
            st, h, _ = srv.call_h(method, "/mcp", body, headers=headers(2))
            check(f"session expiry: TTL=1 legacy-mode v2 {label} returns 404",
                  st == 404 and no_issuance_ok(h), str(st))
        check("session expiry: legacy 2-field session still usable with TTL=1", ping_usable(srv, sid(4)))

    # Both expiry writes need a staged sibling, even without compaction.
    with tempfile.TemporaryDirectory(prefix="mailbox-expiry-readonly-") as directory:
        path = os.path.join(directory, "mailbox.db")
        sidecar = path + ".sessions"
        unswept = create(1, f"{version} alice {now - 60} {now - 1}") + create(2, f"{version} alice {old}", "")
        with open(sidecar, "wb") as f:
            f.write(unswept)
        with Server(path, {**auth, expiry_var: str(ttl)}) as srv:
            if not skip_permission_checks_as_root("lookup/sweep staging failures", 2):
                os.chmod(directory, 0o500)
                try:
                    st, h, body = srv.call_h("POST", "/mcp", ping, token=tokens["alice"], headers=headers(1))
                    check("session expiry: lookup staging failure gives 500/-32603, bytes unchanged",
                          st == 500 and no_issuance_ok(h) and json_media_ok(h)
                          and jsonrpc_error_ok(decode_json(body), "expiry", -32603)
                          and db_bytes(sidecar) == unswept)
                    st, h, body = srv.call_h("POST", "/mcp", init, token=tokens["alice"])
                    check("session expiry: sweep staging failure gives 500, bytes unchanged, no issuance",
                          rejected_initialize_ok(st, h, body, "expiry", 500, -32603)
                          and db_bytes(sidecar) == unswept)
                finally:
                    os.chmod(directory, 0o700)
            st, h, body = srv.call_h("POST", "/mcp", init, token=tokens["alice"])
            fresh = h.get("mcp-session-id", "")
            swept = db_bytes(sidecar)
            match = re.fullmatch(re.escape(unswept + b"\n-" + sid(1).encode() + b" ")
                                 + decimal + re.escape(b"\n-" + sid(2).encode() + b" ")
                                 + rb"\1" + re.escape(b"\n+" + fresh.encode() + f" {version} alice ".encode())
                                 + rb"\1 " + decimal + rb"\n", swept)
            check("session expiry: issuance sweeps unpresented ids before new creation, preserving prefix",
                  initialize_reply_ok(st, h, body, "expiry", version, {sid(1), sid(2)})
                  and match is not None and now <= int(match[1]) <= int(time.time())
                  and int(match[2]) - int(match[1]) == ttl)
            srv.extra_env[expiry_var] = str(max_ttl)
            srv.restart()
            check("session expiry: swept ids stay 404 after restart with raised TTL, bytes unchanged",
                  all(srv.call("POST", "/mcp", ping, token=tokens["alice"], headers=headers(n))[0] == 404
                      for n in (1, 2)) and db_bytes(sidecar) == swept)

    path = with_data("")
    sidecar = path + ".sessions"
    rollback_fixture = create(1, f"{version} alice {now - 60} {now - 1}")
    with open(sidecar, "wb") as f:
        f.write(rollback_fixture)
    with Server(path, auth) as srv:
        st, _, _ = srv.call_h("POST", "/mcp", ping, token=tokens["alice"], headers=headers(1))
        decided = db_bytes(sidecar)
        check("session expiry: rollback fixture is materialized before shifting timestamps",
              st == 404 and tombstone_append_ok(rollback_fixture, decided, sid(1)))
        # Shift every persisted timestamp, not the wall clock. Both the
        # creation and tombstone now lie beyond the live-record skew allowance.
        shifted = re.sub(rb"(?<= )[0-9]+(?= |\n)",
                         lambda m: str(int(m[0]) + 7200).encode(), decided)
        with open(sidecar, "wb") as f:
            f.write(shifted)
        srv.restart()
        check("session expiry: materialized id stays 404 after two-hour clock rollback, bytes unchanged",
              srv.call("POST", "/mcp", ping, token=tokens["alice"], headers=headers(1))[0] == 404
              and db_bytes(sidecar) == shifted)

    path = with_data("")
    sidecar = path + ".sessions"
    # 512 records exactly. Include a CRLF kept record, mixed versions,
    # untimed live + terminated history, and a recently terminated v2 pair.
    live = create(3, f"2025-03-26 alice {now}", "\r\n")
    legacy = create(5, f"{version} alice")
    recent_dead = create(7, f"{version} alice {now}") + end(7, now)
    legacy_dead = create(8, version) + end(8)
    short_age = create(9, f"{version} alice {now - 60}")
    # This ended pair is old enough by age, but its deadline has not passed.
    future_dead = create(100, f"{version} alice {old} {now + default_ttl}") + end(100, old)
    old_pairs = b"".join(create(n, f"{version} alice {old} {old + default_ttl}") + end(n, old)
                         for n in range(101, 351))
    first_expired = create(10, f"{version} alice {old}")
    recent_expired = create(11, f"{version} alice {old}") + end(11, now)
    mixed = (live + future_dead + old_pairs + legacy + recent_dead + legacy_dead
             + short_age + first_expired + recent_expired)
    assert len(mixed.splitlines()) == 512
    with open(sidecar, "wb") as f:
        f.write(mixed)
    with Server(path, auth) as srv:
        st, h, body = srv.call_h("POST", "/mcp", init, token=tokens["alice"])
        first = h.get("mcp-session-id", "")
        over_bound = db_bytes(sidecar)
        swept_at_bound = re.fullmatch(rb"-" + re.escape(sid(10).encode()) + rb" " + decimal
                                      + rb"\n\+" + re.escape(first.encode()) + rb" 2025-06-18 alice \1 "
                                      + decimal + rb"\n", over_bound[len(mixed):])
        check("session prune: exactly 512 records sweeps and issues, no pruning",
              initialize_reply_ok(st, h, body, "expiry", version, {sid(n) for n in range(351)})
              and over_bound.startswith(mixed) and swept_at_bound is not None
              and int(swept_at_bound[2]) - int(swept_at_bound[1]) == default_ttl)
        kept = live + future_dead + legacy + recent_dead + legacy_dead + short_age + first_expired + recent_expired
        kept += over_bound[len(mixed):]
        # Above the threshold, prune unpresented expired records directly,
        # including the 5-field creation younger than the default TTL.
        over_bound += (create(13, f"{version} alice {now - 60} {now - 1}")
                       + create(14, f"{version} alice {old}"))

        for label, wrong in (
                ("non-decimal", create(12, f"{version} alice 1e9")),
                ("negative", create(12, f"{version} alice -1")),
                ("plus sign", create(12, f"{version} alice +1")),
                ("leading zero", create(12, f"{version} alice 01")),
                ("integer overflow", create(12, f"{version} alice {2**64}")),
                ("far future", create(12, f"{version} alice {now + 86400}")),
                ("non-decimal expiry", create(12, f"{version} alice {old} x")),
                ("expiry at creation", create(12, f"{version} alice {old} {old}")),
                ("expiry span exceeds maximum", create(12, f"{version} alice {old} {old + max_ttl + 1}")
                 + end(12, now)),
                ("non-canonical expiry", create(12, f"{version} alice {old} 0{now}")),
                ("extra sixth creation field", create(12, f"{version} alice {old} {now} x")),
                ("missing creation timestamp", create(12, f"{version} alice ")),
                ("legacy placeholder", create(12, f"{version} -")),
                ("bad tombstone timestamp", end(3, "0x1")),
                ("empty tombstone timestamp", end(3, "")),
                ("extra tombstone field", end(3, f"{now} x")),
                ("tombstone predates creation beyond skew", end(3, old))):
            with open(sidecar, "wb") as f:
                f.write(over_bound + wrong)
            p, ph, pb = srv.call_h("POST", "/mcp", ping, token=tokens["alice"],
                                    headers=headers(3, "2025-03-26"))
            i, ih, ib = srv.call_h("POST", "/mcp", init, token=tokens["alice"])
            check(f"session prune: {label} fails lookup and initialize closed; bytes unchanged",
                  p == 500 and json_media_ok(ph) and jsonrpc_error_ok(decode_json(pb), "expiry", -32603)
                  and rejected_initialize_ok(i, ih, ib, "expiry", 500, -32603)
                  and db_bytes(sidecar) == over_bound + wrong)

        with open(sidecar, "wb") as f:
            f.write(over_bound)
        # The reader and old append path can still access the regular
        # file, but compaction cannot stage a sibling in a read-only dir.
        # Exercise the failure on the non-root Actions runner.
        if not skip_permission_checks_as_root("prune staging failure", 1):
            with tempfile.TemporaryDirectory(prefix="mailbox-prune-readonly-") as directory:
                blocked_path = os.path.join(directory, "mailbox.db")
                blocked_store = blocked_path + ".sessions"
                with open(blocked_store, "wb") as f:
                    f.write(over_bound)
                with Server(blocked_path, auth) as blocked:
                    os.chmod(directory, 0o500)
                    try:
                        p = ping_usable(blocked, sid(3), "2025-03-26", token=tokens["alice"])
                        i, ih, ib = blocked.call_h("POST", "/mcp", init, token=tokens["alice"])
                        check("session prune: staging failure gives 500, preserves old file, no issuance",
                              p and rejected_initialize_ok(i, ih, ib, "expiry", 500, -32603)
                              and db_bytes(blocked_store) == over_bound)
                    finally:
                        os.chmod(directory, 0o700)

        st, h, body = srv.call_h("POST", "/mcp", init, token=tokens["alice"])
        fresh = h.get("mcp-session-id", "")
        compacted = db_bytes(sidecar)
        extra = re.fullmatch(rb"\+" + re.escape(fresh.encode())
                             + rb" 2025-06-18 alice " + decimal + rb" " + decimal + rb"\n",
                             compacted[len(kept):])
        check("session prune: above 512 drops old pairs and expired records, keeps exact bytes/order",
              len(compacted) < len(over_bound) and compacted.startswith(kept)
              and extra is not None and now <= int(extra[1]) <= int(time.time())
              and int(extra[2]) - int(extra[1]) == default_ttl
              and (os.stat(sidecar).st_mode & 0o077) == 0
              and initialize_reply_ok(st, h, body, "expiry", version, {first, *(sid(n) for n in range(351))}))
        srv.restart()
        check("session prune: unchanged after restart; retained owned/legacy and newly issued ids work",
              db_bytes(sidecar) == compacted and ping_usable(srv, sid(3), "2025-03-26", token=tokens["alice"])
              and ping_usable(srv, sid(5), token=tokens["alice"])
              and ping_usable(srv, first, token=tokens["alice"])
              and ping_usable(srv, fresh, token=tokens["alice"]))
        check("session prune: retained live id still rejects a different owner",
              srv.call("POST", "/mcp", ping, token=tokens["bob"], headers=headers(3, "2025-03-26"))[0] == 403)
        srv.extra_env = {**auth, expiry_var: str(max_ttl)}
        srv.restart()
        for n in (101, 10, 7, 8, 11, 13, 14, 100):
            check(f"session prune: pruned or retained inactive id {n} still 404 after restart with raised TTL",
                  srv.call("POST", "/mcp", ping, token=tokens["alice"], headers=headers(n))[0] == 404
                  and db_bytes(sidecar) == compacted)


def session_sync_recovery_probe():
    # Linux 0300: the server can read a known file, stage, fsync and
    # rename, but opening the directory for fsync fails. Prove that
    # publication actually happened; an early staging failure is not coverage.
    if skip_permission_checks_as_root("published session rewrite recovery", 13):
        return
    version = "2025-06-18"
    now = int(time.time())
    old = now - 2 * 604800
    ping = {"jsonrpc": "2.0", "id": "sync", "method": "ping"}
    init = {**ping, "method": "initialize", "params": {"protocolVersion": version}}

    def sid(n):
        return f"mb-{n:032x}"

    def seed(n, created, expires):
        return f"+{sid(n)} {version} - {created} {expires}\n".encode()

    def ask(srv, n, body=ping):
        return srv.call_h("POST", "/mcp", body, headers={"Mcp-Session-Id": sid(n)})

    def store_error(reply):
        st, h, body = reply
        return (st == 500 and no_issuance_ok(h) and json_media_ok(h)
                and jsonrpc_error_ok(decode_json(body), "sync", -32603))

    expired = seed(1, now - 60, now - 1)
    live = seed(2, now - 3600, now + 604800)
    initial = expired + live
    with tempfile.TemporaryDirectory(prefix="mailbox-expiry-dirsync-") as directory:
        path = os.path.join(directory, "mailbox.db")
        sidecar = path + ".sessions"
        with open(sidecar, "wb") as f:
            f.write(initial)
        with Server(path) as srv:
            os.chmod(directory, 0o300)
            try:
                first = ask(srv, 1)
                published = db_bytes(sidecar)
                check("session dirsync: first lookup 500 after exactly one expiry tombstone was published",
                      store_error(first) and tombstone_append_ok(initial, published, sid(1)))
                check("session dirsync: repeated expiry lookup and initialize-with-id fail closed",
                      store_error(ask(srv, 1)) and store_error(ask(srv, 1, init))
                      and db_bytes(sidecar) == published)
                check("session dirsync: an already-live id still works without parent sync",
                      ping_usable(srv, sid(2)))
                srv.restart()
                check("session dirsync: restart under the same permissions cannot acknowledge expiry",
                      store_error(ask(srv, 1)) and db_bytes(sidecar) == published)
            finally:
                os.chmod(directory, 0o700)
            check("session dirsync: restored permissions recover expiry 404, unchanged after restart",
                  ask(srv, 1)[0] == 404 and db_bytes(sidecar) == published)
            srv.restart()
            check("session dirsync: no duplicate expiry tombstone after recovery and another restart",
                  ask(srv, 1)[0] == 404 and tombstone_append_ok(initial, db_bytes(sidecar), sid(1))
                  and db_bytes(sidecar) == published)

    with tempfile.TemporaryDirectory(prefix="mailbox-sweep-dirsync-") as directory:
        path = os.path.join(directory, "mailbox.db")
        sidecar = path + ".sessions"
        with open(sidecar, "wb") as f:
            f.write(initial)
        with Server(path) as srv:
            os.chmod(directory, 0o300)
            try:
                first = srv.call_h("POST", "/mcp", init)
                published = db_bytes(sidecar)
                match = re.fullmatch(re.escape(initial + f"-{sid(1)} ".encode())
                                     + rb"([0-9]+)\n\+mb-[0-9a-f]{32} 2025-06-18 - \1 ([0-9]+)\n",
                                     published)
                check("session dirsync: failed sweep publishes one expiry tombstone but issues no id",
                      store_error(first) and match is not None
                      and int(match[2]) - int(match[1]) == 604800)
                check("session dirsync: failed sweep cannot be acknowledged by lookup or retry",
                      store_error(ask(srv, 1)) and store_error(srv.call_h("POST", "/mcp", init))
                      and db_bytes(sidecar) == published)
            finally:
                os.chmod(directory, 0o700)
            srv.restart()
            check("session dirsync: after sweep recovery and restart, one tombstone still gives 404",
                  ask(srv, 1)[0] == 404 and match is not None and db_bytes(sidecar) == published)

    with tempfile.TemporaryDirectory(prefix="mailbox-prune-dirsync-") as directory:
        path = os.path.join(directory, "mailbox.db")
        sidecar = path + ".sessions"
        recently_deleted = seed(3, now - 60, now - 1) + f"-{sid(3)} {now}\n".encode()
        prunable = b"".join(seed(n, old, old + 60) + f"-{sid(n)} {old + 60}\n".encode()
                            for n in range(10, 270))
        # This 5-field id is expired but not yet marked. In an above-bound
        # rewrite it is dropped alongside the old pairs. The recent pair stays.
        with open(sidecar, "wb") as f:
            f.write(initial + prunable + recently_deleted)
        with Server(path) as srv:
            os.chmod(directory, 0o300)
            try:
                first = srv.call_h("POST", "/mcp", init)
                published = db_bytes(sidecar)
                match = re.fullmatch(re.escape(live + recently_deleted)
                                     + rb"\+(mb-[0-9a-f]{32}) 2025-06-18 - ([0-9]+) ([0-9]+)\n",
                                     published)
                check("session dirsync: failed initialize publishes compacted bytes but returns no id",
                      store_error(first) and match is not None
                      and int(match[3]) - int(match[2]) == 604800)
                check("session dirsync: unknown pruned and retained terminated ids both fail closed",
                      all(store_error(ask(srv, n)) for n in (1, 3, 10))
                      and db_bytes(sidecar) == published)
                srv.restart()
                check("session dirsync: append-only initialize retry is refused after restart",
                      store_error(srv.call_h("POST", "/mcp", init)) and store_error(ask(srv, 1))
                      and db_bytes(sidecar) == published)
            finally:
                os.chmod(directory, 0o700)
            st, h, body = srv.call_h("POST", "/mcp", init)
            fresh = h.get("mcp-session-id", "")
            after = db_bytes(sidecar)
            check("session dirsync: recovered issuance works and pruned/terminated ids stay 404",
                  initialize_reply_ok(st, h, body, "sync", version,
                                      {sid(1), sid(2), sid(3), match[1].decode()} if match else set())
                  and ping_usable(srv, fresh) and after.startswith(published)
                  and len(after[len(published):].splitlines()) == 1
                  and all(ask(srv, n)[0] == 404 for n in (1, 3, 10)))


def session_delete_receipt_probe():
    now = int(time.time())
    sid = "mb-" + "0" * 31 + "a"
    original = f"+{sid} 2025-06-18 - {now - 86400} {now + 86400}\n".encode()
    path = with_data("")
    sidecar = path + ".sessions"
    with open(sidecar, "wb") as f:
        f.write(original)
    with Server(path) as srv:
        usable = ping_usable(srv, sid)
        before = int(time.time())
        st, _, body = srv.call_h("DELETE", "/mcp", headers={"Mcp-Session-Id": sid})
        after = int(time.time())
        check("session DELETE: aged live session appends one tombstone timestamped at deletion",
              usable and st == 204 and body == ""
              and tombstone_append_ok(original, db_bytes(sidecar), sid, interval=(before, after)))


def session_ttl_startup_probe():
    with tempfile.TemporaryDirectory(prefix="mailbox-session-ttl-") as tmp:
        data = os.path.join(tmp, "mailbox.db")
        for label, value in (("empty", ""), ("zero", "0"), ("leading zero", "01"),
                             ("too large", "31536001"), ("overflow", str(2**64)),
                             ("negative", "-1"), ("whitespace", " 1"), ("non-decimal", "1e2"),
                             ("non-UTF8", os.fsdecode(b"\xff"))):
            # This probe never sends a request: a timeout is a failure.
            env = dict(without_auth_env(), MAILBOX_BLOOD_DATA=data,
                       MAILBOX_BLOOD_PORT=str(free_port()), MAILBOX_BLOOD_TOKEN="dummy-ttl-config",
                       MAILBOX_BLOOD_IMPORT_JSONL="", MAILBOX_BLOOD_SESSION_TTL_SECS=value)
            started = []
            try:
                proc = _popen_sigint_safe([BIN], env, started.append, stdout=subprocess.DEVNULL,
                                           stderr=subprocess.DEVNULL)
                rc = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                rc = None
            finally:
                if started and started[0].poll() is None:
                    started[0].kill()
                    started[0].wait()
            check(f"session TTL startup rejects {label} (exit 2, no files)",
                  rc == 2 and not os.listdir(tmp), f"rc={rc}")


principal_startup_probe()
principal_policy_probe()
session_expiry_probe()
session_sync_recovery_probe()
session_delete_receipt_probe()
session_ttl_startup_probe()

_temp_snapshot = list(_TEMP_FILES) + [p + suffix
                                      for p in _TEMP_FILES
                                      for suffix in (".sessions", ".db",
                                                     ".db-wal", ".db-shm",
                                                     ".db.sessions",
                                                     "-wal", "-shm")] \
    + list(_TEMP_DIRS)
cleanup_temps()
check("temp fixtures cleaned up (data, .sessions, dirs)",
      not any(os.path.exists(p) for p in _temp_snapshot),
      str([p for p in _temp_snapshot if os.path.exists(p)]))

root_skips = sum(ROOT_PERMISSION_SKIPS)
if CHECKS[0] + root_skips != EXPECTED_CHECKS:
    FAILURES.append(
        f"assertion floor: {CHECKS[0]} executed + {root_skips} root skips != {EXPECTED_CHECKS}")
summary = (f"PASS WITH SKIPS ({CHECKS[0]} checks, {root_skips} skipped as root)"
           if root_skips else f"ALL PASS ({CHECKS[0]} checks)")
print("RESULT", ("FAIL " + ",".join(FAILURES)) if FAILURES else summary)
sys.exit(1 if FAILURES else 0)
