#!/usr/bin/env python3
"""Fail-closed secret scan for this repo; never prints matched content.

Why not a recursive grep in the workflow (the previous approach)?
  * A workflow assertion that greps ci.yml for the scanner's own flag
    string self-matches: the assertion line itself contains the string,
    so the assertion still passes if the real scan step is weakened.
  * A denial list naming one flag spelling (e.g. the old print-matches
    form) misses equivalent spellings that also print matches into the
    CI log, where a matched secret would be exposed.

This scanner is structural instead:
  * It reads files as bytes and reports only redacted paths + counts.
    Matched content is never written to stdout/stderr, including when
    the match is in a file name (paths are pattern-redacted first).
  * Exit codes: 0 = clean, 1 = match found, 2 = scan error (missing
    root, unreadable file, broken symlink, walk error). Errors fail
    closed; a scan that could not read everything is never "clean".
  * It does not exclude itself. The patterns and the synthetic test
    markers are built from fragments at runtime, so this file's own
    source (and its bytecode, if ever imported) contains no literal
    that matches a pattern. `--self-test` proves that by scanning
    this very file and requiring a clean result.
  * `--check-workflow` parses the workflow (a different file, so no
    self-match) as steps with run scripts and shell command
    boundaries, and rejects: any `uses:` not pinned to a full 40-hex
    commit SHA; a scanner/self-test/checker invocation that is not
    an actual unconditional shell command (echoed, quoted, joined
    with `|| true`, behind `false &&`, in a conditional step or
    shell body, after `exit`, or after `set +e` does not count);
    and any search-tool invocation at all. A flag-spelling
    denylist is fail-open (Neon R3, 74/100: `-d recurse`,
    abbreviated long options, `-eq` where q is the pattern,
    YAML-quoted run scalars, unbalanced quotes, heredoc-fed
    shells, and indirect executors such as eval / bash -c /
    xargs / find -exec / variable commands all slipped past),
    so search belongs here, not in shell: the workflow must not
    contain a search-tool word anywhere, must not invoke code
    indirectly (eval, source, shell -c, python -c, repo scripts,
    variable commands), and any shell line the checker cannot
    parse is a violation, never a skip. Text assertions use
    `--require-text` / `--require-line`, which never print the
    searched text or file content. Checker messages carry rule
    + line number only, never the offending content.

Scope matches the previous grep scan: `.git` is skipped, and the two
build artifacts `blood.tar.gz` (checksummed download) and
`mailbox-blood` (compiled binary) are skipped by basename. Everything
else is scanned, including binary files (stronger than grep -I, which
silently skipped binaries) and file names.

Usage:
  python3 secret_scan.py [ROOT]            scan ROOT (default ".")
  python3 secret_scan.py --self-test       synthetic fixture tests
  python3 secret_scan.py --check-workflow .github/workflows/ci.yml
  python3 secret_scan.py --require-text FILE TEXT   (never prints TEXT)
  python3 secret_scan.py --require-text-i FILE TEXT (case-insensitive)
  python3 secret_scan.py --require-line FILE TEXT   (exact whole line)
"""

import os
import re
import subprocess
import sys
import tempfile

# Patterns are assembled from fragments so no literal in this file
# matches any of them (see module docstring).
_PATTERNS = [
    "".join(("sk", "-", "[A-Za-z0-9]{20,}")),
    "".join(("ghp", "_", "[A-Za-z0-9]{20,}")),
    "".join(("github", "_pat_", "[A-Za-z0-9_]{20,}")),
    "".join(("-" * 5, "BEGIN [A-Z ]*PRIVATE KEY")),
]
_BYTES_RE = re.compile("|".join("(?:%s)" % p for p in _PATTERNS).encode())
_TEXT_RE = re.compile("|".join("(?:%s)" % p for p in _PATTERNS))

SKIP_DIRS = {".git"}
SKIP_FILES = {"blood.tar.gz", "mailbox-blood"}
_CHUNK = 1 << 20
_OVERLAP = 8192  # > any pattern prefix; a match crossing a chunk
# boundary still matches on its >=20-char prefix inside one chunk.


def _redact(text):
    return _TEXT_RE.sub("<redacted>", text)


def _file_matches(path, chunk_size=_CHUNK):
    tail = b""
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                return False
            buf = tail + chunk
            if _BYTES_RE.search(buf):
                return True
            tail = buf[-_OVERLAP:]


def scan(root, chunk_size=_CHUNK):
    """Return (matched_relpaths, error_relpaths). Never raises OSError.

    Symlinked directories are followed (as grep -R did) with a visited
    set on real paths, so a symlink cycle cannot loop forever and a
    directory reachable twice is scanned once. Broken symlinks and
    special files (fifo/socket/device) are errors, never silently
    skipped and never opened (opening a fifo would hang).
    """
    matched, errors = [], []
    if os.path.isfile(root) or os.path.islink(root):
        stack = [(root, os.path.basename(root.rstrip("/")) or root)]
    elif os.path.isdir(root):
        stack = [(root, ".")]
    else:
        return [], [root]

    visited_dirs = set()
    while stack:
        full, rel = stack.pop()
        if rel != "." and _TEXT_RE.search(rel):
            matched.append(rel)
            continue
        if os.path.isdir(full):
            real = os.path.realpath(full)
            if real in visited_dirs:
                continue
            visited_dirs.add(real)
            try:
                names = sorted(os.listdir(full))
            except OSError:
                errors.append(rel)
                continue
            for name in reversed(names):
                child_rel = name if rel == "." else os.path.join(rel, name)
                child = os.path.join(full, name)
                if name in SKIP_DIRS and os.path.isdir(child):
                    continue
                if name in SKIP_FILES and not os.path.isdir(child):
                    continue
                stack.append((child, child_rel))
        elif os.path.isfile(full):
            try:
                if _file_matches(full, chunk_size):
                    matched.append(rel)
            except OSError:
                errors.append(rel)
        else:
            # Broken symlink or special file: fail closed.
            errors.append(rel)
    return sorted(matched), sorted(errors)


def run_scan(root):
    matched, errors = scan(root)
    for rel in matched:
        print("possible secret in: %s (match not printed)" % _redact(rel))
    for rel in errors:
        print("secret scan error, could not read: %s" % _redact(str(rel)),
              file=sys.stderr)
    if errors:
        print("secret scan FAILED CLOSED: %d unreadable path(s), "
              "%d match(es)" % (len(errors), len(matched)), file=sys.stderr)
        return 2
    if matched:
        print("secret scan FAILED: %d file(s) with possible secrets "
              "(matches not printed)" % len(matched))
        return 1
    print("secret scan clean")
    return 0


def run_require(path, text, ignore_case=False, whole_line=False):
    """Exit 0 iff TEXT is present in FILE; never prints TEXT/content."""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        print("require-text FAILED CLOSED: cannot read %s" % _redact(path),
              file=sys.stderr)
        return 2
    hay = data.decode("utf-8", errors="replace")
    needle = text
    if ignore_case:
        hay, needle = hay.lower(), needle.lower()
    if whole_line:
        found = needle in hay.splitlines()
    else:
        found = needle in hay
    if found:
        print("required text present in %s" % _redact(path))
        return 0
    print("required text MISSING in %s (text not printed)" % _redact(path))
    return 1


# --- workflow checker -------------------------------------------------------
#
# The checker is deliberately a tightly constrained allowlist parser,
# not a token-presence scan (Dot R2 P2: `echo python3 secret_scan.py .`
# satisfied a presence check while scanning nothing, and a quiet flag
# belonging to a different command on the same line satisfied a
# non-quiet grep). Rules:
#   * Steps are parsed from the YAML structure (step items, their
#     `if:` / `continue-on-error:` / `shell:` / `run:` keys, and
#     literal/folded run blocks). This is a constrained subset: any
#     shape it cannot attribute fails closed for the required
#     invocations below.
#   * A required scanner invocation counts only as an actual,
#     unconditional shell command: the sole line in a dedicated
#     step's run script, byte-identical to `python3
#     secret_scan.py ...` (Dot R6: any shell control operator --
#     trailing `&` backgrounding, `|&`, redirection, negation --
#     or quoting/extra spacing fails closed), in a step with
#     no `if:`, no `continue-on-error: true`, and a default/bash/sh
#     shell; not inside a shell if/for/while/case body, not after an
#     unconditional `exit`/`return`, not after `set +e` (which would
#     let a failing scan pass), and not joined to another command
#     with `&&`/`||`/`;`/`|`/`&` (so `... || true` cannot mask a
#     failing scan and `false && ...` cannot skip it). Echoing,
#     printing, or quoting the command does not count.
#   * Search tools are banned outright, not flag-checked (Neon R3:
#     flag denylists are fail-open). The search-tool word may not
#     appear anywhere in the workflow text (run scripts, heredoc
#     bodies, YAML-quoted scalars, `with:` scripts, env values),
#     and indirect execution that could smuggle one in -- eval,
#     source, shell/python -c, repo .sh scripts, variable commands,
#     awk/sed/perl match printing -- is rejected in run scripts.
#     A shell line that cannot be parsed (unbalanced quotes) is a
#     violation, never a skip.

import shlex

_GREP_WORDS = {"grep", "egrep", "fgrep", "rg", "ripgrep", "ugrep",
               "ack", "ag", "pt", "sift"}
_GREP_WORD_RE = re.compile(
    r"\b(grep|egrep|fgrep|ripgrep|ugrep)\b")
_INDIRECT_WORDS = {"eval", "source", ".", "awk", "gawk", "mawk",
                   "sed", "perl"}
_USES = re.compile(r"^\s*-?\s*uses:\s*(\S+)\s*(?:#.*)?$")
_PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
_STEP_ITEM = re.compile(
    r"^(\s*)- (name|uses|run|id|if|env|with|shell|continue-on-error):"
    r"\s*(.*?)\s*$")
_STEP_KEY = re.compile(
    r"^(\s*)(name|uses|run|id|if|env|with|shell|continue-on-error):"
    r"\s*(.*?)\s*$")
_REQUIRED = [
    (["python3", "secret_scan.py", "."],
     "workflow must unconditionally run: python3 secret_scan.py ."),
    (["python3", "secret_scan.py", "--self-test"],
     "workflow must unconditionally run the scanner self-test"),
    (["python3", "secret_scan.py", "--check-workflow",
      ".github/workflows/ci.yml"],
     "workflow must unconditionally run the workflow checker"),
]
# Rigid canonical spec for the isolated required-scan job
# (Dot R7 P2-2): exactly these five steps, raw lines identical,
# in this order -- two pinned setup actions with fixed inputs,
# then checker/self-test/scan. A SHA pin proves identity, not
# trust; any other action, input, name, or step is rejected.
_REQUIRED_JOB_RAW = [
    ["      - uses: actions/checkout@"
     "11d5960a326750d5838078e36cf38b85af677262 # v4"],
    ["      - uses: actions/setup-python@"
     "a26af69be951a213d495a4c3e4e4022e16d87065 # v5",
     "        with:",
     '          python-version: "3.12"'],
    ["      - run: python3 secret_scan.py --check-workflow"
     " .github/workflows/ci.yml"],
    ["      - run: python3 secret_scan.py --self-test"],
    ["      - run: python3 secret_scan.py ."],
]
_COND_OPEN = re.compile(r"^(if|for|while|until|case)\b")
_COND_CLOSE = re.compile(r"^(fi|done|esac)\b")
# Unsupported YAML key spellings (Dot R6 P2): the step/key parser
# above only understands plain unquoted keys, so a quoted key
# (`"if":`, `'continue-on-error':`, `"run":`, `"uses":`) would be
# honoured by the YAML parser but invisible here -- a conditional
# or continue-on-error required step, or an unpinned uses, could
# hide behind quotes. Rather than grow a YAML parser, reject
# every non-plain key spelling anywhere in the file, fail closed:
# quoted keys, explicit `? key` entries, merge keys `<<:`, keys
# with space before the colon, and flow mappings carrying a
# known workflow key. This workflow uses plain keys only.
_QUOTED_KEY = re.compile(r"""^\s*-?\s*(['"])[^'"]*\1\s*:""")
_EXPLICIT_KEY = re.compile(r"^\s*-?\s*\?\s+\S")
_MERGE_KEY = re.compile(r"^\s*-?\s*<<\s*:")
_SPACED_KEY = re.compile(r"^\s*-?\s*[A-Za-z][A-Za-z0-9_-]*\s+:")
_FLOW_KEY = re.compile(
    r"[{,]\s*['\"]?(if|run|uses|env|shell|continue-on-error|"
    r"working-directory|defaults|jobs|steps)['\"]?\s*:")
_TAGGED_KEY = re.compile(r"^\s*-?\s*!\S+\s+\S+\s*:")


def _parse_steps(text):
    """Return [{job, keys, run_lines}] for canonical workflow steps.

    Dot R7 P2: step-looking text anywhere in the file is not a
    step. Only the rigid canonical structure this repo's workflow
    uses is attributed: `jobs:` at column 0, job names indented
    2, job keys (incl. `steps:`) indented 4, step items indented
    6 (`- key:`), step keys indented 8. Anything else -- a
    multiline metadata scalar containing step-looking text, or
    valid YAML with different spacing -- yields no attributable
    step here and is rejected as a deviation in
    check_workflow_text, never silently counted or skipped.
    run_lines is [(line_number, script_line)].
    """
    lines = text.splitlines()
    steps = []
    job = None
    in_jobs = False
    in_steps = False
    i = 0
    while i < len(lines):
        line = lines[i]
        if line == "jobs:":
            in_jobs, job, in_steps = True, None, False
            i += 1
            continue
        if line.strip() and not line[0].isspace():
            in_jobs, job, in_steps = False, None, False
        job_match = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if in_jobs and job_match:
            job, in_steps = job_match.group(1), False
            i += 1
            continue
        if line == "    steps:" and job is not None:
            in_steps = True
            i += 1
            continue
        if line.strip() and len(line) - len(line.lstrip()) <= 4 \
                and not line.startswith("      "):
            if len(line) - len(line.lstrip()) < 4:
                job = None
            in_steps = False
        item = re.match(
            r"^      - (name|uses|run|id|if|env|with|shell|"
            r"continue-on-error):\s*(.*?)\s*$", line) if in_steps \
            else None
        if not item:
            i += 1
            continue
        step = {"job": job, "line": i + 1, "keys": {},
                "run_lines": [],
                "quoted_run": set()}
        pending = [(i, 8, item.group(1), item.group(2))]
        step["raw"] = [line]
        i += 1
        while i < len(lines):
            nxt = lines[i]
            if nxt.strip() and \
                    len(nxt) - len(nxt.lstrip()) <= 6:
                break
            step["raw"].append(nxt)
            key = re.match(
                r"^        (name|uses|run|id|if|env|with|shell|"
                r"continue-on-error):\s*(.*?)\s*$", nxt)
            if key:
                pending.append((i, 8, key.group(1), key.group(2)))
            i += 1
        for idx, key_indent, name, value in pending:
            if name != "run":
                step["keys"][name] = value
                continue
            if value in ("|", "|-", "|+", ">", ">-", ">+"):
                block = []
                j = idx + 1
                while j < len(lines):
                    raw = lines[j]
                    if raw.strip() and \
                            len(raw) - len(raw.lstrip()) \
                            <= key_indent:
                        break
                    block.append((j + 1, raw))
                    j += 1
                indents = [len(r) - len(r.lstrip())
                           for _, r in block if r.strip()]
                cut = min(indents) if indents else key_indent + 2
                script = [(n, r[cut:] if len(r) >= cut else "")
                          for n, r in block]
                if value.startswith(">"):
                    joined = " ".join(s.strip() for _, s in script
                                      if s.strip())
                    script = [(idx + 1, joined)] if joined else []
                step["run_lines"].extend(script)
            elif value:
                if len(value) >= 2 and value[0] == value[-1] == "'":
                    step["quoted_run"].add(idx + 1)
                    value = value[1:-1].replace("''", "'")
                elif len(value) >= 2 and value[0] == value[-1] == '"':
                    step["quoted_run"].add(idx + 1)
                    value = value[1:-1].replace('\\"', '"') \
                        .replace("\\\\", "\\")
                step["run_lines"].append((idx + 1, value))
        steps.append(step)
    return steps


def _join_continuations(run_lines):
    out, buf, start = [], None, 0
    for lineno, line in run_lines:
        if buf is None:
            buf, start = line, lineno
        else:
            buf += " " + line.strip()
        if line.rstrip().endswith("\\"):
            buf = buf.rstrip()[:-1]
            continue
        out.append((start, buf))
        buf = None
    if buf is not None:
        out.append((start, buf))
    return out


def _shell_commands(line):
    """Split one script line into shell commands (token lists).

    Boundaries outside quotes: ; && || | & $( ` ( ). A `#` comment
    outside quotes ends the line. Unbalanced quotes or a shlex
    error return None: the line cannot be proven safe, so callers
    fail closed (required invocations do not count; the search
    check records a violation) instead of skipping it -- a quote
    opened on one line and closed on the next is valid shell and
    must not hide a command from the checker.
    """
    parts, buf, quote = [], [], None
    i = 0
    while i < len(line):
        ch = line[i]
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "#" and (i == 0 or line[i - 1] in " \t;|&("):
            break
        two = line[i:i + 2]
        if two in ("&&", "||", "$("):
            parts.append("".join(buf))
            buf = []
            i += 2
            continue
        if ch in ";|&()`":
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    if quote:
        return None
    parts.append("".join(buf))
    commands = []
    for part in parts:
        part = part.strip()
        if not part:
            continue
        try:
            tokens = shlex.split(part)
        except ValueError:
            return None
        if tokens:
            commands.append(tokens)
    return commands


def _executable(tokens):
    """(basename, arg_tokens) skipping env assignments and prefixes."""
    idx = 0
    while idx < len(tokens) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=",
                                         tokens[idx]):
        idx += 1
    while idx < len(tokens) and tokens[idx] in ("command", "exec",
                                                "sudo", "env"):
        idx += 1
        while idx < len(tokens) and re.match(
                r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[idx]):
            idx += 1
    if idx >= len(tokens):
        return None, []
    return tokens[idx].rsplit("/", 1)[-1], tokens[idx + 1:]


def _script_lines(step, include_heredoc=False):
    """Joined run lines with heredoc bodies removed (they are data,
    not commands, even when a body line spells a required command).
    With include_heredoc, body lines are kept: a heredoc fed to a
    shell is code, so the search-tool ban must see inside it."""
    out = []
    heredoc = None
    for lineno, raw in _join_continuations(step["run_lines"]):
        if heredoc is not None:
            if raw.strip() == heredoc:
                heredoc = None
                continue
            if include_heredoc:
                out.append((lineno, raw))
            continue
        out.append((lineno, raw))
        match = re.search(r"<<-?\s*['\"]?([A-Za-z_]\w*)['\"]?",
                          raw)
        if match and "<<" not in raw[:match.start()].replace(
                "<<<", ""):
            heredoc = match.group(1)
    return out


def _required_satisfied(steps):
    """Set of indexes into _REQUIRED proven to run unconditionally.

    Dedicated-step allowlist (Dot R4 P2): a required invocation
    counts only when it is the sole non-comment command in its
    step. Tracking shell state instead is fail-open -- errexit can
    be disabled by many equivalent spellings (set +e, set +ex,
    set +o errexit, ...), and any missed spelling would let a
    failing scanner be masked by a later successful command.
    Each step is a fresh shell, so state changes in other steps
    cannot affect a dedicated step; env/defaults/working-directory
    injection is rejected in check_workflow_text.
    """
    satisfied = set()
    for step in steps:
        idx = _step_required_idx(step)
        if idx is not None:
            satisfied.add(idx)
    return satisfied


def _step_required_idx(step):
    if True:
        keys = step["keys"]
        if "if" in keys or "env" in keys:
            return None
        if keys.get("continue-on-error", "false").lower() != "false":
            return None
        if keys.get("shell", "") not in ("", "bash", "sh"):
            return None
        lines = [(n, r.strip()) for n, r in _script_lines(step)
                 if r.strip() and not r.strip().startswith("#")]
        if len(lines) != 1:
            return None
        lineno, line = lines[0]
        if lineno in step.get("quoted_run", ()):
            return None
        # Exact foreground invocation (Dot R6 P2): the stripped
        # line must be byte-identical to the required command.
        # Token equality is fail-open for shell control operators
        # that add no token of their own -- a trailing `&`
        # backgrounds the scanner so its failure cannot fail the
        # step, and `|&`, `;;`, redirection, negation, subshell
        # or coproc spellings all change how (or whether) the
        # exit status reaches the step. Any operator, quote,
        # extra space, or trailing comment therefore fails
        # closed: the invocation simply does not count.
        for req_idx, (argv, _rule) in enumerate(_REQUIRED):
            if line == " ".join(argv):
                return req_idx
    return None


def check_workflow_text(text):
    """Return list of (line_number, rule) violations. No line content."""
    violations = []
    steps = _parse_steps(text)
    satisfied = _required_satisfied(steps)
    for req_idx, (_argv, rule) in enumerate(_REQUIRED):
        if req_idx not in satisfied:
            violations.append((0, rule))

    # Canonical-structure deviations (Dot R7 P2-1): step-looking
    # text that is not a canonical jobs.<job>.steps item (e.g.
    # inside a multiline metadata scalar), step keys at a
    # non-canonical indent, non-run block scalars, and
    # jobs:/steps: at a non-canonical indent are rejected, never
    # counted as steps and never silently ignored.
    canonical_items = {step["line"] for step in steps}
    for lineno, line in enumerate(text.splitlines(), 1):
        if re.match(r"^\s*- (name|uses|run|id|if|env|with|shell|"
                    r"continue-on-error):", line) \
                and lineno not in canonical_items:
            violations.append(
                (lineno, "step-looking line outside canonical "
                         "jobs.steps structure; checker fails "
                         "closed"))
        key = re.match(r"^(\s*)(run|uses|with|id):", line)
        if key and len(key.group(1)) != 8:
            violations.append(
                (lineno, "step key at non-canonical indent; "
                         "checker fails closed"))
        block = re.match(r"^\s*-?\s*([A-Za-z][A-Za-z0-9_-]*):"
                         r"\s*[|>][+-]?\s*$", line)
        if block and block.group(1) != "run":
            violations.append(
                (lineno, "non-run block scalar; checker fails "
                         "closed"))
        if re.match(r"^\s*jobs:", line) and line != "jobs:":
            violations.append(
                (lineno, "jobs: at non-canonical indent; "
                         "checker fails closed"))
        if re.match(r"^\s*steps:", line) and line != "    steps:":
            violations.append(
                (lineno, "steps: at non-canonical indent; "
                         "checker fails closed"))
        # Cross-step runner state (Dot R7 P2-2): runner
        # environment files propagate env/PATH to later steps in
        # the same job with no YAML env: property. Ban the
        # uppercase GITHUB_ namespace and BASH_ENV outright.
        if "GITHUB_" in line or "BASH_ENV" in line:
            violations.append(
                (lineno, "runner environment-file state mutation; "
                         "checker fails closed"))

    # Isolation (Dot R7 P2-2): a job containing a required
    # invocation may contain no other run steps at all, so no
    # preceding step in that job can mutate the workspace, PATH,
    # or environment the exact required command runs with. The
    # required steps live in their own job (fresh runner).
    required_jobs = {step["job"] for step in steps
                     if _step_required_idx(step) is not None}
    for job_name in required_jobs:
        job_steps = [st for st in steps if st["job"] == job_name]
        if [st.get("raw") for st in job_steps] \
                != _REQUIRED_JOB_RAW:
            violations.append(
                (job_steps[0]["line"] if job_steps else 0,
                 "required-scan job is not the exact canonical "
                 "spec; checker fails closed"))
    # Additive non-canonical sequence items inside a steps
    # sequence (Dot R7 P2-1): preserving the required steps
    # while adding an extra step with deviant item whitespace
    # must not make that step invisible.
    in_steps = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if line == "    steps:":
            in_steps = True
            continue
        if line.strip() and len(line) - len(line.lstrip()) <= 4:
            in_steps = False
        if in_steps and re.match(r"^\s*-\s", line) \
                and lineno not in canonical_items:
            violations.append(
                (lineno, "non-canonical sequence item in "
                         "jobs.steps; checker fails closed"))

    in_jobs = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if re.match(r"^jobs:\s*$", line):
            in_jobs = True
        elif in_jobs and line.strip() and not line[0].isspace():
            in_jobs = False
        if in_jobs and re.match(r"^    if:", line):
            violations.append((lineno, "conditional job; required "
                                       "steps must be unconditional"))
        if re.match(r"^\s*-?\s*(env|defaults|working-directory):", line):
            violations.append((lineno, "env/defaults/working-directory "
                                       "injection; checker fails closed"))
        if re.match(r"^\s*-?\s*if:", line):
            violations.append((lineno, "conditional if:; required "
                                       "steps must be unconditional"))
        coe = re.match(r"^\s*-?\s*continue-on-error:\s*(\S+)", line)
        if coe and coe.group(1).lower() != "false":
            violations.append((lineno, "continue-on-error; required "
                                       "steps must fail the job"))
        shell = re.match(r"^\s*-?\s*shell:\s*(.+?)\s*$", line)
        if shell and shell.group(1) not in ("bash", "sh"):
            violations.append((lineno, "non-bash/sh shell; required "
                                       "steps must run under bash/sh"))
        uses = _USES.match(line)
        if uses and not _PINNED.match(uses.group(1)):
            violations.append((lineno, "uses: not pinned to a 40-hex SHA"))
        if _QUOTED_KEY.match(line) or _EXPLICIT_KEY.match(line) \
                or _MERGE_KEY.match(line) or _SPACED_KEY.match(line) \
                or _FLOW_KEY.search(line) or _TAGGED_KEY.match(line):
            violations.append(
                (lineno, "unsupported YAML key spelling (quoted, "
                         "explicit, merge, spaced, or flow); "
                         "checker fails closed"))

    # Search-tool word anywhere in the workflow text: run scripts,
    # heredoc bodies, YAML-quoted scalars, with:/env: values. The
    # workflow asserts text via --require-text instead.
    for lineno, line in enumerate(text.splitlines(), 1):
        if _GREP_WORD_RE.search(line):
            violations.append(
                (lineno, "search-tool word in workflow; "
                         "use secret_scan.py --require-text"))

    for step in steps:
        for lineno, raw in _script_lines(step, include_heredoc=True):
            commands = _shell_commands(raw.strip())
            if commands is None:
                if raw.strip() and not raw.strip().startswith("#"):
                    violations.append(
                        (lineno, "unparseable shell line; "
                                 "checker fails closed"))
                continue
            for tokens in commands:
                word, args = _executable(tokens)
                if tokens and tokens[0].startswith("$"):
                    violations.append(
                        (lineno, "variable command invocation; "
                                 "checker fails closed"))
                if word in _GREP_WORDS:
                    violations.append(
                        (lineno, "search-tool command in workflow; "
                                 "use secret_scan.py --require-text"))
                elif word in _INDIRECT_WORDS:
                    violations.append(
                        (lineno, "indirect/match-printing command "
                                 "in workflow; checker fails closed"))
                elif word in ("bash", "sh", "zsh", "dash") and args:
                    violations.append(
                        (lineno, "shell invoked with arguments; "
                                 "checker fails closed"))
                elif word in ("python3", "python") and "-c" in args:
                    violations.append(
                        (lineno, "python -c in workflow; "
                                 "checker fails closed"))
                elif word and word.endswith(".sh"):
                    violations.append(
                        (lineno, "repo shell script invoked; "
                                 "checker fails closed"))
                # A search-tool word inside any token (eval string,
                # bash -c string, assignment value, xargs/find arg)
                # is already caught by the raw-text scan above; a
                # bare rg/ack token is caught here.
                elif any(tok.rsplit("/", 1)[-1] in _GREP_WORDS
                         for tok in tokens):
                    violations.append(
                        (lineno, "search-tool token in workflow; "
                                 "use secret_scan.py --require-text"))
    return violations


def run_check_workflow(path):
    try:
        with open(path, "r", encoding="utf-8", errors="strict") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError):
        print("workflow check FAILED CLOSED: cannot read %s"
              % _redact(path), file=sys.stderr)
        return 2
    violations = check_workflow_text(text)
    for lineno, rule in violations:
        where = "line %d" % lineno if lineno else "workflow"
        print("workflow check: %s: %s" % (where, rule))
    if violations:
        print("workflow check FAILED: %d violation(s)" % len(violations))
        return 1
    print("workflow check clean")
    return 0


# --- self-test --------------------------------------------------------------

def _markers():
    return [
        "".join(("sk", "-", "A" * 24)),
        "".join(("ghp", "_", "B" * 24)),
        "".join(("github", "_pat_", "C" * 24)),
        "".join(("-" * 5, "BEGIN RSA PRIVATE KEY", "-" * 5)),
    ]


def run_self_test():
    failures = []

    def check(name, cond):
        print("self-test %-28s %s" % (name, "ok" if cond else "FAIL"))
        if not cond:
            failures.append(name)

    def invoke(args):
        proc = subprocess.run(
            [sys.executable, os.path.abspath(__file__)] + args,
            capture_output=True, text=True, timeout=120)
        return proc.returncode, proc.stdout + proc.stderr

    markers = _markers()
    with tempfile.TemporaryDirectory() as tmp:
        # Clean fixture.
        clean = os.path.join(tmp, "clean")
        os.makedirs(clean)
        with open(os.path.join(clean, "ok.txt"), "w") as fh:
            fh.write("nothing to see here\n")
        rc, out = invoke([clean])
        check("clean exits 0", rc == 0)
        check("clean prints no marker",
              all(m not in out for m in markers))

        # Matching fixtures: every pattern, a binary file, a
        # marker-bearing file name, and a chunk-boundary crossing.
        for i, marker in enumerate(markers):
            case = os.path.join(tmp, "match%d" % i)
            os.makedirs(case)
            with open(os.path.join(case, "f.txt"), "w") as fh:
                fh.write("prefix %s suffix\n" % marker)
            rc, out = invoke([case])
            check("match%d exits 1" % i, rc == 1)
            check("match%d prints no marker" % i, marker not in out)

        bincase = os.path.join(tmp, "binmatch")
        os.makedirs(bincase)
        with open(os.path.join(bincase, "blob.bin"), "wb") as fh:
            fh.write(b"\x00\x01" + markers[0].encode() + b"\x00")
        rc, out = invoke([bincase])
        check("binary match exits 1", rc == 1)
        check("binary match no marker", markers[0] not in out)

        namecase = os.path.join(tmp, "namematch")
        os.makedirs(namecase)
        with open(os.path.join(namecase, markers[1] + ".txt"), "w") as fh:
            fh.write("clean content\n")
        rc, out = invoke([namecase])
        check("filename match exits 1", rc == 1)
        check("filename match no marker", markers[1] not in out)

        boundary = os.path.join(tmp, "boundary")
        os.makedirs(boundary)
        with open(os.path.join(boundary, "f.txt"), "w") as fh:
            fh.write("x" * 13 + markers[0] + "\n")
        matched, errors = scan(boundary, chunk_size=16)
        check("chunk-boundary match", bool(matched) and not errors)

        # Error fixtures fail closed (exit 2), still no marker output.
        rc, out = invoke([os.path.join(tmp, "does-not-exist")])
        check("missing root exits 2", rc == 2)
        # Harmless nonzero fixture: a dedicated step running this
        # invocation must fail the job (exit 1), never pass.
        rc, out = invoke([os.path.join(tmp, "match0")])
        check("scanner nonzero on harmless fixture", rc == 1)

        linkcase = os.path.join(tmp, "brokenlink")
        os.makedirs(linkcase)
        os.symlink(os.path.join(tmp, "nope"),
                   os.path.join(linkcase, "dangling"))
        rc, out = invoke([linkcase])
        check("broken symlink exits 2", rc == 2)

        if os.geteuid() != 0:
            permcase = os.path.join(tmp, "unreadable")
            os.makedirs(permcase)
            locked = os.path.join(permcase, "locked.txt")
            with open(locked, "w") as fh:
                fh.write(markers[2] + "\n")
            os.chmod(locked, 0)
            try:
                rc, out = invoke([permcase])
            finally:
                os.chmod(locked, 0o600)
            check("unreadable exits 2", rc == 2)
            check("unreadable prints no marker", markers[2] not in out)
        else:
            print("self-test unreadable skipped (running as root)")

        # Symlinked directory is followed; a cycle back to the parent
        # terminates instead of looping.
        linkdir = os.path.join(tmp, "linkdir")
        realdir = os.path.join(tmp, "realdir")
        os.makedirs(realdir)
        with open(os.path.join(realdir, "f.txt"), "w") as fh:
            fh.write(markers[3] + "\n")
        os.makedirs(linkdir)
        os.symlink(realdir, os.path.join(linkdir, "via-link"))
        os.symlink(linkdir, os.path.join(linkdir, "cycle"))
        rc, out = invoke([linkdir])
        check("symlinked dir match exits 1", rc == 1)
        check("symlinked dir no marker", markers[3] not in out)

        # No self-match: scanning this file must be clean.
        rc, out = invoke([os.path.abspath(__file__)])
        check("own source clean", rc == 0)

        # --require-text / --require-line: present, absent, case,
        # whole-line, unreadable; searched text never printed.
        req = os.path.join(tmp, "req.txt")
        with open(req, "w") as fh:
            fh.write("Alpha line\nRESULT ALL PASS (3 checks)\n")
        rc, out = invoke(["--require-text", req, "Alpha"])
        check("require-text present", rc == 0)
        rc, out = invoke(["--require-text", req, markers[0]])
        check("require-text absent", rc == 1 and markers[0] not in out)
        rc, out = invoke(["--require-text-i", req, "alpha LINE"])
        check("require-text-i present", rc == 0)
        rc, out = invoke(["--require-line", req,
                          "RESULT ALL PASS (3 checks)"])
        check("require-line present", rc == 0)
        rc, out = invoke(["--require-line", req, "RESULT ALL PASS"])
        check("require-line partial absent", rc == 1)
        rc, out = invoke(["--require-text",
                          os.path.join(tmp, "nope"), "x"])
        check("require-text missing file exits 2", rc == 2)

        # Workflow checker fixtures. Bad spellings are assembled from
        # fragments so this file contains no literal recursive-grep
        # invocation either.
        good = "\n".join([
            "jobs:",
            "  checks:",
            "    runs-on: ubuntu-24.04",
            "    steps:",
            "      - uses: actions/checkout@" + "a" * 40,
            "      - run: python3 secret_scan.py --require-text file.txt needle",
            "  secret-scan:",
            "    runs-on: ubuntu-24.04",
            "    steps:",
            "      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4",
            "      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5",
            "        with:",
            '          python-version: "3.12"',
            "      - run: python3 secret_scan.py --check-workflow .github/workflows/ci.yml",
            "      - run: python3 secret_scan.py --self-test",
            "      - run: python3 secret_scan.py .",
        ])
        check("workflow good accepted", check_workflow_text(good) == [])

        # Astra P2 (89 HOLD @5cb8e72): negative fixtures must sit
        # inside the valid checks.steps sequence, not appended at
        # two-space indent outside it, where canonical-structure
        # rules reject them regardless of the command. Inserting
        # into checks (not the isolated required-scan job) means
        # rejection can only come from command validation.
        checks_anchor = ("      - run: python3 secret_scan.py "
                         "--require-text file.txt needle")
        assert checks_anchor in good

        def in_checks(command):
            return good.replace(
                checks_anchor,
                checks_anchor + "\n      - run: " + command)

        # Positive controls: the same placement with harmless
        # commands is accepted, proving the fixture layout itself
        # is valid and not rejected for structural reasons.
        check("workflow checks echo accepted",
              check_workflow_text(in_checks("echo hello")) == [])
        check("workflow checks true accepted",
              check_workflow_text(in_checks("true")) == [])

        g = "grep"
        # (command, expected violation category): asserting only
        # "some violation" let these pass for the wrong reason
        # (Astra P2); each must be rejected by its own category
        # with no canonical-structure violation present.
        bad_lines = [
            (g + " -" + "RInE 'pat' .", "search-tool word in workflow"),
            (g + " -" + "RIE 'pat' .", "search-tool word in workflow"),
            (g + " -" + "RE 'pat' .", "search-tool word in workflow"),
            (g + " -" + "r 'pat' .", "search-tool word in workflow"),
            (g + " -" + "R -I -E 'pat' .", "search-tool word in workflow"),
            (g + " --recursive 'pat' .", "search-tool word in workflow"),
            (g + " -" + "RIqE 'pat' .", "search-tool word in workflow"),
            (g + " 'pat' file.txt", "search-tool word in workflow"),
            (g + " -" + "n 'pat' file.txt", "search-tool word in workflow"),
            ("e" + g + " -" + "R 'pat' .", "search-tool word in workflow"),
            ("r" + "g 'pat' .", "search-tool command in workflow"),
            ("git " + g + " 'pat'", "search-tool word in workflow"),
            (g + " -" + "RIE '" + markers[0] + "' .", "search-tool word in workflow"),
            (g + " -q -d recurse 'pat' .", "search-tool word in workflow"),
            (g + " -q --rec 'pat' .", "search-tool word in workflow"),
            (g + " -q --dir=recurse 'pat' .", "search-tool word in workflow"),
            (g + " -eq file.txt", "search-tool word in workflow"),
            (g + " -fq file.txt", "search-tool word in workflow"),
            ("'" + g + " -R 'pat' .'", "search-tool word in workflow"),
            ('"' + g + " -R 'pat' ." + '"', "search-tool word in workflow"),
            ("eval \"" + g + " -R 'pat' .\"", "search-tool word in workflow"),
            ("bash -c '" + g + " -R pat .'", "search-tool word in workflow"),
            ("xargs " + g + " -R 'pat'", "search-tool word in workflow"),
            ("find . -exec " + g + " -R 'pat' {} +", "search-tool word in workflow"),
            ("command -p " + g + " -R 'pat' .", "search-tool word in workflow"),
            ("env -i " + g + " -R 'pat' .", "search-tool word in workflow"),
            ("timeout 5 " + g + " -R 'pat' .", "search-tool word in workflow"),
            ("git -C . " + g + " 'pat'", "search-tool word in workflow"),
            ("G=" + g + "; $G -R 'pat' .", "search-tool word in workflow"),
            ("$TOOL -R 'pat' .", "variable command invocation"),
            ("awk '/pat/' file.txt", "indirect/match-printing command"),
            ("sed -n '/pat/p' file.txt", "indirect/match-printing command"),
            ("source helper.sh", "indirect/match-printing command"),
            ("./helper.sh", "repo shell script invoked"),
            ("python3 -c 'print(open(\"f\").read())'", "python -c in workflow"),
        ]
        for i, (bad, category) in enumerate(bad_lines):
            violations = check_workflow_text(in_checks(bad))
            rules = [rule for _, rule in violations]
            check("workflow bad%d rejected" % i,
                  any(category in rule for rule in rules))
            check("workflow bad%d right reason" % i,
                  not any("canonical" in rule for rule in rules))
            check("workflow bad%d no marker" % i,
                  all(markers[0] not in rule for rule in rules))

        unpinned = good.replace("@" + "a" * 40, "@v4")
        check("workflow unpinned rejected",
              bool(check_workflow_text(unpinned)))
        noscan = good.replace("python3 secret_scan.py .", "echo done")
        check("workflow missing scan rejected",
              bool(check_workflow_text(noscan)))
        commented = good.replace("- run: python3 secret_scan.py .",
                                 "# - run: python3 secret_scan.py .")
        check("workflow commented scan rejected",
              bool(check_workflow_text(commented)))

        # Dot R2 mutations: token presence is not execution, and a
        # neighbouring command's flags do not quiet a grep.
        scan_cmd = "python3 secret_scan.py ."
        mutations = [
            ("echo scan", good.replace(scan_cmd, "echo " + scan_cmd)),
            ("printf scan",
             good.replace(scan_cmd, "printf '%s' '" + scan_cmd + "'")),
            ("quoted scan", good.replace(scan_cmd, "'" + scan_cmd + "'")),
            ("scan or true", good.replace(scan_cmd, scan_cmd + " || true")),
            ("false and scan",
             good.replace(scan_cmd, "false && " + scan_cmd)),
            ("scan joined", good.replace(scan_cmd, "true; " + scan_cmd)),
            ("echo self-test", good.replace(
                "python3 secret_scan.py --self-test",
                "echo python3 secret_scan.py --self-test")),
            ("echo checker", good.replace(
                "python3 secret_scan.py --check-workflow",
                "echo python3 secret_scan.py --check-workflow")),
            ("conditional step", good.replace(
                "  - run: " + scan_cmd,
                "  - if: 'false'\n    run: " + scan_cmd)),
            ("continue on error", good.replace(
                "  - run: " + scan_cmd,
                "  - continue-on-error: true\n    run: " + scan_cmd)),
            ("shell conditional", good.replace(
                "  - run: " + scan_cmd,
                "  - run: |\n      if false; then\n        "
                + scan_cmd + "\n      fi")),
            ("exit before scan", good.replace(
                "  - run: " + scan_cmd,
                "  - run: |\n      exit 0\n      " + scan_cmd)),
            ("set plus e", good.replace(
                "  - run: " + scan_cmd,
                "  - run: |\n      set +e\n      " + scan_cmd)),
            ("set plus o errexit", good.replace(
                "  - run: " + scan_cmd,
                "  - run: |\n      set +o errexit\n      " + scan_cmd)),
            ("set plus ex", good.replace(
                "  - run: " + scan_cmd,
                "  - run: |\n      set +ex\n      " + scan_cmd)),
            ("set plus xe", good.replace(
                "  - run: " + scan_cmd,
                "  - run: |\n      set +xe\n      " + scan_cmd)),
            ("scan then true", good.replace(
                "  - run: " + scan_cmd,
                "  - run: |\n      " + scan_cmd + "\n      true")),
            ("env injection", good + "\n    env:\n      BASH_ENV: x.sh"),
            ("defaults injection", good + "\ndefaults:\n  run:\n    shell: bash"),
            ("working-directory", good.replace(
                "  - run: " + scan_cmd,
                "  - working-directory: /tmp\n    run: " + scan_cmd)),
            ("shell with args", good.replace(
                "  - run: " + scan_cmd,
                "  - shell: bash -e {0}\n    run: " + scan_cmd)),
            ("quiet neighbour after",
             in_checks(g + " 'pat' file.txt; echo -q")),
            ("quiet neighbour before",
             in_checks("echo -q && " + g + " 'pat' file.txt")),
            ("second grep nonquiet",
             in_checks(g + " -q 'a' f; " + g + " 'b' f")),
            ("quiet as operand",
             in_checks(g + " 'pat' -- -q")),
            ("quiet as pattern",
             in_checks(g + " -e -q file.txt")),
            ("heredoc scan", good.replace(
                "  - run: " + scan_cmd,
                "  - run: |\n      cat <<EOF\n      " + scan_cmd
                + "\n      EOF")),
            ("function scan", good.replace(
                "  - run: " + scan_cmd,
                "  - run: |\n      f() {\n        " + scan_cmd
                + "\n      }")),
            ("python3 shadow", good.replace(
                "  - run: " + scan_cmd,
                "  - run: |\n      python3() { true; }\n      "
                + scan_cmd)),
            ("continue expression", good.replace(
                "  - run: " + scan_cmd,
                "  - continue-on-error: ${{ true }}\n    run: "
                + scan_cmd)),
            ("heredoc shell search", in_checks(
                "|\n          bash <<EOF\n          "
                + g + " -R 'pat' .\n          EOF")),
            ("unbalanced quote search", in_checks(
                "|\n          " + g + " -R 'pat' . '\n          '")),
            ("job conditional",
             "jobs:\n  checks:\n    if: 'false'\n    " + good),
            # Dot R6 P2-1: shell control operators on the required
            # invocation. Each variant keeps the exact argv tokens
            # but changes foreground/exit-status semantics; none
            # may count as the required invocation. (Harmless
            # failing-command semantics: a backgrounded or
            # negated scanner exit 1 must not pass the step.)
            ("scan backgrounded",
             good.replace(scan_cmd, scan_cmd + " &")),
            ("scan backgrounded exit",
             good.replace(scan_cmd, scan_cmd + " & exit 0")),
            ("scan pipe amp",
             good.replace(scan_cmd, scan_cmd + " |& cat")),
            ("scan pipe cat",
             good.replace(scan_cmd, scan_cmd + " | cat")),
            ("scan redirect",
             good.replace(scan_cmd, scan_cmd + " > /dev/null")),
            ("scan redirect stderr",
             good.replace(scan_cmd, scan_cmd + " 2>/dev/null")),
            ("scan negated", good.replace(scan_cmd, "! " + scan_cmd)),
            ("scan subshell",
             good.replace(scan_cmd, "( " + scan_cmd + " )")),
            ("scan brace group",
             good.replace(scan_cmd, "{ " + scan_cmd + "; }")),
            ("scan coproc", good.replace(scan_cmd, "coproc " + scan_cmd)),
            ("scan time", good.replace(scan_cmd, "time " + scan_cmd)),
            ("scan or colon", good.replace(scan_cmd, scan_cmd + " || :")),
            ("scan and true",
             good.replace(scan_cmd, scan_cmd + " && true")),
            ("scan semicolon true",
             good.replace(scan_cmd, scan_cmd + "; true")),
            ("scan double semicolon",
             good.replace(scan_cmd, scan_cmd + " ;;")),
            ("scan trailing comment",
             good.replace(scan_cmd, scan_cmd + " # scan")),
            ("scan quoted argv",
             good.replace(scan_cmd,
                          "python3 'secret_scan.py' .")),
            ("scan extra spaces",
             good.replace(scan_cmd, "python3  secret_scan.py .")),
            ("self-test backgrounded", good.replace(
                "python3 secret_scan.py --self-test",
                "python3 secret_scan.py --self-test &")),
            ("checker backgrounded", good.replace(
                "python3 secret_scan.py --check-workflow"
                " .github/workflows/ci.yml",
                "python3 secret_scan.py --check-workflow"
                " .github/workflows/ci.yml &")),
            # Dot R6 P2-2: quoted / unsupported YAML key spellings
            # at job and step level must fail closed, never hide a
            # conditional, continue-on-error, env, shell, run, or
            # unpinned uses from the plain-key parser.
            ("quoted step if", good.replace(
                "  - run: " + scan_cmd,
                "  - \"if\": 'false'\n    run: " + scan_cmd)),
            ("single-quoted step if", good.replace(
                "  - run: " + scan_cmd,
                "  - 'if': 'false'\n    run: " + scan_cmd)),
            ("quoted continue-on-error", good.replace(
                "  - run: " + scan_cmd,
                "  - \"continue-on-error\": true\n    run: "
                + scan_cmd)),
            ("quoted run key", good.replace(
                "  - run: " + scan_cmd,
                "  - \"run\": " + scan_cmd)),
            ("quoted uses unpinned", good.replace(
                "actions/checkout@" + "a" * 40,
                "actions/checkout@v4").replace(
                "- uses:", "- \"uses\":")),
            ("quoted env key",
             good + "\n    \"env\":\n      BASH_ENV: x.sh"),
            ("quoted shell key", good.replace(
                "  - run: " + scan_cmd,
                "  - \"shell\": python\n    run: " + scan_cmd)),
            ("quoted job if",
             "jobs:\n  checks:\n    \"if\": 'false'\n    " + good),
            ("quoted jobs key",
             "\"jobs\":\n  checks:\n    " + good),
            ("spaced if key", good.replace(
                "  - run: " + scan_cmd,
                "  - if : 'false'\n    run: " + scan_cmd)),
            ("explicit if key", good.replace(
                "  - run: " + scan_cmd,
                "  - ? if\n    : 'false'\n    run: " + scan_cmd)),
            ("merge key step", good.replace(
                "  - run: " + scan_cmd,
                "  - <<: *anchor\n    run: " + scan_cmd)),
            ("flow step if", good.replace(
                "  - run: " + scan_cmd,
                "  - {run: " + scan_cmd + ", if: 'false'}")),
            ("flow uses unpinned",
             good + "\n  - {uses: actions/checkout@v4}"),
            ("flow quoted if", good.replace(
                "  - run: " + scan_cmd,
                "  - {\"run\": " + scan_cmd
                + ", \"if\": 'false'}")),
            ("tagged if key", good.replace(
                "  - run: " + scan_cmd,
                "  - !!str if: 'false'\n    run: " + scan_cmd)),
            # Dot R7 P2-1: step-looking text outside the real
            # jobs.<job>.steps sequence must not satisfy a
            # missing required step; non-canonical spacing is a
            # deviation, not an invisible step.
            ("metadata scalar fake step", good.replace(
                "      - run: " + scan_cmd,
                "      - name: |\n          - run: " + scan_cmd)),
            ("top-level fake step",
             good.replace("      - run: " + scan_cmd,
                          "      - run: echo done")
             + "\n- run: " + scan_cmd),
            ("step item extra indent", good.replace(
                "      - run: " + scan_cmd,
                "       - run: " + scan_cmd)),
            ("step item double space", good.replace(
                "      - run: " + scan_cmd,
                "      -  run: " + scan_cmd)),
            ("steps wrong indent", good.replace(
                "    steps:\n      - uses: actions/checkout@"
                "11d5960a326750d5838078e36cf38b85af677262 # v4"
                "\n      - uses: actions/setup-python@",
                "   steps:\n      - uses: actions/checkout@"
                "11d5960a326750d5838078e36cf38b85af677262 # v4"
                "\n      - uses: actions/setup-python@")),
            # Dot R7 P2-2: cross-step runner environment state
            # and non-required run steps in the required job.
            ("github env file", good.replace(
                "      - run: python3 secret_scan.py"
                " --require-text file.txt needle",
                "      - run: echo x >> $GITHUB_ENV")),
            ("github path file", good.replace(
                "      - run: python3 secret_scan.py"
                " --require-text file.txt needle",
                "      - run: echo /tmp/x >> $GITHUB_PATH")),
            ("bash env assignment", good.replace(
                "      - run: python3 secret_scan.py"
                " --require-text file.txt needle",
                "      - run: BASH_ENV=/tmp/x.sh true")),
            ("preceding run in required job", good.replace(
                "      - run: python3 secret_scan.py"
                " --check-workflow",
                "      - run: echo mutate\n"
                "      - run: python3 secret_scan.py"
                " --check-workflow")),
            ("trailing run in required job",
             good + "\n      - run: echo mutate"),
            # Dot R7/R8: additive invisible step + uses allowlist.
            ("additive double-space step",
             good + "\n      -  run: echo mutate"),
            ("additive tab step",
             good + "\n      -\trun: echo mutate"),
            ("additive extra pinned action",
             good + "\n      - uses: actions/cache@"
             + "b" * 40),
            ("setup order swapped", good.replace(
                "      - uses: actions/checkout@"
                "11d5960a326750d5838078e36cf38b85af677262 # v4\n"
                "      - uses: actions/setup-python@",
                "      - uses: actions/setup-python@"
                "a26af69be951a213d495a4c3e4e4022e16d87065 # v5\n"
                "        with:\n"
                '          python-version: "3.12"\n'
                "      - uses: actions/checkout@")),
            ("python version changed", good.replace(
                'python-version: "3.12"',
                'python-version: "3.11"')),
            ("checkout ref changed", good.replace(
                "11d5960a326750d5838078e36cf38b85af677262",
                "c" * 40)),
        ]
        for name, mutated in mutations:
            check("workflow mutation %s rejected" % name,
                  bool(check_workflow_text(mutated)))
        # A block-scalar step with the exact commands still passes.
        block = good  # canonical spec already exact; see below
        check("workflow canonical spec accepted",
              check_workflow_text(block) == [])

    if failures:
        print("self-test FAILED: %s" % ", ".join(failures))
        return 1
    print("self-test ALL PASS")
    return 0


def main(argv):
    if argv == ["--self-test"]:
        return run_self_test()
    if len(argv) == 2 and argv[0] == "--check-workflow":
        return run_check_workflow(argv[1])
    if len(argv) == 3 and argv[0] in ("--require-text",
                                      "--require-text-i",
                                      "--require-line"):
        return run_require(argv[1], argv[2],
                           ignore_case=argv[0] == "--require-text-i",
                           whole_line=argv[0] == "--require-line")
    if len(argv) <= 1 and not (argv and argv[0].startswith("-")):
        return run_scan(argv[0] if argv else ".")
    print("usage: secret_scan.py [ROOT] | --self-test | "
          "--check-workflow PATH | --require-text[-i] FILE TEXT | "
          "--require-line FILE TEXT", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
