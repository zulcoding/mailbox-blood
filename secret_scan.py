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
    self-match) and rejects: any `uses:` not pinned to a full 40-hex
    commit SHA, a missing scanner/self-test invocation, and any
    grep-family invocation that is recursive (any flag spelling:
    combined, separate, or long form) or not quiet. Recursive search
    belongs here, not in shell, so no flag spelling can reintroduce
    match printing. Checker messages carry rule + line number only,
    never the offending line's content.

Scope matches the previous grep scan: `.git` is skipped, and the two
build artifacts `blood.tar.gz` (checksummed download) and
`mailbox-blood` (compiled binary) are skipped by basename. Everything
else is scanned, including binary files (stronger than grep -I, which
silently skipped binaries) and file names.

Usage:
  python3 secret_scan.py [ROOT]            scan ROOT (default ".")
  python3 secret_scan.py --self-test       synthetic fixture tests
  python3 secret_scan.py --check-workflow .github/workflows/ci.yml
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


# --- workflow checker -------------------------------------------------------

_GREP_WORDS = {"grep", "egrep", "fgrep", "rg", "ripgrep"}
_FLAG_CLUSTER = re.compile(r"^-([A-Za-z]+)$")
_USES = re.compile(r"^\s*-?\s*uses:\s*(\S+)\s*(?:#.*)?$")
_PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")


def check_workflow_text(text):
    """Return list of (line_number, rule) violations. No line content."""
    violations = []
    # Join backslash continuations so flags on continuation lines are
    # attributed to the invocation that started them.
    logical = []
    buf, start = None, 0
    for lineno, line in enumerate(text.splitlines(), 1):
        if buf is None:
            buf, start = line, lineno
        else:
            buf += " " + line.strip()
        if line.rstrip().endswith("\\"):
            buf = buf.rstrip()[:-1]
            continue
        logical.append((start, buf))
        buf = None
    if buf is not None:
        logical.append((start, buf))

    # Invocation presence is checked on non-comment lines only, so
    # commenting the scan step out cannot satisfy the checker.
    commands = [line.strip() for _, line in logical
                if not line.strip().startswith("#")]
    if not any(c == "python3 secret_scan.py ."
               or c.endswith(" python3 secret_scan.py .") for c in commands):
        violations.append((0, "workflow must invoke: python3 secret_scan.py ."))
    if not any("python3 secret_scan.py --self-test" in c for c in commands):
        violations.append((0, "workflow must invoke the scanner self-test"))
    if not any("python3 secret_scan.py --check-workflow" in c
               for c in commands):
        violations.append((0, "workflow must invoke the workflow checker"))

    for lineno, line in logical:
        uses = _USES.match(line)
        if uses and not _PINNED.match(uses.group(1)):
            violations.append((lineno, "uses: not pinned to a 40-hex SHA"))
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        tokens = re.split(r"[\s;|&()]+", stripped)
        for idx, tok in enumerate(tokens):
            word = tok.strip("\"'").rsplit("/", 1)[-1]
            if word == "git" and idx + 1 < len(tokens) \
                    and tokens[idx + 1].strip("\"'") == "grep":
                violations.append((lineno, "git grep prints matches; "
                                           "use secret_scan.py"))
                continue
            if word not in _GREP_WORDS:
                continue
            if word in ("rg", "ripgrep"):
                violations.append((lineno, "ripgrep prints matches; "
                                           "use secret_scan.py"))
                continue
            flags = []
            long_flags = []
            for rest in tokens[idx + 1:]:
                rest = rest.strip("\"'")
                cluster = _FLAG_CLUSTER.match(rest)
                if cluster:
                    flags.extend(cluster.group(1))
                elif rest.startswith("--"):
                    long_flags.append(rest[2:].split("=", 1)[0])
            if "r" in flags or "R" in flags or "recursive" in long_flags \
                    or "directories" in long_flags:
                violations.append((lineno, "recursive grep in workflow; "
                                           "use secret_scan.py"))
            if "q" not in flags and "quiet" not in long_flags \
                    and "silent" not in long_flags:
                violations.append((lineno, "grep without -q prints "
                                           "matching lines"))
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

        # Workflow checker fixtures. Bad spellings are assembled from
        # fragments so this file contains no literal recursive-grep
        # invocation either.
        good = "\n".join([
            "steps:",
            "  - uses: actions/checkout@" + "a" * 40,
            "  - run: grep -q needle file.txt",
            "  - run: grep -Eq 'x{40}' file.txt",
            "  - run: python3 secret_scan.py --check-workflow ci.yml",
            "  - run: python3 secret_scan.py --self-test",
            "  - run: python3 secret_scan.py .",
        ])
        check("workflow good accepted", check_workflow_text(good) == [])

        g = "grep"
        bad_lines = [
            g + " -" + "RInE 'pat' .",        # old printing form
            g + " -" + "RIE 'pat' .",         # Dot/Neon variant
            g + " -" + "RE 'pat' .",
            g + " -" + "r 'pat' .",
            g + " -" + "R -I -E 'pat' .",     # separate flags
            g + " --recursive 'pat' .",       # long form
            g + " -" + "RIqE 'pat' .",        # recursive even if quiet
            g + " 'pat' file.txt",            # non-quiet prints lines
            g + " -" + "n 'pat' file.txt",
            "e" + g + " -" + "R 'pat' .",
            "r" + "g 'pat' .",
            "git " + g + " 'pat'",
            g + " -" + "RIE '" + markers[0] + "' .",
        ]
        for i, bad in enumerate(bad_lines):
            violations = check_workflow_text(good + "\n  - run: " + bad)
            check("workflow bad%d rejected" % i, bool(violations))
            check("workflow bad%d no marker" % i,
                  all(markers[0] not in rule for _, rule in violations))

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
    if len(argv) <= 1 and not (argv and argv[0].startswith("-")):
        return run_scan(argv[0] if argv else ".")
    print("usage: secret_scan.py [ROOT] | --self-test | "
          "--check-workflow PATH", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
