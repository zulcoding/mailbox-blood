"""Shared dummy policy for disposable loopback scripts; never use in production."""

import hashlib
import json
import os
from pathlib import Path


PRINCIPAL_TOKENS = {name: f"dummy-principal-{name}"
                    for name in ("alice", "bob", "carol")}


def principal_config(tokens=PRINCIPAL_TOKENS):
    """Build a fresh JSON-ready policy, optionally with per-instance dummy tokens."""
    def entry(name, send_to):
        return {"id": name,
                "token_sha256": hashlib.sha256(tokens[name].encode("utf-8")).hexdigest(),
                "send_to": send_to}

    return [entry("alice", ["bob"]), entry("bob", ["alice", "carol"]),
            dict(entry("carol", ["alice"]), act_as=["bob"])]


def without_auth_env(base_env=None):
    """Copy the environment without any inherited mailbox auth settings."""
    env = dict(os.environ if base_env is None else base_env)
    for key in ("MAILBOX_BLOOD_TOKEN", "MAILBOX_BLOOD_PRINCIPALS",
                "MAILBOX_BLOOD_PRINCIPALS_FILE"):
        env.pop(key, None)
    return env


def principal_env(base_env=None, *, tokens=PRINCIPAL_TOKENS, config_file=None):
    """Copy the child env and configure inline auth, or write a caller-owned file."""
    env = without_auth_env(base_env)
    policy = json.dumps(principal_config(tokens))
    if config_file is None:
        env["MAILBOX_BLOOD_PRINCIPALS"] = policy
    else:
        Path(config_file).write_text(policy, encoding="utf-8")
        env["MAILBOX_BLOOD_PRINCIPALS_FILE"] = os.fspath(config_file)
    return env
