#!/usr/bin/env python3
"""Claude Code PreToolUse hook: block secret file access and credential leaks."""

import json
import os
import re
import sys


def deny(reason: str) -> None:
    payload = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.exit(0)


SAFE_ENV_SUFFIXES = (".example", ".sample", ".template", ".dist", ".schema")

SENSITIVE_BASENAMES = {
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "credentials.json",
    "service-account.json",
    "secrets.yaml",
    "secrets.yml",
}

SENSITIVE_EXTENSIONS = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")

SENSITIVE_PATH_FRAGMENTS = (
    "/.aws/credentials",
    "/.ssh/id_",
    "/.gnupg/",
    "/.kube/config",
)

SECRET_VALUE_PATTERNS = [
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{16,}")),
    ("OpenAI API key", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("AWS Access Key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub personal access token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,})\b")),
    ("Stripe live secret key", re.compile(r"\b(?:sk_live_|rk_live_)[A-Za-z0-9]{16,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
]

ENV_FILE_IN_CMD_RE = re.compile(
    r"(?:^|[\s'\"=:/])(\.env(?:\.[A-Za-z0-9_\-]+)?)(?=$|[\s'\";&|])"
)

SENSITIVE_CMD_PATH_RE = re.compile(
    r"(?:~|/home/[^\s/]+|/Users/[^\s/]+)?/\.(?:ssh/id_[a-z0-9]+|aws/credentials|npmrc|pypirc|netrc|kube/config)\b"
)

KEY_EXT_IN_CMD_RE = re.compile(
    r"(?:^|[\s'\"/])([A-Za-z0-9_.\-]+\.(?:pem|key|p12|pfx))(?=$|[\s'\";&|])"
)


def is_sensitive_filepath(path: str) -> str | None:
    if not path:
        return None
    norm = path.replace("\\", "/")
    base = os.path.basename(norm)

    if base == ".env" or base.startswith(".env."):
        if any(base.endswith(sfx) for sfx in SAFE_ENV_SUFFIXES):
            return None
        return f"Blocked access to environment secrets file '{base}'. Use '.env.example' or manage secrets manually."

    if base in SENSITIVE_BASENAMES:
        return f"Blocked access to sensitive credential file '{base}'."

    if base.lower().endswith(SENSITIVE_EXTENSIONS):
        return f"Blocked access to private key / certificate file '{base}'."

    for frag in SENSITIVE_PATH_FRAGMENTS:
        if frag in norm:
            return f"Blocked access to sensitive credential path matching '{frag}'."

    return None


def find_secret_in_text(text: str) -> str | None:
    if not text:
        return None
    for label, pattern in SECRET_VALUE_PATTERNS:
        if pattern.search(text):
            return f"Blocked potential secret leak: detected {label} in tool input."
    return None


def check_bash_command(command: str) -> str | None:
    secret_hit = find_secret_in_text(command)
    if secret_hit:
        return secret_hit

    for m in ENV_FILE_IN_CMD_RE.finditer(command):
        fname = m.group(1)
        if not any(fname.endswith(sfx) for sfx in SAFE_ENV_SUFFIXES):
            return f"Blocked Bash command referencing secrets file '{fname}'."

    if SENSITIVE_CMD_PATH_RE.search(command):
        return "Blocked Bash command accessing user credential or SSH key path."

    for m in KEY_EXT_IN_CMD_RE.finditer(command):
        fname = m.group(1)
        return f"Blocked Bash command referencing private key file '{fname}'."

    return None


def main() -> None:
    raw = sys.stdin.read()
    if not raw.strip():
        sys.exit(0)

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        deny("Hook failed to parse JSON input from Claude Code.")
        return

    tool_name = data.get("tool_name", "")
    tool_input = data.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        sys.exit(0)

    if tool_name == "Bash":
        cmd = tool_input.get("command", "")
        if isinstance(cmd, str):
            reason = check_bash_command(cmd)
            if reason:
                deny(reason)
        sys.exit(0)

    for key in ("file_path", "path", "notebook_path"):
        val = tool_input.get(key)
        if isinstance(val, str):
            reason = is_sensitive_filepath(val)
            if reason:
                deny(reason)

    for key in ("content", "new_string", "new_source"):
        val = tool_input.get(key)
        if isinstance(val, str):
            reason = find_secret_in_text(val)
            if reason:
                deny(reason)

    sys.exit(0)


if __name__ == "__main__":
    main()
