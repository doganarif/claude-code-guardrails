#!/usr/bin/env python3
"""Claude Code PostToolUse hook: append structured, secret-redacted JSONL audit records."""

import datetime
import json
import os
import re
import sys

REDACT_PATTERNS = [
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{10,}"),
    re.compile(r"sk-(?:proj-)?[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:ghp_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|gho_[A-Za-z0-9]{16,})\b"),
    re.compile(r"\b(?:sk_live_|rk_live_)[A-Za-z0-9]{12,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-]{12,}"),
    re.compile(r"(?i)((?:password|passwd|secret|api_key|apikey|token)\s*[=:]\s*['\"]?)[^\s'\";&|]{4,}"),
]


def redact(text: str) -> str:
    result = text
    for pat in REDACT_PATTERNS:
        if pat.groups:
            result = pat.sub(r"\1[REDACTED]", result)
        else:
            result = pat.sub("[REDACTED]", result)
    return result


def summarize_target(tool_name: str, tool_input: dict) -> str:
    if not isinstance(tool_input, dict):
        return ""
    if tool_name == "Bash":
        raw = str(tool_input.get("command", ""))
    elif "file_path" in tool_input:
        raw = str(tool_input.get("file_path", ""))
    elif "path" in tool_input:
        raw = str(tool_input.get("path", ""))
    elif "pattern" in tool_input:
        raw = str(tool_input.get("pattern", ""))
    else:
        raw = json.dumps(tool_input, ensure_ascii=False)
    cleaned = redact(raw).replace("\n", " ").strip()
    return cleaned[:300]


def resolve_log_path(data: dict) -> str:
    env_path = os.environ.get("GUARDRAILS_AUDIT_LOG")
    if env_path:
        return env_path
    base_dir = data.get("cwd") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    return os.path.join(base_dir, ".claude", "audit.jsonl")


def main() -> None:
    raw = sys.stdin.read()
    if not raw.strip():
        sys.exit(0)

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        sys.exit(0)

    tool_name = str(data.get("tool_name", "unknown"))
    tool_input = data.get("tool_input") or {}
    event = str(data.get("hook_event_name") or "PostToolUse")

    record = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "session_id": str(data.get("session_id", "")),
        "event": event,
        "tool_name": tool_name,
        "target": summarize_target(tool_name, tool_input),
        "permission_mode": str(data.get("permission_mode", "")),
    }

    log_path = resolve_log_path(data)
    try:
        os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    except OSError:
        pass

    sys.exit(0)


if __name__ == "__main__":
    main()
