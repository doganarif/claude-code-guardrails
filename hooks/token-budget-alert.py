#!/usr/bin/env python3
"""Claude Code PreToolUse/PostToolUse hook: prevent context-window burn from oversized files and outputs."""

import json
import os
import sys

DEFAULT_MAX_READ_BYTES = int(os.environ.get("GUARDRAILS_MAX_READ_BYTES", "250000"))
DEFAULT_MAX_OUTPUT_CHARS = int(os.environ.get("GUARDRAILS_MAX_OUTPUT_CHARS", "30000"))

NOISY_FILES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "cargo.lock",
    "poetry.lock",
    "composer.lock",
    "gemfile.lock",
}

NOISY_SUFFIXES = (".min.js", ".min.css", ".bundle.js", ".map")


def pre_deny(reason: str) -> None:
    payload = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.exit(0)


def post_warn(message: str) -> None:
    payload = {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": message,
        }
    }
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.exit(0)


def handle_pre_read(tool_input: dict) -> None:
    file_path = tool_input.get("file_path") or tool_input.get("path")
    if not isinstance(file_path, str) or not file_path:
        sys.exit(0)

    if tool_input.get("limit") is not None:
        sys.exit(0)

    base = os.path.basename(file_path).lower()
    if base in NOISY_FILES or base.endswith(NOISY_SUFFIXES):
        pre_deny(
            f"Token budget guard: '{os.path.basename(file_path)}' is a lockfile or minified asset. "
            "Use Grep or Read with an explicit offset and limit instead of loading the entire file."
        )

    if os.path.isfile(file_path):
        try:
            size = os.path.getsize(file_path)
        except OSError:
            sys.exit(0)
        if size > DEFAULT_MAX_READ_BYTES:
            kb = size / 1024.0
            limit_kb = DEFAULT_MAX_READ_BYTES / 1024.0
            pre_deny(
                f"Token budget guard: '{os.path.basename(file_path)}' is {kb:.1f} KB (limit: {limit_kb:.0f} KB). "
                "Pass 'offset' and 'limit' to Read, or search with Grep first."
            )


def handle_post_tool(data: dict) -> None:
    response = data.get("tool_response")
    if response is None:
        response = data.get("tool_output")
    if response is None:
        sys.exit(0)

    if isinstance(response, str):
        char_len = len(response)
    else:
        char_len = len(json.dumps(response, ensure_ascii=False))

    if char_len > DEFAULT_MAX_OUTPUT_CHARS:
        est_tokens = char_len // 4
        tool_name = data.get("tool_name", "Tool")
        post_warn(
            f"TOKEN BUDGET WARNING: {tool_name} returned {char_len:,} chars (~{est_tokens:,} tokens), "
            f"exceeding GUARDRAILS_MAX_OUTPUT_CHARS ({DEFAULT_MAX_OUTPUT_CHARS:,}). "
            "Pipe verbose commands through head, tail, or grep to preserve context window."
        )


def main() -> None:
    raw = sys.stdin.read()
    if not raw.strip():
        sys.exit(0)

    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        sys.exit(0)

    event = data.get("hook_event_name", "")
    tool_name = data.get("tool_name", "")
    tool_input = data.get("tool_input") or {}

    if event == "PreToolUse" or (not event and "tool_response" not in data and "tool_output" not in data):
        if tool_name == "Read" and isinstance(tool_input, dict):
            handle_pre_read(tool_input)
        sys.exit(0)

    if event == "PostToolUse" or "tool_response" in data or "tool_output" in data:
        handle_post_tool(data)

    sys.exit(0)


if __name__ == "__main__":
    main()
