#!/usr/bin/env bash
set -euo pipefail

# claude-code-guardrails installer
# Usage:
#   ./install.sh            # Install into current project's .claude/
#   ./install.sh --global   # Install into ~/.claude/

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GLOBAL_MODE=0

if [[ "${1:-}" == "--global" ]]; then
  GLOBAL_MODE=1
fi

if [[ "${GLOBAL_MODE}" -eq 1 ]]; then
  TARGET_BASE="${HOME}/.claude"
  CMD_PREFIX="${HOME}/.claude/hooks"
else
  TARGET_BASE="${PWD}/.claude"
  CMD_PREFIX='${CLAUDE_PROJECT_DIR}/.claude/hooks'
fi

HOOKS_DIR="${TARGET_BASE}/hooks"
SETTINGS_FILE="${TARGET_BASE}/settings.json"

mkdir -p "${HOOKS_DIR}"
cp "${SCRIPT_DIR}"/hooks/*.py "${HOOKS_DIR}/"
chmod +x "${HOOKS_DIR}"/*.py

echo "Copied hooks to ${HOOKS_DIR}"

python3 - "${SCRIPT_DIR}/settings.hooks.json" "${SETTINGS_FILE}" "${CMD_PREFIX}" <<'PY'
import json
import os
import sys

template_path, settings_path, cmd_prefix = sys.argv[1], sys.argv[2], sys.argv[3]

with open(template_path, "r", encoding="utf-8") as fh:
    template = json.load(fh)

for event, groups in template.get("hooks", {}).items():
    for group in groups:
        for h in group.get("hooks", []):
            cmd = h.get("command", "")
            if cmd.startswith("${CLAUDE_PROJECT_DIR}/.claude/hooks/"):
                h["command"] = cmd.replace("${CLAUDE_PROJECT_DIR}/.claude/hooks", cmd_prefix, 1)

if os.path.exists(settings_path):
    with open(settings_path, "r", encoding="utf-8") as fh:
        existing = json.load(fh)
else:
    existing = {}

existing_hooks = existing.setdefault("hooks", {})

for event, new_groups in template.get("hooks", {}).items():
    event_list = existing_hooks.setdefault(event, [])
    existing_commands = {
        (g.get("matcher", ""), h.get("command", ""))
        for g in event_list
        for h in g.get("hooks", [])
    }
    for ng in new_groups:
        matcher = ng.get("matcher", "")
        filtered_handlers = [
            h for h in ng.get("hooks", [])
            if (matcher, h.get("command", "")) not in existing_commands
        ]
        if filtered_handlers:
            event_list.append({"matcher": matcher, "hooks": filtered_handlers})

os.makedirs(os.path.dirname(os.path.abspath(settings_path)), exist_ok=True)
with open(settings_path, "w", encoding="utf-8") as fh:
    json.dump(existing, fh, indent=2)
    fh.write("\n")

print(f"Merged hook configuration into {settings_path} without overwriting existing settings.")
PY

echo "Done. Run 'python3 -m unittest discover -s ${SCRIPT_DIR}/tests' to verify hooks."
