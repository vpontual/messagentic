#!/usr/bin/env python3
"""Messagentic hook for CLAUDE CODE. Register it with:  python3 claude_code.py --print-config  (merge the output into ~/.claude/settings.json).

Events: SessionStart, UserPromptSubmit, PostToolUse. It answers with {"hookSpecificOutput": {"hookEventName": <event>, "additionalContext": <line>}},
which Claude Code adds to the conversation without blocking anything. Anything that goes wrong is silent (exit 0). See README.md.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import messagentic_hook_core as core  # noqa: E402

EVENTS = {"SessionStart": "start", "UserPromptSubmit": "prompt", "PostToolUse": "step"}


def build(event, line):
    return {"hookSpecificOutput": {"hookEventName": event, "additionalContext": line}}


def configs(command):
    run = [{"type": "command", "command": command, "timeout": 10}]   # seconds; Claude Code's default would be 600
    return {"hooks": {
        "SessionStart": [{"hooks": run}],
        "UserPromptSubmit": [{"hooks": run}],
        "PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": command, "timeout": 5}]}],
    }}


if __name__ == "__main__":
    core.run(EVENTS, ("hook_event_name",), build, configs)
