#!/usr/bin/env python3
"""Messagentic hook for the CODEX CLI. Register it with:  python3 codex.py --print-config  (save it as ~/.codex/hooks.json, then run /hooks in Codex
to review and trust it: Codex will not run a hook you have not trusted).

Events: SessionStart, UserPromptSubmit, PostToolUse. The answer is {"hookSpecificOutput": {"hookEventName": <event>, "additionalContext": <line>}}.
(Codex ignores plain text printed by a PostToolUse hook, which is why this always prints JSON.) Anything that goes wrong is silent (exit 0). See README.md.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import messagentic_hook_core as core  # noqa: E402

EVENTS = {"SessionStart": "start", "UserPromptSubmit": "prompt", "PostToolUse": "step"}


def build(event, line):
    return {"hookSpecificOutput": {"hookEventName": event, "additionalContext": line}}


def configs(command):
    run = [{"type": "command", "command": command, "timeout": 10}]   # seconds
    return {"hooks": {
        "SessionStart": [{"hooks": run}],
        "UserPromptSubmit": [{"hooks": run}],
        "PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": command, "timeout": 5}]}],
    }}


if __name__ == "__main__":
    core.run(EVENTS, ("hook_event_name",), build, configs)
