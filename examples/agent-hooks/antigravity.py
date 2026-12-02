#!/usr/bin/env python3
"""Messagentic hook for ANTIGRAVITY (the app, the IDE and `agy`). Register it with:  python3 antigravity.py --print-config  (save as .agents/hooks.json in a
project, or ~/.gemini/config/hooks.json for every project; `/hooks` in the CLI lists what loaded).

Events: SessionStart and PreInvocation (before each model call). Antigravity's PostToolUse hook has no way to add context, so there is nothing to
register there. Its payloads are camelCase (hookEventName) and it takes {"injectSteps": [{"systemMessage": {"systemMessage": <line>}}]}. It keeps injected
steps in the conversation, so this announces a message once and repeats it only after MESSAGENTIC_HOOK_REMIND seconds. Anything that goes wrong is
silent (exit 0). See README.md.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import messagentic_hook_core as core  # noqa: E402

EVENTS = {"SessionStart": "start", "PreInvocation": "step"}


def build(event, line):
    return {"injectSteps": [{"systemMessage": {"systemMessage": line}}]}


def configs(command):
    # SessionStart and PreInvocation take a FLAT list of handlers; only the tool events wrap them in {"matcher", "hooks"} (Antigravity says
    # `invalid hook: command hook must specify 'command'` to the nested form, found by running it).
    run = [{"type": "command", "command": command, "timeout": 5}]   # seconds
    return {"messagentic": {"SessionStart": run, "PreInvocation": run}}


if __name__ == "__main__":
    core.run(EVENTS, ("hookEventName", "hook_event_name"), build, configs)
