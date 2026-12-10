#!/usr/bin/env python3
"""PostToolUse / PostToolUseFailure hook: notice when a bundled script misbehaves.

When a Bash command that ran one of this skill's scripts ($HM/scripts/*.py) crashed with a
Python traceback, or exited non-zero, this adds a reminder to Claude's context to note it in
skill_issues.md (`issues.py add`) in the same turn — so skill problems are logged when they happen,
not only when the user asks. A plain non-zero exit is often the homelab or the input
(unreachable host, refused scan), so that reminder asks Claude to judge; a traceback is always
a skill bug. Never blocks anything; any error → silent.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "skills" / "homelab-manager" / "scripts"
TRACEBACK = re.compile(r"Traceback \(most recent call last\):(?:.|\n)*?^(\w+(?:\.\w+)*(?:Error|Exception|Exit|Interrupt)?)\b",
                       re.M)
FRAME = re.compile(r'File "[^"\n]*homelab-manager/scripts/([A-Za-z0-9_]+)\.py"')
ADD = 'python3 $HM/scripts/issues.py add --kind script --key {key} --title "…" --body-file <details.md>'


def scripts_in(command: str) -> list[str]:
    names = {p.stem for p in SCRIPTS.glob("*.py")}
    found = re.findall(r"scripts/([A-Za-z0-9_]+)\.py\b", command)
    return list(dict.fromkeys(n for n in found if n in names))


def crashed_script(tb_text: str, names: set[str]) -> str | None:
    """The bundled script a traceback came from: its outermost frame under homelab-manager/scripts/.
    None when no frame is ours (inline `python3 -c`, the user's own code)."""
    return next((n for n in FRAME.findall(tb_text) if n in names), None)


def output_text(payload: dict) -> str:
    resp = payload.get("tool_response")
    parts = [str(payload.get("error") or "")]
    if isinstance(resp, dict):
        parts += [str(resp.get(k) or "") for k in ("stdout", "stderr", "output", "error")]
    elif resp:
        parts.append(str(resp))
    return "\n".join(parts)


def message(payload: dict) -> str | None:
    if payload.get("tool_name") != "Bash":
        return None
    names = scripts_in((payload.get("tool_input") or {}).get("command", ""))
    if not names:
        return None
    text = output_text(payload)
    # Blame a script only for a traceback through its own file; other Python in the same
    # command (python3 -c, the user's scripts) isn't the skill's.
    bundled = {p.stem for p in SCRIPTS.glob("*.py")}
    tbs = list(TRACEBACK.finditer(text))
    ours = [(m, crashed_script(m.group(0), bundled)) for m in tbs]
    tb, name = next(((m, n) for m, n in ours if n), (None, None))
    if tbs:
        if not tb:
            return None
    elif payload.get("hook_event_name") == "PostToolUseFailure":
        name = names[-1]
    else:
        return None
    if name == "issues":
        if not tb and "Not added —" in text:   # it refused the input (title too long, not English, …): GitHub #279
            return ("homelab-manager: issues.py refused the entry, it did not fail: fix the input as its message says "
                    "(a title of at most 120 characters, the details in the body) and run it again.")
        if not tb and "Not posted —" in text:   # `tested` refused (wrong entry, text to fix): GitHub #337
            return ("homelab-manager: issues.py refused the test result, it did not fail: do as its message says "
                    "(fix the note, or pick an entry in `issues.py list --status testing`).")
        return ("homelab-manager: issues.py itself failed. Tell the user in your report (it can't log "
                "its own failure), with the error.")
    if tb:
        exc = tb.group(1).split(".")[-1].lower()
        return (f"homelab-manager: {name}.py crashed ({tb.group(1)}). An unhandled exception in a bundled "
                f"script is a skill bug: note it now, before your final report — "
                f"{ADD.format(key=f'script:{name}:{exc}')} — and name the SKILL-ID in your report (SKILL.md §6).")
    return (f"homelab-manager: {name}.py exited with an error. If the cause is the skill (wrong result, "
            f"misleading message, an instruction that led here, a workaround you're about to apply) rather "
            f"than the homelab or the input, note it now with {ADD.format(key=f'script:{name}:<short-cause>')} "
            f"and name the SKILL-ID in your report (SKILL.md §6).")


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        msg = message(payload)
    except Exception:
        return 0
    if msg:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": payload.get("hook_event_name", "PostToolUse"),
                                                 "additionalContext": msg}}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
