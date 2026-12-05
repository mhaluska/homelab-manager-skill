#!/usr/bin/env python3
"""A scheduled read-only check of the homelab, run by launchd on this Mac (GitHub issue #150).

  scheduled_check.py status                    is it installed, when, which plugin version, the last run
  scheduled_check.py install --time 07:40 [--config-check [--enforce]]
                                               a LaunchAgent that runs `run` every day at that time (user's yes)
  scheduled_check.py uninstall                 remove it (user's yes)
  scheduled_check.py run [--config-check [--enforce]]   what launchd runs; also by hand

`run` does a fixed list of read-only steps, none of them configurable, so the job can't be turned into anything
else: refresh the Proxmox snapshot with the read-only token (`proxmox_inventory.py --all-sites`, writes only
discovery/proxmox*.json, commits nothing), render OVERVIEW.md in memory (nothing is written) and show a macOS
notification when there are warnings that weren't in the last notification, or when a step could not run.
No SSH, no Ansible (a LaunchAgent has no SSH agent or sudo to answer), no e-mail or webhook, unless the user chose:
--config-check (GitHub issue #249) adds a check-mode run of playbooks/config.yml (`config_plan.py`: changes nothing
on the hosts, writes discovery/compliance.json) before the overview, so drifted, failing and unreachable hosts
show among the warnings. It needs the admin key loaded in this Mac's SSH agent from the keychain and sudo without a
password on the hosts; otherwise the hosts show as unreachable or failing. --enforce (only with --config-check) then
applies the classes ansible/ownership.yml lists under `enforce:` (never a risky one) on the hosts where they
drifted, and notifies what it changed. Both are recorded in the LaunchAgent at install time.

Exit codes (references/discovery.md "Exit codes"): 0 nothing to report, 1 warnings, 3 configuration, 4 a step
could not run. The guard asks for install and uninstall; status and run need no yes.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import plistlib
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hmlib  # noqa: E402

LABEL_PREFIX = "com.homelab-manager.scheduled-check"
AGENTS = Path.home() / "Library" / "LaunchAgents"
LOGS = Path.home() / "Library" / "Logs" / "homelab-manager"
STATE = Path.home() / ".local" / "state" / "homelab-manager"
SCRIPT = Path(__file__).resolve()
# launchd starts jobs with a bare PATH: yq, tofu and the rest are in Homebrew's
PATH = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
STEP_TIMEOUT = 900
NOTIFY_MAX = 230   # macOS cuts a notification's text; keep the end readable
RUN_OPTIONS = ("--config-check", "--enforce")   # the only arguments a job may carry (chosen at install)
CONFIG_TIMEOUT = 3 * 3600


def repo_id(root: Path) -> str:
    return hashlib.sha256(str(root.resolve()).encode()).hexdigest()[:10]


def label(root: Path) -> str:
    return f"{LABEL_PREFIX}.{repo_id(root)}"


def plist_path(root: Path) -> Path:
    return AGENTS / f"{label(root)}.plist"


def parse_time(text: str) -> tuple[int, int]:
    m = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", text or "")
    if not m:
        raise ValueError(f"--time {text!r}: give HH:MM, e.g. 07:40")
    return int(m.group(1)), int(m.group(2))


def plist(root: Path, hour: int, minute: int, script: Path = SCRIPT, opts=()) -> dict:
    log = LOGS / f"scheduled-check-{repo_id(root)}.log"
    return {"Label": label(root),
            "ProgramArguments": ["/usr/bin/python3", str(script), "run", *[o for o in RUN_OPTIONS if o in opts]],
            "WorkingDirectory": str(root.resolve()),
            "StartCalendarInterval": {"Hour": hour, "Minute": minute},
            "EnvironmentVariables": {"PATH": PATH},
            "StandardOutPath": str(log), "StandardErrorPath": str(log),
            "ProcessType": "Background", "LowPriorityIO": True}


def installed(root: Path) -> dict | None:
    p = plist_path(root)
    if not p.is_file():
        return None
    try:
        return plistlib.loads(p.read_bytes())
    except (plistlib.InvalidFileException, ValueError, OSError):
        return {}


def outdated(root: Path, script: Path = SCRIPT) -> dict | None:
    """The installed job's plist when it runs another copy of this script (an older plugin version):
    init_repo.py --sync-managed points it at this one."""
    pl = installed(root)
    if not pl:
        return None
    args = pl.get("ProgramArguments") or []
    return pl if len(args) > 1 and args[1] != str(script) else None


def write_plist(root: Path, data: dict) -> Path:
    p = plist_path(root)
    p.parent.mkdir(parents=True, exist_ok=True)
    LOGS.mkdir(parents=True, exist_ok=True)
    hmlib.atomic_write(p, plistlib.dumps(data).decode())
    return p


def launchctl(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["/bin/launchctl", *args], capture_output=True, text=True, timeout=30)


def load(p: Path) -> str | None:
    """(Re)load the job; an error text, or None."""
    domain = f"gui/{os.getuid()}"
    launchctl("bootout", domain, str(p))   # not loaded yet: fails, fine
    r = launchctl("bootstrap", domain, str(p))
    return None if r.returncode == 0 else (r.stderr or r.stdout).strip() or f"launchctl exit {r.returncode}"


def repoint(root: Path, script: Path = SCRIPT) -> str | None:
    """Point an installed job at this copy of the script, keeping its time; an error text, or None."""
    pl = installed(root)
    if not pl:
        return None
    when = pl.get("StartCalendarInterval") or {}
    return load(write_plist(root, plist(root, int(when.get("Hour", 7)), int(when.get("Minute", 40)), script,
                                        options(pl))))


def options(pl: dict | None) -> list[str]:
    """The run options an installed job carries (--config-check, --enforce)."""
    return [o for o in ((pl or {}).get("ProgramArguments") or [])[3:] if o in RUN_OPTIONS]


# --------------------------------------------------------------------------- run

def notify(text: str, title: str) -> None:
    """A macOS notification. The text (from host data: untrusted) goes in as an argument, never into the script."""
    if len(text) > NOTIFY_MAX:
        text = text[:NOTIFY_MAX - 1] + "…"
    subprocess.run(["/usr/bin/osascript", "-e", "on run argv", "-e",
                    "display notification (item 1 of argv) with title (item 2 of argv)", "-e", "end run",
                    text, title], capture_output=True, timeout=30)


def glance_warnings(text: str) -> list[str]:
    """The categories of the "Warnings (details under Health)" line at the top of a rendered OVERVIEW.md."""
    m = re.search(r"^Warnings \(details under \[Health\]\(#health\)\): (.*)\.$", text, re.M)
    plain = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", m.group(1)) if m else ""   # links mean nothing there
    return [w.strip() for w in plain.split(" · ") if w.strip()]


def keychain_unlocked() -> bool:
    r = subprocess.run(["/usr/bin/security", "show-keychain-info"], capture_output=True, text=True, timeout=15)
    return r.returncode == 0


def config_steps(root: Path, enforce: bool = False) -> tuple[list[str], list[str]]:
    """(problems, applied): the check-mode run of playbooks/config.yml (config_plan.py writes compliance.json) and,
    with enforce, a real run of the enforce classes on the hosts where they drifted (GitHub issue #249)."""
    import cmlib
    plan = [sys.executable, str(SCRIPT.parent / "config_plan.py")]
    try:
        r = subprocess.run(plan, cwd=root, capture_output=True, text=True, timeout=CONFIG_TIMEOUT)
    except subprocess.TimeoutExpired:
        return [f"configuration check: no result within {CONFIG_TIMEOUT // 3600} h"], []
    why = [ln for ln in (r.stderr or "").splitlines() if ln.startswith("config_plan:")]
    if r.returncode == 3 or why:
        return [f"configuration check: {hmlib.clean((why or ['exit ' + str(r.returncode)])[-1], 160)}"], []
    if not enforce:
        return [], []
    try:
        classes = cmlib.rules.enforce_classes(cmlib.load_ownership(root))
    except hmlib.ConfigError as e:
        return [f"configuration enforce: {e}"], []
    by_classes: dict = {}
    for h, cs in cmlib.summary(cmlib.load_compliance(root))["drifted"].items():
        mine = tuple(c for c in classes if c in cs)
        if mine:
            by_classes.setdefault(mine, []).append(h)
    problems, applied = [], []
    for mine, hosts in sorted(by_classes.items()):
        cmd = ["ansible-playbook", "playbooks/config.yml", "--tags", ",".join(mine), "--limit", ",".join(hosts)]
        env = dict(os.environ, ANSIBLE_STDOUT_CALLBACK="ansible.posix.json", ANSIBLE_NOCOLOR="1")
        try:
            out = subprocess.run(cmd, cwd=root / "ansible", env=env, capture_output=True, text=True,
                                 timeout=CONFIG_TIMEOUT)
        except subprocess.TimeoutExpired:
            problems.append(f"configuration enforce ({', '.join(mine)}): no result within {CONFIG_TIMEOUT // 3600} h")
            continue
        saved = STATE / f"config-enforce-{repo_id(root)}.json"
        saved.parent.mkdir(parents=True, exist_ok=True)
        hmlib.atomic_write(saved, out.stdout)
        rec = subprocess.run(plan + ["--from-json", str(saved), "--apply-run", "--tags", ",".join(mine)], cwd=root,
                             capture_output=True, text=True, timeout=300)
        if rec.returncode == 3 or any(ln.startswith("config_plan:") for ln in rec.stderr.splitlines()):
            problems.append(f"configuration enforce ({', '.join(mine)}): the run's result could not be read")
            continue
        applied.append(f"{', '.join(mine)} on {', '.join(hosts)}")
    return problems, applied


def run_steps(cfg: dict, root: Path, config_check: bool = False, enforce: bool = False
              ) -> tuple[list[str], list[str]]:
    """(warnings, problems): what OVERVIEW.md warns about, and the steps that could not run."""
    problems = []
    if hmlib.get(cfg, "components.proxmox", True) and hmlib.proxmox_sites(cfg):
        if not keychain_unlocked():
            problems.append("the keychain is locked: the Proxmox snapshot was not refreshed")
        else:
            try:
                r = subprocess.run([sys.executable, str(SCRIPT.parent / "proxmox_inventory.py"), "--all-sites"],
                                   cwd=root, capture_output=True, text=True, timeout=STEP_TIMEOUT)
                if r.returncode != 0:
                    last = (r.stderr or r.stdout).strip().splitlines()[-1:] or [f"exit {r.returncode}"]
                    problems.append(f"Proxmox snapshot: {hmlib.clean(last[0], 160)}")
            except subprocess.TimeoutExpired:
                problems.append(f"Proxmox snapshot: no answer within {STEP_TIMEOUT // 60} minutes")
    if config_check:
        cproblems, applied = config_steps(root, enforce)
        problems += cproblems
        if applied:
            notify("applied " + "; ".join(applied) + " (discovery/compliance.json)", "homelab: configuration enforced")
    import overview
    managed, note = hmlib.load_ansible(root)
    return glance_warnings(overview.render(cfg, managed, note)), problems


def state_file(root: Path) -> Path:
    return STATE / f"scheduled-check-{repo_id(root)}.json"


def cmd_run(root: Path | None = None, config_check: bool = False, enforce: bool = False) -> int:
    was, hmlib.INVENTORY_CACHE_WRITE = hmlib.INVENTORY_CACHE_WRITE, False   # writes nothing into the repo, .git too
    try:
        return _run(root, config_check, enforce)
    finally:
        hmlib.INVENTORY_CACHE_WRITE = was


def _run(root: Path | None, config_check: bool, enforce: bool) -> int:
    try:
        cfg = hmlib.load_config(root)
    except hmlib.ConfigError as e:
        print(f"scheduled_check: {e}", file=sys.stderr)
        notify(f"Could not read homelab.yaml: {e}", "homelab: scheduled check")
        return 3
    root = Path(cfg["_root"])
    name = hmlib.get(cfg, "site.name", "") or root.name
    title = name if "homelab" in name.lower() else f"homelab {name}"
    warnings, problems = run_steps(cfg, root, config_check, config_check and enforce)
    stamp = dt.datetime.now().isoformat(timespec="seconds")
    print(f"{stamp} warnings: {len(warnings)}; could not run: {len(problems)}")
    for line in problems + warnings:
        print(f"  {line}")
    sf = state_file(root)
    try:
        before = set(json.loads(sf.read_text()).get("warnings") or [])
    except (OSError, ValueError):
        before = set()
    new = [w for w in warnings if w not in before]
    if problems:
        notify("; ".join(problems), f"{title}: check could not run")
    elif new:
        notify("; ".join(new) + " (OVERVIEW.md → Health)", f"{title}: new warnings")
    sf.parent.mkdir(parents=True, exist_ok=True)
    hmlib.atomic_write(sf, json.dumps({"at": stamp, "warnings": warnings, "problems": problems}, indent=1) + "\n")
    return hmlib.UNREACHABLE if problems else (1 if warnings else 0)


# --------------------------------------------------------------------------- main

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status")
    i = sub.add_parser("install")
    i.add_argument("--time", required=True, help="HH:MM, every day")
    sub.add_parser("uninstall")
    r = sub.add_parser("run")
    for p in (i, r):
        p.add_argument("--config-check", action="store_true",
                       help="also a check-mode run of playbooks/config.yml (SSH; writes discovery/compliance.json)")
        p.add_argument("--enforce", action="store_true",
                       help="with --config-check: apply ownership.yml's enforce classes where they drifted")
    a = ap.parse_args(argv)
    if getattr(a, "enforce", False) and not a.config_check:
        ap.error("--enforce needs --config-check")
    if a.cmd == "run":
        return cmd_run(None, a.config_check, a.enforce)
    root = hmlib.find_repo_root()
    if not root:
        print("scheduled_check: run it in the homelab repository (no homelab.yaml here).", file=sys.stderr)
        return 3
    root = Path(root)
    if a.cmd == "install":
        try:
            hour, minute = parse_time(a.time)
        except ValueError as e:
            ap.error(str(e))
        opts = [o for o, on in (("--config-check", a.config_check), ("--enforce", a.enforce)) if on]
        err = load(write_plist(root, plist(root, hour, minute, SCRIPT, opts)))
        if err:
            print(f"scheduled_check: wrote {plist_path(root)}, but launchctl refused it: {err}", file=sys.stderr)
            return 4
        what = ("read-only (Proxmox snapshot, OVERVIEW.md warnings as a notification)" if not opts else
                "Proxmox snapshot, a check-mode configuration run (discovery/compliance.json)"
                + (", then the enforce classes of ansible/ownership.yml where they drifted" if a.enforce else "")
                + ", OVERVIEW.md warnings as a notification")
        print(f"Installed: every day at {hour:02d}:{minute:02d}, {what}. Log: {LOGS}. Remove with "
              "`scheduled_check.py uninstall`.")
        return 0
    if a.cmd == "uninstall":
        p = plist_path(root)
        if not p.exists():
            print("Not installed.")
            return 0
        launchctl("bootout", f"gui/{os.getuid()}", str(p))
        p.unlink()
        print(f"Removed {p}.")
        return 0
    pl = installed(root)
    if pl is None:
        print("Not installed (scheduled_check.py install --time HH:MM, with the user's yes).")
        return 0
    when = pl.get("StartCalendarInterval") or {}
    args = pl.get("ProgramArguments") or []
    print(f"Installed: every day at {int(when.get('Hour', 0)):02d}:{int(when.get('Minute', 0)):02d} "
          f"({plist_path(root)})" + (f", with {' '.join(options(pl))}" if options(pl) else "") + ".")
    if outdated(root):
        print(f"It runs {args[1] if len(args) > 1 else '?'}, not this plugin version: "
              "init_repo.py --sync-managed points it here.")
    try:
        last = json.loads(state_file(root).read_text())
        print(f"Last run {last.get('at')}: {len(last.get('warnings') or [])} warning(s), "
              f"{len(last.get('problems') or [])} step(s) could not run.")
    except (OSError, ValueError):
        print("No run yet.")
    return 0


if __name__ == "__main__":
    sys.exit(hmlib.exit_main(main))
