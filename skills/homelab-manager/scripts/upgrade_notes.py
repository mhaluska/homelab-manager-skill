#!/usr/bin/env python3
"""Upgrade advisor: opt-in changes newer plugin releases suggest for an existing homelab repo.

    upgrade_notes.py [--all] [--json]    # notes that apply here and are newer than upgrades.reviewed
                                         # (--all: ignore the reviewed version)
    upgrade_notes.py --decline ID [ID…]  # the user said no: never offer these notes again
    upgrade_notes.py --done ID [ID…]     # applied, for notes whose condition can't see it (manual steps)

Reads assets/upgrade-notes.json (machine-readable, one entry per opt-in change and release) and checks
each note against the repo: enabled components, homelab.yaml keys, user-owned files, snapshots.
Notes are never applied automatically: they are suggestions that need the user's yes.
init_repo.py --sync-managed shows them (with the one-time updates it applies itself). A note stays pending
until it is settled: applied (its `when` no longer holds), recorded with --done, or declined with --decline
(upgrades.done / upgrades.declined in homelab.yaml). Only when no note is pending does --sync-managed move
upgrades.reviewed to the installed version and drop the settled ids it no longer needs.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import hmlib  # noqa: E402

NOTES = HERE.parent / "assets" / "upgrade-notes.json"
TEMPLATE = HERE.parent / "assets" / "repo-template"
REVIEWED_KEY = "upgrades.reviewed"
DECLINED_KEY, DONE_KEY = "upgrades.declined", "upgrades.done"
KIND_LABEL = {"config": "config", "template": "template section", "regenerate": "regenerate", "manual": "manual step"}


def vtuple(v) -> tuple[int, ...]:
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", str(v or "").strip())
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


def installed_version() -> str:
    return json.loads((hmlib.PLUGIN_ROOT / ".claude-plugin" / "plugin.json").read_text())["version"]


def reviewed_version(cfg: dict) -> str:
    return str(hmlib.get(cfg, REVIEWED_KEY) or "")


def settled(cfg: dict) -> set[str]:
    """Note ids the user declined or marked done."""
    out = set()
    for key in (DECLINED_KEY, DONE_KEY):
        v = hmlib.get(cfg, key) or []
        out |= {str(x) for x in v} if isinstance(v, list) else set()
    return out


def all_notes() -> list[dict]:
    return json.loads(NOTES.read_text())["notes"]


def _enabled(cfg: dict, comp: str) -> bool:
    comps = cfg.get("components")
    return True if not isinstance(comps, dict) else comps.get(comp) is True  # no section = older repo: all


def _pairs(v) -> list[list[str]]:
    """file_lacks / file_has: one [path, text] pair or a list of them."""
    return [v] if v and isinstance(v[0], str) else list(v or [])


def note_files(note: dict) -> set[str]:
    """Repo files a note's file_lacks / file_has conditions look at."""
    w = note.get("when") or {}
    return {rel for k in ("file_lacks", "file_has") for rel, _ in _pairs(w.get(k))}


def _mentions(root: Path, m: dict) -> bool:
    """mentions {paths, text}: a text file in one of the paths (files or directories) holds text, any case."""
    want = str(m.get("text") or "").lower()
    for rel in m.get("paths") or []:
        p = root / rel
        files = [p] if p.is_file() else [f for f in p.rglob("*") if f.is_file()] if p.is_dir() else []
        for f in files:
            try:
                if f.stat().st_size < 1_000_000 and want in f.read_text(errors="replace").lower():
                    return True
            except OSError:
                continue
    return False


ENV_PREFIX = "tofu/environments/homelab/"   # the template's environment: stands for every environment of a repo


def _envs(root: Path, rel: str) -> list[str]:
    """A condition path in the template's environment, as the repo's environments have it (GitHub issue #180):
    each tofu/environments/<env>/ with a .tf file; the path itself when the repo has none or it is elsewhere."""
    if not rel.startswith(ENV_PREFIX):
        return [rel]
    base = root / "tofu" / "environments"
    envs = sorted(d.name for d in base.iterdir() if d.is_dir() and any(d.glob("*.tf"))) if base.is_dir() else []
    return [f"tofu/environments/{e}/{rel[len(ENV_PREFIX):]}" for e in envs] or [rel]


def zabbix_secrets(cfg: dict) -> dict:
    """{zabbix_ro, zabbix_rw, zabbix_admin}: the secret names with_secrets.py takes for zabbix_api.py's tokens
    (zabbix.secrets, else the defaults), so a note prints a command that runs as shown (GitHub issue #202)."""
    names = {"ro": "zabbix-ro", "rw": "zabbix-rw", "admin": "zabbix-admin"}
    given = hmlib.get(cfg, "zabbix.secrets")
    if isinstance(given, dict):
        names.update({k: str(v) for k, v in given.items() if k in names and v})
    return {f"zabbix_{k}": v for k, v in names.items()}


def _check(note: dict, cfg: dict, root: Path, replaced: frozenset = frozenset()) -> tuple[bool, dict]:
    """(applies, placeholders) for one note. Files in `replaced` count as replaced with the template already."""
    w, ph = note.get("when") or {}, {"HM": str(HERE.parent), **zabbix_secrets(cfg)}
    if w.get("component") and not _enabled(cfg, w["component"]):
        return False, ph
    if w.get("config_empty") and hmlib.config_value(cfg, w["config_empty"]) not in (None, "", [], {}):
        return False, ph
    if w.get("config_set") and hmlib.config_value(cfg, w["config_set"]) in (None, "", [], {}):
        return False, ph
    for key, want in (w.get("config_equals") or {}).items():   # the setting has one of these values
        if hmlib.config_value(cfg, key) not in (want if isinstance(want, list) else [want]):
            return False, ph
    if w.get("file_lacks"):   # any of the files exists and lacks its text
        lacking = [(rel, f) for rel, text in _pairs(w["file_lacks"]) for f in _envs(root, rel) if f not in replaced
                   and (root / f).is_file() and text not in (root / f).read_text(errors="replace")]
        if not lacking:
            return False, ph
        ph["template"], ph["files"] = str(TEMPLATE / lacking[0][0]), ", ".join(f for _, f in lacking)
    if w.get("file_has"):     # every file exists and has its text
        for rel, text in _pairs(w["file_has"]):
            f = root / rel
            if rel in replaced or not f.is_file() or text not in f.read_text(errors="replace"):
                return False, ph
        ph["template"] = str(TEMPLATE / _pairs(w["file_has"])[0][0])
    if w.get("file_missing"):
        rel = w["file_missing"]   # missing in the repo, or in any of its environments
        if all((root / f).exists() for f in _envs(root, rel)):
            return False, ph
        ph["template"] = str(TEMPLATE / rel)
    if w.get("mentions") and not _mentions(root, w["mentions"]):
        return False, ph
    if w.get("files_match"):   # repo files matching a glob exist (GitHub issue #219)
        found = sorted(str(f.relative_to(root)) for f in root.glob(w["files_match"]) if f.is_file())
        if not found:
            return False, ph
        ph["files"] = ", ".join(found[:4]) + (f" and {len(found) - 4} more" if len(found) > 4 else "")
    if w.get("multi_site"):   # two or more sites in homelab.yaml
        try:
            if len(hmlib.sites(cfg)) < 2:
                return False, ph
        except hmlib.ConfigError:
            return False, ph
    if w.get("default_site_implicit"):   # two or more sites, the default one not explicit (GitHub issue #65)
        try:
            if len(hmlib.sites(cfg)) < 2 or not hmlib.default_site_gaps(cfg, root):
                return False, ph
            ph["site"] = hmlib.site(cfg)["name"]
        except hmlib.ConfigError:
            return False, ph
    if w.get("agent_ips_unread"):
        try:
            snap = hmlib.site_part(hmlib.proxmox_snapshot_file(root), hmlib.site(cfg)) or {}
            agent = (snap.get("guest_ip_sources") or {}).get("agent")
        except (OSError, hmlib.ConfigError):
            return False, ph
        if not agent or agent == "ok" or agent == "not queried":
            return False, ph
    if w.get("vmids_outside_ranges"):
        try:
            guests = (hmlib.site_part(hmlib.proxmox_snapshot_file(root), hmlib.site(cfg)) or {}).get("guests") or []
        except (OSError, hmlib.ConfigError):
            return False, ph
        fit = hmlib.vmid_fit(cfg, guests)
        if not fit:
            return False, ph
        ph["detail"] = fit
    return True, ph


def pending(root: Path, everything: bool = False, replaced=frozenset()) -> list[dict]:
    """Notes that apply to the repo at `root`, from releases after its reviewed version up to the installed one.
    `replaced`: repo files --sync-managed replaces with the template in this run (they count as current)."""
    cfg = hmlib.load_config(root)
    since = (0, 0, 0) if everything else vtuple(reviewed_version(cfg))
    upto = vtuple(installed_version())
    done = settled(cfg)
    out = []
    for n in all_notes():
        if not since < vtuple(n["version"]) <= upto or n["id"] in done:
            continue
        ok, ph = _check(n, cfg, Path(root), frozenset(replaced))
        if ok:
            n = dict(n)
            for field in ("text", "edited", "action", "after_replace"):
                if field in n:
                    for k, v in ph.items():
                        n[field] = n[field].replace("{" + k + "}", v)
            out.append(n)
    return out


def describe(n: dict) -> str:
    text = n["text"] + (" " + n["edited"] if n.get("edited") else "")
    return (f"[{n['version']} · {KIND_LABEL.get(n['kind'], n['kind'])} · {n['id']}] {text}\n"
            f"    → {n['action']}")


def settle(root: Path, key: str, ids: list[str]) -> str:
    """Record note ids under upgrades.declined / upgrades.done; returns the diff."""
    import config_set  # noqa: E402
    known = {n["id"] for n in all_notes()}
    bad = [i for i in ids if i not in known]
    if bad:
        raise SystemExit(f"upgrade_notes: unknown note id(s): {', '.join(bad)}")
    return config_set.edit_file(Path(root) / "homelab.yaml", [("add", key, i) for i in ids])


def mark_reviewed(root: Path) -> str:
    """Move upgrades.reviewed to the installed version (call only when nothing is pending) and drop the
    declined/done ids of notes it now covers."""
    import config_set  # noqa: E402
    cfg = hmlib.load_config(root)
    have = installed_version()
    covered = {n["id"] for n in all_notes() if vtuple(n["version"]) <= vtuple(have)}
    ops = [("set", REVIEWED_KEY, have, "upgrade notes settled up to this plugin version (init_repo.py --sync-managed)")]
    for key in (DECLINED_KEY, DONE_KEY):
        cur = hmlib.get(cfg, key)
        if isinstance(cur, list):
            keep = [x for x in cur if str(x) not in covered]
            ops.append(("set", key, keep) if keep else ("delete", key))
    return config_set.edit_file(Path(root) / "homelab.yaml", ops)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--all", action="store_true", help="ignore upgrades.reviewed")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--decline", nargs="+", metavar="ID", help="the user declined these notes: don't offer them again")
    ap.add_argument("--done", nargs="+", metavar="ID", help="these notes were applied (for ones whose condition stays)")
    a = ap.parse_args()
    root = hmlib.find_repo_root()
    if not root:
        print("upgrade_notes: no homelab.yaml found", file=sys.stderr)
        return 3
    if a.decline or a.done:
        for key, ids in ((DECLINED_KEY, a.decline), (DONE_KEY, a.done)):
            if ids:
                settle(root, key, ids)
                print(f"Recorded in {key}: {', '.join(ids)}")
        left = pending(root)
        print(f"{len(left)} suggestion(s) still pending." if left else
              "No suggestions left: run init_repo.py --sync-managed to record the review.")
        return 0
    notes = pending(root, a.all)
    if a.json:
        print(json.dumps(notes, indent=2, ensure_ascii=False))
    elif notes:
        print("\n".join(describe(n) for n in notes))
    else:
        print("No suggested changes from newer releases.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
