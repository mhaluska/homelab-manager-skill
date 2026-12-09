#!/usr/bin/env python3
"""A local copy of a remote OpenTofu state (s3 or http backend), so the remote is never the only copy.

    with_secrets.py <opentofu.state_secret> -- python3 tofu_state_copy.py [--env E | --site NAME]
    tofu_state_copy.py [--env E | --site NAME] --list      the copies, oldest first (no credentials needed)

Run it right after every `tofu apply` (and whenever wanted): `tofu state pull` from the environment's
directory into  <local state directory>/copies/<env>/<env>-<UTC time>-serial<N>.tfstate  (directory mode 700,
files 600; the local state directory is that of opentofu.local.path, default
~/.local/share/homelab/tofu-state/<site.name>/, which the Mac's backup should cover). Keeps the newest
opentofu.state_copies copies (default 10); a state identical to the newest copy is not written again.

The state is never printed: it can hold secrets in clear. With a local backend there is nothing to copy (the
state file itself is local) and it exits 0. A failed pull or write exits 1 and says why; a configuration problem 3.
The way back to a copy when the remote is unreachable: references/opentofu.md "Local fallback".
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hmlib  # noqa: E402
import tofu_init  # noqa: E402

DEFAULT_KEEP = 10
STAMP = "%Y%m%dT%H%M%SZ"


def keep_count(cfg) -> int:
    n = hmlib.get(cfg, "opentofu.state_copies", DEFAULT_KEEP)
    if n is None or n == "":
        return DEFAULT_KEEP
    if isinstance(n, bool) or not isinstance(n, int) or n < 1:
        raise hmlib.ConfigError(f"opentofu.state_copies must be a whole number of at least 1, not {n!r}.")
    return n


def state_dir(cfg, env: str) -> Path:
    """The directory of the local state (opentofu.local.path's, default ~/.local/share/homelab/tofu-state/<site>)."""
    p = str(hmlib.get(cfg, "opentofu.local.path") or "")
    if p:
        return Path(os.path.expanduser(p.replace("{env}", env))).parent
    site = hmlib.get(cfg, "site.name", "homelab") or "homelab"
    return Path.home() / ".local" / "share" / "homelab" / "tofu-state" / str(site)


def copies_dir(cfg, env: str) -> Path:
    return state_dir(cfg, env) / "copies" / env


def copy_re(env: str) -> re.Pattern:
    return re.compile(rf"{re.escape(env)}-(\d{{8}}T\d{{6}}Z)-serial(\d+)\.tfstate")


def copies(cfg, env: str) -> list[dict]:
    """The copies of an environment, oldest first: {path, time (UTC), serial}."""
    d, rx, out = copies_dir(cfg, env), copy_re(env), []
    if not d.is_dir():
        return out
    for f in d.iterdir():
        m = rx.fullmatch(f.name)
        if m and f.is_file():
            out.append({"path": f, "serial": int(m.group(2)),
                        "time": dt.datetime.strptime(m.group(1), STAMP).replace(tzinfo=dt.timezone.utc)})
    return sorted(out, key=lambda c: c["path"].name)


def state_meta(data: bytes) -> dict | None:
    """serial, lineage and resource count of a state document; None if it is none."""
    try:
        doc = json.loads(data)
    except ValueError:
        return None
    if not isinstance(doc, dict) or not isinstance(doc.get("serial"), int) or not doc.get("lineage"):
        return None
    return {"serial": doc["serial"], "lineage": str(doc["lineage"]), "resources": len(doc.get("resources") or [])}


def initialised_backend(env_dir: Path) -> str | None:
    """The backend type `tofu init` set up in this environment (.terraform/terraform.tfstate), None if not yet."""
    try:
        doc = json.loads((env_dir / ".terraform" / "terraform.tfstate").read_text())
    except (OSError, ValueError):
        return None
    return ((doc.get("backend") or {}).get("type")) if isinstance(doc, dict) else None


def private_dir(d: Path) -> None:
    d.mkdir(parents=True, exist_ok=True)
    d.chmod(0o700)
    if d.parent.name == "copies":
        d.parent.chmod(0o700)


def write_copy(d: Path, env: str, data: bytes, serial: int, now: dt.datetime) -> Path:
    """Write the copy as a 600 file through a temporary name, so a half-written copy never counts."""
    final = d / f"{env}-{now.astimezone(dt.timezone.utc).strftime(STAMP)}-serial{serial}.tfstate"
    tmp = d / f".{final.name}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, final)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return final


def prune(cfg, env: str, keep: int) -> list[Path]:
    """Remove all but the newest `keep` copies; returns the removed ones."""
    old = [c["path"] for c in copies(cfg, env)][:-keep]
    for p in old:
        p.unlink()
    return old


def pull(env_dir: Path) -> subprocess.CompletedProcess:
    return subprocess.run(["tofu", "state", "pull"], cwd=env_dir, capture_output=True, timeout=600)


def tail(text: bytes, lines: int = 6) -> str:
    rows = [r for r in text.decode(errors="replace").splitlines() if r.strip()]
    return "\n".join("  " + r for r in rows[-lines:])


def age(t: dt.datetime, now: dt.datetime) -> str:
    s = max(0, int((now - t).total_seconds()))
    return f"{s // 86400} d" if s >= 86400 else f"{s // 3600} h" if s >= 3600 else f"{s // 60} min"


def main(argv=None, now=None, puller=pull) -> int:
    ap = argparse.ArgumentParser(description="Copy a remote OpenTofu state to this Mac (never printed).")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--env")
    g.add_argument("--site", help="the site's environment (sites: in homelab.yaml)")
    ap.add_argument("--list", action="store_true", help="list the copies (oldest first), copy nothing")
    a = ap.parse_args(argv)
    now = now or dt.datetime.now(dt.timezone.utc)
    try:
        cfg = hmlib.load_config()
        env = a.env or hmlib.tofu_env(cfg, a.site)
        env_dir = Path(cfg["_root"]) / "tofu" / "environments" / env
        if not env_dir.is_dir():
            raise hmlib.ConfigError(f"{env_dir} does not exist")
        kind, keep = tofu_init.backend_kind(cfg), keep_count(cfg)
        if a.list:
            found = copies(cfg, env)
            for c in found:
                print(f"{c['path']}  serial {c['serial']}  {age(c['time'], now)} old")
            print(f"{len(found)} cop{'y' if len(found) == 1 else 'ies'} of {env} in {copies_dir(cfg, env)}"
                  + ("" if found else " (none yet)"), file=sys.stderr)
            return 0
        if kind == "local":
            print(f"{env}: local state backend — no copy needed (the state file itself is on this Mac: "
                  f"{tofu_init.local_path(cfg, env)}; the Mac's backup covers it).")
            return 0
        if kind not in tofu_init.SECRET_KINDS:
            raise hmlib.ConfigError(f"opentofu.state_backend must be local, s3 or http, not {kind!r}.")
        if hint := tofu_init.missing_credentials(cfg):
            raise hmlib.ConfigError(hint.format(script="tofu_state_copy.py"))
        have = initialised_backend(env_dir)
        if have != kind:
            raise hmlib.ConfigError(f"tofu/environments/{env} is {'initialised for ' + have if have else 'not initialised'}"
                                    f", homelab.yaml says {kind}: run tofu_init.py first.")
    except hmlib.ConfigError as e:
        print(f"tofu_state_copy: {e}", file=sys.stderr)
        return 3
    try:
        r = puller(env_dir)
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"tofu_state_copy: FAILED — `tofu state pull` did not run ({e}). No copy was made.", file=sys.stderr)
        return 1
    if r.returncode != 0:
        print(f"tofu_state_copy: FAILED — `tofu state pull` exited {r.returncode}; no copy was made:\n{tail(r.stderr)}",
              file=sys.stderr)
        return 1
    if not r.stdout.strip():
        print(f"{env}: the remote state is empty (nothing applied yet) — nothing to copy.")
        return 0
    meta = state_meta(r.stdout)
    if meta is None:
        print("tofu_state_copy: FAILED — `tofu state pull` returned no valid state document (not shown); no copy "
              "was made.", file=sys.stderr)
        return 1
    d = copies_dir(cfg, env)
    try:
        private_dir(d)
        found = copies(cfg, env)
        if found and found[-1]["path"].read_bytes() == r.stdout:
            print(f"{env}: unchanged since the newest copy {found[-1]['path']} (serial {meta['serial']}) — "
                  f"nothing new written; {len(found)} cop{'y' if len(found) == 1 else 'ies'} kept.")
            return 0
        went_back = bool(found) and found[-1]["serial"] > meta["serial"]
        if went_back:
            print(f"tofu_state_copy: warning — the remote serial {meta['serial']} is lower than the newest copy's "
                  f"({found[-1]['serial']}): was the remote state replaced? No older copy is removed this time.",
                  file=sys.stderr)
        path = write_copy(d, env, r.stdout, meta["serial"], now)
        removed = [] if went_back else prune(cfg, env, keep)
    except OSError as e:
        print(f"tofu_state_copy: FAILED — could not write the copy into {d}: {e}", file=sys.stderr)
        return 1
    print(f"{env}: copied the {kind} state (serial {meta['serial']}, {meta['resources']} resources) to {path}; "
          f"keeping the newest {keep}" + (f", removed {len(removed)} older" if removed else "") + ".")
    return 0


if __name__ == "__main__":
    sys.exit(main())
