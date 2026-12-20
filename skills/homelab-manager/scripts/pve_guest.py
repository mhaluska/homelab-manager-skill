#!/usr/bin/env python3
"""Status of a Proxmox guest, its pending changes, starting one that is stopped, shutting one down and rebooting one
(VMs and LXC containers).

    pve_guest.py status <guest…> [--json]           # read-only token
    pve_guest.py pending [<guest…>|--all] [--json]   # read-only token
    pve_guest.py start <guest…> [--timeout 120]      # provisioning token (HomelabProvisioner: VM.PowerMgmt)
    pve_guest.py shutdown <guest…> [--timeout 180]   # provisioning token; the guard asks
    pve_guest.py stop <guest…>                       # provisioning token; the guard asks
    pve_guest.py reboot <guest…> [--timeout 600]     # provisioning token; the guard asks
    pve_guest.py set-aio [<guest…>|--all] [--apply]  # read-only token; --apply: provisioning token, the guard asks

<guest> is a VMID or a guest name from the cluster. `start` only starts guests that are stopped (a running one
is left alone), waits for the Proxmox task and until the guest reports running, and prints the final status.
patch-linux.yml uses it when an LXC guest it rebooted comes back stopped instead of running (GitHub issue #59).
`shutdown` asks a running guest to shut down cleanly (ACPI or the QEMU guest agent for a VM, the container's init
for LXC) and waits up to --timeout seconds; a guest still running then is left running and reported (exit 1),
never forced. `stop` is the hard way, like pulling the power: only when a shutdown did not work, with the user's
yes. A guest that is already stopped is left alone (GitHub issue #155).
`pending` lists per guest (--all: every guest of the cluster) the config keys that change when Proxmox next starts
it (`key: current → pending`, or deleted). A disk whose pending string is the current one plus `aio=io_uring` is
marked aio only; exit 1 when anything else is pending (another option, a different size= from a resize in between,
CPU, memory, a deleted key …), so it is the check before a power cycle (GitHub issue #356).
`reboot` reboots running guests through Proxmox, one at a time and never forced: for a VM a shutdown and a new start
of its QEMU process, which applies pending changes (a reboot inside the guest applies nothing). It waits up to
--timeout seconds for the task, the guest running with an uptime younger than the reboot, nothing left pending and,
when the VM has the guest agent enabled, the agent answering. It stops at the first guest that fails and lists the
ones not rebooted; a guest that is not running is reported and left alone. The task runs on the node, so a guest on
the path to the Proxmox API may cut this Mac off for a while: failed reads are retried, past the timeout for up to
another 300 s, before it gives up naming the task to check in Proxmox.
`set-aio` lists each VM disk (scsi/virtio/sata/ide, no CD-ROM) whose config has no `aio=`, as its exact string and
the string with `,aio=io_uring` added (io_uring is Proxmox's default, which it leaves out of the config; the bpg
provider then sees an aio change on every disk change and can't resize such a disk online). --apply writes those
strings through the API: on a running VM a pending change, applied by the next `reboot` (check with `pending`).
Disks that already have `aio=` are skipped; containers have none.
--site NAME: a guest of another site's Proxmox (sites: in homelab.yaml), with that site's tokens. Without it, a
guest that is an inventory host takes its site from the inventory, like pve_snapshot.py (GitHub issue #197).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import hmlib  # noqa: E402
from proxmox_inventory import PVE, PveError  # noqa: E402
from pve_snapshot import base, find_guests, label, wait  # noqa: E402

DISK_RE = re.compile(r"(scsi|virtio|sata|ide)\d+")   # VM disks that take aio= (not efidisk, tpmstate, unused)
AIO = "aio=io_uring"
REBOOT_TIMEOUT = 600      # seconds for a guest to shut down, start and come back
UNREACHABLE_GRACE = 300   # more seconds past the timeout while the Proxmox API can't be reached
POLL = 5
UPTIME_SLACK = 5          # seconds: the guest's uptime is measured by Proxmox, the time since the reboot here
AGENT_WAIT = 120          # seconds the guest agent gets at least once the guest is back (after an API outage too)


def status(pve: PVE, g: dict) -> str:
    """running / stopped / paused …, as Proxmox reports it now."""
    return str((pve.get(base(g) + "/status/current") or {}).get("status") or "unknown")


def all_guests(pve: PVE, types=("qemu", "lxc")) -> list[dict]:
    """Every VM and container of the cluster (no templates), by VMID."""
    res = [r for r in (pve.get("/cluster/resources", type="vm") or [])
           if r.get("type") in types and not r.get("template")]
    return sorted(res, key=lambda r: int(r.get("vmid") or 0))


def _parts(s: str) -> list[str]:
    return [p for p in str(s).split(",") if p]


def aio_only(key: str, current, pending) -> bool:
    """A disk whose pending string is its current one plus aio=io_uring (the options in any order)."""
    if not DISK_RE.fullmatch(key) or current is None or pending is None:
        return False
    cur, new = _parts(current), _parts(pending)
    if not cur or not new or cur[0] != new[0] or any(p.startswith("aio=") for p in cur):
        return False
    return sorted(new[1:]) == sorted(cur[1:] + [AIO])


def pending_changes(pve: PVE, g: dict) -> list[dict]:
    """The keys the next Proxmox start changes: [{key, current, pending, delete, aio_only}] (current/pending None when
    the key is new or goes away)."""
    out = []
    for e in pve.get(base(g) + "/pending") or []:
        key = str(e.get("key") or "")
        if not key or ("pending" not in e and not e.get("delete")):
            continue
        cur = None if e.get("value") is None else str(e["value"])
        new = None if e.get("delete") or e.get("pending") is None else str(e["pending"])
        out.append({"key": key, "current": cur, "pending": new, "delete": bool(e.get("delete")),
                    "aio_only": not e.get("delete") and aio_only(key, cur, new)})
    return sorted(out, key=lambda c: c["key"])


def change_line(c: dict) -> str:
    cur = "(unset)" if c["current"] is None else c["current"]
    new = "deleted" if c["delete"] else c["pending"]
    return f"{c['key']}: {cur} → {new}" + ("  [aio only]" if c["aio_only"] else "")


def show_pending(pve: PVE, guests: list[dict], as_json: bool) -> int:
    res = {label(g): pending_changes(pve, g) for g in guests}
    other = sorted(w for w, cs in res.items() if any(not c["aio_only"] for c in cs))
    if as_json:
        print(json.dumps(res, indent=2))
        return 1 if other else 0
    for w, cs in res.items():
        if not cs:
            print(f"{w}: nothing pending")
            continue
        n_aio = sum(c["aio_only"] for c in cs)
        print(f"{w}: {len(cs)} pending" + (f" ({n_aio} aio only)" if n_aio else ""))
        for c in cs:
            print("  " + change_line(c))
    if other:
        print(f"\nPending besides aio=io_uring on {', '.join(other)}: the next Proxmox start applies it too. Check "
              "each one is wanted (a size= other than the disk's now: write the string again with the current size).")
    return 1 if other else 0


def start(pve: PVE, g: dict, timeout: int = 120, sleep=time.sleep) -> str:
    """Start a stopped guest and wait until it reports running; returns the final status."""
    st = status(pve, g)
    if st != "stopped":
        return st
    upid = pve.write("POST", base(g) + "/status/start")
    if upid:
        wait(pve, g["node"], upid, f"start {label(g)}")
    deadline = time.monotonic() + timeout
    while True:
        st = status(pve, g)
        if st == "running" or time.monotonic() >= deadline:
            return st
        sleep(2)


def _wait_stopped(pve: PVE, g: dict, upid, what: str, sleep=time.sleep) -> str | None:
    """Wait for a shutdown/stop task; the Proxmox error when it failed (e.g. the shutdown timed out), else None."""
    if not upid:
        return None
    try:
        wait(pve, g["node"], upid, what, sleep=sleep)
    except SystemExit as e:
        return str(e)
    return None


def shutdown(pve: PVE, g: dict, timeout: int = 180, sleep=time.sleep) -> tuple[str, str | None]:
    """Shut a running guest down cleanly within timeout seconds, never forced: (final status, error or None)."""
    st = status(pve, g)
    if st == "stopped":
        return st, None
    upid = pve.write("POST", base(g) + "/status/shutdown", timeout=timeout)
    err = _wait_stopped(pve, g, upid, f"shutdown {label(g)}", sleep)
    return status(pve, g), err


def stop(pve: PVE, g: dict, sleep=time.sleep) -> tuple[str, str | None]:
    """Stop a guest at once (no clean shutdown): (final status, error or None)."""
    st = status(pve, g)
    if st == "stopped":
        return st, None
    upid = pve.write("POST", base(g) + "/status/stop")
    err = _wait_stopped(pve, g, upid, f"stop {label(g)}", sleep)
    return status(pve, g), err


def agent_enabled(conf: dict) -> bool:
    """agent: 1 / enabled=1,fstrim_cloned_disks=1 … in a VM's config."""
    return any(p in ("1", "enabled=1") for p in _parts(conf.get("agent") or ""))


def reboot(pve: PVE, g: dict, timeout: int = REBOOT_TIMEOUT, grace: int = UNREACHABLE_GRACE, sleep=time.sleep,
           clock=time.monotonic) -> tuple[str, str]:
    """Reboot one running guest through Proxmox (never forced) and wait until it is back: ("rebooted", details),
    ("failed", why) or (its status, "") for a guest that is not running (left alone)."""
    try:
        cur = pve.get(base(g) + "/status/current") or {}
        if cur.get("status") != "running":
            return str(cur.get("status") or "unknown"), ""
        agent = g["type"] == "qemu" and agent_enabled(pve.get(base(g) + "/config") or {})
        t0 = clock()
        upid = pve.write("POST", base(g) + "/status/reboot")
    except PveError as e:
        return "failed", str(e)
    task = f"; check task {upid} in Proxmox" if upid else ""
    task_ok, back, agent_ok = not upid, False, not agent
    last_ok, api_err, agent_err, up = clock(), None, None, None
    deadline = t0 + timeout
    while True:
        try:
            if not task_ok:
                st = pve.get(f"/nodes/{g['node']}/tasks/{upid}/status") or {}
                if st.get("status") == "stopped":
                    if st.get("exitstatus") != "OK":
                        return "failed", f"the reboot task failed: {st.get('exitstatus')}"
                    task_ok = True
            if task_ok and not back:
                cur = pve.get(base(g) + "/status/current") or {}
                up = cur.get("uptime")
                if cur.get("status") == "running" and isinstance(up, (int, float)) \
                        and up <= clock() - t0 + UPTIME_SLACK:
                    back = True
                    deadline = max(deadline, clock() + AGENT_WAIT)
                    left = pending_changes(pve, g)
                    if left:
                        return "failed", ("back, but still pending: " + ", ".join(c["key"] for c in left)
                                          + " (`pve_guest.py pending` shows them)")
            last_ok, api_err = clock(), None
        except PveError as e:
            api_err = e
        if back and not agent_ok:
            try:
                pve.get(base(g) + "/agent/network-get-interfaces")
                agent_ok = True
            except PveError as e:
                agent_err = e
        if back and agent_ok:
            try:   # GitHub issue #356: `up` is from when it came back; waiting for the agent takes longer
                now_up = (pve.get(base(g) + "/status/current") or {}).get("uptime")
                up = now_up if isinstance(now_up, (int, float)) and now_up >= up else up
            except PveError:
                pass
            return "rebooted", f"running again for {int(up)} s" + (", guest agent answers" if agent else "")
        now = clock()
        if now >= deadline and not (api_err and now < deadline + grace):
            if api_err:
                return "failed", f"cannot reach the Proxmox API for {int(now - last_ok)} s ({api_err}){task}"
            if not task_ok:
                return "failed", f"the reboot task is still running after {timeout} s{task}"
            if not back:
                return "failed", (f"not back after {timeout} s: status {cur.get('status')}, uptime {up} s "
                                  f"(older than the reboot: it did not restart){task}")
            return "failed", (f"running again, but the guest agent did not answer within {int(now - t0)} s of the "
                              f"reboot ({agent_err})")
        sleep(POLL)


def aio_disks(pve: PVE, g: dict) -> list[tuple[str, str, str]]:
    """A VM's disks without aio=: [(key, its exact string, that string plus ,aio=io_uring)]. The string is the
    pending one when the disk already has a pending change (so writing it keeps that change)."""
    if g["type"] != "qemu":
        return []
    out = []
    for e in pve.get(base(g) + "/pending") or []:
        key = str(e.get("key") or "")
        if not DISK_RE.fullmatch(key) or e.get("delete"):
            continue
        s = str(e["pending"] if e.get("pending") is not None else e.get("value") or "")
        parts = _parts(s)
        if not parts or "media=cdrom" in parts or any(p.startswith("aio=") for p in parts):
            continue
        out.append((key, s, f"{s},{AIO}"))
    return sorted(out)


def set_aio(pve: PVE, guests: list[dict], apply: bool = False, sleep=time.sleep) -> int:
    """Dry run: what would be written. apply: write it, one guest at a time; stops at the first failure."""
    todo = [(g, aio_disks(pve, g)) for g in guests]
    for g, disks in todo:
        if g["type"] != "qemu":
            print(f"{label(g)}: a container (no aio=), skipped")
        elif not disks:
            print(f"{label(g)}: every disk has aio= (nothing to do)")
        else:
            print(f"{label(g)}:")
            for key, cur, new in disks:
                print(f"  {key}: {cur} → {new}")
    changing = [(g, d) for g, d in todo if d]
    if not changing:
        return 0
    names = " ".join(str(g["vmid"]) for g, _ in changing)
    if not apply:
        print(f"\nDry run, nothing written. With the user's yes: `pve_guest.py set-aio {names} --apply`.")
        return 0
    done = []
    for i, (g, disks) in enumerate(changing):
        try:
            upid = pve.write("POST", base(g) + "/config", **{k: new for k, _, new in disks})
            if upid:
                wait(pve, g["node"], upid, f"set aio {label(g)}", sleep=sleep)
        except SystemExit as e:   # PveError, or the config task failed
            print(f"{label(g)}: not written: {e}")
            rest = [label(r) for r, _ in changing[i + 1:]]
            if rest:
                print("Not written: " + ", ".join(rest))
            return 1
        done.append(g)
        print(f"{label(g)}: written ({', '.join(k for k, _, _ in disks)})")
    names = " ".join(str(g["vmid"]) for g in done)
    print(f"\nOn a running VM these wait for the next Proxmox start: `pve_guest.py pending {names}` shows them as aio "
          f"only, `pve_guest.py reboot {names}` applies them (the user's yes, in their maintenance window).")
    return 0


READ_ACTIONS = ("status", "pending")
ALL_ACTIONS = ("pending", "set-aio")


def reboot_all(pve: PVE, guests: list[dict], timeout: int = REBOOT_TIMEOUT, **kw) -> int:
    """One guest at a time; stops at the first that fails and lists the ones not rebooted."""
    for i, g in enumerate(guests):
        res, info = reboot(pve, g, timeout, **kw)
        if res == "rebooted":
            print(f"{label(g)}: rebooted, {info}")
        elif res == "failed":
            print(f"{label(g)}: reboot failed: {info}")
            rest = guests[i + 1:]
            if rest:
                print("Not rebooted: " + ", ".join(label(r) for r in rest))
            return 1
        else:
            print(f"{label(g)}: {res}, left alone (not rebooted)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("action", choices=["status", "pending", "start", "shutdown", "stop", "reboot",
                                          "set-aio"])
    ap.add_argument("guests", nargs="*")
    ap.add_argument("--all", action="store_true", help="pending, set-aio: every guest (VM) of the cluster")
    ap.add_argument("--apply", action="store_true", help="set-aio: write the strings (else a dry run)")
    ap.add_argument("--json", action="store_true", help="status, pending: print JSON")
    ap.add_argument("--timeout", type=int, help="start: seconds to wait for running (default 120); "
                                                "shutdown: seconds the guest gets to shut down (default 180); "
                                                "reboot: seconds for each guest to come back "
                                                f"(default {REBOOT_TIMEOUT})")
    ap.add_argument("--site", help="the site whose Proxmox holds the guests (default: from the inventory, else the "
                                   "default site)")
    a = ap.parse_args()
    if a.all and (a.guests or a.action not in ALL_ACTIONS):
        ap.error(f"--all goes with {' or '.join(ALL_ACTIONS)} and no guests")
    if a.apply and a.action != "set-aio":
        ap.error("--apply goes with set-aio")
    if not a.all and not a.guests:
        ap.error("name the guests (VMIDs or names)" + (" or --all" if a.action in ALL_ACTIONS else ""))
    try:
        cfg = hmlib.load_config()
        site = a.site or hmlib.infer_site(cfg, a.guests, prog="pve_guest")
        px = hmlib.proxmox_site(cfg, site)
        read = a.action in READ_ACTIONS or (a.action == "set-aio" and not a.apply)
        secret = hmlib.proxmox_token_name(px, "read_only" if read else "provisioning")
        pve = PVE(hmlib.pick_endpoint(px), hmlib.read_secret(cfg, secret), hmlib.proxmox_ssl_context(cfg, px))
    except hmlib.ConfigError as e:
        print(f"pve_guest: {e}", file=sys.stderr)
        return 3
    if a.all:
        guests = all_guests(pve, ("qemu",) if a.action == "set-aio" else ("qemu", "lxc"))
    else:
        guests = find_guests(pve, a.guests, hmlib.site_hint(cfg, site))
    if a.action == "status":
        res = {w: status(pve, g) for w, g in zip(a.guests, guests)}
        print(json.dumps(res, indent=2) if a.json else "\n".join(f"{w}: {s}" for w, s in res.items()))
        return 0
    if a.action == "pending":
        return show_pending(pve, guests, a.json)
    if a.action == "set-aio":
        return set_aio(pve, guests, a.apply)
    if a.action == "reboot":
        return reboot_all(pve, guests, a.timeout or REBOOT_TIMEOUT)
    rc = 0
    for g in guests:
        before = status(pve, g)
        if a.action == "start":
            st = start(pve, g, a.timeout or 120)
            print(f"{label(g)}: {'started, ' if before == 'stopped' else ''}{st}")
            rc |= st != "running"
            continue
        st, err = shutdown(pve, g, a.timeout or 180) if a.action == "shutdown" else stop(pve, g)
        if before == "stopped":
            print(f"{label(g)}: already stopped")
        elif st == "stopped":
            print(f"{label(g)}: {'shut down' if a.action == 'shutdown' else 'stopped (hard)'}, stopped")
        else:
            print(f"{label(g)}: {a.action} failed, still {st}" + (f" ({err})" if err else "")
                  + (": `pve_guest.py stop` is the hard way, only with the user's yes" if a.action == "shutdown" else ""))
        rc |= st != "stopped"
    return rc


if __name__ == "__main__":
    sys.exit(hmlib.exit_main(main))
