#!/usr/bin/env python3
"""PreToolUse guard for Bash commands — the enforced part of homelab-manager's safety rules.

The skill text tells Claude how to behave; this hook makes the important rules hold
even if Claude gets it wrong. It returns one of:
  deny  — never allowed (scan outside authorized ranges, -auto-approve, printing secrets,
          non-English issues or pull requests on the plugin's own GitHub repository, a writing script of a plugin
          version older than the repository's upgrades.reviewed)
  ask   — the user must approve in the Claude app (destroy, replace, reboot, patching, …)
  allow — a command that only reads, when the repository opted in (permissions.auto_allow_readonly) and nothing
          above applies
  (no output) — normal Claude Code permission handling
A read-only script of such an older version adds a note for Claude (additionalContext) to whichever of these applies.

It also scans the contents of scripts that a command executes, so wrapping a
dangerous command in a generated script does not bypass approval.
Fails closed: if the hook itself errors (a broken install, unreadable input, a bug, its time budget used up),
it asks.
"""
from __future__ import annotations

import ast
import glob
import hashlib
import json
import os
import posixpath
import re
import shlex
import shutil
import subprocess
import sys
import time
from pathlib import Path

PLUGIN_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PLUGIN_ROOT / "skills" / "homelab-manager" / "scripts"))
try:
    import hmlib  # noqa: E402
except Exception as _e:  # noqa: BLE001 — a broken install must not let commands run unguarded: main() asks
    hmlib = None
    HMLIB_ERROR: Exception | None = _e
else:
    HMLIB_ERROR = None

DENY, ASK = "deny", "ask"
# One time budget for everything a single hook run starts (yq, tofu show, git): hooks.json kills the hook at
# 90 s and Claude Code then runs the command unguarded, so the hook must answer well before that.
BUDGET_S = 45
_deadline: float | None = None   # set by main(); None (tests, imports) = no budget


class OutOfTime(Exception):
    """The hook's time budget is used up: main() asks."""


def time_left(cap: float) -> float:
    """Timeout for the next subprocess: at most cap, and never past the hook's budget."""
    if _deadline is None:
        return cap
    left = _deadline - time.monotonic()
    if left < 2:
        raise OutOfTime()
    return min(cap, left)


_configs: dict[str, dict] = {}


def load_config(root) -> dict:
    """hmlib.load_config once per repository and hook run (each call starts yq)."""
    key = str(root)
    if key not in _configs:
        time_left(20)
        _configs[key] = hmlib.load_config(root)
    return _configs[key]
ISSUES_SEND = "Sends skill issues from skill_issues.md to the plugin's public GitHub repository (gh issue create / comment)."
ISSUES_TESTED = ("Posts a test result for a fix as a comment on the plugin's public GitHub repository "
                 "(issues.py tested --post): only after the user's yes to the text shown.")

# (regex, decision, reason). Applied to the command text and to executed script contents.
RULES: list[tuple[re.Pattern, str, str]] = [
    # --- never ---------------------------------------------------------------------
    (re.compile(r"\b(tofu|terraform)\b[^\n;&|]*\s--?auto-approve\b"), DENY,
     "-auto-approve skips plan review. Run `tofu plan -out=<file>`, show the plan to the user, then `tofu apply <file>`."),
    (re.compile(r"\bsecurity\s+find-(generic|internet)-password\b[^\n;&|]*\s-[wg]\b"), DENY,
     "This would print a keychain secret. Use scripts/with_secrets.py, which injects it into the command's environment without printing it."),
    (re.compile(r"\bsecurity\s+(dump-keychain|export)\b"), DENY, "Dumping or exporting the keychain is not allowed."),
    (re.compile(r"\b(cat|less|more|head|tail|bat|cp|mv|scp|rsync|base64|xxd|od|strings|openssl|pbcopy|grep|awk|sed)\b"
                r"[^\n;&|]*\.ssh/id_[A-Za-z0-9_-]+(?![A-Za-z0-9_.-])"), DENY,
     "Private SSH keys must not be read, copied or printed. Use the SSH agent (ssh-add -L lists public keys)."),
    (re.compile(r"\bnmap\b[^\n;&|]*\s-iR\b"), DENY, "Random-target scanning (-iR) is never allowed."),
    (re.compile(r"\bnmap\b[^\n;&|]*\s-D\s"), DENY, "Decoy scanning (-D) is not allowed."),
    (re.compile(r"\bgit\b[^\n;&|]*\scredential(-[\w-]+)?\s+(fill|get)\b|\bgit-credential-[\w-]+\s+get\b"
                r"|\bgh\s+auth\s+git-credential\b"), DENY, "This would print a stored Git or GitHub credential."),
    # --- OpenTofu state / destructive -----------------------------------------------
    (re.compile(r"\b(tofu|terraform)\b[^\n;&|]*\s(destroy|taint|untaint|force-unlock)\b"), ASK,
     "Destroys resources or overrides state/locks."),
    (re.compile(r"\b(tofu|terraform)\b[^\n;&|]*\s(plan\b[^\n;&|]*\s--?destroy|apply\b[^\n;&|]*\s--?(destroy|refresh-only))\b"),
     ASK, "Plans or applies destroying every resource (-destroy), or applies a refresh-only run that rewrites state."),
    (re.compile(r"\b(tofu|terraform)\b[^\n;&|]*\sstate\s+(rm|mv|push|replace-provider)\b"), ASK,
     "Edits OpenTofu state directly."),
    (re.compile(r"\b(tofu|terraform)\b[^\n;&|]*\simport\b"), ASK, "Imports an existing resource into OpenTofu state."),
    (re.compile(r"\b(tofu|terraform)\b[^\n;&|]*\s-replace="), ASK, "Forces replacement (destroy + recreate) of a resource."),
    # --- Proxmox CLI / API -------------------------------------------------------------
    (re.compile(r"\b(qm|pct)\s+(destroy|stop|shutdown|reboot|reset|suspend|migrate|remote-migrate|resize|set|create|clone|"
                r"restore|importdisk|import|disk|move[-_]disk|move[-_]volume|rollback|delsnapshot|template|unlock|mount)\b"), ASK,
     "Changes a Proxmox VM/container directly (outside OpenTofu)."),
    (re.compile(r"\bpvesh\s+(create|set|delete)\b"), ASK, "Writes to the Proxmox API."),
    (re.compile(r"pve_snapshot\.py\b(?![^\n;&|]*--dry-run)[^\n;&|]*\s(delete|rollback|restore|prune)\b"), ASK,
     "Deletes guest snapshots or rolls a guest back to one (its changes since are lost)."),
    (re.compile(r"pve_guest\.py\b[^\n;&|]*[\s'\"](shutdown|stop|reboot)(?=[\s;&|)'\"]|$)"), ASK,
     "Shuts a Proxmox guest down, stops it hard or reboots it (its services go down; stop is like pulling the power)."),
    (re.compile(r"pve_guest\.py\b(?=[^\n;&|]*\s--apply\b)[^\n;&|]*\sset-aio\b"), ASK,
     "Writes aio=io_uring into Proxmox VM disk configs (pending until the next Proxmox start; GitHub issue #356)."),
    # --- Zabbix (zabbix_api.py, GitHub issues #168-#174) --------------------------------
    (re.compile(r"zabbix_api\.py\b[^\n;&|]*\sapply\b"), ASK,
     "Applies a Zabbix plan: changes hosts, templates or other monitoring objects on the Zabbix server."),
    (re.compile(r"zabbix_api\.py\b[^\n;&|]*\smaintenance\s+(start|stop)\b"), ASK,
     "Opens or closes a Zabbix maintenance window (problems on those hosts stop alerting while it is open)."),
    (re.compile(r"zabbix_api\.py\b[^\n;&|]*\smaintenance\s+prune\b[^\n;&|]*\s--apply\b"), ASK,
     "Deletes ended Zabbix maintenance windows the skill opened (GitHub issue #348)."),
    (re.compile(r"zabbix_api\.py\b[^\n;&|]*\sack\b"), ASK,
     "Acknowledges (and may close) Zabbix problems on a host."),
    (re.compile(r"zabbix_api\.py\b[^\n;&|]*\sexecute-now\b"), ASK,
     "Runs a Zabbix item or discovery rule now (GitHub issue #363)."),
    (re.compile(r"zabbix_api\.py\b(?![^\n;&|]*--compare)[^\n;&|]*\stemplate-import\b"), ASK,
     "Imports a template into Zabbix (updates it on every host that links it)."),
    (re.compile(r"zabbix_api\.py\b[^\n;&|]*\s(template-fetch\b|templates\b[^\n;&|]*--upstream\b)"), ASK,
     "Downloads official Zabbix template files from the Zabbix repository on GitHub."),
    # --- OPNsense (opnsense_api.py, GitHub issue #235): every write needs --apply; `--ap…` (an abbreviation the
    # script refuses anyway) asks too
    (re.compile(r"opnsense_api\.py\b[^\n;&|]*\s--ap\w*"), ASK,
     "Changes an OPNsense firewall through its API (Zabbix agent settings, HAProxy server state, publishing or "
     "removing a site on HAProxy, a firmware update with a reboot, or a plugin install)."),
    # --- launchd (the scheduled read-only check, GitHub issue #150) ----------------------
    (re.compile(r"scheduled_check\.py\b[^\n;&|]*\s(install|uninstall)\b"), ASK,
     "Installs or removes a LaunchAgent that runs the homelab check on a schedule (persistent; user's yes)."),
    (re.compile(r"\blaunchctl\s+(bootstrap|bootout|load|unload|enable|disable|kickstart|submit|remove)\b"), ASK,
     "Loads, removes or starts a launchd job (runs on its own, outside this session)."),
    # --- LXD / Incus (containers on a NAS or an LXD/Incus host) -------------------------
    (re.compile(r"lxd_snapshot\.py\b(?![^\n;&|]*--dry-run)[^\n;&|]*\s(delete|restore|rollback|prune)\b"), ASK,
     "Deletes an LXD/Incus snapshot or restores an instance to one (its changes since are lost)."),
    (re.compile(r"\b(lxc|incus)\s+((snapshot\s+)?(delete|rm|restore)\b|query\b[^\n;&|]*(-X\s*|--request[ =])(PUT|PATCH|DELETE)\b)"), ASK,
     "Deletes or restores an LXD/Incus instance or snapshot, or changes it through the API."),
    (re.compile(r"\bpvecm\s+(add|addnode|delnode|expected|create|updatecerts)\b"), ASK, "Changes Proxmox cluster membership/quorum."),
    (re.compile(r"\bha-manager\s+(add|remove|set|migrate|relocate|crm-command)\b"), ASK, "Changes Proxmox HA configuration."),
    (re.compile(r"\bpvesm\s+(add|remove|set|free|alloc)\b"), ASK, "Changes Proxmox storage."),
    (re.compile(r"\b(zfs\s+(destroy|rollback)|zpool\s+(destroy|remove|detach|offline|labelclear))\b"), ASK, "Destructive ZFS operation."),
    # GitHub issue #368: `zpool upgrade` and `zpool upgrade -v` only list; with a pool, -a or -V, or a pool from xargs,
    # it enables features for good (redirections before the argument are skipped; other options
    # belong to `ansible … -a 'zpool upgrade' -b`)
    (re.compile(r"\bzpool\s+upgrade(?:[ \t]+\d*(?:>>?|<|>&|&>)[ \t]*[^\s;|]+)*[ \t]+(?!\d*[<>])(?:-[a-zA-Z]*(?:a\b|V)|--[ \t]|[\"']?[\w$({`\\])"
                r"|\bxargs\b[^\n;&|]*\bzpool\s+upgrade\b|\bzpool\s+set\b[^\n;&|]*\bfeature@"), ASK,
     "Enables ZFS pool features: can't be undone, and an older ZFS (a fallback kernel, another host) may not import the "
     "pool afterwards."),
    (re.compile(r"\b(curl|wget|http|xh)\b[^\n;&|]*api2[^\n;&|]*(-X\s*(POST|PUT|PATCH|DELETE)|--request[\s=]+(POST|PUT|PATCH|DELETE)|\s-d|--data|\s(-F|--form|-T|--upload-file|--json)\b)"
                r"|\b(curl|wget|http|xh)\b[^\n;&|]*(-X\s*(POST|PUT|PATCH|DELETE)|--request[\s=]+(POST|PUT|PATCH|DELETE)|\s-d|--data|\s(-F|--form|-T|--upload-file|--json)\b)[^\n;&|]*api2"), ASK,
     "Writes to the Proxmox API directly."),
    (re.compile(r"\bpveum\b[^\n;&|]*\s(add|create|delete|del|modify|set|remove|passwd|unlock|useradd|userdel|usermod"
                r"|groupadd|groupdel|groupmod|roleadd|roledel|rolemod|aclmod|acldel)\b"), ASK,
     "Changes Proxmox users, groups, roles, tokens or permissions."),
    (re.compile(r"\b(qmrestore|pct\s+restore)\b"), ASK, "Restores a guest from a backup (overwrites it with --force)."),
    (re.compile(r"\b(lvremove|vgremove|pvremove|lvreduce|wipefs|mkfs(\.\w+)?|blkdiscard)\b|\bsgdisk\b[^\n;&|]*\s(-Z|--zap(-all)?)\b"
                r"|\bdd\b[^\n;&|]*\bof=/dev/|\bdiskutil\s+(erase\w*|partitionDisk|zeroDisk|secureErase)\b"), ASK,
     "Destroys a volume, a file system or a disk's contents."),
    (re.compile(r"(\b|/)reset-configuration\b|/system\s+(backup\s+load|package\s+downgrade)\b"), ASK,
     "Resets a RouterOS device or replaces its configuration or packages."),
    (re.compile(r"\b(ssh|pct\s+(exec|enter)|qm\s+guest\s+exec|lxc\s+exec|incus\s+exec|docker\s+exec|podman\s+exec|ansible)"
                r"(?![\w-])[^\n]*\brm\s+(-[a-zA-Z]*[rR]|--recursive\b)"), ASK,
     "Deletes files recursively on a remote system or in a guest."),
    # --- reboots / patching -----------------------------------------------------------
    (re.compile(r"\bapt(-get)?\s+(-\S+\s+)*(upgrade|dist-upgrade|full-upgrade|remove|purge|autoremove)\b"
                r"|\b(dnf|yum)\s+(-\S+\s+)*(upgrade|update|distro-sync|remove|autoremove|erase)\b"
                r"|\bzypper\s+(-\S+\s+)*(up|update|dup|dist-upgrade|rm|remove)\b|\bpveupgrade\b"), ASK,
     "Upgrades or removes packages directly. Patching goes through the patch playbooks (health checks, batches)."),
    (re.compile(r"\b(ssh|ansible)(?![\w-])[^\n]*\b(reboot|shutdown|poweroff|halt|init\s+[06])\b"), ASK, "Reboots or shuts down remote systems."),
    (re.compile(r"\bsystemctl\s+(reboot|poweroff|halt|kexec)\b"), ASK, "Reboots or shuts down a system."),
    (re.compile(r"\bansible\b[^\n]*-m\s+(ansible\.(builtin|windows)\.)?(win_)?reboot\b"), ASK, "Reboots remote systems."),
    (re.compile(r"\bRestart-Computer\b|\bStop-Computer\b"), ASK, "Reboots or shuts down Windows systems."),
    (re.compile(r"\bredfish_command\b|\bipmitool\b[^\n;&|]*\s(power|chassis\s+power|mc\s+reset|raw)\b"), ASK,
     "BMC power or reset action (Redfish/IPMI): powers off or reboots a server."),
    (re.compile(r"\b(set-inform|syswrapper\.sh|upgrade\s+https?://)|\bmca-cli-op\s+(?!info\b)\S"
                # write requests to the Integration API or to the classic API's command/configuration paths
                # (/api/s/<site>/cmd|rest|set|upd|group, GitHub #77); /api/login and the stat/ reads pass
                r"|\b(curl|wget|http|xh)\b[^\n;&|]*(integration/v1|/api/s/[^/\s]+/(cmd|rest|set|upd|group)\b)[^\n;&|]*"
                r"(-X\s*(POST|PUT|PATCH|DELETE)|--request[\s=]+(POST|PUT|PATCH|DELETE)|\s-d|--data|\s(-F|--form|-T|--upload-file|--json)\b)"
                r"|\b(curl|wget|http|xh)\b[^\n;&|]*(-X\s*(POST|PUT|PATCH|DELETE)|--request[\s=]+(POST|PUT|PATCH|DELETE)|\s-d|--data|\s(-F|--form|-T|--upload-file|--json)\b)"
                r"[^\n;&|]*(integration/v1|/api/s/[^/\s]+/(cmd|rest|set|upd|group)\b)"), ASK,
     "Changes a UniFi device or the UniFi controller (adoption, reset, firmware, configuration)."),
    # --- GitHub (gh) / issue tracker --------------------------------------------------
    (re.compile(r"\bgh\s+auth\s+token\b|\bgh\s+auth\s+status\b[^\n;&|]*(--show-token|\s-t\b)"), DENY,
     "This would print the GitHub token."),
    (re.compile(r"\bgh\s+issue\s+(create|close|delete|edit|comment|reopen|transfer|lock|unlock|pin|unpin)\b"), ASK,
     "Creates or changes a GitHub issue (public on a public repository)."),
    (re.compile(r"\bgh\s+(label\s+(create|edit|delete|clone)|release\s+(create|delete|edit|upload)"
                r"|repo\s+(delete|archive|rename|edit)|secret\s+(set|delete)|variable\s+(set|delete)"
                r"|pr\s+merge|workflow\s+run)\b"), ASK, "Changes the GitHub repository or its settings."),
    (re.compile(r"\bgh\s+api\b(?![^\n;&|]*(-X|--method)\s*GET)[^\n;&|]*((-X|--method)\s*(POST|PUT|PATCH|DELETE)"
                r"|\s(-f|-F|--field|--raw-field|--input)\b)"), ASK, "Writes to the GitHub API."),
    # not `tested`: its --note often says "report" (the next rule covers its send)
    (re.compile(r"issues\.py\b(?!['\"]?\s+tested\b)[^\n;&|]*(?<!--status)\s(open|report)\b(?![^\n;&|]*--dry-run)"), ASK,
     ISSUES_SEND),
    (re.compile(r"issues\.py\b[^\n;&|]*\stested\b[^\n;&|]*\s--post\b"), ASK, ISSUES_TESTED),   # GitHub #337
    (re.compile(r"issues\.py\b(?!['\"]?\s+tested\b)(?![^\n;&|]*--dry-run)[^\n;&|]*\sreport\b[^\n;&|]*\s--force\b"),
     ASK,
     "Sends skill issues although issues.py found host names or tokens it could not redact: only after the user "
     "checked them (issues.auto_send does not cover this)."),
    (re.compile(r"(config_set\.py|\byq\b[^\n;&|]*\s-i\b)[^\n;&|]*issues\.auto_send\s*=(?!=)"), ASK,
     "Lets skill issues be sent to the public plugin repository without asking (issues.auto_send): only on the "
     "user's own request."),
    (re.compile(r"(config_set\.py|\byq\b[^\n;&|]*\s-i\b)[^\n;&|]*permissions\.auto_allow_readonly\s*=(?!=)"), ASK,
     "Lets this plugin's read-only scripts run without a permission prompt (permissions.auto_allow_readonly): "
     "only on the user's own request."),
    (re.compile(r"(config_set\.py|\byq\b[^\n;&|]*\s-i\b)[^\n;&|]*zabbix\.manage_access\s*=(?!=)"
                r"(?!\s*['\"]?(false|no|off|0)\b)"), ASK,
     "Lets the skill manage Zabbix users, roles, API tokens and authentication (zabbix.manage_access): only on the "
     "user's own request."),
    # --- templates / git / misc -------------------------------------------------------
    (re.compile(r"\bpacker\s+build\b[^\n;&|]*\s-force\b"), ASK, "packer build -force overwrites an existing template."),
    (re.compile(r"\bgit\b[^\n;&|]*\spush\b[^\n;&|]*\s(--force(-with-lease|-if-includes)?|-f|--mirror|--delete|-d|--prune|\+\S+|:\S+)(?=\s|$)"),
     ASK, "Force-push or deleting a remote branch rewrites Git history (also `+branch`, `:branch`, --mirror, --prune)."),
    (re.compile(r"\brm\b[^\n;&|]*(\.tfstate|\.terraform\b)"), ASK, "Deletes OpenTofu state or the provider directory."),
    (re.compile(r"(\bcurl\b|\bwget\b|base64\s+(-d|--decode|-D))[^\n;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b"), ASK,
     "Pipes downloaded or decoded content into a shell."),
    (re.compile(r"\bsudo\s+nmap\b"), ASK, "Runs nmap as root (OS detection). Root nmap can do anything on this Mac."),
    (re.compile(r"\bnmap\b[^\n;&|]*\s(--script(?=[\s=]|$)|-sC\b|-A\b)"), ASK, "NSE scripts are intrusive."),
    (re.compile(r"\bnmap\b[^\n;&|]*\s(-sI|-b)(?=\s|$)"), ASK,
     "Idle (-sI) and FTP bounce (-b) scans go through a third host and are aimed at others' networks."),
    (re.compile(r"nmap_scan\.py\b[^\n;&|]*--profile[ =]os\b"), ASK, "OS detection needs `sudo nmap -O`."),
    (re.compile(r"(config_set\.py|\byq\b[^\n;&|]*\s-i\b)[^\n;&|]*authorized_ranges\s*\+?=(?!=)"), ASK,
     "Widens the scan scope (network.authorized_ranges): only for ranges the user owns, with their yes."),
    (re.compile(r"config_set\.py\b[^\n;&|]*\s['\"]?(network\s*=|network\.excluded_hosts\s*-?=(?!=)"
                r"|[\w.\[\]-]*verify_tls\s*=\s*['\"]?(false|no|off|0)\b"
                r"|[\w.\[\]-]*allow_http\s*=\s*['\"]?(true|yes|on|1)\b)"), ASK,
     "Narrows the scan exclusions, replaces the network settings, turns off TLS certificate checks or allows a plain "
     "http Proxmox endpoint: only with the user's yes."),
    (re.compile(r"\bgit\b[^\n;&|]*\scommit\b[^\n;&|]*\s(--no-verify|-n)(?=\s|$)"), ASK,
     "Skips the repository's pre-commit hook, which blocks committing secrets."),
    (re.compile(r"(?i)\bgit\b[^\n;&|]*(\s-c\s*core\.hookspath=|\sconfig\b[^\n;&|]*\s(--unset(-all)?\s+core\.hookspath\b"
                r"|core\.hookspath\s+\S))"), ASK,
     "Changes or turns off the repository's Git hooks (the pre-commit check that blocks committing secrets)."),
]

# ansible-playbook runs that change systems in high-impact ways
HIGH_IMPACT_PLAYBOOK = re.compile(r"(patch|upgrade|reboot|remove|destroy|decommission|rolling|drain|uninstall)", re.I)

# nmap options whose next argument is a value, not a target
NMAP_VALUE_OPTS = {"-p", "-oX", "-oN", "-oG", "-oA", "-oS", "-oM", "-iL", "--exclude", "--excludefile", "-e", "-S", "-D",
                   "--top-ports", "--script", "--script-args", "--max-retries", "--host-timeout", "--source-port", "-g",
                   "--data-length", "--min-rate", "--max-rate", "--min-parallelism", "--max-parallelism",
                   "--scan-delay", "--max-scan-delay", "--min-rtt-timeout", "--max-rtt-timeout", "--initial-rtt-timeout",
                   "--version-intensity", "--ttl", "--dns-servers", "--stylesheet", "--datadir", "--resume", "-M",
                   "--port-ratio", "--exclude-ports", "--proxies", "--spoof-mac", "--mtu", "-iR",
                   "--stats-every", "--min-hostgroup", "--max-hostgroup", "--max-os-tries", "--script-timeout",
                   "--script-args-file", "--script-help", "--scanflags", "--servicedb", "--versiondb", "--data",
                   "--data-string", "--ip-options"}
# nmap_scan.py options whose next argument is a value, not a target
NMAP_SCAN_VALUE_OPTS = {"--profile", "--ports", "--top-ports", "--out", "--interface", "-e", "--site",
                        "--forget-missing", "--host-timeout"}
# ssh_probe.py options whose next argument is a value, not a target
SSH_PROBE_VALUE_OPTS = {"--user", "--port", "--timeout", "--jobs", "--site"}
# seconds the guard waits for ansible-inventory to resolve ssh_probe.py's host names (the hook has 90)
INVENTORY_TIMEOUT = 30

SCRIPT_RUNNERS = {"bash", "sh", "zsh", "dash", "ksh", "python", "python3", "perl", "ruby", "node", "source", "."}
PYTHON_RE = re.compile(r"^python[0-9.]*$")
# a token whose value a Python script only knows at run time (a variable, an f-string field)
UNKNOWN = "__hm_runtime_value__"
# Python calls that run a program: subprocess.*, os.system/popen/exec*/spawn*, asyncio subprocesses
PY_EXEC_CALLS = re.compile(r"^(run|call|check_call|check_output|Popen|getoutput|getstatusoutput|system|popen"
                           r"|exec[lv]p?e?|spawn[lv]p?e?|create_subprocess_exec|create_subprocess_shell)$")


HEREDOC_RUNNERS = SCRIPT_RUNNERS | {"ssh", "eval", "xargs", "osascript"}
SHELL_KEYWORDS = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "}"}


CASE_RE = re.compile(r"""case[ \t]+("[^"]*"|'[^']*'|[^\s;]+)[ \t]+in(?=[\s;])""")


class Shell:
    """Split a command into simple commands the way the shell would: separators inside quotes don't
    split, $(…) and `…` are commands of their own, comments are dropped, and heredoc bodies are
    data unless a command on their line runs them (bash <<EOF, cat <<EOF | sh, ssh host <<EOF).

    segments   — simple commands, in order
    piped      — per segment: True when it reads the output of the segment before it (`a | b`)
    code       — (language, body) of heredocs that a shell/interpreter executes (checked like commands);
                 language is "python" for a Python interpreter reading its program from stdin, else "shell"
    rule_text  — the command without data heredoc bodies (for the RULES regexes)
    writes     — (target, body) of data heredocs written to a file (`cat > x.sh <<EOF`, `cat <<EOF | tee x.sh`), so
                 a later `bash x.sh` in the same command is checked by that body
    An unquoted heredoc delimiter makes the shell run $(…) and `…` inside the body even when the body is data:
    those are commands of their own.
    """

    def __init__(self, command: str):
        self.s = command
        self.segments: list[str] = []
        self.piped: list[bool] = []
        self._pipe = False
        self.code: list[tuple[str, str]] = []
        self.data_spans: list[tuple[int, int]] = []
        self.writes: list[tuple[str, str]] = []
        end = self.parse(0, None)
        while end < len(self.s):  # stray `)` or backtick at top level: keep going
            end = self.parse(end + 1, None)
        text, last = [], 0
        for a, b in self.data_spans:
            text.append(self.s[last:a])
            last = b
        self.rule_text = "".join(text) + self.s[last:]

    def flush(self, buf: list[str]):
        t = "".join(buf).strip()
        if t:
            self.segments.append(t)
            self.piped.append(self._pipe)
            self._pipe = False
        buf.clear()

    def squote(self, i: int, buf: list[str]) -> int:
        j = self.s.find("'", i + 1)
        j = len(self.s) - 1 if j < 0 else j
        buf.append(self.s[i:j + 1])
        return j + 1

    def dquote(self, i: int, buf: list[str]) -> int:
        s, n = self.s, len(self.s)
        buf.append('"')
        i += 1
        while i < n:
            c = s[i]
            if c == "\\" and i + 1 < n:
                buf.append(s[i:i + 2])
                i += 2
            elif c == '"':
                buf.append('"')
                return i + 1
            elif s.startswith("$(", i) and not s.startswith("$((", i):
                i = self.parse(i + 2, ")")
                buf.append("$(…)")
            elif c == "`":
                i = self.parse(i + 1, "`")
                buf.append("`…`")
            else:
                buf.append(c)
                i += 1
        return n

    def heredoc_start(self, i: int, buf: list[str], pending: list) -> int:
        """At `<<`: read the delimiter word, remember the heredoc, return the index after the word."""
        s, n = self.s, len(self.s)
        j = i + 2
        strip = j < n and s[j] == "-"
        j += strip
        while j < n and s[j] in " \t":
            j += 1
        k, word, quoted = j, [], False
        while k < n and s[k] not in " \t\n;&|<>()":
            quoted = quoted or s[k] in "'\"\\"
            if s[k] in "'\"":
                q = s.find(s[k], k + 1)
                q = n if q < 0 else q
                word.append(s[k + 1:q])
                k = q + 1
            else:
                word.append(s[k].lstrip("\\"))
                k += 1
        if word:
            pending.append(("".join(word), strip, quoted))
        buf.append(s[i:k])
        return k

    def heredoc_bodies(self, i: int, pending: list, line_start: int) -> int:
        """At the newline after `<<WORD`: consume the bodies, classify each as code or data."""
        s, n = self.s, len(self.s)
        runs = None
        for seg in self.segments[line_start:]:
            lang = stdin_language(strip_prefix(tokens(seg)))
            runs = runs or lang
        targets = [t for seg in self.segments[line_start:] for t in write_targets(tokens(seg))]
        for word, strip, quoted in pending:
            start = i
            while i < n:
                nl = s.find("\n", i)
                line_end = n if nl < 0 else nl
                line = s[i:line_end]
                i = line_end + 1 if nl >= 0 else n
                if (line.lstrip("\t") if strip else line) == word:
                    body_end = line_end
                    break
            else:
                body_end = n
            if runs:
                self.code.append((runs, s[start:body_end]))
            else:
                self.data_spans.append((start, body_end))
                self.writes += [(t, s[start:body_end]) for t in targets]
            if not quoted and runs != "shell":   # the shell expands the body: $(…) and `…` run
                self.substitutions(start, body_end)
        pending.clear()
        return i

    def substitutions(self, i: int, end: int):
        s = self.s
        while i < end:
            if s[i] == "\\":
                i += 2
            elif s.startswith("$(", i) and not s.startswith("$((", i):
                i = self.parse(i + 2, ")")
            elif s[i] == "`":
                i = self.parse(i + 1, "`")
            else:
                i += 1

    def case_pattern(self, i: int) -> int:
        """At a case item: skip blank lines, comments and the pattern up to its `)`; at `esac`, stop before it."""
        s, n = self.s, len(self.s)
        while i < n:
            if s[i] in " \t\n":
                i += 1
            elif s[i] == "#":
                nl = s.find("\n", i)
                i = n if nl < 0 else nl
            else:
                break
        if s.startswith("esac", i):
            return i
        while i < n and s[i] != ")":
            if s[i] in "'\"":
                q = s.find(s[i], i + 1)
                i = n if q < 0 else q + 1
            else:
                i += 2 if s[i] == "\\" else 1
        return i + 1

    def parse(self, i: int, stop: str | None) -> int:
        s, n = self.s, len(self.s)
        buf: list[str] = []
        pending: list = []
        line_start = len(self.segments)
        depth = 0
        cases = 0           # open `case … esac` blocks
        patterns = False    # at a case item's pattern (`a|b)`), which is no command
        while i < n:
            c = s[i]
            if patterns:
                i = self.case_pattern(i)
                if s.startswith("esac", i) and (i + 4 == n or s[i + 4] in " \t\n;)&|"):
                    cases, i = cases - 1, i + 4
                patterns = False
                continue
            at_word = not "".join(buf).strip()
            if at_word and cases and s.startswith("esac", i) and (i + 4 == n or s[i + 4] in " \t\n;)&|"):
                cases, i = cases - 1, i + 4     # the last item without `;;`
                continue
            if at_word and (m := CASE_RE.match(s, i)):
                buf.append(m.group(0))
                self.substitutions(i, m.end())
                self.flush(buf)
                cases, patterns, i = cases + 1, True, m.end()
                continue
            if cases and (s.startswith(";;", i) or s.startswith(";&", i)):
                self.flush(buf)
                self._pipe = False
                i += 3 if s.startswith(";;&", i) else 2
                patterns = True
                continue
            if stop == "`" and c == "`" or stop == ")" and c == ")" and depth == 0:
                self.flush(buf)
                return i + 1
            if c == "\\" and i + 1 < n:
                if s[i + 1] != "\n":
                    buf.append(s[i:i + 2])
                i += 2
            elif c == "'":
                i = self.squote(i, buf)
            elif c == '"':
                i = self.dquote(i, buf)
            elif s.startswith("$(", i) and not s.startswith("$((", i):
                i = self.parse(i + 2, ")")
                buf.append("$(…)")
            elif c == "`":
                i = self.parse(i + 1, "`")
                buf.append("`…`")
            elif c == "#" and (not buf or buf[-1][-1:] in (" ", "\t")):
                nl = s.find("\n", i)
                i = n if nl < 0 else nl
            elif s.startswith("<<", i) and not s.startswith("<<<", i):
                i = self.heredoc_start(i, buf, pending)
            elif c == "\n":
                self.flush(buf)
                i += 1
                if pending:
                    i = self.heredoc_bodies(i, pending, line_start)
                line_start = len(self.segments)
            elif c == "|" and s[i + 1:i + 2] != "|":   # a pipe (`|` or `|&`), not `||`
                self.flush(buf)
                self._pipe = True
                i += 1 + (s[i + 1:i + 2] == "&")
            elif c in ";|" or c == "&" and s[i - 1:i] not in (">", "<") and s[i + 1:i + 2] != ">":
                self.flush(buf)
                self._pipe = False
                i += 1 + (s[i:i + 2] == "||")
            elif c in "()":
                depth += 1 if c == "(" else -1 if depth else 0
                self.flush(buf)
                i += 1
            else:
                buf.append(c)
                i += 1
        self.flush(buf)
        return n


def tokens(segment: str) -> list[str]:
    try:
        return shlex.split(segment, comments=True)
    except ValueError:
        return segment.split()


STDOUT_REDIRECT_RE = re.compile(r"^(?:1|&)?(?:>>?|>\|)(.*)$")


def write_targets(tok: list[str]) -> list[str]:
    """Files a simple command writes its output to: `> f`, `>> f`, `>f`, `&> f`, `tee [-a] f…`, `cp/mv … f`."""
    out = []
    for i, t in enumerate(tok):
        m = STDOUT_REDIRECT_RE.match(t)
        if m:
            target = m.group(1) or (tok[i + 1] if i + 1 < len(tok) else "")
            if target and not target.startswith("&"):
                out.append(target)
    name = Path(tok[0]).name if tok else ""
    if name == "tee":
        out += [t for t in tok[1:] if not t.startswith("-") and not STDOUT_REDIRECT_RE.match(t)]
    elif name in ("cp", "mv", "install", "ln") and len(tok) > 2 and not tok[-1].startswith("-"):
        out.append(tok[-1])
    elif name in ("curl", "wget"):   # curl -o FILE / --output FILE, wget -O FILE
        opts = ("-o", "--output") if name == "curl" else ("-O", "--output-document")
        out += [tok[i + 1] for i, t in enumerate(tok[:-1]) if t in opts]
        out += [t.split("=", 1)[1] for t in tok if t.startswith(tuple(o + "=" for o in opts if o.startswith("--")))]
    return out


ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# programs that run the command given after their own options
WRAPPERS = {"sudo", "doas", "env", "time", "exec", "nohup", "command", "builtin", "timeout", "gtimeout", "nice",
            "caffeinate", "stdbuf", "arch", "xargs", "parallel"}
# wrapper options whose next argument is a value, not the command (`sudo -u root nmap …`)
_TIMEOUT_OPTS = {"-s", "-k", "--signal", "--kill-after"}
WRAPPER_VALUE_OPTS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-D", "-r", "-t", "-U", "-T", "-R"},
    "doas": {"-u", "-C"},
    "env": {"-u", "-C", "-P", "--unset", "--chdir"},
    "exec": {"-a"},
    "nice": {"-n", "--adjustment"},
    "timeout": _TIMEOUT_OPTS, "gtimeout": _TIMEOUT_OPTS,
    "stdbuf": {"-i", "-o", "-e"},
    "caffeinate": {"-t", "-w"},
    "arch": {"-arch"},
    "xargs": {"-I", "-J", "-L", "-n", "-P", "-s", "-E", "-d", "-a", "-R", "-S", "--max-args", "--max-procs",
              "--delimiter", "--arg-file", "--max-lines", "--max-chars", "--eof", "--replace"},
    "parallel": {"-j", "-S", "-a", "-I", "-d", "-n", "-N", "--jobs", "--sshlogin", "--arg-file", "--colsep",
                 "--delimiter", "--max-args", "--max-replace-args"},
}
WRAPPER_POSITIONAL = {"timeout": 1, "gtimeout": 1}   # timeout DURATION command …
STDIN_ARG_WRAPPERS = {"xargs", "parallel"}           # add arguments read from stdin to the command
ROOT_WRAPPERS = {"sudo", "doas"}


def unwrap(tok: list[str]) -> tuple[list[str], dict]:
    """The command a segment runs: drop shell keywords, env assignments, wrappers with their options (sudo, env,
    timeout, xargs, …) and with_secrets.py. Flags: "stdin_args" (xargs/parallel add arguments from stdin), "root"
    (sudo/doas), "secrets" (the argv each with_secrets.py starts, outermost first)."""
    out, flags = list(tok), {}
    while out:
        t = out[0]
        name = Path(t).name
        if t in SHELL_KEYWORDS or ASSIGNMENT_RE.match(t):
            out = out[1:]
            continue
        if name in WRAPPERS and (name == t or "/" in t):
            if name == "command" and len(out) > 1 and out[1] in ("-v", "-V"):
                return [], flags   # `command -v nmap` looks a program up, it does not run it
            values = WRAPPER_VALUE_OPTS.get(name, set())
            out = out[1:]
            while out and out[0].startswith("-") and out[0] != "-":
                opt = out[0]
                if opt == "--":
                    out = out[1:]
                    break
                if name == "env" and opt in ("-S", "--split-string") and len(out) > 1:
                    out = tokens(out[1]) + out[2:]   # env -S 'cmd args': the string is the command
                    break
                out = out[2:] if opt in values and len(out) > 1 else out[1:]
            out = out[WRAPPER_POSITIONAL.get(name, 0):]
            if name in STDIN_ARG_WRAPPERS:
                flags["stdin_args"] = True
            if name in ROOT_WRAPPERS:
                flags["root"] = True
            continue
        if t.endswith("with_secrets.py") or (PYTHON_RE.match(name) and len(out) > 1 and out[1].endswith("with_secrets.py")):
            idx = out.index("--") if "--" in out else len(out)
            out = out[idx + 1:]
            flags.setdefault("secrets", []).append(list(out))
            continue
        break
    return out, flags


def strip_prefix(tok: list[str]) -> list[str]:
    """The command a segment runs, without wrappers (see unwrap)."""
    return unwrap(tok)[0]


VAR_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")


def expand(word: str, assigned: dict[str, str]) -> str:
    """`~` and $VAR / ${VAR} the way the shell would see them: variables set earlier in the same command, then
    the environment. $HM is this skill's base directory (SKILL.md) unless the command sets it. What stays
    unknown is left as is, so a `$` in the result means "only known at run time"."""
    def sub(m: re.Match) -> str:
        name = m.group(1) or m.group(2)
        if name in assigned:
            return assigned[name]
        if name in os.environ:
            return os.environ[name]
        if name == "HM":
            return str(PLUGIN_ROOT / "skills" / "homelab-manager")
        if name == "CLAUDE_PLUGIN_ROOT":
            return str(PLUGIN_ROOT)
        return m.group(0)
    return VAR_RE.sub(sub, os.path.expanduser(word) if word.startswith("~") else word)


def computed(word: str) -> bool:
    """Only known at run time: an unexpanded variable, $(…), `…`."""
    return "$" in word or "`" in word or "…" in word


def stdin_language(tok: list[str]) -> str | None:
    """"python"/"shell" when this command runs a heredoc on its stdin as code, else None.

    `bash <<EOF` and `python3 - <<EOF` run the body; `python3 issues.py add <<EOF` or `bash x.sh <<EOF` only
    feed it to a script as data (GitHub issue #60). ssh, eval, xargs and osascript always count as running it.
    """
    if not tok:
        return None
    name = Path(tok[0]).name
    if name not in HEREDOC_RUNNERS:
        return None
    lang = "python" if PYTHON_RE.match(name) else "shell"
    if name not in SCRIPT_RUNNERS or name in ("source", "."):
        return lang
    operands, skip = [], False
    for t in tok[1:]:
        if skip:
            skip = False
        elif re.match(r"^\d*(<<?|>>?|&>|<>)", t):  # a redirection; `> file`: the file too
            skip = re.fullmatch(r"\d*(<|>>?|&>|<>)", t) is not None
        elif not t.startswith("-") or t == "-":
            operands.append(t)
    if not operands or operands[0] == "-" or (lang == "shell" and "-s" in tok[1:]):
        return lang
    return None


# --------------------------------------------------------------------------- checks

READ_LIMIT = 1 << 20   # bytes the hook reads from any file a command names


def read_regular(p: Path, limit: int = READ_LIMIT) -> str:
    """The text of a regular file, at most `limit` bytes. Devices, FIFOs and sockets (`/dev/zero`, a named pipe)
    would block or never end: OSError, so the caller refuses instead of hanging."""
    real = Path(os.path.realpath(p))
    if not real.is_file():
        raise OSError(f"{p} is not a regular file")
    with open(real, "rb") as f:
        return f.read(limit).decode(errors="replace")


def check_text(text: str) -> list[tuple[str, str]]:
    hits = []
    for rx, decision, reason in RULES:
        if rx.search(text):
            hits.append((decision, reason))
    return hits


# a redirection word: `2>&1`, `>out`, `2>/dev/null`, `&>log`, `>>f`, `<in`, `>|f`; group 1 empty: the file is the next word
REDIRECTION_RE = re.compile(r"^\d*(?:&>>?|>\||>>?&?|<>|<&?)(.*)$")


def drop_redirects(args: list[str]) -> list[str]:
    """args without shell redirections and their files: `cmd host 2>&1` names no target `2>&1` (GitHub issue #213)."""
    out, i = [], 0
    while i < len(args):
        m = REDIRECTION_RE.match(args[i])
        if m:
            i += 1 + (m.group(1) == "")   # `> file`: the file too
            continue
        out.append(args[i])
        i += 1
    return out


def nmap_targets(args: list[str], cwd: str) -> tuple[list[str], list[str]]:
    """Return (targets, problems) for an nmap argv (without the leading 'nmap')."""
    targets, problems = [], []
    args = drop_redirects(args)
    i = 0
    while i < len(args):
        a = args[i]
        if a in NMAP_VALUE_OPTS:
            if a == "-iL" and i + 1 < len(args):
                p = Path(cwd, os.path.expanduser(args[i + 1]))
                try:
                    if p.is_file() and p.stat().st_size > READ_LIMIT:
                        raise OSError("larger than 1 MiB")
                    targets += [x for line in read_regular(p).splitlines() for x in line.split("#")[0].split()]
                except OSError:
                    problems.append(f"cannot read target list {args[i + 1]} (only a regular file up to 1 MiB)")
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        targets.append(a)
        i += 1
    return targets, problems


def check_nmap(argv: list[str], cwd: str, label: str = "nmap") -> list[tuple[str, str]]:
    targets, problems = nmap_targets(argv, cwd)
    if any(UNKNOWN in t for t in targets):
        return [(ASK, f"{label} gets scan targets computed at run time; this hook cannot verify them.")]
    root = hmlib.find_repo_root(cwd)
    if not root:
        return [(ASK, f"{label} outside a homelab-infrastructure repo: no homelab.yaml, so no authorized ranges to check against.")]
    try:
        cfg = load_config(root)
        problems += (hmlib.check_targets(targets, cfg) if targets else
                     ["no scan targets found" + (": give them, or --site NAME to scan that site's authorized ranges"
                                                 if label == "nmap_scan.py" else "")])
    except hmlib.ConfigError as e:
        problems.append(str(e))
    return [(DENY, f"Scan refused: {p}") for p in problems]


def option_value(args: list[str], name: str) -> str | None:
    """The value of option name (`--site x` or `--site=x`) in args, None when absent."""
    for i, a in enumerate(args):
        if a == name and i + 1 < len(args):
            return args[i + 1]
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
    return None


def check_site_scan(site: str, cwd: str) -> list[tuple[str, str]]:
    """`nmap_scan.py --site N` without targets scans the site's ranges inside network.authorized_ranges: allowed
    when the site exists and some of its ranges are authorized, the same computation the script makes."""
    if UNKNOWN in site:
        return [(ASK, "nmap_scan.py gets its site at run time; this hook cannot verify the scan targets.")]
    root = hmlib.find_repo_root(cwd)
    if not root:
        return [(ASK, "nmap_scan.py outside a homelab-infrastructure repo: no homelab.yaml, so no authorized ranges "
                      "to check against.")]
    try:
        targets, _ = hmlib.site_scan_ranges(load_config(root), site)
    except hmlib.ConfigError as e:
        return [(DENY, f"Scan refused: {e}")]
    return [] if targets else [(DENY, f"Scan refused: no range of site {site} is inside network.authorized_ranges"
                                      " (or it is empty).")]


def plan_outputs(tok: list[str]) -> list[str]:
    """Plan files `tofu|terraform … plan -out=FILE` writes."""
    if not tok or Path(tok[0]).name not in ("tofu", "terraform") or "plan" not in tok:
        return []
    out = []
    for i, t in enumerate(tok):
        if t.startswith(("-out=", "--out=")):
            out.append(t.split("=", 1)[1])
        elif t in ("-out", "--out") and i + 1 < len(tok):
            out.append(tok[i + 1])
    return out


def trusted_binary(word: str, cwd: str) -> str | None:
    """The installed tofu/terraform this hook may run to read a plan: never the command's own `./tofu` (the hook
    would run it before the user is asked). None when the command names another binary than the installed one."""
    name = Path(word).name
    found = shutil.which(name) or next((p for p in (f"/opt/homebrew/bin/{name}", f"/usr/local/bin/{name}")
                                        if os.access(p, os.X_OK)), None)
    if not found:
        return None
    if "/" in word:
        try:
            if Path(cwd, os.path.expanduser(word)).resolve() != Path(found).resolve():
                return None
        except OSError:
            return None
    return found


def check_tofu_apply(tok: list[str], cwd: str, produced: set[str] = frozenset()) -> list[tuple[str, str]]:
    """`tofu apply` is fine only with a saved plan, made before this command, that deletes/replaces nothing."""
    if "apply" not in tok:
        return []
    chdir = next((t.split("=", 1)[1] for t in tok if t.startswith("-chdir=")), None)
    after = tok[tok.index("apply") + 1:]
    plan = next((t for t in after if not t.startswith("-")), None)
    if not plan:
        return [(ASK, "`tofu apply` without a saved, reviewed plan file.")]
    if Path(plan).name in produced:
        return [(ASK, f"`tofu apply {plan}`: the plan file is written by this same command, so nobody has reviewed "
                      f"it. Make the plan, show it to the user, then apply it in a separate command.")]
    workdir = Path(cwd, chdir) if chdir else Path(cwd)
    binary = trusted_binary(tok[0], cwd)
    if not binary:
        return [(ASK, f"`{tok[0]}` is not the installed {Path(tok[0]).name}; this hook does not run it to read plan "
                      f"{plan}. Approve only if you have reviewed the plan.")]
    try:
        res = subprocess.run([binary, "show", "-json", plan], cwd=workdir, capture_output=True, text=True,
                             timeout=time_left(60))
        data = json.loads(res.stdout)
    except OutOfTime:
        raise
    except Exception:
        return [(ASK, f"Could not inspect plan {plan} — approve only if you have reviewed it.")]
    risky = []
    for rc in data.get("resource_changes", []):
        actions = rc.get("change", {}).get("actions", [])
        if "delete" in actions:
            risky.append(f"{rc.get('address')} ({'replace' if 'create' in actions else 'delete'})")
    if risky:
        return [(ASK, "Plan deletes or replaces: " + ", ".join(risky[:15]) + (" …" if len(risky) > 15 else ""))]
    return []


def check_ansible_playbook(tok: list[str]) -> list[tuple[str, str]]:
    if "--check" in tok or "-C" in tok or "--syntax-check" in tok or "--list-hosts" in tok or "--list-tasks" in tok:
        return []
    text = " ".join(tok)
    playbooks = " ".join(Path(t).name for t in tok if t.endswith((".yml", ".yaml")))
    if HIGH_IMPACT_PLAYBOOK.search(playbooks) or re.search(r"reboot\w*\s*[=:]\s*(true|yes|1|always|if_required)\b", text, re.I):
        return [(ASK, "High-impact playbook run (patching/reboot/removal) — not in --check mode.")]
    if re.search(r"(^|\s)lxc-baseline\.ya?ml\b", playbooks):   # GitHub #191
        return [(ASK, "Sets up logins in LXC containers (admin user and keys, root keys, sshd, sudo, updates) — "
                      "not in --check mode.")]
    if re.search(r"homelab_read_only\W*[=:]\W*(false|no|0)\b", text, re.I):   # GitHub #79
        return [(ASK, "Lets a playbook change appliances (homelab_read_only=false) — not in --check mode.")]
    return []


GH_REPO_RE = re.compile(r"github\.com[:/]([^/\s]+/[^/\s]+?)(?:\.git)?/?$")
GH_TEXT_OPTS = {"-t": "title", "--title": "title", "-b": "body", "--body": "body", "-F": "file", "--body-file": "file"}


def plugin_repo() -> str | None:
    """owner/name of the plugin's GitHub repository (plugin.json `repository`)."""
    try:
        url = json.loads((PLUGIN_ROOT / ".claude-plugin" / "plugin.json").read_text()).get("repository", "")
    except (OSError, ValueError):
        return None
    m = GH_REPO_RE.search(url or "")
    return m.group(1).lower() if m else None


def check_gh_language(tok: list[str], cwd: str) -> list[tuple[str, str]]:
    """gh issue/pr create, comment, edit, review aimed at the plugin's repository must be in English."""
    if len(tok) < 3 or tok[1] not in ("issue", "pr") or tok[2] not in ("create", "comment", "edit", "review"):
        return []
    repo, texts, titles, i = None, [], [], 3
    while i < len(tok):
        t, val = tok[i], None
        if "=" in t and t.startswith("--"):
            t, val = t.split("=", 1)
        elif i + 1 < len(tok) and (t in GH_TEXT_OPTS or t in ("-R", "--repo")):
            val = tok[i + 1]
            i += 1
        i += 1
        if val is None:
            continue
        if t in ("-R", "--repo"):
            repo = val
        elif GH_TEXT_OPTS.get(t) == "file":
            f = Path(os.path.expanduser(val))
            f = f if f.is_absolute() else Path(cwd) / f
            if val != "-" and f.is_file():
                texts.append(read_regular(f, 200_000))
        elif GH_TEXT_OPTS.get(t) == "title":
            titles.append(val)
        elif t in GH_TEXT_OPTS:
            texts.append(val)
    if repo is None:
        try:
            r = subprocess.run(["git", "-C", cwd, "remote", "get-url", "origin"], capture_output=True, text=True,
                               timeout=time_left(5))
            m = GH_REPO_RE.search(r.stdout.strip())
            repo = m.group(1) if m else None
        except (OSError, subprocess.TimeoutExpired):
            repo = None
    target = plugin_repo()
    if not repo or not target or repo.removeprefix("https://github.com/").lower() != target:
        return []
    problems = ([p for t in titles for p in hmlib.title_problems(t)]
                + [p for text in texts for p in hmlib.english_problems(text)])
    if not problems:
        return []
    return [(DENY, f"{target} is English-only: write the {tok[1]} text in English, translating the user's words "
                   f"(not English: {'; '.join(problems)}).")]


def is_python(script: Path, tok: list[str], content: str) -> bool:
    """Run by a Python interpreter: python3 x.py, a .py file, or a python shebang."""
    if PYTHON_RE.match(Path(tok[0]).name):
        return True
    if Path(tok[0]).name in SCRIPT_RUNNERS:
        return False
    first = content.split("\n", 1)[0]
    return script.suffix == ".py" if not first.startswith("#!") else "python" in first


SHELLS = {"bash", "sh", "zsh", "dash", "ksh"}
# per interpreter: (options with a value, options whose value is the program text, options after which no script
# file follows: a module or stdin)
RUNNER_OPTS = {
    "python": ({"-W", "-X", "-Q"}, {"-c"}, {"-m"}),
    "shell": ({"-o", "-O", "+o", "+O", "--rcfile", "--init-file"}, {"-c"}, {"-s", "-i"}),
    "perl": ({"-I", "-M", "-m"}, {"-e", "-E"}, set()),
    "ruby": ({"-I", "-r", "-C", "-E"}, {"-e"}, set()),
    "node": ({"-r", "--require", "--import", "--loader", "--input-type"}, {"-e", "--eval", "-p", "--print"}, set()),
}
REDIRECT_RE = re.compile(r"^\d*(<<?|>>?|&>|<>)")


def stdin_file(tok: list[str]) -> str | None:
    """The file a `< file` / `<file` redirection feeds to the command's stdin, if any."""
    for i, t in enumerate(tok[1:], 1):
        m = re.fullmatch(r"0?<([^<>&].*)?", t)
        if m:
            return m.group(1) or (tok[i + 1] if i + 1 < len(tok) else None)
    return None


def runner_kind(name: str) -> str | None:
    if PYTHON_RE.match(name):
        return "python"
    if name in SHELLS:
        return "shell"
    return {"perl": "perl", "ruby": "ruby", "node": "node"}.get(name)


def runner_parse(tok: list[str]) -> tuple[str, str]:
    """What an interpreter command runs: ("code", text) for -c/-e, ("script", operand), ("stdin", "") or
    ("none", "") (a module, interactive). Interpreter options and their values are skipped, so
    `bash -x x.sh` and `python3 -u x.py` find the script."""
    name = Path(tok[0]).name
    if name in ("source", "."):
        return ("script", tok[1]) if len(tok) > 1 else ("none", "")
    value_opts, code_opts, end_opts = RUNNER_OPTS[runner_kind(name)]
    i = 1
    while i < len(tok):
        t = tok[i]
        if t == "--":
            i += 1
            break
        if t == "-":
            return "stdin", ""
        if REDIRECT_RE.match(t):
            i += 1 + (REDIRECT_RE.fullmatch(t) is not None)   # `> file`: the file too
            continue
        if not t.startswith(("-", "+")):
            break
        if t.startswith("--"):
            opt, eq, val = t.partition("=")
            if opt in code_opts:
                return "code", val if eq else (tok[i + 1] if i + 1 < len(tok) else "")
            if opt in end_opts:
                return ("stdin", "") if opt == "-s" else ("none", "")
            i += 1 + (opt in value_opts and not eq)
            continue
        i += 1
        for j in range(1, len(t)):   # a cluster of short options: -xc, -Ilib, -cCODE
            o = t[0] + t[j]
            if o in code_opts:
                rest = t[j + 1:]
                return "code", rest if rest else (tok[i] if i < len(tok) else "")
            if o in end_opts:
                return ("stdin", "") if o == "-s" else ("none", "")
            if o in value_opts:
                i += (j + 1 == len(t))   # the value is the next word unless it is attached
                break
    if i < len(tok):
        return "script", tok[i]
    return "stdin", ""


SYSTEM_DIRS = ("/usr/", "/bin/", "/sbin/", "/opt/homebrew/", "/System/", "/Library/", "/Applications/", "/nix/")
# pipx puts a tool's entry point in ~/.local/bin as a link into its own venv (pipx install ansible-core)
PIPX_VENVS = (os.path.join(os.path.expanduser("~"), ".local", "pipx", "venvs") + os.sep,)
# Claude Code puts its own stand-in for rm first on PATH for its shell commands (~/.claude/rm-guard/<id>/rm): it
# runs the next rm on PATH, so it is the system rm here, not a script of the user's
CLAUDE_RM_SHIM = os.path.join(os.path.expanduser("~"), ".claude", "rm-guard") + os.sep


def system_program(found: str) -> bool:
    """A program in the system or Homebrew directories, or a pipx-installed tool (its ~/.local/bin entry links into
    the pipx venv): no script of the user's own."""
    if found.startswith(SYSTEM_DIRS):
        return True
    if found.startswith(CLAUDE_RM_SHIM) and os.path.basename(found) == "rm":
        return True
    try:
        return os.path.realpath(found).startswith(SYSTEM_DIRS + PIPX_VENVS)
    except OSError:
        return False


def is_text_file(p: Path) -> bool:
    try:
        with open(p, "rb") as f:
            return b"\0" not in f.read(4096)
    except OSError:
        return False


def script_target(tok: list[str], cwd: str | None, assigned: dict[str, str]) -> tuple[str | None, Path | str | None]:
    """The script file a command runs, and its state:
      ("file", path)        — exists: its content is checked
      ("missing", path)     — does not exist (yet): created by this same command, or a typo
      ("computed", word)    — its path is only known at run time ($VAR, $(…), a `cd` to such a directory)
      (None, None)          — runs no script file (a binary, -c code, a module, stdin)
    Interpreter options are skipped; a bare command name found in PATH outside the system directories is a script
    too when it is a text file (a generated ~/bin/helper)."""
    if not tok:
        return None, None
    first, name = tok[0], Path(tok[0]).name
    if runner_kind(name) or name in ("source", "."):
        kind, cand = runner_parse(tok)
        if kind != "script":
            return None, None
    elif "/" in first:
        cand = first
    else:
        found = shutil.which(expand(first, assigned))
        if not found or system_program(found) or not is_text_file(Path(found)):
            return None, None
        return "file", Path(found)
    word = expand(cand, assigned)
    if computed(word):
        return "computed", word
    p = Path(word)
    if not p.is_absolute():
        if cwd is None:
            return "computed", word
        p = Path(cwd) / p
    if p.is_file():
        return "file", p
    return (None, None) if p.exists() else ("missing", p)


def interpreter_code(tok: list[str]) -> tuple[str, str] | None:
    """(kind, program text) for `python3 -c CODE`, `bash -lc CODE`, `perl -e CODE`, …"""
    kind = runner_kind(Path(tok[0]).name)
    if not kind:
        return None
    what, text = runner_parse(tok)
    return (kind, text) if what == "code" else None


SSH_VALUE_OPTS = set("bcDEeFIiJLlmOoPpQRSWw")


def inner_command(tok: list[str]) -> str | None:
    """The command string that `bash -c STR`, `eval STR…` or `ssh [opts] host CMD…` runs."""
    name = Path(tok[0]).name
    if name in SHELLS:
        code = interpreter_code(tok)
        return code[1] if code else None
    if name == "eval":
        return " ".join(tok[1:])
    if name == "ssh":
        i = 1
        while i < len(tok) and tok[i].startswith("-"):
            i += 2 if tok[i][-1] in SSH_VALUE_OPTS and len(tok[i]) == 2 else 1
        return " ".join(tok[i + 1:]) or None
    return None


def py_words(node: ast.AST) -> list[str] | None:
    """Words of a string expression ('a b', f'a {x}'), UNKNOWN for what is only known at run time."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.JoinedStr):
        return ["".join(v.value if isinstance(v, ast.Constant) else UNKNOWN for v in node.values)]
    return None


def py_argv(node: ast.AST) -> list[str] | None:
    """An argv list/tuple literal; elements not known before run time become UNKNOWN."""
    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    out = []
    for e in node.elts:
        w = py_words(e)
        out.append(w[0] if w else UNKNOWN)
    return out


def py_call_name(node: ast.Call) -> str:
    f = node.func
    return f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""


PY_FILE_CALLS = {"open", "Path", "PurePath", "expanduser", "read_text", "read_bytes", "copy", "copyfile", "copy2",
                 "copytree", "make_archive"}
SCAN_SCRIPT_RE = re.compile(r"(^|/)(nmap_scan|ssh_probe)\.py$")


def evaluate_python(content: str, cwd: str, depth: int) -> list[tuple[str, str]]:
    """A Python program: the RULES regexes over its text, and the commands it starts (subprocess, os.system,
    exec*), checked like shell commands. The word nmap in strings, comments or column labels is no scan
    (GitHub issue #60); an nmap argv whose targets are only known at run time asks."""
    findings = check_text(content)
    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        m = re.search(r"""^.*['"](\S*/)?nmap(_scan\.py)?\b.*$""", content, re.M)
        if m:
            line = content.count("\n", 0, m.start()) + 1
            findings.append((ASK, f"line {line} may run nmap and the program could not be parsed: "
                                  f"{m.group(0).strip()[:120]}"))
        return findings
    commands: list[tuple[int, list[str], bool]] = []  # (line, argv or ["__shell__", cmd], started by a call)
    in_calls: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and node.args and py_call_name(node) in PY_FILE_CALLS:
            w = py_words(node.args[0])
            if w and any(private_ssh_path(m.group(1)) for m in SSH_PATH_RE.finditer(w[0])):
                findings.append((DENY, f"line {node.lineno}: {SSH_KEY_REASON}"))
        if isinstance(node, ast.Import) or isinstance(node, ast.ImportFrom):
            names = [a.name for a in node.names] + ([node.module] if isinstance(node, ast.ImportFrom) else [])
            if any((n or "").split(".")[0] == "nmap" for n in names):
                findings.append((ASK, f"line {node.lineno} imports python-nmap: scan targets this hook cannot verify."))
        if not isinstance(node, ast.Call) or not node.args or not PY_EXEC_CALLS.match(py_call_name(node)):
            continue
        first = node.args[0]
        argv = py_argv(first)
        if argv is not None:
            in_calls.add(id(first))
        elif len(node.args) > 1 and py_call_name(node) not in ("system", "popen", "getoutput", "getstatusoutput"):
            argv = [(py_words(a) or [UNKNOWN])[0] for a in node.args]  # os.execlp / create_subprocess_exec style
            argv = argv[1:] if py_call_name(node).startswith(("exec", "spawn")) and len(argv) > 1 \
                and argv[0] == argv[1] else argv
        else:
            words = py_words(first)
            if words is None:
                continue  # a variable: list literals that start with nmap are found below
            commands.append((node.lineno, ["__shell__", words[0]], True))
            continue
        commands.append((node.lineno, argv, True))
    for node in ast.walk(tree):  # argv lists built before the call: cmd = ["nmap", "-sn", net]
        if isinstance(node, (ast.List, ast.Tuple)) and id(node) not in in_calls:
            argv = py_argv(node)
            # an argv shape (nmap plus an option), not a list of labels such as ["nmap", "ssh"]
            if argv and Path(argv[0]).name in ("nmap", "sudo") and "nmap" in [Path(a).name for a in argv[:2]] \
                    and any(a.startswith("-") for a in argv[1:]):
                commands.append((node.lineno, argv, False))
    for line, argv, _ in commands:
        text = argv[1] if argv[0] == "__shell__" else shlex.join(argv)
        sub = evaluate(text, cwd, depth + 1)
        if not sub and UNKNOWN in text and any(SCAN_SCRIPT_RE.search(t) for t in tokens(text)):
            sub.append((ASK, "starts a scan script whose path or targets are computed at run time; "
                             "this hook cannot verify them."))
        findings += [(d, f"line {line}: {r}") for d, r in sub]
    return findings


# programs that run a command given in their arguments (`find -exec nmap`, `watch nmap`, `docker exec c nmap`)
CMD_RUNNERS = {"find", "watch", "script", "unbuffer", "proxychains", "proxychains4", "flock", "sg", "chroot",
               "ionice", "taskset", "numactl", "sshpass", "docker", "podman", "nerdctl", "kubectl", "limactl", "orb"}
SCAN_SCRIPTS = ("nmap_scan.py", "ssh_probe.py")
# this plugin's own scripts: `python3 issues.py …` in the wrong directory only fails, so a missing one does not ask
# unless something earlier in the same command writes a file of that name
PLUGIN_SCRIPT_NAMES = {f.name for d in (PLUGIN_ROOT / "skills" / "homelab-manager" / "scripts", PLUGIN_ROOT / "hooks")
                       if d.is_dir() for f in d.iterdir() if f.suffix == ".py"}


# --- with_secrets.py -------------------------------------------------------------------
# programs that get keychain secrets in their environment without asking (and this plugin's scripts)
SECRET_PROGRAMS = {"tofu", "terraform", "packer", "ansible", "ansible-playbook", "ansible-inventory"}
SECRET_VARS_RE = re.compile(r"\b(PROXMOX_(VE_API_TOKEN|TOKEN|PASSWORD)|AWS_SECRET_ACCESS_KEY"
                            r"|[A-Z][A-Z0-9_]*_(PASSWORD|API_KEY|SECRET|TOKEN))\b")
# the plugin itself, and its other installed versions (…/plugins/cache/<marketplace>/homelab-manager/<version>)
PLUGIN_HOMES = [PLUGIN_ROOT] + ([PLUGIN_ROOT.parent] if PLUGIN_ROOT.parent.name == "homelab-manager" else [])
PLUGINS_DIR = Path.home() / ".claude" / "plugins"


def in_plugin(p: Path) -> bool:
    try:
        r = Path(os.path.abspath(p)).resolve()
    except OSError:
        return False
    return any(r.is_relative_to(h) for h in PLUGIN_HOMES)


def secret_env_names(cwd: str) -> set[str]:
    """Environment variables with_secrets.py fills from the keychain, by homelab.yaml `secrets:` (kind env and
    user_password; the proxmox_token, s3_credentials and http_credentials names are in SECRET_VARS_RE)."""
    try:
        root = hmlib.find_repo_root(cwd)
        secrets = (load_config(root).get("secrets") or {}) if root else {}
    except OutOfTime:
        raise
    except Exception:   # noqa: BLE001 — no names known: the generic pattern still applies
        return set()
    names = set()
    for spec in secrets.values() if isinstance(secrets, dict) else []:
        env = spec.get("env") if isinstance(spec, dict) else None
        if isinstance(env, str) and env:
            names |= {env, f"{env}_PASSWORD"} if spec.get("kind") == "user_password" else {env}
    return names


def check_secrets(wrapped: list[list[str]], segment: str, cwd: str, assigned: dict[str, str]) -> list[tuple[str, str]]:
    """with_secrets.py puts keychain secrets into the environment of the command it starts. Only the tools that need
    them (OpenTofu, Packer, Ansible) and this plugin's scripts get them without asking; naming a secret's variable
    on the command line asks too (its value could be printed, encoded or sent somewhere)."""
    findings = []
    for argv in wrapped:
        if not argv:
            continue
        first = Path(argv[0]).name
        if argv[0].endswith("with_secrets.py") or (PYTHON_RE.match(first) and len(argv) > 1
                                                   and argv[1].endswith("with_secrets.py")):
            continue   # nested: the inner with_secrets.py's command is checked
        ok = first in SECRET_PROGRAMS
        if not ok and runner_kind(first) == "python":
            state, script = script_target([expand(t, assigned) for t in argv], cwd, assigned)
            ok = (state == "file" and in_plugin(script)) or (state == "missing" and script.name in PLUGIN_SCRIPT_NAMES)
        if not ok:
            findings.append((ASK, f"runs `{shlex.join(argv)[:80]}` with keychain secrets in its environment: only "
                                  "OpenTofu, Packer, Ansible and this plugin's scripts get them without asking."))
    names = secret_env_names(cwd)
    if SECRET_VARS_RE.search(segment) or any(re.search(rf"\b{re.escape(n)}\b", segment) for n in names):
        findings.append((ASK, "names a secret's environment variable in a command run by with_secrets.py: its "
                              "value could be printed or sent somewhere."))
    return findings


# --- credentials: SSH keys, keychain, Git, state ----------------------------------------
SSH_PATH_RE = re.compile(r"\.ssh/([^\s'\"(),;|&<>]*)")
SSH_PUBLIC_NAMES = ("config", "known_hosts", "authorized_keys", "environment", "rc")
SSH_METADATA_PROGRAMS = {"ls", "stat", "test", "[", "[[", "chmod", "chown", "mkdir", "file"}
SSH_KEY_USERS = {"ssh", "scp", "sftp", "rsync", "ssh-add", "ssh-keygen", "ssh-copy-id", "autossh", "mosh", "sshpass",
                 "ansible", "ansible-playbook", "ansible-inventory", "git"}
SSH_KEY_OPTION_RE = re.compile(r"(^|\s)(-i|-oIdentityFile=|IdentityFile=|--private-key=)\s*\S*$")
ARCHIVERS = {"tar", "zip", "cp", "rsync", "scp", "ditto", "cpio", "7z", "pax"}
SSH_KEY_REASON = "Private SSH keys must not be read, copied or printed. Use the SSH agent (ssh-add -L lists public keys)."


def private_ssh_path(rest: str) -> bool:
    """rest = what follows `.ssh/` in a path: a private key (or a glob that may match one)?"""
    first = rest.split("/")[0]
    if not first:
        return False
    if any(c in first for c in "*?[") and not first.endswith(".pub"):
        return True
    return not (first.endswith(".pub") or first.startswith(SSH_PUBLIC_NAMES))


def in_ssh_dir(tok: list[str], cur: str | None) -> list[str]:
    """After `cd ~/.ssh`, bare key names (`id_ed25519`, `id_*`) and `.` are keys under .ssh/: name them so."""
    if not cur or Path(cur).name != ".ssh":
        return tok
    out = [tok[0]]
    for t in tok[1:]:
        if t in (".", "./", "*") or (not t.startswith("-") and "/" not in t and (t.startswith("id_") or any(c in t for c in "*?["))):
            t = ".ssh/" + ("*" if t in (".", "./") else t)
        out.append(t)
    return out


def check_ssh_keys(tok: list[str]) -> list[tuple[str, str]]:
    """Any program naming a private key under .ssh/ is denied, except listing it and SSH tools taking it as their
    identity (`ssh -i ~/.ssh/key`, `ssh-add ~/.ssh/key`); archivers of the whole .ssh directory too."""
    prog = Path(tok[0]).name
    if prog in SSH_METADATA_PROGRAMS or prog in ("echo", "printf", "gh") or (prog == "git" and len(tok) > 1
                                                                          and tok[1] in ("commit", "tag")):
        return []   # these only show or record a path as text
    for i, t in enumerate(tok):
        if prog in ARCHIVERS and re.search(r"(^|/)\.ssh/?$", t):
            return [(DENY, SSH_KEY_REASON)]
        for m in SSH_PATH_RE.finditer(t):
            if not private_ssh_path(m.group(1)):
                continue
            if prog in SSH_KEY_USERS and (prog == "ssh-add" or (i and tok[i - 1] in ("-i", "-f", "--private-key", "--key-file"))
                                          or SSH_KEY_OPTION_RE.search(t[:m.start()])):
                continue
            return [(DENY, SSH_KEY_REASON)]
    return []


SECURITY_SECRET_SUBCOMMANDS = {"find-generic-password", "find-internet-password"}


def check_security(tok: list[str]) -> list[tuple[str, str]]:
    """macOS `security`: printing a keychain secret (-w, -g, also in a cluster such as -gw), dumping or exporting the
    keychain, and the interactive mode (-i, -p) that reads such commands from stdin are denied."""
    i = 1
    while i < len(tok) and tok[i].startswith("-"):
        if tok[i] in ("-i", "-p") or (not tok[i].startswith("--") and "i" in tok[i][1:]):
            return [(DENY, "`security -i` runs keychain commands from input this hook cannot see.")]
        i += 1
    if i >= len(tok):
        return []
    sub, args = tok[i], tok[i + 1:]
    if sub in ("dump-keychain", "export", "export-items"):
        return [(DENY, "Dumping or exporting the keychain is not allowed.")]
    if sub in SECURITY_SECRET_SUBCOMMANDS and any(
            a.startswith("-") and not a.startswith("--") and set(a[1:]) <= set("acCDGjlsgw") and set(a[1:]) & set("wg")
            for a in args):
        return [(DENY, "This would print a keychain secret. Use scripts/with_secrets.py, which injects it into the "
                       "command's environment without printing it.")]
    return []


TFSTATE_RE = re.compile(r"\.tfstate(\.|$)")
TFSTATE_OK = {"ls", "stat", "test", "[", "rm", "tofu", "terraform", "git", "find", "du", "mkdir", "touch", "chmod", "file"}


def check_state_read(tok: list[str]) -> list[tuple[str, str]]:
    name = Path(tok[0]).name
    if name in ("tofu", "terraform"):
        rest = [t for t in tok[1:] if not t.startswith("-")]
        if rest[:2] == ["state", "pull"] or (rest[:1] == ["show"] and len(rest) == 1 and "-json" in tok):
            return [(ASK, "Prints the whole OpenTofu state, which can hold secrets (passwords, keys, tokens) in clear.")]
        return []
    if name not in TFSTATE_OK and any(TFSTATE_RE.search(t) for t in tok[1:]):
        return [(ASK, "Reads OpenTofu state, which can hold secrets (passwords, keys, tokens) in clear.")]
    return []


# --- files that guard the guard ----------------------------------------------------------
IN_PLACE_EDITORS = {"sed", "gsed", "perl", "ruby", "yq", "awk", "gawk"}
REMOVERS = {"rm", "unlink", "truncate", "shred"}


def edit_targets(tok: list[str]) -> list[str]:
    """Files a command changes in place or removes (sed -i, perl -pi, yq -i, awk -i inplace, rm, truncate, dd of=)."""
    name = Path(tok[0]).name
    out = [t[3:] for t in tok if t.startswith("of=")] if name == "dd" else []
    in_place = any(t == "--in-place" or t.startswith("--in-place=")
                   or (t.startswith("-") and not t.startswith("--") and "i" in t[1:]) for t in tok[1:])
    if (name in IN_PLACE_EDITORS and in_place) or name in REMOVERS:
        out += [t for t in tok[1:] if not t.startswith("-")]
    return out


def protected_target(target: str, cwd: str) -> str | None:
    """Why writing this file needs the user's yes, or None."""
    p = Path(os.path.expanduser(target))
    p = p if p.is_absolute() else Path(cwd) / p
    if p.name == "homelab.yaml":
        return ("Changes homelab.yaml outside config_set.py (it holds the scan scope, TLS checks and the guard's own "
                "settings).")
    try:
        r = Path(os.path.abspath(p)).resolve()
    except OSError:
        r = p
    if in_plugin(r) or r.is_relative_to(PLUGINS_DIR.resolve()):
        return "Changes the installed plugin (its guard hook and scripts)."
    if r.name in ("settings.json", "settings.local.json") and r.parent.name == ".claude":
        return "Changes Claude Code permission settings (.claude/settings*.json)."
    return None


def check_protected_writes(tok: list[str], cwd: str) -> list[tuple[str, str]]:
    reasons = {protected_target(t, cwd) for t in write_targets(tok) + edit_targets(tok) if t and not computed(t)}
    return [(ASK, r) for r in sorted(reasons - {None})]


# --- other scanners ---------------------------------------------------------------------
OTHER_SCANNERS = {"masscan", "zmap", "rustscan", "naabu", "arp-scan", "unicornscan", "hping3", "nping", "zgrab2"}
NC_VALUE_OPTS = {"-w", "-s", "-p", "-x", "-X", "-i", "-I", "-O", "-T", "-V", "-G", "-M", "-m", "-q", "--wait",
                 "--source", "--source-port", "--proxy", "--proxy-type"}
IP_RE = re.compile(r"^[0-9.]+$|^[0-9a-fA-F:]+:[0-9a-fA-F:.]*$")


def check_port_scan(tok: list[str], cwd: str) -> list[tuple[str, str]]:
    """nc -z checks ports: one port on a named host is a connectivity test; a port range, several ports, a host
    computed at run time or an address outside the authorized ranges asks."""
    ops, i = [], 1
    while i < len(tok):
        t = tok[i]
        if t in NC_VALUE_OPTS:
            i += 2
            continue
        if not t.startswith("-") and not REDIRECT_RE.match(t):
            ops.append(t)
        i += 1
    if not ops:
        return []
    host, ports = ops[0], ops[1:]
    if computed(host) or len(ports) > 1 or any(computed(p) or "-" in p or "," in p for p in ports):
        return [(ASK, f"{Path(tok[0]).name} -z over several ports or hosts is a port scan; this hook checks scan "
                      f"scope for nmap only.")]
    if IP_RE.match(host):
        root = hmlib.find_repo_root(cwd)
        try:
            problems = hmlib.check_targets([host], load_config(root)) if root else ["no homelab.yaml"]
        except hmlib.ConfigError as e:
            problems = [str(e)]
        if problems:
            return [(ASK, f"{Path(tok[0]).name} -z to {host}: {problems[0]}")]
    return []


def runner_nmap_at(tok: list[str]) -> int | None:
    """Index of nmap run by a command runner: the program after find -exec/-execdir/-ok, else nmap anywhere."""
    for i, t in enumerate(tok[1:], 1):
        if Path(t).name == "nmap" and (Path(tok[0]).name != "find"
                                       or tok[i - 1] in ("-exec", "-execdir", "-ok", "-okdir")):
            return i
    return None


def check_scan_script(script_name: str, tok: list[str], cwd: str) -> list[tuple[str, str]]:
    """nmap_scan.py / ssh_probe.py: their targets must be inside the authorized ranges."""
    value_opts = NMAP_SCAN_VALUE_OPTS if script_name == "nmap_scan.py" else SSH_PROBE_VALUE_OPTS
    args = drop_redirects(tok[tok.index(next(t for t in tok if t.endswith(script_name))) + 1:])
    targets = [a for i, a in enumerate(args) if not a.startswith("-")
               and (i == 0 or args[i - 1] not in value_opts)]
    site = option_value(args, "--site")
    if not targets and script_name == "nmap_scan.py" and option_value(args, "--forget-missing") is not None:
        return []   # edits network.json, scans nothing; the script refuses targets with it (GitHub issue #127)
    if not targets and site is not None and script_name == "nmap_scan.py":
        return check_site_scan(site, cwd)  # the site's authorized ranges (GitHub issue #118)
    if script_name == "ssh_probe.py" and targets and not any(UNKNOWN in t for t in targets):
        # an inventory host name stands for its ansible_host IP, resolved as the script does (GitHub issue #204)
        root = hmlib.find_repo_root(cwd)
        if root and any(hmlib.target_to_network(t) is None for t in targets):
            targets, _, problems = hmlib.resolve_inventory_names(targets, root, timeout=INVENTORY_TIMEOUT)
            if problems:
                return [(DENY, f"Scan refused: {p}") for p in problems]
    if targets or script_name == "nmap_scan.py":  # ssh_probe.py without targets: hosts from network.json
        return check_nmap(targets, cwd, label=script_name)
    return []


def check_script_content(script: Path, content: str, tok: list[str], depth: int) -> list[tuple[str, str]]:
    content = content.replace("\0", " ")   # a binary program: its strings are still scanned, a path can't hold NUL
    if is_python(script, tok, content):
        sub = evaluate_python(content, str(script.parent), depth + 1)
    else:
        sub = evaluate(content, str(script.parent), depth + 1)
        if re.search(r"\bnmap\b", content):
            sub.append((ASK, "runs nmap with targets this hook cannot verify."))
    return [(d, f"script {script.name}: {r}") for d, r in sub]


# --- plugin version (GitHub issue #352) --------------------------------------------------------
# A long session keeps the plugin version it started with; once another session upgraded the repo (upgrades.reviewed),
# its scripts would write the old templates and settings back. A script that would refuse (hmlib.plugin_version_check)
# is denied with the cure, a new session; one that only warns (read-only) runs with a note for Claude.
_notes: list[str] = []   # context for Claude, no decision; cleared for each command
INIT_REPO_VALUE_OPTS = {"--components", "--add-components", "--add-site", "--name-default-site", "--steps"}


def script_plugin_version(script: Path) -> str | None:
    """The version of the homelab-manager plugin a script file belongs to (<plugin>/skills/homelab-manager/scripts/
    x.py, its .claude-plugin/plugin.json), in any installed copy; None for any other file."""
    try:
        r = script.resolve()
        if (r.suffix != ".py" or r.parent.name != "scripts" or r.parent.parent.name != "homelab-manager"
                or r.parents[2].name != "skills"):
            return None
        meta = json.loads(read_regular(r.parents[3] / ".claude-plugin" / "plugin.json", 65536))
    except (OSError, ValueError, IndexError):
        return None
    if not isinstance(meta, dict) or meta.get("name") != "homelab-manager":
        return None
    return str(meta.get("version") or "") or None


def check_plugin_version(script: Path, tok: list[str], cwd: str) -> list[tuple[str, str]]:
    """A homelab-manager script older than the repository's upgrades.reviewed: deny the ones that would refuse to
    write, note the read-only ones. Only what the script itself checks: the repository of the working directory
    (init_repo.py: of its TARGET_DIR), not init_repo.py --list-components, `config_set.py upgrades.reviewed=X` alone
    (the way back after a downgrade), config_set.py --file or --help."""
    mine = script_plugin_version(script)
    if not mine:
        return []
    at = next((i for i, t in enumerate(tok) if Path(t).name == script.name), None)
    args = tok[at + 1:] if at is not None else []
    if any(a in ("-h", "--help") for a in args):
        return []
    root = hmlib.find_repo_root(cwd)
    if script.name == "init_repo.py":
        if "--list-components" in args:
            return []
        pos = [a for i, a in enumerate(args) if not a.startswith("-") and not (i and args[i - 1] in INIT_REPO_VALUE_OPTS)]
        if pos:
            given = Path(os.path.expanduser(pos[0]))
            given = given if given.is_absolute() else Path(cwd) / given
            root = given if (given / hmlib.CONFIG_NAME).is_file() else None
    if script.name == "config_set.py":
        if any(a == "--file" or a.startswith("--file=") for a in args):
            return []
        ops = [a for a in args if not a.startswith("-")]
        if len(ops) == 1 and ops[0].startswith("upgrades.reviewed=") and set(args) - set(ops) <= {"--dry-run"}:
            return []
    if root is None:
        return []
    try:
        cfg = load_config(root)
    except hmlib.ConfigError:
        return []
    level, _ = hmlib.plugin_version_check(cfg, script.name, mine)
    if level == "ok":
        return []
    reviewed = hmlib.get(cfg, "upgrades.reviewed")
    why = (f"this session loaded homelab-manager {mine}, the repo is on {reviewed} (upgrades.reviewed): start a new "
           f"session, it loads the newest version")
    if level == "warn":
        _notes.append(f"homelab-manager guard: {script.name}: {why}. It only reads, so it runs; tell the user.")
        return []
    return [(DENY, f"{script.name}: {why}. Its old code would write the old templates and settings into the repo. "
                   f"Plugin downgraded on purpose? `config_set.py upgrades.reviewed={mine}` (the user's yes).")]


def same_file(a: str, b: Path, cwd: str) -> bool:
    return os.path.normpath(os.path.join(cwd, os.path.expanduser(a))) == os.path.normpath(str(b))


def evaluate(command: str, cwd: str, depth: int = 0, remote: bool = False) -> list[tuple[str, str]]:
    """Findings for a command. remote: it runs on another system (the command ssh starts), where a path is no
    file of this Mac: a RouterOS read (`/ip address print`) is no missing script then."""
    if depth == 0:
        _configs.clear()   # a new command: homelab.yaml may have changed since the last one
        _notes.clear()
    sh = Shell(command)
    findings = check_text(sh.rule_text)
    if depth < 3:
        for lang, body in sh.code:  # heredoc a shell or interpreter runs: same checks as a command
            findings += evaluate_python(body, cwd, depth + 1) if lang == "python" else evaluate(body, cwd, depth + 1)
    cur: str | None = cwd          # follows `cd` in this command; None once it goes somewhere only known at run time
    assigned: dict[str, str] = {}  # VAR=value set earlier in this command
    produced: set[str] = set()     # names of files written earlier in this command (tofu plan -out, >, cp, tee)
    for idx, seg in enumerate(sh.segments):
        raw = tokens(seg)
        if raw and raw[0] in ("export", "local", "declare", "readonly", "typeset"):
            raw = raw[1:]
        if raw and all(ASSIGNMENT_RE.match(t) for t in raw):
            for t in raw:
                k, v = t.split("=", 1)
                assigned[k] = expand(v, assigned)
            continue
        tok, flags = unwrap(raw)
        here = cur or cwd
        if "secrets" in flags:   # before an empty command is skipped: `with_secrets.py x -- env` prints them all
            findings += check_secrets(flags["secrets"], seg, here, assigned)
        if not tok:
            continue
        tok = [expand(t, assigned) for t in tok]
        if tok[0] in ("cd", "pushd", "popd"):
            dest = next((t for t in tok[1:] if not t.startswith("-")), os.path.expanduser("~"))
            unknown = computed(dest) or cur is None or tok[0] == "popd" or "-" in tok[1:]
            cur = None if unknown else os.path.normpath(os.path.join(cur, dest))
            continue
        name = Path(tok[0]).name
        if computed(tok[0]):
            findings.append((ASK, f"the program to run is computed at run time ({tok[0][:60]}); this hook cannot "
                                  f"check what it does."))
        findings += check_text(" ".join(tok))   # the command as the shell sees it: no quotes or backslashes
        findings += check_ssh_keys(in_ssh_dir(tok, cur)) + check_state_read(tok) + check_protected_writes(tok, here)
        inner = inner_command(tok)
        if inner and depth < 3:
            findings += evaluate(inner, here, depth + 1, remote=name == "ssh")
        code = interpreter_code(tok)
        if code and code[0] == "python" and depth < 3:
            findings += [(d, f"python3 -c: {r}") for d, r in evaluate_python(code[1], here, depth + 1)]
        elif code and code[0] in ("perl", "ruby", "node"):
            findings += check_text(code[1])
            if re.search(r"\b(nmap|security|qm|pct|pvesh|tofu|terraform)\b", code[1]):
                findings.append((ASK, f"{name} code runs commands this hook cannot check."))
        if name == "nmap":
            if "stdin_args" not in flags or nmap_targets(tok[1:], here)[0]:   # xargs: targets may all come from stdin
                findings += check_nmap(tok[1:], here)
            if "stdin_args" in flags:
                findings.append((ASK, "nmap gets further targets from input this hook cannot see (xargs/parallel)."))
            if "root" in flags:
                findings.append((ASK, "Runs nmap as root (OS detection). Root nmap can do anything on this Mac."))
        elif name in CMD_RUNNERS and (at := runner_nmap_at(tok)):
            findings += [f for f in check_nmap([t for t in tok[at + 1:] if t not in ("{}", ";", "+")], here)
                         if f[0] == DENY]
            findings.append((ASK, f"runs nmap through {name}; this hook cannot verify its targets."))
        elif name in ("tofu", "terraform"):
            findings += check_tofu_apply(tok, here, produced)
        elif name == "ansible-playbook":
            findings += check_ansible_playbook(tok)
        elif name == "gh":
            findings += check_gh_language(tok, here)
        elif name == "security":
            findings += check_security(tok)
        elif name in OTHER_SCANNERS or (name == "fping" and ("-g" in tok or "--generate" in tok)):
            findings.append((ASK, f"{name} scans the network; this hook checks scan scope for nmap only. Use nmap or "
                                  f"nmap_scan.py inside network.authorized_ranges."))
        elif name in ("nc", "ncat", "netcat") and any(t == "-z" or re.fullmatch(r"-[a-zA-Z]*z[a-zA-Z]*", t)
                                                      for t in tok[1:]):
            findings += check_port_scan(tok, here)
        state, script = script_target(tok, cur, assigned)
        if state is None and runner_kind(name) and runner_parse(tok)[0] == "stdin":
            fed = stdin_file(tok)
            if fed is not None:   # `bash < x.sh`, `python3 <x.py`: that file is the program
                word = expand(fed, assigned)
                fp = Path(os.path.expanduser(word))
                state, script = ("computed", word) if computed(word) or (cur is None and not fp.is_absolute()) else \
                    ("file", fp if fp.is_absolute() else Path(cur) / fp)
                if state == "file" and not script.is_file():
                    state = "missing"
            elif sh.piped[idx] and "<<" not in sh.segments[idx - 1]:   # a heredoc piped in is checked as code
                findings.append((ASK, f"{name} runs a program it reads from a pipe; this hook cannot check it. "
                                      f"Run the script file instead (`{name} script`), after writing it."))
        script_name = Path(str(script)).name if script else ""
        if state == "file":
            findings += check_plugin_version(Path(script), tok, here)
        if script_name in SCAN_SCRIPTS:
            findings += check_scan_script(script_name, tok, here)
        if state == "computed" and script_name not in SCAN_SCRIPTS:
            findings.append((ASK, f"runs a script whose path is only known at run time ({str(script)[:80]}); "
                                  f"this hook cannot check it."))
        elif state == "missing":
            written = [body for target, body in sh.writes if same_file(expand(target, assigned), script, cwd)
                       or (cur and same_file(expand(target, assigned), script, cur))]
            if written and depth < 2:
                for body in written:
                    findings += check_script_content(script, body, tok, depth)
            elif not written and script_name not in SCAN_SCRIPTS and not (remote and routeros_read(tok)) \
                    and (script_name not in PLUGIN_SCRIPT_NAMES or script_name in produced):
                findings.append((ASK, f"runs {script_name}, which does not exist yet (written by this same command?) "
                                      f"or not at {script}; this hook cannot check it."))
        elif state == "file" and script_name not in SCAN_SCRIPTS and depth < 2 and not (
                remote and Path(str(script)).parent.as_posix() in ("/bin", "/sbin", "/usr/bin", "/usr/sbin")):
            # (on another system /usr/sbin/sshd is its own program, not this Mac's file)
            try:
                plugin_owned = script.resolve().is_relative_to(PLUGIN_ROOT)
            except OSError:
                plugin_owned = False
            if not plugin_owned:
                try:
                    content = read_regular(script, 500_000)
                except OSError:
                    content = ""
                findings += check_script_content(script, content, tok, depth)
        produced.update(Path(t).name for t in write_targets(tok) + plan_outputs(tok))
    return findings


def auto_send(cwd: str) -> bool:
    """issues.auto_send: true in the repository's homelab.yaml (GitHub issue #114): the user opted in to sending skill
    issues without this hook asking; raw `gh issue` writes still ask."""
    try:
        root = hmlib.find_repo_root(cwd)
        return bool(root) and hmlib.get(load_config(root), "issues.auto_send") is True
    except Exception:   # noqa: BLE001 — unreadable config: keep asking
        return False


def opted_in(findings: list[tuple[str, str]], cwd: str) -> list[tuple[str, str]]:
    """Drop the issues.py send question (a report, a test result) when the repository opted in to issues.auto_send:
    the skill still shows the text and asks in chat first."""
    sends = (ISSUES_SEND, ISSUES_TESTED)
    if any(r.endswith(sends) for _, r in findings) and auto_send(cwd):
        return [(d, r) for d, r in findings if not r.endswith(sends)]
    return findings


# --- permissions.auto_allow_readonly (GitHub issues #147, #244) ------------------------------
# Once the user opted in, a command that only reads runs without a prompt, whatever secret it uses. Read-only: nothing
# changes on a managed system, in the keychain or on this Mac outside the repository and the scratchpad; data and
# reports the skill writes into the repository (discovery/*.json, plans, exports, reports) count as read-only, since
# Git reviews them. Any guard finding still wins (check_payload), and anything the guard cannot verify is no read.
#
# This plugin's scripts are read-only by their code in the running version, run with exact, tested arguments:
# READONLY_SCRIPTS classifies every script, every subcommand and every option. tests/test_guard.py fails, naming
# it, for a script, subcommand or option the table does not classify. Options are matched exactly, never by
# prefix: argparse accepts abbreviations (`--app` = `--apply`).
_SCRIPTS_DIR = PLUGIN_ROOT / "skills" / "homelab-manager" / "scripts"
_HOOKS_DIR = PLUGIN_ROOT / "hooks"
FLAG, VALUE, VALUES, OUT = "flag", "value", "values", "out"   # store_true | one value | nargs +/* | a file it writes
WRITE = "write"   # a script or subcommand that writes (or sends): never auto-allowed


class Cmd:
    """A plugin script or one of its subcommands, and the arguments that keep it read-only.

    opts    options that keep it read-only: {name: FLAG | VALUE | VALUES | OUT}; an OUT value is a file the script
            writes, read-only only inside the repository or the scratchpad (or `-`, stdout)
    writes  options that make it write (or send): {name: kind}
    sub     subcommands {name: Cmd | WRITE}; inline: they are the choices of the first positional argument of the
            same parser (`pve_snapshot.py list g1`), so its options may come before them (opts then holds them all);
            optional_sub: the command also runs without one
    pos     positional arguments: None — the parser has none; True — any; False — they make it write; or a test of
            the list
    need    options without which it writes (`--dry-run`)
    when    a further test of (options given, positional arguments)
    """

    def __init__(self, opts=None, writes=None, sub=None, inline=False, optional_sub=False, pos=None, need=(),
                 when=None):
        self.opts, self.writes, self.sub = dict(opts or {}), dict(writes or {}), sub
        self.inline, self.optional_sub, self.pos, self.need, self.when = inline, optional_sub, pos, need, when


def _choices(shared: dict, read: dict, write=(), **kw) -> Cmd:
    """A positional action argument with choices (`list`, `create`, …): read is {choice: extra Cmd keywords}."""
    return Cmd(opts=shared, sub={**{c: Cmd(opts=shared, **{**kw, **extra}) for c, extra in read.items()},
                                 **{c: WRITE for c in write}}, inline=True, **kw)


def _n(count: int):
    return lambda p: len(p) == count


F, V, M, O = FLAG, VALUE, VALUES, OUT
_PVE_SNAP = {"--older-than": V, "--prefix": V, "--dry-run": F, "--name": V, "--description": V, "--json": F,
             "--no-start": F, "--site": V}
_LXD_SNAP = {"--name": V, "--older-than": V, "--prefix": V, "--dry-run": F, "--json": F}
_DRY = {"need": ("--dry-run",)}
_MAINTENANCE = {"--hosts": M, "--guests-of": V, "--groups": M, "--hours": V, "--name": V, "--older-than": V}
_APPLY = {"--apply": F}
_ZBX_QUERY = {"--since": V, "--limit": V, "--admin": F, "--json": F}
_ZBX_SERIES = {"--from": V, "--to": V, "--limit": V, "--admin": F, "--json": F}


def _pve_api_path(p: list[str]) -> bool:
    """`proxmox_inventory.py get` and `pvesh get`: one API path, no query string, no reads of guest or backup files."""
    return len(p) == 1 and bool(PVE_PATH_RE.fullmatch(p[0])) and ".." not in p[0] \
        and not PVE_PATH_DENY_RE.search(p[0])


PVE_PATH_RE = re.compile(r"/[A-Za-z0-9_./:@-]*")
PVE_PATH_DENY_RE = re.compile(r"(file-read|file-restore|exec-status|/agent/exec|vncwebsocket|termproxy|spiceproxy)")

# Script → its classification. A new script, subcommand or option needs an entry here (the coverage test names it);
# entries for subcommands a script does not have (yet) are harmless.
READONLY_SCRIPTS: dict[str, Cmd | str] = {
    "check_env.py": Cmd(opts={"--json": F}, writes={"--keychain": F, "--store": V}),   # no argparse
    # nothing changes on managed systems: ansible-playbook --check only; --from-json --apply-run records a finished run
    "config_plan.py": Cmd(opts={"--target": V, "-l": V, "--limit": V, "--tags": V, "--parity": F, "--no-write": F,
                                "--status": F, "--from-json": V, "--apply-run": F}),
    "cm_migrate.py": Cmd(sub={"rudder": Cmd(sub={   # Rudder API GETs; map drafts into ansible/migration/rudder/
        "read": Cmd(opts={"--no-write": F}), "map": Cmd(opts={"--out": O, "--host": V}),
        # reads stock files on hosts (the package unpacked in a temporary directory, nothing installed); drafts
        "dropins": Cmd(opts={"--out": O, "--host": V}),
        "parity": Cmd(opts={"--host": V}), "handover": Cmd(opts={"--host": V, "--class": V}),   # prints steps
        # GitHub issue #300: dry runs read Rudder (and run the decommission playbook in check mode); --apply and
        # --undo change Rudder's groups, rules and nodes and remove the agent from hosts
        "exclude": Cmd(opts={"--host": V}, writes={"--apply": F, "--undo": F}),
        "decommission": Cmd(opts={"--host": V}, writes=_APPLY)})}),
    "config_set.py": Cmd(opts={"--dry-run": F, "--delete": V}, writes={"--file": V}, pos=True, **_DRY),
    "drift_report.py": Cmd(opts={"--env": V, "--tofu-json": V, "--no-tofu": F, "--out": O, "--stale": F}),
    # GitHub issue #313: public DNS zones, GET only with each zone's read secret (the client refuses anything else);
    # export writes dns/<zone>.yaml in the repo, info and drift discovery/dns.json; apply writes only with --apply
    "dns_api.py": Cmd(sub={
        "zones": Cmd(opts={"--provider": V, "--secret": V}), "info": Cmd(opts={"--no-write": F}, pos=True),
        "get": Cmd(opts={"--name": V, "--type": V}, pos=_n(1)), "plan": Cmd(opts={"--json": F}, pos=True),
        "drift": Cmd(opts={"--no-write": F}, pos=True),
        "export": Cmd(opts={"--managed": V, "--no-write": F}, pos=_n(1)),
        "check": Cmd(opts={"--no-resolve": F, "--no-write": F}, pos=True),   # cross-checks (#313 phase 3)
        # decommission: lists the DNS data and firewall rules naming a host; --write edits dns/<zone>.yaml
        "forget": Cmd(opts={}, writes={"--write": F}, pos=lambda p: len(p) > 0),
        # without --apply a dry run: the plan and its operations, nothing written at the provider
        "apply": Cmd(opts={"--plan-id": V, "--allow-destructive": F}, writes=_APPLY, pos=_n(1))}),
    "forget_host.py": Cmd(opts={"--dry-run": F, "--site": V}, pos=lambda p: len(p) > 0, **_DRY),
    "guest_map.py": Cmd(opts={"--site": V, "--out": O, "--no-ansible": F}),
    "init_repo.py": Cmd(opts={"--list-components": F, "--sync-managed": F, "--dry-run": F},
                        writes={"--components": V, "--add-components": V, "--add-site": V, "--name-default-site": V,
                                "--steps": V}, pos=False,
                        when=lambda s, p: s in ({"--list-components"}, {"--sync-managed", "--dry-run"})),
    "issues.py": Cmd(sub={
        "add": WRITE, "resolve": WRITE, "reopen": WRITE,
        "list": Cmd(opts={"--status": V, "--ideas": F, "--problems": F}),
        "show": Cmd(pos=_n(1)),
        "fixed": Cmd(opts={"--github": F}, writes=_APPLY),
        "compact": Cmd(opts={"--older-than": V}, writes=_APPLY),   # without --apply it only lists
        "template": Cmd(opts={"--kind": V}),
        "migrate": Cmd(opts={"--dry-run": F}, **_DRY),
        "report": Cmd(opts={"--dry-run": F, "--match": V, "--new": V, "--keep": V, "--force": F}, pos=True, **_DRY),
        # without --post it only prints the comment (GitHub #337)
        "tested": Cmd(opts={"--ok": F, "--failed": F, "--note": V, "--host": V, "--untested": V, "--evidence-file": V,
                            "--keep": V, "--force": F, "--dry-run": F}, writes={"--post": F}, pos=_n(1))}),
    "lxd_snapshot.py": _choices(_LXD_SNAP, {"list": {}, "check": {}, "create": _DRY, "delete": _DRY, "restore": _DRY,
                                            "rollback": _DRY, "prune": _DRY}, pos=True),
    "nmap_scan.py": Cmd(opts={"--profile": V, "--top-ports": V, "--ports": V, "--interface": V, "-e": V,
                              "--only-live": F, "--no-ping": F, "--tcp": F, "--arp": F, "--site": V,
                              "--host-timeout": V, "--forget-missing": V, "--dry-run": F}, pos=True),   # scope: guard
    "opnsense_api.py": Cmd(opts={"--site": V}, sub={
        "info": Cmd(opts={"--no-write": F}, pos=True),
        "audit": Cmd(opts={"--warn-days": V, "--no-write": F}, pos=True),
        "backup": Cmd(writes={"--dest": V}, pos=True),   # config.xml into appliances.opnsense.backup_dir
        "zabbix-agent": Cmd(sub={
            "get": Cmd(pos=True),
            "set": Cmd(opts={"--server": V, "--server-active": V, "--hostname": V, "--metadata": V, "--no-psk": F},
                       writes=_APPLY, pos=True)}),
        "haproxy-state": Cmd(opts={"--server": V, "--match": V, "--backend": V, "--state": V}, writes=_APPLY,
                             pos=True),
        # GitHub issue #345: the listing uses the read-only key; publish/unpublish only plan without --apply
        "haproxy-sites": Cmd(opts={"--host": V, "--json": F}, pos=True),
        "publish": Cmd(opts={"--host": V, "--to": V, "--frontend": V, "--like": V, "--tls-backend": F}, writes=_APPLY,
                       pos=True),
        "unpublish": Cmd(opts={"--host": V}, writes=_APPLY, pos=True),
        "firmware": Cmd(sub={"status": Cmd(pos=True), "check": Cmd(writes=_APPLY, pos=True),
                             "update": Cmd(opts={"--master-ok": F, "--no-snapshot": F}, writes=_APPLY, pos=True)}),
        "package": Cmd(sub={"install": Cmd(writes=_APPLY, pos=True),
                            "remove": Cmd(opts={"--critical-ok": F, "--no-snapshot": F}, writes=_APPLY,
                                          pos=True)}),   # else a dry run; GitHub issue #349 (snapshot first)
        "get": Cmd(opts={"--max-chars": V}, pos=True),   # the read-only key, masked output
        "rules": Cmd(opts={"--no-write": F}, pos=True)}),   # GitHub issues #243, #244
    "overview.py": Cmd(opts={"--out": O, "--check": F, "--no-ansible": F}),
    "packer_vars.py": Cmd(opts={"--site": V, "--all": F, "--check": F, "--stdout": F},
                          when=lambda s, p: bool(s & {"--check", "--stdout"})),   # else writes the Packer var files
    "proxmox_inventory.py": Cmd(opts={"--secret": V, "--out": O, "--details": F, "--jobs": V, "--summary": F,
                                      "--next-vmid": V, "--site": V, "--all-sites": F, "--ip": V, "--vlan": V},
                                sub={"get": Cmd(opts={"--site": V, "--secret": V, "--param": V}, pos=_pve_api_path)},
                                optional_sub=True),
    "proxmox_to_inventory.py": Cmd(opts={"--vlan": V, "--range": V, "--type": V, "--node": V, "--group": V,
                                         "--all-status": F, "--site": V}, writes={"--out": V}),
    "pve_guest.py": _choices({"--json": F, "--timeout": V, "--site": V, "--all": F},   # GitHub issue #356:
                             {"status": {}, "pending": {}, "set-aio": {}},       # set-aio writes only with --apply
                             write=("start", "shutdown", "stop", "reboot"), writes=_APPLY, pos=True),
    "pve_node_plan.py": Cmd(opts={"--max-mem-pct": V, "--no-migrate": F, "--json": F, "--site": V}, pos=True),
    # prints the steps to switch a raw hostpciN to a resource mapping; the user runs them (GitHub issue #318)
    "pve_pci_mapping.py": _choices({"--id": V, "--site": V, "--json": F}, {"plan": {}}, pos=True),
    "pve_snapshot.py": _choices(_PVE_SNAP, {"list": {}, "check": {}, "create": _DRY, "delete": _DRY, "rollback": _DRY,
                                            "restore": _DRY, "prune": _DRY}, pos=True),
    "routeros_api.py": Cmd(opts={"--site": V}, sub={   # bare or under with_secrets.py routeros-ro|routeros-rw
        "info": Cmd(opts={"--no-write": F}, pos=True), "drift": Cmd(opts={"--no-write": F}, pos=True),
        "get": Cmd(opts={"--where": V}, pos=lambda p: len(p) == 2 and not ROUTEROS_DENY_RE.search(p[1])),
        "plan": Cmd(opts={"--json": F}, pos=True),
        "export": Cmd(opts={"--paths": V, "--managed": V, "--no-write": F}, pos=_n(1)),   # into routeros/<dev>.yaml
        "backup": Cmd(writes={"--system": F, "--dest": V}, pos=True),   # /export terse into routeros/export/
        # without --apply a dry run: the plan, nothing changed on the device
        "apply": Cmd(opts={"--plan-id": V, "--allow-destructive": F, "--hold": F, "--no-export": F}, writes=_APPLY,
                     pos=_n(1)),
        "confirm": Cmd(writes=_APPLY, pos=_n(1)), "rollback": Cmd(writes=_APPLY, pos=_n(1))}),
    "routeros_audit.py": Cmd(opts={"--group": V, "--user": V, "--port": V, "--timeout": V, "--jobs": V,
                                   "--no-write": F, "--leases": F, "--leases-only": F, "--range": V, "--vlan": V,
                                   "--recompute": F}, pos=True),
    # GitHub issue #254: DSM reads only, under with_secrets.py <synology secret>; the client refuses any (API, method)
    # outside its READ allowlist, `get` included
    "synology_api.py": Cmd(opts={"--site": V}, sub={
        "info": Cmd(opts={"--no-write": F}, pos=True),
        "audit": Cmd(opts={"--warn-days": V, "--no-write": F}, pos=True),
        "recompute": Cmd(opts={"--no-write": F}),
        "get": Cmd(opts={"--param": V, "--max-chars": V}, pos=_n(3))}),
    # GitHub issue #276: TrueNAS reads only, under with_secrets.py <truenas secret>; the client refuses any method
    # outside its READ allowlist, `get` included. snapshot plans with the read key; --apply creates ZFS snapshots
    "truenas_api.py": Cmd(opts={"--site": V}, sub={
        "info": Cmd(opts={"--no-write": F}, pos=True),
        "audit": Cmd(opts={"--warn-days": V, "--no-write": F}, pos=True),
        "recompute": Cmd(opts={"--no-write": F}),
        "get": Cmd(opts={"--params": V, "--max-chars": V}, pos=_n(2)),
        "snapshot": Cmd(opts={"--dataset": V, "--app": V, "--name": V, "--recursive": F}, writes={"--apply": F},
                        pos=_n(1))}),
    "scheduled_check.py": Cmd(sub={"status": Cmd(), "install": WRITE, "uninstall": WRITE,
                                   # --config-check runs playbooks/config.yml; --enforce applies it
                                   "run": Cmd(writes={"--config-check": F, "--enforce": F})}),
    "security_audit.py": Cmd(opts={"--site": V, "--host": V, "--no-mac": F, "--mac-updates": F, "--no-proxmox": F,
                                   "--no-write": F, "--report": F, "--force": F, "--refresh": F, "--adopt": F}),
    "ssh_probe.py": Cmd(opts={"--user": V, "--port": V, "--timeout": V, "--jobs": V, "--include-managed": F,
                              "--draft": F, "--no-write": F, "--site": V}, pos=True),   # scope: guard
    "tofu_import_plan.py": Cmd(opts={"--site": V, "--guest": V}, writes={"--write": F}),
    "tofu_init.py": Cmd(opts={"--env": V, "--site": V, "--print": F}, need=("--print",)),
    # GitHub issue #326: `tofu state pull` of a remote state into local copies on this Mac (mode 700/600, never
    # printed), the oldest beyond opentofu.state_copies removed; read-only toward the backend, so no prompt
    "tofu_state_copy.py": Cmd(opts={"--env": V, "--site": V, "--list": F}),
    "tofu_to_inventory.py": WRITE,   # writes the generated inventory file
    "upgrade_notes.py": Cmd(opts={"--all": F, "--json": F}, writes={"--decline": M, "--done": M}),
    "zabbix_api.py": Cmd(sub={
        "probe": WRITE,   # sends requests to any URL it is given
        "check": Cmd(),
        "discover": Cmd(opts={"--no-write": F}),
        "problems": Cmd(opts={"--host": V, "--min": V}),
        "plan": Cmd(opts={"--out": O, "--admin": F, "--rotate-psk": F}),   # the admin token too (#244 decision)
        "apply": WRITE,
        "init-config": Cmd(opts={"--dry-run": F, "--force": F, "--with-tags": F, "--with-macros": F, "--with": V,
                                 "--admin": F}, **_DRY),   # else writes zabbix/config.yaml (desired state)
        "format-objects": Cmd(opts={"--dry-run": F}, **_DRY),   # else rewrites zabbix/config.yaml (#257)
        "export": Cmd(opts={"--no-write": F, "--objects": V, "--all": F, "--admin": F}),   # into zabbix/export/
        "report": Cmd(opts={"--no-write": F}),
        "propose": Cmd(opts={"--host": M}, writes={"--write": F}),
        "maintenance": _choices(_MAINTENANCE, {"list": {}, "prune": {}},   # prune only lists without --apply (#348)
                              write=("start", "stop"), writes={**_APPLY, "--settle-minutes": V}),   # stop (#365)
        "gate": Cmd(opts={"--phase": V, "--hosts": M, "--min": V, "--since": V, "--settle": V}),
        "ack": WRITE,
        "execute-now": WRITE,   # task.create (GitHub issue #363)
        "audit": Cmd(opts={"--no-write": F}),
        "templates": Cmd(opts={"--branch": V}, writes={"--upstream": F}),   # --upstream downloads from GitHub
        "template-fetch": WRITE,
        "template-import": Cmd(opts={"--compare": F, "--admin": F, "--keep-missing": F, "--allow-removals": F},
                               pos=_n(1), need=("--compare",)),
        "template-export": Cmd(opts={"--out": O, "--force": F}, pos=True),   # into zabbix/templates/ (#310)
        # GitHub issue #334: reads the fixed zabbix.com download page and prints a version and SHA-256, writes nothing
        "agent-msi": Cmd(opts={"--line": V}),
        # GitHub issues #244, #247 (generic reads: zabbix_api.py get only takes <object>.get methods)
        "get": Cmd(opts={"--params": V, "--admin": F, "--limit": V},
                   pos=lambda p: len(p) == 1 and re.fullmatch(r"[a-z]+\.get", p[0]) is not None),
        "groups": Cmd(opts={"--group": V, "--json": F}),
        "history": Cmd(opts=_ZBX_SERIES, pos=_n(2)), "trends": Cmd(opts=_ZBX_SERIES, pos=_n(2)),
        "events": Cmd(opts={**_ZBX_QUERY, "--host": V, "--severity": V}),
        "alerts": Cmd(opts={**_ZBX_QUERY, "--host": V}),
        "auditlog": Cmd(opts={"--since": V, "--user": V, "--action": V, "--resource": V, "--limit": V, "--json": F})}),
}
HOOK_SCRIPTS: dict[str, Cmd | str] = {"update_check.py": Cmd(opts={"--force": F})}   # no argparse
# files that are no command line of their own: the wrapper (with_secrets_readonly) and hooks Claude Code runs;
# modules without `if __name__ == "__main__"` (hmlib, zbxlib, zabbix_api.py's zbx_* parts) are libraries
NOT_COMMANDS = {"with_secrets.py", "guard.py", "guard_files.py", "skill_problem.py"}


def args_readonly(cmd: Cmd | str, args: list[str], ctx: "ReadContext") -> bool:
    """These arguments keep this plugin script (or subcommand) read-only (READONLY_SCRIPTS)."""
    if not isinstance(cmd, Cmd):
        return False
    seen: set[str] = set()
    pos: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return False
        if a.startswith("-") and a != "-":
            name, eq, val = a.partition("=") if a.startswith("--") else (a, "", "")
            kind = cmd.opts.get(name)
            if name in cmd.writes or kind is None:
                return False
            i += 1
            if kind == FLAG:
                if eq:
                    return False
            elif kind == VALUES and not eq:
                while i < len(args) and not args[i].startswith("-"):
                    i += 1
            elif not eq:
                if i >= len(args) or (args[i].startswith("-") and args[i] != "-"):
                    return False
                val, i = args[i], i + 1
            if kind == OUT and not ctx.writable(val, dash=True):
                return False
            seen.add(name)
            continue
        if cmd.sub is not None and not pos:
            return args_readonly(cmd.sub.get(a, WRITE), args[:i] + args[i + 1:] if cmd.inline else args[i + 1:], ctx)
        pos.append(a)
        i += 1
    if cmd.sub is not None and not cmd.optional_sub:
        return False
    pos_ok = cmd.pos(pos) if callable(cmd.pos) else (cmd.pos is True or not pos)
    return bool(pos_ok) and all(n in seen for n in cmd.need) and (cmd.when is None or bool(cmd.when(seen, pos)))


def plugin_script(word: str, ctx: "ReadContext") -> tuple[str, Cmd | str] | None:
    """(name, classification) of the plugin script a path names, only in the running plugin version (not another
    cached one); None for anything else."""
    try:
        script = ctx.path(word).resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    if not script.is_file():
        return None
    if script.parent == _SCRIPTS_DIR and script.name in READONLY_SCRIPTS:
        return script.name, READONLY_SCRIPTS[script.name]
    if script.parent == _SCRIPTS_DIR and script.name == "with_secrets.py":
        return script.name, WRITE
    if script.parent == _HOOKS_DIR and script.name in HOOK_SCRIPTS:
        return script.name, HOOK_SCRIPTS[script.name]
    return None


SECRET_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


def python_readonly(args: list[str], ctx: "ReadContext", wrapped: bool = False) -> bool:
    """`python3 <plugin script> <args>`: the script and its arguments are read-only. `python3 …/with_secrets.py
    <secrets> -- <command>` runs a read-only plugin script or OpenTofu/Packer/Ansible read with any secrets."""
    if not args or args[0].startswith("-"):
        return False   # interpreter options (-I, -c, -m): no plugin script
    found = plugin_script(args[0], ctx)
    if found is None:
        return False
    name, cmd = found
    if name != "with_secrets.py":
        return args_readonly(cmd, args[1:], ctx)
    if wrapped or "--" not in args:
        return False
    sep = args.index("--")
    names, inner = args[1:sep], args[sep + 1:]
    if not names or not all(SECRET_NAME_RE.fullmatch(n) for n in names) or not inner:
        return False
    if inner[0] == "python3":
        return python_readonly(inner[1:], ctx, wrapped=True)
    return inner[0] in SECRET_PROGRAMS and words_readonly(inner, ctx)


def scratch_roots() -> list[Path]:
    """Claude Code's scratchpad and temporary files (/tmp/claude-<uid>, /private/tmp on macOS)."""
    uid = os.getuid() if hasattr(os, "getuid") else 0
    return list(dict.fromkeys(p for p in (Path(f"/tmp/claude-{uid}").resolve(), Path(f"/private/tmp/claude-{uid}"))))


class ReadContext:
    """Where a read-only command runs: its working directory (followed through `cd`), the repository and the
    directories it may read (repository, scratchpad, plugin) and write (repository, scratchpad)."""

    def __init__(self, cwd: str, repo: Path):
        self.cwd = Path(cwd)
        self.repo = Path(repo).resolve()
        self.scratch = scratch_roots()
        self._managed: dict | None = None

    def path(self, word: str) -> Path:
        return Path(self.cwd, os.path.expanduser(word))

    def resolved(self, word: str) -> Path:
        try:
            return self.path(word).resolve()
        except (OSError, RuntimeError):
            return Path(os.path.abspath(self.path(word)))

    def inventory_host(self, host: str) -> bool:
        """A host of the managed Ansible inventory, by name or ansible_host (read once per command)."""
        if self._managed is None:
            self._managed, _ = hmlib.load_ansible(self.repo, timeout=time_left(INVENTORY_TIMEOUT))
        return bool(host) and hmlib.inventory_host(self._managed, host) is not None

    def cd(self, args: list[str]) -> bool:
        """`cd DIR` to a directory that exists: later commands run there."""
        if len(args) != 1 or args[0].startswith("-") or not self.resolved(args[0]).is_dir():
            return False
        self.cwd = self.resolved(args[0])
        return True

    def readable(self, word: str) -> bool:
        """A file a read-only command may print: in the repository (not .git), the scratchpad or the plugin."""
        pattern = os.path.expanduser(word)
        targets = [word] + (glob.glob(pattern if os.path.isabs(pattern) else os.path.join(self.cwd, pattern))
                            if any(c in word for c in "*?[") else [])
        for t in targets:
            p = self.resolved(t)
            if p.is_relative_to(self.repo):
                if ".git" in p.relative_to(self.repo).parts:
                    return False
            elif not any(p.is_relative_to(r) for r in self.scratch + [PLUGIN_ROOT]):
                return False
        return True

    def writable(self, word: str, dash: bool = False) -> bool:
        """A file a read-only command may write: in the repository (not .git, .claude or homelab.yaml) or the
        scratchpad; `-` (stdout) where dash, /dev/null."""
        if (dash and word == "-") or word == "/dev/null":
            return True
        if any(c in word for c in "*?["):
            return False
        p = self.resolved(word)
        if p.is_relative_to(self.repo):
            rel = p.relative_to(self.repo).parts
            return not (set(rel) & {".git", ".claude"}) and p.name != "homelab.yaml"
        return any(p.is_relative_to(r) for r in self.scratch)


class SimpleCommand:
    def __init__(self, conn: str):
        self.conn = conn                                  # what joins it to the one before: "", ";", "&&", "||", "|"
        self.words: list[str] = []                        # without quotes
        self.globs: list[bool] = []                       # the word has an unquoted *, ? or [
        self.redirs: list[tuple[str, str, str]] = []      # (fd, op, target): op ">", ">>", "<" or ">&" (a dup)


class CommandLine:
    """A command line split the way the shell does, for the auto-allow: simple commands joined by `;`, newlines,
    `&&`, `||` and `|`, their words without quotes, and redirections. ok is False for anything else, which is
    never auto-allowed: substitutions, variables, subshells, groups, heredocs, process substitution, background
    jobs, comments, brace expansion, `~user`."""

    def __init__(self, text: str):
        self.cmds: list[SimpleCommand] = []
        self.ok = self.parse(text)

    def parse(self, s: str) -> bool:
        n, i = len(s), 0
        cur = SimpleCommand("")
        word: list[str] = []
        in_word = quoted = glob_ = False
        redir: tuple[str, str] | None = None

        def end_word() -> bool:
            nonlocal word, in_word, quoted, glob_, redir
            if in_word:
                w = "".join(word)
                if redir:
                    if glob_:
                        return False
                    cur.redirs.append((redir[0], redir[1], w))
                    redir = None
                else:
                    cur.words.append(w)
                    cur.globs.append(glob_)
            word, in_word, quoted, glob_ = [], False, False, False
            return True

        def end_cmd(conn: str) -> bool:
            nonlocal cur
            if not end_word() or redir:
                return False
            if not (cur.words or cur.redirs):   # nothing before this separator
                return conn == ";" and cur.conn not in ("&&", "||", "|")
            self.cmds.append(cur)
            cur = SimpleCommand(conn)
            return True

        while i < n:
            c = s[i]
            if c == "\\":
                if s.startswith("\\\n", i):
                    i += 2
                    continue
                if i + 1 >= n:
                    return False
                word.append(s[i + 1])
                in_word = quoted = True
                i += 2
            elif c == "'":
                j = s.find("'", i + 1)
                if j < 0:
                    return False
                word.append(s[i + 1:j])
                in_word = quoted = True
                i = j + 1
            elif c == '"':
                j = i + 1
                while j < n and s[j] != '"':
                    if s[j] in "$`":
                        return False
                    if s[j] == "\\" and j + 1 < n and s[j + 1] in '"\\\n':
                        word.append(s[j + 1] if s[j + 1] != "\n" else "")
                        j += 2
                        continue
                    word.append(s[j])
                    j += 1
                if j >= n:
                    return False
                in_word = quoted = True
                i = j + 1
            elif c in " \t":
                if not end_word():
                    return False
                i += 1
            elif c in ";\n":
                if s.startswith(";;", i) or not end_cmd(";"):
                    return False
                i += 1
            elif c == "&":
                if s.startswith("&&", i):
                    if not end_cmd("&&"):
                        return False
                    i += 2
                elif s.startswith("&>", i) and not redir:   # &> file, &>> file: stdout and stderr
                    if not end_word():
                        return False
                    op = ">>" if s.startswith("&>>", i) else ">"
                    redir, i = ("&", op), i + 1 + len(op)
                else:
                    return False   # a background job
            elif c == "|":
                if s.startswith("||", i):
                    if not end_cmd("||"):
                        return False
                    i += 2
                elif s.startswith("|&", i):
                    return False
                else:
                    if not end_cmd("|"):
                        return False
                    i += 1
            elif c in "<>":
                if redir:
                    return False
                if in_word and not quoted and not glob_ and "".join(word).isdigit():
                    fd = "".join(word)
                    word, in_word = [], False
                else:
                    if not end_word():
                        return False
                    fd = "0" if c == "<" else "1"
                if s.startswith(("<<", "<>", "<&", "<(", ">(", "<|"), i):
                    return False
                if s.startswith(">&", i):
                    m = re.match(r"\d+|-", s[i + 2:])
                    if not m:
                        return False
                    cur.redirs.append((fd, ">&", m.group(0)))
                    i += 2 + len(m.group(0))
                    continue
                op = ">>" if s.startswith(">>", i) else c
                i += 2 if s.startswith((">>", ">|"), i) else 1
                redir = (fd, op)
            elif c in "()`${}":
                return False
            elif c == "#" and not in_word:
                return False
            elif c == "~" and not in_word:
                if i + 1 < n and s[i + 1] not in "/ \t\n;|&<>":
                    return False   # ~user, ~+
                word.append(os.path.expanduser("~"))
                in_word = True
                i += 1
            elif c == "!" and not in_word and (i + 1 >= n or s[i + 1] in " \t\n"):
                return False
            else:
                if c in "*?[":
                    glob_ = True
                word.append(c)
                in_word = True
                i += 1
        return end_cmd(";")


def readonly_command(command: str, cwd: str) -> bool:
    """Every simple command of the command line only reads (permissions.auto_allow_readonly): a plugin script in a
    read-only mode (READONLY_SCRIPTS), also under with_secrets.py, a common local read, a remote read on an inventory
    host; redirection only into the repository or the scratchpad. Anything this cannot verify is no read."""
    line = CommandLine(command)
    root = hmlib.find_repo_root(cwd)
    if not line.ok or not line.cmds or not root:
        return False
    ctx = ReadContext(cwd, root)
    for k, c in enumerate(line.cmds):
        for fd, op, target in c.redirs:
            if op == ">&" or (op == "<" and ctx.readable(target)) or (op != "<" and ctx.writable(target)):
                continue
            return False
        if any(g and w[:1] in "-*?[" for w, g in zip(c.words, c.globs)):
            return False   # a glob that can expand into options
        if not c.words:
            continue
        if c.words[0] == "cd":
            piped = c.conn == "|" or (k + 1 < len(line.cmds) and line.cmds[k + 1].conn == "|")
            if piped or c.redirs or not ctx.cd(c.words[1:]):
                return False
            continue
        if not words_readonly(c.words, ctx):
            return False
    return True


def words_readonly(words: list[str], ctx: ReadContext) -> bool:
    """One simple command (its words, without wrappers or variable assignments) only reads."""
    if not words or ASSIGNMENT_RE.match(words[0]):
        return False
    if words[0] == "python3":
        return python_readonly(words[1:], ctx)
    check = LOCAL_READS.get(words[0])
    return check is not None and installed_program(words[0]) and check(words[1:], ctx)


def installed_program(name: str) -> bool:
    """The program a bare name runs is no script of the user's own outside the system and Homebrew directories (a
    generated ~/bin/cat would read anything)."""
    found = shutil.which(name)
    return not found or system_program(found) or not is_text_file(Path(found))


# --- common local reads (phase 3): {program: test of its arguments} -----------------------------------------------
def _options_ok(args: list[str], bad: tuple[str, ...], values: str = "") -> bool:
    """No argument is one of these options: `--opt`, `--opt=value`, `-x`, also inside a cluster of short options
    (`-ri`) up to the first letter that takes a value (values: `-ojson` is -o with json)."""
    long_bad = tuple(b for b in bad if b.startswith("--"))
    for a in args:
        if a in bad or (long_bad and a.startswith(long_bad)):
            return False
        if a.startswith("-") and not a.startswith("--"):
            for c in a[1:]:
                if f"-{c}" in bad:
                    return False
                if c in values:
                    break
    return True


def _reads(bad: tuple[str, ...] = (), max_pos: int | None = None, values: str = ""):
    """A program that prints files: every word that is no option is a file in the repository, the scratchpad or
    the plugin (a pattern resolves there too); an `--opt=FILE` value as well; the working directory too (rg, grep
    -r read it)."""
    def test(args: list[str], ctx: ReadContext) -> bool:
        if not ctx.readable(".") or not _options_ok(args, bad, values):
            return False
        words = [a for a in args if not a.startswith("-") or a == "-"]
        attached = [a.split("=", 1)[1] for a in args if a.startswith("--") and "=" in a]
        if max_pos is not None and len(words) > max_pos:
            return False
        return all(w == "-" or ctx.readable(w) for w in words + [v for v in attached if "/" in v or "~" in v])
    return test


def _anywhere(bad: tuple[str, ...] = (), max_pos: int | None = None, values: str = ""):
    """A program that only shows names or metadata (ls, stat, du): any path."""
    def test(args: list[str], ctx: ReadContext) -> bool:
        words = [a for a in args if not a.startswith("-")]
        return _options_ok(args, bad, values) and (max_pos is None or len(words) <= max_pos)
    return test


def _no_args(args: list[str], ctx: ReadContext) -> bool:
    return not args


def _jq(args: list[str], ctx: ReadContext) -> bool:
    """jq: no `env` / `$ENV` (the environment), files like _reads."""
    return not any(re.search(r"\benv\b|\$ENV|\$__loc__|input_filename", a) for a in args) \
        and _reads()(args, ctx)


def _yq(args: list[str], ctx: ReadContext) -> bool:
    """yq: not in place (-i), no split files, no env()/strenv() (the environment) or load() (another file)."""
    return not any(re.search(r"\b(env|strenv|envsubst|load\w*)\b", a) for a in args) \
        and _reads(("-i", "--inplace", "-s", "--split-exp"), values="opI")(args, ctx)


def _find(args: list[str], ctx: ReadContext) -> bool:
    """find prints names: no actions that run, delete or write (-exec, -ok, -delete, -fprint, -fls)."""
    return not any(a in ("-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls")
                   for a in args)


def _date(args: list[str], ctx: ReadContext) -> bool:
    return all(a.startswith("+") or a in ("-u", "-R", "-I", "--utc", "--iso-8601") for a in args)


GIT_READS = {"status", "log", "diff", "show", "branch", "remote", "rev-parse", "ls-files", "blame", "describe",
             "shortlog"}
GIT_BRANCH_FLAGS = {"-a", "--all", "-r", "--remotes", "-v", "-vv", "--verbose", "-l", "--list", "--show-current",
                    "--no-color", "--no-column", "-i", "--ignore-case", "--no-abbrev"}
GIT_BRANCH_VALUES = {"--merged", "--no-merged", "--contains", "--no-contains", "--points-at"}


def _git(args: list[str], ctx: ReadContext) -> bool:
    """git status|log|diff|show|branch (listing)|remote [-v]|rev-parse|ls-files|blame|describe|shortlog: no
    -c (config that can run programs), no --output, no files outside the repository (--no-index, --contents)."""
    i = 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] == "-C" and i + 1 < len(args):
            i += 2
        elif args[i] in ("--no-pager", "--no-optional-locks"):
            i += 1
        else:
            return False
    if i >= len(args) or args[i] not in GIT_READS:
        return False
    sub, rest = args[i], args[i + 1:]
    if any(a.startswith(("--output", "--ext-diff", "--no-index", "--contents", "--exec", "--upload-pack"))
           for a in rest):
        return False
    if sub == "remote":
        return rest in ([], ["-v"], ["--verbose"])
    if sub == "branch":
        listing, k = "-l" in rest or "--list" in rest, 0
        while k < len(rest):
            a = rest[k]
            if a in GIT_BRANCH_VALUES and k + 1 < len(rest):
                k += 2
                continue
            if not (a in GIT_BRANCH_FLAGS or a.startswith(("--sort=", "--format=", "--color", "--column", "--abbrev=",
                                                             "--merged=", "--contains=")) or (listing and a[:1] != "-")):
                return False
            k += 1
    return True


TOFU_PLAN_FLAGS = {"-input=false", "-no-color", "-detailed-exitcode", "-compact-warnings", "-concise",
                   "-refresh=false", "-refresh=true", "-lock=false", "-lock=true"}
TOFU_PLAN_VALUES = {"-var", "-var-file", "-target", "-exclude", "-out", "-parallelism", "-lock-timeout"}


def _tofu(args: list[str], ctx: ReadContext) -> bool:
    """tofu|terraform plan (-out into the repository or scratchpad), show <plan> (not -json: it has sensitive values
    in clear), output (not -json/-raw), state list, validate, fmt -check, version, providers."""
    i, chdir = 0, "."
    while i < len(args) and args[i].startswith("-chdir="):
        chdir, i = args[i].split("=", 1)[1], i + 1
    if i >= len(args) or not ctx.readable(chdir):
        return False
    sub, rest = args[i], args[i + 1:]
    opts = [a for a in rest if a.startswith("-")]
    pos = [a for a in rest if not a.startswith("-")]
    if sub == "version":
        return set(opts) <= {"-json"} and not pos
    if sub == "providers":
        return not rest
    if sub == "validate":
        return set(opts) <= {"-json", "-no-color"} and not pos
    if sub == "fmt":
        return "-check" in opts and set(opts) <= {"-check", "-diff", "-recursive", "-no-color"}
    if sub == "output":
        return set(opts) <= {"-no-color"} and len(pos) <= 1
    if sub == "show":
        return set(opts) <= {"-no-color"} and len(pos) == 1 and ctx.readable(os.path.join(chdir, pos[0]))
    if sub == "state":
        return pos[:1] == ["list"] and all(o.startswith("-id=") for o in opts)
    if sub != "plan":
        return False
    k = 0
    while k < len(rest):
        a = rest[k]
        name, eq, value = a.partition("=")
        if a in TOFU_PLAN_FLAGS:
            k += 1
            continue
        if name not in TOFU_PLAN_VALUES:
            return False
        if not eq:
            if k + 1 >= len(rest):
                return False
            value, k = rest[k + 1], k + 1
        path = os.path.join(chdir, os.path.expanduser(value))
        if (name == "-out" and not ctx.writable(path)) or (name == "-var-file" and not ctx.readable(path)):
            return False
        k += 1
    return True


def _packer(args: list[str], ctx: ReadContext) -> bool:
    """packer validate|inspect|fmt -check|version."""
    if not args:
        return False
    sub, rest = args[0], args[1:]
    opts = [a for a in rest if a.startswith("-")]
    pos = [a for a in rest if not a.startswith("-")]
    if sub == "version":
        return not rest
    if sub == "fmt":
        return "-check" in opts and set(opts) <= {"-check", "-diff", "-recursive"}
    if sub == "inspect":
        return not opts and len(pos) == 1
    return sub == "validate" and all(o in ("-syntax-only", "-no-warn-undeclared-var")
                                     or o.startswith(("-var=", "-var-file=")) for o in opts) and len(pos) == 1


ANSIBLE_INVENTORY_VALUES = {"-i", "--inventory", "-l", "--limit", "--playbook-dir"}


def _ansible_inventory(args: list[str], ctx: ReadContext) -> bool:
    """ansible-inventory --list|--graph [GROUP] (not --output, which writes a file)."""
    mode, k = None, 0
    while k < len(args):
        a = args[k]
        if a in ANSIBLE_INVENTORY_VALUES and k + 1 < len(args):
            k += 2
            continue
        if a in ("--list", "--graph"):
            mode = mode or a
        elif not (a in ("-y", "--yaml", "--toml", "--vars", "--export") or re.fullmatch(r"-v+", a)
                  or (mode == "--graph" and not a.startswith("-"))):
            return False
        k += 1
    return mode is not None


def _ansible_lint(args: list[str], ctx: ReadContext) -> bool:
    return _options_ok(args, ("--fix", "--write", "--generate-ignore"))


ANSIBLE_PLAYBOOK_VALUES = {"-i", "--inventory", "-l", "--limit", "-t", "--tags", "--skip-tags", "-e", "--extra-vars",
                           "-f", "--forks", "-u", "--user"}


def _ansible_playbook(args: list[str], ctx: ReadContext) -> bool:
    """ansible-playbook --check (or --syntax-check, --list-*) of playbooks in the repository that only read in check
    mode (playbook_check_mode), with extra vars that don't touch check mode or connection variables (extra_vars_ok);
    without --check only routeros-command.yml with read-only routeros_commands. Where check_mode: false tasks run,
    no -v: it prints their raw output."""
    check = listing = verbose = False
    books, extras, k = [], [], 0
    while k < len(args):
        a = args[k]
        name, eq, value = a.partition("=") if a.startswith("--") else (a, "", "")
        if a in ("--check", "-C"):
            check = True
        elif a in ("--syntax-check", "--list-hosts", "--list-tasks", "--list-tags"):
            listing = True
        elif a in ("--diff", "-D", "-b", "--become"):
            pass
        elif re.fullmatch(r"-v+", a) or a == "--verbose":
            verbose = True
        elif name in ANSIBLE_PLAYBOOK_VALUES:
            if not eq:
                if k + 1 >= len(args):
                    return False
                value, k = args[k + 1], k + 1
            if name in ("-e", "--extra-vars"):
                if value.startswith("@") and not ctx.readable(value[1:]):
                    return False
                extras.append(value)
            if name in ("-i", "--inventory") and not ctx.readable(value):
                return False
        elif a.startswith("-"):
            return False
        else:
            books.append(a)
        k += 1
    if not books or not all(ctx.readable(b) and ctx.resolved(b).is_file() for b in books):
        return False
    if listing and not check:
        return extra_vars_ok(extras, "pure", set())
    if not check:   # only routeros-command.yml, with routeros_commands that all read (extra_vars_ok checks them)
        top = REVIEWED_CHECK_MODE_READS.get(hashlib.sha256(ctx.resolved(books[0]).read_bytes()).hexdigest())
        if len(books) != 1 or top != ROUTEROS_COMMAND_PLAYBOOK or not any(v.lstrip().startswith("{") for v in extras):
            return False
    results = [playbook_check_mode(ctx.resolved(b), ctx.repo, ctx) for b in books]
    if any(r is None for r in results):
        return False
    state = "reads" if any(r[0] == "reads" for r in results) else "pure"
    labels = set().union(*(r[1] for r in results))
    return extra_vars_ok(extras, state, labels) and not (verbose and state == "reads")


CHECK_MODE_OFF_RE = re.compile(r"^[\s-]*check_mode\s*:\s*(?!(true|yes|on)\s*(#.*)?$)\S", re.I | re.M)
PIPE_LOOKUP_RE = re.compile(r"""\b(lookup|query|q)\s*\(\s*['"](ansible\.builtin\.)?pipe['"]""")
INCLUDE_RE = re.compile(r"^[\s-]*(?:ansible\.builtin\.)?(import_playbook|include_tasks|import_tasks|include)\s*:"
                        r"[ \t]*(.*)$", re.M)
PLAYBOOK_SCAN_LIMIT = 400   # files; more and the playbook is not judged check-safe

# Template files whose `check_mode: false` tasks were reviewed as reads, by the SHA-256 of the whole file (any edit
# drops it from here and its tasks go through task_reads again): shell scripts too long for the remote-read rules.
# tests/test_guard.py checks that every entry still matches the template; after reviewing a changed file again, put
# its new hash here (the test failure prints it).
REVIEWED_CHECK_MODE_READS: dict[str, str] = {
    "e1ea2e3da70244f72a6bc992c6194af953e27e0fced8886c99b3599bd943b748": "playbooks/check-updates.yml",
    "52da977672b3a7f0e22a1da7c1f3c219c62a51cf6fa5e7ba83673e4827857189": "playbooks/docker-containers.yml",
    "df1650dd2771461318fb6b88d4ee7a68630356c835fc56225ad8e44b4240af1f": "playbooks/patch-proxmox-node.yml",
    "35902880d0b9ea7a431bbd2ac514d2bd618dd40f05ac1fd4f20f33adda6ea554": "playbooks/patch-windows.yml",
    "db35f7149681ce1e16b1a7b42d1ba88cca04f353f15a1a2352d99514a6a8cf27": "playbooks/qnap-containers.yml",
    "0ae69e596455a125597ea8d6818fe6ae4472b2dd64514d2e6631c3aaddf0c4e8": "playbooks/routeros-api-setup.yml",
    "f3e18c8458bdfdefae8b4695c3e6a4074bb347b914a6e19243e9caf5e9c808a4": "playbooks/routeros-command.yml",
    "b085fde8776db5338e37cb4ba17ea3e317d1e11aa99e74709d7ea4caa6f73b76": "playbooks/routeros-disable-services.yml",
    "2d2064c55af8bfd16e621aa0c7cac7c26d655957076e4b6d31f6023d7bdd0bf6": "playbooks/routeros-restrict-management.yml",
    "85c81053bb1347fc7ce1a03bb296be149fdde13651fbc68bdf5795efaa3c0361": "playbooks/routeros-routerboot-upgrade.yml",
    "4ce2f7a231700ee923563f2911408703f937fee7f83e1de86bf38231edb9d9a5": "playbooks/routeros-upgrade.yml",
    "e52b6fc73fd755c3f64274adbbf2b7afbe9978e08f9eec4f591bcad9852970ad": "playbooks/security-audit.yml",
    "647b5de8db6e83985cccaa327224eb1712394bebcbdd90758f25327ae77057f8": "playbooks/ssh-keys-only.yml",
    "f4f96e7efda6b03d5a0ad658d3442a67d88389bbbedd4ba2cdc7d86653ed459d": "playbooks/tasks/dnf-autoremove.yml",
    "d244de8969af71cd4b262ce6258add917d9637773b8fecc380b73bb1e94d1dfe": "playbooks/tasks/python-package.yml",
    "3e38ab7c7a1bacef2f11feed2cd6dfa57a57494997160a49ccc71c2c2fd46fec": "playbooks/tasks/restart-check.yml",
    "334310c759501ab601e083f5ee6fc5a6fc5055d870bf10209e267f8968188a8c": "playbooks/tasks/zabbix.yml",
    # one shell task that reads: `zpool upgrade` (no argument: lists), `zpool get`, `zfs version`, `modinfo -F version`
    "0f3bbe876570cdc055fa40f363cfbe355d7718dad7078345987fbac9ff7c6250": "playbooks/tasks/zfs-upgrade.yml",
    # win_shell reading four registry keys and LastBootUpTime (Get-ItemProperty, Test-Path, Get-CimInstance)
    "d541f63be1c9a47a0ce7080e431be60595a5f0c3644125a0618eeda039543643": "playbooks/tasks/win-reboot-pending.yml",
    # two check_mode: false reads: `ufw status`, and the agent packages with their status and version (dpkg-query/rpm)
    "b31d3806533897888137b4a7f445d698bdfb92b3d50d80e42299d28f0e0fc92d": "roles/zabbix_agent2/tasks/linux.yml",
    # one check_mode: false task, `zabbix_agent2.exe -V` (win_command, changed_when: false): the installed version
    "c17fded9d3c5b58ca01f31bc614da0f226b1844c726146478f35d6dcc36e5ffb": "roles/zabbix_agent2/tasks/windows.yml",
}
# Shell scripts of check_mode: false tasks reviewed as reads, by the SHA-256 of the task's command text exactly as
# written (Jinja included: its variables come from the repository's data, and -e can't set them, extra_vars_ok):
# loops and `$(…)` the remote-read rules don't parse, wherever a role or playbook uses them.
REVIEWED_READ_SCRIPTS: dict[str, str] = {
    "c5c48fb46270fd3e0d04b5835d260723c6275b3e939bf615a46f1071655f6224": "roles/hm_firewall/tasks/main.yml: Firewall services active now",
    "b835008b63308817739d609e36c41ff3c8d9c57e447474d9ac37aee1327a2ecf": "roles/hm_hardening/tasks/ssh.yml: Accounts with a password and a login shell but no SSH key",
    "7c9ed1bb1d977b7b8e8cc5459ced9b00eddc34a3cd1f566607a2ff423588be5a": "roles/hm_storage/tasks/signature.yml: Signatures on {{ hm_storage_dev }}",
    "801a7501f0b5af7e83330de49b76596361aac7a77ae162f901c290fbc02feb68": "roles/hm_packages/tasks/main.yml: Packages that would be removed (Alpine, check mode)",
    "9555bbf879c9a3c600c473f6e4dbd9b5a8bfa11d0328f80d659277e189b44fee": "roles/hm_users/tasks/root-ssh.yml, roles/hm_hardening/tasks/ssh.yml: Does sshd_config include sshd_config.d?",
    "c3cd26ff711cbbf7cf91146b077b4096e40bad3951d43bb1b9c1b19ebb98ac1a": "playbooks/tasks/sshd-dropin.yml: Does sshd_config include sshd_config.d?",
    "e80db1ab43dac63d9859cf289febfa390e53c12ed11cfb04dda45cf6ecd9685e": "roles/hm_storage/tasks/mounts.yml: Mount points in use now (from /proc, as Alpine has no findmnt by default)",
    "9d17d7f596bf50e200989e0e1fa1d3ced8eda14d9b697e9cfe61922b06425501": "roles/hm_hardening/tasks/ssh.yml: OpenSSH version",
}
ROUTEROS_COMMAND_PLAYBOOK = "playbooks/routeros-command.yml"   # its routeros_commands are checked (routeros_play_read)

# task keywords: everything else in a task is its module
TASK_KEYWORDS = {"name", "action", "args", "async", "become", "become_exe", "become_flags", "become_method",
                 "become_user", "changed_when", "check_mode", "collections", "connection", "debugger", "delay",
                 "delegate_facts", "delegate_to", "diff", "environment", "failed_when", "ignore_errors",
                 "ignore_unreachable", "loop", "loop_control", "module_defaults", "no_log", "notify", "poll", "port",
                 "register", "remote_user", "retries", "run_once", "tags", "throttle", "timeout", "until", "vars",
                 "when", "listen"}
# modules that only read the host, or only work on the controller's variables
READ_MODULES = {"stat", "slurp", "find", "package_facts", "service_facts", "setup", "ping", "getent", "uri", "debug",
                "set_fact", "assert", "fail", "group_by", "wait_for_connection"}
COMMAND_ARGS_OK = {"cmd", "argv", "chdir", "creates", "removes", "strip_empty_ends", "warn"}
SHELLS_OK = {"/bin/sh", "/bin/bash", "/usr/bin/bash", "/usr/bin/sh"}
JINJA_EXPR_RE = re.compile(r"\{\{.*?\}\}", re.S)


def _builtin_module(name: str) -> str | None:
    """`command` for command, ansible.builtin.command and ansible.legacy.command; None for another collection's."""
    for prefix in ("ansible.builtin.", "ansible.legacy."):
        if name.startswith(prefix):
            return name[len(prefix):]
    return None if "." in name else name


def _skipped_in_check_mode(when) -> bool:
    items = when if isinstance(when, list) else [when]
    return any(isinstance(w, str) and re.fullmatch(r"\s*not\s+ansible_check_mode\s*", w) for w in items)


def _changed_false(task: dict) -> bool:
    v = task.get("changed_when")
    return v is False or (isinstance(v, str) and v.strip().lower() in ("false", "no"))


def _jinja_words(text: str) -> str | None:
    """The command with each {{ expression }} as one plain word; None with other Jinja ({% … %}, {# … #})."""
    if "{%" in text or "{#" in text:
        return None
    return JINJA_EXPR_RE.sub("HMVAR", text)


def _task_command(name: str, value, task: dict, raw: bool = False) -> str | None:
    """The command line of a command, shell or raw task; None when it can't be read (argv built by Jinja, stdin,
    another shell). raw: as written, Jinja and all."""
    args = dict(task["args"]) if isinstance(task.get("args"), dict) else {}
    if isinstance(value, dict):
        args.update(value)
        value = None
    executable = args.pop("executable", None)
    if executable is not None and (name != "shell" or executable not in SHELLS_OK):
        return None
    if not set(args) <= COMMAND_ARGS_OK or (value is not None and ("cmd" in args or "argv" in args)):
        return None
    if value is None:
        argv = args.get("argv")
        if isinstance(argv, list) and argv and all(isinstance(x, (str, int)) for x in argv):
            value = " ".join(shlex.quote(str(x)) for x in argv)
        else:
            value = args.get("cmd")
    if not isinstance(value, str):
        return None
    return value if raw else _jinja_words(value)


def task_reads(task, ctx: "ReadContext | None") -> bool:
    """A task that runs even in check mode (check_mode: false) only reads: it is skipped in check mode (`when: not
    ansible_check_mode`), a read module (*_info, *_facts, stat, slurp, find, uri GET, …), or command/shell/raw (or
    community.routeros.command) with changed_when: false and a command the remote-read rules accept."""
    if not isinstance(task, dict):
        return False
    if _skipped_in_check_mode(task.get("when")):
        return True
    modules = [k for k in task if k not in TASK_KEYWORDS and not k.startswith("with_")]
    if len(modules) != 1:
        return False
    module, value = modules[0], task[modules[0]]
    if module.split(".")[-1].endswith(("_info", "_facts")):
        return True
    name = _builtin_module(module)
    if name in READ_MODULES:
        if name == "uri":
            v = value if isinstance(value, dict) else {}
            return str(v.get("method", "GET")).upper() == "GET" and not {"dest", "src", "body", "unix_socket"} & set(v)
        if name == "slurp":
            src = value.get("src", value.get("path", "")) if isinstance(value, dict) else ""
            return isinstance(src, str) and not REMOTE_FILES_DENY_RE.search(src)
        return True
    if not _changed_false(task):
        return False
    if name in ("command", "shell", "raw"):
        written = _task_command(name, value, task, raw=True)
        if written is not None and hashlib.sha256(written.encode()).hexdigest() in REVIEWED_READ_SCRIPTS:
            return True
        command = _task_command(name, value, task)
        return command is not None and remote_readonly(command, ctx)
    if module == "community.routeros.command":
        commands = value.get("commands") if isinstance(value, dict) else None
        commands = [commands] if isinstance(commands, str) else commands
        return isinstance(commands, list) and bool(commands) and all(
            isinstance(c, str) and _jinja_words(c) == c and routeros_read(c.split()) for c in commands)
    return False


def _check_mode_off_tasks(node, off: bool, out: list):
    """The tasks of a parsed playbook or task file that run even in check mode (check_mode: false on them, or on
    the play, block or role entry around them)."""
    if isinstance(node, list):
        for x in node:
            _check_mode_off_tasks(x, off, out)
        return
    if not isinstance(node, dict):
        return
    if "check_mode" in node:
        v = node["check_mode"]
        off = not (v is True or (isinstance(v, str) and v.strip().lower() in ("true", "yes", "on")))
    children = [k for k in ("tasks", "pre_tasks", "post_tasks", "handlers", "roles", "block", "rescue", "always")
                if k in node]
    if children and not _skipped_in_check_mode(node.get("when")):
        for k in children:
            _check_mode_off_tasks(node[k], off, out)
    elif off and not children:
        out.append(node)   # a role entry (`- role: x`) with check_mode: false has no module: never a read


def yaml_data(path: Path):
    """A YAML file as data (yq), within the hook's time budget."""
    res = subprocess.run([hmlib.yq_bin(), "-o=json", ".", str(path)], capture_output=True, text=True,
                         timeout=time_left(10))
    if res.returncode != 0:
        raise ValueError(res.stderr.strip())
    return json.loads(res.stdout or "null")


def playbook_check_mode(playbook: Path, repo: Path, ctx: "ReadContext | None" = None) -> tuple[str, set] | None:
    """Whether `ansible-playbook --check` of this playbook only reads, judged from the playbook, the files it imports
    or includes, and every local role whose name it (or a scanned file) mentions. None: something may change (a
    check_mode: false task that isn't a read, a pipe lookup, an include that is templated or can't be found).
    Otherwise ("pure" — nothing runs outside check mode — or "reads" — check_mode: false tasks that only read, so
    extra vars are limited; the labels of the REVIEWED_CHECK_MODE_READS files used)."""
    roots = [d / "roles" for d in [playbook.parent, *playbook.parents] if d.is_relative_to(repo)]
    roles = {r.name: r for d in roots if d.is_dir() for r in d.iterdir() if r.is_dir()}
    todo, seen, scanned_roles = [playbook], set(), set()
    state, labels = "pure", set()
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        if len(seen) > PLAYBOOK_SCAN_LIMIT:
            return None
        try:
            text = read_regular(f, 2_000_000)
        except OSError:
            return None
        if PIPE_LOOKUP_RE.search(text):
            return None
        if CHECK_MODE_OFF_RE.search(text):
            if f.suffix not in (".yml", ".yaml"):
                return None
            label = REVIEWED_CHECK_MODE_READS.get(hashlib.sha256(text.encode()).hexdigest())
            if label:
                labels.add(label)
            else:
                try:
                    data = yaml_data(f)
                except (OSError, ValueError, subprocess.SubprocessError, hmlib.ConfigError):
                    return None
                off: list = []
                _check_mode_off_tasks(data, False, off)
                if not all(task_reads(t, ctx) for t in off):
                    return None
            state = "reads"
        if f.suffix not in (".yml", ".yaml"):
            continue
        for m in INCLUDE_RE.finditer(text):
            target = m.group(2).strip().strip("'\"")
            if not target:   # the dict form: `include_tasks:` then `file: x.yml` on a following line
                nxt = re.match(r"(?:[ \t]*\n)*[ \t]*file[ \t]*:[ \t]*(.+)", text[m.end():])
                target = nxt.group(1).strip().strip("'\"") if nxt else ""
            if "{{" in target:   # in a role, whose files are all scanned: fine when it names one of them
                role_dir = next((roles[n] for n in scanned_roles if f.is_relative_to(roles[n])), None)
                pattern = JINJA_EXPR_RE.sub("*", target)
                if role_dir is None or ".." in pattern or pattern.startswith("/") or "{%" in pattern \
                        or not glob.glob(os.path.join(glob.escape(str(f.parent)), pattern)):
                    return None
                continue
            if not target:
                return None
            found = next((c for c in (f.parent / target, playbook.parent / target, f.parent.parent / "tasks" / target)
                          if c.is_file()), None)
            if found is None:
                return None
            todo.append(found)
        for name, d in roles.items():
            if name not in scanned_roles and re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w.-])", text):
                scanned_roles.add(name)
                todo += [p for p in d.rglob("*") if p.is_file() and p.suffix in (".yml", ".yaml", ".j2", ".json")
                         and "molecule" not in p.relative_to(d).parts]   # role tests: no part of a run
    return state, labels


def check_safe_playbook(playbook: Path, repo: Path, ctx: "ReadContext | None" = None) -> bool:
    return playbook_check_mode(playbook, repo, ctx) is not None


# extra vars a playbook whose check_mode: false tasks only read may take: they select hosts or switch a read on, never
# a command (those vars are the playbook's own); values without spaces or shell characters
CHECK_MODE_EXTRA_VARS = {"target": r"[\w.,:!&*@-]+", "proxmox_node": r"[\w.-]+", "proxmox_patch_node": r"[\w.-]+",
                         "vmid": r"\d+", "security_only": r"\w+", "hm_collect_state": r"\w+",
                         "hm_parity_check": r"\w+", "config_serial": r"[\w%]+"}

# routeros-command.yml: the read-only commands its header lists, and nothing that prints a secret
_ROS_SAFE = r"[^;{}\[\]$]*"
ROUTEROS_PLAY_READ_RE = re.compile(
    rf"(/[a-z0-9 /-]+[ /]print(?!.*\b(file=|follow|interval=)){_ROS_SAFE}"
    rf"|/export( (terse|compact|verbose|hide-sensitive))*"
    rf"|/ping {_ROS_SAFE}\bcount=\d+{_ROS_SAFE}|/tool traceroute {_ROS_SAFE}\bcount=\d+{_ROS_SAFE}"
    rf"|/tool torch {_ROS_SAFE}\bduration=\d+[smh]?{_ROS_SAFE}"
    rf"|/interface (ethernet )?monitor(-traffic)? {_ROS_SAFE}\bonce\b{_ROS_SAFE})")


def routeros_play_read(commands) -> bool:
    return isinstance(commands, list) and bool(commands) and all(
        isinstance(c, str) and ROUTEROS_PLAY_READ_RE.fullmatch(c) and not ROUTEROS_DENY_RE.search(c)
        and "show-sensitive" not in c for c in commands)


def extra_vars_ok(values: list[str], state: str, labels: set) -> bool:
    """The -e values of an ansible-playbook run judged read-only: none touches check mode or connection variables;
    when check_mode: false tasks run, only CHECK_MODE_EXTRA_VARS (and routeros-command.yml's routeros_commands,
    every one a read)."""
    for value in values:
        if re.search(r"check_mode|ansible_", value):
            return False
        if state == "pure":
            continue
        if value.lstrip().startswith("{"):
            try:
                data = json.loads(value)
            except ValueError:
                return False
            if not (isinstance(data, dict) and set(data) == {"routeros_commands"}
                    and ROUTEROS_COMMAND_PLAYBOOK in labels and routeros_play_read(data["routeros_commands"])):
                return False
            continue
        for pair in value.split():
            key, eq, val = pair.partition("=")
            if not eq or key not in CHECK_MODE_EXTRA_VARS or not re.fullmatch(CHECK_MODE_EXTRA_VARS[key], val):
                return False
    return True


# --- remote reads (phase 4): ssh <inventory host> CMD, ansible -m command|shell|ping|setup, kubectl ----------------
SSH_FLAG_LETTERS = set("qTn46xCv")
SSH_VALUE_FLAGS = {"-p", "-l", "-i", "-o"}
SSH_OPTIONS_OK = {"batchmode", "connecttimeout", "stricthostkeychecking", "loglevel", "serveraliveinterval",
                  "serveralivecountmax", "connectionattempts", "identitiesonly", "identityfile", "port", "user"}


def _ssh_option(value: str) -> bool:
    """`-o Key=value` that only tunes the connection (no ProxyCommand, LocalCommand, forwarding)."""
    key = re.split(r"[=\s]", value.strip(), maxsplit=1)[0].lower()
    return key in SSH_OPTIONS_OK


def _ssh(args: list[str], ctx: ReadContext) -> bool:
    """ssh [connection options] <managed-inventory host> <command>, where the command only reads (remote_readonly)."""
    k = 0
    while k < len(args) and args[k].startswith("-"):
        a = args[k]
        if a in SSH_VALUE_FLAGS:
            if k + 1 >= len(args) or (a == "-o" and not _ssh_option(args[k + 1])):
                return False
            k += 2
            continue
        if a.startswith("-o") and len(a) > 2:
            if not _ssh_option(a[2:]):
                return False
        elif len(a) < 2 or not set(a[1:]) <= SSH_FLAG_LETTERS:
            return False
        k += 1
    if k + 1 >= len(args) or not ctx.inventory_host(args[k].rsplit("@", 1)[-1]):
        return False
    return remote_readonly(" ".join(args[k + 1:]), ctx)


ANSIBLE_VALUES = {"-m", "--module-name", "-a", "--args", "-i", "--inventory", "-l", "--limit", "-f", "--forks",
                  "-u", "--user", "-T", "--timeout"}


def _ansible(args: list[str], ctx: ReadContext) -> bool:
    """ansible <pattern> -m ping, -m setup [-a filter=…], or -m command|shell (the default: command) -a <command that
    only reads>."""
    module, margs, pattern, k = "command", None, None, 0
    while k < len(args):
        a = args[k]
        name, eq, value = a.partition("=") if a.startswith("--") else (a, "", "")
        if name in ANSIBLE_VALUES:
            if not eq:
                if k + 1 >= len(args):
                    return False
                value, k = args[k + 1], k + 1
            if name in ("-m", "--module-name"):
                module = value
            elif name in ("-a", "--args"):
                margs = value
            elif name in ("-i", "--inventory") and not ctx.readable(value):
                return False
        elif a in ("-b", "--become", "-o", "--one-line") or re.fullmatch(r"-v+", a):
            pass
        elif a.startswith("-") or pattern is not None:
            return False
        else:
            pattern = a
        k += 1
    module = module.removeprefix("ansible.builtin.")
    if pattern is None:
        return False
    if module == "ping":
        return margs is None
    if module == "setup":   # filters only: fact_path runs the programs in that directory
        return margs is None or re.fullmatch(r"((filter|gather_subset|gather_timeout)=[\w.*,!-]+\s*)+", margs) is not None
    return module in ("command", "shell") and bool(margs) and remote_readonly(margs, ctx)


KUBECTL_READS = {"get", "describe", "logs", "top", "version", "api-resources", "api-versions"}
KUBECTL_GLOBAL_VALUES = {"-n", "--namespace", "--context", "--kubeconfig", "--cluster", "--user", "-s", "--server",
                         "--request-timeout"}


def _kubectl(args: list[str], ctx: ReadContext) -> bool:
    """kubectl get|describe|logs|top|version|api-resources: never secrets, no --raw API path, no credentials on the
    command line."""
    if any(re.search(r"(?i)secret", a) for a in args) or not _options_ok(
            args, ("--raw", "--token", "--password", "--username", "--as", "--client-key", "--output-directory")):
        return False
    k = 0
    while k < len(args) and args[k].startswith("-"):
        k += 2 if args[k] in KUBECTL_GLOBAL_VALUES else 1
    return k < len(args) and args[k] in KUBECTL_READS


# files a remote read may print: logs, kernel state and a few system files; never keys, passwords or the environment
REMOTE_FILES_OK = ("/var/log/", "/proc/", "/sys/", "/etc/pve/", "/etc/apt/sources.list", "/etc/os-release",
                   "/etc/ssh/sshd_config", "/etc/sudoers",
                   "/etc/hostname", "/etc/hosts", "/etc/resolv.conf", "/etc/fstab", "/etc/network/interfaces",
                   "/etc/debian_version", "/etc/redhat-release", "/etc/timezone")
REMOTE_FILES_DENY_RE = re.compile(r"(?i)priv|secret|passw|token|credential|key|\.pem|\.psk|shadow|environ|auth|"
                                  r"/proc/(kcore|kmem|mem)\b|\.ssh")


def remote_file_ok(path: str, glob_: bool) -> bool:
    p = posixpath.normpath(path)
    return path.startswith("/") and p.startswith(REMOTE_FILES_OK) and not REMOTE_FILES_DENY_RE.search(p) \
        and (not glob_ or p.startswith("/var/log/"))


REMOTE_READ_VALUE_OPTS = {"-n", "-c", "-A", "-B", "-C", "-m", "--max-count", "-e", "--regexp", "--lines", "--bytes"}


def _remote_reads(pattern_first: bool):
    """cat/head/tail/grep on a remote system: only the files REMOTE_FILES_OK allows (grep's pattern excepted)."""
    def test(words: list[str], globs: list[bool]) -> bool:
        if not _options_ok(words, ("-f", "--file", "-r", "-R", "--recursive", "--include", "--exclude-from")):
            return False
        files, k, need_pattern = [], 0, pattern_first
        while k < len(words):
            a = words[k]
            if a in REMOTE_READ_VALUE_OPTS:
                need_pattern = need_pattern and a not in ("-e", "--regexp")
                k += 2
                continue
            if not a.startswith("-"):
                if need_pattern:
                    need_pattern = False
                else:
                    files.append((a, globs[k]))
            k += 1
        return all(remote_file_ok(f, g) for f, g in files)
    return test


def _verbs(*allowed: str, first: int = 0):
    """A program whose word after `first` options/words is one of these read verbs (`qm list`, `zpool status`)."""
    def test(words: list[str], globs: list[bool]) -> bool:
        pos = [w for w in words if not w.startswith("-")]
        return len(pos) > first and pos[first] in allowed
    return test


def _zpool(words: list[str], globs: list[bool]) -> bool:
    """zpool status|list|iostat|get, or `zpool upgrade [-v]` with nothing else: it lists (GitHub issue #368)."""
    return words in (["upgrade"], ["upgrade", "-v"]) or _verbs("status", "list", "iostat", "get")(words, globs)


def _ip(words: list[str], globs: list[bool]) -> bool:
    """ip [options] address|route|link|neigh|rule [show|list|get …]: nothing that adds, deletes or flushes."""
    pos = [w for w in words if not w.startswith("-")]
    objects = {"a", "addr", "address", "r", "ro", "route", "l", "link", "n", "neigh", "neighbor", "rule", "ru"}
    changes = {"add", "del", "delete", "change", "replace", "set", "flush", "append", "prepend", "save", "restore",
               "exec", "netns"}
    return bool(pos) and pos[0] in objects and not set(pos) & changes


def _sh_c(words: list[str], globs: list[bool]) -> bool:
    """sh -c '<a command that only reads>' (no arguments after it)."""
    return len(words) == 2 and words[0] == "-c" and remote_readonly(words[1], None)


def _pct(words: list[str], globs: list[bool]) -> bool:
    """pct list|config|status|…, or pct exec <id> -- <a command that only reads> (inside the container)."""
    if words[:1] == ["exec"] and len(words) > 3 and words[2] == "--":
        check = REMOTE_READS.get(Path(words[3]).name)
        return check is not None and check(words[4:], globs[4:])
    return _verbs("list", "config", "status", "pending", "listsnapshot", "df")(words, globs)


def _systemctl(words: list[str], globs: list[bool]) -> bool:
    """Status and lists; `show` only with -p/--property (all properties include Environment=)."""
    if words[:1] == ["show"]:
        props = [w.partition("=")[2] or None for w in words if w.startswith("--property")] + \
            [words[i + 1] for i, w in enumerate(words[:-1]) if w == "-p"]
        rest = [w for i, w in enumerate(words[1:], 1) if w.startswith("-") and w != "-p" and not w.startswith(
            "--property") and w != "--value" and words[i - 1] != "-p"]
        return bool(props) and all(p and not re.search(r"(?i)environment|exec", p) for p in props) and not rest
    return _verbs("status", "is-active", "is-enabled", "is-failed", "list-units", "list-timers", "list-unit-files",
                  "list-sockets", "list-dependencies")(words, globs)


def _journalctl(words: list[str], globs: list[bool]) -> bool:
    return _options_ok(words, ("--vacuum-size", "--vacuum-time", "--vacuum-files", "--rotate", "--flush", "--sync",
                               "--relinquish-var", "--smart-relinquish-var", "--setup-keys", "--update-catalog"))


def _pvesh(words: list[str], globs: list[bool]) -> bool:
    """pvesh get <api-path> [--output-format F] [--noborder] [--noheader] [--human-readable] [--KEY VALUE]: the
    parameters of a GET only filter it."""
    if len(words) < 2 or words[0] != "get" or not _pve_api_path(words[1:2]):
        return False
    rest = words[2:]
    k = 0
    while k < len(rest):
        if rest[k] in ("--noborder", "--noheader", "--human-readable"):
            k += 1
        elif re.fullmatch(r"--[a-z][a-z0-9-]*", rest[k]) and k + 1 < len(rest) and not rest[k + 1].startswith("-"):
            k += 2
        else:
            return False
    return True


def _smartctl(words: list[str], globs: list[bool]) -> bool:
    return all(not w.startswith("-") or w in ("-a", "-H", "-i", "-A", "-x", "--all", "--health", "--info", "--json",
                                               "-j", "--scan") for w in words)


def _ps(words: list[str], globs: list[bool]) -> bool:
    """ps, not BSD-style `e` (it adds each process's environment)."""
    return not any(not a.startswith("-") and "e" in a for a in words)


def _remote_any(words: list[str], globs: list[bool]) -> bool:
    return True


def _remote_none(words: list[str], globs: list[bool]) -> bool:
    return not words


def _local(check):
    """A local read rule that looks only at options (find, sort, date, …) applied remotely."""
    return lambda words, globs: check(words, None)


# also menus whose print shows a secret to a user with the sensitive policy (hotspot and User Manager users,
# WireGuard keys, IPsec identities, SNMP communities)
ROUTEROS_DENY_RE = re.compile(r"(?i)file|show-sensitive|secret|passw|key|security|interval|follow|hotspot|"
                              r"user-manager|wireguard|ipsec|community")


def routeros_read(words: list[str]) -> bool:
    """A RouterOS console command that only reads: `/ip address print …`, `/ip/route/print detail`, `/export terse`:
    a menu path of plain names, then print or export; no file=, show-sensitive, secrets or a repeating print
    (interval=, follow)."""
    text = " ".join(words)
    if not words[0].startswith("/") or ROUTEROS_DENY_RE.search(text) or any(c in text for c in "[]$;{}"):
        return False
    head = []
    for w in words:
        if "=" in w:
            break
        head += [p for p in w.split("/") if p]
    verb = next((i for i, h in enumerate(head) if h in ("print", "export")), None)
    return verb is not None and all(re.fullmatch(r"[a-z0-9-]+", h) for h in head[:verb])


REMOTE_READS = {
    "cat": _remote_reads(False), "head": _remote_reads(False), "tail": _remote_reads(False),
    "zcat": _remote_reads(False), "grep": _remote_reads(True), "egrep": _remote_reads(True),
    "zgrep": _remote_reads(True),
    "ls": _remote_any, "stat": _remote_any, "df": _remote_any, "du": _remote_any, "find": _local(_find),
    "wc": _remote_any, "sort": _local(_anywhere(("-o", "--output", "--compress-program"), values="ktST")),
    "uniq": _local(_anywhere(max_pos=1)), "cut": _remote_any, "tr": _remote_any, "column": _remote_any,
    "echo": _remote_any, "true": _remote_none, "pwd": _remote_none, "uname": _remote_any, "hostname": _remote_none,
    "whoami": _remote_none, "id": _remote_any, "uptime": _remote_any, "date": _local(_date), "free": _remote_any,
    "lsblk": _remote_any, "lscpu": _remote_any, "lspci": _remote_any, "lsusb": _remote_any, "nproc": _remote_any,
    "ps": _ps, "w": _remote_any, "who": _remote_any, "last": _remote_any, "ss": _remote_any,
    "netstat": _remote_any, "ip": _ip, "systemctl": _systemctl, "journalctl": _journalctl,
    "qm": _verbs("list", "config", "status", "pending", "listsnapshot"), "pct": _pct,
    "pvesh": _pvesh, "pvecm": _verbs("status", "nodes"), "pveversion": _remote_any,
    "pvesm": _verbs("status", "list"), "ha-manager": _verbs("status", "config"),
    "zpool": _zpool, "zfs": _verbs("list", "get"),
    "docker": _verbs("ps", "images", "version"),
    "dpkg": lambda w, g: bool(w) and w[0] in ("-l", "--list", "-s", "-L", "--audit", "-C"),
    "apt": _verbs("list", "policy"), "apt-cache": _verbs("policy", "show", "search"),
    "apt-mark": _verbs("showhold", "showauto", "showmanual"), "ufw": lambda w, g: w[:1] == ["status"],
    "sshd": lambda w, g: w in (["-T"], ["-t"]), "lvs": _remote_any, "vgs": _remote_any, "pvs": _remote_any,
    "needs-restarting": lambda w, g: w in ([], ["-r"], ["-s"]), "test": _remote_any,
    "sh": _sh_c, "bash": _sh_c, "command": lambda w, g: bool(w) and w[0] in ("-v", "-V"),
    "firewall-cmd": lambda w, g: bool(w) and all(re.fullmatch(r"--(state|list-[\w-]+|get-[\w-]+|query-[\w-]+(=\S+)?|"
                                                              r"zone=[\w-]+|permanent)", a) for a in w),
    "printenv": lambda w, g: bool(w) and all(re.fullmatch(r"SSH_(CLIENT|CONNECTION|TTY)", a) for a in w),
    "nft": lambda w, g: _options_ok(w, ("-f", "--file", "-i", "--interactive"))
    and [a for a in w if not a.startswith("-")][:1] == ["list"],
    "aa-status": _remote_any, "getenforce": _remote_none, "sestatus": _remote_any, "findmnt": _remote_any,
    "blkid": _remote_any, "pacman": lambda w, g: bool(w) and re.fullmatch(r"-Q\w*", w[0]) is not None,
    "zypper": lambda w, g: [a for a in w if not a.startswith("-")][:1] in (
        ["locks"], ["ll"], ["search"], ["se"], ["info"], ["if"], ["list-updates"], ["lu"], ["repos"], ["lr"]),
    "swapon": lambda w, g: any(a.startswith("--show") or a == "-s" for a in w),
    "readlink": _remote_any, "getent": lambda w, g: bool(w) and w[0] in ("passwd", "group", "hosts"),
    "rpm": lambda w, g: bool(w) and re.fullmatch(r"-q\w*", w[0]) is not None,
    "smartctl": _smartctl, "sensors": _remote_none, "timedatectl": _verbs("status", "show"),
    "hostnamectl": lambda w, g: not w or w == ["status"], "kubectl": lambda w, g: _kubectl(w, None),
}


def remote_readonly(command: str, ctx: ReadContext) -> bool:
    """A command run on a managed host (ssh, ansible -m command/shell) only reads: every simple command is a remote
    read verb (REMOTE_READS) or a RouterOS print/export; redirection only to /dev/null or between streams."""
    line = CommandLine(command)
    if not line.ok or not line.cmds:
        return False
    for c in line.cmds:
        if any(op != ">&" and target != "/dev/null" for _, op, target in c.redirs) or not c.words:
            return False
        if any(g and w[:1] in "-*?[" for w, g in zip(c.words, c.globs)):
            return False
        name = c.words[0]
        if name.startswith("/") and Path(name).parent.as_posix() not in ("/bin", "/sbin", "/usr/bin", "/usr/sbin"):
            if routeros_read(c.words):
                continue
            return False
        check = REMOTE_READS.get(Path(name).name)
        if check is None or not check(c.words[1:], c.globs[1:]):
            return False
    return True


LOCAL_READS = {
    "cat": _reads(), "head": _reads(), "tail": _reads(), "grep": _reads(), "egrep": _reads(), "fgrep": _reads(),
    "rg": _reads(("--pre",)), "jq": _jq, "yq": _yq, "diff": _reads(), "nl": _reads(),
    "sort": _reads(("-o", "--output", "--compress-program"), values="ktST"), "uniq": _reads(max_pos=1), "cut": _reads(),
    "tr": _anywhere(), "column": _reads(), "wc": _anywhere(),
    "ls": _anywhere(), "stat": _anywhere(), "file": _anywhere(("-C",), values="mfFeP"), "du": _anywhere(), "df": _anywhere(),
    "find": _find, "pwd": _anywhere(), "basename": _anywhere(), "dirname": _anywhere(), "realpath": _anywhere(),
    "which": _anywhere(), "echo": _anywhere(), "printf": _anywhere(), "true": _anywhere(), "date": _date,
    "uname": _anywhere(), "whoami": _no_args, "id": _anywhere(), "hostname": _no_args, "uptime": _no_args,
    "sw_vers": _anywhere(),
    "git": _git, "tofu": _tofu, "terraform": _tofu, "packer": _packer,
    "ansible-inventory": _ansible_inventory, "ansible-lint": _ansible_lint, "ansible-playbook": _ansible_playbook,
    "ssh": _ssh, "ansible": _ansible, "kubectl": _kubectl,
}


AUTO_ALLOW_REASON = ("homelab-manager guard: a read-only command (permissions.auto_allow_readonly in homelab.yaml)")


def is_readonly(command: str, cwd: str) -> bool:
    """readonly_command, where an error means no (normal permission handling), not the guard's fail-closed ask."""
    try:
        return readonly_command(command, cwd)
    except OutOfTime:
        return False
    except Exception:   # noqa: BLE001 — a bug in the auto-allow must never allow
        return False


def auto_allow_readonly(cwd: str) -> bool:
    """permissions.auto_allow_readonly: true in the repository's homelab.yaml: only the user sets it."""
    try:
        root = hmlib.find_repo_root(cwd)
        return bool(root) and hmlib.get(load_config(root), "permissions.auto_allow_readonly") is True
    except Exception:   # noqa: BLE001 — unreadable config: normal permission handling
        return False


def decide(findings: list[tuple[str, str]]) -> dict | None:
    if not findings:
        return None
    decision = DENY if any(d == DENY for d, _ in findings) else ASK
    reasons = list(dict.fromkeys(r for d, r in findings if d == decision))
    if decision == DENY:
        reasons.append("If the user confirms this command is legitimate and the guard is wrong, note it as a skill "
                       "issue (issues.py add --kind guard) in this turn; never work around the guard.")
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": decision,
                                   "permissionDecisionReason": "homelab-manager guard: " + " | ".join(reasons)}}


def check_payload(payload) -> dict | None:
    if not isinstance(payload, dict):
        raise ValueError("hook input is not a JSON object")
    if payload.get("tool_name") != "Bash":
        return None
    if HMLIB_ERROR is not None:
        raise HMLIB_ERROR
    command = (payload.get("tool_input") or {}).get("command", "")
    if not isinstance(command, str):
        raise ValueError("command is not a string")
    cwd = payload.get("cwd") or os.getcwd()
    out = decide(opted_in(evaluate(command, cwd), cwd))
    notes = list(dict.fromkeys(_notes))
    if out is None and auto_allow_readonly(cwd) and is_readonly(command, cwd):   # a finding always wins
        out = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow",
                                      "permissionDecisionReason": AUTO_ALLOW_REASON}}
    if notes:   # context for Claude; the decision (or normal permission handling) stays as it is
        out = out or {"hookSpecificOutput": {"hookEventName": "PreToolUse"}}
        out["hookSpecificOutput"]["additionalContext"] = " | ".join(notes)
    return out


def main() -> int:
    """Fails closed: any error, including a plugin install that cannot import hmlib, unreadable input or a used-up
    time budget, asks the user instead of letting the command run unchecked."""
    global _deadline
    _deadline = time.monotonic() + BUDGET_S
    try:
        out = check_payload(json.load(sys.stdin))
    except OutOfTime:
        out = decide([(ASK, "the guard ran out of time checking this command; review it manually.")])
    except Exception as e:  # noqa: BLE001
        out = decide([(ASK, f"guard error ({type(e).__name__}: {str(e)[:120]}); review this command manually.")])
    if out:
        print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
