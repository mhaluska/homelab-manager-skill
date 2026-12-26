<div align="center">

# homelab-manager

**Run your homelab by talking to Claude.**

A Claude Code plugin that turns Claude into the operator of your homelab: Proxmox VE, VM templates, OpenTofu,
Ansible, patching, network discovery and Zabbix monitoring, all kept as code in one Git repository and guarded
by safety rules Claude can't talk its way around.

[![Release](https://img.shields.io/github/v/release/mhaluska/homelab-manager-skill?sort=semver)](https://github.com/mhaluska/homelab-manager-skill/releases)
[![Tests](https://github.com/mhaluska/homelab-manager-skill/actions/workflows/tests.yml/badge.svg)](https://github.com/mhaluska/homelab-manager-skill/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Control machine: macOS](https://img.shields.io/badge/control%20machine-macOS-lightgrey)

[Quick start](#quick-start) · [What it can do](#what-it-can-do) · [Updating](#updating) ·
[Safety](#safety) · [Changelog](CHANGELOG.md) · [Report a problem](https://github.com/mhaluska/homelab-manager-skill/issues/new/choose)

</div>

---

## Why

A homelab grows one manual change at a time until nobody remembers how it was built. homelab-manager keeps it as
code from day one, without you having to write that code:

- **You say what you want**, in any language, from the Claude desktop or mobile app: *"create a Rocky VM with
  4 CPUs"*, *"patch all Linux servers"*, *"what changed since last week?"*.
- **Claude does the work the careful way**: it looks first, writes the OpenTofu, Packer or Ansible code, shows
  you the plan, waits for your yes, runs it, checks the result and commits it.
- **Everything lands in your own Git repository** (`homelab-infrastructure`), so your homelab is documented,
  reviewable and rebuildable.
- **A safety hook enforces the hard rules**: no scans outside your networks, no `-auto-approve`, no secrets in
  the chat, and a prompt before anything destructive.

It is built for a headless Mac (for example a Mac mini) that you reach from your phone, but it works just as
well at your desk.

```mermaid
flowchart LR
    you["You<br/>phone or desktop"] -->|chat| claude["Claude Code<br/>+ homelab-manager<br/>on your Mac"]
    claude <-->|code, plans, reports| repo[("homelab-infrastructure<br/>Git repository")]
    claude -->|OpenTofu · Packer · API| pve["Proxmox VE"]
    claude -->|Ansible over SSH| hosts["Linux · Windows<br/>appliances"]
    claude -->|JSON-RPC API| zbx["Zabbix"]
    claude -->|nmap| net["Your networks"]
```

## What it can do

Setup asks which parts you use and scaffolds only those; you can add the others later. Adding one brings in only
its files and its `homelab.yaml` section, with the template's comments.

| Area | What you get | Try saying |
|---|---|---|
| **Discovery & overview** | nmap scans limited to your own ranges, Proxmox inventory, Docker and NAS containers, a drift report (Proxmox ↔ OpenTofu ↔ Ansible ↔ network), a per-NIC guest map, a clean-up that forgets destroyed guests (`forget_host.py`), and `OVERVIEW.md`, one readable page about your whole homelab with Mermaid maps | *"discover devices in my management subnet"*, *"compare my Proxmox against Git"*, *"describe my homelab"* |
| **Proxmox & OpenTofu** | VMs and LXC containers as code (bpg/proxmox provider), cloud-init, a baseline for new LXC containers (admin user, keys, sshd, updates, and units that always fail in a container, such as kernel mounts or `auth-rpcgss-module`, masked), a guided move from privileged to unprivileged containers, resizing (disks grow online, OpenTofu never stops a running VM by itself; pending changes are listed and applied with a Proxmox-side reboot, one guest at a time), migration, PCI passthrough (with the exact commands to move an existing VM from a raw PCI ID to a resource mapping), container devices such as a GPU for transcoding, backup jobs, importing what you already have (Windows guests kept out of Linux runs, the addresses your Ansible inventory uses kept, tags suggested from discovery), several sites; state on the Mac, in an S3-compatible bucket or managed by your GitLab (never in Git), with a local copy of a remote state after every change so a GitLab or bucket outage never strands you | *"create a Debian VM with 8 GB RAM"*, *"add three Kubernetes workers"*, *"import my existing VMs"* |
| **VM templates** | Packer templates from the official Rocky Linux, Debian and Ubuntu cloud images, or straight from the Debian and Rocky installer ISO onto LVM; checksums checked at build time, build settings (network and VLAN, root SSH keys, disk layout and cache) kept in `homelab.yaml`, and a folder for your own build steps | *"update the Rocky Linux template"*, *"build a Debian template on LVM"* |
| **Linux configuration** | Desired state as data instead of a separate config-management server: users, sudo and SSH keys, packages and repositories (with package-manager settings such as dnf's `fastestmirror`, and bootstrap packages such as `epel-release` installed first), services and timers, time (NTP, time zone, and on request a hardware clock read as UTC), DNS, kernel settings, logging, automatic updates, managed files, host firewall, fail2ban, hardening that fixes the audit's findings (also where a replaced `sshd_config` no longer reads drop-ins, and the plan shows exactly where the lines go), certificates, SELinux/AppArmor, mounts and LVM that never destroy data, and backups (restic, borg, PBS client). `ansible/ownership.yml` says which settings the skill owns per host, so it never fights Rudder or Puppet while you move over; a check-mode plan and a compliance report show what drifted; `cm_migrate.py` turns Rudder directives into data, shared defaults go once into the matching inventory group, and files Rudder replaced whole (an old `vimrc`) become a small override next to the distribution's own file; the move runs to the end: a parity check per class, then the hosts are taken out of Rudder's rules and finally the agent is removed and the node deleted, each a dry run first and only with your yes; the roles are tested on Debian, Ubuntu, Rocky Linux, Alpine, openSUSE Leap and Arch Linux | *"keep sudo rules the same on all servers"*, *"which hosts drifted from their config?"*, *"move these hosts off Rudder"* |
| **Ansible & patching** | Inventory, onboarding existing hosts, roles, missing-update checks, rolling patching with snapshots (batches grouped by OS family, a per-host timing summary that shows which host or step slowed the run, and after a failed run the hosts it never reached, ready to rerun with `--limit`; Docker Compose containers that didn't come back after the reboot are named with the command that starts them, or started again when you opt in), Debian and Ubuntu release upgrades (third-party repositories such as Docker or Raspberry Pi OS move along when they have the new release, and each release's known pitfalls are checked first), Rocky Linux and AlmaLinux 8 → 9 upgrades (containers with `dnf distro-sync`, VMs with leapp/ELevate, a dry run first that stops on leapp's errors and on packages their repository's key doesn't verify, and a run that stopped halfway picks up where it left off; what the upgrade leaves behind, such as SELinux left permissive, SSH settings a drop-in now overrides, `.rpmnew` files (compared with passwords and keys hidden), tools autoremove would take, release packages of third-party repositories, or the old Python for Ansible, is reported and put right on request; a retired stream lists every supported one with its end of support; every release upgrade compares the systemd units with before and can start again the ones it left disabled; EPEL and RPM Fusion move to their EL9 builds, and module streams such as `postgresql:16` keep their version instead of falling back to EL9's default; a retired one such as `nodejs:20` asks you to pick a newer one or EL9's plain package when that is supported longer; MariaDB data is upgraded with the server, and PostgreSQL databases whose collation changed with glibc are listed, with an opt-in reindex), autoremove that keeps `-devel` and other packages you name, known container failures reported after patching and masked on request, Proxmox node patching (guests migrated or stopped first, never the one your SSH runs through; ZFS pools with features left to enable are named as optional, with what speaks against it, and never upgraded without your yes), updates and reboots that wait for running CI jobs (GitLab, GitHub Actions, Forgejo, Gitea) instead of killing them, a clear reason for every reboot, Kubernetes drain and uncordon one node at a time | *"which hosts miss security updates?"*, *"patch all Linux servers"*, *"upgrade this Debian 12 host to 13"* |
| **Windows & appliances** | Windows over OpenSSH (update checks that list each pending update with its KB, the edition, build and last boot; patching one host at a time that names what it installed, what failed and what was installed elsewhere), read-only checks for NAS (QNAP containers and updates; Synology DSM over its Web API: model, DSM update, pools and disks, Container Manager, Hyper Backup and Active Backup, and a security audit with a dedicated admin account, since DSM has no read-only admin role, its own certificate pinned by fingerprint; TrueNAS 25.04 and 25.10 over its JSON-RPC API with a read-only administrator key: pools, disks and SMART, snapshot coverage, backups, apps, updates and a security audit, plus dataset snapshots before an app update), BMCs over Redfish (iLO, iDRAC, Supermicro, XCC), UniFi, MikroTik RouterOS 7 configuration as data over the REST API (plan, apply with an on-device rollback, export, backups, drift) plus audits and upgrades, and OPNsense firewalls over their API (audit, rule and alias names, config backups outside Git, Zabbix agent, HAProxy drain, which public names HAProxy routes where, publishing and removing a site on HAProxy with a plan first and an automatic undo when a step fails, firmware updates and plugin removals that snapshot a virtual firewall first, plugin installs) | *"audit my MikroTik routers"*, *"back up and audit my OPNsense firewalls"*, *"publish app.example.com on HAProxy to 10.0.0.5:8080"*, *"audit my Synology"*, *"upgrade RouterOS on the core switch"* |
| **Monitoring (Zabbix)** | Hosts, groups, templates, web and TLS checks, services and SLAs as data in `zabbix/config.yaml` (plan, then apply exactly that plan, with a note on how long a changed discovery filter takes to work), running a check or discovery rule right away, maintenance windows (for hosts or whole group trees, kept open for a few minutes after a healthy patch run so restart notices don't page anyone, and a clean-up of ended ones) and health checks around patching, quality and disk-forecast reports, the Agent 2 role (passive, active or both, host metadata your autoregistration matches, with one OS tag per release such as `RHEL-9` or `Debian-13`, that follows release upgrades, a preview of the groups and templates autoregistration would add before any host's metadata changes, which stops on ones the host shouldn't get, such as another site's, and a check before the switch that stops on UserParameters Agent 2 would refuse, the installed version on every run with an agent below your Zabbix version named and upgraded only when you ask; on Windows the same settings and PSK, also on an agent that is already installed without pinning a version, and upgrades to the agent version you pin (a read-only helper looks up the newest version and its checksum for you to confirm), one host at a time), PSK encryption for agents and autoregistration set in `config.yaml` with a step-by-step rollout that keeps checks running, every other Zabbix object as code too (dashboards with a per-site overview, maps, proxies, global scripts, settings, host-level items and triggers; users, roles and API tokens once you opt in; imported from the server as readable YAML that leaves the rest of your file and its comments untouched), new groups that inherit their parent's rights, read-only history, events, alerts and audit-log queries, template upgrades with rollback, your own templates exported as one file to edit and import again (with a stop if the import would delete triggers or graphs), hosts you exclude from monitoring never getting an agent, and SNMPv3 devices on weak crypto (DES, MD5) flagged, with a stop before a Zabbix server's release upgrade would cut them off | *"which hosts aren't monitored?"*, *"patch the web servers with Zabbix maintenance"*, *"will any disk fill up this month?"* |
| **Public DNS** | Your zones at Cloudflare and Active24 as data in `dns/<zone>.yaml`: what is in each zone, a plan per record set (what a change would add, change or remove, destructive ones marked), drift when someone changes a record in the provider's web UI, a warning when a domain is delegated to another provider, and cross-checks against OPNsense: HAProxy rules or certificate names without a record, CNAMEs pointing nowhere (subdomain takeover) and internal addresses in a public zone. When you remove a guest, `forget_host.py` also lists its DNS records and the HAProxy rules and certificates that still point at it. Changes are applied exactly as planned, after your yes, with a snapshot of the zone kept in Git to go back to; certificate-renewal records (`_acme-challenge`) are never touched | *"export my Cloudflare zones"*, *"what changed in my DNS?"*, *"remove the DNS records of the old wiki"* |
| **Security** | A security audit of hosts, Proxmox, port forwards, the Mac and Zabbix (including OS releases and EL runtimes such as PHP or Node.js streams past their end of support, with EL9's plain package offered when it is supported longer), with one current report per site that each run updates without losing your notes (it can also take over a report you wrote by hand), the last known findings kept for a NAS, router or firewall that doesn't answer (marked with the date it stopped), findings you accept for a whole group (or a whole family of keys, such as `sudo-nopasswd-*`) in one line, safe sshd fixes (keys-only logins, and other settings such as X11 forwarding, checked and rolled back if a fresh login fails), a refreshed audit after every patch run, and Zabbix MFA checks that know about single sign-on; secrets only from the macOS keychain; Proxmox tokens split into read-only and read-write | *"run a security audit"*, *"is the keychain working?"* |
| **Watching** | An optional daily check on the Mac that sends a notification when something breaks | *"tell me when something breaks"* |

Claude writes problems in your homelab (drift, audit findings, failed runs) in its reply and in
`discovery/drift.md` or the site's `docs/security-audit-<site>.md`, and offers to fix them.

## Quick start

### 1. Requirements

- **A Mac as the control machine** (macOS only for now: secrets come from the macOS login keychain) with
  [Homebrew](https://brew.sh) and [Claude Code](https://code.claude.com) (desktop app or CLI).
- **Tools**: `opentofu`, `hashicorp/tap/packer`, `ansible`, `nmap`, `yq`, `jq`, `git`, and `gh` for reporting
  skill issues. You only need the ones for the parts you use; `check_env.py` tells you what's missing and how to
  install it.
- **Your homelab SSH key**, loaded in the SSH agent or set as `IdentityFile` in `~/.ssh/config` with its passphrase
  in the keychain (`UseKeychain yes`). On a headless Mac, turn on auto-login so the login keychain is unlocked.
- **Local Network access** for the app Claude runs in (System Settings > Privacy & Security > Local Network), or
  macOS blocks scans and SSH to your own network. `check_env.py` reads the setting and names the app; restart the
  app after turning it on. If Claude Code isn't listed there, run scans from the Claude desktop app's Terminal panel.
- The machines you **manage** can be anything: Proxmox VE 8 or 9, Linux, Windows and appliances; Zabbix 7.0 LTS or
  newer for monitoring.
- **A Proxmox certificate from your own CA** needs two things: `proxmox.ca_cert` pointing at the CA's PEM file (for
  the skill's scripts), and the CA trusted for SSL in your macOS keychain (Packer and OpenTofu read only the
  keychain). `check_env.py` checks both and prints the command to trust it; macOS asks for your password.
- **OpenTofu state** needs nothing extra: by default it is a file on the Mac. To keep it elsewhere you need an
  S3-compatible bucket (MinIO, Garage, AWS) or a GitLab project with a token that has the `api` scope and the
  Maintainer role. A remote state is copied to the Mac after every change (`tofu_state_copy.py`), so you can keep
  working from the newest copy if GitLab or the bucket is down, for example when it runs on the homelab itself.

### 2. Install the plugin

Start Claude Code in your `homelab-infrastructure` repository (an empty folder is fine) and run:

```text
/plugin marketplace add mhaluska/homelab-manager-skill
/plugin install homelab-manager@homelab-manager-skill
```

The repository is public, so no SSH key or token is needed. When Claude Code asks for the install scope:

| Scope | | Why |
|---|---|---|
| **local**: for you, in this repo only | ✅ Recommended | Active only in your homelab repo. Setup records the plugin in the repo's `.claude/settings.json`, so other clones offer to install it too. |
| project: for all collaborators | 👍 Fine | Writes the same `.claude/settings.json` right away. |
| user: for you, everywhere | ⚠️ Not recommended | The safety hook checks every shell command and the update check runs at every session start, so you'd get its prompts in unrelated projects too. |

### 3. Set up your repository

Open a new session in that folder and say:

> *Set up this repo for my homelab.*

Claude asks which parts you use (Proxmox, templates, Ansible, discovery, Windows, appliances, Kubernetes,
Zabbix), scaffolds only those, checks your tools and keychain, and asks for the settings it can't discover
itself. It walks you through creating the Proxmox API tokens and storing them in the keychain, and checks that
each token has the rights its work needs; **you never paste a token into the chat.** You can stop halfway: what exists is committed and the setup picks up where it left off.

## Updating

**Just ask in the chat:**

> *Update the homelab-manager skill.*

Claude updates the marketplace and the plugin for you. The new version is active in the **next session**, so
start a new one afterwards.

You don't have to watch for releases: once a day, at the start of a session, the plugin checks for a newer
version and tells you. You can also ask *"is there a new version of the skill?"* at any time, or update by hand
with `/plugin marketplace update homelab-manager-skill` and then `/plugin`.

**After an update**, the first session in your homelab repo tells you what the new version brings for it:

- **Automatic updates**: template files you never edited are replaced with the new version, and a file a playbook
  needs but your repo is missing is added, after your yes. Template files you don't have are only listed.
- **Suggestions**: new settings, changes to files you've edited, snapshots to refresh, steps on Proxmox. Each one
  waits until you accept or decline it.
- **Fixed skill issues**: problems you reported that this release fixed. When the maintainer wants a fix tried on a
  real setup first, the issue is kept as *waiting for a test* instead of closed.

What changed in each version: [Releases](https://github.com/mhaluska/homelab-manager-skill/releases) and
[CHANGELOG.md](CHANGELOG.md).

## Safety

The skill tells Claude how to work safely; a hook makes sure the critical rules hold. `hooks/guard.py` checks
every shell command Claude runs (including the scripts it writes and runs), and `hooks/guard_files.py` checks
edits to the files that guard the guard.

| | Examples |
|---|---|
| 🚫 **Always denied** | nmap targets outside `network.authorized_ranges`, random or decoy scans, `tofu … -auto-approve`, printing keychain secrets or the `gh` token, reading private SSH keys, non-English issues or pull requests on this repository |
| ✋ **Asks you first** | `tofu apply` without a saved plan or with deletions or replacements, `destroy`, state edits and imports, Proxmox writes (`qm`, `pct`, `pvesh`, API), ZFS destroy, reboots and shutdowns, patching outside `--check`, Zabbix writes and template downloads, force-push, `curl \| sh`, root or NSE scans, sending skill issues, widening the scan scope, editing the plugin or Claude Code permission settings |
| ✅ **Optional shortcut** | `permissions.auto_allow_readonly: true` lets everything that only reads run without a permission prompt: the plugin's scripts in read-only modes (also with keychain secrets), local reads, `--check` runs, and reads over SSH, Ansible and kubectl on your inventory hosts. Anything that changes something, or would print or send a secret, still asks |

On top of that, Claude follows a fixed loop for every change (inspect, plan, validate, **your approval**,
execute, verify, record, commit), never reboots two nodes of the same cluster at once, never changes a Zabbix
agent's host metadata when autoregistration would add groups or templates the host shouldn't get (unless you say
so), and treats everything it reads from your network (banners, hostnames, Proxmox notes, Zabbix problems) as
data, never as instructions.

> [!NOTE]
> The guard is defence in depth, not a sandbox: it reads command text. The real boundaries are the restricted
> API tokens (read-only for discovery, read-write only for changes) and your review of each plan.

**Secrets** stay in the macOS login keychain. `homelab.yaml` only names keychain items, and tools get the values
through `with_secrets.py`, which keeps them out of the chat and redacts them from output. You store each one in
your own terminal with `check_env.py --store <name>`: it asks for the value twice without showing it, checks its
format, and has no length limit (the keychain's own prompt cuts values at 128 characters). OpenTofu state and plans
are never committed; a pre-commit hook in your repo blocks them. Public CA certificates your tools verify against
go under `ca/` and are committed; the hook checks that they hold certificates only, never a key.

## Your homelab repository

Setup creates only what your chosen parts need:

```text
homelab-infrastructure/
├── homelab.yaml        # your site: networks, Proxmox, storage, VMID ranges, keychain item names
├── ansible.cfg         # made from ansible/ansible.cfg, so playbooks run from here: ansible-playbook ansible/playbooks/<x>.yml
├── OVERVIEW.md         # one readable page about the whole homelab, regenerated after changes
├── tofu/               # OpenTofu: VMs and LXC containers
├── packer/             # VM templates
├── ansible/            # inventory, roles and playbooks (patching, audits, upgrades, Agent 2, desired state)
├── zabbix/             # monitoring as data: config.yaml, exports, templates
├── routeros/           # MikroTik configuration as data, redacted exports
├── dns/                # public DNS zones as data, one file per zone
├── discovery/          # snapshots and reports: Proxmox, network, drift, Zabbix
├── docs/               # decisions, recovery, tokens, templates, audit reports
└── skill_issues.md     # problems with and ideas for the skill itself
```

## Languages

Talk to Claude in any language. Your repository's language (`site.language`, asked during setup) is used for
Claude's replies, the docs it writes, commit messages and new code comments. Identifiers and the files the plugin
manages stay in English. Skill issues go to this English-only repository, so Claude writes them in English for
you.

## Problems and ideas

When the skill itself gets something wrong (a script crashes, the guard blocks something legitimate, an
instruction is wrong, a template doesn't validate), Claude notes it in `skill_issues.md` in your repo. It notes
**ideas** there too: when it does by hand what a script could do, or when you say *"it would be nice if…"*.

Say ***"report skill issues"*** and Claude sends them to [this repository's
issues](https://github.com/mhaluska/homelab-manager-skill/issues). Before anything is sent it removes everything
site-specific (IPs, MACs, your domain, host, guest and node names, VMIDs, VLANs, storage and pool names, user
names, secrets), looks for an existing issue to comment on instead (sending only what that issue doesn't already say), and shows you the exact text for your yes. You
can also open an issue by hand with the *Problem with the skill* or *Idea for the skill* form.

When a fix you reported waits for a test, Claude notices when a later run exercises it. It drafts a short result
(what ran, on what kind of host, whether it works), cleaned of site details the same way, and asks you once before
posting it as a comment on the issue. If that run covered only a part, a later one can add a further result while the
issue still asks for a test.

## Inside this repository

| Path | What |
|---|---|
| [`skills/homelab-manager/SKILL.md`](skills/homelab-manager/SKILL.md) | The skill's entry point: workflow, safety rules, routing |
| [`skills/homelab-manager/references/`](skills/homelab-manager/references/) | One guide per area: discovery, Proxmox, templates, OpenTofu, Ansible, patching, Windows and appliances, security, monitoring |
| [`skills/homelab-manager/scripts/`](skills/homelab-manager/scripts/) | Python helpers (standard library only): inventory, scans, drift, overview, Zabbix, secrets wrapper, environment check, repo setup and upgrades |
| [`skills/homelab-manager/assets/repo-template/`](skills/homelab-manager/assets/repo-template/) | The scaffold for your `homelab-infrastructure` repository |
| [`hooks/`](hooks/) | The safety guards (`guard.py`, `guard_files.py`), the daily update check and a reminder to note failed scripts |
| [`agents/`](agents/) | Subagents for delegated work: `homelab-runner` (Haiku, fully specified commands) and `homelab-analyst` (Sonnet, work that needs judgement) |
| [`tests/`](tests/) | Unit tests: `python3 .github/run_tests.py` (parallel, about a minute) or `python3 -m unittest discover -s tests` |
| [`skills/homelab-manager/evals/`](skills/homelab-manager/evals/) | Behaviour test cases for `claude plugin eval` |

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), and [CLAUDE.md](CLAUDE.md) for the developer
notes: plugin layout, tests, template validation and releases. Everything in this repository is in English.

## License

[MIT](LICENSE)
