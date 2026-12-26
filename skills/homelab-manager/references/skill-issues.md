# Skill issues and ideas (`issues.py`)

SKILL.md §6 says when to note one. This is how: `python3 $HM/scripts/issues.py add --title "…" --kind …
--key <stable-key> --body-file <details.md>`, then the rest below.

- Body follows `issues.py template [--kind idea]`: problems get Summary, Steps to reproduce, Expected,
  Actual, Evidence, optional Proposed fix; ideas get Summary, Context, Proposal, optional Benefit.
  Environment is added automatically. Write about the skill's behaviour, not the site. No secrets.
  Always in English, whatever language the user speaks: translate their words (`issues.py` refuses other languages).
- A stable `--key` (`script:drift_report:keyerror-backup_jobs`, `idea:patching:maintenance-window`)
  updates the open entry instead of duplicating: a new title, kind or body replaces the old one
  (no body given keeps the old details).
- Tell the user in one line (`Noted SKILL-002 — a bug in drift_report.py; say "report skill issues" to send it`).
- **"Report skill issues"**: `issues.py report --dry-run` checks the plugin repository's issues (open
  and closed: same key, already linked, similar title → **UPDATE** = a comment; else **CREATE**) and
  prints the exact sanitised text (IPs, MACs, domain, host/guest/node names, VMIDs, VLANs, storage, pools,
  bridges, user, paths, secrets → placeholders, counted in `Redacted:`). Anything still site-specific? Edit, re-run.
  Names/tokens it can't place are listed and stop the send (exit 6): edit them out; `--force` only after the user
  checked. A plain word or public name redacted or listed wrongly (a VLAN "storage") → `--keep storage`.
  Fix wrong matches with `--match SKILL-002=<number>` / `--new SKILL-002`. Show the plan, get the
  user's yes, run without `--dry-run` (the guard asks too; with `issues.auto_send: true`, which only the user sets,
  their "report skill issues" is the yes and the guard doesn't ask), commit skill_issues.md. The marker stops
  re-sending; failures leave it for a retry. Labels are only set when the user may triage the repo.
- `issues.py list|resolve`; `fixed [--github] [--apply]`: entries the release fixed (`--github`: also entries whose
  issue is closed as completed with a maintainer comment linking a release up to the installed one, the way to
  credit reports sent as comments the CHANGELOG doesn't link; and ones closed as not planned/split — ask, then
  resolve with the printed note or keep). `issues.report: false`: all local.
- **Fixes waiting for a test.** `fixed --github --apply` marks an entry `testing` instead of resolving it when its
  issue is still open with `status:needs-testing`: it records the release, the CHANGELOG line and the scripts or
  playbooks that line names (`list` shows them, `show ID` the line). It stays `testing` while the issue is open and
  resolves once it closes; `fixed` without `--github` leaves it alone. An entry an earlier `fixed --apply` resolved
  as fixed in the installed release, before the label came, goes back to `testing` the same way (its resolution
  note stays); older resolutions stay resolved. `fixed --github` also lists resolved entries with a posted "works"
  result whose issue still has the label, whatever release fixed them; `--apply` leaves those resolved.
- **After a run, check `testing` entries yourself** (`issues.py list --status testing`), and the resolved ones
  `fixed --github` lists as still waiting (a run that covers what their last result left out): one matches when the run
  exercised the script, playbook or flow its CHANGELOG line or title names, on a host it applies to; decide the match
  yourself, don't ask. Then draft the result: `issues.py tested ID --ok|--failed --note "what ran (playbook, mode)
  and what it showed" --host "kind of host, e.g. Debian 13 VM" --untested "what the run did not cover"`
  (`--evidence-file F` for a failure's log). It prints the comment, sanitised as `report` is (exit 6: names or tokens
  left, `--keep`/`--force` as there; exit 5: not English), and posts nothing. Show it and ask the user **once**
  whether to post it (the repository is public; a comment can't really be taken back). On their yes re-run with
  `--post`: `--ok` resolves the entry; `--failed` keeps it open with the evidence (a resolved one is open again), and
  for a `testing` entry whose issue is already closed goes in as a "Seen again" comment report. Never label or close
  the issue: the comment is the maintainer's signal. Refused (exit 2): an entry without a GitHub issue, one still open
  or reported, and a resolved one unless its issue is open with `status:needs-testing` (exit 1: gh can't read it). A
  partial run (`--check` only, one host of several) is still a result: say what it left out in `--untested`.
  `compact [--older-than DAYS] [--apply]` moves resolved entries' details to `docs/skill-issues-archive.md` (stubs stay).
