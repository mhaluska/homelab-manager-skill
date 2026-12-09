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
  `compact [--older-than DAYS] [--apply]` moves resolved entries' details to `docs/skill-issues-archive.md` (stubs stay).
