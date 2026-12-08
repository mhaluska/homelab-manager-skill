# Templates for hm_files

Jinja templates that `hm_files` entries name with `template:` (for example the MOTD from `cm_migrate.py rudder map`)
go here: Ansible looks for a relative template source in the `templates/` directory next to the playbook
(`playbooks/config.yml`). Plain files for `src:` go to `playbooks/files/`. Both belong to you; the skill never
replaces them. No secrets: the repository is committed.
