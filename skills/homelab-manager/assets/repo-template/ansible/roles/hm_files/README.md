# hm_files

Managed files and directories as data (setting class `files`): whatever no other class owns, such as an
application's configuration. Data lives in the inventory (`group_vars/all` → `site_<name>` → `os_<family>` →
`host_vars/<host>`); with the empty defaults the role changes nothing.

| Variable | Default | What |
|---|---|---|
| `hm_files_directories` | `[]` | `{path, owner?, group?, mode? ("0755"), state}` |
| `hm_files` | `[]` | `{path, content \| src \| template, owner?, group?, mode? ("0644"), validate?, backup?, state}` |

```yaml
# host_vars/app1/files.yml
hm_files_directories:
  - {path: /etc/myapp, mode: "0755"}
hm_files:
  - path: /etc/myapp/config.ini
    content: |
      [main]
      listen = 0.0.0.0:8080
    mode: "0640"
  - path: /etc/myapp/limits.conf
    template: myapp-limits.conf.j2     # ansible/playbooks/templates/, next to config.yml
  - path: /etc/myapp/old.conf
    state: absent
```

Behaviour:
- Order: directories, files (inline `content`, `src` copied from the controller, `template` rendered), removed
  files, removed directories.
- Where the sources live: Ansible looks for a relative `template` in `ansible/playbooks/templates/` and a relative
  `src` in `ansible/playbooks/files/`, the directories next to `config.yml`.
- `validate` checks the new file before it replaces the old one (e.g. `visudo -cf %s`, `nginx -t -c %s`).
- Files other classes own stay out of here: sudoers (`hm_users`), sshd (`hm_hardening`), chrony (`hm_time`),
  resolv.conf (`hm_resolver`), sysctl.d/modprobe.d/limits.d (`hm_kernel`) and so on, or two classes fight over one
  file.
- No secrets in `content` or templates: the inventory is committed.
- Nothing differs between OS families (`vars/<family>.yml` only names the root group).

Risky: `state: absent` on a directory removes everything in it. Test: `molecule test` in this directory.
