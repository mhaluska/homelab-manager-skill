# hm_packages

Packages, repositories with their keys, pinned versions and removals as data (setting class `packages`). Data lives
in the inventory (`group_vars/all` → `site_<name>` → `os_<family>` → `host_vars/<host>`); with the empty defaults
the role changes nothing.

| Variable | Default | What |
|---|---|---|
| `hm_packages_present` | `[]` | package names installed |
| `hm_packages_absent` | `[]` | package names removed |
| `hm_packages_pinned` | `[]` | `{name, version}` installed at that version and held |
| `hm_packages_repos` | `[]` | `{name, url\|baseurl, key_url?, suites?, components?, key_id?, sig_level?, description?, state}` |
| `hm_packages_cache_valid_time` | `3600` | Debian/Ubuntu: refresh older package lists before installing |

```yaml
# group_vars/os_debian/packages.yml
hm_packages_repos:
  - name: docker
    url: https://download.docker.com/linux/debian
    key_url: https://download.docker.com/linux/debian/gpg
    components: [stable]
hm_packages_present: [docker-ce, jq]
hm_packages_absent: [telnet]
hm_packages_pinned:
  - {name: docker-ce, version: "5:27.3.*"}
```

Per OS family (`vars/<family>.yml` selects `tasks/repos-<family>.yml` and `tasks/pin-<family>.yml`):

| Family | Repository | Key | Pin |
|---|---|---|---|
| Debian/Ubuntu | `/etc/apt/sources.list.d/hm-<name>.sources` (deb822) | `/etc/apt/keyrings/hm-<name>.asc`, `Signed-By` | `apt install name=version` + `apt-mark hold` |
| RedHat (EL) | `/etc/yum.repos.d/hm-<name>.repo` | `rpm --import` | `dnf install name-version` + `dnf versionlock` |
| Suse | `/etc/zypp/repos.d/hm-<name>.repo` | `rpm --import` | `zypper install name=version` + `zypper addlock` |
| Alpine | line in `/etc/apk/repositories` | `/etc/apk/keys/<file of key_url>` | `name=version` in `/etc/apk/world` |
| Arch | block in `/etc/pacman.conf` | `pacman-key` (`key_id` + `key_url`) | `IgnorePkg` line (owned by this role); a different installed version is reported, not downgraded |

Check mode: a repository added by the same run doesn't exist yet, so installing its packages may fail there; the
error is ignored in check mode only. `zypper addlock` is a command and shows as skipped in check mode.

Risky (marked in the plan, applied only after a yes): `hm_packages_absent` (a removal can take dependent packages
with it) and repositories with `state: absent`. Test: `molecule test` in this directory.
