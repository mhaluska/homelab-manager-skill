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
| `hm_packages_bootstrap` | `[]` | package names installed first, before the repositories and the other lists |
| `hm_packages_manager_options` | `{}` | package manager settings, one key each (`null` removes the key) |
| `hm_packages_cache_valid_time` | `3600` | Debian/Ubuntu: refresh older package lists before installing |

Order of a run: package manager settings → bootstrap packages → repositories → `present` → `pinned` → `absent`.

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

## Package manager settings

`hm_packages_manager_options` sets single keys in the package manager's own configuration; the other keys and the
rest of the file stay as they are. It runs first, so every download of the run (bootstrap packages included)
already uses it. Values are written as given (quote `"True"` to keep the case dnf documents).

| Family | Where | Notes |
|---|---|---|
| RedHat (EL, Fedora) | `[main]` of `/etc/dnf/dnf.conf` | `community.general.ini_file`, `key=value` |
| Suse | `[main]` of `/etc/zypp/zypp.conf` | same; a host that only has `/usr/etc/zypp/zypp.conf` gets a new file with just these keys (the shipped file only lists defaults) |
| Arch | `[options]` of `/etc/pacman.conf` | same; `""` writes a bare flag (`Color`) |
| Debian/Ubuntu | `/etc/apt/apt.conf.d/90hm-packages` | `Key "value";` lines, booleans lowercase; the role owns the file and removes it when no key is left |
| Alpine | — | skipped with a note (apk has no such settings file) |

```yaml
# group_vars/os_redhat.yml: dnf picks the fastest mirror instead of the first in the mirror list
hm_packages_manager_options:
  fastestmirror: "True"
  max_parallel_downloads: 10
  deltarpm: null              # removes the key
# group_vars/os_debian.yml
hm_packages_manager_options:
  "Acquire::Retries": 3
```

An EL host whose update or install steps are slow (the `hm_timing` summary shows minutes on one host) often got a
slow mirror first: `fastestmirror: "True"` fixes that.

## Bootstrap packages

`hm_packages_bootstrap` is installed in its own step after the settings and before the repositories and the other
lists: packages that bring a repository the other lists need, such as `epel-release` for `screen` or `borgbackup`
on EL. `epel-release` doesn't exist on Fedora: set it in a group that holds only EL hosts (`el9`, a site group of
Rocky hosts), not in `os_redhat`, which covers Fedora as well.

## Check mode

A repository added by the same run (in `hm_packages_repos` or brought by a bootstrap package) doesn't exist yet,
so installing its packages may fail there; the error is ignored in check mode only. `zypper addlock` is a command
and shows as skipped in check mode.

## Risky

Risky (marked in the plan, applied only after a yes): `hm_packages_absent` (a removal can take dependent packages
with it) and repositories with `state: absent`. Test: `molecule test` in this directory.
