# hm_locale

The system locale as data (setting class `locale`). Data lives in the inventory (`group_vars/all` → `site_<name>`
→ `os_<family>` → `host_vars/<host>`); with the empty defaults the role changes nothing.

| Variable | Default | What |
|---|---|---|
| `hm_locale_lang` | `null` | the system `LANG`, e.g. `en_US.UTF-8`; `null`: not managed |
| `hm_locale_extra` | `[]` | more locales made available, e.g. `[de_DE.UTF-8]` |

```yaml
# group_vars/all/locale.yml
hm_locale_lang: en_US.UTF-8
hm_locale_extra: [cs_CZ.UTF-8]
```

Per OS family (`vars/<family>.yml`):

| Family | Locales | `LANG` in |
|---|---|---|
| Debian/Ubuntu | `locales` package, `locale-gen` | `/etc/default/locale` |
| RedHat (EL) | `glibc-langpack-<language>` packages; nothing when `glibc-all-langpacks` is installed | `/etc/locale.conf` |
| Suse | `glibc-locale` (every locale) | `/etc/locale.conf` |
| Alpine | `musl-locales` (musl has no generated locales) | `/etc/profile.d/00-homelab-manager-locale.sh` |
| Arch | `locale-gen` (`/etc/locale.gen`) | `/etc/locale.conf` |

Locales are only added, never removed. `LANG` applies to new logins and to services started after the change.
Check mode leaves out generating locales while their package is still to be installed.
Test: `molecule test` in this directory.
