# hm_mac

Mandatory access control from data: the SELinux mode and booleans, and AppArmor profile modes (class `mac`, GitHub
issue #249). With the defaults it changes nothing. It never reboots.

## Variables

| Variable | Default | Meaning |
|---|---|---|
| `hm_mac_selinux_state` | `null` | `enforcing`, `permissive` or `disabled`; `null` leaves the mode |
| `hm_mac_selinux_policy` | `targeted` | The SELinux policy |
| `hm_mac_selinux_booleans` | `{}` | `{boolean: true/false}`, persistent |
| `hm_mac_apparmor_profiles` | `[]` | `{name, mode, file}`: `mode` is `enforce`, `complain` or `disabled` |

An AppArmor profile's `name` is the one `aa-status` shows (`/usr/sbin/cupsd`, `nvidia_modprobe`); `file` defaults
to `/etc/apparmor.d/` plus the name without its first `/` and with `/` as `.` (`usr.sbin.cupsd`).

## Examples

```yaml
# group_vars/os_redhat.yml
hm_mac_selinux_state: enforcing
hm_mac_selinux_booleans:
  httpd_can_network_connect: true

# host_vars/ct-print1.yml
hm_mac_apparmor_profiles:
  - {name: /usr/sbin/cupsd, mode: complain}
```

## Behaviour and safety

- SELinux: only where `/etc/selinux/config` exists; the role does not install SELinux on a distribution that does
  not use it. The mode is written to `/etc/selinux/config` and switched now where the kernel can
  (`setenforce`). From `disabled`, `enforcing` becomes `permissive` with a full relabel at the next boot
  (`/.autorelabel`): enforcing on an unlabelled file system can stop the boot. Check the denials after that boot
  (`ausearch -m avc`), then run again for `enforcing`. A change that needs a reboot is reported; reboot with the
  user's yes.
- Booleans are set only while SELinux is on (enforcing or permissive).
- AppArmor: only where the kernel has it on (`/sys/module/apparmor/parameters/enabled`) and the distribution
  packages it; a container (LXC, Docker, Podman) uses the host's kernel and profiles and is skipped. The current modes come from `aa-status --json`; `aa-enforce`, `aa-complain` or
  `aa-disable` run only for profiles whose mode differs. `--check` lists those as changes.
- Every mode change is risky (marked in plans; the user's yes first): `enforcing` or `enforce` can stop a service
  that the policy does not cover.

## OS families

EL and Fedora (SELinux), Debian and Ubuntu (AppArmor; SELinux when installed), openSUSE (AppArmor on Leap 15 and
SLES 15, SELinux on Tumbleweed and Leap 16), Alpine and Arch (AppArmor when the kernel has it on).

## Testing

`molecule test` runs the role in a container, where neither SELinux nor AppArmor can be changed: it verifies that
the role sees that, says so, and changes nothing (idempotence and `--check` included). The modes themselves need a
VM.
