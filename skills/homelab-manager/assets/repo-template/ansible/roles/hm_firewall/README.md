# hm_firewall

The host firewall from data, with nftables, firewalld or ufw (class `firewall`, GitHub issue #249). It fixes the
security audit's `no-firewall` finding. With the defaults (`hm_firewall_backend: null`) it changes nothing.

## Variables

| Variable | Default | Meaning |
|---|---|---|
| `hm_firewall_backend` | `null` | `nftables`, `firewalld` or `ufw`; `null` leaves the firewall alone |
| `hm_firewall_rules` | `[]` | Incoming traffic to allow or block: `{name, port, proto, source, action, state, zone}` |
| `hm_firewall_management_sources` | `[]` | SSH sources always allowed (the current connection's address is added); empty: SSH from anywhere |
| `hm_firewall_ssh_port` | `ansible_port` or 22 | The port sshd listens on |
| `hm_firewall_default_policy` | `drop` | nftables and ufw: traffic no rule allows (`drop`, `reject`, `accept`) |
| `hm_firewall_allow_icmp` | `true` | nftables: ICMP and ICMPv6 (ping, PMTU, IPv6 neighbour discovery) |
| `hm_firewall_rollback_seconds` | `120` | The dead man's switch: seconds until the host undoes an unconfirmed change |
| `hm_firewall_allow_on_proxmox` | `false` | Also manage a Proxmox VE node (normally pve-firewall's job) |
| `hm_firewall_firewalld_zone` | `public` | firewalld: the zone of rules without one |
| `hm_firewall_firewalld_target` | `null` | firewalld: the zone's target (`DROP`, `%%REJECT%%`, `ACCEPT`); `null` keeps it |

A rule: `name` (unique; letters, digits, `-`, `_`; written as the comment), `port` (`443` or `8000-8100`), `proto`
(`tcp` or `udp`, default `tcp`), `source` (an IPv4 or IPv6 address or network; left out: any), `action` (`accept`,
`drop` or `reject`; default `accept`), `state` (`present` or `absent`), `zone` (firewalld).

## Examples

```yaml
# group_vars/site_home.yml
hm_firewall_backend: nftables
hm_firewall_management_sources: [192.0.2.0/24]   # the admin network
hm_firewall_rules:
  - {name: https, port: 443}
  - {name: http, port: 80}
  - {name: node-exporter, port: 9100, source: 192.0.2.20}
  - {name: dns, port: 53, proto: udp, source: 198.51.100.0/24}
```

## How each backend is managed

- **nftables**: the rules live in their own table `inet hm_firewall` (`/etc/nftables.d/hm-firewall.nft`,
  `/etc/nftables/hm-firewall.nft` on EL), loaded with `nft -f`; the file deletes and re-creates only that table, so
  Docker's, libvirt's and the distribution's tables stay. The table holds exactly the rules in the data: a rule
  left out of the list is gone. The main configuration includes the file for the next boot and `nftables.service` is
  enabled, but never (re)started here: Debian's `/etc/nftables.conf` starts with `flush ruleset`. Where the
  distribution ships no nftables service (openSUSE Leap 15) or no main configuration for it (Leap 16), the role's own
  `hm-firewall.service` loads the file at boot.
- **ufw** and **firewalld**: additive; a rule left out of the list stays, `state: absent` removes it. ufw: SSH
  first, then the rules, the default policy and `ufw enable`. firewalld: SSH first (into the permanent configuration
  even while it is stopped), then start it, then the rules, permanent and immediate.

## Safety: the managing SSH session is never cut

- SSH from `hm_firewall_management_sources` and from the address the current Ansible connection comes from is
  allowed before anything else; established connections are always allowed.
- Over SSH a dead man's switch is armed before the first change: the configuration is copied to `/run/hm-firewall`
  and a systemd timer (or a background `sleep` without systemd) restores it after `hm_firewall_rollback_seconds`.
- After a change a fresh SSH login from the controller (`ControlPath=none`, so Ansible's open connection can't hide
  a broken firewall) must work. Then the switch is disarmed. If the login fails, the configuration is put back at
  once over the session still open and the run fails; if the run dies, the timer puts it back.
- The role refuses a second active firewall (ufw next to nftables rules, firewalld next to ufw) and a Proxmox VE
  node (`pve-firewall`) unless `hm_firewall_allow_on_proxmox`.
- Every firewall change is risky (marked in plans; the user's yes first; one host first, then the rest).
- `--check` shows the changes and arms nothing.

Docker publishes ports through its own chains (FORWARD and DNAT), which this input filter does not see: limit a
published port in the container's definition or with Docker's `DOCKER-USER` chain.

## OS families

Debian, Ubuntu, EL, openSUSE, Alpine (OpenRC; `/etc/nftables.nft` already includes `/etc/nftables.d/`), Arch. ufw
on EL comes from EPEL.

## Testing

`molecule test` (Docker; `MOLECULE_IMAGE` picks the distribution) applies an nftables rule set, checks idempotence
and `--check`, and verifies the loaded table and the boot include.
