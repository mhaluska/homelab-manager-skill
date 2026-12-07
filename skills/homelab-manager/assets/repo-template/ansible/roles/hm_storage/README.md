# hm_storage

Mounts (NFS, SMB/CIFS, local), a swap file, LVM and file systems from data (class `storage`, GitHub issue #249).
With the defaults it changes nothing. **It never destroys data**: no shrinking, no `force`, no wiping, and it never
removes a volume group, a logical volume or a file system.

## Variables

| Variable | Default | Meaning |
|---|---|---|
| `hm_storage_mounts` | `[]` | `{path, src, fstype, opts, state, credentials, allow_nonempty}` |
| `hm_storage_swap` | `null` | `{file, size_mb}` |
| `hm_storage_lvm` | `[]` | `{vg, pvs, lvs: [{name, size, fs, mount}]}` |
| `hm_storage_filesystems` | `[]` | `{dev, fstype, opts, resize}` |

Mounts: `state` is `mounted` (default), `present` (fstab only), `unmounted` or `absent` (unmounted and out of
fstab; the data on the share or device stays). Network file systems get `_netdev`. CIFS `credentials`
(`{username, password, domain}`) go to `/etc/hm-storage/<path>.cred` (0600) and the mount gets `credentials=`; take
the values from the vault or `with_secrets.py`, never plain in the data.

## Examples

```yaml
hm_storage_mounts:
  - {path: /srv/media, src: "nas.example.com:/export/media", fstype: nfs4, opts: "ro,noatime"}
  - path: /srv/scans
    src: //nas.example.com/scans
    fstype: cifs
    opts: vers=3.1.1,uid=1000
    credentials: {username: scanner, password: "{{ vault_scans_password }}"}

hm_storage_swap: {file: /swapfile, size_mb: 2048}

hm_storage_lvm:
  - vg: data
    pvs: [/dev/disk/by-id/virtio-data1]
    lvs:
      - {name: backups, size: 100G, fs: xfs, mount: /srv/backups}
```

## Safety rules

- **Formatting**: before `mkfs` the device is probed (`blkid -p`, partitions with `lsblk`); any signature other than
  the requested file system (another file system, a partition table, an LVM or RAID member) stops the run with
  nothing changed. The same file system already there is left alone (idempotent); `resize: true` only grows it.
  The probe needs util-linux's `blkid` (busybox's reads nothing): on Alpine the role installs `blkid` and `lsblk`,
  and anywhere else without it the run stops.
- **LVM**: a new physical volume must be empty; devices already in the group are kept (the module is never given a
  shorter list, so nothing is ever removed from a group). Logical volumes are created or grown (`shrink: false`,
  their file system grown with them); a smaller size is never applied. `state` on a logical volume is refused: removing one is a manual step with the user's
  yes. `fs` formats only a new, empty volume (the probe above).
- **Mounts**: mounting over a directory that already has files would hide them: refused unless the mount says
  `allow_nonempty: true` (the user's yes). `absent` unmounts and removes the fstab line, never data.
- **Swap**: a swap file is created once; one of another size is reported and left as it is (resizing means
  `swapoff`, which can run out of memory). Btrfs gets `btrfs filesystem mkswapfile`. Skipped in containers.
- Every storage change is risky (marked in plans; the user's yes first). `--check` shows the changes; commands that
  would format or create run only in a real run.

## OS families

Debian, Ubuntu, EL, openSUSE, Alpine (OpenRC's `netmount` mounts network file systems at boot), Arch. Packages come
by need: the NFS or CIFS client, `lvm2`, and the tools of each file system used.

## Testing

`molecule test` formats an image file (a stand-in disk), mounts a tmpfs and a bind mount, removes a mount, checks
that swap is skipped in a container, idempotence and `--check`, and verifies that asking for another file system on
the formatted image is refused and leaves it as it was. LVM, swap and network shares need a VM.
