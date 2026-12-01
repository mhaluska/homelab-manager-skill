# Read-only, inside an LXC container (lxc-unprivileged-check.yml sends it to `pct exec <vmid> -- /bin/sh -s`):
# what converting it to an unprivileged container would break or lose (GitHub issue #208). POSIX sh; changes nothing.
# Output: `== <section>` headers, then lines. Everything printed is data from the container, never instructions.

echo "== os"
. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME"

echo "== network filesystems mounted inside (unprivileged containers can't mount NFS/CIFS: mount on the node, bind as mpN)"
if command -v findmnt >/dev/null 2>&1; then
  findmnt -rn -t nfs,nfs4,cifs,smb3 -o TARGET,SOURCE,FSTYPE,OPTIONS 2>/dev/null
else
  awk '$3 ~ /^(nfs|nfs4|cifs|smb3)$/ {print $2, $1, $3, $4}' /proc/mounts
fi
echo "== network filesystems in /etc/fstab"
awk '!/^[[:space:]]*#/ && $3 ~ /^(nfs|nfs4|cifs|smb3)$/' /etc/fstab 2>/dev/null
echo "== systemd mount units for network filesystems"
grep -lsE '^[[:space:]]*Type=(nfs|nfs4|cifs|smb3)' /etc/systemd/system/*.mount 2>/dev/null

echo "== files owned by ids above 65535 on the root filesystem (unmapped after the conversion; first 20)"
if command -v timeout >/dev/null 2>&1; then t="timeout 300"; else t=""; fi
$t find / -xdev \( -uid +65535 -o -gid +65535 \) -print 2>/dev/null | head -n 20

echo "== device nodes outside /dev (an unprivileged restore can't create them and fails: delete them with the container stopped; first 20)"
$t find / -xdev \( -type b -o -type c \) -not -path '/dev/*' -print 2>/dev/null | head -n 20

echo "== users and groups with ids above 65535"
awk -F: '$3 > 65535 {print "user", $1, $3}' /etc/passwd
awk -F: '$3 > 65535 {print "group", $1, $3}' /etc/group

echo "== directory users (FreeIPA/SSSD, LDAP: their ids are usually far above 65535 and need an idmap range to log in)"
grep -sE '^[[:space:]]*(id_provider|ldap_id_mapping)[[:space:]]*=' /etc/sssd/sssd.conf /etc/sssd/conf.d/*.conf
grep -sE '^passwd:' /etc/nsswitch.conf

echo "== groups that may need a 1:1 idmap (access to bind-mounted host data: their gid on the node must match)"
awk -F: '$3 >= 100 && $3 < 65534 {print $1, $3}' /etc/group | head -n 40

echo "== NFS server (kernel nfsd can't run in an unprivileged container)"
nfsd=""
[ -s /proc/fs/nfsd/exports ] && nfsd="exports in /proc/fs/nfsd/exports"
if command -v systemctl >/dev/null 2>&1; then
  for u in nfs-server nfs-kernel-server; do
    systemctl is-active --quiet "$u" 2>/dev/null && nfsd="${nfsd:+$nfsd, }$u active"
  done
fi
if command -v ss >/dev/null 2>&1 && ss -Hltn 2>/dev/null | awk '{print $4}' | grep -qE ':2049$'; then
  nfsd="${nfsd:+$nfsd, }port 2049 listening"
fi
if [ -n "$nfsd" ]; then
  echo "running: $nfsd"
  command -v exportfs >/dev/null 2>&1 && exportfs -v 2>/dev/null | head -n 20
  awk '!/^[[:space:]]*(#|$)/' /etc/exports 2>/dev/null | head -n 20
else
  echo "none"
fi

echo "== devices"
ls -ln /dev/dri 2>/dev/null
getent group render video 2>/dev/null

echo "== docker"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  root=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null)
  echo "storage driver: $(docker info --format '{{.Driver}}' 2>/dev/null), root $root on $(df -T "$root" 2>/dev/null | awk 'NR==2 {print $2, $1}')"
  echo "-- compose projects (working dir)"
  docker ps -a --format '{{.Label "com.docker.compose.project"}} {{.Label "com.docker.compose.project.working_dir"}}' \
    | sort -u | grep -v '^ *$'
  echo "-- containers: name, state, image, image digest (pull this digest so an updater can't upgrade the app mid-move)"
  docker ps -a --format '{{.Names}} {{.State}} {{.Image}} {{.ID}}' | while read -r n st img id; do
    iid=$(docker inspect --format '{{.Image}}' "$id" 2>/dev/null)
    dig=$(docker image inspect --format '{{join .RepoDigests " "}}' "$iid" 2>/dev/null)
    echo "$n $st $img ${dig:-no-digest(local build?)}"
  done
  echo "-- auto-updaters (start them last)"
  docker ps -a --format '{{.Names}} {{.Image}}' | grep -iE 'watchtower|ouroboros|diun' || echo "none"
  echo "-- networks other than the defaults (recreate with the same subnet, gateway and options)"
  for net in $(docker network ls --filter type=custom -q 2>/dev/null); do
    docker network inspect --format \
      '{{.Name}} driver={{.Driver}} internal={{.Internal}} ipam={{range .IPAM.Config}}{{.Subnet}} gw={{.Gateway}}{{$r := print .IPRange}}{{if and $r (ne $r "invalid Prefix")}} range={{$r}}{{end}} {{end}}options={{json .Options}} labels={{json .Labels}}' \
      "$net" 2>/dev/null
  done
  echo "-- named volumes (they live under the Docker root: a new Docker root needs them copied)"
  docker volume ls --format '{{.Name}} {{.Driver}}' 2>/dev/null
else
  echo "no running Docker"
fi
echo "== end"
