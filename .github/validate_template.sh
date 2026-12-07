#!/usr/bin/env bash
# Scaffold the repo template with every component into a temporary directory and validate it:
# tofu fmt/validate/test (.github/tofu-tests), packer fmt/validate (each distro var file), ansible-playbook --syntax-check,
# ansible-lint of config.yml and the hm_* roles (when ansible-lint is installed).
#
#     .github/validate_template.sh [--keep]
#
# Needs tofu, packer, ansible-playbook, yq and network access for `tofu init` and `packer init` (providers and
# plugins). Ansible collections from requirements.yml must be installed (CI installs them; locally:
# ansible-galaxy collection install -r <scaffold>/ansible/requirements.yml). Exit 0 when every check passes.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
[ "${1:-}" = "--keep" ] || trap 'rm -rf "$WORK"' EXIT
REPO="$WORK/repo"
fail=0
step() { echo "== $*"; }
check() { if ! "$@"; then echo "FAILED: $*" >&2; fail=1; fi; }

step "scaffold"
python3 "$ROOT/skills/homelab-manager/scripts/init_repo.py" "$REPO" \
  --components proxmox,templates,ansible,discovery,windows,appliances,kubernetes,monitoring >/dev/null

step "OpenTofu"
check tofu fmt -check -recursive "$REPO/tofu"
# defaults, options and validations of the guest entries, planned against a mocked provider (`tofu test`, after
# init: run blocks load the modules)
mkdir -p "$REPO/tofu/environments/homelab/tests"
cp "$ROOT"/.github/tofu-tests/*.tftest.hcl "$REPO/tofu/environments/homelab/tests/"
check tofu fmt -check "$REPO/tofu/environments/homelab/tests"
for env in "$REPO"/tofu/environments/*/; do
  check tofu -chdir="$env" init -backend=false -input=false >/dev/null
  check tofu -chdir="$env" validate
done
check tofu -chdir="$REPO/tofu/environments/homelab" test -no-color

step "Packer"
export PROXMOX_URL=https://192.0.2.10:8006/api2/json PROXMOX_USERNAME='ci@pve!ci' PROXMOX_TOKEN=00000000-0000-0000-0000-000000000000
# the site file as packer_vars.py writes it from homelab.yaml (documentation addresses only), plus the per-build
# values the skill passes (base_vm_id only where the build clones a base)
(cd "$REPO" && python3 "$ROOT/skills/homelab-manager/scripts/config_set.py" proxmox.default_node=pve1 \
   proxmox.default_storage=local-lvm templates.build_network.ip=192.0.2.250/24 templates.build_network.gateway=192.0.2.1 \
   templates.build_network.bridge=vmbr0 templates.build_network.vlan=20 templates.build_network.dns=192.0.2.53 \
   'templates.root_ssh_keys=["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExam ci"]' \
   'templates.site_env={"CA_URL": "https://ca.example/root.pem"}' \
   >/dev/null && python3 "$ROOT/skills/homelab-manager/scripts/packer_vars.py" >/dev/null) \
  || { echo "packer_vars.py failed"; fail=1; }
check packer fmt -check -recursive "$REPO/packer"
for dir in "$REPO"/packer/*/; do
  [ -n "$(ls "$dir"/*.pkr.hcl 2>/dev/null)" ] || continue
  # quiet when it works, its own output (packer prints errors to stdout) when it fails; one retry for a network blip
  if ! packer init "$dir" >"$WORK/packer-init.out" 2>&1 && ! packer init "$dir" >"$WORK/packer-init.out" 2>&1; then
    cat "$WORK/packer-init.out" >&2; echo "FAILED: packer init $dir" >&2; fail=1
  fi
  build_vars=(-var-file="$dir"site.pkrvars.hcl -var vm_id=9100 -var build_date=20260101)
  grep -q 'variable "base_vm_id"' "$dir"*.pkr.hcl && build_vars+=(-var base_vm_id=9000)
  vars=("$dir"distros/*.pkrvars.hcl)
  if [ -e "${vars[0]}" ]; then
    for v in "${vars[@]}"; do check packer validate -var-file="$v" "${build_vars[@]}" "$dir"; done
  else
    check packer validate "${build_vars[@]}" "$dir"
  fi
done

step "Ansible"
cd "$REPO/ansible"
for pb in playbooks/*.yml; do
  if ! ansible-playbook --syntax-check -i inventory "$pb" >/dev/null 2>"$WORK/ansible.err"; then
    cat "$WORK/ansible.err" >&2; echo "FAILED: syntax check of $pb" >&2; fail=1
  fi
done
# configuration management (playbooks/config.yml and the hm_* roles, GitHub issue #249): ansible-lint's production
# profile, where ansible-lint is installed (CI installs it)
if command -v ansible-lint >/dev/null 2>&1; then
  # ansible-lint may run on another Python than ansible (Homebrew installs them apart): give it the collections
  # ansible itself finds, so modules such as ansible.posix.sysctl resolve
  colls=$(ansible-galaxy collection list 2>/dev/null | sed -n 's/^# \(\/.*\)\/ansible_collections$/\1/p' | paste -sd: -)
  if ! ANSIBLE_COLLECTIONS_PATH="${colls:+$colls:}${ANSIBLE_COLLECTIONS_PATH:-$HOME/.ansible/collections}" \
       ansible-lint --offline -q playbooks/config.yml playbooks/tasks/config-state.yml roles/hm_* \
       >"$WORK/lint.out" 2>&1; then
    cat "$WORK/lint.out" >&2; echo "FAILED: ansible-lint of config.yml and roles/hm_*" >&2; fail=1
  fi
else
  echo "ansible-lint not installed: skipped"
fi

[ "$fail" = 0 ] && echo "template OK" || echo "template checks failed" >&2
exit "$fail"
