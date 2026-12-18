#!/usr/bin/env bash
# Run on the Fedora/libvirt host with a verified Debian genericcloud image.
set -euo pipefail
umask 077

if [[ $# != 4 ]]; then
    echo "Usage: $0 DEBIAN_IMAGE NEW_DISK SERVICE_BRIDGE ADMIN_SSH_PUBLIC_KEY" >&2
    exit 2
fi
image=$(realpath -e -- "$1")
disk=$(realpath -m -- "$2")
bridge=$3
public_key=$(realpath -e -- "$4")
domain=verisure-shim

if [[ "$disk" == *,* || "$bridge" == *,* || ! -d $(dirname -- "$disk") ]]; then
    echo "Use an existing storage directory and a bridge name without commas." >&2
    exit 2
fi
if virsh --connect qemu:///system dominfo "$domain" >/dev/null 2>&1; then
    echo "VM already exists: $domain" >&2
    exit 1
fi
ip link show type bridge dev "$bridge" | grep -q .
ssh-keygen -lf "$public_key" >/dev/null

seed=$(mktemp -d)
created_disk=false
cleanup() {
    status=$?
    rm -f -- "$seed/user-data" "$seed/meta-data"
    rmdir -- "$seed"
    if (( status != 0 )) && $created_disk; then
        if virsh --connect qemu:///system list --all --name > /dev/null 2>&1 &&
            ! virsh --connect qemu:///system dominfo "$domain" >/dev/null 2>&1; then
            rm -f -- "$disk"
        fi
    fi
}
trap cleanup EXIT
# Prove the storage driver is available before creating the destination.
virsh --connect qemu:///system pool-list --all >/dev/null
python3 - "$public_key" "$seed/user-data" <<'PY'
import json
import sys
from pathlib import Path

key = Path(sys.argv[1]).read_text().strip()
if len(key.splitlines()) != 1:
    raise SystemExit("Supply a single SSH public key.")
config = {
    "disable_root": True,
    "ssh_pwauth": False,
    "ssh_authorized_keys": [key],
}
Path(sys.argv[2]).write_text("#cloud-config\n" + json.dumps(config) + "\n")
PY
printf 'instance-id: verisure-shim\nlocal-hostname: verisure-shim\n' > "$seed/meta-data"

# Reserve the new path exclusively. Never replace an existing virtual disk.
( set -o noclobber; : > "$disk" )
created_disk=true
qemu-img convert -O qcow2 "$image" "$disk"
qemu-img resize "$disk" 4G
virt-install --connect qemu:///system --name "$domain" --virt-type kvm \
    --memory 384 --vcpus 1 --osinfo debian13 --boot uefi --import \
    --disk "path=$disk,format=qcow2,bus=virtio" \
    --network "bridge=$bridge,model=virtio" \
    --cloud-init "user-data=$seed/user-data,meta-data=$seed/meta-data" \
    --graphics none --sound none --video none --console pty,target_type=serial \
    --autostart --noautoconsole
