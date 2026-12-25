#!/usr/bin/env bash
set -euo pipefail
usage() {
  echo 'usage: t3os-rollback <snapshot_id> [--home-snapshot <id>]' >&2
  exit 2
}
[[ ${1:-} =~ ^[1-9][0-9]*$ ]] || usage
if (($# != 1)); then
  [[ $# == 3 && $2 == --home-snapshot && $3 =~ ^[1-9][0-9]*$ ]] || usage
fi
envfile=/boot/efi/EFI/t3os/bootcount.grubenv
mountpoint -q /boot/efi
grub-editenv "$envfile" list >/dev/null
snapshot=/.snapshots/$1/snapshot
btrfs subvolume show "$snapshot" >/dev/null
if (($# == 3)); then btrfs subvolume show "/home/.snapshots/$3/snapshot" >/dev/null; fi
top=$(mktemp -d)
trap 'if mountpoint -q "$top"; then umount "$top"; fi; rmdir "$top"' EXIT
mount -t btrfs -o subvolid=5 "$(findmnt --nofsroot -rn -o SOURCE /)" "$top"
stamp=$(date +%s)
clone=@rollback-$1-$stamp
btrfs subvolume snapshot "$snapshot" "$top/$clone"
etc=$top/$clone/etc
install -m 444 /etc/machine-id "$etc/machine-id"
if [[ -f $etc/cloud/cloud.cfg.d/99-t3os-cloudimg.cfg ]]; then
  install -m 600 /etc/ssh/ssh_host_ed25519_key "$etc/ssh/"
  install -m 644 /etc/ssh/ssh_host_ed25519_key.pub "$etc/ssh/"
  printf '%s\n' 'ssh_deletekeys: false' >"$etc/cloud/cloud.cfg.d/99-t3os-restore.cfg"
fi
fstab=$etc/fstab
replace_subvol() {
  local where=$1 name=$2
  awk -v where="$where" -v name="$name" '
    $2 == where && $3 == "btrfs" {count += sub(/subvol=[^, ]+/, "subvol=" name, $4)}
    {print}
    END {if (count != 1) exit 1}
  ' "$fstab" >"$fstab.new"
  mv "$fstab.new" "$fstab"
}
replace_subvol / "$clone"
if (($# == 3)); then
  home=@home-rollback-$3-$stamp
  btrfs subvolume snapshot "/home/.snapshots/$3/snapshot" "$top/$home"
  replace_subvol /home "$home"
fi
kernel=$(find "$top/$clone/boot" -name 'vmlinuz-*' -printf '%f\n' | sort -V | tail -1)
version=${kernel#vmlinuz-}
[[ $version =~ ^[a-zA-Z0-9.+_-]+$ && -s $top/$clone/boot/initrd.img-$version ]]
sync -f "$top"
grub-editenv "$envfile" set "rollback_root=$clone" "rollback_kernel=$version" boot_left=3 boot_confirmed=0 fallback_active=0
sync -f "$envfile"
echo "Next boot: $clone (rootflags=subvol=$clone). XFS /var/lib/t3 is not rolled back. Reboot to activate."
