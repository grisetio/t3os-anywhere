#!/usr/bin/env bash
set -euo pipefail
uuid=$(findmnt -rn -o UUID --mountpoint /)
[[ $uuid =~ ^[0-9a-fA-F-]+$ ]]
dir=$(mktemp -d)
trap 'if mountpoint -q "$dir"; then umount "$dir"; fi; rmdir "$dir"' EXIT
mount -t btrfs -o ro,subvol=@lkg "UUID=$uuid" "$dir"
kernel=$(find "$dir/boot" -name 'vmlinuz-*' -printf '%f\n' | sort -V | tail -1)
version=${kernel#vmlinuz-}
[[ $version =~ ^[a-zA-Z0-9.+_-]+$ && -s $dir/boot/initrd.img-$version ]]
cat <<GRUB
menuentry 't3os last known good' --id t3os-fallback {
  insmod lvm
  insmod btrfs
  search --no-floppy --fs-uuid --set=root $uuid
  linux /@lkg/boot/vmlinuz-$version root=UUID=$uuid rootflags=subvol=@lkg rw panic=10 console=tty0 console=ttyS0,115200n8
  initrd /@lkg/boot/initrd.img-$version
}
if [ -n "\$rollback_root" ]; then
  menuentry 't3os restored snapshot' --id t3os-rollback {
    insmod lvm
    insmod btrfs
    search --no-floppy --fs-uuid --set=root $uuid
    if [ -f /\$rollback_root/boot/vmlinuz -a -f /\$rollback_root/boot/initrd.img ]; then
      linux /\$rollback_root/boot/vmlinuz root=UUID=$uuid rootflags=subvol=\$rollback_root rw panic=10 console=tty0 console=ttyS0,115200n8
      initrd /\$rollback_root/boot/initrd.img
    else
      linux /\$rollback_root/boot/vmlinuz-\$rollback_kernel root=UUID=$uuid rootflags=subvol=\$rollback_root rw panic=10 console=tty0 console=ttyS0,115200n8
      initrd /\$rollback_root/boot/initrd.img-\$rollback_kernel
    fi
  }
fi
GRUB
