#!/bin/sh
set -eu
envfile=/boot/efi/EFI/t3os/bootcount.grubenv
test -s "$envfile"
mountpoint -q /boot/efi
systemctl is-active --quiet ssh.service
grub-editenv "$envfile" set boot_left=3 boot_confirmed=1 fallback_active=0
sync -f "$envfile"
