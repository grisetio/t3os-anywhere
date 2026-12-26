#!/bin/sh
set -eu
uuid=$(findmnt -rn -o UUID --mountpoint /boot/efi)
case "$uuid" in
  '' | *[!0-9A-Fa-f-]*) exit 1 ;;
esac
printf 'search --no-floppy --fs-uuid --set=esp %s\n' "$uuid"
cat <<'GRUB'
if [ "$t3os_counted" != 1 ]; then
  set t3os_counted=1
  export t3os_counted
  load_env -f ($esp)/EFI/t3os/bootcount.grubenv boot_left boot_confirmed fallback_active rollback_root rollback_kernel
  set boot_confirmed=0
  set fallback_active=0
  if [ "$boot_left" = 3 ]; then
    set boot_left=2
  elif [ "$boot_left" = 2 ]; then
    set boot_left=1
  elif [ "$boot_left" = 1 ]; then
    set boot_left=0
  else
    set fallback_active=1
  fi
  save_env -f ($esp)/EFI/t3os/bootcount.grubenv boot_left boot_confirmed fallback_active
  export fallback_active
  export rollback_root
  export rollback_kernel
fi
if [ "$fallback_active" = 1 ]; then
  set default="t3os-fallback"
elif [ -n "$rollback_root" ]; then
  set default="t3os-rollback"
fi
GRUB
