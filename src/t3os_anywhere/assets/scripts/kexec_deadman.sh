#!/bin/sh
set -eu
timeout=$(sed -n 's/^DEADMAN_TIMEOUT=\([0-9][0-9]*\)$/\1/p' /t3os-kexec/deadman.conf)
case "$timeout" in
  '' | *[!0-9]*) timeout=300 ;;
esac
mkdir -p /run/t3os-kexec
while [ "$timeout" -gt 0 ]; do
  [ ! -e /run/t3os-kexec/disarmed ] || exit 0
  sleep 1
  timeout=$((timeout - 1))
done
exec 9>/run/t3os-kexec/deadman.lock
flock 9
[ ! -e /run/t3os-kexec/disarmed ] || exit 0
touch /run/t3os-kexec/expired
echo 't3os-kexec: dead-man timer expired, rebooting to original OS' >/dev/console
reboot -f || echo b >/proc/sysrq-trigger
