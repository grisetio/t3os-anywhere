#!/bin/sh
set -eu
mkdir -p /run/systemd/network
for file in /t3os-kexec/networkd/*; do
  [ -f "$file" ] || continue
  cp "$file" /run/systemd/network/
done
if [ -s /t3os-kexec/resolv.conf ]; then
  rm -f /etc/resolv.conf
  cp /t3os-kexec/resolv.conf /etc/resolv.conf
fi
if [ -f /t3os-kexec/net-up.sh ]; then
  udevadm settle --timeout=20
  /bin/sh /t3os-kexec/net-up.sh
fi
