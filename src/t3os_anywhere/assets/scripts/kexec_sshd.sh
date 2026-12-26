#!/bin/sh
set -eu
umask 077
dir=/t3os-kexec
run=/run/t3os-kexec
port=22
if [ -f "$dir/ssh-port" ]; then port=$(cat "$dir/ssh-port"); fi
case "$port" in
  '' | *[!0-9]*) exit 2 ;;
esac
[ "$port" -gt 0 ] && [ "$port" -le 65535 ] || exit 2
mkdir -p "$run" /root/.ssh
for name in install-token authorized_keys ssh_host_ed25519_key; do
  test -s "$dir/$name"
done
install -m 600 "$dir/install-token" "$run/install-token"
install -m 600 "$dir/authorized_keys" /root/.ssh/authorized_keys
chmod 700 /root /root/.ssh
chmod 600 "$dir/ssh_host_ed25519_key"
if command -v dropbear >/dev/null; then
  dropbearconvert openssh dropbear "$dir/ssh_host_ed25519_key" "$run/hostkey"
  exec dropbear -F -E -s -j -k -G root -p "$port" -r "$run/hostkey" -P "$run/sshd.pid"
fi
mkdir -p /run/sshd
exec /usr/sbin/sshd -D -e -f /dev/null -p "$port" -h "$dir/ssh_host_ed25519_key" \
  -o AllowUsers=root -o PermitRootLogin=prohibit-password -o AuthenticationMethods=publickey \
  -o AuthorizedKeysFile=/root/.ssh/authorized_keys -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no
