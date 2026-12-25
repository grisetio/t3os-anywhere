#!/usr/bin/env bash
set -euo pipefail
state=/run/t3os-apt-pre
case ${1:-} in
  pre) rm -f "$state" ;;
  post) [[ -s $state ]] || exit 0 ;;
  *) exit 2 ;;
esac
command -v snapper >/dev/null || exit 0
[[ -f /etc/snapper/configs/root ]] || exit 0
read -r available total < <(df -B1 --output=avail,size / | tail -1)
((available * 100 >= total * 15)) || exit 0
snapshot=(snapper --no-dbus -c root create --cleanup-algorithm number --description apt)
if [[ $1 == pre ]]; then
  id=$("${snapshot[@]}" --type pre --print-number)
  [[ $id =~ ^[1-9][0-9]*$ ]]
  printf '%s\n' "$id" >"$state"
else
  read -r id <"$state"
  [[ $id =~ ^[1-9][0-9]*$ ]]
  "${snapshot[@]}" --type post --pre-number "$id"
  rm "$state"
fi
