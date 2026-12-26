#!/usr/bin/env bash
set -Eeuo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 022
state=/run/t3os-anywhere
guard=/run/t3os-kexec
config=${1:?missing config}
stamps=$state/stamps
top=$state/top
target=$state/target
phase=partition
error=
install -d -m 700 "$state" "$guard" "$stamps"
exec 8>"$state/worker.lock"
flock -n 8 || exit 1
status() {
  jq -n --arg phase "$phase" --arg state "$1" --arg error "$error" \
    '{phase:$phase,state:$state,error:$error}' >"$state/status.new"
  mv -f "$state/status.new" "$state/status.json"
}
finish() {
  local code=$?
  if ((code)); then
    error=${error:-"failed at line ${BASH_LINENO[0]} (exit $code)"}
    status failed
    echo "$phase: $error" >&2
  fi
}
trap finish EXIT
trap 'error="command failed at line $LINENO (exit $?)"' ERR
fail() {
  error=$*
  exit 1
}
get() { jq -er "$1" "$config"; }
ch() { chroot "$target" /usr/bin/env DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 LC_ALL=C "$@"; }
uuid() { blkid -s UUID -o value "$1"; }
stage() {
  phase=$1
  if [[ ! -e $stamps/$phase ]]; then
    status running
    echo "t3os-anywhere: $phase"
    "$phase"
    sync
    touch "$stamps/$phase"
  fi
}
status running
signature=$(sha256sum "$config")
if [[ -f $stamps/config ]]; then
  [[ $(cat "$stamps/config") == "$signature" ]] || fail 'config changed during install'
else
  printf '%s\n' "$signature" >"$stamps/config"
fi
mode=$(get '.mode')
disk_plan=$(get '.storage')
disk_field() { jq -r "$1" <<<"$disk_plan"; }
profile() { get ".profile | $1"; }
identity=$(disk_field '.selected_disk_by_id')
size=$(disk_field '.disk_bytes')
serial=$(disk_field '.serial // ""')
wwn=$(disk_field '.wwn // ""')
vg=$(disk_field '.vg_name')
swap=$(disk_field '.swap_gib')
t3=$(disk_field '.t3_lv_gib // ""')
user=$(profile '.t3os_user')
network=$(profile '.network_profile')
kernel=$(profile '.kernel_profile')
hostname=$(profile '.hostname // ""')
prefix=$(profile '.hostname_prefix // "t3os"')
channel=$(profile '.t3code_channel')
ping=$(profile 'if .t3os_install_ping == true or .t3os_install_ping == 1 then 1 else 0 end')
offline=$(profile '.offline_firstboot | tostring')
build=$(get '.build_id')
tag=$(get '.upstream_tag')
commit=$(get '.upstream_commit')
artifacts=$(get '.artifact_mode')
upload=$(get '.upload_dir // "/run/t3os-anywhere/upload"')
payload=$(get '.payload_dir // "/run/t3os-anywhere/payload"')
scripts=$(dirname "$(realpath "$0")")
port=$(get '.installed_port // 22')
[[ $mode == remote || $mode == image ]] || fail 'unknown install mode'
[[ $artifacts == cloudimg || $artifacts == layer ]] || fail 'unknown artifacts'
jq -e '
  (.profile.offline_firstboot | type == "boolean") and
  (.artifacts | type == "object") and
  (if .artifact_mode == "layer" then
     [.artifacts.ubuntu_iso, .artifacts.t3os_layer]
   elif .rootfs_format == "img" then [.artifacts.cloudimg_img]
   else [.artifacts.cloudimg_squashfs] end + [.artifacts.t3os_tarball] |
     all(.[]; (.sha256 | test("^[0-9a-f]{64}$")) and
              (.url | test("^https?://[^[:space:]]+$")))) and
  (.patches | type == "array" and all(.[];
    (.path | test("^/[a-zA-Z0-9/._-]+$")) and (.old_line | length > 0) and (.new_line | length > 0)))
' "$config" >/dev/null || fail 'incomplete artifact, profile or patch configuration'
[[ $network == vps || $network == lan ]] || fail 'unknown network profile'
[[ $kernel == lts || $kernel == hardware-edge ]] || fail 'unknown kernel profile'
[[ $user =~ ^[a-z_][a-z0-9_-]{0,31}$ && $user != root ]] || fail 'unsafe user'
[[ $hostname =~ ^[a-zA-Z0-9.-]*$ && $prefix =~ ^[a-zA-Z0-9-]+$ && $channel =~ ^[a-zA-Z0-9._-]+$ ]] || fail 'unsafe settings'
[[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || fail 'invalid SSH port'
[[ $identity =~ ^/dev/disk/by-id/[^/]+$ && -L $identity && -b $identity ]] || fail 'whole disk by-id required'
[[ $vg =~ ^t3os-vg(-[a-zA-Z0-9]+)?$ && $size =~ ^[1-9][0-9]+$ && $swap =~ ^[1-9][0-9]*$ ]] || fail 'invalid storage plan'
[[ -z $t3 || $t3 =~ ^[1-9][0-9]*$ ]] || fail 'invalid t3 size'
[[ -n $serial || -n $wwn ]] || fail 'missing persistent disk identity'
disk=$(realpath "$identity")
part=$disk
if [[ $disk =~ [0-9]$ ]]; then part=${disk}p; fi
esp=${part}2
pv=${part}3
root=/dev/$vg/root
mkdir -p "$top" "$target"
check_disk() {
  local info properties
  properties=$(udevadm info --query=property --name="$disk")
  info=$(lsblk --json -bd -o PATH,TYPE,SIZE,SERIAL,WWN,RO "$disk")
  jq -e --arg properties "$properties" --arg disk "$disk" --arg size "$size" --arg serial "$serial" --arg wwn "$wwn" '
    ($properties | split("\n") | map(select(contains("=")) | capture("^(?<key>[^=]+)=(?<value>.*)$")) | from_entries) as $udev |
    .blockdevices | length == 1 and (.[0] | .path == $disk and .type == "disk" and
      (.ro == false or .ro == 0) and (.size | tostring) == $size and
      ($serial == "" or (.serial // $udev.ID_SERIAL_SHORT // $udev.ID_SERIAL) == $serial) and ($wwn == "" or (.wwn // $udev.ID_WWN_WITH_EXTENSION // $udev.ID_WWN) == $wwn))
  ' <<<"$info" >/dev/null || fail 'target disk identity mismatch'
  [[ $(realpath "$identity") == "$disk" ]] || fail 'by-id link changed'
}
partition() {
  local node kname vgs_found list dev holders mounts
  udevadm settle
  check_disk
  list=$(lsblk -nrpo PATH "$disk")
  [[ -n $list ]] || fail 'empty disk tree'
  while read -r node; do
    kname=$(basename "$(realpath "$node")")
    holders=$(ls -A "/sys/class/block/$kname/holders")
    [[ -z $holders ]] || fail "device has holders: $node"
    mounts=$(lsblk -dnro MOUNTPOINTS "$node")
    dev=$(cat "/sys/class/block/$kname/dev")
    if awk -v dev="$dev" '$3==dev {found=1} END{exit !found}' /proc/self/mountinfo ||
      awk -v node="$node" '$1==node {found=1} END{exit !found}' /proc/swaps ||
      findmnt -rn --source "$node" >/dev/null || [[ -n $mounts ]]; then
      fail "mounted, swap or rescue backing device: $node"
    fi
  done <<<"$list"
  vgs_found=$(vgs --readonly --noheadings -o vg_name)
  if grep -Eq "^[[:space:]]*${vg}[[:space:]]*$" <<<"$vgs_found"; then fail 'VG name collision'; fi
  [[ ! -e /dev/$vg ]] || fail 'VG device directory collision'
  test -s "$payload/firewall.nft"
  if [[ $mode == remote ]]; then
    for name in authorized_keys ssh_host_ed25519_key ssh_host_ed25519_key.pub 60-t3os-anywhere.yaml; do
      test -s "$payload/$name"
    done
  fi
  exec 9>"$guard/deadman.lock"
  flock 9
  [[ ! -e $guard/expired ]] || fail 'dead-man expired'
  check_disk
  touch "$guard/disarming"
  mv -f "$guard/disarming" "$guard/disarmed"
  sgdisk --zap-all "$disk"
  exec 9>&-
  sgdisk --clear -n 1:0:+2M -t 1:ef02 -n 2:0:+512M -t 2:ef00 -n 3:0:0 -t 3:8e00 "$disk"
  udevadm settle
  [[ -b $esp && -b $pv ]]
  mkfs.vfat -F 32 -n T3OSEFI "$esp"
  pvcreate --devices "$pv" -ff -y "$pv"
  vgcreate --devices "$pv" "$vg" "$pv"
  lvcreate --devices "$pv" -y -n swap -L "${swap}G" "$vg"
  mkswap -L swap "/dev/$vg/swap"
  if [[ -n $t3 ]]; then
    lvcreate --devices "$pv" -y -n t3 -L "${t3}G" "$vg"
    mkfs.xfs -f -m reflink=1 -L t3 "/dev/$vg/t3"
  fi
  lvcreate --devices "$pv" -y -n root -l 100%FREE "$vg"
  mkfs.btrfs -f -L t3os-root "$root"
  mount -o subvolid=5 "$root" "$top"
  for name in @ @home @var_log @tmp; do btrfs subvolume create "$top/$name"; done
  chmod 1777 "$top/@tmp"
  printf '%s\n' "$(uuid "$root")" >"$stamps/root.uuid"
}
ensure_mount() {
  local destination=$1 source=$2 options=$3
  mkdir -p "$destination"
  if ! mountpoint -q "$destination"; then
    mount -o "$options" "$source" "$destination"
  fi
  [[ $(findmnt -rn -o UUID --mountpoint "$destination") == "$(uuid "$source")" ]] || fail "unexpected mount at $destination"
}
mount_disks() {
  check_disk
  [[ $(uuid "$root") == "$(cat "$stamps/root.uuid")" ]] || fail 'installed filesystem changed'
  ensure_mount "$top" "$root" subvolid=5
  ensure_mount "$target" "$root" subvol=@
  ensure_mount "$target/home" "$root" subvol=@home
  ensure_mount "$target/var/log" "$root" subvol=@var_log
  ensure_mount "$target/tmp" "$root" subvol=@tmp
  ensure_mount "$target/boot/efi" "$esp" umask=0077
  if [[ -n $t3 ]]; then ensure_mount "$target/var/lib/t3" "/dev/$vg/t3" defaults; fi
}
artifact() {
  local key=$1 out=$2 row url hash file
  row=$(jq -cer --arg k "$key" '
    .artifacts[$k] | {url, sha: .sha256, file: (.filename // "")}
  ' "$config")
  hash=$(jq -r '.sha' <<<"$row")
  url=$(jq -r '.url' <<<"$row")
  file=$(jq -r '.file' <<<"$row")
  if [[ -z $file ]]; then file=${url##*/}; fi
  [[ $hash =~ ^[0-9a-f]{64}$ && $file =~ ^[a-zA-Z0-9_.+-]+$ ]] || fail "invalid artifact: $key"
  if [[ -f $upload/$file ]]; then
    cp "$upload/$file" "$out.tmp"
  elif [[ -f $upload/$key ]]; then
    cp "$upload/$key" "$out.tmp"
  else
    curl -q --proto '=http,https' --cacert /etc/ssl/certs/ca-certificates.crt --connect-timeout 15 --retry 3 -fsSL "$url" -o "$out.tmp"
  fi
  printf '%s  %s\n' "$hash" "$out.tmp" | sha256sum -c -
  mv "$out.tmp" "$out"
}
copy_root() {
  rsync -aHAX --numeric-ids --exclude=/boot/efi/ "$1/" "$target/"
}
release_sources() {
  local dir=$top/.install source loop loops
  for source in merged t3os server minimal iso; do
    if mountpoint -q "$dir/$source"; then umount "$dir/$source"; fi
  done
  if [[ -f $dir/cloud.raw ]]; then
    loops=$(losetup -j "$dir/cloud.raw" --noheadings --output NAME)
    while read -r loop; do
      if [[ -n $loop ]]; then losetup -d "$loop"; fi
    done <<<"$loops"
  fi
}
overlay_release() {
  local source=$1 guide=$target/usr/local/share/t3os/guide
  grep -Fxq "commit=$commit" "$source/VERSION"
  grep -Fxq "version=${tag#v}" "$source/VERSION"
  rsync -aHAX --chmod=Du=rwx,Dgo=rx,Fu=rwX,Fgo=rX "$source/stick/root/" "$target/"
  mkdir -p "$guide/stick/root/etc/t3os"
  cp -R "$source/docs" "$source/README.md" "$source/UPDATING.md" "$source/VERSION" "$guide/"
  cp "$source/stick/root/etc/t3os/AGENTS.md" "$guide/stick/root/etc/t3os/"
  install -m 755 "$source/bin/t3os-doctor" "$target/usr/local/bin/"
  install -m 755 "$source/stick/install-linux-user.sh" "$target/usr/local/share/t3os/"
  chmod 755 "$target"/usr/local/sbin/{t3os-firstboot,net-watchdog,t3os-wifi,t3os-tailscale-join,t3os-kernel-check,t3os-desktop-setup} \
    "$target"/usr/local/bin/{t3os,t3os-space,t3os-update-agents,google-chrome} \
    "$target"/usr/local/lib/t3os/{release,console,panel} \
    "$target/etc/networkd-dispatcher/routable.d/50-t3os-wifi-powersave" "$target/etc/update-motd.d/01-t3os"
}
check_vps_firstboot() {
  if [[ $network == vps ]] && grep -Fq 't3 up --lan' "$target/usr/local/sbin/t3os-firstboot"; then
    fail 'first boot would open T3 Code to the local network'
  fi
}
patch_files() {
  local count index path old new
  count=$(get '.patches | length')
  for ((index = 0; index < count; index++)); do
    path=$(get ".patches[$index].path")
    old=$(get ".patches[$index].old_line")
    new=$(get ".patches[$index].new_line")
    OLD_LINE=$old NEW_LINE=$new awk '
      $0 == ENVIRON["NEW_LINE"] { patched++ }
      $0 == ENVIRON["OLD_LINE"] { matches++; $0 = ENVIRON["NEW_LINE"] }
      { print }
      END { exit !(matches + patched == 1) }
    ' "$target$path" >"$state/patched" || fail "$path does not have exactly one line: $old"
    cat "$state/patched" >"$target$path"
  done
}
rootfs() {
  local dir=$top/.install iso merged loop part
  mkdir -p "$dir"/{minimal,server,t3os,merged,iso}
  release_sources
  merged=$dir/merged
  if [[ $artifacts == layer ]]; then
    artifact ubuntu_iso "$dir/server.iso"
    artifact t3os_layer "$dir/t3os.squashfs"
    iso=$dir/iso
    mount -o loop,ro "$dir/server.iso" "$iso"
    mount -t squashfs -o loop,ro "$iso/casper/ubuntu-server-minimal.squashfs" "$dir/minimal"
    mount -t squashfs -o loop,ro "$iso/casper/ubuntu-server-minimal.ubuntu-server.squashfs" "$dir/server"
    mount -t squashfs -o loop,ro "$dir/t3os.squashfs" "$dir/t3os"
    mount -t overlay overlay -o "lowerdir=$dir/t3os:$dir/server:$dir/minimal" "$merged"
    copy_root "$merged"
    release_sources
  elif [[ $(get '.rootfs_format // "squashfs"') == img ]]; then
    artifact cloudimg_img "$dir/cloud.img"
    qemu-img convert -f qcow2 -O raw "$dir/cloud.img" "$dir/cloud.raw"
    loop=$(losetup --read-only --find --show --partscan "$dir/cloud.raw")
    udevadm settle
    part=${loop}p1
    mount -o ro,noload "$part" "$merged"
    copy_root "$merged"
    release_sources
  else
    artifact cloudimg_squashfs "$dir/cloud.squashfs"
    unsquashfs -f -no-progress -d "$target" "$dir/cloud.squashfs"
  fi
  artifact t3os_tarball "$dir/t3os.tar.gz"
  tar -xzf "$dir/t3os.tar.gz" -C "$dir"
  overlay_release "$dir/t3os"
  patch_files
  chmod 1777 "$target/tmp"
  rm -rf "$dir"
}
chroot_mounts() {
  local name
  for name in dev proc sys; do
    if ! mountpoint -q "$target/$name"; then
      mount --rbind "/$name" "$target/$name"
      mount --make-rslave "$target/$name"
    fi
  done
  if ! mountpoint -q "$target/run"; then
    mount -t tmpfs tmpfs "$target/run"
    mkdir -p "$target/run/udev"
    mount --bind /run/udev "$target/run/udev"
  fi
}
write_fstab() {
  local fs efi
  fs=$(uuid "$root")
  efi=$(uuid "$esp")
  cat >"$target/etc/fstab" <<FSTAB
UUID=$fs / btrfs defaults,subvol=@ 0 0
UUID=$fs /home btrfs noatime,subvol=@home 0 0
UUID=$fs /var/log btrfs noatime,subvol=@var_log 0 0
UUID=$fs /tmp btrfs noatime,subvol=@tmp 0 0
UUID=$efi /boot/efi vfat umask=0077 0 1
UUID=$(uuid "/dev/$vg/swap") none swap sw 0 0
FSTAB
  if [[ -n $t3 ]]; then
    cat >>"$target/etc/fstab" <<FSTAB
UUID=$(uuid "/dev/$vg/t3") /var/lib/t3 xfs noatime 0 0
/var/lib/t3/userdata /home/$user/.t3/userdata none bind,x-systemd.requires=/var/lib/t3 0 0
/var/lib/t3/runtime /home/$user/.t3/runtime none bind,x-systemd.requires=/var/lib/t3 0 0
FSTAB
  fi
}
packages() {
  local kernel_package=linux-image-generic
  if [[ $kernel == hardware-edge ]]; then
    kernel_package=linux-image-generic-hwe-26.04-edge
  else
    rm -f "$target/etc/apt/sources.list.d/t3os-kernel.sources" "$target/etc/apt/preferences.d/t3os-kernel" "$target/etc/apt/apt.conf.d/52t3os-kernel"
  fi
  local required=("$kernel_package" grub-common grub2-common grub-pc-bin grub-efi-amd64-bin efibootmgr lvm2 btrfs-progs xfsprogs snapper nftables openssh-server systemd-resolved netplan.io ca-certificates curl python3 sudo chrony cloud-init)
  if [[ $network == lan ]]; then required+=(wpasupplicant); fi
  local apt=(apt-get -y -q -o Dpkg::Use-Pty=0 -o Dpkg::Options::=--force-confold --no-install-recommends)
  local deb_cache name hash
  deb_cache=$(get '.deb_cache // .artifacts.deb_cache // ""')
  rm -f "$target/etc/resolv.conf"
  cp /etc/resolv.conf "$target/etc/resolv.conf"
  printf '%s\n' '#!/bin/sh' 'exit 101' >"$target/usr/sbin/policy-rc.d"
  chmod 755 "$target/usr/sbin/policy-rc.d"
  if [[ -n $deb_cache ]]; then
    local paths=()
    mkdir -p "$target/var/cache/t3os-debs"
    while read -r hash name; do
      [[ $hash =~ ^[0-9a-f]{64}$ && $name =~ ^[a-zA-Z0-9._%+:~-]+\.deb$ ]] || fail 'invalid offline deb record'
      cp "$deb_cache/$name" "$target/var/cache/t3os-debs/$name"
      printf '%s  %s\n' "$hash" "$target/var/cache/t3os-debs/$name" | sha256sum -c -
      paths+=("/var/cache/t3os-debs/$name")
    done < <(jq -r '(.deb_digests // .artifacts.deb_digests) | to_entries[] | "\(.value) \(.key)"' "$config")
    (("${#paths[@]}" > 0)) || fail 'empty offline deb cache'
    ch "${apt[@]}" --no-download install "${paths[@]}" "${required[@]}"
    rm -rf "$target/var/cache/t3os-debs"
  else
    ch "${apt[@]}" -o Acquire::Retries=3 -o APT::Update::Error-Mode=any update
    ch "${apt[@]}" install "${required[@]}"
  fi
  if [[ $kernel == lts && $artifacts == layer ]]; then
    ch "${apt[@]}" purge linux-image-generic-hwe-26.04-edge '?name(^linux-.*-7[.]3[.])'
  fi
  ch apt-get clean
  rm -f "$target/usr/sbin/policy-rc.d" "$target/etc/resolv.conf"
  ln -s /run/systemd/resolve/stub-resolv.conf "$target/etc/resolv.conf"
}
configure_user() {
  local group dir
  for group in render video kvm; do
    ch getent group "$group" >/dev/null || ch groupadd --system "$group"
  done
  if ! ch id "$user" >/dev/null 2>&1; then
    ch useradd -m -U -s /bin/bash "$user"
  fi
  ch usermod -aG sudo,render,video,kvm -s /bin/bash "$user"
  ch passwd -l "$user"
  install -d -m 750 "$target/etc/sudoers.d"
  echo "$user ALL=(ALL) NOPASSWD:ALL" >"$target/etc/sudoers.d/90-t3os"
  chmod 440 "$target/etc/sudoers.d/90-t3os"
  ch visudo -cf /etc/sudoers.d/90-t3os
  ch install -d -m 700 -o "$user" -g "$user" "/home/$user"/{Code,.cache,.t3,.t3/worktrees}
  if [[ -n $t3 ]]; then
    for dir in userdata runtime; do
      ch install -d -m 700 -o "$user" -g "$user" "/home/$user/.t3/$dir" "/var/lib/t3/$dir"
    done
  fi
  rm -f "$target"/etc/ssh/ssh_host_* "$target/root/.ssh/authorized_keys" "$target"/home/*/.ssh/authorized_keys
  printf 'Port %s\n' "$port" >"$target/etc/ssh/sshd_config.d/00-t3os-port.conf"
  if [[ $mode == remote ]]; then
    ch install -d -m 700 -o "$user" -g "$user" "/home/$user/.ssh"
    install -m 600 "$payload/authorized_keys" "$target/home/$user/.ssh/authorized_keys"
    ch chown "$user:$user" "/home/$user/.ssh/authorized_keys"
    if [[ ! -d $top/@hostkeys ]]; then btrfs subvolume create "$top/@hostkeys"; fi
    ensure_mount "$target/etc/t3os/hostkeys" "$root" subvol=@hostkeys
    chmod 700 "$target/etc/t3os/hostkeys"
    echo "UUID=$(uuid "$root") /etc/t3os/hostkeys btrfs subvol=@hostkeys 0 0" >>"$target/etc/fstab"
    install -m 600 "$payload/ssh_host_ed25519_key" "$target/etc/t3os/hostkeys/"
    install -m 644 "$payload/ssh_host_ed25519_key.pub" "$target/etc/t3os/hostkeys/"
    for name in ssh_host_ed25519_key ssh_host_ed25519_key.pub; do
      ln -s "../t3os/hostkeys/$name" "$target/etc/ssh/$name"
    done
  fi
}
configure_network() {
  local cloud=$target/etc/cloud/cloud.cfg.d iface
  install -m 644 "$payload/firewall.nft" "$target/etc/t3os/firewall.nft"
  rm -f "$target"/etc/netplan/*.yaml
  if [[ $mode == image ]]; then
    rm -f "$cloud/99-t3os.cfg" "$cloud/99-disable-network-config.cfg" "$target/etc/cloud/cloud-init.disabled"
    cat >"$cloud/99-t3os-cloudimg.cfg" <<CLOUD
preserve_hostname: false
ssh_deletekeys: true
ssh_genkeytypes: [ed25519]
system_info:
  default_user:
    name: $user
    lock_passwd: true
    sudo: ["ALL=(ALL) NOPASSWD:ALL"]
    groups: [sudo, render, video, kvm]
    shell: /bin/bash
CLOUD
    touch "$target/var/lib/t3os/name.done"
  else
    touch "$target/etc/cloud/cloud-init.disabled"
    printf '%s\n' 'network: {config: disabled}' >"$cloud/99-disable-network-config.cfg"
    install -Dm 600 "$payload/60-t3os-anywhere.yaml" "$target/etc/netplan/60-t3os-anywhere.yaml"
    if [[ -s $payload/rfc5549.conf ]]; then
      iface=$(get '.management_iface // .network.management_iface')
      [[ $iface =~ ^[a-zA-Z0-9_.-]+$ ]] || fail 'invalid networkd interface'
      install -Dm 644 "$payload/rfc5549.conf" "$target/etc/systemd/network/10-netplan-$iface.network.d/90-rfc5549.conf"
    fi
    ch netplan generate
    printf '%s\n' "${hostname:-$prefix}" >"$target/etc/hostname"
  fi
  check_vps_firstboot
}
units() { ch systemctl "$@"; }
configure_units() {
  local system=$target/etc/systemd/system
  cat >"$system/t3os-boot-confirm.service" <<UNIT
[Unit]
Description=Confirm successful t3os boot on the ESP
DefaultDependencies=no
After=multi-user.target sshd.service ssh.service
Wants=ssh.service
Conflicts=shutdown.target
Before=shutdown.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/t3os-boot-confirm
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
UNIT
  cat >"$system/t3os-anywhere-desktop-finish.service" <<UNIT
[Unit]
Description=Complete per-instance t3os desktop setup after first boot
After=multi-user.target t3os-firstboot.service
ConditionPathExists=/var/lib/t3os/done
ConditionPathExists=!/var/lib/t3os/desktop-finish.done
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/t3os-anywhere-desktop-finish
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
UNIT
  units disable ssh.socket
  units enable ssh.service systemd-resolved.service systemd-networkd.service t3os-boot-confirm.service \
    hw-watchdog-load.service net-watchdog.timer chrony-wait.service cpu-performance.service t3os-kernel-check.service t3os-firewall.service
  if [[ $mode == image || $offline == true ]]; then
    units enable t3os-anywhere-desktop-finish.service
  else
    units disable t3os-anywhere-desktop-finish.service
  fi
  units mask sleep.target suspend.target hibernate.target hybrid-sleep.target suspend-then-hibernate.target
  if [[ $network == vps ]]; then
    if [[ ! -L $system/t3os-wifi.service ]]; then
      install -Dm 644 "$system/t3os-wifi.service" "$target/usr/local/lib/systemd/system/t3os-wifi.service"
      rm "$system/t3os-wifi.service"
    fi
    units mask t3os-wifi.service avahi-daemon.service avahi-daemon.socket
  else
    units enable t3os-wifi.service
  fi
  if [[ $offline == true ]]; then units disable t3os-firstboot.service; else units enable t3os-firstboot.service; fi
}
configure() {
  local stage_name
  write_fstab
  packages
  mkdir -p "$target/var/lib/t3os"
  touch "$target/var/lib/t3os/storage.done"
  cat >"$target/etc/t3os/settings" <<SETTINGS
T3OS_USER=$user
T3OS_HOSTNAME=$hostname
T3OS_HOSTNAME_PREFIX=$prefix
T3CODE_CHANNEL=$channel
T3OS_INSTALL_PING=$ping
T3OS_LOCK_PASSWORD=1
SETTINGS
  printf '%s\n' "$build" >"$target/etc/t3os/build-id"
  stage_name=$(sed -n 's/^stage=//p' "$target/usr/local/share/t3os/guide/VERSION")
  jq -cn --arg time "$(date -u +%FT%TZ)" --arg version "${tag#v}" --arg stage "$stage_name" --arg commit "$commit" --arg build "$build" \
    '{time:$time,kind:"install",version:$version,stage:$stage,commit:$commit,modified:false,build:$build,by:"installer"}' >"$target/var/lib/t3os/history.jsonl"
  configure_user
  configure_network
  install -m 755 "$scripts/boot_confirm.sh" "$target/usr/local/sbin/t3os-boot-confirm"
  install -m 755 "$scripts/t3os_rollback.sh" "$target/usr/local/sbin/t3os-rollback"
  install -m 755 "$scripts/apt_snapper_hook.sh" "$target/usr/local/sbin/t3os-apt-snapper"
  install -m 755 "$scripts/desktop_finish.sh" "$target/usr/local/sbin/t3os-anywhere-desktop-finish"
  configure_units
}
bootloader() {
  local image kver envfile
  mkdir -p "$target/etc/default/grub.d" "$target/boot/grub" "$target/boot/efi/EFI/t3os" "$target/etc/dracut.conf.d"
  cat >"$target/etc/default/grub.d/99-t3os.cfg" <<GRUB
GRUB_TIMEOUT=2
GRUB_RECORDFAIL_TIMEOUT=2
GRUB_DISABLE_OS_PROBER=true
GRUB_DISABLE_LINUX_UUID=false
GRUB_CMDLINE_LINUX="panic=10 console=tty0 console=ttyS0,115200n8"
GRUB_CMDLINE_LINUX_DEFAULT=""
GRUB
  echo 'add_dracutmodules+=" btrfs lvm "' >"$target/etc/dracut.conf.d/90-t3os.conf"
  for image in "$target"/boot/vmlinuz-*; do
    [[ -s $image ]] || fail 'no bootable kernel installed'
    kver=${image##*/vmlinuz-}
    rm -f "$target/boot/initrd.img-$kver"
    ch update-initramfs -c -k "$kver"
    [[ -s $target/boot/vmlinuz-$kver && -s $target/boot/initrd.img-$kver ]]
    ch lsinitramfs "/boot/initrd.img-$kver" >"$state/modules"
    if ! grep -q btrfs "$state/modules" || ! grep -Eq 'dm[-_]mod|/lvm' "$state/modules"; then fail 'initrd missing Btrfs or LVM'; fi
  done
  local grub=(grub-install --boot-directory=/boot/efi/EFI/t3os --modules='part_gpt fat lvm btrfs search_fs_uuid loadenv normal linux')
  ch "${grub[@]}" --target=i386-pc "$disk"
  ch "${grub[@]}" --target=x86_64-efi --efi-directory=/boot/efi --removable --no-nvram
  if [[ -w /sys/firmware/efi/efivars ]] && mountpoint -q /sys/firmware/efi/efivars; then
    ch "${grub[@]}" --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=t3os
  fi
  envfile=/boot/efi/EFI/t3os/bootcount.grubenv
  ch grub-editenv "$envfile" create
  ch grub-editenv "$envfile" set boot_left=3 boot_confirmed=1 fallback_active=0
  install -m 755 "$scripts/grub_bootcount.sh" "$target/etc/grub.d/09_t3os_bootcount"
  install -m 755 "$scripts/grub_snapshots.sh" "$target/etc/grub.d/42_t3os_snapshots"
}
snapper_config() {
  local name=$1 dir=$2 subvol=$3 parent=@
  if [[ $name == home ]]; then parent=@home; fi
  if [[ ! -e $target/etc/snapper/configs/$name ]]; then
    ch snapper --no-dbus -c "$name" create-config "$dir"
  fi
  if [[ ! -d $top/$subvol ]]; then
    mv "$top/$parent/.snapshots" "$top/$subvol"
  fi
  ensure_mount "$target$dir/.snapshots" "$root" "subvol=$subvol"
  chmod 750 "$target$dir/.snapshots"
  if ! grep -Fq "subvol=$subvol " "$target/etc/fstab"; then
    echo "UUID=$(uuid "$root") ${dir%/}/.snapshots btrfs subvol=$subvol 0 0" >>"$target/etc/fstab"
  fi
}
snapshot() {
  local defaults=$target/etc/default/snapper
  snapper_config root / @snapshots
  snapper_config home /home @home_snapshots
  sed -i '/^DISABLE_APT_SNAPSHOT=/d' "$defaults"
  echo 'DISABLE_APT_SNAPSHOT="yes"' >>"$defaults"
  cat >"$target/etc/apt/apt.conf.d/80t3os-anywhere-snapper" <<APT
DPkg::Pre-Invoke { "/usr/local/sbin/t3os-apt-snapper pre"; };
DPkg::Post-Invoke { "/usr/local/sbin/t3os-apt-snapper post"; };
APT
  if [[ $mode == image ]]; then
    ch cloud-init clean --logs --seed
    rm -f "$target"/etc/ssh/ssh_host_* "$target/root/.ssh/authorized_keys" "$target"/home/*/.ssh/authorized_keys
  fi
  rm -f "$target/var/lib/dbus/machine-id"
  truncate -s 0 "$target/etc/machine-id"
  if [[ ! -e $target/.snapshots/1/snapshot ]]; then
    [[ $(ch snapper --no-dbus -c root create --description 't3os-anywhere day-0' --print-number) == 1 ]] || fail 'day-0 snapshot is not number 1'
  fi
  if [[ ! -d $top/@lkg ]]; then
    btrfs subvolume snapshot "$top/@" "$top/@lkg"
  fi
  sed -i 's| / btrfs defaults,subvol=@ | / btrfs defaults,subvol=@lkg |' "$top/@lkg/etc/fstab"
}
finalize() {
  local grubdir=$target/boot/efi/EFI/t3os/grub
  [[ -s $target/boot/vmlinuz && -s $target/boot/initrd.img ]] || fail 'kernel links unavailable'
  ch update-grub
  grep -Fq 't3os-fallback' "$target/boot/grub/grub.cfg"
  {
    echo 'set timeout=2'
    ch /etc/grub.d/09_t3os_bootcount
    cat <<GRUB
search --no-floppy --fs-uuid --set=root $(uuid "$root")
if [ "\$fallback_active" != 1 -a -z "\$rollback_root" ]; then
  if [ -f /@/boot/vmlinuz -a -f /@/boot/initrd.img ]; then
    set default="t3os-primary"
  else
    set default="t3os-fallback"
  fi
fi
menuentry 't3os' --id t3os-primary {
  linux /@/boot/vmlinuz root=UUID=$(uuid "$root") rootflags=subvol=@ rw panic=10 console=tty0 console=ttyS0,115200n8
  initrd /@/boot/initrd.img
}
menuentry 'Ubuntu boot options' {
  configfile /@/boot/grub/grub.cfg
}
GRUB
    ch /etc/grub.d/42_t3os_snapshots
  } >"$grubdir/grub.cfg"
  ch grub-script-check /boot/efi/EFI/t3os/grub/grub.cfg
  sync
  umount -R "$target"
  umount "$top"
}
run_stages() {
  stage partition
  if [[ ! -f $stamps/finalize ]]; then
    mount_disks
    stage rootfs
    chroot_mounts
    stage configure
    stage bootloader
    stage snapshot
    stage finalize
  fi
  phase=finalize
  status 'done'
}
run_stages 8>&-
