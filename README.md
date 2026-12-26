<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/grisetio/t3os-anywhere/assets/t3os-anywhere.gif">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/grisetio/t3os-anywhere/assets/t3os-anywhere-light.gif">
    <img src="https://raw.githubusercontent.com/grisetio/t3os-anywhere/assets/t3os-anywhere.gif" alt="Steel pin matrix springing into luminous pink t3" width="160">
  </picture>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/grisetio/t3os-anywhere/assets/t3os-anywhere-wordmark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/grisetio/t3os-anywhere/assets/t3os-anywhere-wordmark-light.svg">
    <img src="https://raw.githubusercontent.com/grisetio/t3os-anywhere/assets/t3os-anywhere-wordmark-dark.svg" alt="t3os-anywhere" width="340">
  </picture>
</p>

<p align="center">
  Remote SSH installer for <a href="https://github.com/pingdotgg/t3os">t3os</a>, inspired by <a href="https://github.com/nix-community/nixos-anywhere">nixos-anywhere</a>.
</p>

<p align="center">
  <a href="https://github.com/grisetio/t3os-anywhere/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/grisetio/t3os-anywhere/ci.yml?branch=main&style=flat-square&label=CI&labelColor=090909&color=238636" alt="CI status"></a>
  <a href="src/t3os_anywhere/upstream.py"><img src="https://img.shields.io/badge/t3os-v0.0.4-762671?style=flat-square&labelColor=090909" alt="Pinned t3os release v0.0.4"></a>
  <a href="flake.nix"><img src="https://img.shields.io/badge/systems-linux%20%C2%B7%20darwin-30363d?style=flat-square&labelColor=090909" alt="Supported systems: Linux and macOS"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-30363d?style=flat-square&labelColor=090909" alt="MIT license"></a>
</p>

---

`t3os-anywhere` provisions dedicated Ubuntu 26.04 agent machines over SSH without USB sticks, monitors, or interactive boot menus. It keeps agents in direct ownership of a writable Ubuntu 26.04 machine with passwordless `sudo`, Bash, standard FHS, `apt-get`, and per-session X11/VNC screens (`t3os-space` and `desktop_mcp.py`), with zero container, hypervisor, immutable-root, or credential-broker layers between the agent and the machine.

This is an unofficial community project. It is not affiliated with or endorsed by Ping Labs, Canonical, or NixOS.

## What It Changes Over Upstream USB Installs

`t3os-anywhere` consumes pinned upstream `pingdotgg/t3os` release artifacts (`v0.0.4`, commit `dcbf156`) instead of forking the runtime. It replaces only the USB/Subiquity installer pipeline and fixes four remote/VPS blockers:

1. **Network capture and preservation:** Captures live interfaces, permanent MACs, MTU, VLANs, bonds, DNS, DHCP, static `/32` on-link IPv4 gateways, IPv6 `/128` link-local gateways, and RFC5549 IPv4-via-IPv6 next-hop routes over SSH before kexec. Carries that topology into both the rescue initrd and the installed Netplan/`systemd-networkd` config while disabling conflicting cloud-init network rendering on custom installs.
2. **Stock Ubuntu 26.04 LTS kernel by default:** Defaults to Ubuntu 26.04's `linux-image-generic` (Linux 7.0) on VPSes and VMs (`--kernel-profile lts`), keeping `--kernel-profile hardware-edge` opt-in for bare-metal mini-PCs that require Linux 7.3 drivers.
3. **Context-aware firewall and T3 binding:** Defaults to `--network-profile vps`, which drops blanket RFC1918/ULA ingress trust, blocks cloud metadata endpoints (`169.254.169.254` and `fd00:ec2::254`) unless `--allow-cloud-metadata` is set, installs `t3code.service` bound to loopback with `t3 service install` so T3 Code and VNC stay reachable only over Tailscale or SSH tunnel, and masks `t3os-wifi.service`, `avahi-daemon.service`, and `avahi-daemon.socket`. Use `--network-profile lan` for home or office mini-PCs.
4. **Safe disk targeting, native snapshots, and isolated T3 storage:** Addresses target disks strictly by `/dev/disk/by-id/*` (refusing multi-disk wipes unless `--disk` is explicitly passed), partitions hybrid GPT with BIOS boot (`ef02`) and EFI (`ef00`, `--removable`) GRUB installs matched by UUID, creates Btrfs `/` and `/home` with Snapper configs, a protected day-0 snapshot, pre/post `apt` snapshots, `t3os-rollback`, and FAT32-ESP boot-counted GRUB fallback to `@lkg`, while isolating `/var/lib/t3` on XFS (`reflink=1`, 32 to 128 GiB when VG free space after swap is at least 64 GiB) to protect T3 Code's SQLite database.

## CLI Reference

Install or run inside `nix develop` or via `nix run`:

### Inspect a target (read-only)

- `t3os-anywhere plan root@host --json` checks architecture, RAM, firmware, Secure Boot/lockdown, kexec availability, disks by-id, live network topology, and target egress reachability without modifying the machine.

### Provision a remote host over SSH

- `t3os-anywhere apply root@host --ssh-keys-file ~/.ssh/id_ed25519.pub` runs preflight, boots the pinned streaming kexec rescue initrd (with a dead-man reboot timer armed until immediately before the first destructive write), streams and SHA-256-verifies Ubuntu 26.04 + upstream `t3os`, injects a unique per-host Ed25519 SSH host key and secrets over SSH stdin, pins the host key locally, reboots, and runs the external verification gate.
- `t3os-anywhere apply --resume latest` reattaches to a detached remote worker if SSH drops mid-install.

Key options for `plan` and `apply`:

- `--port` (default: `22`) SSH port of the target machine.
- `--network-profile` (default: `vps`) firewall and T3 binding policy (`vps` or `lan`).
- `--kernel-profile` (default: `lts`) kernel selection (`lts` or `hardware-edge`).
- `--artifact-mode` (default: `cloudimg`) base rootfs source (`cloudimg` or `layer`).
- `--deadman-timeout` (default: `300`) seconds before the kexec rescue watchdog reboots to the untouched original OS if provisioning has not started.
- `--user` (default: `t3os`) login user created with passwordless `sudo`.
- `--hostname-prefix` (default: `t3os`) hostname prefix when `--hostname` is omitted.
- `--t3code-channel` (default: `stable`) T3 Code release channel (`stable`, `nightly`, or `preview`).
- `--state-dir` (default: `~/.local/state/t3os-anywhere`) local directory for plans, journals, and pinned host keys.
- `--disk` explicit `/dev/disk/by-id/...` target disk (required when more than one candidate disk is present).
- `--skip-kexec` install directly when the target is already booted into a memory-backed provider Rescue Mode.
- `--upload-artifacts` stream SHA-256-verified artifacts over SSH stdin when target egress is restricted.
- `--tailscale-authkey-file` inject a single-use Tailscale auth key or OAuth secret over SSH stdin into RAM after reboot and verify join status.
- `--allow-cloud-metadata` allow outbound requests to `169.254.169.254` and `fd00:ec2::254` under `--network-profile vps`.
- `--offline-firstboot` defer upstream first boot for offline or airgapped runs (explicitly reported as `installed_offline_deferred`).

### Verify an installed host

- `t3os-anywhere verify t3os@host --json` (alias `t3os-anywhere doctor t3os@host --json`) verifies pinned host key identity, changed boot ID, `/etc/t3os/build-id`, kernel profile, Snapper day-0 snapshot, real hardlink/reflink support, VPS firewall isolation and listening sockets, and upstream `t3os-doctor --json`.

### Build rescue initrd and cloud/Proxmox VM images

- `t3os-anywhere build-kexec --output t3os-kexec-initrd.img` builds the reproducible self-contained kexec rescue initrd layered over Canonical's Ubuntu 26.04 initrd (`--arch` (default: `amd64`), `--output` (default: `t3os-kexec-initrd.img`), `--cache-dir` (default: `~/.cache/t3os-anywhere`)).
- `t3os-anywhere build-image --output t3os-amd64.qcow2` builds a reusable cloud/Proxmox image with no baked secrets or SSH host keys and cloud-init key/hostname regeneration enabled (`--format` (default: `qcow2`), `--disk-size-gib` (default: `32`), `--arch` (default: `amd64`)).

### Run automated QEMU/KVM tests

- `t3os-anywhere vm-test --work-dir .run/t3os-vm` runs the QEMU/KVM scenario matrix (`uefi-dhcp`, `bios-static-slash32`, `ipv6-only`, `small-disk`, `large-disk`, `multi-disk-refusal`, `deadman-fallback`, `snapshot-rollback`, `cloud-image-clones`) and optional `--benchmark-sqlite` (`--work-dir` (default: `.run/t3os-vm`)).

## Development

Enter the Nix development shell with `direnv allow` or `nix develop` (or `nix develop .#vm` for QEMU/KVM and image-building tools), then run:

- `just format` formats Nix, Python, and shell files.
- `just lint` checks formatting, Python lint rules, GitHub Actions workflows, shell scripts, comment bans, and live CLI documentation checks.
- `just test` runs the unit test suite with concise output (`just test --verbose` for per-test output).
- `just check` runs all lint checks and unit tests.
- `just vm-test` runs the QEMU/KVM integration suite.

## Security and License

- Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
- Released under the [MIT License](LICENSE).
