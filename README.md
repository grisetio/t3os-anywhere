<p align="center">
  <a href="https://raw.githubusercontent.com/grisetio/t3os-anywhere/assets/t3os-anywhere.webp#gh-dark-mode-only"><img src="https://raw.githubusercontent.com/grisetio/t3os-anywhere/assets/t3os-anywhere.webp#gh-dark-mode-only" alt="Steel pin matrix springing into luminous pink t3" width="160"></a><a href="https://raw.githubusercontent.com/grisetio/t3os-anywhere/assets/t3os-anywhere-light.webp#gh-light-mode-only"><img src="https://raw.githubusercontent.com/grisetio/t3os-anywhere/assets/t3os-anywhere-light.webp#gh-light-mode-only" alt="Steel pin matrix springing into luminous pink t3" width="160"></a>
</p>

<p align="center">
  <a href="https://raw.githubusercontent.com/grisetio/t3os-anywhere/assets/t3os-anywhere-wordmark-dark.svg#gh-dark-mode-only"><img src="https://raw.githubusercontent.com/grisetio/t3os-anywhere/assets/t3os-anywhere-wordmark-dark.svg#gh-dark-mode-only" alt="t3os-anywhere" width="340"></a><a href="https://raw.githubusercontent.com/grisetio/t3os-anywhere/assets/t3os-anywhere-wordmark-light.svg#gh-light-mode-only"><img src="https://raw.githubusercontent.com/grisetio/t3os-anywhere/assets/t3os-anywhere-wordmark-light.svg#gh-light-mode-only" alt="t3os-anywhere" width="340"></a>
</p>

<p align="center">
  Remote SSH installer for <a href="https://github.com/pingdotgg/t3os">t3os</a>, inspired by <a href="https://github.com/nix-community/nixos-anywhere">nixos-anywhere</a>.
</p>

<p align="center">
  <a href="https://github.com/grisetio/t3os-anywhere/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/grisetio/t3os-anywhere/ci.yml?branch=main&style=flat-square&label=CI&labelColor=090909&color=238636" alt="CI status"></a>
  <a href="https://github.com/grisetio/t3os-anywhere/actions/workflows/verify-upstream.yml"><img src="https://img.shields.io/github/actions/workflow/status/grisetio/t3os-anywhere/verify-upstream.yml?branch=main&style=flat-square&label=verify%20upstream&labelColor=090909&color=238636" alt="Verify upstream status"></a>
  <a href="src/t3os_anywhere/assets/releases.json"><img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2Fgrisetio%2Ft3os-anywhere%2Fmain%2Fsrc%2Ft3os_anywhere%2Fassets%2Freleases.json&query=%24.default&prefix=v&label=t3os&style=flat-square&labelColor=090909&color=c829a8" alt="Pinned t3os release"></a>
  <a href="#platforms"><img src="https://img.shields.io/badge/systems-linux%20%C2%B7%20darwin-30363d?style=flat-square&labelColor=090909" alt="Supported systems: Linux and macOS"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-30363d?style=flat-square&labelColor=090909" alt="MIT license"></a>
</p>

---

## Quick start

`t3os-anywhere` is a zero-dependency Python 3.12+ CLI. Run it directly with [uv](https://docs.astral.sh/uv/) (or install via `pipx` / `pip`, no Nix required):

Inspect a target host without modifying it:

```sh
uvx --from git+https://github.com/grisetio/t3os-anywhere t3os-anywhere plan root@host --json
```

Install `t3os` over SSH onto a Linux VPS or mini-PC:

```sh
uvx --from git+https://github.com/grisetio/t3os-anywhere t3os-anywhere apply root@host --ssh-keys-file ~/.ssh/id_ed25519.pub
```

Verify an installed host after reboot:

```sh
uvx --from git+https://github.com/grisetio/t3os-anywhere t3os-anywhere verify t3os@host --json
```

Or run via Nix:

```sh
nix run github:grisetio/t3os-anywhere -- plan root@host --json
```

To pin a tagged release instead of `main`, append `@v0.1.0` for `uvx` (`git+https://github.com/grisetio/t3os-anywhere@v0.1.0`) or `/v0.1.0` for Nix (`github:grisetio/t3os-anywhere/v0.1.0`). Without flakes, build from a checkout with `nix-build default.nix`.

`t3os-anywhere` installs pinned upstream [t3os](https://github.com/pingdotgg/t3os) (`v0.0.6`, commit `808d723`) onto a writable Ubuntu 26.04 machine over SSH without USB sticks, monitors, or interactive boot menus. Agents keep passwordless `sudo`, Bash, `apt-get`, and per-session X11/VNC screens (`t3os-space` and `desktop_mcp.py`) directly on the host.

This is an unofficial community project. It is not affiliated with or endorsed by Ping Labs, Canonical, or NixOS.

## Platforms

| Role | System | Support |
|---|---|---|
| Operator CLI | `x86_64-linux`, `aarch64-linux` | Full CLI: `plan`, `apply`, `verify`, `build-kexec`, `build-image`, and `vm-test` |
| Operator CLI | `aarch64-darwin` | Remote SSH CLI: `plan`, `apply`, and `verify` |
| Target host | `x86_64` (`amd64`) Linux | Verified end-to-end target (UEFI and BIOS, DHCP, static `/32`, and IPv6-only) |

## What changes over a USB install

`t3os-anywhere` consumes pinned upstream `pingdotgg/t3os` release artifacts instead of forking the runtime. It replaces only the USB/Subiquity installer pipeline and solves four remote provisioning gaps:

1. **Network capture and preservation:** Captures live interfaces, permanent MACs, MTU, VLANs, bonds, DNS, DHCP, static `/32` on-link IPv4 gateways, IPv6 `/128` link-local gateways, and RFC5549 IPv4-via-IPv6 routes over SSH before kexec. Carries that topology into the rescue initrd and the installed Netplan/`systemd-networkd` config while disabling conflicting cloud-init network rendering.
2. **Stock Ubuntu 26.04 LTS kernel by default:** Installs Ubuntu 26.04's `linux-image-generic` (Linux 7.0) on VPSes and VMs (`--kernel-profile lts`), keeping `--kernel-profile hardware-edge` opt-in for bare-metal mini-PCs that need Linux 7.3 drivers.
3. **VPS-safe firewall and loopback T3 binding:** Defaults to `--network-profile vps`, which drops blanket RFC1918/ULA ingress trust, rejects cloud metadata endpoints (`169.254.169.254` and `fd00:ec2::254`) unless `--allow-cloud-metadata` is set, binds `t3code.service` and VNC to loopback so they stay reachable only over Tailscale or SSH tunnel, and masks `t3os-wifi.service`, `avahi-daemon.service`, and `avahi-daemon.socket`. Pass `--network-profile lan` for home or office mini-PCs.
4. **Safe disk targeting, Btrfs snapshots, and isolated T3 storage:** Targets disks strictly by `/dev/disk/by-id/*` (refusing multi-disk wipes unless `--disk` is explicit), partitions hybrid GPT with BIOS (`ef02`) and EFI (`ef00`, `--removable`) GRUB installs matched by UUID, configures Btrfs `/` and `/home` with Snapper, a protected day-0 snapshot, pre/post `apt` snapshots, `t3os-rollback`, and FAT32-ESP boot-counted GRUB fallback to `@lkg`, and isolates `/var/lib/t3` on XFS (`reflink=1`, 32 to 128 GiB when volume-group free space after swap is at least 64 GiB) to protect T3 Code's SQLite database.

## CLI reference

### Inspect a target (read-only)

- `t3os-anywhere plan root@host --json` inspects architecture, RAM, firmware, Secure Boot/lockdown, kexec support, disks by-id, live network topology, and artifact egress reachability without modifying the host.

### Provision a remote host over SSH

- `t3os-anywhere apply root@host --ssh-keys-file ~/.ssh/id_ed25519.pub` runs preflight, boots the pinned kexec rescue initrd (armed with a dead-man reboot watchdog until immediately before the first destructive write), streams and SHA-256-verifies Ubuntu 26.04 and upstream `t3os`, injects a unique Ed25519 SSH host key and secrets over SSH stdin, pins the host key locally, reboots, and runs the external verification gate.
- `t3os-anywhere apply --resume latest` reattaches to a detached remote install worker if SSH drops mid-run.

Key options for `plan` and `apply`:

- `--port` (default: `22`) SSH port of the target host.
- `--network-profile` (default: `vps`) firewall and T3 binding policy (`vps` or `lan`).
- `--kernel-profile` (default: `lts`) kernel selection (`lts` or `hardware-edge`).
- `--artifact-mode` (default: `cloudimg`) base rootfs source (`cloudimg` or `layer`).
- `--deadman-timeout` (default: `300`) seconds before the rescue watchdog reboots into the untouched original OS if provisioning has not started.
- `--user` (default: `t3os`) login user created with passwordless `sudo`.
- `--hostname-prefix` (default: `t3os`) hostname prefix when `--hostname` is omitted.
- `--t3code-channel` (default: `stable`) T3 Code release channel (`stable`, `nightly`, or `preview`).
- `--state-dir` (default: `~/.local/state/t3os-anywhere`) local directory for saved plans, journals, and pinned host keys.
- `--disk` explicit `/dev/disk/by-id/...` target disk (required when multiple candidate disks exist).
- `--skip-kexec` install directly when the host is already booted into a memory-backed provider Rescue Mode.
- `--upload-artifacts` stream SHA-256-verified artifacts over SSH stdin when target egress is restricted.
- `--tailscale-authkey-file` inject a single-use Tailscale auth key or OAuth secret over SSH stdin into RAM after reboot and verify join status.
- `--allow-cloud-metadata` permit outbound requests to `169.254.169.254` and `fd00:ec2::254` under `--network-profile vps`.
- `--offline-firstboot` defer upstream first boot for offline or airgapped runs (reported as `installed_offline_deferred`).

### Verify an installed host

- `t3os-anywhere verify t3os@host --json` (alias `t3os-anywhere doctor t3os@host --json`) checks pinned host-key identity, changed boot ID, `/etc/t3os/build-id`, kernel profile, protected day-0 snapshot, hardlink/reflink support, VPS firewall and listening sockets, and upstream `t3os-doctor --json`.

### Build rescue initrd and cloud/Proxmox images

- `t3os-anywhere build-kexec --output t3os-kexec-initrd.img` builds the reproducible self-contained kexec rescue initrd layered over Canonical's Ubuntu 26.04 initrd (`--arch` (default: `amd64`), `--output` (default: `t3os-kexec-initrd.img`), `--cache-dir` (default: `~/.cache/t3os-anywhere`)).
- `t3os-anywhere build-image --output t3os-amd64.qcow2` builds a reusable cloud or Proxmox image with no baked secrets or SSH host keys and cloud-init regeneration enabled (`--format` (default: `qcow2`), `--disk-size-gib` (default: `32`), `--arch` (default: `amd64`)).

### Run automated QEMU/KVM tests

- `t3os-anywhere vm-test --work-dir .run/t3os-vm` runs the QEMU/KVM scenario matrix (`uefi-dhcp`, `bios-static-slash32`, `ipv6-only`, `small-disk`, `large-disk`, `multi-disk-refusal`, `deadman-fallback`, `snapshot-rollback`, `cloud-image-clones`) and optional `--benchmark-sqlite` (`--work-dir` (default: `.run/t3os-vm`)).

## Development

Enter the Nix development shell with `direnv allow` or `nix develop` (use `nix develop .#vm` for QEMU/KVM and image tools), then run `just check` or `just ci`. See [CONTRIBUTING.md](CONTRIBUTING.md) for the full recipe list, upstream pinning workflow (`just bump`, `just upstream-diff`, `just verify-upstream`), and release process.

## Security and license

- Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
- Release history lives in [CHANGELOG.md](CHANGELOG.md).
- Released under the [MIT License](LICENSE).
