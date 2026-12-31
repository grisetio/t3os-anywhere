# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

## 0.3.0 - 2026-12-31

### Changed

- The default release is t3os `v0.0.9`.

## 0.2.0 - 2026-12-27

### Changed

- The default release is t3os `v0.0.8`.

## 0.1.0 - 2026-12-26

### Added

- Remote SSH provisioning (`plan`, `apply`, `verify` / `doctor`) for Ubuntu 26.04 `t3os` hosts without USB sticks, monitors, or interactive boot menus.
- Network topology capture and preservation across kexec and reboot, including DHCP, static `/32` on-link IPv4 gateways, IPv6 `/128` link-local gateways, VLANs, bonds, and RFC5549 routes.
- Hybrid BIOS/UEFI GPT partitioning by `/dev/disk/by-id/*`, Btrfs `/` and `/home` with Snapper day-0 and `apt` snapshots, `t3os-rollback`, boot-counted GRUB fallback to `@lkg`, and isolated XFS `/var/lib/t3` storage.
- VPS-safe firewall defaults blocking cloud metadata endpoints and binding T3 Code and VNC to loopback.
- Reproducible kexec rescue initrd builder (`build-kexec`), cloud/Proxmox image builder (`build-image`), and QEMU/KVM integration suite (`vm-test`).
- Versioned upstream release manifest (`src/t3os_anywhere/assets/releases.json`), `just bump`, `just upstream-diff`, `just verify-upstream`, hermetic Nix flake checks, and automated GitHub Actions workflows.
- The default release is t3os `v0.0.6`.
