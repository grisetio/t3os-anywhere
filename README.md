# t3os-anywhere

Remote SSH installer for [t3os](https://github.com/pingdotgg/t3os) inspired by [nixos-anywhere](https://github.com/nix-community/nixos-anywhere).

`t3os-anywhere` provisions dedicated Ubuntu 26.04 agent machines over SSH without USB sticks, monitors, or interactive boot menus. It preserves static and cloud networking on VPSes, keeps agents in direct ownership of a writable Ubuntu 26.04 system, adds native filesystem snapshots for rollback, and verifies every install with `t3os-doctor` before reporting success.

This is an unofficial community project. It is not affiliated with or endorsed by Ping Labs, Canonical, or NixOS.

## Status

Repository bootstrapped. The installer implementation is in progress.

## Development

Enter the Nix development shell with `direnv allow` or `nix develop`, then run:

- `just format` formats Nix, Python, and shell files.
- `just lint` checks formatting, Python lint rules, GitHub Actions workflows, shell scripts, comment bans, and documentation links.
- `just test` runs the test suite with concise output (`just test --verbose` for per-test output).
- `just check` runs all lint checks and tests.

## Security and License

- Report vulnerabilities privately via [SECURITY.md](SECURITY.md).
- Released under the [MIT License](LICENSE).
