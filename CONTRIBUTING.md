# Contributing

Enter the Nix development shell with `direnv allow` or `nix develop` to get every formatting, linting, and test tool. Use `nix develop .#vm` on Linux when running QEMU/KVM tests or building images.

## Commands

| Command | What it does |
|---|---|
| `just format` | Formats Nix, Python, shell scripts, and the `Justfile` |
| `just format-check` | Checks formatting without modifying files |
| `just deadnix` | Fails on unused Nix bindings |
| `just lint` | Runs formatting, `deadnix`, `ruff`, `actionlint`, `shellcheck`, comment checks, and live doc checks |
| `just test` | Runs the unit test suite (`just test --verbose` lists each test) |
| `just check` | Runs `just lint` and `just test` |
| `just flake-check` | Evaluates the flake across all systems and builds this system's checks and packages |
| `just ci` | Runs `just check` and `just flake-check` |
| `just vm-test` | Runs the QEMU/KVM scenario suite (requires `nix develop .#vm` on Linux with KVM) |
| `just bump` | Verifies the latest `pingdotgg/t3os` release and pins it in `src/t3os_anywhere/assets/releases.json` |
| `just upstream-diff` | Compares two pinned `t3os` releases across watched installer surfaces |
| `just verify-upstream` | Verifies pinned URLs and default release checksums (`--all` also verifies large images) |

## Code rules

- Comments in code are banned by `scripts/check-comments.py` (only line-1 `#!` shebangs and `tests/fixtures/` are exempt).
- Documentation files outside the allowlist (`README.md`, `AGENTS.md`, `SECURITY.md`, `CHANGELOG.md`, `CONTRIBUTING.md`) are rejected by `scripts/check-docs.py`. Put transient build specs in gitignored `.work/<task>/`.
- Every CLI subcommand, flag, default, `just` recipe, and pinned `t3os` version cited in documentation is checked against live code in CI.

## Pinning upstream `t3os` releases

`src/t3os_anywhere/assets/releases.json` is the single source of truth for pinned `pingdotgg/t3os` releases and Ubuntu 26.04 artifacts.

- `just bump` verifies a new upstream release (including `VERSION`, `t3os.tar.gz.sha256`, and release asset digests), adds it to `releases.json`, and updates README citations. Earlier pinned entries are never mutated.
- `.github/workflows/update.yml` runs every six hours to open an update pull request when a new `pingdotgg/t3os` tag ships.
- `.github/workflows/verify-upstream.yml` verifies pinned URLs and checksums and smoke-tests `build-kexec`.
- `.github/workflows/upstream-diff.yml` compares the newly pinned default release with the previous default on `main` and opens an issue if watched upstream files change.

## Cutting releases

`.github/workflows/release.yml` manages versioned tags and GitHub Releases from `CHANGELOG.md`:

- **Minor release on a new default `t3os`:** After `Verify upstream` passes on `main` for a newer pinned `t3os` release, the `prepare` job opens a pull request dating `## Unreleased` in `CHANGELOG.md` and bumping `src/t3os_anywhere/__init__.py`.
- **Manual or patch release:** Open a pull request adding a dated heading (`## X.Y.Z - YYYY-MM-DD`) under `## Unreleased` and matching `__version__` in `src/t3os_anywhere/__init__.py`.
- When a new dated heading reaches `main`, the `tag` job pushes an annotated `vX.Y.Z` tag and creates the matching GitHub Release.

## Repository settings for automation

The `update.yml` and `release.yml` workflows optionally authenticate with a repository-scoped GitHub App via `BUMP_APP_ID` and `BUMP_APP_PRIVATE_KEY` (`contents: write`, `pull_requests: write`), enabling pull requests to trigger CI and auto-merge cleanly. Without those secrets, workflows fall back to `GITHUB_TOKEN` (which requires enabling "Allow GitHub Actions to create and approve pull requests" in repository settings).
