set positional-arguments

shell_files := "find . -name '.?*' -prune -o -name '*.sh' -type f"

[private]
default:
    @just --list

[doc("Format Nix, Python and shell files and this Justfile")]
format:
    @alejandra --quiet .
    @ruff format --quiet .
    @{{ shell_files }} -exec shfmt -w -i 2 -ci {} +
    @just --fmt

[doc("Fail if a file is not formatted")]
format-check:
    @alejandra --check --quiet .
    @ruff format --check --quiet .
    @{{ shell_files }} -exec shfmt -d -i 2 -ci {} +
    @just --fmt --check

[doc("Fail on unused Nix bindings")]
deadnix:
    @deadnix --fail .

[doc("Run every linter: formatting, deadnix, Ruff, actionlint, ShellCheck, comments and docs")]
lint: format-check deadnix
    @ruff check --quiet .
    @actionlint .github/workflows/*.yml
    @{{ shell_files }} -exec shellcheck {} +
    @python3 scripts/check-comments.py
    @python3 scripts/check-docs.py

[doc("Run the unit tests (--verbose lists each test)")]
test *args:
    @PYTHONPATH=src:scripts python3 tests/run.py {{ args }}

[doc("Run every linter and the unit tests")]
check *args: lint (test args)

[doc("Run the QEMU/KVM scenarios in the vm dev shell")]
vm-test *args:
    @PYTHONPATH=src python3 -m t3os_anywhere vm-test "$@"

[doc("Verify and pin a t3os release: just bump, or just bump <version> (--no-default keeps the default, --check only reports)")]
bump *args:
    @python3 scripts/bump_upstream.py "$@"

[doc("Report what a pinned t3os release changes that the installer builds on (default: the default release and the one pinned before it)")]
upstream-diff version="" previous="":
    @python3 scripts/upstream_diff.py report --version "$1" --previous "$2"

[doc("Check every pinned URL and the contents of the default release (--all downloads the large files too)")]
verify-upstream *args:
    @python3 scripts/verify_upstream.py "$@"

[doc("Evaluate the flake for every system, then build this system's checks and packages")]
flake-check:
    nix flake check --no-build --all-systems --no-allow-import-from-derivation
    nix flake check

[doc("Run everything CI runs on this system")]
ci: check flake-check
