#!/usr/bin/env python3
from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys
from typing import Any

SKIP_DIRS = {".git", ".direnv", ".run", ".work", "__pycache__"}
ALLOWED_MD = {"README.md", "AGENTS.md", "SECURITY.md", "CHANGELOG.md"}
FIXTURE_PARTS = ("tests", "fixtures")
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
JUST_CMD_RE = re.compile(r"`just\s+([a-zA-Z0-9_-]+)(?:\s+[^`]*)?`")
CLI_CMD_RE = re.compile(r"`t3os-anywhere\s+([^`]+)`")
FLAG_DEFAULT_RE = re.compile(
    r"`(--[a-z0-9][a-z0-9-]*)`(?:\s+`[^`]+`)?\s*\(default:\s*`([^`]+)`\)"
)
FLAG_TOKEN_RE = re.compile(r"--[a-z0-9][a-z0-9-]*")


def iter_markdown_files(root: pathlib.Path) -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        base = pathlib.Path(dirpath)
        for name in sorted(filenames):
            if not name.endswith(".md"):
                continue
            path = base / name
            rel = path.relative_to(root)
            if rel.parts[: len(FIXTURE_PARTS)] == FIXTURE_PARTS:
                continue
            found.append(rel)
    return found


def read_just_recipes(root: pathlib.Path) -> set[str]:
    justfile = root / "Justfile"
    if not justfile.exists():
        return set()
    proc = subprocess.run(
        ["just", "--justfile", str(justfile), "--summary"],
        capture_output=True,
        text=True,
        check=True,
    )
    return set(proc.stdout.split())


def load_cli_spec(root: pathlib.Path) -> dict[str, Any] | None:
    cli_path = root / "src" / "t3os_anywhere" / "cli.py"
    if not cli_path.is_file():
        return None
    src_dir = str(root / "src")
    added = src_dir not in sys.path
    if added:
        sys.path.insert(0, src_dir)
    try:
        from t3os_anywhere.cli import get_cli_spec

        return get_cli_spec()
    finally:
        if added and src_dir in sys.path:
            sys.path.remove(src_dir)


def format_default(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def check_cli_docs(text: str, spec: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    subcommands: dict[str, dict[str, Any]] = spec["subcommands"]
    alias_map: dict[str, str] = {}
    all_flags: dict[str, set[str]] = {}
    for name, info in subcommands.items():
        alias_map[name] = name
        for alias in info.get("aliases", []):
            alias_map[alias] = name
        for flag, fspec in info.get("flags", {}).items():
            all_flags.setdefault(flag, set()).add(format_default(fspec["default"]))

    cited_subcommands: set[str] = set()
    for match in CLI_CMD_RE.finditer(text):
        tokens = match.group(1).split()
        if not tokens:
            continue
        first = tokens[0]
        if first in ("--version", "--help", "-h"):
            continue
        canonical = alias_map.get(first)
        if canonical is None:
            errors.append(
                f"README.md: cites unknown subcommand 't3os-anywhere {first}' "
                f"(available: {sorted(alias_map)})"
            )
            continue
        cited_subcommands.add(canonical)
        valid_flags = set(subcommands[canonical]["flags"]) | {"--help"}
        for tok in tokens[1:]:
            if tok.startswith("--"):
                flag = tok.split("=", 1)[0]
                if flag not in valid_flags:
                    errors.append(
                        f"README.md: cites unknown flag '{flag}' for 't3os-anywhere {first}'"
                    )

    for name in sorted(subcommands):
        if name not in cited_subcommands:
            errors.append(
                f"README.md: does not document CLI subcommand 't3os-anywhere {name}'"
            )

    for match in FLAG_DEFAULT_RE.finditer(text):
        flag, documented = match.group(1), match.group(2)
        if flag not in all_flags:
            errors.append(f"README.md: documents unknown CLI flag '{flag}'")
            continue
        if documented not in all_flags[flag]:
            errors.append(
                f"README.md: default '{documented}' for '{flag}' does not match "
                f"live CLI default(s) {sorted(all_flags[flag])}"
            )

    return errors


def check_root(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    for rel in iter_markdown_files(root):
        if rel.as_posix() not in ALLOWED_MD:
            errors.append(
                f"{rel.as_posix()}: markdown file outside allowlist {sorted(ALLOWED_MD)}; delete it or move transient notes to .work/"
            )

    readme = root / "README.md"
    if not readme.exists():
        errors.append("README.md: missing root README.md")
        return errors

    text = readme.read_text(encoding="utf-8")
    for match in LINK_RE.finditer(text):
        target = match.group(1).strip()
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        clean = target.split("#", 1)[0]
        if clean and not (root / clean).exists():
            errors.append(f"README.md: broken relative link '{target}'")

    recipes = read_just_recipes(root)
    for match in JUST_CMD_RE.finditer(text):
        recipe = match.group(1)
        if recipe not in recipes:
            errors.append(
                f"README.md: cites 'just {recipe}' which is not defined in Justfile (available: {sorted(recipes)})"
            )

    spec = load_cli_spec(root)
    if spec is not None:
        errors.extend(check_cli_docs(text, spec))

    return errors


def main(argv: list[str]) -> int:
    root = pathlib.Path(argv[1]).resolve() if len(argv) > 1 else pathlib.Path.cwd()
    errors = check_root(root)
    for err in errors:
        print(err, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
