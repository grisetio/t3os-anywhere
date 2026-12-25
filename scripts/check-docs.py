#!/usr/bin/env python3
from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys

SKIP_DIRS = {".git", ".direnv", ".run", ".work", "__pycache__"}
ALLOWED_MD = {"README.md", "AGENTS.md", "SECURITY.md", "CHANGELOG.md"}
FIXTURE_PARTS = ("tests", "fixtures")
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
JUST_CMD_RE = re.compile(r"`just\s+([a-zA-Z0-9_-]+)(?:\s+[^`]*)?`")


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

    return errors


def main(argv: list[str]) -> int:
    root = pathlib.Path(argv[1]).resolve() if len(argv) > 1 else pathlib.Path.cwd()
    errors = check_root(root)
    for err in errors:
        print(err, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
