#!/usr/bin/env python3
from __future__ import annotations

import io
import os
import pathlib
import sys
import tokenize

SKIP_DIRS = {".git", ".direnv", ".run", ".work", "__pycache__"}
FIXTURE_PARTS = ("tests", "fixtures")
CODE_EXTENSIONS = {".py", ".sh", ".nix", ".yml", ".yaml"}
CODE_FILENAMES = {"Justfile"}


def is_fixture(rel: pathlib.Path) -> bool:
    return rel.parts[: len(FIXTURE_PARTS)] == FIXTURE_PARTS


def is_code_file(path: pathlib.Path) -> bool:
    return path.name in CODE_FILENAMES or path.suffix in CODE_EXTENSIONS


def find_python_comments(text: str) -> list[int]:
    lines: list[int] = []
    tokens = tokenize.generate_tokens(io.StringIO(text).readline)
    for tok_type, tok_str, (line_no, col_no), _, _ in tokens:
        if tok_type == tokenize.COMMENT:
            if line_no == 1 and col_no == 0 and tok_str.startswith("#!"):
                continue
            lines.append(line_no)
    return lines


def find_hash_comments(text: str, allow_shebang: bool) -> list[int]:
    lines: list[int] = []
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        if allow_shebang and line_no == 1 and raw_line.startswith("#!"):
            continue
        in_single = False
        in_double = False
        escaped = False
        for idx, ch in enumerate(raw_line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_double:
                escaped = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
                continue
            if ch == '"' and not in_single:
                in_double = not in_double
                continue
            if (
                ch == "#"
                and not in_single
                and not in_double
                and (idx == 0 or raw_line[idx - 1].isspace())
            ):
                lines.append(line_no)
                break
    return lines


def find_nix_comments(text: str) -> list[int]:
    lines: list[int] = []
    in_double = False
    in_indented = False
    escaped = False
    in_block = False
    line_no = 1
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "\n":
            line_no += 1
            escaped = False
            i += 1
            continue
        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                i += 2
                continue
            i += 1
            continue
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            i += 1
            continue
        if in_indented:
            if ch == "'" and nxt == "'":
                in_indented = False
                i += 2
                continue
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "'" and nxt == "'":
            in_indented = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            lines.append(line_no)
            in_block = True
            i += 2
            continue
        if ch == "#":
            lines.append(line_no)
            while i < n and text[i] != "\n":
                i += 1
            continue
        i += 1
    return sorted(set(lines))


def check_file(path: pathlib.Path) -> list[int]:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".py":
        return find_python_comments(text)
    if path.suffix == ".nix":
        return find_nix_comments(text)
    return find_hash_comments(text, allow_shebang=path.suffix == ".sh")


def iter_repo_files(root: pathlib.Path) -> list[pathlib.Path]:
    found: list[pathlib.Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        base = pathlib.Path(dirpath)
        for name in sorted(filenames):
            path = base / name
            rel = path.relative_to(root)
            if is_fixture(rel) or not is_code_file(path):
                continue
            found.append(path)
    return found


def check_root(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    for path in iter_repo_files(root):
        rel = path.relative_to(root)
        for line_no in check_file(path):
            errors.append(
                f"{rel}:{line_no}: comment found; remove comment and encode invariants in code, names, types, lints, or tests"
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
