#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys
from typing import Any

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from bump_upstream import (
    PINS_PATH,
    expected_citation,
    find_citations,
    shields_badge_value,
)
from release import (
    CHANGELOG,
    VERSION_FILE,
    ReleaseError,
    check_package_version,
    parse_changelog,
)

from t3os_anywhere.upstream import ArtifactError, parse_pins

SKIP_DIRS = {".git", ".direnv", ".run", ".work", "__pycache__"}
ALLOWED_MD = {
    "README.md",
    "AGENTS.md",
    "SECURITY.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
}
COMMAND_DOCS = ("README.md", "CONTRIBUTING.md", "AGENTS.md", "SECURITY.md")
FIXTURE_PARTS = ("tests", "fixtures")
LINK_RE = re.compile(r'\[[^\]]*\]\(([^)]+)\)|(?:href|src)="([^"]+)"')
FENCE_RE = re.compile(r"^[ \t]*(```+)[^\n]*\n(.*?)^[ \t]*\1", re.MULTILINE | re.DOTALL)
SPAN_RE = re.compile(r"`([^`\n]+)`")
JUST_CMD_RE = re.compile(r"(?:^|[\s;|&])just\s+([a-zA-Z0-9_][\w-]*)([^;|&]*)")
CLI_CMD_RE = re.compile(
    r"(?:nix run \S+ --|(?:^|[\s;|&])(?:\./\S*/)?t3os-anywhere)\s+([^\s;|&][^;|&]*)"
)
FLAG_DEFAULT_RE = re.compile(
    r"`(--[a-z0-9][a-z0-9-]*)`(?:\s+`[^`]+`)?\s*\(default:\s*`([^`]+)`\)"
)
FLAG_TOKEN_RE = re.compile(r"--[a-z0-9][a-z0-9-]*")
DYNAMIC_SHIELDS_RE = re.compile(
    r"https?://img\.shields\.io/(?:github/(?:actions/)?workflow/status/|badge/dynamic/)[^\s\"')>]*",
    re.IGNORECASE,
)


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


def code_snippets(text: str) -> list[str]:
    fenced = [
        line
        for match in FENCE_RE.finditer(text)
        for line in match.group(2).replace("\\\n", " ").splitlines()
    ]
    return fenced + SPAN_RE.findall(FENCE_RE.sub("", text))


def cited_flags(arguments: str) -> list[str]:
    return [
        token.split("=", 1)[0]
        for token in arguments.split()
        if re.match(r"--[a-z0-9]", token)
    ]


def read_just_recipes(root: pathlib.Path) -> dict[str, dict[str, Any]]:
    justfile = root / "Justfile"
    if not justfile.exists():
        return {}
    proc = subprocess.run(
        ["just", "--justfile", str(justfile), "--dump", "--dump-format", "json"],
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(proc.stdout)["recipes"]


def recipe_flags(
    root: pathlib.Path, recipes: dict[str, dict[str, Any]], name: str
) -> set[str]:
    flags: set[str] = set()
    for line in recipes[name]["body"]:
        command = "".join(
            part if isinstance(part, str) else "--help" for part in line
        ).replace('"$@"', "--help")
        if [["variable", "args"]] in line or '"$@"' in str(line):
            shown = subprocess.run(
                ["sh", "-c", command.removeprefix("@")],
                cwd=root,
                capture_output=True,
                text=True,
                check=True,
            )
            flags.update(FLAG_TOKEN_RE.findall(shown.stdout))
    for dependency in recipes[name]["dependencies"]:
        if dependency["arguments"]:
            flags |= recipe_flags(root, recipes, dependency["recipe"])
    return flags


def check_recipes(
    root: pathlib.Path, doc: str, text: str, recipes: dict[str, dict[str, Any]]
) -> list[str]:
    errors: list[str] = []
    for snippet in code_snippets(text):
        for match in JUST_CMD_RE.finditer(snippet):
            name, arguments = match.groups()
            if name not in recipes:
                errors.append(
                    f"{doc}: cites 'just {name}' which is not defined in Justfile "
                    f"(available: {sorted(recipes)})"
                )
                continue
            cited = cited_flags(arguments)
            known = recipe_flags(root, recipes, name) if cited else set()
            errors.extend(
                f"{doc}: cites unknown flag '{flag}' for 'just {name}'"
                for flag in cited
                if flag not in known
            )
    return errors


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


def check_cli_commands(
    doc: str, text: str, spec: dict[str, Any]
) -> tuple[list[str], set[str]]:
    subcommands: dict[str, dict[str, Any]] = spec["subcommands"]
    alias_map = {
        alias: name
        for name, info in subcommands.items()
        for alias in (name, *info.get("aliases", []))
    }
    errors: list[str] = []
    cited: set[str] = set()
    for snippet in code_snippets(text):
        for match in CLI_CMD_RE.finditer(snippet):
            first, _, arguments = match.group(1).partition(" ")
            if first in ("--version", "--help", "-h"):
                continue
            canonical = alias_map.get(first)
            if canonical is None:
                errors.append(
                    f"{doc}: cites unknown subcommand 't3os-anywhere {first}' "
                    f"(available: {sorted(alias_map)})"
                )
                continue
            cited.add(canonical)
            valid_flags = set(subcommands[canonical]["flags"]) | {"--help"}
            errors.extend(
                f"{doc}: cites unknown flag '{flag}' for 't3os-anywhere {first}'"
                for flag in cited_flags(arguments)
                if flag not in valid_flags
            )
    return errors, cited


def check_cli_docs(text: str, spec: dict[str, Any]) -> list[str]:
    errors, cited = check_cli_commands("README.md", text, spec)
    subcommands: dict[str, dict[str, Any]] = spec["subcommands"]
    all_flags: dict[str, set[str]] = {}
    for info in subcommands.values():
        for flag, fspec in info.get("flags", {}).items():
            all_flags.setdefault(flag, set()).add(format_default(fspec["default"]))

    errors.extend(
        f"README.md: does not document CLI subcommand 't3os-anywhere {name}'"
        for name in sorted(set(subcommands) - cited)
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


def check_links(root: pathlib.Path, doc: str, text: str) -> list[str]:
    errors: list[str] = []
    for match in LINK_RE.finditer(text):
        target = (match.group(1) or match.group(2)).strip()
        if target.startswith(("http://", "https://", "mailto:", "#")):
            continue
        clean = target.split("#", 1)[0]
        if clean and not (root / clean).exists():
            errors.append(f"{doc}: broken relative link '{target}'")
    return errors


def check_badges(readme: str) -> list[str]:
    errors: list[str] = []
    for match in DYNAMIC_SHIELDS_RE.finditer(readme):
        line = readme.count("\n", 0, match.start()) + 1
        errors.append(
            f"README.md:{line}: uses dynamic shields.io badge '{match.group(0)}'; "
            "use GitHub native workflow badges or static shields.io badges instead"
        )
    return errors


def check_pins(root: pathlib.Path, readme: str) -> list[str]:
    path = root / PINS_PATH
    if not path.is_file():
        return []
    text = path.read_text(encoding="utf-8")
    try:
        pins = parse_pins(text)
    except ArtifactError as error:
        return [f"{PINS_PATH}: {error}"]
    errors: list[str] = []
    if text != json.dumps(json.loads(text), indent=2) + "\n":
        errors.append(f"{PINS_PATH}: is not formatted the way 'just bump' writes it")
    citations = find_citations(readme)
    if not any(cited.kind == "badge" for cited in citations):
        errors.append(
            f"README.md: missing static t3os release badge for "
            f"{shields_badge_value(pins.default)}"
        )
    for cited in citations:
        expected = expected_citation(cited, pins)
        if cited.value != expected:
            line = readme.count("\n", 0, cited.start) + 1
            errors.append(
                f"README.md:{line}: cites the t3os {cited.kind} {cited.value}, but "
                f"{PINS_PATH.name} has {expected}; run 'just bump {pins.default}'"
            )
    return errors


def check_changelog(root: pathlib.Path) -> list[str]:
    changelog, package = root / CHANGELOG, root / VERSION_FILE
    if not changelog.is_file():
        return []
    text = changelog.read_text(encoding="utf-8")
    try:
        if package.is_file():
            check_package_version(text, package.read_text(encoding="utf-8"))
        else:
            parse_changelog(text)
    except ReleaseError as error:
        return [str(error)]
    return []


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

    recipes = read_just_recipes(root)
    spec = load_cli_spec(root)
    for doc in sorted(ALLOWED_MD):
        if not (root / doc).is_file():
            continue
        text = (root / doc).read_text(encoding="utf-8")
        errors.extend(check_links(root, doc, text))
        if doc in COMMAND_DOCS:
            errors.extend(check_recipes(root, doc, text, recipes))
        if spec is not None and doc in COMMAND_DOCS:
            errors.extend(
                check_cli_docs(text, spec)
                if doc == "README.md"
                else check_cli_commands(doc, text, spec)[0]
            )
    readme_text = readme.read_text(encoding="utf-8")
    errors.extend(check_badges(readme_text))
    errors.extend(check_pins(root, readme_text))
    errors.extend(check_changelog(root))

    return errors


def main(argv: list[str]) -> int:
    root = pathlib.Path(argv[1]).resolve() if len(argv) > 1 else pathlib.Path.cwd()
    errors = check_root(root)
    for err in errors:
        print(err, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
