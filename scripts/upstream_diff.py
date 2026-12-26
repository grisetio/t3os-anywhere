#!/usr/bin/env python3
from __future__ import annotations

import argparse
import fnmatch
import json
import sys
import tarfile
import tempfile
from difflib import unified_diff
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from bump_upstream import (
    PINS_PATH,
    ROOT,
    UPSTREAM_REPO,
    BumpError,
    extract_tarball,
    fetch_asset,
    parse_version,
    release_metadata,
)

from t3os_anywhere.upstream import (
    PACKAGE_LIST_NAME,
    TARBALL_NAME,
    ArtifactError,
    Pins,
    parse_pins,
)

UPSTREAM = f"https://github.com/{UPSTREAM_REPO}"
PACKAGES = (
    *("linux-*", "grub*", "efibootmgr", "openssh-server", "nftables", "systemd*"),
    *("lvm2", "btrfs-progs", "xfsprogs", "snapper", "netplan*", "cloud-init"),
    *("chrony", "tigervnc*", "openbox", "xdotool", "x11-*", "tailscale"),
)


class Surface(NamedTuple):
    title: str
    ours: str
    patterns: tuple[str, ...]


ROOTFS = "stick/root"
SURFACES = (
    Surface(
        "SSH",
        "configure_user in target_worker.sh",
        (f"{ROOTFS}/etc/ssh/*", f"{ROOTFS}/etc/sudoers.d/*"),
    ),
    Surface(
        "systemd units and tmpfiles",
        "configure_units in target_worker.sh",
        (f"{ROOTFS}/etc/systemd/*", f"{ROOTFS}/etc/tmpfiles.d/*"),
    ),
    Surface(
        "First boot and installer steps",
        "target_worker.sh and FIRSTBOOT_STEPS in verifier.py",
        (
            f"{ROOTFS}/usr/local/sbin/*",
            f"{ROOTFS}/usr/local/lib/t3os/*.sh",
            f"{ROOTFS}/etc/cloud/*",
            f"{ROOTFS}/etc/apt/*",
            "stick/late.sh",
            "stick/layer.sh",
            "stick/install-linux-user.sh",
        ),
    ),
    Surface(
        "Firewall", "render_firewall in profiles.py", (f"{ROOTFS}/etc/t3os/*.nft",)
    ),
    Surface(
        "Doctor", "check_doctor and check_desktop in verifier.py", ("bin/t3os-doctor",)
    ),
    Surface(
        "Agent screens",
        "DESKTOP_SCRIPT in installer.py and desktop_finish.sh",
        (
            "stick/desktop.sh",
            f"{ROOTFS}/usr/local/bin/t3os-space",
            f"{ROOTFS}/usr/local/lib/t3os/desktop_mcp.py",
        ),
    ),
    Surface(
        "Agent instructions",
        "AGENTS_VPS_PATCH in profiles.py",
        (f"{ROOTFS}/etc/t3os/AGENTS.md",),
    ),
)


class UpstreamDiffError(Exception):
    pass


class Release(NamedTuple):
    version: str
    assets: frozenset[str]
    files: dict[str, bytes]
    packages: dict[str, str]


def parse_packages(data: bytes, version: str) -> dict[str, str]:
    packages = {}
    for number, line in enumerate(data.decode("utf-8").splitlines(), start=1):
        fields = line.split("\t")
        if len(fields) != 4 or not all(fields):
            raise UpstreamDiffError(
                f"line {number} of {PACKAGE_LIST_NAME} in v{version} is not "
                f"'package, version, source, source version': {line!r}"
            )
        packages[fields[0]] = fields[1]
    if not packages:
        raise UpstreamDiffError(f"{PACKAGE_LIST_NAME} in v{version} is empty")
    return packages


def read_tree(tarball: bytes) -> dict[str, bytes]:
    with tempfile.TemporaryDirectory() as folder:
        source = extract_tarball(tarball, Path(folder))
        return {
            path.relative_to(source).as_posix(): path.read_bytes()
            for path in sorted(source.rglob("*"))
            if path.is_file()
        }


def load_release(pins: Pins, version: str) -> Release:
    pinned = pins.releases[version].assets
    release = Release(
        version=version,
        assets=frozenset(item["name"] for item in release_metadata(version)["assets"]),
        files=read_tree(
            fetch_asset(version, TARBALL_NAME, pinned[TARBALL_NAME].sha256)
        ),
        packages=parse_packages(
            fetch_asset(version, PACKAGE_LIST_NAME, pinned[PACKAGE_LIST_NAME].sha256),
            version,
        ),
    )
    return release


def watched_files(release: Release, surface: Surface) -> dict[str, bytes]:
    found = {
        path: data
        for path, data in release.files.items()
        if any(fnmatch.fnmatchcase(path, pattern) for pattern in surface.patterns)
    }
    if not found:
        raise UpstreamDiffError(
            f"v{release.version} has no file for {surface.title}, so upstream moved it; "
            "update SURFACES in scripts/upstream_diff.py"
        )
    return found


def code_span(text: str) -> str:
    safe = "".join(
        character if character.isprintable() and character != "`" else "?"
        for character in text
    )
    return f"`{safe}`"


def count_changes(before: bytes, after: bytes) -> str:
    lines = [data.decode("utf-8", "replace").splitlines() for data in (before, after)]
    added = removed = 0
    for line in list(unified_diff(*lines, n=0, lineterm=""))[2:]:
        added += line.startswith("+")
        removed += line.startswith("-")
    return f"+{added} -{removed} lines"


def describe_names(before: set[str], after: set[str]) -> list[str]:
    return [
        *(f"- Added {code_span(name)}" for name in sorted(after - before)),
        *(f"- Removed {code_span(name)}" for name in sorted(before - after)),
    ]


def describe_surface(
    surface: Surface, previous: Release, current: Release
) -> list[str]:
    before = watched_files(previous, surface)
    after = watched_files(current, surface)
    changed = [
        f"- Changed {code_span(path)} ({count_changes(before[path], after[path])})"
        for path in sorted(before.keys() & after.keys())
        if before[path] != after[path]
    ]
    return [*describe_names(set(before), set(after)), *changed]


def describe_packages(previous: Release, current: Release) -> list[str]:
    before, after = previous.packages, current.packages
    changed = [
        f"- {code_span(name)} went from {code_span(before[name])} to {code_span(after[name])}"
        for name in sorted(before.keys() & after.keys())
        if before[name] != after[name]
        and any(fnmatch.fnmatchcase(name, pattern) for pattern in PACKAGES)
    ]
    return [*describe_names(set(before), set(after)), *changed]


def describe_other_files(previous: Release, current: Release) -> list[str]:
    watched = {
        path
        for release in (previous, current)
        for surface in SURFACES
        for path in watched_files(release, surface)
    }
    return describe_names(set(previous.files) - watched, set(current.files) - watched)


def render_report(previous: Release, current: Release) -> str:
    sections = [
        (
            f"{surface.title} (review {surface.ours})",
            describe_surface(surface, previous, current),
        )
        for surface in SURFACES
    ]
    sections += [
        (
            "Release assets",
            describe_names(set(previous.assets), set(current.assets)),
        ),
        ("Other files in the release", describe_other_files(previous, current)),
        ("Packages in the layer", describe_packages(previous, current)),
    ]
    changes = [
        "\n".join([f"### {title}", "", *lines]) for title, lines in sections if lines
    ]
    if not changes:
        return ""
    old, new = (
        f"[v{item.version}]({UPSTREAM}/releases/tag/v{item.version})"
        for item in (previous, current)
    )
    comparison = f"{UPSTREAM}/compare/v{previous.version}...v{current.version}"
    summary = (
        f"t3os {new} changes files that t3os-anywhere builds on, compared with {old} "
        f"([full diff]({comparison})). Close this issue once t3os-anywhere handles each "
        "change or needs nothing for it."
    )
    return "\n\n".join([summary, *changes])


def pinned_position(pins: Pins, version: str) -> int:
    versions = list(pins.releases)
    if version not in versions:
        raise UpstreamDiffError(f"{PINS_PATH} does not pin t3os {version}")
    return versions.index(version)


def newly_pinned(pins: Pins, before: Pins) -> tuple[str, str] | None:
    previous, current = before.default, pins.default
    if pinned_position(pins, previous) < pinned_position(pins, current):
        return previous, current
    return None


def requested_pair(pins: Pins, version: str, previous: str) -> tuple[str, str]:
    current = parse_version(version) if version else pins.default
    position = pinned_position(pins, current)
    if not previous:
        if position == 0:
            raise UpstreamDiffError(
                f"{PINS_PATH} pins no release older than t3os {current}"
            )
        return list(pins.releases)[position - 1], current
    older = parse_version(previous)
    if pinned_position(pins, older) >= position:
        raise UpstreamDiffError(f"t3os {older} is not older than t3os {current}")
    return older, current


def parse_arguments(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="upstream_diff.py",
        description=f"Compare two pinned {UPSTREAM_REPO} releases where t3os-anywhere builds on them.",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    plan = commands.add_parser(
        "plan",
        help="print the older and the newer release to compare, or nothing if the default did not advance",
    )
    plan.add_argument(
        "--before", type=Path, help=f"{PINS_PATH} from before the push that changed it"
    )
    report = commands.add_parser(
        "report", help="print the changes as Markdown, or nothing if there are none"
    )
    for command in (plan, report):
        command.add_argument(
            "--version", default="", help="newer release (default: the default release)"
        )
        command.add_argument(
            "--previous",
            default="",
            help="older release (default: the one pinned before the newer release)",
        )
    return parser.parse_args(argv)


def run(options: argparse.Namespace) -> str:
    pins = parse_pins((ROOT / PINS_PATH).read_text(encoding="utf-8"))
    if options.command == "plan" and options.before is not None:
        before = parse_pins(options.before.read_text(encoding="utf-8"))
        return " ".join(newly_pinned(pins, before) or ())
    pair = requested_pair(pins, options.version, options.previous)
    if options.command == "plan":
        return " ".join(pair)
    return render_report(*(load_release(pins, version) for version in pair))


def main(argv: list[str]) -> int:
    try:
        output = run(parse_arguments(argv))
    except (
        UpstreamDiffError,
        BumpError,
        ArtifactError,
        OSError,
        ValueError,
        KeyError,
        json.JSONDecodeError,
        tarfile.TarError,
    ) as error:
        print(f"upstream_diff: {error}", file=sys.stderr)
        return 1
    if output:
        print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
