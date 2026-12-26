#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Iterable
from datetime import UTC, date, datetime
from itertools import pairwise
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from bump_upstream import PINS_PATH, ROOT, VERSION, BumpError, run, version_order

from t3os_anywhere.upstream import ArtifactError, parse_pins

CHANGELOG = Path("CHANGELOG.md")
VERSION_FILE = Path("src/t3os_anywhere/__init__.py")
RELEASE_FILES = (CHANGELOG, VERSION_FILE)
HEADING = re.compile(r"^## (.*)$", re.MULTILINE)
CHANGE_GROUP = re.compile(r"^(?=### )", re.MULTILINE)
RELEASE_HEADING = re.compile(
    rf"({VERSION.pattern}) - (\d{{4}}-\d{{2}}-\d{{2}})", re.ASCII
)
RELEASE_TAG = re.compile(rf"v({VERSION.pattern})", re.ASCII)
PACKAGE_VERSION = re.compile(r'^__version__ = "([^"]*)"$', re.MULTILINE)
DEFAULT_SENTENCE = "- The default release is t3os `v{}`."
DEFAULT_ENTRY = re.compile(
    "^" + re.escape(DEFAULT_SENTENCE).replace(re.escape("{}"), f"({VERSION.pattern})"),
    re.MULTILINE | re.ASCII,
)


class ReleaseError(Exception):
    pass


class Release(NamedTuple):
    version: str
    notes: str


class Changelog(NamedTuple):
    preamble: str
    unreleased: str
    released: str
    releases: tuple[Release, ...]


class Proposal(NamedTuple):
    version: str
    changelog: str


def parse_release(title: str, body: str) -> Release:
    heading = RELEASE_HEADING.fullmatch(title)
    if heading is None:
        raise ReleaseError(
            f"{CHANGELOG} has the heading '## {title}' where '## X.Y.Z - YYYY-MM-DD' belongs"
        )
    version, day = heading.groups()
    try:
        date.fromisoformat(day)
    except ValueError as error:
        raise ReleaseError(f"{CHANGELOG} dates {version} {day}: {error}") from error
    notes = body.strip()
    if not notes:
        raise ReleaseError(f"{CHANGELOG} has no notes for {version}")
    return Release(version, notes)


def parse_changelog(text: str) -> Changelog:
    preamble, *parts = HEADING.split(text)
    sections = list(zip(parts[::2], parts[1::2], strict=True))
    unreleased = ""
    if sections and sections[0][0] == "Unreleased":
        unreleased = sections.pop(0)[1].strip()
    releases = tuple(parse_release(title, body) for title, body in sections)
    if not releases:
        raise ReleaseError(f"{CHANGELOG} has no dated release")
    order = [version_order(release.version) for release in releases]
    if any(newer <= older for newer, older in pairwise(order)):
        raise ReleaseError(f"{CHANGELOG} must list each release once, newest first")
    released = "".join(f"## {title}{body}" for title, body in sections)
    return Changelog(preamble, unreleased, released, releases)


def package_version(text: str) -> str:
    match = PACKAGE_VERSION.search(text)
    if match is None:
        raise ReleaseError(f"{VERSION_FILE} has no __version__")
    return match[1]


def check_package_version(changelog: str, package: str) -> str:
    newest = parse_changelog(changelog).releases[0].version
    found = package_version(package)
    if found != newest:
        raise ReleaseError(
            f"{CHANGELOG} starts at {newest}, but {VERSION_FILE} has {found}; "
            f"set __version__ to {newest}"
        )
    return newest


def latest_version(tags: Iterable[str]) -> str | None:
    versions = [match[1] for match in map(RELEASE_TAG.fullmatch, tags) if match]
    return max(versions, key=version_order, default=None)


def next_minor(version: str) -> str:
    major, minor, _ = version_order(version)
    return f"{major}.{minor + 1}.0"


def add_changed_entry(unreleased: str, entry: str) -> str:
    groups = [
        group.strip() for group in CHANGE_GROUP.split(unreleased) if group.strip()
    ]
    titles = [group.partition("\n")[0] for group in groups]
    if "### Changed" in titles:
        index = titles.index("### Changed")
        entries = groups[index].removeprefix("### Changed").strip()
        groups[index] = f"### Changed\n\n{entry}\n{entries}".strip()
    else:
        later = (
            index
            for index, title in enumerate(titles)
            if title.startswith("### ") and title != "### Added"
        )
        groups.insert(next(later, len(groups)), f"### Changed\n\n{entry}")
    return "\n\n".join(groups)


def state_default(unreleased: str, default: str) -> str:
    entry = DEFAULT_SENTENCE.format(default)
    stated = DEFAULT_ENTRY.search(unreleased)
    if stated is None:
        return add_changed_entry(unreleased, entry)
    return unreleased[: stated.start()] + entry + unreleased[stated.end() :]


def propose_release(
    text: str, latest: str, tagged_default: str, default: str, day: date
) -> Proposal | None:
    changelog = parse_changelog(text)
    if version_order(default) <= version_order(tagged_default):
        return None
    if version_order(changelog.releases[0].version) > version_order(latest):
        return None
    version = next_minor(latest)
    notes = state_default(changelog.unreleased, default)
    dated = f"## Unreleased\n\n## {version} - {day.isoformat()}\n\n{notes}\n\n"
    return Proposal(version, changelog.preamble + dated + changelog.released)


def covers(proposed: str, proposal: Proposal) -> bool:
    heading = re.compile(rf"^## {re.escape(proposal.version)} - .*$", re.MULTILINE)
    return heading.sub("", proposed, count=1) == heading.sub(
        "", proposal.changelog, count=1
    )


class Repository:
    def __init__(self, root: Path) -> None:
        self.root = root

    def git(self, *arguments: str) -> str:
        return run("git", "-C", str(self.root), *arguments).decode("utf-8")

    def show(self, revision: str, path: Path) -> str:
        return self.git("show", f"{revision}:{path}")

    def read(self, path: Path) -> str:
        return (self.root / path).read_text(encoding="utf-8")

    def tags(self) -> set[str]:
        return set(self.git("tag", "--list").splitlines())

    def has_manual_edits(self, branch: str, committer_email: str) -> bool:
        committers = self.git("log", "--format=%ce", f"HEAD..{branch}").splitlines()
        changed = self.git("diff", "--name-only", f"HEAD...{branch}").splitlines()
        return committers != [committer_email] or set(changed) != {
            str(path) for path in RELEASE_FILES
        }

    def find_release_commits(self, version: str) -> list[str]:
        found: list[str] = []
        commits = self.git(
            "log",
            "--first-parent",
            "--format=%H",
            "--",
            str(CHANGELOG),
            str(VERSION_FILE),
            str(PINS_PATH),
        ).splitlines()
        for commit in commits:
            try:
                newest = parse_changelog(self.show(commit, CHANGELOG)).releases[0]
            except (BumpError, ReleaseError):
                break
            if newest.version != version:
                break
            found.append(commit)
        if not found:
            raise ReleaseError(f"no commit on HEAD introduced {version} in {CHANGELOG}")
        return list(reversed(found))


def prepare(
    repository: Repository,
    verified: str | None,
    branch: str | None,
    committer_email: str,
    day: date,
) -> dict[str, object]:
    if verified and repository.git(
        "rev-parse", f"{verified}:{PINS_PATH}"
    ) != repository.git("rev-parse", f"HEAD:{PINS_PATH}"):
        return {
            "action": "none",
            "message": f"{PINS_PATH.name} changed after {verified} was verified, so the run for "
            "the newer pins decides",
        }
    latest = latest_version(repository.tags())
    changelog = repository.read(CHANGELOG)
    if latest is None:
        first = parse_changelog(changelog).releases[0].version
        return {
            "action": "none",
            "message": f"There is no release tag yet; the tag job makes v{first} first",
        }
    tagged = parse_pins(repository.show(f"v{latest}", PINS_PATH)).default
    current = parse_pins(repository.read(PINS_PATH)).default
    proposal = propose_release(changelog, latest, tagged, current, day)
    if proposal is None:
        dated = parse_changelog(changelog).releases[0].version
        return {
            "action": "none",
            "message": f"No release to prepare: v{latest} installs t3os v{tagged}, main installs "
            f"v{current}, and {CHANGELOG} starts at {dated}",
        }
    plan = {
        "tag": f"v{proposal.version}",
        "message": f"v{proposal.version} moves the default release from t3os v{tagged} to "
        f"v{current}",
    }
    if branch and repository.has_manual_edits(branch, committer_email):
        return {
            **plan,
            "action": "leave",
            "message": f"{branch} has manual edits, so it stays as it is",
        }
    if (
        branch
        and covers(repository.show(branch, CHANGELOG), proposal)
        and package_version(repository.show(branch, VERSION_FILE)) == proposal.version
    ):
        return {**plan, "action": "keep"}
    package = repository.read(VERSION_FILE)
    package_version(package)
    updated = PACKAGE_VERSION.sub(f'__version__ = "{proposal.version}"', package)
    (repository.root / CHANGELOG).write_text(proposal.changelog, encoding="utf-8")
    (repository.root / VERSION_FILE).write_text(updated, encoding="utf-8")
    return {**plan, "action": "update"}


def release_notes_for_commit(repository: Repository, commit: str, version: str) -> str:
    changelog = repository.show(commit, CHANGELOG)
    check_package_version(changelog, repository.show(commit, VERSION_FILE))
    notes = parse_changelog(changelog).releases[0].notes
    default = parse_pins(repository.show(commit, PINS_PATH)).default
    stated = DEFAULT_ENTRY.search(notes)
    if stated is not None and stated[1] != default:
        raise ReleaseError(
            f"{CHANGELOG} says that {version} installs t3os v{stated[1]}, but "
            f"{PINS_PATH.name} has v{default}; correct the notes"
        )
    return notes


def plan_tag(repository: Repository) -> dict[str, object]:
    tags = repository.tags()
    latest = latest_version(tags)
    release = parse_changelog(repository.read(CHANGELOG)).releases[0]
    name = f"v{release.version}"
    if name in tags:
        tagged = parse_changelog(repository.show(name, CHANGELOG)).releases
        notes = next(
            (item.notes for item in tagged if item.version == release.version), None
        )
        if notes is None:
            raise ReleaseError(f"{name}:{CHANGELOG} has no notes for {release.version}")
        commit = repository.git("rev-list", "-n", "1", name).strip()
        return {"tag": name, "commit": commit, "should_tag": False, "notes": notes}
    if latest is not None and version_order(release.version) < version_order(latest):
        raise ReleaseError(
            f"{CHANGELOG} starts at {release.version}, but v{latest} is already tagged; add the "
            f"notes for {latest} or date a newer release"
        )
    commits = repository.find_release_commits(release.version)
    for commit in commits:
        try:
            notes = release_notes_for_commit(repository, commit, release.version)
            return {"tag": name, "commit": commit, "should_tag": True, "notes": notes}
        except (ArtifactError, BumpError, ReleaseError):
            if commit == commits[-1]:
                raise
    raise ReleaseError(f"no valid commit introduced {release.version} in {CHANGELOG}")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="release.py",
        description="Plan a t3os-anywhere release from the changelog, the pins, and the tags.",
    )
    parser.add_argument("--root", type=Path, default=ROOT, help="checkout to read")
    commands = parser.add_subparsers(dest="command", required=True)
    preparing = commands.add_parser(
        "prepare",
        help=f"date {CHANGELOG} for the next minor release if the default t3os release is new",
    )
    preparing.add_argument(
        "--verified", help="commit whose pinned releases were verified"
    )
    preparing.add_argument("--branch", help="branch of the open release pull request")
    preparing.add_argument(
        "--committer-email",
        required=True,
        help="committer of the commits that this automation owns",
    )
    commands.add_parser(
        "tag", help=f"print the tag and the notes for the newest release in {CHANGELOG}"
    )
    options = parser.parse_args(argv)
    repository = Repository(options.root)
    try:
        if options.command == "prepare":
            plan = prepare(
                repository,
                options.verified,
                options.branch,
                options.committer_email,
                datetime.now(UTC).date(),
            )
        else:
            plan = plan_tag(repository)
    except (BumpError, ReleaseError, ArtifactError, OSError, ValueError) as error:
        print(f"release: {error}", file=sys.stderr)
        return 1
    print(json.dumps(plan))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
