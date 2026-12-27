#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import http.client
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from t3os_anywhere.profiles import file_patches
from t3os_anywhere.upstream import (
    LAYER_NAME,
    PACKAGE_LIST_NAME,
    RELEASE_ASSETS,
    TARBALL_NAME,
    UPSTREAM_REPO,
    VERSION_NAME,
    ArtifactError,
    Pins,
    parse_pins,
    release_asset_url,
)

API = "https://api.github.com"
PINS_PATH = Path("src/t3os_anywhere/assets/releases.json")
README_PATH = Path("README.md")
WORKER_PATH = Path("src/t3os_anywhere/assets/scripts/target_worker.sh")
CHECKSUM_NAME = f"{TARBALL_NAME}.sha256"
REQUIRED_ASSETS = (*RELEASE_ASSETS, CHECKSUM_NAME)
ATTEMPTS = 4
OVERDUE_AFTER = timedelta(hours=24)
RETRYABLE_STATUSES = frozenset({408, 429, 500, 502, 503, 504})
VERSION = re.compile(r"(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}", re.ASCII)
SHA256_HEX = re.compile(r"[0-9a-f]{64}", re.ASCII)
CITED_LINE = re.compile(r"^.*(?:pingdotgg/t3os|\bt3os[-` ]+v?\d+\.\d).*$", re.MULTILINE)
CITED_TAG = re.compile(
    r"(?<!t3os-anywhere/)(?<!t3os-anywhere )(?<!t3os-anywhere-)"
    r"(?<![\w.])v(\d+\.\d+\.\d+)(?![\w.]*\d)",
    re.ASCII,
)
CITED_COMMIT = re.compile(r"(?<=commit `)([0-9a-f]{7,40})(?=`)", re.ASCII)
RELEASE_BADGE = re.compile(
    r"https?://img\.shields\.io/badge/t3os-((?:[^/?#\"'\s-]|--)+)-([^/?#\"'\s-]+)(?:\?[^#\"'\s)>]*)?(?=$|[#\"'\s)>])",
    re.ASCII | re.IGNORECASE,
)
OVERLAY_HARNESS = """set -Eeuo pipefail
export LC_ALL=C
fail() {{ echo "$*" >&2; exit 1; }}
get() {{ jq -er "$1" "$config"; }}
{functions}
target=$1 source=$2 config=$3 state=$4
tag=$(get .upstream_tag)
commit=$(get .upstream_commit)
network=$(get .profile.network_profile)
overlay_release "$source"
patch_files
check_vps_firstboot
"""


class BumpError(Exception):
    pass


class TransientError(BumpError):
    pass


class Citation(NamedTuple):
    start: int
    end: int
    kind: str
    value: str


def with_retries[Result](operation: Callable[[], Result]) -> Result:
    for attempt in range(1, ATTEMPTS):
        try:
            return operation()
        except TransientError:
            time.sleep(attempt)
    return operation()


def open_url(
    url: str, *, method: str = "GET", headers: Mapping[str, str] | None = None
) -> http.client.HTTPResponse:
    sent = {"User-Agent": "t3os-anywhere-update", **(headers or {})}
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if token and url.startswith(f"{API}/"):
        sent["Authorization"] = f"Bearer {token}"
    try:
        return urllib.request.urlopen(
            urllib.request.Request(url, headers=sent, method=method), timeout=60
        )
    except urllib.error.HTTPError as error:
        error.close()
        failure = TransientError if error.code in RETRYABLE_STATUSES else BumpError
        raise failure(f"{url}: HTTP {error.code} {error.reason}") from None
    except (OSError, http.client.HTTPException) as error:
        raise TransientError(f"{url}: {error}") from error


def fetch_bytes(url: str) -> bytes:
    def attempt() -> bytes:
        with open_url(url) as response:
            try:
                return response.read()
            except (OSError, http.client.HTTPException) as error:
                raise TransientError(f"{url}: {error}") from error

    return with_retries(attempt)


def fetch_api(path: str) -> dict[str, Any]:
    value = json.loads(fetch_bytes(f"{API}/repos/{UPSTREAM_REPO}/{path}"))
    if not isinstance(value, dict):
        raise BumpError(f"GitHub answered {path} with no object")
    return value


def run(*command: str) -> bytes:
    result = subprocess.run(command, capture_output=True, check=False)
    if result.returncode:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise BumpError(
            f"{' '.join(command)}: {detail or f'exit status {result.returncode}'}"
        )
    return result.stdout


def parse_version(text: str) -> str:
    version = text.removeprefix("v")
    if not VERSION.fullmatch(version):
        raise BumpError(f"{text!r} is not a release version such as 0.0.6 or v0.0.6")
    return version


def version_order(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in parse_version(version).split("."))


def release_metadata(version: str | None) -> dict[str, Any]:
    release = fetch_api(f"releases/tags/v{version}" if version else "releases/latest")
    if release.get("draft") or release.get("prerelease"):
        raise BumpError(f"{release.get('tag_name')} is a draft or a prerelease")
    parse_version(str(release.get("tag_name")))
    published_at(release)
    return release


def published_at(release: Mapping[str, Any]) -> datetime:
    value = release.get("published_at")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except (TypeError, ValueError):
        raise BumpError(
            f"the GitHub release {release.get('tag_name')} has no usable published_at: {value!r}"
        ) from None


def missing_assets(release: Mapping[str, Any]) -> list[str]:
    names = {asset["name"] for asset in release["assets"]}
    return [name for name in REQUIRED_ASSETS if name not in names]


def asset_digests(release: Mapping[str, Any], version: str) -> dict[str, str]:
    if missing := missing_assets(release):
        raise BumpError(f"v{version} has no {', '.join(missing)}")
    digests = {}
    for asset in release["assets"]:
        name = asset["name"]
        if name not in REQUIRED_ASSETS:
            continue
        algorithm, _, digest = str(asset.get("digest")).partition(":")
        if algorithm != "sha256" or not SHA256_HEX.fullmatch(digest):
            raise BumpError(f"GitHub gives no SHA-256 digest for {name} of v{version}")
        if asset["browser_download_url"] != release_asset_url(version, name):
            raise BumpError(f"{name} of v{version} is not at its usual URL")
        digests[name] = digest
    return digests


def fetch_asset(version: str, name: str, digest: str) -> bytes:
    data = fetch_bytes(release_asset_url(version, name))
    found = hashlib.sha256(data).hexdigest()
    if found != digest:
        raise BumpError(f"{name} of v{version} has SHA-256 {found}, expected {digest}")
    return data


def parse_checksum(data: bytes, name: str) -> str:
    digest, _, listed = data.decode("ascii", "replace").strip().partition(" ")
    if not SHA256_HEX.fullmatch(digest) or listed.strip().removeprefix("*") != name:
        raise BumpError(f"the checksum file for {name} is not '<sha256>  {name}'")
    return digest


def parse_version_file(data: bytes, version: str) -> dict[str, str]:
    fields = dict(
        line.partition("=")[::2]
        for line in data.decode("utf-8", "replace").splitlines()
        if line
    )
    if set(fields) != {"version", "stage", "commit"}:
        raise BumpError(f"VERSION of v{version} has the fields {sorted(fields)}")
    if fields["version"] != version:
        raise BumpError(f"VERSION of v{version} says {fields['version']!r}")
    return fields


def extract_tarball(data: bytes, directory: Path) -> Path:
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            archive.extractall(directory, filter="data")
    except tarfile.TarError as error:
        raise BumpError(f"{TARBALL_NAME} cannot be unpacked: {error}") from error
    source = directory / "t3os"
    if not source.is_dir():
        raise BumpError(f"{TARBALL_NAME} has no t3os folder")
    return source


def worker_function(name: str) -> str:
    text = (ROOT / WORKER_PATH).read_text(encoding="utf-8")
    match = re.search(rf"^{name}\(\) \{{\n.*?^\}}\n", text, re.MULTILINE | re.DOTALL)
    if match is None:
        raise BumpError(f"{WORKER_PATH} has no function {name}")
    return match[0]


def check_installer(source: Path, version: str, commit: str) -> None:
    script = OVERLAY_HARNESS.format(
        functions=(
            worker_function("overlay_release")
            + worker_function("patch_files")
            + worker_function("check_vps_firstboot")
        )
    )
    config = {
        "upstream_tag": f"v{version}",
        "upstream_commit": commit,
        "profile": {"network_profile": "vps"},
        "patches": [patch.to_dict() for patch in file_patches("vps", "lts")],
    }
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        for name in ("target", "state"):
            (root / name).mkdir()
        (root / "config.json").write_text(json.dumps(config), encoding="utf-8")
        result = subprocess.run(
            [
                *("bash", "-c", script, "overlay", str(root / "target")),
                *(str(source), str(root / "config.json"), str(root / "state")),
            ],
            capture_output=True,
            text=True,
            errors="replace",
            check=False,
        )
    if result.returncode:
        detail = result.stderr.strip().replace(f"{root}/", "")
        raise BumpError(
            f"the installer cannot use t3os v{version}; update {WORKER_PATH.name} and "
            f"profiles.py first: {detail or f'exit status {result.returncode}'}"
        )


def check_tarball(
    data: bytes, version: str, commit: str, version_file: bytes, layer_digest: str
) -> None:
    with tempfile.TemporaryDirectory() as folder:
        source = extract_tarball(data, Path(folder))
        if (source / "VERSION").read_bytes() != version_file:
            raise BumpError(f"{TARBALL_NAME} of v{version} holds another VERSION")
        layer = parse_checksum((source / "stick/layer.sha256").read_bytes(), LAYER_NAME)
        if layer != layer_digest:
            raise BumpError(
                f"{TARBALL_NAME} of v{version} expects another {LAYER_NAME}: {layer}"
            )
        check_installer(source, version, commit)


def build_entry(release: Mapping[str, Any]) -> dict[str, Any]:
    version = parse_version(release["tag_name"])
    digests = asset_digests(release, version)
    small = {
        name: fetch_asset(version, name, digests[name])
        for name in (VERSION_NAME, CHECKSUM_NAME, PACKAGE_LIST_NAME, TARBALL_NAME)
    }
    if parse_checksum(small[CHECKSUM_NAME], TARBALL_NAME) != digests[TARBALL_NAME]:
        raise BumpError(f"{CHECKSUM_NAME} of v{version} does not match {TARBALL_NAME}")
    fields = parse_version_file(small[VERSION_NAME], version)
    tagged = fetch_api(f"commits/v{version}").get("sha")
    if fields["commit"] != tagged:
        raise BumpError(
            f"VERSION of v{version} names commit {fields['commit']}, but the tag is at {tagged}"
        )
    check_tarball(
        small[TARBALL_NAME],
        version,
        fields["commit"],
        small[VERSION_NAME],
        digests[LAYER_NAME],
    )
    return {
        "tag": f"v{version}",
        "stage": fields["stage"],
        "commit": fields["commit"],
        "published_at": release["published_at"],
        "assets": {
            name: {"url": release_asset_url(version, name), "sha256": digests[name]}
            for name in RELEASE_ASSETS
        },
    }


def shields_badge_value(version: str) -> str:
    escaped = f"v{version}".replace("-", "--").replace("_", "__")
    return urllib.parse.quote(escaped, safe="")


def expected_citation(citation: Citation, pins: Pins) -> str:
    if citation.kind == "badge":
        return shields_badge_value(pins.default)
    if citation.kind == "tag":
        return pins.default
    return pins.current.commit[: len(citation.value)]


def find_citations(text: str) -> list[Citation]:
    found = []
    badge_spans = []
    for match in RELEASE_BADGE.finditer(text):
        found.append(Citation(*match.span(1), "badge", match[1]))
        badge_spans.append(match.span())
    for line in CITED_LINE.finditer(text):
        for match in CITED_TAG.finditer(text, line.start(), line.end()):
            start, end = match.span(1)
            if any(b_start <= start and end <= b_end for b_start, b_end in badge_spans):
                continue
            found.append(Citation(start, end, "tag", match[1]))
        for match in CITED_COMMIT.finditer(text, line.start(), line.end()):
            start, end = match.span(1)
            if any(b_start <= start and end <= b_end for b_start, b_end in badge_spans):
                continue
            found.append(Citation(start, end, "commit", match[1]))
    found.sort(key=lambda item: item.start)
    return found


def sync_citations(text: str, pins: Pins) -> str:
    for item in reversed(find_citations(text)):
        value = expected_citation(item, pins)
        text = text[: item.start] + value + text[item.end :]
    return text


def write_atomically(path: Path, text: str) -> None:
    with tempfile.NamedTemporaryFile(
        "w", dir=path.parent, encoding="utf-8", delete=False
    ) as handle:
        temporary = Path(handle.name)
        handle.write(text)
    try:
        temporary.chmod(path.stat().st_mode)
        temporary.replace(path)
    except BaseException:
        temporary.unlink()
        raise


def pin_release(
    text: str, version: str, entry: Mapping[str, Any], set_default: bool
) -> str:
    value = json.loads(text)
    pinned = value["releases"].get(version, entry)
    if pinned != entry:
        changed = sorted(key for key in entry if pinned.get(key) != entry[key])
        raise BumpError(
            f"{PINS_PATH} already pins v{version} with another {', '.join(changed)}; "
            "a published release must not change"
        )
    releases = {**value["releases"], version: entry}
    value["releases"] = {
        key: releases[key] for key in sorted(releases, key=version_order)
    }
    if set_default:
        value["default"] = version
    updated = json.dumps(value, indent=2) + "\n"
    parse_pins(updated)
    return updated


def bump(root: Path, requested: str | None, *, set_default: bool) -> dict[str, Any]:
    pins_path = root / PINS_PATH
    text = pins_path.read_text(encoding="utf-8")
    previous = parse_pins(text)
    release = release_metadata(parse_version(requested) if requested else None)
    version = parse_version(release["tag_name"])
    if requested is None and version_order(version) < version_order(previous.default):
        raise BumpError(
            f"the latest release v{version} is older than the default v{previous.default}, so "
            "upstream may have withdrawn a release; name a version to move back"
        )
    updated = pin_release(text, version, build_entry(release), set_default)
    changes = {}
    if updated != text:
        changes[pins_path] = updated
    readme_path = root / README_PATH
    if readme_path.is_file():
        readme = readme_path.read_text(encoding="utf-8")
        synced = sync_citations(readme, parse_pins(updated))
        if synced != readme:
            changes[readme_path] = synced
    for path, contents in changes.items():
        write_atomically(path, contents)
    return {
        "previous": previous.default,
        "default": parse_pins(updated).default,
        "pinned": version,
        "changed": sorted(str(path.relative_to(root)) for path in changes),
    }


def plan_update(
    pins: Pins, release: Mapping[str, Any], requested: bool, now: datetime
) -> dict[str, Any]:
    target = parse_version(release["tag_name"])
    missing = missing_assets(release)
    wanted = (
        target != pins.default
        if requested
        else version_order(target) > version_order(pins.default)
    )
    return {
        "current": pins.default,
        "target": target,
        "published_at": release["published_at"],
        "missing_assets": missing,
        "update": wanted and not missing,
        "overdue": wanted and now - published_at(release) > OVERDUE_AFTER,
    }


def describe_plan(plan: Mapping[str, Any]) -> str:
    if plan["missing_assets"]:
        return f"v{plan['target']} still lacks {', '.join(plan['missing_assets'])}"
    if plan["update"]:
        return f"v{plan['target']} can replace the default v{plan['current']}"
    return f"the default v{plan['current']} is current; upstream has v{plan['target']}"


def describe_bump(result: Mapping[str, Any]) -> str:
    if result["previous"] != result["default"]:
        outcome = (
            f"the default moved from v{result['previous']} to v{result['default']}"
        )
    else:
        outcome = (
            f"v{result['pinned']} is pinned and the default is v{result['default']}"
        )
    return f"{outcome} (changed: {', '.join(result['changed']) or 'nothing'})"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="bump_upstream.py",
        description=f"Verify a {UPSTREAM_REPO} release and pin it in {PINS_PATH}.",
    )
    parser.add_argument(
        "version", nargs="?", help="release version or tag (default: the latest)"
    )
    parser.add_argument(
        "--no-default",
        action="store_true",
        help="pin the release but keep the current default",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="only report whether an update is available; exits 0 either way",
    )
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    parser.add_argument("--root", type=Path, default=ROOT, help="checkout to update")
    options = parser.parse_args(argv)
    if options.check and options.no_default:
        parser.error("--no-default cannot be used with --check")
    try:
        if options.check:
            requested = parse_version(options.version) if options.version else None
            pins = parse_pins((options.root / PINS_PATH).read_text(encoding="utf-8"))
            result = plan_update(
                pins, release_metadata(requested), bool(requested), datetime.now(UTC)
            )
            message = describe_plan(result)
        else:
            result = bump(
                options.root, options.version, set_default=not options.no_default
            )
            message = describe_bump(result)
    except (BumpError, ArtifactError, OSError, ValueError, KeyError) as error:
        print(f"bump_upstream: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result) if options.json else message)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
