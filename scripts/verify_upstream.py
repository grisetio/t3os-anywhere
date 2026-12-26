#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import http.client
import sys
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from bump_upstream import (
    PINS_PATH,
    ROOT,
    BumpError,
    TransientError,
    check_tarball,
    fetch_asset,
    open_url,
    parse_version_file,
    with_retries,
)

from t3os_anywhere.upstream import (
    ARCHES,
    CLOUDIMG_KINDS,
    DOWNLOAD_CHUNK_BYTES,
    LAYER_NAME,
    TARBALL_NAME,
    VERSION_NAME,
    ArtifactError,
    Pins,
    cloudimg_artifact,
    parse_pins,
)

HEAD_WORKERS = 8


class Target(NamedTuple):
    name: str
    urls: tuple[str, ...]
    sha256: str
    download: bool


class Outcome(NamedTuple):
    name: str
    problem: str | None
    detail: str


def pinned_targets(pins: Pins) -> Iterator[Target]:
    for version, release in pins.releases.items():
        for name, item in release.assets.items():
            yield Target(
                f"t3os v{version} {name}",
                (item.url,),
                item.sha256,
                version == pins.default,
            )
    ubuntu = pins.ubuntu
    yield Target(
        "Ubuntu ISO", (ubuntu.iso.url, ubuntu.iso_archive_url), ubuntu.iso.sha256, True
    )
    for arch in ARCHES:
        for kind in CLOUDIMG_KINDS:
            path = cloudimg_artifact(kind, arch).url.removeprefix(
                f"{ubuntu.cloudimg_base_url}/"
            )
            digest = ubuntu.cloudimg_sha256[arch][kind]
            for label, base, download in (
                (f"serial {ubuntu.serial}", ubuntu.cloudimg_serial_base_url, True),
                ("current", ubuntu.cloudimg_base_url, False),
            ):
                yield Target(
                    f"Ubuntu {arch} {kind} ({label})",
                    (f"{base}/{path}",),
                    digest,
                    download,
                )


def probe(url: str) -> str | None:
    def attempt() -> None:
        with open_url(url, method="HEAD") as response:
            if response.status != 200:
                raise BumpError(f"{url}: HTTP {response.status}")

    try:
        with_retries(attempt)
    except BumpError as error:
        return str(error)
    return None


def check_url(target: Target) -> Outcome:
    problems = []
    for url in target.urls:
        problem = probe(url)
        if problem is None:
            return Outcome(target.name, None, f"HTTP 200 from {url}")
        problems.append(problem)
    return Outcome(target.name, "; ".join(problems), "")


def download_digest(url: str) -> str:
    def attempt() -> str:
        digest = hashlib.sha256()
        with open_url(url) as response:
            try:
                while chunk := response.read(DOWNLOAD_CHUNK_BYTES):
                    digest.update(chunk)
            except (OSError, http.client.HTTPException) as error:
                raise TransientError(f"{url}: {error}") from error
        return digest.hexdigest()

    return with_retries(attempt)


def check_content(target: Target) -> Outcome:
    problems = []
    for url in target.urls:
        try:
            found = download_digest(url)
        except BumpError as error:
            problems.append(str(error))
            continue
        if found == target.sha256:
            return Outcome(target.name, None, f"SHA-256 {found}")
        problems.append(f"{url}: SHA-256 {found}, expected {target.sha256}")
    return Outcome(target.name, "; ".join(problems), "")


def check_default_release(pins: Pins) -> Outcome:
    release = pins.current
    name = f"t3os v{release.version} contents"
    try:
        version_file = fetch_asset(
            release.version, VERSION_NAME, release.assets[VERSION_NAME].sha256
        )
        fields = parse_version_file(version_file, release.version)
        if (fields["commit"], fields["stage"]) != (release.commit, release.stage):
            return Outcome(name, f"VERSION says {fields}, not {PINS_PATH.name}", "")
        tarball = fetch_asset(
            release.version, TARBALL_NAME, release.assets[TARBALL_NAME].sha256
        )
        check_tarball(
            tarball,
            release.version,
            release.commit,
            version_file,
            release.assets[LAYER_NAME].sha256,
        )
    except BumpError as error:
        return Outcome(name, str(error), "")
    return Outcome(
        name,
        None,
        f"SHA-256 of {TARBALL_NAME} and {VERSION_NAME} match, and the installer accepts them",
    )


def verify(pins: Pins, everything: bool) -> Iterator[Outcome]:
    targets = list(pinned_targets(pins))
    with ThreadPoolExecutor(max_workers=HEAD_WORKERS) as pool:
        yield from pool.map(check_url, targets)
    yield check_default_release(pins)
    if everything:
        for target in targets:
            if target.download:
                yield check_content(target)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="verify_upstream.py",
        description=(
            f"Check that every URL in {PINS_PATH} answers and that the default t3os release "
            "still has its pinned contents."
        ),
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="also download the Ubuntu images and the package layer, about 7 GB",
    )
    parser.add_argument(
        "--quiet", action="store_true", help="print only failures and the summary"
    )
    options = parser.parse_args(argv)
    try:
        pins = parse_pins((ROOT / PINS_PATH).read_text(encoding="utf-8"))
    except (ArtifactError, OSError) as error:
        print(f"verify_upstream: {error}", file=sys.stderr)
        return 1
    failed = checked = 0
    for outcome in verify(pins, options.all):
        checked += 1
        if outcome.problem is not None:
            failed += 1
            print(
                f"FAIL {outcome.name}: {outcome.problem}", file=sys.stderr, flush=True
            )
        elif not options.quiet:
            print(f"ok   {outcome.name}: {outcome.detail}", flush=True)
    print(f"{checked - failed} of {checked} upstream checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
