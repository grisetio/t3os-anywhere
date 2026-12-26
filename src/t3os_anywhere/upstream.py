from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from importlib.resources import files
from pathlib import Path
from typing import Any

UPSTREAM_REPO = "pingdotgg/t3os"
TARBALL_NAME = "t3os.tar.gz"
LAYER_NAME = "t3os-packages.squashfs"
PACKAGE_LIST_NAME = "t3os-packages.txt"
VERSION_NAME = "VERSION"
RELEASE_ASSETS = (TARBALL_NAME, LAYER_NAME, PACKAGE_LIST_NAME, VERSION_NAME)
CLOUDIMG_KINDS = ("squashfs", "img", "vmlinuz", "initrd")
ARCHES = ("amd64", "arm64")
ARTIFACT_MODES = ("cloudimg", "layer")
ARCH_ALIASES = {
    "amd64": "amd64",
    "x86_64": "amd64",
    "arm64": "arm64",
    "aarch64": "arm64",
}
VERIFIED_ARCHES = ("amd64",)
DOWNLOAD_CHUNK_BYTES = 1 << 20


class ArtifactError(ValueError):
    pass


class ArtifactUnavailable(ArtifactError):
    pass


def pinned_text(value: Any, pattern: str, where: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(pattern, value, re.ASCII):
        raise ArtifactError(f"releases.json: {where} has the invalid value {value!r}")
    return value


def pinned_table(value: Any, names: tuple[str, ...], where: str) -> Mapping[str, Any]:
    if not isinstance(value, dict) or set(value) != set(names):
        found = sorted(value) if isinstance(value, dict) else value
        raise ArtifactError(
            f"releases.json: {where} needs exactly {sorted(names)}, found {found!r}"
        )
    return value


def release_asset_url(version: str, name: str) -> str:
    return f"https://github.com/{UPSTREAM_REPO}/releases/download/v{version}/{name}"


@dataclass(frozen=True)
class PinnedFile:
    url: str
    sha256: str


@dataclass(frozen=True)
class PinnedRelease:
    version: str
    tag: str
    stage: str
    commit: str
    published_at: str
    assets: dict[str, PinnedFile]

    @classmethod
    def parse(cls, version: str, value: Any) -> PinnedRelease:
        where = f"releases.{version}"
        pinned_text(version, r"\d+\.\d+\.\d+", "a version in releases")
        fields = pinned_table(
            value, ("tag", "stage", "commit", "published_at", "assets"), where
        )
        assets = {}
        for name, entry in pinned_table(
            fields["assets"], RELEASE_ASSETS, f"{where}.assets"
        ).items():
            place = f"{where}.assets.{name}"
            pinned = pinned_table(entry, ("url", "sha256"), place)
            url = re.escape(release_asset_url(version, name))
            assets[name] = PinnedFile(
                pinned_text(pinned["url"], url, f"{place}.url"),
                pinned_text(pinned["sha256"], r"[0-9a-f]{64}", f"{place}.sha256"),
            )
        published_at = pinned_text(
            fields["published_at"],
            r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ",
            f"{where}.published_at",
        )
        try:
            datetime.fromisoformat(published_at)
        except ValueError as error:
            raise ArtifactError(
                f"releases.json: {where}.published_at: {error}"
            ) from None
        return cls(
            version=version,
            tag=pinned_text(fields["tag"], re.escape(f"v{version}"), f"{where}.tag"),
            stage=pinned_text(fields["stage"], r"[a-z]*", f"{where}.stage"),
            commit=pinned_text(fields["commit"], r"[0-9a-f]{40}", f"{where}.commit"),
            published_at=published_at,
            assets=assets,
        )


@dataclass(frozen=True)
class UbuntuPins:
    version: str
    iso: PinnedFile
    iso_archive_url: str
    serial: str
    cloudimg_base_url: str
    cloudimg_serial_base_url: str
    cloudimg_sha256: dict[str, dict[str, str]]

    @classmethod
    def parse(cls, value: Any) -> UbuntuPins:
        fields = pinned_table(value, ("version", "iso", "cloudimg"), "ubuntu")
        iso = pinned_table(
            fields["iso"], ("url", "archive_url", "sha256"), "ubuntu.iso"
        )
        images = pinned_table(
            fields["cloudimg"],
            ("serial", "base_url", "serial_base_url", "sha256"),
            "ubuntu.cloudimg",
        )
        serial = pinned_text(
            images["serial"], r"\d{8}(\.\d+)?", "ubuntu.cloudimg.serial"
        )
        digests = {
            arch: {
                kind: pinned_text(
                    digest, r"[0-9a-f]{64}", f"ubuntu.cloudimg.sha256.{arch}.{kind}"
                )
                for kind, digest in pinned_table(
                    kinds, CLOUDIMG_KINDS, f"ubuntu.cloudimg.sha256.{arch}"
                ).items()
            }
            for arch, kinds in pinned_table(
                images["sha256"], ARCHES, "ubuntu.cloudimg.sha256"
            ).items()
        }
        https = r"https://[^\s?#]+[^/\s?#]"
        return cls(
            version=pinned_text(fields["version"], r"\d\d\.\d\d", "ubuntu.version"),
            iso=PinnedFile(
                pinned_text(iso["url"], https, "ubuntu.iso.url"),
                pinned_text(iso["sha256"], r"[0-9a-f]{64}", "ubuntu.iso.sha256"),
            ),
            iso_archive_url=pinned_text(
                iso["archive_url"], https, "ubuntu.iso.archive_url"
            ),
            serial=serial,
            cloudimg_base_url=pinned_text(
                images["base_url"], https, "ubuntu.cloudimg.base_url"
            ),
            cloudimg_serial_base_url=pinned_text(
                images["serial_base_url"],
                rf"https://[^\s?#]+/release-{re.escape(serial)}",
                "ubuntu.cloudimg.serial_base_url",
            ),
            cloudimg_sha256=digests,
        )


@dataclass(frozen=True)
class Pins:
    default: str
    releases: dict[str, PinnedRelease]
    ubuntu: UbuntuPins

    @property
    def current(self) -> PinnedRelease:
        return self.releases[self.default]


def parse_pins(text: str) -> Pins:
    try:
        value = json.loads(text)
    except ValueError as error:
        raise ArtifactError(f"releases.json: {error}") from None
    fields = pinned_table(value, ("default", "releases", "ubuntu"), "the top level")
    if not isinstance(fields["releases"], dict):
        raise ArtifactError("releases.json: releases must be an object")
    releases = {
        version: PinnedRelease.parse(version, entry)
        for version, entry in fields["releases"].items()
    }
    order = [tuple(map(int, version.split("."))) for version in releases]
    if order != sorted(order):
        raise ArtifactError("releases.json: releases must go from oldest to newest")
    default = pinned_text(fields["default"], r"\d+\.\d+\.\d+", "default")
    if default not in releases:
        raise ArtifactError(
            f"releases.json: the default {default!r} is not a pinned release"
        )
    return Pins(default, releases, UbuntuPins.parse(fields["ubuntu"]))


PINS = parse_pins(
    files("t3os_anywhere.assets").joinpath("releases.json").read_text(encoding="utf-8")
)

UPSTREAM_TAG = PINS.current.tag
UPSTREAM_VERSION = PINS.current.version
UPSTREAM_STAGE = PINS.current.stage
UPSTREAM_COMMIT = PINS.current.commit

T3OS_TARBALL_URL = PINS.current.assets[TARBALL_NAME].url
T3OS_TARBALL_SHA256 = PINS.current.assets[TARBALL_NAME].sha256
T3OS_LAYER_URL = PINS.current.assets[LAYER_NAME].url
T3OS_LAYER_SHA256 = PINS.current.assets[LAYER_NAME].sha256
UBUNTU_ISO_URL = PINS.ubuntu.iso.url
UBUNTU_ISO_ARCHIVE_URL = PINS.ubuntu.iso_archive_url
UBUNTU_ISO_SHA256 = PINS.ubuntu.iso.sha256

CLOUDIMG_BASE_URL = PINS.ubuntu.cloudimg_base_url
CLOUDIMG_SERIAL_BASE_URL = PINS.ubuntu.cloudimg_serial_base_url
CLOUDIMG_SHA256 = PINS.ubuntu.cloudimg_sha256


@dataclass(frozen=True)
class Artifact:
    name: str
    url: str
    sha256: str
    size_mib: int
    alternate_urls: tuple[str, ...] = ()

    @property
    def filename(self) -> str:
        return self.url.rsplit("/", 1)[1]

    def candidate_urls(self, base_url: str | None = None) -> tuple[str, ...]:
        if base_url:
            return (f"{validate_base_url(base_url)}/{self.filename}",)
        return (*self.alternate_urls, self.url)


def normalize_arch(arch: str) -> str:
    try:
        return ARCH_ALIASES[arch]
    except KeyError:
        raise ArtifactError(
            f"unsupported architecture {arch!r}; expected one of {sorted(ARCH_ALIASES)}"
        ) from None


def validate_base_url(base_url: str) -> str:
    parts = urllib.parse.urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ArtifactError(
            f"artifact base URL {base_url!r} must be an absolute http or https URL"
        )
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ArtifactError(
            "artifact base URL must not carry credentials, a query, or a fragment"
        )
    if any(ch.isspace() or ord(ch) < 32 or ch in "'\"`$\\" for ch in base_url):
        raise ArtifactError("artifact base URL contains unsafe characters")
    return base_url.rstrip("/")


def cloudimg_artifact(kind: str, arch: str) -> Artifact:
    arch = normalize_arch(arch)
    digests = CLOUDIMG_SHA256[arch]
    if kind not in digests:
        raise ArtifactError(
            f"unknown cloud image artifact {kind!r}; expected one of {sorted(digests)}"
        )
    stem = f"ubuntu-26.04-server-cloudimg-{arch}"
    paths = {
        "squashfs": (f"{stem}.squashfs", 340),
        "img": (f"{stem}.img", 850),
        "vmlinuz": (f"unpacked/{stem}-vmlinuz-generic", 32),
        "initrd": (f"unpacked/{stem}-initrd-generic", 90),
    }
    path, size_mib = paths[kind]
    return Artifact(
        name=f"cloudimg_{kind}",
        url=f"{CLOUDIMG_BASE_URL}/{path}",
        sha256=digests[kind],
        size_mib=size_mib,
        alternate_urls=(f"{CLOUDIMG_SERIAL_BASE_URL}/{path}",),
    )


def t3os_tarball() -> Artifact:
    return Artifact("t3os_tarball", T3OS_TARBALL_URL, T3OS_TARBALL_SHA256, 1)


def t3os_layer() -> Artifact:
    return Artifact("t3os_layer", T3OS_LAYER_URL, T3OS_LAYER_SHA256, 1200)


def ubuntu_iso() -> Artifact:
    return Artifact(
        "ubuntu_iso",
        UBUNTU_ISO_URL,
        UBUNTU_ISO_SHA256,
        2800,
        (UBUNTU_ISO_ARCHIVE_URL,),
    )


def install_artifacts(artifact_mode: str, arch: str) -> tuple[Artifact, ...]:
    arch = normalize_arch(arch)
    if artifact_mode == "cloudimg":
        return (t3os_tarball(), cloudimg_artifact("squashfs", arch))
    if artifact_mode == "layer":
        if arch != "amd64":
            raise ArtifactError(
                "artifact mode 'layer' exists only for amd64: upstream publishes no other package layer"
            )
        return (t3os_tarball(), t3os_layer(), ubuntu_iso())
    raise ArtifactError(
        f"unknown artifact mode {artifact_mode!r}; expected one of {ARTIFACT_MODES}"
    )


def rescue_artifacts(arch: str) -> tuple[Artifact, ...]:
    return (cloudimg_artifact("vmlinuz", arch), cloudimg_artifact("initrd", arch))


def pinned_digests(artifact_mode: str, arch: str) -> dict[str, str]:
    artifacts = (*install_artifacts(artifact_mode, arch), *rescue_artifacts(arch))
    return {artifact.name: artifact.sha256 for artifact in artifacts}


def resolve_url(artifact: Artifact, base_url: str | None = None) -> str:
    return artifact.candidate_urls(base_url)[0]


def sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def fetch_verified(
    artifact: Artifact,
    cache_dir: Path,
    base_url: str | None = None,
    timeout: float = 60,
) -> Path:
    destination = cache_dir / artifact.filename
    if destination.is_file():
        if sha256_file(destination) == artifact.sha256:
            return destination
        destination.unlink()
    cache_dir.mkdir(parents=True, exist_ok=True)
    failures = []
    for url in artifact.candidate_urls(base_url):
        descriptor, partial_name = tempfile.mkstemp(
            dir=cache_dir, prefix=f".{artifact.filename}."
        )
        partial = Path(partial_name)
        try:
            digest = hashlib.sha256()
            with (
                os.fdopen(descriptor, "wb") as stream,
                urllib.request.urlopen(url, timeout=timeout) as response,
            ):
                while chunk := response.read(DOWNLOAD_CHUNK_BYTES):
                    digest.update(chunk)
                    stream.write(chunk)
            if digest.hexdigest() == artifact.sha256:
                partial.replace(destination)
                return destination
            failures.append(f"{url}: SHA-256 {digest.hexdigest()}")
        except (OSError, http.client.HTTPException) as error:
            failures.append(f"{url}: {error}")
            if isinstance(error, urllib.error.HTTPError):
                error.close()
        finally:
            partial.unlink(missing_ok=True)
    raise ArtifactUnavailable(
        f"no source served {artifact.filename} with pinned SHA-256 {artifact.sha256}: "
        + "; ".join(failures)
    )
