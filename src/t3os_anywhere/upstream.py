from __future__ import annotations

import hashlib
import http.client
import os
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

UPSTREAM_TAG = "v0.0.4"
UPSTREAM_VERSION = "0.0.4"
UPSTREAM_STAGE = "alpha"
UPSTREAM_COMMIT = "dcbf1566c10c0ebd4874b773055e65405cc8fd53"

T3OS_TARBALL_URL = (
    "https://github.com/pingdotgg/t3os/releases/download/v0.0.4/t3os.tar.gz"
)
T3OS_TARBALL_SHA256 = "406905cae9e15f3673722ec57b18cadcb776491c4b72a0608a6750a1f96430d9"
T3OS_LAYER_URL = (
    "https://github.com/pingdotgg/t3os/releases/download/v0.0.4/t3os-packages.squashfs"
)
T3OS_LAYER_SHA256 = "44a917aa463116c9f4155f88ad96f6875189b0aebdd9f2f3d09d8a67e25a95e8"
UBUNTU_ISO_URL = "https://releases.ubuntu.com/26.04/ubuntu-26.04-live-server-amd64.iso"
UBUNTU_ISO_ARCHIVE_URL = (
    "https://old-releases.ubuntu.com/releases/26.04/ubuntu-26.04-live-server-amd64.iso"
)
UBUNTU_ISO_SHA256 = "dec49008a71f6098d0bcfc822021f4d042d5f2db279e4d75bdd981304f1ca5d9"

CLOUDIMG_BASE_URL = "https://cloud-images.ubuntu.com/releases/26.04/release"
CLOUDIMG_SERIAL_BASE_URL = (
    "https://cloud-images.ubuntu.com/releases/resolute/release-20261212"
)
CLOUDIMG_SHA256 = {
    "amd64": {
        "squashfs": "79b8a3ba2edbf72379063ac1a19436585af3012f755ef87e01e508360069d8c0",
        "img": "3deac6366b7ab3a2f0c60e96292362ec707ea245c8a5d3cbdff02f5afaa6f1c0",
        "vmlinuz": "f913bd9c704ac8a5fc7f06603d8edc5f93714e9ebadade2a846c4cb0beb410a3",
        "initrd": "c8fb2cb54fcf0de1ab0e7551b3ffec21c48f61515681e396ea8ab9170f7d2997",
    },
    "arm64": {
        "squashfs": "750d91bd45cd6ed42193b1855063c05d48075354951a78a18008236af73d35ce",
        "img": "7fd0f52ad740e2ab1b174b3019eded655ed9334a5815098eb0e8c0056b9ee950",
        "vmlinuz": "e5158ae0a8fe66c649b77e036632c1327d3b199a8a17debeea3f3b66dd010ea9",
        "initrd": "58ae7be800309d8467c2a8824a31767e9c4a0890c8960ffb42913ab753e8ec4a",
    },
}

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
