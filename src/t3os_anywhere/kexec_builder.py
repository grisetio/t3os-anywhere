from __future__ import annotations

import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from importlib.resources import files
from pathlib import Path, PurePosixPath

from .upstream import CLOUDIMG_SHA256, cloudimg_artifact, fetch_verified, sha256_file

SCRIPTS = files("t3os_anywhere.assets").joinpath("scripts")
TOOLS = [
    "bash",
    "env",
    "id",
    "rmdir",
    "nohup",
    "jq",
    "dropbear",
    "dropbearconvert",
    "sgdisk",
    "mkfs.vfat",
    "mkfs.btrfs",
    "mkfs.xfs",
    "mkswap",
    "unsquashfs",
    "curl",
    "tar",
    "zstd",
    "lsblk",
    "rsync",
    "chroot",
    "sha256sum",
    "qemu-img",
    "install",
    "touch",
    "tail",
    "head",
    "cut",
    "sync",
    "date",
    "dirname",
    "mountpoint",
    "realpath",
    "truncate",
    "df",
    "wc",
    "tee",
    "xargs",
    "find",
    "du",
    "dd",
    "cmp",
    "seq",
    "base64",
]
TARGET = "t3os-kexec-rescue.target"


def verified(path: Path, expected: str) -> Path:
    if sha256_file(path) != expected:
        raise ValueError(f"{path}: SHA-256 mismatch (expected {expected})")
    return path


def cloud_file(cache: Path, arch: str, kind: str) -> Path:
    return fetch_verified(cloudimg_artifact(kind, arch), cache)


class Archive:
    def __init__(self):
        self.entries: dict[str, tuple[int, bytes]] = {}

    def add(self, name: str, data: bytes = b"", mode: int = 0o644):
        path = PurePosixPath(name.lstrip("/"))
        if not path.name or ".." in path.parts or "\x00" in name:
            raise ValueError(f"invalid archive path: {name}")
        for parent in path.parents:
            if parent.name:
                self.entries.setdefault(str(parent), (stat.S_IFDIR | 0o755, b""))
        self.entries[str(path)] = (
            mode | (0 if stat.S_IFMT(mode) else stat.S_IFREG),
            data,
        )

    def render(self) -> bytes:
        result = bytearray()
        entries = sorted(self.entries.items()) + [("TRAILER!!!", (0, b""))]
        for ino, (name, (mode, content)) in enumerate(entries, 1):
            encoded = os.fsencode(name) + b"\0"
            header = (
                ino,
                mode,
                0,
                0,
                2 if stat.S_ISDIR(mode) else 1,
                0,
                len(content),
                0,
                0,
                0,
                0,
                len(encoded),
                0,
            )
            result += b"070701" + "".join(f"{n:08x}" for n in header).encode()
            result += encoded
            result += bytes(-len(result) % 4)
            result += content
            result += bytes(-len(result) % 4)
        return bytes(result) + bytes(-len(result) % 512)


def binary(name: str) -> Path:
    for directory in os.get_exec_path():
        path = Path(directory, name)
        if (
            path.is_file()
            and os.access(path, os.X_OK)
            and path.resolve().name != "busybox"
        ):
            return path.resolve()
    raise FileNotFoundError(f"{name} is required; run in the VM development shell")


def libraries(binary_path: Path) -> set[Path]:
    result = subprocess.run(
        ["ldd", binary_path], check=False, text=True, capture_output=True
    )
    output = result.stdout + result.stderr
    if "statically linked" in output or "not a dynamic executable" in output:
        return set()
    if result.returncode or "not found" in output:
        raise OSError(f"cannot resolve libraries of {binary_path}: {output}")
    paths = {Path(p) for p in re.findall(r"(?:^|\s)(/[^\s]+)", output)}
    if not paths:
        raise OSError(f"empty library closure for {binary_path}")
    return paths


def add_tools(archive: Archive):
    libs = set()
    for name in TOOLS:
        path = binary(name)
        libs.update(libraries(path))
        archive.add(f"usr/bin/{name}", path.read_bytes(), 0o755)
    for path in sorted(libs):
        dest = str(path)
        if dest.startswith(("/lib/", "/lib64/")):
            dest = "/usr" + dest
        archive.add(dest, path.read_bytes(), 0o755)
    certs = Path("/etc/ssl/certs/ca-certificates.crt")
    if not certs.is_file() and os.environ.get("SSL_CERT_FILE"):
        certs = Path(os.environ["SSL_CERT_FILE"])
    archive.add(
        "etc/ssl/certs/ca-certificates.crt",
        certs.read_bytes(),
    )
    archive.add("etc/shells", b"/bin/bash\n/bin/sh\n")
    archive.add("etc/nsswitch.conf", b"passwd: files\ngroup: files\nhosts: files dns\n")
    archive.add("etc/hosts", b"127.0.0.1 localhost\n::1 localhost\n")


def add_units(archive: Archive):
    units = {
        TARGET: """[Unit]
Description=t3os in-memory installer
DefaultDependencies=no
Wants=basic.target t3os-kexec-deadman.service t3os-kexec-net.service systemd-networkd.service t3os-kexec-sshd.service
After=basic.target t3os-kexec-net.service
AllowIsolate=yes
""",
        "t3os-kexec-deadman.service": """[Unit]
DefaultDependencies=no
Before=t3os-kexec-net.service systemd-networkd.service network-pre.target
[Service]
Type=exec
ExecStart=/t3os-kexec/kexec_deadman.sh
Restart=on-failure
""",
        "t3os-kexec-net.service": """[Unit]
DefaultDependencies=no
Before=systemd-networkd.service
After=systemd-udev-trigger.service t3os-kexec-deadman.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/t3os-kexec/kexec_net.sh
""",
        "t3os-kexec-sshd.service": """[Unit]
DefaultDependencies=no
After=t3os-kexec-net.service systemd-networkd.service
ConditionPathExists=/t3os-kexec/authorized_keys
[Service]
Type=exec
ExecStart=/t3os-kexec/kexec_sshd.sh
Restart=on-failure
""",
    }
    for name, body in units.items():
        archive.add("etc/systemd/system/" + name, body.encode())
    archive.add(
        "init",
        f"#!/bin/sh\nexec /usr/lib/systemd/systemd --unit={TARGET}\n".encode(),
        0o755,
    )
    archive.add("t3os-kexec/deadman.conf", b"DEADMAN_TIMEOUT=300\n")
    for path in SCRIPTS.iterdir():
        if path.name.endswith(".sh") and path.name != "preflight_probe.sh":
            archive.add("t3os-kexec/" + path.name, path.read_bytes(), 0o755)


def rescue_layer(arch: str) -> bytes:
    if (
        platform.system() != "Linux"
        or {"amd64": "x86_64", "arm64": "aarch64"}[arch] != platform.machine()
    ):
        raise ValueError(f"building {arch} requires a native Linux host")
    archive = Archive()
    add_units(archive)
    add_tools(archive)
    return subprocess.run(
        ["zstd", "-q", "-T1", "-5", "-c"],
        input=archive.render(),
        stdout=subprocess.PIPE,
        check=True,
    ).stdout


def append_layer(base: Path, output: Path, layer: bytes):
    with base.open("rb") as src, output.open("wb") as stream:
        shutil.copyfileobj(src, stream)
        stream.write(bytes(-stream.tell() % 4))
        stream.write(layer)


def build_initrd(
    cache: Path, arch: str, output: Path, base: Path | None = None
) -> Path:
    source = (
        verified(base, CLOUDIMG_SHA256[arch]["initrd"])
        if base
        else cloud_file(cache, arch, "initrd")
    )
    tools = output.parent / "t3os-kexec-tools.cpio.zst"
    if output.resolve() in {source.resolve(), tools.resolve()}:
        raise ValueError("combined initrd needs a separate output path")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        layer = rescue_layer(arch)
        compressed = Path(temp, "tools")
        compressed.write_bytes(layer)
        combined = Path(temp, "combined")
        append_layer(source, combined, layer)
        compressed.replace(tools)
        combined.replace(output)
    return output


def run_build_kexec(args) -> int:
    try:
        output = build_initrd(args.cache_dir, args.arch, args.output, args.base_initrd)
        result = {
            "output": str(output),
            "sha256": sha256_file(output),
            "arch": args.arch,
        }
        print(json.dumps(result) if args.json else f"{result['sha256']}  {output}")
        return 0
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"build-kexec: {error}", file=sys.stderr)
        return 1
