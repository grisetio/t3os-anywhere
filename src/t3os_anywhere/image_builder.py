from __future__ import annotations

import contextlib
import http.server
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import uuid
from pathlib import Path

from . import upstream
from .kexec_builder import (
    TARGET,
    Archive,
    append_layer,
    build_initrd,
    cloud_file,
    verified,
)
from .profiles import file_patches, render_firewall
from .storage import size_layout

DISK_ID = "t3os-image"
HOST_IP = "10.0.2.2"


@contextlib.contextmanager
def cleanup_on_termination():
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def terminate(signum, frame):
        raise SystemExit(128 + signum)

    previous = signal.signal(signal.SIGTERM, terminate)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def local_artifacts(
    cache: Path, artifacts: tuple[upstream.Artifact, ...]
) -> dict[str, Path]:
    result = {}
    for artifact in artifacts:
        sibling = cache.parent / "upstream-t3os" / artifact.filename
        if sibling.is_file():
            path = verified(sibling, artifact.sha256)
        else:
            path = upstream.fetch_verified(artifact, cache)
        result[artifact.filename] = path
    return result


@contextlib.contextmanager
def artifact_server(paths: dict[str, Path], bind_host: str = "127.0.0.1"):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self):
            self.serve(False)

        def do_GET(self):
            self.serve(True)

        def serve(self, body):
            path = paths.get(self.path.removeprefix("/"))
            if path is None:
                self.send_error(404)
                return
            with path.open("rb") as stream:
                size = os.fstat(stream.fileno()).st_size
                probe = self.headers.get("Range") == "bytes=0-0" and size > 0
                self.send_response(206 if probe else 200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(1 if probe else size))
                if probe:
                    self.send_header("Content-Range", f"bytes 0-0/{size}")
                self.end_headers()
                if body and probe:
                    self.wfile.write(stream.read(1))
                elif body:
                    shutil.copyfileobj(stream, self.wfile, 1 << 20)

        def log_message(self, fmt, *args):
            pass

    class IPv6Server(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6

    server_cls = IPv6Server if ":" in bind_host else http.server.ThreadingHTTPServer
    with server_cls((bind_host, 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def image_config(args, base_url: str):
    size = args.disk_size_gib
    if args.arch not in upstream.VERIFIED_ARCHES:
        raise ValueError(f"{args.arch}: upstream t3os images support amd64 only")
    if size < 16 or args.format not in {"raw", "qcow2"}:
        raise ValueError("use qcow2 or raw and a disk of at least 16 GiB")
    swap, t3 = size_layout(size * 2**30, 4096)
    artifacts = upstream.install_artifacts("cloudimg", args.arch)
    return {
        "mode": "image",
        "storage": {
            "selected_disk_by_id": f"/dev/disk/by-id/virtio-{DISK_ID}",
            "disk_bytes": size * 2**30,
            "serial": DISK_ID,
            "vg_name": "t3os-vg",
            "swap_gib": swap,
            "t3_lv_gib": t3,
        },
        "profile": {
            "t3os_user": args.user,
            "network_profile": args.network_profile,
            "kernel_profile": args.kernel_profile,
            "allow_cloud_metadata": args.allow_cloud_metadata,
            "t3code_channel": args.t3code_channel,
            "offline_firstboot": args.offline_firstboot,
            "t3os_install_ping": False,
        },
        "build_id": uuid.uuid4().hex,
        "patches": [
            patch.to_dict()
            for patch in file_patches(args.network_profile, args.kernel_profile)
        ],
        "upstream_tag": upstream.UPSTREAM_TAG,
        "upstream_commit": upstream.UPSTREAM_COMMIT,
        "artifact_mode": "cloudimg",
        "artifacts": {
            a.name: {"url": f"{base_url}/{a.filename}", "sha256": a.sha256}
            for a in artifacts
        },
    }


def image_layer(config: dict, firewall: str) -> bytes:
    archive = Archive()
    archive.add("t3os-kexec/config.json", json.dumps(config).encode(), 0o600)
    archive.add("t3os-kexec/firewall.nft", firewall.encode())
    archive.add("t3os-kexec/resolv.conf", b"nameserver 10.0.2.3\n")
    archive.add(
        "t3os-kexec/networkd/10-image.network",
        b"""[Match]
Name=en* eth*
[Network]
Address=10.0.2.15/24
Gateway=10.0.2.2
IPv6AcceptRA=no
""",
    )
    archive.add(
        "etc/systemd/system/t3os-image.service",
        b"""[Unit]
After=systemd-networkd.service t3os-kexec-net.service
[Service]
Type=oneshot
TimeoutStartSec=0
StandardOutput=tty
StandardError=tty
TTYPath=/dev/ttyS0
ExecStart=/t3os-kexec/build
""",
    )
    archive.add(
        f"etc/systemd/system/{TARGET}.wants/t3os-image.service",
        b"../t3os-image.service",
        0o120777,
    )
    archive.add(
        "t3os-kexec/build",
        b"""#!/bin/sh
set -eu
trap 'sync; poweroff -f' EXIT
cd /t3os-kexec
run=/run/t3os-anywhere
install -d -m 700 "$run/payload"
cp config.json "$run/config.json"
cp firewall.nft "$run/payload/"
udevadm settle
./target_worker.sh "$run/config.json"
jq -e '.state == "done" and .phase == "finalize"' "$run/status.json"
echo T3OS_IMAGE_COMPLETE
""",
        0o755,
    )
    return archive.render()


def qemu_base(memory_mib: int = 4096) -> list[str]:
    return [
        "qemu-system-x86_64",
        "-machine",
        "q35,accel=kvm",
        "-cpu",
        "host",
        "-smp",
        "4",
        "-m",
        str(memory_mib),
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "stdio",
    ]


def disk_args(path: Path, fmt: str, serial: str) -> list[str]:
    filename = str(path.resolve()).replace(",", ",,")
    return [
        "-drive",
        f"file={filename},if=none,id={serial},format={fmt},discard=unmap",
        "-device",
        f"virtio-blk-pci,drive={serial},serial={serial}",
    ]


def builder_command(kernel: Path, initrd: Path, disk: Path, fmt: str) -> list[str]:
    return [
        *qemu_base(),
        "-no-reboot",
        "-kernel",
        str(kernel),
        "-initrd",
        str(initrd),
        "-append",
        f"rd.systemd.unit={TARGET} systemd.unit={TARGET} panic=10 console=tty0 console=ttyS0,115200n8 quiet",
        "-nic",
        "user,model=virtio-net-pci",
        *disk_args(disk, fmt, DISK_ID),
    ]


def build_image(args):
    output = args.output.resolve()
    if output.exists():
        raise FileExistsError(f"refusing to overwrite {output}")
    output.parent.mkdir(exist_ok=True, parents=True)
    cache = args.cache_dir
    image_config(args, "")
    firewall = render_firewall(args.network_profile, 22, args.allow_cloud_metadata)
    paths = local_artifacts(cache, upstream.install_artifacts("cloudimg", args.arch))
    kernel = cloud_file(cache, args.arch, "vmlinuz")
    with (
        cleanup_on_termination(),
        tempfile.TemporaryDirectory(dir=output.parent) as temp,
        artifact_server(paths) as port,
    ):
        directory = Path(temp)
        config = image_config(args, f"http://{HOST_IP}:{port}")
        base = build_initrd(cache, args.arch, directory / "rescue.img")
        initrd = directory / "image.img"
        append_layer(base, initrd, image_layer(config, firewall))
        disk = directory / "disk"
        subprocess.run(
            [
                "qemu-img",
                "create",
                "-q",
                "-f",
                args.format,
                disk,
                f"{args.disk_size_gib}G",
            ],
            check=True,
        )
        command = builder_command(kernel, initrd, disk, args.format)
        with (directory / "serial.log").open("w+b") as log:
            try:
                result = subprocess.run(
                    command,
                    check=False,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    timeout=3600,
                )
                log.seek(0)
                if result.returncode or not any(
                    line.strip() == b"T3OS_IMAGE_COMPLETE" for line in log
                ):
                    raise RuntimeError(
                        f"image VM did not finish (exit {result.returncode})"
                    )
            except (RuntimeError, subprocess.SubprocessError):
                log.seek(0)
                sys.stderr.write(log.read().decode(errors="replace"))
                raise
        if args.format == "qcow2":
            subprocess.run(["qemu-img", "check", "-q", disk], check=True)
        os.link(disk, output)
        return {
            "output": str(output),
            "format": args.format,
            "build_id": config["build_id"],
            "size_gib": args.disk_size_gib,
        }


def run_build_image(args) -> int:
    try:
        result = build_image(args)
        print(json.dumps(result) if args.json else result["output"])
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"build-image: {error}", file=sys.stderr)
        return 1
