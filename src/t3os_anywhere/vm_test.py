from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

from . import upstream
from .image_builder import (
    HOST_IP,
    artifact_server,
    build_image,
    cleanup_on_termination,
    disk_args,
    local_artifacts,
    qemu_base,
)
from .kexec_builder import (
    SCRIPTS,
    TARGET,
    Archive,
    append_layer,
    binary,
    build_initrd,
    cloud_file,
    libraries,
)


@dataclasses.dataclass(frozen=True)
class Scenario:
    name: str
    disk_gib: int = 32
    uefi: bool = False
    network: str = "dhcp"
    second_disk: bool = False
    image: bool = False


SCENARIOS = {
    item.name: item
    for item in (
        Scenario("uefi-dhcp", uefi=True),
        Scenario("bios-static-slash32", network="slash32"),
        Scenario("ipv6-only", network="ipv6"),
        Scenario("small-disk", 24),
        Scenario("large-disk", 128),
        Scenario("multi-disk-refusal", second_disk=True),
        Scenario("deadman-fallback"),
        Scenario("snapshot-rollback", uefi=True),
        Scenario("cloud-image-clones", uefi=True, image=True),
    )
}


def select_scenarios(names, benchmark=False):
    selected = list(
        dict.fromkeys(part for name in names or [] for part in name.split(","))
    )
    if not selected or selected == ["all"]:
        selected = list(SCENARIOS)
    unknown = set(selected) - SCENARIOS.keys()
    if unknown:
        raise ValueError(f"unknown VM scenarios: {', '.join(sorted(unknown))}")
    if benchmark and "large-disk" not in selected:
        selected.append("large-disk")
    return [SCENARIOS[name] for name in selected]


def find_ovmf() -> tuple[Path, Path]:
    directories: list[Path] = []
    if env_dir := os.environ.get("T3OS_OVMF_DIR"):
        directories.append(Path(env_dir))
    directories.extend(
        [
            Path("/run/libvirt/nix-ovmf"),
            Path("/usr/share/OVMF"),
            Path("/usr/share/edk2/ovmf"),
        ]
    )
    directories.extend(sorted(Path("/nix/store").glob("*-OVMF-*-fd/FV"), reverse=True))
    for directory in directories:
        for code, variables in (
            ("edk2-x86_64-code.fd", "edk2-i386-vars.fd"),
            ("OVMF_CODE_4M.fd", "OVMF_VARS_4M.fd"),
            ("OVMF_CODE.fd", "OVMF_VARS.fd"),
        ):
            if (directory / code).is_file() and (directory / variables).is_file():
                return directory / code, directory / variables
    raise FileNotFoundError("OVMF firmware code and variable template not found")


def net_config(scenario: Scenario) -> dict:
    settings = {"match": {"macaddress": "52:54:00:0a:00:15"}, "accept-ra": False}
    if scenario.network == "dhcp":
        settings.update(dhcp4=True)
        settings["dhcp-identifier"] = "mac"
    else:
        v6 = scenario.network == "ipv6"
        settings.update(
            optional=True,
            dhcp4=False,
            dhcp6=False,
            addresses=["fec0::15/128" if v6 else "10.0.2.15/32"],
            routes=[
                {"to": "default", "via": "fec0::2" if v6 else HOST_IP, "on-link": True}
            ],
            nameservers={"addresses": ["fec0::3" if v6 else "10.0.2.3"]},
        )
    return {"version": 2, "ethernets": {"uplink": settings}}


def qemu_command(
    scenario, directory, port, guest_port, firmware=None, passt_socket=None
):
    if scenario.network == "ipv6":
        sock = str((passt_socket or (directory / "passt.sock")).resolve()).replace(
            ",", ",,"
        )
        net_args = [
            "-netdev",
            f"stream,id=net0,server=off,addr.type=unix,addr.path={sock}",
            "-device",
            "virtio-net-pci,netdev=net0,mac=52:54:00:0a:00:15",
        ]
    else:
        net = f"user,model=virtio-net-pci,mac=52:54:00:0a:00:15,hostfwd=tcp:127.0.0.1:{port}-:{guest_port}"
        net_args = ["-nic", net]
    seed = str((directory / "seed.img").resolve()).replace(",", ",,")
    cmd = [
        *qemu_base(),
        *net_args,
        "-device",
        "qemu-xhci",
        "-drive",
        f"file={seed},format=raw,if=none,id=seed,readonly=on",
        "-device",
        "usb-storage,drive=seed,removable=on",
        *disk_args(directory / "disk.qcow2", "qcow2", "t3os-target"),
    ]
    if scenario.second_disk:
        cmd.extend(disk_args(directory / "other.raw", "raw", "untouched"))
    if scenario.uefi:
        code, variables = firmware or find_ovmf()
        cmd.extend(
            [
                "-drive",
                f"if=pflash,format=raw,readonly=on,file={code}",
                "-drive",
                f"if=pflash,format=raw,file={variables}",
            ]
        )
    return cmd


def command(*args, **kwargs):
    result = subprocess.run(args, capture_output=True, check=False, **kwargs)
    if result.returncode:
        raise RuntimeError(
            f"{args[0]} exited {result.returncode}: {result.stdout.decode(errors='replace')}{result.stderr.decode(errors='replace')}"
        )
    return result.stdout.decode()


def make_seed(directory: Path, hostname: str, scenario: Scenario, port: int):
    public_key = (directory / "operator.pub").read_text().strip()
    config = {
        "ssh_authorized_keys": [public_key],
        "ssh_pwauth": False,
        "ssh_genkeytypes": ["ed25519"],
    }
    if not scenario.image and port != 22:
        config["write_files"] = [
            {
                "path": "/etc/ssh/sshd_config.d/01-vm-port.conf",
                "content": f"Port {port}\n",
            }
        ]
        config["runcmd"] = [
            "systemctl daemon-reload",
            "systemctl disable --now ssh.socket",
            "systemctl enable --now ssh.service",
            "systemctl restart ssh.service",
        ]
    docs = {
        "meta-data": json.dumps({"instance-id": hostname, "local-hostname": hostname}),
        "user-data": "#cloud-config\n" + json.dumps(config),
        "network-config": json.dumps(net_config(scenario)),
    }
    seed = directory / "seed.img"
    with seed.open("xb") as stream:
        stream.truncate(8 << 20)
    command("mformat", "-i", seed, "-v", "CIDATA", "::")
    for name, data in docs.items():
        path = directory / name
        path.write_text(data + "\n")
        command("mcopy", "-i", seed, path, "::" + name)


def log_failure(path: Path):
    sys.stderr.write(path.read_text(errors="replace"))


class Guest:
    def __init__(self, scenario, directory, base, hostname):
        self.scenario = scenario
        self.directory = directory
        self.log = directory / "serial.log"
        self.host = "::1" if scenario.network == "ipv6" else "127.0.0.1"
        family = socket.AF_INET6 if scenario.network == "ipv6" else socket.AF_INET
        with socket.socket(family) as reserve:
            reserve.bind((self.host, 0))
            self.port = reserve.getsockname()[1]
        self.guest_port = 2222 if scenario.network == "slash32" else 22
        self.identity = directory / "operator"
        self.hosts = directory / "known_hosts"
        self.user = "t3os" if scenario.image else "ubuntu"
        command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.identity)
        make_seed(directory, hostname, scenario, self.guest_port)
        command(
            "qemu-img",
            "create",
            "-q",
            "-f",
            "qcow2",
            "-F",
            "qcow2",
            "-b",
            base.resolve(),
            directory / "disk.qcow2",
            f"{scenario.disk_gib}G",
        )
        if scenario.second_disk:
            with (directory / "other.raw").open("xb") as stream:
                stream.write(b"t3os second disk: do not touch")
                stream.truncate(128 << 20)
        firmware = None
        if scenario.uefi:
            code, template = find_ovmf()
            variables = directory / "OVMF_VARS.fd"
            shutil.copyfile(template, variables)
            firmware = code, variables
        self.passt_socket = (
            Path(tempfile.gettempdir()) / f"t3os-passt-{os.getpid()}-{self.port}.sock"
            if scenario.network == "ipv6"
            else None
        )
        self.passt = None
        self.argv = qemu_command(
            scenario, directory, self.port, self.guest_port, firmware, self.passt_socket
        )

    @contextlib.contextmanager
    def running(self):
        passt_log = None
        if self.passt_socket is not None:
            passt_log = (self.directory / "passt.log").open("wb")
            self.passt = subprocess.Popen(
                [
                    "passt",
                    "-6",
                    "-f",
                    "-1",
                    "-s",
                    str(self.passt_socket),
                    "-a",
                    "fec0::15",
                    "-g",
                    "fec0::2",
                    "--map-host-loopback",
                    "fec0::2",
                    "--dns-forward",
                    "fec0::3",
                    "--dns-host",
                    "2606:4700:4700::1111",
                    "--no-ra",
                    "--no-dhcpv6",
                    "-t",
                    f"::1/{self.port}:{self.guest_port}",
                ],
                stdin=subprocess.DEVNULL,
                stdout=passt_log,
                stderr=subprocess.STDOUT,
            )
            deadline = time.monotonic() + 10
            while not self.passt_socket.exists() and self.passt.poll() is None:
                if time.monotonic() > deadline:
                    raise RuntimeError("passt did not create its UNIX socket")
                time.sleep(0.05)
            if self.passt.poll() is not None:
                passt_log.close()
                raise RuntimeError(
                    "passt exited early: "
                    + (self.directory / "passt.log").read_text(errors="replace")
                )
        try:
            with self.log.open("wb") as stream:
                self.process = subprocess.Popen(
                    self.argv,
                    stdin=subprocess.DEVNULL,
                    stdout=stream,
                    stderr=subprocess.STDOUT,
                )
                try:
                    yield self
                except BaseException:
                    log_failure(self.log)
                    raise
                finally:
                    if self.process.poll() is None:
                        self.process.terminate()
                        try:
                            self.process.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            self.process.kill()
                            self.process.wait()
        finally:
            if self.passt is not None:
                if self.passt.poll() is None:
                    self.passt.terminate()
                    try:
                        self.passt.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        self.passt.kill()
                        self.passt.wait()
                if passt_log is not None:
                    passt_log.close()
                if self.passt_socket is not None:
                    self.passt_socket.unlink(missing_ok=True)

    def ssh(self, script, *, timeout=120, data=None, accept_new=False):
        policy = "accept-new" if accept_new else "yes"
        return command(
            "ssh",
            "-F",
            "/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "HostKeyAlgorithms=ssh-ed25519",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            f"StrictHostKeyChecking={policy}",
            "-o",
            f"UserKnownHostsFile={self.hosts}",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-p",
            str(self.port),
            "-i",
            self.identity,
            f"{self.user}@{self.host}",
            script,
            timeout=timeout,
            input=data,
        ).strip()

    def wait(self, previous=None, *, root=None):
        deadline = time.monotonic() + 300
        error = "boot ID did not change"
        script = "cat /proc/sys/kernel/random/boot_id"
        if root:
            script = (
                f'test "$(findmnt -rn -o FSROOT /)" = {shlex.quote(root)} && {script}'
            )
        while time.monotonic() < deadline and self.process.poll() is None:
            try:
                boot = self.ssh(
                    script,
                    timeout=10,
                    accept_new=not self.hosts.exists(),
                )
                if boot and boot != previous:
                    return boot
            except (RuntimeError, subprocess.TimeoutExpired) as exc:
                error = str(exc)
            time.sleep(2)
        raise RuntimeError(f"{self.scenario.name}: SSH unavailable: {error}")

    def reboot(self):
        before = self.ssh("cat /proc/sys/kernel/random/boot_id")
        self.ssh("sudo systemctl reboot --no-block")
        return self.wait(before)


def provision_kexec(guest: Guest):
    program = binary("kexec")
    files = Archive()
    files.add("usr/local/sbin/kexec", program.read_bytes(), 0o755)
    for path in libraries(program):
        if str(path).startswith("/nix/store/"):
            files.add(str(path), path.read_bytes(), 0o755)
    guest.ssh(
        "cd / && sudo cpio --quiet -id && sudo kexec --version", data=files.render()
    )


def deadman(guest, cache, initrd, files, url):
    session = Archive()
    session.add("t3os-kexec/deadman.conf", b"DEADMAN_TIMEOUT=15\n")
    combined = guest.directory / "deadman.img"
    append_layer(initrd, combined, session.render())
    kernel = cloud_file(cache, "amd64", "vmlinuz")
    for path in (combined, kernel):
        files[path.name] = path
        guest.ssh(
            f"cd /run && sudo curl -qfsS {url}/{path.name} -o {path.name} && echo '{upstream.sha256_file(path)}  {path.name}' | sha256sum -c -"
        )
    old = guest.ssh("cat /proc/sys/kernel/random/boot_id")
    guest.ssh(
        f"sudo sh -ec 'cd /run; echo unchanged >/etc/old-os; sync; kexec -s -l {kernel.name} --initrd=deadman.img --append=\"rd.systemd.unit={TARGET} systemd.unit={TARGET} console=tty0 console=ttyS0,115200n8 panic=10\"; test $(cat /sys/kernel/kexec_loaded) = 1; systemd-run --on-active=2 /usr/local/sbin/kexec -e'"
    )
    guest.wait(old)
    if (
        "dead-man timer expired" not in guest.log.read_text(errors="replace")
        or guest.ssh("cat /etc/old-os") != "unchanged"
    ):
        raise RuntimeError(
            "no evidence of rescue timeout and recovery of the original OS"
        )


def attach_benchmark_disk(guest: Guest):
    path = guest.directory / "ext4.qcow2"
    command("qemu-img", "create", "-q", "-f", "qcow2", path, "1G")
    guest.argv.extend(disk_args(path, "qcow2", "t3os-bench-ext4"))


def benchmark_sqlite(guest: Guest):
    guest.ssh(
        "cat >/run/user/$(id -u)/sqlite_bench.py",
        data=SCRIPTS.joinpath("sqlite_bench.py").read_bytes(),
    )
    script = """
set -euo pipefail
bench=/run/user/$(id -u)/sqlite_bench.py
work=$(mktemp -d "$HOME/bench.XXXXXXXX")
xfs=$(mktemp -d "$HOME/.t3/userdata/bench.XXXXXXXX")
cleanup() {
  if mountpoint -q "$work/ext4"; then sudo umount "$work/ext4"; fi
  rm -rf "$work" "$xfs" "$bench"
}
trap cleanup EXIT
mkdir "$work"/{btrfs,nodatacow,ext4}
chattr +C "$work/nodatacow"
lsattr -d "$work/nodatacow" | grep -q C
scratch=/dev/disk/by-id/virtio-t3os-bench-ext4
test "$(lsblk -dnro SERIAL "$scratch")" = t3os-bench-ext4
test "$(sudo blockdev --getsize64 "$scratch")" = 1073741824
test -z "$(lsblk -nro FSTYPE,MOUNTPOINTS "$scratch" | tr -d '[:space:]')"
sudo mkfs.ext4 -q "$scratch"
sudo mount "$scratch" "$work/ext4"
sudo chown "$(id -u):$(id -g)" "$work/ext4"
for path in "$work/btrfs" "$work/nodatacow" "$xfs" "$work/ext4"; do
  findmnt -rn -o FSTYPE --target "$path"
  python3 "$bench" --dir "$path" --ops 500 --json
done
"""
    lines = guest.ssh("bash -se", timeout=900, data=script.encode()).splitlines()
    if lines[::2] != ["btrfs", "btrfs", "xfs", "ext4"]:
        raise RuntimeError(f"unexpected filesystems: {lines[::2]}")
    names = ("btrfs", "btrfs-nodatacow", "xfs", "ext4")
    return dict(zip(names, (json.loads(row) for row in lines[1::2]), strict=True))


def exercise_rollback(guest: Guest):
    guest.ssh("sudo sh -ec 'echo dirty >/etc/rollback-canary; t3os-rollback 1'")
    guest.reboot()
    guest.ssh(
        "test ! -e /etc/rollback-canary && findmnt -rn -o FSROOT / | grep -E '^/@rollback-1-'"
    )
    service = """
set -eu
cat >/etc/systemd/system/fail-boot.service <<'UNIT'
[Unit]
Before=t3os-boot-confirm.service
[Service]
Type=oneshot
ExecStart=/bin/sh -ec 'grub-editenv /boot/efi/EFI/t3os/bootcount.grubenv list | grep -qx boot_left=0; echo T3OS_FAILED_BOOT >/dev/ttyS0; systemctl reboot --no-block'
[Install]
WantedBy=multi-user.target
UNIT
systemctl enable fail-boot.service
grub-editenv /boot/efi/EFI/t3os/bootcount.grubenv set boot_left=1
"""
    guest.ssh("sudo sh -s", data=service.encode())
    previous = guest.ssh("cat /proc/sys/kernel/random/boot_id")
    guest.ssh("sudo systemctl reboot --no-block")
    guest.wait(previous, root="/@lkg")
    if "T3OS_FAILED_BOOT" not in guest.log.read_text(errors="replace"):
        raise RuntimeError("ESP counter was not decremented before fallback")


def cli_args(guest, args, url, initrd):
    flags = [
        "--port",
        str(guest.port),
        "--identity",
        str(guest.identity),
        "--known-hosts",
        str(guest.hosts),
        "--ssh-option",
        "HostKeyAlgorithms=ssh-ed25519",
        "--ssh-option",
        "PubkeyAcceptedAlgorithms=ssh-ed25519",
        "--state-dir",
        str(guest.directory / "state"),
        "--artifact-base-url",
        url,
        "--no-install-ping",
        "--user",
        "t3os",
        "--ssh-port",
        str(guest.guest_port),
        "--json",
    ]
    if not args.online:
        flags.append("--offline-firstboot")
    operation = "plan" if guest.scenario.second_disk else "apply"
    if operation == "apply":
        flags += [
            "--disk",
            "/dev/disk/by-id/virtio-t3os-target",
            "--ssh-keys-file",
            str(guest.identity.with_suffix(".pub")),
            "--cache-dir",
            str(args.cache_dir),
            "--kexec-initrd",
            str(initrd),
        ]
    return [
        sys.executable,
        "-m",
        "t3os_anywhere",
        operation,
        f"ubuntu@{guest.host}",
        *flags,
    ]


def run_install(guest, args, url, initrd):
    argv = cli_args(guest, args, url, initrd)
    if args.verbose:
        print(shlex.join(argv), file=sys.stderr)
    result = subprocess.run(
        argv,
        check=False,
        stdout=subprocess.PIPE,
        stderr=None if args.verbose else subprocess.PIPE,
        text=True,
        timeout=14400,
    )
    transcript = result.stdout + (result.stderr or "")
    (guest.directory / "install.log").write_text(transcript)
    if guest.scenario.second_disk:
        if result.returncode == 0 or "choose it with --disk" not in transcript:
            raise RuntimeError(f"expected disk selection refusal, got: {transcript}")
        return
    if result.returncode != 0:
        raise RuntimeError(f"installer exited {result.returncode}: {transcript}")
    if args.verbose:
        print(transcript, file=sys.stderr)
    report = json.loads(result.stdout)
    expected = "verified" if args.online else "installed_offline_deferred"
    if report.get("status") != expected:
        raise RuntimeError(f"expected {expected}: {transcript}")
    pin = Path(report.get("known_hosts", ""))
    if (
        not pin.is_file()
        or pin.resolve().parent.parent != guest.directory.resolve() / "state"
    ):
        raise RuntimeError("missing installed host key pin")
    guest.hosts = pin
    guest.user = "t3os"
    guest.wait()
    checks = """
set -eu
test "$(findmnt -rn -o FSTYPE /)" = btrfs
test "$(findmnt -rn -o FSTYPE /home)" = btrfs
test -d /.snapshots/1/snapshot
test -f /var/lib/t3os/storage.done
systemctl is-active t3os-firewall.service
systemctl is-active t3os-boot-confirm.service
nft list table inet t3os | grep -q 'reject with icmpx'
test "$(systemctl is-enabled t3os-wifi.service)" = masked
test "$(systemctl is-enabled avahi-daemon.socket)" = masked
test "$(systemctl is-enabled avahi-daemon.service)" = masked
"""
    if guest.scenario.network == "slash32":
        checks += "ip -4 addr show | grep -q '10.0.2.15/32'\nip -4 route | grep -q 'via 10.0.2.2.*onlink'\n"
    if guest.scenario.network == "ipv6":
        checks += "test -z \"$(ip -4 -o addr show scope global)\"\nip -6 -o addr show | grep -F 'fec0::15/128'\nip -6 route show default | grep -F 'via fec0::2'\n"
    if guest.scenario.name == "small-disk":
        checks += "test ! -e /dev/t3os-vg/t3\ntest -b /dev/t3os-vg/swap\n"
    if guest.scenario.name == "large-disk":
        checks += """
test "$(findmnt -rn -o FSTYPE /var/lib/t3)" = xfs
mountpoint /home/t3os/.t3/userdata
mountpoint /home/t3os/.t3/runtime
"""
    guest.ssh("sudo sh -s", data=checks.encode())


def image_options(args, output):
    return SimpleNamespace(
        output=output,
        cache_dir=args.cache_dir,
        format="qcow2",
        disk_size_gib=32,
        arch="amd64",
        network_profile="vps",
        kernel_profile="lts",
        allow_cloud_metadata=False,
        user="t3os",
        t3code_channel="stable",
        offline_firstboot=not args.online,
    )


def image_scenario(scenario, directory, image):
    seen = []
    for hostname in ("t3os-alpha", "t3os-beta"):
        clone = directory / hostname
        clone.mkdir()
        with Guest(scenario, clone, image, hostname).running() as guest:
            guest.wait()
            guest.ssh("sudo cloud-init status --wait")
            data = guest.ssh(
                "hostname; cat /etc/machine-id; ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub; id -un"
            ).splitlines()
            if (
                len(data) != 4
                or data[0] != hostname
                or data[3] != "t3os"
                or not re.fullmatch("[a-f0-9]{32}", data[1])
            ):
                raise RuntimeError(f"clone identity mismatch: {data}")
            seen.append((data[1], data[2].split()[1]))
    if any(a == b for a, b in zip(*seen)):
        raise RuntimeError("clones reused a machine ID or host key")
    return {"unique_clones": len(seen)}


def run_suite(args, scenarios, work):
    cache = args.cache_dir
    needs_install = any(not item.image for item in scenarios)
    files = {}
    if needs_install:
        artifacts = upstream.install_artifacts(
            "cloudimg", "amd64"
        ) + upstream.rescue_artifacts("amd64")
        files.update(local_artifacts(cache, artifacts))
        original = cloud_file(cache, "amd64", "img")
        initrd = build_initrd(cache, "amd64", work / "t3os-kexec-initrd.img")
    image = work / "cloud.qcow2"
    with (
        artifact_server(files, "127.0.0.1") as port4,
        artifact_server(files, "::1") as port6,
    ):
        url4 = f"http://{HOST_IP}:{port4}"
        url6 = f"http://[fec0::2]:{port6}"
        for item in scenarios:
            url = url6 if item.network == "ipv6" else url4
            directory = work / item.name
            directory.mkdir()
            result = {"scenario": item.name, "ok": False}
            if args.verbose:
                print(f"vm-test: {item.name} in {directory}", file=sys.stderr)
            try:
                if item.image:
                    if not image.exists():
                        build_image(image_options(args, image))
                    result.update(image_scenario(item, directory, image))
                else:
                    guest = Guest(item, directory, original, "t3os-original")
                    benchmark = args.benchmark_sqlite and item.name == "large-disk"
                    if benchmark:
                        attach_benchmark_disk(guest)
                    other = directory / "other.raw"
                    if item.second_disk:
                        before = upstream.sha256_file(other)
                    with guest.running():
                        guest.wait()
                        guest.ssh("sudo cloud-init status --wait")
                        provision_kexec(guest)
                        if item.name == "deadman-fallback":
                            deadman(guest, cache, initrd, files, url)
                        else:
                            run_install(guest, args, url, initrd)
                            if item.name == "snapshot-rollback":
                                exercise_rollback(guest)
                            if benchmark:
                                result["sqlite"] = benchmark_sqlite(guest)
                    if item.second_disk:
                        result["sha256_before"] = before
                        result["sha256_after"] = upstream.sha256_file(other)
                        if result["sha256_after"] != before:
                            raise RuntimeError("refused install modified second disk")
                result["ok"] = True
            except (
                OSError,
                ValueError,
                RuntimeError,
                subprocess.SubprocessError,
            ) as error:
                result["error"] = str(error)
            yield result


def run_vm_test(args) -> int:
    try:
        scenarios = select_scenarios(args.scenarios, args.benchmark_sqlite)
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2
    try:
        args.work_dir.mkdir(exist_ok=True, parents=True)
        with (
            cleanup_on_termination(),
            tempfile.TemporaryDirectory(
                dir=args.work_dir, prefix="suite-", delete=not args.keep_vms
            ) as root,
        ):
            results = []
            for result in run_suite(args, scenarios, Path(root)):
                results.append(result)
                if not args.json:
                    print(
                        f"{result['scenario']}: {'PASS' if result['ok'] else 'FAIL'}",
                        flush=True,
                    )
                    if "sqlite" in result:
                        print(json.dumps(result["sqlite"], indent=2))
                if not result["ok"]:
                    print(result["error"], file=sys.stderr)
            if args.json:
                print(
                    json.dumps(
                        {
                            "results": results,
                            "work_dir": root if args.keep_vms else None,
                        }
                    )
                )
            elif args.keep_vms:
                print(f"VM files: {root}")
            return 0 if all(row["ok"] for row in results) else 1
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"vm-test: {error}", file=sys.stderr)
        return 1
