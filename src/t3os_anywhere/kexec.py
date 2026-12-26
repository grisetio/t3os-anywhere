from __future__ import annotations

import re
import secrets
import shlex
import stat
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from t3os_anywhere.models import (
    MAX_DEADMAN_SEC,
    MIN_DEADMAN_SEC,
    ModelError,
    TargetSpec,
    validate_port,
)
from t3os_anywhere.network import RescueNetwork
from t3os_anywhere.ssh import KeyPair, SshClient, SshError

RESCUE_TARGET = "t3os-kexec-rescue.target"
OVERLAY_ROOT = "t3os-kexec"
TOKEN_RE = re.compile(r"[0-9a-f]{64}")
CPIO_MAGIC = b"070701"
CPIO_TRAILER = "TRAILER!!!"
CPIO_ALIGNMENT = 512
CONSOLES = {
    "amd64": ("ttyS0,115200n8", "tty0"),
    "arm64": ("ttyAMA0,115200n8", "tty0"),
}
POLICY_FAILURE_RE = re.compile(
    r"operation not permitted|permission denied|required key not available|key was rejected"
    r"|key has (?:expired|been revoked)|bad message|signature|lockdown|locked down|policy"
    r"|secure ?boot|verification failed",
    re.IGNORECASE,
)

LOCATE_KEXEC_SCRIPT = """set -eu
scratch=$1
find_kexec() {
  command -v kexec 2>/dev/null && return 0
  for path in "$scratch"/kexec-tools/sbin/kexec "$scratch"/kexec-tools/usr/sbin/kexec; do
    if [ -x "$path" ]; then
      printf '%s\\n' "$path"
      return 0
    fi
  done
  return 1
}
find_kexec && exit 0
mkdir -p "$scratch/kexec-tools"
if command -v apt-get >/dev/null 2>&1 && command -v dpkg-deb >/dev/null 2>&1; then
  cd "$scratch"
  apt-get download kexec-tools >&2 || { apt-get update >&2 && apt-get download kexec-tools >&2; }
  dpkg-deb -x kexec-tools_*.deb kexec-tools
elif command -v dnf >/dev/null 2>&1; then
  dnf install -y kexec-tools >&2
elif command -v yum >/dev/null 2>&1; then
  yum install -y kexec-tools >&2
elif command -v zypper >/dev/null 2>&1; then
  zypper --non-interactive install kexec-tools >&2
elif command -v pacman >/dev/null 2>&1; then
  pacman -Sy --noconfirm --needed kexec-tools >&2
elif command -v apk >/dev/null 2>&1; then
  apk add kexec-tools >&2
fi
find_kexec
"""

FIRE_KEXEC_SCRIPT = """set -eu
kexec=$1
[ "$(cat /sys/kernel/kexec_loaded)" = 1 ]
sync
boot='sleep 2; sync; exec "$0" -e'
if [ -d /run/systemd/system ] && command -v systemd-run >/dev/null 2>&1; then
  systemd-run --quiet --collect --no-block sh -c "$boot" "$kexec"
else
  setsid nohup sh -c "$boot" "$kexec" >/dev/null 2>&1 </dev/null &
fi
"""


class KexecError(RuntimeError):
    pass


@dataclass(frozen=True)
class KexecCapability:
    file_load: bool
    legacy_load: bool
    reason: str | None

    @property
    def usable(self) -> bool:
        return self.file_load or self.legacy_load


@dataclass(frozen=True)
class CpioEntry:
    name: str
    mode: int
    data: bytes = b""


@dataclass(frozen=True)
class RescueSession:
    install_token: str
    ssh_port: int
    deadman_timeout_sec: int
    authorized_keys: tuple[str, ...]
    host_key: KeyPair
    network: RescueNetwork


def new_install_token() -> str:
    return secrets.token_hex(32)


def assess_kexec(
    load_disabled: int, lockdown: str, secure_boot: bool
) -> KexecCapability:
    if load_disabled:
        return KexecCapability(
            False, False, "kernel.kexec_load_disabled=1 blocks kexec until a reboot"
        )
    if lockdown != "none":
        cause = "Secure Boot" if secure_boot else "a kernel setting"
        return KexecCapability(
            False,
            False,
            f"kernel lockdown is {lockdown} because of {cause}, which blocks kexec",
        )
    return KexecCapability(True, not secure_boot, None)


def may_fall_back_to_legacy_load(target: TargetSpec, stderr: str) -> bool:
    return (
        target.lockdown == "none"
        and not target.secure_boot
        and target.kexec_load_disabled == 0
        and target.kexec_load_supported
        and POLICY_FAILURE_RE.search(stderr) is None
    )


def build_cmdline(arch: str = "amd64", extra: Iterable[str] = ()) -> str:
    try:
        consoles = CONSOLES[arch]
    except KeyError:
        raise KexecError(f"no rescue console is known for {arch!r}") from None
    words = [
        f"rd.systemd.unit={RESCUE_TARGET}",
        f"systemd.unit={RESCUE_TARGET}",
        "panic=10",
        *(f"console={console}" for console in consoles),
        *extra,
    ]
    if any(not word or re.search(r"[\s\"']", word) for word in words):
        raise KexecError("kernel arguments must not contain spaces or quotes")
    return " ".join(words)


def padded(data: bytes, alignment: int) -> bytes:
    return data + bytes(-len(data) % alignment)


def cpio_member(inode: int, entry: CpioEntry, links: int) -> bytes:
    name = entry.name.encode("ascii") + b"\0"
    fields = (
        inode,
        entry.mode,
        0,
        0,
        links,
        0,
        len(entry.data),
        0,
        0,
        0,
        0,
        len(name),
        0,
    )
    header = CPIO_MAGIC + b"".join(b"%08x" % value for value in fields)
    return padded(header + name, 4) + padded(entry.data, 4)


def write_newc(entries: Iterable[CpioEntry]) -> bytes:
    members = []
    seen: set[str] = set()
    for inode, entry in enumerate(entries, 1):
        parts = entry.name.split("/")
        if entry.name in seen or any(part in ("", ".", "..") for part in parts):
            raise KexecError(f"invalid or repeated archive path {entry.name!r}")
        seen.add(entry.name)
        members.append(cpio_member(inode, entry, 2 if stat.S_ISDIR(entry.mode) else 1))
    members.append(cpio_member(0, CpioEntry(CPIO_TRAILER, 0), 1))
    return padded(b"".join(members), CPIO_ALIGNMENT)


def session_files(session: RescueSession) -> Mapping[str, tuple[int, bytes]]:
    if not TOKEN_RE.fullmatch(session.install_token):
        raise KexecError("the install token must be 64 lowercase hex digits")
    validate_port(session.ssh_port, "rescue SSH port")
    if not MIN_DEADMAN_SEC <= session.deadman_timeout_sec <= MAX_DEADMAN_SEC:
        raise ModelError(
            f"dead-man timeout {session.deadman_timeout_sec} is outside "
            f"{MIN_DEADMAN_SEC} to {MAX_DEADMAN_SEC} seconds"
        )
    if not session.authorized_keys:
        raise KexecError("the rescue system needs at least one authorized key")
    files = {
        "deadman.conf": (0o644, f"DEADMAN_TIMEOUT={session.deadman_timeout_sec}\n"),
        "install-token": (0o600, session.install_token + "\n"),
        "ssh-port": (0o644, f"{session.ssh_port}\n"),
        "authorized_keys": (0o600, "\n".join(session.authorized_keys) + "\n"),
        "ssh_host_ed25519_key.pub": (0o644, session.host_key.public_line + "\n"),
        "net-up.sh": (0o755, session.network.net_up_script),
        "resolv.conf": (0o644, session.network.resolv_conf),
        **{
            f"networkd/{name}": (0o644, text)
            for name, text in session.network.networkd_files.items()
        },
    }
    encoded = {name: (mode, text.encode()) for name, (mode, text) in files.items()}
    encoded["ssh_host_ed25519_key"] = (0o600, session.host_key.private_bytes)
    return encoded


def build_session_cpio(session: RescueSession) -> bytes:
    files = session_files(session)
    entries = [
        CpioEntry(OVERLAY_ROOT, stat.S_IFDIR | 0o755),
        CpioEntry(f"{OVERLAY_ROOT}/networkd", stat.S_IFDIR | 0o755),
        *(
            CpioEntry(f"{OVERLAY_ROOT}/{name}", stat.S_IFREG | mode, data)
            for name, (mode, data) in sorted(files.items())
        ),
    ]
    return write_newc(entries)


def load_command(kexec: str, flag: str, kernel: str, initrd: str, cmdline: str) -> str:
    return shlex.join(
        [kexec, flag, "-l", kernel, f"--initrd={initrd}", f"--command-line={cmdline}"]
    )


def kexec_loaded(client: SshClient) -> bool:
    return client.text("cat /sys/kernel/kexec_loaded", root=True) == "1"


def load_rescue_kernel(
    client: SshClient,
    target: TargetSpec,
    kexec: str,
    kernel: str,
    initrd: str,
    cmdline: str,
) -> str:
    failures = []
    if target.kexec_file_load_supported:
        command = load_command(kexec, "-s", kernel, initrd, cmdline)
        result = client.run(command, root=True, timeout=180, check=False)
        if result.returncode == 0 and kexec_loaded(client):
            return "kexec_file_load"
        stderr = result.stderr.decode(errors="replace").strip()
        failures.append(f"kexec -s -l: {stderr or 'the kernel reports nothing loaded'}")
        if not may_fall_back_to_legacy_load(target, stderr):
            raise KexecError(
                "the kernel refused the signed kexec path and policy forbids the legacy one: "
                + "; ".join(failures)
            )
    elif not target.kexec_load_supported:
        raise KexecError("this kernel offers no permitted kexec system call")
    command = load_command(kexec, "-c", kernel, initrd, cmdline)
    result = client.run(command, root=True, timeout=180, check=False)
    if result.returncode == 0 and kexec_loaded(client):
        return "kexec_load"
    stderr = result.stderr.decode(errors="replace").strip()
    failures.append(f"kexec -c -l: {stderr or 'the kernel reports nothing loaded'}")
    raise KexecError("; ".join(failures))


def locate_kexec(client: SshClient, scratch: str) -> str:
    try:
        result = client.script(LOCATE_KEXEC_SCRIPT, scratch, root=True, timeout=300)
    except SshError as error:
        raise KexecError(f"kexec-tools could not be provided: {error}") from error
    path = result.stdout.decode().strip().splitlines()[-1:]
    if not path or not re.fullmatch(r"/[\w./-]+", path[0]):
        raise KexecError("kexec-tools could not be found on the target")
    return path[0]


def unload_kernel(client: SshClient, kexec: str) -> None:
    client.run(f"{shlex.quote(kexec)} -u", root=True, timeout=60, check=False)


def fire_kexec(client: SshClient, kexec: str) -> None:
    client.script(FIRE_KEXEC_SCRIPT, kexec, root=True, timeout=60)
