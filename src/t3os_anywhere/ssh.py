from __future__ import annotations

import base64
import binascii
import contextlib
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

from t3os_anywhere.models import USER_RE, ModelError, validate_host, validate_port

FORBIDDEN_OPTIONS = frozenset(
    {
        "batchmode",
        "checkhostip",
        "controlmaster",
        "controlpath",
        "controlpersist",
        "globalknownhostsfile",
        "hostkeyalias",
        "knownhostscommand",
        "localcommand",
        "nohostauthenticationforlocalhost",
        "permitlocalcommand",
        "proxycommand",
        "remotecommand",
        "stricthostkeychecking",
        "updatehostkeys",
        "userknownhostsfile",
        "verifyhostkeydns",
    }
)
OPTION_RE = re.compile(r"([A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+)(\S.*)")
KEY_LINE_RE = re.compile(r"(ssh-|ecdsa-|sk-)")
HOST_KEY_MISMATCH_MARKERS = (
    "REMOTE HOST IDENTIFICATION HAS CHANGED",
    "Host key verification failed",
    "host key is known for",
)
PINNED_KEY_TYPE = "ed25519"
PINNED_KEY_ALGORITHM = f"ssh-{PINNED_KEY_TYPE}"
RSA_SIGNATURES = frozenset({"rsa-sha2-256", "rsa-sha2-512"})
SSH_FAILURE_CODE = 255
CONNECT_TIMEOUT_SEC = 10
KEYSCAN_HINT = (
    "verify the server's fingerprint in the provider's console, then add its host key to "
    "known_hosts or pass --known-hosts"
)


class SshError(RuntimeError):
    def __init__(self, message: str, returncode: int = 1, stderr: str = "") -> None:
        super().__init__(message)
        self.returncode = returncode
        self.stderr = stderr


class SshConnectionError(SshError):
    pass


class HostKeyMismatch(SshConnectionError):
    pass


@dataclass(frozen=True)
class Endpoint:
    user: str
    host: str
    port: int

    def __post_init__(self) -> None:
        if not USER_RE.fullmatch(self.user):
            raise ModelError(f"SSH user {self.user!r} is not a valid login name")
        validate_host(self.host)
        validate_port(self.port, "SSH port")

    @property
    def known_hosts_name(self) -> str:
        return self.host if self.port == 22 else f"[{self.host}]:{self.port}"

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.user}@{host}:{self.port}"


@dataclass(frozen=True)
class HostKeyPolicy:
    known_hosts: Path | None = None
    alias: str | None = None
    algorithms: str | None = None


@dataclass(frozen=True)
class KeyPair:
    private_path: Path
    public_path: Path

    @property
    def private_bytes(self) -> bytes:
        return self.private_path.read_bytes()

    @property
    def public_line(self) -> str:
        return self.public_path.read_text().strip()


def parse_target(target: str, port: int = 22, default_user: str = "root") -> Endpoint:
    user, at, host = target.rpartition("@")
    if at and not user:
        raise ModelError(f"target {target!r} has an empty user")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return Endpoint(user or default_user, host, port)


def validate_ssh_options(options: Iterable[str]) -> tuple[str, ...]:
    result = []
    for option in options:
        match = OPTION_RE.fullmatch(option.strip())
        if match is None or any(ord(ch) < 32 for ch in option):
            raise ModelError(f"--ssh-option {option!r} is not Key=Value")
        key, value = match.groups()
        if key.lower() in FORBIDDEN_OPTIONS:
            raise ModelError(
                f"--ssh-option {key} is not allowed: t3os-anywhere controls it to keep host "
                "keys pinned"
            )
        result.append(f"{key}={value}")
    return tuple(result)


def quote_config_path(path: Path) -> str:
    text = str(path)
    if any(ch in text for ch in '"\n\r$\\'):
        raise ModelError(f"path {text!r} cannot be passed to ssh safely")
    return '"' + text.replace("%", "%%") + '"'


def atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def key_identity(line: str) -> tuple[str, str]:
    fields = line.split()
    if len(fields) < 2 or not KEY_LINE_RE.match(fields[0]):
        raise ModelError("not an OpenSSH public key line")
    try:
        blob = base64.b64decode(fields[1], validate=True)
        length = int.from_bytes(blob[:4], "big")
        embedded = blob[4 : 4 + length].decode("ascii")
    except (binascii.Error, UnicodeDecodeError) as error:
        raise ModelError(f"public key data is not valid: {error}") from None
    if embedded != fields[0] or len(blob) <= 4 + length:
        raise ModelError(f"public key data does not match its type {fields[0]!r}")
    return fields[0], fields[1]


def parse_authorized_keys(text: str) -> tuple[str, ...]:
    keys: dict[tuple[str, str], str] = {}
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            identity = key_identity(line)
        except ModelError as error:
            raise ModelError(
                f"authorized keys line {number}: {error}; each line must start with the key "
                "type, without options such as from="
            ) from None
        keys.setdefault(identity, line)
    if not keys:
        raise ModelError("no SSH public keys were found, so nobody could log in")
    return tuple(keys.values())


def plain_authorized_keys(text: str) -> tuple[tuple[str, ...], int]:
    lines = [line.strip() for line in text.splitlines()]
    entries = [line for line in lines if line and not line.startswith("#")]
    plain = [line for line in entries if KEY_LINE_RE.match(line)]
    return parse_authorized_keys("\n".join(plain)), len(entries) - len(plain)


def generate_keypair(directory: Path, name: str, comment: str) -> KeyPair:
    private = directory / name
    public = directory / f"{name}.pub"
    if private.is_file() and public.is_file():
        return KeyPair(private, public)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    private.unlink(missing_ok=True)
    public.unlink(missing_ok=True)
    command = ["ssh-keygen", "-q", "-t", PINNED_KEY_TYPE, "-N", "", "-C", comment]
    result = subprocess.run(
        [*command, "-f", str(private)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode:
        raise SshError(f"ssh-keygen failed: {result.stderr.strip()}")
    private.chmod(0o600)
    public.chmod(0o644)
    return KeyPair(private, public)


def pin_host_key(
    known_hosts: Path, endpoints: Iterable[Endpoint], alias: str, public_line: str
) -> None:
    kind, blob = key_identity(public_line)
    names = ",".join([alias, *(endpoint.known_hosts_name for endpoint in endpoints)])
    existing = known_hosts.read_text().splitlines() if known_hosts.is_file() else []
    kept = [
        line
        for line in existing
        if line.strip() and alias not in line.split()[0].split(",")
    ]
    lines = [*kept, f"{names} {kind} {blob}"]
    atomic_write(known_hosts, ("\n".join(lines) + "\n").encode())


@dataclass
class SshClient:
    endpoint: Endpoint
    policy: HostKeyPolicy = field(default_factory=HostKeyPolicy)
    identity: Path | None = None
    options: tuple[str, ...] = ()
    ssh_binary: str = "ssh"

    def __post_init__(self) -> None:
        self.options = validate_ssh_options(self.options)

    def option_arguments(self, log_level: str = "ERROR") -> list[str]:
        settings = [
            "BatchMode=yes",
            "StrictHostKeyChecking=yes",
            "UpdateHostKeys=no",
            "ControlMaster=no",
            "ControlPath=none",
            "ClearAllForwardings=yes",
            "ForwardAgent=no",
            "PermitLocalCommand=no",
            f"ConnectTimeout={CONNECT_TIMEOUT_SEC}",
            "ServerAliveInterval=10",
            "ServerAliveCountMax=3",
            f"LogLevel={log_level}",
        ]
        if self.policy.known_hosts is not None:
            settings += [
                f"UserKnownHostsFile={quote_config_path(self.policy.known_hosts)}",
                "GlobalKnownHostsFile=/dev/null",
                "KnownHostsCommand=none",
                "VerifyHostKeyDNS=no",
            ]
        if self.policy.alias is not None:
            settings.append(f"HostKeyAlias={self.policy.alias}")
        if self.policy.algorithms is not None:
            settings.append(f"HostKeyAlgorithms={self.policy.algorithms}")
        if self.identity is not None:
            settings.append("IdentitiesOnly=yes")
        arguments = [part for setting in settings for part in ("-o", setting)]
        if self.identity is not None:
            arguments += ["-i", str(self.identity)]
        for option in self.options:
            arguments += ["-o", option]
        return arguments

    def command(self, remote: str, log_level: str = "ERROR") -> list[str]:
        return [
            self.ssh_binary,
            "-T",
            *self.option_arguments(log_level),
            "-p",
            str(self.endpoint.port),
            "-l",
            self.endpoint.user,
            "--",
            self.endpoint.host,
            remote,
        ]

    def as_root(self, remote: str) -> str:
        if self.endpoint.user == "root":
            return remote
        return 'sudo -n -- env "SSH_CONNECTION=$SSH_CONNECTION" sh -c ' + shlex.quote(
            remote
        )

    def run(
        self,
        remote: str,
        *,
        data: bytes | None = None,
        source: IO[bytes] | None = None,
        root: bool = False,
        timeout: float | None = 60,
        check: bool = True,
    ) -> subprocess.CompletedProcess[bytes]:
        command = self.command(self.as_root(remote) if root else remote)
        streams: dict[str, object] = (
            {"input": data}
            if data is not None
            else {"stdin": source or subprocess.DEVNULL}
        )
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                timeout=timeout,
                check=False,
                **streams,
            )
        except subprocess.TimeoutExpired:
            raise SshConnectionError(
                f"{self.endpoint}: no answer after {timeout:g} s", SSH_FAILURE_CODE
            ) from None
        except FileNotFoundError:
            raise SshError(f"{self.ssh_binary} is not installed") from None
        if result.returncode == 0:
            return result
        stderr = result.stderr.decode(errors="replace").strip()
        if result.returncode == SSH_FAILURE_CODE:
            raise self.connection_error(stderr or self.explain_silence())
        if check:
            detail = stderr or result.stdout.decode(errors="replace").strip()
            raise SshError(
                f"{self.endpoint}: remote command failed (exit {result.returncode}): "
                f"{detail[-2000:]}",
                result.returncode,
                stderr,
            )
        return result

    def explain_silence(self) -> str:
        try:
            result = subprocess.run(
                self.command("true", "INFO"),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=2 * CONNECT_TIMEOUT_SEC,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return ""
        if result.returncode == 0:
            return ""
        return result.stderr.decode(errors="replace").strip()

    def connection_error(self, stderr: str) -> SshConnectionError:
        mismatch = any(marker in stderr for marker in HOST_KEY_MISMATCH_MARKERS)
        kind = HostKeyMismatch if mismatch else SshConnectionError
        hint = f"; {KEYSCAN_HINT}" if mismatch and self.policy.alias is None else ""
        return kind(
            f"{self.endpoint}: {stderr[-1000:] or 'connection lost'}{hint}",
            SSH_FAILURE_CODE,
            stderr,
        )

    def text(
        self, remote: str, *, root: bool = False, timeout: float | None = 60
    ) -> str:
        result = self.run(remote, root=root, timeout=timeout)
        return result.stdout.decode(errors="replace").strip()

    def script(
        self,
        body: str | bytes,
        *arguments: str,
        shell: str = "sh",
        root: bool = False,
        timeout: float | None = 60,
        check: bool = True,
    ) -> subprocess.CompletedProcess[bytes]:
        data = body.encode() if isinstance(body, str) else body
        remote = f"{shell} -s"
        if arguments:
            remote += " -- " + shlex.join(arguments)
        return self.run(remote, data=data, root=root, timeout=timeout, check=check)

    def python(
        self, body: str, *, root: bool = False, timeout: float | None = 120
    ) -> bytes:
        return self.run(
            "python3 -", data=body.encode(), root=root, timeout=timeout
        ).stdout

    def write_bytes(
        self, path: str, data: bytes, *, mode: int = 0o600, root: bool = True
    ) -> None:
        self.run(install_command(path, mode), data=data, root=root, timeout=120)

    def upload(
        self,
        local: Path,
        remote_path: str,
        sha256: str,
        *,
        mode: int = 0o600,
        timeout: float | None = None,
    ) -> None:
        probe = (
            f"printf '%s  %s\\n' {sha256} {shlex.quote(remote_path)} | sha256sum -c -"
        )
        present = self.run(probe, root=True, timeout=300, check=False)
        if present.returncode == 0:
            return
        with local.open("rb") as stream:
            self.run(
                install_command(remote_path, mode, sha256),
                source=stream,
                root=True,
                timeout=timeout,
            )

    def wait_ready(
        self,
        accept: Callable[[SshClient], bool],
        *,
        timeout: float,
        interval: float = 3,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        on_retry: Callable[[SshError], None] | None = None,
    ) -> None:
        deadline = clock() + timeout
        last: SshError | None = None
        while True:
            try:
                if accept(self):
                    return
                last = SshError(
                    f"{self.endpoint}: connected, but not the expected system"
                )
            except SshError as error:
                last = error
            if on_retry is not None:
                on_retry(last)
            if clock() >= deadline:
                if isinstance(last, HostKeyMismatch):
                    raise HostKeyMismatch(
                        f"{self.endpoint}: still answers with a different host key after "
                        f"{timeout:g} s: {last}",
                        SSH_FAILURE_CODE,
                        last.stderr,
                    )
                raise SshConnectionError(
                    f"{self.endpoint}: not ready after {timeout:g} s: {last}",
                    last.returncode,
                    last.stderr,
                )
            sleep(interval)

    def resolved_config(self) -> dict[str, list[str]]:
        result = subprocess.run(
            [
                self.ssh_binary,
                "-G",
                *self.option_arguments(),
                *("-p", str(self.endpoint.port), "-l", self.endpoint.user),
                *("--", self.endpoint.host),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode:
            raise SshError(f"ssh -G failed: {result.stderr.strip()}")
        config: dict[str, list[str]] = {}
        for line in result.stdout.splitlines():
            key, _, value = line.partition(" ")
            config.setdefault(key.lower(), []).append(value)
        return config


def install_command(path: str, mode: int, sha256: str | None = None) -> str:
    quoted = shlex.quote(path)
    partial = shlex.quote(f"{path}.part")
    parent = shlex.quote(str(Path(path).parent))
    steps = ["umask 077", f"mkdir -p {parent}", f"cat >{partial}"]
    if sha256 is not None:
        steps.append(
            f"printf '%s  %s\\n' {sha256} {partial} | sha256sum -c - >/dev/null"
        )
    steps += [f"chmod {mode:o} {partial}", f"mv -f {partial} {quoted}"]
    return " && ".join(steps)


def public_key_of(identity: Path) -> str | None:
    companion = identity.with_name(f"{identity.name}.pub")
    if companion.is_file():
        return companion.read_text().strip()
    if not identity.is_file():
        return None
    result = subprocess.run(
        ["ssh-keygen", "-y", "-P", "", "-f", str(identity)],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout.strip() if result.returncode == 0 else None


def agent_keys(agent_socket: str | None) -> list[str]:
    if not agent_socket or shutil.which("ssh-add") is None:
        return []
    result = subprocess.run(
        ["ssh-add", "-L"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env={**os.environ, "SSH_AUTH_SOCK": agent_socket},
        check=False,
    )
    return result.stdout.splitlines() if result.returncode == 0 else []


def permitted_key_type(kind: str, algorithms: Iterable[str]) -> bool:
    allowed = set(algorithms)
    if kind == "ssh-rsa":
        return not allowed.isdisjoint(RSA_SIGNATURES)
    return kind in allowed


def operator_key_identities(client: SshClient) -> set[tuple[str, str]]:
    config = client.resolved_config()
    identities = [client.identity] if client.identity is not None else []
    identities += [Path(value).expanduser() for value in config.get("identityfile", [])]
    lines = [public_key_of(path) for path in identities if path is not None]
    if client.identity is None:
        configured = config.get("identityagent", ["SSH_AUTH_SOCK"])[0]
        agent = (
            os.environ.get("SSH_AUTH_SOCK")
            if configured == "SSH_AUTH_SOCK"
            else None
            if configured == "none"
            else str(Path(configured).expanduser())
        )
        lines += agent_keys(agent)
    algorithms = config.get("pubkeyacceptedalgorithms", [""])[0].split(",")
    result = set()
    for line in lines:
        if line:
            with contextlib.suppress(ModelError):
                identity = key_identity(line)
                if permitted_key_type(identity[0], algorithms):
                    result.add(identity)
    return result


def require_operator_access(client: SshClient, authorized: Iterable[str]) -> None:
    granted = {key_identity(line) for line in authorized}
    held = operator_key_identities(client)
    if held & granted:
        return
    if held:
        raise ModelError(
            "none of your SSH keys is among the keys for the new system, so the install would "
            "lock you out; add your public key to the key source"
        )
    raise ModelError(
        "no SSH key of yours that your ssh configuration permits was found to compare with the "
        "keys for the new system; pass --identity, or permit its type with --ssh-option "
        "PubkeyAcceptedAlgorithms=..., so that the install cannot lock you out"
    )
