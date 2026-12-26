from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import hmac
import io
import json
import re
import secrets
import shlex
import sys
import tarfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from importlib.resources import files
from pathlib import Path
from typing import Any, NoReturn

from t3os_anywhere import __version__, kexec, planner, upstream, verifier
from t3os_anywhere.models import InstallPlan, ModelError, Record
from t3os_anywhere.network import (
    CLOUD_INIT_DISABLE_FILENAME,
    CLOUD_INIT_DISABLE_NETWORK,
    NETPLAN_FILENAME,
    render_netplan,
    render_rescue_network,
    render_rfc5549_dropins,
    rfc5549_dropin_path,
)
from t3os_anywhere.planner import PlanOptions, Preflight
from t3os_anywhere.profiles import file_patches, topology_firewall
from t3os_anywhere.ssh import (
    PINNED_KEY_ALGORITHM,
    Endpoint,
    HostKeyMismatch,
    HostKeyPolicy,
    KeyPair,
    SshClient,
    SshConnectionError,
    SshError,
    atomic_write,
    generate_keypair,
    parse_authorized_keys,
    pin_host_key,
    plain_authorized_keys,
    require_operator_access,
)

RUN_DIR = "/run/t3os-anywhere"
RESCUE_DIR = "/run/t3os-kexec"
PAYLOAD_DIR = f"{RUN_DIR}/payload"
SCRIPTS_DIR = f"{RUN_DIR}/scripts"
UPLOAD_DIR = f"{RUN_DIR}/upload"
DEB_DIR = f"{RUN_DIR}/debs"
CONFIG_PATH = f"{RUN_DIR}/config.json"
TAILSCALE_KEY_PATH = "/etc/t3os/tailscale-authkey"
TAILSCALE_TAGS_PATH = "/etc/t3os/tailscale-tags"

RESCUE_BOOT_GRACE_SEC = 120
ORIGINAL_RETURN_SEC = 420
WORKER_TIMEOUT_SEC = 7200
INSTALLED_BOOT_TIMEOUT_SEC = 900
FIRSTBOOT_TIMEOUT_SEC = 5400
RECONNECT_TIMEOUT_SEC = 600
POLL_INTERVAL_SEC = 3
FIRSTBOOT_POLL_SEC = 10
MIN_UPLOAD_BYTES_PER_SEC = 512 * 1024
GITHUB_USER_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")
TAILSCALE_KEY_RE = re.compile(r"tskey-(auth|client)-[A-Za-z0-9_-]+")
TAILSCALE_TAGS_RE = re.compile(r"tag:[a-z][a-z0-9-]*(,tag:[a-z][a-z0-9-]*)*")
DEB_NAME_RE = re.compile(r"[a-zA-Z0-9._%+:~-]+\.deb")
VNC_ALPHABET = "abcdefghijkmnopqrstuvwxyz23456789"
DEFAULT_TAILSCALE_TAG = "tag:box"


class InstallError(RuntimeError):
    pass


class PlanDrift(InstallError):
    pass


class Phase(StrEnum):
    PLANNED = "planned"
    KEXEC_STARTED = "kexec-started"
    RESCUE_READY = "rescue-ready"
    WORKER_STARTED = "worker-started"
    DISK_WRITTEN = "disk-written"
    REBOOT_REQUESTED = "reboot-requested"
    INSTALLED = "installed"
    FIRSTBOOT_DONE = "firstboot-done"
    TAILSCALE_DONE = "tailscale-done"
    DESKTOP_DONE = "desktop-done"
    VERIFIED = "verified"
    DEFERRED = "installed_offline_deferred"

    def reached(self, other: Phase) -> bool:
        order = list(Phase)
        return order.index(self) >= order.index(other)


@dataclass(frozen=True)
class ApplySettings(Record):
    original_known_hosts: str | None
    identity: str | None
    ssh_options: tuple[str, ...]
    rescue_port: int
    rescue_listen_port: int
    installed_port: int
    upload_artifacts: bool
    deb_cache: str | None
    kexec_initrd: str | None
    cache_dir: str
    tailscale_authkey_file: str | None
    tailscale_tags: str | None
    tailscale_preboot_key: bool

    def validate(self) -> None:
        if self.tailscale_tags is not None and not TAILSCALE_TAGS_RE.fullmatch(
            self.tailscale_tags
        ):
            raise ModelError("tailscale_tags: expected tag:name[,tag:name]")
        if self.tailscale_authkey_file is None and (
            self.tailscale_tags or self.tailscale_preboot_key
        ):
            raise ModelError("tailscale_authkey_file: required with Tailscale options")


@dataclass
class Reporter:
    verbose: bool = True
    stream: Any = None

    def say(self, message: str) -> None:
        if self.verbose:
            print(message, file=self.stream or sys.stderr, flush=True)

    def worker_output(self, chunk: bytes) -> None:
        if self.verbose and chunk:
            stream = self.stream or sys.stderr
            stream.write(chunk.decode(errors="replace"))
            stream.flush()


class InstallState:
    def __init__(self, directory: Path) -> None:
        self.directory = directory

    @property
    def plan_path(self) -> Path:
        return self.directory / "plan.json"

    @property
    def known_hosts(self) -> Path:
        return self.directory / "known_hosts"

    @property
    def vnc_password_path(self) -> Path:
        return self.directory / "vnc-password"

    @property
    def worker_log(self) -> Path:
        return self.directory / "worker.log"

    def load_plan(self) -> InstallPlan:
        return InstallPlan.from_json(self.plan_path.read_text())

    def load_settings(self) -> ApplySettings:
        return ApplySettings.from_dict(
            json.loads((self.directory / "settings.json").read_text())
        )

    def read(self) -> dict[str, Any]:
        path = self.directory / "state.json"
        return json.loads(path.read_text()) if path.is_file() else {}

    @property
    def phase(self) -> Phase:
        return Phase(self.read().get("phase", Phase.PLANNED))

    def record(self, phase: Phase | None = None, **facts: Any) -> None:
        now = f"{datetime.now(UTC):%Y-%m-%dT%H:%M:%SZ}"
        current = self.read()
        if phase is not None:
            current["phase"] = phase.value
        current |= facts
        current["updated_at"] = now
        atomic_write(
            self.directory / "state.json",
            (json.dumps(current, indent=2, sort_keys=True) + "\n").encode(),
        )
        event = {"time": now, "phase": current.get("phase"), **facts}
        with (self.directory / "journal.jsonl").open("a") as stream:
            stream.write(json.dumps(event, sort_keys=True) + "\n")

    @contextlib.contextmanager
    def lock(self) -> Iterator[None]:
        with (self.directory / "lock").open("w") as stream:
            try:
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise InstallError(
                    f"another t3os-anywhere process works on {self.directory.name}"
                ) from None
            yield

    def host_key(self, role: str) -> KeyPair:
        return generate_keypair(
            self.directory, f"{role}_host_ed25519_key", f"t3os-anywhere {role}"
        )

    def public_host_key(self, role: str) -> str:
        public = self.directory / f"{role}_host_ed25519_key.pub"
        if public.is_file():
            return public.read_text().strip()
        return self.host_key(role).public_line

    def forget_private_host_keys(self) -> None:
        for role in ("rescue", "installed"):
            (self.directory / f"{role}_host_ed25519_key").unlink(missing_ok=True)

    def secret(self, name: str, make: Callable[[], str]) -> str:
        path = self.directory / name
        if not path.is_file():
            atomic_write(path, make().encode())
        return path.read_text().strip()


class StateStore:
    def __init__(self, root: Path) -> None:
        self.root = root.expanduser().absolute()

    def create(self, plan: InstallPlan, settings: ApplySettings) -> InstallState:
        directory = self.root / plan.plan_id
        directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        directory.chmod(0o700)
        state = InstallState(directory)
        atomic_write(state.plan_path, plan.to_json().encode())
        atomic_write(
            directory / "settings.json",
            (json.dumps(settings.to_dict(), indent=2) + "\n").encode(),
        )
        state.record(Phase.PLANNED, host=plan.target.host)
        atomic_write(self.root / "latest", f"{plan.plan_id}\n".encode())
        return state

    def open(self, plan_id: str) -> InstallState:
        if plan_id == "latest":
            pointer = self.root / "latest"
            if not pointer.is_file():
                raise ModelError(f"no install is recorded in {self.root}")
            plan_id = pointer.read_text().strip()
        directory = self.root / plan_id
        if "/" in plan_id or not (directory / "plan.json").is_file():
            raise ModelError(f"no install {plan_id!r} is recorded in {self.root}")
        return InstallState(directory)

    def for_host(self, host: str) -> InstallState | None:
        if not self.root.is_dir():
            return None
        matches = []
        for path in sorted(self.root.glob("*/plan.json"), reverse=True):
            state = InstallState(path.parent)
            with contextlib.suppress(ModelError, ValueError, OSError):
                if state.read().get("host") == host and state.phase.reached(
                    Phase.REBOOT_REQUESTED
                ):
                    matches.append(state)
        return matches[0] if matches else None


@dataclass(frozen=True)
class KeySource:
    keys_file: Path | None = None
    github_user: str | None = None
    copy_authorized_keys: bool = False

    def __post_init__(self) -> None:
        chosen = sum(
            (
                self.keys_file is not None,
                self.github_user is not None,
                self.copy_authorized_keys,
            )
        )
        if chosen != 1:
            raise ModelError(
                "choose exactly one of --ssh-keys-file, --github-user, --copy-authorized-keys"
            )

    def load(self, client: SshClient, reporter: Reporter) -> tuple[str, ...]:
        if self.keys_file is not None:
            try:
                return parse_authorized_keys(self.keys_file.expanduser().read_text())
            except OSError as error:
                raise ModelError(f"--ssh-keys-file: {error}") from None
        if self.github_user is not None:
            return parse_authorized_keys(fetch_github_keys(self.github_user))
        text = client.text("cat ~/.ssh/authorized_keys")
        keys, skipped = plain_authorized_keys(text)
        if skipped:
            reporter.say(
                f"skipped {skipped} authorized_keys lines that carry options such as from= "
                "or command="
            )
        return keys


def fetch_github_keys(user: str) -> str:
    if not GITHUB_USER_RE.fullmatch(user):
        raise ModelError(f"--github-user {user!r} is not a GitHub user name")
    try:
        with urllib.request.urlopen(
            f"https://github.com/{user}.keys", timeout=20
        ) as response:
            return response.read(1 << 20).decode()
    except (OSError, urllib.error.URLError) as error:
        raise InstallError(
            f"could not read the GitHub keys of {user}: {error}"
        ) from None


@dataclass(frozen=True)
class TailscaleCredential:
    key: str
    tags: str | None

    @classmethod
    def load(cls, path: Path, tags: str | None) -> TailscaleCredential:
        try:
            key = path.expanduser().read_text().strip()
        except OSError as error:
            raise ModelError(f"--tailscale-authkey-file: {error}") from None
        if not TAILSCALE_KEY_RE.fullmatch(key):
            raise ModelError(
                "--tailscale-authkey-file must hold one tskey-auth-... or tskey-client-... key"
            )
        if key.startswith("tskey-client-"):
            return cls(
                f"{key}?ephemeral=false&preauthorized=true",
                tags or DEFAULT_TAILSCALE_TAG,
            )
        return cls(key, tags)

    def __repr__(self) -> str:
        return f"TailscaleCredential(key=<redacted>, tags={self.tags!r})"


@dataclass(frozen=True)
class InstallResult:
    status: str
    plan_id: str
    host: str
    user: str
    port: int
    build_id: str
    known_hosts: str
    state_dir: str
    vnc_password_file: str | None
    ssh_command: str
    warnings: tuple[str, ...]
    verification: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {**vars(self), "warnings": list(self.warnings)}


def options_from_plan(
    plan: InstallPlan, skip_kexec: bool, deb_cache: bool
) -> PlanOptions:
    profile = plan.profile
    return PlanOptions(
        disk=plan.storage.selected_disk_by_id if plan.storage else None,
        artifact_mode=plan.artifacts.artifact_mode,
        artifact_base_url=plan.artifacts.base_url,
        upload_artifacts=plan.artifacts.requires_upload_fallback,
        deb_cache=deb_cache,
        skip_kexec=skip_kexec,
        ssh_port=plan.network.ssh_listen_port if plan.network else None,
        network_profile=profile.network_profile,
        kernel_profile=profile.kernel_profile,
        allow_cloud_metadata=profile.allow_cloud_metadata,
        user=profile.t3os_user,
        hostname=profile.hostname,
        hostname_prefix=profile.hostname_prefix,
        t3code_channel=profile.t3code_channel,
        install_ping=profile.t3os_install_ping,
        deadman_timeout_sec=profile.deadman_timeout_sec,
        offline_firstboot=profile.offline_firstboot,
    )


def plan_drift(saved: InstallPlan, live: InstallPlan) -> list[str]:
    drift = []
    if live.target.original_boot_id != saved.target.original_boot_id:
        drift.append("the target restarted since the plan was made")
    for name in ("host", "port", "arch", "firmware", "effective_skip_kexec"):
        if getattr(live.target, name) != getattr(saved.target, name):
            drift.append(f"target.{name} changed")
    if saved.network and live.network:
        same_peer = live.network.replace(
            management_peer_ip=saved.network.management_peer_ip, topology_digest=""
        )
        if same_peer.topology_digest != saved.network.topology_digest:
            drift.append("the network configuration changed")
    if saved.storage and live.storage:
        for name in ("selected_disk_by_id", "disk_bytes", "serial", "wwn", "vg_name"):
            if getattr(live.storage, name) != getattr(saved.storage, name):
                drift.append(f"storage.{name} changed")
    drift.extend(
        f"the pinned artifact {name} changed"
        for name, digest in sorted(saved.artifacts.digests.items())
        if live.artifacts.digests.get(name, digest) != digest
    )
    drift.extend(f"new blocker: {item}" for item in live.blockers)
    return drift


def installed_external_port(plan: InstallPlan, captured_listen_port: int) -> int:
    assert plan.network is not None
    listen = plan.network.ssh_listen_port
    return plan.target.port if listen == captured_listen_port else listen


def rescue_listen_port(
    target_port: int, captured_listen_port: int, requested: int | None
) -> tuple[int, int]:
    if requested is None or requested == target_port:
        return target_port, captured_listen_port
    return requested, requested


def deb_files(directory: Path) -> tuple[Path, ...]:
    result = tuple(sorted(directory.expanduser().glob("*.deb")))
    for path in result:
        if not DEB_NAME_RE.fullmatch(path.name):
            raise ModelError(f"--deb-cache: unsupported file name {path.name!r}")
    if not result:
        raise ModelError(f"--deb-cache {directory} holds no .deb files")
    return result


def deb_digests(directory: Path) -> dict[str, str]:
    return {path.name: upstream.sha256_file(path) for path in deb_files(directory)}


def check_pinned_artifacts(
    plan: InstallPlan, artifacts: tuple[upstream.Artifact, ...]
) -> None:
    if any(plan.artifacts.digests.get(item.name) != item.sha256 for item in artifacts):
        raise PlanDrift(
            f"the plan pins other artifacts (t3os {plan.artifacts.upstream_tag}) than this "
            f"t3os-anywhere (t3os {upstream.UPSTREAM_TAG}); make a new plan, or resume with the "
            "t3os-anywhere version that made this one"
        )


def planned_artifacts(plan: InstallPlan) -> tuple[upstream.Artifact, ...]:
    artifacts = upstream.install_artifacts(
        plan.artifacts.artifact_mode, plan.target.arch
    )
    check_pinned_artifacts(plan, artifacts)
    return artifacts


def build_worker_config(
    plan: InstallPlan,
    artifact_urls: Mapping[str, str | None],
    debs: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    if plan.storage is None or plan.network is None:
        raise ModelError("a blocked plan has no worker configuration")
    artifacts = planned_artifacts(plan)
    config: dict[str, Any] = {
        "mode": "remote",
        "build_id": plan.plan_id,
        "upstream_tag": plan.artifacts.upstream_tag,
        "upstream_commit": plan.artifacts.upstream_commit,
        "artifact_mode": plan.artifacts.artifact_mode,
        "artifacts": {
            item.name: {
                "url": artifact_urls.get(item.name)
                or upstream.resolve_url(item, plan.artifacts.base_url),
                "sha256": item.sha256,
                "filename": item.filename,
            }
            for item in artifacts
        },
        "upload_dir": UPLOAD_DIR,
        "payload_dir": PAYLOAD_DIR,
        "storage": plan.storage.to_dict(),
        "profile": plan.profile.to_dict(),
        "patches": [
            patch.to_dict()
            for patch in file_patches(
                plan.profile.network_profile, plan.profile.kernel_profile
            )
        ],
        "management_iface": plan.network.management_iface,
        "installed_port": plan.network.ssh_listen_port,
        "original_boot_id": plan.target.original_boot_id,
        "plan_digest": plan.plan_digest,
    }
    if debs:
        config["deb_cache"] = DEB_DIR
        config["deb_digests"] = dict(debs)
    return config


def build_payload(
    plan: InstallPlan, authorized_keys: tuple[str, ...], host_key: KeyPair
) -> dict[str, tuple[int, bytes]]:
    if plan.network is None:
        raise ModelError("a blocked plan has no payload")
    profile = plan.profile
    firewall = topology_firewall(
        plan.network, profile.network_profile, profile.allow_cloud_metadata
    )
    payload = {
        NETPLAN_FILENAME: (0o600, render_netplan(plan.network).encode()),
        CLOUD_INIT_DISABLE_FILENAME: (0o644, CLOUD_INIT_DISABLE_NETWORK.encode()),
        "firewall.nft": (0o644, firewall.encode()),
        "authorized_keys": (0o600, ("\n".join(authorized_keys) + "\n").encode()),
        "ssh_host_ed25519_key": (0o600, host_key.private_bytes),
        "ssh_host_ed25519_key.pub": (0o644, (host_key.public_line + "\n").encode()),
    }
    dropins = render_rfc5549_dropins(plan.network)
    management = rfc5549_dropin_path(plan.network.management_iface)
    if set(dropins) - {management}:
        raise ModelError("IPv4 over IPv6 routes exist outside the management interface")
    if management in dropins:
        payload["rfc5549.conf"] = (0o644, dropins[management].encode())
    return payload


def build_workspace_archive(
    config: Mapping[str, Any], payload: Mapping[str, tuple[int, bytes]]
) -> bytes:
    members = {
        "config.json": (0o600, (json.dumps(config, sort_keys=True) + "\n").encode()),
        **{f"payload/{name}": item for name, item in payload.items()},
    }
    for asset in files("t3os_anywhere.assets").joinpath("scripts").iterdir():
        if asset.name.endswith(".sh"):
            members[f"scripts/{asset.name}"] = (0o700, asset.read_bytes())
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for directory in ("payload", "scripts"):
            info = tarfile.TarInfo(directory)
            info.type = tarfile.DIRTYPE
            info.mode = 0o700
            archive.addfile(info)
        for name, (mode, data) in sorted(members.items()):
            info = tarfile.TarInfo(name)
            info.mode = mode
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


LAUNCH_SCRIPT = """set -eu
dir=$1
if [ -s "$dir/worker.pid" ] && kill -0 "$(cat "$dir/worker.pid")" 2>/dev/null; then
  echo live
  exit 0
fi
rm -f "$dir/worker.rc" "$dir/status.json"
setsid bash -c '
  echo $$ >"$1/worker.pid"
  bash "$1/scripts/target_worker.sh" "$1/config.json"
  echo $? >"$1/worker.rc.new"
  mv "$1/worker.rc.new" "$1/worker.rc"
' t3os-worker "$dir" >>"$dir/worker.log" 2>&1 </dev/null &
tries=0
while [ ! -s "$dir/worker.pid" ] && [ "$tries" -lt 50 ]; do
  tries=$((tries + 1))
  sleep 0.1
done
[ -s "$dir/worker.pid" ]
echo started
"""

POLL_SCRIPT = """set -u
export LC_ALL=C
dir=$1
offset=$2
if [ ! -d "$dir" ]; then
  echo 'missing 0 - 0 0'
  exit 0
fi
alive=0
if [ -s "$dir/worker.pid" ] && kill -0 "$(cat "$dir/worker.pid")" 2>/dev/null; then alive=1; fi
rc=$(cat "$dir/worker.rc" 2>/dev/null || echo -)
disarmed=0
[ ! -e /run/t3os-kexec/disarmed ] || disarmed=1
status=$(cat "$dir/status.json" 2>/dev/null | tr -d '\\n')
printf 'present %s %s %s %s\\n%s\\n' "$alive" "$rc" "$disarmed" "${#status}" "$status"
if [ -f "$dir/worker.log" ]; then tail -c "+$offset" "$dir/worker.log"; fi
"""

IDENTITY_COMMAND = (
    "cat /proc/sys/kernel/random/boot_id; cat /etc/t3os/build-id 2>/dev/null || true"
)

FIRSTBOOT_COMMAND = r"""cat /etc/t3os/build-id
sed -n 's/^  t3os: //p' /etc/issue | head -n 1
if [ -e /var/lib/t3os/done ] && [ "$(systemctl show -p ConditionResult --value t3os-firstboot)" = no ]; then
  echo restarted
else
  echo running
fi"""

TAILSCALE_COMMAND = """umask 077
key=$(mktemp /run/t3os-tailscale.XXXXXX)
trap 'shred -u "$key" 2>/dev/null || rm -f "$key"' EXIT
cat >"$key"
tailscale up --auth-key="file:$key" {tags}--operator={user} --timeout=120s >&2
tailscale set --auto-update >&2 || true
tailscale status --json"""

PREBOOT_KEY_SCRIPT = """set -eu
vg=$1
tags=$2
top=$(mktemp -d)
trap 'mountpoint -q "$top" && umount "$top"; rmdir "$top"' EXIT
vgchange -ay "$vg" >/dev/null
dev="/dev/$vg/root"
uuid=$(blkid -s UUID -o value "$dev")
mount -o subvolid=5 "$dev" "$top"
if [ ! -d "$top/@secrets" ]; then
  btrfs subvolume create "$top/@secrets" >/dev/null
fi
chmod 700 "$top/@secrets"
umask 077
cat >"$top/@secrets/tailscale-authkey"
umask 022
printf '%s\\n' "$tags" >"$top/@secrets/tailscale-tags"
mkdir -p -m 700 "$top/@/var/lib/t3os-secrets"
if ! grep -Fq ' /var/lib/t3os-secrets ' "$top/@/etc/fstab"; then
  printf 'UUID=%s /var/lib/t3os-secrets btrfs noatime,subvol=@secrets 0 0\\n' "$uuid" >>"$top/@/etc/fstab"
fi
ln -sfn /var/lib/t3os-secrets/tailscale-authkey "$top/@/etc/t3os/tailscale-authkey"
ln -sfn /var/lib/t3os-secrets/tailscale-tags "$top/@/etc/t3os/tailscale-tags"
mkdir -p "$top/@/etc/systemd/system/t3os-tailscale.service.d"
cat >"$top/@/etc/systemd/system/t3os-tailscale.service.d/90-t3os-secrets.conf" <<'DROPIN'
[Unit]
RequiresMountsFor=/var/lib/t3os-secrets
After=local-fs.target
[Service]
ExecStartPost=/bin/sh -c 'if [ ! -e /etc/t3os/tailscale-authkey ]; then shred -u /var/lib/t3os-secrets/tailscale-authkey 2>/dev/null || rm -f /var/lib/t3os-secrets/tailscale-authkey; fi'
DROPIN
sync
"""

REBOOT_SCRIPT = """set -eu
setsid sh -c 'sleep 2; sync; systemctl reboot --force || reboot -f || echo b >/proc/sysrq-trigger' \
  >/dev/null 2>&1 </dev/null &
"""

DESKTOP_SCRIPT = """set -euo pipefail
export PATH="$HOME/.local/bin:$PATH"
live=$(t3os-space list </dev/null 2>/dev/null || true)
systemctl --user daemon-reload
systemctl --user enable --now t3os-display t3os-wm t3os-panel t3os-spaced </dev/null
export DISPLAY=:99
tries=0
until xdpyinfo >/dev/null 2>&1 </dev/null; do
  tries=$((tries + 1))
  if [ "$tries" -ge 60 ]; then
    echo 'the agent screen on :99 did not start' >&2
    exit 1
  fi
  sleep 1
done
if [ -z "$live" ]; then
  systemctl --user restart t3os-wm t3os-panel t3os-spaced </dev/null
fi
if tailscale status --json 2>/dev/null </dev/null | grep -Eq '"BackendState": *"Running"'; then
  tailscale serve --bg --tcp 5999 tcp://localhost:5999 >/dev/null </dev/null
fi
claude=$(command -v claude || true)
if [ -n "$claude" ]; then
  "$claude" mcp remove --scope user desktop >/dev/null 2>&1 </dev/null || true
  "$claude" mcp add --scope user desktop -- /usr/bin/python3 /usr/local/lib/t3os/desktop_mcp.py >/dev/null </dev/null
else
  echo 'Claude Code is not installed, so its desktop MCP server is not registered' >&2
fi
python3 - <<'PY'
from pathlib import Path

path = Path.home() / ".codex/config.toml"
path.parent.mkdir(exist_ok=True)
text = path.read_text() if path.exists() else ""
head = "[mcp_servers.desktop]\\n"
if head not in text:
    text = text.rstrip("\\n") + "\\n\\n" + head
    text += 'command = "/usr/bin/python3"\\n'
    text += 'args = ["/usr/local/lib/t3os/desktop_mcp.py"]\\n'
section = text.split(head, 1)[1].split("\\n[", 1)[0]
if "default_tools_approval_mode" not in section:
    text = text.replace(head, head + 'default_tools_approval_mode = "approve"\\n', 1)
path.write_text(text.lstrip("\\n"))
PY
sync
"""


@dataclass(frozen=True)
class WorkerSnapshot:
    present: bool
    alive: bool
    exit_code: int | None
    disarmed: bool
    status: dict[str, Any]
    log: bytes


def parse_worker_poll(output: bytes) -> WorkerSnapshot:
    header, _, rest = output.partition(b"\n")
    fields = header.decode(errors="replace").split()
    if len(fields) != 5 or fields[0] not in ("present", "missing"):
        raise InstallError(f"unexpected worker report: {header[:200]!r}")
    size = int(fields[4])
    raw, log = rest[:size], rest[size + 1 :]
    try:
        status = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        status = {}
    return WorkerSnapshot(
        present=fields[0] == "present",
        alive=fields[1] == "1",
        exit_code=int(fields[2]) if fields[2].isdigit() else None,
        disarmed=fields[3] == "1",
        status=status,
        log=log,
    )


@dataclass
class Installer:
    state: InstallState
    plan: InstallPlan
    settings: ApplySettings
    authorized_keys: tuple[str, ...]
    facts: planner.SiteFacts
    reporter: Reporter = field(default_factory=Reporter)
    sleep: Callable[[float], None] = time.sleep
    clock: Callable[[], float] = time.monotonic

    def client(self, role: str) -> SshClient:
        settings = self.settings
        identity = Path(settings.identity) if settings.identity else None
        host = self.plan.target.host
        if role == "original":
            known_hosts = settings.original_known_hosts
            return SshClient(
                Endpoint(self.plan.target.ssh_user, host, self.plan.target.port),
                HostKeyPolicy(Path(known_hosts) if known_hosts else None),
                identity,
                settings.ssh_options,
            )
        endpoint = {
            "rescue": Endpoint("root", host, settings.rescue_port),
            "installed": Endpoint(
                self.plan.profile.t3os_user, host, settings.installed_port
            ),
        }[role]
        alias = f"t3os-{role}-{self.plan.plan_id}"
        pin_host_key(
            self.state.known_hosts,
            (endpoint,) if role == "installed" else (),
            alias,
            self.state.public_host_key(role),
        )
        return SshClient(
            endpoint,
            HostKeyPolicy(self.state.known_hosts, alias, PINNED_KEY_ALGORITHM),
            identity,
            settings.ssh_options,
        )

    def run(self) -> InstallResult:
        with self.state.lock():
            try:
                return self.run_locked()
            except (
                InstallError,
                SshError,
                kexec.KexecError,
                ModelError,
                upstream.ArtifactError,
                verifier.VerificationFailed,
            ) as error:
                self.state.record(None, last_error=str(error))
                raise

    def run_locked(self) -> InstallResult:
        if not self.state.phase.reached(Phase.REBOOT_REQUESTED):
            machine = self.enter_rescue()
            if machine is not None:
                self.write_disk(machine)
                self.reboot_into_install(machine)
        elif not self.state.phase.reached(Phase.INSTALLED):
            self.repeat_lost_reboot()
        installed = self.wait_for_installed_system()
        if self.plan.profile.offline_firstboot:
            return self.finish(installed, Phase.DEFERRED)
        self.wait_for_firstboot(installed)
        self.join_tailscale(installed)
        self.set_up_desktop(installed)
        return self.finish(installed, Phase.VERIFIED)

    def boot_id(self, client: SshClient) -> str:
        return client.text("cat /proc/sys/kernel/random/boot_id", timeout=20)

    def is_rescue(self, client: SshClient) -> bool:
        token = client.text(f"cat {RESCUE_DIR}/install-token", timeout=20)
        expected = self.state.secret("install-token", kexec.new_install_token)
        if not hmac.compare_digest(token.encode(), expected.encode()):
            raise InstallError("the rescue system reported another install token")
        return True

    @property
    def uses_provider_rescue(self) -> bool:
        return self.plan.target.effective_skip_kexec or bool(
            self.state.read().get("skip_kexec")
        )

    def is_provider_rescue(self, client: SshClient) -> bool:
        return self.boot_id(client) == self.plan.target.original_boot_id

    def enter_rescue(self) -> SshClient | None:
        original = self.client("original")
        if self.uses_provider_rescue:
            return self.enter_provider_rescue(original)
        if self.state.phase.reached(Phase.KEXEC_STARTED):
            return self.rejoin_rescue(original)
        try:
            self.start_kexec(original)
        except kexec.KexecError as error:
            if not self.plan.target.in_rescue_mode:
                raise
            if missing := self.facts.missing_rescue_commands:
                raise InstallError(
                    f"kexec failed ({error}) and the provider's rescue system lacks "
                    f"{', '.join(missing)}, so nothing was changed"
                ) from error
            self.reporter.say(
                f"kexec is not possible here ({error}); installing from the provider's rescue "
                "system instead"
            )
            self.state.record(None, skip_kexec=True)
            return self.enter_provider_rescue(original)
        return self.wait_for_rescue(original)

    def enter_provider_rescue(self, client: SshClient) -> SshClient:
        if not self.is_provider_rescue(client):
            raise InstallError(
                "the provider's rescue system restarted since the plan was made; run apply again"
            )
        self.state.record(Phase.RESCUE_READY)
        return client

    def rejoin_rescue(self, original: SshClient) -> SshClient | None:
        rescue = self.client("rescue")
        with contextlib.suppress(SshConnectionError):
            rescue.wait_ready(
                self.is_rescue, timeout=60, sleep=self.sleep, clock=self.clock
            )
            return rescue
        installed = self.client("installed")
        with contextlib.suppress(SshError):
            if self.is_installed_system(installed):
                return None
        try:
            boot_id = self.boot_id(original)
        except SshError as error:
            raise InstallError(
                f"neither the rescue system, the new system, nor the original one answers: {error}"
            ) from None
        if boot_id == self.plan.target.original_boot_id:
            self.start_kexec(original)
            return self.wait_for_rescue(original)
        self.report_original_returned()

    def report_original_returned(self) -> NoReturn:
        self.state.record(Phase.PLANNED, returned_to_original=True)
        raise InstallError(
            "the dead-man timer returned the machine to its original system and nothing was "
            "erased; fix the cause and start a new apply"
        )

    def prepare_boot_files(self) -> tuple[Path, Path]:
        cache = Path(self.settings.cache_dir).expanduser()
        kernel = self.local_artifact(
            upstream.cloudimg_artifact("vmlinuz", self.plan.target.arch)
        )
        if self.settings.kexec_initrd:
            initrd = Path(self.settings.kexec_initrd).expanduser()
            if not initrd.is_file():
                raise ModelError(f"--kexec-initrd {initrd} does not exist")
            return kernel, initrd
        initrd = cache / rescue_initrd_name(self.plan.target.arch)
        if not initrd.is_file():
            self.reporter.say("building the rescue initrd")
            build_rescue_initrd(initrd, self.plan.target.arch, cache)
        return kernel, initrd

    def local_artifact(self, artifact: upstream.Artifact) -> Path:
        cache = Path(self.settings.cache_dir).expanduser()
        try:
            return upstream.fetch_verified(artifact, cache)
        except upstream.ArtifactError:
            base_url = self.plan.artifacts.base_url
            if base_url is None:
                raise
            return upstream.fetch_verified(artifact, cache, base_url)

    def deadman_seconds(self, upload_rate: float) -> int:
        seconds = self.plan.profile.deadman_timeout_sec
        if self.settings.upload_artifacts or self.settings.deb_cache:
            size = sum(path.stat().st_size for path in self.upload_files().values())
            seconds += round(2 * size / max(upload_rate, MIN_UPLOAD_BYTES_PER_SEC))
        return min(seconds, 86400)

    def upload_files(self) -> dict[str, Path]:
        result = {}
        if self.settings.upload_artifacts:
            for artifact in planned_artifacts(self.plan):
                result[f"{UPLOAD_DIR}/{artifact.filename}"] = self.local_artifact(
                    artifact
                )
        if self.settings.deb_cache:
            for path in deb_files(Path(self.settings.deb_cache)):
                result[f"{DEB_DIR}/{path.name}"] = path
        return result

    def start_kexec(self, original: SshClient) -> None:
        plan = self.plan
        assert plan.network is not None
        check_pinned_artifacts(plan, upstream.rescue_artifacts(plan.target.arch))
        self.worker_config()
        kernel, initrd = self.prepare_boot_files()
        self.upload_files()
        scratch_root, _ = self.facts.best_scratch()
        scratch = f"{scratch_root}/t3os-anywhere-{plan.plan_id}"
        original.run(f"umask 077; mkdir -p {scratch}", root=True)
        try:
            self.reporter.say("uploading the rescue system")
            started = self.clock()
            for local in (kernel, initrd):
                original.upload(
                    local, f"{scratch}/{local.name}", upstream.sha256_file(local)
                )
            size = kernel.stat().st_size + initrd.stat().st_size
            rate = size / max(self.clock() - started, 0.001)
            session = kexec.RescueSession(
                install_token=self.state.secret(
                    "install-token", kexec.new_install_token
                ),
                ssh_port=self.settings.rescue_listen_port,
                deadman_timeout_sec=self.deadman_seconds(rate),
                authorized_keys=self.authorized_keys,
                host_key=self.state.host_key("rescue"),
                network=render_rescue_network(plan.network),
            )
            overlay = kexec.build_session_cpio(session)
            padding = -initrd.stat().st_size % kexec.CPIO_ALIGNMENT
            boot_image = f"{scratch}/boot.img"
            original.run(
                f"umask 077; {{ cat {shlex.quote(f'{scratch}/{initrd.name}')}; "
                f"head -c {padding} /dev/zero; cat; }} >{boot_image}",
                data=overlay,
                root=True,
                timeout=300,
            )
            binary = kexec.locate_kexec(original, scratch)
            method = kexec.load_rescue_kernel(
                original,
                plan.target,
                binary,
                f"{scratch}/{kernel.name}",
                boot_image,
                kexec.build_cmdline(plan.target.arch),
            )
            self.state.record(
                Phase.KEXEC_STARTED,
                kexec_method=method,
                deadman_timeout_sec=session.deadman_timeout_sec,
            )
            self.reporter.say(f"starting the rescue system with {method}")
            kexec.fire_kexec(original, binary)
        except (kexec.KexecError, SshError):
            with contextlib.suppress(SshError):
                original.run(f"rm -rf {scratch}", root=True)
            raise

    def wait_for_rescue(self, original: SshClient) -> SshClient:
        rescue = self.client("rescue")
        deadman = int(
            self.state.read().get(
                "deadman_timeout_sec", self.plan.profile.deadman_timeout_sec
            )
        )
        try:
            rescue.wait_ready(
                self.is_rescue,
                timeout=deadman + RESCUE_BOOT_GRACE_SEC,
                sleep=self.sleep,
                clock=self.clock,
            )
        except SshConnectionError as error:
            self.reporter.say(
                "the rescue system did not answer; checking the original one"
            )
            try:
                original.wait_ready(
                    lambda client: (
                        self.boot_id(client) != self.plan.target.original_boot_id
                    ),
                    timeout=ORIGINAL_RETURN_SEC,
                    sleep=self.sleep,
                    clock=self.clock,
                )
            except SshError:
                raise InstallError(
                    f"the rescue system never answered and the original system did not return: "
                    f"{error}"
                ) from error
            self.report_original_returned()
        if self.boot_id(rescue) == self.plan.target.original_boot_id:
            raise InstallError("the machine still runs its original kernel")
        self.state.record(Phase.RESCUE_READY, rescue_boot_id=self.boot_id(rescue))
        self.reporter.say("the rescue system answers with its pinned key")
        return rescue

    def write_disk(self, machine: SshClient) -> None:
        if not self.state.phase.reached(Phase.DISK_WRITTEN):
            self.start_worker(machine)
            self.follow_worker(machine)
            self.state.record(Phase.DISK_WRITTEN)

    def worker_config(self) -> dict[str, Any]:
        artifacts = planned_artifacts(self.plan)
        path = self.state.directory / "worker-config.json"
        if path.is_file():
            cached = json.loads(path.read_text())
            expected_patches = [
                patch.to_dict()
                for patch in file_patches(
                    self.plan.profile.network_profile, self.plan.profile.kernel_profile
                )
            ]
            cached_artifacts = cached.get("artifacts")
            if (
                cached.get("upstream_tag") != self.plan.artifacts.upstream_tag
                or cached.get("upstream_commit") != self.plan.artifacts.upstream_commit
                or cached.get("patches") != expected_patches
                or not isinstance(cached_artifacts, dict)
                or any(
                    not isinstance(cached_artifacts.get(item.name), dict)
                    or cached_artifacts[item.name].get("sha256") != item.sha256
                    for item in artifacts
                )
            ):
                raise PlanDrift(
                    f"cached worker configuration does not match this t3os-anywhere "
                    f"(t3os {upstream.UPSTREAM_TAG}); make a new plan, or resume with the "
                    "t3os-anywhere version that made this one"
                )
            return cached
        cache = self.settings.deb_cache
        config = build_worker_config(
            self.plan,
            self.facts.artifact_urls,
            deb_digests(Path(cache)) if cache else None,
        )
        atomic_write(
            path, (json.dumps(config, indent=2, sort_keys=True) + "\n").encode()
        )
        return config

    def start_worker(self, machine: SshClient) -> None:
        snapshot = self.poll_worker(machine, 1)
        if snapshot.alive:
            self.reporter.say("rejoining the installer that still runs on the machine")
            return
        if snapshot.status.get("state") == "done":
            return
        if self.state.phase.reached(Phase.WORKER_STARTED) and not snapshot.present:
            disk = (
                self.plan.storage.selected_disk_by_id
                if self.plan.storage
                else "the disk"
            )
            self.reporter.say(
                f"the installer's memory was lost in a restart; installing {disk} again"
            )
        archive = build_workspace_archive(
            self.worker_config(),
            build_payload(
                self.plan, self.authorized_keys, self.state.host_key("installed")
            ),
        )
        machine.run(
            f"umask 077; mkdir -p {RUN_DIR} && tar -xf - -C {RUN_DIR}",
            data=archive,
            root=True,
            timeout=120,
        )
        self.send_uploads(machine)
        launched = (
            machine.script(LAUNCH_SCRIPT, RUN_DIR, root=True).stdout.decode().strip()
        )
        self.state.record(Phase.WORKER_STARTED, worker=launched)
        self.reporter.say("installing")

    def send_uploads(self, machine: SshClient) -> None:
        uploads = self.upload_files()
        if not uploads:
            return
        machine.run(
            f"umask 077; mkdir -p {UPLOAD_DIR} {DEB_DIR}; mountpoint -q {UPLOAD_DIR} || "
            f"mount -t tmpfs -o size=100%,mode=700 tmpfs {UPLOAD_DIR}",
            root=True,
        )
        for remote, local in uploads.items():
            self.reporter.say(f"uploading {local.name}")
            machine.upload(local, remote, upstream.sha256_file(local))

    def poll_worker(self, machine: SshClient, offset: int) -> WorkerSnapshot:
        result = machine.script(
            POLL_SCRIPT, RUN_DIR, str(offset), root=True, timeout=30
        )
        return parse_worker_poll(result.stdout)

    def follow_worker(self, machine: SshClient) -> None:
        offset = 1
        deadline = self.clock() + WORKER_TIMEOUT_SEC
        lost_since: float | None = None
        phase = None
        self.state.worker_log.write_bytes(b"")
        while self.clock() < deadline:
            try:
                snapshot = self.poll_worker(machine, offset)
            except HostKeyMismatch as error:
                raise InstallError(
                    f"another system answers at this address during the install: {error}"
                ) from error
            except SshConnectionError as error:
                lost_since = lost_since if lost_since is not None else self.clock()
                if self.clock() - lost_since > RECONNECT_TIMEOUT_SEC:
                    raise InstallError(
                        f"lost the machine during the install; use --resume "
                        f"{self.plan.plan_id} to rejoin it: {error}"
                    ) from error
                self.sleep(POLL_INTERVAL_SEC)
                continue
            lost_since = None
            offset += len(snapshot.log)
            with self.state.worker_log.open("ab") as stream:
                stream.write(snapshot.log)
            self.reporter.worker_output(snapshot.log)
            current = snapshot.status.get("phase")
            if current and current != phase:
                phase = current
                self.state.record(None, worker_phase=phase)
            state = snapshot.status.get("state")
            if state == "done" and not snapshot.alive:
                return
            if state == "failed" or (not snapshot.alive and state != "done"):
                self.report_worker_failure(snapshot)
            self.sleep(POLL_INTERVAL_SEC)
        raise InstallError(
            "the install did not finish in time; use --resume to rejoin it"
        )

    def report_worker_failure(self, snapshot: WorkerSnapshot) -> NoReturn:
        reason = snapshot.status.get("error") or f"exit code {snapshot.exit_code}"
        phase = snapshot.status.get("phase", "start")
        if not snapshot.present:
            reason = "its working directory is gone"
        if snapshot.disarmed:
            outcome = (
                "the disk is partly written, so do not restart the machine; fix the cause and "
                f"use --resume {self.plan.plan_id}"
            )
        elif self.plan.target.effective_skip_kexec:
            outcome = "nothing was erased"
        else:
            outcome = (
                "nothing was erased and the machine returns to its original system soon"
            )
        raise InstallError(
            f"the installer stopped in phase {phase}: {reason}; {outcome}. "
            f"Log: {self.state.worker_log}"
        )

    def reboot_into_install(self, machine: SshClient) -> None:
        if self.settings.tailscale_preboot_key:
            credential = self.tailscale_credential()
            assert credential is not None and self.plan.storage is not None
            command = "sh -c {} preboot {} {}".format(
                shlex.quote(PREBOOT_KEY_SCRIPT),
                shlex.quote(self.plan.storage.vg_name),
                shlex.quote(credential.tags or ""),
            )
            machine.run(command, data=credential.key.encode() + b"\n", root=True)
        self.state.record(
            Phase.REBOOT_REQUESTED, last_rescue_boot_id=self.boot_id(machine)
        )
        machine.script(REBOOT_SCRIPT, root=True)
        self.reporter.say("restarting into the new system")

    def repeat_lost_reboot(self) -> None:
        role, accept = (
            ("original", self.is_provider_rescue)
            if self.uses_provider_rescue
            else ("rescue", self.is_rescue)
        )
        machine = self.client(role)
        still_in_rescue = False
        with contextlib.suppress(SshError):
            still_in_rescue = accept(machine)
        if still_in_rescue:
            self.reporter.say("the restart did not happen yet")
            self.reboot_into_install(machine)

    def is_installed_system(self, client: SshClient) -> bool:
        lines = client.text(IDENTITY_COMMAND, timeout=20).splitlines()
        previous = {
            self.plan.target.original_boot_id,
            self.state.read().get("last_rescue_boot_id"),
        }
        if len(lines) != 2 or lines[0] in previous:
            return False
        if lines[1] != self.plan.plan_id:
            raise InstallError(
                f"the new system reports build {lines[1]!r}, not this install"
            )
        return True

    def wait_for_installed_system(self) -> SshClient:
        installed = self.client("installed")
        try:
            installed.wait_ready(
                self.is_installed_system,
                timeout=INSTALLED_BOOT_TIMEOUT_SEC,
                sleep=self.sleep,
                clock=self.clock,
            )
        except SshConnectionError as error:
            raise InstallError(
                "the disk is written, but the new system does not answer; check the provider's "
                f"console, then use --resume {self.plan.plan_id}: {error}"
            ) from error
        if not self.state.phase.reached(Phase.INSTALLED):
            self.state.record(
                Phase.INSTALLED, installed_boot_id=self.boot_id(installed)
            )
        self.state.forget_private_host_keys()
        self.reporter.say("the new system answers with its pinned key")
        return installed

    def wait_for_firstboot(self, installed: SshClient) -> None:
        if self.state.phase.reached(Phase.FIRSTBOOT_DONE):
            return
        deadline = self.clock() + FIRSTBOOT_TIMEOUT_SEC
        last = ""
        while self.clock() < deadline:
            try:
                lines = installed.text(FIRSTBOOT_COMMAND, timeout=30).splitlines()
            except HostKeyMismatch as error:
                raise InstallError(
                    f"the host key changed during first boot: {error}"
                ) from error
            except SshError:
                self.sleep(FIRSTBOOT_POLL_SEC)
                continue
            step = lines[1] if len(lines) == 3 else ""
            if step and step != last:
                self.reporter.say(f"first boot: {step}")
                last = step
            if lines and lines[-1] == "restarted":
                self.state.record(Phase.FIRSTBOOT_DONE, firstboot_status=step)
                return
            self.sleep(FIRSTBOOT_POLL_SEC)
        raise InstallError(
            f"first boot did not finish in {FIRSTBOOT_TIMEOUT_SEC // 60} minutes; last step: "
            f"{last or 'unknown'}. Use --resume {self.plan.plan_id} to wait again"
        )

    def tailscale_credential(self) -> TailscaleCredential | None:
        path = self.settings.tailscale_authkey_file
        if path is None:
            return None
        return TailscaleCredential.load(Path(path), self.settings.tailscale_tags)

    def join_tailscale(self, installed: SshClient) -> None:
        wanted = self.settings.tailscale_authkey_file is not None
        if not wanted or self.state.phase.reached(Phase.TAILSCALE_DONE):
            return
        status = tailscale_status(installed)
        if status.get("BackendState") != "Running":
            credential = self.tailscale_credential()
            assert credential is not None
            tags = (
                f"--advertise-tags={shlex.quote(credential.tags)} "
                if credential.tags
                else ""
            )
            command = TAILSCALE_COMMAND.format(
                tags=tags, user=shlex.quote(self.plan.profile.t3os_user)
            )
            result = installed.run(
                command, data=credential.key.encode() + b"\n", root=True, timeout=180
            )
            status = json.loads(result.stdout)
        if status.get("BackendState") != "Running":
            raise InstallError(
                f"Tailscale is {status.get('BackendState')}, not Running"
            )
        name = str((status.get("Self") or {}).get("DNSName") or "").rstrip(".")
        self.state.record(Phase.TAILSCALE_DONE, tailscale_name=name)
        self.reporter.say(f"joined the tailnet as {name}")

    def set_up_desktop(self, installed: SshClient) -> None:
        if self.state.phase.reached(Phase.DESKTOP_DONE):
            return
        present = installed.run("test -s ~/.config/t3os/vncpasswd", check=False)
        if present.returncode:
            password = self.state.secret("vnc-password", new_vnc_password)
            installed.run(
                "umask 077 && mkdir -p ~/.config/t3os && "
                "vncpasswd -f >~/.config/t3os/vncpasswd.new && "
                "mv ~/.config/t3os/vncpasswd.new ~/.config/t3os/vncpasswd",
                data=password.encode(),
            )
        installed.script(DESKTOP_SCRIPT, shell="bash", timeout=300)
        installed.run("touch /var/lib/t3os/desktop-finish.done", root=True)
        self.state.record(Phase.DESKTOP_DONE)
        self.reporter.say("set up the agent screens and the desktop MCP server")

    def finish(self, installed: SshClient, phase: Phase) -> InstallResult:
        self.reporter.say("verifying")
        expectations = self.expectations()
        report = verifier.verify(installed, expectations)
        if report.failed:
            raise verifier.VerificationFailed(report)
        self.state.record(phase, verification=report.status)
        endpoint = installed.endpoint
        password = self.state.vnc_password_path
        command = ["ssh", "-p", str(endpoint.port)]
        command += ["-o", f"UserKnownHostsFile={self.state.known_hosts}"]
        command += ["-o", f"HostKeyAlgorithms={PINNED_KEY_ALGORITHM}"]
        return InstallResult(
            status=report.status,
            plan_id=self.plan.plan_id,
            host=endpoint.host,
            user=endpoint.user,
            port=endpoint.port,
            build_id=self.plan.plan_id,
            known_hosts=str(self.state.known_hosts),
            state_dir=str(self.state.directory),
            vnc_password_file=str(password) if password.is_file() else None,
            ssh_command=shlex.join([*command, f"{endpoint.user}@{endpoint.host}"]),
            warnings=self.plan.warnings,
            verification=report.to_dict(),
        )

    def expectations(self) -> verifier.Expectations:
        return expectations_for(self.plan, self.state, self.settings)


def expectations_for(
    plan: InstallPlan, state: InstallState, settings: ApplySettings
) -> verifier.Expectations:
    recorded = state.read()
    return verifier.Expectations.from_plan(
        plan,
        previous_boot_ids=tuple(
            item
            for item in (
                plan.target.original_boot_id,
                recorded.get("last_rescue_boot_id"),
            )
            if item
        ),
        tailscale=settings.tailscale_authkey_file is not None,
    )


def new_vnc_password() -> str:
    return "".join(secrets.choice(VNC_ALPHABET) for _ in range(8))


def tailscale_status(client: SshClient) -> dict[str, Any]:
    result = client.run("tailscale status --json", check=False)
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


def rescue_initrd_name(arch: str) -> str:
    package = files("t3os_anywhere")
    digest = hashlib.sha256(
        f"{__version__} {upstream.CLOUDIMG_SHA256[arch]['initrd']}".encode()
    )
    sources = [
        package.joinpath("kexec_builder.py"),
        *sorted(
            package.joinpath("assets", "scripts").iterdir(), key=lambda item: item.name
        ),
    ]
    for source in sources:
        if source.is_file():
            digest.update(source.name.encode() + b"\0" + source.read_bytes())
    return f"t3os-kexec-initrd-{arch}-{digest.hexdigest()[:16]}.img"


def build_rescue_initrd(output: Path, arch: str, cache: Path) -> None:
    from t3os_anywhere.kexec_builder import run_build_kexec

    arguments = argparse.Namespace(
        output=output, arch=arch, cache_dir=cache, base_initrd=None, json=True
    )
    with contextlib.redirect_stdout(io.StringIO()):
        code = run_build_kexec(arguments)
    if code or not output.is_file():
        raise InstallError(
            "the rescue initrd could not be built here; build it on Linux with "
            "`t3os-anywhere build-kexec` and pass it with --kexec-initrd"
        )


@dataclass(frozen=True)
class ApplyRequest:
    client: SshClient
    options: PlanOptions
    key_source: KeySource
    state_dir: Path
    cache_dir: Path
    plan: InstallPlan | None = None
    rescue_port: int | None = None
    kexec_initrd: Path | None = None
    deb_cache: Path | None = None
    tailscale_authkey_file: Path | None = None
    tailscale_tags: str | None = None
    tailscale_preboot_key: bool = False


class BlockedPlan(InstallError):
    def __init__(self, plan: InstallPlan) -> None:
        super().__init__("the target is not ready: " + "; ".join(plan.blockers))
        self.plan = plan


def make_settings(request: ApplyRequest, check: Preflight) -> ApplySettings:
    plan = check.plan
    captured = int(check.probe["ssh_listen_port"])
    client = request.client
    external, listen = rescue_listen_port(
        plan.target.port, captured, request.rescue_port
    )
    known_hosts = client.policy.known_hosts

    def absolute(path: Path | None) -> str | None:
        return str(path.expanduser().absolute()) if path is not None else None

    return ApplySettings(
        original_known_hosts=absolute(known_hosts),
        identity=absolute(client.identity),
        ssh_options=client.options,
        rescue_port=external,
        rescue_listen_port=listen,
        installed_port=installed_external_port(plan, captured),
        upload_artifacts=request.options.upload_artifacts,
        deb_cache=absolute(request.deb_cache),
        kexec_initrd=absolute(request.kexec_initrd),
        cache_dir=str(request.cache_dir.expanduser().absolute()),
        tailscale_authkey_file=absolute(request.tailscale_authkey_file),
        tailscale_tags=request.tailscale_tags,
        tailscale_preboot_key=request.tailscale_preboot_key,
    )


def check_tailscale_request(request: ApplyRequest) -> None:
    path = request.tailscale_authkey_file
    if path is None:
        return
    TailscaleCredential.load(path, request.tailscale_tags)
    if request.options.offline_firstboot and not request.tailscale_preboot_key:
        raise ModelError(
            "--offline-firstboot installs no Tailscale, so the key can only be used with "
            "--tailscale-preboot-key, which stores it on the new root file system"
        )


def apply(request: ApplyRequest, reporter: Reporter) -> InstallResult:
    check_tailscale_request(request)
    if request.deb_cache is not None:
        deb_files(request.deb_cache)
    reporter.say(f"checking {request.client.endpoint}")
    check = planner.preflight(request.client, request.options)
    if request.plan is not None:
        drift = plan_drift(request.plan, check.plan)
        if drift:
            raise PlanDrift("the plan no longer fits the target: " + "; ".join(drift))
    plan = request.plan or check.plan
    if not plan.ready:
        raise BlockedPlan(plan)
    for warning in plan.warnings:
        reporter.say(f"warning: {warning}")
    keys = request.key_source.load(request.client, reporter)
    require_operator_access(request.client, keys)
    settings = make_settings(request, check)
    state = StateStore(request.state_dir).create(plan, settings)
    atomic_write(state.directory / "authorized_keys", ("\n".join(keys) + "\n").encode())
    save_facts(state, check.facts)
    reporter.say(f"install {plan.plan_id}, state in {state.directory}")
    return Installer(state, plan, settings, keys, check.facts, reporter).run()


def save_facts(state: InstallState, facts: planner.SiteFacts) -> None:
    value = {
        "scratch_mib": facts.scratch_mib,
        "artifact_urls": facts.artifact_urls,
        "missing_rescue_commands": list(facts.missing_rescue_commands),
    }
    atomic_write(state.directory / "facts.json", (json.dumps(value) + "\n").encode())


def load_facts(state: InstallState) -> planner.SiteFacts:
    value = json.loads((state.directory / "facts.json").read_text())
    return planner.SiteFacts(
        scratch_mib=value["scratch_mib"],
        artifact_urls=value["artifact_urls"],
        missing_rescue_commands=tuple(value["missing_rescue_commands"]),
    )


def resume(state_dir: Path, plan_id: str, reporter: Reporter) -> InstallResult:
    state = StateStore(state_dir).open(plan_id)
    plan = state.load_plan()
    keys = parse_authorized_keys((state.directory / "authorized_keys").read_text())
    if state.read().get("returned_to_original"):
        raise InstallError(
            f"install {plan.plan_id} ended when the machine returned to its original system; "
            "start a new apply"
        )
    reporter.say(f"resuming {plan.plan_id} after {state.phase.value}")
    return Installer(
        state, plan, state.load_settings(), keys, load_facts(state), reporter
    ).run()
